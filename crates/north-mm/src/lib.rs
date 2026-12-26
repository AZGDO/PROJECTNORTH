// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-testable physical-memory management primitives.
//!
//! The bitmap allocator is deliberately caller-buffer-backed so it can run
//! before the kernel has a heap. It uses two bitplanes: one for frames the
//! boot map makes usable and one for frames currently allocated to callers.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod address_space;
pub mod pool;
pub mod section;
pub mod virtual_memory;
pub mod virtual_space;

use north_hal_x64::{BootMemoryDescriptor, BootMemoryKind};

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_SHIFT: u32 = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryError {
    BitmapTooSmall,
    InvalidAlignment,
    InvalidRange,
    NoUsableMemory,
    NotAllocated,
    OutOfMemory,
    Overflow,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryMapStats {
    pub usable_frames: usize,
    pub lowest_frame: u64,
    pub highest_exclusive_frame: u64,
}

#[must_use]
pub const fn align_down(value: u64, alignment: u64) -> u64 {
    value & !(alignment - 1)
}

#[must_use]
pub const fn align_up(value: u64, alignment: u64) -> Option<u64> {
    let masked = align_down(value, alignment);
    if masked == value {
        Some(value)
    } else {
        masked.checked_add(alignment)
    }
}

#[must_use]
pub const fn bytes_to_frames(bytes: u64) -> Option<u64> {
    match align_up(bytes, PAGE_SIZE) {
        Some(aligned) => Some(aligned >> PAGE_SHIFT),
        None => None,
    }
}

fn usable_range(descriptor: &BootMemoryDescriptor) -> Option<(u64, u64)> {
    if descriptor.kind != BootMemoryKind::Usable {
        return None;
    }
    let byte_len = descriptor.page_count.checked_mul(PAGE_SIZE)?;
    let end = descriptor.physical_start.checked_add(byte_len)?;
    let start = align_up(descriptor.physical_start, PAGE_SIZE)?;
    let end = align_down(end, PAGE_SIZE);
    (end > start).then_some((start, end))
}

fn unique_bytes_before(
    descriptors: &[BootMemoryDescriptor],
    upto: usize,
    start: u64,
    end: u64,
) -> u64 {
    if start >= end {
        return 0;
    }
    for prior in &descriptors[..upto] {
        let Some((prior_start, prior_end)) = usable_range(prior) else {
            continue;
        };
        let overlap_start = start.max(prior_start);
        let overlap_end = end.min(prior_end);
        if overlap_start < overlap_end {
            return unique_bytes_before(descriptors, upto, start, overlap_start)
                + unique_bytes_before(descriptors, upto, overlap_end, end);
        }
    }
    end - start
}

/// Analyze inward-aligned usable ranges in a boot memory map.
/// `usable_frames` counts overlapping usable ranges only once.
#[must_use]
pub fn memory_map_stats(descriptors: &[BootMemoryDescriptor]) -> Option<MemoryMapStats> {
    let mut stats = MemoryMapStats::default();
    let mut found = false;
    for (index, descriptor) in descriptors.iter().enumerate() {
        let Some((start, end)) = usable_range(descriptor) else {
            continue;
        };
        let first = start >> PAGE_SHIFT;
        let last = end >> PAGE_SHIFT;
        if !found {
            stats.lowest_frame = first;
            stats.highest_exclusive_frame = last;
            found = true;
        } else {
            stats.lowest_frame = stats.lowest_frame.min(first);
            stats.highest_exclusive_frame = stats.highest_exclusive_frame.max(last);
        }
        let unique_bytes = unique_bytes_before(descriptors, index, start, end);
        stats.usable_frames += usize::try_from(unique_bytes >> PAGE_SHIFT).ok()?;
    }
    found.then_some(stats)
}

/// Fixed-storage contiguous-frame allocator over a sparse physical memory map.
pub struct BitmapFrameAllocator<'a> {
    bitmap: &'a mut [u64],
    base_frame: u64,
    frame_count: usize,
    free_frames: usize,
    /// Word index lower bound on the lowest word containing a free frame.
    alloc_hint_word: usize,
}

impl<'a> BitmapFrameAllocator<'a> {
    /// Builds an allocator covering the lowest through highest usable frame.
    /// Non-usable descriptors and holes remain permanently allocated.
    pub fn from_memory_map(
        bitmap: &'a mut [u64],
        descriptors: &[BootMemoryDescriptor],
    ) -> Result<Self, MemoryError> {
        let stats = memory_map_stats(descriptors).ok_or(MemoryError::NoUsableMemory)?;
        let frame_count = usize::try_from(stats.highest_exclusive_frame - stats.lowest_frame)
            .map_err(|_| MemoryError::Overflow)?;
        let words = frame_count.div_ceil(64);
        if bitmap.len() < words * 2 {
            return Err(MemoryError::BitmapTooSmall);
        }
        bitmap.fill(0);
        let mut allocator = Self {
            bitmap,
            base_frame: stats.lowest_frame,
            frame_count,
            free_frames: 0,
            alloc_hint_word: 0,
        };
        for descriptor in descriptors {
            let Some((start, end)) = usable_range(descriptor) else {
                continue;
            };
            let first = usize::try_from((start >> PAGE_SHIFT) - allocator.base_frame)
                .map_err(|_| MemoryError::Overflow)?;
            let count =
                usize::try_from((end - start) >> PAGE_SHIFT).map_err(|_| MemoryError::Overflow)?;
            allocator.free_frames += allocator.mark_usable_range(first, count);
        }
        Ok(allocator)
    }

    #[must_use]
    pub const fn total_frames(&self) -> usize {
        self.frame_count
    }

    #[must_use]
    pub const fn free_frames(&self) -> usize {
        self.free_frames
    }

    #[must_use]
    pub const fn base_frame(&self) -> u64 {
        self.base_frame
    }

    /// Allocate `frames` contiguous frames. `align_frames` is a power-of-two
    /// alignment in frames applied to the resulting physical frame number.
    pub fn allocate(&mut self, frames: usize, align_frames: usize) -> Result<u64, MemoryError> {
        if frames == 0 || frames > self.frame_count {
            return Err(MemoryError::InvalidRange);
        }
        if align_frames == 0 || !align_frames.is_power_of_two() {
            return Err(MemoryError::InvalidAlignment);
        }
        if frames > self.free_frames {
            return Err(MemoryError::OutOfMemory);
        }
        let align_frames = align_frames as u64;
        let words = self.words();

        // Fast path: single frame with unit alignment uses word-level CTZ.
        if frames == 1 && align_frames == 1 {
            for word in self.alloc_hint_word..words {
                let free = self.bitmap[word] & !self.bitmap[words + word];
                if free == 0 {
                    continue;
                }
                let bit = free.trailing_zeros() as usize;
                let index = word * 64 + bit;
                if index >= self.frame_count {
                    break;
                }
                self.bitmap[words + word] |= 1u64 << bit;
                self.free_frames -= 1;
                self.alloc_hint_word = word;
                return (self.base_frame + index as u64)
                    .checked_mul(PAGE_SIZE)
                    .ok_or(MemoryError::Overflow);
            }
            return Err(MemoryError::OutOfMemory);
        }

        // General path: skip 64-frame words with no free frames at all.
        let align_mask = align_frames - 1;
        let start_word = self.alloc_hint_word;
        let mut word = start_word;
        while word < words {
            let free = self.bitmap[word] & !self.bitmap[words + word];
            if free == 0 {
                word += 1;
                continue;
            }
            let first_bit = free.trailing_zeros() as usize;
            let word_end = ((word + 1) * 64).min(self.frame_count);
            let mut index = word * 64 + first_bit;
            while index < word_end && index + frames <= self.frame_count {
                let global_frame = self.base_frame + index as u64;
                if (global_frame & align_mask) == 0 && self.range_is_free(index, frames) {
                    self.mark_range(index, frames);
                    self.free_frames -= frames;
                    return global_frame
                        .checked_mul(PAGE_SIZE)
                        .ok_or(MemoryError::Overflow);
                }
                index += 1;
            }
            word += 1;
        }
        Err(MemoryError::OutOfMemory)
    }

    /// Free a range previously returned by `allocate`.
    pub fn free(&mut self, address: u64, frames: usize) -> Result<(), MemoryError> {
        if frames == 0 || frames > self.frame_count || address % PAGE_SIZE != 0 {
            return Err(MemoryError::InvalidRange);
        }
        let frame = address >> PAGE_SHIFT;
        if frame < self.base_frame {
            return Err(MemoryError::InvalidRange);
        }
        let index = usize::try_from(frame - self.base_frame).map_err(|_| MemoryError::Overflow)?;
        if index + frames > self.frame_count {
            return Err(MemoryError::InvalidRange);
        }
        if !self.range_is_allocated(index, frames) {
            return Err(MemoryError::NotAllocated);
        }
        self.free_frames += self.clear_range(index, frames);
        let freed_word = index / 64;
        if freed_word < self.alloc_hint_word {
            self.alloc_hint_word = freed_word;
        }
        Ok(())
    }

    #[must_use]
    pub fn is_free(&self, address: u64) -> bool {
        if address % PAGE_SIZE != 0 {
            return false;
        }
        let frame = address >> PAGE_SHIFT;
        if frame < self.base_frame {
            return false;
        }
        let Ok(index) = usize::try_from(frame - self.base_frame) else {
            return false;
        };
        index < self.frame_count && self.usable_bit(index) && !self.allocated_bit(index)
    }

    const fn words(&self) -> usize {
        self.frame_count.div_ceil(64)
    }

    fn usable_bit(&self, index: usize) -> bool {
        (self.bitmap[index / 64] & (1u64 << (index % 64))) != 0
    }

    fn allocated_bit(&self, index: usize) -> bool {
        (self.bitmap[self.words() + index / 64] & (1u64 << (index % 64))) != 0
    }

    fn range_is_free(&self, index: usize, frames: usize) -> bool {
        (index..index + frames).all(|bit| self.usable_bit(bit) && !self.allocated_bit(bit))
    }

    fn range_is_allocated(&self, index: usize, frames: usize) -> bool {
        (index..index + frames).all(|bit| self.allocated_bit(bit))
    }

    fn mark_range(&mut self, index: usize, frames: usize) {
        for bit in index..index + frames {
            self.bitmap[self.words() + bit / 64] |= 1u64 << (bit % 64);
        }
    }

    /// Returns the number of bits transitioned from unusable to usable.
    fn mark_usable_range(&mut self, index: usize, frames: usize) -> usize {
        let mut newly_usable = 0;
        for bit in index..index + frames {
            let mask = 1u64 << (bit % 64);
            if self.bitmap[bit / 64] & mask == 0 {
                self.bitmap[bit / 64] |= mask;
                newly_usable += 1;
            }
        }
        newly_usable
    }

    /// Returns the number of bits transitioned from allocated to free.
    fn clear_range(&mut self, index: usize, frames: usize) -> usize {
        let mut newly_free = 0;
        for bit in index..index + frames {
            let mask = 1u64 << (bit % 64);
            let word = self.words() + bit / 64;
            if self.bitmap[word] & mask != 0 {
                self.bitmap[word] &= !mask;
                newly_free += 1;
            }
        }
        newly_free
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(start: u64, pages: u64, kind: BootMemoryKind) -> BootMemoryDescriptor {
        BootMemoryDescriptor {
            physical_start: start,
            page_count: pages,
            kind,
        }
    }

    #[test]
    fn alignment_helpers_reject_overflow() {
        assert_eq!(align_up(0x1001, PAGE_SIZE), Some(0x2000));
        assert_eq!(align_up(u64::MAX, PAGE_SIZE), None);
        assert_eq!(align_down(0x1fff, PAGE_SIZE), 0x1000);
        assert_eq!(bytes_to_frames(1), Some(1));
        assert_eq!(bytes_to_frames(4097), Some(2));
    }

    #[test]
    fn stats_ignore_nonusable_and_unusable_fragments() {
        let descriptors = [
            desc(0x0800, 1, BootMemoryKind::Usable),
            desc(0x1000, 4, BootMemoryKind::Usable),
            desc(0x5000, 2, BootMemoryKind::Reserved),
            desc(0x7000, 4, BootMemoryKind::Usable),
        ];
        let stats = memory_map_stats(&descriptors).unwrap();
        assert_eq!(stats.lowest_frame, 1);
        assert_eq!(stats.highest_exclusive_frame, 11);
        assert_eq!(stats.usable_frames, 8);
    }

    #[test]
    fn allocator_respects_holes_and_free_lifecycle() {
        let descriptors = [
            desc(0x1000, 4, BootMemoryKind::Usable),
            desc(0x5000, 2, BootMemoryKind::Reserved),
            desc(0x7000, 4, BootMemoryKind::Usable),
        ];
        let mut bitmap = [0u64; 2];
        let mut allocator =
            BitmapFrameAllocator::from_memory_map(&mut bitmap, &descriptors).unwrap();
        assert_eq!(allocator.total_frames(), 10);
        assert_eq!(allocator.free_frames(), 8);
        assert_eq!(allocator.allocate(2, 1), Ok(0x1000));
        assert_eq!(allocator.allocate(2, 1), Ok(0x3000));
        assert_eq!(allocator.allocate(3, 4), Ok(0x8000));
        assert_eq!(allocator.free_frames(), 1);
        assert_eq!(allocator.allocate(2, 1), Err(MemoryError::OutOfMemory));
        assert!(allocator.free(0x5000, 1).is_err());
        assert!(allocator.free(0x7000, 1).is_err());
        allocator.free(0x1000, 2).unwrap();
        assert!(allocator.free(0x1000, 2).is_err());
        assert_eq!(allocator.free_frames(), 3);
        assert!(allocator.is_free(0x1000));
        assert!(!allocator.is_free(0x5000));
        assert_eq!(allocator.allocate(2, 1), Ok(0x1000));
    }

    #[test]
    fn overlapping_usable_ranges_are_counted_once() {
        let descriptors = [
            desc(0x1000, 4, BootMemoryKind::Usable),
            desc(0x3000, 4, BootMemoryKind::Usable),
        ];
        assert_eq!(memory_map_stats(&descriptors).unwrap().usable_frames, 6);
        let mut bitmap = [0u64; 2];
        let allocator = BitmapFrameAllocator::from_memory_map(&mut bitmap, &descriptors).unwrap();
        assert_eq!(allocator.free_frames(), 6);
    }

    #[test]
    fn invalid_allocator_inputs_are_rejected() {
        let descriptors = [desc(0x1000, 1, BootMemoryKind::Usable)];
        let mut tiny = [0u64; 0];
        assert_eq!(
            BitmapFrameAllocator::from_memory_map(&mut tiny, &descriptors).err(),
            Some(MemoryError::BitmapTooSmall)
        );
        let mut bitmap = [0u64; 2];
        let mut allocator =
            BitmapFrameAllocator::from_memory_map(&mut bitmap, &descriptors).unwrap();
        assert_eq!(allocator.allocate(0, 1), Err(MemoryError::InvalidRange));
        assert_eq!(allocator.allocate(1, 3), Err(MemoryError::InvalidAlignment));
        assert_eq!(allocator.allocate(1, 1), Ok(0x1000));
        assert_eq!(allocator.free(0x1001, 1), Err(MemoryError::InvalidRange));
    }

    #[test]
    fn word_level_allocator_skips_full_words_and_reuses_freed_frames() {
        let descriptors = [desc(0x1000, 192, BootMemoryKind::Usable)];
        let mut bitmap = [0u64; 6];
        let mut allocator =
            BitmapFrameAllocator::from_memory_map(&mut bitmap, &descriptors).unwrap();
        for i in 0..192u64 {
            assert_eq!(allocator.allocate(1, 1), Ok(0x1000 + i * PAGE_SIZE));
        }
        assert_eq!(allocator.allocate(1, 1), Err(MemoryError::OutOfMemory));
        // Free a frame in word 2 and a frame in word 0; allocator picks word 0 first.
        allocator.free(0x1000 + 130 * PAGE_SIZE, 1).unwrap();
        allocator.free(0x1000 + 5 * PAGE_SIZE, 1).unwrap();
        assert_eq!(allocator.allocate(1, 1), Ok(0x1000 + 5 * PAGE_SIZE));
        assert_eq!(allocator.allocate(1, 1), Ok(0x1000 + 130 * PAGE_SIZE));
        assert_eq!(allocator.allocate(1, 1), Err(MemoryError::OutOfMemory));
    }
}
