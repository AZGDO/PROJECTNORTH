//! Fixed-capacity virtual page-range allocator.
//!
//! This is internal memory-manager infrastructure: it tracks page numbers, not
//! backing store, commit state, protection, or NT VAD semantics.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VirtualRange {
    pub base_page: u64,
    pub page_count: u64,
}

impl VirtualRange {
    #[must_use]
    pub fn end_page(self) -> Option<u64> {
        self.base_page.checked_add(self.page_count)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VirtualSpaceError {
    InvalidRange,
    RangeOverflow,
    InvalidAlignment,
    OutOfSpace,
    TableFull,
    AllocationNotFound,
}

const EMPTY_RANGE: VirtualRange = VirtualRange {
    base_page: 0,
    page_count: 0,
};

/// Sorted fixed-capacity virtual page-range allocator.
///
/// Both `free_ranges[..free_count]` and `allocated_ranges[..alloc_count]` stay
/// sorted by `base_page`, turning `allocate_at`, `free`, and `is_allocated`
/// into O(log N) binary searches, coalescing into O(1) neighbor checks, and
/// `free_pages` into O(1).
#[derive(Clone, Copy, Debug)]
pub struct VirtualSpaceAllocator<const N: usize> {
    base_page: u64,
    total_page_count: u64,
    free_ranges: [VirtualRange; N],
    free_count: usize,
    allocated_ranges: [VirtualRange; N],
    alloc_count: usize,
    free_pages: u64,
}

impl<const N: usize> VirtualSpaceAllocator<N> {
    pub fn new(base_page: u64, page_count: u64) -> Result<Self, VirtualSpaceError> {
        if page_count == 0 || base_page.checked_add(page_count).is_none() {
            return Err(VirtualSpaceError::InvalidRange);
        }
        let mut free_ranges = [EMPTY_RANGE; N];
        if N != 0 {
            free_ranges[0] = VirtualRange {
                base_page,
                page_count,
            };
        }
        Ok(Self {
            base_page,
            total_page_count: page_count,
            free_ranges,
            free_count: usize::from(N != 0),
            allocated_ranges: [EMPTY_RANGE; N],
            alloc_count: 0,
            free_pages: if N != 0 { page_count } else { 0 },
        })
    }

    fn insert_allocated(&mut self, range: VirtualRange) -> Result<(), VirtualSpaceError> {
        if self.alloc_count == N {
            return Err(VirtualSpaceError::TableFull);
        }
        let pos = self.allocated_ranges[..self.alloc_count]
            .partition_point(|existing| existing.base_page < range.base_page);
        self.allocated_ranges
            .copy_within(pos..self.alloc_count, pos + 1);
        self.allocated_ranges[pos] = range;
        self.alloc_count += 1;
        Ok(())
    }

    fn split_free_slot(
        &mut self,
        index: usize,
        before: Option<VirtualRange>,
        after: Option<VirtualRange>,
    ) {
        match (before, after) {
            (Some(b), Some(a)) => {
                self.free_ranges
                    .copy_within(index + 1..self.free_count, index + 2);
                self.free_ranges[index] = b;
                self.free_ranges[index + 1] = a;
                self.free_count += 1;
            }
            (Some(only), None) | (None, Some(only)) => {
                self.free_ranges[index] = only;
            }
            (None, None) => {
                self.free_ranges
                    .copy_within(index + 1..self.free_count, index);
                self.free_count -= 1;
            }
        }
    }

    pub fn allocate(
        &mut self,
        page_count: u64,
        align_pages: u64,
    ) -> Result<u64, VirtualSpaceError> {
        if page_count == 0 {
            return Err(VirtualSpaceError::InvalidRange);
        }
        if align_pages == 0 || !align_pages.is_power_of_two() {
            return Err(VirtualSpaceError::InvalidAlignment);
        }
        if page_count > self.free_pages {
            return Err(VirtualSpaceError::OutOfSpace);
        }

        let align_mask = align_pages - 1;
        let mut selected = None;
        for (index, &range) in self.free_ranges[..self.free_count].iter().enumerate() {
            if range.page_count < page_count {
                continue;
            }
            let aligned = range.base_page.wrapping_add(align_mask) & !align_mask;
            if aligned < range.base_page {
                continue;
            }
            let padding = aligned - range.base_page;
            if padding <= range.page_count && page_count <= range.page_count - padding {
                selected = Some((index, range, aligned, padding));
                break;
            }
        }
        let Some((index, range, aligned, padding)) = selected else {
            return Err(VirtualSpaceError::OutOfSpace);
        };
        let before = (padding != 0).then_some(VirtualRange {
            base_page: range.base_page,
            page_count: padding,
        });
        let after_count = range.page_count - padding - page_count;
        let after = (after_count != 0).then_some(VirtualRange {
            base_page: aligned + page_count,
            page_count: after_count,
        });
        if before.is_some() && after.is_some() && self.free_count == N {
            return Err(VirtualSpaceError::TableFull);
        }
        self.insert_allocated(VirtualRange {
            base_page: aligned,
            page_count,
        })?;
        self.split_free_slot(index, before, after);
        self.free_pages -= page_count;
        Ok(aligned)
    }

    /// Allocate an exactly requested range. This is required for images whose
    /// preferred base is available and for any caller placing fixed ABI ranges.
    pub fn allocate_at(
        &mut self,
        base_page: u64,
        page_count: u64,
    ) -> Result<(), VirtualSpaceError> {
        if page_count == 0 {
            return Err(VirtualSpaceError::InvalidRange);
        }
        let end_page = base_page
            .checked_add(page_count)
            .ok_or(VirtualSpaceError::RangeOverflow)?;
        let pos = self.free_ranges[..self.free_count]
            .partition_point(|range| range.base_page <= base_page);
        let Some(index) = pos.checked_sub(1) else {
            return Err(VirtualSpaceError::OutOfSpace);
        };
        let range = self.free_ranges[index];
        let range_end = range.end_page().ok_or(VirtualSpaceError::RangeOverflow)?;
        if end_page > range_end {
            return Err(VirtualSpaceError::OutOfSpace);
        }
        let before_count = base_page - range.base_page;
        let after_count = range_end - end_page;
        let before = (before_count != 0).then_some(VirtualRange {
            base_page: range.base_page,
            page_count: before_count,
        });
        let after = (after_count != 0).then_some(VirtualRange {
            base_page: end_page,
            page_count: after_count,
        });
        if self.alloc_count == N || (before.is_some() && after.is_some() && self.free_count == N) {
            return Err(VirtualSpaceError::TableFull);
        }
        self.split_free_slot(index, before, after);
        self.insert_allocated(VirtualRange {
            base_page,
            page_count,
        })?;
        self.free_pages -= page_count;
        Ok(())
    }

    pub fn free(&mut self, base_page: u64, page_count: u64) -> Result<(), VirtualSpaceError> {
        let Ok(alloc_index) = self.allocated_ranges[..self.alloc_count]
            .binary_search_by_key(&base_page, |range| range.base_page)
        else {
            return Err(VirtualSpaceError::AllocationNotFound);
        };
        let range = self.allocated_ranges[alloc_index];
        if range.page_count != page_count {
            return Err(VirtualSpaceError::AllocationNotFound);
        }
        if self.free_count == N {
            return Err(VirtualSpaceError::TableFull);
        }
        self.allocated_ranges
            .copy_within(alloc_index + 1..self.alloc_count, alloc_index);
        self.alloc_count -= 1;

        // Insert into sorted `free_ranges` and coalesce with immediate neighbors in O(1).
        let pos = self.free_ranges[..self.free_count]
            .partition_point(|existing| existing.base_page < base_page);
        let merge_left = pos > 0 && self.free_ranges[pos - 1].end_page() == Some(base_page);
        let merge_right =
            pos < self.free_count && range.end_page() == Some(self.free_ranges[pos].base_page);

        match (merge_left, merge_right) {
            (true, true) => {
                self.free_ranges[pos - 1].page_count +=
                    page_count + self.free_ranges[pos].page_count;
                self.free_ranges.copy_within(pos + 1..self.free_count, pos);
                self.free_count -= 1;
            }
            (true, false) => {
                self.free_ranges[pos - 1].page_count += page_count;
            }
            (false, true) => {
                self.free_ranges[pos].base_page = base_page;
                self.free_ranges[pos].page_count += page_count;
            }
            (false, false) => {
                self.free_ranges.copy_within(pos..self.free_count, pos + 1);
                self.free_ranges[pos] = range;
                self.free_count += 1;
            }
        }
        self.free_pages += page_count;
        Ok(())
    }

    #[must_use]
    #[inline]
    pub fn base_page(&self) -> u64 {
        self.base_page
    }

    #[inline]
    pub fn total_page_count(&self) -> u64 {
        self.total_page_count
    }

    #[inline]
    pub fn free_pages(&self) -> u64 {
        self.free_pages
    }

    #[must_use]
    pub fn is_allocated(&self, base_page: u64, page_count: u64) -> bool {
        let Some(query_end) = base_page.checked_add(page_count) else {
            return false;
        };
        let pos = self.allocated_ranges[..self.alloc_count]
            .partition_point(|range| range.base_page <= base_page);
        let Some(index) = pos.checked_sub(1) else {
            return false;
        };
        self.allocated_ranges[index]
            .end_page()
            .is_some_and(|range_end| query_end <= range_end)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    /// Deterministic dependency-free pseudo-random generator for host tests.
    fn next_random(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    }

    #[test]
    fn allocate_alignment_free_and_coalesce() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x100).unwrap();
        let first = allocator.allocate(4, 1).unwrap();
        assert_eq!(first, 0x1000);
        let aligned = allocator.allocate(2, 8).unwrap();
        assert_eq!(aligned % 8, 0);
        assert!(allocator.is_allocated(first, 4));
        allocator.free(first, 4).unwrap();
        allocator.free(aligned, 2).unwrap();
        assert_eq!(allocator.free_pages(), 0x100);
    }

    #[test]
    fn invalid_alignment_missing_and_exhaustion_are_errors() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 4).unwrap();
        assert_eq!(
            allocator.allocate(1, 3),
            Err(VirtualSpaceError::InvalidAlignment)
        );
        allocator.allocate(4, 1).unwrap();
        assert_eq!(allocator.allocate(1, 1), Err(VirtualSpaceError::OutOfSpace));
        assert_eq!(
            allocator.free(0x1000, 2),
            Err(VirtualSpaceError::AllocationNotFound)
        );
    }

    #[test]
    fn allocate_at_splits_exact_free_ranges_without_overlap() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x10).unwrap();
        allocator.allocate_at(0x1004, 2).unwrap();
        assert!(allocator.is_allocated(0x1004, 2));
        assert_eq!(
            allocator.allocate_at(0x1004, 1),
            Err(VirtualSpaceError::OutOfSpace)
        );
        allocator.allocate_at(0x1000, 2).unwrap();
        allocator.allocate_at(0x1008, 8).unwrap();
        assert_eq!(allocator.free_pages(), 4);
        allocator.free(0x1004, 2).unwrap();
        assert!(allocator.is_allocated(0x1000, 2));
        assert!(allocator.is_allocated(0x1008, 8));
    }

    #[test]
    fn constructor_rejects_empty_and_overflowing_ranges() {
        assert_eq!(
            VirtualSpaceAllocator::<4>::new(0x1000, 0).unwrap_err(),
            VirtualSpaceError::InvalidRange
        );
        assert_eq!(
            VirtualSpaceAllocator::<4>::new(u64::MAX, 2).unwrap_err(),
            VirtualSpaceError::InvalidRange
        );
        // Ranges use an exclusive end, so a range ending exactly at 2^64 is
        // rejected even though base + count itself does not overflow.
        assert_eq!(
            VirtualSpaceAllocator::<4>::new(u64::MAX, 1).unwrap_err(),
            VirtualSpaceError::InvalidRange
        );
        let allocator = VirtualSpaceAllocator::<4>::new(u64::MAX - 2, 2).unwrap();
        assert_eq!(allocator.base_page(), u64::MAX - 2);
        assert_eq!(allocator.total_page_count(), 2);
        assert_eq!(allocator.free_pages(), 2);
    }

    #[test]
    fn double_allocate_at_overlapping_base_is_rejected_without_state_change() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x10).unwrap();
        allocator.allocate_at(0x1004, 4).unwrap();
        assert_eq!(allocator.free_pages(), 0x10 - 4);
        // Exact duplicate reservation must fail.
        assert_eq!(
            allocator.allocate_at(0x1004, 4),
            Err(VirtualSpaceError::OutOfSpace)
        );
        // Overlap at the leading edge, trailing edge and strict interior.
        assert_eq!(
            allocator.allocate_at(0x1002, 4),
            Err(VirtualSpaceError::OutOfSpace)
        );
        assert_eq!(
            allocator.allocate_at(0x1006, 4),
            Err(VirtualSpaceError::OutOfSpace)
        );
        assert_eq!(
            allocator.allocate_at(0x1005, 1),
            Err(VirtualSpaceError::OutOfSpace)
        );
        // The failed attempts must not have consumed free pages.
        assert_eq!(allocator.free_pages(), 0x10 - 4);
        // Adjacent, non-overlapping ranges remain available.
        allocator.allocate_at(0x1000, 4).unwrap();
        allocator.allocate_at(0x1008, 8).unwrap();
        assert_eq!(allocator.free_pages(), 0);
    }

    #[test]
    fn allocate_at_validates_range_bounds_and_zero_count() {
        let mut allocator = VirtualSpaceAllocator::<4>::new(0x1000, 0x10).unwrap();
        assert_eq!(
            allocator.allocate_at(0x1000, 0),
            Err(VirtualSpaceError::InvalidRange)
        );
        assert_eq!(
            allocator.allocate_at(0x0fff, 1),
            Err(VirtualSpaceError::OutOfSpace)
        );
        assert_eq!(
            allocator.allocate_at(0x1000, 0x11),
            Err(VirtualSpaceError::OutOfSpace)
        );
        assert_eq!(
            allocator.allocate_at(u64::MAX, 2),
            Err(VirtualSpaceError::RangeOverflow)
        );
        assert_eq!(allocator.free_pages(), 0x10);
    }

    #[test]
    fn allocate_rejects_zero_count_and_non_power_of_two_alignment() {
        let mut allocator = VirtualSpaceAllocator::<4>::new(0x1000, 0x10).unwrap();
        assert_eq!(
            allocator.allocate(0, 1),
            Err(VirtualSpaceError::InvalidRange)
        );
        assert_eq!(
            allocator.allocate(1, 0),
            Err(VirtualSpaceError::InvalidAlignment)
        );
        assert_eq!(
            allocator.allocate(1, 6),
            Err(VirtualSpaceError::InvalidAlignment)
        );
        // A rejected request leaves the whole range free.
        assert_eq!(allocator.free_pages(), 0x10);
        allocator.allocate(0x10, 1).unwrap();
        assert_eq!(allocator.free_pages(), 0);
    }

    #[test]
    fn alignment_padding_is_skipped_and_never_overlaps() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1001, 0x20).unwrap();
        let aligned = allocator.allocate(2, 4).unwrap();
        assert_eq!(aligned, 0x1004);
        assert_eq!(aligned % 4, 0);
        assert_eq!(allocator.free_pages(), 0x1e);
        // The skipped padding page is still free and can be taken exactly.
        allocator.allocate_at(0x1001, 1).unwrap();
        allocator.allocate_at(0x1002, 2).unwrap();
        // The aligned allocation is still owned.
        assert!(allocator.is_allocated(0x1004, 2));
        assert_eq!(allocator.free_pages(), 0x1b);
        assert_eq!(
            allocator.allocate_at(0x1004, 1),
            Err(VirtualSpaceError::OutOfSpace)
        );
    }

    #[test]
    fn free_requires_exact_allocation_and_rejects_double_free() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x10).unwrap();
        allocator.allocate_at(0x1004, 4).unwrap();
        // Wrong base, wrong size and interior base are all not found.
        assert_eq!(
            allocator.free(0x1000, 4),
            Err(VirtualSpaceError::AllocationNotFound)
        );
        assert_eq!(
            allocator.free(0x1004, 3),
            Err(VirtualSpaceError::AllocationNotFound)
        );
        assert_eq!(
            allocator.free(0x1005, 2),
            Err(VirtualSpaceError::AllocationNotFound)
        );
        allocator.free(0x1004, 4).unwrap();
        assert_eq!(
            allocator.free(0x1004, 4),
            Err(VirtualSpaceError::AllocationNotFound)
        );
        assert_eq!(allocator.free_pages(), 0x10);
    }

    #[test]
    fn is_allocated_requires_containment_not_intersection() {
        let mut allocator = VirtualSpaceAllocator::<4>::new(0x1000, 0x10).unwrap();
        allocator.allocate_at(0x1004, 4).unwrap();
        assert!(allocator.is_allocated(0x1004, 4));
        assert!(allocator.is_allocated(0x1005, 2));
        assert!(!allocator.is_allocated(0x1003, 2));
        assert!(!allocator.is_allocated(0x1006, 4));
        assert!(!allocator.is_allocated(0x1008, 1));
        assert!(!allocator.is_allocated(u64::MAX, 2));
    }

    #[test]
    fn adjacent_frees_coalesce_into_one_range_that_can_be_reused_whole() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x10).unwrap();
        allocator.allocate_at(0x1000, 4).unwrap();
        allocator.allocate_at(0x1004, 4).unwrap();
        allocator.allocate_at(0x1008, 4).unwrap();
        allocator.allocate_at(0x100c, 4).unwrap();
        assert_eq!(allocator.free_pages(), 0);
        // Free in a non-sequential order; the free list must still merge.
        allocator.free(0x1004, 4).unwrap();
        allocator.free(0x1008, 4).unwrap();
        allocator.free(0x1000, 4).unwrap();
        assert_eq!(allocator.free_pages(), 0xc);
        // A request larger than any single pre-merge fragment only succeeds
        // if the three freed ranges merged into one 12-page range.
        allocator.allocate(0xc, 1).unwrap();
        assert_eq!(allocator.free_pages(), 0);
    }

    #[test]
    fn non_adjacent_frees_do_not_merge() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x10).unwrap();
        for base in [0x1000, 0x1004, 0x1008, 0x100c] {
            allocator.allocate_at(base, 4).unwrap();
        }
        allocator.free(0x1000, 4).unwrap();
        allocator.free(0x1008, 4).unwrap();
        assert_eq!(allocator.free_pages(), 8);
        // Each free fragment is only 4 pages: an 8-page request cannot fit.
        assert_eq!(allocator.allocate(8, 1), Err(VirtualSpaceError::OutOfSpace));
        // Freeing the middle fragment joins all three into one 12-page range.
        allocator.free(0x1004, 4).unwrap();
        allocator.allocate(0xc, 1).unwrap();
        assert_eq!(allocator.free_pages(), 0);
    }

    #[test]
    fn coalescing_merges_only_exactly_adjacent_ranges() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x10).unwrap();
        for base in [0x1000, 0x1004, 0x1008, 0x100c] {
            allocator.allocate_at(base, 4).unwrap();
        }
        allocator.free(0x1000, 4).unwrap();
        allocator.free(0x1008, 4).unwrap();
        // A 4-page gap sits between the freed ranges, so no merge may happen.
        assert_eq!(allocator.allocate(8, 1), Err(VirtualSpaceError::OutOfSpace));
        // Now free two truly adjacent ranges and they must merge.
        allocator.free(0x1004, 4).unwrap();
        allocator.free(0x100c, 4).unwrap();
        assert_eq!(allocator.free_pages(), 0x10);
        assert_eq!(allocator.allocate(0x10, 1).unwrap(), 0x1000);
    }

    #[test]
    fn table_capacity_is_exhausted_explicitly_and_recovers_after_free() {
        let mut allocator = VirtualSpaceAllocator::<3>::new(0x1000, 0x10).unwrap();
        allocator.allocate_at(0x1004, 2).unwrap();
        allocator.allocate_at(0x100a, 2).unwrap();
        assert_eq!(allocator.free_pages(), 0xc);
        // Splitting [0x1000, 4] at 0x1002 would need a fourth free slot.
        assert_eq!(
            allocator.allocate_at(0x1002, 1),
            Err(VirtualSpaceError::TableFull)
        );
        assert_eq!(allocator.free_pages(), 0xc);
        // With every free slot occupied, free() itself is refused.
        assert_eq!(allocator.free(0x1004, 2), Err(VirtualSpaceError::TableFull));
        // Consuming a free range whole releases a slot...
        allocator.allocate_at(0x1000, 4).unwrap();
        // ...so the release proceeds and coalesces with its neighbour.
        allocator.free(0x1004, 2).unwrap();
        assert_eq!(allocator.free_pages(), 0xa);
    }

    #[test]
    fn lcg_allocate_free_sequence_preserves_page_accounting() {
        let base = 0x1000u64;
        let total = 0x40u64;
        let mut allocator = VirtualSpaceAllocator::<16>::new(base, total).unwrap();
        let mut live: Vec<VirtualRange> = Vec::new();
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..256 {
            let roll = next_random(&mut state);
            let should_allocate = live.is_empty() || roll % 3 != 0;
            if should_allocate {
                let page_count = roll % 4 + 1;
                let align = 1u64 << ((roll >> 8) % 4);
                if let Ok(start) = allocator.allocate(page_count, align) {
                    assert_eq!(start % align, 0, "allocation must honor alignment {align}");
                    let range = VirtualRange {
                        base_page: start,
                        page_count,
                    };
                    for other in &live {
                        let overlaps = start < other.base_page + other.page_count
                            && other.base_page < start + page_count;
                        assert!(!overlaps, "live allocations must never overlap");
                    }
                    assert!(allocator.is_allocated(start, page_count));
                    live.push(range);
                }
            } else {
                let index = (roll as usize >> 16) % live.len();
                let range = live.swap_remove(index);
                allocator.free(range.base_page, range.page_count).unwrap();
                assert!(!allocator.is_allocated(range.base_page, range.page_count));
            }
            let allocated: u64 = live.iter().map(|range| range.page_count).sum();
            assert_eq!(
                allocator.free_pages(),
                total - allocated,
                "free pages must equal total minus live allocations"
            );
        }
        for range in live.drain(..) {
            allocator.free(range.base_page, range.page_count).unwrap();
        }
        assert_eq!(allocator.free_pages(), total);
    }
}
