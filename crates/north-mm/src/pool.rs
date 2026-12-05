//! Fixed-capacity byte-range kernel pool foundation.
//!
//! This is internal PROJECTNORTH allocation infrastructure, not NT pool
//! semantics. It provides deterministic aligned variable-size allocation from
//! inline backing storage without depending on a global Rust allocator.

use core::ptr::NonNull;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolError {
    InvalidSize,
    InvalidAlignment,
    OutOfSpace,
    TableFull,
    AllocationNotFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PoolBlock {
    offset: usize,
    size: usize,
    allocated: bool,
}

impl PoolBlock {
    fn end(self) -> Option<usize> {
        self.offset.checked_add(self.size)
    }
}

#[repr(align(16))]
pub struct PoolAllocator<const SIZE: usize, const BLOCKS: usize> {
    storage: [u8; SIZE],
    blocks: [Option<PoolBlock>; BLOCKS],
}

impl<const SIZE: usize, const BLOCKS: usize> PoolAllocator<SIZE, BLOCKS> {
    pub fn new() -> Result<Self, PoolError> {
        if SIZE == 0 || BLOCKS == 0 {
            return Err(PoolError::InvalidSize);
        }
        let mut blocks = [None; BLOCKS];
        blocks[0] = Some(PoolBlock {
            offset: 0,
            size: SIZE,
            allocated: false,
        });
        Ok(Self {
            storage: [0; SIZE],
            blocks,
        })
    }

    pub fn allocate(&mut self, size: usize, align: usize) -> Result<NonNull<u8>, PoolError> {
        if size == 0 || size > SIZE {
            return Err(PoolError::InvalidSize);
        }
        if align == 0 || !align.is_power_of_two() {
            return Err(PoolError::InvalidAlignment);
        }
        let base = self.storage.as_ptr() as usize;
        let mut selected = None;
        for (index, candidate) in self.blocks.iter().enumerate() {
            let Some(block) = candidate else { continue };
            if block.allocated {
                continue;
            }
            let start_address = base.saturating_add(block.offset);
            let aligned_address = start_address.wrapping_add(align - 1) & !(align - 1);
            if aligned_address < start_address {
                continue;
            }
            let padding = aligned_address - start_address;
            if padding <= block.size && size <= block.size - padding {
                selected = Some((index, *block, aligned_address - base, padding));
                break;
            }
        }
        let Some((index, block, aligned_offset, padding)) = selected else {
            return Err(PoolError::OutOfSpace);
        };
        let after_offset = aligned_offset + size;
        let block_end = block.end().ok_or(PoolError::OutOfSpace)?;
        let before = (padding != 0).then_some(PoolBlock {
            offset: block.offset,
            size: padding,
            allocated: false,
        });
        let after = (block_end != after_offset).then_some(PoolBlock {
            offset: after_offset,
            size: block_end - after_offset,
            allocated: false,
        });
        let extra_slots = usize::from(before.is_some()) + usize::from(after.is_some());
        if self.blocks.iter().filter(|slot| slot.is_none()).count() < extra_slots {
            return Err(PoolError::TableFull);
        }

        self.blocks[index] = Some(PoolBlock {
            offset: aligned_offset,
            size,
            allocated: true,
        });
        if let Some(before) = before {
            Self::insert(&mut self.blocks, before)?;
        }
        if let Some(after) = after {
            Self::insert(&mut self.blocks, after)?;
        }
        NonNull::new((base + aligned_offset) as *mut u8).ok_or(PoolError::OutOfSpace)
    }

    /// Free a live allocation using the exact pointer and requested size.
    ///
    /// # Safety
    /// The pointer/size pair must be a live allocation returned by this pool,
    /// must not be used after this call, and must not be freed twice.
    pub unsafe fn deallocate(
        &mut self,
        pointer: NonNull<u8>,
        size: usize,
    ) -> Result<(), PoolError> {
        let base = self.storage.as_ptr() as usize;
        let address = pointer.as_ptr() as usize;
        let Some(offset) = address.checked_sub(base) else {
            return Err(PoolError::AllocationNotFound);
        };
        if offset >= SIZE {
            return Err(PoolError::AllocationNotFound);
        }
        let Some(index) = self.blocks.iter().position(|candidate| {
            *candidate
                == Some(PoolBlock {
                    offset,
                    size,
                    allocated: true,
                })
        }) else {
            return Err(PoolError::AllocationNotFound);
        };
        self.blocks[index] = Some(PoolBlock {
            offset,
            size,
            allocated: false,
        });
        self.coalesce_free_blocks();
        Ok(())
    }

    #[must_use]
    pub fn free_bytes(&self) -> usize {
        self.blocks
            .iter()
            .flatten()
            .filter(|block| !block.allocated)
            .map(|block| block.size)
            .sum()
    }

    #[must_use]
    pub fn largest_free_block(&self) -> usize {
        self.blocks
            .iter()
            .flatten()
            .filter(|block| !block.allocated)
            .map(|block| block.size)
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn allocation_count(&self) -> usize {
        self.blocks
            .iter()
            .flatten()
            .filter(|block| block.allocated)
            .count()
    }

    fn insert(blocks: &mut [Option<PoolBlock>; BLOCKS], block: PoolBlock) -> Result<(), PoolError> {
        let Some(slot) = blocks.iter_mut().find(|slot| slot.is_none()) else {
            return Err(PoolError::TableFull);
        };
        *slot = Some(block);
        Ok(())
    }

    fn coalesce_free_blocks(&mut self) {
        loop {
            let mut merge = None;
            'search: for (first_index, first_slot) in self.blocks.iter().enumerate() {
                let Some(first) = *first_slot else {
                    continue;
                };
                if first.allocated {
                    continue;
                }
                for (second_index, second_slot) in self.blocks.iter().enumerate() {
                    if first_index == second_index {
                        continue;
                    }
                    let Some(second) = *second_slot else {
                        continue;
                    };
                    if second.allocated {
                        continue;
                    }
                    if first.end() == Some(second.offset) {
                        merge = Some((
                            first_index,
                            second_index,
                            PoolBlock {
                                offset: first.offset,
                                size: first.size + second.size,
                                allocated: false,
                            },
                        ));
                        break 'search;
                    }
                    if second.end() == Some(first.offset) {
                        merge = Some((
                            first_index,
                            second_index,
                            PoolBlock {
                                offset: second.offset,
                                size: second.size + first.size,
                                allocated: false,
                            },
                        ));
                        break 'search;
                    }
                }
            }
            let Some((keep, discard, merged)) = merge else {
                break;
            };
            self.blocks[keep] = Some(merged);
            self.blocks[discard] = None;
        }
    }
}

impl<const SIZE: usize, const BLOCKS: usize> Default for PoolAllocator<SIZE, BLOCKS> {
    fn default() -> Self {
        Self::new().expect("nonzero const pool capacity")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_allocations_split_and_free_bytes_are_accounted() {
        let mut pool = PoolAllocator::<256, 8>::new().unwrap();
        let first = pool.allocate(32, 16).unwrap();
        let second = pool.allocate(24, 16).unwrap();
        assert_eq!(first.as_ptr() as usize % 16, 0);
        assert_eq!(second.as_ptr() as usize % 16, 0);
        assert_eq!(pool.allocation_count(), 2);
        assert!(pool.free_bytes() <= 256 - 56);
    }

    #[test]
    fn free_coalesces_adjacent_blocks() {
        let mut pool = PoolAllocator::<128, 8>::new().unwrap();
        let first = pool.allocate(16, 8).unwrap();
        let second = pool.allocate(16, 8).unwrap();
        unsafe { pool.deallocate(first, 16).unwrap() };
        assert!(pool.largest_free_block() < 128);
        unsafe { pool.deallocate(second, 16).unwrap() };
        assert_eq!(pool.free_bytes(), 128);
        assert_eq!(pool.largest_free_block(), 128);
    }

    #[test]
    fn invalid_inputs_and_double_free_are_rejected() {
        let mut pool = PoolAllocator::<64, 4>::new().unwrap();
        assert_eq!(pool.allocate(0, 8), Err(PoolError::InvalidSize));
        assert_eq!(pool.allocate(8, 3), Err(PoolError::InvalidAlignment));
        let allocation = pool.allocate(8, 8).unwrap();
        unsafe { pool.deallocate(allocation, 8).unwrap() };
        assert_eq!(
            unsafe { pool.deallocate(allocation, 8) },
            Err(PoolError::AllocationNotFound)
        );
    }

    #[test]
    fn exhaustion_is_explicit_and_does_not_corrupt_existing_allocations() {
        let mut pool = PoolAllocator::<32, 8>::new().unwrap();
        let allocation = pool.allocate(32, 1).unwrap();
        assert_eq!(pool.allocate(1, 1), Err(PoolError::OutOfSpace));
        unsafe { pool.deallocate(allocation, 32).unwrap() };
        assert_eq!(pool.free_bytes(), 32);
    }
}
