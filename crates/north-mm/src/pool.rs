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

/// Property-style tests for the pool allocator. These use only the public API,
/// a fixed-capacity live-allocation table (no global allocator), and a tiny
/// deterministic LCG so every failure is reproducible from the printed seed.
#[cfg(test)]
mod property_tests {
    use super::*;

    const POOL_SIZE: usize = 8192;
    const RANDOM_POOL_SIZE: usize = 2048;
    const RANDOM_POOL_BLOCKS: usize = 64;
    const MAX_LIVE: usize = 24;
    const RANDOM_OPERATIONS: usize = 10_000;

    #[derive(Clone, Copy)]
    struct Live {
        address: usize,
        size: usize,
    }

    impl Live {
        const EMPTY: Self = Self {
            address: 0,
            size: 0,
        };
    }

    /// Deterministic linear congruential generator (Numerical Recipes
    /// constants) used to drive the random allocation sequence without an
    /// external dependency.
    struct Lcg(u64);

    impl Lcg {
        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next_u64() % bound
        }
    }

    fn ranges_overlap(first: usize, first_size: usize, second: usize, second_size: usize) -> bool {
        first < second.saturating_add(second_size) && second < first.saturating_add(first_size)
    }

    /// Probes the address of the pool's backing storage with the smallest
    /// possible allocation and returns the pool to a fully free state.
    fn pool_base<const SIZE: usize, const BLOCKS: usize>(
        pool: &mut PoolAllocator<SIZE, BLOCKS>,
    ) -> usize {
        let probe = pool.allocate(1, 1).unwrap();
        let base = probe.as_ptr() as usize;
        unsafe { pool.deallocate(probe, 1).unwrap() };
        assert_eq!(pool.free_bytes(), SIZE);
        base
    }

    #[test]
    fn allocations_stay_within_bounds_and_never_overlap() {
        let mut pool = PoolAllocator::<1024, 32>::new().unwrap();
        let base = pool_base(&mut pool);
        let requests = [
            (8usize, 1usize),
            (16, 8),
            (12, 16),
            (32, 4),
            (7, 1),
            (64, 32),
            (5, 8),
            (128, 16),
        ];
        let mut live = [Live::EMPTY; 8];
        let mut live_count = 0;
        for (size, align) in requests {
            let block = pool.allocate(size, align).unwrap();
            let address = block.as_ptr() as usize;
            assert_eq!(address % align, 0, "size {size} align {align}");
            assert!(address >= base, "allocation before pool start");
            assert!(address + size <= base + 1024, "allocation past pool end");
            for entry in &live[..live_count] {
                assert!(
                    !ranges_overlap(address, size, entry.address, entry.size),
                    "allocation overlaps a live allocation"
                );
            }
            live[live_count] = Live { address, size };
            live_count += 1;
        }
        assert_eq!(pool.allocation_count(), live_count);
    }

    #[test]
    fn requested_alignment_is_respected_for_all_valid_alignments() {
        for align in 1usize..=4096 {
            let mut pool = PoolAllocator::<POOL_SIZE, 8>::new().unwrap();
            let base = pool_base(&mut pool);
            if !align.is_power_of_two() {
                assert_eq!(pool.allocate(64, align), Err(PoolError::InvalidAlignment));
                continue;
            }
            let block = pool.allocate(64, align).unwrap();
            let address = block.as_ptr() as usize;
            assert_eq!(address % align, 0, "alignment {align} was not respected");
            assert!(address >= base);
            assert!(address + 64 <= base + POOL_SIZE);
            unsafe { pool.deallocate(block, 64).unwrap() };
            assert_eq!(pool.free_bytes(), POOL_SIZE);
        }
    }

    #[test]
    fn reallocation_after_free_never_returns_a_live_block() {
        let mut pool = PoolAllocator::<256, 8>::new().unwrap();
        let base = pool_base(&mut pool);
        let first = pool.allocate(16, 1).unwrap();
        let second = pool.allocate(16, 1).unwrap();
        unsafe { pool.deallocate(first, 16).unwrap() };
        let reused = pool.allocate(16, 1).unwrap();
        let reused_address = reused.as_ptr() as usize;
        let second_address = second.as_ptr() as usize;
        assert!(!ranges_overlap(reused_address, 16, second_address, 16));
        assert_eq!(pool.allocation_count(), 2);
        unsafe { pool.deallocate(reused, 16).unwrap() };
        unsafe { pool.deallocate(second, 16).unwrap() };
        assert_eq!(pool.allocation_count(), 0);
        assert_eq!(pool.free_bytes(), 256);
        let whole = pool.allocate(256, 1).unwrap();
        assert_eq!(whole.as_ptr() as usize, base);
    }

    #[test]
    fn exhausted_capacity_and_full_table_return_explicit_errors() {
        let mut pool = PoolAllocator::<64, 4>::new().unwrap();
        let whole = pool.allocate(64, 1).unwrap();
        assert_eq!(pool.allocate(1, 1), Err(PoolError::OutOfSpace));
        assert_eq!(pool.allocation_count(), 1);
        assert_eq!(pool.free_bytes(), 0);
        unsafe { pool.deallocate(whole, 64).unwrap() };

        // A one-byte block leaves the next free range unaligned, so a 16-byte
        // aligned request needs a padding block plus a trailing block: two
        // table slots that this pool no longer has.
        let mut table = PoolAllocator::<256, 4>::new().unwrap();
        let first = table.allocate(1, 1).unwrap();
        let second = table.allocate(16, 16).unwrap();
        assert_eq!(table.allocate(1, 1), Err(PoolError::TableFull));
        assert_eq!(table.allocation_count(), 2);
        assert_eq!(table.free_bytes(), 256 - 1 - 16);
        unsafe { table.deallocate(second, 16).unwrap() };
        unsafe { table.deallocate(first, 1).unwrap() };
        assert_eq!(table.free_bytes(), 256);
    }

    fn run_random_sequence(seed: u64) {
        let mut pool = PoolAllocator::<RANDOM_POOL_SIZE, RANDOM_POOL_BLOCKS>::new().unwrap();
        let base = pool_base(&mut pool);
        let mut rng = Lcg(seed);
        let mut live = [Live::EMPTY; MAX_LIVE];
        let mut live_count = 0;
        let mut allocated = 0;
        let mut freed = 0;

        for step in 0..RANDOM_OPERATIONS {
            let should_allocate = live_count == 0 || (live_count < MAX_LIVE && rng.below(100) < 60);
            if should_allocate {
                let size = 1 + rng.below(64) as usize;
                let align = 1usize << rng.below(7);
                match pool.allocate(size, align) {
                    Ok(block) => {
                        let address = block.as_ptr() as usize;
                        assert_eq!(address % align, 0, "step {step} seed {seed}");
                        assert!(address >= base, "step {step} seed {seed}");
                        assert!(
                            address + size <= base + RANDOM_POOL_SIZE,
                            "step {step} seed {seed}"
                        );
                        for entry in &live[..live_count] {
                            assert!(
                                !ranges_overlap(address, size, entry.address, entry.size),
                                "step {step} seed {seed}: overlap"
                            );
                        }
                        live[live_count] = Live { address, size };
                        live_count += 1;
                        allocated += 1;
                    }
                    Err(PoolError::OutOfSpace | PoolError::TableFull) => {}
                    Err(error) => panic!("step {step} seed {seed}: unexpected {error:?}"),
                }
            } else {
                let index = rng.below(live_count as u64) as usize;
                let entry = live[index];
                live[index] = live[live_count - 1];
                live_count -= 1;
                let pointer = NonNull::new(entry.address as *mut u8).unwrap();
                unsafe { pool.deallocate(pointer, entry.size).unwrap() };
                freed += 1;
            }

            let live_total: usize = live[..live_count].iter().map(|entry| entry.size).sum();
            assert_eq!(
                pool.allocation_count(),
                live_count,
                "step {step} seed {seed}"
            );
            assert_eq!(
                pool.free_bytes() + live_total,
                RANDOM_POOL_SIZE,
                "step {step} seed {seed}: accounting mismatch"
            );
            assert!(pool.largest_free_block() <= pool.free_bytes());
        }

        assert!(
            allocated > 1_000,
            "seed {seed} exercised too few allocations"
        );
        assert!(freed > 1_000, "seed {seed} exercised too few frees");

        for entry in &live[..live_count] {
            let pointer = NonNull::new(entry.address as *mut u8).unwrap();
            unsafe { pool.deallocate(pointer, entry.size).unwrap() };
        }
        assert_eq!(pool.allocation_count(), 0);
        assert_eq!(pool.free_bytes(), RANDOM_POOL_SIZE);
    }

    #[test]
    fn pseudo_random_allocate_free_sequence_preserves_accounting() {
        run_random_sequence(0x5eed_1234_abcd_9876);
        run_random_sequence(0xdead_beef_0bad_f00d);
    }
}
