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
    const EMPTY: Self = Self {
        offset: 0,
        size: 0,
        allocated: false,
    };

    #[inline]
    fn end(self) -> Option<usize> {
        self.offset.checked_add(self.size)
    }
}

/// Offset-sorted fixed-capacity pool allocator.
///
/// Keeping `blocks[..block_count]` sorted by `offset` gives O(log B)
/// deallocation lookup, O(1) neighbor coalescing (at most left and right),
/// and O(1) accounting queries (`free_bytes`, `allocation_count`, and
/// `largest_free_block`).
#[repr(align(16))]
pub struct PoolAllocator<const SIZE: usize, const BLOCKS: usize> {
    storage: [u8; SIZE],
    blocks: [PoolBlock; BLOCKS],
    block_count: usize,
    allocated_count: usize,
    free_bytes: usize,
    largest_free: usize,
}

impl<const SIZE: usize, const BLOCKS: usize> PoolAllocator<SIZE, BLOCKS> {
    pub fn new() -> Result<Self, PoolError> {
        if SIZE == 0 || BLOCKS == 0 {
            return Err(PoolError::InvalidSize);
        }
        let mut blocks = [PoolBlock::EMPTY; BLOCKS];
        blocks[0] = PoolBlock {
            offset: 0,
            size: SIZE,
            allocated: false,
        };
        Ok(Self {
            storage: [0; SIZE],
            blocks,
            block_count: 1,
            allocated_count: 0,
            free_bytes: SIZE,
            largest_free: SIZE,
        })
    }

    pub fn allocate(&mut self, size: usize, align: usize) -> Result<NonNull<u8>, PoolError> {
        if size == 0 || size > SIZE {
            return Err(PoolError::InvalidSize);
        }
        if align == 0 || !align.is_power_of_two() {
            return Err(PoolError::InvalidAlignment);
        }
        if size > self.free_bytes {
            return Err(PoolError::OutOfSpace);
        }
        let base = self.storage.as_ptr() as usize;
        let align_mask = align - 1;
        let mut selected = None;
        for (index, &block) in self.blocks[..self.block_count].iter().enumerate() {
            if block.allocated || block.size < size {
                continue;
            }
            let start_address = base.saturating_add(block.offset);
            let aligned_address = start_address.wrapping_add(align_mask) & !align_mask;
            if aligned_address < start_address {
                continue;
            }
            let padding = aligned_address - start_address;
            if padding <= block.size && size <= block.size - padding {
                selected = Some((index, block, aligned_address - base, padding));
                break;
            }
        }
        let Some((index, block, aligned_offset, padding)) = selected else {
            return Err(PoolError::OutOfSpace);
        };
        let after_offset = aligned_offset + size;
        let block_end = block.end().ok_or(PoolError::OutOfSpace)?;
        let has_before = padding != 0;
        let has_after = block_end != after_offset;
        let extra_slots = usize::from(has_before) + usize::from(has_after);
        if BLOCKS - self.block_count < extra_slots {
            return Err(PoolError::TableFull);
        }

        if extra_slots != 0 {
            self.blocks
                .copy_within(index + 1..self.block_count, index + 1 + extra_slots);
            self.block_count += extra_slots;
        }
        let mut write = index;
        if has_before {
            self.blocks[write] = PoolBlock {
                offset: block.offset,
                size: padding,
                allocated: false,
            };
            write += 1;
        }
        self.blocks[write] = PoolBlock {
            offset: aligned_offset,
            size,
            allocated: true,
        };
        write += 1;
        if has_after {
            self.blocks[write] = PoolBlock {
                offset: after_offset,
                size: block_end - after_offset,
                allocated: false,
            };
        }
        self.allocated_count += 1;
        self.free_bytes -= size;
        if block.size == self.largest_free {
            self.recompute_largest_free();
        }
        NonNull::new((base + aligned_offset) as *mut u8).ok_or(PoolError::OutOfSpace)
    }

    #[inline]
    fn recompute_largest_free(&mut self) {
        self.largest_free = self.blocks[..self.block_count]
            .iter()
            .filter(|block| !block.allocated)
            .map(|block| block.size)
            .max()
            .unwrap_or(0);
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
        let Ok(index) =
            self.blocks[..self.block_count].binary_search_by_key(&offset, |block| block.offset)
        else {
            return Err(PoolError::AllocationNotFound);
        };
        let block = self.blocks[index];
        if !block.allocated || block.size != size {
            return Err(PoolError::AllocationNotFound);
        }

        self.blocks[index].allocated = false;
        self.allocated_count -= 1;
        self.free_bytes += size;

        // Coalesce with immediate right and left neighbors in O(1) checks.
        let mut merged_size = size;
        let mut remove_start = index + 1;
        let mut remove_end = index + 1;

        if index + 1 < self.block_count {
            let right = self.blocks[index + 1];
            if !right.allocated && self.blocks[index].end() == Some(right.offset) {
                merged_size += right.size;
                self.blocks[index].size = merged_size;
                remove_end = index + 2;
            }
        }
        if index > 0 {
            let left = self.blocks[index - 1];
            if !left.allocated && left.end() == Some(self.blocks[index].offset) {
                merged_size += left.size;
                self.blocks[index - 1].size = merged_size;
                remove_start = index;
            }
        }
        let removed = remove_end - remove_start;
        if removed != 0 {
            self.blocks
                .copy_within(remove_end..self.block_count, remove_start);
            self.block_count -= removed;
        }
        if merged_size > self.largest_free {
            self.largest_free = merged_size;
        }
        Ok(())
    }

    #[must_use]
    #[inline]
    pub const fn free_bytes(&self) -> usize {
        self.free_bytes
    }

    #[must_use]
    #[inline]
    pub const fn largest_free_block(&self) -> usize {
        self.largest_free
    }

    #[must_use]
    #[inline]
    pub const fn allocation_count(&self) -> usize {
        self.allocated_count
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

    #[test]
    fn largest_free_block_stays_exact_across_splits_and_coalesces() {
        let mut pool = PoolAllocator::<256, 16>::new().unwrap();
        assert_eq!(pool.largest_free_block(), 256);
        let a = pool.allocate(32, 16).unwrap();
        assert_eq!(pool.largest_free_block(), 224);
        let b = pool.allocate(64, 16).unwrap();
        assert_eq!(pool.largest_free_block(), 160);
        let c = pool.allocate(32, 16).unwrap();
        assert_eq!(pool.largest_free_block(), 128);
        // Free non-largest blocks and verify max tracks accurately.
        unsafe { pool.deallocate(a, 32).unwrap() };
        assert_eq!(pool.largest_free_block(), 128);
        unsafe { pool.deallocate(b, 64).unwrap() };
        assert_eq!(pool.largest_free_block(), 128);
        // Allocating from a smaller hole must not disturb the 128-byte max.
        let d = pool.allocate(16, 16).unwrap();
        assert_eq!(pool.largest_free_block(), 128);
        // Freeing the remaining bridge coalesces back to 240 bytes.
        unsafe { pool.deallocate(c, 32).unwrap() };
        assert_eq!(pool.largest_free_block(), 240);
        unsafe { pool.deallocate(d, 16).unwrap() };
        assert_eq!(pool.largest_free_block(), 256);
        assert_eq!(pool.free_bytes(), 256);
        assert_eq!(pool.allocation_count(), 0);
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
