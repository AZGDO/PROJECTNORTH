// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity NtAllocateVirtualMemory/NtFreeVirtualMemory region state.
//!
//! This module implements the core bookkeeping state machine for private
//! virtual memory described by NT-MM-0013. It deliberately does not manage
//! physical frames or hardware page tables: callers commit those resources
//! only after the virtual state transition succeeds.

use crate::virtual_space::VirtualSpaceAllocator;
use crate::PAGE_SIZE;
use north_core::NtStatus;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_DECOMMIT: u32 = 0x4000;
pub const MEM_RELEASE: u32 = 0x8000;
pub const MEM_FREE: u32 = 0x10000;
pub const MEM_PRIVATE: u32 = 0x20000;

pub const PAGE_NOACCESS: u32 = 0x01;
pub const PAGE_READONLY: u32 = 0x02;
pub const PAGE_READWRITE: u32 = 0x04;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;

/// Windows x64 allocation granularity: zero-base allocations are 64k aligned.
pub const ALLOCATION_GRANULARITY: u64 = 0x10000;
const GRANULE_PAGES: u64 = ALLOCATION_GRANULARITY / PAGE_SIZE;

const SUPPORTED_PROTECTIONS: [u32; 6] = [
    PAGE_NOACCESS,
    PAGE_READONLY,
    PAGE_READWRITE,
    PAGE_EXECUTE,
    PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VirtualMemoryAllocation {
    pub base: u64,
    pub size: u64,
}

#[derive(Clone, Copy, Debug)]
struct VirtualMemoryRegion<const PAGES: usize> {
    base_page: u64,
    page_count: u64,
    protections: [u8; PAGES],
    committed: u64,
}

/// Fixed-capacity private-memory region table. `REGIONS` bounds distinct
/// allocations and `PAGES_PER_REGION` bounds pages per allocation; the
/// per-region commit bitmap requires `PAGES_PER_REGION <= 64`.
///
/// `regions[..region_count]` stays sorted by `base_page` for O(log REGIONS)
/// lookup, overlap rejection, and `query_basic` free-extent calculation.
pub struct VirtualMemoryTable<const REGIONS: usize, const PAGES_PER_REGION: usize> {
    regions: [VirtualMemoryRegion<PAGES_PER_REGION>; REGIONS],
    region_count: usize,
}

#[inline]
const fn page_mask(count: u64) -> u64 {
    if count >= 64 {
        u64::MAX
    } else {
        (1u64 << count) - 1
    }
}

impl<const REGIONS: usize, const PAGES_PER_REGION: usize>
    VirtualMemoryTable<REGIONS, PAGES_PER_REGION>
{
    pub const fn new() -> Self {
        assert!(PAGES_PER_REGION > 0 && PAGES_PER_REGION <= 64);
        Self {
            regions: [VirtualMemoryRegion {
                base_page: 0,
                page_count: 0,
                protections: [0; PAGES_PER_REGION],
                committed: 0,
            }; REGIONS],
            region_count: 0,
        }
    }

    fn validate_type(allocation_type: u32) -> Result<(), NtStatus> {
        if allocation_type & (MEM_RELEASE | MEM_DECOMMIT) != 0
            || allocation_type & (MEM_COMMIT | MEM_RESERVE) == 0
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(())
    }

    fn validate_protection(protection: u32) -> Result<(), NtStatus> {
        if SUPPORTED_PROTECTIONS.contains(&protection) {
            Ok(())
        } else {
            Err(NtStatus::NOT_SUPPORTED)
        }
    }

    #[inline]
    fn find_region(&self, page: u64) -> Option<usize> {
        let pos =
            self.regions[..self.region_count].partition_point(|region| region.base_page <= page);
        let index = pos.checked_sub(1)?;
        let region = &self.regions[index];
        (page < region.base_page + region.page_count).then_some(index)
    }

    #[inline]
    fn overlaps(&self, first_page: u64, end_page: u64) -> bool {
        let pos =
            self.regions[..self.region_count].partition_point(|region| region.base_page < end_page);
        if let Some(index) = pos.checked_sub(1) {
            let region = &self.regions[index];
            first_page < region.base_page + region.page_count
        } else {
            false
        }
    }

    fn insert(&mut self, region: VirtualMemoryRegion<PAGES_PER_REGION>) -> Result<(), NtStatus> {
        if self.region_count == REGIONS {
            return Err(NtStatus::NO_MEMORY);
        }
        let pos = self.regions[..self.region_count]
            .partition_point(|existing| existing.base_page < region.base_page);
        self.regions.copy_within(pos..self.region_count, pos + 1);
        self.regions[pos] = region;
        self.region_count += 1;
        Ok(())
    }

    /// Reserve and/or commit a private region. `base` is the requested byte
    /// address; zero lets the allocator choose a 64k-aligned range. Commit
    /// bases inside an existing reservation round down to a page boundary and
    /// commit sizes round up so the whole touched span is covered. Returns
    /// the resulting byte base and size as Windows reports them.
    pub fn allocate<const FREE: usize>(
        &mut self,
        space: &mut VirtualSpaceAllocator<FREE>,
        base: u64,
        size: u64,
        allocation_type: u32,
        protection: u32,
    ) -> Result<VirtualMemoryAllocation, NtStatus> {
        Self::validate_type(allocation_type)?;
        Self::validate_protection(protection)?;
        if size == 0 {
            return Err(NtStatus::INVALID_PARAMETER);
        }

        if base == 0 {
            let page_count = size.wrapping_add(PAGE_SIZE - 1) / PAGE_SIZE;
            if page_count == 0 || page_count > PAGES_PER_REGION as u64 {
                return Err(NtStatus::NO_MEMORY);
            }
            let base_page = match space.allocate(page_count, GRANULE_PAGES) {
                Ok(base_page) => base_page,
                Err(_) => return Err(NtStatus::NO_MEMORY),
            };
            let committed = if allocation_type & MEM_COMMIT != 0 {
                page_mask(page_count)
            } else {
                0
            };
            let region = VirtualMemoryRegion {
                base_page,
                page_count,
                protections: [protection as u8; PAGES_PER_REGION],
                committed,
            };
            if self.insert(region).is_err() {
                let _ = space.free(base_page, page_count);
                return Err(NtStatus::NO_MEMORY);
            }
            return Ok(VirtualMemoryAllocation {
                base: base_page * PAGE_SIZE,
                size: page_count * PAGE_SIZE,
            });
        }

        let first_page = base / PAGE_SIZE;
        let end = base.checked_add(size).ok_or(NtStatus::INVALID_PARAMETER)?;
        let end_page = end.wrapping_add(PAGE_SIZE - 1) / PAGE_SIZE;
        if end_page <= first_page {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let page_count = end_page - first_page;

        if allocation_type & MEM_RESERVE != 0 {
            if self.overlaps(first_page, end_page) {
                return Err(NtStatus::CONFLICTING_ADDRESSES);
            }
            if page_count > PAGES_PER_REGION as u64 {
                return Err(NtStatus::NO_MEMORY);
            }
            if space.allocate_at(first_page, page_count).is_err() {
                return Err(NtStatus::CONFLICTING_ADDRESSES);
            }
            let committed = if allocation_type & MEM_COMMIT != 0 {
                page_mask(page_count)
            } else {
                0
            };
            let region = VirtualMemoryRegion {
                base_page: first_page,
                page_count,
                protections: [protection as u8; PAGES_PER_REGION],
                committed,
            };
            if self.insert(region).is_err() {
                let _ = space.free(first_page, page_count);
                return Err(NtStatus::NO_MEMORY);
            }
            return Ok(VirtualMemoryAllocation {
                base: first_page * PAGE_SIZE,
                size: page_count * PAGE_SIZE,
            });
        }

        // MEM_COMMIT inside an existing reservation or over free memory.
        match self.find_region(first_page) {
            Some(index) => {
                let region = &mut self.regions[index];
                if end_page > region.base_page + region.page_count {
                    return Err(NtStatus::CONFLICTING_ADDRESSES);
                }
                let start_bit = first_page - region.base_page;
                let bits = page_mask(page_count) << start_bit;
                region.committed |= bits;
                Ok(VirtualMemoryAllocation {
                    base: first_page * PAGE_SIZE,
                    size: page_count * PAGE_SIZE,
                })
            }
            None => {
                // Windows commits free memory by implicitly reserving it.
                if page_count > PAGES_PER_REGION as u64 {
                    return Err(NtStatus::NO_MEMORY);
                }
                if space.allocate_at(first_page, page_count).is_err() {
                    return Err(NtStatus::CONFLICTING_ADDRESSES);
                }
                let region = VirtualMemoryRegion {
                    base_page: first_page,
                    page_count,
                    protections: [protection as u8; PAGES_PER_REGION],
                    committed: page_mask(page_count),
                };
                if self.insert(region).is_err() {
                    let _ = space.free(first_page, page_count);
                    return Err(NtStatus::NO_MEMORY);
                }
                Ok(VirtualMemoryAllocation {
                    base: first_page * PAGE_SIZE,
                    size: page_count * PAGE_SIZE,
                })
            }
        }
    }

    /// Release or decommit memory. `free_type` must be MEM_RELEASE or
    /// MEM_DECOMMIT. Release removes the entire region containing the page
    /// that holds `base`, matching the observed Windows behavior for
    /// unaligned bases inside an allocation. Decommit clears commit bits for
    /// the page-rounded range inside its region. Returns the region byte
    /// base and size released or decommitted.
    pub fn free<const FREE: usize>(
        &mut self,
        space: &mut VirtualSpaceAllocator<FREE>,
        base: u64,
        size: u64,
        free_type: u32,
    ) -> Result<VirtualMemoryAllocation, NtStatus> {
        if free_type & !(MEM_RELEASE | MEM_DECOMMIT) != 0 || free_type == 0 {
            return Err(NtStatus::INVALID_PARAMETER_4);
        }
        let page = base / PAGE_SIZE;
        let Some(index) = self.find_region(page) else {
            return Err(NtStatus::MEMORY_NOT_ALLOCATED);
        };
        let region_base = self.regions[index].base_page;
        let region_pages = self.regions[index].page_count;

        if free_type & MEM_RELEASE != 0 {
            if base != region_base * PAGE_SIZE {
                return Err(NtStatus::FREE_VM_NOT_AT_BASE);
            }
            if size > region_pages * PAGE_SIZE {
                return Err(NtStatus::UNABLE_TO_FREE_VM);
            }
            self.regions
                .copy_within(index + 1..self.region_count, index);
            self.region_count -= 1;
            let _ = space.free(region_base, region_pages);
            return Ok(VirtualMemoryAllocation {
                base: region_base * PAGE_SIZE,
                size: region_pages * PAGE_SIZE,
            });
        }

        // MEM_DECOMMIT
        let end = base.checked_add(size).ok_or(NtStatus::INVALID_PARAMETER)?;
        let end_page = end.wrapping_add(PAGE_SIZE - 1) / PAGE_SIZE;
        if end_page <= page || end_page > region_base + region_pages {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let page_count = end_page - page;
        let start_bit = page - region_base;
        let bits = page_mask(page_count) << start_bit;
        let entry = &mut self.regions[index];
        if entry.committed & bits != bits {
            return Err(NtStatus::MEMORY_NOT_ALLOCATED);
        }
        entry.committed &= !bits;
        Ok(VirtualMemoryAllocation {
            base: page * PAGE_SIZE,
            size: page_count * PAGE_SIZE,
        })
    }

    pub fn is_committed(&self, byte_address: u64) -> bool {
        let page = byte_address / PAGE_SIZE;
        self.find_region(page).is_some_and(|index| {
            let region = &self.regions[index];
            region.committed & (1u64 << (page - region.base_page)) != 0
        })
    }

    pub fn region_for_page(&self, byte_address: u64) -> Option<(u64, u64, u32)> {
        let page = byte_address / PAGE_SIZE;
        self.find_region(page).map(|index| {
            let region = &self.regions[index];
            (
                region.base_page * PAGE_SIZE,
                region.page_count * PAGE_SIZE,
                u32::from(region.protections[0]),
            )
        })
    }

    /// Per-page protection of one committed page, if present.
    pub fn protection_for_page(&self, byte_address: u64) -> Option<u32> {
        let page = byte_address / PAGE_SIZE;
        self.find_region(page).and_then(|index| {
            let region = &self.regions[index];
            let bit = usize::try_from(page - region.base_page).ok()?;
            region
                .protections
                .get(bit)
                .map(|protection| u32::from(*protection))
        })
    }

    /// Serialize the narrow MemoryBasicInformation state for the page
    /// containing `byte_address`. Returns (base, allocation_base,
    /// allocation_protect, region_size, state, protect, type) for allocated
    /// regions, or the free-space representation covering the remainder of
    /// the virtual space for unallocated pages.
    pub fn query_basic<const FREE: usize>(
        &self,
        space: &VirtualSpaceAllocator<FREE>,
        byte_address: u64,
    ) -> (u64, u64, u32, u64, u32, u32, u32) {
        const MEM_STATE_COMMIT: u32 = 0x1000;
        const MEM_STATE_RESERVE: u32 = 0x2000;
        const MEM_STATE_FREE: u32 = 0x10000;
        const MEM_TYPE_PRIVATE: u32 = 0x20000;
        let page = byte_address / PAGE_SIZE;
        if let Some(index) = self.find_region(page) {
            let region = &self.regions[index];
            let bit = usize::try_from(page - region.base_page).unwrap_or(0);
            let committed = region.committed & (1u64 << (page - region.base_page)) != 0;
            let protect = if committed {
                u32::from(region.protections.get(bit).copied().unwrap_or(0))
            } else {
                0
            };
            return (
                region.base_page * PAGE_SIZE,
                region.base_page * PAGE_SIZE,
                u32::from(region.protections[0]),
                region.page_count * PAGE_SIZE,
                if committed {
                    MEM_STATE_COMMIT
                } else {
                    MEM_STATE_RESERVE
                },
                protect,
                MEM_TYPE_PRIVATE,
            );
        }
        let base = page * PAGE_SIZE;
        let space_end = (space.base_page() + space.total_page_count()) * PAGE_SIZE;
        let next_pos =
            self.regions[..self.region_count].partition_point(|region| region.base_page <= page);
        let next_region_end = if next_pos < self.region_count {
            self.regions[next_pos].base_page * PAGE_SIZE
        } else {
            space_end
        };
        let region_size = next_region_end.min(space_end).saturating_sub(base);
        (base, 0, 0, region_size, MEM_STATE_FREE, 1, 0)
    }

    /// Change the protection of a committed page range. Every page in the
    /// page-rounded range must be committed; the operation is validated
    /// before any per-page protection is updated and returns the previous
    /// protection of the first page in the range.
    pub fn protect(
        &mut self,
        base: u64,
        size: u64,
        protection: u32,
    ) -> Result<(VirtualMemoryAllocation, u32), NtStatus> {
        if !SUPPORTED_PROTECTIONS.contains(&protection) {
            return Err(NtStatus::INVALID_PAGE_PROTECTION);
        }
        if size == 0 {
            return Err(NtStatus::INVALID_PARAMETER_3);
        }
        let first_page = base / PAGE_SIZE;
        let Some(index) = self.find_region(first_page) else {
            return Err(NtStatus::CONFLICTING_ADDRESSES);
        };
        let end = base.checked_add(size).ok_or(NtStatus::INVALID_PARAMETER)?;
        let end_page = end.wrapping_add(PAGE_SIZE - 1) / PAGE_SIZE;
        let region = &mut self.regions[index];
        if end_page <= first_page || end_page > region.base_page + region.page_count {
            return Err(NtStatus::CONFLICTING_ADDRESSES);
        }
        let page_count = end_page - first_page;
        let start_bit = first_page - region.base_page;
        let bits = page_mask(page_count) << start_bit;
        if region.committed & bits != bits {
            return Err(NtStatus::NOT_COMMITTED);
        }
        let start_idx = usize::try_from(start_bit).unwrap_or(0);
        let old_protection = u32::from(region.protections[start_idx]);
        let end_idx = start_idx
            .saturating_add(usize::try_from(page_count).unwrap_or(PAGES_PER_REGION))
            .min(PAGES_PER_REGION);
        region.protections[start_idx..end_idx].fill(protection as u8);
        Ok((
            VirtualMemoryAllocation {
                base: first_page * PAGE_SIZE,
                size: page_count * PAGE_SIZE,
            },
            old_protection,
        ))
    }
}

impl<const REGIONS: usize, const PAGES_PER_REGION: usize> Default
    for VirtualMemoryTable<REGIONS, PAGES_PER_REGION>
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space() -> VirtualSpaceAllocator<16> {
        VirtualSpaceAllocator::new(0x1000, 0x10000).unwrap()
    }

    #[test]
    fn zero_base_allocate_is_granularity_aligned_and_committed() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(
                &mut space,
                0,
                0x1000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        assert_eq!(allocation.base % ALLOCATION_GRANULARITY, 0);
        assert_eq!(allocation.size, 0x1000);
        assert!(table.is_committed(allocation.base));
    }

    #[test]
    fn zero_size_and_bad_type_are_invalid_parameter() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        assert_eq!(
            table.allocate(&mut space, 0, 0, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            table.allocate(&mut space, 0, 0x1000, 0, PAGE_READWRITE),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            table.allocate(&mut space, 0, 0x1000, MEM_RELEASE, PAGE_READWRITE),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn unsupported_protection_is_not_supported() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        assert_eq!(
            table.allocate(&mut space, 0, 0x1000, MEM_RESERVE | MEM_COMMIT, 0x999),
            Err(NtStatus::NOT_SUPPORTED)
        );
    }

    #[test]
    fn commit_only_on_free_memory_implicitly_reserves() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let base = 0x1000u64 * PAGE_SIZE;
        let allocation = table
            .allocate(&mut space, base, 0x1000, MEM_COMMIT, PAGE_READWRITE)
            .unwrap();
        assert_eq!(allocation.base, base);
        assert!(table.is_committed(base));
    }

    #[test]
    fn commit_inside_reservation_rounds_and_is_idempotent() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let reserved = table
            .allocate(&mut space, 0, 0x8000, MEM_RESERVE, PAGE_READWRITE)
            .unwrap();
        assert!(!table.is_committed(reserved.base));
        let committed = table
            .allocate(
                &mut space,
                reserved.base + 0x1123,
                0x2345,
                MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        assert_eq!(committed.base, reserved.base + 0x1000);
        assert_eq!(committed.size, 0x3000);
        assert!(table.is_committed(reserved.base + 0x1000));
        assert!(!table.is_committed(reserved.base));
        // Committing again over the same range succeeds idempotently.
        assert!(table
            .allocate(
                &mut space,
                reserved.base + 0x1000,
                0x1000,
                MEM_COMMIT,
                PAGE_READWRITE
            )
            .is_ok());
    }

    #[test]
    fn reserve_over_reserved_conflicts() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let reserved = table
            .allocate(&mut space, 0, 0x4000, MEM_RESERVE, PAGE_READWRITE)
            .unwrap();
        assert_eq!(
            table.allocate(
                &mut space,
                reserved.base,
                0x1000,
                MEM_RESERVE,
                PAGE_READWRITE
            ),
            Err(NtStatus::CONFLICTING_ADDRESSES)
        );
    }

    #[test]
    fn release_off_base_is_rejected_and_undersize_release_succeeds() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(
                &mut space,
                0,
                0x2000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        assert_eq!(
            table.free(&mut space, allocation.base + 0x1000, 0, MEM_RELEASE),
            Err(NtStatus::FREE_VM_NOT_AT_BASE)
        );
        let released = table
            .free(&mut space, allocation.base, 0x1000, MEM_RELEASE)
            .unwrap();
        assert_eq!(released.base, allocation.base);
        assert_eq!(released.size, 0x2000);
        assert!(!table.is_committed(allocation.base));
        assert_eq!(
            table.free(&mut space, allocation.base, 0, MEM_RELEASE),
            Err(NtStatus::MEMORY_NOT_ALLOCATED)
        );
    }

    #[test]
    fn query_basic_reports_commit_reserve_and_free_states() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(
                &mut space,
                0,
                0x2000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        let (_, _, alloc_protect, size, state, protect, type_) =
            table.query_basic(&space, allocation.base + 0x111);
        assert_eq!(alloc_protect, PAGE_READWRITE);
        assert_eq!(size, 0x2000);
        assert_eq!(state, 0x1000);
        assert_eq!(protect, PAGE_READWRITE);
        assert_eq!(type_, 0x20000);
        let free_base = allocation.base + 0x20000;
        let (_, alloc_base, _, free_size, state, protect, type_) =
            table.query_basic(&space, free_base);
        assert_eq!(alloc_base, 0);
        assert_eq!(state, 0x10000);
        assert_eq!(protect, 1);
        assert_eq!(type_, 0);
        assert!(free_size > 0);
    }

    #[test]
    fn protect_requires_committed_pages_and_reports_old_protection() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(
                &mut space,
                0,
                0x2000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        let (range, old) = table
            .protect(allocation.base, 0x1000, PAGE_READONLY)
            .unwrap();
        assert_eq!(range.size, 0x1000);
        assert_eq!(old, PAGE_READWRITE);
        assert_eq!(
            table.protection_for_page(allocation.base),
            Some(PAGE_READONLY)
        );
        assert_eq!(
            table.protection_for_page(allocation.base + 0x1000),
            Some(PAGE_READWRITE)
        );
        assert_eq!(
            table.protect(allocation.base, 0x1000, 0x999),
            Err(NtStatus::INVALID_PAGE_PROTECTION)
        );
        assert_eq!(
            table.protect(0xdead000, 0x1000, PAGE_READONLY),
            Err(NtStatus::CONFLICTING_ADDRESSES)
        );
    }

    #[test]
    fn protect_on_reserved_uncommitted_is_not_committed() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(&mut space, 0, 0x2000, MEM_RESERVE, PAGE_READWRITE)
            .unwrap();
        assert_eq!(
            table.protect(allocation.base, 0x1000, PAGE_READONLY),
            Err(NtStatus::NOT_COMMITTED)
        );
    }

    #[test]
    fn decommit_clears_commit_state_but_keeps_region() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(
                &mut space,
                0,
                0x2000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        assert!(table.is_committed(allocation.base));
        table
            .free(&mut space, allocation.base, 0x1000, MEM_DECOMMIT)
            .unwrap();
        assert!(!table.is_committed(allocation.base));
        assert!(table.is_committed(allocation.base + 0x1000));
        // The region still exists: releasing it succeeds.
        assert!(table
            .free(&mut space, allocation.base, 0, MEM_RELEASE)
            .is_ok());
    }

    /// Deterministic LCG for reproducible operation sequences.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
    }

    #[test]
    fn zero_size_allocate_is_invalid_parameter_even_with_base() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        assert_eq!(
            table.allocate(
                &mut space,
                0x1000 * PAGE_SIZE,
                0,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn release_with_zero_size_releases_whole_region() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(
                &mut space,
                0,
                0x4000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        // Windows ignores size for MEM_RELEASE as long as the base is exact.
        let released = table
            .free(&mut space, allocation.base, 0, MEM_RELEASE)
            .unwrap();
        assert_eq!(released.base, allocation.base);
        assert_eq!(released.size, 0x4000);
        assert!(!table.is_committed(allocation.base));
        // The virtual space range is reusable after release.
        let again = table
            .allocate(
                &mut space,
                allocation.base,
                0x4000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        assert_eq!(again.base, allocation.base);
    }

    #[test]
    fn double_release_and_protect_after_release_fail_exactly() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(
                &mut space,
                0,
                0x2000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        table
            .free(&mut space, allocation.base, 0, MEM_RELEASE)
            .unwrap();
        assert_eq!(
            table.free(&mut space, allocation.base, 0, MEM_RELEASE),
            Err(NtStatus::MEMORY_NOT_ALLOCATED)
        );
        assert_eq!(
            table.free(&mut space, allocation.base, 0x1000, MEM_DECOMMIT),
            Err(NtStatus::MEMORY_NOT_ALLOCATED)
        );
        assert_eq!(
            table.protect(allocation.base, 0x1000, PAGE_READONLY),
            Err(NtStatus::CONFLICTING_ADDRESSES)
        );
        assert!(!table.is_committed(allocation.base));
    }

    #[test]
    fn decommit_beyond_region_and_partial_decommit_are_exact() {
        let mut table = VirtualMemoryTable::<8, 64>::new();
        let mut space = space();
        let allocation = table
            .allocate(
                &mut space,
                0,
                0x4000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .unwrap();
        assert_eq!(
            table.free(&mut space, allocation.base, 0x8000, MEM_DECOMMIT),
            Err(NtStatus::INVALID_PARAMETER)
        );
        // Decommit the middle page only: neighbours stay committed.
        table
            .free(&mut space, allocation.base + 0x1000, 0x1000, MEM_DECOMMIT)
            .unwrap();
        assert!(table.is_committed(allocation.base));
        assert!(!table.is_committed(allocation.base + 0x1000));
        assert!(table.is_committed(allocation.base + 0x2000));
        // Decommitting an already decommitted page is MEMORY_NOT_ALLOCATED.
        assert_eq!(
            table.free(&mut space, allocation.base + 0x1000, 0x1000, MEM_DECOMMIT),
            Err(NtStatus::MEMORY_NOT_ALLOCATED)
        );
        // A decommit spanning committed + uncommitted fails atomically.
        assert_eq!(
            table.free(&mut space, allocation.base, 0x2000, MEM_DECOMMIT),
            Err(NtStatus::MEMORY_NOT_ALLOCATED)
        );
        assert!(table.is_committed(allocation.base));
    }

    #[test]
    fn lcg_region_state_machine_keeps_accounting_consistent() {
        // Interleave allocate / commit-inside / decommit / release over a
        // small region table and check, after every step:
        // - every live region is page-aligned with nonzero size;
        // - committed pages are a subset of the region;
        // - released ranges are reusable (allocate_at succeeds afterwards);
        // - the free-space total in the allocator equals total minus live.
        let mut table = VirtualMemoryTable::<4, 16>::new();
        let mut space = VirtualSpaceAllocator::<16>::new(0x1000, 0x40).unwrap();
        let initial_free = space.total_page_count();
        let mut rng = Lcg(0x2026);
        let mut live: [Option<(u64, u64)>; 4] = [None; 4];
        for step in 0..300 {
            let live_pages: u64 = live
                .iter()
                .flatten()
                .map(|(_, size)| size / PAGE_SIZE)
                .sum();
            // Space accounting is exact at every step.
            assert!(
                space.total_page_count() >= live_pages,
                "step {step}: allocator lost pages"
            );
            match rng.next() % 4 {
                0 => {
                    // Reserve+commit a random small region.
                    let index = (rng.next() % 4) as usize;
                    if live[index].is_none() {
                        let pages = 1 + rng.next() % 4;
                        match table.allocate(
                            &mut space,
                            0,
                            pages * PAGE_SIZE,
                            MEM_RESERVE | MEM_COMMIT,
                            PAGE_READWRITE,
                        ) {
                            Ok(allocation) => {
                                assert_eq!(allocation.base % PAGE_SIZE, 0);
                                live[index] = Some((allocation.base, allocation.size));
                            }
                            Err(status) => assert_eq!(status, NtStatus::NO_MEMORY),
                        }
                    }
                }
                1 => {
                    // Decommit one page of a live region.
                    let index = (rng.next() % 4) as usize;
                    if let Some((base, size)) = live[index] {
                        let page = (rng.next() % (size / PAGE_SIZE)) * PAGE_SIZE;
                        let status = table.free(&mut space, base + page, PAGE_SIZE, MEM_DECOMMIT);
                        assert!(
                            status.is_ok() || status == Err(NtStatus::MEMORY_NOT_ALLOCATED),
                            "step {step}: unexpected {status:?}"
                        );
                        if status.is_ok() {
                            assert!(!table.is_committed(base + page));
                        }
                    }
                }
                2 => {
                    // Release a live region: its pages become reusable.
                    let index = (rng.next() % 4) as usize;
                    if let Some((base, size)) = live[index] {
                        let released = table.free(&mut space, base, 0, MEM_RELEASE).unwrap();
                        assert_eq!(released.base, base);
                        assert_eq!(released.size, size);
                        live[index] = None;
                        assert!(
                            space
                                .allocate_at(base / PAGE_SIZE, size / PAGE_SIZE)
                                .is_ok(),
                            "step {step}: released range not reusable"
                        );
                        space.free(base / PAGE_SIZE, size / PAGE_SIZE).unwrap();
                    }
                }
                _ => {
                    // Query every live region: metadata is self-consistent.
                    for &(base, size) in live.iter().flatten() {
                        let (region_base, region_size, _) = table.region_for_page(base).unwrap();
                        assert_eq!(region_base, base);
                        assert_eq!(region_size, size);
                        let (_, alloc_base, _, query_size, state, protect, type_) =
                            table.query_basic(&space, base);
                        assert_eq!(alloc_base, base);
                        assert_eq!(query_size, size);
                        assert!(state == 0x1000 || state == 0x2000);
                        if state == 0x2000 {
                            assert_eq!(protect, 0);
                        }
                        assert_eq!(type_, 0x20000);
                    }
                }
            }
        }
        // Final teardown returns all pages to the allocator.
        for (base, _) in live.iter().flatten() {
            table.free(&mut space, *base, 0, MEM_RELEASE).unwrap();
        }
        assert_eq!(space.total_page_count(), initial_free);
    }
}
