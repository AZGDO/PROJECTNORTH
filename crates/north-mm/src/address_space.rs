// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity virtual address-space mapping foundation.
//!
//! This integrates virtual range ownership with sparse page backing metadata.
//! It is still internal infrastructure: production page-table mutation,
//! working sets, VADs, copy-on-write, faulting, protection transitions, and
//! cross-process behavior remain outside this layer.

use crate::virtual_space::{VirtualSpaceAllocator, VirtualSpaceError};
use crate::PAGE_SIZE;
use north_hal_x64::paging::{
    map_small_page_identity_with_permissions, unmap_small_page_identity, PagingError,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressSpaceError {
    Virtual(VirtualSpaceError),
    Misaligned,
    RangeOverflow,
    NotAllocated,
    MappingTableFull,
    FrameCountMismatch,
    AlreadyMapped,
    Unmapped,
    AccessDenied,
    Paging(PagingError),
}

impl From<VirtualSpaceError> for AddressSpaceError {
    fn from(error: VirtualSpaceError) -> Self {
        Self::Virtual(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagePermissions {
    pub user_accessible: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageMapping {
    pub virtual_page: u64,
    pub physical_frame: u64,
    pub permissions: PagePermissions,
}

/// Fixed-capacity sparse page-backed address-space model.
#[derive(Clone, Copy, Debug)]
pub struct AddressSpace<const RANGES: usize, const PAGES: usize> {
    virtual_space: VirtualSpaceAllocator<RANGES>,
    mappings: [Option<PageMapping>; PAGES],
}

impl<const RANGES: usize, const PAGES: usize> AddressSpace<RANGES, PAGES> {
    pub fn new(base_page: u64, page_count: u64) -> Result<Self, AddressSpaceError> {
        Ok(Self {
            virtual_space: VirtualSpaceAllocator::new(base_page, page_count)?,
            mappings: [None; PAGES],
        })
    }

    /// Reserve aligned virtual pages and return their byte address.
    pub fn reserve_pages(
        &mut self,
        page_count: u64,
        align_pages: u64,
    ) -> Result<u64, AddressSpaceError> {
        let base_page = self.virtual_space.allocate(page_count, align_pages)?;
        base_page
            .checked_mul(PAGE_SIZE)
            .ok_or(AddressSpaceError::RangeOverflow)
    }

    /// Reserve an exact aligned virtual base and return its byte address.
    pub fn reserve_at_pages(
        &mut self,
        virtual_address: u64,
        page_count: u64,
    ) -> Result<u64, AddressSpaceError> {
        if virtual_address % PAGE_SIZE != 0 {
            return Err(AddressSpaceError::Misaligned);
        }
        self.virtual_space
            .allocate_at(virtual_address / PAGE_SIZE, page_count)?;
        Ok(virtual_address)
    }

    /// Record backing frames for an exactly reserved page range.
    ///
    /// This method validates virtual ownership and uniqueness but deliberately
    /// does not mutate hardware page tables; that effect belongs to the HAL
    /// integration layer that will wire these records into paging code.
    pub fn map_reserved_pages(
        &mut self,
        virtual_address: u64,
        frames: &[u64],
        permissions: PagePermissions,
    ) -> Result<(), AddressSpaceError> {
        self.map_reserved_pages_with(virtual_address, frames, |_| permissions)
    }

    /// Record backing frames with a per-page permission policy selected by
    /// page index. The callback is evaluated before mutation begins.
    pub fn map_reserved_pages_with<F>(
        &mut self,
        virtual_address: u64,
        frames: &[u64],
        mut permissions_for: F,
    ) -> Result<(), AddressSpaceError>
    where
        F: FnMut(usize) -> PagePermissions,
    {
        if virtual_address % PAGE_SIZE != 0 {
            return Err(AddressSpaceError::Misaligned);
        }
        let base_page = virtual_address / PAGE_SIZE;
        let page_count = frames.len() as u64;
        if page_count == 0 || !self.virtual_space.is_allocated(base_page, page_count) {
            return Err(AddressSpaceError::NotAllocated);
        }
        if frames.iter().enumerate().any(|(offset, frame)| {
            self.mapping_for_page(base_page + offset as u64).is_some() || *frame == 0
        }) {
            return Err(AddressSpaceError::AlreadyMapped);
        }
        if frames.len() > self.mappings.iter().filter(|slot| slot.is_none()).count() {
            return Err(AddressSpaceError::MappingTableFull);
        }
        for (offset, frame) in frames.iter().copied().enumerate() {
            let Some(slot) = self.mappings.iter_mut().find(|slot| slot.is_none()) else {
                return Err(AddressSpaceError::MappingTableFull);
            };
            *slot = Some(PageMapping {
                virtual_page: base_page + offset as u64,
                physical_frame: frame,
                permissions: permissions_for(offset),
            });
        }
        Ok(())
    }

    /// Map exactly reserved pages into both this sparse metadata model and a
    /// four-level x64 hardware hierarchy whose tables are directly accessible
    /// at physical addresses. Metadata validation is transactional: it is
    /// committed only after every hardware leaf is installed. If hardware
    /// mapping fails partway, already installed leaves are unmapped before the
    /// error is returned; empty intermediate table frames may remain allocated
    /// because their ownership belongs to the caller's table-frame allocator.
    ///
    /// `frames` are page-frame numbers, while the HAL receives physical byte
    /// addresses. TLB invalidation is unnecessary for newly absent mappings;
    /// rollback invalidation/shootdowns remain the caller's responsibility.
    ///
    /// # Safety
    /// The hardware hierarchy requirements of
    /// `map_small_page_identity_with_permissions` apply to every page. Frames
    /// must be exclusively owned backing pages and table frames returned by
    /// `allocate_table` must be valid directly accessible aligned frames.
    pub unsafe fn map_reserved_pages_hardware_identity<F>(
        &mut self,
        root_physical: u64,
        virtual_address: u64,
        frames: &[u64],
        permissions: PagePermissions,
        allocate_table: &mut F,
    ) -> Result<(), AddressSpaceError>
    where
        F: FnMut() -> Option<u64>,
    {
        let mut transaction = *self;
        transaction.map_reserved_pages(virtual_address, frames, permissions)?;
        for (mapped_pages, (offset, frame)) in frames.iter().copied().enumerate().enumerate() {
            let page_virtual = virtual_address
                .checked_add(offset as u64 * PAGE_SIZE)
                .ok_or(AddressSpaceError::RangeOverflow)?;
            let physical = frame
                .checked_mul(PAGE_SIZE)
                .ok_or(AddressSpaceError::RangeOverflow)?;
            let result = unsafe {
                map_small_page_identity_with_permissions(
                    root_physical,
                    page_virtual,
                    physical,
                    permissions.user_accessible,
                    permissions.writable,
                    permissions.executable,
                    allocate_table,
                )
            };
            if let Err(error) = result {
                for rollback_offset in 0..mapped_pages {
                    let rollback_virtual = virtual_address
                        .checked_add(rollback_offset as u64 * PAGE_SIZE)
                        .ok_or(AddressSpaceError::RangeOverflow)?;
                    let _ = unsafe { unmap_small_page_identity(root_physical, rollback_virtual) };
                }
                return Err(AddressSpaceError::Paging(error));
            }
        }
        *self = transaction;
        Ok(())
    }

    /// Install hardware leaves for an already metadata-mapped contiguous page
    /// range, preserving each page's sparse permissions. This is used when
    /// backing metadata and physical initialization were completed before the
    /// hardware hierarchy was committed. On failure every leaf installed by
    /// this call is unmapped; sparse metadata remains unchanged so the caller
    /// can retry or explicitly tear down the reservation.
    ///
    /// Frames are stored as page-frame numbers in metadata, while the HAL
    /// receives physical byte addresses. Empty intermediate table frames
    /// allocated before a failure may remain allocated because their ownership
    /// belongs to the caller's table-frame allocator.
    ///
    /// # Safety
    /// The hardware hierarchy requirements of
    /// `map_small_page_identity_with_permissions` apply to every page. Every
    /// metadata backing frame must be exclusively owned, directly accessible
    /// memory and the target hardware leaves must already be absent.
    pub unsafe fn map_existing_pages_hardware_identity<F>(
        &self,
        root_physical: u64,
        virtual_address: u64,
        page_count: u64,
        allocate_table: &mut F,
    ) -> Result<usize, AddressSpaceError>
    where
        F: FnMut() -> Option<u64>,
    {
        if virtual_address % PAGE_SIZE != 0 || page_count == 0 {
            return Err(AddressSpaceError::Misaligned);
        }
        let base_page = virtual_address / PAGE_SIZE;
        for offset in 0..page_count {
            let virtual_page = base_page
                .checked_add(offset)
                .ok_or(AddressSpaceError::RangeOverflow)?;
            let mapping = self
                .mapping_for_page(virtual_page)
                .ok_or(AddressSpaceError::Unmapped)?;
            let page_virtual = virtual_page
                .checked_mul(PAGE_SIZE)
                .ok_or(AddressSpaceError::RangeOverflow)?;
            let physical = mapping
                .physical_frame
                .checked_mul(PAGE_SIZE)
                .ok_or(AddressSpaceError::RangeOverflow)?;
            let result = unsafe {
                map_small_page_identity_with_permissions(
                    root_physical,
                    page_virtual,
                    physical,
                    mapping.permissions.user_accessible,
                    mapping.permissions.writable,
                    mapping.permissions.executable,
                    allocate_table,
                )
            };
            if let Err(error) = result {
                for rollback_offset in 0..offset {
                    let rollback_page = base_page
                        .checked_add(rollback_offset)
                        .ok_or(AddressSpaceError::RangeOverflow)?;
                    let rollback_virtual = rollback_page
                        .checked_mul(PAGE_SIZE)
                        .ok_or(AddressSpaceError::RangeOverflow)?;
                    let _ = unsafe { unmap_small_page_identity(root_physical, rollback_virtual) };
                }
                return Err(AddressSpaceError::Paging(error));
            }
        }
        usize::try_from(page_count).map_err(|_| AddressSpaceError::RangeOverflow)
    }

    #[must_use]
    pub fn mapping_for_page(&self, virtual_page: u64) -> Option<PageMapping> {
        self.mappings
            .iter()
            .flatten()
            .copied()
            .find(|mapping| mapping.virtual_page == virtual_page)
    }

    /// Write bytes through sparse page mappings using a caller-supplied
    /// physical-memory writer. The writer receives physical byte addresses.
    pub fn write_virtual<F>(
        &self,
        virtual_address: u64,
        bytes: &[u8],
        write_physical: &mut F,
    ) -> Result<(), AddressSpaceError>
    where
        F: FnMut(u64, &[u8]),
    {
        self.write_virtual_impl(virtual_address, bytes, write_physical, true)
    }

    /// Write through sparse mappings while ignoring writable permissions. This
    /// models the loader/initialization window before backing pages are exposed
    /// for execution; callers performing runtime copies must use
    /// `write_virtual` instead.
    pub fn write_virtual_initialization<F>(
        &self,
        virtual_address: u64,
        bytes: &[u8],
        write_physical: &mut F,
    ) -> Result<(), AddressSpaceError>
    where
        F: FnMut(u64, &[u8]),
    {
        self.write_virtual_impl(virtual_address, bytes, write_physical, false)
    }

    fn write_virtual_impl<F>(
        &self,
        virtual_address: u64,
        mut bytes: &[u8],
        write_physical: &mut F,
        enforce_writable: bool,
    ) -> Result<(), AddressSpaceError>
    where
        F: FnMut(u64, &[u8]),
    {
        let mut cursor = virtual_address;
        while !bytes.is_empty() {
            let virtual_page = cursor / PAGE_SIZE;
            let page_offset = usize::try_from(cursor % PAGE_SIZE)
                .map_err(|_| AddressSpaceError::RangeOverflow)?;
            let mapping = self
                .mapping_for_page(virtual_page)
                .ok_or(AddressSpaceError::Unmapped)?;
            if enforce_writable && !mapping.permissions.writable {
                return Err(AddressSpaceError::AccessDenied);
            }
            let chunk_len = bytes.len().min(PAGE_SIZE as usize - page_offset);
            let physical = mapping
                .physical_frame
                .checked_mul(PAGE_SIZE)
                .and_then(|base| base.checked_add(page_offset as u64))
                .ok_or(AddressSpaceError::RangeOverflow)?;
            write_physical(physical, &bytes[..chunk_len]);
            bytes = &bytes[chunk_len..];
            cursor = cursor
                .checked_add(chunk_len as u64)
                .ok_or(AddressSpaceError::RangeOverflow)?;
        }
        Ok(())
    }

    /// Read bytes through sparse page mappings using a caller-supplied
    /// physical-memory reader. The reader receives physical byte addresses.
    pub fn read_virtual<F>(
        &self,
        virtual_address: u64,
        output: &mut [u8],
        read_physical: &mut F,
    ) -> Result<(), AddressSpaceError>
    where
        F: FnMut(u64, &mut [u8]),
    {
        let mut cursor = virtual_address;
        let mut remaining = output;
        while !remaining.is_empty() {
            let virtual_page = cursor / PAGE_SIZE;
            let page_offset = usize::try_from(cursor % PAGE_SIZE)
                .map_err(|_| AddressSpaceError::RangeOverflow)?;
            let mapping = self
                .mapping_for_page(virtual_page)
                .ok_or(AddressSpaceError::Unmapped)?;
            let chunk_len = remaining.len().min(PAGE_SIZE as usize - page_offset);
            let physical = mapping
                .physical_frame
                .checked_mul(PAGE_SIZE)
                .and_then(|base| base.checked_add(page_offset as u64))
                .ok_or(AddressSpaceError::RangeOverflow)?;
            read_physical(physical, &mut remaining[..chunk_len]);
            cursor = cursor
                .checked_add(chunk_len as u64)
                .ok_or(AddressSpaceError::RangeOverflow)?;
            let (_, rest) = remaining.split_at_mut(chunk_len);
            remaining = rest;
        }
        Ok(())
    }

    /// Remove all mappings in an exactly reserved range, then release the
    /// virtual range. Returns the number of sparse page records removed.
    pub fn unmap_and_free(
        &mut self,
        virtual_address: u64,
        page_count: u64,
    ) -> Result<usize, AddressSpaceError> {
        if virtual_address % PAGE_SIZE != 0 || page_count == 0 {
            return Err(AddressSpaceError::Misaligned);
        }
        let base_page = virtual_address / PAGE_SIZE;
        let end_page = base_page
            .checked_add(page_count)
            .ok_or(AddressSpaceError::RangeOverflow)?;
        let mut removed = 0usize;
        for slot in &mut self.mappings {
            if slot.is_some_and(|mapping| {
                mapping.virtual_page >= base_page && mapping.virtual_page < end_page
            }) {
                *slot = None;
                removed += 1;
            }
        }
        self.virtual_space.free(base_page, page_count)?;
        Ok(removed)
    }

    #[must_use]
    pub fn mapped_page_count(&self) -> usize {
        self.mappings.iter().flatten().count()
    }

    #[must_use]
    pub fn is_allocated(&self, base_page: u64, page_count: u64) -> bool {
        self.virtual_space.is_allocated(base_page, page_count)
    }

    #[must_use]
    pub fn free_pages(&self) -> u64 {
        self.virtual_space.free_pages()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use north_hal_x64::paging::translate_identity;
    use std::vec;

    #[test]
    fn reserve_map_write_and_free_sparse_pages() {
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let base = space.reserve_pages(2, 1).unwrap();
        space
            .map_reserved_pages(
                base,
                &[7, 9],
                PagePermissions {
                    user_accessible: true,
                    writable: true,
                    executable: false,
                },
            )
            .unwrap();
        assert_eq!(space.mapped_page_count(), 2);
        let mut physical = vec![0u8; 0x30 * PAGE_SIZE as usize];
        let data = [1, 2, 3, 4, 5];
        space
            .write_virtual(base + PAGE_SIZE - 2, &data, &mut |address, bytes| {
                physical[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
            })
            .unwrap();
        assert_eq!(
            &physical[7 * PAGE_SIZE as usize + PAGE_SIZE as usize - 2
                ..7 * PAGE_SIZE as usize + PAGE_SIZE as usize],
            &[1, 2]
        );
        assert_eq!(
            &physical[9 * PAGE_SIZE as usize..9 * PAGE_SIZE as usize + 3],
            &[3, 4, 5]
        );
        let mut roundtrip = [0; 5];
        space
            .read_virtual(
                base + PAGE_SIZE - 2,
                &mut roundtrip,
                &mut |address, bytes| {
                    bytes.copy_from_slice(
                        &physical[address as usize..address as usize + bytes.len()],
                    );
                },
            )
            .unwrap();
        assert_eq!(roundtrip, data);
        assert_eq!(space.unmap_and_free(base, 2), Ok(2));
        assert_eq!(space.mapped_page_count(), 0);
    }

    #[test]
    fn unreserved_unmapped_and_conflicting_ranges_are_explicit_errors() {
        let mut space = AddressSpace::<8, 2>::new(0x1000, 0x10).unwrap();
        let base = space.reserve_pages(1, 1).unwrap();
        assert_eq!(
            space.map_reserved_pages(
                base + PAGE_SIZE,
                &[4],
                PagePermissions {
                    user_accessible: false,
                    writable: true,
                    executable: true
                }
            ),
            Err(AddressSpaceError::NotAllocated)
        );
        space
            .map_reserved_pages(
                base,
                &[4],
                PagePermissions {
                    user_accessible: false,
                    writable: true,
                    executable: true,
                },
            )
            .unwrap();
        assert_eq!(
            space.map_reserved_pages(
                base,
                &[5],
                PagePermissions {
                    user_accessible: false,
                    writable: true,
                    executable: true,
                },
            ),
            Err(AddressSpaceError::AlreadyMapped)
        );
        let mut writer = |_address: u64, _bytes: &[u8]| {};
        assert_eq!(
            space.write_virtual(base + PAGE_SIZE, &[1], &mut writer),
            Err(AddressSpaceError::Unmapped)
        );
    }

    #[test]
    fn hardware_identity_mapping_matches_sparse_metadata_and_permissions() {
        #[repr(align(4096))]
        struct Frame([u8; 4096]);

        let root = Frame([0; 4096]);
        assert_eq!(root.0.len(), 4096);
        let tables = [Frame([0; 4096]), Frame([0; 4096]), Frame([0; 4096])];
        let target = Frame([0; 4096]);
        let root_address = &root as *const Frame as u64;
        let target_address = &target as *const Frame as u64;
        let target_frame = target_address / PAGE_SIZE;
        let virtual_address = 0x1000_0000;
        let mut space = AddressSpace::<2, 1>::new(virtual_address / PAGE_SIZE, 1).unwrap();
        space.reserve_at_pages(virtual_address, 1).unwrap();
        let mut next_table = 0usize;
        let mut allocate = || {
            let frame = tables.get(next_table)?;
            next_table += 1;
            Some(frame as *const Frame as u64)
        };
        let permissions = PagePermissions {
            user_accessible: true,
            writable: false,
            executable: false,
        };
        unsafe {
            space
                .map_reserved_pages_hardware_identity(
                    root_address,
                    virtual_address,
                    &[target_frame],
                    permissions,
                    &mut allocate,
                )
                .unwrap()
        };
        assert_eq!(space.mapped_page_count(), 1);
        assert_eq!(
            space.mapping_for_page(virtual_address / PAGE_SIZE),
            Some(PageMapping {
                virtual_page: virtual_address / PAGE_SIZE,
                physical_frame: target_frame,
                permissions,
            })
        );
        let translation = unsafe { translate_identity(root_address, virtual_address) }
            .unwrap()
            .unwrap();
        assert_eq!(translation.physical_address, target_address);
        assert!(translation.user_accessible);
        assert!(!translation.writable);
        assert!(!translation.executable);
    }

    #[test]
    fn existing_sparse_metadata_can_be_committed_to_hardware_with_per_page_permissions() {
        #[repr(align(4096))]
        struct Frame([u8; 4096]);

        let root = Frame([0; 4096]);
        let tables = [Frame([0; 4096]), Frame([0; 4096]), Frame([0; 4096])];
        assert_eq!(root.0.len(), 4096);
        let backing = [Frame([0; 4096]), Frame([0; 4096])];
        let root_address = &root as *const Frame as u64;
        let frames = [
            &backing[0] as *const Frame as u64 / PAGE_SIZE,
            &backing[1] as *const Frame as u64 / PAGE_SIZE,
        ];
        let virtual_address = 0x2000_0000;
        let mut space = AddressSpace::<2, 2>::new(virtual_address / PAGE_SIZE, 2).unwrap();
        space.reserve_at_pages(virtual_address, 2).unwrap();
        space
            .map_reserved_pages_with(virtual_address, &frames, |offset| PagePermissions {
                user_accessible: true,
                writable: offset == 1,
                executable: offset == 0,
            })
            .unwrap();
        let mut next_table = 0usize;
        let mut allocate = || {
            let frame = tables.get(next_table)?;
            next_table += 1;
            Some(frame as *const Frame as u64)
        };
        let mapped = unsafe {
            space.map_existing_pages_hardware_identity(
                root_address,
                virtual_address,
                2,
                &mut allocate,
            )
        };
        assert_eq!(mapped, Ok(2));
        let first = unsafe { translate_identity(root_address, virtual_address) }
            .unwrap()
            .unwrap();
        let second = unsafe { translate_identity(root_address, virtual_address + PAGE_SIZE) }
            .unwrap()
            .unwrap();
        assert!(!first.writable);
        assert!(first.executable);
        assert!(second.writable);
        assert!(!second.executable);
    }

    #[test]
    fn write_virtual_enforces_page_writability() {
        let mut space = AddressSpace::<4, 2>::new(0x100, 0x20).unwrap();
        let base = space.reserve_pages(1, 1).unwrap();
        space
            .map_reserved_pages(
                base,
                &[3],
                PagePermissions {
                    user_accessible: true,
                    writable: false,
                    executable: false,
                },
            )
            .unwrap();
        let mut memory = [0u8; 0x4000];
        let mut write_physical = |address: u64, bytes: &[u8]| {
            memory[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        };
        assert_eq!(
            space.write_virtual(base, &[0xaa], &mut write_physical),
            Err(AddressSpaceError::AccessDenied)
        );
        assert_eq!(memory[3 * 4096], 0);
    }
}
