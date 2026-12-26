// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity section object and view-mapping foundation.
//!
//! This integrates memory-manager frame sections with object handles and
//! process virtual address spaces. It is not yet NT section semantics: file
//! backing, paging, copy-on-write, sharing refcounts, and exact protection
//! semantics remain unimplemented.

use north_core::object::{HandleTable, ObjectError, ObjectTable, ObjectTypeTag};
use north_core::NtStatus;
use north_mm::address_space::PagePermissions;
use north_mm::section::{FrameSection, SectionError};

use crate::hash_index::{hash_usize, HashIndex};
use crate::Process;

pub const SECTION_QUERY: u32 = 0x0001;
pub const SECTION_MAP_WRITE: u32 = 0x0002;
pub const SECTION_MAP_READ: u32 = 0x0004;
pub const SECTION_MAP_EXECUTE: u32 = 0x0008;
pub const SECTION_ALL_ACCESS: u32 = 0x001f_000f;
const SECTION_MAP_ANY: u32 = SECTION_MAP_WRITE | SECTION_MAP_READ | SECTION_MAP_EXECUTE;

#[derive(Clone, Copy, Debug)]
struct SectionObjectEntry<const FRAMES: usize> {
    object_index: usize,
    section: FrameSection<FRAMES>,
}

/// Fixed-capacity association between section object indexes and backing frame
/// section state.
#[derive(Clone, Copy, Debug)]
pub struct SectionObjectTable<const SECTIONS: usize, const FRAMES: usize> {
    entries: [Option<SectionObjectEntry<FRAMES>>; SECTIONS],
    index: HashIndex<SECTIONS>,
    len: usize,
    free_hint: usize,
}

impl<const SECTIONS: usize, const FRAMES: usize> SectionObjectTable<SECTIONS, FRAMES> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; SECTIONS],
            index: HashIndex::new(),
            len: 0,
            free_hint: 0,
        }
    }

    #[inline]
    fn find_slot(&self, object_index: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        if HashIndex::<SECTIONS>::ENABLED {
            return self.index.find(hash_usize(object_index), |slot| {
                self.entries[slot].is_some_and(|entry| entry.object_index == object_index)
            });
        }
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.object_index == object_index))
    }

    pub fn create(
        &mut self,
        object_index: usize,
        section: FrameSection<FRAMES>,
    ) -> Result<usize, NtStatus> {
        if self.find_slot(object_index).is_some() {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(rel) = self.entries[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        let index = self.free_hint + rel;
        self.entries[index] = Some(SectionObjectEntry {
            object_index,
            section,
        });
        self.index.insert(index, hash_usize(object_index));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(index)
    }

    #[must_use]
    pub fn section_for_object(&self, object_index: usize) -> Option<&FrameSection<FRAMES>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot].as_ref().map(|entry| &entry.section)
    }

    pub fn remove_for_object(&mut self, object_index: usize) -> bool {
        let Some(index) = self.find_slot(object_index) else {
            return false;
        };
        self.entries[index] = None;
        self.index.remove(index, hash_usize(object_index));
        self.len -= 1;
        if index < self.free_hint {
            self.free_hint = index;
        }
        true
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const SECTIONS: usize, const FRAMES: usize> Default for SectionObjectTable<SECTIONS, FRAMES> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug)]
struct SectionViewRecord {
    object_index: usize,
    base_address: u64,
    page_count: u64,
}

/// Fixed-capacity registry tying mapped views to the section object reference
/// that keeps their backing object alive. The fixed proof model keys views by
/// virtual base globally; cross-process collision avoidance is a documented
/// remaining integration responsibility.
#[derive(Clone, Copy, Debug)]
pub struct SectionViewTable<const VIEWS: usize> {
    entries: [Option<SectionViewRecord>; VIEWS],
}

impl<const VIEWS: usize> SectionViewTable<VIEWS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; VIEWS],
        }
    }

    pub fn create(
        &mut self,
        object_index: usize,
        base_address: u64,
        page_count: u64,
    ) -> Result<(), NtStatus> {
        if self
            .entries
            .iter()
            .flatten()
            .any(|entry| entry.base_address == base_address)
        {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(index) = self.entries.iter().position(Option::is_none) else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        self.entries[index] = Some(SectionViewRecord {
            object_index,
            base_address,
            page_count,
        });
        Ok(())
    }

    pub fn take_by_base(&mut self, base_address: u64, page_count: u64) -> Option<usize> {
        let index = self.entries.iter().position(|entry| {
            entry.is_some_and(|entry| {
                entry.base_address == base_address && entry.page_count == page_count
            })
        })?;
        let record = self.entries[index].take().expect("view entry was selected");
        Some(record.object_index)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<const VIEWS: usize> Default for SectionViewTable<VIEWS> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionView {
    pub base_address: u64,
    pub page_count: u64,
    pub permissions: PagePermissions,
}

fn object_status(error: ObjectError) -> NtStatus {
    match error {
        ObjectError::InvalidHandle | ObjectError::InvalidObject | ObjectError::TypeMismatch => {
            NtStatus::INVALID_HANDLE
        }
        ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
        ObjectError::HandleTableFull | ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
        ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
            NtStatus::INVALID_PARAMETER
        }
        ObjectError::ReferenceOverflow => NtStatus::UNSUCCESSFUL,
    }
}

fn section_status(error: SectionError) -> NtStatus {
    match error {
        SectionError::FrameCapacity => NtStatus::INSUFFICIENT_RESOURCES,
        SectionError::InvalidSize
        | SectionError::FrameCountMismatch
        | SectionError::InvalidFrame => NtStatus::INVALID_PARAMETER,
    }
}

/// Create a frame-backed section object with one owning handle. The transient
/// creator reference is released after handle creation; dispatcher-state
/// registration failure closes that handle so partial object state does not
/// survive in this fixed single-threaded foundation.
pub fn nt_create_section<
    const N: usize,
    const H: usize,
    const SECTIONS: usize,
    const FRAMES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    section_objects: &mut SectionObjectTable<SECTIONS, FRAMES>,
    desired_access: u32,
    size_bytes: u64,
    frames: &[u64],
    maximum_permissions: PagePermissions,
) -> Result<(u32, usize), NtStatus> {
    let section =
        FrameSection::new(size_bytes, frames, maximum_permissions).map_err(section_status)?;
    let object = objects
        .create(ObjectTypeTag::Section)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if objects
        .set_metadata(object, ObjectTypeTag::Section, size_bytes)
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Section);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let handle = match handles.open(objects, object, ObjectTypeTag::Section, desired_access) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = objects.dereference(object, ObjectTypeTag::Section);
            return Err(object_status(error));
        }
    };
    let _ = objects.dereference(object, ObjectTypeTag::Section);
    if let Err(status) = section_objects.create(object, section) {
        let _ = handles.close(objects, handle);
        return Err(status);
    }
    Ok((handle, object))
}

/// Map a complete fixed-frame section view into a process address space.
/// `preferred_base` requests an exact page-aligned base; `None` uses the
/// process virtual allocator's first suitable range. View permissions are the
/// intersection of section maximum permissions and handle map access.
pub fn nt_map_view_of_section<
    const N: usize,
    const H: usize,
    const SECTIONS: usize,
    const FRAMES: usize,
    const VIEWS: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const PROCESS_HANDLES: usize,
>(
    process: &mut Process<VIRTUAL_RANGES, MAPPED_PAGES, PROCESS_HANDLES>,
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    section_objects: &mut SectionObjectTable<SECTIONS, FRAMES>,
    view_objects: &mut SectionViewTable<VIEWS>,
    handle: u32,
    preferred_base: Option<u64>,
) -> Result<SectionView, NtStatus> {
    let (object, type_tag, access) = handles.inspect(handle).map_err(object_status)?;
    if type_tag != ObjectTypeTag::Section {
        return Err(NtStatus::INVALID_HANDLE);
    }
    if access & SECTION_MAP_ANY == 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    if objects.metadata(object, ObjectTypeTag::Section).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(section) = section_objects.section_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let maximum = section.maximum_permissions();
    let permissions = PagePermissions {
        user_accessible: maximum.user_accessible,
        writable: maximum.writable && access & SECTION_MAP_WRITE != 0,
        executable: maximum.executable && access & SECTION_MAP_EXECUTE != 0,
    };
    let page_count = section.page_count() as u64;
    let base = match preferred_base {
        Some(address) => process
            .address_space_mut()
            .reserve_at_pages(address, page_count),
        None => process.address_space_mut().reserve_pages(page_count, 1),
    }
    .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if let Err(error) =
        process
            .address_space_mut()
            .map_reserved_pages_with(base, section.frames(), |_| permissions)
    {
        let _ = process.address_space_mut().unmap_and_free(base, page_count);
        return Err(match error {
            north_mm::address_space::AddressSpaceError::MappingTableFull => {
                NtStatus::INSUFFICIENT_RESOURCES
            }
            _ => NtStatus::INVALID_PARAMETER,
        });
    }
    if objects.reference(object, ObjectTypeTag::Section).is_err() {
        let _ = process.address_space_mut().unmap_and_free(base, page_count);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    if let Err(status) = view_objects.create(object, base, page_count) {
        let _ = objects.dereference(object, ObjectTypeTag::Section);
        let _ = process.address_space_mut().unmap_and_free(base, page_count);
        return Err(status);
    }
    Ok(SectionView {
        base_address: base,
        page_count,
        permissions,
    })
}

/// Unmap a complete page-aligned view range from a process address space and
/// return the number of sparse page mappings removed.
pub fn nt_unmap_view_of_section<
    const N: usize,
    const SECTIONS: usize,
    const FRAMES: usize,
    const VIEWS: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const PROCESS_HANDLES: usize,
>(
    process: &mut Process<VIRTUAL_RANGES, MAPPED_PAGES, PROCESS_HANDLES>,
    objects: &mut ObjectTable<N>,
    section_objects: &mut SectionObjectTable<SECTIONS, FRAMES>,
    view_objects: &mut SectionViewTable<VIEWS>,
    base_address: u64,
    page_count: u64,
) -> Result<usize, NtStatus> {
    let Some(object) = view_objects.take_by_base(base_address, page_count) else {
        return Err(NtStatus::INVALID_PARAMETER);
    };
    let removed = match process
        .address_space_mut()
        .unmap_and_free(base_address, page_count)
    {
        Ok(removed) => removed,
        Err(_) => {
            let _ = view_objects.create(object, base_address, page_count);
            return Err(NtStatus::INVALID_PARAMETER);
        }
    };
    if objects
        .dereference(object, ObjectTypeTag::Section)
        .map_err(object_status)?
    {
        let _ = section_objects.remove_for_object(object);
    }
    Ok(removed)
}

/// Close a section handle and remove backing section state when this close
/// destroys the object. Non-handle destruction paths still need callbacks.
pub fn nt_close_section<
    const N: usize,
    const H: usize,
    const SECTIONS: usize,
    const FRAMES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    section_objects: &mut SectionObjectTable<SECTIONS, FRAMES>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Section, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    match handles.close(objects, handle) {
        Ok(true) => {
            let _ = section_objects.remove_for_object(object);
            NtStatus::SUCCESS
        }
        Ok(false) => NtStatus::SUCCESS,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::ProcessTable;
    use std::vec;
    use std::vec::Vec;

    fn permissions() -> PagePermissions {
        PagePermissions {
            user_accessible: true,
            writable: true,
            executable: true,
        }
    }

    fn process() -> ProcessTable<1, 8, 8, 2> {
        let mut processes = ProcessTable::<1, 8, 8, 2>::new();
        let index = processes.create_process(None, 0x10, 0x100).unwrap();
        processes.activate(index).unwrap();
        processes
    }

    #[test]
    fn section_create_map_read_write_and_unmap_roundtrip() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut sections = SectionObjectTable::<2, 4>::new();
        let mut views = SectionViewTable::<4>::new();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        let (handle, object) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_ALL_ACCESS,
            5000,
            &[1, 2],
            permissions(),
        )
        .unwrap();
        assert_eq!(objects.metadata(object, ObjectTypeTag::Section), Ok(5000));
        let view = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            None,
        )
        .unwrap();
        assert_eq!(view.page_count, 2);
        assert!(view.permissions.writable);
        assert!(view.permissions.executable);
        let mut memory = vec![0u8; 0x20 * 4096];
        let mut write_physical = |address: u64, bytes: &[u8]| {
            memory[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        };
        process
            .address_space()
            .write_virtual(view.base_address + 4094, &[1, 2, 3, 4], &mut write_physical)
            .unwrap();
        assert_eq!(memory[4096 + 4094], 1);
        assert_eq!(memory[4096 + 4095], 2);
        assert_eq!(memory[2 * 4096], 3);
        assert_eq!(memory[2 * 4096 + 1], 4);
        let mut output = [0; 4];
        let mut read_physical = |address: u64, output: &mut [u8]| {
            output.copy_from_slice(&memory[address as usize..address as usize + output.len()]);
        };
        process
            .address_space()
            .read_virtual(view.base_address + 4094, &mut output, &mut read_physical)
            .unwrap();
        assert_eq!(output, [1, 2, 3, 4]);
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                view.base_address,
                view.page_count,
            ),
            Ok(2)
        );
        assert_eq!(process.address_space().mapped_page_count(), 0);
    }

    #[test]
    fn section_view_permissions_intersect_handle_access_and_close_cleans_state() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut sections = SectionObjectTable::<2, 2>::new();
        let mut views = SectionViewTable::<4>::new();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        let (handle, object) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_MAP_READ,
            4096,
            &[1],
            permissions(),
        )
        .unwrap();
        let view = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x20_000),
        )
        .unwrap();
        assert_eq!(view.base_address, 0x20_000);
        assert!(!view.permissions.writable);
        assert!(!view.permissions.executable);
        let mut memory = [0u8; 0x4000];
        let mut write_physical = |address: u64, bytes: &[u8]| {
            memory[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        };
        assert_eq!(
            process
                .address_space()
                .write_virtual(view.base_address, &[0xaa], &mut write_physical,),
            Err(north_mm::address_space::AddressSpaceError::AccessDenied)
        );
        assert_eq!(
            nt_close_section(&mut objects, &mut handles, &mut sections, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(sections.len(), 1);
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                view.base_address,
                view.page_count,
            ),
            Ok(1)
        );
        assert!(sections.is_empty());
        assert!(views.is_empty());
        assert_eq!(objects.live_object_count(), 0);
        assert!(sections.section_for_object(object).is_none());
    }

    #[test]
    fn invalid_section_create_and_query_only_mapping_fail_without_mutation() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut sections = SectionObjectTable::<1, 1>::new();
        let mut views = SectionViewTable::<2>::new();
        assert_eq!(
            nt_create_section(
                &mut objects,
                &mut handles,
                &mut sections,
                SECTION_ALL_ACCESS,
                4096,
                &[1, 2],
                permissions(),
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(objects.live_object_count(), 0);
        assert!(sections.is_empty());
        let (query_handle, _) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_QUERY,
            4096,
            &[1],
            permissions(),
        )
        .unwrap();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        assert_eq!(
            nt_map_view_of_section(
                process,
                &mut objects,
                &handles,
                &mut sections,
                &mut views,
                query_handle,
                None,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(process.address_space().mapped_page_count(), 0);
    }

    #[test]
    fn view_registry_capacity_failure_rolls_back_mapping_and_reference() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut sections = SectionObjectTable::<2, 2>::new();
        let mut views = SectionViewTable::<1>::new();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        let (handle, object) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_ALL_ACCESS,
            4096,
            &[1],
            permissions(),
        )
        .unwrap();
        let first = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x20_000),
        )
        .unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(2));
        assert_eq!(
            nt_map_view_of_section(
                process,
                &mut objects,
                &handles,
                &mut sections,
                &mut views,
                handle,
                Some(0x30_000),
            ),
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(2));
        assert_eq!(process.address_space().mapped_page_count(), 1);
        assert!(process.address_space().mapping_for_page(0x30).is_none());
        assert_eq!(views.len(), 1);
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                first.base_address,
                first.page_count,
            ),
            Ok(1)
        );
        let retry = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x30_000),
        )
        .unwrap();
        assert_eq!(retry.base_address, 0x30_000);
        assert_eq!(views.len(), 1);
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                retry.base_address,
                retry.page_count,
            ),
            Ok(1)
        );
        assert_eq!(
            nt_close_section(&mut objects, &mut handles, &mut sections, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn section_object_outlives_all_its_views() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut sections = SectionObjectTable::<2, 4>::new();
        let mut views = SectionViewTable::<4>::new();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        let (handle, object) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_ALL_ACCESS,
            8192,
            &[1, 2],
            permissions(),
        )
        .unwrap();
        let first = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x20_000),
        )
        .unwrap();
        let second = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x30_000),
        )
        .unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(3));
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                first.base_address,
                first.page_count,
            ),
            Ok(2)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(2));
        assert_eq!(sections.len(), 1);
        assert!(process.address_space().mapping_for_page(0x20).is_none());
        assert!(process.address_space().mapping_for_page(0x21).is_none());
        assert!(process.address_space().mapping_for_page(0x30).is_some());
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                second.base_address,
                second.page_count,
            ),
            Ok(2)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(1));
        assert!(views.is_empty());
        // The section survives on its handle alone and can be mapped again.
        let third = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x40_000),
        )
        .unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(2));
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                third.base_address,
                third.page_count,
            ),
            Ok(2)
        );
        assert_eq!(
            nt_close_section(&mut objects, &mut handles, &mut sections, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.live_object_count(), 0);
        assert!(sections.is_empty());
    }

    #[test]
    fn multiple_views_of_one_section_are_independent() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut sections = SectionObjectTable::<2, 4>::new();
        let mut views = SectionViewTable::<4>::new();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        let (handle, object) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_ALL_ACCESS,
            8192,
            &[1, 2],
            permissions(),
        )
        .unwrap();
        let first = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x20_000),
        )
        .unwrap();
        let second = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x30_000),
        )
        .unwrap();
        assert_eq!(views.len(), 2);
        assert_eq!(process.address_space().mapped_page_count(), 4);
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                first.base_address,
                first.page_count,
            ),
            Ok(2)
        );
        assert_eq!(views.len(), 1);
        assert_eq!(process.address_space().mapped_page_count(), 2);
        assert!(process.address_space().mapping_for_page(0x20).is_none());
        // The surviving view still translates to the section's backing frames.
        let mut memory = vec![0u8; 0x20 * 4096];
        let mut write_physical = |address: u64, bytes: &[u8]| {
            memory[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        };
        process
            .address_space()
            .write_virtual(second.base_address, &[0x5a], &mut write_physical)
            .unwrap();
        assert_eq!(memory[4096], 0x5a);
        // The freed virtual range is reusable while the other view is live.
        let remapped = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x20_000),
        )
        .unwrap();
        assert_eq!(remapped.base_address, 0x20_000);
        assert_eq!(views.len(), 2);
        // Closing the handle leaves both views holding the object alive.
        assert_eq!(
            nt_close_section(&mut objects, &mut handles, &mut sections, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(2));
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                remapped.base_address,
                remapped.page_count,
            ),
            Ok(2)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(1));
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                second.base_address,
                second.page_count,
            ),
            Ok(2)
        );
        assert_eq!(objects.live_object_count(), 0);
        assert!(sections.is_empty());
        assert!(views.is_empty());
    }

    #[test]
    fn final_section_close_with_live_views_defers_release_until_unmap() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut sections = SectionObjectTable::<2, 4>::new();
        let mut views = SectionViewTable::<4>::new();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        let (handle, object) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_ALL_ACCESS,
            4096,
            &[1],
            permissions(),
        )
        .unwrap();
        let first = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x20_000),
        )
        .unwrap();
        let second = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x30_000),
        )
        .unwrap();
        assert_eq!(
            nt_close_section(&mut objects, &mut handles, &mut sections, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(2));
        assert_eq!(sections.len(), 1);
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(views.len(), 2);
        assert_eq!(process.address_space().mapped_page_count(), 2);
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                first.base_address,
                first.page_count,
            ),
            Ok(1)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(1));
        assert_eq!(sections.len(), 1);
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                second.base_address,
                second.page_count,
            ),
            Ok(1)
        );
        assert!(sections.is_empty());
        assert!(views.is_empty());
        assert_eq!(objects.live_object_count(), 0);
        assert_eq!(
            nt_close_section(&mut objects, &mut handles, &mut sections, handle),
            NtStatus::INVALID_HANDLE
        );
        // The closed handle can no longer create views, and nothing mutates.
        assert_eq!(
            nt_map_view_of_section(
                process,
                &mut objects,
                &handles,
                &mut sections,
                &mut views,
                handle,
                None,
            ),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(process.address_space().mapped_page_count(), 0);
        assert!(views.is_empty());
    }

    #[test]
    fn unmap_rejects_unknown_and_repeated_views_without_mutation() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut sections = SectionObjectTable::<2, 4>::new();
        let mut views = SectionViewTable::<4>::new();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        let (handle, object) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_ALL_ACCESS,
            8192,
            &[1, 2],
            permissions(),
        )
        .unwrap();
        let view = nt_map_view_of_section(
            process,
            &mut objects,
            &handles,
            &mut sections,
            &mut views,
            handle,
            Some(0x20_000),
        )
        .unwrap();
        // A live base with the wrong page count is rejected exactly.
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                view.base_address,
                view.page_count + 1,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(views.len(), 1);
        assert_eq!(process.address_space().mapped_page_count(), 2);
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(2));
        // A base that was never mapped is rejected the same way.
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                0x90_000,
                1,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                view.base_address,
                view.page_count,
            ),
            Ok(2)
        );
        // The second identical unmap finds no registry entry.
        assert_eq!(
            nt_unmap_view_of_section(
                process,
                &mut objects,
                &mut sections,
                &mut views,
                view.base_address,
                view.page_count,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Section), Ok(1));
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(
            nt_close_section(&mut objects, &mut handles, &mut sections, handle),
            NtStatus::SUCCESS
        );
    }

    struct Lcg(u64);

    impl Lcg {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u32(&mut self) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as u32
        }

        fn below(&mut self, bound: u32) -> u32 {
            self.next_u32() % bound
        }
    }

    /// Check that the view registry, the address-space mappings, the section
    /// table, and the object reference counts all agree with `model`.
    fn assert_view_registry_invariants(
        process: &crate::Process<8, 8, 2>,
        objects: &ObjectTable<2>,
        sections: &SectionObjectTable<2, 4>,
        views: &SectionViewTable<3>,
        model: &[(usize, u64, u64)],
        handle_owners: &[(usize, bool)],
    ) {
        assert_eq!(views.len(), model.len());
        let mut pages = Vec::new();
        for &(object, base, page_count) in model {
            assert!(sections.section_for_object(object).is_some());
            for offset in 0..page_count {
                pages.push(base / 4096 + offset);
            }
        }
        let mut unique = pages.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), pages.len());
        assert_eq!(process.address_space().mapped_page_count(), pages.len());
        for page in pages {
            assert!(process.address_space().mapping_for_page(page).is_some());
        }
        // The registry holds exactly the modeled views and nothing stale.
        let mut probe = *views;
        for &(_, base, page_count) in model {
            assert!(probe.take_by_base(base, page_count).is_some());
        }
        assert!(probe.is_empty());
        let mut expected_sections = 0;
        for &(object, handle_open) in handle_owners {
            if handle_open
                || model
                    .iter()
                    .any(|&(view_object, _, _)| view_object == object)
            {
                expected_sections += 1;
            }
        }
        assert_eq!(sections.len(), expected_sections);
        for &(object, handle_open) in handle_owners {
            let view_references = model
                .iter()
                .filter(|&&(view_object, _, _)| view_object == object)
                .count() as u32;
            let expected = view_references + u32::from(handle_open);
            if expected == 0 {
                assert!(objects.references(object, ObjectTypeTag::Section).is_err());
            } else {
                assert_eq!(
                    objects.references(object, ObjectTypeTag::Section),
                    Ok(expected)
                );
            }
        }
    }

    #[test]
    fn lcg_view_registry_churn_preserves_invariants() {
        const STEPS: usize = 200;
        const VIEWS: usize = 3;
        const BASES: [u64; 4] = [0x20_000, 0x30_000, 0x40_000, 0x50_000];
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut sections = SectionObjectTable::<2, 4>::new();
        let mut views = SectionViewTable::<VIEWS>::new();
        let mut processes = process();
        let process = processes.process_mut(0).unwrap();
        let (handle_a, object_a) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_ALL_ACCESS,
            8192,
            &[1, 2],
            permissions(),
        )
        .unwrap();
        let (handle_b, object_b) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            SECTION_ALL_ACCESS,
            4096,
            &[3],
            permissions(),
        )
        .unwrap();
        let mut handle_a_open = true;
        let mut handle_b_open = true;
        let mut model: Vec<(usize, u64, u64)> = Vec::new();
        let mut rng = Lcg::new(0x5EED_0003);
        for _ in 0..STEPS {
            match rng.below(100) {
                0..=44 => {
                    let base = BASES[rng.below(BASES.len() as u32) as usize];
                    let (handle, object, open) = if rng.below(2) == 0 {
                        (handle_a, object_a, handle_a_open)
                    } else {
                        (handle_b, object_b, handle_b_open)
                    };
                    if open {
                        let before_pages = process.address_space().mapped_page_count();
                        let before_views = views.len();
                        let before_references =
                            objects.references(object, ObjectTypeTag::Section).unwrap();
                        let result = nt_map_view_of_section(
                            process,
                            &mut objects,
                            &handles,
                            &mut sections,
                            &mut views,
                            handle,
                            Some(base),
                        );
                        let base_taken = model.iter().any(|&(_, view_base, _)| view_base == base);
                        if base_taken || before_views == VIEWS {
                            assert_eq!(result, Err(NtStatus::INSUFFICIENT_RESOURCES));
                            assert_eq!(views.len(), before_views);
                            assert_eq!(process.address_space().mapped_page_count(), before_pages);
                            assert_eq!(
                                objects.references(object, ObjectTypeTag::Section),
                                Ok(before_references)
                            );
                        } else {
                            let view = result.unwrap();
                            assert_eq!(view.base_address, base);
                            model.push((object, view.base_address, view.page_count));
                        }
                    }
                }
                45..=69 => {
                    if !model.is_empty() {
                        let index = rng.below(model.len() as u32) as usize;
                        let (_, base, page_count) = model[index];
                        assert_eq!(
                            nt_unmap_view_of_section(
                                process,
                                &mut objects,
                                &mut sections,
                                &mut views,
                                base,
                                page_count,
                            ),
                            Ok(page_count as usize)
                        );
                        model.remove(index);
                    }
                }
                70..=79 => {
                    if !model.is_empty() {
                        let index = rng.below(model.len() as u32) as usize;
                        let (_, base, page_count) = model.remove(index);
                        assert_eq!(
                            nt_unmap_view_of_section(
                                process,
                                &mut objects,
                                &mut sections,
                                &mut views,
                                base,
                                page_count,
                            ),
                            Ok(page_count as usize)
                        );
                        let mapped_pages = process.address_space().mapped_page_count();
                        assert_eq!(
                            nt_unmap_view_of_section(
                                process,
                                &mut objects,
                                &mut sections,
                                &mut views,
                                base,
                                page_count,
                            ),
                            Err(NtStatus::INVALID_PARAMETER)
                        );
                        assert_eq!(process.address_space().mapped_page_count(), mapped_pages);
                        assert_eq!(views.len(), model.len());
                    }
                }
                80..=89 => {
                    let close_a = rng.below(2) == 0;
                    let (handle, open) = if close_a {
                        (handle_a, handle_a_open)
                    } else {
                        (handle_b, handle_b_open)
                    };
                    if open {
                        assert_eq!(
                            nt_close_section(&mut objects, &mut handles, &mut sections, handle),
                            NtStatus::SUCCESS
                        );
                        if close_a {
                            handle_a_open = false;
                        } else {
                            handle_b_open = false;
                        }
                    }
                }
                _ => {
                    let base = BASES[rng.below(BASES.len() as u32) as usize];
                    if !model.iter().any(|&(_, view_base, _)| view_base == base) {
                        assert_eq!(
                            nt_unmap_view_of_section(
                                process,
                                &mut objects,
                                &mut sections,
                                &mut views,
                                base,
                                1,
                            ),
                            Err(NtStatus::INVALID_PARAMETER)
                        );
                    }
                }
            }
            assert_view_registry_invariants(
                process,
                &objects,
                &sections,
                &views,
                &model,
                &[(object_a, handle_a_open), (object_b, handle_b_open)],
            );
        }
    }
}
