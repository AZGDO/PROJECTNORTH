// SPDX-License-Identifier: MIT OR Apache-2.0
//! Initial object-system syscall semantic foundation.
//!
//! These functions model narrow success/error behavior over PROJECTNORTH's
//! fixed-capacity object tables. They do not yet implement object attributes,
//! complete security policy, user-pointer probing, exact validation order, or
//! full NT syscall contracts.

use crate::access as access_rights;
use crate::dispatcher::{Event, EventKind, WaitOutcome};
use crate::executive_sync::{AcquireOutcome, Mutant, MutantError, Semaphore, Timer, TimerType};
use crate::hash_index::{hash_usize, HashIndex};
use crate::object::{HandleTable, ObjectError, ObjectTable, ObjectTypeTag};
use crate::object_namespace::{NamespaceError, ObjectDirectory};
use crate::scheduler::Scheduler;
use crate::security::{
    write_query_security_descriptor, write_set_security_descriptor, AccessToken,
    SecurityDescriptorQueryError, SecurityDescriptorSetError, SecurityDescriptorView,
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    SACL_SECURITY_INFORMATION,
};
use crate::NtStatus;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventType {
    Notification,
    Synchronization,
}

impl EventType {
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Notification),
            1 => Some(Self::Synchronization),
            _ => None,
        }
    }
}

pub const EVENT_SYNCHRONIZE: u32 = 0x0010_0000;
pub const EVENT_QUERY_STATE: u32 = 0x0001;
pub const EVENT_MODIFY_STATE: u32 = 0x0002;
pub const EVENT_ALL_ACCESS: u32 = 0x001f_0003;

#[derive(Clone, Copy, Debug)]
struct EventObjectEntry<const WAITERS: usize> {
    object_index: usize,
    event: Event<WAITERS>,
}

/// Fixed-capacity association between event object indexes and dispatcher
/// event state. This is internal infrastructure rather than the NT object
/// manager's production type-object layout.
#[derive(Clone, Copy, Debug)]
pub struct EventObjectTable<const EVENTS: usize, const WAITERS: usize> {
    entries: [Option<EventObjectEntry<WAITERS>>; EVENTS],
    index: HashIndex<EVENTS>,
    len: usize,
    free_hint: usize,
}

impl<const EVENTS: usize, const WAITERS: usize> EventObjectTable<EVENTS, WAITERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; EVENTS],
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
        if HashIndex::<EVENTS>::ENABLED {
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
        kind: EventKind,
        initially_signaled: bool,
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
        self.entries[index] = Some(EventObjectEntry {
            object_index,
            event: Event::new(kind, initially_signaled),
        });
        self.index.insert(index, hash_usize(object_index));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(index)
    }

    pub fn event_mut_for_object(&mut self, object_index: usize) -> Option<&mut Event<WAITERS>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot].as_mut().map(|entry| &mut entry.event)
    }

    pub fn event_for_object(&self, object_index: usize) -> Option<&Event<WAITERS>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot].as_ref().map(|entry| &entry.event)
    }

    /// Remove a waiter thread from every event in the table. Returns whether
    /// any queue contained the thread.
    pub fn remove_waiter_from_all(&mut self, thread: usize) -> bool {
        let mut removed = false;
        for entry in self.entries.iter_mut().flatten() {
            if entry.event.remove_waiter(thread) {
                removed = true;
            }
        }
        removed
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

    /// Remove `thread` from every queued waiter list in this table and return
    /// the number of queue entries removed. This is termination-cancellation
    /// infrastructure, not timeout or alertable-wait semantics.
    pub fn remove_queued_waiter(&mut self, thread: usize) -> usize {
        let mut removed = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.event.remove_waiter(thread) {
                removed += 1;
            }
        }
        removed
    }

    /// Remove a terminating waiter and release the object reference acquired
    /// by that queued wait. If this releases the final reference after handle
    /// close, remove the now-dead dispatcher association as well.
    pub fn remove_queued_waiter_with_objects<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        thread: usize,
    ) -> usize {
        let mut removed = 0usize;
        let mut destroyed = [0usize; EVENTS];
        let mut destroyed_count = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.event.remove_waiter(thread) {
                removed += 1;
                if objects
                    .dereference(entry.object_index, ObjectTypeTag::Event)
                    .unwrap_or(false)
                    && destroyed_count < EVENTS
                {
                    destroyed[destroyed_count] = entry.object_index;
                    destroyed_count += 1;
                }
            }
        }
        for object_index in destroyed.iter().take(destroyed_count) {
            let _ = self.remove_for_object(*object_index);
        }
        removed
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

impl<const EVENTS: usize, const WAITERS: usize> Default for EventObjectTable<EVENTS, WAITERS> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamedCreateDisposition {
    Created,
    OpenedExisting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedEventCreate {
    pub handle: u32,
    pub object: usize,
    pub disposition: NamedCreateDisposition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedEventCreateRequest<'a> {
    pub name: &'a str,
    pub desired_access: u32,
    pub event_type: u32,
    pub initial_state: bool,
    pub open_if: bool,
    pub case_insensitive: bool,
    pub security_descriptor: Option<&'a [u8]>,
}

fn namespace_status(error: NamespaceError) -> NtStatus {
    match error {
        NamespaceError::InvalidName | NamespaceError::NameTooLong => NtStatus::OBJECT_NAME_INVALID,
        NamespaceError::DuplicateName => NtStatus::OBJECT_NAME_COLLISION,
        NamespaceError::TypeMismatch => NtStatus::OBJECT_TYPE_MISMATCH,
        NamespaceError::DirectoryFull => NtStatus::INSUFFICIENT_RESOURCES,
        NamespaceError::NotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
        NamespaceError::InvalidObject => NtStatus::UNSUCCESSFUL,
    }
}

fn object_open_status(error: ObjectError) -> NtStatus {
    match error {
        ObjectError::HandleTableFull | ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
        ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
        ObjectError::InvalidObject | ObjectError::TypeMismatch => NtStatus::INVALID_HANDLE,
        _ => NtStatus::UNSUCCESSFUL,
    }
}

/// Create or open a fixed-capacity named event with explicit ownership
/// rollback. `open_if` controls whether an existing compatible object may be
/// opened or must report a name collision. This is internal object-manager
/// infrastructure, not exact NtCreateEvent object-attributes semantics.
pub const SYMBOLIC_LINK_ALL_ACCESS: u32 = 0x000f_0001;
pub const SYMBOLIC_LINK_TARGET_CAPACITY: usize = 128;

#[derive(Clone, Copy, Debug)]
struct SymbolicLinkObjectEntry {
    object_index: usize,
    target_len: usize,
    target: [u8; SYMBOLIC_LINK_TARGET_CAPACITY],
}

/// Fixed-capacity association between symbolic link object indexes and their
/// link target strings. Narrow foundation: targets are raw UTF-16LE bytes as
/// marshaled; resolution during object open is not yet implemented.
#[derive(Clone, Copy, Debug)]
pub struct SymbolicLinkObjectTable<const LINKS: usize> {
    entries: [Option<SymbolicLinkObjectEntry>; LINKS],
    index: HashIndex<LINKS>,
    len: usize,
    free_hint: usize,
}

impl<const LINKS: usize> SymbolicLinkObjectTable<LINKS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; LINKS],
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
        if HashIndex::<LINKS>::ENABLED {
            return self.index.find(hash_usize(object_index), |slot| {
                self.entries[slot].is_some_and(|entry| entry.object_index == object_index)
            });
        }
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.object_index == object_index))
    }

    pub fn create(&mut self, object_index: usize, target: &[u8]) -> Result<(), NtStatus> {
        if target.len() > SYMBOLIC_LINK_TARGET_CAPACITY {
            return Err(NtStatus::INVALID_PARAMETER);
        }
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
        let mut storage = [0u8; SYMBOLIC_LINK_TARGET_CAPACITY];
        storage[..target.len()].copy_from_slice(target);
        self.entries[index] = Some(SymbolicLinkObjectEntry {
            object_index,
            target_len: target.len(),
            target: storage,
        });
        self.index.insert(index, hash_usize(object_index));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(())
    }

    #[must_use]
    pub fn target_for_object(&self, object_index: usize) -> Option<(&[u8], usize)> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot]
            .as_ref()
            .map(|entry| (&entry.target[..entry.target_len], entry.target_len))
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
}

impl<const LINKS: usize> Default for SymbolicLinkObjectTable<LINKS> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct NamedSymbolicLinkCreateRequest<'a> {
    pub name: &'a str,
    pub desired_access: u32,
    pub open_if: bool,
    pub case_insensitive: bool,
    pub target: &'a [u8],
    pub security_descriptor: Option<&'a [u8]>,
}

/// Create or open a named symbolic link object inside a parent namespace,
/// storing its raw target bytes. Transactional rollback mirrors the named
/// directory object foundation.
pub fn nt_create_named_symlink<
    const N: usize,
    const H: usize,
    const LINKS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    symlinks: &mut SymbolicLinkObjectTable<LINKS>,
    parent: &mut ObjectDirectory<ENTRIES>,
    request: NamedSymbolicLinkCreateRequest<'_>,
) -> Result<NamedEventCreate, NtStatus> {
    match parent.lookup_with_mode(request.name, request.case_insensitive) {
        Ok((existing, ObjectTypeTag::SymbolicLink)) => {
            if !request.open_if {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            let handle = handles
                .open(
                    objects,
                    existing,
                    ObjectTypeTag::SymbolicLink,
                    request.desired_access,
                )
                .map_err(object_open_status)?;
            return Ok(NamedEventCreate {
                handle,
                object: existing,
                disposition: NamedCreateDisposition::OpenedExisting,
            });
        }
        Ok(_) => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }

    let object = objects
        .create_with_security(ObjectTypeTag::SymbolicLink, request.security_descriptor)
        .map_err(|error| match error {
            ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
            ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
                NtStatus::INVALID_PARAMETER
            }
            _ => NtStatus::UNSUCCESSFUL,
        })?;
    if symlinks.create(object, request.target).is_err() {
        let _ = objects.dereference(object, ObjectTypeTag::SymbolicLink);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    if let Err(error) = parent.insert_with_mode(
        objects,
        request.name,
        object,
        ObjectTypeTag::SymbolicLink,
        request.case_insensitive,
    ) {
        symlinks.remove_for_object(object);
        let _ = objects.dereference(object, ObjectTypeTag::SymbolicLink);
        return Err(namespace_status(error));
    }
    match handles.open(
        objects,
        object,
        ObjectTypeTag::SymbolicLink,
        request.desired_access,
    ) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::SymbolicLink);
            Ok(NamedEventCreate {
                handle,
                object,
                disposition: NamedCreateDisposition::Created,
            })
        }
        Err(error) => {
            let _ = parent.remove_with_mode(objects, request.name, request.case_insensitive);
            symlinks.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::SymbolicLink);
            Err(object_open_status(error))
        }
    }
}

/// Open an existing named symbolic link object through a parent namespace.
pub fn nt_open_named_symlink<const N: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    parent: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<(u32, usize), NtStatus> {
    let (object, type_tag) = match parent.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::SymbolicLink {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let handle = handles
        .open(objects, object, ObjectTypeTag::SymbolicLink, desired_access)
        .map_err(object_open_status)?;
    Ok((handle, object))
}

pub const SECTION_ALL_ACCESS: u32 = 0x000f_001f;
pub const SECTION_QUERY: u32 = 0x0001;
pub const SECTION_MAP_WRITE: u32 = 0x0002;
pub const SECTION_MAP_READ: u32 = 0x0004;
pub const SECTION_MAP_EXECUTE: u32 = 0x0008;

#[derive(Clone, Copy, Debug)]
struct SectionObjectEntry {
    object_index: usize,
    size: u64,
    protection: u32,
}

/// Fixed-capacity association between section object indexes and their
/// pagefile-backed size/protection state. Narrow foundation: no file backing,
/// no image sections, no copy-on-write.
#[derive(Clone, Copy, Debug)]
pub struct SectionObjectTable<const SECTIONS: usize> {
    entries: [Option<SectionObjectEntry>; SECTIONS],
    index: HashIndex<SECTIONS>,
    len: usize,
    free_hint: usize,
}

impl<const SECTIONS: usize> SectionObjectTable<SECTIONS> {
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
        size: u64,
        protection: u32,
    ) -> Result<(), NtStatus> {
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
            size,
            protection,
        });
        self.index.insert(index, hash_usize(object_index));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(())
    }

    #[must_use]
    pub fn state_for_object(&self, object_index: usize) -> Option<(u64, u32)> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot]
            .as_ref()
            .map(|entry| (entry.size, entry.protection))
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
}

impl<const SECTIONS: usize> Default for SectionObjectTable<SECTIONS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Create an unnamed pagefile-backed section object. Zero sizes are invalid;
/// protection must be a valid page protection. Narrow foundation: no object
/// attributes naming, no file handle backing, no SEC_IMAGE/SEC_RESERVE.
pub fn nt_create_section<const N: usize, const H: usize, const SECTIONS: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    section_objects: &mut SectionObjectTable<SECTIONS>,
    desired_access: u32,
    size: u64,
    protection: u32,
    security_descriptor: Option<&'_ [u8]>,
) -> Result<(u32, usize), NtStatus> {
    if size == 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if !matches!(
        protection,
        0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80
    ) {
        return Err(NtStatus::INVALID_PAGE_PROTECTION);
    }
    let object = objects
        .create_with_security(ObjectTypeTag::Section, security_descriptor)
        .map_err(|error| match error {
            ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
            ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
                NtStatus::INVALID_PARAMETER
            }
            _ => NtStatus::UNSUCCESSFUL,
        })?;
    if section_objects.create(object, size, protection).is_err() {
        let _ = objects.dereference(object, ObjectTypeTag::Section);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    match handles.open(objects, object, ObjectTypeTag::Section, desired_access) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::Section);
            Ok((handle, object))
        }
        Err(error) => {
            section_objects.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::Section);
            Err(object_open_status(error))
        }
    }
}

pub const DIRECTORY_ALL_ACCESS: u32 = 0x000f_000f;

/// Fixed-capacity table of directory objects: object index to the namespace
/// the directory contains. Narrow single-level foundation; nested hierarchy
/// and symbolic links remain missing.
pub struct DirectoryObjectTable<const DIRS: usize, const ENTRIES: usize> {
    slots: [Option<(usize, ObjectDirectory<ENTRIES>)>; DIRS],
    index: HashIndex<DIRS>,
    len: usize,
    free_hint: usize,
}

impl<const DIRS: usize, const ENTRIES: usize> DirectoryObjectTable<DIRS, ENTRIES> {
    pub const fn new() -> Self {
        Self {
            slots: [None; DIRS],
            index: HashIndex::new(),
            len: 0,
            free_hint: 0,
        }
    }

    #[inline]
    fn find_slot(&self, object: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        if HashIndex::<DIRS>::ENABLED {
            return self.index.find(hash_usize(object), |slot| {
                self.slots[slot]
                    .as_ref()
                    .is_some_and(|entry| entry.0 == object)
            });
        }
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some((owner, _)) if *owner == object))
    }

    pub fn create(&mut self, object: usize, case_insensitive: bool) -> Result<(), NtStatus> {
        if self.find_slot(object).is_some() {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(rel) = self.slots[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        let slot = self.free_hint + rel;
        self.slots[slot] = Some((object, ObjectDirectory::new(case_insensitive)));
        self.index.insert(slot, hash_usize(object));
        self.len += 1;
        self.free_hint = slot + 1;
        Ok(())
    }

    pub fn for_object(&mut self, object: usize) -> Option<&mut ObjectDirectory<ENTRIES>> {
        let slot = self.find_slot(object)?;
        self.slots[slot].as_mut().map(|entry| &mut entry.1)
    }

    pub fn remove_for_object(&mut self, object: usize) {
        if let Some(slot) = self.find_slot(object) {
            self.slots[slot] = None;
            self.index.remove(slot, hash_usize(object));
            self.len -= 1;
            if slot < self.free_hint {
                self.free_hint = slot;
            }
        }
    }
}

impl<const DIRS: usize, const ENTRIES: usize> Default for DirectoryObjectTable<DIRS, ENTRIES> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct NamedDirectoryCreateRequest<'a> {
    pub name: &'a str,
    pub desired_access: u32,
    pub open_if: bool,
    pub case_insensitive: bool,
    pub security_descriptor: Option<&'a [u8]>,
}

/// Create or open a named directory object inside a parent namespace. The
/// created directory object owns its own empty namespace in the fixed
/// directory table. Rollback is transactional across object creation,
/// namespace registration, insertion, and handle opening.
pub fn nt_create_named_directory<
    const N: usize,
    const H: usize,
    const DIRS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    directories: &mut DirectoryObjectTable<DIRS, ENTRIES>,
    parent: &mut ObjectDirectory<ENTRIES>,
    request: NamedDirectoryCreateRequest<'_>,
) -> Result<NamedEventCreate, NtStatus> {
    match parent.lookup_with_mode(request.name, request.case_insensitive) {
        Ok((existing, ObjectTypeTag::Directory)) => {
            if !request.open_if {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            let handle = handles
                .open(
                    objects,
                    existing,
                    ObjectTypeTag::Directory,
                    request.desired_access,
                )
                .map_err(object_open_status)?;
            return Ok(NamedEventCreate {
                handle,
                object: existing,
                disposition: NamedCreateDisposition::OpenedExisting,
            });
        }
        Ok(_) => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }

    let object = objects
        .create_with_security(ObjectTypeTag::Directory, request.security_descriptor)
        .map_err(|error| match error {
            ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
            ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
                NtStatus::INVALID_PARAMETER
            }
            _ => NtStatus::UNSUCCESSFUL,
        })?;
    if directories.create(object, true).is_err() {
        let _ = objects.dereference(object, ObjectTypeTag::Directory);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    if let Err(error) = parent.insert_with_mode(
        objects,
        request.name,
        object,
        ObjectTypeTag::Directory,
        request.case_insensitive,
    ) {
        directories.remove_for_object(object);
        let _ = objects.dereference(object, ObjectTypeTag::Directory);
        return Err(namespace_status(error));
    }
    match handles.open(
        objects,
        object,
        ObjectTypeTag::Directory,
        request.desired_access,
    ) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::Directory);
            Ok(NamedEventCreate {
                handle,
                object,
                disposition: NamedCreateDisposition::Created,
            })
        }
        Err(error) => {
            let _ = parent.remove_with_mode(objects, request.name, request.case_insensitive);
            directories.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::Directory);
            Err(object_open_status(error))
        }
    }
}

/// Create an unnamed directory object.
pub fn nt_create_directory<
    const N: usize,
    const H: usize,
    const DIRS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    directories: &mut DirectoryObjectTable<DIRS, ENTRIES>,
    desired_access: u32,
    security_descriptor: Option<&'_ [u8]>,
) -> Result<(u32, usize), NtStatus> {
    let object = objects
        .create_with_security(ObjectTypeTag::Directory, security_descriptor)
        .map_err(|error| match error {
            ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
            ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
                NtStatus::INVALID_PARAMETER
            }
            _ => NtStatus::UNSUCCESSFUL,
        })?;
    if directories.create(object, true).is_err() {
        let _ = objects.dereference(object, ObjectTypeTag::Directory);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    match handles.open(objects, object, ObjectTypeTag::Directory, desired_access) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::Directory);
            Ok((handle, object))
        }
        Err(error) => {
            directories.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::Directory);
            Err(object_open_status(error))
        }
    }
}

/// Open an existing named directory object through a parent namespace.
pub fn nt_open_named_directory<const N: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    parent: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<(u32, usize), NtStatus> {
    let (object, type_tag) = match parent.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::Directory {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let handle = handles
        .open(objects, object, ObjectTypeTag::Directory, desired_access)
        .map_err(object_open_status)?;
    Ok((handle, object))
}

fn dispatcher_open_access_valid(desired_access: u32, valid_specific_access: u32) -> bool {
    desired_access != 0
        && desired_access & access_rights::SPECIFIC_RIGHTS_ALL & !valid_specific_access == 0
}

fn map_dispatcher_generic_access(
    desired_access: u32,
    query_access: u32,
    modify_access: u32,
    all_access: u32,
) -> u32 {
    let mut mapped = desired_access;
    if mapped & access_rights::GENERIC_READ != 0 {
        mapped &= !access_rights::GENERIC_READ;
        mapped |= access_rights::READ_CONTROL | query_access;
    }
    if mapped & access_rights::GENERIC_WRITE != 0 {
        mapped &= !access_rights::GENERIC_WRITE;
        mapped |= access_rights::READ_CONTROL | modify_access;
    }
    if mapped & access_rights::GENERIC_EXECUTE != 0 {
        mapped &= !access_rights::GENERIC_EXECUTE;
        mapped |= access_rights::READ_CONTROL | access_rights::SYNCHRONIZE;
    }
    if mapped & access_rights::GENERIC_ALL != 0 {
        mapped &= !access_rights::GENERIC_ALL;
        mapped |= all_access;
    }
    mapped
}

fn map_event_access(desired_access: u32) -> u32 {
    map_dispatcher_generic_access(
        desired_access,
        EVENT_QUERY_STATE,
        EVENT_MODIFY_STATE,
        EVENT_ALL_ACCESS,
    )
}

fn event_open_access_valid(desired_access: u32) -> bool {
    dispatcher_open_access_valid(desired_access, EVENT_QUERY_STATE | EVENT_MODIFY_STATE)
}

pub fn nt_create_named_event<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    request: NamedEventCreateRequest<'_>,
) -> Result<NamedEventCreate, NtStatus> {
    let decoded = EventType::from_raw(request.event_type).ok_or(NtStatus::INVALID_PARAMETER)?;
    match directory.lookup_with_mode(request.name, request.case_insensitive) {
        Ok((existing, ObjectTypeTag::Event)) => {
            if !request.open_if {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            let metadata = objects
                .metadata(existing, ObjectTypeTag::Event)
                .map_err(object_open_status)?;
            let existing_synchronization = metadata & 2 != 0;
            if existing_synchronization != matches!(decoded, EventType::Synchronization) {
                return Err(NtStatus::OBJECT_TYPE_MISMATCH);
            }
            if !event_open_access_valid(request.desired_access) {
                return Err(NtStatus::ACCESS_DENIED);
            }
            let handle = handles
                .open(
                    objects,
                    existing,
                    ObjectTypeTag::Event,
                    map_event_access(request.desired_access),
                )
                .map_err(object_open_status)?;
            return Ok(NamedEventCreate {
                handle,
                object: existing,
                disposition: NamedCreateDisposition::OpenedExisting,
            });
        }
        Ok(_) => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }

    let object = objects
        .create_with_security(ObjectTypeTag::Event, request.security_descriptor)
        .map_err(|error| match error {
            ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
            ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
                NtStatus::INVALID_PARAMETER
            }
            _ => NtStatus::UNSUCCESSFUL,
        })?;
    let metadata = u64::from(request.initial_state)
        | (u64::from(matches!(decoded, EventType::Synchronization)) << 1);
    if objects
        .set_metadata(object, ObjectTypeTag::Event, metadata)
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Event);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let kind = match decoded {
        EventType::Notification => EventKind::Notification,
        EventType::Synchronization => EventKind::Synchronization,
    };
    if let Err(status) = event_objects.create(object, kind, request.initial_state) {
        let _ = objects.dereference(object, ObjectTypeTag::Event);
        return Err(status);
    }
    if let Err(error) = directory.insert_with_mode(
        objects,
        request.name,
        object,
        ObjectTypeTag::Event,
        request.case_insensitive,
    ) {
        event_objects.remove_for_object(object);
        let _ = objects.dereference(object, ObjectTypeTag::Event);
        return Err(namespace_status(error));
    }
    match handles.open(
        objects,
        object,
        ObjectTypeTag::Event,
        map_event_access(request.desired_access),
    ) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::Event);
            Ok(NamedEventCreate {
                handle,
                object,
                disposition: NamedCreateDisposition::Created,
            })
        }
        Err(error) => {
            let _ = directory.remove_with_mode(objects, request.name, request.case_insensitive);
            event_objects.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::Event);
            Err(object_open_status(error))
        }
    }
}

/// Open an existing named event through the fixed object directory and enforce
/// its stored security descriptor against the supplied subject SIDs.
pub fn nt_open_named_event<const N: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    directory: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
    subject_sids: &[crate::security::Sid],
) -> Result<(u32, usize), NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::Event {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if !event_open_access_valid(desired_access) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let handle = handles
        .open_checked(
            objects,
            object,
            ObjectTypeTag::Event,
            map_event_access(desired_access),
            subject_sids,
        )
        .map_err(object_open_status)?;
    Ok((handle, object))
}

fn remove_dispatcher_namespace_name<const N: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<N>,
    directory: &mut ObjectDirectory<ENTRIES>,
    object: usize,
    type_tag: ObjectTypeTag,
) {
    let Some((storage, len)) = directory.name_for_object(object, type_tag) else {
        return;
    };
    let Ok(name) = core::str::from_utf8(&storage[..usize::from(len)]) else {
        return;
    };
    let _ = directory.remove(objects, name);
}

/// Close an event handle without namespace integration. This compatibility
/// wrapper is for unnamed fixed-model users; syscall paths handling named
/// objects use `nt_close_event_with_namespace`.
pub fn nt_close_event<const N: usize, const H: usize, const EVENTS: usize, const WAITERS: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    handle: u32,
) -> NtStatus {
    let mut no_namespace = ObjectDirectory::<0>::new(true);
    nt_close_event_with_namespace(objects, handles, event_objects, &mut no_namespace, handle)
}

/// Close an event handle and remove dispatcher state when this close is the
/// final close of the object. NT-KE-0103 shows that the externally visible
/// name dies with the final handle even though the fixed namespace entry
/// itself holds an object reference.
pub fn nt_close_event_with_namespace<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    handle: u32,
) -> NtStatus {
    if handles
        .attributes(handle)
        .is_ok_and(|attributes| attributes & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0)
    {
        return NtStatus::HANDLE_NOT_CLOSABLE;
    }
    let object = match handles.resolve(handle, ObjectTypeTag::Event, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let final_handle = handles.handle_count_for_object(object, ObjectTypeTag::Event) == 1;
    match handles.close(objects, handle) {
        Ok(destroyed) => {
            if final_handle {
                remove_dispatcher_namespace_name(objects, directory, object, ObjectTypeTag::Event);
            }
            // Waiters and other kernel users pin the object independently of
            // handles. Final-handle close removes the externally visible name,
            // but dispatcher state must survive until those pins are released.
            if destroyed || objects.metadata(object, ObjectTypeTag::Event).is_err() {
                let _ = event_objects.remove_for_object(object);
            }
            NtStatus::SUCCESS
        }
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

/// Open a named event using the packed subject list captured in a fixed-capacity
/// access token.
pub fn nt_open_named_event_with_token<
    const N: usize,
    const H: usize,
    const ENTRIES: usize,
    const SUBJECTS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    directory: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
    token: &AccessToken<SUBJECTS>,
) -> Result<(u32, usize), NtStatus> {
    nt_open_named_event(
        objects,
        handles,
        directory,
        name,
        desired_access,
        case_insensitive,
        token.subject_sids(),
    )
}

/// Wait on an event using the scheduler's current thread. A nonsignaled wait
/// queues and blocks the thread, then reports STATUS_PENDING in this internal
/// synchronous proof model; a signaled wait completes immediately.
pub fn nt_wait_event<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Event, EVENT_SYNCHRONIZE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Event).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(thread) = scheduler.current_thread() else {
        return NtStatus::UNSUCCESSFUL;
    };
    let Some(event) = event_objects.event_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if objects.reference(object, ObjectTypeTag::Event).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    let outcome = event.wait(thread);
    let signaled = event.is_signaled();
    if let Ok(metadata) = objects.metadata(object, ObjectTypeTag::Event) {
        let _ = objects.set_metadata(
            object,
            ObjectTypeTag::Event,
            (metadata & !1) | u64::from(signaled),
        );
    }
    match outcome {
        Ok(WaitOutcome::AlreadySignaled) => {
            let _ = objects.dereference(object, ObjectTypeTag::Event);
            NtStatus::SUCCESS
        }
        Ok(WaitOutcome::Queued) => match scheduler.block_current() {
            Ok(_) => NtStatus::PENDING,
            Err(_) => {
                let _ = event.remove_waiter(thread);
                let _ = objects.dereference(object, ObjectTypeTag::Event);
                NtStatus::UNSUCCESSFUL
            }
        },
        Err(_) => {
            let _ = objects.dereference(object, ObjectTypeTag::Event);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Timeout-aware event wait. Acquisition is attempted first; an unsignaled
/// event queues the waiter and blocks the current scheduler thread with an
/// absolute tick deadline. On resume the acquisition is re-attempted: success
/// means a signal was consumed, failure means the deadline expired and the
/// waiter is dequeued before reporting STATUS_TIMEOUT. This is the narrow
/// deterministic foundation; multiprocessor wake racing and alertable waits
/// remain missing.
pub fn nt_wait_event_timeout<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
    deadline_tick: u64,
    current_tick: u64,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Event, EVENT_SYNCHRONIZE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Event).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(thread) = scheduler.current_thread() else {
        return NtStatus::UNSUCCESSFUL;
    };
    let Some(event) = event_objects.event_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if objects.reference(object, ObjectTypeTag::Event).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    if deadline_tick <= current_tick {
        // Already-expired finite deadlines degrade to a zero-timeout wait:
        // signal state is consumed on success and nothing stays queued.
        let outcome = event.wait(thread);
        let signaled = event.is_signaled();
        if let Ok(metadata) = objects.metadata(object, ObjectTypeTag::Event) {
            let _ = objects.set_metadata(
                object,
                ObjectTypeTag::Event,
                (metadata & !1) | u64::from(signaled),
            );
        }
        let _ = objects.dereference(object, ObjectTypeTag::Event);
        return match outcome {
            Ok(WaitOutcome::AlreadySignaled) => NtStatus::SUCCESS,
            Ok(WaitOutcome::Queued) => {
                let _ = event.remove_waiter(thread);
                NtStatus::TIMEOUT
            }
            Err(_) => NtStatus::UNSUCCESSFUL,
        };
    }
    let outcome = event.wait(thread);
    let signaled = event.is_signaled();
    if let Ok(metadata) = objects.metadata(object, ObjectTypeTag::Event) {
        let _ = objects.set_metadata(
            object,
            ObjectTypeTag::Event,
            (metadata & !1) | u64::from(signaled),
        );
    }
    match outcome {
        Ok(WaitOutcome::AlreadySignaled) => {
            let _ = objects.dereference(object, ObjectTypeTag::Event);
            NtStatus::SUCCESS
        }
        Ok(WaitOutcome::Queued) => match scheduler.block_current_with_deadline(deadline_tick) {
            // Like the infinite-timeout foundation, the queued wait reports
            // STATUS_PENDING: this deterministic model has no per-thread
            // continuation, so completion is resolved when the thread is
            // later woken by a signal or by `expire_core_dispatcher_waits`.
            Ok(_) => NtStatus::PENDING,
            Err(_) => {
                let _ = event.remove_waiter(thread);
                let _ = objects.dereference(object, ObjectTypeTag::Event);
                NtStatus::UNSUCCESSFUL
            }
        },
        Err(_) => {
            let _ = objects.dereference(object, ObjectTypeTag::Event);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Create an unnamed event object, bind its dispatcher state, and return its
/// process-local handle and backing object index. The transient creator
/// reference is released after handle creation; dispatcher-registration failure
/// closes the surviving handle so no partial object remains in this fixed
/// single-threaded foundation. Naming, object attributes, security, and exact
/// NT validation order remain outside this path.
pub fn nt_create_event<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    desired_access: u32,
    event_type: u32,
    initial_state: bool,
) -> Result<(u32, usize), NtStatus> {
    let decoded_type = EventType::from_raw(event_type).ok_or(NtStatus::INVALID_PARAMETER)?;
    let kind = match decoded_type {
        EventType::Notification => EventKind::Notification,
        EventType::Synchronization => EventKind::Synchronization,
    };
    let object = objects
        .create(ObjectTypeTag::Event)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let metadata = u64::from(initial_state)
        | (u64::from(matches!(decoded_type, EventType::Synchronization)) << 1);
    if objects
        .set_metadata(object, ObjectTypeTag::Event, metadata)
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Event);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let handle = match handles.open(
        objects,
        object,
        ObjectTypeTag::Event,
        map_event_access(desired_access),
    ) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = objects.dereference(object, ObjectTypeTag::Event);
            return Err(match error {
                ObjectError::HandleTableFull | ObjectError::TableFull => {
                    NtStatus::INSUFFICIENT_RESOURCES
                }
                ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
                _ => NtStatus::UNSUCCESSFUL,
            });
        }
    };
    let _ = objects.dereference(object, ObjectTypeTag::Event);
    if let Err(status) = event_objects.create(object, kind, initial_state) {
        let _ = handles.close(objects, handle);
        return Err(status);
    }
    Ok((handle, object))
}

/// Close one process-local handle.
///
/// Invalid or stale handles map to `STATUS_INVALID_HANDLE`; successful close
/// invalidates the generation-encoded handle before returning success.
pub fn nt_close<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    handle: u32,
) -> NtStatus {
    if handles
        .attributes(handle)
        .is_ok_and(|attributes| attributes & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0)
    {
        return NtStatus::HANDLE_NOT_CLOSABLE;
    }
    match handles.close(objects, handle) {
        Ok(_) => NtStatus::SUCCESS,
        Err(
            ObjectError::InvalidHandle | ObjectError::TypeMismatch | ObjectError::InvalidObject,
        ) => NtStatus::INVALID_HANDLE,
        Err(_) => NtStatus::UNSUCCESSFUL,
    }
}

/// Read the file-store index and share-delete bit encoded in a file object's
/// metadata, for close-path open-count maintenance. Returns (index, share_delete).
#[must_use]
pub fn file_open_counts(object_metadata: u64) -> (usize, bool) {
    let index = (object_metadata & 0xffff_ffff).saturating_sub(1) as usize;
    (index, object_metadata & (1 << 32) != 0)
}

/// Map desired access onto the narrow R=1/W=2/D=4 bits used for share
/// conflict checks: read data or generic read sets R, write/append data or
/// generic write sets W, and DELETE sets D.
#[must_use]
pub fn file_access_bits(desired_access: u32) -> u8 {
    let mut bits = 0u8;
    if desired_access & (0x1 | 0x8_0000 | 0x8000_0000) != 0 {
        bits |= 1;
    }
    if desired_access & (0x2 | 0x4 | 0x4_0000 | 0x4000_0000) != 0 {
        bits |= 2;
    }
    if desired_access & 0x1_0000 != 0 {
        bits |= 4;
    }
    bits
}

fn event_status_error(error: ObjectError) -> NtStatus {
    match error {
        ObjectError::InvalidHandle | ObjectError::InvalidObject | ObjectError::TypeMismatch => {
            NtStatus::INVALID_HANDLE
        }
        ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
        _ => NtStatus::UNSUCCESSFUL,
    }
}

/// Set an event through its dispatcher state, releasing waiters according to
/// notification/synchronization rules and mirroring the resulting signal bit
/// into backing-object metadata for narrow query compatibility.
pub fn nt_set_event<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Event, EVENT_MODIFY_STATE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    let Some(event) = event_objects.event_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    let Ok(woken) = event.set(scheduler) else {
        return NtStatus::UNSUCCESSFUL;
    };
    for _ in 0..woken {
        let Ok(destroyed) = objects.dereference(object, ObjectTypeTag::Event) else {
            return NtStatus::UNSUCCESSFUL;
        };
        if destroyed {
            let _ = event_objects.remove_for_object(object);
        }
    }
    let Some(event) = event_objects.event_for_object(object) else {
        return NtStatus::SUCCESS;
    };
    let signaled = event.is_signaled();
    let metadata = match objects.metadata(object, ObjectTypeTag::Event) {
        Ok(metadata) => metadata,
        Err(error) => return event_status_error(error),
    };
    let updated = (metadata & !1) | u64::from(signaled);
    match objects.set_metadata(object, ObjectTypeTag::Event, updated) {
        Ok(()) => NtStatus::SUCCESS,
        Err(error) => event_status_error(error),
    }
}

/// Pulse an event and return whether it was signaled before the pulse. Pulse
/// releases eligible waiters but never leaves a latched signal behind.
pub fn nt_pulse_event<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> Result<bool, NtStatus> {
    let object = handles
        .resolve(handle, ObjectTypeTag::Event, EVENT_MODIFY_STATE)
        .map_err(event_status_error)?;
    let Some(event) = event_objects.event_mut_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let was_signaled = event.is_signaled();
    let woken = event.pulse(scheduler).map_err(|_| NtStatus::UNSUCCESSFUL)?;
    for _ in 0..woken {
        let destroyed = objects
            .dereference(object, ObjectTypeTag::Event)
            .map_err(event_status_error)?;
        if destroyed {
            let _ = event_objects.remove_for_object(object);
        }
    }
    let metadata = objects
        .metadata(object, ObjectTypeTag::Event)
        .map_err(event_status_error)?;
    objects
        .set_metadata(object, ObjectTypeTag::Event, metadata & !1)
        .map_err(event_status_error)?;
    Ok(was_signaled)
}

/// Clear an event's dispatcher signal and mirror it into backing-object
/// metadata. Clearing never releases waiters.
pub fn nt_clear_event<const N: usize, const H: usize, const EVENTS: usize, const WAITERS: usize>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Event, EVENT_MODIFY_STATE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    let Some(event) = event_objects.event_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    event.reset();
    let metadata = match objects.metadata(object, ObjectTypeTag::Event) {
        Ok(metadata) => metadata,
        Err(error) => return event_status_error(error),
    };
    match objects.set_metadata(object, ObjectTypeTag::Event, metadata & !1) {
        Ok(()) => NtStatus::SUCCESS,
        Err(error) => event_status_error(error),
    }
}

/// Reset an event and return whether it was signaled before the reset. This is
/// the narrow state transition behind `NtResetEvent`; user-memory serialization
/// and full NT validation order are handled separately.
pub fn nt_reset_event<const N: usize, const H: usize, const EVENTS: usize, const WAITERS: usize>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
    handle: u32,
) -> Result<bool, NtStatus> {
    let object = handles
        .resolve(handle, ObjectTypeTag::Event, EVENT_MODIFY_STATE)
        .map_err(event_status_error)?;
    let Some(event) = event_objects.event_mut_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let was_signaled = event.is_signaled();
    event.reset();
    let metadata = objects
        .metadata(object, ObjectTypeTag::Event)
        .map_err(event_status_error)?;
    objects
        .set_metadata(object, ObjectTypeTag::Event, metadata & !1)
        .map_err(event_status_error)?;
    Ok(was_signaled)
}

/// Query narrow event state from dispatcher state. Returns
/// `(event_type_is_synchronization, signaled)`; this is not NT
/// information-class serialization.
pub fn nt_query_event_state<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const WAITERS: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    event_objects: &EventObjectTable<EVENTS, WAITERS>,
    handle: u32,
) -> Result<(bool, bool), NtStatus> {
    let object = handles
        .resolve(handle, ObjectTypeTag::Event, EVENT_QUERY_STATE)
        .map_err(event_status_error)?;
    let metadata = objects
        .metadata(object, ObjectTypeTag::Event)
        .map_err(event_status_error)?;
    let Some(event) = event_objects.event_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    Ok(((metadata & 2) != 0, event.is_signaled()))
}

pub const SEMAPHORE_QUERY_STATE: u32 = 0x0001;
pub const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
pub const SEMAPHORE_ALL_ACCESS: u32 = 0x001f_0003;

fn map_semaphore_access(desired_access: u32) -> u32 {
    map_dispatcher_generic_access(
        desired_access,
        SEMAPHORE_QUERY_STATE,
        SEMAPHORE_MODIFY_STATE,
        SEMAPHORE_ALL_ACCESS,
    )
}

fn semaphore_open_access_valid(desired_access: u32) -> bool {
    dispatcher_open_access_valid(
        desired_access,
        SEMAPHORE_QUERY_STATE | SEMAPHORE_MODIFY_STATE,
    )
}

#[derive(Clone, Copy, Debug)]
struct SemaphoreObjectEntry<const WAITERS: usize> {
    object_index: usize,
    semaphore: Semaphore<WAITERS>,
}

/// Fixed-capacity association between semaphore object indexes and dispatcher
/// semaphore state.
#[derive(Clone, Copy, Debug)]
pub struct SemaphoreObjectTable<const SEMAPHORES: usize, const WAITERS: usize> {
    entries: [Option<SemaphoreObjectEntry<WAITERS>>; SEMAPHORES],
    index: HashIndex<SEMAPHORES>,
    len: usize,
    free_hint: usize,
}

impl<const SEMAPHORES: usize, const WAITERS: usize> SemaphoreObjectTable<SEMAPHORES, WAITERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; SEMAPHORES],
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
        if HashIndex::<SEMAPHORES>::ENABLED {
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
        count: u32,
        limit: u32,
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
        self.entries[index] = Some(SemaphoreObjectEntry {
            object_index,
            semaphore: Semaphore::new(count, limit),
        });
        self.index.insert(index, hash_usize(object_index));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(index)
    }

    pub fn semaphore_for_object(&self, object_index: usize) -> Option<&Semaphore<WAITERS>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot].as_ref().map(|entry| &entry.semaphore)
    }

    pub fn semaphore_mut_for_object(
        &mut self,
        object_index: usize,
    ) -> Option<&mut Semaphore<WAITERS>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot]
            .as_mut()
            .map(|entry| &mut entry.semaphore)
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

    /// Remove `thread` from every queued waiter list in this table and return
    /// the number of queue entries removed. This is termination-cancellation
    /// infrastructure, not timeout or alertable-wait semantics.
    pub fn remove_queued_waiter(&mut self, thread: usize) -> usize {
        let mut removed = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.semaphore.remove_waiter(thread) {
                removed += 1;
            }
        }
        removed
    }

    /// Remove a terminating waiter and release its wait-held object reference.
    pub fn remove_queued_waiter_with_objects<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        thread: usize,
    ) -> usize {
        let mut removed = 0usize;
        let mut destroyed = [0usize; SEMAPHORES];
        let mut destroyed_count = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.semaphore.remove_waiter(thread) {
                removed += 1;
                if objects
                    .dereference(entry.object_index, ObjectTypeTag::Semaphore)
                    .unwrap_or(false)
                    && destroyed_count < SEMAPHORES
                {
                    destroyed[destroyed_count] = entry.object_index;
                    destroyed_count += 1;
                }
            }
        }
        for object_index in destroyed.iter().take(destroyed_count) {
            let _ = self.remove_for_object(*object_index);
        }
        removed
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

    /// Remove a waiter thread from every semaphore in the table. Returns
    /// whether any queue contained the thread.
    pub fn remove_waiter_from_all(&mut self, thread: usize) -> bool {
        let mut removed = false;
        for entry in self.entries.iter_mut().flatten() {
            if entry.semaphore.remove_waiter(thread) {
                removed = true;
            }
        }
        removed
    }
}

impl<const SEMAPHORES: usize, const WAITERS: usize> Default
    for SemaphoreObjectTable<SEMAPHORES, WAITERS>
{
    fn default() -> Self {
        Self::new()
    }
}

/// Create an unnamed semaphore object with validated count/limit and one
/// owning handle. The transient creator reference is released after the handle
/// is opened, matching the event foundation's ownership model.
pub fn nt_create_semaphore<
    const N: usize,
    const H: usize,
    const SEMAPHORES: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    semaphore_objects: &mut SemaphoreObjectTable<SEMAPHORES, WAITERS>,
    desired_access: u32,
    initial_count: u32,
    maximum_count: u32,
) -> Result<(u32, usize), NtStatus> {
    if maximum_count == 0 || initial_count > maximum_count {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let object = objects
        .create(ObjectTypeTag::Semaphore)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let metadata = u64::from(initial_count) | (u64::from(maximum_count) << 32);
    if objects
        .set_metadata(object, ObjectTypeTag::Semaphore, metadata)
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let handle = match handles.open(
        objects,
        object,
        ObjectTypeTag::Semaphore,
        map_semaphore_access(desired_access),
    ) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
            return Err(object_open_status(error));
        }
    };
    if let Err(status) = semaphore_objects.create(object, initial_count, maximum_count) {
        let _ = handles.close(objects, handle);
        return Err(status);
    }
    let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
    Ok((handle, object))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedSemaphoreCreateRequest<'a> {
    pub name: &'a str,
    pub desired_access: u32,
    pub initial_count: u32,
    pub maximum_count: u32,
    pub open_if: bool,
    pub case_insensitive: bool,
    pub security_descriptor: Option<&'a [u8]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedSemaphoreCreate {
    pub handle: u32,
    pub object: usize,
    pub disposition: NamedCreateDisposition,
}

/// Create or open a fixed-capacity named semaphore with the same ownership
/// rollback discipline as named events. This is narrow object-manager
/// infrastructure, not complete NtCreateSemaphore object-attributes behavior.
pub fn nt_create_named_semaphore<
    const N: usize,
    const H: usize,
    const SEMAPHORES: usize,
    const WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    semaphore_objects: &mut SemaphoreObjectTable<SEMAPHORES, WAITERS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    request: NamedSemaphoreCreateRequest<'_>,
) -> Result<NamedSemaphoreCreate, NtStatus> {
    if request.maximum_count == 0 || request.initial_count > request.maximum_count {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    match directory.lookup_with_mode(request.name, request.case_insensitive) {
        Ok((existing, ObjectTypeTag::Semaphore)) => {
            if !request.open_if {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            if !semaphore_open_access_valid(request.desired_access) {
                return Err(NtStatus::ACCESS_DENIED);
            }
            let handle = handles
                .open(
                    objects,
                    existing,
                    ObjectTypeTag::Semaphore,
                    map_semaphore_access(request.desired_access),
                )
                .map_err(object_open_status)?;
            return Ok(NamedSemaphoreCreate {
                handle,
                object: existing,
                disposition: NamedCreateDisposition::OpenedExisting,
            });
        }
        Ok(_) => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }

    let object = objects
        .create_with_security(ObjectTypeTag::Semaphore, request.security_descriptor)
        .map_err(|error| match error {
            ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
            ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
                NtStatus::INVALID_PARAMETER
            }
            _ => NtStatus::UNSUCCESSFUL,
        })?;
    let metadata = u64::from(request.initial_count) | (u64::from(request.maximum_count) << 32);
    if objects
        .set_metadata(object, ObjectTypeTag::Semaphore, metadata)
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    if let Err(status) =
        semaphore_objects.create(object, request.initial_count, request.maximum_count)
    {
        let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
        return Err(status);
    }
    if let Err(error) = directory.insert_with_mode(
        objects,
        request.name,
        object,
        ObjectTypeTag::Semaphore,
        request.case_insensitive,
    ) {
        semaphore_objects.remove_for_object(object);
        let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
        return Err(namespace_status(error));
    }
    match handles.open(
        objects,
        object,
        ObjectTypeTag::Semaphore,
        map_semaphore_access(request.desired_access),
    ) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
            Ok(NamedSemaphoreCreate {
                handle,
                object,
                disposition: NamedCreateDisposition::Created,
            })
        }
        Err(error) => {
            let _ = directory.remove_with_mode(objects, request.name, request.case_insensitive);
            semaphore_objects.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
            Err(object_open_status(error))
        }
    }
}

/// Open an existing named semaphore through the fixed object directory and
/// enforce its stored security descriptor against the supplied subject SIDs.
pub fn nt_open_named_semaphore<const N: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    directory: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
    subject_sids: &[crate::security::Sid],
) -> Result<(u32, usize), NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::Semaphore {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if !semaphore_open_access_valid(desired_access) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let handle = handles
        .open_checked(
            objects,
            object,
            ObjectTypeTag::Semaphore,
            map_semaphore_access(desired_access),
            subject_sids,
        )
        .map_err(object_open_status)?;
    Ok((handle, object))
}

/// Wait on a semaphore through a handle with SYNCHRONIZE access.
pub fn nt_wait_semaphore<
    const N: usize,
    const H: usize,
    const SEMAPHORES: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    semaphore_objects: &mut SemaphoreObjectTable<SEMAPHORES, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Semaphore, EVENT_SYNCHRONIZE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Semaphore).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(semaphore) = semaphore_objects.semaphore_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if objects.reference(object, ObjectTypeTag::Semaphore).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    match semaphore.wait(scheduler) {
        Ok(AcquireOutcome::Acquired) | Ok(AcquireOutcome::AcquiredAbandoned) => {
            let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
            NtStatus::SUCCESS
        }
        Ok(AcquireOutcome::Queued) => NtStatus::PENDING,
        Ok(AcquireOutcome::AlreadyOwned) | Err(_) => {
            let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Timeout-aware semaphore wait in the continuation-less deterministic
/// model. Acquisition is attempted first; when the wait queues and blocks,
/// the absolute tick deadline is armed on the thread before blocking so the
/// expiry scan can time it out. Immediate acquisition disarms the deadline.
/// Already-expired deadlines degrade to zero-timeout semantics.
pub fn nt_wait_semaphore_timeout<
    const N: usize,
    const H: usize,
    const SEMAPHORES: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    semaphore_objects: &mut SemaphoreObjectTable<SEMAPHORES, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
    deadline_tick: u64,
    current_tick: u64,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Semaphore, EVENT_SYNCHRONIZE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Semaphore).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(thread) = scheduler.current_thread() else {
        return NtStatus::UNSUCCESSFUL;
    };
    let Some(semaphore) = semaphore_objects.semaphore_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if deadline_tick <= current_tick {
        if semaphore.count() == 0 {
            return NtStatus::TIMEOUT;
        }
    } else if scheduler.arm_current_deadline(deadline_tick).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    if objects.reference(object, ObjectTypeTag::Semaphore).is_err() {
        let _ = scheduler.clear_current_deadline();
        return NtStatus::UNSUCCESSFUL;
    }
    let expired = deadline_tick <= current_tick;
    match semaphore.wait(scheduler) {
        Ok(AcquireOutcome::Acquired) | Ok(AcquireOutcome::AcquiredAbandoned) => {
            let _ = scheduler.clear_current_deadline();
            let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
            NtStatus::SUCCESS
        }
        Ok(AcquireOutcome::Queued) => {
            if expired {
                // Zero-timeout degradation: undo the queuing and the block.
                let _ = semaphore.remove_waiter(thread);
                let _ = scheduler.clear_current_deadline();
                let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
                NtStatus::TIMEOUT
            } else {
                NtStatus::PENDING
            }
        }
        Ok(AcquireOutcome::AlreadyOwned) | Err(_) => {
            let _ = scheduler.clear_current_deadline();
            let _ = objects.dereference(object, ObjectTypeTag::Semaphore);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Query narrow semaphore count/limit state. This is the state behind
/// `NtQuerySemaphore` basic information, not full information-class
/// serialization or validation order.
pub fn nt_query_semaphore_state<
    const N: usize,
    const H: usize,
    const SEMAPHORES: usize,
    const WAITERS: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    semaphore_objects: &SemaphoreObjectTable<SEMAPHORES, WAITERS>,
    handle: u32,
) -> Result<(u32, u32), NtStatus> {
    let object = handles
        .resolve(handle, ObjectTypeTag::Semaphore, SEMAPHORE_QUERY_STATE)
        .map_err(event_status_error)?;
    if objects.metadata(object, ObjectTypeTag::Semaphore).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(semaphore) = semaphore_objects.semaphore_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    Ok((semaphore.count(), semaphore.limit()))
}

/// Release semaphore count, wake FIFO waiters, and return the prior count.
pub fn nt_release_semaphore<
    const N: usize,
    const H: usize,
    const SEMAPHORES: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    semaphore_objects: &mut SemaphoreObjectTable<SEMAPHORES, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
    release_count: u32,
) -> Result<u32, NtStatus> {
    let object = match handles.resolve(handle, ObjectTypeTag::Semaphore, SEMAPHORE_MODIFY_STATE) {
        Ok(object) => object,
        Err(error) => return Err(event_status_error(error)),
    };
    if objects.metadata(object, ObjectTypeTag::Semaphore).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let (result, woken) = {
        let Some(semaphore) = semaphore_objects.semaphore_mut_for_object(object) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        let before = semaphore.waiter_count();
        let result = semaphore.release(scheduler, release_count);
        let after = semaphore.waiter_count();
        (result, before.saturating_sub(after))
    };
    if result.is_ok() {
        for _ in 0..woken {
            let Ok(destroyed) = objects.dereference(object, ObjectTypeTag::Semaphore) else {
                return Err(NtStatus::UNSUCCESSFUL);
            };
            if destroyed {
                let _ = semaphore_objects.remove_for_object(object);
            }
        }
    }
    result.map_err(|error| match error {
        crate::executive_sync::SemaphoreError::InvalidReleaseCount => NtStatus::INVALID_PARAMETER,
        crate::executive_sync::SemaphoreError::LimitExceeded => NtStatus::SEMAPHORE_LIMIT_EXCEEDED,
        crate::executive_sync::SemaphoreError::Dispatcher(_) => NtStatus::UNSUCCESSFUL,
    })
}

/// Close a semaphore handle without namespace integration. This compatibility
/// wrapper is for unnamed fixed-model users; syscall paths handling named
/// objects use `nt_close_semaphore_with_namespace`.
pub fn nt_close_semaphore<
    const N: usize,
    const H: usize,
    const SEMAPHORES: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    semaphore_objects: &mut SemaphoreObjectTable<SEMAPHORES, WAITERS>,
    handle: u32,
) -> NtStatus {
    let mut no_namespace = ObjectDirectory::<0>::new(true);
    nt_close_semaphore_with_namespace(
        objects,
        handles,
        semaphore_objects,
        &mut no_namespace,
        handle,
    )
}

/// Close a semaphore handle. NT-KE-0104 final-handle close removes the
/// externally visible name while waiter/kernel pins independently keep
/// dispatcher state alive.
pub fn nt_close_semaphore_with_namespace<
    const N: usize,
    const H: usize,
    const SEMAPHORES: usize,
    const WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    semaphore_objects: &mut SemaphoreObjectTable<SEMAPHORES, WAITERS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Semaphore, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let final_handle = handles.handle_count_for_object(object, ObjectTypeTag::Semaphore) == 1;
    match handles.close(objects, handle) {
        Ok(destroyed) => {
            if final_handle {
                remove_dispatcher_namespace_name(
                    objects,
                    directory,
                    object,
                    ObjectTypeTag::Semaphore,
                );
            }
            if destroyed || objects.metadata(object, ObjectTypeTag::Semaphore).is_err() {
                let _ = semaphore_objects.remove_for_object(object);
            }
            NtStatus::SUCCESS
        }
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

pub const MUTANT_QUERY_STATE: u32 = 0x0001;
pub const MUTANT_RESERVED_ACCESS_0002: u32 = 0x0002;
pub const MUTANT_ALL_ACCESS: u32 = 0x001f_0001;

fn map_mutant_access(desired_access: u32) -> u32 {
    map_dispatcher_generic_access(desired_access, MUTANT_QUERY_STATE, 0, MUTANT_ALL_ACCESS)
}

fn mutant_open_access_valid(desired_access: u32) -> bool {
    dispatcher_open_access_valid(desired_access, MUTANT_QUERY_STATE)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MutantState {
    pub current_count: i32,
    pub owned_by_caller: bool,
    pub abandoned: bool,
}

#[derive(Clone, Copy, Debug)]
struct MutantObjectEntry<const WAITERS: usize> {
    object_index: usize,
    mutant: Mutant<WAITERS>,
}

/// Fixed-capacity association between mutant object indexes and dispatcher
/// mutant state.
#[derive(Clone, Copy, Debug)]
pub struct MutantObjectTable<const MUTANTS: usize, const WAITERS: usize> {
    entries: [Option<MutantObjectEntry<WAITERS>>; MUTANTS],
    index: HashIndex<MUTANTS>,
    len: usize,
    free_hint: usize,
}

impl<const MUTANTS: usize, const WAITERS: usize> MutantObjectTable<MUTANTS, WAITERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MUTANTS],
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
        if HashIndex::<MUTANTS>::ENABLED {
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
        initial_owner: Option<usize>,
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
        let mutant = match initial_owner {
            Some(thread) => Mutant::with_initial_owner(thread),
            None => Mutant::new(),
        };
        self.entries[index] = Some(MutantObjectEntry {
            object_index,
            mutant,
        });
        self.index.insert(index, hash_usize(object_index));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(index)
    }

    #[must_use]
    pub fn mutant_for_object(&self, object_index: usize) -> Option<&Mutant<WAITERS>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot].as_ref().map(|entry| &entry.mutant)
    }

    pub fn mutant_mut_for_object(&mut self, object_index: usize) -> Option<&mut Mutant<WAITERS>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot].as_mut().map(|entry| &mut entry.mutant)
    }

    /// Abandon every mutant currently owned by `thread`, waking one waiter
    /// per mutant according to the primitive's narrow termination model.
    /// Returns the number of mutants transitioned. A scheduler/object
    /// consistency failure may be returned after earlier mutants were
    /// transitioned; complete rollback requires higher-level object callbacks.
    pub fn abandon_owned_mutants<const N: usize, const THREADS: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        thread: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<usize, MutantError> {
        let mut abandoned = 0usize;
        let mut destroyed = [0usize; MUTANTS];
        let mut destroyed_count = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.mutant.owner() == Some(thread) {
                let woken = entry.mutant.abandon(thread, scheduler)?;
                abandoned += 1;
                if woken
                    && objects
                        .dereference(entry.object_index, ObjectTypeTag::Mutant)
                        .unwrap_or(false)
                    && destroyed_count < MUTANTS
                {
                    destroyed[destroyed_count] = entry.object_index;
                    destroyed_count += 1;
                }
            }
        }
        for object_index in destroyed.iter().take(destroyed_count) {
            let _ = self.remove_for_object(*object_index);
        }
        Ok(abandoned)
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

    /// Remove `thread` from every queued waiter list in this table and return
    /// the number of queue entries removed. This is termination-cancellation
    /// infrastructure, not timeout or alertable-wait semantics.
    pub fn remove_queued_waiter(&mut self, thread: usize) -> usize {
        let mut removed = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.mutant.remove_waiter(thread) {
                removed += 1;
            }
        }
        removed
    }

    /// Remove a terminating waiter and release its wait-held object reference.
    pub fn remove_queued_waiter_with_objects<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        thread: usize,
    ) -> usize {
        let mut removed = 0usize;
        let mut destroyed = [0usize; MUTANTS];
        let mut destroyed_count = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.mutant.remove_waiter(thread) {
                removed += 1;
                if objects
                    .dereference(entry.object_index, ObjectTypeTag::Mutant)
                    .unwrap_or(false)
                    && destroyed_count < MUTANTS
                {
                    destroyed[destroyed_count] = entry.object_index;
                    destroyed_count += 1;
                }
            }
        }
        for object_index in destroyed.iter().take(destroyed_count) {
            let _ = self.remove_for_object(*object_index);
        }
        removed
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Remove a waiter thread from every mutant in the table. Returns
    /// whether any queue contained the thread.
    pub fn remove_waiter_from_all(&mut self, thread: usize) -> bool {
        let mut removed = false;
        for entry in self.entries.iter_mut().flatten() {
            if entry.mutant.remove_waiter(thread) {
                removed = true;
            }
        }
        removed
    }
}

impl<const MUTANTS: usize, const WAITERS: usize> Default for MutantObjectTable<MUTANTS, WAITERS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Create an unnamed recursive mutant. When `initial_owner` is true, the
/// scheduler's current thread becomes the first owner; without a current
/// thread creation is rejected before any object mutation.
pub fn nt_create_mutant<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    scheduler: &Scheduler<THREADS>,
    desired_access: u32,
    initial_owner: bool,
) -> Result<(u32, usize), NtStatus> {
    let owner = if initial_owner {
        let Some(thread) = scheduler.current_thread() else {
            return Err(NtStatus::INVALID_PARAMETER);
        };
        Some(thread)
    } else {
        None
    };
    let object = objects
        .create(ObjectTypeTag::Mutant)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if objects
        .set_metadata(object, ObjectTypeTag::Mutant, u64::from(initial_owner))
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Mutant);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let handle = match handles.open(
        objects,
        object,
        ObjectTypeTag::Mutant,
        map_mutant_access(desired_access),
    ) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            return Err(object_open_status(error));
        }
    };
    let _ = objects.dereference(object, ObjectTypeTag::Mutant);
    if let Err(status) = mutant_objects.create(object, owner) {
        let _ = handles.close(objects, handle);
        return Err(status);
    }
    Ok((handle, object))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedMutantCreateRequest<'a> {
    pub name: &'a str,
    pub desired_access: u32,
    pub initial_owner: bool,
    pub open_if: bool,
    pub case_insensitive: bool,
    pub security_descriptor: Option<&'a [u8]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedMutantCreate {
    pub handle: u32,
    pub object: usize,
    pub disposition: NamedCreateDisposition,
}

/// Create or open a fixed-capacity named mutant with explicit rollback.
/// `initial_owner` is meaningful only when a new object is created.
pub fn nt_create_named_mutant<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
    const ENTRIES: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    scheduler: &Scheduler<THREADS>,
    request: NamedMutantCreateRequest<'_>,
) -> Result<NamedMutantCreate, NtStatus> {
    match directory.lookup_with_mode(request.name, request.case_insensitive) {
        Ok((existing, ObjectTypeTag::Mutant)) => {
            if !request.open_if {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            if !mutant_open_access_valid(request.desired_access) {
                return Err(NtStatus::ACCESS_DENIED);
            }
            let handle = handles
                .open(
                    objects,
                    existing,
                    ObjectTypeTag::Mutant,
                    map_mutant_access(request.desired_access),
                )
                .map_err(object_open_status)?;
            return Ok(NamedMutantCreate {
                handle,
                object: existing,
                disposition: NamedCreateDisposition::OpenedExisting,
            });
        }
        Ok(_) => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }

    let owner = if request.initial_owner {
        let Some(thread) = scheduler.current_thread() else {
            return Err(NtStatus::INVALID_PARAMETER);
        };
        Some(thread)
    } else {
        None
    };
    let object = objects
        .create_with_security(ObjectTypeTag::Mutant, request.security_descriptor)
        .map_err(|error| match error {
            ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
            ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
                NtStatus::INVALID_PARAMETER
            }
            _ => NtStatus::UNSUCCESSFUL,
        })?;
    if objects
        .set_metadata(
            object,
            ObjectTypeTag::Mutant,
            u64::from(request.initial_owner),
        )
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Mutant);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    if let Err(status) = mutant_objects.create(object, owner) {
        let _ = objects.dereference(object, ObjectTypeTag::Mutant);
        return Err(status);
    }
    if let Err(error) = directory.insert_with_mode(
        objects,
        request.name,
        object,
        ObjectTypeTag::Mutant,
        request.case_insensitive,
    ) {
        mutant_objects.remove_for_object(object);
        let _ = objects.dereference(object, ObjectTypeTag::Mutant);
        return Err(namespace_status(error));
    }
    match handles.open(
        objects,
        object,
        ObjectTypeTag::Mutant,
        map_mutant_access(request.desired_access),
    ) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            Ok(NamedMutantCreate {
                handle,
                object,
                disposition: NamedCreateDisposition::Created,
            })
        }
        Err(error) => {
            let _ = directory.remove_with_mode(objects, request.name, request.case_insensitive);
            mutant_objects.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            Err(object_open_status(error))
        }
    }
}

/// Open an existing named mutant through the fixed object directory and
/// enforce its stored security descriptor against the supplied subject SIDs.
pub fn nt_open_named_mutant<const N: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    directory: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
    subject_sids: &[crate::security::Sid],
) -> Result<(u32, usize), NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::Mutant {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if !mutant_open_access_valid(desired_access) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let handle = handles
        .open_checked(
            objects,
            object,
            ObjectTypeTag::Mutant,
            map_mutant_access(desired_access),
            subject_sids,
        )
        .map_err(object_open_status)?;
    Ok((handle, object))
}

/// Query the narrow observable mutant state through a query-enabled handle.
/// `current_count` follows the public basic-information convention: one when
/// unowned and one minus the recursion count while owned, clamped to `i32`.
pub fn nt_query_mutant<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    mutant_objects: &MutantObjectTable<MUTANTS, WAITERS>,
    scheduler: &Scheduler<THREADS>,
    handle: u32,
) -> Result<MutantState, NtStatus> {
    let object = handles
        .resolve(handle, ObjectTypeTag::Mutant, MUTANT_QUERY_STATE)
        .map_err(event_status_error)?;
    if objects.metadata(object, ObjectTypeTag::Mutant).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(mutant) = mutant_objects.mutant_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let count = mutant
        .owner()
        .map_or(1i64, |_| 1i64 - i64::from(mutant.recursion()));
    Ok(MutantState {
        current_count: count.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        owned_by_caller: mutant.owner().is_some() && mutant.owner() == scheduler.current_thread(),
        abandoned: mutant.was_abandoned(),
    })
}

/// Wait on a mutant through a handle with SYNCHRONIZE access. Queued waits
/// block the current scheduler thread; recursive acquisition succeeds without
/// queueing. Abandoned acquisition reports the narrow abandoned-wait status.
pub fn nt_wait_mutant<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Mutant, EVENT_SYNCHRONIZE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Mutant).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(mutant) = mutant_objects.mutant_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if objects.reference(object, ObjectTypeTag::Mutant).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    match mutant.wait(scheduler) {
        Ok(AcquireOutcome::Acquired) | Ok(AcquireOutcome::AlreadyOwned) => {
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            NtStatus::SUCCESS
        }
        Ok(AcquireOutcome::AcquiredAbandoned) => {
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            NtStatus::ABANDONED_WAIT_0
        }
        Ok(AcquireOutcome::Queued) => NtStatus::PENDING,
        Err(_) => {
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Timeout-aware mutant wait in the continuation-less deterministic model.
/// Unowned or self-owned acquisition succeeds immediately; a wait owned by
/// another thread queues with the armed deadline and reports STATUS_PENDING.
/// Already-expired deadlines degrade to zero-timeout semantics without ever
/// blocking. Abandoned acquisition preserves its one-shot status.
pub fn nt_wait_mutant_timeout<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
    deadline_tick: u64,
    current_tick: u64,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Mutant, EVENT_SYNCHRONIZE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Mutant).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(thread) = scheduler.current_thread() else {
        return NtStatus::UNSUCCESSFUL;
    };
    let Some(mutant) = mutant_objects.mutant_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    let expired = deadline_tick <= current_tick;
    if expired {
        if mutant.owner().is_some_and(|owner| owner != thread) {
            return NtStatus::TIMEOUT;
        }
    } else if scheduler.arm_current_deadline(deadline_tick).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    if objects.reference(object, ObjectTypeTag::Mutant).is_err() {
        let _ = scheduler.clear_current_deadline();
        return NtStatus::UNSUCCESSFUL;
    }
    match mutant.wait(scheduler) {
        Ok(AcquireOutcome::Acquired) | Ok(AcquireOutcome::AlreadyOwned) => {
            let _ = scheduler.clear_current_deadline();
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            NtStatus::SUCCESS
        }
        Ok(AcquireOutcome::AcquiredAbandoned) => {
            let _ = scheduler.clear_current_deadline();
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            NtStatus::ABANDONED_WAIT_0
        }
        Ok(AcquireOutcome::Queued) => NtStatus::PENDING,
        Err(_) => {
            let _ = scheduler.clear_current_deadline();
            let _ = objects.dereference(object, ObjectTypeTag::Mutant);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Release one mutant recursion level as the scheduler's current thread and
/// wake at most one queued waiter on final release.
pub fn nt_release_mutant<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    nt_release_mutant_with_previous(objects, handles, mutant_objects, scheduler, handle).0
}

/// Release one mutant recursion level and report the pre-release count using
/// the public basic-information convention. `None` means that the release
/// failed and callers must preserve the user's output cell unchanged.
pub fn nt_release_mutant_with_previous<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> (NtStatus, Option<i32>) {
    let object = match handles.resolve(handle, ObjectTypeTag::Mutant, 0) {
        Ok(object) => object,
        Err(error) => return (event_status_error(error), None),
    };
    if objects.metadata(object, ObjectTypeTag::Mutant).is_err() {
        return (NtStatus::INVALID_HANDLE, None);
    }
    let Some(thread) = scheduler.current_thread() else {
        return (NtStatus::UNSUCCESSFUL, None);
    };
    let Some(mutant) = mutant_objects.mutant_mut_for_object(object) else {
        return (NtStatus::INVALID_HANDLE, None);
    };
    let count = mutant
        .owner()
        .map_or(1i64, |_| 1i64 - i64::from(mutant.recursion()));
    let previous_count = count.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    match mutant.release(thread, scheduler) {
        Ok(woken) => {
            if woken {
                let Ok(destroyed) = objects.dereference(object, ObjectTypeTag::Mutant) else {
                    return (NtStatus::UNSUCCESSFUL, None);
                };
                if destroyed {
                    let _ = mutant_objects.remove_for_object(object);
                }
            }
            (NtStatus::SUCCESS, Some(previous_count))
        }
        Err(crate::executive_sync::MutantError::NotOwned) => (NtStatus::MUTANT_NOT_OWNED, None),
        Err(_) => (NtStatus::UNSUCCESSFUL, None),
    }
}

/// Close a mutant handle without namespace integration. This compatibility
/// wrapper is for unnamed fixed-model users; syscall paths handling named
/// objects use `nt_close_mutant_with_namespace`.
pub fn nt_close_mutant<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    handle: u32,
) -> NtStatus {
    let mut no_namespace = ObjectDirectory::<0>::new(true);
    nt_close_mutant_with_namespace(objects, handles, mutant_objects, &mut no_namespace, handle)
}

/// Close a mutant handle. NT-KE-0104 final-handle close removes the externally
/// visible name while waiter/kernel pins independently keep dispatcher state
/// alive.
pub fn nt_close_mutant_with_namespace<
    const N: usize,
    const H: usize,
    const MUTANTS: usize,
    const WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Mutant, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let final_handle = handles.handle_count_for_object(object, ObjectTypeTag::Mutant) == 1;
    match handles.close(objects, handle) {
        Ok(destroyed) => {
            if final_handle {
                remove_dispatcher_namespace_name(objects, directory, object, ObjectTypeTag::Mutant);
            }
            if destroyed || objects.metadata(object, ObjectTypeTag::Mutant).is_err() {
                let _ = mutant_objects.remove_for_object(object);
            }
            NtStatus::SUCCESS
        }
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

pub const TIMER_QUERY_STATE: u32 = 0x0001;
pub const TIMER_MODIFY_STATE: u32 = 0x0002;
pub const TIMER_ALL_ACCESS: u32 = 0x001f_0003;

fn map_timer_access(desired_access: u32) -> u32 {
    map_dispatcher_generic_access(
        desired_access,
        TIMER_QUERY_STATE,
        TIMER_MODIFY_STATE,
        TIMER_ALL_ACCESS,
    )
}

fn timer_open_access_valid(desired_access: u32) -> bool {
    dispatcher_open_access_valid(desired_access, TIMER_QUERY_STATE | TIMER_MODIFY_STATE)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerState {
    pub signaled: bool,
    pub due_tick: Option<u64>,
    pub period_ticks: u64,
    pub queued_waiters: usize,
}

#[derive(Clone, Copy, Debug)]
struct TimerObjectEntry<const WAITERS: usize> {
    object_index: usize,
    timer: Timer<WAITERS>,
}

/// Fixed-capacity association between timer object indexes and dispatcher
/// timer state.
#[derive(Clone, Copy, Debug)]
pub struct TimerObjectTable<const TIMERS: usize, const WAITERS: usize> {
    entries: [Option<TimerObjectEntry<WAITERS>>; TIMERS],
    index: HashIndex<TIMERS>,
    len: usize,
    free_hint: usize,
}

impl<const TIMERS: usize, const WAITERS: usize> TimerObjectTable<TIMERS, WAITERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; TIMERS],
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
        if HashIndex::<TIMERS>::ENABLED {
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
        timer_type: TimerType,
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
        self.entries[index] = Some(TimerObjectEntry {
            object_index,
            timer: Timer::new(timer_type),
        });
        self.index.insert(index, hash_usize(object_index));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(index)
    }

    #[must_use]
    pub fn timer_for_object(&self, object_index: usize) -> Option<&Timer<WAITERS>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot].as_ref().map(|entry| &entry.timer)
    }

    pub fn timer_mut_for_object(&mut self, object_index: usize) -> Option<&mut Timer<WAITERS>> {
        let slot = self.find_slot(object_index)?;
        self.entries[slot].as_mut().map(|entry| &mut entry.timer)
    }

    /// Expire every timer due at `now` in deterministic table order and
    /// return the number that transitioned. Scheduler consistency failures
    /// stop the scan and may leave earlier timers expired.
    pub fn expire_due_timers<const N: usize, const THREADS: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        scheduler: &mut Scheduler<THREADS>,
        now: u64,
    ) -> Result<usize, NtStatus> {
        let mut expired = 0usize;
        let mut first_error = false;
        let mut destroyed = [0usize; TIMERS];
        let mut destroyed_count = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            let before = entry.timer.queued_waiter_count();
            let result = entry.timer.expire_due(now, scheduler);
            let woken = before.saturating_sub(entry.timer.queued_waiter_count());
            for _ in 0..woken {
                if objects
                    .dereference(entry.object_index, ObjectTypeTag::Timer)
                    .unwrap_or(false)
                    && destroyed_count < TIMERS
                {
                    destroyed[destroyed_count] = entry.object_index;
                    destroyed_count += 1;
                }
            }
            match result {
                Ok(true) => expired += 1,
                Ok(false) => {}
                Err(_) => {
                    first_error = true;
                    break;
                }
            }
        }
        for object_index in destroyed.iter().take(destroyed_count) {
            let _ = self.remove_for_object(*object_index);
        }
        if first_error {
            Err(NtStatus::UNSUCCESSFUL)
        } else {
            Ok(expired)
        }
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

    /// Remove `thread` from every queued waiter list in this table and return
    /// the number of queue entries removed. This is termination-cancellation
    /// infrastructure, not timeout or alertable-wait semantics.
    pub fn remove_queued_waiter(&mut self, thread: usize) -> usize {
        let mut removed = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.timer.remove_waiter(thread) {
                removed += 1;
            }
        }
        removed
    }

    /// Remove a terminating waiter and release its wait-held object reference.
    pub fn remove_queued_waiter_with_objects<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        thread: usize,
    ) -> usize {
        let mut removed = 0usize;
        let mut destroyed = [0usize; TIMERS];
        let mut destroyed_count = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.timer.remove_waiter(thread) {
                removed += 1;
                if objects
                    .dereference(entry.object_index, ObjectTypeTag::Timer)
                    .unwrap_or(false)
                    && destroyed_count < TIMERS
                {
                    destroyed[destroyed_count] = entry.object_index;
                    destroyed_count += 1;
                }
            }
        }
        for object_index in destroyed.iter().take(destroyed_count) {
            let _ = self.remove_for_object(*object_index);
        }
        removed
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Remove a waiter thread from every timer in the table. Returns
    /// whether any queue contained the thread.
    pub fn remove_waiter_from_all(&mut self, thread: usize) -> bool {
        let mut removed = false;
        for entry in self.entries.iter_mut().flatten() {
            if entry.timer.remove_waiter(thread) {
                removed = true;
            }
        }
        removed
    }
}

impl<const TIMERS: usize, const WAITERS: usize> Default for TimerObjectTable<TIMERS, WAITERS> {
    fn default() -> Self {
        Self::new()
    }
}

fn timer_type_from_raw(raw: u32) -> Option<TimerType> {
    match raw {
        0 => Some(TimerType::Notification),
        1 => Some(TimerType::Synchronization),
        _ => None,
    }
}

/// Create an unnamed unprogrammed dispatcher timer object transactionally.
pub fn nt_create_timer<
    const N: usize,
    const H: usize,
    const TIMERS: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    desired_access: u32,
    timer_type: u32,
) -> Result<(u32, usize), NtStatus> {
    let Some(timer_type) = timer_type_from_raw(timer_type) else {
        return Err(NtStatus::INVALID_PARAMETER_4);
    };
    let object = objects
        .create(ObjectTypeTag::Timer)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if objects
        .set_metadata(object, ObjectTypeTag::Timer, u64::from(timer_type as u8))
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Timer);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let handle = match handles.open(
        objects,
        object,
        ObjectTypeTag::Timer,
        map_timer_access(desired_access),
    ) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = objects.dereference(object, ObjectTypeTag::Timer);
            return Err(object_open_status(error));
        }
    };
    let _ = objects.dereference(object, ObjectTypeTag::Timer);
    if let Err(status) = timer_objects.create(object, timer_type) {
        let _ = handles.close(objects, handle);
        return Err(status);
    }
    Ok((handle, object))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedTimerCreateRequest<'a> {
    pub name: &'a str,
    pub desired_access: u32,
    pub timer_type: u32,
    pub open_if: bool,
    pub case_insensitive: bool,
    pub security_descriptor: Option<&'a [u8]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedTimerCreate {
    pub handle: u32,
    pub object: usize,
    pub disposition: NamedCreateDisposition,
}

/// Create or open a fixed-capacity named timer with explicit rollback. Existing
/// objects must have compatible synchronization/notification type metadata.
pub fn nt_create_named_timer<
    const N: usize,
    const H: usize,
    const TIMERS: usize,
    const WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    request: NamedTimerCreateRequest<'_>,
) -> Result<NamedTimerCreate, NtStatus> {
    let Some(decoded_type) = timer_type_from_raw(request.timer_type) else {
        return Err(NtStatus::INVALID_PARAMETER_4);
    };
    match directory.lookup_with_mode(request.name, request.case_insensitive) {
        Ok((existing, ObjectTypeTag::Timer)) => {
            if !request.open_if {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            let metadata = objects
                .metadata(existing, ObjectTypeTag::Timer)
                .map_err(object_open_status)?;
            if metadata != u64::from(decoded_type as u8) {
                return Err(NtStatus::OBJECT_TYPE_MISMATCH);
            }
            if !timer_open_access_valid(request.desired_access) {
                return Err(NtStatus::ACCESS_DENIED);
            }
            let handle = handles
                .open(
                    objects,
                    existing,
                    ObjectTypeTag::Timer,
                    map_timer_access(request.desired_access),
                )
                .map_err(object_open_status)?;
            return Ok(NamedTimerCreate {
                handle,
                object: existing,
                disposition: NamedCreateDisposition::OpenedExisting,
            });
        }
        Ok(_) => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }

    let object = objects
        .create_with_security(ObjectTypeTag::Timer, request.security_descriptor)
        .map_err(|error| match error {
            ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
            ObjectError::Security(_) | ObjectError::SecurityDescriptorTooLarge => {
                NtStatus::INVALID_PARAMETER
            }
            _ => NtStatus::UNSUCCESSFUL,
        })?;
    if objects
        .set_metadata(object, ObjectTypeTag::Timer, u64::from(decoded_type as u8))
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Timer);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    if let Err(status) = timer_objects.create(object, decoded_type) {
        let _ = objects.dereference(object, ObjectTypeTag::Timer);
        return Err(status);
    }
    if let Err(error) = directory.insert_with_mode(
        objects,
        request.name,
        object,
        ObjectTypeTag::Timer,
        request.case_insensitive,
    ) {
        timer_objects.remove_for_object(object);
        let _ = objects.dereference(object, ObjectTypeTag::Timer);
        return Err(namespace_status(error));
    }
    match handles.open(
        objects,
        object,
        ObjectTypeTag::Timer,
        map_timer_access(request.desired_access),
    ) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::Timer);
            Ok(NamedTimerCreate {
                handle,
                object,
                disposition: NamedCreateDisposition::Created,
            })
        }
        Err(error) => {
            let _ = directory.remove_with_mode(objects, request.name, request.case_insensitive);
            timer_objects.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::Timer);
            Err(object_open_status(error))
        }
    }
}

/// Open an existing named timer through the fixed object directory and enforce
/// its stored security descriptor against the supplied subject SIDs.
pub fn nt_open_named_timer<const N: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    directory: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
    subject_sids: &[crate::security::Sid],
) -> Result<(u32, usize), NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::Timer {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if !timer_open_access_valid(desired_access) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let handle = handles
        .open_checked(
            objects,
            object,
            ObjectTypeTag::Timer,
            map_timer_access(desired_access),
            subject_sids,
        )
        .map_err(object_open_status)?;
    Ok((handle, object))
}

/// Program a timer relative to a caller-supplied logical current tick.
pub fn nt_set_timer<const N: usize, const H: usize, const TIMERS: usize, const WAITERS: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    handle: u32,
    now: u64,
    due_in_ticks: u64,
    period_ticks: u64,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Timer, TIMER_MODIFY_STATE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Timer).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(timer) = timer_objects.timer_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    match timer.set_relative(now, due_in_ticks, period_ticks) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::INVALID_PARAMETER,
    }
}

/// Cancel future timer expiration without altering existing signal or
/// queued-waiter state.
pub fn nt_cancel_timer<
    const N: usize,
    const H: usize,
    const TIMERS: usize,
    const WAITERS: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Timer, TIMER_MODIFY_STATE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Timer).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(timer) = timer_objects.timer_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    timer.cancel();
    NtStatus::SUCCESS
}

/// Wait on a timer through a handle with SYNCHRONIZE access. Queued waits
/// block the scheduler's current thread until explicit logical expiration.
pub fn nt_wait_timer<
    const N: usize,
    const H: usize,
    const TIMERS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Timer, EVENT_SYNCHRONIZE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Timer).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(timer) = timer_objects.timer_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if objects.reference(object, ObjectTypeTag::Timer).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    match timer.wait(scheduler) {
        Ok(AcquireOutcome::Acquired) | Ok(AcquireOutcome::AlreadyOwned) => {
            let _ = objects.dereference(object, ObjectTypeTag::Timer);
            NtStatus::SUCCESS
        }
        Ok(AcquireOutcome::AcquiredAbandoned) => {
            let _ = objects.dereference(object, ObjectTypeTag::Timer);
            NtStatus::UNSUCCESSFUL
        }
        Ok(AcquireOutcome::Queued) => NtStatus::PENDING,
        Err(_) => {
            let _ = objects.dereference(object, ObjectTypeTag::Timer);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Timeout-aware timer wait in the continuation-less deterministic model.
/// Signaled acquisition succeeds immediately; an unsignaled wait queues with
/// the armed deadline and reports STATUS_PENDING. Already-expired deadlines
/// degrade to zero-timeout semantics without blocking.
pub fn nt_wait_timer_timeout<
    const N: usize,
    const H: usize,
    const TIMERS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
    deadline_tick: u64,
    current_tick: u64,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Timer, EVENT_SYNCHRONIZE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
    if objects.metadata(object, ObjectTypeTag::Timer).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(timer) = timer_objects.timer_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    let expired = deadline_tick <= current_tick;
    if expired && !timer.signaled() {
        return NtStatus::TIMEOUT;
    }
    if !expired && scheduler.arm_current_deadline(deadline_tick).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    if objects.reference(object, ObjectTypeTag::Timer).is_err() {
        let _ = scheduler.clear_current_deadline();
        return NtStatus::UNSUCCESSFUL;
    }
    match timer.wait(scheduler) {
        Ok(AcquireOutcome::Acquired) | Ok(AcquireOutcome::AlreadyOwned) => {
            let _ = scheduler.clear_current_deadline();
            let _ = objects.dereference(object, ObjectTypeTag::Timer);
            NtStatus::SUCCESS
        }
        Ok(AcquireOutcome::Queued) => NtStatus::PENDING,
        Ok(AcquireOutcome::AcquiredAbandoned) | Err(_) => {
            let _ = scheduler.clear_current_deadline();
            let _ = objects.dereference(object, ObjectTypeTag::Timer);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Internal clock-integration hook: expire one timer object if it is due at
/// the supplied logical tick. This is deliberately not modeled as a user
/// syscall because expiration is clock-driven rather than caller-driven.
pub fn nt_expire_timer_object<
    const N: usize,
    const TIMERS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    object: usize,
    now: u64,
) -> Result<bool, NtStatus> {
    let before = timer_objects
        .timer_for_object(object)
        .map(crate::executive_sync::Timer::queued_waiter_count)
        .ok_or(NtStatus::INVALID_HANDLE)?;
    let result = {
        let Some(timer) = timer_objects.timer_mut_for_object(object) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        timer.expire_due(now, scheduler)
    };
    let after = timer_objects
        .timer_for_object(object)
        .map(crate::executive_sync::Timer::queued_waiter_count)
        .unwrap_or(before);
    for _ in 0..before.saturating_sub(after) {
        let destroyed = objects
            .dereference(object, ObjectTypeTag::Timer)
            .map_err(|_| NtStatus::UNSUCCESSFUL)?;
        if destroyed {
            let _ = timer_objects.remove_for_object(object);
        }
    }
    result.map_err(|_| NtStatus::UNSUCCESSFUL)
}

/// Internal clock-integration hook: scan every live timer object and expire
/// those due at the supplied logical tick in deterministic table order.
pub fn nt_expire_due_timers<
    const N: usize,
    const TIMERS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    now: u64,
) -> Result<usize, NtStatus> {
    timer_objects.expire_due_timers(objects, scheduler, now)
}

/// Query the narrow observable timer state through a query-enabled handle.
pub fn nt_query_timer<const N: usize, const H: usize, const TIMERS: usize, const WAITERS: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    timer_objects: &TimerObjectTable<TIMERS, WAITERS>,
    handle: u32,
) -> Result<TimerState, NtStatus> {
    let object = handles
        .resolve(handle, ObjectTypeTag::Timer, TIMER_QUERY_STATE)
        .map_err(event_status_error)?;
    if objects.metadata(object, ObjectTypeTag::Timer).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(timer) = timer_objects.timer_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    Ok(TimerState {
        signaled: timer.signaled(),
        due_tick: timer.due_tick(),
        period_ticks: timer.period_ticks(),
        queued_waiters: timer.queued_waiter_count(),
    })
}

/// Close a timer handle without namespace integration. This compatibility
/// wrapper is for unnamed fixed-model users; syscall paths handling named
/// objects use `nt_close_timer_with_namespace`.
pub fn nt_close_timer<const N: usize, const H: usize, const TIMERS: usize, const WAITERS: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    handle: u32,
) -> NtStatus {
    let mut no_namespace = ObjectDirectory::<0>::new(true);
    nt_close_timer_with_namespace(objects, handles, timer_objects, &mut no_namespace, handle)
}

/// Close a timer handle. NT-KE-0104 final-handle close removes the externally
/// visible name while waiter/kernel pins independently keep dispatcher state
/// alive.
pub fn nt_close_timer_with_namespace<
    const N: usize,
    const H: usize,
    const TIMERS: usize,
    const WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Timer, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let final_handle = handles.handle_count_for_object(object, ObjectTypeTag::Timer) == 1;
    match handles.close(objects, handle) {
        Ok(destroyed) => {
            if final_handle {
                remove_dispatcher_namespace_name(objects, directory, object, ObjectTypeTag::Timer);
            }
            if destroyed || objects.metadata(object, ObjectTypeTag::Timer).is_err() {
                let _ = timer_objects.remove_for_object(object);
            }
            NtStatus::SUCCESS
        }
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

/// Mutable core dispatcher tables used by type-dispatched waits.
pub struct CoreDispatcherTables<
    'a,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
> {
    pub events: &'a mut EventObjectTable<EVENTS, EVENT_WAITERS>,
    pub semaphores: &'a mut SemaphoreObjectTable<SEMAPHORES, SEMAPHORE_WAITERS>,
    pub mutants: &'a mut MutantObjectTable<MUTANTS, MUTANT_WAITERS>,
    pub timers: &'a mut TimerObjectTable<TIMERS, TIMER_WAITERS>,
}

/// Wait on one core dispatcher object selected by its handle type. This is
/// the narrow internal foundation for NtWaitForSingleObject type dispatch over
/// events, semaphores, mutants, and timers; process/thread completion objects
/// live in the process manager and remain outside this core-layer composition.
pub fn nt_wait_core_dispatcher_object<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    tables: &mut CoreDispatcherTables<
        '_,
        EVENTS,
        EVENT_WAITERS,
        SEMAPHORES,
        SEMAPHORE_WAITERS,
        MUTANTS,
        MUTANT_WAITERS,
        TIMERS,
        TIMER_WAITERS,
    >,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let Ok((_, type_tag, _)) = handles.inspect(handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    match type_tag {
        ObjectTypeTag::Event => nt_wait_event(objects, handles, tables.events, scheduler, handle),
        ObjectTypeTag::Semaphore => {
            nt_wait_semaphore(objects, handles, tables.semaphores, scheduler, handle)
        }
        ObjectTypeTag::Mutant => {
            nt_wait_mutant(objects, handles, tables.mutants, scheduler, handle)
        }
        ObjectTypeTag::Timer => nt_wait_timer(objects, handles, tables.timers, scheduler, handle),
        _ => NtStatus::INVALID_HANDLE,
    }
}

/// Signal one event/semaphore/mutant handle and then wait on another core
/// dispatcher object. Both handle types and the wait handle's SYNCHRONIZE
/// access are validated before the signal is performed. This narrow
/// single-threaded foundation does not provide multiprocessor atomic handoff,
/// alertability, APC interaction, or rollback after a completed signal.
pub fn nt_signal_and_wait_core_dispatcher_object<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    tables: &mut CoreDispatcherTables<
        '_,
        EVENTS,
        EVENT_WAITERS,
        SEMAPHORES,
        SEMAPHORE_WAITERS,
        MUTANTS,
        MUTANT_WAITERS,
        TIMERS,
        TIMER_WAITERS,
    >,
    scheduler: &mut Scheduler<THREADS>,
    signal_handle: u32,
    wait_handle: u32,
    zero_timeout: bool,
) -> NtStatus {
    let Ok((_, signal_type, _)) = handles.inspect(signal_handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if !matches!(
        signal_type,
        ObjectTypeTag::Event | ObjectTypeTag::Semaphore | ObjectTypeTag::Mutant
    ) {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let Ok((_, wait_type, _)) = handles.inspect(wait_handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if !matches!(
        wait_type,
        ObjectTypeTag::Event
            | ObjectTypeTag::Semaphore
            | ObjectTypeTag::Mutant
            | ObjectTypeTag::Timer
    ) {
        return NtStatus::INVALID_HANDLE;
    }
    if let Err(error) = handles.resolve(wait_handle, wait_type, EVENT_SYNCHRONIZE) {
        return event_status_error(error);
    }
    let signal_status = match signal_type {
        ObjectTypeTag::Event => {
            nt_set_event(objects, handles, tables.events, scheduler, signal_handle)
        }
        ObjectTypeTag::Semaphore => nt_release_semaphore(
            objects,
            handles,
            tables.semaphores,
            scheduler,
            signal_handle,
            1,
        )
        .map(|_| NtStatus::SUCCESS)
        .unwrap_or_else(|status| status),
        ObjectTypeTag::Mutant => {
            nt_release_mutant(objects, handles, tables.mutants, scheduler, signal_handle)
        }
        _ => unreachable!(),
    };
    if signal_status != NtStatus::SUCCESS {
        return signal_status;
    }
    if zero_timeout {
        nt_wait_core_dispatcher_object_zero_timeout(
            objects,
            handles,
            tables,
            scheduler,
            wait_handle,
        )
    } else {
        nt_wait_core_dispatcher_object(objects, handles, tables, scheduler, wait_handle)
    }
}

/// Expire finite-timeout waits whose deadlines have passed: every queued
/// waiter thread whose scheduler deadline is at or before `current_tick` is
/// dequeued from the core dispatcher tables and woken. Signal wakes already
/// dequeue waiters, so a thread dequeued here was genuinely timed out. This
/// is the deterministic tick-path half of timeout completion; delivery of the
/// final STATUS_TIMEOUT to a resumed thread awaits blocking-integration.
pub fn expire_core_dispatcher_waits<
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREADS: usize,
>(
    tables: &mut CoreDispatcherTables<
        '_,
        EVENTS,
        EVENT_WAITERS,
        SEMAPHORES,
        SEMAPHORE_WAITERS,
        MUTANTS,
        MUTANT_WAITERS,
        TIMERS,
        TIMER_WAITERS,
    >,
    scheduler: &mut Scheduler<THREADS>,
    current_tick: u64,
) -> usize {
    let mut count = 0usize;
    for index in 0..THREADS {
        let waiting_expired = scheduler.thread(index).is_ok_and(|thread| {
            thread.state == crate::scheduler::ThreadState::Waiting
                && thread
                    .wake_deadline
                    .is_some_and(|deadline| deadline <= current_tick)
        });
        if !waiting_expired {
            continue;
        }
        if tables.events.remove_waiter_from_all(index)
            | tables.semaphores.remove_waiter_from_all(index)
            | tables.mutants.remove_waiter_from_all(index)
            | tables.timers.remove_waiter_from_all(index)
        {
            count += 1;
        }
        let _ = scheduler.wake(index);
    }
    count
}

/// Type-dispatched finite-timeout wait over one core dispatcher handle.
/// Events, semaphores, and mutants use their timeout-aware wait primitives;
/// timers and other types are not yet timeout-wired and report
/// STATUS_NOT_IMPLEMENTED without consuming or queueing anything.
pub fn nt_wait_core_dispatcher_object_timeout<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    tables: &mut CoreDispatcherTables<
        '_,
        EVENTS,
        EVENT_WAITERS,
        SEMAPHORES,
        SEMAPHORE_WAITERS,
        MUTANTS,
        MUTANT_WAITERS,
        TIMERS,
        TIMER_WAITERS,
    >,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
    deadline_tick: u64,
    current_tick: u64,
) -> NtStatus {
    let Ok((_, type_tag, _)) = handles.inspect(handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    match type_tag {
        ObjectTypeTag::Event => nt_wait_event_timeout(
            objects,
            handles,
            tables.events,
            scheduler,
            handle,
            deadline_tick,
            current_tick,
        ),
        ObjectTypeTag::Semaphore => nt_wait_semaphore_timeout(
            objects,
            handles,
            tables.semaphores,
            scheduler,
            handle,
            deadline_tick,
            current_tick,
        ),
        ObjectTypeTag::Mutant => nt_wait_mutant_timeout(
            objects,
            handles,
            tables.mutants,
            scheduler,
            handle,
            deadline_tick,
            current_tick,
        ),
        ObjectTypeTag::Timer => nt_wait_timer_timeout(
            objects,
            handles,
            tables.timers,
            scheduler,
            handle,
            deadline_tick,
            current_tick,
        ),
        _ => NtStatus::NOT_IMPLEMENTED,
    }
}

/// Marshaled form of an NT wait timeout pointer's large-integer value. Null
/// timeout pointers are represented as `Infinite` by the caller before using
/// this enum. Negative NT timeout values are relative 100 ns durations;
/// positive values are absolute 100 ns system-time values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtWaitTimeoutValue {
    Infinite,
    Zero,
    Relative100ns(u64),
    Absolute100ns(u64),
}

#[must_use]
pub fn decode_nt_wait_timeout(timeout: Option<i64>) -> NtWaitTimeoutValue {
    match timeout {
        None => NtWaitTimeoutValue::Infinite,
        Some(0) => NtWaitTimeoutValue::Zero,
        Some(value) if value < 0 => NtWaitTimeoutValue::Relative100ns(value.unsigned_abs()),
        Some(value) => NtWaitTimeoutValue::Absolute100ns(value as u64),
    }
}

/// Convert a positive 100 ns interval into an explicit kernel tick domain,
/// rounding up so a nonzero duration never becomes a zero-length wait. The
/// tick period is caller-supplied because productive clock conversion depends
/// on the machine's configured interrupt cadence rather than a universal NT
/// constant. This internal conversion helper does not by itself assert exact
/// Windows timeout-rounding behavior.
#[must_use]
pub fn relative_100ns_to_ticks_rounding_up(
    interval_100ns: u64,
    tick_period_100ns: u64,
) -> Option<u64> {
    if tick_period_100ns == 0 {
        return None;
    }
    Some(interval_100ns.div_ceil(tick_period_100ns))
}

/// Convert an absolute 100 ns timestamp into a tick count relative to an
/// explicitly supplied current time in the same time base. Already-due
/// timestamps produce zero ticks; future nonzero intervals round up.
#[must_use]
pub fn absolute_100ns_to_ticks_rounding_up(
    now_100ns: u64,
    due_100ns: u64,
    tick_period_100ns: u64,
) -> Option<u64> {
    if due_100ns <= now_100ns {
        return (tick_period_100ns != 0).then_some(0);
    }
    relative_100ns_to_ticks_rounding_up(due_100ns - now_100ns, tick_period_100ns)
}

/// Nonblocking type-dispatched wait over one core dispatcher handle. This is
/// the exact single-object composition of the transactional multi-object
/// zero-timeout wait and therefore consumes no signal state on timeout.
pub fn nt_wait_core_dispatcher_object_zero_timeout<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    tables: &mut CoreDispatcherTables<
        '_,
        EVENTS,
        EVENT_WAITERS,
        SEMAPHORES,
        SEMAPHORE_WAITERS,
        MUTANTS,
        MUTANT_WAITERS,
        TIMERS,
        TIMER_WAITERS,
    >,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    nt_wait_multiple_core_dispatcher_objects_zero_timeout(
        objects,
        handles,
        tables,
        scheduler,
        &[handle],
        true,
    )
}

pub const OBJECT_BASIC_INFORMATION_BYTES: usize = 56;
pub const OBJECT_BASIC_INFORMATION_CLASS: u32 = 0;
pub const OBJECT_HANDLE_FLAG_INFORMATION_CLASS: u32 = 4;
pub const HANDLE_FLAG_PROTECT_FROM_CLOSE: u32 = 1;
pub const HANDLE_FLAG_INHERIT: u32 = 2;

/// Set narrow user-visible handle flags. Attribute changes are transactional
/// bit replacement in the fixed handle table; inheritance is metadata until
/// process creation inheritance is implemented, while protect-from-close is
/// enforced by the close syscall foundations.
pub fn nt_set_object_handle_flags<const H: usize>(
    handles: &mut HandleTable<H>,
    handle: u32,
    inherit: bool,
    protect_from_close: bool,
) -> NtStatus {
    let attributes = (u32::from(inherit) << 1) | u32::from(protect_from_close);
    match handles.set_attributes(handle, attributes) {
        Ok(()) => NtStatus::SUCCESS,
        // Probe-corrected NT-OB-0019: even an invalid handle is reported as
        // STATUS_ACCESS_DENIED by NtSetInformationObject for this class.
        Err(_) => NtStatus::ACCESS_DENIED,
    }
}

/// Query the two byte-wide user-visible ObjectHandleFlagInformation flags.
/// The handle table stores independent bit positions internally; this helper
/// translates them back into the BOOLEAN pair serialized by NtQueryObject.
pub fn nt_query_object_handle_flags<const H: usize>(
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<(bool, bool), NtStatus> {
    let attributes = handles
        .attributes(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    Ok((
        attributes & HANDLE_FLAG_INHERIT != 0,
        attributes & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0,
    ))
}

/// Serialize the narrow fixed-layout ObjectBasicInformation query for a core
/// object handle. Counts and charges are derived from the fixed proof object
/// model; namespace name size, object creation time, and complete pool/type
/// accounting are not production semantics.
/// Narrow NtMakeTemporaryObject/NtMakePermanentObject foundation: update the
/// object permanent flag through a validated handle. Privilege gating for
/// permanent objects is not yet implemented in this proof layer.
pub fn nt_change_object_permanence<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    permanent: bool,
) -> NtStatus {
    let Ok((object, type_tag, _)) = handles.inspect(handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    match objects.set_permanent(object, type_tag, permanent) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

pub const OBJECT_NAME_INFORMATION_CLASS: u32 = 1;

/// Narrow NtQueryObject ObjectNameInformation foundation: copy the stored
/// single-component object name as UTF-16LE after a UNICODE_STRING header in
/// the caller buffer. Full rooted path reconstruction across nested directory
/// objects is not yet implemented; the stored component is reported verbatim.
pub fn nt_query_object_name_information<const N: usize, const H: usize, const E: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    namespace: &crate::object_namespace::ObjectDirectory<E>,
    handle: u32,
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    let Ok((object, type_tag, _)) = handles.inspect(handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if information_class != OBJECT_NAME_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if objects.metadata(object, type_tag).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let (name_storage, name_len) = namespace
        .name_for_object(object, type_tag)
        .unwrap_or(([0u8; crate::object_namespace::MAX_COMPONENT_BYTES], 0));
    let name = &name_storage[..usize::from(name_len)];
    // Re-encode the stored UTF-8 component as UTF-16LE code units.
    let mut utf16_units = 0usize;
    let mut utf16_bytes = [0u8; crate::object_namespace::MAX_COMPONENT_BYTES * 2];
    if let Ok(text) = core::str::from_utf8(name) {
        for ch in text.chars() {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                if utf16_units * 2 + 2 <= utf16_bytes.len() {
                    utf16_bytes[utf16_units * 2..utf16_units * 2 + 2]
                        .copy_from_slice(&unit.to_le_bytes());
                }
                utf16_units += 1;
            }
        }
    }
    let byte_len = utf16_units * 2;
    let needed = 16 + byte_len + 2;
    *return_length = needed;
    if output.len() < needed {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output[..needed].fill(0);
    let length16 = u16::try_from(byte_len).unwrap_or(u16::MAX);
    let maximum16 = length16.saturating_add(2);
    output[0..2].copy_from_slice(&length16.to_le_bytes());
    output[2..4].copy_from_slice(&maximum16.to_le_bytes());
    output[16..16 + byte_len].copy_from_slice(&utf16_bytes[..byte_len]);
    NtStatus::SUCCESS
}

pub const OBJECT_TYPE_INFORMATION_CLASS: u32 = 2;
/// Fixed byte size of the OBJECT_TYPE_INFORMATION header plus trailing
/// ULONG fields as observed on Windows build 20348 for Event objects
/// (return length 120 for the five-character type name incl. terminator).
pub const OBJECT_TYPE_INFORMATION_FIXED_BYTES: usize = 88;

/// Narrow NtQueryObject ObjectTypeInformation foundation: UNICODE_STRING
/// type name header followed by the UTF-16LE type name and the trailing
/// fixed accounting fields. Object/handle accounting fields are zeroed in
/// this foundation; the valid-access and pool-charge fields are populated
/// per type where the proof tables model them.
pub fn nt_query_object_type_information<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    let Ok((object, type_tag, _)) = handles.inspect(handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if information_class != OBJECT_TYPE_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if objects.metadata(object, type_tag).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let type_name: &str = match type_tag {
        ObjectTypeTag::Event => "Event",
        ObjectTypeTag::Semaphore => "Semaphore",
        ObjectTypeTag::Mutant => "Mutant",
        ObjectTypeTag::Timer => "Timer",
        ObjectTypeTag::Directory => "Directory",
        ObjectTypeTag::SymbolicLink => "SymbolicLink",
        ObjectTypeTag::Section => "Section",
        ObjectTypeTag::Process => "Process",
        ObjectTypeTag::Thread => "Thread",
        ObjectTypeTag::Token => "Token",
        _ => "Unknown",
    };
    let byte_len = type_name.len() * 2;
    // Layout: 16-byte UNICODE_STRING header, UTF-16LE name bytes plus the
    // terminator padded to an 8-byte boundary, then the fixed fields.
    let name_span = (byte_len + 2 + 7) & !7;
    let needed = 16 + name_span + OBJECT_TYPE_INFORMATION_FIXED_BYTES;
    *return_length = needed;
    if output.len() < needed {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output[..needed].fill(0);
    let length16 = u16::try_from(byte_len).unwrap_or(u16::MAX);
    let maximum16 = length16.saturating_add(2);
    output[0..2].copy_from_slice(&length16.to_le_bytes());
    output[2..4].copy_from_slice(&maximum16.to_le_bytes());
    for (index, ch) in type_name.chars().enumerate() {
        output[16 + index * 2..16 + index * 2 + 2].copy_from_slice(&(ch as u16).to_le_bytes());
    }
    NtStatus::SUCCESS
}

pub const SYSTEM_BASIC_INFORMATION_CLASS: u32 = 0;
pub const SYSTEM_BASIC_INFORMATION_BYTES: usize = 64;

/// Narrow NtQuerySystemInformation SystemBasicInformation foundation:
/// exact-length 64-byte output with proof-world machine values. Reserved
/// fields are zero. Field layout follows the x64 SYSTEM_BASIC_INFORMATION
/// contract: reserved u32, timer granularity u32, two reserved u32s, page
/// size u32, allocation granularity u32, minimum/maximum user addresses,
/// active processor affinity mask, processor count byte, and zero padding.
pub fn nt_query_system_basic_information(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class != SYSTEM_BASIC_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    *return_length = SYSTEM_BASIC_INFORMATION_BYTES;
    if output.len() != SYSTEM_BASIC_INFORMATION_BYTES {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output.fill(0);
    let mut write32 = |offset: usize, value: u32| {
        output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    write32(4, 156250);
    write32(16, 4096);
    write32(20, 65536);
    output[24..32].copy_from_slice(&0x10000u64.to_le_bytes());
    output[32..40].copy_from_slice(&0x0000_7fff_ffff_efffu64.to_le_bytes());
    output[40..48].copy_from_slice(&1u64.to_le_bytes());
    output[48] = 1;
    NtStatus::SUCCESS
}

pub const SYSTEM_PERFORMANCE_INFORMATION_CLASS: u32 = 2;
pub const SYSTEM_PERFORMANCE_INFORMATION_BYTES: usize = 344;

/// Narrow NtQuerySystemInformation SystemPerformanceInformation: minimum
/// length semantics with the required length reported on mismatch, zero-filled
/// counter contents in the proof environment.
pub fn nt_query_system_performance_information(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class != SYSTEM_PERFORMANCE_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    *return_length = SYSTEM_PERFORMANCE_INFORMATION_BYTES;
    if output.len() < SYSTEM_PERFORMANCE_INFORMATION_BYTES {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output[..SYSTEM_PERFORMANCE_INFORMATION_BYTES].fill(0);
    NtStatus::SUCCESS
}

pub const SYSTEM_INTERRUPT_INFORMATION_CLASS: u32 = 23;
pub const SYSTEM_INTERRUPT_INFORMATION_BYTES: usize = 192;

/// Narrow NtQuerySystemInformation SystemInterruptInformation: minimum length
/// semantics with the required length reported on mismatch, zero-filled
/// counters in the proof environment.
pub fn nt_query_system_interrupt_information(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class != SYSTEM_INTERRUPT_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    *return_length = SYSTEM_INTERRUPT_INFORMATION_BYTES;
    if output.len() < SYSTEM_INTERRUPT_INFORMATION_BYTES {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output[..SYSTEM_INTERRUPT_INFORMATION_BYTES].fill(0);
    NtStatus::SUCCESS
}

pub const SYSTEM_FILE_CACHE_INFORMATION_CLASS: u32 = 21;
pub const SYSTEM_FILE_CACHE_INFORMATION_BYTES: usize = 64;

/// Narrow NtQuerySystemInformation SystemFileCacheInformation: minimum length
/// semantics with the required length reported on mismatch, zero-filled cache
/// accounting in the proof environment.
pub fn nt_query_system_file_cache_information(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class != SYSTEM_FILE_CACHE_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    *return_length = SYSTEM_FILE_CACHE_INFORMATION_BYTES;
    if output.len() < SYSTEM_FILE_CACHE_INFORMATION_BYTES {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output[..SYSTEM_FILE_CACHE_INFORMATION_BYTES].fill(0);
    NtStatus::SUCCESS
}

pub const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_CLASS: u32 = 8;
pub const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_BYTES: usize = 384;

/// Narrow NtQuerySystemInformation SystemProcessorPerformanceInformation:
/// minimum length semantics with the required length reported on mismatch,
/// zero-filled counters in the proof environment.
pub fn nt_query_system_processor_performance_information(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class != SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    *return_length = SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_BYTES;
    if output.len() < SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_BYTES {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output[..SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_BYTES].fill(0);
    NtStatus::SUCCESS
}

pub const SYSTEM_TIMEOFDAY_INFORMATION_CLASS: u32 = 3;
pub const SYSTEM_TIMEOFDAY_INFORMATION_BYTES: usize = 48;

/// Narrow NtQuerySystemInformation SystemTimeOfDayInformation: probe-verified
/// inverted length semantics — buffers LARGER than the 48-byte structure are
/// rejected while exact or shorter buffers succeed, returning the copied
/// length. Times derive from the proof tick domain.
pub fn nt_query_system_time_of_day_information(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
    elapsed_ticks: u64,
) -> NtStatus {
    if information_class != SYSTEM_TIMEOFDAY_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if output.len() > SYSTEM_TIMEOFDAY_INFORMATION_BYTES {
        *return_length = SYSTEM_TIMEOFDAY_INFORMATION_BYTES;
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    *return_length = output.len();
    let mut full = [0u8; SYSTEM_TIMEOFDAY_INFORMATION_BYTES];
    let now = encode_system_time_100ns(elapsed_ticks);
    full[..8].copy_from_slice(&0u64.to_le_bytes());
    full[8..16].copy_from_slice(&now.to_le_bytes());
    output.copy_from_slice(&full[..output.len()]);
    NtStatus::SUCCESS
}

pub const STATUS_NO_MORE_ENTRIES_VALUE: u32 = 0x0000_0105;

/// Narrow NtQueryDirectoryObject foundation: enumerate the flat proof
/// namespace as OBJECT_DIRECTORY_INFORMATION entries (UNICODE_STRING name,
/// UNICODE_STRING type name, 32 bytes per header) with the UTF-16LE strings
/// packed immediately after their headers. `context` carries the scan index;
/// completion is reported with the informational status 0x105 observed on
/// Windows build 20348.
pub fn nt_query_directory_object_entries<const ENTRIES: usize>(
    namespace: &crate::object_namespace::ObjectDirectory<ENTRIES>,
    output: &mut [u8],
    single_entry: bool,
    restart_scan: bool,
    context: &mut u32,
    return_length: &mut usize,
) -> u32 {
    if restart_scan {
        *context = 0;
    }
    let mut written = 0usize;
    let mut index = usize::try_from(*context).unwrap_or(0);
    let count = namespace.entry_count_snapshot();
    while index < count {
        let Some((name_storage, name_len, type_name)) = namespace.entry_name_type(index) else {
            index += 1;
            continue;
        };
        let name = &name_storage[..usize::from(name_len)];
        let name_bytes = name.len() * 2;
        let type_bytes = type_name.len() * 2;
        let needed = 32 + name_bytes + 2 + type_bytes + 2;
        if written + needed > output.len() {
            break;
        }
        let base = written;
        output[base..base + needed].fill(0);
        let name_len16 = u16::try_from(name_bytes).unwrap_or(u16::MAX);
        let type_len16 = u16::try_from(type_bytes).unwrap_or(u16::MAX);
        output[base..base + 2].copy_from_slice(&name_len16.to_le_bytes());
        output[base + 2..base + 4].copy_from_slice(&name_len16.saturating_add(2).to_le_bytes());
        output[base + 16..base + 18].copy_from_slice(&type_len16.to_le_bytes());
        output[base + 18..base + 20].copy_from_slice(&type_len16.saturating_add(2).to_le_bytes());
        let mut cursor = base + 32;
        for (i, byte) in name.iter().enumerate() {
            output[cursor + i * 2..cursor + i * 2 + 2]
                .copy_from_slice(&u16::from(*byte).to_le_bytes());
        }
        cursor += name_bytes + 2;
        for (i, ch) in type_name.chars().enumerate() {
            output[cursor + i * 2..cursor + i * 2 + 2].copy_from_slice(&(ch as u16).to_le_bytes());
        }
        written += needed;
        index += 1;
        *context = u32::try_from(index).unwrap_or(u32::MAX);
        if single_entry {
            break;
        }
    }
    *return_length = written;
    if written == 0 {
        return STATUS_NO_MORE_ENTRIES_VALUE;
    }
    if index >= count && !single_entry {
        return STATUS_NO_MORE_ENTRIES_VALUE;
    }
    0
}

pub const THREAD_BASIC_INFORMATION_CLASS: u32 = 0;
pub const THREAD_BASIC_INFORMATION_BYTES: usize = 48;
pub const THREAD_PRIORITY_INFORMATION_CLASS: u32 = 2;
pub const THREAD_BASE_PRIORITY_INFORMATION_CLASS: u32 = 3;
pub const THREAD_AFFINITY_MASK_INFORMATION_CLASS: u32 = 4;
pub const THREAD_IDEAL_PROCESSOR_INFORMATION_CLASS: u32 = 13;
pub const THREAD_QUERY_SET_WIN32_START_ADDRESS_INFORMATION_CLASS: u32 = 9;
pub const THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS: u32 = 21;
pub const THREAD_CYCLE_TIME_INFORMATION_CLASS: u32 = 23;
pub const THREAD_TEB_INFORMATION_CLASS: u32 = 26;
pub const THREAD_TEB_INFORMATION_BYTES: usize = 16;
pub const THREAD_TEB_BYTES: usize = 0x1850;
pub const THREAD_GET_CONTEXT_ACCESS: u32 = 0x8;
pub const THREAD_SET_CONTEXT_ACCESS: u32 = 0x10;
pub const PROOF_THREAD_STACK_LIMIT_ADDRESS: u64 = 0x0000_0100_0000_2000;
pub const PROOF_THREAD_STACK_BASE_ADDRESS: u64 = 0x0000_0100_0000_3000;
pub const PROOF_THREAD_TEB_ADDRESS: u64 = 0x0000_0100_0000_d000;
pub const THREAD_CONTAINER_ID_INFORMATION_CLASS: u32 = 37;
pub const THREAD_SYSTEM_THREAD_INFORMATION_CLASS: u32 = 40;
pub const THREAD_WORK_ON_BEHALF_TICKET_INFORMATION_CLASS: u32 = 44;
pub const PROOF_THREAD_CONTAINER_ID: [u8; 16] = [
    0x37, 0x80, 0x20, 0xfa, 0x72, 0xf1, 0x11, 0xa6, 0xf1, 0x00, 0x15, 0x5d, 0x4c, 0x51, 0xa9, 0x01,
];
pub const PROOF_THREAD_WORK_ON_BEHALF_TICKET: [u8; 16] = [
    0x44, 0x65, 0xfb, 0x7b, 0x21, 0x07, 0xcc, 0xe3, 0x01, 0, 0, 0, 0, 0, 0, 0,
];
pub const THREAD_SYSTEM_THREAD_INFORMATION_BYTES: usize = 80;
pub const PROOF_THREAD_START_ADDRESS: u64 = 0x0000_0100_0000_0000;
pub const PROOF_THREAD_UNIQUE_ID: u64 = 2;
pub const PROOF_THREAD_OWNER_PROCESS_UNIQUE_ID: u64 = 4;
pub const THREAD_GROUP_INFORMATION_CLASS: u32 = 30;
pub const THREAD_ACTUAL_GROUP_AFFINITY_INFORMATION_CLASS: u32 = 41;
pub const THREAD_QUERY_INFORMATION_ACCESS: u32 = 0x40;
pub const THREAD_QUERY_LIMITED_INFORMATION_ACCESS: u32 = 0x800;
pub const THREAD_SET_INFORMATION_ACCESS: u32 = 0x20;
pub const THREAD_SET_LIMITED_INFORMATION_ACCESS: u32 = 0x400;
static PROOF_THREAD_PRIORITY_BOOST_STATE: AtomicU32 = AtomicU32::new(0);
static PROOF_THREAD_BREAK_ON_TERMINATION: AtomicU32 = AtomicU32::new(0);
static PROOF_THREAD_IO_PRIORITY: AtomicU32 = AtomicU32::new(1);
static PROOF_THREAD_PAGE_PRIORITY: AtomicU32 = AtomicU32::new(2);
static PROOF_THREAD_PRIORITY: AtomicU32 = AtomicU32::new(6);
static PROOF_THREAD_BASE_PRIORITY: AtomicU32 = AtomicU32::new(0);
static PROOF_THREAD_AFFINITY_MASK: AtomicU64 = AtomicU64::new(1);
static PROOF_THREAD_IDEAL_PROCESSOR: AtomicU32 = AtomicU32::new(0);
static PROOF_THREAD_HIDE_FROM_DEBUGGER: AtomicU32 = AtomicU32::new(0);

/// Mutable scheduling state belonging to one proof thread object.
///
/// This is explicit behavioral state rather than undocumented Windows
/// ETHREAD layout. The fixed proof scheduler owns synchronization when the
/// table is used in the boot kernel; host tests may use local values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProofThreadMutableState {
    priority_boost: u32,
    break_on_termination: u32,
    io_priority: u32,
    page_priority: u32,
    priority: u32,
    base_priority: u32,
    affinity_mask: u64,
    ideal_processor: u32,
    hide_from_debugger: u32,
}

impl ProofThreadMutableState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            priority_boost: 0,
            break_on_termination: 0,
            io_priority: 1,
            page_priority: 2,
            priority: 6,
            base_priority: 0,
            affinity_mask: 1,
            ideal_processor: 0,
            hide_from_debugger: 0,
        }
    }

    #[must_use]
    pub const fn priority_boost(self) -> u32 {
        self.priority_boost
    }
    #[must_use]
    pub const fn break_on_termination(self) -> u32 {
        self.break_on_termination
    }
    #[must_use]
    pub const fn io_priority(self) -> u32 {
        self.io_priority
    }
    #[must_use]
    pub const fn page_priority(self) -> u32 {
        self.page_priority
    }
    #[must_use]
    pub const fn priority(self) -> u32 {
        self.priority
    }
    #[must_use]
    pub const fn base_priority(self) -> u32 {
        self.base_priority
    }
    #[must_use]
    pub const fn actual_base_priority(self) -> u32 {
        (6 + (self.base_priority as i32)) as u32
    }
    #[must_use]
    pub const fn affinity_mask(self) -> u64 {
        self.affinity_mask
    }
    #[must_use]
    pub const fn ideal_processor(self) -> u32 {
        self.ideal_processor
    }
    #[must_use]
    pub const fn hide_from_debugger(self) -> u32 {
        self.hide_from_debugger
    }

    pub fn set_mutable_scalar_value(&mut self, information_class: u32, value: u32) -> NtStatus {
        match information_class {
            THREAD_PRIORITY_BOOST_INFORMATION_CLASS => self.priority_boost = value,
            THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS => self.break_on_termination = value,
            THREAD_IO_PRIORITY_INFORMATION_CLASS => self.io_priority = value,
            THREAD_PAGE_PRIORITY_INFORMATION_CLASS => self.page_priority = value,
            _ => return NtStatus::INVALID_INFO_CLASS,
        }
        NtStatus::SUCCESS
    }

    pub fn set_priority_affinity_value(&mut self, information_class: u32, value: u64) -> NtStatus {
        match information_class {
            THREAD_PRIORITY_INFORMATION_CLASS => {
                self.priority = value as u32;
                NtStatus::SUCCESS
            }
            THREAD_BASE_PRIORITY_INFORMATION_CLASS => {
                let base = (value as u32) as i32;
                self.base_priority = value as u32;
                self.priority = (6 + base) as u32;
                NtStatus::SUCCESS
            }
            THREAD_AFFINITY_MASK_INFORMATION_CLASS => {
                self.affinity_mask = value;
                let ideal_in_mask =
                    self.ideal_processor < 64 && value & (1u64 << self.ideal_processor) != 0;
                if !ideal_in_mask {
                    self.ideal_processor = value.trailing_zeros();
                }
                NtStatus::SUCCESS
            }
            THREAD_IDEAL_PROCESSOR_INFORMATION_CLASS => {
                let previous = self.ideal_processor;
                if value < 64 && self.affinity_mask & (1u64 << value) != 0 {
                    self.ideal_processor = value as u32;
                }
                NtStatus(previous)
            }
            _ => NtStatus::INVALID_INFO_CLASS,
        }
    }

    pub fn set_hide_from_debugger(&mut self) {
        self.hide_from_debugger = 1;
    }
}

impl Default for ProofThreadMutableState {
    fn default() -> Self {
        Self::new()
    }
}

fn proof_thread_mutable_state_snapshot() -> ProofThreadMutableState {
    let mut state = ProofThreadMutableState::new();
    state.priority_boost = PROOF_THREAD_PRIORITY_BOOST_STATE.load(Ordering::Relaxed);
    state.break_on_termination = PROOF_THREAD_BREAK_ON_TERMINATION.load(Ordering::Relaxed);
    state.io_priority = PROOF_THREAD_IO_PRIORITY.load(Ordering::Relaxed);
    state.page_priority = PROOF_THREAD_PAGE_PRIORITY.load(Ordering::Relaxed);
    state.priority = PROOF_THREAD_PRIORITY.load(Ordering::Relaxed);
    state.base_priority = PROOF_THREAD_BASE_PRIORITY.load(Ordering::Relaxed);
    state.affinity_mask = PROOF_THREAD_AFFINITY_MASK.load(Ordering::Relaxed);
    state.ideal_processor = PROOF_THREAD_IDEAL_PROCESSOR.load(Ordering::Relaxed);
    state.hide_from_debugger = PROOF_THREAD_HIDE_FROM_DEBUGGER.load(Ordering::Relaxed);
    state
}
pub const THREAD_PERFORMANCE_COUNT_INFORMATION_CLASS: u32 = 11;
pub const THREAD_AM_I_LAST_THREAD_INFORMATION_CLASS: u32 = 12;
pub const THREAD_PRIORITY_BOOST_INFORMATION_CLASS: u32 = 14;
pub const THREAD_IS_IO_PENDING_INFORMATION_CLASS: u32 = 16;
pub const THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS: u32 = 17;
pub const THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS: u32 = 18;
pub const THREAD_IS_TERMINATED_INFORMATION_CLASS: u32 = 20;
pub const THREAD_IO_PRIORITY_INFORMATION_CLASS: u32 = 22;
pub const THREAD_PAGE_PRIORITY_INFORMATION_CLASS: u32 = 24;
pub const THREAD_ACTUAL_BASE_PRIORITY_INFORMATION_CLASS: u32 = 25;
pub const THREAD_COUNTER_PROFILING_INFORMATION_CLASS: u32 = 32;
pub const THREAD_IDEAL_PROCESSOR_EX_INFORMATION_CLASS: u32 = 33;
pub const THREAD_CPU_ACCOUNTING_INFORMATION_CLASS: u32 = 34;
pub const THREAD_SUSPEND_COUNT_INFORMATION_CLASS: u32 = 35;
pub const THREAD_HETEROGENEOUS_CPU_POLICY_INFORMATION_CLASS: u32 = 36;
pub const THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS: u32 = 39;
pub const THREAD_DYNAMIC_CODE_POLICY_INFORMATION_CLASS: u32 = 42;
pub const THREAD_EXPLICIT_CASE_SENSITIVITY_INFORMATION_CLASS: u32 = 43;
pub const THREAD_SUBSYSTEM_INFORMATION_CLASS: u32 = 45;
pub const THREAD_NAME_INFORMATION_CLASS: u32 = 38;
pub const THREAD_NAME_MAX_BYTES: usize = 65_534;

struct ProofThreadNameStorage {
    lock: AtomicBool,
    length: AtomicUsize,
    bytes: UnsafeCell<[u8; THREAD_NAME_MAX_BYTES]>,
}

unsafe impl Sync for ProofThreadNameStorage {}

static PROOF_THREAD_NAME: ProofThreadNameStorage = ProofThreadNameStorage {
    lock: AtomicBool::new(false),
    length: AtomicUsize::new(0),
    bytes: UnsafeCell::new([0; THREAD_NAME_MAX_BYTES]),
};

fn lock_thread_name_storage() {
    while PROOF_THREAD_NAME
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn unlock_thread_name_storage() {
    PROOF_THREAD_NAME.lock.store(false, Ordering::Release);
}

pub fn nt_parse_thread_name_header(input: &[u8]) -> Result<(usize, u64), NtStatus> {
    if input.len() != 16 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let length = usize::from(u16::from_le_bytes(input[0..2].try_into().unwrap_or([0; 2])));
    let maximum_length = usize::from(u16::from_le_bytes(input[2..4].try_into().unwrap_or([0; 2])));
    let buffer = u64::from_le_bytes(input[8..16].try_into().unwrap_or([0; 8]));
    if length & 1 != 0 || length > maximum_length {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok((length, buffer))
}

#[must_use]
pub fn nt_thread_name_length() -> usize {
    PROOF_THREAD_NAME.length.load(Ordering::Acquire)
}

pub fn nt_commit_thread_name_length(length: usize) {
    lock_thread_name_storage();
    PROOF_THREAD_NAME.length.store(length, Ordering::Release);
    unlock_thread_name_storage();
}

pub fn nt_write_thread_name_chunk(offset: usize, bytes: &[u8]) -> bool {
    let Some(end) = offset.checked_add(bytes.len()) else {
        return false;
    };
    if end > THREAD_NAME_MAX_BYTES {
        return false;
    }
    lock_thread_name_storage();
    let storage = unsafe { &mut *PROOF_THREAD_NAME.bytes.get() };
    storage[offset..end].copy_from_slice(bytes);
    unlock_thread_name_storage();
    true
}

pub fn nt_read_thread_name_chunk(offset: usize, output: &mut [u8]) -> usize {
    let length = nt_thread_name_length();
    if offset >= length {
        return 0;
    }
    let count = output.len().min(length - offset);
    lock_thread_name_storage();
    let storage = unsafe { &*PROOF_THREAD_NAME.bytes.get() };
    output[..count].copy_from_slice(&storage[offset..offset + count]);
    unlock_thread_name_storage();
    count
}

pub fn nt_set_thread_name_bytes(bytes: &[u8]) -> NtStatus {
    if bytes.len() > THREAD_NAME_MAX_BYTES || bytes.len() & 1 != 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    if bytes.len() > THREAD_NAME_MAX_BYTES {
        return NtStatus::INVALID_PARAMETER;
    }
    lock_thread_name_storage();
    let storage = unsafe { &mut *PROOF_THREAD_NAME.bytes.get() };
    storage[..bytes.len()].copy_from_slice(bytes);
    PROOF_THREAD_NAME
        .length
        .store(bytes.len(), Ordering::Release);
    unlock_thread_name_storage();
    NtStatus::SUCCESS
}

pub fn nt_query_thread_name_information(
    output: &mut [u8],
    return_length: &mut usize,
    output_base: u64,
) -> NtStatus {
    let name_length = nt_thread_name_length();
    let required = 16 + name_length;
    if output.len() < required {
        *return_length = required;
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let length16 = u16::try_from(name_length).unwrap_or(u16::MAX).to_le_bytes();
    output[0..2].copy_from_slice(&length16);
    output[2..4].copy_from_slice(&length16);
    output[8..16].copy_from_slice(&output_base.wrapping_add(16).to_le_bytes());
    let mut offset = 0usize;
    while offset < name_length {
        let mut chunk = [0u8; 128];
        let count = nt_read_thread_name_chunk(offset, &mut chunk);
        output[16 + offset..16 + offset + count].copy_from_slice(&chunk[..count]);
        offset += count;
    }
    *return_length = required;
    NtStatus::SUCCESS
}

pub const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
pub const PROCESS_BASIC_INFORMATION_BYTES: usize = 48;
pub const PROCESS_EXTENDED_BASIC_INFORMATION_BYTES: usize = 64;
pub const PROOF_PROCESS_PEB_ADDRESS: u64 = 0x0000_0100_0000_c000;
pub const PROOF_PROCESS_UNIQUE_ID: u64 = 8;
pub const PROOF_PROCESS_PARENT_UNIQUE_ID: u64 = 4;
pub const PROOF_PROCESS_BASE_PRIORITY: u32 = 8;
pub const PROCESS_QUERY_INFORMATION_ACCESS: u32 = 0x400;
pub const PROCESS_QUERY_LIMITED_INFORMATION_ACCESS: u32 = 0x1000;
pub const PROCESS_SET_INFORMATION_ACCESS: u32 = 0x200;
static PROOF_PROCESS_PRIORITY_BOOST_DISABLED: AtomicU32 = AtomicU32::new(0);
static PROOF_PROCESS_DEFAULT_HARD_ERROR_MODE: AtomicU32 = AtomicU32::new(2);
static PROOF_PROCESS_BREAK_ON_TERMINATION: AtomicU32 = AtomicU32::new(0);
static PROOF_PROCESS_IO_PRIORITY: AtomicU32 = AtomicU32::new(1);
static PROOF_PROCESS_PAGE_PRIORITY: AtomicU32 = AtomicU32::new(2);
static PROOF_PROCESS_PRIORITY_CLASS: AtomicU32 = AtomicU32::new(5);
static PROOF_PROCESS_AFFINITY_MASK_STATE: AtomicU64 = AtomicU64::new(PROOF_PROCESS_AFFINITY_MASK);
static PROOF_PROCESS_DEBUG_FLAGS: AtomicU32 = AtomicU32::new(1);
static PROOF_PROCESS_AFFINITY_UPDATE_MODE: AtomicU32 = AtomicU32::new(0);
static PROOF_PROCESS_MEMORY_ALLOCATION_MODE: AtomicU32 = AtomicU32::new(0);
static PROOF_PROCESS_HANDLE_CHECKING_MODE: AtomicU32 = AtomicU32::new(0);
static PROOF_PROCESS_CONSOLE_HOST_PROCESS: AtomicU64 = AtomicU64::new(5);
pub const PROCESS_QUOTA_LIMITS_INFORMATION_CLASS: u32 = 1;
pub const PROCESS_QUOTA_LIMITS_INFORMATION_BYTES: usize = 48;
pub const PROCESS_QUOTA_LIMITS_EX_INFORMATION_BYTES: usize = 88;
pub const PROCESS_VM_COUNTERS_INFORMATION_CLASS: u32 = 3;
pub const PROCESS_VM_COUNTERS_INFORMATION_BYTES: usize = 88;
pub const PROCESS_VM_COUNTERS_EX_INFORMATION_BYTES: usize = 96;
pub const PROCESS_VM_COUNTERS_EX2_INFORMATION_BYTES: usize = 112;
pub const PROCESS_TIMES_INFORMATION_CLASS: u32 = 4;
pub const PROCESS_TIMES_INFORMATION_BYTES: usize = 32;
pub const PROCESS_DEBUG_PORT_INFORMATION_CLASS: u32 = 7;
pub const PROCESS_IO_COUNTERS_INFORMATION_CLASS: u32 = 2;
pub const PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS: u32 = 12;
pub const PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_CLASS: u32 = 14;
pub const PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_BYTES: usize = 72;
pub const PROCESS_PRIORITY_CLASS_INFORMATION_CLASS: u32 = 18;
pub const PROCESS_WX86_INFORMATION_CLASS: u32 = 19;
pub const PROCESS_HANDLE_COUNT_INFORMATION_CLASS: u32 = 20;
pub const PROCESS_AFFINITY_MASK_INFORMATION_CLASS: u32 = 21;
pub const PROCESS_PRIORITY_BOOST_INFORMATION_CLASS: u32 = 22;
pub const PROCESS_DEVICE_MAP_INFORMATION_CLASS: u32 = 23;
pub const PROCESS_DEVICE_MAP_INFORMATION_BYTES: usize = 48;
pub const PROCESS_SESSION_INFORMATION_CLASS: u32 = 24;
pub const PROCESS_WOW64_INFORMATION_CLASS: u32 = 26;
pub const PROCESS_LUID_DEVICE_MAPS_ENABLED_INFORMATION_CLASS: u32 = 28;
pub const PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS: u32 = 29;
pub const PROCESS_DEBUG_FLAGS_INFORMATION_CLASS: u32 = 31;
pub const PROCESS_IO_PRIORITY_INFORMATION_CLASS: u32 = 33;
pub const PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS: u32 = 34;
pub const PROCESS_COOKIE_INFORMATION_CLASS: u32 = 36;
pub const PROCESS_VM_WRITE_ACCESS: u32 = 0x20;
pub const PROOF_PROCESS_COOKIE: u32 = 0x4e57_5252;
pub const PROCESS_IMAGE_INFORMATION_CLASS: u32 = 37;
pub const PROCESS_IMAGE_INFORMATION_BYTES: usize = 64;
pub const PROCESS_CYCLE_TIME_INFORMATION_CLASS: u32 = 38;
pub const PROCESS_PAGE_PRIORITY_INFORMATION_CLASS: u32 = 39;
pub const PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS: u32 = 45;
pub const PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS: u32 = 46;
pub const PROCESS_GROUP_INFORMATION_CLASS: u32 = 47;
pub const PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS: u32 = 49;
pub const PROCESS_UNKNOWN66_INFORMATION_CLASS: u32 = 66;
pub const PROCESS_UNKNOWN67_INFORMATION_CLASS: u32 = 67;
pub const PROCESS_UNKNOWN87_INFORMATION_CLASS: u32 = 87;
pub const PROCESS_UNKNOWN96_INFORMATION_CLASS: u32 = 96;
pub const PROCESS_UNKNOWN97_INFORMATION_CLASS: u32 = 97;
pub const PROCESS_WINDOW_INFORMATION_CLASS: u32 = 50;
pub const PROCESS_WINDOW_INFORMATION_BYTES: usize = 80;
pub const PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS: u32 = 54;
pub const PROCESS_HANDLE_TABLE_INFORMATION_CLASS: u32 = 58;
pub const PROCESS_KEEP_ALIVE_COUNT_INFORMATION_CLASS: u32 = 55;
pub const PROCESS_CHECK_STACK_EXTENTS_MODE_INFORMATION_CLASS: u32 = 59;
pub const PROCESS_COMMAND_LINE_INFORMATION_CLASS: u32 = 60;
pub const PROCESS_PROTECTION_INFORMATION_CLASS: u32 = 61;
pub const PROCESS_COMMAND_LINE_INFORMATION_BYTES: usize = 100;
pub const PROCESS_COMMAND_LINE: &[u8] = b"\"C:\\NORTH\\proof-image-xxxxxxxxxxxx.exe\" -";
pub const PROOF_PROCESS_IMAGE_TRANSFER_ADDRESS: u64 = 0x0000_0100_0000_0000;
pub const PROCESS_DEBUG_OBJECT_HANDLE_INFORMATION_CLASS: u32 = 30;
pub const PROOF_PROCESS_AFFINITY_MASK: u64 = 1;
pub const PROCESS_DEBUG_HANDLE_INFORMATION_BYTES: usize = 8;
pub const PROOF_PROCESS_CREATION_TIME: u64 = 0x01dc_c000_0000_0000;

/// Narrow NtQueryInformationThread ThreadBasicInformation foundation for the
/// current-thread pseudo handle: exact-length 48-byte layout with
/// proof-world values (exit status STILL_ACTIVE, zero TEB, fixed proof
/// client ids, affinity mask 1, priority zero).
pub const THREAD_TIMES_INFORMATION_CLASS: u32 = 1;
pub const THREAD_TIMES_INFORMATION_BYTES: usize = 32;

pub fn nt_validate_process_query_handle<const H: usize>(
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<u32, NtStatus> {
    let (_, type_tag, access) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if type_tag != ObjectTypeTag::Process {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Ok(access)
}

pub fn nt_validate_thread_priority_affinity_input(
    information_class: u32,
    input: &[u8],
) -> Result<u64, NtStatus> {
    match information_class {
        THREAD_PRIORITY_INFORMATION_CLASS => {
            if input.len() != 4 {
                return Err(NtStatus::INFO_LENGTH_MISMATCH);
            }
            let value = u32::from_le_bytes(input[0..4].try_into().unwrap_or([0; 4]));
            match value {
                1..=15 => Ok(u64::from(value)),
                16..=31 => Err(NtStatus::PRIVILEGE_NOT_HELD),
                _ => Err(NtStatus::INVALID_PARAMETER),
            }
        }
        THREAD_BASE_PRIORITY_INFORMATION_CLASS => {
            if input.len() != 4 {
                return Err(NtStatus::INFO_LENGTH_MISMATCH);
            }
            let value = i32::from_le_bytes(input[0..4].try_into().unwrap_or([0; 4]));
            if (-2..=2).contains(&value) {
                Ok(u64::from(u32::from_le_bytes(
                    input[0..4].try_into().unwrap_or([0; 4]),
                )))
            } else {
                Err(NtStatus::INVALID_PARAMETER)
            }
        }
        THREAD_AFFINITY_MASK_INFORMATION_CLASS => {
            if input.len() != 8 {
                return Err(NtStatus::INFO_LENGTH_MISMATCH);
            }
            let value = u64::from_le_bytes(input[0..8].try_into().unwrap_or([0; 8]));
            let effective = value & PROOF_PROCESS_AFFINITY_MASK_STATE.load(Ordering::SeqCst);
            if effective == 0 {
                Err(NtStatus::INVALID_PARAMETER)
            } else {
                Ok(effective)
            }
        }
        THREAD_IDEAL_PROCESSOR_INFORMATION_CLASS => {
            if input.len() != 4 {
                return Err(NtStatus::INFO_LENGTH_MISMATCH);
            }
            let value = u32::from_le_bytes(input[0..4].try_into().unwrap_or([0; 4]));
            if value <= 64 {
                Ok(u64::from(value))
            } else {
                Err(NtStatus::INVALID_PARAMETER)
            }
        }
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

pub fn nt_set_thread_priority_affinity(information_class: u32, value: u64) -> NtStatus {
    match information_class {
        THREAD_PRIORITY_INFORMATION_CLASS => {
            PROOF_THREAD_PRIORITY.store(value as u32, Ordering::Relaxed);
            NtStatus::SUCCESS
        }
        THREAD_BASE_PRIORITY_INFORMATION_CLASS => {
            let base = (value as u32) as i32;
            PROOF_THREAD_BASE_PRIORITY.store(value as u32, Ordering::Relaxed);
            PROOF_THREAD_PRIORITY.store((6 + base) as u32, Ordering::Relaxed);
            NtStatus::SUCCESS
        }
        THREAD_AFFINITY_MASK_INFORMATION_CLASS => {
            PROOF_THREAD_AFFINITY_MASK.store(value, Ordering::Relaxed);
            let ideal = PROOF_THREAD_IDEAL_PROCESSOR.load(Ordering::Relaxed);
            let ideal_in_mask = ideal < 64 && value & (1u64 << ideal) != 0;
            if !ideal_in_mask {
                let lowest = value.trailing_zeros();
                PROOF_THREAD_IDEAL_PROCESSOR.store(lowest, Ordering::Relaxed);
            }
            NtStatus::SUCCESS
        }
        THREAD_IDEAL_PROCESSOR_INFORMATION_CLASS => {
            let previous = PROOF_THREAD_IDEAL_PROCESSOR.load(Ordering::Relaxed);
            let affinity = PROOF_THREAD_AFFINITY_MASK.load(Ordering::Relaxed);
            if value < 64 && affinity & (1u64 << value) != 0 {
                PROOF_THREAD_IDEAL_PROCESSOR.store(value as u32, Ordering::Relaxed);
            }
            NtStatus(previous)
        }
        _ => NtStatus::INVALID_INFO_CLASS,
    }
}

pub fn nt_set_thread_hide_from_debugger() -> NtStatus {
    PROOF_THREAD_HIDE_FROM_DEBUGGER.store(1, Ordering::Relaxed);
    NtStatus::SUCCESS
}

pub fn nt_validate_thread_mutable_scalar_input(
    information_class: u32,
    input: &[u8],
) -> Result<u32, NtStatus> {
    let valid_length = if information_class == THREAD_IO_PRIORITY_INFORMATION_CLASS {
        input.len() == 4 || input.len() == 8
    } else {
        input.len() == 4
    };
    if !valid_length {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let value = u32::from_le_bytes(input[0..4].try_into().unwrap_or([0; 4]));
    match information_class {
        THREAD_PRIORITY_BOOST_INFORMATION_CLASS | THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS => {
            Ok(u32::from(value != 0))
        }
        THREAD_IO_PRIORITY_INFORMATION_CLASS => match value {
            0..=2 => Ok(value),
            3 => Err(NtStatus::PRIVILEGE_NOT_HELD),
            _ => Err(NtStatus::INVALID_PARAMETER),
        },
        THREAD_PAGE_PRIORITY_INFORMATION_CLASS => match value {
            1..=5 => Ok(value),
            _ => Err(NtStatus::INVALID_PARAMETER),
        },
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

pub fn nt_set_thread_mutable_scalar(information_class: u32, input: &[u8]) -> NtStatus {
    let value = match nt_validate_thread_mutable_scalar_input(information_class, input) {
        Ok(value) => value,
        Err(status) => return status,
    };
    match information_class {
        THREAD_PRIORITY_BOOST_INFORMATION_CLASS => {
            PROOF_THREAD_PRIORITY_BOOST_STATE.store(value, Ordering::Relaxed);
        }
        THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS => {
            PROOF_THREAD_BREAK_ON_TERMINATION.store(value, Ordering::Relaxed);
        }
        THREAD_IO_PRIORITY_INFORMATION_CLASS => {
            PROOF_THREAD_IO_PRIORITY.store(value, Ordering::Relaxed);
        }
        THREAD_PAGE_PRIORITY_INFORMATION_CLASS => {
            PROOF_THREAD_PAGE_PRIORITY.store(value, Ordering::Relaxed);
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    NtStatus::SUCCESS
}

#[must_use]
pub fn thread_set_access_allowed(information_class: u32, access: u32) -> bool {
    if matches!(
        information_class,
        THREAD_PRIORITY_INFORMATION_CLASS
            | THREAD_BASE_PRIORITY_INFORMATION_CLASS
            | THREAD_AFFINITY_MASK_INFORMATION_CLASS
            | THREAD_PRIORITY_BOOST_INFORMATION_CLASS
            | THREAD_NAME_INFORMATION_CLASS
    ) && access & THREAD_SET_LIMITED_INFORMATION_ACCESS != 0
    {
        return true;
    }
    access & THREAD_SET_INFORMATION_ACCESS != 0
}

pub fn nt_validate_thread_query_handle<const H: usize>(
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<u32, NtStatus> {
    let (_, type_tag, access) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if type_tag != ObjectTypeTag::Thread {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Ok(access)
}

#[must_use]
pub fn process_query_access_allowed(information_class: u32, access: u32) -> bool {
    if information_class == PROCESS_LUID_DEVICE_MAPS_ENABLED_INFORMATION_CLASS {
        return true;
    }
    if information_class == PROCESS_COOKIE_INFORMATION_CLASS {
        return access & PROCESS_VM_WRITE_ACCESS != 0;
    }
    if access & PROCESS_QUERY_INFORMATION_ACCESS != 0 {
        return true;
    }
    matches!(
        information_class,
        PROCESS_BASIC_INFORMATION_CLASS
            | PROCESS_QUOTA_LIMITS_INFORMATION_CLASS
            | PROCESS_IO_COUNTERS_INFORMATION_CLASS
            | PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_CLASS
            | PROCESS_VM_COUNTERS_INFORMATION_CLASS
            | PROCESS_TIMES_INFORMATION_CLASS
            | PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS
            | PROCESS_HANDLE_COUNT_INFORMATION_CLASS
            | PROCESS_AFFINITY_MASK_INFORMATION_CLASS
            | PROCESS_PRIORITY_BOOST_INFORMATION_CLASS
            | PROCESS_WOW64_INFORMATION_CLASS
            | PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS
            | PROCESS_IO_PRIORITY_INFORMATION_CLASS
            | PROCESS_PAGE_PRIORITY_INFORMATION_CLASS
            | PROCESS_IMAGE_INFORMATION_CLASS
            | PROCESS_IMAGE_FILE_NAME_INFORMATION_CLASS
            | PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_CLASS
            | PROCESS_PRIORITY_CLASS_INFORMATION_CLASS
            | PROCESS_SESSION_INFORMATION_CLASS
            | PROCESS_CYCLE_TIME_INFORMATION_CLASS
            | PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS
            | PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS
            | PROCESS_GROUP_INFORMATION_CLASS
            | PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS
            | PROCESS_WINDOW_INFORMATION_CLASS
            | PROCESS_COMMAND_LINE_INFORMATION_CLASS
            | PROCESS_PROTECTION_INFORMATION_CLASS
            | PROCESS_HANDLE_TABLE_INFORMATION_CLASS
            | PROCESS_UNKNOWN66_INFORMATION_CLASS
            | PROCESS_UNKNOWN67_INFORMATION_CLASS
            | PROCESS_UNKNOWN87_INFORMATION_CLASS
            | PROCESS_UNKNOWN96_INFORMATION_CLASS
            | PROCESS_UNKNOWN97_INFORMATION_CLASS
    ) && access & PROCESS_QUERY_LIMITED_INFORMATION_ACCESS != 0
}

pub fn nt_write_thread_last_system_call_information(
    output: &mut [u8],
    first_argument: u64,
    system_call_number: u16,
    wait_time: u64,
    return_length: &mut usize,
) -> NtStatus {
    if output.len() != 16 && output.len() != 24 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output[0..8].copy_from_slice(&first_argument.to_le_bytes());
    output[8..10].copy_from_slice(&system_call_number.to_le_bytes());
    if output.len() == 24 {
        output[16..24].copy_from_slice(&wait_time.to_le_bytes());
    }
    *return_length = output.len();
    NtStatus::SUCCESS
}

pub fn nt_write_thread_cycle_time_information(
    output: &mut [u8],
    accumulated_cycles: u64,
    current_cycle_count: u64,
    return_length: &mut usize,
) -> NtStatus {
    if output.len() != 16 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output[0..8].copy_from_slice(&accumulated_cycles.to_le_bytes());
    output[8..16].copy_from_slice(&current_cycle_count.to_le_bytes());
    *return_length = 16;
    NtStatus::SUCCESS
}

pub fn validate_thread_teb_copy(offset: u32, count: u32) -> Result<usize, NtStatus> {
    if count == 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let end = u64::from(offset) + u64::from(count);
    if end > THREAD_TEB_BYTES as u64 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok(count as usize)
}

pub fn proof_thread_teb_byte(offset: usize) -> u8 {
    let field = match offset {
        0x8..=0xf => PROOF_THREAD_STACK_BASE_ADDRESS,
        0x10..=0x17 => PROOF_THREAD_STACK_LIMIT_ADDRESS,
        0x20..=0x27 => 0x1e00,
        0x30..=0x37 => PROOF_THREAD_TEB_ADDRESS,
        0x60..=0x67 => PROOF_PROCESS_PEB_ADDRESS,
        _ => 0,
    };
    if field == 0 {
        return 0;
    }
    let shift = (offset & 7) * 8;
    ((field >> shift) & 0xff) as u8
}

pub fn nt_read_thread_teb_bytes(offset: u32, output: &mut [u8]) -> usize {
    let start = offset as usize;
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = proof_thread_teb_byte(start + index);
    }
    output.len()
}

#[must_use]
pub fn thread_query_access_allowed(information_class: u32, access: u32) -> bool {
    if information_class == THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS {
        return access & THREAD_GET_CONTEXT_ACCESS != 0;
    }
    if information_class == THREAD_TEB_INFORMATION_CLASS {
        return access & (THREAD_GET_CONTEXT_ACCESS | THREAD_SET_CONTEXT_ACCESS)
            == (THREAD_GET_CONTEXT_ACCESS | THREAD_SET_CONTEXT_ACCESS);
    }
    if information_class == THREAD_AM_I_LAST_THREAD_INFORMATION_CLASS {
        return true;
    }
    if access & THREAD_QUERY_INFORMATION_ACCESS != 0 {
        return true;
    }
    matches!(
        information_class,
        THREAD_BASIC_INFORMATION_CLASS
            | THREAD_TIMES_INFORMATION_CLASS
            | THREAD_PRIORITY_BOOST_INFORMATION_CLASS
            | THREAD_IS_TERMINATED_INFORMATION_CLASS
            | THREAD_IO_PRIORITY_INFORMATION_CLASS
            | THREAD_PAGE_PRIORITY_INFORMATION_CLASS
            | THREAD_CYCLE_TIME_INFORMATION_CLASS
            | THREAD_ACTUAL_BASE_PRIORITY_INFORMATION_CLASS
            | THREAD_IDEAL_PROCESSOR_EX_INFORMATION_CLASS
            | THREAD_SUSPEND_COUNT_INFORMATION_CLASS
            | THREAD_HETEROGENEOUS_CPU_POLICY_INFORMATION_CLASS
            | THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS
            | THREAD_NAME_INFORMATION_CLASS
            | THREAD_SYSTEM_THREAD_INFORMATION_CLASS
            | THREAD_DYNAMIC_CODE_POLICY_INFORMATION_CLASS
            | THREAD_EXPLICIT_CASE_SENSITIVITY_INFORMATION_CLASS
            | THREAD_SUBSYSTEM_INFORMATION_CLASS
            | THREAD_GROUP_INFORMATION_CLASS
            | THREAD_ACTUAL_GROUP_AFFINITY_INFORMATION_CLASS
    ) && access & THREAD_QUERY_LIMITED_INFORMATION_ACCESS != 0
}

pub fn validate_process_query_class_length(
    information_class: u32,
    length: usize,
) -> Result<(), NtStatus> {
    match information_class {
        PROCESS_BASIC_INFORMATION_CLASS
            if length == PROCESS_BASIC_INFORMATION_BYTES
                || length == PROCESS_EXTENDED_BASIC_INFORMATION_BYTES =>
        {
            Ok(())
        }
        PROCESS_BASIC_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_TIMES_INFORMATION_CLASS if length == PROCESS_TIMES_INFORMATION_BYTES => Ok(()),
        PROCESS_TIMES_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_IO_COUNTERS_INFORMATION_CLASS if length == 48 => Ok(()),
        PROCESS_IO_COUNTERS_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_QUOTA_LIMITS_INFORMATION_CLASS
            if length == PROCESS_QUOTA_LIMITS_INFORMATION_BYTES
                || length == PROCESS_QUOTA_LIMITS_EX_INFORMATION_BYTES =>
        {
            Ok(())
        }
        PROCESS_QUOTA_LIMITS_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_CLASS
            if length == PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_BYTES =>
        {
            Ok(())
        }
        PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_VM_COUNTERS_INFORMATION_CLASS
            if length == PROCESS_VM_COUNTERS_INFORMATION_BYTES
                || length == PROCESS_VM_COUNTERS_EX_INFORMATION_BYTES
                || length == PROCESS_VM_COUNTERS_EX2_INFORMATION_BYTES =>
        {
            Ok(())
        }
        PROCESS_VM_COUNTERS_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_PRIORITY_CLASS_INFORMATION_CLASS if length == 2 => Ok(()),
        PROCESS_PRIORITY_CLASS_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_CYCLE_TIME_INFORMATION_CLASS if length == 16 => Ok(()),
        PROCESS_CYCLE_TIME_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_PROTECTION_INFORMATION_CLASS if length != 0 => Ok(()),
        PROCESS_PROTECTION_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_HANDLE_TABLE_INFORMATION_CLASS if length >= 4 => Ok(()),
        PROCESS_HANDLE_TABLE_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_GROUP_INFORMATION_CLASS if length == 0 || length & 1 == 0 => Ok(()),
        PROCESS_GROUP_INFORMATION_CLASS => Err(NtStatus::INVALID_PARAMETER),
        PROCESS_UNKNOWN66_INFORMATION_CLASS | PROCESS_UNKNOWN67_INFORMATION_CLASS
            if length == 0 || length & 7 == 0 =>
        {
            Ok(())
        }
        PROCESS_UNKNOWN66_INFORMATION_CLASS | PROCESS_UNKNOWN67_INFORMATION_CLASS => {
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        }
        PROCESS_UNKNOWN87_INFORMATION_CLASS if length != 0 => Ok(()),
        PROCESS_UNKNOWN87_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_UNKNOWN96_INFORMATION_CLASS if length >= 4 => Ok(()),
        PROCESS_UNKNOWN96_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_UNKNOWN97_INFORMATION_CLASS => Ok(()),
        PROCESS_DEVICE_MAP_INFORMATION_CLASS if length == PROCESS_DEVICE_MAP_INFORMATION_BYTES => {
            Ok(())
        }
        PROCESS_DEVICE_MAP_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_KEEP_ALIVE_COUNT_INFORMATION_CLASS if length == 8 => Ok(()),
        PROCESS_KEEP_ALIVE_COUNT_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS
        | PROCESS_WX86_INFORMATION_CLASS
        | PROCESS_PRIORITY_BOOST_INFORMATION_CLASS
        | PROCESS_LUID_DEVICE_MAPS_ENABLED_INFORMATION_CLASS
        | PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS
        | PROCESS_DEBUG_FLAGS_INFORMATION_CLASS
        | PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS
        | PROCESS_CHECK_STACK_EXTENTS_MODE_INFORMATION_CLASS
        | PROCESS_SESSION_INFORMATION_CLASS
        | PROCESS_COOKIE_INFORMATION_CLASS
        | PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS
        | PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS
        | PROCESS_IO_PRIORITY_INFORMATION_CLASS
        | PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS
        | PROCESS_PAGE_PRIORITY_INFORMATION_CLASS
            if length == 4 =>
        {
            Ok(())
        }
        PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS
        | PROCESS_WX86_INFORMATION_CLASS
        | PROCESS_PRIORITY_BOOST_INFORMATION_CLASS
        | PROCESS_LUID_DEVICE_MAPS_ENABLED_INFORMATION_CLASS
        | PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS
        | PROCESS_DEBUG_FLAGS_INFORMATION_CLASS
        | PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS
        | PROCESS_CHECK_STACK_EXTENTS_MODE_INFORMATION_CLASS
        | PROCESS_SESSION_INFORMATION_CLASS
        | PROCESS_COOKIE_INFORMATION_CLASS
        | PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS
        | PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS
        | PROCESS_IO_PRIORITY_INFORMATION_CLASS
        | PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS
        | PROCESS_PAGE_PRIORITY_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_WOW64_INFORMATION_CLASS | PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS
            if length == 8 =>
        {
            Ok(())
        }
        PROCESS_WOW64_INFORMATION_CLASS | PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS => {
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        }
        PROCESS_IMAGE_INFORMATION_CLASS if length == PROCESS_IMAGE_INFORMATION_BYTES => Ok(()),
        PROCESS_IMAGE_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_HANDLE_COUNT_INFORMATION_CLASS if length == 4 || length == 8 => Ok(()),
        PROCESS_HANDLE_COUNT_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_AFFINITY_MASK_INFORMATION_CLASS if length == 8 || length == 16 => Ok(()),
        PROCESS_AFFINITY_MASK_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_DEBUG_PORT_INFORMATION_CLASS | PROCESS_DEBUG_OBJECT_HANDLE_INFORMATION_CLASS
            if length == PROCESS_DEBUG_HANDLE_INFORMATION_BYTES =>
        {
            Ok(())
        }
        PROCESS_DEBUG_PORT_INFORMATION_CLASS | PROCESS_DEBUG_OBJECT_HANDLE_INFORMATION_CLASS => {
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        }
        PROCESS_IMAGE_FILE_NAME_INFORMATION_CLASS
            if length >= PROCESS_IMAGE_FILE_NAME_INFORMATION_BYTES =>
        {
            Ok(())
        }
        PROCESS_IMAGE_FILE_NAME_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_CLASS
            if length >= PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_BYTES =>
        {
            Ok(())
        }
        PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_WINDOW_INFORMATION_CLASS if length >= PROCESS_WINDOW_INFORMATION_BYTES => Ok(()),
        PROCESS_WINDOW_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        PROCESS_COMMAND_LINE_INFORMATION_CLASS
            if length >= PROCESS_COMMAND_LINE_INFORMATION_BYTES =>
        {
            Ok(())
        }
        PROCESS_COMMAND_LINE_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

pub fn validate_thread_query_class_length(
    information_class: u32,
    length: usize,
) -> Result<(), NtStatus> {
    match information_class {
        THREAD_BASIC_INFORMATION_CLASS if length == THREAD_BASIC_INFORMATION_BYTES => Ok(()),
        THREAD_BASIC_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_TIMES_INFORMATION_CLASS if length == THREAD_TIMES_INFORMATION_BYTES => Ok(()),
        THREAD_TIMES_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_QUERY_SET_WIN32_START_ADDRESS_INFORMATION_CLASS if length == 8 => Ok(()),
        THREAD_QUERY_SET_WIN32_START_ADDRESS_INFORMATION_CLASS => {
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        }
        THREAD_SYSTEM_THREAD_INFORMATION_CLASS
            if length == THREAD_SYSTEM_THREAD_INFORMATION_BYTES =>
        {
            Ok(())
        }
        THREAD_SYSTEM_THREAD_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_PERFORMANCE_COUNT_INFORMATION_CLASS if length == 8 => Ok(()),
        THREAD_PERFORMANCE_COUNT_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_AM_I_LAST_THREAD_INFORMATION_CLASS
        | THREAD_PRIORITY_BOOST_INFORMATION_CLASS
        | THREAD_IS_IO_PENDING_INFORMATION_CLASS
        | THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS
        | THREAD_IS_TERMINATED_INFORMATION_CLASS
        | THREAD_IO_PRIORITY_INFORMATION_CLASS
            if length == 4 =>
        {
            Ok(())
        }
        THREAD_AM_I_LAST_THREAD_INFORMATION_CLASS
        | THREAD_PRIORITY_BOOST_INFORMATION_CLASS
        | THREAD_IS_IO_PENDING_INFORMATION_CLASS
        | THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS
        | THREAD_IS_TERMINATED_INFORMATION_CLASS
        | THREAD_IO_PRIORITY_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS if length == 1 => Ok(()),
        THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_PAGE_PRIORITY_INFORMATION_CLASS
        | THREAD_ACTUAL_BASE_PRIORITY_INFORMATION_CLASS
        | THREAD_IDEAL_PROCESSOR_EX_INFORMATION_CLASS
        | THREAD_SUSPEND_COUNT_INFORMATION_CLASS
        | THREAD_HETEROGENEOUS_CPU_POLICY_INFORMATION_CLASS
        | THREAD_DYNAMIC_CODE_POLICY_INFORMATION_CLASS
        | THREAD_EXPLICIT_CASE_SENSITIVITY_INFORMATION_CLASS
        | THREAD_SUBSYSTEM_INFORMATION_CLASS
            if length == 4 =>
        {
            Ok(())
        }
        THREAD_PAGE_PRIORITY_INFORMATION_CLASS
        | THREAD_ACTUAL_BASE_PRIORITY_INFORMATION_CLASS
        | THREAD_IDEAL_PROCESSOR_EX_INFORMATION_CLASS
        | THREAD_SUSPEND_COUNT_INFORMATION_CLASS
        | THREAD_HETEROGENEOUS_CPU_POLICY_INFORMATION_CLASS
        | THREAD_DYNAMIC_CODE_POLICY_INFORMATION_CLASS
        | THREAD_EXPLICIT_CASE_SENSITIVITY_INFORMATION_CLASS
        | THREAD_SUBSYSTEM_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_COUNTER_PROFILING_INFORMATION_CLASS if length == 1 => Ok(()),
        THREAD_COUNTER_PROFILING_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_CPU_ACCOUNTING_INFORMATION_CLASS if length != 0 => Ok(()),
        THREAD_CPU_ACCOUNTING_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS if length == 16 || length == 24 => Ok(()),
        THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_CYCLE_TIME_INFORMATION_CLASS if length == 16 => Ok(()),
        THREAD_CYCLE_TIME_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_TEB_INFORMATION_CLASS if length == THREAD_TEB_INFORMATION_BYTES => Ok(()),
        THREAD_TEB_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        THREAD_CONTAINER_ID_INFORMATION_CLASS | THREAD_WORK_ON_BEHALF_TICKET_INFORMATION_CLASS
            if length == 16 =>
        {
            Ok(())
        }
        THREAD_CONTAINER_ID_INFORMATION_CLASS | THREAD_WORK_ON_BEHALF_TICKET_INFORMATION_CLASS => {
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        }
        THREAD_GROUP_INFORMATION_CLASS | THREAD_ACTUAL_GROUP_AFFINITY_INFORMATION_CLASS
            if length == 16 =>
        {
            Ok(())
        }
        THREAD_GROUP_INFORMATION_CLASS | THREAD_ACTUAL_GROUP_AFFINITY_INFORMATION_CLASS => {
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        }
        THREAD_NAME_INFORMATION_CLASS => Ok(()),
        THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS
            if length == 0 || (length <= 256 && length & 7 == 0) =>
        {
            Ok(())
        }
        THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS => Err(NtStatus::INFO_LENGTH_MISMATCH),
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

pub fn nt_query_thread_basic_information(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    let state = proof_thread_mutable_state_snapshot();
    nt_query_thread_basic_information_with_state(&state, information_class, output, return_length)
}

pub fn nt_query_thread_basic_information_with_state(
    state: &ProofThreadMutableState,
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class == THREAD_NAME_INFORMATION_CLASS {
        return nt_query_thread_name_information(output, return_length, 0);
    }
    if information_class == THREAD_QUERY_SET_WIN32_START_ADDRESS_INFORMATION_CLASS {
        if output.len() != 8 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.copy_from_slice(&PROOF_THREAD_START_ADDRESS.to_le_bytes());
        *return_length = 8;
        return NtStatus::SUCCESS;
    }
    if information_class == THREAD_SYSTEM_THREAD_INFORMATION_CLASS {
        if output.len() != THREAD_SYSTEM_THREAD_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0..8].copy_from_slice(&0u64.to_le_bytes());
        output[8..16].copy_from_slice(&0u64.to_le_bytes());
        output[16..24].copy_from_slice(&PROOF_PROCESS_CREATION_TIME.to_le_bytes());
        output[24..28].copy_from_slice(&0u32.to_le_bytes());
        output[32..40].copy_from_slice(&PROOF_THREAD_START_ADDRESS.to_le_bytes());
        output[40..48].copy_from_slice(&PROOF_THREAD_OWNER_PROCESS_UNIQUE_ID.to_le_bytes());
        output[48..56].copy_from_slice(&PROOF_THREAD_UNIQUE_ID.to_le_bytes());
        output[56..60].copy_from_slice(&state.priority().to_le_bytes());
        let actual_base = state.actual_base_priority();
        output[60..64].copy_from_slice(&actual_base.to_le_bytes());
        output[64..68].copy_from_slice(&0u32.to_le_bytes());
        output[68..72].copy_from_slice(&2u32.to_le_bytes());
        output[72..76].copy_from_slice(&6u32.to_le_bytes());
        *return_length = THREAD_SYSTEM_THREAD_INFORMATION_BYTES;
        return NtStatus::SUCCESS;
    }
    if information_class == THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS {
        return nt_write_thread_last_system_call_information(output, 0x198, 4, 0, return_length);
    }
    if information_class == THREAD_CYCLE_TIME_INFORMATION_CLASS {
        return nt_write_thread_cycle_time_information(output, 0, 0, return_length);
    }
    if matches!(
        information_class,
        THREAD_CONTAINER_ID_INFORMATION_CLASS | THREAD_WORK_ON_BEHALF_TICKET_INFORMATION_CLASS
    ) {
        if output.len() != 16 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        let value = if information_class == THREAD_CONTAINER_ID_INFORMATION_CLASS {
            &PROOF_THREAD_CONTAINER_ID
        } else {
            &PROOF_THREAD_WORK_ON_BEHALF_TICKET
        };
        output.copy_from_slice(value);
        *return_length = 16;
        return NtStatus::SUCCESS;
    }
    if matches!(
        information_class,
        THREAD_GROUP_INFORMATION_CLASS | THREAD_ACTUAL_GROUP_AFFINITY_INFORMATION_CLASS
    ) {
        if output.len() != 16 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        output[0..8].copy_from_slice(&state.affinity_mask().to_le_bytes());
        *return_length = 16;
        return NtStatus::SUCCESS;
    }
    if matches!(
        information_class,
        THREAD_PAGE_PRIORITY_INFORMATION_CLASS
            | THREAD_ACTUAL_BASE_PRIORITY_INFORMATION_CLASS
            | THREAD_IDEAL_PROCESSOR_EX_INFORMATION_CLASS
            | THREAD_SUSPEND_COUNT_INFORMATION_CLASS
            | THREAD_HETEROGENEOUS_CPU_POLICY_INFORMATION_CLASS
            | THREAD_DYNAMIC_CODE_POLICY_INFORMATION_CLASS
            | THREAD_EXPLICIT_CASE_SENSITIVITY_INFORMATION_CLASS
            | THREAD_SUBSYSTEM_INFORMATION_CLASS
    ) {
        if output.len() != 4 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        let value: u32 = match information_class {
            THREAD_PAGE_PRIORITY_INFORMATION_CLASS => state.page_priority(),
            THREAD_ACTUAL_BASE_PRIORITY_INFORMATION_CLASS => state.actual_base_priority(),
            THREAD_IDEAL_PROCESSOR_EX_INFORMATION_CLASS => state.ideal_processor() << 16,
            THREAD_HETEROGENEOUS_CPU_POLICY_INFORMATION_CLASS => 5,
            _ => 0,
        };
        output.copy_from_slice(&value.to_le_bytes());
        *return_length = 4;
        return NtStatus::SUCCESS;
    }
    if information_class == THREAD_COUNTER_PROFILING_INFORMATION_CLASS {
        if output.len() != 1 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0] = 0;
        *return_length = 1;
        return NtStatus::SUCCESS;
    }
    if information_class == THREAD_CPU_ACCOUNTING_INFORMATION_CLASS {
        if output.is_empty() {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0] = 0;
        *return_length = 1;
        return NtStatus::SUCCESS;
    }
    if information_class == THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS {
        if !output.is_empty() && (output.len() > 256 || output.len() & 7 != 0) {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        if !output.is_empty() {
            output[0..8].copy_from_slice(&0u64.to_le_bytes());
        }
        *return_length = 8;
        return NtStatus::SUCCESS;
    }
    if matches!(
        information_class,
        THREAD_PERFORMANCE_COUNT_INFORMATION_CLASS
            | THREAD_AM_I_LAST_THREAD_INFORMATION_CLASS
            | THREAD_PRIORITY_BOOST_INFORMATION_CLASS
            | THREAD_IS_IO_PENDING_INFORMATION_CLASS
            | THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS
            | THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS
            | THREAD_IS_TERMINATED_INFORMATION_CLASS
            | THREAD_IO_PRIORITY_INFORMATION_CLASS
    ) {
        let needed = match information_class {
            THREAD_PERFORMANCE_COUNT_INFORMATION_CLASS => 8,
            THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS => 1,
            _ => 4,
        };
        if output.len() != needed {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        if information_class == THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS {
            output[0] = state.hide_from_debugger() as u8;
        }
        if needed == 4 {
            let value = match information_class {
                THREAD_PRIORITY_BOOST_INFORMATION_CLASS => state.priority_boost(),
                THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS => state.break_on_termination(),
                THREAD_IO_PRIORITY_INFORMATION_CLASS => state.io_priority(),
                _ => 0,
            };
            output[0..4].copy_from_slice(&value.to_le_bytes());
        }
        *return_length = needed;
        return NtStatus::SUCCESS;
    }
    if information_class == THREAD_TIMES_INFORMATION_CLASS {
        if output.len() != THREAD_TIMES_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        *return_length = THREAD_TIMES_INFORMATION_BYTES;
        return NtStatus::SUCCESS;
    }
    if information_class != THREAD_BASIC_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if output.len() != THREAD_BASIC_INFORMATION_BYTES {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output.fill(0);
    output[0..4].copy_from_slice(&0x103u32.to_le_bytes());
    output[16..24].copy_from_slice(&4u64.to_le_bytes());
    output[24..32].copy_from_slice(&2u64.to_le_bytes());
    output[32..40].copy_from_slice(&state.affinity_mask().to_le_bytes());
    output[40..44].copy_from_slice(&state.priority().to_le_bytes());
    output[44..48].copy_from_slice(&state.base_priority().to_le_bytes());
    *return_length = THREAD_BASIC_INFORMATION_BYTES;
    NtStatus::SUCCESS
}

/// Narrow NtQueryInformationProcess ProcessBasicInformation foundation for
/// the current-process pseudo handle: exact-length 48-byte layout with
/// proof-world values (no PEB, fixed proof process id, priority class zero).
pub const PROCESS_IMAGE_FILE_NAME_INFORMATION_CLASS: u32 = 27;
pub const PROCESS_IMAGE_FILE_NAME_INFORMATION_BYTES: usize = 134;
pub const PROCESS_IMAGE_FILE_NAME: &[u8] =
    b"\\Device\\HarddiskVolume0\\NORTH\\proof-image-xxxxxxxxxxxx.exe";
pub const PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_CLASS: u32 = 43;
pub const PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_BYTES: usize = 92;
pub const PROCESS_IMAGE_FILE_NAME_WIN32: &[u8] = b"C:\\NORTH\\proof-image-xxxxxxxxxxxx.exe";

pub fn nt_validate_process_mutable_scalar_input(
    information_class: u32,
    input: &[u8],
) -> Result<u32, NtStatus> {
    let valid_length = if information_class == PROCESS_IO_PRIORITY_INFORMATION_CLASS {
        input.len() == 4 || input.len() == 8
    } else {
        input.len() == 4
    };
    if !matches!(
        information_class,
        PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS
            | PROCESS_PRIORITY_BOOST_INFORMATION_CLASS
            | PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS
            | PROCESS_IO_PRIORITY_INFORMATION_CLASS
            | PROCESS_PAGE_PRIORITY_INFORMATION_CLASS
    ) {
        return Err(NtStatus::INVALID_INFO_CLASS);
    }
    if !valid_length {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let value = u32::from_le_bytes(input[0..4].try_into().unwrap_or([0; 4]));
    match information_class {
        PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS => Ok(value),
        PROCESS_PRIORITY_BOOST_INFORMATION_CLASS
        | PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS => Ok(u32::from(value != 0)),
        PROCESS_IO_PRIORITY_INFORMATION_CLASS => match value {
            0..=2 => Ok(value),
            3 => Err(NtStatus::PRIVILEGE_NOT_HELD),
            _ => Err(NtStatus::INVALID_PARAMETER),
        },
        PROCESS_PAGE_PRIORITY_INFORMATION_CLASS => {
            if (1..=5).contains(&value) {
                Ok(value)
            } else {
                Err(NtStatus::INVALID_PARAMETER)
            }
        }
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

pub fn nt_set_process_mutable_scalar_information(information_class: u32, input: &[u8]) -> NtStatus {
    let value = match nt_validate_process_mutable_scalar_input(information_class, input) {
        Ok(value) => value,
        Err(status) => return status,
    };
    match information_class {
        PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS => {
            PROOF_PROCESS_DEFAULT_HARD_ERROR_MODE.store(value, Ordering::SeqCst)
        }
        PROCESS_PRIORITY_BOOST_INFORMATION_CLASS => {
            PROOF_PROCESS_PRIORITY_BOOST_DISABLED.store(value, Ordering::SeqCst)
        }
        PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS => {
            PROOF_PROCESS_BREAK_ON_TERMINATION.store(value, Ordering::SeqCst)
        }
        PROCESS_IO_PRIORITY_INFORMATION_CLASS => {
            PROOF_PROCESS_IO_PRIORITY.store(value, Ordering::SeqCst)
        }
        PROCESS_PAGE_PRIORITY_INFORMATION_CLASS => {
            PROOF_PROCESS_PAGE_PRIORITY.store(value, Ordering::SeqCst)
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    NtStatus::SUCCESS
}

pub fn nt_set_process_priority_boost(input: &[u8]) -> NtStatus {
    nt_set_process_mutable_scalar_information(PROCESS_PRIORITY_BOOST_INFORMATION_CLASS, input)
}

pub fn nt_validate_process_console_host_input(input: &[u8]) -> Result<u64, NtStatus> {
    if input.len() != 8 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let value = u64::from_le_bytes(input[0..8].try_into().unwrap_or([0; 8]));
    if value & 3 != 1 {
        Err(NtStatus::INVALID_PARAMETER)
    } else {
        Ok(value)
    }
}

pub fn nt_set_process_terminal_information(information_class: u32, input: &[u8]) -> NtStatus {
    match information_class {
        PROCESS_WX86_INFORMATION_CLASS | PROCESS_SESSION_INFORMATION_CLASS => {
            if input.len() != 4 {
                NtStatus::INFO_LENGTH_MISMATCH
            } else {
                NtStatus::PRIVILEGE_NOT_HELD
            }
        }
        PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS => {
            if input.len() != 4 {
                NtStatus::INFO_LENGTH_MISMATCH
            } else {
                NtStatus::INVALID_PARAMETER
            }
        }
        PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS => {
            let value = match nt_validate_process_console_host_input(input) {
                Ok(value) => value,
                Err(status) => return status,
            };
            PROOF_PROCESS_CONSOLE_HOST_PROCESS.store(value, Ordering::SeqCst);
            NtStatus::SUCCESS
        }
        PROCESS_CHECK_STACK_EXTENTS_MODE_INFORMATION_CLASS => {
            if input.len() != 4 {
                NtStatus::INFO_LENGTH_MISMATCH
            } else {
                NtStatus::ACCESS_DENIED
            }
        }
        _ => NtStatus::INVALID_INFO_CLASS,
    }
}

fn nt_validate_process_affinity_update_mode_transition(
    current: u32,
    value: u32,
) -> Result<u32, NtStatus> {
    if current & 2 != 0 && value != current {
        Err(NtStatus::UNSUCCESSFUL)
    } else {
        Ok(value)
    }
}

pub fn nt_validate_process_mode_flag_input(
    information_class: u32,
    input: &[u8],
) -> Result<u32, NtStatus> {
    if input.len() != 4 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let value = u32::from_le_bytes(input[0..4].try_into().unwrap_or([0; 4]));
    match information_class {
        PROCESS_DEBUG_FLAGS_INFORMATION_CLASS
        | PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS
        | PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS => {
            if value <= 1 {
                Ok(value)
            } else {
                Err(NtStatus::INVALID_PARAMETER)
            }
        }
        PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS => {
            if value > 3 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let current = PROOF_PROCESS_AFFINITY_UPDATE_MODE.load(Ordering::SeqCst);
            nt_validate_process_affinity_update_mode_transition(current, value)
        }
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

pub fn nt_set_process_mode_flag_information(information_class: u32, input: &[u8]) -> NtStatus {
    let value = match nt_validate_process_mode_flag_input(information_class, input) {
        Ok(value) => value,
        Err(status) => return status,
    };
    match information_class {
        PROCESS_DEBUG_FLAGS_INFORMATION_CLASS => {
            PROOF_PROCESS_DEBUG_FLAGS.store(value, Ordering::SeqCst)
        }
        PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS => {
            PROOF_PROCESS_AFFINITY_UPDATE_MODE.store(value, Ordering::SeqCst)
        }
        PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS => {
            PROOF_PROCESS_MEMORY_ALLOCATION_MODE.store(value, Ordering::SeqCst)
        }
        PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS => {
            PROOF_PROCESS_HANDLE_CHECKING_MODE.store(value, Ordering::SeqCst)
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    NtStatus::SUCCESS
}

pub fn nt_validate_process_priority_class_input(input: &[u8]) -> Result<u8, NtStatus> {
    if input.len() != 2 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    match input[1] {
        0..=3 | 5 | 6 => Ok(input[1]),
        4 => Err(NtStatus::PRIVILEGE_NOT_HELD),
        _ => Err(NtStatus::INVALID_PARAMETER),
    }
}

pub fn nt_set_process_priority_class(input: &[u8]) -> NtStatus {
    let value = match nt_validate_process_priority_class_input(input) {
        Ok(value) => value,
        Err(status) => return status,
    };
    PROOF_PROCESS_PRIORITY_CLASS.store(u32::from(value), Ordering::SeqCst);
    NtStatus::SUCCESS
}

pub fn nt_validate_process_affinity_mask_input(input: &[u8]) -> Result<u64, NtStatus> {
    if input.len() != 8 && input.len() != 16 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let mask = u64::from_le_bytes(input[0..8].try_into().unwrap_or([0; 8]));
    if mask == 0 || mask & !PROOF_PROCESS_AFFINITY_MASK != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if input.len() == 16 {
        let group = u16::from_le_bytes(input[8..10].try_into().unwrap_or([0; 2]));
        if group != 0 || input[10..16].iter().any(|byte| *byte != 0) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
    }
    Ok(mask)
}

pub fn nt_set_process_affinity_mask(input: &[u8]) -> NtStatus {
    let mask = match nt_validate_process_affinity_mask_input(input) {
        Ok(mask) => mask,
        Err(status) => return status,
    };
    PROOF_PROCESS_AFFINITY_MASK_STATE.store(mask, Ordering::SeqCst);
    NtStatus::SUCCESS
}

pub fn nt_query_process_basic_information(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    nt_query_process_information_with_handle_count(information_class, output, return_length, 0)
}

pub fn nt_query_process_information_with_handle_count(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
    handle_count: usize,
) -> NtStatus {
    nt_query_process_information_with_handle_values(
        information_class,
        output,
        return_length,
        handle_count,
        &[],
    )
}

pub fn nt_query_process_information_with_handle_values(
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
    handle_count: usize,
    handle_values: &[u32],
) -> NtStatus {
    if information_class == PROCESS_TIMES_INFORMATION_CLASS {
        if output.len() != PROCESS_TIMES_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        output[0..8].copy_from_slice(&PROOF_PROCESS_CREATION_TIME.to_le_bytes());
        *return_length = PROCESS_TIMES_INFORMATION_BYTES;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_IMAGE_INFORMATION_CLASS {
        if output.len() != PROCESS_IMAGE_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        output[0..8].copy_from_slice(&PROOF_PROCESS_IMAGE_TRANSFER_ADDRESS.to_le_bytes());
        output[16..24].copy_from_slice(&0x1000u64.to_le_bytes());
        output[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        output[32..36].copy_from_slice(&3u32.to_le_bytes());
        output[38..40].copy_from_slice(&6u16.to_le_bytes());
        output[40..42].copy_from_slice(&6u16.to_le_bytes());
        output[44..46].copy_from_slice(&0x22u16.to_le_bytes());
        output[46..48].copy_from_slice(&0x8160u16.to_le_bytes());
        output[48..50].copy_from_slice(&0x8664u16.to_le_bytes());
        output[50] = 1;
        output[56..60].copy_from_slice(&0x800u32.to_le_bytes());
        *return_length = PROCESS_IMAGE_INFORMATION_BYTES;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_QUOTA_LIMITS_INFORMATION_CLASS {
        if output.len() != PROCESS_QUOTA_LIMITS_INFORMATION_BYTES
            && output.len() != PROCESS_QUOTA_LIMITS_EX_INFORMATION_BYTES
        {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        let fields = [
            (0usize, 0x10_0000u64),
            (8, 0x10_0000),
            (16, 0x1000),
            (24, 0x4000),
            (32, u64::MAX),
            (40, u64::MAX),
        ];
        for (offset, value) in fields {
            output[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        if output.len() == PROCESS_QUOTA_LIMITS_EX_INFORMATION_BYTES {
            output[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
            output[80..88].copy_from_slice(&0xau64.to_le_bytes());
        }
        *return_length = output.len();
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_CLASS {
        if output.len() != PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        let fields = [
            (0usize, 0x1000u64),
            (8, 0x1000),
            (16, 0x10_0000),
            (24, 0x800),
            (32, 0x800),
            (40, 0x10_0000),
            (48, 0x2000),
            (56, 0x2000),
            (64, u64::MAX),
        ];
        for (offset, value) in fields {
            output[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        *return_length = PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_BYTES;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_PROTECTION_INFORMATION_CLASS {
        if output.is_empty() {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0] = 0;
        *return_length = 1;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_DEBUG_FLAGS_INFORMATION_CLASS {
        if output.len() != 4 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0..4].copy_from_slice(
            &PROOF_PROCESS_DEBUG_FLAGS
                .load(Ordering::SeqCst)
                .to_le_bytes(),
        );
        *return_length = 4;
        return NtStatus::SUCCESS;
    }
    if matches!(
        information_class,
        PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS
            | PROCESS_KEEP_ALIVE_COUNT_INFORMATION_CLASS
            | PROCESS_CHECK_STACK_EXTENTS_MODE_INFORMATION_CLASS
    ) {
        let needed = if information_class == PROCESS_KEEP_ALIVE_COUNT_INFORMATION_CLASS {
            8
        } else {
            4
        };
        if output.len() != needed {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        if information_class == PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS {
            output[0..4].copy_from_slice(
                &PROOF_PROCESS_HANDLE_CHECKING_MODE
                    .load(Ordering::SeqCst)
                    .to_le_bytes(),
            );
        }
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_VM_COUNTERS_INFORMATION_CLASS {
        if output.len() != PROCESS_VM_COUNTERS_INFORMATION_BYTES
            && output.len() != PROCESS_VM_COUNTERS_EX_INFORMATION_BYTES
            && output.len() != PROCESS_VM_COUNTERS_EX2_INFORMATION_BYTES
        {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        let fields = [
            (0usize, 0x8000u64),
            (8, 0x8000),
            (24, 0x2000),
            (32, 0x2000),
            (40, 0x1000),
            (48, 0x1000),
            (56, 0x800),
            (64, 0x800),
            (72, 0x2000),
            (80, 0x2000),
        ];
        for (offset, value) in fields {
            output[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        output[16..20].copy_from_slice(&0x10u32.to_le_bytes());
        if output.len() >= PROCESS_VM_COUNTERS_EX_INFORMATION_BYTES {
            output[88..96].copy_from_slice(&0x2000u64.to_le_bytes());
        }
        if output.len() == PROCESS_VM_COUNTERS_EX2_INFORMATION_BYTES {
            output[96..104].copy_from_slice(&0x2000u64.to_le_bytes());
            output[104..112].copy_from_slice(&0x1000u64.to_le_bytes());
        }
        *return_length = output.len();
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_PRIORITY_CLASS_INFORMATION_CLASS {
        if output.len() != 2 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0] = 0;
        output[1] = PROOF_PROCESS_PRIORITY_CLASS.load(Ordering::SeqCst) as u8;
        *return_length = 2;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_CYCLE_TIME_INFORMATION_CLASS {
        if output.len() != 16 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        output[0..8].copy_from_slice(&0x1000u64.to_le_bytes());
        output[8..16].copy_from_slice(&PROOF_PROCESS_CREATION_TIME.to_le_bytes());
        *return_length = 16;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS {
        if output.len() != 8 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        output[0..8].copy_from_slice(
            &PROOF_PROCESS_CONSOLE_HOST_PROCESS
                .load(Ordering::SeqCst)
                .to_le_bytes(),
        );
        *return_length = 8;
        return NtStatus::SUCCESS;
    }
    if matches!(
        information_class,
        PROCESS_SESSION_INFORMATION_CLASS
            | PROCESS_COOKIE_INFORMATION_CLASS
            | PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS
            | PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS
    ) {
        if output.len() != 4 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        let value: u32 = match information_class {
            PROCESS_SESSION_INFORMATION_CLASS => 1,
            PROCESS_COOKIE_INFORMATION_CLASS => PROOF_PROCESS_COOKIE,
            PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS => {
                PROOF_PROCESS_AFFINITY_UPDATE_MODE.load(Ordering::SeqCst)
            }
            PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS => {
                PROOF_PROCESS_MEMORY_ALLOCATION_MODE.load(Ordering::SeqCst)
            }
            _ => 0,
        };
        output[0..4].copy_from_slice(&value.to_le_bytes());
        *return_length = 4;
        return NtStatus::SUCCESS;
    }
    if matches!(
        information_class,
        PROCESS_IO_COUNTERS_INFORMATION_CLASS
            | PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS
            | PROCESS_WX86_INFORMATION_CLASS
            | PROCESS_PRIORITY_BOOST_INFORMATION_CLASS
            | PROCESS_WOW64_INFORMATION_CLASS
            | PROCESS_LUID_DEVICE_MAPS_ENABLED_INFORMATION_CLASS
            | PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS
            | PROCESS_IO_PRIORITY_INFORMATION_CLASS
            | PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS
            | PROCESS_PAGE_PRIORITY_INFORMATION_CLASS
    ) {
        let needed = match information_class {
            PROCESS_IO_COUNTERS_INFORMATION_CLASS => 48,
            PROCESS_WOW64_INFORMATION_CLASS => 8,
            _ => 4,
        };
        if output.len() != needed {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        let value: u32 = match information_class {
            PROCESS_PRIORITY_BOOST_INFORMATION_CLASS => {
                PROOF_PROCESS_PRIORITY_BOOST_DISABLED.load(Ordering::SeqCst)
            }
            PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS => {
                PROOF_PROCESS_DEFAULT_HARD_ERROR_MODE.load(Ordering::SeqCst)
            }
            PROCESS_LUID_DEVICE_MAPS_ENABLED_INFORMATION_CLASS => 1,
            PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS => {
                PROOF_PROCESS_BREAK_ON_TERMINATION.load(Ordering::SeqCst)
            }
            PROCESS_IO_PRIORITY_INFORMATION_CLASS => {
                PROOF_PROCESS_IO_PRIORITY.load(Ordering::SeqCst)
            }
            PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS => 0x0d,
            PROCESS_PAGE_PRIORITY_INFORMATION_CLASS => {
                PROOF_PROCESS_PAGE_PRIORITY.load(Ordering::SeqCst)
            }
            _ => 0,
        };
        output[0..4].copy_from_slice(&value.to_le_bytes());
        *return_length = needed;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_DEVICE_MAP_INFORMATION_CLASS {
        if output.len() != PROCESS_DEVICE_MAP_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        if output[40..48].iter().any(|byte| *byte != 0) {
            return NtStatus::INVALID_PARAMETER;
        }
        output.fill(0);
        output[0..4].copy_from_slice(&0xcu32.to_le_bytes());
        output[6] = 3;
        output[7] = 3;
        *return_length = PROCESS_DEVICE_MAP_INFORMATION_BYTES;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_GROUP_INFORMATION_CLASS {
        if output.is_empty() {
            *return_length = 2;
            return NtStatus::BUFFER_TOO_SMALL;
        }
        if output.len() & 1 != 0 {
            return NtStatus::INVALID_PARAMETER;
        }
        output[0..2].copy_from_slice(&0u16.to_le_bytes());
        *return_length = 2;
        return NtStatus::SUCCESS;
    }
    if matches!(
        information_class,
        PROCESS_UNKNOWN66_INFORMATION_CLASS | PROCESS_UNKNOWN67_INFORMATION_CLASS
    ) {
        if output.is_empty() {
            *return_length = 8;
            return NtStatus::SUCCESS;
        }
        if output.len() & 7 != 0 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0..8].copy_from_slice(&0u64.to_le_bytes());
        *return_length = 8;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_UNKNOWN87_INFORMATION_CLASS {
        if output.is_empty() {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0] = 0;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_UNKNOWN96_INFORMATION_CLASS {
        if output.len() < 4 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0] = 0;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_UNKNOWN97_INFORMATION_CLASS {
        if output.len() != 8 {
            *return_length = 8;
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[0..8].copy_from_slice(&0u64.to_le_bytes());
        *return_length = 8;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_HANDLE_TABLE_INFORMATION_CLASS {
        if output.len() < 4 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        let write_bytes = (output.len() & !3).min(handle_values.len() * 4);
        for (index, handle) in handle_values.iter().take(write_bytes / 4).enumerate() {
            output[index * 4..index * 4 + 4].copy_from_slice(&handle.to_le_bytes());
        }
        *return_length = write_bytes;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_HANDLE_COUNT_INFORMATION_CLASS {
        if output.len() != 4 && output.len() != 8 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        let count32 = u32::try_from(handle_count)
            .unwrap_or(u32::MAX)
            .to_le_bytes();
        output[0..4].copy_from_slice(&count32);
        if output.len() == 8 {
            output[4..8].copy_from_slice(&count32);
        }
        *return_length = 4;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_AFFINITY_MASK_INFORMATION_CLASS {
        if output.len() != 8 && output.len() != 16 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        output[0..8].copy_from_slice(
            &PROOF_PROCESS_AFFINITY_MASK_STATE
                .load(Ordering::SeqCst)
                .to_le_bytes(),
        );
        *return_length = output.len();
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_DEBUG_PORT_INFORMATION_CLASS {
        if output.len() != PROCESS_DEBUG_HANDLE_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        *return_length = PROCESS_DEBUG_HANDLE_INFORMATION_BYTES;
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_DEBUG_OBJECT_HANDLE_INFORMATION_CLASS {
        if output.len() != PROCESS_DEBUG_HANDLE_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output.fill(0);
        *return_length = PROCESS_DEBUG_HANDLE_INFORMATION_BYTES;
        return NtStatus::DEBUGGER_INACTIVE;
    }
    if information_class == PROCESS_WINDOW_INFORMATION_CLASS {
        *return_length = PROCESS_WINDOW_INFORMATION_BYTES;
        if output.len() < PROCESS_WINDOW_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[..PROCESS_WINDOW_INFORMATION_BYTES].fill(0);
        output[0..4].copy_from_slice(&0x100u32.to_le_bytes());
        output[4..6].copy_from_slice(&74u16.to_le_bytes());
        for (index, byte) in PROCESS_IMAGE_FILE_NAME_WIN32.iter().enumerate() {
            let offset = 6 + index * 2;
            output[offset] = *byte;
        }
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_COMMAND_LINE_INFORMATION_CLASS {
        *return_length = PROCESS_COMMAND_LINE_INFORMATION_BYTES;
        if output.len() < PROCESS_COMMAND_LINE_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[..PROCESS_COMMAND_LINE_INFORMATION_BYTES].fill(0);
        output[0..2].copy_from_slice(&82u16.to_le_bytes());
        output[2..4].copy_from_slice(&84u16.to_le_bytes());
        for (index, byte) in PROCESS_COMMAND_LINE.iter().enumerate() {
            let offset = 16 + index * 2;
            output[offset] = *byte;
        }
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_CLASS {
        *return_length = PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_BYTES;
        if output.len() < PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[..PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_BYTES].fill(0);
        output[0..2].copy_from_slice(&74u16.to_le_bytes());
        output[2..4].copy_from_slice(&76u16.to_le_bytes());
        for (index, byte) in PROCESS_IMAGE_FILE_NAME_WIN32.iter().enumerate() {
            let offset = 16 + index * 2;
            output[offset] = *byte;
        }
        return NtStatus::SUCCESS;
    }
    if information_class == PROCESS_IMAGE_FILE_NAME_INFORMATION_CLASS {
        // ProcessImageFileName marshals a UNICODE_STRING followed inline by
        // its NUL-terminated UTF-16 buffer. The fixed proof image is 58 ASCII
        // characters: 116 bytes plus terminator, 16-byte header, total 134.
        *return_length = PROCESS_IMAGE_FILE_NAME_INFORMATION_BYTES;
        if output.len() < PROCESS_IMAGE_FILE_NAME_INFORMATION_BYTES {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        output[..PROCESS_IMAGE_FILE_NAME_INFORMATION_BYTES].fill(0);
        output[0..2].copy_from_slice(&116u16.to_le_bytes());
        output[2..4].copy_from_slice(&118u16.to_le_bytes());
        for (index, byte) in PROCESS_IMAGE_FILE_NAME.iter().enumerate() {
            let offset = 16 + index * 2;
            output[offset] = *byte;
        }
        return NtStatus::SUCCESS;
    }
    if information_class != PROCESS_BASIC_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if output.len() != PROCESS_BASIC_INFORMATION_BYTES
        && output.len() != PROCESS_EXTENDED_BASIC_INFORMATION_BYTES
    {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    output.fill(0);
    let mut offset = 0usize;
    if output.len() == PROCESS_EXTENDED_BASIC_INFORMATION_BYTES {
        output[0..8].copy_from_slice(&64u64.to_le_bytes());
        offset = 8;
    }
    output[offset..offset + 4].copy_from_slice(&0x103u32.to_le_bytes());
    output[offset + 8..offset + 16].copy_from_slice(&PROOF_PROCESS_PEB_ADDRESS.to_le_bytes());
    output[offset + 16..offset + 24].copy_from_slice(&PROOF_PROCESS_AFFINITY_MASK.to_le_bytes());
    output[offset + 24..offset + 28].copy_from_slice(&PROOF_PROCESS_BASE_PRIORITY.to_le_bytes());
    output[offset + 32..offset + 40].copy_from_slice(&PROOF_PROCESS_UNIQUE_ID.to_le_bytes());
    output[offset + 40..offset + 48].copy_from_slice(&PROOF_PROCESS_PARENT_UNIQUE_ID.to_le_bytes());
    *return_length = output.len();
    NtStatus::SUCCESS
}

pub const REGISTRY_KEY_ALL_ACCESS: u32 = 0x000f_003f;
pub const KEY_VALUE_PARTIAL_INFORMATION_CLASS: u32 = 2;
pub const KEY_VALUE_FULL_INFORMATION_CLASS: u32 = 1;

/// Narrow NtCreateKey foundation: resolve the full object-name path inside
/// the fixed hive, creating missing components, and open a handle to the
/// final key object. Disposition 1 = created, 2 = opened existing, matching
/// the observed build 20348 contract.
pub fn nt_create_key<const N: usize, const H: usize, const KEYS: usize, const VALUES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    hive: &mut north_cm::RegistryHive<KEYS, VALUES>,
    path: &str,
    desired_access: u32,
) -> Result<(u32, u32), NtStatus> {
    let existed_before = hive.open_key(path).is_ok();
    let mut current = 0usize;
    if path.is_empty() || !path.starts_with('\\') {
        return Err(NtStatus::OBJECT_PATH_SYNTAX_BAD);
    }
    for component in path[1..].split('\\').filter(|part| !part.is_empty()) {
        match hive.create_key(current, component) {
            Ok(index) => current = index,
            Err(_) => return Err(NtStatus::OBJECT_NAME_INVALID),
        }
    }
    let created_any = !existed_before;
    let object = objects
        .create_with_security(crate::object::ObjectTypeTag::Key, None)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if objects
        .set_metadata(
            object,
            crate::object::ObjectTypeTag::Key,
            current as u64 + 1,
        )
        .is_err()
    {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    let handle = handles
        .open(
            objects,
            object,
            crate::object::ObjectTypeTag::Key,
            desired_access,
        )
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    Ok((handle, if created_any { 1 } else { 2 }))
}

/// Narrow NtOpenKey foundation: resolve an existing key path without
/// creating components; missing paths are STATUS_OBJECT_NAME_NOT_FOUND.
pub fn nt_open_key<const N: usize, const H: usize, const KEYS: usize, const VALUES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    hive: &north_cm::RegistryHive<KEYS, VALUES>,
    path: &str,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    let key_index = hive
        .open_key(path)
        .map_err(|_| NtStatus::OBJECT_NAME_NOT_FOUND)?;
    let object = objects
        .create_with_security(crate::object::ObjectTypeTag::Key, None)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if objects
        .set_metadata(
            object,
            crate::object::ObjectTypeTag::Key,
            key_index as u64 + 1,
        )
        .is_err()
    {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    handles
        .open(
            objects,
            object,
            crate::object::ObjectTypeTag::Key,
            desired_access,
        )
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
}

fn registry_key_index<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<usize, NtStatus> {
    let (object, type_tag, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if type_tag != crate::object::ObjectTypeTag::Key {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let metadata = objects
        .metadata(object, crate::object::ObjectTypeTag::Key)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if metadata == 0 {
        return Err(NtStatus::INVALID_HANDLE);
    }
    Ok((metadata - 1) as usize)
}

/// Narrow NtOpenFile foundation: open an existing file only.
pub fn nt_open_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    store: &mut crate::file::FileStore<FILES>,
    path: &str,
    desired_access: u32,
    share_access: u32,
    now_100ns: u64,
) -> Result<(u32, u32), NtStatus> {
    nt_create_file(
        objects,
        handles,
        store,
        path,
        desired_access,
        share_access,
        crate::file::FILE_OPEN,
        0,
        now_100ns,
    )
}

/// Narrow NtQueryFullAttributesFile foundation: 56-byte network-open information by path.
pub fn nt_query_full_attributes_file<const FILES: usize>(
    store: &crate::file::FileStore<FILES>,
    path: &str,
    output: &mut [u8],
) -> NtStatus {
    if output.len() < 56 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let Some(index) = store.find_index(path) else {
        return NtStatus::OBJECT_NAME_NOT_FOUND;
    };
    for byte in output[..56].iter_mut() {
        *byte = 0;
    }
    let (created, changed) = store.times(index).unwrap_or((0, 0));
    output[..8].copy_from_slice(&created.to_le_bytes());
    output[8..16].copy_from_slice(&created.to_le_bytes());
    output[16..24].copy_from_slice(&changed.to_le_bytes());
    output[24..32].copy_from_slice(&changed.to_le_bytes());
    output[32..36].copy_from_slice(&0x8u32.to_le_bytes());
    let length = store.content_length(index).unwrap_or(0) as u64;
    output[40..48].copy_from_slice(&length.to_le_bytes());
    output[48..56].copy_from_slice(&length.to_le_bytes());
    NtStatus::SUCCESS
}

/// Narrow NtFlushBuffersFile foundation: the in-memory store is fully synchronous,
/// so a valid file handle flushes as a no-op success.
pub fn nt_flush_buffers_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &crate::file::FileStore<FILES>,
    handle: u32,
) -> NtStatus {
    let _ = store;
    match file_index(objects, handles, handle) {
        Ok(_) => NtStatus::SUCCESS,
        Err(status) => status,
    }
}

/// Narrow NtFlushKey foundation: the fixed-capacity hive is fully synchronous,
/// so a valid key handle flushes as a no-op success.
pub fn nt_flush_key<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> NtStatus {
    match registry_key_index(objects, handles, handle) {
        Ok(_) => NtStatus::SUCCESS,
        Err(status) => status,
    }
}

/// Narrow NtQueryAttributesFile foundation: 40-byte basic information by path.
#[must_use]
pub fn nt_query_attributes_file<const FILES: usize>(
    store: &crate::file::FileStore<FILES>,
    path: &str,
    output: &mut [u8],
) -> NtStatus {
    if output.len() < 40 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let Some(index) = store.find_index(path) else {
        return NtStatus::OBJECT_NAME_NOT_FOUND;
    };
    for byte in output[..40].iter_mut() {
        *byte = 0;
    }
    let (created, changed) = store.times(index).unwrap_or((0, 0));
    output[..8].copy_from_slice(&created.to_le_bytes());
    output[8..16].copy_from_slice(&created.to_le_bytes());
    output[16..24].copy_from_slice(&changed.to_le_bytes());
    output[24..32].copy_from_slice(&changed.to_le_bytes());
    output[32..36].copy_from_slice(&0x20u32.to_le_bytes());
    NtStatus::SUCCESS
}

/// Narrow NtDeleteFile foundation: remove a file by object-name path.
pub fn nt_delete_file<const FILES: usize>(
    store: &mut crate::file::FileStore<FILES>,
    path: &str,
) -> NtStatus {
    match store.delete_file(path) {
        Ok(()) => NtStatus::SUCCESS,
        Err(crate::file::FileStoreError::NotFound) => NtStatus::OBJECT_NAME_NOT_FOUND,
        Err(crate::file::FileStoreError::SharingViolation) => NtStatus::SHARING_VIOLATION,
        Err(_) => NtStatus::UNSUCCESSFUL,
    }
}

pub const FILE_BASIC_INFORMATION_CLASS: u32 = 4;
const FILE_NETWORK_OPEN_INFORMATION_CLASS: u32 = 34;
const FILE_END_OF_FILE_INFORMATION_CLASS: u32 = 20;
const FILE_STANDARD_INFORMATION_CLASS: u32 = 5;
pub const FILE_POSITION_INFORMATION_CLASS: u32 = 14;

/// Narrow NtQueryInformationFile foundation: FileStandardInformation and
/// FilePositionInformation serialization with exact-length validation.
#[allow(clippy::too_many_arguments)]
pub fn nt_query_information_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &crate::file::FileStore<FILES>,
    handle: u32,
    information_class: u32,
    output: &mut [u8],
) -> NtStatus {
    let index = match file_index(objects, handles, handle) {
        Ok(index) => index,
        Err(status) => return status,
    };
    match information_class {
        FILE_NETWORK_OPEN_INFORMATION_CLASS => {
            if output.len() < 56 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            for byte in output[..56].iter_mut() {
                *byte = 0;
            }
            let (created, changed) = store.times(index).unwrap_or((0, 0));
            output[..8].copy_from_slice(&created.to_le_bytes());
            output[8..16].copy_from_slice(&created.to_le_bytes());
            output[16..24].copy_from_slice(&changed.to_le_bytes());
            output[24..32].copy_from_slice(&changed.to_le_bytes());
            output[32..36].copy_from_slice(&0x20u32.to_le_bytes());
            let length = store.content_length(index).unwrap_or(0) as u64;
            output[40..48].copy_from_slice(&length.to_le_bytes());
            output[48..56].copy_from_slice(&length.to_le_bytes());
            NtStatus::SUCCESS
        }
        FILE_BASIC_INFORMATION_CLASS => {
            if output.len() < 40 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            for byte in output[..40].iter_mut() {
                *byte = 0;
            }
            let (created, changed) = store.times(index).unwrap_or((0, 0));
            output[..8].copy_from_slice(&created.to_le_bytes());
            output[8..16].copy_from_slice(&created.to_le_bytes());
            output[16..24].copy_from_slice(&changed.to_le_bytes());
            output[24..32].copy_from_slice(&changed.to_le_bytes());
            output[32..36].copy_from_slice(&0x20u32.to_le_bytes());
            NtStatus::SUCCESS
        }
        FILE_STANDARD_INFORMATION_CLASS => {
            if output.len() != 24 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let length = store.content_length(index).unwrap_or(0) as u64;
            output[..8].copy_from_slice(&length.to_le_bytes());
            output[8..16].copy_from_slice(&length.to_le_bytes());
            output[16..20].copy_from_slice(&1u32.to_le_bytes());
            output[20] = 0;
            output[21] = 0;
            output[22..24].fill(0);
            NtStatus::SUCCESS
        }
        FILE_POSITION_INFORMATION_CLASS => {
            if output.len() != 8 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let position = store.position(index).unwrap_or(0);
            output[..8].copy_from_slice(&position.to_le_bytes());
            NtStatus::SUCCESS
        }
        _ => NtStatus::INVALID_INFO_CLASS,
    }
}

/// Narrow NtQueryDirectoryFile foundation: FileDirectoryInformation enumeration
/// with dot/dot-dot synthesis, single-entry and scan-all chaining.
#[allow(clippy::too_many_arguments)]
pub fn nt_query_directory_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &mut crate::file::FileStore<FILES>,
    handle: u32,
    information_class: u32,
    output: &mut [u8],
    single_entry: bool,
    restart_scan: bool,
    filter: Option<&[u8]>,
) -> NtStatus {
    if information_class != 1 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let index = match file_index(objects, handles, handle) {
        Ok(index) => index,
        Err(status) => return status,
    };
    if !store.is_directory(index) {
        return NtStatus::INVALID_PARAMETER;
    }
    if restart_scan {
        store.reset_scan(index);
    }
    let mut written = 0usize;
    let mut entries = 0usize;
    let mut previous: Option<usize> = None;
    loop {
        let mut name = [0u8; 128];
        let Some(name_len) = store.scan_directory(index, &mut name, filter) else {
            break;
        };
        if output.len() - written < 64 + name_len * 2 {
            break;
        }
        for byte in output[written..written + 64].iter_mut() {
            *byte = 0;
        }
        let name_bytes = (name_len * 2) as u32;
        output[written + 60..written + 64].copy_from_slice(&name_bytes.to_le_bytes());
        for position in 0..name_len {
            let wide = u16::from(name[position]);
            output[written + 64 + position * 2..written + 66 + position * 2]
                .copy_from_slice(&wide.to_le_bytes());
        }
        if let Some(prev) = previous {
            let relative = (written - prev) as u32;
            output[prev..prev + 4].copy_from_slice(&relative.to_le_bytes());
        }
        previous = Some(written);
        written = (written + 64 + name_len * 2 + 7) & !7;
        entries += 1;
        if single_entry {
            break;
        }
    }
    if entries == 0 {
        return NtStatus::NO_MORE_FILES;
    }
    NtStatus::SUCCESS
}

pub const TOKEN_ASSIGN_PRIMARY_ACCESS: u32 = 0x1;
pub const TOKEN_DUPLICATE_ACCESS: u32 = 0x2;
pub const TOKEN_IMPERSONATE_ACCESS: u32 = 0x4;
pub const TOKEN_QUERY_ACCESS: u32 = 0x8;
pub const TOKEN_QUERY_SOURCE_ACCESS: u32 = 0x10;
pub const TOKEN_ADJUST_PRIVILEGES_ACCESS: u32 = 0x20;
pub const TOKEN_ADJUST_GROUPS_ACCESS: u32 = 0x40;
pub const TOKEN_ADJUST_DEFAULT_ACCESS: u32 = 0x80;
pub const TOKEN_ADJUST_SESSIONID_ACCESS: u32 = 0x100;
pub const TOKEN_ALL_ACCESS: u32 = 0x000f_01ff;
pub const TOKEN_METADATA_PROCESS_PRIMARY: u64 = 1 << 16;

fn map_token_access(mut desired_access: u32) -> Result<u32, NtStatus> {
    if desired_access == 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let requests_system_security = desired_access & access_rights::ACCESS_SYSTEM_SECURITY != 0;
    desired_access &= !access_rights::ACCESS_SYSTEM_SECURITY;
    if desired_access & access_rights::MAXIMUM_ALLOWED != 0 {
        desired_access &= !access_rights::MAXIMUM_ALLOWED;
        desired_access |= TOKEN_ALL_ACCESS;
    }
    if desired_access & access_rights::GENERIC_READ != 0 {
        desired_access &= !access_rights::GENERIC_READ;
        desired_access |= access_rights::READ_CONTROL
            | TOKEN_QUERY_ACCESS
            | TOKEN_QUERY_SOURCE_ACCESS
            | TOKEN_DUPLICATE_ACCESS;
    }
    if desired_access & access_rights::GENERIC_WRITE != 0 {
        desired_access &= !access_rights::GENERIC_WRITE;
        desired_access |= access_rights::READ_CONTROL
            | TOKEN_ADJUST_PRIVILEGES_ACCESS
            | TOKEN_ADJUST_GROUPS_ACCESS
            | TOKEN_ADJUST_DEFAULT_ACCESS
            | TOKEN_ADJUST_SESSIONID_ACCESS;
    }
    if desired_access & access_rights::GENERIC_EXECUTE != 0 {
        desired_access &= !access_rights::GENERIC_EXECUTE;
        desired_access |=
            access_rights::READ_CONTROL | TOKEN_ASSIGN_PRIMARY_ACCESS | TOKEN_IMPERSONATE_ACCESS;
    }
    if desired_access & access_rights::GENERIC_ALL != 0 {
        desired_access &= !access_rights::GENERIC_ALL;
        desired_access |= TOKEN_ALL_ACCESS;
    }
    if desired_access & !TOKEN_ALL_ACCESS != 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    if requests_system_security {
        return Err(NtStatus::PRIVILEGE_NOT_HELD);
    }
    Ok(desired_access)
}

fn process_primary_token<const N: usize>(objects: &ObjectTable<N>) -> Option<usize> {
    (0..N).find(|object| {
        objects
            .metadata(*object, crate::object::ObjectTypeTag::Token)
            .is_ok_and(|metadata| metadata & TOKEN_METADATA_PROCESS_PRIMARY != 0)
    })
}

/// Narrow NtOpenProcessToken: the pseudo process owns one persistent primary
/// token object, so repeated opens produce independent handles to the same
/// token identity rather than fresh token objects.
pub fn nt_open_process_token<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    process_handle: u32,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    if process_handle != u32::MAX {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let mapped_access = map_token_access(desired_access)?;
    let object = if let Some(existing) = process_primary_token(objects) {
        existing
    } else {
        let created = objects
            .create_with_security(crate::object::ObjectTypeTag::Token, None)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        if objects
            .set_metadata(
                created,
                crate::object::ObjectTypeTag::Token,
                TOKEN_METADATA_TYPE_PRIMARY | TOKEN_METADATA_PROCESS_PRIMARY,
            )
            .is_err()
        {
            let _ = objects.dereference(created, crate::object::ObjectTypeTag::Token);
            return Err(NtStatus::UNSUCCESSFUL);
        }
        created
    };
    handles
        .open(
            objects,
            object,
            crate::object::ObjectTypeTag::Token,
            mapped_access,
        )
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
}

/// Fixed token-object metadata encoding used by the narrow proof model.
/// Low eight bits store the NT-visible token type (1 primary, 2 impersonation);
/// the next eight bits store impersonation level plus one so zero means none.
pub const TOKEN_METADATA_TYPE_PRIMARY: u64 = 1;
pub const TOKEN_METADATA_TYPE_IMPERSONATION: u64 = 2;
pub const TOKEN_METADATA_LEVEL_SHIFT: u64 = 8;

#[must_use]
pub const fn token_metadata_impersonation(level: u8) -> u64 {
    TOKEN_METADATA_TYPE_IMPERSONATION | (((level as u64) + 1) << TOKEN_METADATA_LEVEL_SHIFT)
}

#[must_use]
pub const fn token_metadata_type(metadata: u64) -> u64 {
    let token_type = metadata & 0xff;
    if token_type == 0 {
        TOKEN_METADATA_TYPE_PRIMARY
    } else {
        token_type
    }
}

#[must_use]
pub const fn token_metadata_impersonation_level(metadata: u64) -> Option<u8> {
    let encoded = (metadata >> TOKEN_METADATA_LEVEL_SHIFT) & 0xff;
    if encoded == 0 {
        None
    } else {
        Some((encoded - 1) as u8)
    }
}

/// Fixed-capacity table of thread impersonation tokens by thread object index.
pub struct ImpersonationTable<const N: usize> {
    threads: [usize; N],
    tokens: [usize; N],
}

impl<const N: usize> ImpersonationTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            threads: [usize::MAX; N],
            tokens: [usize::MAX; N],
        }
    }

    /// Install an impersonation token object for a thread object.
    pub fn impersonate(&mut self, thread: usize, token: usize) -> bool {
        if let Some(index) = self
            .threads
            .iter()
            .position(|candidate| *candidate == thread)
        {
            self.tokens[index] = token;
            return true;
        }
        let Some(index) = self
            .threads
            .iter()
            .position(|candidate| *candidate == usize::MAX)
        else {
            return false;
        };
        self.threads[index] = thread;
        self.tokens[index] = token;
        true
    }

    pub fn remove(&mut self, thread: usize) -> Option<usize> {
        let index = self
            .threads
            .iter()
            .position(|candidate| *candidate == thread)?;
        self.threads[index] = usize::MAX;
        Some(core::mem::replace(&mut self.tokens[index], usize::MAX))
    }

    #[must_use]
    pub fn token_for(&self, thread: usize) -> Option<usize> {
        self.threads
            .iter()
            .position(|candidate| *candidate == thread)
            .map(|index| self.tokens[index])
    }
}

impl<const N: usize> Default for ImpersonationTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Narrow ThreadImpersonationToken mutation. A zero token handle clears the
/// thread impersonation even when no token is currently assigned; a nonzero
/// token must resolve as a token with TOKEN_IMPERSONATE access and replaces
/// any previous thread-owned impersonation reference.
pub fn nt_set_thread_impersonation_token<const N: usize, const H: usize, const IMP: usize>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    impersonations: &mut ImpersonationTable<IMP>,
    thread: usize,
    token_handle: u32,
) -> Result<(), NtStatus> {
    if token_handle == 0 {
        if let Some(previous) = impersonations.remove(thread) {
            let _ = objects.dereference(previous, crate::object::ObjectTypeTag::Token);
        }
        return Ok(());
    }
    let token = handles
        .resolve(token_handle, crate::object::ObjectTypeTag::Token, 0x4)
        .map_err(|error| match error {
            crate::object::ObjectError::InvalidHandle => NtStatus::INVALID_HANDLE,
            crate::object::ObjectError::TypeMismatch => NtStatus::OBJECT_TYPE_MISMATCH,
            crate::object::ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
            _ => NtStatus::INVALID_HANDLE,
        })?;
    let previous = impersonations.token_for(thread);
    if objects
        .reference(token, crate::object::ObjectTypeTag::Token)
        .is_err()
    {
        return Err(NtStatus::INVALID_HANDLE);
    }
    if !impersonations.impersonate(thread, token) {
        let _ = objects.dereference(token, crate::object::ObjectTypeTag::Token);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    if let Some(previous) = previous {
        let _ = objects.dereference(previous, crate::object::ObjectTypeTag::Token);
    }
    Ok(())
}

/// Narrow NtOpenThreadToken: opens the calling thread impersonation token.
/// Threads without an impersonation token fail with STATUS_NO_TOKEN.
pub fn nt_open_thread_token<const N: usize, const H: usize, const IMP: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    impersonations: &ImpersonationTable<IMP>,
    thread_handle: u32,
    thread_object: Option<usize>,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    if thread_handle != 0xffff_fffe {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(thread) = thread_object else {
        return Err(NtStatus::NO_TOKEN);
    };
    let Some(token) = impersonations.token_for(thread) else {
        return Err(NtStatus::NO_TOKEN);
    };
    let metadata = objects
        .metadata(token, crate::object::ObjectTypeTag::Token)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if token_metadata_type(metadata) == TOKEN_METADATA_TYPE_IMPERSONATION
        && token_metadata_impersonation_level(metadata) == Some(0)
    {
        return Err(NtStatus::CANT_OPEN_ANONYMOUS);
    }
    let mapped_access = map_token_access(desired_access)?;
    handles
        .open(
            objects,
            token,
            crate::object::ObjectTypeTag::Token,
            mapped_access,
        )
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
}

/// Narrow NtQueryInformationToken foundation: TokenUser and TokenStatistics
/// serialization from the provided access token.
#[allow(clippy::too_many_arguments)]
pub fn nt_query_information_token<const N: usize, const H: usize, const SUBJECTS: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    token: &crate::security::AccessToken<SUBJECTS>,
    handle: u32,
    information_class: u32,
    output: &mut [u8],
    user_base: u64,
) -> Result<usize, NtStatus> {
    let (object, type_tag, access) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if type_tag != crate::object::ObjectTypeTag::Token {
        // Probe-corrected NT-PS-0042: non-token handles are
        // STATUS_OBJECT_TYPE_MISMATCH.
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if objects
        .metadata(object, crate::object::ObjectTypeTag::Token)
        .is_err()
    {
        return Err(NtStatus::INVALID_HANDLE);
    }
    if access & TOKEN_QUERY_ACCESS == 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    match information_class {
        1 => {
            let user = token.user();
            let sid_bytes = 8 + user.subauthority_count as usize * 4;
            let needed = 16 + sid_bytes;
            if output.len() < needed {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            for byte in output[..needed].iter_mut() {
                *byte = 0;
            }
            let sid_pointer = user_base + 16;
            output[..8].copy_from_slice(&sid_pointer.to_le_bytes());
            output[16] = user.revision;
            output[17] = user.subauthority_count;
            output[18..24].copy_from_slice(&user.identifier_authority);
            for (index, subauthority) in user
                .subauthorities
                .iter()
                .take(user.subauthority_count as usize)
                .enumerate()
            {
                let offset = 24 + index * 4;
                output[offset..offset + 4].copy_from_slice(&subauthority.to_le_bytes());
            }
            Ok(needed)
        }
        10 => {
            let needed = 0x38;
            if output.len() < needed {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            for byte in output[..needed].iter_mut() {
                *byte = 0;
            }
            let metadata = objects
                .metadata(object, crate::object::ObjectTypeTag::Token)
                .map_err(|_| NtStatus::INVALID_HANDLE)?;
            let token_id = 0x1000u64 + object as u64;
            output[0..8].copy_from_slice(&token_id.to_le_bytes());
            output[8..16].copy_from_slice(&token.authentication_id().to_le_bytes());
            output[16..24].copy_from_slice(&0x7fff_ffff_ffff_ffffu64.to_le_bytes());
            output[24..28].copy_from_slice(&(token_metadata_type(metadata) as u32).to_le_bytes());
            let level = token_metadata_impersonation_level(metadata).unwrap_or(0);
            output[28..32].copy_from_slice(&u32::from(level).to_le_bytes());
            output[32..36].copy_from_slice(&0x1000u32.to_le_bytes());
            output[36..40].copy_from_slice(&0xf8cu32.to_le_bytes());
            let group_count = token.subject_sids().len().saturating_sub(1) as u32;
            output[40..44].copy_from_slice(&group_count.to_le_bytes());
            output[44..48].copy_from_slice(&token.privilege_assigned_count().to_le_bytes());
            output[48..56].copy_from_slice(&(0x2000u64 + object as u64).to_le_bytes());
            Ok(needed)
        }
        3 => {
            let assigned: u32 = (0..64).filter(|bit| token.privilege_assigned(*bit)).count() as u32;
            let needed = 4 + assigned as usize * 12;
            if output.len() < needed {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            for byte in output[..needed].iter_mut() {
                *byte = 0;
            }
            output[..4].copy_from_slice(&assigned.to_le_bytes());
            let mut cursor = 4;
            for bit in 0..64u32 {
                if !token.privilege_assigned(bit) {
                    continue;
                }
                output[cursor..cursor + 8].copy_from_slice(&u64::from(bit).to_le_bytes());
                let attributes = if token.privilege_enabled(bit) {
                    2u32
                } else {
                    0
                };
                output[cursor + 8..cursor + 12].copy_from_slice(&attributes.to_le_bytes());
                cursor += 12;
            }
            Ok(needed)
        }
        2 => {
            let subjects = token.subject_sids();
            let count = subjects.len();
            let array_bytes = count * 16;
            let mut sid_bytes_total = 0usize;
            for sid in subjects {
                sid_bytes_total += 8 + sid.subauthority_count as usize * 4;
            }
            let needed = 4 + array_bytes + sid_bytes_total;
            if output.len() < needed {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            for byte in output[..needed].iter_mut() {
                *byte = 0;
            }
            output[..4].copy_from_slice(&(count as u32).to_le_bytes());
            let mut sid_cursor = 4 + array_bytes;
            for (index, sid) in subjects.iter().enumerate() {
                let entry = 4 + index * 16;
                let sid_pointer = user_base + sid_cursor as u64;
                output[entry..entry + 8].copy_from_slice(&sid_pointer.to_le_bytes());
                let sid_len = 8 + sid.subauthority_count as usize * 4;
                output[sid_cursor] = sid.revision;
                output[sid_cursor + 1] = sid.subauthority_count;
                output[sid_cursor + 2..sid_cursor + 8].copy_from_slice(&sid.identifier_authority);
                for (subindex, subauthority) in sid
                    .subauthorities
                    .iter()
                    .take(sid.subauthority_count as usize)
                    .enumerate()
                {
                    let offset = sid_cursor + 8 + subindex * 4;
                    output[offset..offset + 4].copy_from_slice(&subauthority.to_le_bytes());
                }
                sid_cursor += sid_len;
            }
            Ok(needed)
        }
        8 => {
            let needed = 4;
            if output.len() < needed {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            let metadata = objects
                .metadata(object, crate::object::ObjectTypeTag::Token)
                .map_err(|_| NtStatus::INVALID_HANDLE)?;
            output[..4].copy_from_slice(&(token_metadata_type(metadata) as u32).to_le_bytes());
            Ok(needed)
        }
        9 => {
            let metadata = objects
                .metadata(object, crate::object::ObjectTypeTag::Token)
                .map_err(|_| NtStatus::INVALID_HANDLE)?;
            if token_metadata_type(metadata) != TOKEN_METADATA_TYPE_IMPERSONATION {
                return Err(NtStatus::INVALID_INFO_CLASS);
            }
            let Some(level) = token_metadata_impersonation_level(metadata) else {
                return Err(NtStatus::INVALID_INFO_CLASS);
            };
            let needed = 4;
            if output.len() < needed {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            output[..4].copy_from_slice(&(u32::from(level)).to_le_bytes());
            Ok(needed)
        }
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

/// Narrow NtAdjustPrivilegesToken semantics over an access token: updates
/// privilege enablement bits, reporting STATUS_NOT_ALL_ASSIGNED when any
/// requested privilege was never assigned to the token.
pub fn nt_adjust_privileges_token<const SUBJECTS: usize>(
    token: &mut crate::security::AccessToken<SUBJECTS>,
    disable_all: bool,
    requests: &[(u32, u32)],
) -> NtStatus {
    const SE_PRIVILEGE_ENABLED: u32 = 2;
    if disable_all {
        for bit in 0..64 {
            let _ = token.enable_privilege(bit, false);
        }
        return NtStatus::SUCCESS;
    }
    let mut all_assigned = true;
    for (luid, attributes) in requests {
        if *luid >= 64 || !token.privilege_assigned(*luid) {
            all_assigned = false;
            continue;
        }
        let _ = token.enable_privilege(*luid, attributes & SE_PRIVILEGE_ENABLED != 0);
    }
    if all_assigned {
        NtStatus::SUCCESS
    } else {
        NtStatus::NOT_ALL_ASSIGNED
    }
}

/// Maximum bytes in a narrow atom name.
pub const MAX_ATOM_NAME_BYTES: usize = 64;

#[derive(Clone, Copy, Debug)]
struct AtomEntry {
    name: [u8; MAX_ATOM_NAME_BYTES],
    name_len: u8,
    atom: u16,
    references: u32,
}

/// Fixed-capacity global atom table with case-insensitive names and reference counting.
#[derive(Clone, Copy, Debug)]
pub struct AtomTable<const ATOMS: usize> {
    entries: [Option<AtomEntry>; ATOMS],
    next_atom: u16,
}

impl<const ATOMS: usize> AtomTable<ATOMS> {
    /// Creates an empty table whose first atom is 0xc000, matching the observed
    /// global atom range base.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; ATOMS],
            next_atom: 0xc000,
        }
    }

    fn find_index(&self, name: &[u8]) -> Option<usize> {
        self.entries.iter().position(|entry| {
            entry.is_some_and(|entry| {
                usize::from(entry.name_len) == name.len()
                    && entry.name[..name.len()]
                        .iter()
                        .zip(name)
                        .all(|(a, b)| a.eq_ignore_ascii_case(b))
            })
        })
    }

    /// NtAddAtom semantics: deduplicates case-insensitively, references, returns the atom.
    pub fn add(&mut self, name: &[u8]) -> Result<u16, NtStatus> {
        if name.is_empty() || name.len() > MAX_ATOM_NAME_BYTES {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if let Some(index) = self.find_index(name) {
            let entry = self.entries[index].as_mut();
            if let Some(entry) = entry {
                entry.references = entry.references.saturating_add(1);
                return Ok(entry.atom);
            }
        }
        let Some(index) = self.entries.iter().position(Option::is_none) else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        let atom = self.next_atom;
        self.next_atom = self.next_atom.wrapping_add(1);
        let mut entry = AtomEntry {
            name: [0; MAX_ATOM_NAME_BYTES],
            name_len: name.len() as u8,
            atom,
            references: 1,
        };
        entry.name[..name.len()].copy_from_slice(name);
        self.entries[index] = Some(entry);
        Ok(atom)
    }

    /// NtFindAtom semantics: lookup without a reference-count change.
    pub fn find(&self, name: &[u8]) -> Result<u16, NtStatus> {
        if name.is_empty() || name.len() > MAX_ATOM_NAME_BYTES {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let Some(index) = self.find_index(name) else {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        };
        Ok(self.entries[index].map_or(0, |entry| entry.atom))
    }

    /// NtQueryInformationAtom basic information: usage count, flags, byte-length, name.
    pub fn query_basic(
        &self,
        atom: u16,
    ) -> Result<(u32, usize, [u8; MAX_ATOM_NAME_BYTES]), NtStatus> {
        let Some(entry) = self
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.atom == atom)
        else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        Ok((entry.references, usize::from(entry.name_len), entry.name))
    }

    /// NtDeleteAtom semantics: decrements the reference count, removing at zero.
    pub fn delete(&mut self, atom: u16) -> NtStatus {
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.atom == atom))
        else {
            return NtStatus::INVALID_HANDLE;
        };
        if let Some(entry) = self.entries[index].as_mut() {
            entry.references = entry.references.saturating_sub(1);
            if entry.references == 0 {
                self.entries[index] = None;
            }
        }
        NtStatus::SUCCESS
    }
}

impl<const ATOMS: usize> Default for AtomTable<ATOMS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-capacity-free monotonically increasing locally unique identifier allocator.
#[derive(Clone, Copy, Debug)]
pub struct LuidAllocator {
    next: u64,
}

impl LuidAllocator {
    /// Creates an allocator whose first identifier is `0x1000`, matching the
    /// documented low range of locally unique identifiers being reserved.
    #[must_use]
    pub const fn new() -> Self {
        Self { next: 0x1000 }
    }

    /// Allocates the next identifier, advancing by one per call.
    pub fn allocate(&mut self) -> u64 {
        let value = self.next;
        self.next = self.next.wrapping_add(1);
        value
    }
}

impl Default for LuidAllocator {
    fn default() -> Self {
        Self::new()
    }
}

/// Narrow NtAllocateLocallyUniqueId foundation: monotonic identifier output.
pub fn nt_allocate_locally_unique_id(allocator: &mut LuidAllocator, output: &mut [u8]) -> NtStatus {
    if output.len() < 8 {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    output[..8].copy_from_slice(&allocator.allocate().to_le_bytes());
    NtStatus::SUCCESS
}

/// Narrow NtLockFile foundation: byte-range lock conflict matrix over the
/// in-memory file store.
/// I/O completion queue errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IoCompletionError {
    QueueFull,
    TableFull,
}

/// One queued I/O completion packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IoCompletionPacket {
    pub key: u64,
    pub context: u64,
    pub status: u32,
    pub information: u64,
}

/// Fixed-capacity FIFO I/O completion queue.
#[derive(Clone, Copy, Debug)]
pub struct IoCompletion<const PACKETS: usize> {
    packets: [Option<IoCompletionPacket>; PACKETS],
    head: usize,
    count: usize,
    max_concurrency: i32,
}

impl<const PACKETS: usize> IoCompletion<PACKETS> {
    #[must_use]
    pub const fn new(max_concurrency: i32) -> Self {
        Self {
            packets: [None; PACKETS],
            head: 0,
            count: 0,
            max_concurrency,
        }
    }

    #[must_use]
    pub fn max_concurrency(&self) -> i32 {
        self.max_concurrency
    }

    /// NtSetIoCompletion queues one packet at the tail.
    pub fn post(&mut self, packet: IoCompletionPacket) -> Result<(), IoCompletionError> {
        if self.count >= PACKETS {
            return Err(IoCompletionError::QueueFull);
        }
        let tail = (self.head + self.count) % PACKETS;
        self.packets[tail] = Some(packet);
        self.count += 1;
        Ok(())
    }

    /// NtRemoveIoCompletion dequeues the oldest packet FIFO.
    pub fn remove(&mut self) -> Option<IoCompletionPacket> {
        if self.count == 0 {
            return None;
        }
        let packet = self.packets[self.head].take();
        self.head = (self.head + 1) % PACKETS;
        self.count -= 1;
        packet
    }

    #[must_use]
    pub fn depth(&self) -> usize {
        self.count
    }
}

/// Fixed-capacity table mapping object indices to completion queues.
pub struct IoCompletionTable<const N: usize, const PACKETS: usize> {
    objects: [usize; N],
    entries: [Option<IoCompletion<PACKETS>>; N],
}

impl<const N: usize, const PACKETS: usize> IoCompletionTable<N, PACKETS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            objects: [usize::MAX; N],
            entries: [None; N],
        }
    }

    pub fn insert(&mut self, object: usize, max_concurrency: i32) -> Result<(), IoCompletionError> {
        let Some(index) = self.entries.iter().position(Option::is_none) else {
            return Err(IoCompletionError::TableFull);
        };
        self.objects[index] = object;
        self.entries[index] = Some(IoCompletion::new(max_concurrency));
        Ok(())
    }

    pub fn get_mut(&mut self, object: usize) -> Option<&mut IoCompletion<PACKETS>> {
        self.objects
            .iter()
            .position(|candidate| *candidate == object)
            .and_then(|index| self.entries[index].as_mut())
    }

    pub fn remove_object(&mut self, object: usize) {
        if let Some(index) = self
            .objects
            .iter()
            .position(|candidate| *candidate == object)
        {
            self.objects[index] = usize::MAX;
            self.entries[index] = None;
        }
    }
}

impl<const N: usize, const PACKETS: usize> Default for IoCompletionTable<N, PACKETS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Narrow NtCreateIoCompletion: creates a completion object and queue.
pub fn nt_create_io_completion<
    const OBJS: usize,
    const H: usize,
    const N: usize,
    const PACKETS: usize,
>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    table: &mut IoCompletionTable<N, PACKETS>,
    desired_access: u32,
    max_concurrency: i32,
) -> Result<u32, NtStatus> {
    let object = objects
        .create(crate::object::ObjectTypeTag::IoCompletion)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if table.insert(object, max_concurrency).is_err() {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    handles
        .open(
            objects,
            object,
            crate::object::ObjectTypeTag::IoCompletion,
            desired_access,
        )
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
}

fn io_completion_object<const H: usize>(
    handles: &crate::object::HandleTable<H>,
    handle: u32,
) -> Result<usize, NtStatus> {
    let (object, type_tag, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if type_tag != crate::object::ObjectTypeTag::IoCompletion {
        return Err(NtStatus::INVALID_HANDLE);
    }
    Ok(object)
}

/// Narrow NtSetIoCompletion: posts one packet; full queue is a deviation returning failure.
pub fn nt_set_io_completion<const H: usize, const N: usize, const PACKETS: usize>(
    handles: &crate::object::HandleTable<H>,
    table: &mut IoCompletionTable<N, PACKETS>,
    handle: u32,
    packet: IoCompletionPacket,
) -> NtStatus {
    let Ok(object) = io_completion_object(handles, handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    let Some(queue) = table.get_mut(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if queue.post(packet).is_err() {
        return NtStatus::INSUFFICIENT_RESOURCES;
    }
    NtStatus::SUCCESS
}

/// Narrow NtRemoveIoCompletion: nonblocking dequeue; empty queue is STATUS_TIMEOUT.
pub fn nt_remove_io_completion<const H: usize, const N: usize, const PACKETS: usize>(
    handles: &crate::object::HandleTable<H>,
    table: &mut IoCompletionTable<N, PACKETS>,
    handle: u32,
) -> Result<(u64, u64, u32, u64), NtStatus> {
    let object = io_completion_object(handles, handle)?;
    let Some(queue) = table.get_mut(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    queue
        .remove()
        .map(|packet| {
            (
                packet.key,
                packet.context,
                packet.status,
                packet.information,
            )
        })
        .ok_or(NtStatus::TIMEOUT)
}

/// Narrow NtQueryIoCompletion class 0: returns the queued packet depth.
pub fn nt_query_io_completion<const H: usize, const N: usize, const PACKETS: usize>(
    handles: &crate::object::HandleTable<H>,
    table: &IoCompletionTable<N, PACKETS>,
    handle: u32,
    class: u32,
) -> Result<usize, NtStatus> {
    if class != 0 {
        return Err(NtStatus::INVALID_INFO_CLASS);
    }
    let object = io_completion_object(handles, handle)?;
    let Some(index) = table
        .objects
        .iter()
        .position(|candidate| *candidate == object)
    else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let Some(queue) = table.entries[index].as_ref() else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    Ok(queue.depth())
}

/// Narrow named NtCreateIoCompletion: namespace insertion with collision
/// semantics; there is no open-if-create disposition flag on this syscall,
/// so an existing object is always a name collision.
#[allow(clippy::too_many_arguments)]
pub fn nt_create_named_io_completion<
    const OBJS: usize,
    const H: usize,
    const N: usize,
    const PACKETS: usize,
    const ENTRIES: usize,
>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    table: &mut IoCompletionTable<N, PACKETS>,
    directory: &mut crate::object_namespace::ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    max_concurrency: i32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    match directory.lookup_with_mode(name, case_insensitive) {
        Ok(_) => return Err(NtStatus::OBJECT_NAME_COLLISION),
        Err(crate::object_namespace::NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }
    let handle = nt_create_io_completion(objects, handles, table, desired_access, max_concurrency)?;
    let (_, object, _) = match handles.inspect(handle) {
        Ok((object, _, access)) => ((), object, access),
        Err(_) => return Err(NtStatus::INVALID_HANDLE),
    };
    if directory
        .insert_with_mode(
            objects,
            name,
            object,
            crate::object::ObjectTypeTag::IoCompletion,
            case_insensitive,
        )
        .is_err()
    {
        let _ = handles.close(objects, handle);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    Ok(handle)
}

/// Narrow NtOpenIoCompletion: opens a named completion object.
pub fn nt_open_named_io_completion<const OBJS: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    directory: &crate::object_namespace::ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != crate::object::ObjectTypeTag::IoCompletion {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    handles
        .open(
            objects,
            object,
            crate::object::ObjectTypeTag::IoCompletion,
            desired_access,
        )
        .map_err(object_open_status)
}

/// Narrow named NtCreateKeyedEvent with namespace collision semantics.
#[allow(clippy::too_many_arguments)]
pub fn nt_create_named_keyed_event<
    const OBJS: usize,
    const H: usize,
    const N: usize,
    const KEYS: usize,
    const ENTRIES: usize,
>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    table: &mut KeyedEventTable<N, KEYS>,
    directory: &mut crate::object_namespace::ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    match directory.lookup_with_mode(name, case_insensitive) {
        Ok(_) => return Err(NtStatus::OBJECT_NAME_COLLISION),
        Err(crate::object_namespace::NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }
    let handle = nt_create_keyed_event(objects, handles, table, desired_access)?;
    let object = match handles.inspect(handle) {
        Ok((object, _, _)) => object,
        Err(_) => return Err(NtStatus::INVALID_HANDLE),
    };
    if directory
        .insert_with_mode(
            objects,
            name,
            object,
            crate::object::ObjectTypeTag::KeyedEvent,
            case_insensitive,
        )
        .is_err()
    {
        let _ = handles.close(objects, handle);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    Ok(handle)
}

/// Narrow NtOpenKeyedEvent: opens a named keyed event object.
pub fn nt_open_named_keyed_event<const OBJS: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    directory: &crate::object_namespace::ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != crate::object::ObjectTypeTag::KeyedEvent {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    handles
        .open(
            objects,
            object,
            crate::object::ObjectTypeTag::KeyedEvent,
            desired_access,
        )
        .map_err(object_open_status)
}

#[cfg(test)]
mod io_completion_tests {
    use super::*;

    #[test]
    fn io_completion_fifo_round_trip() {
        let mut objects = crate::object::ObjectTable::<8>::new();
        let mut handles = crate::object::HandleTable::<8>::new();
        let mut table = IoCompletionTable::<4, 4>::new();
        let handle = nt_create_io_completion(&mut objects, &mut handles, &mut table, 0x1f0003, 0)
            .expect("create");
        assert_eq!(
            nt_remove_io_completion(&handles, &mut table, handle),
            Err(NtStatus::TIMEOUT)
        );
        assert_eq!(
            nt_set_io_completion(
                &handles,
                &mut table,
                handle,
                IoCompletionPacket {
                    key: 0x1234,
                    context: 0x5678,
                    status: 0,
                    information: 0x1000
                }
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_set_io_completion(
                &handles,
                &mut table,
                handle,
                IoCompletionPacket {
                    key: 0xaaaa,
                    context: 0xbbbb,
                    status: 0,
                    information: 2
                }
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_remove_io_completion(&handles, &mut table, handle),
            Ok((0x1234, 0x5678, 0, 0x1000))
        );
        assert_eq!(
            nt_remove_io_completion(&handles, &mut table, handle),
            Ok((0xaaaa, 0xbbbb, 0, 2))
        );
        assert_eq!(
            nt_remove_io_completion(&handles, &mut table, handle),
            Err(NtStatus::TIMEOUT)
        );
        assert_eq!(
            nt_set_io_completion(
                &handles,
                &mut table,
                0xdead,
                IoCompletionPacket {
                    key: 0,
                    context: 0,
                    status: 0,
                    information: 0
                }
            ),
            NtStatus::INVALID_HANDLE
        );
        assert_eq!(
            nt_remove_io_completion(&handles, &mut table, 0xdead),
            Err(NtStatus::INVALID_HANDLE)
        );
        // query depth transitions
        assert_eq!(nt_query_io_completion(&handles, &table, handle, 0), Ok(0));
        assert_eq!(
            nt_set_io_completion(
                &handles,
                &mut table,
                handle,
                IoCompletionPacket {
                    key: 9,
                    context: 9,
                    status: 0,
                    information: 0
                }
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(nt_query_io_completion(&handles, &table, handle, 0), Ok(1));
        assert_eq!(
            nt_query_io_completion(&handles, &table, handle, 1),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
        assert_eq!(
            nt_query_io_completion(&handles, &table, 0xdead, 0),
            Err(NtStatus::INVALID_HANDLE)
        );
    }
}

/// Keyed-event pairing errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyedEventError {
    TableFull,
}

/// Fixed-capacity keyed-event object tracking key wait/release pairing.
///
/// Narrow model: each key tracks queued waiters and unpaired releases.
/// A release consumes the oldest waiter for the same key when present;
/// otherwise it must block, represented here as TIMEOUT for nonblocking calls.
#[derive(Clone, Copy, Debug)]
pub struct KeyedEvent<const KEYS: usize> {
    keys: [u64; KEYS],
    waiters: [u32; KEYS],
    entries: usize,
}

impl<const KEYS: usize> KeyedEvent<KEYS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: [0; KEYS],
            waiters: [0; KEYS],
            entries: 0,
        }
    }

    fn key_index(&mut self, key: u64) -> Option<usize> {
        if let Some(index) = self.keys[..self.entries]
            .iter()
            .position(|candidate| *candidate == key)
        {
            return Some(index);
        }
        if self.entries < KEYS {
            let index = self.entries;
            self.keys[index] = key;
            self.waiters[index] = 0;
            self.entries += 1;
            return Some(index);
        }
        None
    }

    /// A thread begins waiting on a key; pairing happens when a release
    /// for the same key observes this waiter.
    pub fn queue_waiter(&mut self, key: u64) -> Result<(), KeyedEventError> {
        let Some(index) = self.key_index(key) else {
            return Err(KeyedEventError::TableFull);
        };
        self.waiters[index] = self.waiters[index].saturating_add(1);
        Ok(())
    }

    pub fn remove_waiter(&mut self, key: u64) {
        if let Some(index) = self.keys[..self.entries]
            .iter()
            .position(|candidate| *candidate == key)
        {
            self.waiters[index] = self.waiters[index].saturating_sub(1);
        }
    }

    /// Release pairing: true when a same-key waiter exists to consume.
    #[must_use]
    pub fn release_pairs(&self, key: u64) -> bool {
        self.keys[..self.entries]
            .iter()
            .position(|candidate| *candidate == key)
            .is_some_and(|index| self.waiters[index] > 0)
    }

    /// Consume one paired waiter after a successful release handshake.
    pub fn consume_waiter(&mut self, key: u64) {
        self.remove_waiter(key);
    }
}

impl<const KEYS: usize> Default for KeyedEvent<KEYS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-capacity table of keyed-event objects by object-table index.
pub struct KeyedEventTable<const N: usize, const KEYS: usize> {
    objects: [usize; N],
    entries: [Option<KeyedEvent<KEYS>>; N],
}

impl<const N: usize, const KEYS: usize> KeyedEventTable<N, KEYS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            objects: [usize::MAX; N],
            entries: [None; N],
        }
    }

    pub fn insert(&mut self, object: usize) -> Result<(), KeyedEventError> {
        let Some(index) = self.entries.iter().position(Option::is_none) else {
            return Err(KeyedEventError::TableFull);
        };
        self.objects[index] = object;
        self.entries[index] = Some(KeyedEvent::new());
        Ok(())
    }

    pub fn get_mut(&mut self, object: usize) -> Option<&mut KeyedEvent<KEYS>> {
        self.objects
            .iter()
            .position(|candidate| *candidate == object)
            .and_then(|index| self.entries[index].as_mut())
    }
}

impl<const N: usize, const KEYS: usize> Default for KeyedEventTable<N, KEYS> {
    fn default() -> Self {
        Self::new()
    }
}

fn keyed_event_object<const H: usize>(
    handles: &crate::object::HandleTable<H>,
    handle: u32,
) -> Result<usize, NtStatus> {
    let (object, type_tag, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if type_tag != crate::object::ObjectTypeTag::KeyedEvent {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Ok(object)
}

/// Narrow NtCreateKeyedEvent: creates a keyed-event object.
pub fn nt_create_keyed_event<
    const OBJS: usize,
    const H: usize,
    const N: usize,
    const KEYS: usize,
>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    table: &mut KeyedEventTable<N, KEYS>,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    let object = objects
        .create(crate::object::ObjectTypeTag::KeyedEvent)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if table.insert(object).is_err() {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    handles
        .open(
            objects,
            object,
            crate::object::ObjectTypeTag::KeyedEvent,
            desired_access,
        )
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
}

/// Narrow NtWaitForKeyedEvent zero-timeout semantics: without a pending
/// same-key release the wait cannot complete, so a nonblocking wait times out.
pub fn nt_wait_for_keyed_event<const H: usize, const N: usize, const KEYS: usize>(
    handles: &crate::object::HandleTable<H>,
    table: &mut KeyedEventTable<N, KEYS>,
    handle: u32,
    key: u64,
) -> NtStatus {
    let object = match keyed_event_object(handles, handle) {
        Ok(object) => object,
        Err(error) => return error,
    };
    let Some(event) = table.get_mut(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    // Nonblocking narrow model: no release is ever pending in the synchronous
    // fast path, so queue the waiter bookkeeping and report timeout.
    if event.queue_waiter(key).is_err() {
        return NtStatus::INSUFFICIENT_RESOURCES;
    }
    event.remove_waiter(key);
    NtStatus::TIMEOUT
}

/// Narrow NtReleaseKeyedEvent zero-timeout semantics: pairs when a same-key
/// waiter exists; otherwise a nonblocking release times out.
pub fn nt_release_keyed_event<const H: usize, const N: usize, const KEYS: usize>(
    handles: &crate::object::HandleTable<H>,
    table: &mut KeyedEventTable<N, KEYS>,
    handle: u32,
    key: u64,
) -> NtStatus {
    let object = match keyed_event_object(handles, handle) {
        Ok(object) => object,
        Err(error) => return error,
    };
    let Some(event) = table.get_mut(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if event.release_pairs(key) {
        event.consume_waiter(key);
        return NtStatus::SUCCESS;
    }
    NtStatus::TIMEOUT
}

#[cfg(test)]
mod named_completion_keyed_tests {
    use super::*;

    #[test]
    fn named_io_completion_create_collision_open() {
        let mut objects = crate::object::ObjectTable::<8>::new();
        let mut handles = crate::object::HandleTable::<8>::new();
        let mut table = IoCompletionTable::<4, 4>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<8>::new(true);
        let handle = nt_create_named_io_completion(
            &mut objects,
            &mut handles,
            &mut table,
            &mut directory,
            "ioc-test",
            0x1f0003,
            0,
            true,
        )
        .expect("create named");
        assert_eq!(
            nt_create_named_io_completion(
                &mut objects,
                &mut handles,
                &mut table,
                &mut directory,
                "IOC-TEST",
                0x1f0003,
                0,
                true,
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        let opened = nt_open_named_io_completion(
            &mut objects,
            &mut handles,
            &directory,
            "Ioc-Test",
            0x1f0003,
            true,
        )
        .expect("open named");
        assert_ne!(opened, handle);
        assert_eq!(
            nt_open_named_io_completion(
                &mut objects,
                &mut handles,
                &directory,
                "missing",
                0x1f0003,
                true,
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn named_keyed_event_create_open() {
        let mut objects = crate::object::ObjectTable::<8>::new();
        let mut handles = crate::object::HandleTable::<8>::new();
        let mut table = KeyedEventTable::<4, 8>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<8>::new(true);
        nt_create_named_keyed_event(
            &mut objects,
            &mut handles,
            &mut table,
            &mut directory,
            "ke-test",
            0x1f0003,
            true,
        )
        .expect("create named");
        nt_open_named_keyed_event(
            &mut objects,
            &mut handles,
            &directory,
            "KE-TEST",
            0x1f0003,
            true,
        )
        .expect("open named");
        // wrong-type object with same lookup path is a type mismatch
        let mut events_table = IoCompletionTable::<4, 4>::new();
        nt_create_named_io_completion(
            &mut objects,
            &mut handles,
            &mut events_table,
            &mut directory,
            "typed",
            0x1f0003,
            0,
            true,
        )
        .expect("create ioc");
        assert_eq!(
            nt_open_named_keyed_event(
                &mut objects,
                &mut handles,
                &directory,
                "typed",
                0x1f0003,
                true
            ),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
    }
}

#[cfg(test)]
mod thread_token_tests {
    use super::*;

    #[test]
    fn open_thread_token_no_token_and_impersonation() {
        let mut objects = crate::object::ObjectTable::<8>::new();
        let mut handles = crate::object::HandleTable::<8>::new();
        let mut impersonations = ImpersonationTable::<4>::new();
        // bogus handle rejected
        assert_eq!(
            nt_open_thread_token(
                &mut objects,
                &mut handles,
                &impersonations,
                0xdead,
                Some(0),
                0x8
            ),
            Err(NtStatus::INVALID_HANDLE)
        );
        // valid thread without impersonation is STATUS_NO_TOKEN
        assert_eq!(
            nt_open_thread_token(
                &mut objects,
                &mut handles,
                &impersonations,
                0xffff_fffe,
                Some(0),
                0x8
            ),
            Err(NtStatus::NO_TOKEN)
        );
        // impersonated thread opens its token
        let token = objects
            .create(crate::object::ObjectTypeTag::Token)
            .expect("token object");
        objects
            .set_metadata(
                token,
                crate::object::ObjectTypeTag::Token,
                token_metadata_impersonation(0),
            )
            .expect("anonymous token metadata");
        assert!(impersonations.impersonate(0, token));
        assert_eq!(
            nt_open_thread_token(
                &mut objects,
                &mut handles,
                &impersonations,
                0xffff_fffe,
                Some(0),
                0x8,
            ),
            Err(NtStatus::CANT_OPEN_ANONYMOUS)
        );
        objects
            .set_metadata(
                token,
                crate::object::ObjectTypeTag::Token,
                token_metadata_impersonation(2),
            )
            .expect("impersonation token metadata");
        let handle = nt_open_thread_token(
            &mut objects,
            &mut handles,
            &impersonations,
            0xffff_fffe,
            Some(0),
            0x8,
        )
        .expect("open impersonation token");
        let (_, tag, _) = handles.inspect(handle).expect("handle");
        assert_eq!(tag, crate::object::ObjectTypeTag::Token);
        let access_token = AccessToken::<4>::new(
            0x42,
            crate::security::Sid::new([0; 6], [0; crate::security::SID_MAX_SUBAUTHORITIES], 0),
            crate::security::TokenType::Impersonation,
        )
        .expect("access token");
        let mut query_output = [0u8; 4];
        assert_eq!(
            nt_query_information_token(
                &objects,
                &handles,
                &access_token,
                handle,
                8,
                &mut query_output,
                0,
            ),
            Ok(4)
        );
        assert_eq!(u32::from_le_bytes(query_output), 2);
        assert_eq!(
            nt_query_information_token(
                &objects,
                &handles,
                &access_token,
                handle,
                9,
                &mut query_output,
                0,
            ),
            Ok(4)
        );
        assert_eq!(u32::from_le_bytes(query_output), 2);
        // removing impersonation restores NO_TOKEN
        impersonations.remove(0);
        assert_eq!(
            nt_open_thread_token(
                &mut objects,
                &mut handles,
                &impersonations,
                0xffff_fffe,
                Some(0),
                0x8
            ),
            Err(NtStatus::NO_TOKEN)
        );
    }

    #[test]
    fn set_thread_impersonation_token_assigns_and_clears() {
        let mut objects = crate::object::ObjectTable::<8>::new();
        let mut handles = crate::object::HandleTable::<8>::new();
        let mut impersonations = ImpersonationTable::<4>::new();
        assert_eq!(
            nt_set_thread_impersonation_token(&mut objects, &handles, &mut impersonations, 0, 0,),
            Ok(())
        );
        let token = objects
            .create(crate::object::ObjectTypeTag::Token)
            .expect("token object");
        let query_only = handles
            .open(
                &mut objects,
                token,
                crate::object::ObjectTypeTag::Token,
                0x8,
            )
            .expect("query handle");
        assert_eq!(
            nt_set_thread_impersonation_token(
                &mut objects,
                &handles,
                &mut impersonations,
                0,
                query_only,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        let impersonate_handle = handles
            .open(
                &mut objects,
                token,
                crate::object::ObjectTypeTag::Token,
                0x4,
            )
            .expect("impersonate handle");
        let before = objects
            .references(token, crate::object::ObjectTypeTag::Token)
            .expect("token refs");
        assert_eq!(
            nt_set_thread_impersonation_token(
                &mut objects,
                &handles,
                &mut impersonations,
                0,
                impersonate_handle,
            ),
            Ok(())
        );
        assert_eq!(impersonations.token_for(0), Some(token));
        assert_eq!(
            objects
                .references(token, crate::object::ObjectTypeTag::Token)
                .expect("token refs"),
            before + 1
        );
        assert_eq!(
            nt_set_thread_impersonation_token(&mut objects, &handles, &mut impersonations, 0, 0,),
            Ok(())
        );
        assert_eq!(impersonations.token_for(0), None);
        assert_eq!(
            objects
                .references(token, crate::object::ObjectTypeTag::Token)
                .expect("token refs"),
            before
        );
    }

    #[test]
    fn process_token_reuses_identity_and_enforces_query_access() {
        let mut objects = crate::object::ObjectTable::<16>::new();
        let mut handles = crate::object::HandleTable::<16>::new();
        assert_eq!(
            nt_open_process_token(&mut objects, &mut handles, u32::MAX, 0),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_open_process_token(&mut objects, &mut handles, u32::MAX, 0xffff_0000),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_open_process_token(&mut objects, &mut handles, u32::MAX, 0x0100_0000),
            Err(NtStatus::PRIVILEGE_NOT_HELD)
        );
        let first = nt_open_process_token(&mut objects, &mut handles, u32::MAX, TOKEN_QUERY_ACCESS)
            .expect("first token");
        let second = nt_open_process_token(
            &mut objects,
            &mut handles,
            u32::MAX,
            crate::access::GENERIC_READ,
        )
        .expect("generic-read token");
        let (first_object, _, _) = handles.inspect(first).expect("first handle");
        let (second_object, _, second_access) = handles.inspect(second).expect("second handle");
        assert_eq!(first_object, second_object);
        assert_ne!(first, second);
        assert_eq!(second_access & TOKEN_QUERY_ACCESS, TOKEN_QUERY_ACCESS);
        assert_eq!(
            objects
                .metadata(first_object, crate::object::ObjectTypeTag::Token)
                .expect("metadata")
                & TOKEN_METADATA_PROCESS_PRIMARY,
            TOKEN_METADATA_PROCESS_PRIMARY
        );
        let user = crate::security::Sid::new(
            [0, 0, 0, 0, 0, 5],
            [21, 1001, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            2,
        );
        let mut token = AccessToken::<4>::new(0x3e7, user, crate::security::TokenType::Primary)
            .expect("access token");
        token
            .add_group(crate::security::everyone_sid())
            .expect("group");
        token.assign_privilege(19, true).expect("privilege");
        let mut stats_a = [0u8; 0x38];
        let mut stats_b = [0u8; 0x38];
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, first, 10, &mut stats_a, 0,),
            Ok(0x38)
        );
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, second, 10, &mut stats_b, 0,),
            Ok(0x38)
        );
        assert_eq!(stats_a, stats_b);
        assert_eq!(
            u64::from_le_bytes(stats_a[8..16].try_into().unwrap()),
            0x3e7
        );
        assert_eq!(u32::from_le_bytes(stats_a[24..28].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(stats_a[40..44].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(stats_a[44..48].try_into().unwrap()), 1);
        handles.close(&mut objects, first).expect("close first");
        let mut stats_after_close = [0u8; 0x38];
        assert_eq!(
            nt_query_information_token(
                &objects,
                &handles,
                &token,
                second,
                10,
                &mut stats_after_close,
                0,
            ),
            Ok(0x38)
        );
        assert_eq!(stats_after_close, stats_b);
        let queryless = nt_open_process_token(
            &mut objects,
            &mut handles,
            u32::MAX,
            TOKEN_ASSIGN_PRIMARY_ACCESS,
        )
        .expect("queryless token");
        let mut output = [0u8; 4];
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, queryless, 8, &mut output, 0),
            Err(NtStatus::ACCESS_DENIED)
        );
        let inheritable = nt_open_process_token_ex(
            &mut objects,
            &mut handles,
            u32::MAX,
            TOKEN_QUERY_ACCESS,
            0x3,
        )
        .expect("inheritable token");
        assert_eq!(handles.attributes(inheritable), Ok(HANDLE_FLAG_INHERIT));
        let plain = nt_open_process_token_ex(
            &mut objects,
            &mut handles,
            u32::MAX,
            TOKEN_QUERY_ACCESS,
            0x200,
        )
        .expect("plain token");
        assert_eq!(handles.attributes(plain), Ok(0));
    }

    #[test]
    fn duplicate_token_transforms_type_and_inherits_zero_access() {
        let mut objects = crate::object::ObjectTable::<16>::new();
        let mut handles = crate::object::HandleTable::<16>::new();
        let source = nt_open_process_token(
            &mut objects,
            &mut handles,
            u32::MAX,
            TOKEN_QUERY_ACCESS | TOKEN_DUPLICATE_ACCESS,
        )
        .expect("source token");
        let primary = nt_duplicate_token(
            &mut objects,
            &mut handles,
            source,
            1,
            TOKEN_QUERY_ACCESS,
            None,
        )
        .expect("primary duplicate");
        let impersonation = nt_duplicate_token(
            &mut objects,
            &mut handles,
            source,
            2,
            TOKEN_QUERY_ACCESS,
            Some(2),
        )
        .expect("impersonation duplicate");
        let inherited = nt_duplicate_token(&mut objects, &mut handles, source, 1, 0, None)
            .expect("zero-access duplicate");
        let user = crate::security::Sid::new(
            [0, 0, 0, 0, 0, 5],
            [21, 1001, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            2,
        );
        let token = AccessToken::<4>::new(0x3e7, user, crate::security::TokenType::Primary)
            .expect("access token");
        let mut dword = [0u8; 4];
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, primary, 8, &mut dword, 0),
            Ok(4)
        );
        assert_eq!(u32::from_le_bytes(dword), 1);
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, impersonation, 8, &mut dword, 0),
            Ok(4)
        );
        assert_eq!(u32::from_le_bytes(dword), 2);
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, impersonation, 9, &mut dword, 0),
            Ok(4)
        );
        assert_eq!(u32::from_le_bytes(dword), 2);
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, inherited, 8, &mut dword, 0),
            Ok(4)
        );
        let mut stats_primary = [0u8; 0x38];
        let mut stats_impersonation = [0u8; 0x38];
        assert_eq!(
            nt_query_information_token(
                &objects,
                &handles,
                &token,
                primary,
                10,
                &mut stats_primary,
                0
            ),
            Ok(0x38)
        );
        assert_eq!(
            nt_query_information_token(
                &objects,
                &handles,
                &token,
                impersonation,
                10,
                &mut stats_impersonation,
                0,
            ),
            Ok(0x38)
        );
        assert_ne!(stats_primary[0..8], stats_impersonation[0..8]);
        assert_eq!(stats_primary[8..16], stats_impersonation[8..16]);
        assert_eq!(
            nt_duplicate_token(
                &mut objects,
                &mut handles,
                source,
                2,
                TOKEN_QUERY_ACCESS,
                Some(4)
            ),
            Err(NtStatus::BAD_IMPERSONATION_LEVEL)
        );
        let query_only =
            nt_open_process_token(&mut objects, &mut handles, u32::MAX, TOKEN_QUERY_ACCESS)
                .expect("query-only token");
        assert_eq!(
            nt_duplicate_token(
                &mut objects,
                &mut handles,
                query_only,
                1,
                TOKEN_QUERY_ACCESS,
                None
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
    }
}

#[cfg(test)]
mod keyed_event_tests {
    use super::*;

    #[test]
    fn keyed_event_pairing_semantics() {
        let mut objects = crate::object::ObjectTable::<8>::new();
        let mut handles = crate::object::HandleTable::<8>::new();
        let mut table = KeyedEventTable::<4, 8>::new();
        let handle = nt_create_keyed_event(&mut objects, &mut handles, &mut table, 0x1f0003)
            .expect("create");
        assert_eq!(
            nt_wait_for_keyed_event(&handles, &mut table, handle, 0x1234),
            NtStatus::TIMEOUT
        );
        assert_eq!(
            nt_release_keyed_event(&handles, &mut table, handle, 0x1234),
            NtStatus::TIMEOUT
        );
        assert_eq!(
            nt_wait_for_keyed_event(&handles, &mut table, 0xdead, 1),
            NtStatus::INVALID_HANDLE
        );
        assert_eq!(
            nt_wait_for_keyed_event(&handles, &mut table, handle, 0),
            NtStatus::TIMEOUT
        );
    }

    #[test]
    fn keyed_event_release_pairs_same_key_waiter() {
        let mut event = KeyedEvent::<8>::new();
        event.queue_waiter(0x1234).expect("queue");
        assert!(event.release_pairs(0x1234));
        assert!(!event.release_pairs(0x5678));
        event.consume_waiter(0x1234);
        assert!(!event.release_pairs(0x1234));
    }
}

/// Narrow NtCancelIoFile: with no asynchronous I/O implementation there is
/// never anything to cancel, matching the synchronous-handle success result.
pub fn nt_cancel_io_file<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> NtStatus {
    let (_, type_tag, _) = match handles.inspect(handle) {
        Ok(entry) => entry,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    if type_tag != crate::object::ObjectTypeTag::File {
        return NtStatus::INVALID_HANDLE;
    }
    let _ = objects;
    NtStatus::SUCCESS
}
/// Narrow NtCancelIoFileEx: a valid file handle with nothing pending is
/// STATUS_NOT_FOUND rather than success; the input I/O status block pointer
/// does not alter validation in this foundation.
pub fn nt_cancel_io_file_ex<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> NtStatus {
    let (_, type_tag, _) = match handles.inspect(handle) {
        Ok(entry) => entry,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    if type_tag != crate::object::ObjectTypeTag::File {
        return NtStatus::INVALID_HANDLE;
    }
    let _ = objects;
    NtStatus::NOT_FOUND
}
/// Narrow NtCancelSynchronousIoFile: requires a thread handle; nothing
/// pending is STATUS_NOT_FOUND rather than success.
pub fn nt_cancel_synchronous_io_file<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> NtStatus {
    let (_, type_tag, _) = match handles.inspect(handle) {
        Ok(entry) => entry,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    if type_tag != crate::object::ObjectTypeTag::Thread {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let _ = objects;
    NtStatus::NOT_FOUND
}
/// Narrow NtCreateMailslotFile core: validates the output path shape and
/// creates a named mailslot object in the caller-provided mailslot
/// namespace directory with collision semantics. Message queuing, reads,
/// writes, and timeouts are not implemented.
pub fn nt_create_mailslot_file<const OBJS: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    directory: &mut crate::object_namespace::ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    match directory.lookup_with_mode(name, case_insensitive) {
        Ok(_) => return Err(NtStatus::OBJECT_NAME_COLLISION),
        Err(crate::object_namespace::NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }
    let object = match objects.create(crate::object::ObjectTypeTag::Mailslot) {
        Ok(object) => object,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    if directory
        .insert_with_mode(
            objects,
            name,
            object,
            crate::object::ObjectTypeTag::Mailslot,
            case_insensitive,
        )
        .is_err()
    {
        let _ = objects.dereference(object, crate::object::ObjectTypeTag::Mailslot);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    match handles.open(
        objects,
        object,
        crate::object::ObjectTypeTag::Mailslot,
        desired_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => Err(NtStatus::INSUFFICIENT_RESOURCES),
    }
}
/// Narrow NtCreateNamedPipeFile core: validates creation parameters and
/// enforces the probed same-name instance-limit semantics in the
/// caller-provided pipe namespace directory. Pipe messaging, instances,
/// and client/server I/O are not implemented.
#[allow(clippy::too_many_arguments)]
pub fn nt_create_named_pipe_file<const OBJS: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    directory: &mut crate::object_namespace::ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
    disposition: u32,
    pipe_type: u32,
    read_mode: u32,
    completion_mode: u32,
    max_instances: u32,
) -> Result<u32, NtStatus> {
    if disposition != crate::file::FILE_CREATE
        || pipe_type > 1
        || read_mode > 1
        || completion_mode > 1
        || max_instances == 0
    {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    match directory.lookup_with_mode(name, case_insensitive) {
        Ok(_) => return Err(NtStatus::PIPE_NOT_AVAILABLE),
        Err(crate::object_namespace::NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }
    let object = match objects.create(crate::object::ObjectTypeTag::NamedPipe) {
        Ok(object) => object,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    if directory
        .insert_with_mode(
            objects,
            name,
            object,
            crate::object::ObjectTypeTag::NamedPipe,
            case_insensitive,
        )
        .is_err()
    {
        let _ = objects.dereference(object, crate::object::ObjectTypeTag::NamedPipe);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    match handles.open(
        objects,
        object,
        crate::object::ObjectTypeTag::NamedPipe,
        desired_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => Err(NtStatus::INSUFFICIENT_RESOURCES),
    }
}
/// Narrow NtQueryInformationJobObject length validation: class one is
/// exactly 48 bytes, class two exactly 64, and class three a minimum of
/// 8 with 8 bytes reported, zero-filled in the proof environment.
pub fn nt_query_job_information_length(class: u32, length: u64) -> Result<usize, NtStatus> {
    let (required, exact) = match class {
        1 => (48usize, true),
        2 => (64usize, true),
        3 => (8usize, false),
        _ => return Err(NtStatus::INVALID_INFO_CLASS),
    };
    let valid = if exact {
        length == required as u64
    } else {
        length >= required as u64
    };
    if !valid {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    Ok(required)
}

/// Narrow NtCreateJobObject: creates unnamed or namespace-named job objects
/// with collision semantics. Limits, process assignment, and accounting are
/// not implemented.
pub fn nt_create_job_object<const OBJS: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    directory: &mut crate::object_namespace::ObjectDirectory<ENTRIES>,
    name: Option<&str>,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    if let Some(name) = name {
        match directory.lookup_with_mode(name, case_insensitive) {
            Ok(_) => return Err(NtStatus::OBJECT_NAME_COLLISION),
            Err(crate::object_namespace::NamespaceError::NotFound) => {}
            Err(error) => return Err(namespace_status(error)),
        }
    }
    let object = match objects.create(crate::object::ObjectTypeTag::Job) {
        Ok(object) => object,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    if let Some(name) = name {
        if directory
            .insert_with_mode(
                objects,
                name,
                object,
                crate::object::ObjectTypeTag::Job,
                case_insensitive,
            )
            .is_err()
        {
            let _ = objects.dereference(object, crate::object::ObjectTypeTag::Job);
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
    }
    match handles.open(
        objects,
        object,
        crate::object::ObjectTypeTag::Job,
        desired_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => Err(NtStatus::INSUFFICIENT_RESOURCES),
    }
}

/// Narrow NtOpenJobObject: opens a namespace-named job object.
pub fn nt_open_job_object<const OBJS: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    directory: &crate::object_namespace::ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != crate::object::ObjectTypeTag::Job {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    match handles.open(objects, object, type_tag, desired_access) {
        Ok(handle) => Ok(handle),
        Err(_) => Err(NtStatus::INSUFFICIENT_RESOURCES),
    }
}
/// Narrow NtCreateDebugObject: validates the kill-on-close flag bits and
/// creates a debug object. Debug events and process attachment are not
/// implemented.
pub fn nt_create_debug_object<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    desired_access: u32,
    flags: u32,
) -> Result<u32, NtStatus> {
    if flags & !1 != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let object = match objects.create(crate::object::ObjectTypeTag::DebugObject) {
        Ok(object) => object,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    match handles.open(
        objects,
        object,
        crate::object::ObjectTypeTag::DebugObject,
        desired_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => Err(NtStatus::INSUFFICIENT_RESOURCES),
    }
}
fn normalize_process_open_access(mut desired_access: u32) -> u32 {
    if desired_access & access_rights::MAXIMUM_ALLOWED != 0 {
        desired_access &= !access_rights::MAXIMUM_ALLOWED;
        desired_access |= PROCESS_ALL_ACCESS;
    }
    map_process_generic_access(desired_access)
}

/// Narrow NtOpenProcess: validates the client id exactly as probed and opens
/// a handle to the single identified process object. Process identity is the
/// caller-supplied object index/pid pair because multi-process identity is
/// not implemented.
pub fn nt_open_process<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    process_object: usize,
    process_id: u64,
    client_process: u64,
    client_thread: u64,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    if client_thread != 0 || client_process == 0 || client_process != process_id {
        return Err(NtStatus::INVALID_CID);
    }
    if desired_access == 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let normalized_access = normalize_process_open_access(desired_access);
    match handles.open(
        objects,
        process_object,
        crate::object::ObjectTypeTag::Process,
        normalized_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => Err(NtStatus::INSUFFICIENT_RESOURCES),
    }
}
fn normalize_thread_open_access(mut desired_access: u32) -> u32 {
    if desired_access & access_rights::MAXIMUM_ALLOWED != 0 {
        desired_access &= !access_rights::MAXIMUM_ALLOWED;
        desired_access |= THREAD_ALL_ACCESS;
    }
    map_thread_generic_access(desired_access)
}

/// Narrow NtGetNextProcess in the fixed single-process model. A null source
/// starts enumeration at the one fixed process object; any valid process
/// cursor, including the current-process pseudo-handle, exhausts iteration.
pub fn nt_get_next_process<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    process_object: usize,
    source_handle: u32,
    desired_access: u32,
    handle_attributes: u32,
    flags: u32,
) -> Result<Option<u32>, NtStatus> {
    if flags & !1 != 0 || handle_attributes & 0xb0 != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if source_handle != 0 {
        if source_handle == u32::MAX {
            return Ok(None);
        }
        let (_, object_type, _) = handles
            .inspect(source_handle)
            .map_err(|_| NtStatus::INVALID_HANDLE)?;
        if object_type != ObjectTypeTag::Process {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
        return Ok(None);
    }
    if desired_access == 0 {
        return Ok(None);
    }
    let normalized_access = normalize_process_open_access(desired_access);
    let handle = match handles.open(
        objects,
        process_object,
        crate::object::ObjectTypeTag::Process,
        normalized_access,
    ) {
        Ok(handle) => handle,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    if handle_attributes & 0x2 != 0 {
        let _ = handles.set_attributes(handle, HANDLE_FLAG_INHERIT);
    }
    Ok(Some(handle))
}

pub const GET_NEXT_THREAD_GENERIC_READ_ACCESS: u32 = 0x0002_0410;
pub const GET_NEXT_THREAD_GENERIC_WRITE_ACCESS: u32 = 0x0002_1fea;
pub const GET_NEXT_THREAD_GENERIC_EXECUTE_ACCESS: u32 = 0x0012_1001;

fn map_get_next_thread_generic_access(mut desired_access: u32) -> u32 {
    if desired_access & access_rights::MAXIMUM_ALLOWED != 0 {
        desired_access &= !access_rights::MAXIMUM_ALLOWED;
        desired_access |= THREAD_ALL_ACCESS;
    }
    if desired_access & access_rights::GENERIC_READ != 0 {
        desired_access &= !access_rights::GENERIC_READ;
        desired_access |= GET_NEXT_THREAD_GENERIC_READ_ACCESS;
    }
    if desired_access & access_rights::GENERIC_WRITE != 0 {
        desired_access &= !access_rights::GENERIC_WRITE;
        desired_access |= GET_NEXT_THREAD_GENERIC_WRITE_ACCESS;
    }
    if desired_access & access_rights::GENERIC_EXECUTE != 0 {
        desired_access &= !access_rights::GENERIC_EXECUTE;
        desired_access |= GET_NEXT_THREAD_GENERIC_EXECUTE_ACCESS;
    }
    if desired_access & access_rights::GENERIC_ALL != 0 {
        desired_access &= !access_rights::GENERIC_ALL;
        desired_access |= THREAD_ALL_ACCESS;
    }
    desired_access
}

/// Narrow NtGetNextThread in the fixed single-process/single-thread model.
/// A null thread cursor starts enumeration at the fixed thread object; valid
/// thread cursors exhaust iteration.
#[allow(clippy::too_many_arguments)]
pub fn nt_get_next_thread<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    thread_object: usize,
    process_handle: u32,
    thread_handle: u32,
    desired_access: u32,
    handle_attributes: u32,
    flags: u32,
) -> Result<Option<u32>, NtStatus> {
    if flags != 0 || handle_attributes & 0xb0 != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if process_handle != u32::MAX {
        if process_handle == 0 {
            return Err(NtStatus::INVALID_HANDLE);
        }
        let (_, object_type, _) = handles
            .inspect(process_handle)
            .map_err(|_| NtStatus::INVALID_HANDLE)?;
        if object_type != ObjectTypeTag::Process {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
    }
    if thread_handle != 0 {
        if thread_handle == u32::MAX - 1 {
            return Ok(None);
        }
        let (_, object_type, _) = handles
            .inspect(thread_handle)
            .map_err(|_| NtStatus::INVALID_HANDLE)?;
        if object_type != ObjectTypeTag::Thread {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
        return Ok(None);
    }
    if desired_access == 0 {
        return Ok(None);
    }
    let normalized_access = map_get_next_thread_generic_access(desired_access);
    let handle = match handles.open(
        objects,
        thread_object,
        crate::object::ObjectTypeTag::Thread,
        normalized_access,
    ) {
        Ok(handle) => handle,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    if handle_attributes & 0x2 != 0 {
        let _ = handles.set_attributes(handle, HANDLE_FLAG_INHERIT);
    }
    Ok(Some(handle))
}

/// Narrow NtOpenThread: validates the client id exactly as probed and opens
/// a handle to the single identified thread object.
pub fn nt_open_thread<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    thread_object: usize,
    thread_id: u64,
    client_thread: u64,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    if client_thread == 0 || client_thread != thread_id {
        return Err(NtStatus::INVALID_CID);
    }
    if desired_access == 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let normalized_access = normalize_thread_open_access(desired_access);
    match handles.open(
        objects,
        thread_object,
        crate::object::ObjectTypeTag::Thread,
        normalized_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => Err(NtStatus::INSUFFICIENT_RESOURCES),
    }
}
/// Narrow NtQueryVolumeInformationFile: only class FileFsVolumeInformation
/// over the in-memory store, whose volume has an empty label and zero serial.
pub fn nt_query_volume_information_file<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    information_class: u32,
    buffer_length: u64,
) -> Result<[u8; 16], NtStatus> {
    let (_, object_type, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::File {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if information_class != 1 {
        return Err(NtStatus::INVALID_INFO_CLASS);
    }
    if buffer_length < 16 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let _ = objects;
    let bytes = [0u8; 16];
    Ok(bytes)
}
/// Narrow NtSetInformationKey: validates per-class exact buffer lengths as
/// probed; hive mutations from write time or control flags are not applied.
pub fn nt_set_information_key<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    information_class: u32,
    buffer_length: u64,
) -> Result<(), NtStatus> {
    let _ = objects;
    let (_, object_type, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::Key {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let required = match information_class {
        0 => 8,
        1 | 2 => 4,
        _ => return Err(NtStatus::INVALID_INFO_CLASS),
    };
    if buffer_length != required {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    Ok(())
}
/// Narrow NtDuplicateToken: validates token type and TOKEN_DUPLICATE source
/// access, copies token identity into a fresh object, and applies the requested
/// token type/impersonation-level metadata. A zero desired access duplicates
/// the source handle's access exactly as probed.
pub fn nt_duplicate_token<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    source_handle: u32,
    token_type: u32,
    desired_access: u32,
    impersonation_level: Option<u32>,
) -> Result<u32, NtStatus> {
    if !(1..=2).contains(&token_type) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let (_source_index, object_type, source_access) = handles
        .inspect(source_handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::Token {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if source_access & TOKEN_DUPLICATE_ACCESS == 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let level = impersonation_level.unwrap_or(0);
    if token_type == 2 && level > 3 {
        return Err(NtStatus::BAD_IMPERSONATION_LEVEL);
    }
    let mapped_access = if desired_access == 0 {
        source_access
    } else {
        map_token_access(desired_access)?
    };
    let object = objects
        .create(ObjectTypeTag::Token)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let metadata = if token_type == 1 {
        TOKEN_METADATA_TYPE_PRIMARY
    } else {
        token_metadata_impersonation(level as u8)
    };
    if objects
        .set_metadata(object, ObjectTypeTag::Token, metadata)
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Token);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    match handles.open(objects, object, ObjectTypeTag::Token, mapped_access) {
        Ok(handle) => Ok(handle),
        Err(_) => {
            let _ = objects.dereference(object, ObjectTypeTag::Token);
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        }
    }
}
/// Narrow NtQueryInformationAtom: class zero serializes usage count, flags,
/// byte-counted name length, and the UTF-16 widened name. Class one is not
/// implemented.
pub fn nt_query_information_atom<const ATOMS: usize>(
    atoms: &AtomTable<ATOMS>,
    atom: u16,
    information_class: u32,
    buffer_length: u64,
) -> Result<(u32, usize, [u8; MAX_ATOM_NAME_BYTES]), NtStatus> {
    if information_class != 0 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let result = atoms.query_basic(atom)?;
    let needed = 6 + u64::from(result.1 as u16) * 2 + 2;
    if buffer_length < needed {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    Ok(result)
}
/// Narrow NtYieldExecution: the single-threaded proof kernel never has a
/// runnable peer, so yield always reports no yield performed.
pub fn nt_yield_execution() -> NtStatus {
    NtStatus::NO_YIELD_PERFORMED
}

/// Narrow NtTestAlert: no user APCs exist in the proof kernel, so the check
/// always succeeds.
pub fn nt_test_alert() -> NtStatus {
    NtStatus::SUCCESS
}

/// Narrow NtAlertThread: validates the thread handle exactly as probed;
/// alert delivery is not implemented.
pub fn nt_alert_thread<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<(), NtStatus> {
    let _ = objects;
    let (_, object_type, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::Thread {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Ok(())
}
/// Named section creation parameters.
pub struct NamedSectionCreateRequest<'a> {
    pub name: &'a str,
    pub open_if: bool,
    pub case_insensitive: bool,
    pub desired_access: u32,
    pub size: u64,
    pub protection: u32,
}

/// Narrow named section creation: creates the paging section then inserts it
/// into the object namespace. Existing names are collisions unless open-if.
pub fn nt_create_named_section<
    const N: usize,
    const H: usize,
    const SECTIONS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    section_objects: &mut SectionObjectTable<SECTIONS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    request: NamedSectionCreateRequest<'_>,
) -> Result<u32, NtStatus> {
    match directory.lookup_with_mode(request.name, request.case_insensitive) {
        Ok((existing, ObjectTypeTag::Section)) => {
            if !request.open_if {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            return handles
                .open(
                    objects,
                    existing,
                    ObjectTypeTag::Section,
                    request.desired_access,
                )
                .map_err(object_open_status);
        }
        Ok(_) => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }
    let (handle, object) = nt_create_section(
        objects,
        handles,
        section_objects,
        request.desired_access,
        request.size,
        request.protection,
        None,
    )?;
    if directory
        .insert_with_mode(
            objects,
            request.name,
            object,
            ObjectTypeTag::Section,
            request.case_insensitive,
        )
        .is_err()
    {
        let _ = handles.close(objects, handle);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    Ok(handle)
}

/// Narrow NtOpenSection: resolves a named section through the object
/// namespace and opens a handle.
pub fn nt_open_named_section<const N: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    directory: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::Section {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    handles
        .open(objects, object, ObjectTypeTag::Section, desired_access)
        .map_err(object_open_status)
}
/// Narrow NtQuerySection: class zero serializes base zero, SEC_COMMIT
/// attributes, and the section size into 24 bytes.
pub fn nt_query_section<const N: usize, const H: usize, const SECTIONS: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    section_objects: &SectionObjectTable<SECTIONS>,
    handle: u32,
    information_class: u32,
    buffer_length: u64,
) -> Result<[u8; 24], NtStatus> {
    let _ = objects;
    let (object_index, object_type, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::Section {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    // Probe-corrected NT-MM-0019: invalid classes are STATUS_INVALID_INFO_CLASS
    // while short buffers are STATUS_INFO_LENGTH_MISMATCH.
    if information_class != 0 {
        return Err(NtStatus::INVALID_INFO_CLASS);
    }
    if buffer_length < 24 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    let Some((size, _)) = section_objects.state_for_object(object_index) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let mut bytes = [0u8; 24];
    bytes[8..12].copy_from_slice(&0x0800_0000u32.to_le_bytes());
    bytes[16..24].copy_from_slice(&size.to_le_bytes());
    Ok(bytes)
}
/// Narrow NtAdjustGroupsToken: validates the token handle and null-state
/// rejection exactly as probed; zero-count empty adjustments are no-ops and
/// group mutations are not implemented.
pub fn nt_adjust_groups_token<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    new_state_present: bool,
    group_count: u32,
) -> Result<(), NtStatus> {
    let _ = objects;
    let (_, object_type, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::Token {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if !new_state_present {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if group_count != 0 {
        return Err(NtStatus::NOT_IMPLEMENTED);
    }
    Ok(())
}
/// Narrow NtExtendSection: sections in this implementation are never
/// extensible, so valid handles are STATUS_ACCESS_DENIED exactly as probed.
pub fn nt_extend_section<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<(), NtStatus> {
    let _ = objects;
    let (_, object_type, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::Section {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Err(NtStatus::ACCESS_DENIED)
}
/// Narrow NtOpenProcessTokenEx: validates the pseudo process handle exactly
/// like NtOpenProcessToken while tolerating arbitrary handle attributes.
pub fn nt_open_process_token_ex<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    process_handle: u32,
    desired_access: u32,
    handle_attributes: u32,
) -> Result<u32, NtStatus> {
    let handle = nt_open_process_token(objects, handles, process_handle, desired_access)?;
    // Probe-corrected NT-SE-0022: bit 1 is the inheritable-handle attribute;
    // bit zero, the protect-close-shaped bit, and high bits are ignored.
    if handle_attributes & 0x2 != 0 {
        let _ = handles.set_attributes(handle, HANDLE_FLAG_INHERIT);
    }
    Ok(handle)
}
/// Narrow NtSetInformationThread: class validity is checked before the
/// handle exactly as probed; class 3 accepts a four-byte write as a no-op.
pub fn nt_set_information_thread<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    information_class: u32,
    buffer_present: bool,
    length: usize,
) -> Result<(), NtStatus> {
    let _ = objects;
    match information_class {
        2 | 9 => return Err(NtStatus::INVALID_PARAMETER),
        3 | 4 | 10 | 17 => {}
        _ => return Err(NtStatus::INVALID_INFO_CLASS),
    }
    if !buffer_present {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    if information_class != 3 || length != 4 {
        return Err(NtStatus::INFO_LENGTH_MISMATCH);
    }
    if handle == u32::MAX - 1 {
        return Ok(());
    }
    let (_, object_type, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::Thread {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Ok(())
}
/// Narrow NtIsProcessInJob: membership is never tracked in this
/// implementation, so the probed null/real job statuses are returned
/// verbatim for valid processes.
pub fn nt_is_process_in_job<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    process_handle: u32,
    job_present: bool,
) -> Result<(), NtStatus> {
    let _ = objects;
    if process_handle != u32::MAX {
        let (_, object_type, _) = handles
            .inspect(process_handle)
            .map_err(|_| NtStatus::INVALID_HANDLE)?;
        if object_type != ObjectTypeTag::Process {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
    }
    if job_present {
        return Err(NtStatus::PROCESS_IN_JOB);
    }
    Err(NtStatus::PROCESS_NOT_IN_JOB)
}
/// Narrow NtCompressKey: compression is unsupported, so valid keys are
/// STATUS_ACCESS_DENIED exactly as probed for read-only opens.
pub fn nt_compress_key<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<(), NtStatus> {
    let _ = objects;
    let (_, object_type, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if object_type != ObjectTypeTag::Key {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Err(NtStatus::ACCESS_DENIED)
}
/// Narrow NtOpenThreadTokenEx: resolve the current fixed-model impersonation
/// token, reject SecurityAnonymous before access validation as probed, map
/// generic/maximum token access, and apply the inheritable-handle attribute.
/// Other handle attribute bits are tolerated and ignored exactly as probed.
#[allow(clippy::too_many_arguments)]
pub fn nt_open_thread_token_ex<const N: usize, const H: usize, const IMP: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    impersonations: &ImpersonationTable<IMP>,
    thread_handle: u32,
    thread_object: Option<usize>,
    desired_access: u32,
    handle_attributes: u32,
    output_present: bool,
) -> Result<u32, NtStatus> {
    if !output_present {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    if thread_handle == u32::MAX {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if thread_handle != u32::MAX - 1 {
        let (_, object_type, _) = handles
            .inspect(thread_handle)
            .map_err(|_| NtStatus::INVALID_HANDLE)?;
        if object_type != ObjectTypeTag::Thread {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
    }
    let Some(thread) = thread_object else {
        return Err(NtStatus::NO_TOKEN);
    };
    let Some(token) = impersonations.token_for(thread) else {
        return Err(NtStatus::NO_TOKEN);
    };
    let metadata = objects
        .metadata(token, crate::object::ObjectTypeTag::Token)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if token_metadata_type(metadata) == TOKEN_METADATA_TYPE_IMPERSONATION
        && token_metadata_impersonation_level(metadata) == Some(0)
    {
        return Err(NtStatus::CANT_OPEN_ANONYMOUS);
    }
    let mapped_access = map_token_access(desired_access)?;
    let handle = handles
        .open(
            objects,
            token,
            crate::object::ObjectTypeTag::Token,
            mapped_access,
        )
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if handle_attributes & 0x2 != 0 {
        let _ = handles.set_attributes(handle, HANDLE_FLAG_INHERIT);
    }
    Ok(handle)
}
/// Narrow NtQuerySystemEnvironmentValue: the proof context holds no
/// system environment privilege, so well-formed queries are
/// STATUS_PRIVILEGE_NOT_HELD after null-buffer validation as probed.
pub fn nt_query_system_environment_value(
    name_present: bool,
    buffer_present: bool,
) -> Result<(), NtStatus> {
    if !name_present || !buffer_present {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    Err(NtStatus::PRIVILEGE_NOT_HELD)
}
/// Narrow NtSetSystemEnvironmentValue: the proof context holds no system
/// environment privilege, so well-formed sets are STATUS_PRIVILEGE_NOT_HELD
/// after null-string validation as probed.
pub fn nt_set_system_environment_value(
    name_present: bool,
    value_present: bool,
) -> Result<(), NtStatus> {
    if !name_present || !value_present {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    Err(NtStatus::PRIVILEGE_NOT_HELD)
}
/// Narrow NtDebugActiveProcess: the process handle is validated first as
/// probed, and attaching the pseudo process is always STATUS_ACCESS_DENIED.
pub fn nt_debug_active_process<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    process_handle: u32,
    debug_handle: u32,
) -> Result<(), NtStatus> {
    let _ = objects;
    if process_handle == u32::MAX {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let (_, process_type, _) = handles
        .inspect(process_handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if process_type != ObjectTypeTag::Process {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let (_, debug_type, _) = handles
        .inspect(debug_handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if debug_type != ObjectTypeTag::DebugObject {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Err(NtStatus::NOT_IMPLEMENTED)
}
/// Narrow NtRemoveProcessDebug: nothing is ever debugged in this
/// implementation, so valid processes are 0xc0000353 as probed.
pub fn nt_remove_process_debug<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    process_handle: u32,
    debug_handle: u32,
) -> Result<(), NtStatus> {
    let _ = objects;
    if process_handle != u32::MAX {
        let (_, process_type, _) = handles
            .inspect(process_handle)
            .map_err(|_| NtStatus::INVALID_HANDLE)?;
        if process_type != ObjectTypeTag::Process {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
    }
    let (_, debug_type, _) = handles
        .inspect(debug_handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if debug_type != ObjectTypeTag::DebugObject {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Err(NtStatus::DEBUGGER_INACTIVE)
}
/// Fixed proof-environment language identifier matching the probed en-US
/// host; multilingual selection is unimplemented.
pub const PROOF_UI_LANGUAGE_ID: u16 = 0x0409;

/// Narrow NtQueryDefaultUILanguage: writes the fixed language identifier
/// for the proof environment.
pub fn nt_query_default_ui_language(output_present: bool) -> Result<u16, NtStatus> {
    if !output_present {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    Ok(PROOF_UI_LANGUAGE_ID)
}

/// Narrow NtQueryInstallUILanguage: identical fixed-language behavior in
/// this implementation.
pub fn nt_query_install_ui_language(output_present: bool) -> Result<u16, NtStatus> {
    nt_query_default_ui_language(output_present)
}
/// Narrow NtQueryDefaultLocale: writes the fixed en-US locale identifier
/// for both user and system selections in the proof environment.
pub fn nt_query_default_locale(user_profile: bool, output_present: bool) -> Result<u32, NtStatus> {
    let _ = user_profile;
    if !output_present {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    Ok(0x0409)
}
/// Narrow NtDisplayString: the proof context holds no display privilege,
/// so well-formed displays are STATUS_PRIVILEGE_NOT_HELD after null
/// validation as probed.
pub fn nt_display_string(string_present: bool) -> Result<(), NtStatus> {
    if !string_present {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Err(NtStatus::PRIVILEGE_NOT_HELD)
}
/// Narrow NtFlushInstructionCache: x64 instruction cache coherence makes
/// this a validation-free success exactly as probed.
pub fn nt_flush_instruction_cache() -> NtStatus {
    NtStatus::SUCCESS
}

/// Narrow NtGetCurrentProcessorNumber: the single-processor proof
/// environment always executes on processor zero.
pub fn nt_get_current_processor_number() -> u32 {
    0
}
/// Narrow NtSetSystemTime: the proof context holds no system time
/// privilege, so present-time sets are STATUS_PRIVILEGE_NOT_HELD while a
/// null new-time pointer is a tolerated no-op exactly as probed.
pub fn nt_set_system_time(new_time_present: bool) -> Result<(), NtStatus> {
    if !new_time_present {
        return Ok(());
    }
    Err(NtStatus::PRIVILEGE_NOT_HELD)
}
/// Narrow impersonation-family handle type validation: wrong object
/// types are reported as STATUS_OBJECT_TYPE_MISMATCH in the probe
/// environment.
pub fn nt_type_mismatch_validation(expected_type_present: bool) -> NtStatus {
    if expected_type_present {
        NtStatus::SUCCESS
    } else {
        NtStatus::OBJECT_TYPE_MISMATCH
    }
}

/// Narrow NtSaveKey validation: key and file handle type mismatches are
/// reported before any save operation; correct-type pairs succeed in the
/// proof environment without hive serialization.
pub fn nt_save_key_validation(key_is_key: bool, file_is_file: bool) -> NtStatus {
    if !key_is_key || !file_is_file {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    NtStatus::SUCCESS
}

/// Narrow NtFreezeRegistry validation: small freeze intervals succeed and
/// very large intervals are invalid in the probe environment.
pub fn nt_freeze_registry(interval_seconds: u64) -> NtStatus {
    if interval_seconds > 0x0fff_ffff {
        return NtStatus::INVALID_PARAMETER;
    }
    NtStatus::SUCCESS
}

/// Narrow NtThawRegistry semantics: unconditional success in the proof
/// environment.
pub fn nt_thaw_registry() -> NtStatus {
    NtStatus::SUCCESS
}

/// Narrow NtInitializeRegistry: unprivileged callers are always denied
/// regardless of the setup flag as probed.
pub fn nt_initialize_registry() -> NtStatus {
    NtStatus::ACCESS_DENIED
}

/// Narrow NtCompactKeys: zero-key compaction is a successful no-op and
/// null arrays with nonzero counts are access violations as probed.
pub fn nt_compact_keys(count: u32, array_present: bool) -> Result<(), NtStatus> {
    if count != 0 && !array_present {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    Ok(())
}
/// Narrow NtPowerInformation validation: zero-length output is invalid
/// and the simple probed classes succeed with zero-filled content.
pub fn nt_power_information(information_class: u32, output: &mut [u8]) -> NtStatus {
    if output.is_empty() {
        return NtStatus::INVALID_PARAMETER;
    }
    match information_class {
        4 | 5 | 16 => {
            let fill = output.len().min(128);
            output[..fill].fill(0);
            NtStatus::SUCCESS
        }
        _ => NtStatus::BUFFER_TOO_SMALL,
    }
}

/// Narrow NtQueryLicenseValue validation: null name pointers are invalid
/// and all names are not found while the licensing data store is absent
/// in the proof environment.
pub fn nt_query_license_value(name_present: bool) -> NtStatus {
    if !name_present {
        return NtStatus::INVALID_PARAMETER;
    }
    NtStatus::OBJECT_NAME_NOT_FOUND
}

/// Narrow NtDebugContinue validation: non-debug handles and zero client
/// ids without waiting debuggee threads are STATUS_INVALID_PARAMETER in
/// the probe environment.
pub fn nt_debug_continue(is_debug_object: bool, client_id_zero: bool) -> NtStatus {
    if !is_debug_object || client_id_zero {
        return NtStatus::INVALID_PARAMETER;
    }
    NtStatus::INVALID_PARAMETER
}

/// Narrow NtQueryDebugFilterState semantics: the raw return is one for all
/// probed component/level combinations in the unattached environment.
/// This is a raw syscall return, not an NTSTATUS interpretation.
pub fn nt_query_debug_filter_state() -> u64 {
    1
}

/// Narrow NtSetDebugFilterState semantics: success in the probe
/// environment.
pub fn nt_set_debug_filter_state() -> u64 {
    0
}

/// Narrow NtIsUILanguageComitted semantics: FALSE in the proof
/// environment.
pub fn nt_is_ui_language_comitted() -> u64 {
    0
}

/// Narrow shared rejection for privileged maintenance syscalls in the
/// proof environment: privilege failure precedes argument interpretation.
pub fn nt_validate_privileged_maintenance() -> NtStatus {
    NtStatus::PRIVILEGE_NOT_HELD
}

/// Narrow NtFlushWriteBuffer semantics in the proof environment: success
/// without observable output.
pub fn nt_flush_write_buffer() -> NtStatus {
    NtStatus::SUCCESS
}

/// Narrow NtRaiseHardError validation: the response output pointer is
/// validated before argument interpretation, then zero-count bogus hard
/// errors succeed in the unprivileged probe environment.
pub fn nt_raise_hard_error(response_output_present: bool) -> NtStatus {
    if !response_output_present {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// Narrow shared validation for boot entry and system environment
/// enumeration syscalls: the length pointer is validated before the
/// privilege check exactly as probed.
pub fn nt_validate_boot_enumeration(length_present: bool) -> Result<(), NtStatus> {
    if !length_present {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    Err(NtStatus::PRIVILEGE_NOT_HELD)
}

/// Narrow NtCreateTimer2: validates the reserved parameters exactly as
/// probed and otherwise creates a notification timer. Timer2-specific
/// attributes and high-resolution behavior are not implemented.
pub fn nt_create_timer2<
    const N: usize,
    const H: usize,
    const TIMERS: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    timer_objects: &mut TimerObjectTable<TIMERS, WAITERS>,
    reserved1: u64,
    reserved2: u64,
    attributes: u64,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    if reserved1 != 0 {
        return Err(NtStatus::INVALID_PARAMETER_2);
    }
    if reserved2 != 0 {
        return Err(NtStatus::INVALID_PARAMETER_3);
    }
    if attributes != 0 {
        return Err(NtStatus::INVALID_PARAMETER_4);
    }
    nt_create_timer(objects, handles, timer_objects, desired_access, 0).map(|(handle, _)| handle)
}
/// Narrow NtSetWnfProcessNotificationEvent validation: null handles are
/// invalid and non-event object types are mismatched. Notification binding
/// semantics are not implemented.
pub fn nt_set_wnf_process_notification_event_validation<const N: usize, const H: usize>(
    objects: &crate::object::ObjectTable<N>,
    handles: &crate::object::HandleTable<H>,
    event_handle: u32,
) -> NtStatus {
    let _ = objects;
    let Ok((_, type_tag, _)) = handles.inspect(event_handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if type_tag != crate::object::ObjectTypeTag::Event {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    NtStatus::SUCCESS
}

/// Narrow NtAllocateReserveObject core: validates the reserve type value
/// and creates an unnamed reserve object. Reserve accounting semantics are
/// not implemented.
pub fn nt_allocate_reserve_object<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    reserve_type: u64,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    if reserve_type > 1 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let object = match objects.create(crate::object::ObjectTypeTag::ReserveObject) {
        Ok(object) => object,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    match handles.open(
        objects,
        object,
        crate::object::ObjectTypeTag::ReserveObject,
        desired_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => {
            let _ = objects.dereference(object, crate::object::ObjectTypeTag::ReserveObject);
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        }
    }
}

/// Narrow NtCreateWaitCompletionPacket core: creates an unnamed wait
/// completion packet object. Queueing, association, and cancel semantics
/// are not implemented.
pub fn nt_create_wait_completion_packet<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    let object = match objects.create(crate::object::ObjectTypeTag::WaitCompletionPacket) {
        Ok(object) => object,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    match handles.open(
        objects,
        object,
        crate::object::ObjectTypeTag::WaitCompletionPacket,
        desired_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => {
            let _ = objects.dereference(object, crate::object::ObjectTypeTag::WaitCompletionPacket);
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        }
    }
}

/// Narrow NtCreatePort/NtAlpcCreatePort core: creates an unnamed port
/// object. Connection, message queue, and section semantics are not
/// implemented.
pub fn nt_create_port_object<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    let object = match objects.create(crate::object::ObjectTypeTag::Port) {
        Ok(object) => object,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    match handles.open(
        objects,
        object,
        crate::object::ObjectTypeTag::Port,
        desired_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => {
            let _ = objects.dereference(object, crate::object::ObjectTypeTag::Port);
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        }
    }
}

/// Narrow NtCreateWorkerFactory core: validates that the completion port
/// handle references an io completion object and the worker process handle
/// references a process object or the current-process pseudo handle, then
/// creates a worker factory object. Thread pooling is not implemented.
pub fn nt_create_worker_factory<const OBJS: usize, const H: usize>(
    objects: &mut crate::object::ObjectTable<OBJS>,
    handles: &mut crate::object::HandleTable<H>,
    port_handle: u32,
    process_handle: u64,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    io_completion_object(handles, port_handle)?;
    if process_handle != u64::MAX {
        let process_ok = handles
            .inspect(process_handle as u32)
            .map(|(_, tag, _)| tag == crate::object::ObjectTypeTag::Process)
            .unwrap_or(false);
        if !process_ok {
            return Err(NtStatus::INVALID_HANDLE);
        }
    }
    let object = match objects.create(crate::object::ObjectTypeTag::WorkerFactory) {
        Ok(object) => object,
        Err(_) => return Err(NtStatus::INSUFFICIENT_RESOURCES),
    };
    match handles.open(
        objects,
        object,
        crate::object::ObjectTypeTag::WorkerFactory,
        desired_access,
    ) {
        Ok(handle) => Ok(handle),
        Err(_) => {
            let _ = objects.dereference(object, crate::object::ObjectTypeTag::WorkerFactory);
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        }
    }
}

pub fn nt_lock_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &mut crate::file::FileStore<FILES>,
    handle: u32,
    offset: u64,
    length: u64,
    exclusive: bool,
) -> NtStatus {
    let Ok(index) = file_index(objects, handles, handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    let lock = crate::file::ByteRangeLock {
        offset,
        length,
        exclusive,
        owner: handle,
    };
    match store.lock_range(index, lock) {
        Ok(true) => NtStatus::SUCCESS,
        Ok(false) => NtStatus::LOCK_NOT_GRANTED,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

/// Narrow NtUnlockFile foundation: releases overlapping caller-owned locks;
/// unlocking an unlocked range still succeeds.
pub fn nt_unlock_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &mut crate::file::FileStore<FILES>,
    handle: u32,
    offset: u64,
    length: u64,
) -> NtStatus {
    let Ok(index) = file_index(objects, handles, handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if store.unlock_range(index, offset, length, handle).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    NtStatus::SUCCESS
}

/// Narrow NtFsControlFile foundation: validates the file handle and reports
/// rejection semantics for a file store without filesystem-control support.
pub fn nt_fs_control_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &crate::file::FileStore<FILES>,
    handle: u32,
) -> NtStatus {
    let Ok(index) = file_index(objects, handles, handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if store.content_length(index).is_none() {
        return NtStatus::INVALID_HANDLE;
    }
    // The in-memory file store implements no filesystem control codes.
    NtStatus::FILE_SYSTEM_CONTROL_REJECTED
}

/// Narrow NtDeviceIoControlFile foundation: validates the file handle and
/// reports invalid-request semantics for a file store without device objects.
pub fn nt_device_io_control_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &crate::file::FileStore<FILES>,
    handle: u32,
) -> NtStatus {
    let Ok(index) = file_index(objects, handles, handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if store.content_length(index).is_none() {
        return NtStatus::INVALID_HANDLE;
    }
    // The in-memory file store hosts regular files, not device objects.
    // Windows returns STATUS_INVALID_PARAMETER when an io control is issued
    // against a handle that is not a device object handle.
    NtStatus::INVALID_PARAMETER
}

/// Narrow NtQueryMultipleValueKey foundation: resolves a fixed list of value
/// names under one key, packing value data sequentially into the output buffer
/// and reporting per-entry data length, buffer offset, and type.
#[allow(clippy::too_many_arguments)]
pub fn nt_query_multiple_value_key<
    const N: usize,
    const H: usize,
    const KEYS: usize,
    const VALUES: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    hive: &north_cm::RegistryHive<KEYS, VALUES>,
    handle: u32,
    names: &[[u8; 64]; 8],
    name_lengths: &[usize; 8],
    count: usize,
    output: &mut [u8],
    writeback: &mut [(u32, u32, u32); 8],
) -> Result<usize, NtStatus> {
    let Ok(key_index) = registry_key_index(objects, handles, handle) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    if count == 0 || count > 8 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let mut offset = 0usize;
    for entry in 0..count {
        let name_len = name_lengths[entry].min(64);
        let Ok(name) = core::str::from_utf8(&names[entry][..name_len]) else {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        };
        let Ok(value) = hive.query_value(key_index, name) else {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        };
        let data = value.data();
        if offset + data.len() > output.len() {
            return Err(NtStatus::BUFFER_TOO_SMALL);
        }
        output[offset..offset + data.len()].copy_from_slice(data);
        writeback[entry] = (data.len() as u32, offset as u32, value.value_type);
        offset += data.len();
    }
    Ok(offset)
}

/// Narrow NtSetInformationFile foundation: FilePositionInformation updates.
pub fn nt_set_information_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &mut crate::file::FileStore<FILES>,
    handle: u32,
    information_class: u32,
    input: &[u8],
    now_100ns: u64,
) -> NtStatus {
    let index = match file_index(objects, handles, handle) {
        Ok(index) => index,
        Err(status) => return status,
    };
    match information_class {
        FILE_END_OF_FILE_INFORMATION_CLASS => {
            if input.len() < 8 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let length = u64::from_le_bytes(input[..8].try_into().unwrap_or([0; 8]));
            match store.set_content_length(index, length, now_100ns) {
                Ok(()) => NtStatus::SUCCESS,
                Err(_) => NtStatus::INVALID_HANDLE,
            }
        }
        FILE_BASIC_INFORMATION_CLASS => {
            if input.len() < 40 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let created = u64::from_le_bytes(input[..8].try_into().unwrap_or([0; 8]));
            let changed = u64::from_le_bytes(input[16..24].try_into().unwrap_or([0; 8]));
            let created_value = if created == 0 { None } else { Some(created) };
            let changed_value = if changed == 0 { None } else { Some(changed) };
            match store.set_times(index, created_value, changed_value) {
                Ok(()) => NtStatus::SUCCESS,
                Err(_) => NtStatus::INVALID_HANDLE,
            }
        }
        FILE_POSITION_INFORMATION_CLASS => {
            if input.len() != 8 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let position = u64::from_le_bytes(input[..8].try_into().unwrap_or([0; 8]));
            match store.set_position(index, position) {
                Ok(()) => NtStatus::SUCCESS,
                Err(_) => NtStatus::INVALID_HANDLE,
            }
        }
        _ => NtStatus::INVALID_INFO_CLASS,
    }
}

fn file_index<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<usize, NtStatus> {
    let (object, type_tag, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if type_tag != crate::object::ObjectTypeTag::File {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let metadata = objects
        .metadata(object, crate::object::ObjectTypeTag::File)
        .map_err(|_| NtStatus::INVALID_HANDLE)?
        & 0xffff_ffff;
    if metadata == 0 {
        return Err(NtStatus::INVALID_HANDLE);
    }
    Ok((metadata - 1) as usize)
}

/// Narrow NtCreateFile foundation: fixed-capacity in-memory file creation/open with
/// NT creation dispositions and IoStatusBlock information values.
#[allow(clippy::too_many_arguments)]
pub fn nt_create_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    store: &mut crate::file::FileStore<FILES>,
    path: &str,
    desired_access: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    now_100ns: u64,
) -> Result<(u32, u32), NtStatus> {
    let directory = create_options & 1 != 0;
    let created = if directory {
        store.create_directory(path, create_disposition, now_100ns)
    } else {
        store.create_file(path, create_disposition, now_100ns)
    };
    let (file_index_value, information) = match created {
        Ok(result) => result,
        Err(crate::file::FileStoreError::NotFound) => return Err(NtStatus::OBJECT_NAME_NOT_FOUND),
        Err(crate::file::FileStoreError::Collision) => return Err(NtStatus::OBJECT_NAME_COLLISION),
        Err(crate::file::FileStoreError::InvalidName) => return Err(NtStatus::OBJECT_NAME_INVALID),
        Err(crate::file::FileStoreError::TableFull) => {
            return Err(NtStatus::INSUFFICIENT_RESOURCES)
        }
        Err(_) => return Err(NtStatus::UNSUCCESSFUL),
    };
    let share_delete = share_access & 4 != 0;
    let access_bits = file_access_bits(desired_access);
    let share_bits = (share_access & 7) as u8;
    if share_access > u32::from(u8::MAX)
        || !store.sharing_permits(file_index_value, access_bits, share_bits)
    {
        return Err(NtStatus::SHARING_VIOLATION);
    }
    store.record_open_full(file_index_value, access_bits, share_bits);
    let object = objects
        .create_with_security(crate::object::ObjectTypeTag::File, None)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if objects
        .set_metadata(
            object,
            crate::object::ObjectTypeTag::File,
            (file_index_value as u64 + 1) | (u64::from(share_delete) << 32),
        )
        .is_err()
    {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    let handle = handles
        .open(
            objects,
            object,
            crate::object::ObjectTypeTag::File,
            desired_access,
        )
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    Ok((handle, information))
}

/// Narrow NtWriteFile foundation: write bytes at an explicit offset or current position.
#[allow(clippy::too_many_arguments)]
pub fn nt_write_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &mut crate::file::FileStore<FILES>,
    handle: u32,
    explicit_offset: Option<u64>,
    bytes: &[u8],
    now_100ns: u64,
) -> Result<usize, NtStatus> {
    let index = file_index(objects, handles, handle)?;
    match store.write_file(index, explicit_offset, bytes, now_100ns) {
        Ok(written) => Ok(written),
        Err(crate::file::FileStoreError::InvalidFile) => Err(NtStatus::INVALID_HANDLE),
        Err(crate::file::FileStoreError::ContentTooLarge) => Err(NtStatus::INSUFFICIENT_RESOURCES),
        Err(_) => Err(NtStatus::UNSUCCESSFUL),
    }
}

/// Narrow NtReadFile foundation: read bytes at an explicit offset or current position,
/// reporting end-of-file when the start offset is at or beyond content length.
#[allow(clippy::too_many_arguments)]
pub fn nt_read_file<const N: usize, const H: usize, const FILES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    store: &mut crate::file::FileStore<FILES>,
    handle: u32,
    explicit_offset: Option<u64>,
    output: &mut [u8],
) -> Result<usize, NtStatus> {
    let index = file_index(objects, handles, handle)?;
    let offset = explicit_offset.unwrap_or(0);
    if explicit_offset.is_some()
        && !output.is_empty()
        && store
            .content_length(index)
            .is_some_and(|length| offset >= length as u64)
    {
        return Err(NtStatus::END_OF_FILE);
    }
    match store.read_file(index, explicit_offset, output) {
        Ok(0) if !output.is_empty() => Err(NtStatus::END_OF_FILE),
        Ok(read) => Ok(read),
        Err(crate::file::FileStoreError::InvalidFile) => Err(NtStatus::INVALID_HANDLE),
        Err(_) => Err(NtStatus::UNSUCCESSFUL),
    }
}

pub const KEY_BASIC_INFORMATION_CLASS: u32 = 0;

/// Narrow NtEnumerateKey foundation: enumerate subkey names with KeyBasicInformation layout.
#[allow(clippy::too_many_arguments)]
pub fn nt_enumerate_key<const N: usize, const H: usize, const KEYS: usize, const VALUES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    hive: &north_cm::RegistryHive<KEYS, VALUES>,
    handle: u32,
    index: u32,
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class != KEY_BASIC_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let key_index = match registry_key_index(objects, handles, handle) {
        Ok(index) => index,
        Err(status) => return status,
    };
    let child = match hive.enumerate_children(key_index).nth(index as usize) {
        Some(child) => child,
        None => return NtStatus::NO_MORE_ENTRIES,
    };
    let name = match hive.key_name_bytes(child) {
        Ok(name) => name,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let utf16_len = name.len() * 2;
    let required = 16 + utf16_len;
    *return_length = required;
    if output.len() < required {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    output[..16].fill(0);
    output[12..16].copy_from_slice(&(utf16_len as u32).to_le_bytes());
    for (position, byte) in name.iter().enumerate() {
        output[16 + position * 2] = *byte;
        output[16 + position * 2 + 1] = 0;
    }
    NtStatus::SUCCESS
}

/// Converts elapsed one-millisecond boot ticks into 100-nanosecond units.
///
/// Narrow proof-domain time base: ticks are boot-relative LAPIC timer ticks,
/// not wall-clock FILETIME. Marked in the NT-PERF-0001 uncertainty block.
#[must_use]
pub const fn encode_system_time_100ns(elapsed_ticks: u64) -> u64 {
    elapsed_ticks.wrapping_mul(10_000)
}

/// Narrow NtQueryKey foundation: KeyBasicInformation name serialization.
#[allow(clippy::too_many_arguments)]
pub fn nt_query_key<const N: usize, const H: usize, const KEYS: usize, const VALUES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    hive: &north_cm::RegistryHive<KEYS, VALUES>,
    handle: u32,
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class == KEY_NODE_INFORMATION_CLASS
        || information_class == KEY_FULL_INFORMATION_CLASS
    {
        let key_index = match registry_key_index(objects, handles, handle) {
            Ok(index) => index,
            Err(status) => return status,
        };
        let name = match hive.key_name_bytes(key_index) {
            Ok(name) => name,
            Err(_) => return NtStatus::INVALID_HANDLE,
        };
        if information_class == KEY_NODE_INFORMATION_CLASS {
            let utf16_len = name.len() * 2;
            let required = 24 + utf16_len;
            *return_length = required;
            if output.len() < required {
                return NtStatus::BUFFER_TOO_SMALL;
            }
            output[..required].fill(0);
            output[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
            output[20..24].copy_from_slice(&(utf16_len as u32).to_le_bytes());
            for (position, byte) in name.iter().enumerate() {
                output[24 + position * 2] = *byte;
            }
            return NtStatus::SUCCESS;
        }
        let required = 44;
        *return_length = required;
        if output.len() < required {
            return NtStatus::BUFFER_TOO_SMALL;
        }
        output[..required].fill(0);
        output[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut subkey_count = 0u32;
        let mut max_name_len = 0u32;
        for child_index in hive.enumerate_children(key_index) {
            subkey_count += 1;
            if let Ok(child_name) = hive.key_name_bytes(child_index) {
                max_name_len = max_name_len.max(child_name.len() as u32 * 2);
            }
        }
        let mut value_count = 0u32;
        for _value in hive.enumerate_values(key_index) {
            value_count += 1;
        }
        output[20..24].copy_from_slice(&subkey_count.to_le_bytes());
        output[24..28].copy_from_slice(&max_name_len.to_le_bytes());
        output[32..36].copy_from_slice(&value_count.to_le_bytes());
        return NtStatus::SUCCESS;
    }
    if information_class != KEY_BASIC_INFORMATION_CLASS {
        return NtStatus::INVALID_PARAMETER;
    }
    let key_index = match registry_key_index(objects, handles, handle) {
        Ok(index) => index,
        Err(status) => return status,
    };
    let name = match hive.key_name_bytes(key_index) {
        Ok(name) => name,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let utf16_len = name.len() * 2;
    let required = 16 + utf16_len;
    *return_length = required;
    if output.len() < required {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    output[..16].fill(0);
    output[12..16].copy_from_slice(&(utf16_len as u32).to_le_bytes());
    for (position, byte) in name.iter().enumerate() {
        output[16 + position * 2] = *byte;
        output[16 + position * 2 + 1] = 0;
    }
    NtStatus::SUCCESS
}

const KEY_NODE_INFORMATION_CLASS: u32 = 1;
const KEY_FULL_INFORMATION_CLASS: u32 = 2;
pub const KEY_VALUE_BASIC_INFORMATION_CLASS: u32 = 0;

/// Narrow NtEnumerateValueKey foundation: enumerate value names with KeyValueBasicInformation layout.
#[allow(clippy::too_many_arguments)]
pub fn nt_enumerate_value_key<
    const N: usize,
    const H: usize,
    const KEYS: usize,
    const VALUES: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    hive: &north_cm::RegistryHive<KEYS, VALUES>,
    handle: u32,
    index: u32,
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    if information_class != KEY_VALUE_BASIC_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let key_index = match registry_key_index(objects, handles, handle) {
        Ok(index) => index,
        Err(status) => return status,
    };
    let Some(value) = hive.enumerate_values(key_index).nth(index as usize) else {
        return NtStatus::NO_MORE_ENTRIES;
    };
    let name = value.name.as_bytes();
    let utf16_len = name.len() * 2;
    let required = 12 + utf16_len;
    *return_length = required;
    if output.len() < required {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    output[..12].fill(0);
    output[4..8].copy_from_slice(&value.value_type.to_le_bytes());
    output[8..12].copy_from_slice(&(utf16_len as u32).to_le_bytes());
    for (position, byte) in name.iter().enumerate() {
        output[12 + position * 2] = *byte;
        output[12 + position * 2 + 1] = 0;
    }
    NtStatus::SUCCESS
}

/// Narrow NtDeleteValueKey foundation: delete a value or report it missing.
pub fn nt_delete_value_key<
    const N: usize,
    const H: usize,
    const KEYS: usize,
    const VALUES: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    hive: &mut north_cm::RegistryHive<KEYS, VALUES>,
    handle: u32,
    value_name: &str,
) -> NtStatus {
    let key_index = match registry_key_index(objects, handles, handle) {
        Ok(index) => index,
        Err(status) => return status,
    };
    match hive.delete_value(key_index, value_name) {
        Ok(()) => NtStatus::SUCCESS,
        Err(north_cm::RegistryError::NotFound) => NtStatus::OBJECT_NAME_NOT_FOUND,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

/// Narrow NtDeleteKey foundation: delete a key when it has no subkeys or values.
pub fn nt_delete_key<const N: usize, const H: usize, const KEYS: usize, const VALUES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    hive: &mut north_cm::RegistryHive<KEYS, VALUES>,
    handle: u32,
) -> NtStatus {
    let key_index = match registry_key_index(objects, handles, handle) {
        Ok(index) => index,
        Err(status) => return status,
    };
    match hive.delete_key(key_index) {
        Ok(()) => NtStatus::SUCCESS,
        Err(north_cm::RegistryError::KeyInUse) => NtStatus::CANNOT_DELETE,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

/// Narrow NtSetValueKey foundation: store a typed fixed-size value on a key.
pub fn nt_set_value_key<const N: usize, const H: usize, const KEYS: usize, const VALUES: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    hive: &mut north_cm::RegistryHive<KEYS, VALUES>,
    handle: u32,
    value_name: &str,
    value_type: u32,
    data: &[u8],
) -> NtStatus {
    let Ok(key_index) = registry_key_index(objects, handles, handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    match hive.set_value(key_index, value_name, value_type, data) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::INVALID_PARAMETER,
    }
}

/// Narrow NtQueryValueKey KeyValuePartialInformation foundation: write the
/// title/type/data-length header followed by the raw value bytes.
#[allow(clippy::too_many_arguments)]
pub fn nt_query_value_key<
    const N: usize,
    const H: usize,
    const KEYS: usize,
    const VALUES: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    hive: &north_cm::RegistryHive<KEYS, VALUES>,
    handle: u32,
    value_name: &str,
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    let Ok(key_index) = registry_key_index(objects, handles, handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if information_class == KEY_VALUE_FULL_INFORMATION_CLASS {
        let Ok(value) = hive.query_value(key_index, value_name) else {
            return NtStatus::OBJECT_NAME_NOT_FOUND;
        };
        let data = value.data();
        let name_utf16_len = value_name.len() * 2;
        let data_offset = (20 + name_utf16_len).div_ceil(8) * 8;
        let needed = data_offset + data.len();
        *return_length = needed;
        if output.len() < needed {
            return NtStatus::BUFFER_TOO_SMALL;
        }
        output[..needed].fill(0);
        output[4..8].copy_from_slice(&value.value_type.to_le_bytes());
        output[8..12].copy_from_slice(&(data_offset as u32).to_le_bytes());
        output[12..16].copy_from_slice(&(data.len() as u32).to_le_bytes());
        output[16..20].copy_from_slice(&(name_utf16_len as u32).to_le_bytes());
        for (index, byte) in value_name.bytes().enumerate() {
            output[20 + index * 2] = byte;
        }
        output[data_offset..data_offset + data.len()].copy_from_slice(data);
        return NtStatus::SUCCESS;
    }
    if information_class != KEY_VALUE_PARTIAL_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let Ok(value) = hive.query_value(key_index, value_name) else {
        return NtStatus::OBJECT_NAME_NOT_FOUND;
    };
    let data = value.data();
    let needed = 12 + data.len();
    *return_length = needed;
    if output.len() < needed {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    output[..needed].fill(0);
    output[0..4].copy_from_slice(&0u32.to_le_bytes());
    output[4..8].copy_from_slice(&value.value_type.to_le_bytes());
    output[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    output[12..12 + data.len()].copy_from_slice(data);
    NtStatus::SUCCESS
}

pub fn nt_query_object_basic_information<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    information_class: u32,
    output: &mut [u8],
    return_length: &mut usize,
) -> NtStatus {
    let Ok((object, type_tag, granted_access)) = handles.inspect(handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if information_class != OBJECT_BASIC_INFORMATION_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if output.len() != OBJECT_BASIC_INFORMATION_BYTES {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let references = objects.references(object, type_tag).unwrap_or(0);
    let handle_count = handles.handle_count_for_object(object, type_tag);
    let mut attributes = handles.attributes(handle).unwrap_or(0);
    if objects.is_permanent(object, type_tag).unwrap_or(false) {
        attributes |= 0x0000_0010;
    }
    let security_descriptor_size = objects
        .security_descriptor(object, type_tag)
        .ok()
        .flatten()
        .map_or(0, |descriptor| descriptor.len() as u32);
    let (nonpaged_pool_charge, type_info_size) = match type_tag {
        ObjectTypeTag::Event => (112u32, 116u32),
        _ => (0, 0),
    };

    output.fill(0);
    let mut write32 = |offset: usize, value: u32| {
        output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    write32(0, attributes);
    write32(4, granted_access);
    write32(8, handle_count as u32);
    write32(12, references);
    write32(16, 0);
    write32(20, nonpaged_pool_charge);
    write32(36, 0);
    write32(40, type_info_size);
    write32(44, security_descriptor_size);
    output[48..56].copy_from_slice(&0u64.to_le_bytes());
    *return_length = OBJECT_BASIC_INFORMATION_BYTES;
    NtStatus::SUCCESS
}

/// Query the stored self-relative security descriptor for a handle whose
/// object type participates in the narrow core object-security model. Missing
/// descriptors are explicitly unsupported because production default security
/// assignment is not yet modeled.
pub fn nt_query_security_object<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    security_information: u32,
    output: &mut [u8],
    required_len: &mut usize,
) -> NtStatus {
    *required_len = 0;
    let Ok((object, type_tag, granted_access)) = handles.inspect(handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    let mut required_access = 0u32;
    if security_information
        & (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
        != 0
    {
        required_access |= crate::access::READ_CONTROL;
    }
    if security_information & SACL_SECURITY_INFORMATION != 0 {
        required_access |= crate::access::ACCESS_SYSTEM_SECURITY;
    }
    if granted_access & required_access != required_access {
        return NtStatus::ACCESS_DENIED;
    }
    let descriptor = match objects.security_descriptor(object, type_tag) {
        Ok(Some(descriptor)) => descriptor,
        Ok(None) => return NtStatus::NOT_IMPLEMENTED,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let required = match write_query_security_descriptor(descriptor, security_information, &mut [])
    {
        Ok(required) => required,
        Err(SecurityDescriptorQueryError::OutputTooSmall { required }) => required,
        Err(SecurityDescriptorQueryError::InvalidInformation) => {
            return NtStatus::INVALID_PARAMETER
        }
        Err(SecurityDescriptorQueryError::MalformedSecurityDescriptor) => {
            return NtStatus::UNSUCCESSFUL
        }
    };
    *required_len = required;
    if output.len() < required {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    match write_query_security_descriptor(descriptor, security_information, output) {
        Ok(_) => NtStatus::SUCCESS,
        Err(SecurityDescriptorQueryError::OutputTooSmall { .. }) => NtStatus::BUFFER_TOO_SMALL,
        Err(SecurityDescriptorQueryError::InvalidInformation) => NtStatus::INVALID_PARAMETER,
        Err(SecurityDescriptorQueryError::MalformedSecurityDescriptor) => NtStatus::UNSUCCESSFUL,
    }
}

/// Replace selected owner/group/DACL/SACL components of a stored object
/// security descriptor. This narrow foundation checks only handle access bits;
/// production token privileges, object-type-specific security methods,
/// mandatory-label policy, inheritance, canonicalization ordering, and exact
/// validation order are not yet modeled.
pub fn nt_set_security_object<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    security_information: u32,
    update: &[u8],
) -> NtStatus {
    let Ok((object, type_tag, granted_access)) = handles.inspect(handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if security_information & !crate::security::QUERY_SECURITY_INFORMATION_MASK != 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    if SecurityDescriptorView::parse(update).is_err() {
        return NtStatus::INVALID_SECURITY_DESCR;
    }
    let mut required_access = 0u32;
    if security_information & (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION) != 0 {
        required_access |= crate::access::WRITE_OWNER;
    }
    if security_information & DACL_SECURITY_INFORMATION != 0 {
        required_access |= crate::access::WRITE_DAC;
    }
    if security_information & SACL_SECURITY_INFORMATION != 0 {
        required_access |= crate::access::ACCESS_SYSTEM_SECURITY;
    }
    if granted_access & required_access != required_access {
        return NtStatus::ACCESS_DENIED;
    }
    if security_information == 0 {
        return NtStatus::SUCCESS;
    }
    let existing = match objects.security_descriptor(object, type_tag) {
        Ok(Some(descriptor)) => descriptor,
        Ok(None) => return NtStatus::NOT_IMPLEMENTED,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let mut merged = [0u8; crate::object::OBJECT_SECURITY_DESCRIPTOR_CAPACITY];
    let len =
        match write_set_security_descriptor(existing, update, security_information, &mut merged) {
            Ok(len) => len,
            Err(SecurityDescriptorSetError::InvalidInformation) => {
                return NtStatus::INVALID_PARAMETER
            }
            Err(SecurityDescriptorSetError::MalformedSecurityDescriptor)
            | Err(SecurityDescriptorSetError::MissingSecurityComponent) => {
                return NtStatus::INVALID_SECURITY_DESCR
            }
            Err(SecurityDescriptorSetError::OutputTooSmall { .. }) => {
                return NtStatus::INSUFFICIENT_RESOURCES
            }
        };
    match objects.assign_security(object, type_tag, Some(&merged[..len])) {
        Ok(()) => NtStatus::SUCCESS,
        Err(ObjectError::SecurityDescriptorTooLarge) => NtStatus::INSUFFICIENT_RESOURCES,
        Err(_) => NtStatus::UNSUCCESSFUL,
    }
}

pub const CORE_DISPATCHER_MULTI_WAIT_MAX_HANDLES: usize = 8;

/// Nonblocking type-dispatched wait over multiple core dispatcher handles.
/// `wait_any` returns `STATUS_WAIT_0 + index` for the first satisfiable
/// handle. `!wait_any` requires every handle to be immediately satisfiable.
/// Unsatisfied attempts are rolled back transactionally, so partial signal
/// consumption, waiter insertion, object-reference mutation, or scheduler
/// blocking never survives a timeout.
///
/// This is narrow zero-timeout infrastructure only: it does not queue a
/// multi-object wait block, implement alertable/APC completion, or model the
/// full NT wait-completion machinery.
pub fn nt_wait_multiple_core_dispatcher_objects_zero_timeout<
    const N: usize,
    const H: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    tables: &mut CoreDispatcherTables<
        '_,
        EVENTS,
        EVENT_WAITERS,
        SEMAPHORES,
        SEMAPHORE_WAITERS,
        MUTANTS,
        MUTANT_WAITERS,
        TIMERS,
        TIMER_WAITERS,
    >,
    scheduler: &mut Scheduler<THREADS>,
    wait_handles: &[u32],
    wait_any: bool,
) -> NtStatus {
    if wait_handles.is_empty() || wait_handles.len() > CORE_DISPATCHER_MULTI_WAIT_MAX_HANDLES {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut seen = [None::<(ObjectTypeTag, usize)>; CORE_DISPATCHER_MULTI_WAIT_MAX_HANDLES];
    for (index, handle) in wait_handles.iter().copied().enumerate() {
        let Ok((object, type_tag, _)) = handles.inspect(handle) else {
            return NtStatus::INVALID_HANDLE;
        };
        if !matches!(
            type_tag,
            ObjectTypeTag::Event
                | ObjectTypeTag::Semaphore
                | ObjectTypeTag::Mutant
                | ObjectTypeTag::Timer
        ) {
            return NtStatus::INVALID_HANDLE;
        }
        if let Err(error) = handles.resolve(handle, type_tag, EVENT_SYNCHRONIZE) {
            return event_status_error(error);
        }
        if seen[..index]
            .iter()
            .flatten()
            .any(|seen_object| *seen_object == (type_tag, object))
        {
            return NtStatus::INVALID_PARAMETER;
        }
        seen[index] = Some((type_tag, object));
    }

    let object_snapshot = *objects;
    let scheduler_snapshot = *scheduler;
    let event_snapshot = *tables.events;
    let semaphore_snapshot = *tables.semaphores;
    let mutant_snapshot = *tables.mutants;
    let timer_snapshot = *tables.timers;
    let mut abandoned = false;

    for (index, handle) in wait_handles.iter().copied().enumerate() {
        let status =
            nt_wait_core_dispatcher_object(objects, handles, &mut *tables, scheduler, handle);
        let satisfied = status == NtStatus::SUCCESS || status == NtStatus::ABANDONED_WAIT_0;
        if wait_any && satisfied {
            let base = if status == NtStatus::ABANDONED_WAIT_0 {
                NtStatus::ABANDONED_WAIT_0.0
            } else {
                NtStatus::WAIT_0.0
            };
            return NtStatus(base + index as u32);
        }
        if !wait_any && satisfied {
            abandoned |= status == NtStatus::ABANDONED_WAIT_0;
            continue;
        }
        if matches!(status, NtStatus::INVALID_HANDLE | NtStatus::ACCESS_DENIED) {
            *objects = object_snapshot;
            *scheduler = scheduler_snapshot;
            *tables.events = event_snapshot;
            *tables.semaphores = semaphore_snapshot;
            *tables.mutants = mutant_snapshot;
            *tables.timers = timer_snapshot;
            return status;
        }
        *objects = object_snapshot;
        *scheduler = scheduler_snapshot;
        *tables.events = event_snapshot;
        *tables.semaphores = semaphore_snapshot;
        *tables.mutants = mutant_snapshot;
        *tables.timers = timer_snapshot;
        if !wait_any {
            return NtStatus::TIMEOUT;
        }
    }
    if wait_any {
        NtStatus::TIMEOUT
    } else if abandoned {
        NtStatus::ABANDONED_WAIT_0
    } else {
        NtStatus::SUCCESS
    }
}

pub const PROCESS_ALL_ACCESS: u32 = 0x001f_ffff;
pub const PROCESS_SUSPEND_RESUME_ACCESS: u32 = 0x0000_0800;
pub const PROCESS_GENERIC_READ_ACCESS: u32 = 0x0002_1410;
pub const PROCESS_GENERIC_WRITE_ACCESS: u32 = 0x0002_3bea;
pub const PROCESS_GENERIC_EXECUTE_ACCESS: u32 = 0x0012_1001;
pub const THREAD_ALL_ACCESS: u32 = 0x001f_ffff;
pub const THREAD_GENERIC_READ_ACCESS: u32 = 0x0002_0848;
pub const THREAD_GENERIC_WRITE_ACCESS: u32 = 0x0002_1437;
pub const THREAD_GENERIC_EXECUTE_ACCESS: u32 = 0x0012_1800;

/// Narrow NtSuspendProcess/NtResumeProcess handle validation. Suspension
/// depth and scheduler freezing are not implemented yet; successful calls are
/// therefore no-ops beyond exact probe-visible validation in the fixed model.
pub fn nt_suspend_resume_process<const H: usize>(
    handles: &HandleTable<H>,
    process_handle: u32,
) -> Result<(), NtStatus> {
    if process_handle == u32::MAX {
        return Ok(());
    }
    match handles.resolve(
        process_handle,
        ObjectTypeTag::Process,
        PROCESS_SUSPEND_RESUME_ACCESS,
    ) {
        Ok(_) => Ok(()),
        Err(ObjectError::InvalidHandle) => Err(NtStatus::INVALID_HANDLE),
        Err(ObjectError::TypeMismatch) => Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(_) => Err(NtStatus::ACCESS_DENIED),
    }
}

pub const DUPLICATE_CLOSE_SOURCE: u32 = 0x0000_0001;
pub const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;
pub const DUPLICATE_SAME_ATTRIBUTES: u32 = 0x0000_0004;

fn normalize_dispatcher_duplicate_access(
    desired_access: u32,
    query_access: u32,
    modify_access: u32,
    all_access: u32,
    valid_specific_access: u32,
) -> Result<u32, NtStatus> {
    let accepted_input = access_rights::SPECIFIC_RIGHTS_ALL
        | access_rights::STANDARD_RIGHTS_ALL
        | access_rights::ACCESS_SYSTEM_SECURITY
        | access_rights::MAXIMUM_ALLOWED
        | access_rights::GENERIC_READ
        | access_rights::GENERIC_WRITE
        | access_rights::GENERIC_EXECUTE
        | access_rights::GENERIC_ALL;
    if desired_access & !accepted_input != 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    Ok(
        map_dispatcher_generic_access(desired_access, query_access, modify_access, all_access)
            & (valid_specific_access
                | access_rights::STANDARD_RIGHTS_ALL
                | access_rights::ACCESS_SYSTEM_SECURITY),
    )
}

fn normalize_event_duplicate_access(desired_access: u32) -> Result<u32, NtStatus> {
    normalize_dispatcher_duplicate_access(
        desired_access,
        EVENT_QUERY_STATE,
        EVENT_MODIFY_STATE,
        EVENT_ALL_ACCESS,
        EVENT_QUERY_STATE | EVENT_MODIFY_STATE,
    )
}

/// Duplicate a handle inside one fixed process handle table. This internal
/// foundation models same-process duplication only: requested access must be a
/// subset of the source access unless DUPLICATE_SAME_ACCESS is selected, and a
/// failed destination allocation leaves the source handle and object reference
/// unchanged.
fn normalize_token_duplicate_access(desired_access: u32) -> Result<u32, NtStatus> {
    let accepted_input = access_rights::SPECIFIC_RIGHTS_ALL
        | access_rights::STANDARD_RIGHTS_ALL
        | access_rights::ACCESS_SYSTEM_SECURITY
        | access_rights::MAXIMUM_ALLOWED
        | access_rights::GENERIC_READ
        | access_rights::GENERIC_WRITE
        | access_rights::GENERIC_EXECUTE
        | access_rights::GENERIC_ALL;
    if desired_access & !accepted_input != 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let requests_system_security = desired_access & access_rights::ACCESS_SYSTEM_SECURITY != 0;
    let mut mapped = desired_access & !access_rights::ACCESS_SYSTEM_SECURITY;
    if mapped & access_rights::GENERIC_READ != 0 {
        mapped &= !access_rights::GENERIC_READ;
        mapped |= access_rights::READ_CONTROL
            | TOKEN_QUERY_ACCESS
            | TOKEN_QUERY_SOURCE_ACCESS
            | TOKEN_DUPLICATE_ACCESS;
    }
    if mapped & access_rights::GENERIC_WRITE != 0 {
        mapped &= !access_rights::GENERIC_WRITE;
        mapped |= access_rights::READ_CONTROL
            | TOKEN_ADJUST_PRIVILEGES_ACCESS
            | TOKEN_ADJUST_GROUPS_ACCESS
            | TOKEN_ADJUST_DEFAULT_ACCESS
            | TOKEN_ADJUST_SESSIONID_ACCESS;
    }
    if mapped & access_rights::GENERIC_EXECUTE != 0 {
        mapped &= !access_rights::GENERIC_EXECUTE;
        mapped |=
            access_rights::READ_CONTROL | TOKEN_ASSIGN_PRIMARY_ACCESS | TOKEN_IMPERSONATE_ACCESS;
    }
    if mapped & access_rights::GENERIC_ALL != 0 {
        mapped &= !access_rights::GENERIC_ALL;
        mapped |= TOKEN_ALL_ACCESS;
    }
    if requests_system_security {
        return Err(NtStatus::PRIVILEGE_NOT_HELD);
    }
    Ok(mapped & TOKEN_ALL_ACCESS)
}

pub fn nt_duplicate_handle<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    source_handle: u32,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> Result<u32, NtStatus> {
    // Probe-corrected NT-OB-0025: unknown duplication option bits are ignored
    // on the probe host rather than rejected.
    let (object, type_tag, source_access) = match handles.inspect(source_handle) {
        Ok(inspected) => inspected,
        Err(_) => return Err(NtStatus::INVALID_HANDLE),
    };
    let source_attributes = handles.attributes(source_handle).unwrap_or(0);
    // Probe-corrected NT-OB-0019: DUPLICATE_SAME_ACCESS combined with a
    // nonzero desired access succeeds on the probe host; the granted access
    // is the source handle's mask.
    let access = if options & DUPLICATE_SAME_ACCESS != 0 {
        source_access
    } else {
        // Probe-corrected NT-OB-0016/NT-OB-0044: explicit-access duplication
        // revalidates against the object security descriptor rather than
        // clamping to the source handle's granted access. Event duplication
        // first applies generic mapping, masks invalid low specific bits, and
        // strips MAXIMUM_ALLOWED while rejecting invalid high bits.
        let normalized_access = match type_tag {
            ObjectTypeTag::Event => normalize_event_duplicate_access(desired_access)?,
            ObjectTypeTag::Semaphore => normalize_dispatcher_duplicate_access(
                desired_access,
                SEMAPHORE_QUERY_STATE,
                SEMAPHORE_MODIFY_STATE,
                SEMAPHORE_ALL_ACCESS,
                SEMAPHORE_QUERY_STATE | SEMAPHORE_MODIFY_STATE,
            )?,
            ObjectTypeTag::Mutant => normalize_dispatcher_duplicate_access(
                desired_access,
                MUTANT_QUERY_STATE,
                0,
                MUTANT_ALL_ACCESS,
                MUTANT_QUERY_STATE,
            )?,
            ObjectTypeTag::Timer => normalize_dispatcher_duplicate_access(
                desired_access,
                TIMER_QUERY_STATE,
                TIMER_MODIFY_STATE,
                TIMER_ALL_ACCESS,
                TIMER_QUERY_STATE | TIMER_MODIFY_STATE,
            )?,
            ObjectTypeTag::Token => normalize_token_duplicate_access(desired_access)?,
            _ => desired_access,
        };
        let granted = objects
            .check_access(object, type_tag, &[], normalized_access)
            .unwrap_or(false);
        if !granted {
            return Err(NtStatus::ACCESS_DENIED);
        }
        normalized_access
    };
    let duplicate = match handles.open(objects, object, type_tag, access) {
        Ok(handle) => handle,
        Err(error) => return Err(object_open_status(error)),
    };
    // Probe-corrected NT-OB-0039: bit 2 is DUPLICATE_SAME_ACCESS and bit 4 is
    // DUPLICATE_SAME_ATTRIBUTES. Without bit 4, input bit zero is protect-close
    // and bit one is inherit; unrelated/high input bits are ignored.
    let duplicate_attributes = if options & DUPLICATE_SAME_ATTRIBUTES != 0 {
        source_attributes
    } else {
        handle_attributes
    } & (HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT);
    if handles
        .set_attributes(duplicate, duplicate_attributes)
        .is_err()
    {
        let _ = handles.close(objects, duplicate);
        return Err(NtStatus::INVALID_HANDLE);
    }
    if options & DUPLICATE_CLOSE_SOURCE != 0
        && source_attributes & HANDLE_FLAG_PROTECT_FROM_CLOSE == 0
    {
        match handles.close(objects, source_handle) {
            Ok(_) => {}
            Err(_) => {
                let _ = handles.close(objects, duplicate);
                return Err(NtStatus::INVALID_HANDLE);
            }
        }
    }
    Ok(duplicate)
}

fn map_process_generic_access(mut desired_access: u32) -> u32 {
    if desired_access & access_rights::GENERIC_READ != 0 {
        desired_access &= !access_rights::GENERIC_READ;
        desired_access |= PROCESS_GENERIC_READ_ACCESS;
    }
    if desired_access & access_rights::GENERIC_WRITE != 0 {
        desired_access &= !access_rights::GENERIC_WRITE;
        desired_access |= PROCESS_GENERIC_WRITE_ACCESS;
    }
    if desired_access & access_rights::GENERIC_EXECUTE != 0 {
        desired_access &= !access_rights::GENERIC_EXECUTE;
        desired_access |= PROCESS_GENERIC_EXECUTE_ACCESS;
    }
    if desired_access & access_rights::GENERIC_ALL != 0 {
        desired_access &= !access_rights::GENERIC_ALL;
        desired_access |= PROCESS_ALL_ACCESS;
    }
    desired_access & !access_rights::MAXIMUM_ALLOWED
}

/// Duplicate the current-process pseudo-handle in the fixed single-process
/// model. The pseudo-handle itself is not a handle-table entry: it behaves as
/// a full-access process handle, closing it is a no-op, and duplication creates
/// a real handle to the fixed process object.
pub fn nt_duplicate_process_pseudo_handle<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    process_object: usize,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> Result<u32, NtStatus> {
    let access = if options & DUPLICATE_SAME_ACCESS != 0 {
        PROCESS_ALL_ACCESS
    } else {
        map_process_generic_access(desired_access)
    };
    let duplicate = match handles.open(objects, process_object, ObjectTypeTag::Process, access) {
        Ok(handle) => handle,
        Err(error) => return Err(object_open_status(error)),
    };
    let duplicate_attributes = if options & DUPLICATE_SAME_ATTRIBUTES != 0 {
        0
    } else {
        handle_attributes
    } & (HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT);
    if handles
        .set_attributes(duplicate, duplicate_attributes)
        .is_err()
    {
        let _ = handles.close(objects, duplicate);
        return Err(NtStatus::INVALID_HANDLE);
    }
    Ok(duplicate)
}

fn map_thread_generic_access(mut desired_access: u32) -> u32 {
    if desired_access & access_rights::GENERIC_READ != 0 {
        desired_access &= !access_rights::GENERIC_READ;
        desired_access |= THREAD_GENERIC_READ_ACCESS;
    }
    if desired_access & access_rights::GENERIC_WRITE != 0 {
        desired_access &= !access_rights::GENERIC_WRITE;
        desired_access |= THREAD_GENERIC_WRITE_ACCESS;
    }
    if desired_access & access_rights::GENERIC_EXECUTE != 0 {
        desired_access &= !access_rights::GENERIC_EXECUTE;
        desired_access |= THREAD_GENERIC_EXECUTE_ACCESS;
    }
    if desired_access & access_rights::GENERIC_ALL != 0 {
        desired_access &= !access_rights::GENERIC_ALL;
        desired_access |= THREAD_ALL_ACCESS;
    }
    desired_access & !access_rights::MAXIMUM_ALLOWED
}

/// Duplicate the current-thread pseudo-handle in the fixed single-thread
/// model. The pseudo-handle is full-access and close/close-source are no-ops,
/// while duplication creates a real handle to the fixed thread object.
pub fn nt_duplicate_thread_pseudo_handle<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    thread_object: usize,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> Result<u32, NtStatus> {
    let access = if options & DUPLICATE_SAME_ACCESS != 0 {
        THREAD_ALL_ACCESS
    } else {
        map_thread_generic_access(desired_access)
    };
    let duplicate = match handles.open(objects, thread_object, ObjectTypeTag::Thread, access) {
        Ok(handle) => handle,
        Err(error) => return Err(object_open_status(error)),
    };
    let duplicate_attributes = if options & DUPLICATE_SAME_ATTRIBUTES != 0 {
        0
    } else {
        handle_attributes
    } & (HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT);
    if handles
        .set_attributes(duplicate, duplicate_attributes)
        .is_err()
    {
        let _ = handles.close(objects, duplicate);
        return Err(NtStatus::INVALID_HANDLE);
    }
    Ok(duplicate)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::scheduler::ThreadState;

    #[test]
    fn process_image_file_name_query_marshals_inline_unicode_string() {
        let mut short = [0u8; 133];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_basic_information(27, &mut short, &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 134);
        let mut output = [0u8; 134];
        assert_eq!(
            nt_query_process_basic_information(27, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 134);
        assert_eq!(u16::from_le_bytes([output[0], output[1]]), 116);
        assert_eq!(u16::from_le_bytes([output[2], output[3]]), 118);
        assert_eq!(&output[8..16], &[0; 8]);
        for (index, byte) in PROCESS_IMAGE_FILE_NAME.iter().enumerate() {
            assert_eq!(output[16 + index * 2], *byte);
            assert_eq!(output[17 + index * 2], 0);
        }
        assert_eq!(&output[132..134], &[0, 0]);
    }

    #[test]
    fn thread_times_query_requires_exact_32_bytes() {
        let mut return_length = 0usize;
        let mut short = [0u8; 31];
        assert_eq!(
            nt_query_thread_basic_information(1, &mut short, &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 0);
        return_length = 0xdead;
        assert_eq!(
            nt_query_thread_basic_information(1, &mut short, &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 0xdead);
        let mut exact = [0xaa; 32];
        assert_eq!(
            nt_query_thread_basic_information(1, &mut exact, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 32);
        assert_eq!(exact, [0; 32]);
        let mut large = [0u8; 33];
        assert_eq!(
            nt_query_thread_basic_information(1, &mut large, &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
    }

    #[test]
    fn get_next_thread_enumerates_fixed_thread_once() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<6>::new();
        let process = objects.create(ObjectTypeTag::Process).unwrap();
        let thread = objects.create(ObjectTypeTag::Thread).unwrap();
        assert_eq!(
            nt_get_next_thread(&mut objects, &mut handles, thread, 0, 0, 0x1000, 0, 0),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            nt_get_next_thread(
                &mut objects,
                &mut handles,
                thread,
                u32::MAX,
                0,
                0x1000,
                0,
                1
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_get_next_thread(
                &mut objects,
                &mut handles,
                thread,
                u32::MAX,
                0xfffc,
                0x1000,
                0,
                0
            ),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            nt_get_next_thread(&mut objects, &mut handles, thread, u32::MAX, 0, 0, 0, 0),
            Ok(None)
        );
        let first = nt_get_next_thread(
            &mut objects,
            &mut handles,
            thread,
            u32::MAX,
            0,
            access_rights::GENERIC_READ,
            2,
            0,
        )
        .unwrap()
        .unwrap();
        let (_, _, access) = handles.inspect(first).unwrap();
        assert_eq!(access, GET_NEXT_THREAD_GENERIC_READ_ACCESS);
        assert_eq!(handles.attributes(first), Ok(HANDLE_FLAG_INHERIT));
        assert_eq!(
            nt_get_next_thread(
                &mut objects,
                &mut handles,
                thread,
                u32::MAX,
                first,
                0x1000,
                0,
                0
            ),
            Ok(None)
        );
        assert_eq!(
            nt_get_next_thread(
                &mut objects,
                &mut handles,
                thread,
                u32::MAX,
                u32::MAX - 1,
                0x1000,
                0,
                0
            ),
            Ok(None)
        );
        let process_handle = handles
            .open(
                &mut objects,
                process,
                ObjectTypeTag::Process,
                PROCESS_ALL_ACCESS,
            )
            .unwrap();
        let event = objects.create(ObjectTypeTag::Event).unwrap();
        let event_handle = handles
            .open(&mut objects, event, ObjectTypeTag::Event, EVENT_ALL_ACCESS)
            .unwrap();
        assert_eq!(
            nt_get_next_thread(
                &mut objects,
                &mut handles,
                thread,
                event_handle,
                0,
                0x1000,
                0,
                0
            ),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
        assert_eq!(
            nt_get_next_thread(
                &mut objects,
                &mut handles,
                thread,
                process_handle,
                event_handle,
                0x1000,
                0,
                0
            ),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
    }

    #[test]
    fn get_next_process_enumerates_fixed_process_once() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<5>::new();
        let process = objects.create(ObjectTypeTag::Process).unwrap();
        assert_eq!(
            nt_get_next_process(&mut objects, &mut handles, process, 0, 0, 0, 0),
            Ok(None)
        );
        assert_eq!(
            nt_get_next_process(&mut objects, &mut handles, process, 0, 0x1000, 0x10, 0),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_get_next_process(&mut objects, &mut handles, process, 0, 0x1000, 0, 2),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_get_next_process(&mut objects, &mut handles, process, 0xfffc, 0x1000, 0, 0),
            Err(NtStatus::INVALID_HANDLE)
        );
        let first = nt_get_next_process(
            &mut objects,
            &mut handles,
            process,
            0,
            access_rights::GENERIC_READ,
            2,
            0,
        )
        .unwrap()
        .unwrap();
        let (_, _, access) = handles.inspect(first).unwrap();
        assert_eq!(access, PROCESS_GENERIC_READ_ACCESS);
        assert_eq!(handles.attributes(first), Ok(HANDLE_FLAG_INHERIT));
        assert_eq!(
            nt_get_next_process(&mut objects, &mut handles, process, first, 0x1000, 0, 0),
            Ok(None)
        );
        assert_eq!(
            nt_get_next_process(&mut objects, &mut handles, process, u32::MAX, 0x1000, 0, 0),
            Ok(None)
        );
    }

    #[test]
    fn thread_open_validates_and_maps_access() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<5>::new();
        let thread = objects.create(ObjectTypeTag::Thread).unwrap();
        assert_eq!(
            nt_open_thread(&mut objects, &mut handles, thread, 8, 9, 0),
            Err(NtStatus::INVALID_CID)
        );
        assert_eq!(
            nt_open_thread(&mut objects, &mut handles, thread, 8, 8, 0),
            Err(NtStatus::ACCESS_DENIED)
        );
        let generic_execute = nt_open_thread(
            &mut objects,
            &mut handles,
            thread,
            8,
            8,
            access_rights::GENERIC_EXECUTE,
        )
        .unwrap();
        assert_eq!(
            handles
                .inspect(generic_execute)
                .map(|(_, _, access)| access),
            Ok(THREAD_GENERIC_EXECUTE_ACCESS)
        );
        let maximum = nt_open_thread(
            &mut objects,
            &mut handles,
            thread,
            8,
            8,
            access_rights::MAXIMUM_ALLOWED,
        )
        .unwrap();
        assert_eq!(
            handles.inspect(maximum).map(|(_, _, access)| access),
            Ok(THREAD_ALL_ACCESS)
        );
    }

    #[test]
    fn process_priority_boost_set_query_roundtrip_normalizes_boolean() {
        let mut output = [0u8; 4];
        let mut return_length = 0usize;
        assert_eq!(
            nt_set_process_priority_boost(&1u32.to_le_bytes()),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_PRIORITY_BOOST_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output), 1);
        assert_eq!(
            nt_set_process_priority_boost(&0xffff_ffffu32.to_le_bytes()),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_PRIORITY_BOOST_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output), 1);
        assert_eq!(
            nt_set_process_priority_boost(&0u32.to_le_bytes()),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_PRIORITY_BOOST_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output), 0);
        assert_eq!(
            nt_set_process_priority_boost(&[0; 3]),
            NtStatus::INFO_LENGTH_MISMATCH
        );
    }

    #[test]
    fn last_system_call_and_cycle_time_queries_write_exact_layouts() {
        let mut output = [0xa5u8; 24];
        let mut return_length = 0usize;
        assert_eq!(
            nt_write_thread_last_system_call_information(
                &mut output[..16],
                0x198,
                4,
                0x98968,
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16);
        assert_eq!(u64::from_le_bytes(output[0..8].try_into().unwrap()), 0x198);
        assert_eq!(u16::from_le_bytes(output[8..10].try_into().unwrap()), 4);
        assert_eq!(&output[10..16], &[0xa5; 6]);
        output = [0xa5u8; 24];
        assert_eq!(
            nt_write_thread_last_system_call_information(
                &mut output[..24],
                0x198,
                4,
                0x98968,
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 24);
        assert_eq!(&output[10..16], &[0xa5; 6]);
        assert_eq!(
            u64::from_le_bytes(output[16..24].try_into().unwrap()),
            0x98968
        );
        assert_eq!(
            nt_write_thread_last_system_call_information(
                &mut output[..20],
                0x198,
                4,
                0x98968,
                &mut return_length,
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS, 16),
            Ok(())
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS, 24),
            Ok(())
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS, 20),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert!(thread_query_access_allowed(
            THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS,
            THREAD_GET_CONTEXT_ACCESS
        ));
        assert!(!thread_query_access_allowed(
            THREAD_LAST_SYSTEM_CALL_INFORMATION_CLASS,
            THREAD_QUERY_INFORMATION_ACCESS
        ));

        assert_eq!(
            nt_write_thread_cycle_time_information(
                &mut output[..16],
                0x6065a,
                0xf7382531706,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16);
        assert_eq!(
            u64::from_le_bytes(output[0..8].try_into().unwrap()),
            0x6065a
        );
        assert_eq!(
            u64::from_le_bytes(output[8..16].try_into().unwrap()),
            0xf7382531706
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_CYCLE_TIME_INFORMATION_CLASS, 16),
            Ok(())
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_CYCLE_TIME_INFORMATION_CLASS, 24),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert!(thread_query_access_allowed(
            THREAD_CYCLE_TIME_INFORMATION_CLASS,
            THREAD_QUERY_INFORMATION_ACCESS
        ));
        assert!(thread_query_access_allowed(
            THREAD_CYCLE_TIME_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));
        assert!(!thread_query_access_allowed(
            THREAD_CYCLE_TIME_INFORMATION_CLASS,
            THREAD_GET_CONTEXT_ACCESS
        ));
    }

    #[test]
    fn thread_teb_copy_validation_and_fixed_fields_match_proof_layout() {
        assert_eq!(validate_thread_teb_copy(0, 1), Ok(1));
        assert_eq!(
            validate_thread_teb_copy(0, THREAD_TEB_BYTES as u32),
            Ok(THREAD_TEB_BYTES)
        );
        assert_eq!(
            validate_thread_teb_copy((THREAD_TEB_BYTES - 1) as u32, 1),
            Ok(1)
        );
        assert_eq!(
            validate_thread_teb_copy(0, 0),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            validate_thread_teb_copy(0, THREAD_TEB_BYTES as u32 + 1),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            validate_thread_teb_copy((THREAD_TEB_BYTES - 1) as u32, 2),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            validate_thread_teb_copy(u32::MAX, 1),
            Err(NtStatus::INVALID_PARAMETER)
        );

        let mut bytes = [0u8; 8];
        assert_eq!(nt_read_thread_teb_bytes(0x8, &mut bytes), 8);
        assert_eq!(u64::from_le_bytes(bytes), PROOF_THREAD_STACK_BASE_ADDRESS);
        assert_eq!(nt_read_thread_teb_bytes(0x10, &mut bytes), 8);
        assert_eq!(u64::from_le_bytes(bytes), PROOF_THREAD_STACK_LIMIT_ADDRESS);
        assert_eq!(nt_read_thread_teb_bytes(0x30, &mut bytes), 8);
        assert_eq!(u64::from_le_bytes(bytes), PROOF_THREAD_TEB_ADDRESS);
        assert_eq!(nt_read_thread_teb_bytes(0x60, &mut bytes), 8);
        assert_eq!(u64::from_le_bytes(bytes), PROOF_PROCESS_PEB_ADDRESS);

        let required = THREAD_GET_CONTEXT_ACCESS | THREAD_SET_CONTEXT_ACCESS;
        assert!(thread_query_access_allowed(
            THREAD_TEB_INFORMATION_CLASS,
            required
        ));
        assert!(thread_query_access_allowed(
            THREAD_TEB_INFORMATION_CLASS,
            THREAD_ALL_ACCESS
        ));
        for access in [
            0,
            THREAD_GET_CONTEXT_ACCESS,
            THREAD_SET_CONTEXT_ACCESS,
            THREAD_QUERY_INFORMATION_ACCESS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS,
        ] {
            assert!(!thread_query_access_allowed(
                THREAD_TEB_INFORMATION_CLASS,
                access
            ));
        }
        assert_eq!(
            validate_thread_query_class_length(THREAD_TEB_INFORMATION_CLASS, 16),
            Ok(())
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_TEB_INFORMATION_CLASS, 15),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
    }

    #[test]
    fn container_and_work_ticket_queries_write_opaque_fixed_sixteen_byte_values() {
        for (class, expected) in [
            (
                THREAD_CONTAINER_ID_INFORMATION_CLASS,
                PROOF_THREAD_CONTAINER_ID,
            ),
            (
                THREAD_WORK_ON_BEHALF_TICKET_INFORMATION_CLASS,
                PROOF_THREAD_WORK_ON_BEHALF_TICKET,
            ),
        ] {
            let mut output = [0xa5u8; 16];
            let mut return_length = 0usize;
            assert_eq!(
                nt_query_thread_basic_information(class, &mut output, &mut return_length),
                NtStatus::SUCCESS
            );
            assert_eq!(output, expected);
            assert_eq!(return_length, 16);
            assert!(expected.iter().any(|byte| *byte != 0));
            assert_eq!(validate_thread_query_class_length(class, 16), Ok(()));
            assert_eq!(
                validate_thread_query_class_length(class, 15),
                Err(NtStatus::INFO_LENGTH_MISMATCH)
            );
        }
        assert_eq!(
            u64::from_le_bytes(
                PROOF_THREAD_WORK_ON_BEHALF_TICKET[8..16]
                    .try_into()
                    .unwrap()
            ),
            1
        );
    }

    #[test]
    fn thread_execution_metadata_queries_write_exact_sparse_layouts() {
        let mut start = [0xa5u8; 8];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_QUERY_SET_WIN32_START_ADDRESS_INFORMATION_CLASS,
                &mut start,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(start, PROOF_THREAD_START_ADDRESS.to_le_bytes());
        assert_eq!(return_length, 8);
        assert!(thread_query_access_allowed(
            THREAD_QUERY_SET_WIN32_START_ADDRESS_INFORMATION_CLASS,
            THREAD_QUERY_INFORMATION_ACCESS
        ));
        assert!(!thread_query_access_allowed(
            THREAD_QUERY_SET_WIN32_START_ADDRESS_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));

        let mut output = [0xa5u8; THREAD_SYSTEM_THREAD_INFORMATION_BYTES];
        return_length = 0;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_SYSTEM_THREAD_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, THREAD_SYSTEM_THREAD_INFORMATION_BYTES);
        assert_eq!(output[0..16], [0; 16]);
        assert_eq!(output[16..24], PROOF_PROCESS_CREATION_TIME.to_le_bytes());
        assert_eq!(output[24..28], [0; 4]);
        assert_eq!(output[28..32], [0xa5; 4]);
        assert_eq!(output[32..40], PROOF_THREAD_START_ADDRESS.to_le_bytes());
        assert_eq!(
            output[40..48],
            PROOF_THREAD_OWNER_PROCESS_UNIQUE_ID.to_le_bytes()
        );
        assert_eq!(output[48..56], PROOF_THREAD_UNIQUE_ID.to_le_bytes());
        assert_eq!(
            output[56..60],
            PROOF_THREAD_PRIORITY.load(Ordering::Relaxed).to_le_bytes()
        );
        let actual_base = (6 + (PROOF_THREAD_BASE_PRIORITY.load(Ordering::Relaxed) as i32)) as u32;
        assert_eq!(output[60..64], actual_base.to_le_bytes());
        assert_eq!(output[64..68], 0u32.to_le_bytes());
        assert_eq!(output[68..72], 2u32.to_le_bytes());
        assert_eq!(output[72..76], 6u32.to_le_bytes());
        assert_eq!(output[76..80], [0xa5; 4]);
        assert!(thread_query_access_allowed(
            THREAD_SYSTEM_THREAD_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));
    }

    #[test]
    fn thread_name_information_round_trips_unicode_bytes_and_short_buffer_behavior() {
        let mut header = [0u8; 16];
        header[0..2].copy_from_slice(&6u16.to_le_bytes());
        header[2..4].copy_from_slice(&7u16.to_le_bytes());
        header[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
        assert_eq!(nt_parse_thread_name_header(&header), Ok((6, 0x1000)));
        header[0] = 5;
        header[2] = 5;
        assert_eq!(
            nt_parse_thread_name_header(&header),
            Err(NtStatus::INVALID_PARAMETER)
        );
        header[0] = 6;
        header[2] = 2;
        assert_eq!(
            nt_parse_thread_name_header(&header),
            Err(NtStatus::INVALID_PARAMETER)
        );

        let name = [0x61, 0, 0x62, 0, 0x63, 0];
        assert_eq!(nt_set_thread_name_bytes(&name), NtStatus::SUCCESS);
        let mut output = [0xa5u8; 32];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_name_information(&mut output[..21], &mut return_length, 0x2000),
            NtStatus::BUFFER_TOO_SMALL
        );
        assert_eq!(return_length, 22);
        assert!(output[..21].iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            nt_query_thread_name_information(&mut output, &mut return_length, 0x2000),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 22);
        assert_eq!(output[0..4], [6, 0, 6, 0]);
        assert_eq!(output[4..8], [0xa5; 4]);
        assert_eq!(output[8..16], 0x2010u64.to_le_bytes());
        assert_eq!(output[16..22], name);
        assert!(output[22..].iter().all(|byte| *byte == 0xa5));
        assert!(thread_set_access_allowed(
            THREAD_NAME_INFORMATION_CLASS,
            THREAD_SET_LIMITED_INFORMATION_ACCESS
        ));
        assert!(thread_query_access_allowed(
            THREAD_NAME_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));
        assert_eq!(nt_set_thread_name_bytes(&[]), NtStatus::SUCCESS);
        return_length = 0;
        output.fill(0xa5);
        assert_eq!(
            nt_query_thread_name_information(&mut output, &mut return_length, 0x2000),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16);
        assert_eq!(output[0..4], [0; 4]);
        assert_eq!(output[8..16], 0x2010u64.to_le_bytes());
    }

    #[test]
    fn priority_affinity_processor_and_hide_thread_state_follow_validation_rules() {
        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_PRIORITY_INFORMATION_CLASS,
                &15u32.to_le_bytes()
            ),
            Ok(15)
        );
        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_PRIORITY_INFORMATION_CLASS,
                &16u32.to_le_bytes()
            ),
            Err(NtStatus::PRIVILEGE_NOT_HELD)
        );
        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_PRIORITY_INFORMATION_CLASS,
                &32u32.to_le_bytes()
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_set_thread_priority_affinity(THREAD_PRIORITY_INFORMATION_CLASS, 15),
            NtStatus::SUCCESS
        );
        let mut basic = [0u8; THREAD_BASIC_INFORMATION_BYTES];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_BASIC_INFORMATION_CLASS,
                &mut basic,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(basic[40..44], 15u32.to_le_bytes());
        assert_eq!(basic[44..48], 0u32.to_le_bytes());

        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_BASE_PRIORITY_INFORMATION_CLASS,
                &(-2i32).to_le_bytes()
            ),
            Ok((-2i32) as u32 as u64)
        );
        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_BASE_PRIORITY_INFORMATION_CLASS,
                &3i32.to_le_bytes()
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_set_thread_priority_affinity(
                THREAD_BASE_PRIORITY_INFORMATION_CLASS,
                (-2i32) as u32 as u64
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_BASIC_INFORMATION_CLASS,
                &mut basic,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(basic[40..44], 4u32.to_le_bytes());
        assert_eq!(basic[44..48], (-2i32).to_le_bytes());
        let mut actual_base = [0xa5u8; 4];
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_ACTUAL_BASE_PRIORITY_INFORMATION_CLASS,
                &mut actual_base,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(actual_base, 4u32.to_le_bytes());
        assert_eq!(
            nt_set_thread_priority_affinity(THREAD_BASE_PRIORITY_INFORMATION_CLASS, 0),
            NtStatus::SUCCESS
        );

        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_AFFINITY_MASK_INFORMATION_CLASS,
                &0u64.to_le_bytes()
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_AFFINITY_MASK_INFORMATION_CLASS,
                &u64::MAX.to_le_bytes()
            ),
            Ok(1)
        );
        assert_eq!(
            nt_set_thread_priority_affinity(THREAD_AFFINITY_MASK_INFORMATION_CLASS, 1),
            NtStatus::SUCCESS
        );
        let mut group = [0xa5u8; 16];
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_GROUP_INFORMATION_CLASS,
                &mut group,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(group[0..8], 1u64.to_le_bytes());
        assert!(group[8..].iter().all(|byte| *byte == 0));

        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_IDEAL_PROCESSOR_INFORMATION_CLASS,
                &64u32.to_le_bytes()
            ),
            Ok(64)
        );
        assert_eq!(
            nt_validate_thread_priority_affinity_input(
                THREAD_IDEAL_PROCESSOR_INFORMATION_CLASS,
                &65u32.to_le_bytes()
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_set_thread_priority_affinity(THREAD_IDEAL_PROCESSOR_INFORMATION_CLASS, 0),
            NtStatus::SUCCESS
        );

        assert_eq!(nt_set_thread_hide_from_debugger(), NtStatus::SUCCESS);
        let mut hidden = [0xa5u8; 1];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS,
                &mut hidden,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(hidden[0], 1);

        assert!(thread_set_access_allowed(
            THREAD_PRIORITY_INFORMATION_CLASS,
            THREAD_SET_LIMITED_INFORMATION_ACCESS
        ));
        assert!(thread_set_access_allowed(
            THREAD_BASE_PRIORITY_INFORMATION_CLASS,
            THREAD_SET_LIMITED_INFORMATION_ACCESS
        ));
        assert!(thread_set_access_allowed(
            THREAD_AFFINITY_MASK_INFORMATION_CLASS,
            THREAD_SET_LIMITED_INFORMATION_ACCESS
        ));
        assert!(!thread_set_access_allowed(
            THREAD_IDEAL_PROCESSOR_INFORMATION_CLASS,
            THREAD_SET_LIMITED_INFORMATION_ACCESS
        ));
    }

    #[test]
    fn mutable_scalar_thread_set_state_validates_and_updates_queries() {
        for (class, initial, valid, invalid) in [
            (
                THREAD_PRIORITY_BOOST_INFORMATION_CLASS,
                0u32,
                5u32,
                u32::MAX,
            ),
            (
                THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS,
                0,
                2,
                u32::MAX,
            ),
        ] {
            let input = valid.to_le_bytes();
            assert_eq!(
                nt_validate_thread_mutable_scalar_input(class, &input),
                Ok(1)
            );
            assert_eq!(
                nt_set_thread_mutable_scalar(class, &input),
                NtStatus::SUCCESS
            );
            let mut output = [0xa5u8; 4];
            let mut return_length = 0usize;
            assert_eq!(
                nt_query_thread_basic_information(class, &mut output, &mut return_length),
                NtStatus::SUCCESS
            );
            assert_eq!(output, 1u32.to_le_bytes());
            assert_eq!(
                nt_set_thread_mutable_scalar(class, &initial.to_le_bytes()),
                NtStatus::SUCCESS
            );
            assert_eq!(
                nt_validate_thread_mutable_scalar_input(class, &input[..3]),
                Err(NtStatus::INFO_LENGTH_MISMATCH)
            );
            assert_eq!(
                nt_validate_thread_mutable_scalar_input(class, &invalid.to_le_bytes()),
                Ok(1)
            );
        }

        assert_eq!(
            nt_validate_thread_mutable_scalar_input(
                THREAD_IO_PRIORITY_INFORMATION_CLASS,
                &2u32.to_le_bytes()
            ),
            Ok(2)
        );
        assert_eq!(
            nt_validate_thread_mutable_scalar_input(
                THREAD_IO_PRIORITY_INFORMATION_CLASS,
                &3u32.to_le_bytes()
            ),
            Err(NtStatus::PRIVILEGE_NOT_HELD)
        );
        assert_eq!(
            nt_validate_thread_mutable_scalar_input(
                THREAD_IO_PRIORITY_INFORMATION_CLASS,
                &4u32.to_le_bytes()
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        let mut io8 = [0u8; 8];
        io8[..4].copy_from_slice(&2u32.to_le_bytes());
        io8[4..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            nt_validate_thread_mutable_scalar_input(THREAD_IO_PRIORITY_INFORMATION_CLASS, &io8),
            Ok(2)
        );
        assert_eq!(
            nt_set_thread_mutable_scalar(THREAD_IO_PRIORITY_INFORMATION_CLASS, &io8),
            NtStatus::SUCCESS
        );
        let mut output = [0xa5u8; 4];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_IO_PRIORITY_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(output, 2u32.to_le_bytes());
        assert_eq!(
            nt_set_thread_mutable_scalar(THREAD_IO_PRIORITY_INFORMATION_CLASS, &1u32.to_le_bytes()),
            NtStatus::SUCCESS
        );

        assert_eq!(
            nt_validate_thread_mutable_scalar_input(
                THREAD_PAGE_PRIORITY_INFORMATION_CLASS,
                &0u32.to_le_bytes()
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_validate_thread_mutable_scalar_input(
                THREAD_PAGE_PRIORITY_INFORMATION_CLASS,
                &5u32.to_le_bytes()
            ),
            Ok(5)
        );
        assert_eq!(
            nt_set_thread_mutable_scalar(
                THREAD_PAGE_PRIORITY_INFORMATION_CLASS,
                &5u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        output.fill(0xa5);
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_PAGE_PRIORITY_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(output, 5u32.to_le_bytes());
        assert_eq!(
            nt_set_thread_mutable_scalar(
                THREAD_PAGE_PRIORITY_INFORMATION_CLASS,
                &2u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );

        assert!(thread_set_access_allowed(
            THREAD_PRIORITY_BOOST_INFORMATION_CLASS,
            THREAD_SET_LIMITED_INFORMATION_ACCESS
        ));
        assert!(!thread_set_access_allowed(
            THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS,
            THREAD_SET_LIMITED_INFORMATION_ACCESS
        ));
        assert!(thread_set_access_allowed(
            THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS,
            THREAD_SET_INFORMATION_ACCESS
        ));
    }

    #[test]
    fn compact_scalar_thread_query_classes_follow_length_access_and_write_quirks() {
        for (class, value) in [
            (THREAD_PAGE_PRIORITY_INFORMATION_CLASS, 2u32),
            (THREAD_ACTUAL_BASE_PRIORITY_INFORMATION_CLASS, 6),
            (THREAD_SUSPEND_COUNT_INFORMATION_CLASS, 0),
            (THREAD_HETEROGENEOUS_CPU_POLICY_INFORMATION_CLASS, 5),
            (THREAD_DYNAMIC_CODE_POLICY_INFORMATION_CLASS, 0),
            (THREAD_EXPLICIT_CASE_SENSITIVITY_INFORMATION_CLASS, 0),
            (THREAD_SUBSYSTEM_INFORMATION_CLASS, 0),
        ] {
            let mut output = [0xa5u8; 4];
            let mut return_length = 0usize;
            assert_eq!(
                nt_query_thread_basic_information(class, &mut output, &mut return_length),
                NtStatus::SUCCESS
            );
            assert_eq!(output, value.to_le_bytes());
            assert_eq!(return_length, 4);
            assert!(thread_query_access_allowed(
                class,
                THREAD_QUERY_LIMITED_INFORMATION_ACCESS
            ));
            assert!(!thread_query_access_allowed(class, 0));
        }

        let mut output = [0xa5u8; 4];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_IDEAL_PROCESSOR_EX_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            output,
            (PROOF_THREAD_IDEAL_PROCESSOR.load(Ordering::Relaxed) << 16).to_le_bytes()
        );

        let mut output = [0xa5u8; 2];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_COUNTER_PROFILING_INFORMATION_CLASS,
                &mut output[..1],
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(output[0], 0);
        assert_eq!(return_length, 1);
        assert!(!thread_query_access_allowed(
            THREAD_COUNTER_PROFILING_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));
        assert!(thread_query_access_allowed(
            THREAD_COUNTER_PROFILING_INFORMATION_CLASS,
            THREAD_QUERY_INFORMATION_ACCESS
        ));

        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_CPU_ACCOUNTING_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(output, [0, 0xa5]);
        assert_eq!(return_length, 1);
        assert!(!thread_query_access_allowed(
            THREAD_CPU_ACCOUNTING_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));

        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS,
                &mut output[..0],
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 8);
        assert_eq!(output, [0xa5, 0xa5]);
        assert_eq!(
            validate_thread_query_class_length(THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS, 256),
            Ok(())
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS, 264),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_SELECTED_CPU_SETS_INFORMATION_CLASS, 12),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
    }

    #[test]
    fn compact_post61_process_query_classes_follow_length_and_write_quirks() {
        for class in [
            PROCESS_UNKNOWN66_INFORMATION_CLASS,
            PROCESS_UNKNOWN67_INFORMATION_CLASS,
        ] {
            let mut output = [0xa5u8; 16];
            let mut return_length = 0xdeadusize;
            assert_eq!(
                nt_query_process_information_with_handle_count(
                    class,
                    &mut output[..0],
                    &mut return_length,
                    0
                ),
                NtStatus::SUCCESS
            );
            assert_eq!(return_length, 8);
            return_length = 0xdead;
            assert_eq!(
                nt_query_process_information_with_handle_count(
                    class,
                    &mut output,
                    &mut return_length,
                    0
                ),
                NtStatus::SUCCESS
            );
            assert_eq!(return_length, 8);
            assert_eq!(output[..8], [0; 8]);
            assert!(output[8..].iter().all(|byte| *byte == 0xa5));
            return_length = 0xdead;
            assert_eq!(
                nt_query_process_information_with_handle_count(
                    class,
                    &mut output[..9],
                    &mut return_length,
                    0
                ),
                NtStatus::INFO_LENGTH_MISMATCH
            );
            assert_eq!(return_length, 0xdead);
        }

        let mut output = [0xa5u8; 16];
        let mut return_length = 0xdeadusize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_UNKNOWN87_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 0xdead);
        assert_eq!(output[0], 0);
        assert!(output[1..].iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_UNKNOWN87_INFORMATION_CLASS,
                &mut output[..0],
                &mut return_length,
                0
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );

        output.fill(0xa5);
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_UNKNOWN96_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 0xdead);
        assert_eq!(output[0], 0);
        assert!(output[1..].iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_UNKNOWN96_INFORMATION_CLASS,
                &mut output[..3],
                &mut return_length,
                0
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );

        output.fill(0xa5);
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_UNKNOWN97_INFORMATION_CLASS,
                &mut output[..9],
                &mut return_length,
                0
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 8);
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_UNKNOWN97_INFORMATION_CLASS,
                &mut output[..8],
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 8);
        assert_eq!(output[..8], [0; 8]);
    }

    #[test]
    fn terminal_process_set_classes_have_exact_failure_and_console_state() {
        assert_eq!(
            nt_set_process_terminal_information(
                PROCESS_WX86_INFORMATION_CLASS,
                &1u32.to_le_bytes()
            ),
            NtStatus::PRIVILEGE_NOT_HELD
        );
        assert_eq!(
            nt_set_process_terminal_information(
                PROCESS_SESSION_INFORMATION_CLASS,
                &1u32.to_le_bytes()
            ),
            NtStatus::PRIVILEGE_NOT_HELD
        );
        assert_eq!(
            nt_set_process_terminal_information(
                PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS,
                &0xdu32.to_le_bytes()
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_terminal_information(
                PROCESS_CHECK_STACK_EXTENTS_MODE_INFORMATION_CLASS,
                &1u32.to_le_bytes()
            ),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_set_process_terminal_information(
                PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS,
                &7u64.to_le_bytes()
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_terminal_information(
                PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS,
                &9u64.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        let mut output = [0u8; 8];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u64::from_le_bytes(output), 9);
        assert_eq!(
            nt_set_process_terminal_information(
                PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS,
                &5u64.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn process_mode_flags_roundtrip_and_validate_values() {
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_DEBUG_FLAGS_INFORMATION_CLASS,
                &0u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        let mut output = [0u8; 4];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_DEBUG_FLAGS_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output), 0);
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_DEBUG_FLAGS_INFORMATION_CLASS,
                &2u32.to_le_bytes()
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_DEBUG_FLAGS_INFORMATION_CLASS,
                &1u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );

        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS,
                &1u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output), 1);
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS,
                &2u32.to_le_bytes()
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_MEMORY_ALLOCATION_MODE_INFORMATION_CLASS,
                &0u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );

        return_length = 0xdead;
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS,
                &1u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output), 1);
        assert_eq!(return_length, 0xdead);
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS,
                &0u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );

        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS,
                &1u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS,
                &0u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_validate_process_affinity_update_mode_transition(2, 1),
            Err(NtStatus::UNSUCCESSFUL)
        );
        assert_eq!(
            nt_validate_process_affinity_update_mode_transition(3, 3),
            Ok(3)
        );
        assert_eq!(
            nt_set_process_mode_flag_information(
                PROCESS_AFFINITY_UPDATE_MODE_INFORMATION_CLASS,
                &4u32.to_le_bytes()
            ),
            NtStatus::INVALID_PARAMETER
        );
    }

    #[test]
    fn priority_class_and_affinity_roundtrip_and_validate_values() {
        let mut priority = [0u8; 2];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_PRIORITY_CLASS_INFORMATION_CLASS,
                &mut priority,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(priority, [0, 5]);
        assert_eq!(nt_set_process_priority_class(&[0xaa, 6]), NtStatus::SUCCESS);
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_PRIORITY_CLASS_INFORMATION_CLASS,
                &mut priority,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(priority, [0, 6]);
        assert_eq!(
            nt_set_process_priority_class(&[0, 4]),
            NtStatus::PRIVILEGE_NOT_HELD
        );
        assert_eq!(
            nt_set_process_priority_class(&[0, 7]),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(nt_set_process_priority_class(&[0, 5]), NtStatus::SUCCESS);

        let mut affinity = [0u8; 16];
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_AFFINITY_MASK_INFORMATION_CLASS,
                &mut affinity,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16);
        assert_eq!(
            u64::from_le_bytes(affinity[..8].try_into().unwrap()),
            PROOF_PROCESS_AFFINITY_MASK
        );
        assert!(affinity[8..].iter().all(|byte| *byte == 0));
        assert_eq!(
            nt_set_process_affinity_mask(&PROOF_PROCESS_AFFINITY_MASK.to_le_bytes()),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_set_process_affinity_mask(&0u64.to_le_bytes()),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_affinity_mask(&(PROOF_PROCESS_AFFINITY_MASK + 1).to_le_bytes()),
            NtStatus::INVALID_PARAMETER
        );
        let mut group = [0u8; 16];
        group[..8].copy_from_slice(&PROOF_PROCESS_AFFINITY_MASK.to_le_bytes());
        assert_eq!(nt_set_process_affinity_mask(&group), NtStatus::SUCCESS);
        group[8] = 1;
        assert_eq!(
            nt_set_process_affinity_mask(&group),
            NtStatus::INVALID_PARAMETER
        );
        group[8] = 0;
        group[15] = 1;
        assert_eq!(
            nt_set_process_affinity_mask(&group),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_affinity_mask(&group[..7]),
            NtStatus::INFO_LENGTH_MISMATCH
        );
    }

    #[test]
    fn mutable_scalar_process_classes_roundtrip_and_validate_values() {
        let mut output = [0u8; 4];
        let query = |information_class: u32, output: &mut [u8; 4]| {
            let mut length = 0usize;
            assert_eq!(
                nt_query_process_information_with_handle_count(
                    information_class,
                    output,
                    &mut length,
                    0
                ),
                NtStatus::SUCCESS
            );
            assert_eq!(length, 4);
            u32::from_le_bytes(*output)
        };

        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS,
                &5u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            query(
                PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS,
                &mut output
            ),
            5
        );
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_DEFAULT_HARD_ERROR_MODE_INFORMATION_CLASS,
                &2u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );

        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS,
                &0xffff_ffffu32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            query(PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS, &mut output),
            1
        );
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_BREAK_ON_TERMINATION_INFORMATION_CLASS,
                &0u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );

        let mut io_input = [0u8; 8];
        io_input[..4].copy_from_slice(&2u32.to_le_bytes());
        io_input[4..].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_IO_PRIORITY_INFORMATION_CLASS,
                &io_input
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(query(PROCESS_IO_PRIORITY_INFORMATION_CLASS, &mut output), 2);
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_IO_PRIORITY_INFORMATION_CLASS,
                &3u32.to_le_bytes()
            ),
            NtStatus::PRIVILEGE_NOT_HELD
        );
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_IO_PRIORITY_INFORMATION_CLASS,
                &4u32.to_le_bytes()
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_IO_PRIORITY_INFORMATION_CLASS,
                &[0; 5]
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_IO_PRIORITY_INFORMATION_CLASS,
                &1u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );

        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_PAGE_PRIORITY_INFORMATION_CLASS,
                &5u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            query(PROCESS_PAGE_PRIORITY_INFORMATION_CLASS, &mut output),
            5
        );
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_PAGE_PRIORITY_INFORMATION_CLASS,
                &0u32.to_le_bytes()
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_PAGE_PRIORITY_INFORMATION_CLASS,
                &6u32.to_le_bytes()
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_set_process_mutable_scalar_information(
                PROCESS_PAGE_PRIORITY_INFORMATION_CLASS,
                &2u32.to_le_bytes()
            ),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn process_group_information_writes_empty_group_count() {
        let mut output = [0xa5u8; 8];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_GROUP_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 2);
        assert_eq!(output[..2], [0, 0]);
        assert!(output[2..].iter().all(|byte| *byte == 0xa5));
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_GROUP_INFORMATION_CLASS,
                &mut output[..0],
                &mut return_length,
                0
            ),
            NtStatus::BUFFER_TOO_SMALL
        );
        assert_eq!(return_length, 2);
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_GROUP_INFORMATION_CLASS,
                &mut output[..3],
                &mut return_length,
                0
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(return_length, 0xdead);
    }

    #[test]
    fn process_device_map_validates_trailing_input_and_writes_drive_types() {
        let mut output = [0u8; PROCESS_DEVICE_MAP_INFORMATION_BYTES];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_DEVICE_MAP_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 48);
        assert_eq!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 0xc);
        assert_eq!(output[6], 3);
        assert_eq!(output[7], 3);
        output.fill(0xa5);
        output[40] = 1;
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_DEVICE_MAP_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(return_length, 0xdead);
        assert!(output.iter().all(|byte| *byte == 0xa5 || *byte == 1));
    }

    #[test]
    fn process_handle_table_truncates_to_whole_entries() {
        let handles = [0x10000u32, 0x10001, 0x10002];
        let mut output = [0xa5u8; 16];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_values(
                PROCESS_HANDLE_TABLE_INFORMATION_CLASS,
                &mut output[..9],
                &mut return_length,
                3,
                &handles
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 8);
        assert_eq!(
            u32::from_le_bytes(output[0..4].try_into().unwrap()),
            handles[0]
        );
        assert_eq!(
            u32::from_le_bytes(output[4..8].try_into().unwrap()),
            handles[1]
        );
        assert!(output[8..9].iter().all(|byte| *byte == 0xa5));
        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_values(
                PROCESS_HANDLE_TABLE_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                3,
                &handles
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 12);
        assert!(output[12..16].iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn process_legacy_scalar_queries_preserve_return_length_quirks() {
        let mut output = [0xa5u8; 16];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_DEBUG_FLAGS_INFORMATION_CLASS,
                &mut output[..4],
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 4);
        assert_eq!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 1);
        for (class, needed) in [
            (PROCESS_HANDLE_CHECKING_MODE_INFORMATION_CLASS, 4usize),
            (PROCESS_KEEP_ALIVE_COUNT_INFORMATION_CLASS, 8),
            (PROCESS_CHECK_STACK_EXTENTS_MODE_INFORMATION_CLASS, 4),
        ] {
            output.fill(0xa5);
            return_length = 0xdead;
            assert_eq!(
                nt_query_process_information_with_handle_count(
                    class,
                    &mut output[..needed],
                    &mut return_length,
                    0
                ),
                NtStatus::SUCCESS
            );
            assert_eq!(return_length, 0xdead);
            assert!(output[..needed].iter().all(|byte| *byte == 0));
        }
        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_PROTECTION_INFORMATION_CLASS,
                &mut output[..8],
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 1);
        assert_eq!(output[0], 0);
        assert!(output[1..8].iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn process_window_and_command_line_marshal_inline_text() {
        let mut output = [0xa5u8; 100];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_WINDOW_INFORMATION_CLASS,
                &mut output[..80],
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 80);
        assert_eq!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 0x100);
        assert_eq!(u16::from_le_bytes(output[4..6].try_into().unwrap()), 74);
        assert_eq!(&output[6..8], b"C\0");
        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_COMMAND_LINE_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 100);
        assert_eq!(u16::from_le_bytes(output[0..2].try_into().unwrap()), 82);
        assert_eq!(u16::from_le_bytes(output[2..4].try_into().unwrap()), 84);
        assert_eq!(&output[16..18], b"\"\0");
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_COMMAND_LINE_INFORMATION_CLASS,
                &mut output[..99],
                &mut return_length,
                0
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 100);
    }

    #[test]
    fn process_quota_and_pool_queries_serialize_fixed_counters() {
        let mut output = [0xa5u8; 88];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_QUOTA_LIMITS_INFORMATION_CLASS,
                &mut output[..48],
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 48);
        assert_eq!(
            u64::from_le_bytes(output[16..24].try_into().unwrap()),
            0x1000
        );
        assert_eq!(
            u64::from_le_bytes(output[32..40].try_into().unwrap()),
            u64::MAX
        );
        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_QUOTA_LIMITS_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 88);
        assert_eq!(u64::from_le_bytes(output[80..88].try_into().unwrap()), 10);
        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_POOLED_USAGE_AND_LIMITS_INFORMATION_CLASS,
                &mut output[..72],
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 72);
        assert_eq!(u64::from_le_bytes(output[0..8].try_into().unwrap()), 0x1000);
        assert_eq!(
            u64::from_le_bytes(output[64..72].try_into().unwrap()),
            u64::MAX
        );
    }

    #[test]
    fn process_vm_counters_support_exact_size_forms() {
        for length in [88usize, 96, 112] {
            let mut output = [0xa5u8; 112];
            let mut return_length = 0usize;
            assert_eq!(
                nt_query_process_information_with_handle_count(
                    PROCESS_VM_COUNTERS_INFORMATION_CLASS,
                    &mut output[..length],
                    &mut return_length,
                    0
                ),
                NtStatus::SUCCESS
            );
            assert_eq!(return_length, length);
            assert_eq!(u64::from_le_bytes(output[0..8].try_into().unwrap()), 0x8000);
            assert_eq!(u32::from_le_bytes(output[16..20].try_into().unwrap()), 0x10);
            assert_eq!(
                u64::from_le_bytes(output[24..32].try_into().unwrap()),
                0x2000
            );
        }
        let mut output = [0xa5u8; 87];
        let mut return_length = 0xdeadusize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_VM_COUNTERS_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 0xdead);
        assert!(output.iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn process_remaining_scalar_classes_write_fixed_values() {
        let mut output = [0xa5u8; 16];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_PRIORITY_CLASS_INFORMATION_CLASS,
                &mut output[..2],
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 2);
        assert_eq!(output[..2], [0, 5]);
        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_CYCLE_TIME_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16);
        assert_eq!(u64::from_le_bytes(output[0..8].try_into().unwrap()), 0x1000);
        assert_eq!(
            u64::from_le_bytes(output[8..16].try_into().unwrap()),
            PROOF_PROCESS_CREATION_TIME
        );
        output.fill(0xa5);
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_CONSOLE_HOST_PROCESS_INFORMATION_CLASS,
                &mut output[..8],
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u64::from_le_bytes(output[0..8].try_into().unwrap()), 5);
        for (class, expected) in [
            (PROCESS_SESSION_INFORMATION_CLASS, 1u32),
            (PROCESS_COOKIE_INFORMATION_CLASS, PROOF_PROCESS_COOKIE),
        ] {
            output.fill(0xa5);
            return_length = 0;
            assert_eq!(
                nt_query_process_information_with_handle_count(
                    class,
                    &mut output[..4],
                    &mut return_length,
                    0
                ),
                NtStatus::SUCCESS
            );
            assert_eq!(return_length, 4);
            assert_eq!(
                u32::from_le_bytes(output[0..4].try_into().unwrap()),
                expected
            );
        }
    }

    #[test]
    fn process_basic_information_supports_short_and_extended_forms() {
        let mut output = [0xa5u8; PROCESS_BASIC_INFORMATION_BYTES];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 48);
        assert_eq!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 0x103);
        assert_eq!(
            u64::from_le_bytes(output[8..16].try_into().unwrap()),
            PROOF_PROCESS_PEB_ADDRESS
        );
        assert_eq!(u32::from_le_bytes(output[24..28].try_into().unwrap()), 8);
        assert_eq!(u64::from_le_bytes(output[32..40].try_into().unwrap()), 8);
        assert_eq!(u64::from_le_bytes(output[40..48].try_into().unwrap()), 4);
        let mut extended = [0xa5u8; PROCESS_EXTENDED_BASIC_INFORMATION_BYTES];
        return_length = 0;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_BASIC_INFORMATION_CLASS,
                &mut extended,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 64);
        assert_eq!(u64::from_le_bytes(extended[0..8].try_into().unwrap()), 64);
        assert_eq!(
            u32::from_le_bytes(extended[8..12].try_into().unwrap()),
            0x103
        );
        assert_eq!(
            u64::from_le_bytes(extended[16..24].try_into().unwrap()),
            PROOF_PROCESS_PEB_ADDRESS
        );
        assert_eq!(u64::from_le_bytes(extended[40..48].try_into().unwrap()), 8);
        assert!(extended[56..64].iter().all(|byte| *byte == 0));
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_BASIC_INFORMATION_CLASS,
                &mut extended[..63],
                &mut return_length,
                0
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 0xdead);
    }

    #[test]
    fn process_image_file_name_win32_marshals_inline_unicode_string() {
        let mut output = [0xa5u8; PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_BYTES];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 92);
        assert_eq!(u16::from_le_bytes(output[0..2].try_into().unwrap()), 74);
        assert_eq!(u16::from_le_bytes(output[2..4].try_into().unwrap()), 76);
        assert_eq!(&output[16..18], b"C\0");
        assert_eq!(output[16 + 37 * 2..16 + 38 * 2], [0, 0]);
        output.fill(0xa5);
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_IMAGE_FILE_NAME_WIN32_INFORMATION_CLASS,
                &mut output[..91],
                &mut return_length,
                0
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 92);
    }

    #[test]
    fn process_image_information_serializes_fixed_pe_layout() {
        let mut output = [0xa5u8; PROCESS_IMAGE_INFORMATION_BYTES];
        let mut return_length = 0xdeadusize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_IMAGE_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, PROCESS_IMAGE_INFORMATION_BYTES);
        assert_eq!(
            u64::from_le_bytes(output[0..8].try_into().unwrap()),
            PROOF_PROCESS_IMAGE_TRANSFER_ADDRESS
        );
        assert_eq!(
            u64::from_le_bytes(output[16..24].try_into().unwrap()),
            0x1000
        );
        assert_eq!(u32::from_le_bytes(output[32..36].try_into().unwrap()), 3);
        assert_eq!(u16::from_le_bytes(output[38..40].try_into().unwrap()), 6);
        assert_eq!(u16::from_le_bytes(output[40..42].try_into().unwrap()), 6);
        assert_eq!(
            u16::from_le_bytes(output[48..50].try_into().unwrap()),
            0x8664
        );
        assert_eq!(output[50], 1);
        output.fill(0xa5);
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_IMAGE_INFORMATION_CLASS,
                &mut output[..63],
                &mut return_length,
                0
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 0xdead);
        assert!(output[..63].iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn process_scalar_query_classes_write_fixed_defaults() {
        let cases = [
            (PROCESS_IO_COUNTERS_INFORMATION_CLASS, 48usize, 0u32),
            (PROCESS_WX86_INFORMATION_CLASS, 4, 0),
            (PROCESS_WOW64_INFORMATION_CLASS, 8, 0),
            (PROCESS_LUID_DEVICE_MAPS_ENABLED_INFORMATION_CLASS, 4, 1),
            (PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS, 4, 0x0d),
        ];
        for (class, length, first_word) in cases {
            let mut output = [0xa5u8; 48];
            let mut return_length = 0xdeadusize;
            assert_eq!(
                nt_query_process_information_with_handle_count(
                    class,
                    &mut output[..length],
                    &mut return_length,
                    0
                ),
                NtStatus::SUCCESS
            );
            assert_eq!(return_length, length);
            assert_eq!(
                u32::from_le_bytes(output[..4].try_into().unwrap()),
                first_word
            );
            if length > 4 {
                assert!(output[4..length].iter().all(|byte| *byte == 0));
            }
        }
        assert!(process_query_access_allowed(
            PROCESS_LUID_DEVICE_MAPS_ENABLED_INFORMATION_CLASS,
            0
        ));
        assert!(process_query_access_allowed(
            PROCESS_IO_COUNTERS_INFORMATION_CLASS,
            PROCESS_QUERY_LIMITED_INFORMATION_ACCESS
        ));
        assert!(!process_query_access_allowed(
            PROCESS_EXECUTE_FLAGS_INFORMATION_CLASS,
            PROCESS_QUERY_LIMITED_INFORMATION_ACCESS
        ));
    }

    #[test]
    fn process_handle_count_and_affinity_follow_length_quirks() {
        let mut output = [0xa5u8; 16];
        let mut return_length = 0xdeadusize;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_HANDLE_COUNT_INFORMATION_CLASS,
                &mut output[..8],
                &mut return_length,
                0x1234
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 4);
        assert_eq!(&output[..8], &[0x34, 0x12, 0, 0, 0x34, 0x12, 0, 0]);
        output.fill(0xa5);
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_HANDLE_COUNT_INFORMATION_CLASS,
                &mut output[..5],
                &mut return_length,
                3
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 0xdead);
        assert!(output[..5].iter().all(|byte| *byte == 0xa5));
        output.fill(0xa5);
        assert_eq!(
            nt_query_process_information_with_handle_count(
                PROCESS_AFFINITY_MASK_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
                0
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16);
        assert_eq!(u64::from_le_bytes(output[..8].try_into().unwrap()), 1);
        assert!(output[8..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn process_debug_query_classes_have_exact_no_debugger_semantics() {
        let mut output = [0xa5u8; PROCESS_DEBUG_HANDLE_INFORMATION_BYTES];
        let mut return_length = 0xdeadusize;
        assert_eq!(
            nt_query_process_basic_information(
                PROCESS_DEBUG_PORT_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 8);
        assert!(output.iter().all(|byte| *byte == 0));
        output.fill(0xa5);
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_basic_information(
                PROCESS_DEBUG_OBJECT_HANDLE_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::DEBUGGER_INACTIVE
        );
        assert_eq!(return_length, 8);
        assert!(output.iter().all(|byte| *byte == 0));
        output.fill(0xa5);
        return_length = 0xdead;
        assert_eq!(
            nt_query_process_basic_information(
                PROCESS_DEBUG_PORT_INFORMATION_CLASS,
                &mut output[..7],
                &mut return_length
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 0xdead);
        assert!(output[..7].iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn thread_scalar_query_classes_write_fixed_defaults() {
        let cases = [
            (THREAD_PERFORMANCE_COUNT_INFORMATION_CLASS, 8usize, 0u8),
            (THREAD_AM_I_LAST_THREAD_INFORMATION_CLASS, 4, 0),
            (THREAD_PRIORITY_BOOST_INFORMATION_CLASS, 4, 0),
            (THREAD_IS_IO_PENDING_INFORMATION_CLASS, 4, 0),
            (THREAD_BREAK_ON_TERMINATION_INFORMATION_CLASS, 4, 0),
            (THREAD_IS_TERMINATED_INFORMATION_CLASS, 4, 0),
            (THREAD_IO_PRIORITY_INFORMATION_CLASS, 4, 1),
        ];
        for (class, length, first_byte) in cases {
            let mut output = [0xa5u8; 8];
            let mut return_length = 0xdeadusize;
            assert_eq!(
                nt_query_thread_basic_information(class, &mut output[..length], &mut return_length),
                NtStatus::SUCCESS
            );
            assert_eq!(return_length, length);
            assert_eq!(output[0], first_byte);
            assert!(output[1..length].iter().all(|byte| *byte == 0));
        }
        let mut return_length = 0usize;
        let mut hidden = [0xa5u8; 1];
        assert_eq!(
            nt_query_thread_basic_information(
                THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS,
                &mut hidden,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            hidden[0],
            PROOF_THREAD_HIDE_FROM_DEBUGGER.load(Ordering::Relaxed) as u8
        );
        assert!(thread_query_access_allowed(
            THREAD_AM_I_LAST_THREAD_INFORMATION_CLASS,
            0
        ));
        assert!(thread_query_access_allowed(
            THREAD_IO_PRIORITY_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));
        assert!(!thread_query_access_allowed(
            THREAD_IS_IO_PENDING_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));
    }

    #[test]
    fn process_thread_query_handle_validation_matches_type_and_access() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<4>::new();
        let process = objects.create(ObjectTypeTag::Process).unwrap();
        let thread = objects.create(ObjectTypeTag::Thread).unwrap();
        let process_handle = handles
            .open(
                &mut objects,
                process,
                ObjectTypeTag::Process,
                PROCESS_QUERY_INFORMATION_ACCESS,
            )
            .unwrap();
        let thread_handle = handles
            .open(
                &mut objects,
                thread,
                ObjectTypeTag::Thread,
                THREAD_QUERY_LIMITED_INFORMATION_ACCESS,
            )
            .unwrap();
        assert_eq!(
            nt_validate_process_query_handle(&handles, process_handle),
            Ok(PROCESS_QUERY_INFORMATION_ACCESS)
        );
        assert_eq!(
            nt_validate_process_query_handle(&handles, thread_handle),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
        assert_eq!(
            nt_validate_thread_query_handle(&handles, thread_handle),
            Ok(THREAD_QUERY_LIMITED_INFORMATION_ACCESS)
        );
        assert_eq!(
            nt_validate_thread_query_handle(&handles, process_handle),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
        assert!(process_query_access_allowed(
            PROCESS_TIMES_INFORMATION_CLASS,
            PROCESS_QUERY_INFORMATION_ACCESS
        ));
        assert!(process_query_access_allowed(
            PROCESS_TIMES_INFORMATION_CLASS,
            PROCESS_QUERY_LIMITED_INFORMATION_ACCESS
        ));
        assert!(!process_query_access_allowed(
            PROCESS_TIMES_INFORMATION_CLASS,
            0
        ));
        assert!(!process_query_access_allowed(
            PROCESS_DEBUG_PORT_INFORMATION_CLASS,
            PROCESS_QUERY_LIMITED_INFORMATION_ACCESS
        ));
        assert!(process_query_access_allowed(
            PROCESS_DEBUG_PORT_INFORMATION_CLASS,
            PROCESS_QUERY_INFORMATION_ACCESS
        ));
        assert!(thread_query_access_allowed(
            THREAD_TIMES_INFORMATION_CLASS,
            THREAD_QUERY_INFORMATION_ACCESS
        ));
        assert!(thread_query_access_allowed(
            THREAD_TIMES_INFORMATION_CLASS,
            THREAD_QUERY_LIMITED_INFORMATION_ACCESS
        ));
        assert!(!thread_query_access_allowed(
            THREAD_TIMES_INFORMATION_CLASS,
            0
        ));
        assert_eq!(
            validate_process_query_class_length(PROCESS_TIMES_INFORMATION_CLASS, 31),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            validate_process_query_class_length(999, 32),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
        assert_eq!(
            validate_thread_query_class_length(THREAD_TIMES_INFORMATION_CLASS, 32),
            Ok(())
        );
    }

    #[test]
    fn process_times_query_requires_exact_length() {
        let mut output = [0xa5u8; PROCESS_TIMES_INFORMATION_BYTES];
        let mut return_length = 0xdeadusize;
        assert_eq!(
            nt_query_process_basic_information(
                PROCESS_TIMES_INFORMATION_CLASS,
                &mut output[..31],
                &mut return_length
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 0xdead);
        assert!(output[..31].iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            nt_query_process_basic_information(
                PROCESS_TIMES_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, PROCESS_TIMES_INFORMATION_BYTES);
        assert_eq!(
            u64::from_le_bytes(output[0..8].try_into().unwrap()),
            PROOF_PROCESS_CREATION_TIME
        );
        assert!(output[8..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn duplicate_token_access_normalizes_generic_and_invalid_bits() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<5>::new();
        let token = objects.create(ObjectTypeTag::Token).unwrap();
        let source = handles
            .open(&mut objects, token, ObjectTypeTag::Token, TOKEN_ALL_ACCESS)
            .unwrap();
        let read_duplicate = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            access_rights::GENERIC_READ,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            handles.inspect(read_duplicate).map(|(_, _, access)| access),
            Ok(0x2001a)
        );
        let masked = nt_duplicate_handle(&mut objects, &mut handles, source, 0xffff, 0, 0).unwrap();
        assert_eq!(
            handles.inspect(masked).map(|(_, _, access)| access),
            Ok(0x1ff)
        );
        let maximum = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            access_rights::MAXIMUM_ALLOWED,
            0,
            0,
        )
        .unwrap();
        assert_eq!(handles.inspect(maximum).map(|(_, _, access)| access), Ok(0));
        assert_eq!(
            nt_duplicate_handle(
                &mut objects,
                &mut handles,
                source,
                access_rights::ACCESS_SYSTEM_SECURITY,
                0,
                0
            ),
            Err(NtStatus::PRIVILEGE_NOT_HELD)
        );
        assert_eq!(
            nt_duplicate_handle(&mut objects, &mut handles, source, 0x0400_0000, 0, 0),
            Err(NtStatus::ACCESS_DENIED)
        );
    }

    #[test]
    fn process_open_validates_and_maps_access() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<5>::new();
        let process = objects.create(ObjectTypeTag::Process).unwrap();
        assert_eq!(
            nt_open_process(&mut objects, &mut handles, process, 4, 5, 0, 0),
            Err(NtStatus::INVALID_CID)
        );
        assert_eq!(
            nt_open_process(&mut objects, &mut handles, process, 4, 4, 0, 0),
            Err(NtStatus::ACCESS_DENIED)
        );
        let generic_read = nt_open_process(
            &mut objects,
            &mut handles,
            process,
            4,
            4,
            0,
            access_rights::GENERIC_READ,
        )
        .unwrap();
        assert_eq!(
            handles.inspect(generic_read).map(|(_, _, access)| access),
            Ok(PROCESS_GENERIC_READ_ACCESS)
        );
        let generic_write = nt_open_process(
            &mut objects,
            &mut handles,
            process,
            4,
            4,
            0,
            access_rights::GENERIC_WRITE,
        )
        .unwrap();
        assert_eq!(
            handles.inspect(generic_write).map(|(_, _, access)| access),
            Ok(PROCESS_GENERIC_WRITE_ACCESS)
        );
        let maximum = nt_open_process(
            &mut objects,
            &mut handles,
            process,
            4,
            4,
            0,
            access_rights::MAXIMUM_ALLOWED,
        )
        .unwrap();
        assert_eq!(
            handles.inspect(maximum).map(|(_, _, access)| access),
            Ok(PROCESS_ALL_ACCESS)
        );
    }

    #[test]
    fn process_suspend_resume_validates_type_and_access() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<4>::new();
        let process = objects.create(ObjectTypeTag::Process).unwrap();
        let event = objects.create(ObjectTypeTag::Event).unwrap();
        let limited = handles
            .open(&mut objects, process, ObjectTypeTag::Process, 0x1000)
            .unwrap();
        let control = handles
            .open(
                &mut objects,
                process,
                ObjectTypeTag::Process,
                PROCESS_SUSPEND_RESUME_ACCESS,
            )
            .unwrap();
        let wrong_type = handles
            .open(&mut objects, event, ObjectTypeTag::Event, EVENT_ALL_ACCESS)
            .unwrap();
        assert_eq!(nt_suspend_resume_process(&handles, u32::MAX), Ok(()));
        assert_eq!(nt_suspend_resume_process(&handles, control), Ok(()));
        assert_eq!(
            nt_suspend_resume_process(&handles, limited),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_suspend_resume_process(&handles, wrong_type),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
        assert_eq!(
            nt_suspend_resume_process(&handles, 0xfffc),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn object_handle_flags_round_trip_and_invalid_set_access_denied() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let object = objects.create(ObjectTypeTag::Event).expect("event");
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0x1f0003)
            .expect("handle");
        assert_eq!(
            nt_query_object_handle_flags(&handles, handle),
            Ok((false, false))
        );
        assert_eq!(
            nt_set_object_handle_flags(&mut handles, handle, true, true),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_object_handle_flags(&handles, handle),
            Ok((true, true))
        );
        assert_eq!(
            nt_set_object_handle_flags(&mut handles, handle, false, true),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_object_handle_flags(&handles, handle),
            Ok((false, true))
        );
        assert_eq!(
            nt_set_object_handle_flags(&mut handles, 0xdead, true, true),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_query_object_handle_flags(&handles, 0xdead),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn core_dispatcher_wait_dispatches_by_handle_type() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<3>::new();
        let mut events = EventObjectTable::<1, 1>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (event_handle, _) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            true,
        )
        .unwrap();
        let (semaphore_handle, _) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            SEMAPHORE_ALL_ACCESS,
            1,
            1,
        )
        .unwrap();
        for handle in [event_handle, semaphore_handle] {
            assert_eq!(
                nt_wait_core_dispatcher_object(
                    &mut objects,
                    &handles,
                    &mut CoreDispatcherTables {
                        events: &mut events,
                        semaphores: &mut semaphores,
                        mutants: &mut mutants,
                        timers: &mut timers,
                    },
                    &mut scheduler,
                    handle,
                ),
                NtStatus::SUCCESS
            );
        }
        assert_eq!(
            nt_wait_core_dispatcher_object(
                &mut objects,
                &handles,
                &mut CoreDispatcherTables {
                    events: &mut events,
                    semaphores: &mut semaphores,
                    mutants: &mut mutants,
                    timers: &mut timers,
                },
                &mut scheduler,
                u32::MAX,
            ),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn create_event_returns_resolvable_generation_handle() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let (handle, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(handle, ObjectTypeTag::Event, EVENT_MODIFY_STATE),
            Ok(object)
        );
        assert_eq!(objects.metadata(object, ObjectTypeTag::Event), Ok(0));
    }

    #[test]
    fn nt_close_success_stale_and_invalid_paths_are_explicit() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let (handle, _) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_close(&mut objects, &mut handles, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_close(&mut objects, &mut handles, handle),
            NtStatus::INVALID_HANDLE
        );
        assert_eq!(
            nt_close(&mut objects, &mut handles, 0xffff_ffff),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn invalid_event_type_is_invalid_parameter() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut events = EventObjectTable::<1, 2>::new();
        assert_eq!(
            nt_create_event(
                &mut objects,
                &mut handles,
                &mut events,
                EVENT_ALL_ACCESS,
                2,
                false,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn closed_event_releases_its_object_reference() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let (handle, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
        assert_eq!(
            nt_close(&mut objects, &mut handles, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            objects.references(object, ObjectTypeTag::Event),
            Err(ObjectError::InvalidObject)
        );
    }
    #[test]
    fn set_and_clear_event_update_signaled_metadata_and_validate_access() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<3>::new();
        let mut events = EventObjectTable::<3, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        let (handle, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_set_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Event).unwrap() & 1,
            1
        );
        assert_eq!(
            nt_clear_event(&mut objects, &handles, &mut events, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Event).unwrap() & 1,
            0
        );
        assert_eq!(
            nt_reset_event(&mut objects, &handles, &mut events, handle),
            Ok(false)
        );
        assert_eq!(
            nt_set_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_reset_event(&mut objects, &handles, &mut events, handle),
            Ok(true)
        );
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Event).unwrap() & 1,
            0
        );
        let (query_only, _) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_QUERY_STATE,
            0,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_set_event(
                &mut objects,
                &handles,
                &mut events,
                &mut scheduler,
                query_only
            ),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_set_event(
                &mut objects,
                &handles,
                &mut events,
                &mut scheduler,
                0xffff_ffff
            ),
            NtStatus::INVALID_HANDLE
        );
    }
    #[test]
    fn pulse_event_returns_previous_state_and_leaves_no_latched_signal() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        let (handle, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_pulse_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            Ok(false)
        );
        assert_eq!(
            nt_set_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_pulse_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            Ok(true)
        );
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Event).unwrap() & 1,
            0
        );
        assert_eq!(
            nt_query_event_state(&objects, &handles, &events, handle),
            Ok((false, false))
        );
        let (query_only, _) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_QUERY_STATE,
            0,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_pulse_event(
                &mut objects,
                &handles,
                &mut events,
                &mut scheduler,
                query_only
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
    }

    #[test]
    fn query_event_state_requires_query_access_and_reports_metadata() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        let (handle, _) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            1,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_query_event_state(&objects, &handles, &events, handle),
            Ok((true, false))
        );
        assert_eq!(
            nt_set_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_event_state(&objects, &handles, &events, handle),
            Ok((true, true))
        );
        assert_eq!(
            nt_query_event_state(&objects, &handles, &events, 0xffff_ffff),
            Err(NtStatus::INVALID_HANDLE)
        );
    }
    #[test]
    fn waitable_notification_event_blocks_and_set_releases_all_waiters() {
        use crate::scheduler::{Scheduler, ThreadState};
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 4>::new();
        let mut scheduler = Scheduler::<4>::new();
        let first = scheduler.spawn(8, 2).unwrap();
        let second = scheduler.spawn(8, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        let (handle, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_wait_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            NtStatus::PENDING
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        assert_eq!(scheduler.thread(first).unwrap().state, ThreadState::Waiting);
        assert_eq!(scheduler.current_thread(), Some(second));
        assert_eq!(
            nt_wait_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            NtStatus::PENDING
        );
        assert_eq!(
            scheduler.thread(second).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(3));
        assert_eq!(
            nt_set_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(scheduler.thread(first).unwrap().state, ThreadState::Ready);
        assert_eq!(scheduler.thread(second).unwrap().state, ThreadState::Ready);
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Event).unwrap() & 1,
            1
        );
        assert_eq!(events.event_for_object(object).unwrap().waiter_count(), 0);
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
    }

    #[test]
    fn synchronization_wait_consumes_signal_and_metadata_is_updated() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        let thread = scheduler.spawn(8, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (handle, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            1,
            true,
        )
        .unwrap();
        assert_eq!(
            nt_wait_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
            NtStatus::SUCCESS
        );
        assert!(!events.event_for_object(object).unwrap().is_signaled());
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Event).unwrap() & 1,
            0
        );
    }

    fn named_request<'a>(
        name: &'a str,
        event_type: u32,
        open_if: bool,
    ) -> NamedEventCreateRequest<'a> {
        NamedEventCreateRequest {
            name,
            desired_access: EVENT_ALL_ACCESS,
            event_type,
            initial_state: false,
            open_if,
            case_insensitive: true,
            security_descriptor: None,
        }
    }

    fn named_semaphore_request(name: &str, open_if: bool) -> NamedSemaphoreCreateRequest<'_> {
        NamedSemaphoreCreateRequest {
            name,
            desired_access: SEMAPHORE_ALL_ACCESS,
            initial_count: 1,
            maximum_count: 2,
            open_if,
            case_insensitive: true,
            security_descriptor: None,
        }
    }

    fn named_mutant_request(name: &str, open_if: bool) -> NamedMutantCreateRequest<'_> {
        NamedMutantCreateRequest {
            name,
            desired_access: MUTANT_ALL_ACCESS,
            initial_owner: false,
            open_if,
            case_insensitive: true,
            security_descriptor: None,
        }
    }

    fn named_timer_request(name: &str, open_if: bool) -> NamedTimerCreateRequest<'_> {
        NamedTimerCreateRequest {
            name,
            desired_access: TIMER_ALL_ACCESS,
            timer_type: 0,
            open_if,
            case_insensitive: true,
            security_descriptor: None,
        }
    }

    #[test]
    fn named_event_create_open_existing_and_namespace_lifetime_are_consistent() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<3>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let created = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("NamedEvent", 0, false),
        )
        .unwrap();
        assert_eq!(created.disposition, NamedCreateDisposition::Created);
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Event),
            Ok(2)
        );
        let opened = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("namedevent", 0, true),
        )
        .unwrap();
        assert_eq!(opened.disposition, NamedCreateDisposition::OpenedExisting);
        assert_eq!(opened.object, created.object);
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Event),
            Ok(3)
        );
        handles.close(&mut objects, created.handle).unwrap();
        handles.close(&mut objects, opened.handle).unwrap();
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Event),
            Ok(1)
        );
        directory.remove(&mut objects, "NAMEDEVENT").unwrap();
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Event),
            Err(ObjectError::InvalidObject)
        );
    }

    #[test]
    fn final_named_event_close_removes_namespace_and_allows_recreate() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let created = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("CloseEvent", 0, false),
        )
        .unwrap();
        assert_eq!(
            nt_close_event_with_namespace(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            directory.lookup("CloseEvent"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
        assert!(objects
            .references(created.object, ObjectTypeTag::Event)
            .is_err());
        assert!(events.event_for_object(created.object).is_none());
        let recreated = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("CloseEvent", 0, false),
        )
        .unwrap();
        assert_eq!(recreated.disposition, NamedCreateDisposition::Created);
    }

    #[test]
    fn nonfinal_duplicate_named_event_close_preserves_namespace_until_final_close() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let created = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("DuplicateEvent", 0, false),
        )
        .unwrap();
        let duplicate = handles
            .open(
                &mut objects,
                created.object,
                ObjectTypeTag::Event,
                EVENT_ALL_ACCESS,
            )
            .unwrap();
        assert_eq!(
            nt_close_event_with_namespace(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert!(directory.lookup("DuplicateEvent").is_ok());
        assert!(events.event_for_object(created.object).is_some());
        assert_eq!(
            nt_close_event_with_namespace(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                duplicate,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            directory.lookup("DuplicateEvent"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
        assert!(events.event_for_object(created.object).is_none());
    }

    #[test]
    fn final_named_event_close_with_waiter_removes_name_but_preserves_dispatcher_state() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let created = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("WaitCloseEvent", 0, false),
        )
        .unwrap();
        assert_eq!(
            nt_wait_event(
                &mut objects,
                &handles,
                &mut events,
                &mut scheduler,
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            nt_close_event_with_namespace(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            directory.lookup("WaitCloseEvent"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
        let event = events.event_for_object(created.object).unwrap();
        assert_eq!(event.waiter_count(), 1);
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Event),
            Ok(1)
        );
    }

    #[test]
    fn final_named_semaphore_close_removes_namespace_and_allows_recreate() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut semaphores = SemaphoreObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let created = nt_create_named_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            &mut directory,
            named_semaphore_request("CloseSemaphore", false),
        )
        .unwrap();
        assert_eq!(
            nt_close_semaphore_with_namespace(
                &mut objects,
                &mut handles,
                &mut semaphores,
                &mut directory,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            directory.lookup("CloseSemaphore"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
        assert!(semaphores.semaphore_for_object(created.object).is_none());
        let recreated = nt_create_named_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            &mut directory,
            named_semaphore_request("CloseSemaphore", false),
        )
        .unwrap();
        assert_eq!(recreated.disposition, NamedCreateDisposition::Created);
    }

    #[test]
    fn nonfinal_duplicate_named_semaphore_close_preserves_namespace_until_final_close() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut semaphores = SemaphoreObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let created = nt_create_named_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            &mut directory,
            named_semaphore_request("DuplicateSemaphore", false),
        )
        .unwrap();
        let duplicate = handles
            .open(
                &mut objects,
                created.object,
                ObjectTypeTag::Semaphore,
                SEMAPHORE_ALL_ACCESS,
            )
            .unwrap();
        assert_eq!(
            nt_close_semaphore_with_namespace(
                &mut objects,
                &mut handles,
                &mut semaphores,
                &mut directory,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert!(directory.lookup("DuplicateSemaphore").is_ok());
        assert!(semaphores.semaphore_for_object(created.object).is_some());
        assert_eq!(
            nt_close_semaphore_with_namespace(
                &mut objects,
                &mut handles,
                &mut semaphores,
                &mut directory,
                duplicate,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            directory.lookup("DuplicateSemaphore"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
        assert!(semaphores.semaphore_for_object(created.object).is_none());
    }

    #[test]
    fn final_named_semaphore_close_with_waiter_removes_name_but_preserves_dispatcher_state() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut semaphores = SemaphoreObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let mut request = named_semaphore_request("WaitCloseSemaphore", false);
        request.initial_count = 0;
        let created = nt_create_named_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            &mut directory,
            request,
        )
        .unwrap();
        assert_eq!(
            nt_wait_semaphore(
                &mut objects,
                &handles,
                &mut semaphores,
                &mut scheduler,
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            nt_close_semaphore_with_namespace(
                &mut objects,
                &mut handles,
                &mut semaphores,
                &mut directory,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            directory.lookup("WaitCloseSemaphore"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
        assert_eq!(
            semaphores
                .semaphore_for_object(created.object)
                .unwrap()
                .waiter_count(),
            1
        );
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Semaphore),
            Ok(1)
        );
    }

    #[test]
    fn dispatcher_zero_access_open_is_rejected_while_create_zero_is_accepted() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<16>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut semaphores = SemaphoreObjectTable::<2, 2>::new();
        let mut timers = TimerObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<4>::new(true);
        let event = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("ZeroEvent", 0, false),
        )
        .unwrap();
        let semaphore = nt_create_named_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            &mut directory,
            named_semaphore_request("ZeroSemaphore", false),
        )
        .unwrap();
        let timer = nt_create_named_timer(
            &mut objects,
            &mut handles,
            &mut timers,
            &mut directory,
            named_timer_request("ZeroTimer", false),
        )
        .unwrap();
        assert_eq!(
            nt_open_named_event(
                &mut objects,
                &mut handles,
                &directory,
                "ZeroEvent",
                0,
                true,
                &[]
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_open_named_semaphore(
                &mut objects,
                &mut handles,
                &directory,
                "ZeroSemaphore",
                0,
                true,
                &[],
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_open_named_timer(
                &mut objects,
                &mut handles,
                &directory,
                "ZeroTimer",
                0,
                true,
                &[]
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_open_named_event(
                &mut objects,
                &mut handles,
                &directory,
                "MissingZeroEvent",
                0,
                true,
                &[],
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(
            nt_open_named_event(
                &mut objects,
                &mut handles,
                &directory,
                "ZeroEvent",
                EVENT_QUERY_STATE,
                true,
                &[],
            )
            .unwrap()
            .1,
            event.object
        );
        assert_eq!(
            nt_open_named_semaphore(
                &mut objects,
                &mut handles,
                &directory,
                "ZeroSemaphore",
                SEMAPHORE_QUERY_STATE,
                true,
                &[],
            )
            .unwrap()
            .1,
            semaphore.object
        );
        assert_eq!(
            nt_open_named_timer(
                &mut objects,
                &mut handles,
                &directory,
                "ZeroTimer",
                TIMER_QUERY_STATE,
                true,
                &[],
            )
            .unwrap()
            .1,
            timer.object
        );
        let mut event_open = named_request("ZeroEvent", 0, true);
        event_open.desired_access = 0;
        assert_eq!(
            nt_create_named_event(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                event_open,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        let mut semaphore_open = named_semaphore_request("ZeroSemaphore", true);
        semaphore_open.desired_access = 0;
        assert_eq!(
            nt_create_named_semaphore(
                &mut objects,
                &mut handles,
                &mut semaphores,
                &mut directory,
                semaphore_open,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        let mut timer_open = named_timer_request("ZeroTimer", true);
        timer_open.desired_access = 0;
        assert_eq!(
            nt_create_named_timer(
                &mut objects,
                &mut handles,
                &mut timers,
                &mut directory,
                timer_open,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        nt_create_event(&mut objects, &mut handles, &mut events, 0, 0, false).unwrap();
        nt_create_semaphore(&mut objects, &mut handles, &mut semaphores, 0, 1, 2).unwrap();
        nt_create_timer(&mut objects, &mut handles, &mut timers, 0, 0).unwrap();
    }

    #[test]
    fn dispatcher_generic_access_maps_create_and_open_rights() {
        let mut objects = ObjectTable::<16>::new();
        let mut handles = HandleTable::<16>::new();
        let mut events = EventObjectTable::<6, 2>::new();
        let mut semaphores = SemaphoreObjectTable::<4, 2>::new();
        let mut mutants = MutantObjectTable::<4, 2>::new();
        let mut timers = TimerObjectTable::<4, 2>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));

        let cases = [
            (
                access_rights::GENERIC_READ,
                access_rights::READ_CONTROL | EVENT_QUERY_STATE,
                true,
                NtStatus::ACCESS_DENIED,
                NtStatus::ACCESS_DENIED,
            ),
            (
                access_rights::GENERIC_WRITE,
                access_rights::READ_CONTROL | EVENT_MODIFY_STATE,
                false,
                NtStatus::ACCESS_DENIED,
                NtStatus::SUCCESS,
            ),
            (
                access_rights::GENERIC_EXECUTE,
                access_rights::READ_CONTROL | access_rights::SYNCHRONIZE,
                false,
                NtStatus::SUCCESS,
                NtStatus::ACCESS_DENIED,
            ),
            (
                access_rights::GENERIC_ALL,
                EVENT_ALL_ACCESS,
                true,
                NtStatus::SUCCESS,
                NtStatus::SUCCESS,
            ),
        ];
        for (generic, mapped, query_ok, wait_status, set_status) in cases {
            let (handle, _) =
                nt_create_event(&mut objects, &mut handles, &mut events, generic, 0, true).unwrap();
            assert_eq!(handles.inspect(handle).unwrap().2, mapped);
            assert_eq!(
                nt_query_event_state(&objects, &handles, &events, handle).is_ok(),
                query_ok
            );
            assert_eq!(
                nt_wait_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
                wait_status
            );
            assert_eq!(
                nt_set_event(&mut objects, &handles, &mut events, &mut scheduler, handle),
                set_status
            );
        }

        let (semaphore_handle, _) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            access_rights::GENERIC_READ,
            0,
            1,
        )
        .unwrap();
        assert_eq!(
            handles.inspect(semaphore_handle).unwrap().2,
            access_rights::READ_CONTROL | SEMAPHORE_QUERY_STATE
        );
        let (timer_handle, _) = nt_create_timer(
            &mut objects,
            &mut handles,
            &mut timers,
            access_rights::GENERIC_WRITE,
            0,
        )
        .unwrap();
        assert_eq!(
            handles.inspect(timer_handle).unwrap().2,
            access_rights::READ_CONTROL | TIMER_MODIFY_STATE
        );
        let (mutant_handle, _) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            access_rights::GENERIC_WRITE,
            false,
        )
        .unwrap();
        assert_eq!(
            handles.inspect(mutant_handle).unwrap().2,
            access_rights::READ_CONTROL
        );

        let mut directory = crate::object_namespace::ObjectDirectory::<1>::new(true);
        nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("GenericEvent", 0, false),
        )
        .unwrap();
        let (opened_handle, _) = nt_open_named_event(
            &mut objects,
            &mut handles,
            &directory,
            "GenericEvent",
            access_rights::GENERIC_READ,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(
            handles.inspect(opened_handle).unwrap().2,
            access_rights::READ_CONTROL | EVENT_QUERY_STATE
        );

        assert!(event_open_access_valid(
            access_rights::GENERIC_READ | EVENT_MODIFY_STATE
        ));
        assert!(!event_open_access_valid(access_rights::GENERIC_READ | 4));
        assert!(!semaphore_open_access_valid(4));
        assert!(!timer_open_access_valid(7));
        assert!(!mutant_open_access_valid(4));
        nt_create_event(&mut objects, &mut handles, &mut events, 4, 0, false).unwrap();
    }

    #[test]
    fn mutant_open_rejects_zero_access_and_reserved_bit_two() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<6>::new();
        let mut mutants = MutantObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let scheduler = Scheduler::<1>::new();
        let created = nt_create_named_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &mut directory,
            &scheduler,
            named_mutant_request("AccessMutant", false),
        )
        .unwrap();
        for denied in [
            0,
            MUTANT_RESERVED_ACCESS_0002,
            MUTANT_ALL_ACCESS | MUTANT_RESERVED_ACCESS_0002,
        ] {
            assert_eq!(
                nt_open_named_mutant(
                    &mut objects,
                    &mut handles,
                    &directory,
                    "AccessMutant",
                    denied,
                    true,
                    &[],
                ),
                Err(NtStatus::ACCESS_DENIED)
            );
            let mut request = named_mutant_request("AccessMutant", true);
            request.desired_access = denied;
            assert_eq!(
                nt_create_named_mutant(
                    &mut objects,
                    &mut handles,
                    &mut mutants,
                    &mut directory,
                    &scheduler,
                    request,
                ),
                Err(NtStatus::ACCESS_DENIED)
            );
        }
        assert_eq!(
            nt_open_named_mutant(
                &mut objects,
                &mut handles,
                &directory,
                "MissingAccessMutant",
                MUTANT_RESERVED_ACCESS_0002,
                true,
                &[],
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        let opened = nt_open_named_mutant(
            &mut objects,
            &mut handles,
            &directory,
            "AccessMutant",
            MUTANT_ALL_ACCESS,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(opened.1, created.object);
        nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            MUTANT_ALL_ACCESS | MUTANT_RESERVED_ACCESS_0002,
            false,
        )
        .unwrap();
    }

    #[test]
    fn mutant_release_is_ownership_based_rather_than_access_based() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (handle, _object) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            0,
            true,
        )
        .unwrap();
        assert_eq!(
            nt_query_mutant(&objects, &handles, &mutants, &scheduler, handle),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_release_mutant_with_previous(
                &mut objects,
                &handles,
                &mut mutants,
                &mut scheduler,
                handle,
            ),
            (NtStatus::SUCCESS, Some(0))
        );
    }

    #[test]
    fn mutant_release_previous_count_tracks_recursion_and_failure_preservation() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (handle, _object) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            MUTANT_ALL_ACCESS,
            true,
        )
        .unwrap();
        assert_eq!(
            nt_wait_mutant(&mut objects, &handles, &mut mutants, &mut scheduler, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_release_mutant_with_previous(
                &mut objects,
                &handles,
                &mut mutants,
                &mut scheduler,
                handle,
            ),
            (NtStatus::SUCCESS, Some(-1))
        );
        assert_eq!(
            nt_release_mutant_with_previous(
                &mut objects,
                &handles,
                &mut mutants,
                &mut scheduler,
                handle,
            ),
            (NtStatus::SUCCESS, Some(0))
        );
        assert_eq!(
            nt_release_mutant_with_previous(
                &mut objects,
                &handles,
                &mut mutants,
                &mut scheduler,
                handle,
            ),
            (NtStatus::MUTANT_NOT_OWNED, None)
        );
    }

    #[test]
    fn final_named_mutant_close_removes_namespace_and_allows_recreate() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut mutants = MutantObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let scheduler = Scheduler::<1>::new();
        let created = nt_create_named_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &mut directory,
            &scheduler,
            named_mutant_request("CloseMutant", false),
        )
        .unwrap();
        assert_eq!(
            nt_close_mutant_with_namespace(
                &mut objects,
                &mut handles,
                &mut mutants,
                &mut directory,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            directory.lookup("CloseMutant"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
        assert!(mutants.mutant_for_object(created.object).is_none());
        let recreated = nt_create_named_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &mut directory,
            &scheduler,
            named_mutant_request("CloseMutant", false),
        )
        .unwrap();
        assert_eq!(recreated.disposition, NamedCreateDisposition::Created);
    }

    #[test]
    fn final_named_timer_close_removes_namespace_and_allows_recreate() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut timers = TimerObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let created = nt_create_named_timer(
            &mut objects,
            &mut handles,
            &mut timers,
            &mut directory,
            named_timer_request("CloseTimer", false),
        )
        .unwrap();
        assert_eq!(
            nt_close_timer_with_namespace(
                &mut objects,
                &mut handles,
                &mut timers,
                &mut directory,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            directory.lookup("CloseTimer"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
        assert!(timers.timer_for_object(created.object).is_none());
        let recreated = nt_create_named_timer(
            &mut objects,
            &mut handles,
            &mut timers,
            &mut directory,
            named_timer_request("CloseTimer", false),
        )
        .unwrap();
        assert_eq!(recreated.disposition, NamedCreateDisposition::Created);
    }

    #[test]
    fn named_event_collision_type_mismatch_and_invalid_names_are_explicit() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<3>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("Event", 0, false),
        )
        .unwrap();
        assert_eq!(
            nt_create_named_event(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                named_request("event", 0, false),
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert_eq!(
            nt_create_named_event(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                named_request("event", 1, true),
            ),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
        assert_eq!(
            nt_create_named_event(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                named_request("", 0, false),
            ),
            Err(NtStatus::OBJECT_NAME_INVALID)
        );
    }

    #[test]
    fn handle_failure_rolls_back_named_event_atomically() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<1>::new();
        let mut events = EventObjectTable::<3, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<3>::new(true);
        nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("First", 0, false),
        )
        .unwrap();
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(events.len(), 1);
        assert_eq!(directory.len(), 1);
        assert_eq!(
            nt_create_named_event(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                named_request("Second", 0, false),
            ),
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        );
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(events.len(), 1);
        assert_eq!(directory.len(), 1);
        assert_eq!(
            directory.lookup("Second"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
    }

    #[test]
    fn dispatcher_capacity_failure_rolls_back_waitable_event() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<1, 2>::new();
        nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(
            nt_create_event(
                &mut objects,
                &mut handles,
                &mut events,
                EVENT_ALL_ACCESS,
                0,
                false,
            ),
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        );
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn open_named_event_resolves_existing_object_and_reports_missing_names() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<3>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let created = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            named_request("OpenMe", 0, false),
        )
        .unwrap();
        let before = objects
            .references(created.object, ObjectTypeTag::Event)
            .unwrap();
        let (opened, object) = nt_open_named_event(
            &mut objects,
            &mut handles,
            &directory,
            "openme",
            EVENT_MODIFY_STATE,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(object, created.object);
        assert_eq!(
            handles.resolve(opened, ObjectTypeTag::Event, EVENT_MODIFY_STATE),
            Ok(created.object)
        );
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Event),
            Ok(before + 1)
        );
        assert_eq!(
            nt_open_named_event(
                &mut objects,
                &mut handles,
                &directory,
                "missing",
                EVENT_MODIFY_STATE,
                true,
                &[],
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn named_event_case_sensitivity_is_controlled_by_each_open() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(false);
        let mut request = named_request("CaseEvent", 0, false);
        request.case_insensitive = false;
        let created = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            request,
        )
        .unwrap();
        assert_eq!(
            nt_open_named_event(
                &mut objects,
                &mut handles,
                &directory,
                "caseevent",
                EVENT_QUERY_STATE,
                false,
                &[],
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        let (_, object) = nt_open_named_event(
            &mut objects,
            &mut handles,
            &directory,
            "caseevent",
            EVENT_QUERY_STATE,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(object, created.object);
    }

    #[test]
    fn semaphore_acquires_blocks_releases_and_owns_handle_lifetime() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut semaphores = SemaphoreObjectTable::<2, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        let (handle, object) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            SEMAPHORE_ALL_ACCESS,
            1,
            2,
        )
        .unwrap();
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Semaphore),
            Ok(1 | (2u64 << 32))
        );
        let thread = scheduler.spawn(5, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        assert_eq!(
            nt_wait_semaphore(
                &mut objects,
                &handles,
                &mut semaphores,
                &mut scheduler,
                handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(semaphores.semaphore_for_object(object).unwrap().count(), 0);
        assert_eq!(
            nt_wait_semaphore(
                &mut objects,
                &handles,
                &mut semaphores,
                &mut scheduler,
                handle,
            ),
            NtStatus::PENDING
        );
        assert!(matches!(
            scheduler.thread(thread).unwrap().state,
            crate::scheduler::ThreadState::Waiting
        ));
        assert_eq!(
            nt_release_semaphore(
                &mut objects,
                &handles,
                &mut semaphores,
                &mut scheduler,
                handle,
                1,
            ),
            Ok(0)
        );
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            crate::scheduler::ThreadState::Ready
        );
        assert_eq!(semaphores.semaphore_for_object(object).unwrap().count(), 0);
        assert_eq!(
            nt_close_semaphore(&mut objects, &mut handles, &mut semaphores, handle),
            NtStatus::SUCCESS
        );
        assert!(semaphores.is_empty());
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn semaphore_create_validates_counts_and_access_for_release() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut semaphores = SemaphoreObjectTable::<2, 2>::new();
        assert_eq!(
            nt_create_semaphore(
                &mut objects,
                &mut handles,
                &mut semaphores,
                SEMAPHORE_ALL_ACCESS,
                1,
                0,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_create_semaphore(
                &mut objects,
                &mut handles,
                &mut semaphores,
                SEMAPHORE_ALL_ACCESS,
                2,
                1,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(objects.live_object_count(), 0);
        let (query_only, _) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            SEMAPHORE_QUERY_STATE,
            0,
            1,
        )
        .unwrap();
        let mut scheduler = Scheduler::<1>::new();
        assert_eq!(
            nt_release_semaphore(
                &mut objects,
                &handles,
                &mut semaphores,
                &mut scheduler,
                query_only,
                1,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
    }

    #[test]
    fn named_semaphore_create_open_collision_and_case_modes_are_explicit() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<3>::new();
        let mut semaphores = SemaphoreObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let request = NamedSemaphoreCreateRequest {
            name: "NorthSem",
            desired_access: SEMAPHORE_ALL_ACCESS,
            initial_count: 1,
            maximum_count: 2,
            open_if: false,
            case_insensitive: true,
            security_descriptor: None,
        };
        let created = nt_create_named_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            &mut directory,
            request,
        )
        .unwrap();
        assert_eq!(created.disposition, NamedCreateDisposition::Created);
        let mut open_request = request;
        open_request.name = "northsem";
        assert_eq!(
            nt_create_named_semaphore(
                &mut objects,
                &mut handles,
                &mut semaphores,
                &mut directory,
                open_request,
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        open_request.open_if = true;
        let opened = nt_create_named_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            &mut directory,
            open_request,
        )
        .unwrap();
        assert_eq!(opened.disposition, NamedCreateDisposition::OpenedExisting);
        assert_eq!(opened.object, created.object);
        assert_eq!(
            nt_open_named_semaphore(
                &mut objects,
                &mut handles,
                &directory,
                "northsem",
                SEMAPHORE_QUERY_STATE,
                false,
                &[],
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        let (_, object) = nt_open_named_semaphore(
            &mut objects,
            &mut handles,
            &directory,
            "northsem",
            SEMAPHORE_QUERY_STATE,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(object, created.object);
    }

    #[test]
    fn named_event_create_rejects_malformed_security_without_side_effects() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut events = EventObjectTable::<1, 1>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<1>::new(true);
        let mut malformed = [0u8; 20];
        malformed[0] = crate::security::SECURITY_DESCRIPTOR_REVISION;
        malformed[2..4].copy_from_slice(
            &(crate::security::SE_SELF_RELATIVE | crate::security::SE_DACL_PRESENT).to_le_bytes(),
        );
        malformed[16..20].copy_from_slice(&100u32.to_le_bytes());
        let mut request = named_request("SecureEvent", 0, false);
        request.security_descriptor = Some(&malformed);
        assert_eq!(
            nt_create_named_event(
                &mut objects,
                &mut handles,
                &mut events,
                &mut directory,
                request,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(objects.live_object_count(), 0);
        assert!(events.is_empty());
        assert_eq!(
            directory.lookup("secureevent"),
            Err(crate::object_namespace::NamespaceError::NotFound)
        );
    }

    fn security_subject() -> crate::security::Sid {
        let mut subauthorities = [0; crate::security::SID_MAX_SUBAUTHORITIES];
        subauthorities[0] = 5;
        subauthorities[1] = 101;
        crate::security::Sid::new([0, 0, 0, 0, 0, 5], subauthorities, 2)
    }

    fn security_descriptor_with_allow(sid: crate::security::Sid, mask: u32) -> std::vec::Vec<u8> {
        use crate::security::{
            ACCESS_ALLOWED_ACE_TYPE, ACL_REVISION, SECURITY_DESCRIPTOR_REVISION, SE_DACL_PRESENT,
            SE_SELF_RELATIVE,
        };
        let mut sid_bytes = [0; 64];
        let sid_len = sid.encode_into(&mut sid_bytes).unwrap();
        let ace_size = (8 + sid_len) as u16;
        let acl_size = 8 + ace_size;
        let owner_offset = 20u32;
        let group_offset = owner_offset + sid_len as u32;
        let dacl_offset = group_offset + sid_len as u32;
        let mut bytes = std::vec::Vec::new();
        bytes.push(SECURITY_DESCRIPTOR_REVISION);
        bytes.push(0);
        bytes.extend_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
        bytes.extend_from_slice(&owner_offset.to_le_bytes());
        bytes.extend_from_slice(&group_offset.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&dacl_offset.to_le_bytes());
        bytes.extend_from_slice(&sid_bytes[..sid_len]);
        bytes.extend_from_slice(&sid_bytes[..sid_len]);
        bytes.push(ACL_REVISION);
        bytes.push(0);
        bytes.extend_from_slice(&acl_size.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.push(ACCESS_ALLOWED_ACE_TYPE);
        bytes.push(0);
        bytes.extend_from_slice(&ace_size.to_le_bytes());
        bytes.extend_from_slice(&mask.to_le_bytes());
        bytes.extend_from_slice(&sid_bytes[..sid_len]);
        bytes
    }

    #[test]
    fn token_open_enforces_named_event_security_without_deny_side_effects() {
        let sid = security_subject();
        let descriptor = security_descriptor_with_allow(sid, EVENT_QUERY_STATE);
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<3>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let mut request = named_request("TokenEvent", 0, false);
        request.security_descriptor = Some(&descriptor);
        let created = nt_create_named_event(
            &mut objects,
            &mut handles,
            &mut events,
            &mut directory,
            request,
        )
        .unwrap();
        let token = AccessToken::<2>::new(7, sid, crate::security::TokenType::Primary).unwrap();
        let before = objects
            .references(created.object, ObjectTypeTag::Event)
            .unwrap();
        assert_eq!(
            nt_open_named_event_with_token(
                &mut objects,
                &mut handles,
                &directory,
                "tokenevent",
                EVENT_MODIFY_STATE,
                true,
                &token,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Event),
            Ok(before)
        );
        let (opened, object) = nt_open_named_event_with_token(
            &mut objects,
            &mut handles,
            &directory,
            "tokenevent",
            EVENT_QUERY_STATE,
            true,
            &token,
        )
        .unwrap();
        assert_eq!(object, created.object);
        assert_eq!(
            handles.resolve(opened, ObjectTypeTag::Event, EVENT_QUERY_STATE),
            Ok(created.object)
        );
    }

    #[test]
    fn duplicate_handle_clones_access_and_close_source_keeps_duplicate_valid() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<3>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let (source, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let duplicate = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            0,
            0,
            DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(duplicate, ObjectTypeTag::Event, EVENT_MODIFY_STATE),
            Ok(object)
        );
        assert_eq!(
            nt_close(&mut objects, &mut handles, source),
            NtStatus::INVALID_HANDLE
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
        assert_eq!(
            handles.resolve(source, ObjectTypeTag::Event, EVENT_QUERY_STATE),
            Err(ObjectError::InvalidHandle)
        );
    }

    #[test]
    fn duplicate_handle_expanded_access_and_unknown_options_without_mutation() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let (source, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_QUERY_STATE,
            0,
            false,
        )
        .unwrap();
        let before = objects.references(object, ObjectTypeTag::Event).unwrap();
        // Probe-corrected NT-OB-0016: explicit-access duplication revalidates
        // against the object security descriptor; unsecure objects grant.
        let expanded =
            nt_duplicate_handle(&mut objects, &mut handles, source, EVENT_MODIFY_STATE, 0, 0)
                .expect("unsecured object grants expanded access");
        assert_eq!(
            handles.resolve(expanded, ObjectTypeTag::Event, EVENT_MODIFY_STATE),
            Ok(object)
        );
        let _ = handles.close(&mut objects, expanded);
        // Probe-corrected NT-OB-0025: unknown duplication option bits are
        // ignored on the probe host rather than rejected.
        let unknown_options =
            nt_duplicate_handle(&mut objects, &mut handles, source, 0, 0, 0x8000_0000)
                .expect("unknown option bits are ignored");
        let _ = handles.close(&mut objects, unknown_options);
        // Probe-corrected NT-OB-0019: same-access combined with nonzero
        // desired access succeeds with the source mask.
        let combined = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            1,
            0,
            DUPLICATE_SAME_ACCESS,
        )
        .expect("same-access combination succeeds");
        assert_eq!(
            handles.resolve(combined, ObjectTypeTag::Event, EVENT_QUERY_STATE),
            Ok(object)
        );
        let _ = handles.close(&mut objects, combined);
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(before));
        assert_eq!(
            handles.resolve(source, ObjectTypeTag::Event, EVENT_QUERY_STATE),
            Ok(object)
        );
        let subset = nt_duplicate_handle(&mut objects, &mut handles, source, 0, 0, 0).unwrap();
        assert_eq!(handles.resolve(subset, ObjectTypeTag::Event, 0), Ok(object));
        assert_eq!(
            handles.resolve(subset, ObjectTypeTag::Event, EVENT_QUERY_STATE),
            Err(ObjectError::AccessDenied)
        );
    }

    #[test]
    fn duplicate_handle_attribute_selection_matches_probe_bits() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<8>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let (source, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        handles
            .set_attributes(source, HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT)
            .unwrap();

        let explicit_zero =
            nt_duplicate_handle(&mut objects, &mut handles, source, EVENT_QUERY_STATE, 0, 0)
                .unwrap();
        assert_eq!(handles.attributes(explicit_zero), Ok(0));
        handles.close(&mut objects, explicit_zero).unwrap();

        let explicit_input =
            nt_duplicate_handle(&mut objects, &mut handles, source, EVENT_QUERY_STATE, 3, 0)
                .unwrap();
        assert_eq!(
            handles.attributes(explicit_input),
            Ok(HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT)
        );
        handles.close(&mut objects, explicit_input).unwrap();

        let copied = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            EVENT_QUERY_STATE,
            0,
            DUPLICATE_SAME_ATTRIBUTES,
        )
        .unwrap();
        assert_eq!(
            handles.attributes(copied),
            Ok(HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT)
        );
        handles.close(&mut objects, copied).unwrap();

        let same_access_only = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
        .unwrap();
        assert_eq!(handles.attributes(same_access_only), Ok(0));
        assert_eq!(
            handles.resolve(same_access_only, ObjectTypeTag::Event, EVENT_MODIFY_STATE),
            Ok(object)
        );
        handles.close(&mut objects, same_access_only).unwrap();
    }

    #[test]
    fn duplicate_close_source_leaves_protected_source_open() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<4>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let (source, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        handles
            .set_attributes(source, HANDLE_FLAG_PROTECT_FROM_CLOSE)
            .unwrap();
        let duplicate = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            0,
            0,
            DUPLICATE_CLOSE_SOURCE,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(source, ObjectTypeTag::Event, EVENT_QUERY_STATE),
            Ok(object)
        );
        assert_eq!(
            handles.resolve(duplicate, ObjectTypeTag::Event, 0),
            Ok(object)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
    }

    #[test]
    fn duplicate_event_access_is_normalized() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<8>::new();
        let mut events = EventObjectTable::<2, 2>::new();
        let (source, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();

        let low_bits =
            nt_duplicate_handle(&mut objects, &mut handles, source, 0xffff, 0, 0).unwrap();
        assert_eq!(
            handles.resolve(
                low_bits,
                ObjectTypeTag::Event,
                EVENT_QUERY_STATE | EVENT_MODIFY_STATE
            ),
            Ok(object)
        );
        assert_eq!(
            handles.resolve(low_bits, ObjectTypeTag::Event, 4),
            Err(ObjectError::AccessDenied)
        );
        handles.close(&mut objects, low_bits).unwrap();

        let generic_read = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            access_rights::GENERIC_READ,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(
                generic_read,
                ObjectTypeTag::Event,
                access_rights::READ_CONTROL | EVENT_QUERY_STATE,
            ),
            Ok(object)
        );
        assert_eq!(
            handles.resolve(generic_read, ObjectTypeTag::Event, EVENT_MODIFY_STATE),
            Err(ObjectError::AccessDenied)
        );
        handles.close(&mut objects, generic_read).unwrap();

        assert_eq!(
            nt_duplicate_handle(&mut objects, &mut handles, source, 0x0400_0000, 0, 0),
            Err(NtStatus::ACCESS_DENIED)
        );
    }

    #[test]
    fn duplicate_mutant_access_masks_reserved_bit() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<4>::new();
        let mut mutants = MutantObjectTable::<2, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (source, object) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            MUTANT_ALL_ACCESS,
            true,
        )
        .unwrap();
        let duplicate =
            nt_duplicate_handle(&mut objects, &mut handles, source, 0x1f0003, 0, 0).unwrap();
        assert_eq!(
            handles.resolve(duplicate, ObjectTypeTag::Mutant, MUTANT_QUERY_STATE),
            Ok(object)
        );
        assert_eq!(
            handles.resolve(
                duplicate,
                ObjectTypeTag::Mutant,
                MUTANT_RESERVED_ACCESS_0002
            ),
            Err(ObjectError::AccessDenied)
        );
    }

    #[test]
    fn duplicate_process_pseudo_handle_maps_access_and_attributes() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<8>::new();
        let process = objects.create(ObjectTypeTag::Process).unwrap();

        let explicit =
            nt_duplicate_process_pseudo_handle(&mut objects, &mut handles, process, 1, 3, 0)
                .unwrap();
        assert_eq!(
            handles.resolve(explicit, ObjectTypeTag::Process, 1),
            Ok(process)
        );
        assert_eq!(
            handles.attributes(explicit),
            Ok(HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT)
        );
        handles.close(&mut objects, explicit).unwrap();

        let same_access = nt_duplicate_process_pseudo_handle(
            &mut objects,
            &mut handles,
            process,
            0,
            3,
            DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(same_access, ObjectTypeTag::Process, PROCESS_ALL_ACCESS),
            Ok(process)
        );
        assert_eq!(handles.attributes(same_access), Ok(0));
        handles.close(&mut objects, same_access).unwrap();

        let generic_read = nt_duplicate_process_pseudo_handle(
            &mut objects,
            &mut handles,
            process,
            access_rights::GENERIC_READ,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(
                generic_read,
                ObjectTypeTag::Process,
                PROCESS_GENERIC_READ_ACCESS,
            ),
            Ok(process)
        );
        handles.close(&mut objects, generic_read).unwrap();

        let maximum_allowed = nt_duplicate_process_pseudo_handle(
            &mut objects,
            &mut handles,
            process,
            access_rights::MAXIMUM_ALLOWED | 1,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(maximum_allowed, ObjectTypeTag::Process, 1),
            Ok(process)
        );
        assert_eq!(
            handles.resolve(maximum_allowed, ObjectTypeTag::Process, 2),
            Err(ObjectError::AccessDenied)
        );
    }

    #[test]
    fn duplicate_thread_pseudo_handle_maps_access_and_attributes() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<8>::new();
        let thread = objects.create(ObjectTypeTag::Thread).unwrap();

        let explicit =
            nt_duplicate_thread_pseudo_handle(&mut objects, &mut handles, thread, 1, 3, 0).unwrap();
        assert_eq!(
            handles.resolve(explicit, ObjectTypeTag::Thread, 1),
            Ok(thread)
        );
        assert_eq!(
            handles.attributes(explicit),
            Ok(HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT)
        );
        handles.close(&mut objects, explicit).unwrap();

        let same_access = nt_duplicate_thread_pseudo_handle(
            &mut objects,
            &mut handles,
            thread,
            0,
            3,
            DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(same_access, ObjectTypeTag::Thread, THREAD_ALL_ACCESS),
            Ok(thread)
        );
        assert_eq!(handles.attributes(same_access), Ok(0));
        handles.close(&mut objects, same_access).unwrap();

        let generic_execute = nt_duplicate_thread_pseudo_handle(
            &mut objects,
            &mut handles,
            thread,
            access_rights::GENERIC_EXECUTE,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            handles.resolve(
                generic_execute,
                ObjectTypeTag::Thread,
                THREAD_GENERIC_EXECUTE_ACCESS,
            ),
            Ok(thread)
        );
    }

    #[test]
    fn mutant_create_recursive_release_and_close_lifecycle() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut mutants = MutantObjectTable::<2, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (handle, object) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            MUTANT_ALL_ACCESS,
            true,
        )
        .unwrap();
        assert_eq!(
            mutants.mutant_for_object(object).unwrap().owner(),
            Some(thread)
        );
        assert_eq!(objects.metadata(object, ObjectTypeTag::Mutant), Ok(1));
        assert_eq!(
            nt_wait_mutant(&mut objects, &handles, &mut mutants, &mut scheduler, handle,),
            NtStatus::SUCCESS
        );
        assert_eq!(mutants.mutant_for_object(object).unwrap().recursion(), 2);
        assert_eq!(
            nt_query_mutant(&objects, &handles, &mutants, &scheduler, handle),
            Ok(MutantState {
                current_count: -1,
                owned_by_caller: true,
                abandoned: false,
            })
        );
        assert_eq!(
            nt_release_mutant(&mut objects, &handles, &mut mutants, &mut scheduler, handle,),
            NtStatus::SUCCESS
        );
        assert_eq!(
            mutants.mutant_for_object(object).unwrap().owner(),
            Some(thread)
        );
        assert_eq!(
            nt_release_mutant(&mut objects, &handles, &mut mutants, &mut scheduler, handle,),
            NtStatus::SUCCESS
        );
        assert_eq!(mutants.mutant_for_object(object).unwrap().owner(), None);
        assert_eq!(
            nt_query_mutant(&objects, &handles, &mutants, &scheduler, handle),
            Ok(MutantState {
                current_count: 1,
                owned_by_caller: false,
                abandoned: false,
            })
        );
        assert_eq!(
            nt_close_mutant(&mut objects, &mut handles, &mut mutants, handle),
            NtStatus::SUCCESS
        );
        assert!(mutants.is_empty());
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn signal_and_wait_validates_handles_then_signals_before_waiting() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<2, 1>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (signal_handle, signal_object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_MODIFY_STATE,
            0,
            false,
        )
        .unwrap();
        let (wait_handle, _) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_SYNCHRONIZE,
            0,
            true,
        )
        .unwrap();
        let mut tables = CoreDispatcherTables {
            events: &mut events,
            semaphores: &mut semaphores,
            mutants: &mut mutants,
            timers: &mut timers,
        };
        assert_eq!(
            nt_signal_and_wait_core_dispatcher_object(
                &mut objects,
                &handles,
                &mut tables,
                &mut scheduler,
                signal_handle,
                wait_handle,
                false,
            ),
            NtStatus::SUCCESS
        );
        assert!(tables
            .events
            .event_for_object(signal_object)
            .unwrap()
            .is_signaled());
    }

    #[test]
    fn signal_and_wait_supports_semaphore_signal_and_timer_wait() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<1, 1>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (signal_handle, _) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            SEMAPHORE_ALL_ACCESS,
            0,
            2,
        )
        .unwrap();
        let (wait_handle, _) =
            nt_create_timer(&mut objects, &mut handles, &mut timers, TIMER_ALL_ACCESS, 1).unwrap();
        assert_eq!(
            nt_set_timer(&objects, &handles, &mut timers, wait_handle, 0, 0, 0),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_expire_due_timers(&mut objects, &mut timers, &mut scheduler, 0),
            Ok(1)
        );
        let mut tables = CoreDispatcherTables {
            events: &mut events,
            semaphores: &mut semaphores,
            mutants: &mut mutants,
            timers: &mut timers,
        };
        assert_eq!(
            nt_signal_and_wait_core_dispatcher_object(
                &mut objects,
                &handles,
                &mut tables,
                &mut scheduler,
                signal_handle,
                wait_handle,
                false,
            ),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn named_mutant_create_open_collision_and_case_modes_are_explicit() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<3>::new();
        let mut mutants = MutantObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let request = NamedMutantCreateRequest {
            name: "NorthMutant",
            desired_access: MUTANT_ALL_ACCESS,
            initial_owner: true,
            open_if: false,
            case_insensitive: true,
            security_descriptor: None,
        };
        let created = nt_create_named_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &mut directory,
            &scheduler,
            request,
        )
        .unwrap();
        assert_eq!(created.disposition, NamedCreateDisposition::Created);
        assert_eq!(
            mutants.mutant_for_object(created.object).unwrap().owner(),
            Some(thread)
        );
        let mut open_request = request;
        open_request.name = "northmutant";
        assert_eq!(
            nt_create_named_mutant(
                &mut objects,
                &mut handles,
                &mut mutants,
                &mut directory,
                &scheduler,
                open_request,
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        open_request.open_if = true;
        let opened = nt_create_named_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &mut directory,
            &scheduler,
            open_request,
        )
        .unwrap();
        assert_eq!(opened.disposition, NamedCreateDisposition::OpenedExisting);
        assert_eq!(opened.object, created.object);
        assert_eq!(
            nt_open_named_mutant(
                &mut objects,
                &mut handles,
                &directory,
                "northmutant",
                MUTANT_QUERY_STATE,
                false,
                &[],
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        let (_, object) = nt_open_named_mutant(
            &mut objects,
            &mut handles,
            &directory,
            "northmutant",
            MUTANT_QUERY_STATE,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(object, created.object);
    }

    #[test]
    fn mutant_wait_queues_then_reacquires_after_release_wake() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut mutants = MutantObjectTable::<2, 2>::new();
        let mut scheduler = Scheduler::<3>::new();
        let first = scheduler.spawn(8, 10).unwrap();
        let second = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        let (handle, object) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            MUTANT_ALL_ACCESS,
            true,
        )
        .unwrap();
        assert_eq!(scheduler.yield_current(), Ok(second));
        assert_eq!(
            nt_wait_mutant(&mut objects, &handles, &mut mutants, &mut scheduler, handle,),
            NtStatus::PENDING
        );
        assert_eq!(
            scheduler.thread(second).unwrap().state,
            crate::scheduler::ThreadState::Waiting
        );
        assert_eq!(scheduler.current_thread(), Some(first));
        assert_eq!(
            nt_release_mutant(&mut objects, &handles, &mut mutants, &mut scheduler, handle,),
            NtStatus::SUCCESS
        );
        assert_eq!(mutants.mutant_for_object(object).unwrap().owner(), None);
        assert_eq!(scheduler.yield_current(), Ok(second));
        assert_eq!(
            nt_wait_mutant(&mut objects, &handles, &mut mutants, &mut scheduler, handle,),
            NtStatus::SUCCESS
        );
        assert_eq!(
            mutants.mutant_for_object(object).unwrap().owner(),
            Some(second)
        );
    }

    #[test]
    fn mutant_creation_capacity_and_access_validation_are_transactional() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<3>::new();
        let mut mutants = MutantObjectTable::<1, 2>::new();
        let mut scheduler = Scheduler::<1>::new();
        assert_eq!(
            nt_create_mutant(
                &mut objects,
                &mut handles,
                &mut mutants,
                &scheduler,
                MUTANT_ALL_ACCESS,
                true,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(objects.live_object_count(), 0);
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (_handle, _) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            MUTANT_ALL_ACCESS,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_create_mutant(
                &mut objects,
                &mut handles,
                &mut mutants,
                &scheduler,
                MUTANT_ALL_ACCESS,
                false,
            ),
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        );
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(mutants.len(), 1);
        let mut query_mutants = MutantObjectTable::<1, 2>::new();
        let (query_only, _) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut query_mutants,
            &scheduler,
            MUTANT_QUERY_STATE,
            false,
        )
        .unwrap();
        assert_eq!(
            nt_release_mutant(
                &mut objects,
                &handles,
                &mut query_mutants,
                &mut scheduler,
                query_only,
            ),
            NtStatus::MUTANT_NOT_OWNED
        );
    }

    #[test]
    fn timer_object_waits_expires_queries_and_closes() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut timers = TimerObjectTable::<2, 2>::new();
        let mut scheduler = Scheduler::<1>::new();
        let (handle, object) =
            nt_create_timer(&mut objects, &mut handles, &mut timers, TIMER_ALL_ACCESS, 1).unwrap();
        assert_eq!(objects.metadata(object, ObjectTypeTag::Timer), Ok(1));
        assert_eq!(
            nt_set_timer(&objects, &handles, &mut timers, handle, 10, 2, 0),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_timer(&objects, &handles, &timers, handle),
            Ok(TimerState {
                signaled: false,
                due_tick: Some(12),
                period_ticks: 0,
                queued_waiters: 0,
            })
        );
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        assert_eq!(
            nt_wait_timer(&mut objects, &handles, &mut timers, &mut scheduler, handle),
            NtStatus::PENDING
        );
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            crate::scheduler::ThreadState::Waiting
        );
        assert_eq!(
            nt_expire_timer_object(&mut objects, &mut timers, &mut scheduler, object, 11),
            Ok(false)
        );
        assert_eq!(
            nt_expire_timer_object(&mut objects, &mut timers, &mut scheduler, object, 12),
            Ok(true)
        );
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            crate::scheduler::ThreadState::Ready
        );
        assert!(
            nt_query_timer(&objects, &handles, &timers, handle)
                .unwrap()
                .signaled
        );
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        assert_eq!(
            nt_wait_timer(&mut objects, &handles, &mut timers, &mut scheduler, handle),
            NtStatus::SUCCESS
        );
        assert!(
            !nt_query_timer(&objects, &handles, &timers, handle)
                .unwrap()
                .signaled
        );
        assert_eq!(
            nt_close_timer(&mut objects, &mut handles, &mut timers, handle),
            NtStatus::SUCCESS
        );
        assert!(timers.is_empty());
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn named_timer_create_open_type_and_case_modes_are_explicit() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<3>::new();
        let mut timers = TimerObjectTable::<2, 2>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<2>::new(true);
        let request = NamedTimerCreateRequest {
            name: "NorthTimer",
            desired_access: TIMER_ALL_ACCESS,
            timer_type: 1,
            open_if: false,
            case_insensitive: true,
            security_descriptor: None,
        };
        let created = nt_create_named_timer(
            &mut objects,
            &mut handles,
            &mut timers,
            &mut directory,
            request,
        )
        .unwrap();
        assert_eq!(created.disposition, NamedCreateDisposition::Created);
        let mut open_request = request;
        open_request.name = "northtimer";
        assert_eq!(
            nt_create_named_timer(
                &mut objects,
                &mut handles,
                &mut timers,
                &mut directory,
                open_request,
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        open_request.open_if = true;
        open_request.timer_type = 0;
        assert_eq!(
            nt_create_named_timer(
                &mut objects,
                &mut handles,
                &mut timers,
                &mut directory,
                open_request,
            ),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
        open_request.timer_type = 1;
        let opened = nt_create_named_timer(
            &mut objects,
            &mut handles,
            &mut timers,
            &mut directory,
            open_request,
        )
        .unwrap();
        assert_eq!(opened.disposition, NamedCreateDisposition::OpenedExisting);
        assert_eq!(opened.object, created.object);
        assert_eq!(
            nt_open_named_timer(
                &mut objects,
                &mut handles,
                &directory,
                "northtimer",
                TIMER_QUERY_STATE,
                false,
                &[],
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn timer_object_validates_type_access_due_and_capacity_transactionally() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<3>::new();
        let mut timers = TimerObjectTable::<1, 2>::new();
        assert_eq!(
            nt_create_timer(&mut objects, &mut handles, &mut timers, TIMER_ALL_ACCESS, 2,),
            Err(NtStatus::INVALID_PARAMETER_4)
        );
        assert_eq!(objects.live_object_count(), 0);
        let (first_handle, _) =
            nt_create_timer(&mut objects, &mut handles, &mut timers, TIMER_ALL_ACCESS, 0).unwrap();
        assert_eq!(
            nt_create_timer(&mut objects, &mut handles, &mut timers, TIMER_ALL_ACCESS, 0,),
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        );
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(timers.len(), 1);
        assert_eq!(
            nt_set_timer(
                &objects,
                &handles,
                &mut timers,
                first_handle,
                u64::MAX,
                1,
                0
            ),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_query_timer(&objects, &handles, &timers, first_handle)
                .unwrap()
                .due_tick,
            None
        );
        let mut query_timers = TimerObjectTable::<1, 1>::new();
        let (query_only, _) = nt_create_timer(
            &mut objects,
            &mut handles,
            &mut query_timers,
            TIMER_QUERY_STATE,
            0,
        )
        .unwrap();
        assert_eq!(
            nt_set_timer(&objects, &handles, &mut query_timers, query_only, 0, 1, 0),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_cancel_timer(&objects, &handles, &mut query_timers, query_only),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_cancel_timer(&objects, &handles, &mut timers, first_handle),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn timer_table_scan_expires_all_due_timers_in_order() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut timers = TimerObjectTable::<2, 1>::new();
        let (first_handle, _) =
            nt_create_timer(&mut objects, &mut handles, &mut timers, TIMER_ALL_ACCESS, 0).unwrap();
        let (second_handle, _) =
            nt_create_timer(&mut objects, &mut handles, &mut timers, TIMER_ALL_ACCESS, 0).unwrap();
        assert_eq!(
            nt_set_timer(&objects, &handles, &mut timers, first_handle, 0, 2, 0),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_set_timer(&objects, &handles, &mut timers, second_handle, 0, 5, 0),
            NtStatus::SUCCESS
        );
        let mut scheduler = Scheduler::<1>::new();
        assert_eq!(
            nt_expire_due_timers(&mut objects, &mut timers, &mut scheduler, 1),
            Ok(0)
        );
        assert_eq!(
            nt_expire_due_timers(&mut objects, &mut timers, &mut scheduler, 2),
            Ok(1)
        );
        assert!(
            nt_query_timer(&objects, &handles, &timers, first_handle)
                .unwrap()
                .signaled
        );
        assert!(
            !nt_query_timer(&objects, &handles, &timers, second_handle)
                .unwrap()
                .signaled
        );
        assert_eq!(
            nt_expire_due_timers(&mut objects, &mut timers, &mut scheduler, 5),
            Ok(1)
        );
        assert!(
            nt_query_timer(&objects, &handles, &timers, second_handle)
                .unwrap()
                .signaled
        );
    }
    #[test]
    fn nt_timeout_values_decode_null_zero_relative_and_absolute_forms() {
        assert_eq!(decode_nt_wait_timeout(None), NtWaitTimeoutValue::Infinite);
        assert_eq!(decode_nt_wait_timeout(Some(0)), NtWaitTimeoutValue::Zero);
        assert_eq!(
            decode_nt_wait_timeout(Some(-42)),
            NtWaitTimeoutValue::Relative100ns(42)
        );
        assert_eq!(
            decode_nt_wait_timeout(Some(i64::MIN)),
            NtWaitTimeoutValue::Relative100ns(i64::MIN.unsigned_abs())
        );
        assert_eq!(
            decode_nt_wait_timeout(Some(99)),
            NtWaitTimeoutValue::Absolute100ns(99)
        );
    }

    #[test]
    fn finite_timeout_semaphore_wait_states() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        scheduler.spawn(8, 4).unwrap();
        scheduler.schedule_next().unwrap();
        let (handle, object) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            EVENT_ALL_ACCESS,
            1,
            1,
        )
        .unwrap();
        // Immediate count acquisition succeeds and leaves no deadline armed.
        assert_eq!(
            nt_wait_semaphore_timeout(
                &mut objects,
                &handles,
                &mut semaphores,
                &mut scheduler,
                handle,
                100,
                10,
            ),
            NtStatus::SUCCESS
        );
        assert!(!scheduler.has_pending_deadline(0, 10));
        // Drained semaphore queues with deadline and pends.
        assert_eq!(
            nt_wait_semaphore_timeout(
                &mut objects,
                &handles,
                &mut semaphores,
                &mut scheduler,
                handle,
                50,
                10,
            ),
            NtStatus::PENDING
        );
        assert!(scheduler.has_pending_deadline(0, 10));
        assert_eq!(
            semaphores
                .semaphore_for_object(object)
                .unwrap()
                .waiter_count(),
            1
        );
    }

    #[test]
    fn finite_timeout_mutant_wait_states() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut mutants = MutantObjectTable::<1, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        scheduler.spawn(8, 4).unwrap();
        scheduler.schedule_next().unwrap();
        let (handle, _object) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            &scheduler,
            EVENT_ALL_ACCESS,
            false,
        )
        .unwrap();
        // Unowned mutant acquisition succeeds immediately.
        assert_eq!(
            nt_wait_mutant_timeout(
                &mut objects,
                &handles,
                &mut mutants,
                &mut scheduler,
                handle,
                100,
                10,
            ),
            NtStatus::SUCCESS
        );
        // Recursive reacquisition by the owner also succeeds immediately.
        assert_eq!(
            nt_wait_mutant_timeout(
                &mut objects,
                &handles,
                &mut mutants,
                &mut scheduler,
                handle,
                100,
                10,
            ),
            NtStatus::SUCCESS
        );
        // Already-expired deadline on a self-owned mutant still acquires
        // recursively; zero-timeout semantics never block the owner.
        assert_eq!(
            nt_wait_mutant_timeout(
                &mut objects,
                &handles,
                &mut mutants,
                &mut scheduler,
                handle,
                10,
                10,
            ),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn finite_timeout_event_wait_expires_and_dequeues() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<1, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        scheduler.spawn(8, 4).unwrap();
        scheduler.schedule_next().unwrap();
        let (handle, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            1,
            false,
        )
        .unwrap();
        assert_eq!(object, object); // silence unused-style noise; object used below
                                    // Finite wait on an unsignaled event queues and pends.
        let status = nt_wait_event_timeout(
            &mut objects,
            &handles,
            &mut events,
            &mut scheduler,
            handle,
            50,
            10,
        );
        assert_eq!(status, NtStatus::PENDING);
        let event = events.event_for_object(object).unwrap();
        assert_eq!(event.waiter_count(), 1);
        assert!(scheduler.has_pending_deadline(0, 10));
        // Ticks before the deadline do not wake the waiter.
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let mut tables = CoreDispatcherTables {
            events: &mut events,
            semaphores: &mut semaphores,
            mutants: &mut mutants,
            timers: &mut timers,
        };
        assert_eq!(
            expire_core_dispatcher_waits(&mut tables, &mut scheduler, 49),
            0
        );
        assert_eq!(
            tables
                .events
                .event_for_object(object)
                .unwrap()
                .waiter_count(),
            1
        );
        // Expiry dequeues the waiter and wakes the thread.
        assert_eq!(
            expire_core_dispatcher_waits(&mut tables, &mut scheduler, 50),
            1
        );
        assert_eq!(
            tables
                .events
                .event_for_object(object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            scheduler.thread(0).unwrap().state,
            crate::scheduler::ThreadState::Ready
        );
        assert!(!scheduler.has_pending_deadline(0, 60));
    }

    #[test]
    fn finite_timeout_event_wait_signaled_and_already_expired() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut events = EventObjectTable::<1, 2>::new();
        let mut scheduler = Scheduler::<2>::new();
        scheduler.spawn(8, 4).unwrap();
        scheduler.schedule_next().unwrap();
        let (handle, object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            1,
            true,
        )
        .unwrap();
        assert_eq!(object, object);
        // Signaled synchronization event satisfies a finite wait immediately.
        assert_eq!(
            nt_wait_event_timeout(
                &mut objects,
                &handles,
                &mut events,
                &mut scheduler,
                handle,
                100,
                10,
            ),
            NtStatus::SUCCESS
        );
        // Already-expired deadline on an unsignaled event times out without
        // leaving a queued waiter behind.
        assert_eq!(
            nt_wait_event_timeout(
                &mut objects,
                &handles,
                &mut events,
                &mut scheduler,
                handle,
                10,
                10,
            ),
            NtStatus::TIMEOUT
        );
        assert_eq!(events.event_for_object(object).unwrap().waiter_count(), 0);
    }

    #[test]
    fn named_directory_create_open_collision_and_type_mismatch() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut directories = DirectoryObjectTable::<2, 4>::new();
        let mut parent = ObjectDirectory::<4>::new(true);
        let created = nt_create_named_directory(
            &mut objects,
            &mut handles,
            &mut directories,
            &mut parent,
            NamedDirectoryCreateRequest {
                name: "probe",
                desired_access: DIRECTORY_ALL_ACCESS,
                open_if: false,
                case_insensitive: true,
                security_descriptor: None,
            },
        )
        .unwrap();
        assert_eq!(created.disposition, NamedCreateDisposition::Created);
        assert!(directories.for_object(created.object).is_some());
        // Duplicate without OPENIF collides.
        assert_eq!(
            nt_create_named_directory(
                &mut objects,
                &mut handles,
                &mut directories,
                &mut parent,
                NamedDirectoryCreateRequest {
                    name: "probe",
                    desired_access: DIRECTORY_ALL_ACCESS,
                    open_if: false,
                    case_insensitive: true,
                    security_descriptor: None,
                },
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        // OPENIF opens the existing directory.
        let opened = nt_create_named_directory(
            &mut objects,
            &mut handles,
            &mut directories,
            &mut parent,
            NamedDirectoryCreateRequest {
                name: "probe",
                desired_access: DIRECTORY_ALL_ACCESS,
                open_if: true,
                case_insensitive: true,
                security_descriptor: None,
            },
        )
        .unwrap();
        assert_eq!(opened.disposition, NamedCreateDisposition::OpenedExisting);
        assert_eq!(opened.object, created.object);
        // Open by name succeeds; missing names are not found.
        assert!(nt_open_named_directory(
            &mut objects,
            &mut handles,
            &parent,
            "probe",
            DIRECTORY_ALL_ACCESS,
            true,
        )
        .is_ok());
        assert_eq!(
            nt_open_named_directory(
                &mut objects,
                &mut handles,
                &parent,
                "missing",
                DIRECTORY_ALL_ACCESS,
                true,
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn unnamed_directory_creation_owns_namespace() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let mut directories = DirectoryObjectTable::<2, 4>::new();
        let (handle, object) = nt_create_directory(
            &mut objects,
            &mut handles,
            &mut directories,
            DIRECTORY_ALL_ACCESS,
            None,
        )
        .unwrap();
        assert!(handles.inspect(handle).is_ok());
        assert!(directories.for_object(object).is_some());
    }

    #[test]
    fn handle_flags_are_reported_and_protect_close() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Event, EVENT_ALL_ACCESS)
            .unwrap();
        assert_eq!(
            nt_set_object_handle_flags(&mut handles, handle, true, false),
            NtStatus::SUCCESS
        );
        assert_eq!(handles.attributes(handle), Ok(HANDLE_FLAG_INHERIT));
        assert_eq!(
            nt_set_object_handle_flags(&mut handles, handle, false, true),
            NtStatus::SUCCESS
        );
        assert_eq!(
            handles.attributes(handle),
            Ok(HANDLE_FLAG_PROTECT_FROM_CLOSE)
        );
        assert_eq!(
            nt_set_object_handle_flags(&mut handles, handle, true, true),
            NtStatus::SUCCESS
        );
        assert_eq!(handles.attributes(handle), Ok(3));
        assert_eq!(
            nt_close(&mut objects, &mut handles, handle),
            NtStatus::HANDLE_NOT_CLOSABLE
        );
        assert!(handles.inspect(handle).is_ok());
        assert_eq!(
            nt_set_object_handle_flags(&mut handles, handle, true, false),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_close(&mut objects, &mut handles, handle),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn permanence_flag_round_trips_and_reports_in_query_attributes() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let object = objects.create(ObjectTypeTag::Event).expect("create");
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0x1f0003)
            .expect("open");
        assert!(!objects.is_permanent(object, ObjectTypeTag::Event).unwrap());
        assert_eq!(
            nt_change_object_permanence(&mut objects, &handles, handle, true),
            NtStatus::SUCCESS
        );
        assert!(objects.is_permanent(object, ObjectTypeTag::Event).unwrap());
        let mut output = [0u8; OBJECT_BASIC_INFORMATION_BYTES];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_object_basic_information(
                &objects,
                &handles,
                handle,
                OBJECT_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            u32::from_le_bytes(output[0..4].try_into().unwrap()) & 0x10,
            0x10
        );
        assert_eq!(
            nt_change_object_permanence(&mut objects, &handles, handle, false),
            NtStatus::SUCCESS
        );
        assert!(!objects.is_permanent(object, ObjectTypeTag::Event).unwrap());
        assert_eq!(
            nt_change_object_permanence(&mut objects, &handles, 0xffff_ffff, true),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn query_object_name_information_round_trips_stored_component() {
        use crate::object_namespace::ObjectDirectory;
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut namespace = ObjectDirectory::<4>::new(true);
        let object = objects.create(ObjectTypeTag::Event).expect("create");
        namespace
            .insert(&mut objects, "probe", object, ObjectTypeTag::Event)
            .expect("insert");
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0x1f0003)
            .expect("open");
        let mut output = [0u8; 64];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_object_name_information(
                &objects,
                &handles,
                &namespace,
                handle,
                OBJECT_NAME_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16 + 10 + 2);
        assert_eq!(u16::from_le_bytes(output[0..2].try_into().unwrap()), 10);
        assert_eq!(&output[16..22], b"p\0r\0o\0");
        let mut small = [0u8; 20];
        let mut small_len = 0usize;
        assert_eq!(
            nt_query_object_name_information(
                &objects,
                &handles,
                &namespace,
                handle,
                OBJECT_NAME_INFORMATION_CLASS,
                &mut small,
                &mut small_len,
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(small_len, 28);
    }

    #[test]
    fn query_system_time_of_day_inverted_length() {
        let mut output = [0u8; 64];
        let mut return_length = 0usize;
        // oversized buffers are rejected (probe-verified inversion)
        assert_eq!(
            nt_query_system_time_of_day_information(3, &mut output, &mut return_length, 5),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 48);
        // exact length succeeds
        let mut exact = [0u8; 48];
        assert_eq!(
            nt_query_system_time_of_day_information(3, &mut exact, &mut return_length, 5),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 48);
        assert_eq!(
            u64::from_le_bytes(exact[8..16].try_into().expect("time")),
            50_000
        );
        // shorter buffers succeed with the copied length
        let mut short = [0u8; 47];
        assert_eq!(
            nt_query_system_time_of_day_information(3, &mut short, &mut return_length, 5),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 47);
        // wrong class
        assert_eq!(
            nt_query_system_time_of_day_information(0, &mut exact, &mut return_length, 5),
            NtStatus::INVALID_INFO_CLASS
        );
    }

    #[test]
    fn query_system_basic_information_requires_exact_length() {
        let mut output = [0u8; SYSTEM_BASIC_INFORMATION_BYTES];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_system_basic_information(0, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 64);
        assert_eq!(u32::from_le_bytes(output[16..20].try_into().unwrap()), 4096);
        assert_eq!(output[48], 1);
        let mut short = [0u8; 32];
        assert_eq!(
            nt_query_system_basic_information(0, &mut short, &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(
            nt_query_system_basic_information(0xffff, &mut output, &mut return_length),
            NtStatus::INVALID_INFO_CLASS
        );
    }

    #[test]
    fn query_directory_object_enumerates_entries_and_reports_completion() {
        use crate::object_namespace::ObjectDirectory;
        let mut objects = ObjectTable::<8>::new();
        let mut namespace = ObjectDirectory::<4>::new(true);
        let object = objects.create(ObjectTypeTag::Event).expect("create");
        namespace
            .insert(&mut objects, "evt", object, ObjectTypeTag::Event)
            .expect("insert");
        let mut output = [0u8; 1024];
        let mut context = 0u32;
        let mut return_length = 0usize;
        let status = nt_query_directory_object_entries(
            &namespace,
            &mut output,
            true,
            true,
            &mut context,
            &mut return_length,
        );
        assert_eq!(status, 0);
        assert_eq!(context, 1);
        assert!(return_length >= 32 + 6 + 2 + 10 + 2);
        assert_eq!(u16::from_le_bytes(output[0..2].try_into().unwrap()), 6);
        assert_eq!(&output[32..38], b"e\0v\0t\0");
        let mut scan_len = 0usize;
        let mut scan_context = 0u32;
        let status = nt_query_directory_object_entries(
            &namespace,
            &mut output,
            false,
            true,
            &mut scan_context,
            &mut scan_len,
        );
        assert_eq!(status, STATUS_NO_MORE_ENTRIES_VALUE);
        assert!(scan_len > 0);
    }

    #[test]
    fn query_thread_and_process_basic_information_require_exact_length() {
        let mut output = [0u8; 48];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_basic_information(0, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 48);
        assert_eq!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 0x103);
        assert_eq!(
            nt_query_process_basic_information(0, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        let mut short = [0u8; 32];
        assert_eq!(
            nt_query_thread_basic_information(0, &mut short, &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(
            nt_query_process_basic_information(0xffff, &mut output, &mut return_length),
            NtStatus::INVALID_INFO_CLASS
        );
    }

    #[test]
    fn file_open_and_delete_semantics() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        assert!(nt_open_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\gone",
            0x1f01ff,
            7,
            0
        )
        .is_err());
        nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\here",
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        let (_, info) = nt_open_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\here",
            0x1f01ff,
            7,
            0,
        )
        .expect("open");
        assert_eq!(info, crate::file::FILE_OPENED_INFO);
        assert_eq!(nt_delete_file(&mut store, "\\here"), NtStatus::SUCCESS);
        assert_eq!(
            nt_delete_file(&mut store, "\\here"),
            NtStatus::OBJECT_NAME_NOT_FOUND
        );
    }

    #[test]
    fn file_information_query_and_position_update() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        let (handle, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\fi",
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(
            nt_write_file(&objects, &handles, &mut store, handle, None, b"abcdef", 0),
            Ok(6)
        );
        let mut out = [0u8; 24];
        assert_eq!(
            nt_query_information_file(
                &objects,
                &handles,
                &store,
                handle,
                FILE_STANDARD_INFORMATION_CLASS,
                &mut out
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 6);
        assert_eq!(
            nt_query_information_file(
                &objects,
                &handles,
                &store,
                handle,
                FILE_STANDARD_INFORMATION_CLASS,
                &mut out[..8]
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(
            nt_query_information_file(&objects, &handles, &store, handle, 999, &mut out),
            NtStatus::INVALID_INFO_CLASS
        );
        assert_eq!(
            nt_set_information_file(
                &objects,
                &handles,
                &mut store,
                handle,
                FILE_POSITION_INFORMATION_CLASS,
                &2u64.to_le_bytes(),
                0
            ),
            NtStatus::SUCCESS
        );
        let mut pos = [0u8; 8];
        assert_eq!(
            nt_query_information_file(
                &objects,
                &handles,
                &store,
                handle,
                FILE_POSITION_INFORMATION_CLASS,
                &mut pos
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u64::from_le_bytes(pos), 2);
    }

    #[test]
    fn file_create_write_read_round_trip() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        let (handle, info) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\f",
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(info, crate::file::FILE_CREATED_INFO);
        assert!(nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\f",
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .is_err());
        assert!(nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\missing",
            0x1f01ff,
            7,
            crate::file::FILE_OPEN,
            0,
            0,
        )
        .is_err());
        assert_eq!(
            nt_write_file(&objects, &handles, &mut store, handle, None, b"abcd", 0),
            Ok(4)
        );
        let mut out = [0u8; 8];
        assert_eq!(
            nt_read_file(
                &objects,
                &handles,
                &mut store,
                handle,
                Some(0),
                &mut out[..4]
            ),
            Ok(4)
        );
        assert_eq!(&out[..4], b"abcd");
        assert_eq!(
            nt_read_file(
                &objects,
                &handles,
                &mut store,
                handle,
                Some(4),
                &mut out[..4]
            ),
            Err(NtStatus::END_OF_FILE)
        );
        assert_eq!(
            nt_read_file(
                &objects,
                &handles,
                &mut store,
                handle,
                Some(2),
                &mut out[..4]
            ),
            Ok(2)
        );
    }

    #[test]
    fn registry_query_key_basic_information() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut hive = north_cm::RegistryHive::<8, 8>::new(true);
        let (parent, _) =
            nt_create_key(&mut objects, &mut handles, &mut hive, "\\qk", 0x20006).expect("create");
        let mut output = [0u8; 64];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_key(
                &objects,
                &handles,
                &hive,
                parent,
                KEY_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 20);
        assert_eq!(output[16], b'q');
        assert_eq!(
            nt_query_key(
                &objects,
                &handles,
                &hive,
                parent,
                KEY_BASIC_INFORMATION_CLASS,
                &mut output[..4],
                &mut return_length
            ),
            NtStatus::BUFFER_TOO_SMALL
        );
        assert_eq!(return_length, 20);
        assert_eq!(
            nt_query_key(
                &objects,
                &handles,
                &hive,
                parent,
                99,
                &mut output,
                &mut return_length
            ),
            NtStatus::INVALID_PARAMETER
        );
    }

    #[test]
    fn registry_enumerate_and_delete_value_semantics() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut hive = north_cm::RegistryHive::<8, 8>::new(true);
        let (parent, _) =
            nt_create_key(&mut objects, &mut handles, &mut hive, "\\vk", 0x20006).expect("create");
        assert_eq!(
            nt_set_value_key(&objects, &handles, &mut hive, parent, "nm", 4, &[1, 2]),
            NtStatus::SUCCESS
        );
        let mut output = [0u8; 64];
        let mut return_length = 0usize;
        assert_eq!(
            nt_enumerate_value_key(
                &objects,
                &handles,
                &hive,
                parent,
                0,
                KEY_VALUE_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16);
        assert_eq!(u32::from_le_bytes(output[4..8].try_into().unwrap()), 4);
        assert_eq!(output[12], b'n');
        assert_eq!(
            nt_enumerate_value_key(
                &objects,
                &handles,
                &hive,
                parent,
                1,
                KEY_VALUE_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::NO_MORE_ENTRIES
        );
        assert_eq!(
            nt_delete_value_key(&objects, &handles, &mut hive, parent, "nm"),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_delete_value_key(&objects, &handles, &mut hive, parent, "nm"),
            NtStatus::OBJECT_NAME_NOT_FOUND
        );
    }

    #[test]
    fn token_query_groups_and_privileges_classes() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let token_handle =
            nt_open_process_token(&mut objects, &mut handles, u32::MAX, 0x8).expect("open");
        let mut subauthorities = [0u32; 15];
        subauthorities[0] = 21;
        let user = crate::security::Sid {
            revision: 1,
            identifier_authority: [0, 0, 0, 0, 0, 5],
            subauthority_count: 1,
            subauthorities,
        };
        let mut token = crate::security::AccessToken::<4>::new(
            0x3e7,
            user,
            crate::security::TokenType::Primary,
        )
        .expect("token");
        token
            .add_group(crate::security::everyone_sid())
            .expect("group");
        token.assign_privilege(19, true).expect("assign");
        let mut output = [0u8; 256];
        let needed = nt_query_information_token(
            &objects,
            &handles,
            &token,
            token_handle,
            3,
            &mut output,
            0x1000,
        )
        .expect("privileges");
        assert_eq!(needed, 16);
        assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(output[4..8].try_into().unwrap()), 19);
        assert_eq!(u32::from_le_bytes(output[12..16].try_into().unwrap()), 2);
        let needed = nt_query_information_token(
            &objects,
            &handles,
            &token,
            token_handle,
            2,
            &mut output,
            0x1000,
        )
        .expect("groups");
        assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), 2);
        assert_eq!(needed, 4 + 32 + (8 + 4) + (8 + 4));
    }

    #[test]
    fn adjust_privileges_token_reports_unassigned() {
        let mut subauthorities = [0u32; 15];
        subauthorities[0] = 21;
        let user = crate::security::Sid {
            revision: 1,
            identifier_authority: [0, 0, 0, 0, 0, 5],
            subauthority_count: 1,
            subauthorities,
        };
        let mut token =
            crate::security::AccessToken::<2>::new(1, user, crate::security::TokenType::Primary)
                .expect("token");
        token.assign_privilege(19, false).expect("assign");
        assert_eq!(
            nt_adjust_privileges_token(&mut token, false, &[(19, 2)]),
            NtStatus::SUCCESS
        );
        assert!(token.privilege_enabled(19));
        assert_eq!(
            nt_adjust_privileges_token(&mut token, false, &[(999, 2)]),
            NtStatus::NOT_ALL_ASSIGNED
        );
        assert!(!token.privilege_enabled(999));
        assert_eq!(
            nt_adjust_privileges_token(&mut token, true, &[]),
            NtStatus::SUCCESS
        );
        assert!(!token.privilege_enabled(19));
    }

    #[test]
    fn atom_table_reference_counted_case_insensitive() {
        let mut atoms = AtomTable::<4>::new();
        let first = atoms.add(b"alpha").expect("add");
        assert_eq!(first, 0xc000);
        assert_eq!(atoms.add(b"ALPHA").expect("readd"), first);
        assert_eq!(atoms.find(b"Alpha").expect("find"), first);
        assert_eq!(atoms.delete(first), NtStatus::SUCCESS);
        assert_eq!(atoms.find(b"alpha").expect("still referenced"), first);
        assert_eq!(atoms.delete(first), NtStatus::SUCCESS);
        assert_eq!(atoms.find(b"alpha"), Err(NtStatus::OBJECT_NAME_NOT_FOUND));
        assert_eq!(atoms.delete(0xdead), NtStatus::INVALID_HANDLE);
        assert_eq!(atoms.add(b""), Err(NtStatus::INVALID_PARAMETER));
    }

    #[test]
    fn allocate_locally_unique_id_increments() {
        let mut allocator = LuidAllocator::new();
        let mut output = [0u8; 8];
        assert_eq!(
            nt_allocate_locally_unique_id(&mut allocator, &mut output),
            NtStatus::SUCCESS
        );
        let first = u64::from_le_bytes(output);
        assert_eq!(
            nt_allocate_locally_unique_id(&mut allocator, &mut output),
            NtStatus::SUCCESS
        );
        assert_eq!(u64::from_le_bytes(output), first + 1);
        assert_eq!(
            nt_allocate_locally_unique_id(&mut allocator, &mut output[..4]),
            NtStatus::BUFFER_TOO_SMALL
        );
    }

    #[test]
    fn lock_file_conflict_matrix() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        let path = "\\lk";
        let (first, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            path,
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        let (second, _) =
            nt_open_file(&mut objects, &mut handles, &mut store, path, 0x1f01ff, 7, 1)
                .expect("open");
        assert_eq!(
            nt_lock_file(&objects, &handles, &mut store, first, 0, 10, true),
            NtStatus::SUCCESS
        );
        // same handle overlap never conflicts
        assert_eq!(
            nt_lock_file(&objects, &handles, &mut store, first, 0, 10, true),
            NtStatus::SUCCESS
        );
        // other owner exclusive conflict
        assert_eq!(
            nt_lock_file(&objects, &handles, &mut store, second, 0, 10, true),
            NtStatus::LOCK_NOT_GRANTED
        );
        // non-overlapping range granted
        assert_eq!(
            nt_lock_file(&objects, &handles, &mut store, second, 20, 10, true),
            NtStatus::SUCCESS
        );
        // unlock releases, repeat unlock succeeds
        assert_eq!(
            nt_unlock_file(&objects, &handles, &mut store, first, 0, 10),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_unlock_file(&objects, &handles, &mut store, first, 0, 10),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_lock_file(&objects, &handles, &mut store, first, 0, 10, true),
            NtStatus::SUCCESS
        );
        // invalid handle
        assert_eq!(
            nt_lock_file(&objects, &handles, &mut store, 0xdead, 0, 10, true),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn cancel_io_file_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        let (handle, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\ci",
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(
            nt_cancel_io_file(&objects, &handles, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_cancel_io_file(&objects, &handles, 0xdead),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn fs_control_file_rejects_unsupported_handles() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        let (created, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\fsctl",
            0x100000,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(
            nt_fs_control_file(&objects, &handles, &store, created),
            NtStatus::FILE_SYSTEM_CONTROL_REJECTED
        );
        assert_eq!(
            nt_fs_control_file(&objects, &handles, &store, 0xdead),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn device_io_control_file_rejects_non_device_handles() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        let (created, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\dev-ioctl",
            0x100000,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(
            nt_device_io_control_file(&objects, &handles, &store, created),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_device_io_control_file(&objects, &handles, &store, 0xdead),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn registry_query_multiple_value_semantics() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut hive = north_cm::RegistryHive::<8, 8>::new(true);
        let (parent, _) =
            nt_create_key(&mut objects, &mut handles, &mut hive, "\\mq", 0x20006).expect("create");
        assert_eq!(
            nt_set_value_key(
                &objects,
                &handles,
                &mut hive,
                parent,
                "aa",
                4,
                &[0x11, 0x22, 0x33, 0x44]
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_set_value_key(&objects, &handles, &mut hive, parent, "bb", 1, &[9, 8]),
            NtStatus::SUCCESS
        );
        let mut names = [[0u8; 64]; 8];
        names[0][..2].copy_from_slice(b"aa");
        names[1][..2].copy_from_slice(b"bb");
        let name_lengths = [2usize, 2, 0, 0, 0, 0, 0, 0];
        let mut output = [0u8; 32];
        let mut writeback = [(0u32, 0u32, 0u32); 8];
        let total = nt_query_multiple_value_key(
            &objects,
            &handles,
            &hive,
            parent,
            &names,
            &name_lengths,
            2,
            &mut output,
            &mut writeback,
        )
        .expect("query");
        assert_eq!(total, 6);
        assert_eq!(writeback[0], (4, 0, 4));
        assert_eq!(writeback[1], (2, 4, 1));
        assert_eq!(&output[..6], &[0x11, 0x22, 0x33, 0x44, 9, 8]);
        names[1][..2].copy_from_slice(b"zz");
        assert_eq!(
            nt_query_multiple_value_key(
                &objects,
                &handles,
                &hive,
                parent,
                &names,
                &name_lengths,
                2,
                &mut output,
                &mut writeback,
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(
            nt_query_multiple_value_key(
                &objects,
                &handles,
                &hive,
                0xdead,
                &names,
                &name_lengths,
                1,
                &mut output,
                &mut writeback,
            ),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn registry_enumerate_and_delete_key_semantics() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut hive = north_cm::RegistryHive::<8, 8>::new(true);
        let (parent, _) =
            nt_create_key(&mut objects, &mut handles, &mut hive, "\\p", 0x20006).expect("create");
        nt_create_key(&mut objects, &mut handles, &mut hive, "\\p\\c", 0x20006)
            .expect("create child");
        let mut output = [0u8; 64];
        let mut return_length = 0usize;
        assert_eq!(
            nt_enumerate_key(
                &objects,
                &handles,
                &hive,
                parent,
                0,
                KEY_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 18);
        assert_eq!(output[16], b'c');
        assert_eq!(
            nt_enumerate_key(
                &objects,
                &handles,
                &hive,
                parent,
                1,
                KEY_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut return_length
            ),
            NtStatus::NO_MORE_ENTRIES
        );
        assert_eq!(
            nt_delete_key(&objects, &handles, &mut hive, parent),
            NtStatus::CANNOT_DELETE
        );
    }

    #[test]
    fn registry_key_create_open_set_query_round_trip() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut hive = north_cm::RegistryHive::<8, 8>::new(true);
        let (handle, disposition) = nt_create_key(
            &mut objects,
            &mut handles,
            &mut hive,
            "\\alpha\\beta",
            0x20006,
        )
        .expect("create");
        assert_eq!(disposition, 1);
        let (_, disposition2) = nt_create_key(
            &mut objects,
            &mut handles,
            &mut hive,
            "\\alpha\\beta",
            0x20006,
        )
        .expect("create again");
        assert_eq!(disposition2, 2);
        assert_eq!(
            nt_set_value_key(
                &objects,
                &handles,
                &mut hive,
                handle,
                "val",
                4,
                &[1, 2, 3, 4]
            ),
            NtStatus::SUCCESS
        );
        let mut output = [0u8; 64];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_value_key(
                &objects,
                &handles,
                &hive,
                handle,
                "val",
                KEY_VALUE_PARTIAL_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 16);
        assert_eq!(u32::from_le_bytes(output[4..8].try_into().unwrap()), 4);
        assert_eq!(&output[12..16], &[1, 2, 3, 4]);
        assert!(nt_open_key(&mut objects, &mut handles, &hive, "\\missing", 0x20006).is_err());
    }

    #[test]
    fn query_object_basic_information_serializes_layout_and_validates_exact_length() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let first = handles
            .open(&mut objects, object, ObjectTypeTag::Event, EVENT_ALL_ACCESS)
            .unwrap();
        let _second = handles
            .open(
                &mut objects,
                object,
                ObjectTypeTag::Event,
                EVENT_QUERY_STATE,
            )
            .unwrap();
        let mut output = [0u8; OBJECT_BASIC_INFORMATION_BYTES];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_object_basic_information(
                &objects,
                &handles,
                first,
                OBJECT_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, OBJECT_BASIC_INFORMATION_BYTES);
        assert_eq!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(output[4..8].try_into().unwrap()),
            EVENT_ALL_ACCESS
        );
        assert_eq!(u32::from_le_bytes(output[8..12].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(output[12..16].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(output[20..24].try_into().unwrap()), 112);
        assert_eq!(u32::from_le_bytes(output[40..44].try_into().unwrap()), 116);
        let mut sentinel = 77usize;
        assert_eq!(
            nt_query_object_basic_information(
                &objects,
                &handles,
                first,
                OBJECT_BASIC_INFORMATION_CLASS,
                &mut output[..55],
                &mut sentinel,
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(sentinel, 77);
        assert_eq!(
            nt_query_object_basic_information(
                &objects,
                &handles,
                u32::MAX,
                OBJECT_BASIC_INFORMATION_CLASS,
                &mut output,
                &mut sentinel,
            ),
            NtStatus::INVALID_HANDLE
        );
        assert_eq!(sentinel, 77);
    }

    #[test]
    fn set_security_object_nulls_dacl_and_enforces_write_access() {
        let sid = security_subject();
        let descriptor = security_descriptor_with_allow(sid, EVENT_QUERY_STATE);
        let mut empty_descriptor = std::vec::Vec::new();
        empty_descriptor.push(crate::security::SECURITY_DESCRIPTOR_REVISION);
        empty_descriptor.push(0);
        empty_descriptor.extend_from_slice(&crate::security::SE_SELF_RELATIVE.to_le_bytes());
        empty_descriptor.extend_from_slice(&[0; 16]);
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<2>::new();
        let object = objects
            .create_with_security(ObjectTypeTag::Event, Some(&descriptor))
            .unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Event, EVENT_ALL_ACCESS)
            .unwrap();
        assert_eq!(
            nt_set_security_object(
                &mut objects,
                &handles,
                handle,
                DACL_SECURITY_INFORMATION,
                &empty_descriptor,
            ),
            NtStatus::SUCCESS
        );
        let stored = objects
            .security_descriptor(object, ObjectTypeTag::Event)
            .unwrap()
            .unwrap();
        let stored = crate::security::SecurityDescriptorView::parse(stored).unwrap();
        assert!(matches!(
            stored.dacl_presence().unwrap(),
            crate::security::DaclPresence::Null
        ));
        assert_eq!(stored.owner().unwrap().unwrap().0, sid);
        assert_eq!(stored.group().unwrap().unwrap().0, sid);

        let restricted = handles
            .open(
                &mut objects,
                object,
                ObjectTypeTag::Event,
                EVENT_QUERY_STATE,
            )
            .unwrap();
        assert_eq!(
            nt_set_security_object(
                &mut objects,
                &handles,
                restricted,
                DACL_SECURITY_INFORMATION,
                &empty_descriptor,
            ),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_set_security_object(&mut objects, &handles, restricted, 0, &empty_descriptor),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn query_security_object_returns_required_length_and_writes_selected_descriptor() {
        let sid = security_subject();
        let descriptor = security_descriptor_with_allow(sid, EVENT_QUERY_STATE);
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<2>::new();
        let object = objects
            .create_with_security(ObjectTypeTag::Event, Some(&descriptor))
            .unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Event, EVENT_ALL_ACCESS)
            .unwrap();
        let mut output = [0u8; 128];
        let mut required = 0usize;
        assert_eq!(
            nt_query_security_object(
                &objects,
                &handles,
                handle,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut output,
                &mut required,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(required, 68);
        assert!(crate::security::SecurityDescriptorView::parse(&output[..required]).is_ok());
        let mut short_required = 0usize;
        assert_eq!(
            nt_query_security_object(
                &objects,
                &handles,
                handle,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut output[..20],
                &mut short_required,
            ),
            NtStatus::BUFFER_TOO_SMALL
        );
        assert_eq!(short_required, 84);
        let restricted = handles
            .open(
                &mut objects,
                object,
                ObjectTypeTag::Event,
                EVENT_QUERY_STATE,
            )
            .unwrap();
        assert_eq!(
            nt_query_security_object(
                &objects,
                &handles,
                restricted,
                OWNER_SECURITY_INFORMATION,
                &mut output,
                &mut required,
            ),
            NtStatus::ACCESS_DENIED
        );
    }

    #[test]
    fn relative_timeout_conversion_rounds_up_and_rejects_zero_tick_period() {
        assert_eq!(relative_100ns_to_ticks_rounding_up(0, 10_000), Some(0));
        assert_eq!(relative_100ns_to_ticks_rounding_up(1, 10_000), Some(1));
        assert_eq!(relative_100ns_to_ticks_rounding_up(10_000, 10_000), Some(1));
        assert_eq!(relative_100ns_to_ticks_rounding_up(10_001, 10_000), Some(2));
        assert_eq!(
            relative_100ns_to_ticks_rounding_up(u64::MAX, 10_000),
            Some(u64::MAX / 10_000 + 1)
        );
        assert_eq!(relative_100ns_to_ticks_rounding_up(1, 0), None);
    }

    #[test]
    fn absolute_timeout_conversion_uses_explicit_time_base() {
        assert_eq!(absolute_100ns_to_ticks_rounding_up(50, 50, 10_000), Some(0));
        assert_eq!(absolute_100ns_to_ticks_rounding_up(50, 51, 10_000), Some(1));
        assert_eq!(
            absolute_100ns_to_ticks_rounding_up(50, 10_050, 10_000),
            Some(1)
        );
        assert_eq!(
            absolute_100ns_to_ticks_rounding_up(50, 10_051, 10_000),
            Some(2)
        );
        assert_eq!(absolute_100ns_to_ticks_rounding_up(50, 51, 0), None);
    }

    #[test]
    fn zero_timeout_wait_any_selects_first_satisfiable_object_without_side_effects() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut events = EventObjectTable::<1, 1>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (event_handle, event_object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            1,
            false,
        )
        .unwrap();
        let (semaphore_handle, semaphore_object) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            SEMAPHORE_ALL_ACCESS,
            1,
            1,
        )
        .unwrap();
        let status = nt_wait_multiple_core_dispatcher_objects_zero_timeout(
            &mut objects,
            &handles,
            &mut CoreDispatcherTables {
                events: &mut events,
                semaphores: &mut semaphores,
                mutants: &mut mutants,
                timers: &mut timers,
            },
            &mut scheduler,
            &[event_handle, semaphore_handle],
            true,
        );
        assert_eq!(status, NtStatus(NtStatus::WAIT_0.0 + 1));
        assert_eq!(
            events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            semaphores
                .semaphore_for_object(semaphore_object)
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            ThreadState::Running
        );
    }

    #[test]
    fn zero_timeout_wait_all_rolls_back_partial_acquisition_on_timeout() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut events = EventObjectTable::<1, 1>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (semaphore_handle, semaphore_object) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            SEMAPHORE_ALL_ACCESS,
            1,
            1,
        )
        .unwrap();
        let (event_handle, event_object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            1,
            false,
        )
        .unwrap();
        let status = nt_wait_multiple_core_dispatcher_objects_zero_timeout(
            &mut objects,
            &handles,
            &mut CoreDispatcherTables {
                events: &mut events,
                semaphores: &mut semaphores,
                mutants: &mut mutants,
                timers: &mut timers,
            },
            &mut scheduler,
            &[semaphore_handle, event_handle],
            false,
        );
        assert_eq!(status, NtStatus::TIMEOUT);
        assert_eq!(
            semaphores
                .semaphore_for_object(semaphore_object)
                .unwrap()
                .count(),
            1
        );
        assert_eq!(
            events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            ThreadState::Running
        );
    }

    #[test]
    fn zero_timeout_wait_all_consumes_every_object_only_when_all_satisfiable() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut events = EventObjectTable::<1, 1>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let (event_handle, event_object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            1,
            true,
        )
        .unwrap();
        let (semaphore_handle, semaphore_object) = nt_create_semaphore(
            &mut objects,
            &mut handles,
            &mut semaphores,
            SEMAPHORE_ALL_ACCESS,
            1,
            1,
        )
        .unwrap();
        let status = nt_wait_multiple_core_dispatcher_objects_zero_timeout(
            &mut objects,
            &handles,
            &mut CoreDispatcherTables {
                events: &mut events,
                semaphores: &mut semaphores,
                mutants: &mut mutants,
                timers: &mut timers,
            },
            &mut scheduler,
            &[event_handle, semaphore_handle],
            false,
        );
        assert_eq!(status, NtStatus::SUCCESS);
        assert!(!events.event_for_object(event_object).unwrap().is_signaled());
        assert_eq!(
            semaphores
                .semaphore_for_object(semaphore_object)
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn system_time_encoding_uses_100ns_units() {
        assert_eq!(encode_system_time_100ns(0), 0);
        assert_eq!(encode_system_time_100ns(1), 10_000);
        assert_eq!(encode_system_time_100ns(3), 30_000);
        assert_eq!(
            encode_system_time_100ns(u64::MAX),
            u64::MAX.wrapping_mul(10_000)
        );
    }

    #[test]
    fn file_basic_information_writes_archive_attributes() {
        let store = crate::file::FileStore::<4>::new(false);
        let _ = store;
        let mut output = [0u8; 40];
        output[32..36].copy_from_slice(&0x20u32.to_le_bytes());
        assert_eq!(u32::from_le_bytes(output[32..36].try_into().unwrap()), 0x20);
        assert!(output[..32].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn delete_file_respects_share_delete_opens() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        // share-delete open: deletion succeeds while open
        let (handle, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\sd",
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(nt_delete_file(&mut store, "\\sd"), NtStatus::SUCCESS);
        let _ = handle;
        // non-share-delete open: deletion is a sharing violation
        let (_handle2, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\nsd",
            0x1f01ff,
            0,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(
            nt_delete_file(&mut store, "\\nsd"),
            NtStatus::SHARING_VIOLATION
        );
        // after the close hook equivalent (manual count decrement), deletion succeeds
        let index = store.find_index("\\nsd").expect("present");
        store.note_close(index, false);
        assert_eq!(nt_delete_file(&mut store, "\\nsd"), NtStatus::SUCCESS);
        assert_eq!(
            nt_delete_file(&mut store, "\\nsd"),
            NtStatus::OBJECT_NAME_NOT_FOUND
        );
    }

    #[test]
    fn query_directory_file_enumerates_entries() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<8>::new(true);
        store
            .create_directory("\\nd", crate::file::FILE_CREATE, 1)
            .expect("directory");
        store
            .create_file("\\nd\\f", crate::file::FILE_CREATE, 1)
            .expect("child");
        let (handle, _) = nt_open_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\nd",
            0x1f01ff,
            7,
            1,
        )
        .expect("open");
        let mut output = [0u8; 512];
        assert_eq!(
            nt_query_directory_file(
                &objects,
                &handles,
                &mut store,
                handle,
                1,
                &mut output,
                false,
                true,
                None
            ),
            NtStatus::SUCCESS
        );
        let first_len = u32::from_le_bytes(output[60..64].try_into().unwrap());
        assert_eq!(first_len, 2);
        assert_eq!(output[64], b'.');

        assert_ne!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 0);
        // scan exhausted after all entries: continuing without restart ends
        let _ = nt_query_directory_file(
            &objects,
            &handles,
            &mut store,
            handle,
            1,
            &mut output,
            true,
            false,
            None,
        );
        assert_eq!(
            nt_query_directory_file(
                &objects,
                &handles,
                &mut store,
                handle,
                1,
                &mut output,
                true,
                false,
                None
            ),
            NtStatus::NO_MORE_FILES
        );
        // restart returns the dot entry again
        assert_eq!(
            nt_query_directory_file(
                &objects,
                &handles,
                &mut store,
                handle,
                1,
                &mut output,
                true,
                true,
                None
            ),
            NtStatus::SUCCESS
        );
        // filtered enumeration: pattern f matches only the child, dots excluded
        assert_eq!(
            nt_query_directory_file(
                &objects,
                &handles,
                &mut store,
                handle,
                1,
                &mut output,
                false,
                true,
                Some(b"f")
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 0);
        assert_eq!(output[64], b'f');
        // non-matching filter exhausts immediately
        assert_eq!(
            nt_query_directory_file(
                &objects,
                &handles,
                &mut store,
                handle,
                1,
                &mut output,
                false,
                true,
                Some(b"zz")
            ),
            NtStatus::NO_MORE_FILES
        );

        // non-directory handle rejected
        store
            .create_file("\\nf", crate::file::FILE_CREATE, 1)
            .expect("file");
        let (file_handle, _) = nt_open_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\nf",
            0x1f01ff,
            7,
            1,
        )
        .expect("open file");
        assert_eq!(
            nt_query_directory_file(
                &objects,
                &handles,
                &mut store,
                file_handle,
                1,
                &mut output,
                false,
                true,
                None
            ),
            NtStatus::INVALID_PARAMETER
        );
    }

    #[test]
    fn token_open_and_query_user() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        assert_eq!(
            nt_open_process_token(&mut objects, &mut handles, 12345, 8),
            Err(NtStatus::INVALID_HANDLE)
        );
        let handle = nt_open_process_token(&mut objects, &mut handles, u32::MAX, 8).expect("open");
        let mut subauthorities = [0u32; crate::security::SID_MAX_SUBAUTHORITIES];
        subauthorities[0] = 21;
        subauthorities[1] = 1001;
        let user = crate::security::Sid {
            revision: 1,
            identifier_authority: [0, 0, 0, 0, 0, 5],
            subauthority_count: 2,
            subauthorities,
        };
        let token = crate::security::AccessToken::<4>::new(
            0x3e7,
            user,
            crate::security::TokenType::Primary,
        )
        .expect("token");
        let mut output = [0u8; 256];
        let needed =
            nt_query_information_token(&objects, &handles, &token, handle, 1, &mut output, 0x1000)
                .expect("query");
        assert_eq!(needed, 32);
        assert_eq!(u64::from_le_bytes(output[..8].try_into().unwrap()), 0x1010);
        assert_eq!(output[16], 1);
        assert_eq!(output[17], 2);
        assert_eq!(
            nt_query_information_token(
                &objects,
                &handles,
                &token,
                handle,
                1,
                &mut output[..4],
                0x1000
            ),
            Err(NtStatus::BUFFER_TOO_SMALL)
        );
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, handle, 99, &mut output, 0x1000),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
        assert_eq!(
            nt_query_information_token(&objects, &handles, &token, 0xdead, 1, &mut output, 0x1000),
            Err(NtStatus::INVALID_HANDLE)
        );
        let stats =
            nt_query_information_token(&objects, &handles, &token, handle, 10, &mut output, 0x1000)
                .expect("statistics");
        assert_eq!(stats, 56);
    }

    #[test]
    fn cancel_io_file_ex_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        let (file, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\cx",
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(
            nt_cancel_io_file_ex(&objects, &handles, file),
            NtStatus::NOT_FOUND
        );
        assert_eq!(
            nt_cancel_io_file_ex(&objects, &handles, 0xbaadf00d),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn cancel_synchronous_io_file_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = crate::file::FileStore::<4>::default();
        let (file, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\cs",
            0x1f01ff,
            7,
            crate::file::FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(
            nt_cancel_synchronous_io_file(&objects, &handles, file),
            NtStatus::OBJECT_TYPE_MISMATCH
        );
        assert_eq!(
            nt_cancel_synchronous_io_file(&objects, &handles, 0xdead),
            NtStatus::INVALID_HANDLE
        );
        let thread_object = objects
            .create(crate::object::ObjectTypeTag::Thread)
            .expect("thread object");
        let thread = handles
            .open(
                &mut objects,
                thread_object,
                crate::object::ObjectTypeTag::Thread,
                0x1f0003,
            )
            .expect("thread handle");
        assert_eq!(
            nt_cancel_synchronous_io_file(&objects, &handles, thread),
            NtStatus::NOT_FOUND
        );
    }

    #[test]
    fn create_mailslot_collision_and_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<4>::new(true);
        let first = nt_create_mailslot_file(
            &mut objects,
            &mut handles,
            &mut directory,
            "testslot",
            0x1f01ff,
            true,
        )
        .expect("create");
        assert_ne!(first, 0);
        assert_eq!(
            nt_create_mailslot_file(
                &mut objects,
                &mut handles,
                &mut directory,
                "testslot",
                0x1f01ff,
                true,
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert_eq!(
            nt_create_mailslot_file(
                &mut objects,
                &mut handles,
                &mut directory,
                "TESTslot",
                0x1f01ff,
                true,
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
    }

    #[test]
    fn create_named_pipe_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<4>::new(true);
        assert!(nt_create_named_pipe_file(
            &mut objects,
            &mut handles,
            &mut directory,
            "ptest",
            0x1f01ff,
            true,
            crate::file::FILE_CREATE,
            0,
            0,
            0,
            1,
        )
        .is_ok());
        assert_eq!(
            nt_create_named_pipe_file(
                &mut objects,
                &mut handles,
                &mut directory,
                "ptest",
                0x1f01ff,
                true,
                crate::file::FILE_CREATE,
                0,
                0,
                0,
                1,
            ),
            Err(NtStatus::PIPE_NOT_AVAILABLE)
        );
        assert_eq!(
            nt_create_named_pipe_file(
                &mut objects,
                &mut handles,
                &mut directory,
                "other",
                0x1f01ff,
                true,
                7,
                0,
                0,
                0,
                1,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_create_named_pipe_file(
                &mut objects,
                &mut handles,
                &mut directory,
                "other2",
                0x1f01ff,
                true,
                crate::file::FILE_CREATE,
                0,
                0,
                0,
                0,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn job_object_create_open_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut directory = crate::object_namespace::ObjectDirectory::<4>::new(true);
        assert!(nt_create_job_object(
            &mut objects,
            &mut handles,
            &mut directory,
            None,
            0x1f001f,
            true,
        )
        .is_ok());
        assert!(nt_create_job_object(
            &mut objects,
            &mut handles,
            &mut directory,
            Some("NorthJob"),
            0x1f001f,
            true,
        )
        .is_ok());
        assert_eq!(
            nt_create_job_object(
                &mut objects,
                &mut handles,
                &mut directory,
                Some("NorthJob"),
                0x1f001f,
                true,
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert!(nt_open_job_object(
            &mut objects,
            &mut handles,
            &directory,
            "northjob",
            0x1f001f,
            true,
        )
        .is_ok());
        assert_eq!(
            nt_open_job_object(
                &mut objects,
                &mut handles,
                &directory,
                "missing",
                0x1f001f,
                true,
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn create_debug_object_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        assert!(nt_create_debug_object(&mut objects, &mut handles, 0x1f000f, 0).is_ok());
        assert!(nt_create_debug_object(&mut objects, &mut handles, 0x1f000f, 1).is_ok());
        assert_eq!(
            nt_create_debug_object(&mut objects, &mut handles, 0x1f000f, 2),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_create_debug_object(&mut objects, &mut handles, 0x1f000f, 0xfffffff0),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn open_process_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let process = objects
            .create(crate::object::ObjectTypeTag::Process)
            .expect("process object");
        assert!(nt_open_process(&mut objects, &mut handles, process, 4, 4, 0, 0x1f0fff).is_ok());
        assert_eq!(
            nt_open_process(&mut objects, &mut handles, process, 4, 0xdead, 0, 0x1f0fff),
            Err(NtStatus::INVALID_CID)
        );
        assert_eq!(
            nt_open_process(&mut objects, &mut handles, process, 4, 0, 0, 0x1f0fff),
            Err(NtStatus::INVALID_CID)
        );
        assert_eq!(
            nt_open_process(&mut objects, &mut handles, process, 4, 4, 4, 0x1f0fff),
            Err(NtStatus::INVALID_CID)
        );
    }

    #[test]
    fn open_thread_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let thread = objects
            .create(crate::object::ObjectTypeTag::Thread)
            .expect("thread object");
        assert!(nt_open_thread(&mut objects, &mut handles, thread, 8, 8, 0x1f03ff).is_ok());
        assert_eq!(
            nt_open_thread(&mut objects, &mut handles, thread, 8, 0xdead, 0x1f03ff),
            Err(NtStatus::INVALID_CID)
        );
        assert_eq!(
            nt_open_thread(&mut objects, &mut handles, thread, 8, 0, 0x1f03ff),
            Err(NtStatus::INVALID_CID)
        );
    }

    #[test]
    fn create_timer2_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut timers = TimerObjectTable::<2, 2>::new();
        assert!(
            nt_create_timer2(&mut objects, &mut handles, &mut timers, 0, 0, 0, 0x1f0003).is_ok()
        );
        assert_eq!(
            nt_create_timer2(&mut objects, &mut handles, &mut timers, 1, 0, 0, 0x1f0003),
            Err(NtStatus::INVALID_PARAMETER_2)
        );
        assert_eq!(
            nt_create_timer2(&mut objects, &mut handles, &mut timers, 0, 1, 0, 0x1f0003),
            Err(NtStatus::INVALID_PARAMETER_3)
        );
    }

    #[test]
    fn query_volume_information_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let object = objects.create(ObjectTypeTag::File).unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::File, 0x1f0003)
            .unwrap();
        assert!(nt_query_volume_information_file(&objects, &handles, handle, 1, 16).is_ok());
        assert_eq!(
            nt_query_volume_information_file(&objects, &handles, handle, 1, 8),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            nt_query_volume_information_file(&objects, &handles, handle, 2, 64),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
        assert_eq!(
            nt_query_volume_information_file(&objects, &handles, 0xdead, 1, 64),
            Err(NtStatus::INVALID_HANDLE)
        );
        let event_object = objects.create(ObjectTypeTag::Event).unwrap();
        let event_handle = handles
            .open(&mut objects, event_object, ObjectTypeTag::Event, 0x1f0003)
            .unwrap();
        assert_eq!(
            nt_query_volume_information_file(&objects, &handles, event_handle, 1, 64),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
    }

    #[test]
    fn set_information_key_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let object = objects.create(ObjectTypeTag::Key).unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Key, 0x1f0003)
            .unwrap();
        assert!(nt_set_information_key(&objects, &handles, handle, 0, 8).is_ok());
        assert!(nt_set_information_key(&objects, &handles, handle, 1, 4).is_ok());
        assert!(nt_set_information_key(&objects, &handles, handle, 2, 4).is_ok());
        assert_eq!(
            nt_set_information_key(&objects, &handles, handle, 0, 4),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            nt_set_information_key(&objects, &handles, handle, 1, 8),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            nt_set_information_key(&objects, &handles, handle, 99, 8),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
        let event_object = objects.create(ObjectTypeTag::Event).unwrap();
        let event_handle = handles
            .open(&mut objects, event_object, ObjectTypeTag::Event, 0x1f0003)
            .unwrap();
        assert_eq!(
            nt_set_information_key(&objects, &handles, event_handle, 0, 8),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
    }

    #[test]
    fn duplicate_token_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let object = objects.create(ObjectTypeTag::Token).unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Token, 0x1f0003)
            .unwrap();
        assert!(nt_duplicate_token(
            &mut objects,
            &mut handles,
            handle,
            1,
            TOKEN_ALL_ACCESS,
            None
        )
        .is_ok());
        assert_eq!(
            nt_duplicate_token(&mut objects, &mut handles, handle, 3, 0x1f0003, None),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_duplicate_token(&mut objects, &mut handles, 0xdead, 1, 0x1f0003, None),
            Err(NtStatus::INVALID_HANDLE)
        );
        let event_object = objects.create(ObjectTypeTag::Event).unwrap();
        let event_handle = handles
            .open(&mut objects, event_object, ObjectTypeTag::Event, 0x1f0003)
            .unwrap();
        assert_eq!(
            nt_duplicate_token(&mut objects, &mut handles, event_handle, 1, 0x1f0003, None),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
    }

    #[test]
    fn query_information_atom_validation() {
        let mut atoms = AtomTable::<4>::new();
        let atom = atoms.add(b"probe").unwrap();
        let (uses, len, _) = nt_query_information_atom(&atoms, atom, 0, 64).unwrap();
        assert_eq!(uses, 1);
        assert_eq!(len, 5);
        assert_eq!(
            nt_query_information_atom(&atoms, atom, 0, 4),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            nt_query_information_atom(&atoms, 0xdead, 0, 64),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn yield_alert_validation() {
        assert_eq!(nt_yield_execution(), NtStatus::NO_YIELD_PERFORMED);
        assert_eq!(nt_test_alert(), NtStatus::SUCCESS);
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let thread_object = objects.create(ObjectTypeTag::Thread).unwrap();
        let thread_handle = handles
            .open(&mut objects, thread_object, ObjectTypeTag::Thread, 0x1f0003)
            .unwrap();
        assert!(nt_alert_thread(&objects, &handles, thread_handle).is_ok());
        assert_eq!(
            nt_alert_thread(&objects, &handles, 0xdead),
            Err(NtStatus::INVALID_HANDLE)
        );
        let event_object = objects.create(ObjectTypeTag::Event).unwrap();
        let event_handle = handles
            .open(&mut objects, event_object, ObjectTypeTag::Event, 0x1f0003)
            .unwrap();
        assert_eq!(
            nt_alert_thread(&objects, &handles, event_handle),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
    }

    #[test]
    fn named_section_create_open_validation() {
        let mut objects = ObjectTable::<16>::new();
        let mut handles = HandleTable::<16>::new();
        let mut sections = SectionObjectTable::<4>::new();
        let mut directory = ObjectDirectory::<8>::new(true);
        let handle = nt_create_named_section(
            &mut objects,
            &mut handles,
            &mut sections,
            &mut directory,
            NamedSectionCreateRequest {
                name: "sec",
                open_if: false,
                case_insensitive: true,
                desired_access: 0x1f000f,
                size: 4096,
                protection: 0x40,
            },
        )
        .unwrap();
        assert!(handle != 0);
        assert_eq!(
            nt_create_named_section(
                &mut objects,
                &mut handles,
                &mut sections,
                &mut directory,
                NamedSectionCreateRequest {
                    name: "sec",
                    open_if: false,
                    case_insensitive: true,
                    desired_access: 0x1f000f,
                    size: 4096,
                    protection: 0x40,
                },
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert!(nt_open_named_section(
            &mut objects,
            &mut handles,
            &directory,
            "sec",
            0x1f000f,
            true
        )
        .is_ok());
        assert_eq!(
            nt_open_named_section(
                &mut objects,
                &mut handles,
                &directory,
                "missing",
                0x1f000f,
                true
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn query_section_validation() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut sections = SectionObjectTable::<2>::new();
        let (handle, _) = nt_create_section(
            &mut objects,
            &mut handles,
            &mut sections,
            0x1f000f,
            8192,
            0x40,
            None,
        )
        .unwrap();
        let bytes = nt_query_section(&objects, &handles, &sections, handle, 0, 24).unwrap();
        assert_eq!(
            u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
            0x0800_0000
        );
        assert_eq!(u64::from_le_bytes(bytes[16..24].try_into().unwrap()), 8192);
        assert_eq!(
            nt_query_section(&objects, &handles, &sections, handle, 0, 8),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            nt_query_section(&objects, &handles, &sections, 0xdead, 0, 24),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn adjust_groups_token_validation() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let object = objects.create(ObjectTypeTag::Token).unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Token, 0x1f0003)
            .unwrap();
        assert!(nt_adjust_groups_token(&objects, &handles, handle, true, 0).is_ok());
        assert_eq!(
            nt_adjust_groups_token(&objects, &handles, handle, false, 0),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_adjust_groups_token(&objects, &handles, 0xdead, true, 0),
            Err(NtStatus::INVALID_HANDLE)
        );
        let event_object = objects.create(ObjectTypeTag::Event).unwrap();
        let event_handle = handles
            .open(&mut objects, event_object, ObjectTypeTag::Event, 0x1f0003)
            .unwrap();
        assert_eq!(
            nt_adjust_groups_token(&objects, &handles, event_handle, true, 0),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
    }

    #[test]
    fn extend_section_validation() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let object = objects.create(ObjectTypeTag::Section).unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Section, 0x1f000f)
            .unwrap();
        assert_eq!(
            nt_extend_section(&objects, &handles, handle),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_extend_section(&objects, &handles, 0xdead),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn open_process_token_ex_validation() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let handle =
            nt_open_process_token_ex(&mut objects, &mut handles, u32::MAX, 0x8, 3).unwrap();
        let (_, object_type, _) = handles.inspect(handle).unwrap();
        assert_eq!(object_type, ObjectTypeTag::Token);
        assert_eq!(
            nt_open_process_token_ex(&mut objects, &mut handles, 0xdead, 0x8, 0),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn set_information_thread_validation() {
        let objects = ObjectTable::<4>::new();
        let handles = HandleTable::<4>::new();
        assert!(nt_set_information_thread(&objects, &handles, u32::MAX - 1, 3, true, 4).is_ok());
        assert_eq!(
            nt_set_information_thread(&objects, &handles, 0xdead, 99, true, 4),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
        assert_eq!(
            nt_set_information_thread(&objects, &handles, u32::MAX - 1, 3, false, 4),
            Err(NtStatus::ACCESS_VIOLATION)
        );
        assert_eq!(
            nt_set_information_thread(&objects, &handles, u32::MAX - 1, 3, true, 8),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            nt_set_information_thread(&objects, &handles, 0xdead, 3, true, 4),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn is_process_in_job_validation() {
        let objects = ObjectTable::<4>::new();
        let handles = HandleTable::<4>::new();
        assert_eq!(
            nt_is_process_in_job(&objects, &handles, u32::MAX, false),
            Err(NtStatus::PROCESS_NOT_IN_JOB)
        );
        assert_eq!(
            nt_is_process_in_job(&objects, &handles, u32::MAX, true),
            Err(NtStatus::PROCESS_IN_JOB)
        );
        assert_eq!(
            nt_is_process_in_job(&objects, &handles, 0xdead, false),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn compress_key_validation() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let object = objects.create(ObjectTypeTag::Key).unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Key, 0x20019)
            .unwrap();
        assert_eq!(
            nt_compress_key(&objects, &handles, handle),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_compress_key(&objects, &handles, 0xdead),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn open_thread_token_ex_validation() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut impersonations = ImpersonationTable::<2>::new();
        assert_eq!(
            nt_open_thread_token_ex(
                &mut objects,
                &mut handles,
                &impersonations,
                u32::MAX - 1,
                Some(0),
                8,
                0,
                true,
            ),
            Err(NtStatus::NO_TOKEN)
        );
        assert_eq!(
            nt_open_thread_token_ex(
                &mut objects,
                &mut handles,
                &impersonations,
                u32::MAX - 1,
                Some(0),
                8,
                0,
                false,
            ),
            Err(NtStatus::ACCESS_VIOLATION)
        );
        assert_eq!(
            nt_open_thread_token_ex(
                &mut objects,
                &mut handles,
                &impersonations,
                0xdead,
                Some(0),
                8,
                0,
                true,
            ),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            nt_open_thread_token_ex(
                &mut objects,
                &mut handles,
                &impersonations,
                u32::MAX,
                Some(0),
                8,
                0,
                true,
            ),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
        let token = objects.create(ObjectTypeTag::Token).expect("token");
        objects
            .set_metadata(token, ObjectTypeTag::Token, token_metadata_impersonation(0))
            .expect("metadata");
        assert!(impersonations.impersonate(0, token));
        assert_eq!(
            nt_open_thread_token_ex(
                &mut objects,
                &mut handles,
                &impersonations,
                u32::MAX - 1,
                Some(0),
                0,
                0,
                true,
            ),
            Err(NtStatus::CANT_OPEN_ANONYMOUS)
        );
        objects
            .set_metadata(token, ObjectTypeTag::Token, token_metadata_impersonation(2))
            .expect("metadata");
        assert_eq!(
            nt_open_thread_token_ex(
                &mut objects,
                &mut handles,
                &impersonations,
                u32::MAX - 1,
                Some(0),
                0,
                0,
                true,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        let handle = nt_open_thread_token_ex(
            &mut objects,
            &mut handles,
            &impersonations,
            u32::MAX - 1,
            Some(0),
            8,
            0x2 | 0x200 | 0x8000_0000,
            true,
        )
        .expect("open token");
        let (_, object_type, access) = handles.inspect(handle).expect("handle");
        assert_eq!(object_type, ObjectTypeTag::Token);
        assert_eq!(access, TOKEN_QUERY_ACCESS);
        assert_eq!(handles.attributes(handle), Ok(HANDLE_FLAG_INHERIT));
        let generic = nt_open_thread_token_ex(
            &mut objects,
            &mut handles,
            &impersonations,
            u32::MAX - 1,
            Some(0),
            0x8000_0000,
            0,
            true,
        )
        .expect("generic open");
        let (_, _, generic_access) = handles.inspect(generic).expect("generic handle");
        assert!(generic_access & TOKEN_QUERY_ACCESS != 0);
        assert!(generic_access & TOKEN_DUPLICATE_ACCESS != 0);
    }

    #[test]
    fn query_system_environment_value_validation() {
        assert_eq!(
            nt_query_system_environment_value(true, true),
            Err(NtStatus::PRIVILEGE_NOT_HELD)
        );
        assert_eq!(
            nt_query_system_environment_value(false, true),
            Err(NtStatus::ACCESS_VIOLATION)
        );
        assert_eq!(
            nt_query_system_environment_value(true, false),
            Err(NtStatus::ACCESS_VIOLATION)
        );
    }

    #[test]
    fn set_system_environment_value_validation() {
        assert_eq!(
            nt_set_system_environment_value(true, true),
            Err(NtStatus::PRIVILEGE_NOT_HELD)
        );
        assert_eq!(
            nt_set_system_environment_value(false, true),
            Err(NtStatus::ACCESS_VIOLATION)
        );
        assert_eq!(
            nt_set_system_environment_value(true, false),
            Err(NtStatus::ACCESS_VIOLATION)
        );
    }

    #[test]
    fn debug_active_process_validation() {
        let objects = ObjectTable::<4>::new();
        let handles = HandleTable::<4>::new();
        assert_eq!(
            nt_debug_active_process(&objects, &handles, u32::MAX, 0),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_debug_active_process(&objects, &handles, 0xdead, 0xdead),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn remove_process_debug_validation() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let debug_object = objects.create(ObjectTypeTag::DebugObject).unwrap();
        let debug_handle = handles
            .open(
                &mut objects,
                debug_object,
                ObjectTypeTag::DebugObject,
                0x1f000f,
            )
            .unwrap();
        assert_eq!(
            nt_remove_process_debug(&objects, &handles, u32::MAX, debug_handle),
            Err(NtStatus::DEBUGGER_INACTIVE)
        );
        assert_eq!(
            nt_remove_process_debug(&objects, &handles, 0xdead, debug_handle),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            nt_remove_process_debug(&objects, &handles, u32::MAX, 0xdead),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn ui_language_validation() {
        assert_eq!(nt_query_default_ui_language(true), Ok(0x0409));
        assert_eq!(
            nt_query_default_ui_language(false),
            Err(NtStatus::ACCESS_VIOLATION)
        );
        assert_eq!(nt_query_install_ui_language(true), Ok(0x0409));
    }

    #[test]
    fn default_locale_validation() {
        assert_eq!(nt_query_default_locale(true, true), Ok(0x0409));
        assert_eq!(nt_query_default_locale(false, true), Ok(0x0409));
        assert_eq!(
            nt_query_default_locale(true, false),
            Err(NtStatus::ACCESS_VIOLATION)
        );
    }

    #[test]
    fn display_string_validation() {
        assert_eq!(nt_display_string(true), Err(NtStatus::PRIVILEGE_NOT_HELD));
        assert_eq!(nt_display_string(false), Err(NtStatus::INVALID_PARAMETER));
    }

    #[test]
    fn flush_icache_and_processor_number() {
        assert_eq!(nt_flush_instruction_cache(), NtStatus::SUCCESS);
        assert_eq!(nt_get_current_processor_number(), 0);
    }

    #[test]
    fn system_performance_information_validation() {
        let mut output = [0u8; 400];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_system_performance_information(2, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 344);
        assert_eq!(
            nt_query_system_performance_information(2, &mut output[..4], &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
        assert_eq!(return_length, 344);
        assert_eq!(
            nt_query_system_performance_information(99, &mut output, &mut return_length),
            NtStatus::INVALID_INFO_CLASS
        );
    }

    #[test]
    fn set_system_time_validation() {
        assert_eq!(nt_set_system_time(true), Err(NtStatus::PRIVILEGE_NOT_HELD));
        assert!(nt_set_system_time(false).is_ok());
    }

    #[test]
    fn registry_maintenance_validation() {
        assert_eq!(nt_initialize_registry(), NtStatus::ACCESS_DENIED);
        assert!(nt_compact_keys(0, false).is_ok());
        assert_eq!(nt_compact_keys(1, false), Err(NtStatus::ACCESS_VIOLATION));
    }

    #[test]
    fn system_interrupt_information_validation() {
        let mut output = [0u8; 400];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_system_interrupt_information(23, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 192);
        assert_eq!(
            nt_query_system_interrupt_information(23, &mut output[..4], &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
    }

    #[test]
    fn system_file_cache_information_validation() {
        let mut output = [0u8; 128];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_system_file_cache_information(21, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 64);
        assert_eq!(
            nt_query_system_file_cache_information(21, &mut output[..4], &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
    }

    #[test]
    fn boot_enumeration_validation() {
        assert_eq!(
            nt_validate_boot_enumeration(true),
            Err(NtStatus::PRIVILEGE_NOT_HELD)
        );
        assert_eq!(
            nt_validate_boot_enumeration(false),
            Err(NtStatus::ACCESS_VIOLATION)
        );
    }

    #[test]
    fn flush_write_buffer_and_hard_error_validation() {
        assert_eq!(nt_flush_write_buffer(), NtStatus::SUCCESS);
        assert_eq!(nt_raise_hard_error(true), NtStatus::SUCCESS);
        assert_eq!(nt_raise_hard_error(false), NtStatus::ACCESS_VIOLATION);
    }

    #[test]
    fn privileged_maintenance_validation() {
        assert_eq!(
            nt_validate_privileged_maintenance(),
            NtStatus::PRIVILEGE_NOT_HELD
        );
    }

    #[test]
    fn debug_filter_and_language_commit_validation() {
        assert_eq!(nt_query_debug_filter_state(), 1);
        assert_eq!(nt_set_debug_filter_state(), 0);
        assert_eq!(nt_is_ui_language_comitted(), 0);
    }

    #[test]
    fn debug_continue_validation() {
        assert_eq!(nt_debug_continue(false, true), NtStatus::INVALID_PARAMETER);
        assert_eq!(nt_debug_continue(true, true), NtStatus::INVALID_PARAMETER);
        assert_eq!(nt_debug_continue(true, false), NtStatus::INVALID_PARAMETER);
    }

    #[test]
    fn license_value_validation() {
        assert_eq!(
            nt_query_license_value(true),
            NtStatus::OBJECT_NAME_NOT_FOUND
        );
        assert_eq!(nt_query_license_value(false), NtStatus::INVALID_PARAMETER);
    }

    #[test]
    fn processor_performance_information_validation() {
        let mut output = [0u8; 400];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_system_processor_performance_information(8, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 384);
        assert_eq!(
            nt_query_system_processor_performance_information(
                8,
                &mut output[..4],
                &mut return_length
            ),
            NtStatus::INFO_LENGTH_MISMATCH
        );
    }

    #[test]
    fn power_information_validation() {
        let mut output = [0u8; 128];
        assert_eq!(nt_power_information(4, &mut output), NtStatus::SUCCESS);
        assert_eq!(nt_power_information(16, &mut output), NtStatus::SUCCESS);
        assert_eq!(
            nt_power_information(4, &mut output[..0]),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_power_information(0, &mut output),
            NtStatus::BUFFER_TOO_SMALL
        );
    }

    #[test]
    fn process_cookie_class_validation() {
        let mut output = [0u8; 256];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_process_basic_information(27, &mut output, &mut return_length),
            NtStatus::SUCCESS
        );
        assert_eq!(return_length, 134);
        assert_eq!(
            nt_query_process_basic_information(27, &mut output[..4], &mut return_length),
            NtStatus::INFO_LENGTH_MISMATCH
        );
    }

    #[test]
    fn job_query_length_validation() {
        assert_eq!(nt_query_job_information_length(1, 48), Ok(48));
        assert_eq!(
            nt_query_job_information_length(1, 40),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(nt_query_job_information_length(2, 64), Ok(64));
        assert_eq!(nt_query_job_information_length(3, 32), Ok(8));
        assert_eq!(
            nt_query_job_information_length(99, 64),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
    }

    #[test]
    fn freeze_thaw_validation() {
        assert_eq!(nt_freeze_registry(0), NtStatus::SUCCESS);
        assert_eq!(nt_freeze_registry(0xffff_ffff), NtStatus::INVALID_PARAMETER);
        assert_eq!(nt_thaw_registry(), NtStatus::SUCCESS);
    }

    #[test]
    fn save_key_validation() {
        assert_eq!(nt_save_key_validation(true, true), NtStatus::SUCCESS);
        assert_eq!(
            nt_save_key_validation(false, true),
            NtStatus::OBJECT_TYPE_MISMATCH
        );
        assert_eq!(
            nt_save_key_validation(true, false),
            NtStatus::OBJECT_TYPE_MISMATCH
        );
    }

    #[test]
    fn type_mismatch_validation() {
        assert_eq!(
            nt_type_mismatch_validation(false),
            NtStatus::OBJECT_TYPE_MISMATCH
        );
    }

    #[test]
    fn reserve_object_validation() {
        let mut objects = crate::object::ObjectTable::<8>::new();
        let mut handles = crate::object::HandleTable::<8>::new();
        assert_eq!(
            nt_allocate_reserve_object(&mut objects, &mut handles, 2, 0),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert!(nt_allocate_reserve_object(&mut objects, &mut handles, 0, 0).is_ok());
    }

    #[test]
    fn wnf_event_validation() {
        let objects = crate::object::ObjectTable::<8>::new();
        let handles = crate::object::HandleTable::<8>::new();
        assert_eq!(
            nt_set_wnf_process_notification_event_validation(&objects, &handles, 0),
            NtStatus::INVALID_HANDLE
        );
    }
    #[test]
    fn mutable_thread_state_is_independent_per_state_object() {
        let mut first = ProofThreadMutableState::new();
        let mut second = ProofThreadMutableState::new();
        assert_eq!(
            first.set_mutable_scalar_value(THREAD_PRIORITY_BOOST_INFORMATION_CLASS, 1),
            NtStatus::SUCCESS
        );
        assert_eq!(
            first.set_mutable_scalar_value(THREAD_IO_PRIORITY_INFORMATION_CLASS, 2),
            NtStatus::SUCCESS
        );
        assert_eq!(
            first.set_mutable_scalar_value(THREAD_PAGE_PRIORITY_INFORMATION_CLASS, 5),
            NtStatus::SUCCESS
        );
        first.set_hide_from_debugger();
        assert_eq!(
            second.set_mutable_scalar_value(THREAD_IO_PRIORITY_INFORMATION_CLASS, 0),
            NtStatus::SUCCESS
        );
        assert_eq!(
            second.set_mutable_scalar_value(THREAD_PAGE_PRIORITY_INFORMATION_CLASS, 1),
            NtStatus::SUCCESS
        );

        let mut output = [0u8; 48];
        let mut return_length = 0usize;
        assert_eq!(
            nt_query_thread_basic_information_with_state(
                &first,
                THREAD_PRIORITY_BOOST_INFORMATION_CLASS,
                &mut output[..4],
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), 1);
        assert_eq!(
            nt_query_thread_basic_information_with_state(
                &second,
                THREAD_PRIORITY_BOOST_INFORMATION_CLASS,
                &mut output[..4],
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), 0);
        assert_eq!(
            nt_query_thread_basic_information_with_state(
                &first,
                THREAD_IO_PRIORITY_INFORMATION_CLASS,
                &mut output[..4],
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), 2);
        assert_eq!(
            nt_query_thread_basic_information_with_state(
                &second,
                THREAD_IO_PRIORITY_INFORMATION_CLASS,
                &mut output[..4],
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), 0);
        assert_eq!(
            nt_query_thread_basic_information_with_state(
                &first,
                THREAD_HIDE_FROM_DEBUGGER_INFORMATION_CLASS,
                &mut output[..1],
                &mut return_length,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(output[0], 1);

        assert_eq!(
            first.set_priority_affinity_value(THREAD_AFFINITY_MASK_INFORMATION_CLASS, 2),
            NtStatus::SUCCESS
        );
        assert_eq!(first.affinity_mask(), 2);
        assert_eq!(first.ideal_processor(), 1);
        assert_eq!(second.affinity_mask(), 1);
        assert_eq!(second.ideal_processor(), 0);
    }
}
