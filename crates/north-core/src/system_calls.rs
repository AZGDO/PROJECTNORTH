// SPDX-License-Identifier: MIT OR Apache-2.0
//! Initial object-system syscall semantic foundation.
//!
//! These functions model narrow success/error behavior over PROJECTNORTH's
//! fixed-capacity object tables. They do not yet implement object attributes,
//! security validation, user-pointer probing, exact validation order, or full
//! NT syscall contracts.

use crate::object::{HandleTable, ObjectError, ObjectTable, ObjectTypeTag};
use crate::NtStatus;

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

pub const EVENT_QUERY_STATE: u32 = 0x0001;
pub const EVENT_MODIFY_STATE: u32 = 0x0002;
pub const EVENT_ALL_ACCESS: u32 = 0x001f_0003;

/// Create an unnamed event object and return its process-local handle and
/// backing object index. Naming, object attributes, security, and exact NT
/// validation order are outside this internal foundation.
pub fn nt_create_event<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    desired_access: u32,
    event_type: u32,
    initial_state: bool,
) -> Result<(u32, usize), NtStatus> {
    let decoded_type = EventType::from_raw(event_type).ok_or(NtStatus::INVALID_PARAMETER)?;
    let object = objects
        .create(ObjectTypeTag::Event)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let metadata = u64::from(initial_state)
        | (u64::from(matches!(decoded_type, EventType::Synchronization)) << 1);
    objects
        .set_metadata(object, ObjectTypeTag::Event, metadata)
        .map_err(|_| NtStatus::UNSUCCESSFUL)?;
    match handles.open(objects, object, ObjectTypeTag::Event, desired_access) {
        Ok(handle) => Ok((handle, object)),
        Err(error) => {
            let _ = objects.dereference(object, ObjectTypeTag::Event);
            Err(match error {
                ObjectError::HandleTableFull | ObjectError::TableFull => {
                    NtStatus::INSUFFICIENT_RESOURCES
                }
                ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
                _ => NtStatus::UNSUCCESSFUL,
            })
        }
    }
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
    match handles.close(objects, handle) {
        Ok(()) => NtStatus::SUCCESS,
        Err(
            ObjectError::InvalidHandle | ObjectError::TypeMismatch | ObjectError::InvalidObject,
        ) => NtStatus::INVALID_HANDLE,
        Err(_) => NtStatus::UNSUCCESSFUL,
    }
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

fn update_event_signaled<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    signaled: bool,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Event, EVENT_MODIFY_STATE) {
        Ok(object) => object,
        Err(error) => return event_status_error(error),
    };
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

/// Set an event's signaled state. This is a narrow internal semantic
/// foundation; waiter release and exact NtSetEvent output behavior remain missing.
pub fn nt_set_event<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> NtStatus {
    update_event_signaled(objects, handles, handle, true)
}

/// Clear an event's signaled state. This is a narrow internal semantic
/// foundation; exact synchronization-event consumption semantics remain missing.
pub fn nt_clear_event<const N: usize, const H: usize>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> NtStatus {
    update_event_signaled(objects, handles, handle, false)
}

/// Query narrow event state retained in backing-object metadata.
///
/// Returns `(event_type_is_synchronization, signaled)`. This models only the
/// internal proof state, not NT information-class serialization.
pub fn nt_query_event_state<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<(bool, bool), NtStatus> {
    let object = handles
        .resolve(handle, ObjectTypeTag::Event, EVENT_QUERY_STATE)
        .map_err(event_status_error)?;
    let metadata = objects
        .metadata(object, ObjectTypeTag::Event)
        .map_err(event_status_error)?;
    Ok(((metadata & 2) != 0, (metadata & 1) != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_event_returns_resolvable_generation_handle() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let (handle, object) =
            nt_create_event(&mut objects, &mut handles, EVENT_ALL_ACCESS, 0, false).unwrap();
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
        let (handle, _) =
            nt_create_event(&mut objects, &mut handles, EVENT_ALL_ACCESS, 0, false).unwrap();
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
        assert_eq!(
            nt_create_event(&mut objects, &mut handles, EVENT_ALL_ACCESS, 2, false),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn closed_event_releases_its_object_reference() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let (handle, object) =
            nt_create_event(&mut objects, &mut handles, EVENT_ALL_ACCESS, 0, false).unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        assert_eq!(
            nt_close(&mut objects, &mut handles, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
    }
    #[test]
    fn set_and_clear_event_update_signaled_metadata_and_validate_access() {
        let mut objects = ObjectTable::<3>::new();
        let mut handles = HandleTable::<3>::new();
        let (handle, object) =
            nt_create_event(&mut objects, &mut handles, EVENT_ALL_ACCESS, 0, false).unwrap();
        assert_eq!(
            nt_set_event(&mut objects, &handles, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Event).unwrap() & 1,
            1
        );
        assert_eq!(
            nt_clear_event(&mut objects, &handles, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            objects.metadata(object, ObjectTypeTag::Event).unwrap() & 1,
            0
        );
        let (query_only, _) =
            nt_create_event(&mut objects, &mut handles, EVENT_QUERY_STATE, 0, false).unwrap();
        assert_eq!(
            nt_set_event(&mut objects, &handles, query_only),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_set_event(&mut objects, &handles, 0xffff_ffff),
            NtStatus::INVALID_HANDLE
        );
    }
    #[test]
    fn query_event_state_requires_query_access_and_reports_metadata() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let (handle, _) =
            nt_create_event(&mut objects, &mut handles, EVENT_ALL_ACCESS, 1, false).unwrap();
        assert_eq!(
            nt_query_event_state(&objects, &handles, handle),
            Ok((true, false))
        );
        assert_eq!(
            nt_set_event(&mut objects, &handles, handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_event_state(&objects, &handles, handle),
            Ok((true, true))
        );
        assert_eq!(
            nt_query_event_state(&objects, &handles, 0xffff_ffff),
            Err(NtStatus::INVALID_HANDLE)
        );
    }
}
