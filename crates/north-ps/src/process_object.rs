// SPDX-License-Identifier: MIT OR Apache-2.0
//! Narrow waitable process-object foundation.

use crate::hash_index::{hash_usize, HashIndex};
use crate::{ProcessState, ProcessTable};
use north_core::dispatcher::{Event, EventKind, WaitOutcome};
use north_core::object::{HandleTable, ObjectError, ObjectTable, ObjectTypeTag};
use north_core::scheduler::Scheduler;
use north_core::NtStatus;

pub const PROCESS_TERMINATE_ACCESS: u32 = 0x0001;
pub const PROCESS_SET_INFORMATION_ACCESS: u32 = 0x0200;
pub const PROCESS_QUERY_INFORMATION_ACCESS: u32 = 0x0400;
pub const PROCESS_SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
pub const PROCESS_ALL_ACCESS: u32 = 0x001f_ffff;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessCreateRequest {
    pub parent: Option<usize>,
    pub user_base_page: u64,
    pub user_page_count: u64,
    pub desired_access: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreatedProcessObject {
    pub handle: u32,
    pub object: usize,
    pub process: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessObjectEntry<const WAITERS: usize> {
    object_index: usize,
    process: usize,
    completion: Event<WAITERS>,
}

impl<const WAITERS: usize> ProcessObjectEntry<WAITERS> {
    #[must_use]
    pub fn completion_signaled(&self) -> bool {
        self.completion.is_signaled()
    }

    /// Queue a thread in this narrow completion event without validating a
    /// handle. Object syscall wrappers perform access validation first.
    pub fn wait_completion(&mut self, thread: usize) -> Result<(), NtStatus> {
        match self.completion.wait(thread) {
            Ok(_) => Ok(()),
            Err(_) => Err(NtStatus::UNSUCCESSFUL),
        }
    }

    #[must_use]
    pub fn completion_waiter_count(&self) -> usize {
        self.completion.waiter_count()
    }
}

/// Fixed-capacity association between process object indexes, process-table
/// slots, and narrow waitable completion state.
#[derive(Clone, Copy, Debug)]
pub struct ProcessObjectTable<const PROCESS_OBJECTS: usize, const WAITERS: usize> {
    entries: [Option<ProcessObjectEntry<WAITERS>>; PROCESS_OBJECTS],
    obj_index: HashIndex<PROCESS_OBJECTS>,
    proc_index: HashIndex<PROCESS_OBJECTS>,
    len: usize,
    free_hint: usize,
}

impl<const PROCESS_OBJECTS: usize, const WAITERS: usize>
    ProcessObjectTable<PROCESS_OBJECTS, WAITERS>
{
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; PROCESS_OBJECTS],
            obj_index: HashIndex::new(),
            proc_index: HashIndex::new(),
            len: 0,
            free_hint: 0,
        }
    }

    #[inline]
    fn find_by_object(&self, object_index: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        if HashIndex::<PROCESS_OBJECTS>::ENABLED {
            return self.obj_index.find(hash_usize(object_index), |slot| {
                self.entries[slot].is_some_and(|entry| entry.object_index == object_index)
            });
        }
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.object_index == object_index))
    }

    #[inline]
    fn find_by_process(&self, process: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        if HashIndex::<PROCESS_OBJECTS>::ENABLED {
            return self.proc_index.find(hash_usize(process), |slot| {
                self.entries[slot].is_some_and(|entry| entry.process == process)
            });
        }
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.process == process))
    }

    pub fn create(&mut self, object_index: usize, process: usize) -> Result<usize, NtStatus> {
        if self.find_by_object(object_index).is_some() || self.find_by_process(process).is_some() {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(rel) = self.entries[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        let index = self.free_hint + rel;
        self.entries[index] = Some(ProcessObjectEntry {
            object_index,
            process,
            completion: Event::new(EventKind::Notification, false),
        });
        self.obj_index.insert(index, hash_usize(object_index));
        self.proc_index.insert(index, hash_usize(process));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(index)
    }

    #[must_use]
    pub fn entry_for_object(&self, object_index: usize) -> Option<&ProcessObjectEntry<WAITERS>> {
        let slot = self.find_by_object(object_index)?;
        self.entries[slot].as_ref()
    }

    pub fn entry_mut_for_object(
        &mut self,
        object_index: usize,
    ) -> Option<&mut ProcessObjectEntry<WAITERS>> {
        let slot = self.find_by_object(object_index)?;
        self.entries[slot].as_mut()
    }

    #[must_use]
    pub fn object_for_process(&self, process: usize) -> Option<usize> {
        let slot = self.find_by_process(process)?;
        self.entries[slot].map(|entry| entry.object_index)
    }

    #[must_use]
    pub fn process_for_object(&self, object_index: usize) -> Option<usize> {
        self.entry_for_object(object_index)
            .map(|entry| entry.process)
    }

    /// Signal completion and return `(matched_objects, woken_waiters)`.
    pub fn signal_terminated_detailed<const THREADS: usize>(
        &mut self,
        process: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<(usize, usize), NtStatus> {
        let mut signaled = 0usize;
        let mut woken = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.process == process {
                woken += entry
                    .completion
                    .set(scheduler)
                    .map_err(|_| NtStatus::UNSUCCESSFUL)?;
                signaled += 1;
            }
        }
        Ok((signaled, woken))
    }

    pub fn signal_terminated<const THREADS: usize>(
        &mut self,
        process: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<usize, NtStatus> {
        self.signal_terminated_detailed(process, scheduler)
            .map(|(signaled, _)| signaled)
    }

    /// Remove a terminating waiter from every narrow completion-event queue.
    pub fn remove_queued_waiter(&mut self, thread: usize) -> usize {
        let mut removed = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.completion.remove_waiter(thread) {
                removed += 1;
            }
        }
        removed
    }

    /// Remove a terminating waiter from completion queues and release the
    /// object reference acquired by that wait. If the final wait reference
    /// destroys an already handle-closed object, its completion state is
    /// removed as well.
    pub fn remove_queued_waiter_with_objects<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        thread: usize,
    ) -> usize {
        let mut removed = 0usize;
        let mut destroyed = [0usize; PROCESS_OBJECTS];
        let mut destroyed_count = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.completion.remove_waiter(thread) {
                removed += 1;
                if objects
                    .dereference(entry.object_index, ObjectTypeTag::Process)
                    .unwrap_or(false)
                    && destroyed_count < PROCESS_OBJECTS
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

    pub fn remove_for_object(&mut self, object_index: usize) -> bool {
        let Some(index) = self.find_by_object(object_index) else {
            return false;
        };
        let entry = self.entries[index].take().expect("indexed process entry");
        self.obj_index.remove(index, hash_usize(entry.object_index));
        self.proc_index.remove(index, hash_usize(entry.process));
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

impl<const PROCESS_OBJECTS: usize, const WAITERS: usize> Default
    for ProcessObjectTable<PROCESS_OBJECTS, WAITERS>
{
    fn default() -> Self {
        Self::new()
    }
}

fn open_status(error: ObjectError) -> NtStatus {
    match error {
        ObjectError::HandleTableFull | ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
        ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
        _ => NtStatus::UNSUCCESSFUL,
    }
}

pub(crate) fn resolve_process_object<const N: usize, const H: usize>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    handle: u32,
    access: u32,
) -> Result<usize, NtStatus> {
    let object = match handles.resolve(handle, ObjectTypeTag::Process, access) {
        Ok(object) => object,
        Err(ObjectError::AccessDenied) => return Err(NtStatus::ACCESS_DENIED),
        Err(_) => return Err(NtStatus::INVALID_HANDLE),
    };
    if objects.metadata(object, ObjectTypeTag::Process).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    Ok(object)
}

/// Create a process and a waitable process object transactionally in this
/// narrow host model. Parent identity is an internal process index rather
/// than an NT process handle.
pub fn nt_create_process_object<
    const N: usize,
    const H: usize,
    const PROCESS_OBJECTS: usize,
    const WAITERS: usize,
    const PROCESSES: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const PROCESS_HANDLES: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    process_objects: &mut ProcessObjectTable<PROCESS_OBJECTS, WAITERS>,
    processes: &mut ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, PROCESS_HANDLES>,
    request: ProcessCreateRequest,
) -> Result<CreatedProcessObject, NtStatus> {
    let process = match processes.create_process(
        request.parent,
        request.user_base_page,
        request.user_page_count,
    ) {
        Ok(process) => process,
        Err(_) => return Err(NtStatus::INVALID_PARAMETER),
    };
    let object = match objects.create(ObjectTypeTag::Process) {
        Ok(object) => object,
        Err(_) => {
            let _ = processes.remove_initializing(process);
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
    };
    let parent = request.parent.map_or(u64::MAX, |parent| parent as u64);
    let metadata = (process as u64) | (parent << 32);
    if objects
        .set_metadata(object, ObjectTypeTag::Process, metadata)
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Process);
        let _ = processes.remove_initializing(process);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let handle = match handles.open(
        objects,
        object,
        ObjectTypeTag::Process,
        request.desired_access,
    ) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = objects.dereference(object, ObjectTypeTag::Process);
            let _ = processes.remove_initializing(process);
            return Err(open_status(error));
        }
    };
    let _ = objects.dereference(object, ObjectTypeTag::Process);
    if let Err(status) = process_objects.create(object, process) {
        let _ = handles.close(objects, handle);
        let _ = processes.remove_initializing(process);
        return Err(status);
    }
    Ok(CreatedProcessObject {
        handle,
        object,
        process,
    })
}

/// Open another handle to the object representing a process-table index.
/// This uses internal fixed-capacity identity, not an NT process ID.
pub fn nt_open_process_object<
    const N: usize,
    const H: usize,
    const PROCESS_OBJECTS: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    process_objects: &ProcessObjectTable<PROCESS_OBJECTS, WAITERS>,
    process: usize,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    let Some(object) = process_objects.object_for_process(process) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    handles
        .open(objects, object, ObjectTypeTag::Process, desired_access)
        .map_err(open_status)
}

/// Activate an initializing process through a set-information-enabled object
/// handle. This is explicit internal lifecycle control, not an NT syscall.
pub fn nt_activate_process<
    const N: usize,
    const H: usize,
    const PROCESS_OBJECTS: usize,
    const WAITERS: usize,
    const PROCESSES: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const PROCESS_HANDLES: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    process_objects: &ProcessObjectTable<PROCESS_OBJECTS, WAITERS>,
    processes: &mut ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, PROCESS_HANDLES>,
    handle: u32,
) -> NtStatus {
    let object =
        match resolve_process_object(objects, handles, handle, PROCESS_SET_INFORMATION_ACCESS) {
            Ok(object) => object,
            Err(status) => return status,
        };
    let Some(process) = process_objects.process_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    match processes.activate(process) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::UNSUCCESSFUL,
    }
}

/// Terminate an active process in the process table and signal its narrow
/// completion event. Thread rundown is deliberately outside this primitive.
#[allow(clippy::too_many_arguments)]
pub fn nt_terminate_process<
    const N: usize,
    const H: usize,
    const PROCESS_OBJECTS: usize,
    const WAITERS: usize,
    const PROCESSES: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const PROCESS_HANDLES: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    process_objects: &mut ProcessObjectTable<PROCESS_OBJECTS, WAITERS>,
    processes: &mut ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, PROCESS_HANDLES>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
    exit_status: u32,
) -> NtStatus {
    let object = match resolve_process_object(objects, handles, handle, PROCESS_TERMINATE_ACCESS) {
        Ok(object) => object,
        Err(status) => return status,
    };
    let Some(process) = process_objects.process_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if processes.begin_termination(process).is_err()
        || processes.finish_termination(process, exit_status).is_err()
    {
        return NtStatus::UNSUCCESSFUL;
    }
    let Ok((signaled, woken)) = process_objects.signal_terminated_detailed(process, scheduler)
    else {
        return NtStatus::UNSUCCESSFUL;
    };
    if signaled != 1 {
        return NtStatus::UNSUCCESSFUL;
    }
    for _ in 0..woken {
        let Ok(destroyed) = objects.dereference(object, ObjectTypeTag::Process) else {
            return NtStatus::UNSUCCESSFUL;
        };
        if destroyed {
            let _ = process_objects.remove_for_object(object);
        }
    }
    NtStatus::SUCCESS
}

/// Wait for narrow process completion through a synchronization-access-enabled
/// handle. `PENDING` models the blocked wait; termination signaling itself is
/// the wait completion in this host model.
pub fn nt_wait_process<
    const N: usize,
    const H: usize,
    const PROCESS_OBJECTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    process_objects: &mut ProcessObjectTable<PROCESS_OBJECTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let object = match resolve_process_object(objects, handles, handle, PROCESS_SYNCHRONIZE_ACCESS)
    {
        Ok(object) => object,
        Err(status) => return status,
    };
    let Some(thread) = scheduler.current_thread() else {
        return NtStatus::UNSUCCESSFUL;
    };
    let Some(entry) = process_objects.entry_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if objects.reference(object, ObjectTypeTag::Process).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    match entry.completion.wait(thread) {
        Ok(WaitOutcome::AlreadySignaled) => {
            let _ = objects.dereference(object, ObjectTypeTag::Process);
            NtStatus::SUCCESS
        }
        Ok(WaitOutcome::Queued) => match scheduler.block_current() {
            Ok(_) => NtStatus::PENDING,
            Err(_) => {
                let _ = entry.completion.remove_waiter(thread);
                let _ = objects.dereference(object, ObjectTypeTag::Process);
                NtStatus::UNSUCCESSFUL
            }
        },
        Err(_) => {
            let _ = objects.dereference(object, ObjectTypeTag::Process);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Query the narrow process lifecycle state through a query-enabled handle.
pub fn nt_query_process_state<
    const N: usize,
    const H: usize,
    const PROCESS_OBJECTS: usize,
    const WAITERS: usize,
    const PROCESSES: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const PROCESS_HANDLES: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    process_objects: &ProcessObjectTable<PROCESS_OBJECTS, WAITERS>,
    processes: &ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, PROCESS_HANDLES>,
    handle: u32,
) -> Result<(ProcessState, Option<u32>), NtStatus> {
    let object =
        resolve_process_object(objects, handles, handle, PROCESS_QUERY_INFORMATION_ACCESS)?;
    let Some(process) = process_objects.process_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let process = processes
        .process(process)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    Ok((process.state, process.exit_status))
}

/// Close a process object handle and remove completion state when this close
/// destroys the backing object. Closing the object does not terminate or
/// erase the underlying process-table entry.
pub fn nt_close_process_object<
    const N: usize,
    const H: usize,
    const PROCESS_OBJECTS: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    process_objects: &mut ProcessObjectTable<PROCESS_OBJECTS, WAITERS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Process, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    match handles.close(objects, handle) {
        Ok(true) => {
            let _ = process_objects.remove_for_object(object);
            NtStatus::SUCCESS
        }
        Ok(false) => NtStatus::SUCCESS,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use north_core::scheduler::{SchedulerError, ThreadState};

    const USER_BASE_PAGE: u64 = 0x1000;
    const USER_PAGES: u64 = 0x1000;

    #[test]
    fn process_object_lifecycle_waits_signals_queries_and_closes() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<2>::new();
        let mut process_objects = ProcessObjectTable::<1, 1>::new();
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let created = nt_create_process_object(
            &mut objects,
            &mut handles,
            &mut process_objects,
            &mut processes,
            ProcessCreateRequest {
                parent: None,
                user_base_page: USER_BASE_PAGE,
                user_page_count: USER_PAGES,
                desired_access: PROCESS_ALL_ACCESS,
            },
        )
        .unwrap();
        assert_eq!(
            nt_query_process_state(
                &objects,
                &handles,
                &process_objects,
                &processes,
                created.handle,
            ),
            Ok((ProcessState::Initializing, None))
        );
        let query_handle = nt_open_process_object(
            &mut objects,
            &mut handles,
            &process_objects,
            created.process,
            PROCESS_QUERY_INFORMATION_ACCESS,
        )
        .unwrap();
        assert_eq!(
            nt_query_process_state(
                &objects,
                &handles,
                &process_objects,
                &processes,
                query_handle,
            ),
            Ok((ProcessState::Initializing, None))
        );
        assert_eq!(
            nt_activate_process(
                &objects,
                &handles,
                &process_objects,
                &mut processes,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        assert_eq!(
            nt_wait_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut scheduler,
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(
            nt_terminate_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut processes,
                &mut scheduler,
                created.handle,
                0x42,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(scheduler.thread(thread).unwrap().state, ThreadState::Ready);
        assert_eq!(
            nt_query_process_state(
                &objects,
                &handles,
                &process_objects,
                &processes,
                created.handle,
            ),
            Ok((ProcessState::Terminated, Some(0x42)))
        );
        assert_eq!(
            nt_close_process_object(
                &mut objects,
                &mut handles,
                &mut process_objects,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_close_process_object(
                &mut objects,
                &mut handles,
                &mut process_objects,
                query_handle,
            ),
            NtStatus::SUCCESS
        );
        assert!(process_objects.is_empty());
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn process_object_creation_rolls_back_capacity_failure() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut full = ProcessObjectTable::<0, 1>::new();
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        assert_eq!(
            nt_create_process_object(
                &mut objects,
                &mut handles,
                &mut full,
                &mut processes,
                ProcessCreateRequest {
                    parent: None,
                    user_base_page: USER_BASE_PAGE,
                    user_page_count: USER_PAGES,
                    desired_access: PROCESS_ALL_ACCESS,
                },
            ),
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        );
        assert_eq!(objects.live_object_count(), 0);
        assert!(processes.process(0).is_err());
    }

    #[test]
    fn process_object_access_bits_are_enforced() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut process_objects = ProcessObjectTable::<1, 1>::new();
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let created = nt_create_process_object(
            &mut objects,
            &mut handles,
            &mut process_objects,
            &mut processes,
            ProcessCreateRequest {
                parent: None,
                user_base_page: USER_BASE_PAGE,
                user_page_count: USER_PAGES,
                desired_access: PROCESS_QUERY_INFORMATION_ACCESS,
            },
        )
        .unwrap();
        let mut scheduler = Scheduler::<1>::new();
        assert_eq!(
            nt_terminate_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut processes,
                &mut scheduler,
                created.handle,
                0,
            ),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_activate_process(
                &objects,
                &handles,
                &process_objects,
                &mut processes,
                created.handle,
            ),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_wait_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut scheduler,
                created.handle,
            ),
            NtStatus::ACCESS_DENIED
        );
    }

    #[test]
    fn process_terminate_wakes_waiter_suspended_on_termination() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut process_objects = ProcessObjectTable::<1, 1>::new();
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let created = nt_create_process_object(
            &mut objects,
            &mut handles,
            &mut process_objects,
            &mut processes,
            ProcessCreateRequest {
                parent: None,
                user_base_page: USER_BASE_PAGE,
                user_page_count: USER_PAGES,
                desired_access: PROCESS_ALL_ACCESS,
            },
        )
        .unwrap();
        assert_eq!(
            nt_activate_process(
                &objects,
                &handles,
                &process_objects,
                &mut processes,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        let mut scheduler = Scheduler::<2>::new();
        let waiter = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(waiter));
        assert_eq!(
            nt_wait_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut scheduler,
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            scheduler.thread(waiter).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(
            process_objects
                .entry_for_object(created.object)
                .unwrap()
                .completion_waiter_count(),
            1
        );
        assert!(!process_objects
            .entry_for_object(created.object)
            .unwrap()
            .completion_signaled());
        assert_eq!(scheduler.suspend(waiter), Ok(1));
        assert_eq!(scheduler.thread(waiter).unwrap().suspend_count, 1);
        assert_eq!(
            nt_terminate_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut processes,
                &mut scheduler,
                created.handle,
                0x55,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(scheduler.thread(waiter).unwrap().state, ThreadState::Ready);
        assert_eq!(
            process_objects
                .entry_for_object(created.object)
                .unwrap()
                .completion_waiter_count(),
            0
        );
        assert!(process_objects
            .entry_for_object(created.object)
            .unwrap()
            .completion_signaled());
        // Woken but still suspended: not schedulable until resumed.
        assert_eq!(scheduler.thread(waiter).unwrap().suspend_count, 1);
        assert_eq!(
            scheduler.schedule_next(),
            Err(SchedulerError::NoReadyThread)
        );
        assert_eq!(scheduler.resume(waiter), Ok(0));
        assert_eq!(scheduler.schedule_next(), Ok(waiter));
        assert_eq!(
            scheduler.thread(waiter).unwrap().state,
            ThreadState::Running
        );
        assert_eq!(
            nt_query_process_state(
                &objects,
                &handles,
                &process_objects,
                &processes,
                created.handle,
            ),
            Ok((ProcessState::Terminated, Some(0x55)))
        );
    }

    #[test]
    fn process_double_terminate_fails_and_preserves_first_exit_status() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut process_objects = ProcessObjectTable::<1, 1>::new();
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let created = nt_create_process_object(
            &mut objects,
            &mut handles,
            &mut process_objects,
            &mut processes,
            ProcessCreateRequest {
                parent: None,
                user_base_page: USER_BASE_PAGE,
                user_page_count: USER_PAGES,
                desired_access: PROCESS_ALL_ACCESS,
            },
        )
        .unwrap();
        assert_eq!(
            nt_activate_process(
                &objects,
                &handles,
                &process_objects,
                &mut processes,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        let mut scheduler = Scheduler::<1>::new();
        assert_eq!(
            nt_terminate_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut processes,
                &mut scheduler,
                created.handle,
                0x42,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            processes.process(created.process).unwrap().state,
            ProcessState::Terminated
        );
        assert_eq!(
            nt_terminate_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut processes,
                &mut scheduler,
                created.handle,
                0x99,
            ),
            NtStatus::UNSUCCESSFUL
        );
        assert_eq!(
            nt_query_process_state(
                &objects,
                &handles,
                &process_objects,
                &processes,
                created.handle,
            ),
            Ok((ProcessState::Terminated, Some(0x42)))
        );
        assert_eq!(
            nt_close_process_object(
                &mut objects,
                &mut handles,
                &mut process_objects,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert!(process_objects.is_empty());
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn process_terminate_initializing_fails_without_state_change() {
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut process_objects = ProcessObjectTable::<1, 1>::new();
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let created = nt_create_process_object(
            &mut objects,
            &mut handles,
            &mut process_objects,
            &mut processes,
            ProcessCreateRequest {
                parent: None,
                user_base_page: USER_BASE_PAGE,
                user_page_count: USER_PAGES,
                desired_access: PROCESS_ALL_ACCESS,
            },
        )
        .unwrap();
        let mut scheduler = Scheduler::<1>::new();
        assert_eq!(
            nt_terminate_process(
                &mut objects,
                &handles,
                &mut process_objects,
                &mut processes,
                &mut scheduler,
                created.handle,
                0x11,
            ),
            NtStatus::UNSUCCESSFUL
        );
        assert_eq!(
            nt_query_process_state(
                &objects,
                &handles,
                &process_objects,
                &processes,
                created.handle,
            ),
            Ok((ProcessState::Initializing, None))
        );
        assert!(!process_objects
            .entry_for_object(created.object)
            .unwrap()
            .completion_signaled());
    }
}
