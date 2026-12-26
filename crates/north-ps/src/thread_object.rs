// SPDX-License-Identifier: MIT OR Apache-2.0
//! Narrow waitable thread-object foundation.

use crate::hash_index::{hash_usize, HashIndex};
use crate::{ProcessTable, ThreadManager};
use north_core::dispatcher::{Event, EventKind, WaitOutcome};
use north_core::object::{HandleTable, ObjectError, ObjectTable, ObjectTypeTag};
use north_core::scheduler::Scheduler;
use north_core::NtStatus;

pub const THREAD_TERMINATE_ACCESS: u32 = 0x0001;
pub const THREAD_SUSPEND_RESUME_ACCESS: u32 = 0x0002;
pub const THREAD_SET_INFORMATION_ACCESS: u32 = 0x0020;
pub const THREAD_QUERY_INFORMATION_ACCESS: u32 = 0x0040;
pub const THREAD_SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
pub const THREAD_ALL_ACCESS: u32 = 0x001f_ffff;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadCreateRequest {
    pub process: usize,
    pub priority: u8,
    pub quantum_ticks: u32,
    pub initially_suspended: bool,
    pub desired_access: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreatedThreadObject {
    pub handle: u32,
    pub object: usize,
    pub thread: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct ThreadObjectEntry<const WAITERS: usize> {
    object_index: usize,
    process: usize,
    thread: usize,
    exit_status: Option<u32>,
    completion: Event<WAITERS>,
}

impl<const WAITERS: usize> ThreadObjectEntry<WAITERS> {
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

/// Fixed-capacity association between thread object indexes, scheduler
/// threads, and narrow waitable completion state.
#[derive(Clone, Copy, Debug)]
pub struct ThreadObjectTable<const THREAD_OBJECTS: usize, const WAITERS: usize> {
    entries: [Option<ThreadObjectEntry<WAITERS>>; THREAD_OBJECTS],
    obj_index: HashIndex<THREAD_OBJECTS>,
    thread_index: HashIndex<THREAD_OBJECTS>,
    len: usize,
    free_hint: usize,
}

impl<const THREAD_OBJECTS: usize, const WAITERS: usize> ThreadObjectTable<THREAD_OBJECTS, WAITERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; THREAD_OBJECTS],
            obj_index: HashIndex::new(),
            thread_index: HashIndex::new(),
            len: 0,
            free_hint: 0,
        }
    }

    #[inline]
    fn find_by_object(&self, object_index: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        if HashIndex::<THREAD_OBJECTS>::ENABLED {
            return self.obj_index.find(hash_usize(object_index), |slot| {
                self.entries[slot].is_some_and(|entry| entry.object_index == object_index)
            });
        }
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.object_index == object_index))
    }

    #[inline]
    fn find_by_thread(&self, thread: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        if HashIndex::<THREAD_OBJECTS>::ENABLED {
            return self.thread_index.find(hash_usize(thread), |slot| {
                self.entries[slot].is_some_and(|entry| entry.thread == thread)
            });
        }
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.thread == thread))
    }

    pub fn create(
        &mut self,
        object_index: usize,
        process: usize,
        thread: usize,
    ) -> Result<usize, NtStatus> {
        if self.find_by_object(object_index).is_some() || self.find_by_thread(thread).is_some() {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(rel) = self.entries[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        let index = self.free_hint + rel;
        self.entries[index] = Some(ThreadObjectEntry {
            object_index,
            process,
            thread,
            exit_status: None,
            completion: Event::new(EventKind::Notification, false),
        });
        self.obj_index.insert(index, hash_usize(object_index));
        self.thread_index.insert(index, hash_usize(thread));
        self.len += 1;
        self.free_hint = index + 1;
        Ok(index)
    }

    pub fn entry_mut_for_object(
        &mut self,
        object_index: usize,
    ) -> Option<&mut ThreadObjectEntry<WAITERS>> {
        let slot = self.find_by_object(object_index)?;
        self.entries[slot].as_mut()
    }

    #[must_use]
    pub fn entry_for_object(&self, object_index: usize) -> Option<&ThreadObjectEntry<WAITERS>> {
        let slot = self.find_by_object(object_index)?;
        self.entries[slot].as_ref()
    }

    /// Signal completion and return `(matched_objects, woken_waiters)`.
    pub fn signal_terminated_detailed<const THREADS: usize>(
        &mut self,
        thread: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<(usize, usize), NtStatus> {
        let mut signaled = 0usize;
        let mut woken = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.thread == thread {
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
        thread: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<usize, NtStatus> {
        self.signal_terminated_detailed(thread, scheduler)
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
        let mut destroyed = [0usize; THREAD_OBJECTS];
        let mut destroyed_count = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.completion.remove_waiter(thread) {
                removed += 1;
                if objects
                    .dereference(entry.object_index, ObjectTypeTag::Thread)
                    .unwrap_or(false)
                    && destroyed_count < THREAD_OBJECTS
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
        let entry = self.entries[index].take().expect("indexed thread entry");
        self.obj_index.remove(index, hash_usize(entry.object_index));
        self.thread_index.remove(index, hash_usize(entry.thread));
        self.len -= 1;
        if index < self.free_hint {
            self.free_hint = index;
        }
        true
    }

    #[must_use]
    pub fn object_for_thread(&self, thread: usize) -> Option<usize> {
        let slot = self.find_by_thread(thread)?;
        self.entries[slot].map(|entry| entry.object_index)
    }

    #[must_use]
    pub fn process_for_object(&self, object_index: usize) -> Option<usize> {
        self.entry_for_object(object_index)
            .map(|entry| entry.process)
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

impl<const THREAD_OBJECTS: usize, const WAITERS: usize> Default
    for ThreadObjectTable<THREAD_OBJECTS, WAITERS>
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

/// Create a scheduler thread and waitable thread object transactionally in
/// this narrow host model. The process index is internal proof state rather
/// than an NT process handle.
#[allow(clippy::too_many_arguments)]
pub fn nt_create_thread_object<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
    const PROCESSES: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const PROCESS_HANDLES: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    thread_objects: &mut ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    processes: &ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, PROCESS_HANDLES>,
    threads: &mut ThreadManager<THREADS>,
    request: ThreadCreateRequest,
) -> Result<CreatedThreadObject, NtStatus> {
    let thread = threads
        .create_thread_with_suspension(
            processes,
            request.process,
            request.priority,
            request.quantum_ticks,
            request.initially_suspended,
        )
        .map_err(|_| NtStatus::INVALID_PARAMETER)?;
    let object = match objects.create(ObjectTypeTag::Thread) {
        Ok(object) => object,
        Err(_) => {
            let _ = threads.remove_created_thread(thread);
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
    };
    let metadata = (request.process as u64) | ((thread as u64) << 32);
    if objects
        .set_metadata(object, ObjectTypeTag::Thread, metadata)
        .is_err()
    {
        let _ = objects.dereference(object, ObjectTypeTag::Thread);
        let _ = threads.remove_created_thread(thread);
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let handle = match handles.open(
        objects,
        object,
        ObjectTypeTag::Thread,
        request.desired_access,
    ) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = objects.dereference(object, ObjectTypeTag::Thread);
            let _ = threads.remove_created_thread(thread);
            return Err(open_status(error));
        }
    };
    let _ = objects.dereference(object, ObjectTypeTag::Thread);
    if let Err(status) = thread_objects.create(object, request.process, thread) {
        let _ = handles.close(objects, handle);
        let _ = threads.remove_created_thread(thread);
        return Err(status);
    }
    Ok(CreatedThreadObject {
        handle,
        object,
        thread,
    })
}

/// Open another handle to the object representing a scheduler-thread index.
/// This uses internal fixed-capacity identity, not an NT client ID.
pub fn nt_open_thread_object<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    thread_objects: &ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    thread: usize,
    desired_access: u32,
) -> Result<u32, NtStatus> {
    let Some(object) = thread_objects.object_for_thread(thread) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    handles
        .open(objects, object, ObjectTypeTag::Thread, desired_access)
        .map_err(open_status)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadSnapshot {
    pub process: usize,
    pub thread: usize,
    pub state: north_core::scheduler::ThreadState,
    pub priority: u8,
    pub suspend_count: u32,
    pub total_ticks: u64,
    pub exit_status: Option<u32>,
}

/// Query narrow scheduler state through a query-enabled thread handle.
pub fn nt_query_thread<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    thread_objects: &ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    threads: &ThreadManager<THREADS>,
    handle: u32,
) -> Result<ThreadSnapshot, NtStatus> {
    let object = match handles.resolve(
        handle,
        ObjectTypeTag::Thread,
        THREAD_QUERY_INFORMATION_ACCESS,
    ) {
        Ok(object) => object,
        Err(ObjectError::AccessDenied) => return Err(NtStatus::ACCESS_DENIED),
        Err(_) => return Err(NtStatus::INVALID_HANDLE),
    };
    if objects.metadata(object, ObjectTypeTag::Thread).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(entry) = thread_objects.entry_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let control = threads
        .scheduler()
        .thread(entry.thread)
        .map_err(|_| NtStatus::UNSUCCESSFUL)?;
    Ok(ThreadSnapshot {
        process: entry.process,
        thread: entry.thread,
        state: control.state,
        priority: control.priority,
        suspend_count: control.suspend_count,
        total_ticks: control.total_ticks,
        exit_status: entry.exit_status,
    })
}

/// Set a narrow deterministic scheduler priority through a set-information
/// enabled thread object handle and return the prior priority.
pub fn nt_set_thread_priority<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    thread_objects: &ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    threads: &mut ThreadManager<THREADS>,
    handle: u32,
    priority: u8,
) -> Result<u8, NtStatus> {
    let object = match handles.resolve(handle, ObjectTypeTag::Thread, THREAD_SET_INFORMATION_ACCESS)
    {
        Ok(object) => object,
        Err(ObjectError::AccessDenied) => return Err(NtStatus::ACCESS_DENIED),
        Err(_) => return Err(NtStatus::INVALID_HANDLE),
    };
    if objects.metadata(object, ObjectTypeTag::Thread).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(thread) = thread_objects
        .entry_for_object(object)
        .map(|entry| entry.thread)
    else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    threads
        .scheduler_mut()
        .set_priority(thread, priority)
        .map_err(|_| NtStatus::INVALID_PARAMETER)
}

/// Wait for narrow thread completion through a synchronization-access-enabled
/// handle. `PENDING` models the blocked wait; termination signaling itself is
/// the wait completion in this host model.
pub fn nt_wait_thread<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    thread_objects: &mut ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Thread, THREAD_SYNCHRONIZE_ACCESS) {
        Ok(object) => object,
        Err(ObjectError::AccessDenied) => return NtStatus::ACCESS_DENIED,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    if objects.metadata(object, ObjectTypeTag::Thread).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(thread) = scheduler.current_thread() else {
        return NtStatus::UNSUCCESSFUL;
    };
    let Some(entry) = thread_objects.entry_mut_for_object(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if objects.reference(object, ObjectTypeTag::Thread).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    match entry.completion.wait(thread) {
        Ok(WaitOutcome::AlreadySignaled) => {
            let _ = objects.dereference(object, ObjectTypeTag::Thread);
            NtStatus::SUCCESS
        }
        Ok(WaitOutcome::Queued) => match scheduler.block_current() {
            Ok(_) => NtStatus::PENDING,
            Err(_) => {
                let _ = entry.completion.remove_waiter(thread);
                let _ = objects.dereference(object, ObjectTypeTag::Thread);
                NtStatus::UNSUCCESSFUL
            }
        },
        Err(_) => {
            let _ = objects.dereference(object, ObjectTypeTag::Thread);
            NtStatus::UNSUCCESSFUL
        }
    }
}

/// Suspend one narrow scheduler thread through a suspend/resume-enabled
/// thread object handle and return the previous suspension count.
pub fn nt_suspend_thread<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    thread_objects: &ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    threads: &mut ThreadManager<THREADS>,
    handle: u32,
) -> Result<u32, NtStatus> {
    let object = match handles.resolve(handle, ObjectTypeTag::Thread, THREAD_SUSPEND_RESUME_ACCESS)
    {
        Ok(object) => object,
        Err(ObjectError::AccessDenied) => return Err(NtStatus::ACCESS_DENIED),
        Err(_) => return Err(NtStatus::INVALID_HANDLE),
    };
    if objects.metadata(object, ObjectTypeTag::Thread).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(thread) = thread_objects
        .entry_for_object(object)
        .map(|entry| entry.thread)
    else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let before = threads
        .scheduler()
        .thread(thread)
        .map_err(|_| NtStatus::UNSUCCESSFUL)?
        .suspend_count;
    threads
        .scheduler_mut()
        .suspend(thread)
        .map_err(|_| NtStatus::UNSUCCESSFUL)?;
    Ok(before)
}

/// Resume one narrow scheduler thread through a suspend/resume-enabled
/// thread object handle and return the previous suspension count.
pub fn nt_resume_thread<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &ObjectTable<N>,
    handles: &HandleTable<H>,
    thread_objects: &ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    threads: &mut ThreadManager<THREADS>,
    handle: u32,
) -> Result<u32, NtStatus> {
    let object = match handles.resolve(handle, ObjectTypeTag::Thread, THREAD_SUSPEND_RESUME_ACCESS)
    {
        Ok(object) => object,
        Err(ObjectError::AccessDenied) => return Err(NtStatus::ACCESS_DENIED),
        Err(_) => return Err(NtStatus::INVALID_HANDLE),
    };
    if objects.metadata(object, ObjectTypeTag::Thread).is_err() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(thread) = thread_objects
        .entry_for_object(object)
        .map(|entry| entry.thread)
    else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    let before = threads
        .scheduler()
        .thread(thread)
        .map_err(|_| NtStatus::UNSUCCESSFUL)?
        .suspend_count;
    threads
        .scheduler_mut()
        .resume(thread)
        .map_err(|_| NtStatus::UNSUCCESSFUL)?;
    Ok(before)
}

/// Terminate the scheduler thread represented by a thread object and signal
/// its narrow completion event. Termination precedes signaling; a scheduler
/// consistency failure can therefore leave termination applied.
pub fn nt_terminate_thread<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
    const THREADS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &HandleTable<H>,
    thread_objects: &mut ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    threads: &mut ThreadManager<THREADS>,
    handle: u32,
    exit_status: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Thread, THREAD_TERMINATE_ACCESS) {
        Ok(object) => object,
        Err(ObjectError::AccessDenied) => return NtStatus::ACCESS_DENIED,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    if objects.metadata(object, ObjectTypeTag::Thread).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let Some(thread) = thread_objects
        .entry_for_object(object)
        .map(|entry| entry.thread)
    else {
        return NtStatus::INVALID_HANDLE;
    };
    if threads.terminate_thread(thread).is_err() {
        return NtStatus::UNSUCCESSFUL;
    }
    if let Some(entry) = thread_objects.entry_mut_for_object(object) {
        entry.exit_status = Some(exit_status);
    }
    let Ok((signaled, woken)) =
        thread_objects.signal_terminated_detailed(thread, threads.scheduler_mut())
    else {
        return NtStatus::UNSUCCESSFUL;
    };
    if signaled != 1 {
        return NtStatus::UNSUCCESSFUL;
    }
    for _ in 0..woken {
        let Ok(destroyed) = objects.dereference(object, ObjectTypeTag::Thread) else {
            return NtStatus::UNSUCCESSFUL;
        };
        if destroyed {
            let _ = thread_objects.remove_for_object(object);
        }
    }
    NtStatus::SUCCESS
}

/// Close a thread object handle and remove completion state when this close
/// destroys the backing object. Closing the object does not terminate or
/// remove the underlying scheduler thread.
pub fn nt_close_thread_object<
    const N: usize,
    const H: usize,
    const THREAD_OBJECTS: usize,
    const WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &mut HandleTable<H>,
    thread_objects: &mut ThreadObjectTable<THREAD_OBJECTS, WAITERS>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Thread, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    match handles.close(objects, handle) {
        Ok(true) => {
            let _ = thread_objects.remove_for_object(object);
            NtStatus::SUCCESS
        }
        Ok(false) => NtStatus::SUCCESS,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcessState;
    use north_core::scheduler::{SchedulerError, ThreadState};

    const USER_BASE_PAGE: u64 = 0x1000;
    const USER_PAGES: u64 = 0x1000;

    #[test]
    fn thread_object_wait_termination_signal_and_close_lifecycle() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        assert_eq!(
            processes.process(process).unwrap().state,
            ProcessState::Active
        );
        let mut threads = ThreadManager::<2>::new();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut thread_objects = ThreadObjectTable::<1, 1>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 8,
                quantum_ticks: 10,
                initially_suspended: false,
                desired_access: THREAD_ALL_ACCESS,
            },
        )
        .unwrap();
        let waiter = threads.create_thread(&processes, process, 8, 10).unwrap();
        assert_eq!(created.thread, 0);
        assert_eq!(waiter, 1);
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(created.thread));
        assert_eq!(threads.scheduler_mut().yield_current(), Ok(waiter));
        assert_eq!(
            nt_wait_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                threads.scheduler_mut(),
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            threads.scheduler().thread(waiter).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(threads.scheduler().current_thread(), Some(created.thread));
        assert_eq!(
            nt_terminate_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                &mut threads,
                created.handle,
                0x42,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_query_thread(
                &objects,
                &handles,
                &thread_objects,
                &threads,
                created.handle
            )
            .unwrap()
            .exit_status,
            Some(0x42)
        );
        assert_eq!(
            threads.scheduler().thread(created.thread).unwrap().state,
            ThreadState::Terminated
        );
        assert_eq!(
            threads.scheduler().thread(waiter).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(
            nt_close_thread_object(
                &mut objects,
                &mut handles,
                &mut thread_objects,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert!(thread_objects.is_empty());
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn thread_completion_wakes_all_waiters_and_remains_signaled() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut thread_objects = ThreadObjectTable::<1, 2>::new();
        let mut threads = ThreadManager::<3>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 1,
                quantum_ticks: 10,
                initially_suspended: true,
                desired_access: THREAD_ALL_ACCESS,
            },
        )
        .unwrap();
        let first = threads.scheduler_mut().spawn(8, 10).unwrap();
        let second = threads.scheduler_mut().spawn(8, 10).unwrap();
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(first));
        assert_eq!(
            nt_wait_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                threads.scheduler_mut(),
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(threads.scheduler().current(), Some(second));
        assert_eq!(
            nt_wait_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                threads.scheduler_mut(),
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            nt_terminate_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                &mut threads,
                created.handle,
                0x33,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            threads.scheduler().thread(first).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(
            threads.scheduler().thread(second).unwrap().state,
            ThreadState::Ready
        );
        assert!(thread_objects
            .entry_for_object(created.object)
            .unwrap()
            .completion_signaled());
    }

    #[test]
    fn queued_wait_pins_object_until_completion_and_final_close() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<2>::new();
        let mut thread_objects = ThreadObjectTable::<1, 1>::new();
        let mut threads = ThreadManager::<2>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 1,
                quantum_ticks: 10,
                initially_suspended: true,
                desired_access: THREAD_ALL_ACCESS,
            },
        )
        .unwrap();
        let terminate_handle = handles
            .open(
                &mut objects,
                created.object,
                ObjectTypeTag::Thread,
                THREAD_ALL_ACCESS,
            )
            .unwrap();
        let waiter = threads.scheduler_mut().spawn(8, 10).unwrap();
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(waiter));
        assert_eq!(
            nt_wait_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                threads.scheduler_mut(),
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Thread),
            Ok(3)
        );
        assert_eq!(
            nt_close_thread_object(
                &mut objects,
                &mut handles,
                &mut thread_objects,
                created.handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Thread),
            Ok(2)
        );
        assert_eq!(
            nt_terminate_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                &mut threads,
                terminate_handle,
                0x44,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            objects.references(created.object, ObjectTypeTag::Thread),
            Ok(1)
        );
        assert_eq!(
            nt_close_thread_object(
                &mut objects,
                &mut handles,
                &mut thread_objects,
                terminate_handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.live_object_count(), 0);
        assert!(thread_objects.is_empty());
    }

    #[test]
    fn initially_suspended_thread_resumes_through_object_handle() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<2>::new();
        let mut thread_objects = ThreadObjectTable::<1, 1>::new();
        let mut threads = ThreadManager::<1>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 8,
                quantum_ticks: 10,
                initially_suspended: true,
                desired_access: THREAD_ALL_ACCESS,
            },
        )
        .unwrap();
        assert_eq!(
            threads
                .scheduler()
                .thread(created.thread)
                .unwrap()
                .suspend_count,
            1
        );
        let query_handle = nt_open_thread_object(
            &mut objects,
            &mut handles,
            &thread_objects,
            created.thread,
            THREAD_QUERY_INFORMATION_ACCESS,
        )
        .unwrap();
        assert_eq!(
            nt_query_thread(&objects, &handles, &thread_objects, &threads, query_handle),
            Ok(ThreadSnapshot {
                process,
                thread: created.thread,
                state: ThreadState::Ready,
                priority: 8,
                suspend_count: 1,
                total_ticks: 0,
                exit_status: None,
            })
        );
        assert_eq!(
            nt_set_thread_priority(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
                9,
            ),
            Ok(8)
        );
        assert_eq!(
            nt_query_thread(&objects, &handles, &thread_objects, &threads, query_handle)
                .unwrap()
                .priority,
            9
        );
        assert_eq!(
            threads.scheduler_mut().schedule_next(),
            Err(north_core::scheduler::SchedulerError::NoReadyThread)
        );
        assert_eq!(
            nt_resume_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Ok(1)
        );
        assert_eq!(
            threads
                .scheduler()
                .thread(created.thread)
                .unwrap()
                .suspend_count,
            0
        );
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(created.thread));
        assert_eq!(
            nt_suspend_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Ok(0)
        );
        assert_eq!(
            threads
                .scheduler()
                .thread(created.thread)
                .unwrap()
                .suspend_count,
            1
        );
        assert_eq!(threads.scheduler().current(), None);
        assert_eq!(
            threads.scheduler_mut().schedule_next(),
            Err(north_core::scheduler::SchedulerError::NoReadyThread)
        );
    }

    #[test]
    fn thread_object_creation_rolls_back_table_capacity_failure() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut threads = ThreadManager::<1>::new();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut full = ThreadObjectTable::<0, 1>::new();
        assert_eq!(
            nt_create_thread_object(
                &mut objects,
                &mut handles,
                &mut full,
                &processes,
                &mut threads,
                ThreadCreateRequest {
                    process,
                    priority: 8,
                    quantum_ticks: 10,
                    initially_suspended: false,
                    desired_access: THREAD_ALL_ACCESS,
                },
            ),
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        );
        assert_eq!(objects.live_object_count(), 0);
        assert!(threads.scheduler().thread(0).is_err());
        let mut available = ThreadObjectTable::<1, 1>::new();
        assert!(nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut available,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 8,
                quantum_ticks: 10,
                initially_suspended: false,
                desired_access: THREAD_ALL_ACCESS,
            },
        )
        .is_ok());
    }

    #[test]
    fn thread_object_access_bits_are_enforced() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut threads = ThreadManager::<1>::new();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut thread_objects = ThreadObjectTable::<1, 1>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 8,
                quantum_ticks: 10,
                initially_suspended: false,
                desired_access: THREAD_QUERY_INFORMATION_ACCESS,
            },
        )
        .unwrap();
        assert_eq!(
            nt_terminate_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                &mut threads,
                created.handle,
                0,
            ),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(
            nt_wait_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                threads.scheduler_mut(),
                created.handle,
            ),
            NtStatus::ACCESS_DENIED
        );
    }

    #[test]
    fn suspend_count_nests_and_resume_at_zero_fails() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut thread_objects = ThreadObjectTable::<1, 1>::new();
        let mut threads = ThreadManager::<1>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 8,
                quantum_ticks: 10,
                initially_suspended: false,
                desired_access: THREAD_ALL_ACCESS,
            },
        )
        .unwrap();
        let suspended = |threads: &ThreadManager<1>| -> u32 {
            threads
                .scheduler()
                .thread(created.thread)
                .unwrap()
                .suspend_count
        };
        assert_eq!(suspended(&threads), 0);
        assert_eq!(
            nt_suspend_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Ok(0)
        );
        assert_eq!(suspended(&threads), 1);
        assert_eq!(
            nt_suspend_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Ok(1)
        );
        assert_eq!(suspended(&threads), 2);
        assert_eq!(
            nt_resume_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Ok(2)
        );
        assert_eq!(suspended(&threads), 1);
        assert_eq!(
            nt_resume_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Ok(1)
        );
        assert_eq!(suspended(&threads), 0);
        assert_eq!(
            nt_resume_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Err(NtStatus::UNSUCCESSFUL)
        );
        assert_eq!(suspended(&threads), 0);
        assert_eq!(
            threads.scheduler_mut().resume(created.thread),
            Err(SchedulerError::InvalidState)
        );
    }

    #[test]
    fn suspend_and_resume_require_suspend_resume_access() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut thread_objects = ThreadObjectTable::<1, 1>::new();
        let mut threads = ThreadManager::<1>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 8,
                quantum_ticks: 10,
                initially_suspended: false,
                desired_access: THREAD_QUERY_INFORMATION_ACCESS,
            },
        )
        .unwrap();
        assert_eq!(
            nt_suspend_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            nt_resume_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            threads
                .scheduler()
                .thread(created.thread)
                .unwrap()
                .suspend_count,
            0
        );
    }

    #[test]
    fn terminate_while_suspended_wakes_waiter_and_double_terminate_fails() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut thread_objects = ThreadObjectTable::<1, 1>::new();
        let mut threads = ThreadManager::<2>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 8,
                quantum_ticks: 10,
                initially_suspended: true,
                desired_access: THREAD_ALL_ACCESS,
            },
        )
        .unwrap();
        let waiter = threads.scheduler_mut().spawn(8, 10).unwrap();
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(waiter));
        assert_eq!(
            nt_wait_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                threads.scheduler_mut(),
                created.handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            threads.scheduler().thread(waiter).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(
            threads
                .scheduler()
                .thread(created.thread)
                .unwrap()
                .suspend_count,
            1
        );
        assert_eq!(
            nt_terminate_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                &mut threads,
                created.handle,
                0x21,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            threads.scheduler().thread(created.thread).unwrap().state,
            ThreadState::Terminated
        );
        assert_eq!(
            threads.scheduler().thread(waiter).unwrap().state,
            ThreadState::Ready
        );
        assert!(thread_objects
            .entry_for_object(created.object)
            .unwrap()
            .completion_signaled());
        assert_eq!(
            nt_terminate_thread(
                &mut objects,
                &handles,
                &mut thread_objects,
                &mut threads,
                created.handle,
                0x99,
            ),
            NtStatus::UNSUCCESSFUL
        );
        assert_eq!(
            nt_query_thread(
                &objects,
                &handles,
                &thread_objects,
                &threads,
                created.handle
            )
            .unwrap()
            .exit_status,
            Some(0x21)
        );
    }

    #[test]
    fn initially_suspended_thread_never_runs_before_resume() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut thread_objects = ThreadObjectTable::<1, 1>::new();
        let mut threads = ThreadManager::<1>::new();
        let created = nt_create_thread_object(
            &mut objects,
            &mut handles,
            &mut thread_objects,
            &processes,
            &mut threads,
            ThreadCreateRequest {
                process,
                priority: 8,
                quantum_ticks: 10,
                initially_suspended: true,
                desired_access: THREAD_ALL_ACCESS,
            },
        )
        .unwrap();
        assert_eq!(
            threads.scheduler_mut().schedule_next(),
            Err(SchedulerError::NoReadyThread)
        );
        assert_eq!(threads.scheduler().current(), None);
        assert_eq!(
            threads.scheduler().thread(created.thread).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(
            nt_resume_thread(
                &objects,
                &handles,
                &thread_objects,
                &mut threads,
                created.handle,
            ),
            Ok(1)
        );
        assert_eq!(
            threads
                .scheduler()
                .thread(created.thread)
                .unwrap()
                .suspend_count,
            0
        );
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(created.thread));
        assert_eq!(
            threads.scheduler().thread(created.thread).unwrap().state,
            ThreadState::Running
        );
    }
}
