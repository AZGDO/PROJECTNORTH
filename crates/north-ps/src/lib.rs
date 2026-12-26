// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity process manager foundation.
//!
//! This is internal PROJECTNORTH infrastructure. It does not yet implement NT
//! process objects, thread context, address-space page tables, security,
//! job objects, process creation ABI, or exact lifecycle semantics.
#![no_std]
#![forbid(unsafe_code)]

pub(crate) mod hash_index;
pub mod image_imports;
pub mod image_layout;
pub mod image_loader;
pub mod image_memory;
pub mod image_reloc;
pub mod process_image;
pub mod process_object;
pub mod section;
pub mod thread_object;
use crate::process_object::{resolve_process_object, ProcessObjectTable, PROCESS_TERMINATE_ACCESS};
use crate::thread_object::ThreadObjectTable;
use north_core::executive_sync::MutantError;
use north_core::object::{HandleTable, ObjectTable};
use north_core::scheduler::{Scheduler, SchedulerError, ThreadState};
use north_core::system_calls::{
    EventObjectTable, MutantObjectTable, SemaphoreObjectTable, TimerObjectTable,
};
use north_mm::address_space::AddressSpace;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessState {
    Initializing,
    Active,
    Terminating,
    Terminated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessError {
    TableFull,
    InvalidProcess,
    InvalidParent,
    InvalidState,
    InvalidAddressSpace,
}

#[derive(Clone, Copy, Debug)]
pub struct Process<const VIRTUAL_RANGES: usize, const MAPPED_PAGES: usize, const HANDLES: usize> {
    pub state: ProcessState,
    pub parent: Option<usize>,
    pub exit_status: Option<u32>,
    address_space: AddressSpace<VIRTUAL_RANGES, MAPPED_PAGES>,
    handles: HandleTable<HANDLES>,
}

impl<const VIRTUAL_RANGES: usize, const MAPPED_PAGES: usize, const HANDLES: usize>
    Process<VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>
{
    fn new(
        parent: Option<usize>,
        user_base_page: u64,
        user_page_count: u64,
    ) -> Result<Self, ProcessError> {
        let address_space = AddressSpace::new(user_base_page, user_page_count)
            .map_err(|_| ProcessError::InvalidAddressSpace)?;
        Ok(Self {
            state: ProcessState::Initializing,
            parent,
            exit_status: None,
            address_space,
            handles: HandleTable::new(),
        })
    }

    #[must_use]
    pub fn address_space(&self) -> &AddressSpace<VIRTUAL_RANGES, MAPPED_PAGES> {
        &self.address_space
    }

    #[must_use]
    pub fn address_space_mut(&mut self) -> &mut AddressSpace<VIRTUAL_RANGES, MAPPED_PAGES> {
        &mut self.address_space
    }

    #[must_use]
    pub fn handles(&self) -> &HandleTable<HANDLES> {
        &self.handles
    }

    #[must_use]
    pub fn handles_mut(&mut self) -> &mut HandleTable<HANDLES> {
        &mut self.handles
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessTable<
    const PROCESSES: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const HANDLES: usize,
> {
    processes: [Option<Process<VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>>; PROCESSES],
}

impl<
        const PROCESSES: usize,
        const VIRTUAL_RANGES: usize,
        const MAPPED_PAGES: usize,
        const HANDLES: usize,
    > ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>
{
    #[must_use]
    pub const fn new() -> Self {
        Self {
            processes: [None; PROCESSES],
        }
    }

    pub fn create_process(
        &mut self,
        parent: Option<usize>,
        user_base_page: u64,
        user_page_count: u64,
    ) -> Result<usize, ProcessError> {
        if let Some(parent_index) = parent {
            if !self.is_live_process(parent_index) {
                return Err(ProcessError::InvalidParent);
            }
        }
        let Some(index) = self.processes.iter().position(Option::is_none) else {
            return Err(ProcessError::TableFull);
        };
        self.processes[index] = Some(Process::new(parent, user_base_page, user_page_count)?);
        Ok(index)
    }

    /// Remove an initializing process for transactional creation rollback.
    /// Active or terminating processes cannot be erased because threads or
    /// object state may already observe them.
    pub fn remove_initializing(&mut self, index: usize) -> Result<(), ProcessError> {
        if self.process(index)?.state != ProcessState::Initializing {
            return Err(ProcessError::InvalidState);
        }
        self.processes[index] = None;
        Ok(())
    }

    pub fn activate(&mut self, index: usize) -> Result<(), ProcessError> {
        let process = self.process_mut(index)?;
        if process.state != ProcessState::Initializing {
            return Err(ProcessError::InvalidState);
        }
        process.state = ProcessState::Active;
        Ok(())
    }

    pub fn begin_termination(&mut self, index: usize) -> Result<(), ProcessError> {
        let process = self.process_mut(index)?;
        if process.state != ProcessState::Active {
            return Err(ProcessError::InvalidState);
        }
        process.state = ProcessState::Terminating;
        Ok(())
    }

    pub fn finish_termination(
        &mut self,
        index: usize,
        exit_status: u32,
    ) -> Result<(), ProcessError> {
        let process = self.process_mut(index)?;
        if process.state != ProcessState::Terminating {
            return Err(ProcessError::InvalidState);
        }
        process.state = ProcessState::Terminated;
        process.exit_status = Some(exit_status);
        Ok(())
    }

    pub fn process(
        &self,
        index: usize,
    ) -> Result<&Process<VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>, ProcessError> {
        self.processes
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(ProcessError::InvalidProcess)
    }

    pub fn process_mut(
        &mut self,
        index: usize,
    ) -> Result<&mut Process<VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>, ProcessError> {
        self.processes
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(ProcessError::InvalidProcess)
    }

    #[must_use]
    pub fn is_live_process(&self, index: usize) -> bool {
        self.process(index).is_ok_and(|process| {
            matches!(
                process.state,
                ProcessState::Initializing | ProcessState::Active | ProcessState::Terminating
            )
        })
    }
}

impl<
        const PROCESSES: usize,
        const VIRTUAL_RANGES: usize,
        const MAPPED_PAGES: usize,
        const HANDLES: usize,
    > Default for ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>
{
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThreadError {
    InvalidProcess,
    Scheduler(SchedulerError),
    Mutant(MutantError),
    ObjectSignal,
}

impl From<SchedulerError> for ThreadError {
    fn from(error: SchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

/// Mutable bundle of dispatcher-object tables used to cancel every queued
/// wait belonging to a terminating thread. This is an explicit narrow model:
/// timeout, alertability, APC interaction, and multiple-object wait atomicity
/// remain unimplemented.
pub struct DispatcherWaiterCleanup<
    'a,
    const OBJECTS: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREAD_OBJECTS: usize,
    const THREAD_WAITERS: usize,
    const PROCESS_OBJECTS: usize,
    const PROCESS_WAITERS: usize,
> {
    objects: &'a mut ObjectTable<OBJECTS>,
    events: &'a mut EventObjectTable<EVENTS, EVENT_WAITERS>,
    semaphores: &'a mut SemaphoreObjectTable<SEMAPHORES, SEMAPHORE_WAITERS>,
    mutants: &'a mut MutantObjectTable<MUTANTS, MUTANT_WAITERS>,
    timers: &'a mut TimerObjectTable<TIMERS, TIMER_WAITERS>,
    thread_objects: &'a mut ThreadObjectTable<THREAD_OBJECTS, THREAD_WAITERS>,
    process_objects: &'a mut ProcessObjectTable<PROCESS_OBJECTS, PROCESS_WAITERS>,
}

impl<
        'a,
        const OBJECTS: usize,
        const EVENTS: usize,
        const EVENT_WAITERS: usize,
        const SEMAPHORES: usize,
        const SEMAPHORE_WAITERS: usize,
        const MUTANTS: usize,
        const MUTANT_WAITERS: usize,
        const TIMERS: usize,
        const TIMER_WAITERS: usize,
        const THREAD_OBJECTS: usize,
        const THREAD_WAITERS: usize,
        const PROCESS_OBJECTS: usize,
        const PROCESS_WAITERS: usize,
    >
    DispatcherWaiterCleanup<
        'a,
        OBJECTS,
        EVENTS,
        EVENT_WAITERS,
        SEMAPHORES,
        SEMAPHORE_WAITERS,
        MUTANTS,
        MUTANT_WAITERS,
        TIMERS,
        TIMER_WAITERS,
        THREAD_OBJECTS,
        THREAD_WAITERS,
        PROCESS_OBJECTS,
        PROCESS_WAITERS,
    >
{
    #[must_use]
    pub fn new(
        objects: &'a mut ObjectTable<OBJECTS>,
        events: &'a mut EventObjectTable<EVENTS, EVENT_WAITERS>,
        semaphores: &'a mut SemaphoreObjectTable<SEMAPHORES, SEMAPHORE_WAITERS>,
        mutants: &'a mut MutantObjectTable<MUTANTS, MUTANT_WAITERS>,
        timers: &'a mut TimerObjectTable<TIMERS, TIMER_WAITERS>,
        thread_objects: &'a mut ThreadObjectTable<THREAD_OBJECTS, THREAD_WAITERS>,
        process_objects: &'a mut ProcessObjectTable<PROCESS_OBJECTS, PROCESS_WAITERS>,
    ) -> Self {
        Self {
            objects,
            events,
            semaphores,
            mutants,
            timers,
            thread_objects,
            process_objects,
        }
    }

    #[must_use]
    pub fn mutants_mut(&mut self) -> &mut MutantObjectTable<MUTANTS, MUTANT_WAITERS> {
        self.mutants
    }

    /// Signal a terminated thread object's completion event. Zero signals are
    /// valid because bare scheduler threads need not have thread objects.
    pub fn signal_thread_terminated<const THREADS: usize>(
        &mut self,
        thread: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<usize, ThreadError> {
        self.thread_objects
            .signal_terminated(thread, scheduler)
            .map_err(|_| ThreadError::ObjectSignal)
    }

    /// Remove the thread from every dispatcher queue and return the number of
    /// queue entries removed.
    pub fn remove_thread(&mut self, thread: usize) -> usize {
        self.events
            .remove_queued_waiter_with_objects(self.objects, thread)
            + self
                .semaphores
                .remove_queued_waiter_with_objects(self.objects, thread)
            + self
                .mutants
                .remove_queued_waiter_with_objects(self.objects, thread)
            + self
                .timers
                .remove_queued_waiter_with_objects(self.objects, thread)
            + self
                .thread_objects
                .remove_queued_waiter_with_objects(self.objects, thread)
            + self
                .process_objects
                .remove_queued_waiter_with_objects(self.objects, thread)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessTerminationSummary {
    pub terminated_threads: usize,
    pub canceled_queue_entries: usize,
    pub abandoned_mutants: usize,
    pub signaled_thread_objects: usize,
    pub woken_process_waiters: usize,
}

/// Terminate a process object together with its scheduler threads in the
/// narrow fixed-capacity model. Thread cleanup precedes final process state
/// transition and process completion signaling. A consistency failure can
/// leave earlier rundown steps applied; this is not yet transactional NT
/// process deletion semantics.
#[allow(clippy::too_many_arguments)]
pub fn nt_terminate_process_with_threads<
    const OBJECTS: usize,
    const HANDLES: usize,
    const PROCESSES: usize,
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const PROCESS_HANDLES: usize,
    const THREADS: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREAD_OBJECTS: usize,
    const THREAD_WAITERS: usize,
    const PROCESS_OBJECTS: usize,
    const PROCESS_WAITERS: usize,
>(
    handles: &HandleTable<HANDLES>,
    processes: &mut ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, PROCESS_HANDLES>,
    threads: &mut ThreadManager<THREADS>,
    cleanup: &mut DispatcherWaiterCleanup<
        '_,
        OBJECTS,
        EVENTS,
        EVENT_WAITERS,
        SEMAPHORES,
        SEMAPHORE_WAITERS,
        MUTANTS,
        MUTANT_WAITERS,
        TIMERS,
        TIMER_WAITERS,
        THREAD_OBJECTS,
        THREAD_WAITERS,
        PROCESS_OBJECTS,
        PROCESS_WAITERS,
    >,
    handle: u32,
    exit_status: u32,
) -> Result<ProcessTerminationSummary, north_core::NtStatus> {
    use north_core::NtStatus;

    let object =
        resolve_process_object(cleanup.objects, handles, handle, PROCESS_TERMINATE_ACCESS)?;
    let Some(process) = cleanup.process_objects.process_for_object(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    if processes.begin_termination(process).is_err() {
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let (terminated_threads, canceled_queue_entries, abandoned_mutants, signaled_thread_objects) =
        threads
            .terminate_process_threads_and_cleanup_dispatcher(process, cleanup)
            .map_err(|_| NtStatus::UNSUCCESSFUL)?;
    if processes.finish_termination(process, exit_status).is_err() {
        return Err(NtStatus::UNSUCCESSFUL);
    }
    let (signaled, woken_process_waiters) = cleanup
        .process_objects
        .signal_terminated_detailed(process, threads.scheduler_mut())
        .map_err(|_| NtStatus::UNSUCCESSFUL)?;
    if signaled != 1 {
        return Err(NtStatus::UNSUCCESSFUL);
    }
    for _ in 0..woken_process_waiters {
        let destroyed = cleanup
            .objects
            .dereference(object, north_core::object::ObjectTypeTag::Process)
            .map_err(|_| NtStatus::UNSUCCESSFUL)?;
        if destroyed {
            let _ = cleanup.process_objects.remove_for_object(object);
        }
    }
    Ok(ProcessTerminationSummary {
        terminated_threads,
        canceled_queue_entries,
        abandoned_mutants,
        signaled_thread_objects,
        woken_process_waiters,
    })
}

/// Fixed-capacity association between process-local thread identities and the
/// internal scheduler. Thread indexes are scheduler slots; no NT thread object
/// or context layout is implied.
#[derive(Clone, Copy, Debug)]
pub struct ThreadManager<const THREADS: usize> {
    scheduler: Scheduler<THREADS>,
    processes: [Option<usize>; THREADS],
}

impl<const THREADS: usize> ThreadManager<THREADS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scheduler: Scheduler::new(),
            processes: [None; THREADS],
        }
    }

    pub fn create_thread<
        const PROCESSES: usize,
        const VIRTUAL_RANGES: usize,
        const MAPPED_PAGES: usize,
        const HANDLES: usize,
    >(
        &mut self,
        processes: &ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>,
        process: usize,
        priority: u8,
        quantum_ticks: u32,
    ) -> Result<usize, ThreadError> {
        let state = processes
            .process(process)
            .map_err(|_| ThreadError::InvalidProcess)?
            .state;
        if !matches!(state, ProcessState::Initializing | ProcessState::Active) {
            return Err(ThreadError::InvalidProcess);
        }
        self.create_thread_with_suspension(processes, process, priority, quantum_ticks, false)
    }

    /// Create a thread and optionally apply an initial suspension count.
    pub fn create_thread_with_suspension<
        const PROCESSES: usize,
        const VIRTUAL_RANGES: usize,
        const MAPPED_PAGES: usize,
        const HANDLES: usize,
    >(
        &mut self,
        processes: &ProcessTable<PROCESSES, VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>,
        process: usize,
        priority: u8,
        quantum_ticks: u32,
        initially_suspended: bool,
    ) -> Result<usize, ThreadError> {
        let state = processes
            .process(process)
            .map_err(|_| ThreadError::InvalidProcess)?
            .state;
        if !matches!(state, ProcessState::Initializing | ProcessState::Active) {
            return Err(ThreadError::InvalidProcess);
        }
        let thread = if initially_suspended {
            self.scheduler.spawn_suspended(priority, quantum_ticks)?
        } else {
            self.scheduler.spawn(priority, quantum_ticks)?
        };
        self.processes[thread] = Some(process);
        Ok(thread)
    }

    /// Remove a newly created ready thread and its process association for
    /// transactional creation rollback. Threads that have ever run or blocked
    /// are rejected by the scheduler.
    pub fn remove_created_thread(&mut self, thread: usize) -> Result<(), ThreadError> {
        self.scheduler.remove_ready(thread)?;
        self.processes[thread] = None;
        Ok(())
    }

    /// Terminate one thread slot without process-wide iteration.
    pub fn terminate_thread(&mut self, thread: usize) -> Result<(), ThreadError> {
        self.scheduler.thread(thread)?;
        self.scheduler.terminate(thread)?;
        Ok(())
    }

    #[must_use]
    pub fn scheduler(&self) -> &Scheduler<THREADS> {
        &self.scheduler
    }

    #[must_use]
    pub fn scheduler_mut(&mut self) -> &mut Scheduler<THREADS> {
        &mut self.scheduler
    }

    pub fn thread_process(&self, thread: usize) -> Result<usize, ThreadError> {
        self.scheduler.thread(thread)?;
        self.processes
            .get(thread)
            .copied()
            .flatten()
            .ok_or(ThreadError::InvalidProcess)
    }

    /// Terminate every non-terminated scheduler slot belonging to `process`.
    /// Returns the number of slots transitioned by this call.
    pub fn terminate_process_threads(&mut self, process: usize) -> usize {
        let mut terminated = 0usize;
        for thread in 0..THREADS {
            if self.processes[thread] != Some(process) {
                continue;
            }
            let Ok(control) = self.scheduler.thread(thread) else {
                continue;
            };
            if control.state == ThreadState::Terminated {
                continue;
            }
            if self.scheduler.terminate(thread).is_ok() {
                terminated += 1;
            }
        }
        terminated
    }

    /// Terminate a process's threads and abandon every mutant they own.
    /// Returns `(terminated_threads, abandoned_mutants)`. This narrow helper
    /// applies termination first and abandonment second; a consistency error
    /// can therefore leave earlier transitions applied.
    pub fn terminate_process_threads_and_abandon_mutants<
        const OBJECTS: usize,
        const MUTANTS: usize,
        const WAITERS: usize,
    >(
        &mut self,
        objects: &mut ObjectTable<OBJECTS>,
        process: usize,
        mutant_objects: &mut MutantObjectTable<MUTANTS, WAITERS>,
    ) -> Result<(usize, usize), ThreadError> {
        let mut terminated = 0usize;
        let mut abandoned = 0usize;
        for thread in 0..THREADS {
            if self.processes[thread] != Some(process) {
                continue;
            }
            let Ok(control) = self.scheduler.thread(thread) else {
                continue;
            };
            if control.state == ThreadState::Terminated {
                continue;
            }
            self.scheduler.terminate(thread)?;
            terminated += 1;
            abandoned += mutant_objects
                .abandon_owned_mutants(objects, thread, &mut self.scheduler)
                .map_err(ThreadError::Mutant)?;
        }
        Ok((terminated, abandoned))
    }

    /// Terminate a process's threads after removing their queued dispatcher
    /// waits, then abandon mutants they own. Returns `(terminated_threads,
    /// canceled_queue_entries, abandoned_mutants, signaled_thread_objects)`. Cancellation precedes
    /// scheduler termination so a terminated thread cannot later be woken
    /// through a stale queue entry in this narrow single-processor model.
    pub fn terminate_process_threads_and_cleanup_dispatcher<
        const OBJECTS: usize,
        const EVENTS: usize,
        const EVENT_WAITERS: usize,
        const SEMAPHORES: usize,
        const SEMAPHORE_WAITERS: usize,
        const MUTANTS: usize,
        const MUTANT_WAITERS: usize,
        const TIMERS: usize,
        const TIMER_WAITERS: usize,
        const THREAD_OBJECTS: usize,
        const THREAD_WAITERS: usize,
        const PROCESS_OBJECTS: usize,
        const PROCESS_WAITERS: usize,
    >(
        &mut self,
        process: usize,
        cleanup: &mut DispatcherWaiterCleanup<
            '_,
            OBJECTS,
            EVENTS,
            EVENT_WAITERS,
            SEMAPHORES,
            SEMAPHORE_WAITERS,
            MUTANTS,
            MUTANT_WAITERS,
            TIMERS,
            TIMER_WAITERS,
            THREAD_OBJECTS,
            THREAD_WAITERS,
            PROCESS_OBJECTS,
            PROCESS_WAITERS,
        >,
    ) -> Result<(usize, usize, usize, usize), ThreadError> {
        let mut terminated = 0usize;
        let mut canceled = 0usize;
        let mut abandoned = 0usize;
        let mut signaled = 0usize;
        for thread in 0..THREADS {
            if self.processes[thread] != Some(process) {
                continue;
            }
            let Ok(control) = self.scheduler.thread(thread) else {
                continue;
            };
            if control.state == ThreadState::Terminated {
                continue;
            }
            canceled += cleanup.remove_thread(thread);
            self.scheduler.terminate(thread)?;
            terminated += 1;
            abandoned += cleanup
                .mutants
                .abandon_owned_mutants(cleanup.objects, thread, &mut self.scheduler)
                .map_err(ThreadError::Mutant)?;
            signaled += cleanup.signal_thread_terminated(thread, &mut self.scheduler)?;
        }
        Ok((terminated, canceled, abandoned, signaled))
    }
}

impl<const THREADS: usize> Default for ThreadManager<THREADS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use north_core::object::{ObjectTable, ObjectTypeTag};

    const USER_BASE_PAGE: u64 = 0x1000;
    const USER_PAGES: u64 = 0x1000;

    #[test]
    fn lifecycle_transitions_are_ordered() {
        let mut table = ProcessTable::<2, 8, 16, 4>::new();
        let process = table
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        assert_eq!(
            table.process(process).unwrap().state,
            ProcessState::Initializing
        );
        assert_eq!(
            table.finish_termination(process, 0),
            Err(ProcessError::InvalidState)
        );
        table.activate(process).unwrap();
        assert_eq!(table.activate(process), Err(ProcessError::InvalidState));
        table.begin_termination(process).unwrap();
        table.finish_termination(process, 0x42).unwrap();
        assert_eq!(table.process(process).unwrap().exit_status, Some(0x42));
        assert!(!table.is_live_process(process));
    }

    #[test]
    fn processes_have_independent_identical_virtual_namespaces() {
        let mut table = ProcessTable::<2, 8, 16, 4>::new();
        let first = table
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        let second = table
            .create_process(Some(first), USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        let first_base = table
            .process_mut(first)
            .unwrap()
            .address_space_mut()
            .reserve_pages(4, 4)
            .unwrap();
        let second_base = table
            .process_mut(second)
            .unwrap()
            .address_space_mut()
            .reserve_pages(4, 4)
            .unwrap();
        assert_eq!(first_base, second_base);
    }

    #[test]
    fn process_local_handles_integrate_with_shared_object_lifetime() {
        let mut table = ProcessTable::<1, 8, 16, 2>::new();
        let process = table
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        let mut objects = ObjectTable::<2>::new();
        let event = objects.create(ObjectTypeTag::Event).unwrap();
        let handle = table
            .process_mut(process)
            .unwrap()
            .handles_mut()
            .open(&mut objects, event, ObjectTypeTag::Event, 0x1)
            .unwrap();
        assert_eq!(
            table
                .process(process)
                .unwrap()
                .handles()
                .resolve(handle, ObjectTypeTag::Event, 0x1),
            Ok(event)
        );
    }

    #[test]
    fn invalid_parent_and_capacity_are_explicit() {
        let mut table = ProcessTable::<1, 8, 16, 2>::new();
        assert_eq!(
            table.create_process(Some(99), USER_BASE_PAGE, USER_PAGES),
            Err(ProcessError::InvalidParent)
        );
        table
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        assert_eq!(
            table.create_process(None, USER_BASE_PAGE, USER_PAGES),
            Err(ProcessError::TableFull)
        );
    }

    #[test]
    fn threads_bind_to_processes_and_participate_in_scheduler() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut threads = ThreadManager::<2>::new();
        let first = threads.create_thread(&processes, process, 8, 2).unwrap();
        let second = threads.create_thread(&processes, process, 8, 2).unwrap();
        assert_eq!(threads.thread_process(first), Ok(process));
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(first));
        assert_eq!(threads.scheduler_mut().yield_current(), Ok(second));
    }

    #[test]
    fn process_termination_cleans_up_thread_slots_and_blocks_new_threads() {
        let mut processes = ProcessTable::<1, 8, 16, 2>::new();
        let process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(process).unwrap();
        let mut threads = ThreadManager::<2>::new();
        let first = threads.create_thread(&processes, process, 8, 2).unwrap();
        let second = threads.create_thread(&processes, process, 8, 2).unwrap();
        processes.begin_termination(process).unwrap();
        assert_eq!(
            threads.create_thread(&processes, process, 8, 2),
            Err(ThreadError::InvalidProcess)
        );
        assert_eq!(threads.terminate_process_threads(process), 2);
        assert_eq!(
            threads.scheduler().thread(first).unwrap().state,
            ThreadState::Terminated
        );
        assert_eq!(
            threads.scheduler().thread(second).unwrap().state,
            ThreadState::Terminated
        );
    }

    #[test]
    fn process_thread_termination_abandons_owned_mutants_and_wakes_waiter() {
        use north_core::object::HandleTable;
        use north_core::system_calls::{
            nt_create_mutant, nt_wait_mutant, MutantObjectTable, MUTANT_ALL_ACCESS,
        };
        use north_core::NtStatus;

        let mut processes = ProcessTable::<2, 8, 16, 2>::new();
        let owner_process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        let waiter_process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(owner_process).unwrap();
        processes.activate(waiter_process).unwrap();
        let mut threads = ThreadManager::<2>::new();
        let owner = threads
            .create_thread(&processes, owner_process, 8, 10)
            .unwrap();
        let waiter = threads
            .create_thread(&processes, waiter_process, 8, 10)
            .unwrap();
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(owner));

        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let (handle, object) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            threads.scheduler(),
            MUTANT_ALL_ACCESS,
            true,
        )
        .unwrap();
        assert_eq!(threads.scheduler_mut().yield_current(), Ok(waiter));
        assert_eq!(
            nt_wait_mutant(
                &mut objects,
                &handles,
                &mut mutants,
                threads.scheduler_mut(),
                handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(threads.scheduler().current_thread(), Some(owner));

        assert_eq!(
            threads.terminate_process_threads_and_abandon_mutants(
                &mut objects,
                owner_process,
                &mut mutants
            ),
            Ok((1, 1))
        );
        assert_eq!(
            threads.scheduler().thread(owner).unwrap().state,
            ThreadState::Terminated
        );
        assert_eq!(
            threads.scheduler().thread(waiter).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(mutants.mutant_for_object(object).unwrap().owner(), None);
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(waiter));
        assert_eq!(
            nt_wait_mutant(
                &mut objects,
                &handles,
                &mut mutants,
                threads.scheduler_mut(),
                handle,
            ),
            NtStatus::ABANDONED_WAIT_0
        );
        assert_eq!(
            mutants.mutant_for_object(object).unwrap().owner(),
            Some(waiter)
        );
    }

    #[test]
    fn thread_termination_cancels_queued_waits_before_abandoning_mutants() {
        use north_core::object::HandleTable;
        use north_core::system_calls::{
            nt_create_event, nt_create_mutant, nt_wait_event, EventObjectTable, MutantObjectTable,
            SemaphoreObjectTable, TimerObjectTable, EVENT_ALL_ACCESS, MUTANT_ALL_ACCESS,
        };
        use north_core::NtStatus;

        let mut processes = ProcessTable::<2, 8, 16, 2>::new();
        let owner_process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        let waiter_process = processes
            .create_process(None, USER_BASE_PAGE, USER_PAGES)
            .unwrap();
        processes.activate(owner_process).unwrap();
        processes.activate(waiter_process).unwrap();
        let mut threads = ThreadManager::<2>::new();
        let owner = threads
            .create_thread(&processes, owner_process, 8, 10)
            .unwrap();
        let waiter = threads
            .create_thread(&processes, waiter_process, 8, 10)
            .unwrap();
        assert_eq!(threads.scheduler_mut().schedule_next(), Ok(owner));

        let mut objects = ObjectTable::<5>::new();
        let mut handles = HandleTable::<3>::new();
        let mut events = EventObjectTable::<1, 1>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let (event_handle, event_object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let (_mutant_handle, mutant_object) = nt_create_mutant(
            &mut objects,
            &mut handles,
            &mut mutants,
            threads.scheduler(),
            MUTANT_ALL_ACCESS,
            true,
        )
        .unwrap();
        assert_eq!(threads.scheduler_mut().yield_current(), Ok(waiter));
        assert_eq!(
            nt_wait_event(
                &mut objects,
                &handles,
                &mut events,
                threads.scheduler_mut(),
                event_handle,
            ),
            NtStatus::PENDING
        );
        assert_eq!(
            events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            1
        );

        let mut thread_objects = ThreadObjectTable::<2, 1>::new();
        let mut process_objects = ProcessObjectTable::<1, 1>::new();
        let waiter_object = objects.create(ObjectTypeTag::Thread).unwrap();
        objects
            .set_metadata(waiter_object, ObjectTypeTag::Thread, waiter as u64)
            .unwrap();
        thread_objects
            .create(waiter_object, waiter_process, waiter)
            .unwrap();
        let owner_object = objects.create(ObjectTypeTag::Thread).unwrap();
        objects
            .set_metadata(owner_object, ObjectTypeTag::Thread, owner as u64)
            .unwrap();
        thread_objects
            .create(owner_object, owner_process, owner)
            .unwrap();
        objects
            .reference(owner_object, ObjectTypeTag::Thread)
            .unwrap();
        thread_objects
            .entry_mut_for_object(owner_object)
            .unwrap()
            .wait_completion(owner)
            .unwrap();
        assert_eq!(
            thread_objects
                .entry_for_object(owner_object)
                .unwrap()
                .completion_waiter_count(),
            1
        );

        let owner_process_object = objects.create(ObjectTypeTag::Process).unwrap();
        objects
            .set_metadata(
                owner_process_object,
                ObjectTypeTag::Process,
                owner_process as u64,
            )
            .unwrap();
        process_objects
            .create(owner_process_object, owner_process)
            .unwrap();
        let owner_process_handle = handles
            .open(
                &mut objects,
                owner_process_object,
                ObjectTypeTag::Process,
                PROCESS_TERMINATE_ACCESS,
            )
            .unwrap();

        let mut cleanup = DispatcherWaiterCleanup::new(
            &mut objects,
            &mut events,
            &mut semaphores,
            &mut mutants,
            &mut timers,
            &mut thread_objects,
            &mut process_objects,
        );
        assert_eq!(
            threads.terminate_process_threads_and_cleanup_dispatcher(waiter_process, &mut cleanup),
            Ok((1, 1, 0, 1))
        );
        assert_eq!(
            threads.scheduler().thread(waiter).unwrap().state,
            ThreadState::Terminated
        );
        assert_eq!(cleanup.remove_thread(waiter), 0);
        assert_eq!(
            nt_terminate_process_with_threads(
                &handles,
                &mut processes,
                &mut threads,
                &mut cleanup,
                owner_process_handle,
                0x55,
            ),
            Ok(ProcessTerminationSummary {
                terminated_threads: 1,
                canceled_queue_entries: 1,
                abandoned_mutants: 1,
                signaled_thread_objects: 1,
                woken_process_waiters: 0,
            })
        );
        assert_eq!(
            processes.process(owner_process).unwrap().state,
            ProcessState::Terminated
        );
        assert_eq!(
            processes.process(owner_process).unwrap().exit_status,
            Some(0x55)
        );
        assert!(process_objects
            .entry_for_object(owner_process_object)
            .unwrap()
            .completion_signaled());
        assert_eq!(
            events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            mutants.mutant_for_object(mutant_object).unwrap().owner(),
            None
        );
        assert!(thread_objects
            .entry_for_object(waiter_object)
            .unwrap()
            .completion_signaled());
        assert_eq!(
            thread_objects
                .entry_for_object(owner_object)
                .unwrap()
                .completion_waiter_count(),
            0
        );
        assert!(thread_objects
            .entry_for_object(owner_object)
            .unwrap()
            .completion_signaled());
        assert_eq!(
            threads.scheduler().thread(owner).unwrap().state,
            ThreadState::Terminated
        );
    }
}
