// SPDX-License-Identifier: MIT OR Apache-2.0
//! Narrow blocking multi-object dispatcher-wait infrastructure.
//!
//! This module is internal PROJECTNORTH infrastructure. It implements a
//! fixed-capacity wait-any registry and exact rollback/cancellation plumbing;
//! it does not yet implement production NT wait blocks, wait-all blocking,
//! timeout wakes, alertable waits, APC interaction, or SMP locking.

use crate::hash_index::{hash_usize, HashIndex};
use crate::object::{ObjectTable, ObjectTypeTag};
use crate::scheduler::{Scheduler, ThreadState};
use crate::system_calls::{
    nt_wait_multiple_core_dispatcher_objects_zero_timeout, CoreDispatcherTables,
    CORE_DISPATCHER_MULTI_WAIT_MAX_HANDLES, EVENT_SYNCHRONIZE,
};
use crate::NtStatus;

/// Registered blocking wait-any multi-object wait. Every listed object holds
/// one object reference and one bare waiter queue entry for `thread` until
/// the wait is completed or canceled.
#[derive(Clone, Copy, Debug)]
pub struct MultiWaitRegistration {
    pub thread: usize,
    pub objects: [Option<(ObjectTypeTag, usize)>; CORE_DISPATCHER_MULTI_WAIT_MAX_HANDLES],
    pub deadline_ticks: Option<u64>,
}

/// Deterministic timeout input for internal dispatcher waits. The caller
/// supplies the current tick and a nonzero relative tick count in the same
/// clock domain used by the expiration scan; conversion from NT 100 ns timeout
/// units is a separate marshaling responsibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultiWaitTimeout {
    pub current_ticks: u64,
    pub relative_ticks: u64,
}

impl MultiWaitTimeout {
    #[must_use]
    pub const fn deadline_ticks(self) -> u64 {
        self.current_ticks.saturating_add(self.relative_ticks)
    }
}

/// Fixed-capacity registry of blocked multi-object waits.
#[derive(Clone, Copy, Debug)]
pub struct MultiWaitTable<const WAITS: usize> {
    entries: [Option<MultiWaitRegistration>; WAITS],
    index: HashIndex<WAITS>,
    len: usize,
    /// Guaranteed lower bound on the lowest unoccupied slot index.
    free_hint: usize,
}

impl<const WAITS: usize> MultiWaitTable<WAITS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; WAITS],
            index: HashIndex::new(),
            len: 0,
            free_hint: 0,
        }
    }

    fn find_slot(&self, thread: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        if HashIndex::<WAITS>::ENABLED {
            return self.index.find(hash_usize(thread), |slot| {
                self.entries[slot].is_some_and(|entry| entry.thread == thread)
            });
        }
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.thread == thread))
    }

    #[must_use]
    pub fn has_thread(&self, thread: usize) -> bool {
        self.find_slot(thread).is_some()
    }

    pub fn insert(&mut self, registration: MultiWaitRegistration) -> Result<(), NtStatus> {
        if self.has_thread(registration.thread) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let Some(rel) = self.entries[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        let slot = self.free_hint + rel;
        let thread = registration.thread;
        self.entries[slot] = Some(registration);
        self.index.insert(slot, hash_usize(thread));
        self.len += 1;
        self.free_hint = slot + 1;
        Ok(())
    }

    pub fn remove_thread(&mut self, thread: usize) -> Option<MultiWaitRegistration> {
        let index = self.find_slot(thread)?;
        let entry = self.entries[index].take()?;
        self.index.remove(index, hash_usize(thread));
        self.len -= 1;
        if index < self.free_hint {
            self.free_hint = index;
        }
        Some(entry)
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

impl<const WAITS: usize> Default for MultiWaitTable<WAITS> {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::too_many_arguments)]
fn remove_queue_entries<
    const N: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
>(
    objects: &mut ObjectTable<N>,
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
    thread: usize,
    wait_objects: &[Option<(ObjectTypeTag, usize)>],
    dereference_missing: bool,
) -> usize {
    let mut removed = 0usize;
    for (type_tag, object) in wait_objects.iter().flatten().copied() {
        let was_removed = match type_tag {
            ObjectTypeTag::Event => tables
                .events
                .event_mut_for_object(object)
                .is_some_and(|event| event.remove_waiter(thread)),
            ObjectTypeTag::Semaphore => tables
                .semaphores
                .semaphore_mut_for_object(object)
                .is_some_and(|semaphore| semaphore.remove_waiter(thread)),
            ObjectTypeTag::Mutant => tables
                .mutants
                .mutant_mut_for_object(object)
                .is_some_and(|mutant| mutant.remove_waiter(thread)),
            ObjectTypeTag::Timer => tables
                .timers
                .timer_mut_for_object(object)
                .is_some_and(|timer| timer.remove_waiter(thread)),
            _ => false,
        };
        if was_removed {
            removed += 1;
        }
        if !was_removed && !dereference_missing {
            continue;
        }
        let destroyed = objects.dereference(object, type_tag).unwrap_or(false);
        if destroyed {
            match type_tag {
                ObjectTypeTag::Event => {
                    let _ = tables.events.remove_for_object(object);
                }
                ObjectTypeTag::Semaphore => {
                    let _ = tables.semaphores.remove_for_object(object);
                }
                ObjectTypeTag::Mutant => {
                    let _ = tables.mutants.remove_for_object(object);
                }
                ObjectTypeTag::Timer => {
                    let _ = tables.timers.remove_for_object(object);
                }
                _ => {}
            }
        }
    }
    removed
}

type MultiWaitTables<
    'a,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
> = CoreDispatcherTables<
    'a,
    EVENTS,
    EVENT_WAITERS,
    SEMAPHORES,
    SEMAPHORE_WAITERS,
    MUTANTS,
    MUTANT_WAITERS,
    TIMERS,
    TIMER_WAITERS,
>;

/// Queue the current thread in a blocking wait-any multi-object wait. The
/// function first performs the transactional zero-timeout acquisition path;
/// only when every object is unsatisfiable does it pin and queue every object,
/// register the wait, and block the scheduler thread.
///
/// Object-signal callers must invoke [`nt_complete_multiobject_wait_wakeups`]
/// in the same critical section after an object-aware signal/release or timer
/// expiration operation so stale queue entries and wait-held references are
/// removed exactly once.
#[allow(clippy::too_many_arguments)]
pub fn nt_wait_multiple_core_dispatcher_objects_wait_any<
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
    const WAITS: usize,
>(
    objects: &mut ObjectTable<N>,
    handles: &crate::object::HandleTable<H>,
    tables: &mut MultiWaitTables<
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
    multiwaits: &mut MultiWaitTable<WAITS>,
    timeout: Option<MultiWaitTimeout>,
    wait_handles: &[u32],
) -> NtStatus {
    let immediate = nt_wait_multiple_core_dispatcher_objects_zero_timeout(
        objects,
        handles,
        &mut *tables,
        scheduler,
        wait_handles,
        true,
    );
    if immediate != NtStatus::TIMEOUT {
        return immediate;
    }
    if timeout.is_some_and(|timeout| timeout.relative_ticks == 0) {
        return NtStatus::TIMEOUT;
    }
    let Some(thread) = scheduler.current_thread() else {
        return NtStatus::UNSUCCESSFUL;
    };
    if multiwaits.has_thread(thread) {
        return NtStatus::INVALID_PARAMETER;
    }

    let mut wait_objects = [None::<(ObjectTypeTag, usize)>; CORE_DISPATCHER_MULTI_WAIT_MAX_HANDLES];
    let mut pinned_count = 0usize;
    for (index, handle) in wait_handles.iter().copied().enumerate() {
        let Ok((_, type_tag, _)) = handles.inspect(handle) else {
            return NtStatus::INVALID_HANDLE;
        };
        let Ok(object) = handles.resolve(handle, type_tag, EVENT_SYNCHRONIZE) else {
            return NtStatus::INVALID_HANDLE;
        };
        if objects.reference(object, type_tag).is_err() {
            let _ = remove_queue_entries(
                objects,
                &mut *tables,
                thread,
                &wait_objects[..pinned_count],
                true,
            );
            return NtStatus::UNSUCCESSFUL;
        }
        wait_objects[index] = Some((type_tag, object));
        pinned_count += 1;
        let queued = match type_tag {
            ObjectTypeTag::Event => tables
                .events
                .event_mut_for_object(object)
                .is_some_and(|event| event.queue_waiter(thread).is_ok()),
            ObjectTypeTag::Semaphore => tables
                .semaphores
                .semaphore_mut_for_object(object)
                .is_some_and(|semaphore| semaphore.queue_waiter(thread).is_ok()),
            ObjectTypeTag::Mutant => tables
                .mutants
                .mutant_mut_for_object(object)
                .is_some_and(|mutant| mutant.queue_waiter(thread).is_ok()),
            ObjectTypeTag::Timer => tables
                .timers
                .timer_mut_for_object(object)
                .is_some_and(|timer| timer.queue_waiter(thread).is_ok()),
            _ => false,
        };
        if !queued {
            let _ = remove_queue_entries(
                objects,
                &mut *tables,
                thread,
                &wait_objects[..pinned_count],
                true,
            );
            return NtStatus::INSUFFICIENT_RESOURCES;
        }
    }

    let registration = MultiWaitRegistration {
        thread,
        objects: wait_objects,
        deadline_ticks: timeout.map(MultiWaitTimeout::deadline_ticks),
    };
    if multiwaits.insert(registration).is_err() {
        let _ = remove_queue_entries(
            objects,
            &mut *tables,
            thread,
            &wait_objects[..pinned_count],
            true,
        );
        return NtStatus::INSUFFICIENT_RESOURCES;
    }
    if scheduler.block_current().is_err() {
        let _ = multiwaits.remove_thread(thread);
        let _ = remove_queue_entries(
            objects,
            &mut *tables,
            thread,
            &wait_objects[..pinned_count],
            true,
        );
        return NtStatus::UNSUCCESSFUL;
    }
    NtStatus::PENDING
}

/// Complete every registered multi-object wait whose thread was woken by an
/// object-aware signal operation. Remaining queue entries are removed and
/// their object references released. The entry in the object that performed
/// the wake has already been removed and dereferenced by that object-aware
/// signal operation, so this helper releases only entries still present.
#[allow(clippy::too_many_arguments)]
pub fn nt_complete_multiobject_wait_wakeups<
    const N: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREADS: usize,
    const WAITS: usize,
>(
    objects: &mut ObjectTable<N>,
    tables: &mut MultiWaitTables<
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
    scheduler: &Scheduler<THREADS>,
    multiwaits: &mut MultiWaitTable<WAITS>,
) -> usize {
    if multiwaits.is_empty() {
        return 0;
    }
    let mut completed = 0usize;
    for index in 0..WAITS {
        let Some(thread) = multiwaits.entries[index].map(|entry| entry.thread) else {
            continue;
        };
        let waiting = scheduler
            .thread(thread)
            .is_ok_and(|control| control.state == ThreadState::Waiting);
        if waiting {
            continue;
        }
        let Some(registration) = multiwaits.remove_thread(thread) else {
            continue;
        };
        let _ = remove_queue_entries(objects, &mut *tables, thread, &registration.objects, false);
        completed += 1;
    }
    completed
}

/// Expire registered waits whose deterministic deadline has been reached.
/// Queue entries and wait-held references are removed before the waiting
/// thread is woken. The caller determines ordering when an object signal and
/// timeout occur in the same critical section; this helper only expires
/// registrations whose threads are still in the scheduler waiting state.
#[allow(clippy::too_many_arguments)]
pub fn nt_expire_multiobject_wait_timeouts<
    const N: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const THREADS: usize,
    const WAITS: usize,
>(
    objects: &mut ObjectTable<N>,
    tables: &mut MultiWaitTables<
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
    multiwaits: &mut MultiWaitTable<WAITS>,
    current_ticks: u64,
) -> usize {
    if multiwaits.is_empty() {
        return 0;
    }
    let mut expired = 0usize;
    for index in 0..WAITS {
        let Some(registration) = multiwaits.entries[index] else {
            continue;
        };
        let Some(deadline) = registration.deadline_ticks else {
            continue;
        };
        if deadline > current_ticks {
            continue;
        }
        let waiting = scheduler
            .thread(registration.thread)
            .is_ok_and(|control| control.state == ThreadState::Waiting);
        if !waiting {
            continue;
        }
        let Some(registration) = multiwaits.remove_thread(registration.thread) else {
            continue;
        };
        let _ = remove_queue_entries(
            objects,
            &mut *tables,
            registration.thread,
            &registration.objects,
            false,
        );
        let _ = scheduler.wake(registration.thread);
        expired += 1;
    }
    expired
}

/// Cancel a thread's registered multi-object wait, removing every still
/// queued object wait and releasing the associated wait-held references.
#[allow(clippy::too_many_arguments)]
pub fn nt_cancel_multiobject_wait<
    const N: usize,
    const EVENTS: usize,
    const EVENT_WAITERS: usize,
    const SEMAPHORES: usize,
    const SEMAPHORE_WAITERS: usize,
    const MUTANTS: usize,
    const MUTANT_WAITERS: usize,
    const TIMERS: usize,
    const TIMER_WAITERS: usize,
    const WAITS: usize,
>(
    objects: &mut ObjectTable<N>,
    tables: &mut MultiWaitTables<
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
    multiwaits: &mut MultiWaitTable<WAITS>,
    thread: usize,
) -> bool {
    let Some(registration) = multiwaits.remove_thread(thread) else {
        return false;
    };
    let _ = remove_queue_entries(objects, &mut *tables, thread, &registration.objects, false);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{HandleTable, ObjectTable};
    use crate::system_calls::{
        nt_create_event, nt_create_semaphore, nt_set_event, EventObjectTable, MutantObjectTable,
        SemaphoreObjectTable, TimerObjectTable, EVENT_ALL_ACCESS, SEMAPHORE_ALL_ACCESS,
    };

    struct Fixture {
        objects: ObjectTable<4>,
        handles: HandleTable<4>,
        events: EventObjectTable<1, 1>,
        semaphores: SemaphoreObjectTable<1, 1>,
        mutants: MutantObjectTable<1, 1>,
        timers: TimerObjectTable<1, 1>,
        scheduler: Scheduler<2>,
    }

    impl Fixture {
        fn new() -> (Self, usize) {
            let mut fixture = Self {
                objects: ObjectTable::new(),
                handles: HandleTable::new(),
                events: EventObjectTable::new(),
                semaphores: SemaphoreObjectTable::new(),
                mutants: MutantObjectTable::new(),
                timers: TimerObjectTable::new(),
                scheduler: Scheduler::new(),
            };
            let thread = fixture.scheduler.spawn(8, 2).unwrap();
            assert_eq!(fixture.scheduler.schedule_next(), Ok(thread));
            (fixture, thread)
        }
    }

    #[test]
    fn blocked_wait_any_wakes_once_and_removes_other_object_queues() {
        let (mut fixture, thread) = Fixture::new();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let (semaphore_handle, semaphore_object) = nt_create_semaphore(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.semaphores,
            SEMAPHORE_ALL_ACCESS,
            0,
            1,
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        let status = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_wait_multiple_core_dispatcher_objects_wait_any(
                &mut fixture.objects,
                &fixture.handles,
                &mut tables,
                &mut fixture.scheduler,
                &mut multiwaits,
                None,
                &[event_handle, semaphore_handle],
            )
        };
        assert_eq!(status, NtStatus::PENDING);
        assert_eq!(multiwaits.len(), 1);
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            1
        );
        assert_eq!(
            fixture
                .semaphores
                .semaphore_for_object(semaphore_object)
                .unwrap()
                .waiter_count(),
            1
        );
        assert_eq!(
            fixture.scheduler.thread(thread).unwrap().state,
            ThreadState::Waiting
        );

        assert_eq!(
            nt_set_event(
                &mut fixture.objects,
                &fixture.handles,
                &mut fixture.events,
                &mut fixture.scheduler,
                event_handle,
            ),
            NtStatus::SUCCESS
        );
        let completed = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_complete_multiobject_wait_wakeups(
                &mut fixture.objects,
                &mut tables,
                &fixture.scheduler,
                &mut multiwaits,
            )
        };
        assert_eq!(completed, 1);
        assert!(multiwaits.is_empty());
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            fixture
                .semaphores
                .semaphore_for_object(semaphore_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            fixture.scheduler.thread(thread).unwrap().state,
            ThreadState::Ready
        );
    }

    #[test]
    fn cancellation_removes_all_wait_queue_entries_and_registration() {
        let (mut fixture, thread) = Fixture::new();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let (semaphore_handle, semaphore_object) = nt_create_semaphore(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.semaphores,
            SEMAPHORE_ALL_ACCESS,
            0,
            1,
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        assert_eq!(
            {
                let mut tables = CoreDispatcherTables {
                    events: &mut fixture.events,
                    semaphores: &mut fixture.semaphores,
                    mutants: &mut fixture.mutants,
                    timers: &mut fixture.timers,
                };
                nt_wait_multiple_core_dispatcher_objects_wait_any(
                    &mut fixture.objects,
                    &fixture.handles,
                    &mut tables,
                    &mut fixture.scheduler,
                    &mut multiwaits,
                    None,
                    &[event_handle, semaphore_handle],
                )
            },
            NtStatus::PENDING
        );
        assert!(
            {
                let mut tables = CoreDispatcherTables {
                    events: &mut fixture.events,
                    semaphores: &mut fixture.semaphores,
                    mutants: &mut fixture.mutants,
                    timers: &mut fixture.timers,
                };
                nt_cancel_multiobject_wait(
                    &mut fixture.objects,
                    &mut tables,
                    &mut multiwaits,
                    thread,
                )
            },
            "registration must be canceled"
        );
        assert!(multiwaits.is_empty());
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            fixture
                .semaphores
                .semaphore_for_object(semaphore_object)
                .unwrap()
                .waiter_count(),
            0
        );
    }

    #[test]
    fn finite_timeout_expires_registration_and_wakes_waiter_at_deadline() {
        let (mut fixture, thread) = Fixture::new();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        let status = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_wait_multiple_core_dispatcher_objects_wait_any(
                &mut fixture.objects,
                &fixture.handles,
                &mut tables,
                &mut fixture.scheduler,
                &mut multiwaits,
                Some(MultiWaitTimeout {
                    current_ticks: 10,
                    relative_ticks: 5,
                }),
                &[event_handle],
            )
        };
        assert_eq!(status, NtStatus::PENDING);
        assert_eq!(multiwaits.entries[0].unwrap().deadline_ticks, Some(15));
        let expire_at = |fixture: &mut Fixture, multiwaits: &mut MultiWaitTable<1>, ticks| {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_expire_multiobject_wait_timeouts(
                &mut fixture.objects,
                &mut tables,
                &mut fixture.scheduler,
                multiwaits,
                ticks,
            )
        };
        assert_eq!(expire_at(&mut fixture, &mut multiwaits, 14), 0);
        assert_eq!(
            fixture.scheduler.thread(thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(expire_at(&mut fixture, &mut multiwaits, 15), 1);
        assert!(multiwaits.is_empty());
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            fixture.scheduler.thread(thread).unwrap().state,
            ThreadState::Ready
        );
    }

    #[test]
    fn zero_relative_timeout_does_not_register_or_block() {
        let (mut fixture, thread) = Fixture::new();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        let status = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_wait_multiple_core_dispatcher_objects_wait_any(
                &mut fixture.objects,
                &fixture.handles,
                &mut tables,
                &mut fixture.scheduler,
                &mut multiwaits,
                Some(MultiWaitTimeout {
                    current_ticks: 10,
                    relative_ticks: 0,
                }),
                &[event_handle],
            )
        };
        assert_eq!(status, NtStatus::TIMEOUT);
        assert!(multiwaits.is_empty());
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            fixture.scheduler.thread(thread).unwrap().state,
            ThreadState::Running
        );
    }

    #[test]
    fn queue_capacity_failure_rolls_back_without_blocking_or_registering() {
        let (mut fixture, thread) = Fixture::new();
        let other = fixture.scheduler.spawn(8, 2).unwrap();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let (semaphore_handle, semaphore_object) = nt_create_semaphore(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.semaphores,
            SEMAPHORE_ALL_ACCESS,
            0,
            1,
        )
        .unwrap();
        fixture
            .events
            .event_mut_for_object(event_object)
            .unwrap()
            .queue_waiter(other)
            .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        let status = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_wait_multiple_core_dispatcher_objects_wait_any(
                &mut fixture.objects,
                &fixture.handles,
                &mut tables,
                &mut fixture.scheduler,
                &mut multiwaits,
                None,
                &[event_handle, semaphore_handle],
            )
        };
        assert_eq!(status, NtStatus::INSUFFICIENT_RESOURCES);
        assert!(multiwaits.is_empty());
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            1
        );
        assert_eq!(
            fixture
                .semaphores
                .semaphore_for_object(semaphore_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            fixture.scheduler.thread(thread).unwrap().state,
            ThreadState::Running
        );
    }

    /// A wait-any over [event, semaphore] with both unsignaled blocks; then
    /// signal the semaphore (the *second* handle) and complete: the waiter
    /// wakes with SUCCESS and every non-winning queue entry is removed.
    #[test]
    fn wait_any_wakes_on_any_signaled_member_not_only_the_first() {
        let (mut fixture, thread) = Fixture::new();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let (semaphore_handle, semaphore_object) = nt_create_semaphore(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.semaphores,
            SEMAPHORE_ALL_ACCESS,
            0,
            1,
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        let status = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_wait_multiple_core_dispatcher_objects_wait_any(
                &mut fixture.objects,
                &fixture.handles,
                &mut tables,
                &mut fixture.scheduler,
                &mut multiwaits,
                None,
                &[event_handle, semaphore_handle],
            )
        };
        assert_eq!(status, NtStatus::PENDING);
        // Signal the semaphore by releasing it: the second object, not the first.
        // The release wakes the queued waiter immediately, so the prior count is 0.
        assert_eq!(
            crate::system_calls::nt_release_semaphore(
                &mut fixture.objects,
                &fixture.handles,
                &mut fixture.semaphores,
                &mut fixture.scheduler,
                semaphore_handle,
                1,
            ),
            Ok(0)
        );
        // Both objects were unsignaled at registration, so the semaphore
        // release wakes the semaphore queue directly (count returns 0->1)
        // rather than through the completion scan. The event queue must still
        // hold exactly the one waiter registration.
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            1
        );
        assert_eq!(
            fixture
                .semaphores
                .semaphore_for_object(semaphore_object)
                .unwrap()
                .waiter_count(),
            0
        );
        let completed = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_complete_multiobject_wait_wakeups(
                &mut fixture.objects,
                &mut tables,
                &fixture.scheduler,
                &mut multiwaits,
            )
        };
        assert_eq!(completed, 1);
        assert!(multiwaits.is_empty());
        for object in [event_object, semaphore_object] {
            assert_eq!(
                fixture
                    .events
                    .event_for_object(object)
                    .map(|event| event.waiter_count())
                    .or_else(|| fixture
                        .semaphores
                        .semaphore_for_object(object)
                        .map(|semaphore| semaphore.waiter_count())),
                Some(0)
            );
        }
        assert_eq!(
            fixture.scheduler.thread(thread).unwrap().state,
            ThreadState::Ready
        );
    }

    #[test]
    fn pre_signaled_object_completes_without_blocking_or_registering() {
        let (mut fixture, _thread) = Fixture::new();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            true, // initially signaled
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        let status = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_wait_multiple_core_dispatcher_objects_wait_any(
                &mut fixture.objects,
                &fixture.handles,
                &mut tables,
                &mut fixture.scheduler,
                &mut multiwaits,
                None,
                &[event_handle],
            )
        };
        assert_eq!(status, NtStatus::SUCCESS);
        assert!(multiwaits.is_empty());
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
    }

    #[test]
    fn duplicate_objects_in_one_wait_list_register_once_and_roll_back_fully() {
        let (mut fixture, thread) = Fixture::new();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        let status = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_wait_multiple_core_dispatcher_objects_wait_any(
                &mut fixture.objects,
                &fixture.handles,
                &mut tables,
                &mut fixture.scheduler,
                &mut multiwaits,
                None,
                &[event_handle, event_handle],
            )
        };
        // The duplicate is either rejected outright or registered once; either
        // way the event must never hold two waiter entries for one thread.
        assert!(
            status == NtStatus::PENDING || status == NtStatus::INVALID_PARAMETER,
            "unexpected status {status:?}"
        );
        let waiters = fixture
            .events
            .event_for_object(event_object)
            .unwrap()
            .waiter_count();
        if status == NtStatus::PENDING {
            assert_eq!(waiters, 1);
            assert_eq!(multiwaits.len(), 1);
            // Cancel and ensure the single queue entry is removed exactly once.
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            assert!(nt_cancel_multiobject_wait(
                &mut fixture.objects,
                &mut tables,
                &mut multiwaits,
                thread,
            ));
        } else {
            assert_eq!(waiters, 0);
            assert!(multiwaits.is_empty());
        }
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
    }

    #[test]
    fn two_waiters_on_disjoint_objects_complete_independently() {
        // Local tables: the shared Fixture keeps event capacity 1 so the
        // rollback test can force INSUFFICIENT_RESOURCES; this test needs two.
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut events = EventObjectTable::<2, 1>::new();
        let mut semaphores = SemaphoreObjectTable::<1, 1>::new();
        let mut mutants = MutantObjectTable::<1, 1>::new();
        let mut timers = TimerObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<2>::new();
        let first = scheduler.spawn(8, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        let second = scheduler.spawn(8, 2).unwrap();
        let (event_a, object_a) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let (event_b, object_b) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<2>::new();
        // Register the first thread's wait, then make the second the running one.
        {
            let mut tables = CoreDispatcherTables {
                events: &mut events,
                semaphores: &mut semaphores,
                mutants: &mut mutants,
                timers: &mut timers,
            };
            assert_eq!(
                nt_wait_multiple_core_dispatcher_objects_wait_any(
                    &mut objects,
                    &handles,
                    &mut tables,
                    &mut scheduler,
                    &mut multiwaits,
                    None,
                    &[event_a],
                ),
                NtStatus::PENDING
            );
        }
        assert_eq!(scheduler.yield_current(), Ok(second));
        {
            let mut tables = CoreDispatcherTables {
                events: &mut events,
                semaphores: &mut semaphores,
                mutants: &mut mutants,
                timers: &mut timers,
            };
            assert_eq!(
                nt_wait_multiple_core_dispatcher_objects_wait_any(
                    &mut objects,
                    &handles,
                    &mut tables,
                    &mut scheduler,
                    &mut multiwaits,
                    None,
                    &[event_b],
                ),
                NtStatus::PENDING
            );
        }
        assert_eq!(multiwaits.len(), 2);
        assert!(multiwaits.has_thread(first));
        assert!(multiwaits.has_thread(second));
        // Signaling B must complete only the second waiter.
        assert_eq!(
            nt_set_event(&mut objects, &handles, &mut events, &mut scheduler, event_b),
            NtStatus::SUCCESS
        );
        let completed = {
            let mut tables = CoreDispatcherTables {
                events: &mut events,
                semaphores: &mut semaphores,
                mutants: &mut mutants,
                timers: &mut timers,
            };
            nt_complete_multiobject_wait_wakeups(
                &mut objects,
                &mut tables,
                &scheduler,
                &mut multiwaits,
            )
        };
        assert_eq!(completed, 1);
        assert!(multiwaits.has_thread(first));
        assert!(!multiwaits.has_thread(second));
        assert_eq!(scheduler.thread(first).unwrap().state, ThreadState::Waiting);
        assert_eq!(scheduler.thread(second).unwrap().state, ThreadState::Ready);
        // A is untouched and still holds the first thread's queue entry.
        assert_eq!(events.event_for_object(object_a).unwrap().waiter_count(), 1);
        assert_eq!(events.event_for_object(object_b).unwrap().waiter_count(), 0);
    }

    #[test]
    fn timeout_only_after_partial_signal_still_completes_by_timeout() {
        // Deadline expiry while the waited object is unsignaled: the wait ends
        // by timeout, queues are removed, and a later signal finds no waiter.
        let (mut fixture, thread) = Fixture::new();
        let (event_handle, event_object) = nt_create_event(
            &mut fixture.objects,
            &mut fixture.handles,
            &mut fixture.events,
            EVENT_ALL_ACCESS,
            0,
            false,
        )
        .unwrap();
        let mut multiwaits = MultiWaitTable::<1>::new();
        {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            assert_eq!(
                nt_wait_multiple_core_dispatcher_objects_wait_any(
                    &mut fixture.objects,
                    &fixture.handles,
                    &mut tables,
                    &mut fixture.scheduler,
                    &mut multiwaits,
                    Some(MultiWaitTimeout {
                        current_ticks: 100,
                        relative_ticks: 7,
                    }),
                    &[event_handle],
                ),
                NtStatus::PENDING
            );
        }
        let expired = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_expire_multiobject_wait_timeouts(
                &mut fixture.objects,
                &mut tables,
                &mut fixture.scheduler,
                &mut multiwaits,
                107,
            )
        };
        assert_eq!(expired, 1);
        assert!(multiwaits.is_empty());
        assert_eq!(
            fixture
                .events
                .event_for_object(event_object)
                .unwrap()
                .waiter_count(),
            0
        );
        assert_eq!(
            fixture.scheduler.thread(thread).unwrap().state,
            ThreadState::Ready
        );
        // Signal after expiry: no registration remains, completion is a no-op.
        nt_set_event(
            &mut fixture.objects,
            &fixture.handles,
            &mut fixture.events,
            &mut fixture.scheduler,
            event_handle,
        );
        let completed = {
            let mut tables = CoreDispatcherTables {
                events: &mut fixture.events,
                semaphores: &mut fixture.semaphores,
                mutants: &mut fixture.mutants,
                timers: &mut fixture.timers,
            };
            nt_complete_multiobject_wait_wakeups(
                &mut fixture.objects,
                &mut tables,
                &fixture.scheduler,
                &mut multiwaits,
            )
        };
        assert_eq!(completed, 0);
    }
}
