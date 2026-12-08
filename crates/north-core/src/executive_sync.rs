// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity semaphore and recursive mutant foundations.
//!
//! These are internal dispatcher primitives. They do not yet implement NT
//! object ownership, access checks, alertable waits, APC interaction, exact
//! wait ordering, or complete object-manager integration.

use crate::dispatcher::DispatcherError;
use crate::scheduler::Scheduler;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcquireOutcome {
    Acquired,
    AcquiredAbandoned,
    AlreadyOwned,
    Queued,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SemaphoreError {
    InvalidReleaseCount,
    LimitExceeded,
    Dispatcher(DispatcherError),
}

impl From<DispatcherError> for SemaphoreError {
    fn from(error: DispatcherError) -> Self {
        Self::Dispatcher(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutantError {
    NotOwned,
    CountUnderflow,
    RecursionOverflow,
    Dispatcher(DispatcherError),
}

impl From<DispatcherError> for MutantError {
    fn from(error: DispatcherError) -> Self {
        Self::Dispatcher(error)
    }
}

/// Fixed-capacity counting semaphore with deterministic FIFO wait wakeup.
#[derive(Clone, Copy, Debug)]
pub struct Semaphore<const WAITERS: usize> {
    count: u32,
    limit: u32,
    waiters: [Option<usize>; WAITERS],
}

impl<const WAITERS: usize> Semaphore<WAITERS> {
    #[must_use]
    pub const fn new(count: u32, limit: u32) -> Self {
        Self {
            count: if count < limit { count } else { limit },
            limit,
            waiters: [None; WAITERS],
        }
    }

    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    pub fn wait<const THREADS: usize>(
        &mut self,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<AcquireOutcome, DispatcherError> {
        if self.count != 0 {
            self.count -= 1;
            return Ok(AcquireOutcome::Acquired);
        }
        let Some(thread) = scheduler.current_thread() else {
            return Err(DispatcherError::NoCurrentThread);
        };
        if self
            .waiters
            .iter()
            .flatten()
            .any(|waiter| *waiter == thread)
        {
            return Err(DispatcherError::DuplicateWaiter);
        }
        let Some(slot) = self.waiters.iter_mut().find(|slot| slot.is_none()) else {
            return Err(DispatcherError::WaitQueueFull);
        };
        *slot = Some(thread);
        scheduler.block_current()?;
        Ok(AcquireOutcome::Queued)
    }

    /// Queue a waiter without altering count state or scheduler state.
    /// Multi-object wait infrastructure uses this after deciding that no
    /// object is immediately satisfiable.
    pub fn queue_waiter(&mut self, thread: usize) -> Result<(), DispatcherError> {
        if self
            .waiters
            .iter()
            .flatten()
            .any(|waiter| *waiter == thread)
        {
            return Err(DispatcherError::DuplicateWaiter);
        }
        let Some(slot) = self.waiters.iter_mut().find(|slot| slot.is_none()) else {
            return Err(DispatcherError::WaitQueueFull);
        };
        *slot = Some(thread);
        Ok(())
    }

    /// Remove a queued waiter without changing count state. Returns whether
    /// the thread was present.
    pub fn remove_waiter(&mut self, thread: usize) -> bool {
        let Some(index) = self
            .waiters
            .iter()
            .position(|waiter| *waiter == Some(thread))
        else {
            return false;
        };
        self.waiters[index] = None;
        true
    }

    #[must_use]
    pub fn waiter_count(&self) -> usize {
        self.waiters.iter().flatten().count()
    }

    /// Release up to `limit` count units and wake waiters while released
    /// count remains available. Returns the prior count.
    pub fn release<const THREADS: usize>(
        &mut self,
        scheduler: &mut Scheduler<THREADS>,
        release_count: u32,
    ) -> Result<u32, SemaphoreError> {
        if release_count == 0 {
            return Err(SemaphoreError::InvalidReleaseCount);
        }
        if self.count.saturating_add(release_count) > self.limit {
            return Err(SemaphoreError::LimitExceeded);
        }
        let previous = self.count;
        self.count += release_count;
        while self.count != 0 {
            let Some(slot_index) = self.waiters.iter().position(Option::is_some) else {
                break;
            };
            let thread = self.waiters[slot_index]
                .take()
                .expect("occupied waiter slot");
            scheduler
                .wake(thread)
                .map_err(|error| SemaphoreError::Dispatcher(error.into()))?;
            self.count -= 1;
        }
        Ok(previous)
    }
}

/// Fixed-owner recursive mutant with a deterministic FIFO wait queue and
/// explicit abandonment state. A waiter woken by release/abandonment must
/// re-evaluate acquisition when it runs; ownership is not reserved for it.
#[derive(Clone, Copy, Debug)]
pub struct Mutant<const WAITERS: usize> {
    owner: Option<usize>,
    recursion: u32,
    abandoned: bool,
    waiters: [Option<usize>; WAITERS],
}

impl<const WAITERS: usize> Mutant<WAITERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            owner: None,
            recursion: 0,
            abandoned: false,
            waiters: [None; WAITERS],
        }
    }

    #[must_use]
    pub const fn with_initial_owner(thread: usize) -> Self {
        Self {
            owner: Some(thread),
            recursion: 1,
            abandoned: false,
            waiters: [None; WAITERS],
        }
    }

    /// Acquire immediately or queue the scheduler's current running thread.
    /// A recursive acquisition never queues. Acquisition of an abandoned
    /// unowned mutant consumes the one-shot abandoned observation.
    pub fn wait<const THREADS: usize>(
        &mut self,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<AcquireOutcome, MutantError> {
        let Some(thread) = scheduler.current_thread() else {
            return Err(DispatcherError::NoCurrentThread.into());
        };
        match self.owner {
            None => {
                self.owner = Some(thread);
                self.recursion = 1;
                if self.abandoned {
                    self.abandoned = false;
                    Ok(AcquireOutcome::AcquiredAbandoned)
                } else {
                    Ok(AcquireOutcome::Acquired)
                }
            }
            Some(owner) if owner == thread => {
                self.recursion = self
                    .recursion
                    .checked_add(1)
                    .ok_or(MutantError::RecursionOverflow)?;
                Ok(AcquireOutcome::AlreadyOwned)
            }
            Some(_) => {
                if self
                    .waiters
                    .iter()
                    .flatten()
                    .any(|waiter| *waiter == thread)
                {
                    return Err(DispatcherError::DuplicateWaiter.into());
                }
                let Some(slot_index) = self.waiters.iter().position(Option::is_none) else {
                    return Err(DispatcherError::WaitQueueFull.into());
                };
                self.waiters[slot_index] = Some(thread);
                if let Err(error) = scheduler.block_current() {
                    self.waiters[slot_index] = None;
                    return Err(MutantError::Dispatcher(error.into()));
                }
                Ok(AcquireOutcome::Queued)
            }
        }
    }

    /// Release one recursion level. Final release wakes at most one FIFO
    /// waiter and returns whether a waiter was woken. The woken thread must
    /// re-evaluate acquisition because ownership is not reserved for it.
    pub fn release<const THREADS: usize>(
        &mut self,
        thread: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<bool, MutantError> {
        if self.owner != Some(thread) {
            return Err(MutantError::NotOwned);
        }
        if self.recursion == 0 {
            return Err(MutantError::CountUnderflow);
        }
        let final_release = self.recursion == 1;
        let waiter = final_release
            .then(|| self.waiters.iter().position(Option::is_some))
            .flatten();
        if let Some(slot_index) = waiter {
            let thread = self.waiters[slot_index].expect("occupied waiter slot");
            scheduler
                .wake(thread)
                .map_err(|error| MutantError::Dispatcher(error.into()))?;
        }
        self.recursion -= 1;
        if final_release {
            self.owner = None;
            if let Some(slot_index) = waiter {
                self.waiters[slot_index] = None;
            }
        }
        Ok(waiter.is_some())
    }

    /// Mark ownership abandoned by a terminating owner, wake one waiter, and
    /// preserve a one-shot abandoned observation for the next acquisition.
    pub fn abandon<const THREADS: usize>(
        &mut self,
        thread: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<bool, MutantError> {
        if self.owner != Some(thread) {
            return Err(MutantError::NotOwned);
        }
        let waiter = self.waiters.iter().position(Option::is_some);
        if let Some(slot_index) = waiter {
            let thread = self.waiters[slot_index].expect("occupied waiter slot");
            scheduler
                .wake(thread)
                .map_err(|error| MutantError::Dispatcher(error.into()))?;
        }
        self.owner = None;
        self.recursion = 0;
        self.abandoned = true;
        if let Some(slot_index) = waiter {
            self.waiters[slot_index] = None;
        }
        Ok(waiter.is_some())
    }

    /// Queue a waiter without changing ownership, recursion, abandonment,
    /// or scheduler state. Multi-object wait infrastructure uses this after
    /// deciding that the mutant is not immediately acquirable.
    pub fn queue_waiter(&mut self, thread: usize) -> Result<(), DispatcherError> {
        if self
            .waiters
            .iter()
            .flatten()
            .any(|waiter| *waiter == thread)
        {
            return Err(DispatcherError::DuplicateWaiter);
        }
        let Some(slot) = self.waiters.iter_mut().find(|slot| slot.is_none()) else {
            return Err(DispatcherError::WaitQueueFull);
        };
        *slot = Some(thread);
        Ok(())
    }

    /// Remove a queued waiter without changing ownership, recursion, or
    /// abandonment state. Returns whether the thread was present.
    pub fn remove_waiter(&mut self, thread: usize) -> bool {
        let Some(index) = self
            .waiters
            .iter()
            .position(|waiter| *waiter == Some(thread))
        else {
            return false;
        };
        self.waiters[index] = None;
        true
    }

    #[must_use]
    pub const fn owner(&self) -> Option<usize> {
        self.owner
    }

    #[must_use]
    pub const fn recursion(&self) -> u32 {
        self.recursion
    }

    #[must_use]
    pub const fn was_abandoned(&self) -> bool {
        self.abandoned
    }

    #[must_use]
    pub fn waiter_count(&self) -> usize {
        self.waiters.iter().flatten().count()
    }
}

impl<const WAITERS: usize> Default for Mutant<WAITERS> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerType {
    Notification,
    Synchronization,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerError {
    InvalidDueTime,
    Dispatcher(DispatcherError),
}

impl From<DispatcherError> for TimerError {
    fn from(error: DispatcherError) -> Self {
        Self::Dispatcher(error)
    }
}

/// Deterministic logical-time dispatcher timer with fixed-capacity waiters.
/// Times are caller-owned logical ticks; hardware clock policy is supplied by
/// higher layers. Cancellation stops future expiration without signaling.
#[derive(Clone, Copy, Debug)]
pub struct Timer<const WAITERS: usize> {
    timer_type: TimerType,
    due_tick: Option<u64>,
    period_ticks: u64,
    signaled: bool,
    waiters: [Option<usize>; WAITERS],
}

impl<const WAITERS: usize> Timer<WAITERS> {
    #[must_use]
    pub const fn new(timer_type: TimerType) -> Self {
        Self {
            timer_type,
            due_tick: None,
            period_ticks: 0,
            signaled: false,
            waiters: [None; WAITERS],
        }
    }

    #[must_use]
    pub const fn timer_type(&self) -> TimerType {
        self.timer_type
    }

    #[must_use]
    pub const fn signaled(&self) -> bool {
        self.signaled
    }

    #[must_use]
    pub const fn due_tick(&self) -> Option<u64> {
        self.due_tick
    }

    #[must_use]
    pub const fn period_ticks(&self) -> u64 {
        self.period_ticks
    }

    #[must_use]
    pub fn remaining_ticks(&self, now: u64) -> Option<u64> {
        self.due_tick.map(|due| due.saturating_sub(now))
    }

    /// Program a one-shot or periodic relative expiration. A zero period is
    /// one-shot. Reprogramming replaces the previous due time and rearms the
    /// timer to the nonsignaled state without altering already queued waiters.
    pub fn set_relative(
        &mut self,
        now: u64,
        due_in_ticks: u64,
        period_ticks: u64,
    ) -> Result<(), TimerError> {
        let due_tick = now
            .checked_add(due_in_ticks)
            .ok_or(TimerError::InvalidDueTime)?;
        self.due_tick = Some(due_tick);
        self.period_ticks = period_ticks;
        self.signaled = false;
        Ok(())
    }

    /// Stop future expirations. Existing signal state and queued waiters are
    /// deliberately unchanged in this narrow internal model.
    pub fn cancel(&mut self) {
        self.due_tick = None;
        self.period_ticks = 0;
    }

    /// Wait on current signal state or queue/block the scheduler's current
    /// running thread. Synchronization timers consume the signal on a
    /// successful immediate acquisition; notification timers leave it set.
    pub fn wait<const THREADS: usize>(
        &mut self,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<AcquireOutcome, TimerError> {
        if self.signaled {
            if self.timer_type == TimerType::Synchronization {
                self.signaled = false;
            }
            return Ok(AcquireOutcome::Acquired);
        }
        let Some(thread) = scheduler.current_thread() else {
            return Err(DispatcherError::NoCurrentThread.into());
        };
        if self
            .waiters
            .iter()
            .flatten()
            .any(|waiter| *waiter == thread)
        {
            return Err(DispatcherError::DuplicateWaiter.into());
        }
        let Some(slot_index) = self.waiters.iter().position(Option::is_none) else {
            return Err(DispatcherError::WaitQueueFull.into());
        };
        self.waiters[slot_index] = Some(thread);
        if let Err(error) = scheduler.block_current() {
            self.waiters[slot_index] = None;
            return Err(TimerError::Dispatcher(error.into()));
        }
        Ok(AcquireOutcome::Queued)
    }

    /// Expire the timer when due at `now`, set its signal, and wake queued
    /// waiters deterministically. Notification timers wake all queued waiters;
    /// synchronization timers wake the first FIFO waiter only. Periodic
    /// timers are advanced beyond `now` so missed recurrences cannot replay.
    pub fn expire_due<const THREADS: usize>(
        &mut self,
        now: u64,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<bool, TimerError> {
        let Some(due) = self.due_tick else {
            return Ok(false);
        };
        if due > now {
            return Ok(false);
        }
        self.signaled = true;
        match self.timer_type {
            TimerType::Notification => {
                for slot in &mut self.waiters {
                    let Some(thread) = slot.take() else {
                        continue;
                    };
                    scheduler
                        .wake(thread)
                        .map_err(|error| TimerError::Dispatcher(error.into()))?;
                }
            }
            TimerType::Synchronization => {
                if let Some(slot_index) = self.waiters.iter().position(Option::is_some) {
                    let thread = self.waiters[slot_index]
                        .take()
                        .expect("occupied waiter slot");
                    scheduler
                        .wake(thread)
                        .map_err(|error| TimerError::Dispatcher(error.into()))?;
                }
            }
        }
        if self.period_ticks == 0 {
            self.due_tick = None;
        } else {
            let mut next = due.saturating_add(self.period_ticks);
            while next <= now {
                next = next.saturating_add(self.period_ticks);
                if next == u64::MAX {
                    break;
                }
            }
            self.due_tick = Some(next);
        }
        Ok(true)
    }

    /// Queue a waiter without changing signal, expiration, or scheduler
    /// state. Multi-object wait infrastructure uses this after deciding that
    /// the timer is not immediately signaled.
    pub fn queue_waiter(&mut self, thread: usize) -> Result<(), DispatcherError> {
        if self
            .waiters
            .iter()
            .flatten()
            .any(|waiter| *waiter == thread)
        {
            return Err(DispatcherError::DuplicateWaiter);
        }
        let Some(slot) = self.waiters.iter_mut().find(|slot| slot.is_none()) else {
            return Err(DispatcherError::WaitQueueFull);
        };
        *slot = Some(thread);
        Ok(())
    }

    /// Remove a queued waiter without changing signal or due-time state.
    /// Returns whether the thread was present.
    pub fn remove_waiter(&mut self, thread: usize) -> bool {
        let Some(index) = self
            .waiters
            .iter()
            .position(|waiter| *waiter == Some(thread))
        else {
            return false;
        };
        self.waiters[index] = None;
        true
    }

    #[must_use]
    pub fn queued_waiter_count(&self) -> usize {
        self.waiters.iter().flatten().count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::ThreadState;

    #[test]
    fn semaphore_consumes_count_then_queues_and_fifo_wakes() {
        let mut scheduler = Scheduler::<8>::new();
        let first = scheduler.spawn(5, 10).unwrap();
        let second = scheduler.spawn(5, 10).unwrap();
        scheduler.schedule_next().unwrap();
        let mut semaphore = Semaphore::<4>::new(1, 2);
        assert_eq!(
            semaphore.wait(&mut scheduler).unwrap(),
            AcquireOutcome::Acquired
        );
        assert_eq!(semaphore.count(), 0);
        assert_eq!(
            semaphore.wait(&mut scheduler).unwrap(),
            AcquireOutcome::Queued
        );
        assert!(matches!(
            scheduler.thread(first).unwrap().state,
            crate::scheduler::ThreadState::Waiting
        ));
        let second_before = scheduler.thread(second).unwrap().state;
        assert_eq!(second_before, crate::scheduler::ThreadState::Running);
        assert_eq!(semaphore.release(&mut scheduler, 1).unwrap(), 0);
        assert_eq!(semaphore.count(), 0);
        assert_eq!(
            scheduler.thread(first).unwrap().state,
            crate::scheduler::ThreadState::Ready
        );
    }

    #[test]
    fn semaphore_release_rejects_zero_limit_overflow_and_reports_previous() {
        let mut scheduler = Scheduler::<2>::new();
        let mut semaphore = Semaphore::<2>::new(1, 2);
        assert!(semaphore.release(&mut scheduler, 0).is_err());
        assert!(semaphore.release(&mut scheduler, 2).is_err());
        assert_eq!(semaphore.release(&mut scheduler, 1).unwrap(), 1);
        assert_eq!(semaphore.count(), 2);
    }

    #[test]
    fn mutant_is_recursive_exclusive_and_releasable_only_by_owner() {
        let mut scheduler = Scheduler::<3>::new();
        let first = scheduler.spawn(8, 10).unwrap();
        let second = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        let mut mutant = Mutant::<2>::new();
        assert_eq!(
            mutant.wait(&mut scheduler).unwrap(),
            AcquireOutcome::Acquired
        );
        assert_eq!(
            mutant.wait(&mut scheduler).unwrap(),
            AcquireOutcome::AlreadyOwned
        );
        assert_eq!(mutant.recursion(), 2);
        assert_eq!(scheduler.yield_current(), Ok(second));
        assert_eq!(mutant.wait(&mut scheduler).unwrap(), AcquireOutcome::Queued);
        assert_eq!(
            scheduler.thread(second).unwrap().state,
            crate::scheduler::ThreadState::Waiting
        );
        assert_eq!(scheduler.current_thread(), Some(first));
        assert_eq!(
            mutant.release(second, &mut scheduler),
            Err(MutantError::NotOwned)
        );
        assert!(!mutant.release(first, &mut scheduler).unwrap());
        assert_eq!(mutant.owner(), Some(first));
        assert!(mutant.release(first, &mut scheduler).unwrap());
        assert_eq!(mutant.owner(), None);
        assert_eq!(mutant.waiter_count(), 0);
        assert_eq!(
            scheduler.thread(second).unwrap().state,
            crate::scheduler::ThreadState::Ready
        );
    }

    #[test]
    fn mutant_abandonment_wakes_waiter_and_is_consumed_once() {
        let mut scheduler = Scheduler::<3>::new();
        let first = scheduler.spawn(8, 10).unwrap();
        let second = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        let mut mutant = Mutant::<2>::new();
        assert_eq!(
            mutant.wait(&mut scheduler).unwrap(),
            AcquireOutcome::Acquired
        );
        assert_eq!(scheduler.yield_current(), Ok(second));
        assert_eq!(mutant.wait(&mut scheduler).unwrap(), AcquireOutcome::Queued);
        assert_eq!(scheduler.current_thread(), Some(first));
        assert!(mutant.abandon(first, &mut scheduler).unwrap());
        assert!(mutant.was_abandoned());
        assert_eq!(mutant.owner(), None);
        assert_eq!(scheduler.yield_current(), Ok(second));
        assert_eq!(
            mutant.wait(&mut scheduler).unwrap(),
            AcquireOutcome::AcquiredAbandoned
        );
        assert!(!mutant.was_abandoned());
        assert_eq!(mutant.owner(), Some(second));
    }

    #[test]
    fn mutant_requires_current_thread_and_reports_recursion_overflow() {
        let mut scheduler = Scheduler::<1>::new();
        let mut mutant = Mutant::<1>::new();
        assert!(matches!(
            mutant.wait(&mut scheduler),
            Err(MutantError::Dispatcher(DispatcherError::NoCurrentThread))
        ));
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        assert_eq!(
            mutant.wait(&mut scheduler).unwrap(),
            AcquireOutcome::Acquired
        );
        mutant.recursion = u32::MAX;
        assert_eq!(
            mutant.wait(&mut scheduler),
            Err(MutantError::RecursionOverflow)
        );
    }

    #[test]
    fn synchronization_timer_expiration_wakes_waiter_and_consumes_signal() {
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        let mut timer = Timer::<1>::new(TimerType::Synchronization);
        timer.set_relative(10, 2, 0).unwrap();
        assert_eq!(timer.remaining_ticks(10), Some(2));
        assert_eq!(timer.wait(&mut scheduler), Ok(AcquireOutcome::Queued));
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(timer.expire_due(11, &mut scheduler), Ok(false));
        assert_eq!(timer.expire_due(12, &mut scheduler), Ok(true));
        assert!(timer.signaled());
        assert_eq!(scheduler.thread(thread).unwrap().state, ThreadState::Ready);
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        assert_eq!(timer.wait(&mut scheduler), Ok(AcquireOutcome::Acquired));
        assert!(!timer.signaled());
        assert_eq!(timer.wait(&mut scheduler), Ok(AcquireOutcome::Queued));
        timer.cancel();
        assert_eq!(timer.expire_due(100, &mut scheduler), Ok(false));
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            ThreadState::Waiting
        );
    }

    #[test]
    fn timer_rearm_clears_signal_without_changing_queued_waiters() {
        let mut scheduler = Scheduler::<1>::new();
        let mut timer = Timer::<1>::new(TimerType::Notification);
        timer.set_relative(10, 2, 0).unwrap();
        assert_eq!(timer.expire_due(12, &mut scheduler), Ok(true));
        assert!(timer.signaled());
        timer.set_relative(12, 5, 0).unwrap();
        assert!(!timer.signaled());
        assert_eq!(timer.due_tick(), Some(17));
    }

    #[test]
    fn periodic_notification_timer_wakes_all_waiters_and_repeats() {
        let mut scheduler = Scheduler::<2>::new();
        let first = scheduler.spawn(8, 10).unwrap();
        let second = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        let mut timer = Timer::<2>::new(TimerType::Notification);
        timer.set_relative(0, 3, 5).unwrap();
        assert_eq!(timer.wait(&mut scheduler), Ok(AcquireOutcome::Queued));
        assert_eq!(scheduler.current_thread(), Some(second));
        assert_eq!(timer.wait(&mut scheduler), Ok(AcquireOutcome::Queued));
        assert_eq!(scheduler.current_thread(), None);
        assert_eq!(timer.queued_waiter_count(), 2);
        assert_eq!(timer.expire_due(3, &mut scheduler), Ok(true));
        assert_eq!(timer.due_tick(), Some(8));
        assert_eq!(timer.queued_waiter_count(), 0);
        assert_eq!(scheduler.thread(first).unwrap().state, ThreadState::Ready);
        assert_eq!(scheduler.thread(second).unwrap().state, ThreadState::Ready);
        assert_eq!(scheduler.schedule_next(), Ok(first));
        assert_eq!(timer.wait(&mut scheduler), Ok(AcquireOutcome::Acquired));
        assert!(timer.signaled());
        assert_eq!(scheduler.yield_current(), Ok(second));
        assert_eq!(timer.wait(&mut scheduler), Ok(AcquireOutcome::Acquired));
        assert!(timer.signaled());
        assert_eq!(timer.expire_due(7, &mut scheduler), Ok(false));
        assert_eq!(timer.expire_due(8, &mut scheduler), Ok(true));
        assert_eq!(timer.due_tick(), Some(13));
    }

    #[test]
    fn timer_rejects_due_overflow_and_queue_capacity() {
        let mut scheduler = Scheduler::<2>::new();
        let first = scheduler.spawn(8, 10).unwrap();
        let second = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        let mut timer = Timer::<1>::new(TimerType::Synchronization);
        assert_eq!(
            timer.set_relative(u64::MAX, 1, 0),
            Err(TimerError::InvalidDueTime)
        );
        assert_eq!(timer.due_tick(), None);
        timer.set_relative(0, 10, 0).unwrap();
        assert_eq!(timer.wait(&mut scheduler), Ok(AcquireOutcome::Queued));
        assert_eq!(scheduler.current_thread(), Some(second));
        assert_eq!(
            timer.wait(&mut scheduler),
            Err(DispatcherError::WaitQueueFull.into())
        );
        assert_eq!(
            scheduler.thread(second).unwrap().state,
            ThreadState::Running
        );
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
    fn semaphore_wait_list_stress_interleaved_release_and_remove() {
        // 4 genuine waiters on a capacity-4 semaphore, then an LCG
        // interleaving of release / remove / re-queue. Waiters are blocked
        // through the real API so wake() sees Waiting threads. Invariants
        // after every step: waiter_count == queued set size; no thread queued
        // twice; count never exceeds limit.
        let mut scheduler = Scheduler::<6>::new();
        let mut threads = [0usize; 4];
        for thread in &mut threads {
            *thread = scheduler.spawn(8, 10).unwrap();
        }
        let mut semaphore = Semaphore::<4>::new(0, 4);
        for thread in threads {
            assert_eq!(scheduler.schedule_next(), Ok(thread));
            assert_eq!(semaphore.wait(&mut scheduler), Ok(AcquireOutcome::Queued));
        }
        assert_eq!(semaphore.waiter_count(), 4);
        assert_eq!(
            semaphore.queue_waiter(threads[0]),
            Err(DispatcherError::DuplicateWaiter)
        );
        assert_eq!(
            semaphore.queue_waiter(threads[3] + 100),
            Err(DispatcherError::WaitQueueFull)
        );
        let mut rng = Lcg(0x5eed);
        let mut queued = [true; 4];
        for step in 0..200 {
            let live = queued.iter().filter(|q| **q).count();
            assert_eq!(semaphore.waiter_count(), live, "step {step}");
            assert!(semaphore.count() <= semaphore.limit(), "step {step}");
            match rng.next() % 3 {
                0 => {
                    // Release one unit: exactly one queued waiter (whichever
                    // occupies the first waiter slot) becomes Ready. The slot
                    // order is not our membership order after removals, so
                    // observe the transition instead of predicting it.
                    let queued_before = queued.iter().filter(|q| **q).count();
                    if semaphore.count() + 1 <= semaphore.limit() {
                        let count_before = semaphore.count();
                        let previous = semaphore.release(&mut scheduler, 1).unwrap();
                        assert_eq!(previous, count_before);
                        let mut woken_total = 0usize;
                        if queued_before > 0 {
                            let woken: [usize; 4] = core::array::from_fn(|index| {
                                usize::from(
                                    queued[index]
                                        && scheduler.thread(threads[index]).unwrap().state
                                            == crate::scheduler::ThreadState::Ready,
                                )
                            });
                            woken_total = woken.iter().sum();
                            assert_eq!(woken_total, 1, "step {step}");
                            let index = woken.iter().position(|w| *w == 1).unwrap();
                            queued[index] = false;
                        }
                        // A released unit is either consumed by the woken
                        // waiter or left in the count.
                        assert_eq!(
                            semaphore.count(),
                            count_before + 1 - woken_total as u32,
                            "step {step}"
                        );
                    }
                }
                1 => {
                    // Remove a random waiter without touching scheduler state.
                    let index = (rng.next() % 4) as usize;
                    if semaphore.remove_waiter(threads[index]) {
                        assert!(queued[index], "step {step}");
                        queued[index] = false;
                    }
                }
                _ => {
                    // Re-queue a removed thread only if it is not Ready, since
                    // queue_waiter is bookkeeping and wake() requires Waiting.
                    let index = (rng.next() % 4) as usize;
                    if !queued[index]
                        && scheduler.thread(threads[index]).unwrap().state
                            == crate::scheduler::ThreadState::Waiting
                    {
                        semaphore.queue_waiter(threads[index]).unwrap();
                        queued[index] = true;
                    }
                }
            }
        }
    }

    #[test]
    fn mutant_wait_list_stress_owner_handoff_never_loses_a_waiter() {
        let mut scheduler = Scheduler::<5>::new();
        let mut threads = [0usize; 4];
        for thread in &mut threads {
            *thread = scheduler.spawn(8, 10).unwrap();
        }
        assert_eq!(scheduler.schedule_next(), Ok(threads[0]));
        let mut mutant = Mutant::<4>::new();
        assert_eq!(mutant.wait(&mut scheduler), Ok(AcquireOutcome::Acquired));
        // Real blocking waiters: yield the owner, then each next thread runs
        // and queues itself on the mutant.
        assert_eq!(scheduler.yield_current(), Ok(threads[1]));
        assert_eq!(mutant.wait(&mut scheduler), Ok(AcquireOutcome::Queued));
        for thread in &threads[2..] {
            assert_eq!(scheduler.schedule_next(), Ok(*thread));
            assert_eq!(mutant.wait(&mut scheduler), Ok(AcquireOutcome::Queued));
        }
        assert_eq!(mutant.waiter_count(), 3);
        let mut rng = Lcg(0xbeef);
        for step in 0..150 {
            assert!(mutant.waiter_count() <= 3, "step {step}");
            match rng.next() % 3 {
                0 => {
                    // Owner releases: wakes exactly one queued waiter.
                    if let Some(owner) = mutant.owner() {
                        let before = mutant.waiter_count();
                        let woken = mutant.release(owner, &mut scheduler).unwrap();
                        assert_eq!(woken, before > 0, "step {step}");
                        assert_eq!(mutant.waiter_count(), before.saturating_sub(1));
                        // Keep an owner so later steps can release again: the
                        // current thread re-acquires if the mutant is free.
                        if mutant.owner().is_none() {
                            let _ = scheduler.schedule_next();
                            let _ = mutant.wait(&mut scheduler);
                        }
                    }
                }
                1 => {
                    let index = 1 + (rng.next() % 3) as usize;
                    mutant.remove_waiter(threads[index]);
                }
                _ => {
                    let index = 1 + (rng.next() % 3) as usize;
                    if scheduler.thread(threads[index]).unwrap().state
                        == crate::scheduler::ThreadState::Waiting
                    {
                        let _ = mutant.queue_waiter(threads[index]);
                    }
                }
            }
        }
    }
}
