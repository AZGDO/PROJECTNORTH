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

/// Fixed-owner recursive mutant with explicit abandonment state.
#[derive(Clone, Copy, Debug)]
pub struct Mutant {
    owner: Option<usize>,
    recursion: u32,
    abandoned: bool,
}

impl Mutant {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            owner: None,
            recursion: 0,
            abandoned: false,
        }
    }

    pub fn acquire(&mut self, thread: usize) -> AcquireOutcome {
        match self.owner {
            None => {
                self.owner = Some(thread);
                self.recursion = 1;
                self.abandoned = false;
                AcquireOutcome::Acquired
            }
            Some(owner) if owner == thread => {
                self.recursion = self.recursion.saturating_add(1);
                AcquireOutcome::AlreadyOwned
            }
            Some(_) => AcquireOutcome::Queued,
        }
    }

    pub fn release(&mut self, thread: usize) -> Result<(), MutantError> {
        if self.owner != Some(thread) {
            return Err(MutantError::NotOwned);
        }
        if self.recursion == 0 {
            return Err(MutantError::CountUnderflow);
        }
        self.recursion -= 1;
        if self.recursion == 0 {
            self.owner = None;
        }
        Ok(())
    }

    /// Mark ownership abandoned by a terminating owner. This proof primitive
    /// drops ownership but preserves the state for the next acquirer to observe.
    pub fn abandon(&mut self, thread: usize) -> Result<(), MutantError> {
        if self.owner != Some(thread) {
            return Err(MutantError::NotOwned);
        }
        self.owner = None;
        self.recursion = 0;
        self.abandoned = true;
        Ok(())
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
}

impl Default for Mutant {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut mutant = Mutant::new();
        assert_eq!(mutant.acquire(7), AcquireOutcome::Acquired);
        assert_eq!(mutant.acquire(7), AcquireOutcome::AlreadyOwned);
        assert_eq!(mutant.acquire(8), AcquireOutcome::Queued);
        assert_eq!(mutant.recursion(), 2);
        assert_eq!(mutant.release(8), Err(MutantError::NotOwned));
        mutant.release(7).unwrap();
        assert_eq!(mutant.owner(), Some(7));
        mutant.release(7).unwrap();
        assert_eq!(mutant.owner(), None);
    }

    #[test]
    fn mutant_abandonment_is_observable_and_resets_on_acquire() {
        let mut mutant = Mutant::new();
        mutant.acquire(7);
        mutant.abandon(7).unwrap();
        assert!(mutant.was_abandoned());
        assert_eq!(mutant.acquire(8), AcquireOutcome::Acquired);
        assert!(!mutant.was_abandoned());
    }
}
