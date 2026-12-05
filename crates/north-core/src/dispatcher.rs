//! Fixed-capacity dispatcher-object wait infrastructure.
//!
//! This module implements internal event primitives used to develop kernel
//! scheduling invariants. It does not yet implement NT object-manager,
//! handle, access-check, alertable-wait, APC, or exact wait-order semantics.

use crate::scheduler::Scheduler;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    Notification,
    Synchronization,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitOutcome {
    AlreadySignaled,
    Queued,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatcherError {
    WaitQueueFull,
    DuplicateWaiter,
    NoCurrentThread,
    Scheduler(crate::scheduler::SchedulerError),
}

impl From<crate::scheduler::SchedulerError> for DispatcherError {
    fn from(error: crate::scheduler::SchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Event<const WAITERS: usize> {
    kind: EventKind,
    signaled: bool,
    waiters: [Option<usize>; WAITERS],
}

impl<const WAITERS: usize> Event<WAITERS> {
    #[must_use]
    pub const fn new(kind: EventKind, initially_signaled: bool) -> Self {
        Self {
            kind,
            signaled: initially_signaled,
            waiters: [None; WAITERS],
        }
    }

    pub fn wait(&mut self, thread: usize) -> Result<WaitOutcome, DispatcherError> {
        if self.signaled {
            if self.kind == EventKind::Synchronization {
                self.signaled = false;
            }
            return Ok(WaitOutcome::AlreadySignaled);
        }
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
        Ok(WaitOutcome::Queued)
    }

    /// Queue a waiter without altering signal state or scheduler state.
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

    pub fn set<const THREADS: usize>(
        &mut self,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<usize, DispatcherError> {
        self.signaled = true;
        let mut woken = 0usize;
        match self.kind {
            EventKind::Notification => {
                for slot in &mut self.waiters {
                    if let Some(thread) = slot.take() {
                        scheduler.wake(thread)?;
                        woken += 1;
                    }
                }
            }
            EventKind::Synchronization => {
                if let Some(slot) = self.waiters.iter_mut().find(|slot| slot.is_some()) {
                    let thread = slot.take().expect("slot was selected as occupied");
                    scheduler.wake(thread)?;
                    self.signaled = false;
                    woken = 1;
                }
            }
        }
        Ok(woken)
    }

    /// Pulse the event: release eligible waiters but leave no signal latched.
    /// A synchronization event releases at most one waiter; a notification
    /// event releases every queued waiter. In both cases the event is
    /// unsignaled when the operation returns.
    pub fn pulse<const THREADS: usize>(
        &mut self,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<usize, DispatcherError> {
        let mut woken = 0usize;
        match self.kind {
            EventKind::Notification => {
                for slot in &mut self.waiters {
                    if let Some(thread) = slot.take() {
                        scheduler.wake(thread)?;
                        woken += 1;
                    }
                }
            }
            EventKind::Synchronization => {
                if let Some(slot) = self.waiters.iter_mut().find(|slot| slot.is_some()) {
                    let thread = slot.take().expect("slot was selected as occupied");
                    scheduler.wake(thread)?;
                    woken = 1;
                }
            }
        }
        self.signaled = false;
        Ok(woken)
    }

    pub fn reset(&mut self) {
        self.signaled = false;
    }

    #[must_use]
    pub fn is_signaled(&self) -> bool {
        self.signaled
    }

    /// Remove a queued waiter without changing signal state. Returns whether
    /// the thread was present. This is cancellation infrastructure for thread
    /// termination; it does not by itself model timeout or alertable wakes.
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::{Scheduler, ThreadState};

    fn running_thread<const THREADS: usize>(scheduler: &mut Scheduler<THREADS>) -> usize {
        let thread = scheduler.spawn(8, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        thread
    }

    #[test]
    fn synchronization_wait_consumes_signal_immediately() {
        let mut event = Event::<2>::new(EventKind::Synchronization, true);
        assert_eq!(event.wait(0), Ok(WaitOutcome::AlreadySignaled));
        assert!(!event.is_signaled());
        assert_eq!(event.wait(0), Ok(WaitOutcome::Queued));
    }

    #[test]
    fn notification_set_wakes_all_queued_waiters_and_remains_signaled() {
        let mut scheduler = Scheduler::<4>::new();
        let first = running_thread(&mut scheduler);
        let second = scheduler.spawn(8, 2).unwrap();
        let mut event = Event::<4>::new(EventKind::Notification, false);
        assert_eq!(event.wait(first), Ok(WaitOutcome::Queued));
        assert_eq!(scheduler.block_current(), Ok(Some(second)));
        assert_eq!(event.wait(second), Ok(WaitOutcome::Queued));
        assert_eq!(scheduler.block_current(), Ok(None));
        assert_eq!(event.set(&mut scheduler), Ok(2));
        assert!(event.is_signaled());
        assert_eq!(event.waiter_count(), 0);
        assert_eq!(scheduler.thread(first).unwrap().state, ThreadState::Ready);
        assert_eq!(scheduler.thread(second).unwrap().state, ThreadState::Ready);
    }

    #[test]
    fn synchronization_set_wakes_one_waiter_and_consumes_signal() {
        let mut scheduler = Scheduler::<4>::new();
        let first = running_thread(&mut scheduler);
        let second = scheduler.spawn(8, 2).unwrap();
        let mut event = Event::<4>::new(EventKind::Synchronization, false);
        event.wait(first).unwrap();
        assert_eq!(scheduler.block_current(), Ok(Some(second)));
        event.wait(second).unwrap();
        assert_eq!(scheduler.block_current(), Ok(None));
        assert_eq!(event.set(&mut scheduler), Ok(1));
        assert!(!event.is_signaled());
        assert_eq!(event.waiter_count(), 1);
        assert_eq!(scheduler.thread(first).unwrap().state, ThreadState::Ready);
        assert_eq!(
            scheduler.thread(second).unwrap().state,
            ThreadState::Waiting
        );
    }

    #[test]
    fn duplicate_and_capacity_limited_waits_fail_explicitly() {
        let mut event = Event::<1>::new(EventKind::Notification, false);
        assert_eq!(event.wait(7), Ok(WaitOutcome::Queued));
        assert_eq!(event.wait(7), Err(DispatcherError::DuplicateWaiter));
        assert_eq!(event.wait(8), Err(DispatcherError::WaitQueueFull));
        event.reset();
        assert!(!event.is_signaled());
    }
}
