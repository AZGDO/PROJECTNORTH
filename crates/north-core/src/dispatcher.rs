//! Fixed-capacity dispatcher-object wait infrastructure.
//!
//! This module implements internal event primitives used to develop kernel
//! scheduling invariants. It does not yet implement NT object-manager,
//! handle, access-check, alertable-wait, APC, or exact wait-order semantics.

use crate::hash_index::{hash_usize, HashIndex};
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

/// Fixed-capacity dispatcher event with O(1) duplicate detection and
/// lowest-slot wakeup ordering matching slot-array semantics exactly.
#[derive(Clone, Copy, Debug)]
pub struct Event<const WAITERS: usize> {
    kind: EventKind,
    signaled: bool,
    count: usize,
    /// Guaranteed lower bound on the lowest unoccupied slot index.
    free_hint: usize,
    waiters: [usize; WAITERS],
    /// Min-heap of occupied slot indices (`heap[..count]`), preserving exact
    /// lowest-slot wake order even after arbitrary cancellations.
    heap: [u16; WAITERS],
    /// 1-based position of each slot inside `heap` (`0` = slot is free).
    heap_pos: [u16; WAITERS],
    index: HashIndex<WAITERS>,
}

impl<const WAITERS: usize> Event<WAITERS> {
    #[must_use]
    pub const fn new(kind: EventKind, initially_signaled: bool) -> Self {
        assert!(WAITERS < u16::MAX as usize);
        Self {
            kind,
            signaled: initially_signaled,
            count: 0,
            free_hint: 0,
            waiters: [0; WAITERS],
            heap: [0; WAITERS],
            heap_pos: [0; WAITERS],
            index: HashIndex::new(),
        }
    }

    pub fn wait(&mut self, thread: usize) -> Result<WaitOutcome, DispatcherError> {
        if self.signaled {
            if self.kind == EventKind::Synchronization {
                self.signaled = false;
            }
            return Ok(WaitOutcome::AlreadySignaled);
        }
        self.queue_waiter(thread)?;
        Ok(WaitOutcome::Queued)
    }

    /// Queue a waiter without altering signal state or scheduler state.
    /// Multi-object wait infrastructure uses this after deciding that no
    /// object is immediately satisfiable.
    pub fn queue_waiter(&mut self, thread: usize) -> Result<(), DispatcherError> {
        let hash = hash_usize(thread);
        if self
            .index
            .find(hash, |slot| self.waiters[slot] == thread)
            .is_some()
        {
            return Err(DispatcherError::DuplicateWaiter);
        }
        if self.count == WAITERS {
            return Err(DispatcherError::WaitQueueFull);
        }
        let Some(rel) = self.heap_pos[self.free_hint..]
            .iter()
            .position(|&pos| pos == 0)
        else {
            return Err(DispatcherError::WaitQueueFull);
        };
        let slot = self.free_hint + rel;
        self.free_hint = slot + 1;
        self.waiters[slot] = thread;
        self.index.insert(slot, hash);
        let pos = self.count;
        let slot_u16 = slot as u16;
        self.count = pos + 1;
        if pos == 0 || self.heap[(pos - 1) >> 1] <= slot_u16 {
            self.heap[pos] = slot_u16;
            self.heap_pos[slot] = (pos + 1) as u16;
        } else {
            self.heap[pos] = slot_u16;
            self.sift_up(pos);
        }
        Ok(())
    }

    #[inline]
    fn sift_up(&mut self, mut pos: usize) {
        let slot = self.heap[pos];
        while pos > 0 {
            let parent = (pos - 1) >> 1;
            let parent_slot = self.heap[parent];
            if parent_slot <= slot {
                break;
            }
            self.heap[pos] = parent_slot;
            self.heap_pos[usize::from(parent_slot)] = (pos + 1) as u16;
            pos = parent;
        }
        self.heap[pos] = slot;
        self.heap_pos[usize::from(slot)] = (pos + 1) as u16;
    }

    #[inline]
    fn sift_down(&mut self, mut pos: usize) {
        let len = self.count;
        let slot = self.heap[pos];
        loop {
            let left = (pos << 1) + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let mut smallest = left;
            let mut smallest_slot = self.heap[left];
            if right < len {
                let right_slot = self.heap[right];
                if right_slot < smallest_slot {
                    smallest = right;
                    smallest_slot = right_slot;
                }
            }
            if slot <= smallest_slot {
                break;
            }
            self.heap[pos] = smallest_slot;
            self.heap_pos[usize::from(smallest_slot)] = (pos + 1) as u16;
            pos = smallest;
        }
        self.heap[pos] = slot;
        self.heap_pos[usize::from(slot)] = (pos + 1) as u16;
    }

    #[inline]
    fn remove_heap_pos(&mut self, pos: usize) -> usize {
        let slot = usize::from(self.heap[pos]);
        let thread = self.waiters[slot];
        self.index.remove(slot, hash_usize(thread));
        self.heap_pos[slot] = 0;
        let last = self.count - 1;
        self.count = last;
        if slot < self.free_hint {
            self.free_hint = slot;
        }
        if pos < last {
            let moved = self.heap[last];
            self.heap[pos] = moved;
            self.heap_pos[usize::from(moved)] = (pos + 1) as u16;
            if pos > 0 && moved < self.heap[(pos - 1) >> 1] {
                self.sift_up(pos);
            } else {
                self.sift_down(pos);
            }
        }
        thread
    }

    #[inline]
    fn pop_min_waiter(&mut self) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        Some(self.remove_heap_pos(0))
    }

    pub fn set<const THREADS: usize>(
        &mut self,
        scheduler: &mut Scheduler<THREADS>,
    ) -> Result<usize, DispatcherError> {
        self.signaled = true;
        let mut woken = 0usize;
        match self.kind {
            EventKind::Notification => {
                while let Some(thread) = self.pop_min_waiter() {
                    scheduler.wake(thread)?;
                    woken += 1;
                }
            }
            EventKind::Synchronization => {
                if let Some(thread) = self.pop_min_waiter() {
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
                while let Some(thread) = self.pop_min_waiter() {
                    scheduler.wake(thread)?;
                    woken += 1;
                }
            }
            EventKind::Synchronization => {
                if let Some(thread) = self.pop_min_waiter() {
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
    #[inline]
    pub const fn is_signaled(&self) -> bool {
        self.signaled
    }

    /// Remove a queued waiter without changing signal state. Returns whether
    /// the thread was present. This is cancellation infrastructure for thread
    /// termination; it does not by itself model timeout or alertable wakes.
    pub fn remove_waiter(&mut self, thread: usize) -> bool {
        if self.count == 0 {
            return false;
        }
        let hash = hash_usize(thread);
        let Some(slot) = self.index.find(hash, |slot| self.waiters[slot] == thread) else {
            return false;
        };
        let pos = usize::from(self.heap_pos[slot] - 1);
        self.remove_heap_pos(pos);
        true
    }

    #[must_use]
    #[inline]
    pub const fn waiter_count(&self) -> usize {
        self.count
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::scheduler::{Scheduler, ThreadState};
    use std::vec::Vec;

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

    #[test]
    fn set_without_waiters_latches_signal() {
        let mut scheduler = Scheduler::<2>::new();
        for kind in [EventKind::Notification, EventKind::Synchronization] {
            let mut event = Event::<2>::new(kind, false);
            assert_eq!(event.set(&mut scheduler), Ok(0));
            assert!(event.is_signaled(), "{kind:?} set must latch the signal");
            assert_eq!(event.waiter_count(), 0);
            assert_eq!(event.wait(0), Ok(WaitOutcome::AlreadySignaled));
        }
    }

    #[test]
    fn reset_with_waiters_leaves_them_queued() {
        let mut event = Event::<4>::new(EventKind::Notification, false);
        assert_eq!(event.wait(1), Ok(WaitOutcome::Queued));
        assert_eq!(event.wait(2), Ok(WaitOutcome::Queued));
        event.reset();
        assert!(!event.is_signaled());
        assert_eq!(event.waiter_count(), 2);
    }

    #[test]
    fn wait_on_signaled_object_never_queues() {
        let mut notification = Event::<2>::new(EventKind::Notification, true);
        assert_eq!(notification.wait(5), Ok(WaitOutcome::AlreadySignaled));
        assert!(notification.is_signaled());
        assert_eq!(notification.waiter_count(), 0);
        assert_eq!(notification.wait(5), Ok(WaitOutcome::AlreadySignaled));

        let mut synchronization = Event::<2>::new(EventKind::Synchronization, true);
        assert_eq!(synchronization.wait(5), Ok(WaitOutcome::AlreadySignaled));
        assert!(!synchronization.is_signaled());
        assert_eq!(synchronization.waiter_count(), 0);
    }

    #[test]
    fn duplicate_waiter_rejected_and_state_unchanged() {
        let mut event = Event::<3>::new(EventKind::Notification, false);
        assert_eq!(event.wait(4), Ok(WaitOutcome::Queued));
        assert_eq!(event.wait(5), Ok(WaitOutcome::Queued));
        assert_eq!(event.wait(4), Err(DispatcherError::DuplicateWaiter));
        assert_eq!(event.wait(5), Err(DispatcherError::DuplicateWaiter));
        assert_eq!(event.waiter_count(), 2);
        assert_eq!(event.queue_waiter(4), Err(DispatcherError::DuplicateWaiter));
        assert_eq!(event.waiter_count(), 2);
    }

    #[test]
    fn queue_capacity_exhaustion_rolls_back() {
        let mut event = Event::<2>::new(EventKind::Notification, false);
        assert_eq!(event.wait(1), Ok(WaitOutcome::Queued));
        assert_eq!(event.queue_waiter(2), Ok(()));
        assert_eq!(event.wait(3), Err(DispatcherError::WaitQueueFull));
        assert_eq!(event.queue_waiter(3), Err(DispatcherError::WaitQueueFull));
        assert_eq!(event.waiter_count(), 2);
        assert!(!event.is_signaled());

        // A rejected waiter is not recorded, so the same thread may retry
        // once a slot is freed.
        assert!(event.remove_waiter(1));
        assert_eq!(event.wait(3), Ok(WaitOutcome::Queued));
        assert_eq!(event.waiter_count(), 2);
    }

    #[test]
    fn fifo_wake_order_notification_and_synchronization() {
        let mut scheduler = Scheduler::<4>::new();
        let first = running_thread(&mut scheduler);
        let second = scheduler.spawn(8, 2).unwrap();
        let third = scheduler.spawn(8, 2).unwrap();

        let mut notification = Event::<4>::new(EventKind::Notification, false);
        assert_eq!(notification.wait(first), Ok(WaitOutcome::Queued));
        assert_eq!(scheduler.block_current(), Ok(Some(second)));
        assert_eq!(notification.wait(second), Ok(WaitOutcome::Queued));
        assert_eq!(scheduler.block_current(), Ok(Some(third)));
        assert_eq!(notification.wait(third), Ok(WaitOutcome::Queued));
        assert_eq!(scheduler.block_current(), Ok(None));
        assert_eq!(notification.set(&mut scheduler), Ok(3));
        assert!(notification.is_signaled());
        assert_eq!(notification.waiter_count(), 0);
        for thread in [first, second, third] {
            assert_eq!(scheduler.thread(thread).unwrap().state, ThreadState::Ready);
        }

        // Re-queue in the same order; a synchronization event releases
        // exactly one waiter per set, oldest first.
        let mut synchronization = Event::<4>::new(EventKind::Synchronization, false);
        for thread in [first, second, third] {
            assert_eq!(scheduler.schedule_next(), Ok(thread));
            assert_eq!(synchronization.wait(thread), Ok(WaitOutcome::Queued));
            scheduler.block_current().unwrap();
        }
        assert_eq!(synchronization.waiter_count(), 3);
        assert_eq!(synchronization.set(&mut scheduler), Ok(1));
        assert_eq!(scheduler.thread(first).unwrap().state, ThreadState::Ready);
        assert_eq!(
            scheduler.thread(second).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(scheduler.thread(third).unwrap().state, ThreadState::Waiting);
        assert_eq!(synchronization.set(&mut scheduler), Ok(1));
        assert_eq!(scheduler.thread(second).unwrap().state, ThreadState::Ready);
        assert_eq!(scheduler.thread(third).unwrap().state, ThreadState::Waiting);
        assert_eq!(synchronization.set(&mut scheduler), Ok(1));
        assert_eq!(scheduler.thread(third).unwrap().state, ThreadState::Ready);
        assert_eq!(synchronization.waiter_count(), 0);
        assert!(!synchronization.is_signaled());
    }

    #[test]
    fn lcg_signal_reset_wait_cancel_keeps_accounting_exact() {
        const STEPS: usize = 200;
        const WAITERS: usize = 4;

        // Shadow model of the dispatcher contract: a fixed-capacity wait
        // queue stored in slots, a latched signal, and the synchronization
        // rule that one set releases exactly one waiter and clears the
        // signal. Cancellation frees a slot for reuse.
        #[derive(Default)]
        struct Model {
            signaled: bool,
            slots: [Option<usize>; WAITERS],
        }

        impl Model {
            fn wait(
                &mut self,
                kind: EventKind,
                thread: usize,
            ) -> Result<WaitOutcome, DispatcherError> {
                if self.signaled {
                    if kind == EventKind::Synchronization {
                        self.signaled = false;
                    }
                    return Ok(WaitOutcome::AlreadySignaled);
                }
                if self.slots.iter().flatten().any(|waiter| *waiter == thread) {
                    return Err(DispatcherError::DuplicateWaiter);
                }
                let Some(slot) = self.slots.iter_mut().find(|slot| slot.is_none()) else {
                    return Err(DispatcherError::WaitQueueFull);
                };
                *slot = Some(thread);
                Ok(WaitOutcome::Queued)
            }

            fn set(&mut self, kind: EventKind) -> usize {
                self.signaled = true;
                let mut woken = 0;
                match kind {
                    EventKind::Notification => {
                        for slot in &mut self.slots {
                            if slot.take().is_some() {
                                woken += 1;
                            }
                        }
                    }
                    EventKind::Synchronization => {
                        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.is_some()) {
                            slot.take();
                            self.signaled = false;
                            woken = 1;
                        }
                    }
                }
                woken
            }

            fn cancel(&mut self, thread: usize) -> bool {
                let Some(slot) = self.slots.iter_mut().find(|slot| **slot == Some(thread)) else {
                    return false;
                };
                *slot = None;
                true
            }

            fn waiter_count(&self) -> usize {
                self.slots.iter().flatten().count()
            }
        }

        // Run `thread` until the scheduler selects it so it can be blocked
        // after it queues on a dispatcher object. A yield may find no other
        // ready thread; the next iteration then selects the target.
        fn make_current<const N: usize>(scheduler: &mut Scheduler<N>, thread: usize) {
            for _ in 0..(2 * N) {
                if scheduler.current() == Some(thread) {
                    return;
                }
                if scheduler.current().is_some() {
                    let _ = scheduler.yield_current();
                } else {
                    let _ = scheduler.schedule_next();
                }
            }
            assert_eq!(
                scheduler.current(),
                Some(thread),
                "thread never became current"
            );
        }

        let mut lcg = 0x0bad_f00d_dead_beef_u64;
        let mut lcg_next = move || {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            lcg
        };

        for kind in [EventKind::Notification, EventKind::Synchronization] {
            // Fresh scheduler per event kind so threads left waiting on the
            // previous event cannot leak state into this run.
            let mut scheduler = Scheduler::<WAITERS>::new();
            let mut threads = Vec::new();
            for _ in 0..WAITERS {
                threads.push(scheduler.spawn(8, 2).unwrap());
            }
            let mut event = Event::<WAITERS>::new(kind, false);
            let mut model = Model::default();

            for step in 0..STEPS {
                let op = (lcg_next() >> 33) as usize % 4;
                let thread = threads[(lcg_next() as usize) % WAITERS];

                match op {
                    0 => {
                        let expected = model.set(kind);
                        assert_eq!(
                            event.set(&mut scheduler),
                            Ok(expected),
                            "{kind:?} step {step}: set"
                        );
                    }
                    1 => {
                        event.reset();
                        model.signaled = false;
                        assert!(!event.is_signaled(), "{kind:?} step {step}: reset");
                    }
                    2 => {
                        let expected = model.wait(kind, thread);
                        if expected == Ok(WaitOutcome::Queued) {
                            make_current(&mut scheduler, thread);
                        }
                        assert_eq!(
                            event.wait(thread),
                            expected,
                            "{kind:?} step {step}: wait({thread})"
                        );
                        if expected == Ok(WaitOutcome::Queued) {
                            scheduler.block_current().unwrap();
                        }
                    }
                    _ => {
                        let expected = model.cancel(thread);
                        assert_eq!(
                            event.remove_waiter(thread),
                            expected,
                            "{kind:?} step {step}: remove_waiter({thread})"
                        );
                        if expected {
                            scheduler.wake(thread).unwrap();
                        }
                    }
                }

                assert_eq!(
                    event.waiter_count(),
                    model.waiter_count(),
                    "{kind:?} step {step}: waiter accounting"
                );
                assert_eq!(
                    event.is_signaled(),
                    model.signaled,
                    "{kind:?} step {step}: signal state"
                );
            }
        }
    }
}
