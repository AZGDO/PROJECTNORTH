//! Deterministic fixed-capacity priority scheduler foundation.
//!
//! This is internal PROJECTNORTH infrastructure. It does not yet implement NT
//! dispatcher-object, IRQL, ideal-processor, priority-boost, or multiprocessor
//! scheduling semantics.

pub const PRIORITY_LEVELS: u8 = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThreadState {
    Ready,
    Running,
    Waiting,
    Terminated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadControlBlock {
    pub priority: u8,
    pub state: ThreadState,
    pub quantum_ticks: u32,
    pub base_quantum_ticks: u32,
    pub total_ticks: u64,
    /// Narrow deterministic suspension count. Zero permits scheduling.
    pub suspend_count: u32,
    /// Absolute tick at which a finite-timeout wait expires. `None` means the
    /// thread is not waiting with a deadline. Cleared on explicit wake.
    pub wake_deadline: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerError {
    InvalidPriority,
    InvalidQuantum,
    InvalidThread,
    InvalidState,
    TableFull,
    NoReadyThread,
}

#[derive(Clone, Copy, Debug)]
pub struct Scheduler<const N: usize> {
    threads: [Option<ThreadControlBlock>; N],
    current: Option<usize>,
    scan_cursor: usize,
    /// Bit `p` is set iff at least one thread with priority `p` is Ready and unsuspended.
    ready_mask: u32,
    prio_counts: [u32; PRIORITY_LEVELS as usize],
    /// Count of threads with an armed `wake_deadline` (lets `wake_expired` skip in O(1)).
    deadlines_armed: usize,
    /// Guaranteed lower bound on the lowest unoccupied slot index.
    free_hint: usize,
}

impl<const N: usize> Scheduler<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            threads: [None; N],
            current: None,
            scan_cursor: 0,
            ready_mask: 0,
            prio_counts: [0; PRIORITY_LEVELS as usize],
            deadlines_armed: 0,
            free_hint: 0,
        }
    }

    #[inline]
    fn record_ready_add(&mut self, priority: u8) {
        let p = usize::from(priority);
        if self.prio_counts[p] == 0 {
            self.ready_mask |= 1u32 << p;
        }
        self.prio_counts[p] += 1;
    }

    #[inline]
    fn record_ready_remove(&mut self, priority: u8) {
        let p = usize::from(priority);
        debug_assert!(self.prio_counts[p] > 0);
        self.prio_counts[p] -= 1;
        if self.prio_counts[p] == 0 {
            self.ready_mask &= !(1u32 << p);
        }
    }

    pub fn spawn(&mut self, priority: u8, quantum_ticks: u32) -> Result<usize, SchedulerError> {
        self.spawn_with_suspend_count(priority, quantum_ticks, 0)
    }

    /// Spawn a thread with an initial suspension count. This is narrow
    /// create-suspended infrastructure; no NT initial context is implied.
    pub fn spawn_suspended(
        &mut self,
        priority: u8,
        quantum_ticks: u32,
    ) -> Result<usize, SchedulerError> {
        self.spawn_with_suspend_count(priority, quantum_ticks, 1)
    }

    pub fn spawn_with_suspend_count(
        &mut self,
        priority: u8,
        quantum_ticks: u32,
        suspend_count: u32,
    ) -> Result<usize, SchedulerError> {
        if priority >= PRIORITY_LEVELS {
            return Err(SchedulerError::InvalidPriority);
        }
        if quantum_ticks == 0 {
            return Err(SchedulerError::InvalidQuantum);
        }
        let Some(rel) = self.threads[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(SchedulerError::TableFull);
        };
        let index = self.free_hint + rel;
        self.threads[index] = Some(ThreadControlBlock {
            priority,
            state: ThreadState::Ready,
            quantum_ticks,
            base_quantum_ticks: quantum_ticks,
            total_ticks: 0,
            suspend_count,
            wake_deadline: None,
        });
        if suspend_count == 0 {
            self.record_ready_add(priority);
        }
        self.free_hint = index + 1;
        Ok(index)
    }

    pub fn schedule_next(&mut self) -> Result<usize, SchedulerError> {
        if N == 0 {
            return Err(SchedulerError::NoReadyThread);
        }
        if let Some(current) = self.current {
            if self.thread(current)?.state == ThreadState::Running {
                return Ok(current);
            }
        }
        if self.ready_mask == 0 {
            return Err(SchedulerError::NoReadyThread);
        }
        let priority = (31 - self.ready_mask.leading_zeros()) as u8;
        for offset in 0..N {
            let index = self.scan_cursor + offset;
            let index = if index < N { index } else { index - N };
            let Some(thread) = self.threads[index] else {
                continue;
            };
            if thread.state == ThreadState::Ready
                && thread.priority == priority
                && thread.suspend_count == 0
            {
                self.set_thread_state(index, ThreadState::Running)?;
                self.current = Some(index);
                self.scan_cursor = if index + 1 < N { index + 1 } else { 0 };
                return Ok(index);
            }
        }
        Err(SchedulerError::NoReadyThread)
    }

    pub fn yield_current(&mut self) -> Result<usize, SchedulerError> {
        let Some(current) = self.current else {
            return Err(SchedulerError::InvalidState);
        };
        if self.thread(current)?.state != ThreadState::Running {
            return Err(SchedulerError::InvalidState);
        }
        self.reset_quantum(current)?;
        self.set_thread_state(current, ThreadState::Ready)?;
        self.current = None;
        self.schedule_next()
    }

    pub fn tick(&mut self) -> Result<Option<usize>, SchedulerError> {
        let Some(current) = self.current else {
            return Ok(None);
        };
        if self.thread(current)?.state != ThreadState::Running {
            return Err(SchedulerError::InvalidState);
        }
        let thread = self.thread_mut(current)?;
        thread.total_ticks = thread.total_ticks.saturating_add(1);
        thread.quantum_ticks = thread.quantum_ticks.saturating_sub(1);
        if thread.quantum_ticks == 0 {
            self.yield_current().map(Some)
        } else {
            Ok(Some(current))
        }
    }

    /// Tick the running thread for a timer interrupt without corrupting
    /// scheduler state when the current thread is the only runnable thread.
    /// Quantum expiry performs deterministic reselection; if no other thread
    /// is ready, the current thread remains running with a fresh quantum.
    pub fn tick_preemptive(&mut self) -> Result<Option<usize>, SchedulerError> {
        let Some(current) = self.current else {
            return Ok(None);
        };
        if self.thread(current)?.state != ThreadState::Running {
            return Err(SchedulerError::InvalidState);
        }
        let thread = self.thread_mut(current)?;
        thread.total_ticks = thread.total_ticks.saturating_add(1);
        thread.quantum_ticks = thread.quantum_ticks.saturating_sub(1);
        if thread.quantum_ticks != 0 {
            return Ok(Some(current));
        }
        self.reset_quantum(current)?;
        self.set_thread_state(current, ThreadState::Ready)?;
        self.current = None;
        match self.schedule_next() {
            Ok(next) => Ok(Some(next)),
            Err(SchedulerError::NoReadyThread) => {
                self.set_thread_state(current, ThreadState::Running)?;
                self.current = Some(current);
                Ok(Some(current))
            }
            Err(error) => Err(error),
        }
    }

    pub fn block_current(&mut self) -> Result<Option<usize>, SchedulerError> {
        let Some(current) = self.current else {
            return Err(SchedulerError::InvalidState);
        };
        if self.thread(current)?.state != ThreadState::Running {
            return Err(SchedulerError::InvalidState);
        }
        self.set_thread_state(current, ThreadState::Waiting)?;
        self.current = None;
        match self.schedule_next() {
            Ok(next) => Ok(Some(next)),
            Err(SchedulerError::NoReadyThread) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Block the running thread until an explicit wake or the absolute tick
    /// deadline, whichever comes first. The deadline is recorded in the
    /// thread control block; `wake_expired` performs the actual timeout wake.
    pub fn block_current_with_deadline(
        &mut self,
        deadline_tick: u64,
    ) -> Result<Option<usize>, SchedulerError> {
        let Some(current) = self.current else {
            return Err(SchedulerError::InvalidState);
        };
        if self.thread(current)?.state != ThreadState::Running {
            return Err(SchedulerError::InvalidState);
        }
        let tcb = self.thread_mut(current)?;
        let had_deadline = tcb.wake_deadline.is_some();
        tcb.wake_deadline = Some(deadline_tick);
        if !had_deadline {
            self.deadlines_armed += 1;
        }
        self.set_thread_state(current, ThreadState::Waiting)?;
        self.current = None;
        match self.schedule_next() {
            Ok(next) => Ok(Some(next)),
            Err(SchedulerError::NoReadyThread) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Wake every waiting thread whose recorded deadline is at or before
    /// `current_tick`, clearing each deadline. Returns the number of threads
    /// woken. Threads woken this way must re-validate the condition they
    /// waited on; timeout expiry does not consume any dispatcher signal.
    pub fn wake_expired(&mut self, current_tick: u64) -> usize {
        if self.deadlines_armed == 0 {
            return 0;
        }
        let mut woken = 0usize;
        for index in 0..N {
            let Some(thread) = self.threads[index].as_mut() else {
                continue;
            };
            let expired = thread.state == ThreadState::Waiting
                && thread
                    .wake_deadline
                    .is_some_and(|deadline| deadline <= current_tick);
            if expired {
                let priority = thread.priority;
                let runnable = thread.suspend_count == 0;
                thread.wake_deadline = None;
                thread.state = ThreadState::Ready;
                thread.quantum_ticks = thread.base_quantum_ticks;
                self.deadlines_armed -= 1;
                if runnable {
                    self.record_ready_add(priority);
                }
                woken += 1;
            }
        }
        woken
    }

    /// Arm a wake deadline on the currently running thread without blocking
    /// it. A later `block_current` transition preserves the deadline; explicit
    /// wake or `clear_current_deadline` removes it. Wait implementations use
    /// this when the blocking transition happens inside a shared primitive.
    pub fn arm_current_deadline(&mut self, deadline_tick: u64) -> Result<(), SchedulerError> {
        let Some(current) = self.current else {
            return Err(SchedulerError::InvalidState);
        };
        let thread = self.thread_mut(current)?;
        let had_deadline = thread.wake_deadline.is_some();
        thread.wake_deadline = Some(deadline_tick);
        if !had_deadline {
            self.deadlines_armed += 1;
        }
        Ok(())
    }

    /// Clear the currently running thread's wake deadline, returning whether
    /// one was armed.
    pub fn clear_current_deadline(&mut self) -> bool {
        let Some(current) = self.current else {
            return false;
        };
        let Ok(thread) = self.thread_mut(current) else {
            return false;
        };
        if thread.wake_deadline.take().is_some() {
            self.deadlines_armed -= 1;
            true
        } else {
            false
        }
    }

    /// Report whether the thread is waiting with an unexpired deadline.
    pub fn has_pending_deadline(&self, index: usize, current_tick: u64) -> bool {
        self.threads[index].is_some_and(|thread| {
            thread.state == ThreadState::Waiting
                && thread
                    .wake_deadline
                    .is_some_and(|deadline| deadline > current_tick)
        })
    }

    pub fn wake(&mut self, index: usize) -> Result<(), SchedulerError> {
        if self.thread(index)?.state != ThreadState::Waiting {
            return Err(SchedulerError::InvalidState);
        }
        if self.thread_mut(index)?.wake_deadline.take().is_some() {
            self.deadlines_armed -= 1;
        }
        self.reset_quantum(index)?;
        self.set_thread_state(index, ThreadState::Ready)
    }

    /// Set deterministic priority for future scheduling decisions. The
    /// currently running thread is not forced to yield by this primitive.
    pub fn set_priority(&mut self, index: usize, priority: u8) -> Result<u8, SchedulerError> {
        if priority >= PRIORITY_LEVELS {
            return Err(SchedulerError::InvalidPriority);
        }
        let thread = self.thread_mut(index)?;
        if thread.state == ThreadState::Terminated {
            return Err(SchedulerError::InvalidState);
        }
        let old = thread.priority;
        let runnable = thread.state == ThreadState::Ready && thread.suspend_count == 0;
        thread.priority = priority;
        if runnable && old != priority {
            self.record_ready_remove(old);
            self.record_ready_add(priority);
        }
        Ok(old)
    }

    /// Increment a thread's suspension count. A running thread is moved back
    /// to ready in this deterministic host model; no processor context switch
    /// or kernel-mode suspension timing semantics are implied.
    pub fn suspend(&mut self, index: usize) -> Result<u32, SchedulerError> {
        let thread = self.thread_mut(index)?;
        if thread.state == ThreadState::Terminated {
            return Err(SchedulerError::InvalidState);
        }
        thread.suspend_count = thread
            .suspend_count
            .checked_add(1)
            .ok_or(SchedulerError::InvalidState)?;
        let count = thread.suspend_count;
        let was_ready_runnable = count == 1 && thread.state == ThreadState::Ready;
        let priority = thread.priority;
        if thread.state == ThreadState::Running {
            thread.state = ThreadState::Ready;
            if self.current == Some(index) {
                self.current = None;
            }
        }
        if was_ready_runnable {
            self.record_ready_remove(priority);
        }
        Ok(count)
    }

    /// Decrement a nonzero suspension count and return the new count.
    pub fn resume(&mut self, index: usize) -> Result<u32, SchedulerError> {
        let thread = self.thread_mut(index)?;
        if thread.state == ThreadState::Terminated || thread.suspend_count == 0 {
            return Err(SchedulerError::InvalidState);
        }
        thread.suspend_count -= 1;
        let count = thread.suspend_count;
        let became_runnable = count == 0 && thread.state == ThreadState::Ready;
        let priority = thread.priority;
        if became_runnable {
            self.record_ready_add(priority);
        }
        Ok(count)
    }

    /// Remove a never-scheduled ready thread slot. This is creation-rollback
    /// infrastructure, not thread termination; running, waiting, current, or
    /// terminated threads are rejected so existing scheduling observations
    /// cannot be erased.
    pub fn remove_ready(&mut self, index: usize) -> Result<(), SchedulerError> {
        if self.current == Some(index) {
            return Err(SchedulerError::InvalidState);
        }
        let thread = self.thread(index)?;
        if thread.state != ThreadState::Ready {
            return Err(SchedulerError::InvalidState);
        }
        self.threads[index] = None;
        if thread.suspend_count == 0 {
            self.record_ready_remove(thread.priority);
        }
        if thread.wake_deadline.is_some() {
            self.deadlines_armed -= 1;
        }
        if index < self.free_hint {
            self.free_hint = index;
        }
        Ok(())
    }

    pub fn terminate(&mut self, index: usize) -> Result<(), SchedulerError> {
        if self.thread(index)?.state == ThreadState::Terminated {
            return Err(SchedulerError::InvalidState);
        }
        self.set_thread_state(index, ThreadState::Terminated)?;
        if self.current == Some(index) {
            self.current = None;
        }
        Ok(())
    }

    #[must_use]
    pub fn current(&self) -> Option<usize> {
        self.current
    }

    #[must_use]
    pub const fn current_thread(&self) -> Option<usize> {
        self.current
    }

    pub fn thread(&self, index: usize) -> Result<ThreadControlBlock, SchedulerError> {
        self.threads
            .get(index)
            .copied()
            .flatten()
            .ok_or(SchedulerError::InvalidThread)
    }

    fn thread_mut(&mut self, index: usize) -> Result<&mut ThreadControlBlock, SchedulerError> {
        self.threads
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(SchedulerError::InvalidThread)
    }

    fn set_thread_state(&mut self, index: usize, state: ThreadState) -> Result<(), SchedulerError> {
        let thread = self.thread_mut(index)?;
        let was_runnable = thread.state == ThreadState::Ready && thread.suspend_count == 0;
        let now_runnable = state == ThreadState::Ready && thread.suspend_count == 0;
        let priority = thread.priority;
        thread.state = state;
        if was_runnable && !now_runnable {
            self.record_ready_remove(priority);
        } else if !was_runnable && now_runnable {
            self.record_ready_add(priority);
        }
        Ok(())
    }

    fn reset_quantum(&mut self, index: usize) -> Result<(), SchedulerError> {
        let thread = self.thread_mut(index)?;
        thread.quantum_ticks = thread.base_quantum_ticks;
        Ok(())
    }
}

impl<const N: usize> Default for Scheduler<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec;

    #[test]
    fn highest_priority_thread_wins() {
        let mut scheduler = Scheduler::<4>::new();
        let low = scheduler.spawn(3, 2).unwrap();
        let high = scheduler.spawn(20, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(high));
        assert_ne!(scheduler.schedule_next(), Ok(low));
    }

    #[test]
    fn equal_priority_threads_round_robin_after_yield() {
        let mut scheduler = Scheduler::<4>::new();
        let first = scheduler.spawn(8, 2).unwrap();
        let second = scheduler.spawn(8, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        assert_eq!(scheduler.yield_current(), Ok(second));
        assert_eq!(scheduler.yield_current(), Ok(first));
    }

    #[test]
    fn quantum_expiry_switches_and_accounts_ticks() {
        let mut scheduler = Scheduler::<4>::new();
        let first = scheduler.spawn(8, 1).unwrap();
        let second = scheduler.spawn(8, 3).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        assert_eq!(scheduler.tick(), Ok(Some(second)));
        assert_eq!(scheduler.thread(first).unwrap().total_ticks, 1);
        assert_eq!(
            scheduler.thread(second).unwrap().state,
            ThreadState::Running
        );
    }

    #[test]
    fn preemptive_tick_preserves_single_runnable_thread() {
        let mut scheduler = Scheduler::<2>::new();
        let thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        assert_eq!(scheduler.tick_preemptive(), Ok(Some(thread)));
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            ThreadState::Running
        );
        assert_eq!(scheduler.thread(thread).unwrap().quantum_ticks, 1);
    }

    #[test]
    fn preemptive_tick_reselects_round_robin_at_quantum_expiry() {
        let mut scheduler = Scheduler::<3>::new();
        let first = scheduler.spawn(8, 1).unwrap();
        let second = scheduler.spawn(8, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        assert_eq!(scheduler.tick_preemptive(), Ok(Some(second)));
        assert_eq!(scheduler.thread(first).unwrap().state, ThreadState::Ready);
        assert_eq!(scheduler.tick_preemptive(), Ok(Some(second)));
        assert_eq!(scheduler.tick_preemptive(), Ok(Some(first)));
    }

    #[test]
    fn blocked_thread_is_not_selected_until_wake() {
        let mut scheduler = Scheduler::<3>::new();
        let first = scheduler.spawn(8, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
        assert_eq!(scheduler.block_current(), Ok(None));
        assert_eq!(scheduler.current(), None);
        scheduler.wake(first).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(first));
    }

    #[test]
    fn suspended_threads_are_not_scheduled_until_resumed() {
        let mut scheduler = Scheduler::<2>::new();
        let suspended = scheduler.spawn_suspended(20, 2).unwrap();
        let ordinary = scheduler.spawn(1, 2).unwrap();
        assert_eq!(scheduler.thread(suspended).unwrap().suspend_count, 1);
        assert_eq!(scheduler.schedule_next(), Ok(ordinary));
        assert_eq!(scheduler.suspend(ordinary), Ok(1));
        assert_eq!(scheduler.current(), None);
        assert_eq!(
            scheduler.schedule_next(),
            Err(SchedulerError::NoReadyThread)
        );
        assert_eq!(scheduler.resume(ordinary), Ok(0));
        assert_eq!(scheduler.resume(suspended), Ok(0));
        assert_eq!(scheduler.schedule_next(), Ok(suspended));
    }

    #[test]
    fn validation_rejects_invalid_inputs_and_termination_is_stable() {
        let mut scheduler = Scheduler::<1>::new();
        assert_eq!(scheduler.spawn(32, 1), Err(SchedulerError::InvalidPriority));
        assert_eq!(scheduler.spawn(1, 0), Err(SchedulerError::InvalidQuantum));
        let thread = scheduler.spawn(1, 1).unwrap();
        assert_eq!(scheduler.spawn(1, 1), Err(SchedulerError::TableFull));
        scheduler.terminate(thread).unwrap();
        assert_eq!(
            scheduler.terminate(thread),
            Err(SchedulerError::InvalidState)
        );
        assert_eq!(scheduler.thread(99), Err(SchedulerError::InvalidThread));
    }

    #[test]
    fn priority_updates_affect_future_selection() {
        let mut scheduler = Scheduler::<2>::new();
        let low = scheduler.spawn(1, 2).unwrap();
        let high = scheduler.spawn(8, 2).unwrap();
        assert_eq!(scheduler.set_priority(low, 20), Ok(1));
        assert_eq!(
            scheduler.set_priority(high, 40),
            Err(SchedulerError::InvalidPriority)
        );
        assert_eq!(scheduler.schedule_next(), Ok(low));
    }

    #[test]
    fn fifo_within_equal_priority_preserves_spawn_order() {
        let mut scheduler = Scheduler::<4>::new();
        let first = scheduler.spawn(8, 2).unwrap();
        let second = scheduler.spawn(8, 2).unwrap();
        let third = scheduler.spawn(8, 2).unwrap();

        let mut sequence = vec![scheduler.schedule_next().unwrap()];
        for _ in 0..5 {
            sequence.push(scheduler.yield_current().unwrap());
        }

        assert_eq!(sequence, [first, second, third, first, second, third]);
    }

    #[test]
    fn higher_priority_thread_preempts_on_reselection() {
        let mut scheduler = Scheduler::<3>::new();
        let low = scheduler.spawn(1, 1).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(low));

        let high = scheduler.spawn(20, 2).unwrap();
        // A running thread is not displaced without a scheduling point.
        assert_eq!(scheduler.schedule_next(), Ok(low));
        // Quantum expiry reselects and the higher priority thread wins.
        assert_eq!(scheduler.tick_preemptive(), Ok(Some(high)));
        assert_eq!(scheduler.thread(low).unwrap().state, ThreadState::Ready);
        assert_eq!(scheduler.current(), Some(high));

        // An explicit yield reselects the same way.
        let mut scheduler = Scheduler::<3>::new();
        let low = scheduler.spawn(1, 4).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(low));
        let high = scheduler.spawn(20, 4).unwrap();
        assert_eq!(scheduler.yield_current(), Ok(high));
    }

    #[test]
    fn equal_priority_threads_rotate_round_robin_on_quantum_expiry() {
        let mut scheduler = Scheduler::<3>::new();
        let first = scheduler.spawn(8, 1).unwrap();
        let second = scheduler.spawn(8, 1).unwrap();
        let third = scheduler.spawn(8, 1).unwrap();

        let mut sequence = vec![scheduler.schedule_next().unwrap()];
        for _ in 0..5 {
            sequence.push(scheduler.tick().unwrap().unwrap());
        }

        assert_eq!(sequence, [first, second, third, first, second, third]);
    }

    #[test]
    fn blocked_thread_is_never_selected_until_woken() {
        let mut scheduler = Scheduler::<3>::new();
        let blocked = scheduler.spawn(8, 4).unwrap();
        let second = scheduler.spawn(8, 4).unwrap();
        let third = scheduler.spawn(8, 4).unwrap();

        let mut sequence = vec![scheduler.schedule_next().unwrap()];
        assert_eq!(scheduler.block_current(), Ok(Some(second)));
        sequence.push(second);
        for _ in 0..4 {
            sequence.push(scheduler.yield_current().unwrap());
        }
        scheduler.wake(blocked).unwrap();
        sequence.push(scheduler.yield_current().unwrap());
        sequence.push(scheduler.yield_current().unwrap());

        assert_eq!(
            sequence,
            [blocked, second, third, second, third, second, third, blocked]
        );
    }

    #[test]
    fn wake_places_thread_at_priority_position() {
        let mut scheduler = Scheduler::<3>::new();
        let high = scheduler.spawn(20, 2).unwrap();
        let low = scheduler.spawn(1, 2).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(high));
        assert_eq!(scheduler.block_current(), Ok(Some(low)));
        scheduler.wake(high).unwrap();

        assert_eq!(scheduler.tick(), Ok(Some(low)));
        assert_eq!(scheduler.tick(), Ok(Some(high)));
        assert_eq!(scheduler.thread(low).unwrap().state, ThreadState::Ready);
    }

    #[test]
    fn wake_places_thread_at_slot_position_relative_to_scan_cursor() {
        let mut scheduler = Scheduler::<4>::new();
        let first = scheduler.spawn(8, 4).unwrap();
        let second = scheduler.spawn(8, 4).unwrap();
        let third = scheduler.spawn(8, 4).unwrap();

        assert_eq!(scheduler.schedule_next(), Ok(first));
        assert_eq!(scheduler.block_current(), Ok(Some(second)));
        scheduler.wake(first).unwrap();

        // From scan cursor 2 the order is third, first, second: the woken
        // thread keeps its slot position instead of moving to the back.
        assert_eq!(scheduler.yield_current(), Ok(third));
        assert_eq!(scheduler.yield_current(), Ok(first));
        assert_eq!(scheduler.yield_current(), Ok(second));
    }

    #[test]
    fn mixed_priority_sequence_is_exact() {
        let mut scheduler = Scheduler::<4>::new();
        let low = scheduler.spawn(5, 2).unwrap();
        let short = scheduler.spawn(9, 1).unwrap();
        let medium = scheduler.spawn(9, 2).unwrap();
        let long = scheduler.spawn(9, 3).unwrap();

        let mut sequence = vec![
            scheduler.schedule_next().unwrap(),
            scheduler.tick().unwrap().unwrap(),
            scheduler.tick().unwrap().unwrap(),
            scheduler.yield_current().unwrap(),
            scheduler.yield_current().unwrap(),
            scheduler.tick().unwrap().unwrap(),
            scheduler.yield_current().unwrap(),
            scheduler.yield_current().unwrap(),
            scheduler.yield_current().unwrap(),
        ];

        scheduler.terminate(long).unwrap();
        scheduler.terminate(short).unwrap();
        scheduler.terminate(medium).unwrap();
        sequence.push(scheduler.schedule_next().unwrap());

        assert_eq!(
            sequence,
            [short, medium, medium, long, short, medium, long, short, medium, low]
        );
    }

    #[test]
    fn lcg_state_machine_preserves_invariants() {
        const STEPS: usize = 1000;

        let mut scheduler = Scheduler::<4>::new();
        let mut model = Model::<4>::new();
        let mut lcg = 0x2545_f491_4f6c_dd1d_u64;
        let mut clock = 0_u64;
        let mut spawned = 0_usize;
        let mut removed = 0_usize;
        let mut selections = 0_usize;

        for step in 0..STEPS {
            let op = (lcg_next(&mut lcg) >> 33) as usize % 16;
            let index = (lcg_next(&mut lcg) as usize) % 4;
            let priority = (lcg_next(&mut lcg) % u64::from(PRIORITY_LEVELS)) as u8;
            let quantum = 1 + (lcg_next(&mut lcg) % 3) as u32;
            let deadline = clock + (lcg_next(&mut lcg) % 8);
            clock += 1;

            match op {
                0 => {
                    let was_running = scheduler.current().is_some_and(|current| {
                        scheduler
                            .thread(current)
                            .is_ok_and(|thread| thread.state == ThreadState::Running)
                    });
                    let actual = scheduler.schedule_next();
                    let expected = model.schedule_next();
                    assert_eq!(actual, expected, "step {step}: schedule_next");
                    if actual.is_ok() {
                        selections += 1;
                    }
                    if !was_running {
                        if let Ok(selected) = actual {
                            let selected_thread = scheduler.thread(selected).unwrap();
                            assert_eq!(
                                selected_thread.suspend_count, 0,
                                "step {step}: selected thread must not be suspended"
                            );
                            for candidate in 0..4 {
                                let Ok(candidate) = scheduler.thread(candidate) else {
                                    continue;
                                };
                                if candidate.state == ThreadState::Ready
                                    && candidate.suspend_count == 0
                                {
                                    assert!(
                                        candidate.priority <= selected_thread.priority,
                                        "step {step}: lower priority selected over ready thread"
                                    );
                                }
                            }
                        }
                    }
                }
                1 => assert_eq!(
                    scheduler.yield_current(),
                    model.yield_current(),
                    "step {step}: yield_current"
                ),
                2 => assert_eq!(scheduler.tick(), model.tick(), "step {step}: tick"),
                3 => assert_eq!(
                    scheduler.tick_preemptive(),
                    model.tick_preemptive(),
                    "step {step}: tick_preemptive"
                ),
                4 => assert_eq!(
                    scheduler.block_current(),
                    model.block_current(),
                    "step {step}: block_current"
                ),
                5 => assert_eq!(
                    scheduler.block_current_with_deadline(deadline),
                    model.block_current_with_deadline(deadline),
                    "step {step}: block_current_with_deadline"
                ),
                6 => assert_eq!(
                    scheduler.wake_expired(clock),
                    model.wake_expired(clock),
                    "step {step}: wake_expired"
                ),
                7 => assert_eq!(
                    scheduler.wake(index),
                    model.wake(index),
                    "step {step}: wake"
                ),
                8 => {
                    let actual = scheduler.spawn(priority, quantum);
                    let expected = model.spawn(priority, quantum, 0);
                    assert_eq!(actual, expected, "step {step}: spawn");
                    if actual.is_ok() {
                        spawned += 1;
                    }
                }
                9 => {
                    let actual = scheduler.spawn_suspended(priority, quantum);
                    let expected = model.spawn(priority, quantum, 1);
                    assert_eq!(actual, expected, "step {step}: spawn_suspended");
                    if actual.is_ok() {
                        spawned += 1;
                    }
                }
                10 => assert_eq!(
                    scheduler.set_priority(index, priority),
                    model.set_priority(index, priority),
                    "step {step}: set_priority"
                ),
                11 => assert_eq!(
                    scheduler.suspend(index),
                    model.suspend(index),
                    "step {step}: suspend"
                ),
                12 => assert_eq!(
                    scheduler.resume(index),
                    model.resume(index),
                    "step {step}: resume"
                ),
                13 => assert_eq!(
                    scheduler.terminate(index),
                    model.terminate(index),
                    "step {step}: terminate"
                ),
                14 => {
                    // Prefer a removable slot so the success path is
                    // exercised; fall back to the random index to cover the
                    // error paths.
                    let target = (0..4)
                        .find(|&slot| {
                            model.current != Some(slot)
                                && model.threads[slot]
                                    .is_some_and(|thread| thread.state == ThreadState::Ready)
                        })
                        .unwrap_or(index);
                    let actual = scheduler.remove_ready(target);
                    let expected = model.remove_ready(target);
                    assert_eq!(actual, expected, "step {step}: remove_ready");
                    if actual.is_ok() {
                        removed += 1;
                    }
                }
                15 => {
                    if index % 2 == 0 {
                        assert_eq!(
                            scheduler.arm_current_deadline(deadline),
                            model.arm_current_deadline(deadline),
                            "step {step}: arm_current_deadline"
                        );
                    } else {
                        assert_eq!(
                            scheduler.clear_current_deadline(),
                            model.clear_current_deadline(),
                            "step {step}: clear_current_deadline"
                        );
                    }
                }
                _ => unreachable!("op is reduced modulo 16"),
            }

            assert_invariants(&scheduler, &model, step, spawned, removed, clock);
        }

        assert!(spawned > 0, "the state machine never spawned a thread");
        assert!(selections > 0, "the state machine never selected a thread");
        if removed == 0 {
            std::eprintln!("note: remove_ready never succeeded in this run");
        }
    }

    fn lcg_next(state: &mut u64) -> u64 {
        let next = (*state)
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state = next;
        next
    }

    /// Independent shadow model for the LCG state machine test. It expresses
    /// the documented scheduling rules (highest priority first, ties in slot
    /// order from the scan cursor, round-robin rotation after reselection)
    /// rather than mirroring scheduler internals.
    #[derive(Clone, Copy, Debug)]
    struct ModelThread {
        priority: u8,
        state: ThreadState,
        quantum_ticks: u32,
        base_quantum_ticks: u32,
        total_ticks: u64,
        suspend_count: u32,
        wake_deadline: Option<u64>,
    }

    #[derive(Clone, Copy, Debug)]
    struct Model<const N: usize> {
        threads: [Option<ModelThread>; N],
        current: Option<usize>,
        scan_cursor: usize,
    }

    impl<const N: usize> Model<N> {
        fn new() -> Self {
            Self {
                threads: [None; N],
                current: None,
                scan_cursor: 0,
            }
        }

        fn thread(&self, index: usize) -> Result<ModelThread, SchedulerError> {
            self.threads
                .get(index)
                .copied()
                .flatten()
                .ok_or(SchedulerError::InvalidThread)
        }

        fn thread_mut(&mut self, index: usize) -> Result<&mut ModelThread, SchedulerError> {
            self.threads
                .get_mut(index)
                .and_then(Option::as_mut)
                .ok_or(SchedulerError::InvalidThread)
        }

        fn set_thread_state(
            &mut self,
            index: usize,
            state: ThreadState,
        ) -> Result<(), SchedulerError> {
            self.thread_mut(index)?.state = state;
            Ok(())
        }

        fn reset_quantum(&mut self, index: usize) -> Result<(), SchedulerError> {
            let thread = self.thread_mut(index)?;
            thread.quantum_ticks = thread.base_quantum_ticks;
            Ok(())
        }

        fn spawn(
            &mut self,
            priority: u8,
            quantum_ticks: u32,
            suspend_count: u32,
        ) -> Result<usize, SchedulerError> {
            if priority >= PRIORITY_LEVELS {
                return Err(SchedulerError::InvalidPriority);
            }
            if quantum_ticks == 0 {
                return Err(SchedulerError::InvalidQuantum);
            }
            let Some(index) = self.threads.iter().position(Option::is_none) else {
                return Err(SchedulerError::TableFull);
            };
            self.threads[index] = Some(ModelThread {
                priority,
                state: ThreadState::Ready,
                quantum_ticks,
                base_quantum_ticks: quantum_ticks,
                total_ticks: 0,
                suspend_count,
                wake_deadline: None,
            });
            Ok(index)
        }

        fn schedule_next(&mut self) -> Result<usize, SchedulerError> {
            if let Some(current) = self.current {
                if self.thread(current)?.state == ThreadState::Running {
                    return Ok(current);
                }
            }
            let mut best: Option<(usize, u8)> = None;
            for offset in 0..N {
                let index = (self.scan_cursor + offset) % N;
                let Some(thread) = self.threads[index] else {
                    continue;
                };
                if thread.state == ThreadState::Ready
                    && thread.suspend_count == 0
                    && best.is_none_or(|(_, priority)| thread.priority > priority)
                {
                    best = Some((index, thread.priority));
                }
            }
            let Some((index, _)) = best else {
                return Err(SchedulerError::NoReadyThread);
            };
            self.set_thread_state(index, ThreadState::Running)?;
            self.current = Some(index);
            self.scan_cursor = (index + 1) % N;
            Ok(index)
        }

        fn yield_current(&mut self) -> Result<usize, SchedulerError> {
            let Some(current) = self.current else {
                return Err(SchedulerError::InvalidState);
            };
            if self.thread(current)?.state != ThreadState::Running {
                return Err(SchedulerError::InvalidState);
            }
            self.reset_quantum(current)?;
            self.set_thread_state(current, ThreadState::Ready)?;
            self.current = None;
            self.schedule_next()
        }

        fn tick(&mut self) -> Result<Option<usize>, SchedulerError> {
            let Some(current) = self.current else {
                return Ok(None);
            };
            if self.thread(current)?.state != ThreadState::Running {
                return Err(SchedulerError::InvalidState);
            }
            let expired = {
                let thread = self.thread_mut(current)?;
                thread.total_ticks = thread.total_ticks.saturating_add(1);
                thread.quantum_ticks = thread.quantum_ticks.saturating_sub(1);
                thread.quantum_ticks == 0
            };
            if expired {
                self.yield_current().map(Some)
            } else {
                Ok(Some(current))
            }
        }

        fn tick_preemptive(&mut self) -> Result<Option<usize>, SchedulerError> {
            let Some(current) = self.current else {
                return Ok(None);
            };
            if self.thread(current)?.state != ThreadState::Running {
                return Err(SchedulerError::InvalidState);
            }
            let expired = {
                let thread = self.thread_mut(current)?;
                thread.total_ticks = thread.total_ticks.saturating_add(1);
                thread.quantum_ticks = thread.quantum_ticks.saturating_sub(1);
                thread.quantum_ticks == 0
            };
            if !expired {
                return Ok(Some(current));
            }
            self.reset_quantum(current)?;
            self.set_thread_state(current, ThreadState::Ready)?;
            self.current = None;
            match self.schedule_next() {
                Ok(next) => Ok(Some(next)),
                Err(SchedulerError::NoReadyThread) => {
                    self.set_thread_state(current, ThreadState::Running)?;
                    self.current = Some(current);
                    Ok(Some(current))
                }
                Err(error) => Err(error),
            }
        }

        fn block_current(&mut self) -> Result<Option<usize>, SchedulerError> {
            let Some(current) = self.current else {
                return Err(SchedulerError::InvalidState);
            };
            if self.thread(current)?.state != ThreadState::Running {
                return Err(SchedulerError::InvalidState);
            }
            self.set_thread_state(current, ThreadState::Waiting)?;
            self.current = None;
            match self.schedule_next() {
                Ok(next) => Ok(Some(next)),
                Err(SchedulerError::NoReadyThread) => Ok(None),
                Err(error) => Err(error),
            }
        }

        fn block_current_with_deadline(
            &mut self,
            deadline_tick: u64,
        ) -> Result<Option<usize>, SchedulerError> {
            let Some(current) = self.current else {
                return Err(SchedulerError::InvalidState);
            };
            if self.thread(current)?.state != ThreadState::Running {
                return Err(SchedulerError::InvalidState);
            }
            self.thread_mut(current)?.wake_deadline = Some(deadline_tick);
            self.set_thread_state(current, ThreadState::Waiting)?;
            self.current = None;
            match self.schedule_next() {
                Ok(next) => Ok(Some(next)),
                Err(SchedulerError::NoReadyThread) => Ok(None),
                Err(error) => Err(error),
            }
        }

        fn wake_expired(&mut self, current_tick: u64) -> usize {
            let mut woken = 0_usize;
            for thread in self.threads.iter_mut().flatten() {
                let expired = thread.state == ThreadState::Waiting
                    && thread
                        .wake_deadline
                        .is_some_and(|deadline| deadline <= current_tick);
                if expired {
                    thread.wake_deadline = None;
                    thread.state = ThreadState::Ready;
                    thread.quantum_ticks = thread.base_quantum_ticks;
                    woken += 1;
                }
            }
            woken
        }

        fn wake(&mut self, index: usize) -> Result<(), SchedulerError> {
            if self.thread(index)?.state != ThreadState::Waiting {
                return Err(SchedulerError::InvalidState);
            }
            self.thread_mut(index)?.wake_deadline = None;
            self.reset_quantum(index)?;
            self.set_thread_state(index, ThreadState::Ready)
        }

        fn set_priority(&mut self, index: usize, priority: u8) -> Result<u8, SchedulerError> {
            if priority >= PRIORITY_LEVELS {
                return Err(SchedulerError::InvalidPriority);
            }
            let thread = self.thread_mut(index)?;
            if thread.state == ThreadState::Terminated {
                return Err(SchedulerError::InvalidState);
            }
            let old = thread.priority;
            thread.priority = priority;
            Ok(old)
        }

        fn suspend(&mut self, index: usize) -> Result<u32, SchedulerError> {
            let thread = self.thread_mut(index)?;
            if thread.state == ThreadState::Terminated {
                return Err(SchedulerError::InvalidState);
            }
            thread.suspend_count = thread
                .suspend_count
                .checked_add(1)
                .ok_or(SchedulerError::InvalidState)?;
            let count = thread.suspend_count;
            if thread.state == ThreadState::Running {
                thread.state = ThreadState::Ready;
                if self.current == Some(index) {
                    self.current = None;
                }
            }
            Ok(count)
        }

        fn resume(&mut self, index: usize) -> Result<u32, SchedulerError> {
            let thread = self.thread_mut(index)?;
            if thread.state == ThreadState::Terminated || thread.suspend_count == 0 {
                return Err(SchedulerError::InvalidState);
            }
            thread.suspend_count -= 1;
            Ok(thread.suspend_count)
        }

        fn remove_ready(&mut self, index: usize) -> Result<(), SchedulerError> {
            if self.current == Some(index) {
                return Err(SchedulerError::InvalidState);
            }
            if self.thread(index)?.state != ThreadState::Ready {
                return Err(SchedulerError::InvalidState);
            }
            self.threads[index] = None;
            Ok(())
        }

        fn terminate(&mut self, index: usize) -> Result<(), SchedulerError> {
            if self.thread(index)?.state == ThreadState::Terminated {
                return Err(SchedulerError::InvalidState);
            }
            self.set_thread_state(index, ThreadState::Terminated)?;
            if self.current == Some(index) {
                self.current = None;
            }
            Ok(())
        }

        fn arm_current_deadline(&mut self, deadline_tick: u64) -> Result<(), SchedulerError> {
            let Some(current) = self.current else {
                return Err(SchedulerError::InvalidState);
            };
            self.thread_mut(current)?.wake_deadline = Some(deadline_tick);
            Ok(())
        }

        fn clear_current_deadline(&mut self) -> bool {
            let Some(current) = self.current else {
                return false;
            };
            let Ok(thread) = self.thread_mut(current) else {
                return false;
            };
            thread.wake_deadline.take().is_some()
        }

        fn has_pending_deadline(&self, index: usize, current_tick: u64) -> bool {
            self.threads[index].is_some_and(|thread| {
                thread.state == ThreadState::Waiting
                    && thread
                        .wake_deadline
                        .is_some_and(|deadline| deadline > current_tick)
            })
        }
    }

    fn assert_invariants<const N: usize>(
        scheduler: &Scheduler<N>,
        model: &Model<N>,
        step: usize,
        spawned: usize,
        removed: usize,
        clock: u64,
    ) {
        assert_eq!(scheduler.current(), model.current, "step {step}: current");

        let mut ready = 0_usize;
        let mut running = 0_usize;
        let mut waiting = 0_usize;
        let mut terminated = 0_usize;
        let mut live = 0_usize;

        for (index, expected) in model.threads.iter().copied().enumerate() {
            let actual = scheduler.thread(index);
            assert_eq!(
                actual.is_ok(),
                expected.is_some(),
                "step {step}: slot {index} presence"
            );
            let Ok(thread) = actual else {
                continue;
            };
            let expected = expected.expect("presence checked above");
            live += 1;

            // Each thread contributes to exactly one state bucket.
            match thread.state {
                ThreadState::Ready => ready += 1,
                ThreadState::Running => running += 1,
                ThreadState::Waiting => waiting += 1,
                ThreadState::Terminated => terminated += 1,
            }

            assert_eq!(
                thread.priority, expected.priority,
                "step {step}: slot {index} priority"
            );
            assert_eq!(
                thread.state, expected.state,
                "step {step}: slot {index} state"
            );
            assert_eq!(
                thread.quantum_ticks, expected.quantum_ticks,
                "step {step}: slot {index} quantum"
            );
            assert_eq!(
                thread.base_quantum_ticks, expected.base_quantum_ticks,
                "step {step}: slot {index} base quantum"
            );
            assert_eq!(
                thread.total_ticks, expected.total_ticks,
                "step {step}: slot {index} total ticks"
            );
            assert_eq!(
                thread.suspend_count, expected.suspend_count,
                "step {step}: slot {index} suspend count"
            );
            assert_eq!(
                thread.wake_deadline, expected.wake_deadline,
                "step {step}: slot {index} wake deadline"
            );
            assert!(
                (1..=thread.base_quantum_ticks).contains(&thread.quantum_ticks),
                "step {step}: slot {index} quantum out of range"
            );
            assert!(
                thread.suspend_count == 0 || thread.state != ThreadState::Running,
                "step {step}: slot {index} suspended thread is running"
            );
            assert_eq!(
                scheduler.has_pending_deadline(index, clock),
                model.has_pending_deadline(index, clock),
                "step {step}: slot {index} pending deadline"
            );
        }

        assert_eq!(
            ready + running + waiting + terminated,
            live,
            "step {step}: each thread must be in exactly one state"
        );
        assert_eq!(
            running,
            usize::from(scheduler.current().is_some()),
            "step {step}: at most one running thread"
        );
        if let Some(current) = scheduler.current() {
            assert_eq!(
                scheduler.thread(current).unwrap().state,
                ThreadState::Running,
                "step {step}: current thread must be running"
            );
        }
        assert_eq!(live, spawned - removed, "step {step}: thread lost");
        // The ready set is the scheduler's queue of runnable threads; its
        // length must match the independently tracked shadow state.
        let model_ready = model
            .threads
            .iter()
            .flatten()
            .filter(|thread| thread.state == ThreadState::Ready)
            .count();
        assert_eq!(
            ready, model_ready,
            "step {step}: ready count does not match queue length"
        );
    }
}
