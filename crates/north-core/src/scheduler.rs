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
}

impl<const N: usize> Scheduler<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            threads: [None; N],
            current: None,
            scan_cursor: 0,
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
        let Some(index) = self.threads.iter().position(Option::is_none) else {
            return Err(SchedulerError::TableFull);
        };
        self.threads[index] = Some(ThreadControlBlock {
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

    pub fn schedule_next(&mut self) -> Result<usize, SchedulerError> {
        if N == 0 {
            return Err(SchedulerError::NoReadyThread);
        }
        if let Some(current) = self.current {
            if self.thread(current)?.state == ThreadState::Running {
                return Ok(current);
            }
        }
        for priority in (0..PRIORITY_LEVELS).rev() {
            for offset in 0..N {
                let index = (self.scan_cursor + offset) % N;
                let Some(thread) = self.threads[index] else {
                    continue;
                };
                if thread.state == ThreadState::Ready
                    && thread.priority == priority
                    && thread.suspend_count == 0
                {
                    self.set_thread_state(index, ThreadState::Running)?;
                    self.current = Some(index);
                    self.scan_cursor = (index + 1) % N;
                    return Ok(index);
                }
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
        self.thread_mut(current)?.wake_deadline = Some(deadline_tick);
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
        let mut woken = 0usize;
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

    /// Arm a wake deadline on the currently running thread without blocking
    /// it. A later `block_current` transition preserves the deadline; explicit
    /// wake or `clear_current_deadline` removes it. Wait implementations use
    /// this when the blocking transition happens inside a shared primitive.
    pub fn arm_current_deadline(&mut self, deadline_tick: u64) -> Result<(), SchedulerError> {
        let Some(current) = self.current else {
            return Err(SchedulerError::InvalidState);
        };
        self.thread_mut(current)?.wake_deadline = Some(deadline_tick);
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
        thread.wake_deadline.take().is_some()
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
        self.thread_mut(index)?.wake_deadline = None;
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
        thread.priority = priority;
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
        if thread.state == ThreadState::Running {
            thread.state = ThreadState::Ready;
            if self.current == Some(index) {
                self.current = None;
            }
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
        Ok(thread.suspend_count)
    }

    /// Remove a never-scheduled ready thread slot. This is creation-rollback
    /// infrastructure, not thread termination; running, waiting, current, or
    /// terminated threads are rejected so existing scheduling observations
    /// cannot be erased.
    pub fn remove_ready(&mut self, index: usize) -> Result<(), SchedulerError> {
        if self.current == Some(index) {
            return Err(SchedulerError::InvalidState);
        }
        if self.thread(index)?.state != ThreadState::Ready {
            return Err(SchedulerError::InvalidState);
        }
        self.threads[index] = None;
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
        self.thread_mut(index)?.state = state;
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
}
