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
                if thread.state == ThreadState::Ready && thread.priority == priority {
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

    pub fn wake(&mut self, index: usize) -> Result<(), SchedulerError> {
        if self.thread(index)?.state != ThreadState::Waiting {
            return Err(SchedulerError::InvalidState);
        }
        self.reset_quantum(index)?;
        self.set_thread_state(index, ThreadState::Ready)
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
}
