// SPDX-License-Identifier: MIT OR Apache-2.0
//! Timer-interrupt-driven ring-zero preemption foundation.
//!
//! This module joins the deterministic scheduler with full integer interrupt
//! frames. It is still single-processor kernel-mode infrastructure: floating
//! point/vector state, user-mode frames, IRQL policy, SMP locking, priority
//! boosts, and production NT thread lifecycle are separate missing pieces.

use north_core::scheduler::{Scheduler, SchedulerError, ThreadState};
use north_hal_x64::context::{
    initialize_preemptive_kernel_context, ContextError, PREEMPTIVE_KERNEL_RFLAGS,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreemptiveThreadError {
    Scheduler(SchedulerError),
    Context(ContextError),
    MissingContext,
    InvalidState,
}

impl From<SchedulerError> for PreemptiveThreadError {
    fn from(error: SchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

impl From<ContextError> for PreemptiveThreadError {
    fn from(error: ContextError) -> Self {
        Self::Context(error)
    }
}

/// Initialization contract for a ring-zero thread entered through interrupt
/// frame restoration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreemptiveThreadSpawn {
    pub priority: u8,
    pub quantum_ticks: u32,
    pub stack_top: u64,
    pub stack_len: usize,
    pub entry: u64,
    pub code_segment: u16,
    pub data_segment: u16,
}

/// Fixed-capacity owner of scheduler slots and ring-zero interrupt-frame stack
/// pointers. The bootstrap thread has no frame until the first timer interrupt
/// captures the live CPU state.
#[derive(Clone, Copy, Debug)]
pub struct PreemptiveThreadTable<const N: usize> {
    scheduler: Scheduler<N>,
    contexts: [Option<u64>; N],
}

impl<const N: usize> PreemptiveThreadTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scheduler: Scheduler::new(),
            contexts: [None; N],
        }
    }

    #[must_use]
    pub const fn scheduler(&self) -> &Scheduler<N> {
        &self.scheduler
    }

    #[must_use]
    pub const fn context(&self, index: usize) -> Option<u64> {
        self.contexts[index]
    }

    /// Bootstrap the currently executing kernel control path as thread zero.
    /// The first interrupt passing through `timer_interrupt_frame` captures
    /// its frame stack pointer.
    pub fn bootstrap(
        &mut self,
        priority: u8,
        quantum_ticks: u32,
    ) -> Result<usize, PreemptiveThreadError> {
        if self.scheduler.current_thread().is_some() {
            return Err(PreemptiveThreadError::InvalidState);
        }
        let index = self.scheduler.spawn(priority, quantum_ticks)?;
        if self.scheduler.schedule_next()? != index {
            return Err(PreemptiveThreadError::InvalidState);
        }
        Ok(index)
    }

    /// Create a ready ring-zero thread entered through an interrupt-frame
    /// restore on the caller-owned stack.
    ///
    /// # Safety
    /// The stack memory must remain valid and exclusively owned by the created
    /// thread for its entire lifetime. `spawn.entry` must be valid
    /// never-returning ring-zero code. `spawn.code_segment` and
    /// `spawn.data_segment` must be the active kernel selectors.
    pub unsafe fn spawn_kernel_thread(
        &mut self,
        spawn: PreemptiveThreadSpawn,
    ) -> Result<usize, PreemptiveThreadError> {
        let index = self.scheduler.spawn(spawn.priority, spawn.quantum_ticks)?;
        match unsafe {
            initialize_preemptive_kernel_context(
                spawn.stack_top,
                spawn.stack_len,
                spawn.entry,
                spawn.code_segment,
                spawn.data_segment,
                PREEMPTIVE_KERNEL_RFLAGS,
            )
        } {
            Ok(frame) => {
                self.contexts[index] = Some(frame);
                Ok(index)
            }
            Err(error) => {
                let _ = self.scheduler.remove_ready(index);
                Err(error.into())
            }
        }
    }

    /// Capture the interrupted frame for the current thread, tick the
    /// scheduler, and return the frame stack pointer that the interrupt
    /// epilogue must restore. Returning the input means no switch occurred.
    ///
    /// # Safety
    /// `frame_rsp` must be the exact low address of the fifteen-register plus
    /// ring-zero interrupt frame constructed by the timer entry assembly. The
    /// table's stacks and contexts must obey the single-processor invariants
    /// documented on creation. External interrupts must be masked for the
    /// duration of the interrupt handler.
    pub unsafe fn timer_interrupt_frame(
        &mut self,
        frame_rsp: u64,
    ) -> Result<u64, PreemptiveThreadError> {
        let Some(current) = self.scheduler.current_thread() else {
            return Ok(frame_rsp);
        };
        if self.scheduler.thread(current)?.state != ThreadState::Running {
            return Err(PreemptiveThreadError::InvalidState);
        }
        self.contexts[current] = Some(frame_rsp);
        let Some(next) = self.scheduler.tick_preemptive()? else {
            return Ok(frame_rsp);
        };
        if next == current {
            return Ok(frame_rsp);
        }
        self.contexts[next].ok_or(PreemptiveThreadError::MissingContext)
    }
}

impl<const N: usize> Default for PreemptiveThreadTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(16))]
    struct Stack([u8; 4096]);

    #[test]
    fn interrupt_frame_captures_bootstrap_and_switches_at_quantum_expiry() {
        let first_stack = Stack([0; 4096]);
        let first_top = core::ptr::from_ref(&first_stack) as u64 + 4096;
        let mut table = PreemptiveThreadTable::<2>::new();
        let boot = table.bootstrap(8, 1).unwrap();
        let worker = unsafe {
            table
                .spawn_kernel_thread(PreemptiveThreadSpawn {
                    priority: 8,
                    quantum_ticks: 1,
                    stack_top: first_top,
                    stack_len: 4096,
                    entry: 0x1000,
                    code_segment: 0x08,
                    data_segment: 0x10,
                })
                .unwrap()
        };
        assert_eq!(first_stack.0.len(), 4096);
        let boot_frame = 0x7000;
        assert_eq!(
            unsafe { table.timer_interrupt_frame(boot_frame) },
            Ok(first_top - 168)
        );
        assert_eq!(table.context(boot), Some(boot_frame));
        assert_eq!(
            table.scheduler().thread(worker).unwrap().state,
            ThreadState::Running
        );
        let worker_frame = table.context(worker).unwrap();
        assert_eq!(
            unsafe { table.timer_interrupt_frame(worker_frame) },
            Ok(boot_frame)
        );
    }

    #[test]
    fn single_thread_interrupt_returns_same_frame() {
        let mut table = PreemptiveThreadTable::<1>::new();
        let boot = table.bootstrap(8, 1).unwrap();
        assert_eq!(unsafe { table.timer_interrupt_frame(0x9000) }, Ok(0x9000));
        assert_eq!(table.context(boot), Some(0x9000));
        assert_eq!(
            table.scheduler().thread(boot).unwrap().state,
            ThreadState::Running
        );
    }
}
