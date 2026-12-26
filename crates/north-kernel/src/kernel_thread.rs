// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scheduler-integrated cooperative x64 kernel-thread contexts.
//!
//! This is narrow internal infrastructure joining deterministic scheduler state
//! with the HAL's callee-saved kernel context representation. It is not NT
//! thread creation, preemption, user-mode startup, or multiprocessor scheduling.

use north_core::scheduler::{Scheduler, SchedulerError, ThreadState};
#[cfg(target_arch = "x86_64")]
use north_hal_x64::context::switch_context;
use north_hal_x64::context::{initialize_kernel_context, ContextError, KernelContext};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelThreadError {
    Scheduler(SchedulerError),
    Context(ContextError),
    MissingContext,
    InvalidState,
}

impl From<SchedulerError> for KernelThreadError {
    fn from(error: SchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

impl From<ContextError> for KernelThreadError {
    fn from(error: ContextError) -> Self {
        Self::Context(error)
    }
}

/// Fixed-capacity owner of scheduler slots and their cooperative kernel
/// context words. The bootstrap thread's context word starts empty because its
/// first outbound switch saves the live CPU state into that word.
#[derive(Clone, Copy, Debug)]
pub struct KernelThreadTable<const N: usize> {
    scheduler: Scheduler<N>,
    contexts: [Option<KernelContext>; N],
}

impl<const N: usize> KernelThreadTable<N> {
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

    pub fn scheduler_mut(&mut self) -> &mut Scheduler<N> {
        &mut self.scheduler
    }

    /// Bootstrap the first running kernel thread. The caller must execute this
    /// before any other scheduler thread is created; the current CPU context is
    /// captured when the thread first switches away.
    pub fn bootstrap(
        &mut self,
        priority: u8,
        quantum_ticks: u32,
    ) -> Result<usize, KernelThreadError> {
        if self.scheduler.current_thread().is_some() {
            return Err(KernelThreadError::InvalidState);
        }
        let index = self.scheduler.spawn(priority, quantum_ticks)?;
        if self.scheduler.schedule_next()? != index {
            return Err(KernelThreadError::InvalidState);
        }
        self.contexts[index] = Some(KernelContext::default());
        Ok(index)
    }

    /// Create a ready kernel thread whose first switch enters `entry` on the
    /// caller-owned stack. The entry receives no arguments and must never return.
    ///
    /// # Safety
    /// The stack memory must remain valid and exclusively owned by the created
    /// thread for the thread's entire lifetime. `entry` must be valid
    /// never-returning ring-zero code when used in the kernel.
    pub unsafe fn spawn_kernel_thread(
        &mut self,
        priority: u8,
        quantum_ticks: u32,
        stack_top: u64,
        stack_len: usize,
        entry: u64,
    ) -> Result<usize, KernelThreadError> {
        let index = self.scheduler.spawn(priority, quantum_ticks)?;
        let mut context = KernelContext::default();
        if let Err(error) =
            unsafe { initialize_kernel_context(stack_top, stack_len, entry, &mut context) }
        {
            let _ = self.scheduler.remove_ready(index);
            return Err(error.into());
        }
        self.contexts[index] = Some(context);
        Ok(index)
    }

    /// Yield the current scheduler thread and switch CPU execution to the
    /// selected thread. If deterministic scheduling selects the same thread, no
    /// context-switch instruction sequence is needed.
    ///
    /// # Safety
    /// Interrupt/preemption policy must be established by the caller. Every
    /// context must have been created by this table and must not be active on
    /// another processor. The selected thread stacks must remain valid.
    pub unsafe fn yield_and_switch(&mut self) -> Result<usize, KernelThreadError> {
        let Some(current) = self.scheduler.current_thread() else {
            return Err(KernelThreadError::InvalidState);
        };
        if self.scheduler.thread(current)?.state != ThreadState::Running {
            return Err(KernelThreadError::InvalidState);
        }
        let next = self.scheduler.yield_current()?;
        if next == current {
            return Ok(next);
        }
        unsafe { self.switch_contexts(current, next)? };
        Ok(next)
    }

    /// Block the current scheduler thread and switch to a ready thread. Returns
    /// `None` without switching when no ready thread exists; production use
    /// requires an idle thread so this case is not a runnable state.
    ///
    /// # Safety
    /// The same context and preemption invariants as `yield_and_switch` apply.
    pub unsafe fn block_current_and_switch(&mut self) -> Result<Option<usize>, KernelThreadError> {
        let Some(current) = self.scheduler.current_thread() else {
            return Err(KernelThreadError::InvalidState);
        };
        let Some(next) = self.scheduler.block_current()? else {
            return Ok(None);
        };
        unsafe { self.switch_contexts(current, next)? };
        Ok(Some(next))
    }

    /// Terminate the current scheduler thread, select the next ready thread,
    /// and switch away without retaining a runnable reference to the terminated
    /// context. This method returns only if the terminated thread is
    /// incorrectly made runnable and switched back to; correct callers treat it
    /// as non-returning. Production use requires an idle thread so termination
    /// cannot leave the processor without a successor.
    ///
    /// # Safety
    /// The same context and preemption invariants as `yield_and_switch` apply.
    /// The caller must have completed any object/dispatcher rundown required
    /// for the thread before invoking this low-level execution transition.
    pub unsafe fn terminate_current_and_switch(&mut self) -> Result<usize, KernelThreadError> {
        let Some(current) = self.scheduler.current_thread() else {
            return Err(KernelThreadError::InvalidState);
        };
        self.scheduler.terminate(current)?;
        let next = self.scheduler.schedule_next()?;
        unsafe { self.switch_contexts(current, next)? };
        Ok(next)
    }

    /// Switch after a caller-driven scheduler transition has already selected
    /// `next` as the running current thread, such as a dispatcher wait that
    /// blocked `current`. This performs no scheduler-state mutation.
    ///
    /// # Safety
    /// The same context and preemption invariants as `yield_and_switch` apply.
    /// The caller must have already performed the matching scheduler transition
    /// and must ensure `current` is no longer running on any processor.
    pub unsafe fn switch_after_scheduler_transition(
        &mut self,
        current: usize,
        next: usize,
    ) -> Result<(), KernelThreadError> {
        if self.scheduler.current_thread() != Some(next)
            || self.scheduler.thread(next)?.state != ThreadState::Running
        {
            return Err(KernelThreadError::InvalidState);
        }
        unsafe { self.switch_contexts(current, next) }
    }

    unsafe fn switch_contexts(
        &mut self,
        current: usize,
        next: usize,
    ) -> Result<(), KernelThreadError> {
        if current == next || current >= N || next >= N {
            return Err(KernelThreadError::InvalidState);
        }
        if self.contexts[current].is_none() || self.contexts[next].is_none() {
            return Err(KernelThreadError::MissingContext);
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (current, next);
            Err(KernelThreadError::InvalidState)
        }
        #[cfg(target_arch = "x86_64")]
        {
            if current < next {
                let (low, high) = self.contexts.split_at_mut(next);
                let save = low[current]
                    .as_mut()
                    .ok_or(KernelThreadError::MissingContext)?;
                let load = high[0].as_ref().ok_or(KernelThreadError::MissingContext)?;
                unsafe { switch_context(save, load) };
            } else {
                let (low, high) = self.contexts.split_at_mut(current);
                let load = low[next]
                    .as_ref()
                    .ok_or(KernelThreadError::MissingContext)?;
                let save = high[0].as_mut().ok_or(KernelThreadError::MissingContext)?;
                unsafe { switch_context(save, load) };
            }
            Ok(())
        }
    }
}

impl<const N: usize> Default for KernelThreadTable<N> {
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
    fn bootstrap_captures_first_running_slot() {
        let mut table = KernelThreadTable::<2>::new();
        assert_eq!(table.bootstrap(8, 2), Ok(0));
        assert_eq!(table.scheduler().current_thread(), Some(0));
        assert_eq!(
            table.scheduler().thread(0).unwrap().state,
            ThreadState::Running
        );
        assert_eq!(table.bootstrap(8, 2), Err(KernelThreadError::InvalidState));
    }

    #[test]
    fn spawn_initializes_context_and_rolls_back_invalid_stack() {
        let stack = Stack([0; 4096]);
        let top = core::ptr::from_ref(&stack) as u64 + 4096;
        let mut table = KernelThreadTable::<3>::new();
        assert_eq!(table.bootstrap(8, 2), Ok(0));
        assert_eq!(stack.0.len(), 4096);
        assert_eq!(
            unsafe { table.spawn_kernel_thread(7, 2, top, 4096, 0xfeed_face) },
            Ok(1)
        );
        assert!(table.contexts[1].is_some());
        assert_eq!(
            table.scheduler().thread(1).unwrap().state,
            ThreadState::Ready
        );
        assert!(matches!(
            unsafe { table.spawn_kernel_thread(7, 2, top + 1, 4096, 1) },
            Err(KernelThreadError::Context(ContextError::MisalignedStack))
        ));
        assert!(matches!(
            table.scheduler().thread(1),
            Ok(thread) if thread.state == ThreadState::Ready
        ));
    }
}
