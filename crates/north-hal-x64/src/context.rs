//! x86-64 cooperative kernel-thread context switching.
//!
//! The context is intentionally minimal: callee-saved registers live on each
//! thread stack and the context word stores only the frozen stack pointer.
//! Interrupt frames, floating-point/vector state, user state, and thread-local
//! metadata are separate responsibilities.

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KernelContext {
    pub rsp: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextError {
    MisalignedStack,
    StackTooSmall,
}

pub const CONTEXT_STACK_BYTES: usize = 56;
pub const CONTEXT_REGISTER_COUNT: usize = 6;

/// Number of qwords in the ring-zero preemption frame: fifteen integer
/// register slots followed by the architectural long-mode
/// RIP/CS/RFLAGS/RSP/SS interrupt frame. Long-mode interrupt entries always
/// include RSP and SS, even when no privilege-level transition occurred. The
/// low-to-high register order is r15, r14, r13, r12, rbx, rbp, r11, r10, r9,
/// r8, rdi, rsi, rdx, rcx, rax.
pub const PREEMPTIVE_FRAME_QWORDS: usize = 20;
pub const PREEMPTIVE_FRAME_BYTES: usize = PREEMPTIVE_FRAME_QWORDS * 8;
pub const PREEMPTIVE_FRAME_RIP_OFFSET: u64 = 15 * 8;
pub const PREEMPTIVE_FRAME_CS_OFFSET: u64 = 16 * 8;
pub const PREEMPTIVE_FRAME_RFLAGS_OFFSET: u64 = 17 * 8;
pub const PREEMPTIVE_FRAME_RSP_OFFSET: u64 = 18 * 8;
pub const PREEMPTIVE_FRAME_SS_OFFSET: u64 = 19 * 8;
pub const PREEMPTIVE_KERNEL_RFLAGS: u64 = 0x202;

/// Initialize a kernel stack so an interrupt-frame restore sequence can enter
/// `entry` through `iretq`. The returned value is the context stack pointer to
/// store in a preemptive-thread table. General-purpose integer register slots
/// start as zero; the frame returns to ring zero with a System-V-style
/// entry-aligned stack pointer.
///
/// # Safety
/// `[stack_top - stack_len, stack_top)` must be writable, exclusively owned
/// stack memory for the thread. `code_segment` and `data_segment` must be the
/// active ring-zero selectors, `rflags` must be valid for ring-zero execution,
/// and `entry` must be valid never-returning ring-zero code.
pub unsafe fn initialize_preemptive_kernel_context(
    stack_top: u64,
    stack_len: usize,
    entry: u64,
    code_segment: u16,
    data_segment: u16,
    rflags: u64,
) -> Result<u64, ContextError> {
    if stack_top % 16 != 0 {
        return Err(ContextError::MisalignedStack);
    }
    if stack_len < PREEMPTIVE_FRAME_BYTES + 8 {
        return Err(ContextError::StackTooSmall);
    }
    let entry_rsp = stack_top - 8;
    let frame_rsp = entry_rsp - PREEMPTIVE_FRAME_BYTES as u64;
    unsafe {
        for slot in 0..15 {
            ((frame_rsp + slot * 8) as *mut u64).write_volatile(0);
        }
        ((frame_rsp + PREEMPTIVE_FRAME_RIP_OFFSET) as *mut u64).write_volatile(entry);
        ((frame_rsp + PREEMPTIVE_FRAME_CS_OFFSET) as *mut u64)
            .write_volatile(u64::from(code_segment));
        ((frame_rsp + PREEMPTIVE_FRAME_RFLAGS_OFFSET) as *mut u64).write_volatile(rflags);
        ((frame_rsp + PREEMPTIVE_FRAME_RSP_OFFSET) as *mut u64).write_volatile(entry_rsp);
        ((frame_rsp + PREEMPTIVE_FRAME_SS_OFFSET) as *mut u64)
            .write_volatile(u64::from(data_segment));
    }
    Ok(frame_rsp)
}

/// Initialize a kernel stack so `switch_context` can enter `entry`.
///
/// The entry receives a System-V-style aligned kernel entry stack and must
/// never return. All integer register values start as zero.
///
/// # Safety
/// `[stack_top - stack_len, stack_top)` must be writable stack memory. It must
/// not be used concurrently. `entry` must be valid never-returning ring-zero
/// code. `context` must be valid for write and later context-switch use.
pub unsafe fn initialize_kernel_context(
    stack_top: u64,
    stack_len: usize,
    entry: u64,
    context: *mut KernelContext,
) -> Result<(), ContextError> {
    if stack_top % 16 != 0 {
        return Err(ContextError::MisalignedStack);
    }
    if stack_len < CONTEXT_STACK_BYTES + 8 {
        return Err(ContextError::StackTooSmall);
    }
    let abi_top = stack_top - 8;
    let initial_rsp = abi_top - CONTEXT_STACK_BYTES as u64;
    unsafe {
        ((abi_top - 8) as *mut u64).write_volatile(entry);
        for offset in (16..=56).step_by(8) {
            ((abi_top - offset) as *mut u64).write_volatile(0);
        }
        context.write_volatile(KernelContext { rsp: initial_rsp });
    }
    Ok(())
}

/// Save the current cooperative kernel context and restore another one.
///
/// # Safety
/// Both contexts must have been created by this module's save/initialize
/// protocol, must not be active on another processor, and must reference valid
/// kernel stacks. Interrupt/preemption policy must be established by the
/// caller. `load` must eventually switch back or otherwise preserve kernel
/// invariants.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn switch_context(save: *mut KernelContext, load: *const KernelContext) {
    core::arch::naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        "mov rsp, [rsi]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(16))]
    struct Stack([u8; 4096]);

    #[test]
    fn initialized_stack_contains_entry_and_zeroed_register_slots() {
        let stack = Stack([0; 4096]);
        assert_eq!(stack.0.len(), 4096);
        let top = core::ptr::from_ref(&stack) as u64 + 4096;
        let mut context = KernelContext::default();
        unsafe { initialize_kernel_context(top, 4096, 0xfeed_face, &mut context).unwrap() };
        let abi_top = top - 8;
        assert_eq!(unsafe { ((abi_top - 8) as *const u64).read() }, 0xfeed_face);
        for offset in (16..=56).step_by(8) {
            assert_eq!(unsafe { ((abi_top - offset) as *const u64).read() }, 0);
        }
        assert_eq!(context.rsp, abi_top - 56);
        assert_eq!(abi_top % 16, 8);
    }

    #[test]
    fn preemptive_stack_contains_zeroed_registers_and_iret_frame() {
        let stack = Stack([0xff; 4096]);
        let top = core::ptr::from_ref(&stack) as u64 + 4096;
        let frame = unsafe {
            initialize_preemptive_kernel_context(top, 4096, 0xfeed_face, 0x08, 0x10, 0x202).unwrap()
        };
        assert_eq!(frame, top - 8 - PREEMPTIVE_FRAME_BYTES as u64);
        assert_eq!((top - 8) % 16, 8);
        for slot in 0..15 {
            assert_eq!(unsafe { ((frame + slot * 8) as *const u64).read() }, 0);
        }
        assert_eq!(
            unsafe { ((frame + PREEMPTIVE_FRAME_RIP_OFFSET) as *const u64).read() },
            0xfeed_face
        );
        assert_eq!(
            unsafe { ((frame + PREEMPTIVE_FRAME_CS_OFFSET) as *const u64).read() },
            0x08
        );
        assert_eq!(
            unsafe { ((frame + PREEMPTIVE_FRAME_RFLAGS_OFFSET) as *const u64).read() },
            0x202
        );
        assert_eq!(
            unsafe { ((frame + PREEMPTIVE_FRAME_RSP_OFFSET) as *const u64).read() },
            top - 8
        );
        assert_eq!(
            unsafe { ((frame + PREEMPTIVE_FRAME_SS_OFFSET) as *const u64).read() },
            0x10
        );
    }

    #[test]
    fn preemptive_initialization_validates_alignment_and_capacity() {
        let stack = Stack([0; 4096]);
        let top = core::ptr::from_ref(&stack) as u64 + 4096;
        assert_eq!(
            unsafe { initialize_preemptive_kernel_context(top + 1, 4096, 1, 0x08, 0x10, 0x202) },
            Err(ContextError::MisalignedStack)
        );
        assert_eq!(
            unsafe {
                initialize_preemptive_kernel_context(
                    top,
                    PREEMPTIVE_FRAME_BYTES + 7,
                    1,
                    0x08,
                    0x10,
                    0x202,
                )
            },
            Err(ContextError::StackTooSmall)
        );
    }

    #[test]
    fn initialization_validates_alignment_and_capacity() {
        let stack = Stack([0; 4096]);
        let top = core::ptr::from_ref(&stack) as u64 + 4096;
        let mut context = KernelContext::default();
        assert_eq!(
            unsafe { initialize_kernel_context(top + 1, 4096, 1, &mut context) },
            Err(ContextError::MisalignedStack)
        );
        assert_eq!(
            unsafe { initialize_kernel_context(top, 32, 1, &mut context) },
            Err(ContextError::StackTooSmall)
        );
    }
}
