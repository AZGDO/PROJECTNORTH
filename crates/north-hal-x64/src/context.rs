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

    // Compile-time layout assertions for the saved-context ABI. `KernelContext`
    // is the `repr(C)` context word that the naked switch sequence stores and
    // loads as a single memory operand, so it must stay one 8-byte-aligned
    // stack-pointer word.
    const _: () = assert!(core::mem::size_of::<KernelContext>() == 8);
    const _: () = assert!(core::mem::align_of::<KernelContext>() == 8);
    const _: () = assert!(core::mem::offset_of!(KernelContext, rsp) == 0);
    const _: () = assert!(core::mem::size_of::<KernelContext>() == core::mem::size_of::<u64>());
    const _: () = assert!(core::mem::align_of::<KernelContext>() == core::mem::align_of::<u64>());
    // A first-entry frame is the return address plus the six callee-saved
    // registers pushed by `switch_context`.
    const _: () = assert!(
        CONTEXT_STACK_BYTES
            == core::mem::size_of::<[u64; CONTEXT_REGISTER_COUNT]>() + core::mem::size_of::<u64>()
    );
    // The preemptive frame is fifteen integer register slots followed by the
    // architectural IRETQ frame.
    const _: () = assert!(PREEMPTIVE_FRAME_QWORDS == 15 + 5);
    const _: () = assert!(PREEMPTIVE_FRAME_BYTES == PREEMPTIVE_FRAME_QWORDS * 8);
    const _: () = assert!(PREEMPTIVE_FRAME_RIP_OFFSET == 15 * 8);
    const _: () = assert!(PREEMPTIVE_FRAME_CS_OFFSET == PREEMPTIVE_FRAME_RIP_OFFSET + 8);
    const _: () = assert!(PREEMPTIVE_FRAME_RFLAGS_OFFSET == PREEMPTIVE_FRAME_CS_OFFSET + 8);
    const _: () = assert!(PREEMPTIVE_FRAME_RSP_OFFSET == PREEMPTIVE_FRAME_RFLAGS_OFFSET + 8);
    const _: () = assert!(PREEMPTIVE_FRAME_SS_OFFSET == PREEMPTIVE_FRAME_RSP_OFFSET + 8);
    const _: () = assert!(PREEMPTIVE_FRAME_SS_OFFSET as usize + 8 == PREEMPTIVE_FRAME_BYTES);
    // Ring-zero rflags: reserved bit set, interrupts enabled, carry clear.
    const _: () = assert!(PREEMPTIVE_KERNEL_RFLAGS & (1 << 1) != 0);
    const _: () = assert!(PREEMPTIVE_KERNEL_RFLAGS & (1 << 9) != 0);
    const _: () = assert!(PREEMPTIVE_KERNEL_RFLAGS & 1 == 0);

    /// Byte and qword sentinels used to detect writes outside a saved frame.
    const SENTINEL_BYTE: u8 = 0xa5;
    const SENTINEL_WORD: u64 = u64::from_le_bytes([SENTINEL_BYTE; 8]);

    /// A context word surrounded by guard words: writes through the saved
    /// context pointer must not touch neighboring storage.
    #[repr(C)]
    struct GuardedContextSlot {
        before: u64,
        context: KernelContext,
        after: u64,
    }
    const _: () = assert!(core::mem::size_of::<GuardedContextSlot>() == 24);
    const _: () = assert!(core::mem::offset_of!(GuardedContextSlot, context) == 8);

    /// Read one qword from an address inside a live test stack.
    fn read_u64(address: u64) -> u64 {
        // SAFETY: callers pass 8-byte-aligned addresses that stay inside the
        // stack allocation owned by the calling test.
        unsafe { (address as *const u64).read() }
    }

    /// Deterministic 64-bit linear congruential generator (Numerical Recipes
    /// constants) so property sequences are reproducible without dependencies.
    struct Lcg(u64);

    impl Lcg {
        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0
        }

        fn next_below(&mut self, bound: u64) -> u64 {
            self.next_u64() % bound
        }
    }

    #[test]
    fn kernel_context_layout_matches_documented_abi() {
        let context = KernelContext {
            rsp: 0x0123_4567_89ab_cdef,
        };
        let base = core::ptr::addr_of!(context) as usize;
        let rsp = core::ptr::addr_of!(context.rsp) as usize;
        assert_eq!(rsp, base);
        assert_eq!(
            core::mem::size_of_val(&context),
            core::mem::size_of_val(&context.rsp)
        );
        assert_eq!(
            core::mem::align_of_val(&context),
            core::mem::align_of_val(&context.rsp)
        );
        assert_eq!(KernelContext::default().rsp, 0);
        let copy = context;
        assert_eq!(copy, context);
        assert_eq!(copy.rsp, 0x0123_4567_89ab_cdef);
    }

    #[test]
    fn preemptive_frame_offsets_are_ordered_and_in_bounds() {
        let offsets = [
            PREEMPTIVE_FRAME_RIP_OFFSET,
            PREEMPTIVE_FRAME_CS_OFFSET,
            PREEMPTIVE_FRAME_RFLAGS_OFFSET,
            PREEMPTIVE_FRAME_RSP_OFFSET,
            PREEMPTIVE_FRAME_SS_OFFSET,
        ];
        for pair in offsets.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for offset in offsets {
            assert_eq!(offset % 8, 0);
            assert!(offset + 8 <= PREEMPTIVE_FRAME_BYTES as u64);
        }
    }

    #[test]
    fn context_word_save_restore_preserves_unrelated_memory() {
        const GUARD: u64 = 0xdead_beef_cafe_f00d;

        let mut slot = GuardedContextSlot {
            before: GUARD,
            context: KernelContext::default(),
            after: GUARD,
        };
        let mut lcg = Lcg(0x0bad_c0de_1234_5678);
        for _ in 0..256 {
            let rsp = lcg.next_u64();
            let saved = KernelContext { rsp };
            let context = core::ptr::addr_of_mut!(slot.context);
            // Mirrors `mov [rdi], rsp` then `mov rsp, [rsi]`: exactly one
            // volatile context word is stored and loaded per switch.
            unsafe { context.write_volatile(saved) };
            let restored = unsafe { context.read_volatile() };
            assert_eq!(restored, saved);
            assert_eq!(restored.rsp, rsp);
            assert_eq!(slot.before, GUARD);
            assert_eq!(slot.after, GUARD);
        }
    }

    #[test]
    fn kernel_context_initialization_round_trips_lcg_layouts() {
        let mut stack = Stack([0; 4096]);
        let base = core::ptr::from_mut(&mut stack) as u64;
        let mut lcg = Lcg(0x1234_5678_9abc_def0);
        let frame_bytes = CONTEXT_STACK_BYTES as u64;
        for _ in 0..64 {
            stack.0.fill(SENTINEL_BYTE);
            let top = base + 1024 + lcg.next_below(192) * 16;
            let entry = lcg.next_u64();
            let mut context = KernelContext { rsp: u64::MAX };
            let stack_len = usize::try_from(top - base).unwrap();
            unsafe { initialize_kernel_context(top, stack_len, entry, &mut context) }.unwrap();
            let rsp = top - 8 - frame_bytes;
            assert_eq!(context.rsp, rsp);
            assert_eq!(read_u64(rsp + frame_bytes - 8), entry);
            for slot in 0..CONTEXT_REGISTER_COUNT {
                assert_eq!(read_u64(rsp + slot as u64 * 8), 0);
            }
            for address in (base..rsp).step_by(8) {
                assert_eq!(read_u64(address), SENTINEL_WORD);
            }
            for address in (rsp + frame_bytes..base + 4096).step_by(8) {
                assert_eq!(read_u64(address), SENTINEL_WORD);
            }
        }
    }

    #[test]
    fn preemptive_frame_isolates_fields_under_lcg_sequence() {
        let mut stack = Stack([0; 4096]);
        let base = core::ptr::from_mut(&mut stack) as u64;
        let mut lcg = Lcg(0x0f1e_2d3c_4b5a_6978);
        let frame_bytes = PREEMPTIVE_FRAME_BYTES as u64;
        for _ in 0..64 {
            stack.0.fill(SENTINEL_BYTE);
            let top = base + 1024 + lcg.next_below(192) * 16;
            let entry = lcg.next_u64();
            let code_segment = lcg.next_u64() as u16;
            let data_segment = lcg.next_u64() as u16;
            let rflags = lcg.next_u64();
            let stack_len = usize::try_from(top - base).unwrap();
            let frame = unsafe {
                initialize_preemptive_kernel_context(
                    top,
                    stack_len,
                    entry,
                    code_segment,
                    data_segment,
                    rflags,
                )
            }
            .unwrap();
            assert_eq!(frame, top - 8 - frame_bytes);
            for slot in 0..(PREEMPTIVE_FRAME_QWORDS - 5) {
                assert_eq!(read_u64(frame + slot as u64 * 8), 0);
            }
            assert_eq!(read_u64(frame + PREEMPTIVE_FRAME_RIP_OFFSET), entry);
            assert_eq!(
                read_u64(frame + PREEMPTIVE_FRAME_CS_OFFSET),
                u64::from(code_segment)
            );
            assert_eq!(read_u64(frame + PREEMPTIVE_FRAME_RFLAGS_OFFSET), rflags);
            assert_eq!(read_u64(frame + PREEMPTIVE_FRAME_RSP_OFFSET), top - 8);
            assert_eq!(
                read_u64(frame + PREEMPTIVE_FRAME_SS_OFFSET),
                u64::from(data_segment)
            );
            for address in (base..frame).step_by(8) {
                assert_eq!(read_u64(address), SENTINEL_WORD);
            }
            for address in (frame + frame_bytes..base + 4096).step_by(8) {
                assert_eq!(read_u64(address), SENTINEL_WORD);
            }
        }
    }

    #[test]
    fn initialization_errors_do_not_mutate_outputs() {
        let mut stack = Stack([SENTINEL_BYTE; 4096]);
        let base = core::ptr::from_mut(&mut stack) as u64;
        let top = base + 4096;
        let mut context = KernelContext {
            rsp: 0xdead_beef_dead_beef,
        };
        assert_eq!(
            unsafe { initialize_kernel_context(top + 1, 4096, 1, &mut context) },
            Err(ContextError::MisalignedStack)
        );
        assert_eq!(context.rsp, 0xdead_beef_dead_beef);
        assert_eq!(
            unsafe { initialize_kernel_context(top, 32, 1, &mut context) },
            Err(ContextError::StackTooSmall)
        );
        assert_eq!(context.rsp, 0xdead_beef_dead_beef);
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
        for address in (base..top).step_by(8) {
            assert_eq!(read_u64(address), SENTINEL_WORD);
        }
    }
}
