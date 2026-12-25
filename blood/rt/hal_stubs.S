/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Minimal x86-64 COFF assembly stubs for PROJECTNORTH Blood->UEFI kernel.
 * Calling convention: Microsoft x64 (rcx, rdx, r8, r9; 32-byte shadow space).
 * Assembled with: clang --target=x86_64-unknown-uefi -c hal_stubs.S
 */

.text

/* ---------- Debug / Controlled exception probes ---------- */

.global hal_asm_trigger_int3
.p2align 4
hal_asm_trigger_int3:
    int3
    ret

.global hal_asm_trigger_div0
.global hal_div0_fault_ip
.global hal_div0_resume_ip
.p2align 4
hal_asm_trigger_div0:
    xor %edx, %edx
    mov $1, %eax
    xor %ecx, %ecx
hal_div0_fault_ip:
    div %ecx
hal_div0_resume_ip:
    ret

/* ---------- Descriptor table instructions ---------- */

.global hal_asm_lgdt
.p2align 4
hal_asm_lgdt:
    lgdt (%rcx)
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %fs
    mov %ax, %gs
    mov %ax, %ss
    pushq $0x08
    leaq 1f(%rip), %rax
    pushq %rax
    lretq
1:
    ret

.global hal_asm_lgdt_sel
.p2align 4
hal_asm_lgdt_sel:
    lgdt (%rcx)
    mov %r8w, %ds
    mov %r8w, %es
    mov %r8w, %fs
    mov %r8w, %gs
    mov %r8w, %ss
    movzwq %dx, %rax
    pushq %rax
    leaq 1f(%rip), %rax
    pushq %rax
    lretq
1:
    ret

.global hal_asm_lidt
.p2align 4
hal_asm_lidt:
    lidt (%rcx)
    ret

.global hal_asm_ltr
.p2align 4
hal_asm_ltr:
    ltr %cx
    ret

.global hal_asm_sgdt
.p2align 4
hal_asm_sgdt:
    sgdt (%rcx)
    ret

.global hal_asm_sidt
.p2align 4
hal_asm_sidt:
    sidt (%rcx)
    ret

/* ---------- KernelContext switch (rcx = old_ctx, rdx = new_ctx) ---------- */
/* Offsets match HalKernelContext in north_rt.h:
 *   0:r15 8:r14 16:r13 24:r12 32:rdi 40:rsi 48:rbx 56:rbp 64:rsp 72:rip 80:rflags
 */
.global hal_asm_context_switch
.p2align 4
hal_asm_context_switch:
    mov %r15,  0(%rcx)
    mov %r14,  8(%rcx)
    mov %r13, 16(%rcx)
    mov %r12, 24(%rcx)
    mov %rdi, 32(%rcx)
    mov %rsi, 40(%rcx)
    mov %rbx, 48(%rcx)
    mov %rbp, 56(%rcx)
    leaq 8(%rsp), %rax      /* caller RSP after return */
    mov %rax, 64(%rcx)
    mov (%rsp), %rax        /* caller return RIP */
    mov %rax, 72(%rcx)
    pushfq
    popq %rax
    mov %rax, 80(%rcx)

    /* Restore new_ctx (still referenced by %rdx) */
    mov 64(%rdx), %rsp
    mov 72(%rdx), %rax
    pushq %rax              /* return target for ret */
    mov 80(%rdx), %rax
    pushq %rax
    popfq
    mov  0(%rdx), %r15
    mov  8(%rdx), %r14
    mov 16(%rdx), %r13
    mov 24(%rdx), %r12
    mov 32(%rdx), %rdi
    mov 40(%rdx), %rsi
    mov 48(%rdx), %rbx
    mov 56(%rdx), %rbp
    ret

/* ---------- Exception & IRQ stubs ---------- */

.macro ISR_NOERR name, vec
.global \name
.p2align 4
\name:
    pushq $0
    pushq $\vec
    jmp hal_isr_common
.endm

.macro ISR_ERR name, vec
.global \name
.p2align 4
\name:
    pushq $\vec
    jmp hal_isr_common
.endm

ISR_NOERR hal_isr_vec0,    0
ISR_NOERR hal_isr_vec3,    3
ISR_NOERR hal_isr_vec6,    6
ISR_ERR   hal_isr_vec8,    8
ISR_ERR   hal_isr_vec13,  13
ISR_ERR   hal_isr_vec14,  14
ISR_NOERR hal_isr_vec32,  32
ISR_NOERR hal_isr_vec255, 255
ISR_NOERR hal_isr_default, 254

.p2align 4
hal_isr_common:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    mov %rsp, %rcx          /* arg1 = HalInterruptFrame * */
    mov %rsp, %rbx          /* rbx preserved by MS x64 callee */
    and $-16, %rsp          /* guarantee 16-byte stack alignment */
    sub $32, %rsp           /* MS x64 shadow space */
    call hal_exception_dispatch
    mov %rbx, %rsp

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    add $16, %rsp           /* discard vector + error_code */
    iretq

/* ---------- Ring-3 iretq trampoline & return ---------- */
/* HalRing3ProofParams layout:
 *   0:entry_rip 8:user_rsp 16:user_cs 24:user_ss 32:user_rflags 40:kernel_rsp
 */
.data
.p2align 4
g_ring3_saved_rsp: .quad 0
g_ring3_saved_rbp: .quad 0
g_ring3_saved_rbx: .quad 0
g_ring3_saved_rdi: .quad 0
g_ring3_saved_rsi: .quad 0
g_ring3_saved_r12: .quad 0
g_ring3_saved_r13: .quad 0
g_ring3_saved_r14: .quad 0
g_ring3_saved_r15: .quad 0

.text
.global hal_asm_enter_ring3_proof
.p2align 4
hal_asm_enter_ring3_proof:
    /* Save kernel callee-saved state so hal_asm_return_from_ring3 can unwind. */
    mov %rsp, g_ring3_saved_rsp(%rip)
    mov %rbp, g_ring3_saved_rbp(%rip)
    mov %rbx, g_ring3_saved_rbx(%rip)
    mov %rdi, g_ring3_saved_rdi(%rip)
    mov %rsi, g_ring3_saved_rsi(%rip)
    mov %r12, g_ring3_saved_r12(%rip)
    mov %r13, g_ring3_saved_r13(%rip)
    mov %r14, g_ring3_saved_r14(%rip)
    mov %r15, g_ring3_saved_r15(%rip)

    /* Prepare iretq frame: SS, RSP, RFLAGS, CS, RIP */
    pushq 24(%rcx)          /* user_ss */
    pushq  8(%rcx)          /* user_rsp */
    pushq 32(%rcx)          /* user_rflags */
    pushq 16(%rcx)          /* user_cs */
    pushq  0(%rcx)          /* entry_rip */

    /* Clear user GP registers to avoid leaking kernel state. */
    xor %rax, %rax
    xor %rbx, %rbx
    xor %rcx, %rcx
    xor %rdx, %rdx
    xor %rbp, %rbp
    xor %rsi, %rsi
    xor %rdi, %rdi
    xor %r8,  %r8
    xor %r9,  %r9
    xor %r10, %r10
    xor %r11, %r11
    xor %r12, %r12
    xor %r13, %r13
    xor %r14, %r14
    xor %r15, %r15

    swapgs
    iretq

.global hal_asm_return_from_ring3
.p2align 4
hal_asm_return_from_ring3:
    mov %rcx, %rax          /* return value */
    mov g_ring3_saved_rsp(%rip), %rsp
    mov g_ring3_saved_rbp(%rip), %rbp
    mov g_ring3_saved_rbx(%rip), %rbx
    mov g_ring3_saved_rdi(%rip), %rdi
    mov g_ring3_saved_rsi(%rip), %rsi
    mov g_ring3_saved_r12(%rip), %r12
    mov g_ring3_saved_r13(%rip), %r13
    mov g_ring3_saved_r14(%rip), %r14
    mov g_ring3_saved_r15(%rip), %r15
    ret

/* Call fn_ptr (rdx) on a dedicated 16-byte-aligned stack_top (rcx). */
.global hal_asm_call_on_stack
.p2align 4
hal_asm_call_on_stack:
    pushq %rbp
    mov %rsp, %rbp
    mov %rcx, %rsp
    and $-16, %rsp
    sub $32, %rsp
    call *%rdx
    mov %rbp, %rsp
    popq %rbp
    ret

/* Microsoft x64 stack-probe helper (__chkstk):
 * Input: %rax = bytes to probe below %rsp.
 * Must preserve %rax and all other registers including %rsp and flags.
 */
.global north_chkstk_probe
.global __chkstk
.p2align 4
north_chkstk_probe:
__chkstk:
    pushfq
    pushq %rcx
    pushq %rax
    cmp $0x1000, %rax
    leaq 32(%rsp), %rcx
    jb 2f
1:
    sub $0x1000, %rcx
    test %rcx, (%rcx)
    sub $0x1000, %rax
    cmp $0x1000, %rax
    ja 1b
2:
    sub %rax, %rcx
    test %rcx, (%rcx)
    popq %rax
    popq %rcx
    popfq
    ret

/* ---------- syscall / sysretq entry ---------- */
/* Expects GS base (after swapgs) pointing to CpuLocalState:
 *   gs:[8]  = kernel_rsp0
 *   gs:[16] = user_rsp_scratch
 * NT x64 syscall ABI:
 *   rax = number, r10 = arg1, rdx = arg2, r8 = arg3, r9 = arg4
 *   [user_rsp + 0x28] = arg5, [user_rsp + 0x30] = arg6
 */
.global hal_asm_syscall_entry
.p2align 4
hal_asm_syscall_entry:
    swapgs
    mov %rsp, %gs:16
    mov %gs:8, %rsp

    /* Save user context needed for sysretq and callee preservation. */
    pushq %gs:16            /* user rsp */
    pushq %rcx              /* user rip */
    pushq %r11              /* user rflags */
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    /* Read optional stack args a5/a6 from user stack if needed (best-effort;
     * user pointer validation belongs in the executive). Note: keep simple
     * zero defaults unless safe mapping is guaranteed.
     */
    mov %gs:16, %r12
    xor %r13, %r13
    xor %r14, %r14

    /* Align stack & call hal_syscall_dispatch(num, a1, a2, a3, a4, a5, a6) */
    mov %rsp, %rbx
    and $-16, %rsp
    sub $64, %rsp           /* 32 shadow + 3 stacked args (8-byte aligned -> 32+24=56, pad to 64) */
    mov %r9,  32(%rsp)      /* a4 */
    mov %r13, 40(%rsp)      /* a5 */
    mov %r14, 48(%rsp)      /* a6 */
    mov %rax, %rcx          /* num */
    mov %rdx, %r15          /* save a2 */
    mov %r10, %rdx          /* a1 */
    mov %r8,  %r9           /* a3 */
    mov %r15, %r8           /* a2 */
    call hal_syscall_dispatch
    mov %rbx, %rsp

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %r11              /* user rflags */
    popq %rcx              /* user rip */
    popq %rsp              /* user rsp */
    swapgs
    sysretq

/* ---------- Minimal AP Fixed-IPI ACK stub (vector 0x40) ---------- */
.global hal_isr_ipi_ack
.p2align 4
hal_isr_ipi_ack:
    pushq %rax
    pushq %rdx
    lock incq g_ipi_ack_count(%rip)
    mov g_lapic_base_va(%rip), %rax
    xor %edx, %edx
    mov %edx, 0xB0(%rax)
    popq %rdx
    popq %rax
    iretq

.global hal_isr_ap_noop
.p2align 4
hal_isr_ap_noop:
    iretq

/* ---------- Minimal AP cross-core TLB shootdown stub (vector 0x41) ---------- */
.global hal_isr_tlb_shootdown
.p2align 4
hal_isr_tlb_shootdown:
    pushq %rax
    pushq %rdx
    mov g_shootdown_va(%rip), %rax
    invlpg (%rax)
    lock incq g_tlb_ack_count(%rip)
    mov g_lapic_base_va(%rip), %rax
    xor %edx, %edx
    mov %edx, 0xB0(%rax)
    popq %rdx
    popq %rax
    iretq

/* ---------- AP parallel work-dispatch stub (vector 0x42) ---------- */
.global hal_isr_ap_work
.p2align 4
hal_isr_ap_work:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %r8
    pushq %r9
    mov $1, %eax
    xor %ecx, %ecx
    cpuid
    shr $24, %ebx
    and $7, %ebx
    leaq g_ap_work_arg(%rip), %r8
    mov (%r8, %rbx, 8), %rax
    movabs $0x9E3779B97F4A7C15, %r9
    imul %r9, %rax
    xor %rbx, %rax
    leaq g_ap_work_out(%rip), %r8
    mov %rax, (%r8, %rbx, 8)
    lock incq g_ap_work_done(%rip)
    mov g_lapic_base_va(%rip), %rax
    xor %edx, %edx
    mov %edx, 0xB0(%rax)
    popq %r9
    popq %r8
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    iretq
