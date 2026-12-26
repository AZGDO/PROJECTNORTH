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

/* ==========================================================================
 * Pure-Blood Runtime Support: Atomics, .bss Slabs, Memory Ops, RT Globals
 * Calling convention: Microsoft x64 (rcx, rdx, r8, r9; return in rax).
 * Callee-saved registers preserved: rbx, rbp, rdi, rsi, r12-r15.
 * ========================================================================== */

.text

/* ---------- 1. Atomic primitives (x86-64 TSO) ---------- */
/* Args: rcx = addr, rdx = val/expected, r8 = desired; return old/loaded in rax. */

.global hal_atm_fence
.p2align 4
hal_atm_fence:
    mfence
    ret

.global hal_atm_load_8
.p2align 4
hal_atm_load_8:
    movzbl (%rcx), %eax
    ret

.global hal_atm_load_16
.p2align 4
hal_atm_load_16:
    movzwl (%rcx), %eax
    ret

.global hal_atm_load_32
.p2align 4
hal_atm_load_32:
    movl (%rcx), %eax
    ret

.global hal_atm_load_64
.p2align 4
hal_atm_load_64:
    movq (%rcx), %rax
    ret

.global hal_atm_store_8
.p2align 4
hal_atm_store_8:
    movb %dl, (%rcx)
    ret

.global hal_atm_store_16
.p2align 4
hal_atm_store_16:
    movw %dx, (%rcx)
    ret

.global hal_atm_store_32
.p2align 4
hal_atm_store_32:
    movl %edx, (%rcx)
    ret

.global hal_atm_store_64
.p2align 4
hal_atm_store_64:
    movq %rdx, (%rcx)
    ret

.global hal_atm_xchg_8
.p2align 4
hal_atm_xchg_8:
    movzbl %dl, %eax
    xchgb  %al, (%rcx)      /* implicit lock; bits 63:8 remain 0 */
    ret

.global hal_atm_xchg_16
.p2align 4
hal_atm_xchg_16:
    movzwl %dx, %eax
    xchgw  %ax, (%rcx)      /* implicit lock; bits 63:16 remain 0 */
    ret

.global hal_atm_xchg_32
.p2align 4
hal_atm_xchg_32:
    movl  %edx, %eax
    xchgl %eax, (%rcx)      /* implicit lock; zero-extends to rax */
    ret

.global hal_atm_xchg_64
.p2align 4
hal_atm_xchg_64:
    movq  %rdx, %rax
    xchgq %rax, (%rcx)      /* implicit lock */
    ret

.global hal_atm_cas_8
.p2align 4
hal_atm_cas_8:
    movzbl %dl, %eax
    lock cmpxchgb %r8b, (%rcx)  /* returns previous byte; bits 63:8 remain 0 */
    ret

.global hal_atm_cas_16
.p2align 4
hal_atm_cas_16:
    movzwl %dx, %eax
    lock cmpxchgw %r8w, (%rcx)  /* returns previous word; bits 63:16 remain 0 */
    ret

.global hal_atm_cas_32
.p2align 4
hal_atm_cas_32:
    movl %edx, %eax
    lock cmpxchgl %r8d, (%rcx)  /* returns previous dword; zero-extends to rax */
    ret

.global hal_atm_cas_64
.p2align 4
hal_atm_cas_64:
    movq %rdx, %rax
    lock cmpxchgq %r8, (%rcx)   /* returns previous qword */
    ret

.global hal_atm_add_32
.p2align 4
hal_atm_add_32:
    movl %edx, %eax
    lock xaddl %eax, (%rcx)     /* returns previous dword */
    ret

.global hal_atm_add_64
.p2align 4
hal_atm_add_64:
    movq %rdx, %rax
    lock xaddq %rax, (%rcx)     /* returns previous qword */
    ret

.global hal_atm_sub_32
.p2align 4
hal_atm_sub_32:
    movl %edx, %eax
    negl %eax
    lock xaddl %eax, (%rcx)     /* returns previous dword */
    ret

.global hal_atm_sub_64
.p2align 4
hal_atm_sub_64:
    movq %rdx, %rax
    negq %rax
    lock xaddq %rax, (%rcx)     /* returns previous qword */
    ret

.global hal_atm_and_32
.p2align 4
hal_atm_and_32:
    movl (%rcx), %eax
1:
    movl %eax, %r8d
    andl %edx, %r8d
    lock cmpxchgl %r8d, (%rcx)
    jnz  1b
    ret

.global hal_atm_and_64
.p2align 4
hal_atm_and_64:
    movq (%rcx), %rax
1:
    movq %rax, %r8
    andq %rdx, %r8
    lock cmpxchgq %r8, (%rcx)
    jnz  1b
    ret

.global hal_atm_or_32
.p2align 4
hal_atm_or_32:
    movl (%rcx), %eax
1:
    movl %eax, %r8d
    orl  %edx, %r8d
    lock cmpxchgl %r8d, (%rcx)
    jnz  1b
    ret

.global hal_atm_or_64
.p2align 4
hal_atm_or_64:
    movq (%rcx), %rax
1:
    movq %rax, %r8
    orq  %rdx, %r8
    lock cmpxchgq %r8, (%rcx)
    jnz  1b
    ret

.global hal_atm_xor_32
.p2align 4
hal_atm_xor_32:
    movl (%rcx), %eax
1:
    movl %eax, %r8d
    xorl %edx, %r8d
    lock cmpxchgl %r8d, (%rcx)
    jnz  1b
    ret

.global hal_atm_xor_64
.p2align 4
hal_atm_xor_64:
    movq (%rcx), %rax
1:
    movq %rax, %r8
    xorq %rdx, %r8
    lock cmpxchgq %r8, (%rcx)
    jnz  1b
    ret

/* ---------- 2. Zero-init .bss slab getters (4096-aligned, 0 B on disk) ---------- */

.bss
.p2align 12
g_hal_bss_shims:
    .space 32768        /* 32 KiB (high-water 0x4040 = 16,448 B) */
.p2align 12
g_hal_bss_core_w14:
    .space 294912       /* 288 KiB (high-water 0x3E2A0 = 254,624 B) */
.p2align 12
g_hal_bss_w511:
    .space 458752       /* 448 KiB (high-water 0x69F00 = 433,920 B) */
.p2align 12
g_hal_bss_bulk:
    .space 294912       /* 288 KiB (high-water 0x41FE0 = 270,304 B) */
.p2align 12
g_hal_bss_thunks:
    .space 1310720      /* 1280 KiB (high-water 0x134400 = 1,262,592 B) */
.p2align 12
g_hal_bss_hal:
    .space 2031616      /* 1984 KiB (high-water 0x1EA000 = 2,007,040 B) */
.p2align 12
g_hal_bss_rt_pool:
    /* [0..8): bump cursor; [4096..266240): 256 KiB 4096-aligned bump pool */
    .space 266240       /* 4 KiB header + 256 KiB pool */

.text

.global hal_bss_shims_ptr
.p2align 4
hal_bss_shims_ptr:
    leaq g_hal_bss_shims(%rip), %rax
    ret

.global hal_bss_core_w14_ptr
.p2align 4
hal_bss_core_w14_ptr:
    leaq g_hal_bss_core_w14(%rip), %rax
    ret

.global hal_bss_w511_ptr
.p2align 4
hal_bss_w511_ptr:
    leaq g_hal_bss_w511(%rip), %rax
    ret

.global hal_bss_bulk_ptr
.p2align 4
hal_bss_bulk_ptr:
    leaq g_hal_bss_bulk(%rip), %rax
    ret

.global hal_bss_thunks_ptr
.p2align 4
hal_bss_thunks_ptr:
    leaq g_hal_bss_thunks(%rip), %rax
    ret

.global hal_bss_hal_ptr
.p2align 4
hal_bss_hal_ptr:
    leaq g_hal_bss_hal(%rip), %rax
    ret

.global hal_bss_rt_pool_ptr
.p2align 4
hal_bss_rt_pool_ptr:
    leaq g_hal_bss_rt_pool(%rip), %rax
    ret

/* ---------- 3. Freestanding memory primitives (MS-x64 ABI) ---------- */
/* CRITICAL: rdi and rsi are callee-saved in Microsoft x64 ABI.
 * All four routines preserve rdi, rsi, rbx, rbp, r12-r15 and never touch XMM/DF.
 */

/* void *memcpy(void *dst=%rcx, const void *src=%rdx, size_t n=%r8) */
.global memcpy
.p2align 4
memcpy:
    movq %rcx, %rax
    cmpq $64, %r8
    jb   .Lmemcpy_small
    pushq %rdi
    pushq %rsi
    movq %rcx, %rdi
    movq %rdx, %rsi
    movq %r8,  %rcx
    rep  movsb
    popq %rsi
    popq %rdi
    ret
.Lmemcpy_small:
    cmpq $8, %r8
    jb   .Lmemcpy_tail
.Lmemcpy_qword:
    movq (%rdx), %r9
    movq %r9, (%rcx)
    addq $8, %rdx
    addq $8, %rcx
    subq $8, %r8
    cmpq $8, %r8
    jae  .Lmemcpy_qword
.Lmemcpy_tail:
    testq %r8, %r8
    jz   .Lmemcpy_done
.Lmemcpy_byte:
    movzbl (%rdx), %r9d
    movb %r9b, (%rcx)
    incq %rdx
    incq %rcx
    decq %r8
    jnz  .Lmemcpy_byte
.Lmemcpy_done:
    ret

/* void *memmove(void *dst=%rcx, const void *src=%rdx, size_t n=%r8) */
.global memmove
.p2align 4
memmove:
    movq %rcx, %rax
    testq %r8, %r8
    jz   .Lmemmove_done
    cmpq %rdx, %rcx
    je   .Lmemmove_done
    jb   .Lmemmove_lt
    /* dst > src: strictly disjoint iff (dst - src) >= n */
    movq %rcx, %r9
    subq %rdx, %r9
    cmpq %r8, %r9
    jae  memcpy
    /* Overlapping dst > src: copy backward without touching DF */
    addq %r8, %rcx
    addq %r8, %rdx
    cmpq $8, %r8
    jb   .Lmemmove_bwd_byte
.Lmemmove_bwd_qword:
    subq $8, %rcx
    subq $8, %rdx
    subq $8, %r8
    movq (%rdx), %r9
    movq %r9, (%rcx)
    cmpq $8, %r8
    jae  .Lmemmove_bwd_qword
    testq %r8, %r8
    jz   .Lmemmove_done
.Lmemmove_bwd_byte:
    decq %rcx
    decq %rdx
    movzbl (%rdx), %r9d
    movb %r9b, (%rcx)
    decq %r8
    jnz  .Lmemmove_bwd_byte
    ret
.Lmemmove_lt:
    /* dst < src: strictly disjoint iff (src - dst) >= n */
    movq %rdx, %r9
    subq %rcx, %r9
    cmpq %r8, %r9
    jae  memcpy
    /* Overlapping dst < src: copy forward safely (read before write) */
    cmpq $8, %r8
    jb   .Lmemmove_fwd_byte
.Lmemmove_fwd_qword:
    movq (%rdx), %r9
    movq %r9, (%rcx)
    addq $8, %rdx
    addq $8, %rcx
    subq $8, %r8
    cmpq $8, %r8
    jae  .Lmemmove_fwd_qword
    testq %r8, %r8
    jz   .Lmemmove_done
.Lmemmove_fwd_byte:
    movzbl (%rdx), %r9d
    movb %r9b, (%rcx)
    incq %rdx
    incq %rcx
    decq %r8
    jnz  .Lmemmove_fwd_byte
.Lmemmove_done:
    ret

/* void *memset(void *dst=%rcx, int c=%edx, size_t n=%r8) */
.global memset
.p2align 4
memset:
    movq %rcx, %rax
    testq %r8, %r8
    jz   .Lmemset_done
    movzbl %dl, %edx
    cmpq $64, %r8
    jb   .Lmemset_small
    pushq %rdi
    movq %rcx, %rdi
    movq %r8,  %rcx
    movq %rax, %r9
    movl %edx, %eax
    rep  stosb
    movq %r9,  %rax
    popq %rdi
    ret
.Lmemset_small:
    cmpq $8, %r8
    jb   .Lmemset_byte
    movabs $0x0101010101010101, %r9
    imulq %rdx, %r9
.Lmemset_qword:
    movq %r9, (%rcx)
    addq $8, %rcx
    subq $8, %r8
    cmpq $8, %r8
    jae  .Lmemset_qword
    testq %r8, %r8
    jz   .Lmemset_done
.Lmemset_byte:
    movb %dl, (%rcx)
    incq %rcx
    decq %r8
    jnz  .Lmemset_byte
.Lmemset_done:
    ret

/* int memcmp(const void *a=%rcx, const void *b=%rdx, size_t n=%r8) */
.global memcmp
.p2align 4
memcmp:
    cmpq $8, %r8
    jb   .Lmemcmp_byte_chk
.Lmemcmp_qword:
    movq (%rcx), %r9
    cmpq (%rdx), %r9
    jne  .Lmemcmp_byte_loop
    addq $8, %rcx
    addq $8, %rdx
    subq $8, %r8
    cmpq $8, %r8
    jae  .Lmemcmp_qword
.Lmemcmp_byte_chk:
    testq %r8, %r8
    jz   .Lmemcmp_eq
.Lmemcmp_byte_loop:
    movzbl (%rcx), %eax
    movzbl (%rdx), %r9d
    subl %r9d, %eax
    jnz  .Lmemcmp_done
    incq %rcx
    incq %rdx
    decq %r8
    jnz  .Lmemcmp_byte_loop
.Lmemcmp_eq:
    xorl %eax, %eax
.Lmemcmp_done:
    ret

/* ---------- 4. Blood runtime globals (replaces rt_efi.c globals) ---------- */

.data
.global __blood_rt_tls
.p2align 6
__blood_rt_tls:
    .quad 4294967296
    .space 504, 0       /* 63 remaining qwords */

.bss
.global _tls_index
.p2align 2
_tls_index:
    .space 4

.global __blood_arena_base
.p2align 3
__blood_arena_base:
    .space 8

.global __blood_arena_wm
.p2align 3
__blood_arena_wm:
    .space 8

.global __blood_export_jmp
.p2align 3
__blood_export_jmp:
    .space 256          /* 32 qwords */

.global __blood_trap_code
.p2align 3
__blood_trap_code:
    .space 8

.global __blood_buf_empty
.p2align 6
__blood_buf_empty:
    .space 8

.section .rdata,"dr"
.global _blame_caller_sym
.p2align 0
_blame_caller_sym:
    .asciz "caller"

.text
.global hal_rt_arena_wm_ptr
.p2align 4
hal_rt_arena_wm_ptr:
    leaq __blood_arena_wm(%rip), %rax
    ret

.global hal_rt_trap_code_ptr
.p2align 4
hal_rt_trap_code_ptr:
    leaq __blood_trap_code(%rip), %rax
    ret

/* ---------- 5. Blood-runtime / libc ABI trampolines -> pure Blood ---------- */
/* Blood 0.0.19 forbids `@export("__blood_*")` names and macOS host `blood test`
 * collides with libc `malloc`/`calloc`/`free`, so these thin MS-x64 tail-jumps
 * forward to `nb_rt_*` in `blood/north_boot/rt_efi_pure.blood`.
 */

.global __blood_rt_bump_alloc
.p2align 4
__blood_rt_bump_alloc:
    jmp nb_rt_bump_alloc

.global malloc
.p2align 4
malloc:
    jmp nb_rt_malloc

.global calloc
.p2align 4
calloc:
    jmp nb_rt_calloc

.global free
.p2align 4
free:
    jmp nb_rt_free

.global __blood_blame
.p2align 4
__blood_blame:
    ret

.global __blood_arena_foreign_exit
.p2align 4
__blood_arena_foreign_exit:
    ret

.global __blood_trap_guard_reset
.p2align 4
__blood_trap_guard_reset:
    ret

.global __blood_arena_restore
.p2align 4
__blood_arena_restore:
    movq %rcx, __blood_arena_wm(%rip)
    ret

.global __blood_arena_scratch_reset
.p2align 4
__blood_arena_scratch_reset:
    ret

.global __blood_export_enter
.p2align 4
__blood_export_enter:
    xorl %eax, %eax
    ret

.global __blood_export_leave
.p2align 4
__blood_export_leave:
    ret

.global _setjmp
.p2align 4
_setjmp:
    xorl %eax, %eax
    ret

.global longjmp
.p2align 4
longjmp:
    jmp nb_rt_longjmp

.global __blood_last_trap_code
.p2align 4
__blood_last_trap_code:
    movl __blood_trap_code(%rip), %eax
    ret

.section .rdata,"dr"
.p2align 0
.Lrt_str_0: .asciz "NORTH: trap/bugcheck "
.Lrt_str_1: .asciz " detail 0x"
.Lrt_str_2: .asciz "\n"
.Lrt_str_3: .asciz "NORTH: trap/bugcheck index_oob idx 0x"
.Lrt_str_4: .asciz " len 0x"
.Lrt_str_5: .asciz "longjmp"

.text
.global hal_rt_str
.p2align 4
hal_rt_str:
    cmpl $0, %ecx
    je   0f
    cmpl $1, %ecx
    je   1f
    cmpl $2, %ecx
    je   2f
    cmpl $3, %ecx
    je   3f
    cmpl $4, %ecx
    je   4f
    cmpl $5, %ecx
    je   5f
    xorl %eax, %eax
    ret
0:  leaq .Lrt_str_0(%rip), %rax
    ret
1:  leaq .Lrt_str_1(%rip), %rax
    ret
2:  leaq .Lrt_str_2(%rip), %rax
    ret
3:  leaq .Lrt_str_3(%rip), %rax
    ret
4:  leaq .Lrt_str_4(%rip), %rax
    ret
5:  leaq .Lrt_str_5(%rip), %rax
    ret

.global __blood_trap_index_out_of_bounds
.p2align 4
__blood_trap_index_out_of_bounds:
    jmp nb_rt_trap_index_oob

.macro RT_TRAP_ALIAS sym, str_label
.section .rdata,"dr"
.p2align 0
\str_label:
    .asciz "\sym"
.text
.global __blood_trap_\sym
.p2align 4
__blood_trap_\sym:
    movq %rcx, %rdx
    leaq \str_label(%rip), %rcx
    jmp  nb_rt_trap_bugcheck
.endm

RT_TRAP_ALIAS integer_overflow,    .Ltrap_str_integer_overflow
RT_TRAP_ALIAS requires_violation,  .Ltrap_str_requires_violation
RT_TRAP_ALIAS division_by_zero,    .Ltrap_str_division_by_zero
RT_TRAP_ALIAS null_pointer,        .Ltrap_str_null_pointer
RT_TRAP_ALIAS assert_failed,       .Ltrap_str_assert_failed
RT_TRAP_ALIAS assertion_failed,    .Ltrap_str_assertion_failed
RT_TRAP_ALIAS unreachable,         .Ltrap_str_unreachable
RT_TRAP_ALIAS panic,               .Ltrap_str_panic
RT_TRAP_ALIAS cast_overflow,       .Ltrap_str_cast_overflow
RT_TRAP_ALIAS shift_overflow,      .Ltrap_str_shift_overflow
RT_TRAP_ALIAS shift_out_of_bounds, .Ltrap_str_shift_out_of_bounds
RT_TRAP_ALIAS bounds,              .Ltrap_str_bounds
RT_TRAP_ALIAS bounds_check,        .Ltrap_str_bounds_check
RT_TRAP_ALIAS stack_overflow,      .Ltrap_str_stack_overflow
RT_TRAP_ALIAS budget_exceeded,     .Ltrap_str_budget_exceeded

/* ---------- 6. Indirect MS-x64 call trampolines (hal_call0..hal_call7) ---------- */
/* Args: rcx=fn, rdx=a0, r8=a1, r9=a2, [rsp+0x28..]=a3..a6. Returns 0 if fn==0. */

.text

.global hal_call0
.p2align 4
hal_call0:
    testq %rcx, %rcx
    jz    .Lhal_call_null
    jmp   *%rcx
.Lhal_call_null:
    xorl  %eax, %eax
    ret

.global hal_call1
.p2align 4
hal_call1:
    testq %rcx, %rcx
    jz    .Lhal_call_null
    movq  %rcx, %rax
    movq  %rdx, %rcx
    jmp   *%rax

.global hal_call2
.p2align 4
hal_call2:
    testq %rcx, %rcx
    jz    .Lhal_call_null
    movq  %rcx, %rax
    movq  %rdx, %rcx
    movq  %r8,  %rdx
    jmp   *%rax

.global hal_call3
.p2align 4
hal_call3:
    testq %rcx, %rcx
    jz    .Lhal_call_null
    movq  %rcx, %rax
    movq  %rdx, %rcx
    movq  %r8,  %rdx
    movq  %r9,  %r8
    jmp   *%rax

.global hal_call4
.p2align 4
hal_call4:
    testq %rcx, %rcx
    jz    .Lhal_call_null
    movq  %rcx, %rax
    movq  %rdx, %rcx
    movq  %r8,  %rdx
    movq  %r9,  %r8
    movq  0x28(%rsp), %r9
    jmp   *%rax

.global hal_call5
.p2align 4
hal_call5:
    testq %rcx, %rcx
    jz    .Lhal_call_null
    subq  $0x28, %rsp       /* 32 shadow + 8 arg; keeps rsp 16B aligned before call */
    movq  %rcx, %rax
    movq  %rdx, %rcx
    movq  %r8,  %rdx
    movq  %r9,  %r8
    movq  0x50(%rsp), %r9   /* a3 (entry 0x28 + 0x28) */
    movq  0x58(%rsp), %r10  /* a4 (entry 0x30 + 0x28) */
    movq  %r10, 0x20(%rsp)
    call  *%rax
    addq  $0x28, %rsp
    ret

.global hal_call6
.p2align 4
hal_call6:
    testq %rcx, %rcx
    jz    .Lhal_call_null
    subq  $0x38, %rsp       /* 32 shadow + 16 args + 8 pad; 16B aligned before call */
    movq  %rcx, %rax
    movq  %rdx, %rcx
    movq  %r8,  %rdx
    movq  %r9,  %r8
    movq  0x60(%rsp), %r9   /* a3 (entry 0x28 + 0x38) */
    movq  0x68(%rsp), %r10  /* a4 (entry 0x30 + 0x38) */
    movq  %r10, 0x20(%rsp)
    movq  0x70(%rsp), %r10  /* a5 (entry 0x38 + 0x38) */
    movq  %r10, 0x28(%rsp)
    call  *%rax
    addq  $0x38, %rsp
    ret

.global hal_call7
.p2align 4
hal_call7:
    testq %rcx, %rcx
    jz    .Lhal_call_null
    subq  $0x38, %rsp       /* 32 shadow + 24 args; 16B aligned before call */
    movq  %rcx, %rax
    movq  %rdx, %rcx
    movq  %r8,  %rdx
    movq  %r9,  %r8
    movq  0x60(%rsp), %r9   /* a3 (entry 0x28 + 0x38) */
    movq  0x68(%rsp), %r10  /* a4 (entry 0x30 + 0x38) */
    movq  %r10, 0x20(%rsp)
    movq  0x70(%rsp), %r10  /* a5 (entry 0x38 + 0x38) */
    movq  %r10, 0x28(%rsp)
    movq  0x78(%rsp), %r10  /* a6 (entry 0x40 + 0x38) */
    movq  %r10, 0x30(%rsp)
    call  *%rax
    addq  $0x38, %rsp
    ret

.global hal_w14_csq_cancel_addr
.p2align 4
hal_w14_csq_cancel_addr:
    leaq nb_w14_csq_cancel_routine(%rip), %rax
    ret

/* ---------- 7. Privileged x86-64 HAL leaves (for pure-Blood hal_x64) ---------- */

.global hal_asm_inb
.p2align 4
hal_asm_inb:
    movl %ecx, %edx
    xorl %eax, %eax
    inb  %dx, %al
    ret

.global hal_asm_inw
.p2align 4
hal_asm_inw:
    movl %ecx, %edx
    xorl %eax, %eax
    inw  %dx, %ax
    ret

.global hal_asm_inl
.p2align 4
hal_asm_inl:
    movl %ecx, %edx
    inl  %dx, %eax
    ret

.global hal_asm_outb
.p2align 4
hal_asm_outb:
    movl %edx, %eax
    movl %ecx, %edx
    outb %al, %dx
    ret

.global hal_asm_outw
.p2align 4
hal_asm_outw:
    movl %edx, %eax
    movl %ecx, %edx
    outw %ax, %dx
    ret

.global hal_asm_outl
.p2align 4
hal_asm_outl:
    movl %edx, %eax
    movl %ecx, %edx
    outl %eax, %dx
    ret

.global hal_asm_cpuid
.p2align 4
hal_asm_cpuid:
    pushq %rbx
    movl %ecx, %eax
    movl %edx, %ecx
    cpuid
    testq %r8, %r8
    jz   1f
    movl %eax,  0(%r8)
    movl %ebx,  4(%r8)
    movl %ecx,  8(%r8)
    movl %edx, 12(%r8)
1:
    popq %rbx
    ret

.global hal_asm_rdmsr
.p2align 4
hal_asm_rdmsr:
    rdmsr
    shlq $32, %rdx
    orq  %rdx, %rax
    ret

.global hal_asm_wrmsr
.p2align 4
hal_asm_wrmsr:
    movl %edx, %eax
    shrq $32, %rdx
    wrmsr
    ret

.global hal_asm_read_cr0
.p2align 4
hal_asm_read_cr0:
    movq %cr0, %rax
    ret

.global hal_asm_read_cr2
.p2align 4
hal_asm_read_cr2:
    movq %cr2, %rax
    ret

.global hal_asm_read_cr3
.p2align 4
hal_asm_read_cr3:
    movq %cr3, %rax
    ret

.global hal_asm_read_cr4
.p2align 4
hal_asm_read_cr4:
    movq %cr4, %rax
    ret

.global hal_asm_read_cr8
.p2align 4
hal_asm_read_cr8:
    movq %cr8, %rax
    ret

.global hal_asm_write_cr0
.p2align 4
hal_asm_write_cr0:
    movq %rcx, %cr0
    ret

.global hal_asm_write_cr3
.p2align 4
hal_asm_write_cr3:
    movq %rcx, %cr3
    ret

.global hal_asm_write_cr4
.p2align 4
hal_asm_write_cr4:
    movq %rcx, %cr4
    ret

.global hal_asm_write_cr8
.p2align 4
hal_asm_write_cr8:
    movq %rcx, %cr8
    ret

.global hal_asm_invlpg
.p2align 4
hal_asm_invlpg:
    invlpg (%rcx)
    ret

.global hal_asm_lgdt_raw
.p2align 4
hal_asm_lgdt_raw:
    lgdt (%rcx)
    ret

.global hal_asm_cli
.p2align 4
hal_asm_cli:
    cli
    ret

.global hal_asm_sti
.p2align 4
hal_asm_sti:
    sti
    ret

.global hal_asm_hlt
.p2align 4
hal_asm_hlt:
    hlt
    ret

.global hal_asm_sti_hlt
.p2align 4
hal_asm_sti_hlt:
    sti
    hlt
    ret

.global hal_asm_pause
.p2align 4
hal_asm_pause:
    pause
    ret

.global hal_asm_swapgs
.p2align 4
hal_asm_swapgs:
    swapgs
    ret

.global hal_asm_rdtsc
.p2align 4
hal_asm_rdtsc:
    rdtsc
    shlq $32, %rdx
    orq  %rdx, %rax
    ret

.global hal_asm_read_cs
.p2align 4
hal_asm_read_cs:
    xorl %eax, %eax
    movw %cs, %ax
    ret

.global hal_asm_read_ds
.p2align 4
hal_asm_read_ds:
    xorl %eax, %eax
    movw %ds, %ax
    ret

.global hal_asm_read_ss
.p2align 4
hal_asm_read_ss:
    xorl %eax, %eax
    movw %ss, %ax
    ret

.global hal_asm_read_rflags
.p2align 4
hal_asm_read_rflags:
    pushfq
    popq %rax
    ret

/* uint64_t hal_asm_cmpxchg16b(addr=%rcx, exp_lo=%rdx, exp_hi=%r8, des_lo=%r9,
 *                             des_hi=[rsp+0x28], out_old16=[rsp+0x30]) -> ZF (0/1)
 */
.global hal_asm_cmpxchg16b
.p2align 4
hal_asm_cmpxchg16b:
    pushq %rbx
    movq  %rcx, %r10
    movq  %rdx, %rax
    movq  %r8,  %rdx
    movq  %r9,  %rbx
    movq  0x30(%rsp), %rcx
    lock cmpxchg16b (%r10)
    setz  %r8b
    movq  0x38(%rsp), %r9
    testq %r9, %r9
    jz    1f
    movq  %rax, 0(%r9)
    movq  %rdx, 8(%r9)
1:
    movzbl %r8b, %eax
    popq  %rbx
    ret

.global hal_asm_xgetbv
.p2align 4
hal_asm_xgetbv:
    xgetbv
    shlq $32, %rdx
    orq  %rdx, %rax
    ret

.global hal_asm_rdrand
.p2align 4
hal_asm_rdrand:
    xorl  %eax, %eax
    rdrand %rdx
    setc  %al
    testq %rcx, %rcx
    jz    1f
    movq  %rdx, (%rcx)
1:
    ret

/* ---------- 8. Additional HAL / optional NORTH_WITH_FLEX .bss slabs ---------- */

.bss
.p2align 12
g_hal_bss_ring3_kstack:
    .space 2097152      /* 2 MiB (0 B on disk) */

#ifdef NORTH_WITH_FLEX
.p2align 12
g_hal_bss_flex_data:
    .space 14680064     /* 14 MiB */
.p2align 12
g_hal_bss_flex_rw:
    .space 4194304      /* 4 MiB */
.p2align 12
g_hal_bss_flex_kstack:
    .space 2097152      /* 2 MiB (32 x 64 KiB) */
.p2align 12
g_hal_bss_flex_p0_dp:
    .space 262144       /* 256 KiB (64 x 4 KiB) */
#endif

.text

.global hal_bss_ring3_kstack_ptr
.p2align 4
hal_bss_ring3_kstack_ptr:
    leaq g_hal_bss_ring3_kstack(%rip), %rax
    ret

.global hal_bss_flex_data_ptr
.p2align 4
hal_bss_flex_data_ptr:
#ifdef NORTH_WITH_FLEX
    leaq g_hal_bss_flex_data(%rip), %rax
#else
    xorl %eax, %eax
#endif
    ret

.global hal_bss_flex_data_size
.p2align 4
hal_bss_flex_data_size:
#ifdef NORTH_WITH_FLEX
    movl $14680064, %eax
#else
    xorl %eax, %eax
#endif
    ret

.global hal_bss_flex_rw_ptr
.p2align 4
hal_bss_flex_rw_ptr:
#ifdef NORTH_WITH_FLEX
    leaq g_hal_bss_flex_rw(%rip), %rax
#else
    xorl %eax, %eax
#endif
    ret

.global hal_bss_flex_rw_size
.p2align 4
hal_bss_flex_rw_size:
#ifdef NORTH_WITH_FLEX
    movl $4194304, %eax
#else
    xorl %eax, %eax
#endif
    ret

.global hal_bss_flex_kstack_ptr
.p2align 4
hal_bss_flex_kstack_ptr:
#ifdef NORTH_WITH_FLEX
    leaq g_hal_bss_flex_kstack(%rip), %rax
#else
    xorl %eax, %eax
#endif
    ret

.global hal_bss_flex_p0_dp_ptr
.p2align 4
hal_bss_flex_p0_dp_ptr:
#ifdef NORTH_WITH_FLEX
    leaq g_hal_bss_flex_p0_dp(%rip), %rax
#else
    xorl %eax, %eax
#endif
    ret

/* ---------- 9. SMP globals + hal_asm_cpuid_reg + hal_asm_sym_addr ---------- */

.bss
.p2align 3
.global g_ipi_ack_count
g_ipi_ack_count:
    .space 8
.global g_tlb_ack_count
g_tlb_ack_count:
    .space 8
.global g_shootdown_va
g_shootdown_va:
    .space 8
.global g_ap_work_arg
g_ap_work_arg:
    .space 64
.global g_ap_work_out
g_ap_work_out:
    .space 64
.global g_ap_work_done
g_ap_work_done:
    .space 8

.data
.p2align 3
.global g_lapic_base_va
g_lapic_base_va:
    .quad 0xFEE00000

.section .rdata,"dr"
.p2align 3
/* IDs 0..43 */
.Lhal_sym_tab_lo:
    .quad hal_isr_default                    /* 0 */
    .quad hal_isr_vec0                       /* 1 */
    .quad hal_isr_vec3                       /* 2 */
    .quad hal_isr_vec6                       /* 3 */
    .quad hal_isr_vec8                       /* 4 */
    .quad hal_isr_vec13                      /* 5 */
    .quad hal_isr_vec14                      /* 6 */
    .quad hal_isr_vec32                      /* 7 */
    .quad hal_isr_vec255                     /* 8 */
    .quad hal_isr_ap_noop                    /* 9 */
    .quad hal_isr_ipi_ack                    /* 10 */
    .quad hal_isr_tlb_shootdown              /* 11 */
    .quad hal_isr_ap_work                    /* 12 */
    .quad hal_div0_fault_ip                  /* 13 */
    .quad hal_div0_resume_ip                 /* 14 */
    .quad hal_asm_syscall_entry              /* 15 */
    .quad g_ipi_ack_count                    /* 16 */
    .quad g_tlb_ack_count                    /* 17 */
    .quad g_shootdown_va                     /* 18 */
    .quad g_ap_work_arg                      /* 19 */
    .quad g_ap_work_out                      /* 20 */
    .quad g_ap_work_done                     /* 21 */
    .quad g_lapic_base_va                    /* 22 */
    .quad nb_hal_ctx_switch_worker_entry     /* 23 */
    .quad north_boot_exec_fiber_main         /* 24 */
    .quad north_boot_cont1_proofs            /* 25 */
    .quad nb_hal_pf_proof_handler            /* 26 */
    .quad nb_hal_ring3_proof_syscall_handler /* 27 */
    .quad nb_hal_ring3_batch_syscall_handler /* 28 */
    .quad nb_hal_ring3_kusd_syscall_handler  /* 29 */
    .quad hal_ap_entry64                     /* 30 */
    .quad hal_rdmsr                          /* 31 */
    .quad hal_wrmsr                          /* 32 */
    .quad nb_hal_p0_read_cr_idx              /* 33 */
    .quad nb_hal_p0_write_cr_idx             /* 34 */
    .quad hal_flex_cpuid_reg                 /* 35 */
    .quad hal_cli                            /* 36 */
    .quad hal_sti                            /* 37 */
    .quad hal_flex_in                        /* 38 */
    .quad hal_flex_out                       /* 39 */
    .quad hal_flex_lgdt                      /* 40 */
    .quad hal_flex_lidt                      /* 41 */
    .quad hal_flex_invlpg                    /* 42 */
    .quad hal_flex_swapgs                    /* 43 */

/* IDs 100..166 */
.Lhal_sym_tab_hi:
    .quad north_chkstk_probe                         /* 100 */
    .quad nb_tk_RtlInitUnicodeString                 /* 101 */
    .quad nb_tk_IoCreateDevice                       /* 102 */
    .quad nb_tk_IoDeleteDevice                       /* 103 */
    .quad nb_tk_IofCompleteRequest                   /* 104 */
    .quad nb_tk_KeInitializeSpinLock                 /* 105 */
    .quad nb_tk_KeAcquireSpinLockRaiseToDpc          /* 106 */
    .quad nb_tk_KeReleaseSpinLock                    /* 107 */
    .quad nb_tk_KeInitializeEvent                    /* 108 */
    .quad nb_tk_KeSetEvent                           /* 109 */
    .quad nb_tk_ExAcquireFastMutex                   /* 110 */
    .quad nb_tk_ExReleaseFastMutex                   /* 111 */
    .quad nb_tk_ExAllocatePool2                      /* 112 */
    .quad nb_tk_ExFreePoolWithTag                    /* 113 */
    .quad nb_tk_RtlCreateSecurityDescriptor          /* 114 */
    .quad nb_tk_MmLockPagableDataSection             /* 115 */
    .quad nb_tk_MmUnlockPagableImageSection          /* 116 */
    .quad nb_tk_RtlLengthSid                         /* 117 */
    .quad nb_tk_RtlCreateAcl                         /* 118 */
    .quad nb_tk_RtlAddAccessAllowedAce               /* 119 */
    .quad nb_tk_RtlSetDaclSecurityDescriptor         /* 120 */
    .quad nb_tk_ObSetSecurityObjectByPointer         /* 121 */
    .quad nb_tk_IoAcquireCancelSpinLock              /* 122 */
    .quad nb_tk_IoReleaseCancelSpinLock              /* 123 */
    .quad nb_tk_IoGetRequestorSessionId              /* 124 */
    .quad nb_tk_KeResetEvent                         /* 125 */
    .quad nb_tk_KeReadStateEvent                     /* 126 */
    .quad nb_tk_MmPageEntireDriver                   /* 127 */
    .quad nb_tk_ExInitializeFastMutex                /* 128 */
    .quad 0                                          /* 129 */
    .quad nb_ft_ret_0x00000000                       /* 130 */
    .quad nb_ft_ret_0x00000004                       /* 131 */
    .quad nb_ft_ret_0x00000005                       /* 132 */
    .quad nb_ft_ret_0x00000008                       /* 133 */
    .quad nb_ft_ret_0x00000010                       /* 134 */
    .quad nb_ft_ret_0x00000100                       /* 135 */
    .quad nb_ft_ret_0xC0000002                       /* 136 */
    .quad nb_ft_ret_0xC000000E                       /* 137 */
    .quad nb_ft_ret_0xC00000BB                       /* 138 */
    .quad 0                                          /* 139 */
    .quad nb_as_get_CsanRead64NoCheck                /* 140 */
    .quad nb_as_get_CsanRead8NoCheck                 /* 141 */
    .quad nb_as_get_CsanReadNoCheck                  /* 142 */
    .quad nb_as_get_ExAccessByte                     /* 143 */
    .quad nb_as_get_PsGetJobLock                     /* 144 */
    .quad nb_as_get_PsGetJobUIRestrictionsClass      /* 145 */
    .quad nb_as_get_PsGetProcessActiveThreadCount    /* 146 */
    .quad nb_as_get_PsGetProcessDebugPort            /* 147 */
    .quad nb_as_get_PsGetProcessDxgProcess           /* 148 */
    .quad nb_as_get_PsGetProcessExitStatus           /* 149 */
    .quad nb_as_get_PsGetProcessJob                  /* 150 */
    .quad nb_as_get_PsGetProcessSectionBaseAddress   /* 151 */
    .quad nb_as_get_PsGetProcessSecurityPort         /* 152 */
    .quad nb_as_get_PsGetProcessWin32Process         /* 153 */
    .quad nb_as_get_PsGetThreadCreateTime            /* 154 */
    .quad nb_as_get_PsGetThreadWin32Thread           /* 155 */
    .quad nb_as_get_SeTokenImpersonationLevel        /* 156 */
    .quad nb_as_get_SeTokenType                      /* 157 */
    .quad nb_as_set_CsanWrite64NoCheck               /* 158 */
    .quad nb_as_set_CsanWrite8NoCheck                /* 159 */
    .quad nb_as_set_CsanWriteNoCheck                 /* 160 */
    .quad nb_as_set_PsSetProcessDxgProcess           /* 161 */
    .quad nb_as_set_PsSetProcessWindowStation        /* 162 */
    .quad 0                                          /* 163 */
    .quad nb_wdm_dn_smp_stress_worker                /* 164 */
    .quad nb_wdm_dn_native_cmp_cb                    /* 165 */
    .quad nb_wdm_dn_p0_pf_handler                    /* 166 */

.text

/* uint32_t hal_asm_cpuid_reg(uint32_t leaf=%ecx, uint32_t subleaf=%edx, uint32_t reg=%r8d) */
.global hal_asm_cpuid_reg
.p2align 4
hal_asm_cpuid_reg:
    pushq %rbx
    movl  %ecx, %eax
    movl  %edx, %ecx
    cpuid
    cmpl  $0, %r8d
    je    .Lcpuid_reg_ret
    cmpl  $1, %r8d
    je    1f
    cmpl  $2, %r8d
    je    2f
    cmpl  $3, %r8d
    je    3f
    xorl  %eax, %eax
    jmp   .Lcpuid_reg_ret
1:  movl  %ebx, %eax
    jmp   .Lcpuid_reg_ret
2:  movl  %ecx, %eax
    jmp   .Lcpuid_reg_ret
3:  movl  %edx, %eax
.Lcpuid_reg_ret:
    popq  %rbx
    ret

/* uint64_t hal_asm_sym_addr(uint32_t id=%ecx) -> symbol VA or 0 */
.global hal_asm_sym_addr
.p2align 4
hal_asm_sym_addr:
    movl %ecx, %ecx         /* zero-extend 32-bit id into rcx */
    cmpl $44, %ecx
    jb   1f
    subl $100, %ecx         /* also zero-extends result into rcx */
    cmpl $67, %ecx
    jb   2f
    xorl %eax, %eax
    ret
1:
    leaq .Lhal_sym_tab_lo(%rip), %rax
    movq (%rax, %rcx, 8), %rax
    ret
2:
    leaq .Lhal_sym_tab_hi(%rip), %rax
    movq (%rax, %rcx, 8), %rax
    ret
