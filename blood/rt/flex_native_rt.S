/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Freestanding MS-x64 `__chkstk` stack probe for drop-in `ntoskrnl_blood.exe`.
 *
 * MS-x64 ABI contract:
 *   - Input:  %rax = stack frame allocation size in bytes (callee does NOT sub %rsp).
 *   - Output: probes every 4096-byte guard page down to (%rsp + 8 - %rax).
 *   - Preserves ALL GPRs (including %rax, %rcx, %rdx, %r8..%r11) and RFLAGS.
 */
.text
.global __chkstk
.def __chkstk; .scl 2; .type 32; .endef
__chkstk:
    pushq   %rcx
    pushq   %r10
    pushfq
    leaq    32(%rsp), %rcx      /* caller's rsp right before `call __chkstk` */
    subq    %rax, %rcx          /* target stack bottom */
    jb      1f                  /* underflow guard: clamp to 0 */
    jmp     2f
1:
    xorq    %rcx, %rcx
2:
    leaq    32(%rsp), %r10
    andq    $-4096, %r10
    andq    $-4096, %rcx
3:
    cmpq    %rcx, %r10
    jbe     4f
    subq    $4096, %r10
    orl     $0, (%r10)          /* touch guard page without modifying stack memory */
    jmp     3b
4:
    popfq
    popq    %r10
    popq    %rcx
    ret

/* Compact MS-x64 bridge forwarding a0..a7 (`sp8`) with ZERO callee-saved pushes:
 * allocates 0x48 (72) bytes instead of 408 bytes (-336 B per call vs `sp28`).
 * Entry: rcx=target_va, rdx=a0, r8=a1, r9=a2, [rsp+0x28]=a3, [rsp+0x30]=sp.
 * Only used for bridge targets proven free of `stack_args>8` (`a8+`).
 */
.global flex_native_call_x64_sp8
.def flex_native_call_x64_sp8; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp8
flex_native_call_x64_sp8:
    cmpq    $0x1000, %rcx
    jb      2f
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    movq    %rcx, %rax          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0x70(%rsp), %r9     /* a3 (0x28 + 0x48) */
    movq    0x78(%rsp), %r10    /* sp (0x30 + 0x48) */
.Lsp8_body:
    testq   %r10, %r10
    je      1f
    movq    %rax, 0x00(%rsp)
    movl    %r10d, %eax
    andl    $0xfff, %eax
    cmpl    $0xfb8, %eax
    jb      4f
    movq    %gs:0x188, %rax
    testq   %rax, %rax
    je      4f
    cmpq    0x30(%rax), %r10
    jb      4f
    movq    0x38(%rax), %rax
    cmpq    %rax, %r10
    jb      8f
    jmp     4f
8:
    movq    %rcx, 0x08(%rsp)
    movq    %rdx, 0x10(%rsp)
    leaq    0x28(%r10), %r10
    leaq    0x20(%rsp), %rcx
    leaq    0x40(%rsp), %r11
5:
    xorl    %edx, %edx
    cmpq    %rax, %r10
    jae     6f
    movq    (%r10), %rdx
6:
    movq    %rdx, (%rcx)
    addq    $8, %r10
    addq    $8, %rcx
    cmpq    %r11, %rcx
    jb      5b
    movq    0x00(%rsp), %rax
    movq    0x08(%rsp), %rcx
    movq    0x10(%rsp), %rdx
    callq   *%rax
    addq    $0x48, %rsp
    ret
4:
    movq    0x00(%rsp), %rax
    movq    0x28(%r10), %r11    /* a4 */
    movq    %r11, 0x20(%rsp)
    movq    0x30(%r10), %r11    /* a5 */
    movq    %r11, 0x28(%rsp)
    movq    0x38(%r10), %r11    /* a6 */
    movq    %r11, 0x30(%rsp)
    movq    0x40(%r10), %r11    /* a7 */
    movq    %r11, 0x38(%rsp)
    callq   *%rax
    addq    $0x48, %rsp
    ret
1:
    xorl    %r11d, %r11d
    movq    %r11, 0x20(%rsp)
    movq    %r11, 0x28(%rsp)
    movq    %r11, 0x30(%rsp)
    movq    %r11, 0x38(%rsp)
    callq   *%rax
    addq    $0x48, %rsp
    ret
2:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Zero-push MS-x64 bridge forwarding full a0..a31 (28 stack args [sp+0x28..0x100]).
 * Covers every safe-caller -> bridge call in Win11 26H2 ntoskrnl.exe including
 * `0xc4ea54 -> 0xc4f180` (29 args, `a28` at `[sp+0xe8]`) with 3 slots of headroom.
 * Allocates 0x108 (264) bytes instead of C's 8-push + 0x158 (408 B).
 * Entry: rcx=target_va, rdx=a0, r8=a1, r9=a2, [rsp+0x28]=a3, [rsp+0x30]=sp.
 * (Entry rsp%16==8 -> sub 0x108 -> rsp%16==0 -> call pushes retaddr -> callee sees rsp%16==8.)
 */
.global flex_native_call_x64_sp28
.def flex_native_call_x64_sp28; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp28
flex_native_call_x64_sp28:
    cmpq    $0x1000, %rcx
    jb      3f
    subq    $0x108, %rsp
    .seh_stackalloc 0x108
    .seh_endprologue
    movq    %rcx, %rax          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0x130(%rsp), %r9    /* a3 (0x28 + 0x108) */
    movq    0x138(%rsp), %r10   /* sp (0x30 + 0x108) */
.Lsp28_body:
    testq   %r10, %r10
    je      1f
    /* Fast path: same 4 KiB page for [r10, r10+0x108) -> unconditional unrolled copy. */
    movq    %rax, 0x00(%rsp)
    movl    %r10d, %eax
    andl    $0xfff, %eax
    cmpl    $0xef8, %eax
    jb      4f
    movq    %gs:0x188, %rax     /* KPCR.CurrentThread (KTHREAD) */
    testq   %rax, %rax
    je      4f
    cmpq    0x30(%rax), %r10    /* r10 < KTHREAD.StackLimit? (DPC/ISR/boot stack) */
    jb      4f
    movq    0x38(%rax), %rax    /* KTHREAD.StackBase */
    cmpq    %rax, %r10          /* r10 >= StackBase? (non-thread stack) */
    jb      8f
    jmp     4f
8:
    /* Guarded copy: never read at or above StackBase (prevents 0x0a on shallow kernel stacks). */
    movq    %rcx, 0x08(%rsp)
    movq    %rdx, 0x10(%rsp)
    leaq    0x28(%r10), %r10
    leaq    0x20(%rsp), %rcx
    leaq    0x100(%rsp), %r11
5:
    xorl    %edx, %edx
    cmpq    %rax, %r10
    jae     6f
    movq    (%r10), %rdx
6:
    movq    %rdx, (%rcx)
    addq    $8, %r10
    addq    $8, %rcx
    cmpq    %r11, %rcx
    jb      5b
    movq    0x00(%rsp), %rax
    movq    0x08(%rsp), %rcx
    movq    0x10(%rsp), %rdx
    callq   *%rax
    addq    $0x108, %rsp
    ret
4:
    movq    0x00(%rsp), %rax
    /* Copy 28 stack args [sp+0x28..0x100] -> [rsp+0x20..0xf8] without touching callee-saved regs. */
    movq    0x28(%r10), %r11; movq %r11, 0x20(%rsp)
    movq    0x30(%r10), %r11; movq %r11, 0x28(%rsp)
    movq    0x38(%r10), %r11; movq %r11, 0x30(%rsp)
    movq    0x40(%r10), %r11; movq %r11, 0x38(%rsp)
    movq    0x48(%r10), %r11; movq %r11, 0x40(%rsp)
    movq    0x50(%r10), %r11; movq %r11, 0x48(%rsp)
    movq    0x58(%r10), %r11; movq %r11, 0x50(%rsp)
    movq    0x60(%r10), %r11; movq %r11, 0x58(%rsp)
    movq    0x68(%r10), %r11; movq %r11, 0x60(%rsp)
    movq    0x70(%r10), %r11; movq %r11, 0x68(%rsp)
    movq    0x78(%r10), %r11; movq %r11, 0x70(%rsp)
    movq    0x80(%r10), %r11; movq %r11, 0x78(%rsp)
    movq    0x88(%r10), %r11; movq %r11, 0x80(%rsp)
    movq    0x90(%r10), %r11; movq %r11, 0x88(%rsp)
    movq    0x98(%r10), %r11; movq %r11, 0x90(%rsp)
    movq    0xa0(%r10), %r11; movq %r11, 0x98(%rsp)
    movq    0xa8(%r10), %r11; movq %r11, 0xa0(%rsp)
    movq    0xb0(%r10), %r11; movq %r11, 0xa8(%rsp)
    movq    0xb8(%r10), %r11; movq %r11, 0xb0(%rsp)
    movq    0xc0(%r10), %r11; movq %r11, 0xb8(%rsp)
    movq    0xc8(%r10), %r11; movq %r11, 0xc0(%rsp)
    movq    0xd0(%r10), %r11; movq %r11, 0xc8(%rsp)
    movq    0xd8(%r10), %r11; movq %r11, 0xd0(%rsp)
    movq    0xe0(%r10), %r11; movq %r11, 0xd8(%rsp)
    movq    0xe8(%r10), %r11; movq %r11, 0xe0(%rsp)
    movq    0xf0(%r10), %r11; movq %r11, 0xe8(%rsp)
    movq    0xf8(%r10), %r11; movq %r11, 0xf0(%rsp)
    movq    0x100(%r10), %r11; movq %r11, 0xf8(%rsp)
    callq   *%rax
    addq    $0x108, %rsp
    ret
1:
    xorl    %r11d, %r11d
    movq    %r11, 0x20(%rsp); movq %r11, 0x28(%rsp)
    movq    %r11, 0x30(%rsp); movq %r11, 0x38(%rsp)
    movq    %r11, 0x40(%rsp); movq %r11, 0x48(%rsp)
    movq    %r11, 0x50(%rsp); movq %r11, 0x58(%rsp)
    movq    %r11, 0x60(%rsp); movq %r11, 0x68(%rsp)
    movq    %r11, 0x70(%rsp); movq %r11, 0x78(%rsp)
    movq    %r11, 0x80(%rsp); movq %r11, 0x88(%rsp)
    movq    %r11, 0x90(%rsp); movq %r11, 0x98(%rsp)
    movq    %r11, 0xa0(%rsp); movq %r11, 0xa8(%rsp)
    movq    %r11, 0xb0(%rsp); movq %r11, 0xb8(%rsp)
    movq    %r11, 0xc0(%rsp); movq %r11, 0xc8(%rsp)
    movq    %r11, 0xd0(%rsp); movq %r11, 0xd8(%rsp)
    movq    %r11, 0xe0(%rsp); movq %r11, 0xe8(%rsp)
    movq    %r11, 0xf0(%rsp); movq %r11, 0xf8(%rsp)
    callq   *%rax
    addq    $0x108, %rsp
    ret
3:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Compact MS-x64 bridge forwarding a0..a17 (`sp18`, 14 stack args [sp+0x28..0x90]):
 * allocates 0x98 (152) bytes instead of 264 bytes (-112 B per call vs `sp28`).
 * Covers external driver callbacks (incl. CI.dll up to [sp+0x80] with 2 slots headroom).
 */
.global flex_native_call_x64_sp18
.def flex_native_call_x64_sp18; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp18
flex_native_call_x64_sp18:
    cmpq    $0x1000, %rcx
    jb      2f
    subq    $0x98, %rsp
    .seh_stackalloc 0x98
    .seh_endprologue
    movq    %rcx, %rax          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0xc0(%rsp), %r9     /* a3 (0x28 + 0x98) */
    movq    0xc8(%rsp), %r10    /* sp (0x30 + 0x98) */
.Lsp18_body:
    testq   %r10, %r10
    je      1f
    movq    %rax, 0x00(%rsp)
    movl    %r10d, %eax
    andl    $0xfff, %eax
    cmpl    $0xf68, %eax
    jb      4f
    movq    %gs:0x188, %rax
    testq   %rax, %rax
    je      4f
    cmpq    0x30(%rax), %r10
    jb      4f
    movq    0x38(%rax), %rax
    cmpq    %rax, %r10
    jb      8f
    jmp     4f
8:
    movq    %rcx, 0x08(%rsp)
    movq    %rdx, 0x10(%rsp)
    leaq    0x28(%r10), %r10
    leaq    0x20(%rsp), %rcx
    leaq    0x90(%rsp), %r11
5:
    xorl    %edx, %edx
    cmpq    %rax, %r10
    jae     6f
    movq    (%r10), %rdx
6:
    movq    %rdx, (%rcx)
    addq    $8, %r10
    addq    $8, %rcx
    cmpq    %r11, %rcx
    jb      5b
    movq    0x00(%rsp), %rax
    movq    0x08(%rsp), %rcx
    movq    0x10(%rsp), %rdx
    callq   *%rax
    addq    $0x98, %rsp
    ret
4:
    movq    0x00(%rsp), %rax
    movq    0x28(%r10), %r11; movq %r11, 0x20(%rsp)
    movq    0x30(%r10), %r11; movq %r11, 0x28(%rsp)
    movq    0x38(%r10), %r11; movq %r11, 0x30(%rsp)
    movq    0x40(%r10), %r11; movq %r11, 0x38(%rsp)
    movq    0x48(%r10), %r11; movq %r11, 0x40(%rsp)
    movq    0x50(%r10), %r11; movq %r11, 0x48(%rsp)
    movq    0x58(%r10), %r11; movq %r11, 0x50(%rsp)
    movq    0x60(%r10), %r11; movq %r11, 0x58(%rsp)
    movq    0x68(%r10), %r11; movq %r11, 0x60(%rsp)
    movq    0x70(%r10), %r11; movq %r11, 0x68(%rsp)
    movq    0x78(%r10), %r11; movq %r11, 0x70(%rsp)
    movq    0x80(%r10), %r11; movq %r11, 0x78(%rsp)
    movq    0x88(%r10), %r11; movq %r11, 0x80(%rsp)
    movq    0x90(%r10), %r11; movq %r11, 0x88(%rsp)
    callq   *%rax
    addq    $0x98, %rsp
    ret
1:
    xorl    %r11d, %r11d
    movq    %r11, 0x20(%rsp); movq %r11, 0x28(%rsp)
    movq    %r11, 0x30(%rsp); movq %r11, 0x38(%rsp)
    movq    %r11, 0x40(%rsp); movq %r11, 0x48(%rsp)
    movq    %r11, 0x50(%rsp); movq %r11, 0x58(%rsp)
    movq    %r11, 0x60(%rsp); movq %r11, 0x68(%rsp)
    movq    %r11, 0x70(%rsp); movq %r11, 0x78(%rsp)
    movq    %r11, 0x80(%rsp); movq %r11, 0x88(%rsp)
    callq   *%rax
    addq    $0x98, %rsp
    ret
2:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Compact zero-push MS-x64 bridge forwarding a0..a13 (`sp14`, 10 stack args [sp+0x28..0x70]):
 * allocates 0x78 (120) bytes instead of 264 bytes (-144 B per call vs `sp`).
 * Entry: rcx=target_va, rdx=a0, r8=a1, r9=a2, [rsp+0x28]=a3, [rsp+0x30]=sp.
 * Covers all `Zw*` NT syscall stubs (max 11 args in Win11 26H2).
 */
.global flex_native_call_x64_sp14
.def flex_native_call_x64_sp14; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp14
flex_native_call_x64_sp14:
    cmpq    $0x1000, %rcx
    jb      2f
    subq    $0x78, %rsp
    .seh_stackalloc 0x78
    .seh_endprologue
    movq    %rcx, %rax          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0xa0(%rsp), %r9     /* a3 (0x28 + 0x78) */
    movq    0xa8(%rsp), %r10    /* sp (0x30 + 0x78) */
.Lsp14_body:
    testq   %r10, %r10
    je      1f
    movq    %rax, 0x00(%rsp)
    movl    %r10d, %eax
    andl    $0xfff, %eax
    cmpl    $0xf88, %eax
    jb      4f
    movq    %gs:0x188, %rax
    testq   %rax, %rax
    je      4f
    cmpq    0x30(%rax), %r10
    jb      4f
    movq    0x38(%rax), %rax
    cmpq    %rax, %r10
    jb      8f
    jmp     4f
8:
    movq    %rcx, 0x08(%rsp)
    movq    %rdx, 0x10(%rsp)
    leaq    0x28(%r10), %r10
    leaq    0x20(%rsp), %rcx
    leaq    0x70(%rsp), %r11
5:
    xorl    %edx, %edx
    cmpq    %rax, %r10
    jae     6f
    movq    (%r10), %rdx
6:
    movq    %rdx, (%rcx)
    addq    $8, %r10
    addq    $8, %rcx
    cmpq    %r11, %rcx
    jb      5b
    movq    0x00(%rsp), %rax
    movq    0x08(%rsp), %rcx
    movq    0x10(%rsp), %rdx
    callq   *%rax
    addq    $0x78, %rsp
    ret
4:
    movq    0x00(%rsp), %rax
    movq    0x28(%r10), %r11; movq %r11, 0x20(%rsp)
    movq    0x30(%r10), %r11; movq %r11, 0x28(%rsp)
    movq    0x38(%r10), %r11; movq %r11, 0x30(%rsp)
    movq    0x40(%r10), %r11; movq %r11, 0x38(%rsp)
    movq    0x48(%r10), %r11; movq %r11, 0x40(%rsp)
    movq    0x50(%r10), %r11; movq %r11, 0x48(%rsp)
    movq    0x58(%r10), %r11; movq %r11, 0x50(%rsp)
    movq    0x60(%r10), %r11; movq %r11, 0x58(%rsp)
    movq    0x68(%r10), %r11; movq %r11, 0x60(%rsp)
    movq    0x70(%r10), %r11; movq %r11, 0x68(%rsp)
    callq   *%rax
    addq    $0x78, %rsp
    ret
1:
    xorl    %r11d, %r11d
    movq    %r11, 0x20(%rsp); movq %r11, 0x28(%rsp)
    movq    %r11, 0x30(%rsp); movq %r11, 0x38(%rsp)
    movq    %r11, 0x40(%rsp); movq %r11, 0x48(%rsp)
    movq    %r11, 0x50(%rsp); movq %r11, 0x58(%rsp)
    movq    %r11, 0x60(%rsp); movq %r11, 0x68(%rsp)
    callq   *%rax
    addq    $0x78, %rsp
    ret
2:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Compact full-context MS-x64 bridge forwarding a0..a7 + mem.rax + mem.xmm0 (`sp8_mem`):
 * allocates 0x58 (88) bytes instead of 280 bytes (-192 B per call vs `sp_mem`).
 * Entry: rcx=target_va, rdx=a0, r8=a1, r9=a2, [rsp+0x28]=a3, [rsp+0x30]=&mem.
 */
.global flex_native_call_x64_sp8_mem
.def flex_native_call_x64_sp8_mem; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp8_mem
flex_native_call_x64_sp8_mem:
    cmpq    $0x1000, %rcx
    jb      3f
    subq    $0x58, %rsp
    .seh_stackalloc 0x58
    .seh_endprologue
    movq    %rcx, %r11          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0x80(%rsp), %r9     /* a3 (0x28 + 0x58) */
    movq    0x88(%rsp), %r10    /* &mem (0x30 + 0x58) */
.Lsp8_mem_body:
    movq    %r10, 0x40(%rsp)    /* save &mem across native call */
    movq    0x00(%r10), %r10    /* mem.sp */
    testq   %r10, %r10
    je      1f
    movl    %r10d, %eax
    andl    $0xfff, %eax
    cmpl    $0xfb8, %eax
    jb      4f
    movq    %gs:0x188, %rax
    testq   %rax, %rax
    je      4f
    cmpq    0x30(%rax), %r10
    jb      4f
    movq    0x38(%rax), %rax
    cmpq    %rax, %r10
    jb      8f
    jmp     4f
8:
    movq    %rcx, 0x00(%rsp)
    movq    %rdx, 0x08(%rsp)
    movq    %r11, 0x10(%rsp)
    leaq    0x28(%r10), %r10
    leaq    0x20(%rsp), %rcx
    leaq    0x40(%rsp), %r11
5:
    xorl    %edx, %edx
    cmpq    %rax, %r10
    jae     6f
    movq    (%r10), %rdx
6:
    movq    %rdx, (%rcx)
    addq    $8, %r10
    addq    $8, %rcx
    cmpq    %r11, %rcx
    jb      5b
    movq    0x00(%rsp), %rcx
    movq    0x08(%rsp), %rdx
    movq    0x10(%rsp), %r11
    jmp     2f
4:
    movq    0x28(%r10), %rax; movq %rax, 0x20(%rsp)
    movq    0x30(%r10), %rax; movq %rax, 0x28(%rsp)
    movq    0x38(%r10), %rax; movq %rax, 0x30(%rsp)
    movq    0x40(%r10), %rax; movq %rax, 0x38(%rsp)
    jmp     2f
1:
    xorl    %eax, %eax
    movq    %rax, 0x20(%rsp); movq %rax, 0x28(%rsp)
    movq    %rax, 0x30(%rsp); movq %rax, 0x38(%rsp)
2:
    movq    0x40(%rsp), %r10    /* reload &mem */
    movq    0x30(%r10), %xmm0   /* mem.xmm0 (lo) */
    movhps  0x08(%r10), %xmm0   /* mem.xmm0_hi (hi) */
    movq    0x10(%r10), %rax    /* mem.rax */
    callq   *%r11
    movq    0x40(%rsp), %r10    /* reload &mem */
    movq    %rdx, 0x18(%r10)    /* write back mem.rdx */
    movq    %xmm0, 0x30(%r10)   /* write back mem.xmm0 (lo) */
    movhps  %xmm0, 0x08(%r10)   /* write back mem.xmm0_hi (hi) */
    addq    $0x58, %rsp
    ret
3:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Full-context MS-x64 bridge forwarding a0..a31, mem.rax, mem.xmm0 (128-bit),
 * and writing back mem.rdx / mem.xmm0 / mem.xmm0_hi on return.
 * Required for `safe=0` bridges with `NF_PASS_ENTRY_RAX` / `NF_PRESERVE_RAX` /
 * XMM ABI (e.g. `0x6c3b80` ERMS memset fast path taking `rax=dst` & `xmm0=fill`).
 * Entry: rcx=target_va, rdx=a0, r8=a1, r9=a2, [rsp+0x28]=a3, [rsp+0x30]=&mem.
 * `Mem` layout (v15/v16): 0x00=sp, 0x08=xmm0_hi, 0x10=rax, 0x18=rdx, 0x30=xmm0.
 */
.global flex_native_call_x64_sp_mem28
.def flex_native_call_x64_sp_mem28; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp_mem28
flex_native_call_x64_sp_mem28:
    cmpq    $0x1000, %rcx
    jb      3f
    subq    $0x118, %rsp
    .seh_stackalloc 0x118
    .seh_endprologue
    movq    %rcx, %r11          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0x140(%rsp), %r9    /* a3 (0x28 + 0x118) */
    movq    0x148(%rsp), %r10   /* &mem (0x30 + 0x118) */
.Lsp_mem28_body:
    movq    %r10, 0x100(%rsp)   /* save &mem across native call */
    movq    0x00(%r10), %r10    /* mem.sp */
    testq   %r10, %r10
    je      1f
    movl    %r10d, %eax
    andl    $0xfff, %eax
    cmpl    $0xef8, %eax
    jb      4f
    movq    %gs:0x188, %rax
    testq   %rax, %rax
    je      4f
    cmpq    0x30(%rax), %r10
    jb      4f
    movq    0x38(%rax), %rax
    cmpq    %rax, %r10
    jb      8f
    jmp     4f
8:
    movq    %rcx, 0x00(%rsp)
    movq    %rdx, 0x08(%rsp)
    movq    %r11, 0x10(%rsp)
    leaq    0x28(%r10), %r10
    leaq    0x20(%rsp), %rcx
    leaq    0x100(%rsp), %r11
5:
    xorl    %edx, %edx
    cmpq    %rax, %r10
    jae     6f
    movq    (%r10), %rdx
6:
    movq    %rdx, (%rcx)
    addq    $8, %r10
    addq    $8, %rcx
    cmpq    %r11, %rcx
    jb      5b
    movq    0x00(%rsp), %rcx
    movq    0x08(%rsp), %rdx
    movq    0x10(%rsp), %r11
    jmp     2f
4:
    movq    0x28(%r10), %rax; movq %rax, 0x20(%rsp)
    movq    0x30(%r10), %rax; movq %rax, 0x28(%rsp)
    movq    0x38(%r10), %rax; movq %rax, 0x30(%rsp)
    movq    0x40(%r10), %rax; movq %rax, 0x38(%rsp)
    movq    0x48(%r10), %rax; movq %rax, 0x40(%rsp)
    movq    0x50(%r10), %rax; movq %rax, 0x48(%rsp)
    movq    0x58(%r10), %rax; movq %rax, 0x50(%rsp)
    movq    0x60(%r10), %rax; movq %rax, 0x58(%rsp)
    movq    0x68(%r10), %rax; movq %rax, 0x60(%rsp)
    movq    0x70(%r10), %rax; movq %rax, 0x68(%rsp)
    movq    0x78(%r10), %rax; movq %rax, 0x70(%rsp)
    movq    0x80(%r10), %rax; movq %rax, 0x78(%rsp)
    movq    0x88(%r10), %rax; movq %rax, 0x80(%rsp)
    movq    0x90(%r10), %rax; movq %rax, 0x88(%rsp)
    movq    0x98(%r10), %rax; movq %rax, 0x90(%rsp)
    movq    0xa0(%r10), %rax; movq %rax, 0x98(%rsp)
    movq    0xa8(%r10), %rax; movq %rax, 0xa0(%rsp)
    movq    0xb0(%r10), %rax; movq %rax, 0xa8(%rsp)
    movq    0xb8(%r10), %rax; movq %rax, 0xb0(%rsp)
    movq    0xc0(%r10), %rax; movq %rax, 0xb8(%rsp)
    movq    0xc8(%r10), %rax; movq %rax, 0xc0(%rsp)
    movq    0xd0(%r10), %rax; movq %rax, 0xc8(%rsp)
    movq    0xd8(%r10), %rax; movq %rax, 0xd0(%rsp)
    movq    0xe0(%r10), %rax; movq %rax, 0xd8(%rsp)
    movq    0xe8(%r10), %rax; movq %rax, 0xe0(%rsp)
    movq    0xf0(%r10), %rax; movq %rax, 0xe8(%rsp)
    movq    0xf8(%r10), %rax; movq %rax, 0xf0(%rsp)
    movq    0x100(%r10), %rax; movq %rax, 0xf8(%rsp)
    jmp     2f
1:
    xorl    %eax, %eax
    movq    %rax, 0x20(%rsp); movq %rax, 0x28(%rsp)
    movq    %rax, 0x30(%rsp); movq %rax, 0x38(%rsp)
    movq    %rax, 0x40(%rsp); movq %rax, 0x48(%rsp)
    movq    %rax, 0x50(%rsp); movq %rax, 0x58(%rsp)
    movq    %rax, 0x60(%rsp); movq %rax, 0x68(%rsp)
    movq    %rax, 0x70(%rsp); movq %rax, 0x78(%rsp)
    movq    %rax, 0x80(%rsp); movq %rax, 0x88(%rsp)
    movq    %rax, 0x90(%rsp); movq %rax, 0x98(%rsp)
    movq    %rax, 0xa0(%rsp); movq %rax, 0xa8(%rsp)
    movq    %rax, 0xb0(%rsp); movq %rax, 0xb8(%rsp)
    movq    %rax, 0xc0(%rsp); movq %rax, 0xc8(%rsp)
    movq    %rax, 0xd0(%rsp); movq %rax, 0xd8(%rsp)
    movq    %rax, 0xe0(%rsp); movq %rax, 0xe8(%rsp)
    movq    %rax, 0xf0(%rsp); movq %rax, 0xf8(%rsp)
2:
    movq    0x100(%rsp), %r10   /* reload &mem */
    movq    0x30(%r10), %xmm0   /* mem.xmm0 (lo) */
    movhps  0x08(%r10), %xmm0   /* mem.xmm0_hi (hi) */
    movq    0x10(%r10), %rax    /* mem.rax */
    callq   *%r11
    movq    0x100(%rsp), %r10   /* reload &mem */
    movq    %rdx, 0x18(%r10)    /* write back mem.rdx */
    movq    %xmm0, 0x30(%r10)   /* write back mem.xmm0 (lo) */
    movhps  %xmm0, 0x08(%r10)   /* write back mem.xmm0_hi (hi) */
    addq    $0x118, %rsp
    ret
3:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Ultra-compact zero-push MS-x64 bridge for `<= 4`-arg targets (`sp0`, zero stack-arg copy):
 * allocates 0x28 (40) bytes instead of 72 B (`sp8`) or 264 B (`sp`).
 * Entry: rcx=target_va, rdx=a0, r8=a1, r9=a2, [rsp+0x28]=a3, [rsp+0x30]=sp (ignored).
 */
.global flex_native_call_x64_sp0
.def flex_native_call_x64_sp0; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp0
flex_native_call_x64_sp0:
    cmpq    $0x1000, %rcx
    jb      2f
    subq    $0x28, %rsp
    .seh_stackalloc 0x28
    .seh_endprologue
    movq    %rcx, %rax          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0x50(%rsp), %r9     /* a3 (0x28 + 0x28) */
.Lsp0_body:
    callq   *%rax
    addq    $0x28, %rsp
    ret
2:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Ultra-compact full-context MS-x64 bridge for `<= 4`-arg `rax`/`xmm0` targets (`sp0_mem`):
 * allocates 0x38 (56) bytes instead of 88 B (`sp8_mem`) or 280 B (`sp_mem`).
 * Entry: rcx=target_va, rdx=a0, r8=a1, r9=a2, [rsp+0x28]=a3, [rsp+0x30]=&mem.
 */
.global flex_native_call_x64_sp0_mem
.def flex_native_call_x64_sp0_mem; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp0_mem
flex_native_call_x64_sp0_mem:
    cmpq    $0x1000, %rcx
    jb      3f
    subq    $0x38, %rsp
    .seh_stackalloc 0x38
    .seh_endprologue
    movq    %rcx, %r11          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0x60(%rsp), %r9     /* a3 (0x28 + 0x38) */
    movq    0x68(%rsp), %r10    /* &mem (0x30 + 0x38) */
.Lsp0_mem_body:
    movq    %r10, 0x28(%rsp)    /* save &mem above callee shadow space [rsp+0x00..0x20) */
    movq    0x30(%r10), %xmm0
    movhps  0x08(%r10), %xmm0
    movq    0x10(%r10), %rax
    callq   *%r11
    movq    0x28(%rsp), %r10
    movq    %rdx, 0x18(%r10)
    movq    %xmm0, 0x30(%r10)
    movhps  %xmm0, 0x08(%r10)
    addq    $0x38, %rsp
    ret
3:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Compact full-context MS-x64 bridge forwarding a0..a13 + mem.rax + mem.xmm0 (`sp14_mem`):
 * allocates 0x88 (136) bytes instead of 280 bytes (`sp_mem`).
 * Entry: rcx=target_va, rdx=a0, r8=a1, r9=a2, [rsp+0x28]=a3, [rsp+0x30]=&mem.
 */
.global flex_native_call_x64_sp14_mem
.def flex_native_call_x64_sp14_mem; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp14_mem
flex_native_call_x64_sp14_mem:
    cmpq    $0x1000, %rcx
    jb      3f
    subq    $0x88, %rsp
    .seh_stackalloc 0x88
    .seh_endprologue
    movq    %rcx, %r11          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0xb0(%rsp), %r9     /* a3 (0x28 + 0x88) */
    movq    0xb8(%rsp), %r10    /* &mem (0x30 + 0x88) */
.Lsp14_mem_body:
    movq    %r10, 0x70(%rsp)    /* save &mem across native call */
    movq    0x00(%r10), %r10    /* mem.sp */
    testq   %r10, %r10
    je      1f
    movl    %r10d, %eax
    andl    $0xfff, %eax
    cmpl    $0xf88, %eax
    jb      4f
    movq    %gs:0x188, %rax
    testq   %rax, %rax
    je      4f
    cmpq    0x30(%rax), %r10
    jb      4f
    movq    0x38(%rax), %rax
    cmpq    %rax, %r10
    jb      8f
    jmp     4f
8:
    movq    %rcx, 0x00(%rsp)
    movq    %rdx, 0x08(%rsp)
    movq    %r11, 0x10(%rsp)
    leaq    0x28(%r10), %r10
    leaq    0x20(%rsp), %rcx
    leaq    0x70(%rsp), %r11
5:
    xorl    %edx, %edx
    cmpq    %rax, %r10
    jae     6f
    movq    (%r10), %rdx
6:
    movq    %rdx, (%rcx)
    addq    $8, %r10
    addq    $8, %rcx
    cmpq    %r11, %rcx
    jb      5b
    movq    0x00(%rsp), %rcx
    movq    0x08(%rsp), %rdx
    movq    0x10(%rsp), %r11
    jmp     2f
4:
    movq    0x28(%r10), %rax; movq %rax, 0x20(%rsp)
    movq    0x30(%r10), %rax; movq %rax, 0x28(%rsp)
    movq    0x38(%r10), %rax; movq %rax, 0x30(%rsp)
    movq    0x40(%r10), %rax; movq %rax, 0x38(%rsp)
    movq    0x48(%r10), %rax; movq %rax, 0x40(%rsp)
    movq    0x50(%r10), %rax; movq %rax, 0x48(%rsp)
    movq    0x58(%r10), %rax; movq %rax, 0x50(%rsp)
    movq    0x60(%r10), %rax; movq %rax, 0x58(%rsp)
    movq    0x68(%r10), %rax; movq %rax, 0x60(%rsp)
    movq    0x70(%r10), %rax; movq %rax, 0x68(%rsp)
    jmp     2f
1:
    xorl    %eax, %eax
    movq    %rax, 0x20(%rsp); movq %rax, 0x28(%rsp)
    movq    %rax, 0x30(%rsp); movq %rax, 0x38(%rsp)
    movq    %rax, 0x40(%rsp); movq %rax, 0x48(%rsp)
    movq    %rax, 0x50(%rsp); movq %rax, 0x58(%rsp)
    movq    %rax, 0x60(%rsp); movq %rax, 0x68(%rsp)
2:
    movq    0x70(%rsp), %r10
    movq    0x30(%r10), %xmm0
    movhps  0x08(%r10), %xmm0
    movq    0x10(%r10), %rax
    callq   *%r11
    movq    0x70(%rsp), %r10
    movq    %rdx, 0x18(%r10)
    movq    %xmm0, 0x30(%r10)
    movhps  %xmm0, 0x08(%r10)
    addq    $0x88, %rsp
    ret
3:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Compact full-context MS-x64 bridge forwarding a0..a17 + mem.rax + mem.xmm0 (`sp18_mem`):
 * allocates 0xa8 (168) bytes instead of 280 bytes (`sp_mem28`, -112 B per call).
 */
.global flex_native_call_x64_sp18_mem
.def flex_native_call_x64_sp18_mem; .scl 2; .type 32; .endef
.seh_proc flex_native_call_x64_sp18_mem
flex_native_call_x64_sp18_mem:
    cmpq    $0x1000, %rcx
    jb      3f
    subq    $0xa8, %rsp
    .seh_stackalloc 0xa8
    .seh_endprologue
    movq    %rcx, %r11          /* target_va */
    movq    %rdx, %rcx          /* a0 */
    movq    %r8, %rdx           /* a1 */
    movq    %r9, %r8            /* a2 */
    movq    0xd0(%rsp), %r9     /* a3 (0x28 + 0xa8) */
    movq    0xd8(%rsp), %r10    /* &mem (0x30 + 0xa8) */
.Lsp18_mem_body:
    movq    %r10, 0x90(%rsp)    /* save &mem across native call */
    movq    0x00(%r10), %r10    /* mem.sp */
    testq   %r10, %r10
    je      1f
    movl    %r10d, %eax
    andl    $0xfff, %eax
    cmpl    $0xf68, %eax
    jb      4f
    movq    %gs:0x188, %rax
    testq   %rax, %rax
    je      4f
    cmpq    0x30(%rax), %r10
    jb      4f
    movq    0x38(%rax), %rax
    cmpq    %rax, %r10
    jb      8f
    jmp     4f
8:
    movq    %rcx, 0x00(%rsp)
    movq    %rdx, 0x08(%rsp)
    movq    %r11, 0x10(%rsp)
    leaq    0x28(%r10), %r10
    leaq    0x20(%rsp), %rcx
    leaq    0x90(%rsp), %r11
5:
    xorl    %edx, %edx
    cmpq    %rax, %r10
    jae     6f
    movq    (%r10), %rdx
6:
    movq    %rdx, (%rcx)
    addq    $8, %r10
    addq    $8, %rcx
    cmpq    %r11, %rcx
    jb      5b
    movq    0x00(%rsp), %rcx
    movq    0x08(%rsp), %rdx
    movq    0x10(%rsp), %r11
    jmp     2f
4:
    movq    0x28(%r10), %rax; movq %rax, 0x20(%rsp)
    movq    0x30(%r10), %rax; movq %rax, 0x28(%rsp)
    movq    0x38(%r10), %rax; movq %rax, 0x30(%rsp)
    movq    0x40(%r10), %rax; movq %rax, 0x38(%rsp)
    movq    0x48(%r10), %rax; movq %rax, 0x40(%rsp)
    movq    0x50(%r10), %rax; movq %rax, 0x48(%rsp)
    movq    0x58(%r10), %rax; movq %rax, 0x50(%rsp)
    movq    0x60(%r10), %rax; movq %rax, 0x58(%rsp)
    movq    0x68(%r10), %rax; movq %rax, 0x60(%rsp)
    movq    0x70(%r10), %rax; movq %rax, 0x68(%rsp)
    movq    0x78(%r10), %rax; movq %rax, 0x70(%rsp)
    movq    0x80(%r10), %rax; movq %rax, 0x78(%rsp)
    movq    0x88(%r10), %rax; movq %rax, 0x80(%rsp)
    movq    0x90(%r10), %rax; movq %rax, 0x88(%rsp)
    jmp     2f
1:
    xorl    %eax, %eax
    movq    %rax, 0x20(%rsp); movq %rax, 0x28(%rsp)
    movq    %rax, 0x30(%rsp); movq %rax, 0x38(%rsp)
    movq    %rax, 0x40(%rsp); movq %rax, 0x48(%rsp)
    movq    %rax, 0x50(%rsp); movq %rax, 0x58(%rsp)
    movq    %rax, 0x60(%rsp); movq %rax, 0x68(%rsp)
    movq    %rax, 0x70(%rsp); movq %rax, 0x78(%rsp)
    movq    %rax, 0x80(%rsp); movq %rax, 0x88(%rsp)
2:
    movq    0x90(%rsp), %r10
    movq    0x30(%r10), %xmm0
    movhps  0x08(%r10), %xmm0
    movq    0x10(%r10), %rax
    callq   *%r11
    movq    0x90(%rsp), %r10
    movq    %rdx, 0x18(%r10)
    movq    %xmm0, 0x30(%r10)
    movhps  %xmm0, 0x08(%r10)
    addq    $0xa8, %rsp
    ret
3:
    xorl    %eax, %eax
    ret
.seh_endproc

/* Zero-frame dynamic tail-dispatchers: route non-stack_args>8 ntoskrnl targets
 * (including ALL indirect/CFG dispatch targets) to compact `sp8`/`sp8_mem` (-192 B),
 * external driver callbacks (`CI.dll`, `fltMgr.sys`, etc.) to `sp18`/`sp18_mem`
 * (-112 B vs `sp28`, forwarding `[sp+0x28..0x90]` = 14 stack args, 2 slots past CI.dll's
 * `[sp+0x80]`), and only sorted `g_flex_sp28_rvas` to full 28-arg `sp28`/`sp_mem28`.
 */
/* Shared ULEB128 delta+anchor lookup for sorted `g_flex_sp28_*` table.
 * Entry: %eax = RVA. Returns %eax = 1 if present, 0 if absent.
 * Clobbers ONLY %rax, %r10, %r11 (preserves %rcx,%rdx,%r8,%r9,%rdi,%rsi,%rbx,%rbp,%r12..%r15).
 */
.global flex_sp28_contains
.def flex_sp28_contains; .scl 2; .type 32; .endef
flex_sp28_contains:
    pushq   %rbx
    pushq   %rsi
    pushq   %rdi
    pushq   %rcx
    pushq   %rdx
    movl    g_flex_sp28_anchor_count(%rip), %ebx
    testl   %ebx, %ebx
    je      .Lsp28_miss
    leaq    g_flex_sp28_anchor_rvas(%rip), %r10
    cmpl    (%r10), %eax
    jb      .Lsp28_miss
    /* Upper-bound binary search: find largest lo in [0, count-1] with anchor[lo] <= eax. */
    xorl    %r11d, %r11d
    decl    %ebx
.Lsp28_bs:
    cmpl    %ebx, %r11d
    jae     .Lsp28_bs_done
    leal    1(%r11, %rbx), %esi
    shrl    $1, %esi
    cmpl    (%r10, %rsi, 4), %eax
    jb      .Lsp28_hi
    je      .Lsp28_hit
    movl    %esi, %r11d
    jmp     .Lsp28_bs
.Lsp28_hi:
    leal    -1(%rsi), %ebx
    jmp     .Lsp28_bs
.Lsp28_bs_done:
    movl    (%r10, %r11, 4), %edi       /* cur RVA = anchor[lo] */
    cmpl    %edi, %eax
    je      .Lsp28_hit
    /* Scan up to (stride-1) ULEB128 deltas starting at g_flex_sp28_deltas + anchor_offs[lo]. */
    leaq    g_flex_sp28_anchor_offs(%rip), %r10
    movzwl  (%r10, %r11, 2), %esi
    movl    %r11d, %ecx
    shll    $6, %ecx
    movl    g_flex_sp28_count(%rip), %ebx
    subl    %ecx, %ebx
    cmpl    $64, %ebx
    jbe     1f
    movl    $64, %ebx
1:
    decl    %ebx                        /* deltas count in this block */
    jle     .Lsp28_miss
    leaq    g_flex_sp28_deltas(%rip), %r10
    addq    %rsi, %r10
.Lsp28_dec:
    xorl    %esi, %esi                  /* delta */
    xorl    %ecx, %ecx                  /* shift */
.Lsp28_uleb:
    movzbl  (%r10), %r11d
    incq    %r10
    movl    %r11d, %edx
    andl    $0x7f, %edx
    shll    %cl, %edx
    orl     %edx, %esi
    testb   $0x80, %r11b
    je      .Lsp28_uleb_done
    addl    $7, %ecx
    jmp     .Lsp28_uleb
.Lsp28_uleb_done:
    addl    %esi, %edi
    cmpl    %edi, %eax
    je      .Lsp28_hit
    jb      .Lsp28_miss
    decl    %ebx
    jne     .Lsp28_dec
.Lsp28_miss:
    xorl    %eax, %eax
    popq    %rdx
    popq    %rcx
    popq    %rdi
    popq    %rsi
    popq    %rbx
    ret
.Lsp28_hit:
    movl    $1, %eax
    popq    %rdx
    popq    %rcx
    popq    %rdi
    popq    %rsi
    popq    %rbx
    ret

.global flex_native_call_x64_sp
.def flex_native_call_x64_sp; .scl 2; .type 32; .endef
flex_native_call_x64_sp:
    cmpq    $0x1000, %rcx
    jb      9f
    movq    %rcx, %rax
    subq    g_flex_image_base(%rip), %rax
    cmpq    $0x1450000, %rax
    jae     flex_native_call_x64_sp18
    callq   flex_sp28_contains
    testl   %eax, %eax
    jne     flex_native_call_x64_sp28
    jmp     flex_native_call_x64_sp8
9:
    xorl    %eax, %eax
    ret

.global flex_native_call_x64_sp_mem
.def flex_native_call_x64_sp_mem; .scl 2; .type 32; .endef
flex_native_call_x64_sp_mem:
    cmpq    $0x1000, %rcx
    jb      9f
    movq    %rcx, %rax
    subq    g_flex_image_base(%rip), %rax
    cmpq    $0x1450000, %rax
    jae     flex_native_call_x64_sp18_mem
    callq   flex_sp28_contains
    testl   %eax, %eax
    jne     flex_native_call_x64_sp_mem28
    jmp     flex_native_call_x64_sp8_mem
9:
    xorl    %eax, %eax
    ret

/* Shared zero-spill lazy `xmm_buf` prologue helper (minimal-clobber custom leaf ABI):
 * Entry: rdi=&mem, r10=&local_xmm[64].
 * Returns orig mem->xmm_ptr in rax. If orig == 0, zeroes local_xmm[64] and installs it
 * in mem->xmm_ptr (offset 0x38). Preserves rdi, rsi, rdx, rcx, r8, r11 and all callee-saved
 * regs; clobbers only rax, r9, r10, flags, and memory.
 */
.global flex_lxmm_enter
.def flex_lxmm_enter; .scl 2; .type 32; .endef
flex_lxmm_enter:
    movq    0x38(%rdi), %rax
    testq   %rax, %rax
    jne     1f
    xorl    %r9d, %r9d
    movq    %r9, 0x00(%r10)
    movq    %r9, 0x08(%r10)
    movq    %r9, 0x10(%r10)
    movq    %r9, 0x18(%r10)
    movq    %r9, 0x20(%r10)
    movq    %r9, 0x28(%r10)
    movq    %r9, 0x30(%r10)
    movq    %r9, 0x38(%r10)
    movq    %r10, 0x38(%rdi)
1:
    ret

/* Shared zero-spill local-kframe prologue helper (minimal-clobber custom leaf ABI):
 * Entry: rdi=&mem, r10=lkf_buf, r11=new_sp_off (kb_al + 8, so new_sp%16==8).
 * Saves orig_sp = mem->sp in rax, sets mem->sp = lkf_buf + new_sp_off, copies only
 * MS-x64 incoming stack args a4..a7 [orig_sp+40..+72) -> [new_sp+40..+72) if orig_sp!=0.
 * Preserves rdi, rsi, rdx, rcx, r8, r11 and ALL callee-saved regs (zero pushes, zero frame),
 * clobbering only rax, r9, r10, flags, and memory.
 */
.global flex_lkf_enter
.def flex_lkf_enter; .scl 2; .type 32; .endef
flex_lkf_enter:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
    movq    40(%rax), %r9; movq %r9, 40(%r10)
    movq    48(%rax), %r9; movq %r9, 48(%r10)
    movq    56(%rax), %r9; movq %r9, 56(%r10)
    movq    64(%rax), %r9; movq %r9, 64(%r10)
1:
    ret

/* Same ABI as flex_lkf_enter, additionally preserving return-address slot [orig_sp+0]
 * for `reads_retaddr` functions (e.g. IofCallDriver, IoAllocateIrp, KeReleaseInStackQueuedSpinLock).
 */
.global flex_lkf_enter_ra
.def flex_lkf_enter_ra; .scl 2; .type 32; .endef
flex_lkf_enter_ra:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
    movq    0(%rax), %r9;  movq %r9, 0(%r10)
    movq    40(%rax), %r9; movq %r9, 40(%r10)
    movq    48(%rax), %r9; movq %r9, 48(%r10)
    movq    56(%rax), %r9; movq %r9, 56(%r10)
    movq    64(%rax), %r9; movq %r9, 64(%r10)
1:
    ret

/* Return-address-only variant when the callee does not read incoming stack args a4..a7,
 * keeping top_slack compact (16 B instead of 80 B).
 */
.global flex_lkf_enter_ra_nosargs
.def flex_lkf_enter_ra_nosargs; .scl 2; .type 32; .endef
flex_lkf_enter_ra_nosargs:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
    movq    0(%rax), %r9;  movq %r9, 0(%r10)
1:
    ret

/* Compact 2-stack-arg variants (a4..a5 at [orig_sp+40..+56)), keeping top_slack=64 B
 * instead of 80 B (-16 B/frame across ~518 sargs functions).
 */
.global flex_lkf_enter_s2
.def flex_lkf_enter_s2; .scl 2; .type 32; .endef
flex_lkf_enter_s2:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
    movq    40(%rax), %r9; movq %r9, 40(%r10)
    movq    48(%rax), %r9; movq %r9, 48(%r10)
1:
    ret

.global flex_lkf_enter_ra_s2
.def flex_lkf_enter_ra_s2; .scl 2; .type 32; .endef
flex_lkf_enter_ra_s2:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
    movq    0(%rax), %r9;  movq %r9, 0(%r10)
    movq    40(%rax), %r9; movq %r9, 40(%r10)
    movq    48(%rax), %r9; movq %r9, 48(%r10)
1:
    ret

/* Extended local-kframe prologue helpers copying MS-x64 stack args a4..a15
 * ([orig_sp+40..+136), 12 qwords) with KTHREAD.StackBase guarding when orig_sp+0x88
 * crosses a 4 KiB page boundary. Preserves rdi, rsi, rdx, rcx, r8, r11 and callee-saved regs.
 */
.global flex_lkf_enter_ra_s16
.def flex_lkf_enter_ra_s16; .scl 2; .type 32; .endef
flex_lkf_enter_ra_s16:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
    movq    0(%rax), %r9;  movq %r9, 0(%r10)
    jmp     .Llkf_s16_after_ra
1:
    ret

.global flex_lkf_enter_s16
.def flex_lkf_enter_s16; .scl 2; .type 32; .endef
flex_lkf_enter_s16:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
.Llkf_s16_after_ra:
    movl    %eax, %r9d
    andl    $0xfff, %r9d
    cmpl    $0xf78, %r9d
    jae     2f
3:
    movq    40(%rax), %r9;  movq %r9, 40(%r10)
    movq    48(%rax), %r9;  movq %r9, 48(%r10)
    movq    56(%rax), %r9;  movq %r9, 56(%r10)
    movq    64(%rax), %r9;  movq %r9, 64(%r10)
    movq    72(%rax), %r9;  movq %r9, 72(%r10)
    movq    80(%rax), %r9;  movq %r9, 80(%r10)
    movq    88(%rax), %r9;  movq %r9, 88(%r10)
    movq    96(%rax), %r9;  movq %r9, 96(%r10)
    movq    104(%rax), %r9; movq %r9, 104(%r10)
    movq    112(%rax), %r9; movq %r9, 112(%r10)
    movq    120(%rax), %r9; movq %r9, 120(%r10)
    movq    128(%rax), %r9; movq %r9, 128(%r10)
1:
    ret
2:
    movq    %gs:0x188, %r9
    testq   %r9, %r9
    je      3b
    cmpq    0x30(%r9), %rax
    jb      3b
    movq    0x38(%r9), %r9
    cmpq    %r9, %rax
    jae     3b
    movq    %r11, 8(%r10)
    movq    %rcx, 16(%r10)
    movq    %rdx, 24(%r10)
    movq    %r9, %rcx
    leaq    40(%rax), %r11
    leaq    40(%r10), %rdx
4:
    xorl    %r9d, %r9d
    cmpq    %rcx, %r11
    jae     5f
    movq    (%r11), %r9
5:
    movq    %r9, (%rdx)
    addq    $8, %r11
    addq    $8, %rdx
    leaq    136(%r10), %r9
    cmpq    %r9, %rdx
    jb      4b
    movq    8(%r10), %r11
    movq    16(%r10), %rcx
    movq    24(%r10), %rdx
    ret

/* Same contract as `flex_lkf_enter_s16`, copying incoming stack args a4..a23 (+40..+192). */
.global flex_lkf_enter_ra_s24
.def flex_lkf_enter_ra_s24; .scl 2; .type 32; .endef
flex_lkf_enter_ra_s24:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
    movq    0(%rax), %r9;  movq %r9, 0(%r10)
    jmp     .Llkf_s24_after_ra
1:
    ret

.global flex_lkf_enter_s24
.def flex_lkf_enter_s24; .scl 2; .type 32; .endef
flex_lkf_enter_s24:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
.Llkf_s24_after_ra:
    movl    %eax, %r9d
    andl    $0xfff, %r9d
    cmpl    $0xf38, %r9d
    jae     2f
3:
    movq    40(%rax), %r9;  movq %r9, 40(%r10)
    movq    48(%rax), %r9;  movq %r9, 48(%r10)
    movq    56(%rax), %r9;  movq %r9, 56(%r10)
    movq    64(%rax), %r9;  movq %r9, 64(%r10)
    movq    72(%rax), %r9;  movq %r9, 72(%r10)
    movq    80(%rax), %r9;  movq %r9, 80(%r10)
    movq    88(%rax), %r9;  movq %r9, 88(%r10)
    movq    96(%rax), %r9;  movq %r9, 96(%r10)
    movq    104(%rax), %r9; movq %r9, 104(%r10)
    movq    112(%rax), %r9; movq %r9, 112(%r10)
    movq    120(%rax), %r9; movq %r9, 120(%r10)
    movq    128(%rax), %r9; movq %r9, 128(%r10)
    movq    136(%rax), %r9; movq %r9, 136(%r10)
    movq    144(%rax), %r9; movq %r9, 144(%r10)
    movq    152(%rax), %r9; movq %r9, 152(%r10)
    movq    160(%rax), %r9; movq %r9, 160(%r10)
    movq    168(%rax), %r9; movq %r9, 168(%r10)
    movq    176(%rax), %r9; movq %r9, 176(%r10)
    movq    184(%rax), %r9; movq %r9, 184(%r10)
    movq    192(%rax), %r9; movq %r9, 192(%r10)
1:
    ret
2:
    movq    %gs:0x188, %r9
    testq   %r9, %r9
    je      3b
    cmpq    0x30(%r9), %rax
    jb      3b
    movq    0x38(%r9), %r9
    cmpq    %r9, %rax
    jae     3b
    movq    %r11, 8(%r10)
    movq    %rcx, 16(%r10)
    movq    %rdx, 24(%r10)
    movq    %r9, %rcx
    leaq    40(%rax), %r11
    leaq    40(%r10), %rdx
4:
    xorl    %r9d, %r9d
    cmpq    %rcx, %r11
    jae     5f
    movq    (%r11), %r9
5:
    movq    %r9, (%rdx)
    addq    $8, %r11
    addq    $8, %rdx
    leaq    200(%r10), %r9
    cmpq    %r9, %rdx
    jb      4b
    movq    8(%r10), %r11
    movq    16(%r10), %rcx
    movq    24(%r10), %rdx
    ret

/* Same contract as `flex_lkf_enter_s24`, copying incoming stack args a4..a31 (+40..+256). */
.global flex_lkf_enter_ra_s32
.def flex_lkf_enter_ra_s32; .scl 2; .type 32; .endef
flex_lkf_enter_ra_s32:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
    movq    0(%rax), %r9;  movq %r9, 0(%r10)
    jmp     .Llkf_s32_after_ra
1:
    ret

.global flex_lkf_enter_s32
.def flex_lkf_enter_s32; .scl 2; .type 32; .endef
flex_lkf_enter_s32:
    movq    (%rdi), %rax
    addq    %r11, %r10
    movq    %r10, (%rdi)
    testq   %rax, %rax
    je      1f
.Llkf_s32_after_ra:
    movl    %eax, %r9d
    andl    $0xfff, %r9d
    cmpl    $0xef8, %r9d
    jae     2f
3:
    movq    40(%rax), %r9;  movq %r9, 40(%r10)
    movq    48(%rax), %r9;  movq %r9, 48(%r10)
    movq    56(%rax), %r9;  movq %r9, 56(%r10)
    movq    64(%rax), %r9;  movq %r9, 64(%r10)
    movq    72(%rax), %r9;  movq %r9, 72(%r10)
    movq    80(%rax), %r9;  movq %r9, 80(%r10)
    movq    88(%rax), %r9;  movq %r9, 88(%r10)
    movq    96(%rax), %r9;  movq %r9, 96(%r10)
    movq    104(%rax), %r9; movq %r9, 104(%r10)
    movq    112(%rax), %r9; movq %r9, 112(%r10)
    movq    120(%rax), %r9; movq %r9, 120(%r10)
    movq    128(%rax), %r9; movq %r9, 128(%r10)
    movq    136(%rax), %r9; movq %r9, 136(%r10)
    movq    144(%rax), %r9; movq %r9, 144(%r10)
    movq    152(%rax), %r9; movq %r9, 152(%r10)
    movq    160(%rax), %r9; movq %r9, 160(%r10)
    movq    168(%rax), %r9; movq %r9, 168(%r10)
    movq    176(%rax), %r9; movq %r9, 176(%r10)
    movq    184(%rax), %r9; movq %r9, 184(%r10)
    movq    192(%rax), %r9; movq %r9, 192(%r10)
    movq    200(%rax), %r9; movq %r9, 200(%r10)
    movq    208(%rax), %r9; movq %r9, 208(%r10)
    movq    216(%rax), %r9; movq %r9, 216(%r10)
    movq    224(%rax), %r9; movq %r9, 224(%r10)
    movq    232(%rax), %r9; movq %r9, 232(%r10)
    movq    240(%rax), %r9; movq %r9, 240(%r10)
    movq    248(%rax), %r9; movq %r9, 248(%r10)
    movq    256(%rax), %r9; movq %r9, 256(%r10)
1:
    ret
2:
    movq    %gs:0x188, %r9
    testq   %r9, %r9
    je      3b
    cmpq    0x30(%r9), %rax
    jb      3b
    movq    0x38(%r9), %r9
    cmpq    %r9, %rax
    jae     3b
    movq    %r11, 8(%r10)
    movq    %rcx, 16(%r10)
    movq    %rdx, 24(%r10)
    movq    %r9, %rcx
    leaq    40(%rax), %r11
    leaq    40(%r10), %rdx
4:
    xorl    %r9d, %r9d
    cmpq    %rcx, %r11
    jae     5f
    movq    (%r11), %r9
5:
    movq    %r9, (%rdx)
    addq    $8, %r11
    addq    $8, %rdx
    leaq    264(%r10), %r9
    cmpq    %r9, %rdx
    jb      4b
    movq    8(%r10), %r11
    movq    16(%r10), %rcx
    movq    24(%r10), %rdx
    ret

/* Zero-frame hardware atomic bit-test-and-{set,reset,complement} leaves.
 * MS-x64 entry: ecx=op (0=bts, 1=btr, 2=btc), rdx=addr, r8=signed bit offset.
 * Avoids C's floor-div + lock cmpxchg retry loop and LLVM 19 iroutliner's
 * inline-asm select bug, while keeping call sites at 5 bytes.
 */
.global hal_flex_lock_bt_u64
.def hal_flex_lock_bt_u64; .scl 2; .type 32; .endef
hal_flex_lock_bt_u64:
    xorl    %eax, %eax
    cmpl    $1, %ecx
    jb      1f
    je      2f
    cmpl    $2, %ecx
    je      3f
    ret
1:
    lock btsq %r8, (%rdx)
    setc    %al
    ret
2:
    lock btrq %r8, (%rdx)
    setc    %al
    ret
3:
    lock btcq %r8, (%rdx)
    setc    %al
    ret

.global hal_flex_lock_bt_u32
.def hal_flex_lock_bt_u32; .scl 2; .type 32; .endef
hal_flex_lock_bt_u32:
    movq    %r8, %rax
    sarq    $5, %rax
    leaq    (%rdx,%rax,4), %rdx
    andl    $31, %r8d
    xorl    %eax, %eax
    cmpl    $1, %ecx
    jb      1f
    je      2f
    cmpl    $2, %ecx
    je      3f
    ret
1:
    lock btsl %r8d, (%rdx)
    setc    %al
    ret
2:
    lock btrl %r8d, (%rdx)
    setc    %al
    ret
3:
    lock btcl %r8d, (%rdx)
    setc    %al
    ret

.global hal_flex_lock_bt_u16
.def hal_flex_lock_bt_u16; .scl 2; .type 32; .endef
hal_flex_lock_bt_u16:
    movq    %r8, %rax
    sarq    $4, %rax
    leaq    (%rdx,%rax,2), %rdx
    andl    $15, %r8d
    xorl    %eax, %eax
    cmpl    $1, %ecx
    jb      1f
    je      2f
    cmpl    $2, %ecx
    je      3f
    ret
1:
    lock btsw %r8w, (%rdx)
    setc    %al
    ret
2:
    lock btrw %r8w, (%rdx)
    setc    %al
    ret
3:
    lock btcw %r8w, (%rdx)
    setc    %al
    ret

/* x86_64_sysvcc entrypoints for all 10 `flex_native_call_x64_sp*` bridges:
 * Entry: rdi=target_va, rsi=a0, rdx=a1, rcx=a2, r8=a3, r9=sp_or_mem.
 * Eliminates MS-x64 32 B shadow space + 16 B stack-arg spills at every Blood caller
 * (-48..64 B stack per caller, ~10-14 B smaller .text per call site).
 */
.macro FLEX_SYSV_SP name, frame, body
.global \name
.def \name; .scl 2; .type 32; .endef
.seh_proc \name
\name:
    cmpq    $0x1000, %rdi
    jb      2f
    subq    $\frame, %rsp
    .seh_stackalloc \frame
    .seh_endprologue
    movq    %rdi, %rax
    movq    %r9, %r10
    movq    %r8, %r9
    movq    %rcx, %r8
    movq    %rsi, %rcx
    jmp     \body
2:
    xorl    %eax, %eax
    ret
.seh_endproc
.endmacro

.macro FLEX_SYSV_SP_MEM name, frame, body
.global \name
.def \name; .scl 2; .type 32; .endef
.seh_proc \name
\name:
    cmpq    $0x1000, %rdi
    jb      2f
    subq    $\frame, %rsp
    .seh_stackalloc \frame
    .seh_endprologue
    movq    %rdi, %r11
    movq    %r9, %r10
    movq    %r8, %r9
    movq    %rcx, %r8
    movq    %rsi, %rcx
    jmp     \body
2:
    xorl    %eax, %eax
    ret
.seh_endproc
.endmacro

FLEX_SYSV_SP     flex_sysv_call_x64_sp0,       0x28,  .Lsp0_body
FLEX_SYSV_SP     flex_sysv_call_x64_sp8,       0x48,  .Lsp8_body
FLEX_SYSV_SP     flex_sysv_call_x64_sp14,      0x78,  .Lsp14_body
FLEX_SYSV_SP     flex_sysv_call_x64_sp18,      0x98,  .Lsp18_body
FLEX_SYSV_SP     flex_sysv_call_x64_sp28,      0x108, .Lsp28_body
FLEX_SYSV_SP_MEM flex_sysv_call_x64_sp0_mem,   0x38,  .Lsp0_mem_body
FLEX_SYSV_SP_MEM flex_sysv_call_x64_sp8_mem,   0x58,  .Lsp8_mem_body
FLEX_SYSV_SP_MEM flex_sysv_call_x64_sp14_mem,  0x88,  .Lsp14_mem_body
FLEX_SYSV_SP_MEM flex_sysv_call_x64_sp18_mem,  0xa8,  .Lsp18_mem_body
FLEX_SYSV_SP_MEM flex_sysv_call_x64_sp_mem28,  0x118, .Lsp_mem28_body

.global flex_sysv_call_x64_sp
.def flex_sysv_call_x64_sp; .scl 2; .type 32; .endef
flex_sysv_call_x64_sp:
    cmpq    $0x1000, %rdi
    jb      9f
    movq    %rdi, %rax
    subq    g_flex_image_base(%rip), %rax
    cmpq    $0x1450000, %rax
    jae     flex_sysv_call_x64_sp18
    callq   flex_sp28_contains
    testl   %eax, %eax
    jne     flex_sysv_call_x64_sp28
    jmp     flex_sysv_call_x64_sp8
9:
    xorl    %eax, %eax
    ret

.global flex_sysv_call_x64_sp_mem
.def flex_sysv_call_x64_sp_mem; .scl 2; .type 32; .endef
flex_sysv_call_x64_sp_mem:
    cmpq    $0x1000, %rdi
    jb      9f
    movq    %rdi, %rax
    subq    g_flex_image_base(%rip), %rax
    cmpq    $0x1450000, %rax
    jae     flex_sysv_call_x64_sp18_mem
    callq   flex_sp28_contains
    testl   %eax, %eax
    jne     flex_sysv_call_x64_sp_mem28
    jmp     flex_sysv_call_x64_sp8_mem
9:
    xorl    %eax, %eax
    ret

/* x86_64_sysvcc zero-frame-overhead 16-byte atomic compare-exchange leaf.
 * Entry: rdi=addr, rsi=exp_lo, rdx=exp_hi, rcx=des_lo, r8=des_hi, r9=out_ptr, [rsp+8]=out_len.
 * Eliminates MS-x64 32 B shadow space + 24 B stack-arg spills at callers (e.g. 0x6b7290).
 */
.global flex_sysv_cmpxchg16b_out
.def flex_sysv_cmpxchg16b_out; .scl 2; .type 32; .endef
flex_sysv_cmpxchg16b_out:
    cmpq    $0x1000, %rdi
    jb      2f
    testb   $15, %dil
    jne     2f
    pushq   %rbx
    movq    %rsi, %rax              /* exp_lo */
    movq    %rcx, %rbx              /* des_lo */
    movq    %r8, %rcx               /* des_hi */
    lock cmpxchg16b (%rdi)
    sete    %r8b
    movzbl  %r8b, %r8d
    testq   %r9, %r9
    je      1f
    cmpq    $2, 16(%rsp)            /* out_len (retaddr + push rbx) */
    jb      1f
    movq    %rax, (%r9)
    movq    %rdx, 8(%r9)
1:
    movl    %r8d, %eax
    popq    %rbx
    ret
2:
    testq   %r9, %r9
    je      3f
    cmpq    $2, 8(%rsp)
    jb      3f
    xorl    %eax, %eax
    movq    %rax, (%r9)
    movq    %rax, 8(%r9)
3:
    xorl    %eax, %eax
    ret

/* Zero-frame, zero-SSE x86_64_sysvcc drop-in for f_sub_1406c3a40 (memset, 2,792 callers).
 * Entry: rdi=&mem, rsi=dst, rdx=val, rcx=count.
 * Preserves exact Win11 Mem shadow contract:
 *   mem->xmm0 (+0x30) = pat64, mem->xmm0_hi (+0x08) = pat64,
 *   mem->rdx  (+0x18) = (count >= 64 && !(bit2 && count >= 800) && tail_len >= 64)
 *                       ? (dst + count - 16) : pat64.
 * Returns dst in rax. Uses only volatile SysV GPRs (0 pushes, 0 stack bytes).
 */
.global flex_memset_6c3a40
.def flex_memset_6c3a40; .scl 2; .type 32; .endef
flex_memset_6c3a40:
    movzbq  %dl, %rax
    movabsq $0x0101010101010101, %r8
    imulq   %r8, %rax               /* rax = pat64 */
    movq    %rax, 0x30(%rdi)        /* mem->xmm0 */
    movq    %rax, 0x08(%rdi)        /* mem->xmm0_hi */
    movq    %rax, 0x18(%rdi)        /* mem->rdx = pat64 (default) */
    movq    %rsi, %r9               /* r9 = dst (saved for return) */
    cmpq    $64, %rcx
    jae     .Lms_big
    cmpq    $16, %rcx
    jae     .Lms_16_63
    cmpq    $4, %rcx
    jae     .Lms_4_15
    testq   %rcx, %rcx
    je      .Lms_ret
    movb    %al, (%rsi)
    cmpq    $1, %rcx
    je      .Lms_ret
    movw    %ax, -2(%rsi,%rcx)
.Lms_ret:
    movq    %r9, %rax
    ret
.Lms_4_15:
    leaq    -4(%rsi,%rcx), %r8      /* dst + n - 4 */
    movl    %eax, (%rsi)
    movl    %ecx, %edx
    andl    $8, %edx
    shrl    $1, %edx                /* (n & 8) >> 1 = 0 or 4 */
    movl    %eax, (%r8)
    movl    %eax, (%rsi,%rdx)
    negq    %rdx
    movl    %eax, (%r8,%rdx)
    movq    %r9, %rax
    ret
.Lms_16_63:
    movq    %rsi, %r10
    movq    %rcx, %r11
.Lms_tail_16_63:
    leaq    -16(%r10,%r11), %r8     /* v6 + v7 - 16 */
    movq    %rax, (%r10)
    movq    %rax, 8(%r10)
    movl    %r11d, %edx
    andl    $32, %edx
    shrl    $1, %edx                /* (v7 & 32) >> 1 = 0 or 16 */
    movq    %rax, (%r8)
    movq    %rax, 8(%r8)
    movq    %rax, (%r10,%rdx)
    movq    %rax, 8(%r10,%rdx)
    negq    %rdx
    movq    %rax, (%r8,%rdx)
    movq    %rax, 8(%r8,%rdx)
    movq    %r9, %rax
    ret
.Lms_big:
    cmpq    $800, %rcx
    jb      .Lms_64_loop_chk
    movq    g_flex_image_base(%rip), %r8
    testb   $2, 0xe0a6c0(%r8)
    je      .Lms_64_loop_chk
    movq    %rsi, %rdi
    cld
    testb   $1, 0xe0a6c0(%r8)
    je      .Lms_big_qword
    rep     stosb
    movq    %r9, %rax
    ret
.Lms_big_qword:
    movq    %rcx, %r11
    shrq    $3, %rcx
    rep     stosq
    movl    %r11d, %ecx
    andl    $7, %ecx
    rep     stosb
    movq    %r9, %rax
    ret
.Lms_64_loop_chk:
    movq    %rax, (%rsi)
    movq    %rax, 8(%rsi)
    leaq    16(%rsi), %r10
    andq    $-16, %r10              /* v8 = (dst + 16) & ~15 */
    leaq    (%rsi,%rcx), %r11
    subq    %r10, %r11              /* v9 = dst + n - v8 */
    cmpq    $64, %r11
    jb      .Lms_tail_16_63
    leaq    -16(%r10,%r11), %r8     /* v11 = dst + n - 16 */
    movq    %r8, 0x18(%rdi)         /* exact Win11 mem->rdx = v11 */
    movq    %r10, %rdi
    movq    %r11, %rcx
    shrq    $3, %rcx
    cld
    rep     stosq
    movl    %r11d, %ecx
    andl    $7, %ecx
    rep     stosb
    movq    %r9, %rax
    ret

/* Zero-frame, zero-Mem-arg x86_64_sysvcc memset for callers that do not observe mem.{xmm0,rdx}.
 * Entry: rdi=dst, rsi=val, rdx=count. Returns dst in rax.
 */
.global flex_memset_6c3a40_nomem
.def flex_memset_6c3a40_nomem; .scl 2; .type 32; .endef
flex_memset_6c3a40_nomem:
    movq    %rdx, %rcx              /* rcx = count */
    movzbq  %sil, %rax
    movabsq $0x0101010101010101, %r8
    imulq   %r8, %rax               /* rax = pat64 */
    movq    %rdi, %rsi              /* rsi = dst */
    movq    %rdi, %r9               /* r9 = dst (saved for return) */
    cmpq    $64, %rcx
    jae     .Lms_nm_big
    cmpq    $16, %rcx
    jae     .Lms_16_63
    cmpq    $4, %rcx
    jae     .Lms_4_15
    testq   %rcx, %rcx
    je      .Lms_ret
    movb    %al, (%rsi)
    cmpq    $1, %rcx
    je      .Lms_ret
    movw    %ax, -2(%rsi,%rcx)
    movq    %r9, %rax
    ret
.Lms_nm_big:
    cmpq    $800, %rcx
    jb      .Lms_nm_64_loop_chk
    movq    g_flex_image_base(%rip), %r8
    testb   $2, 0xe0a6c0(%r8)
    jne     .Lms_big_rep
.Lms_nm_64_loop_chk:
    movq    %rax, (%rsi)
    movq    %rax, 8(%rsi)
    leaq    16(%rsi), %r10
    andq    $-16, %r10
    leaq    (%rsi,%rcx), %r11
    subq    %r10, %r11
    cmpq    $64, %r11
    jb      .Lms_tail_16_63
    movq    %r10, %rdi
    movq    %r11, %rcx
    shrq    $3, %rcx
    cld
    rep     stosq
    movl    %r11d, %ecx
    andl    $7, %ecx
    rep     stosb
    movq    %r9, %rax
    ret
.Lms_big_rep:
    movq    %rsi, %rdi
    cld
    testb   $1, 0xe0a6c0(%r8)
    je      .Lms_big_qword
    rep     stosb
    movq    %r9, %rax
    ret

/* Caller-frame-bounded SP-tier bridge dispatchers (10-byte `push $rva; jmp common` thunks).
 * Entry (x86_64_sysvcc): rdi=&mem, rsi=a0, rdx=a1, rcx=a2, r8=a3.
 * Skips `g_flex_sp28_rvas` binary search and saves 144-224 B of kernel stack per call.
 */
.global flex_sp0_rva_common
.def flex_sp0_rva_common; .scl 2; .type 32; .endef
flex_sp0_rva_common:
    popq    %rdi
    addq    g_flex_image_base(%rip), %rdi
    jmp     flex_sysv_call_x64_sp0

.global flex_sp8_rva_common
.def flex_sp8_rva_common; .scl 2; .type 32; .endef
flex_sp8_rva_common:
    popq    %r10
    addq    g_flex_image_base(%rip), %r10
    movq    (%rdi), %r9
    movq    %r10, %rdi
    jmp     flex_sysv_call_x64_sp8

.global flex_sp14_rva_common
.def flex_sp14_rva_common; .scl 2; .type 32; .endef
flex_sp14_rva_common:
    popq    %r10
    addq    g_flex_image_base(%rip), %r10
    movq    (%rdi), %r9
    movq    %r10, %rdi
    jmp     flex_sysv_call_x64_sp14

.global flex_sp0m_rva_common
.def flex_sp0m_rva_common; .scl 2; .type 32; .endef
flex_sp0m_rva_common:
    popq    %r10
    addq    g_flex_image_base(%rip), %r10
    movq    %rdi, %r9
    movq    %r10, %rdi
    jmp     flex_sysv_call_x64_sp0_mem

.global flex_sp8m_rva_common
.def flex_sp8m_rva_common; .scl 2; .type 32; .endef
flex_sp8m_rva_common:
    popq    %r10
    addq    g_flex_image_base(%rip), %r10
    movq    %rdi, %r9
    movq    %r10, %rdi
    jmp     flex_sysv_call_x64_sp8_mem

.global flex_sp14m_rva_common
.def flex_sp14m_rva_common; .scl 2; .type 32; .endef
flex_sp14m_rva_common:
    popq    %r10
    addq    g_flex_image_base(%rip), %r10
    movq    %rdi, %r9
    movq    %r10, %rdi
    jmp     flex_sysv_call_x64_sp14_mem

/* Caller-frame-bounded indirect dispatch via `mem.rax` (e.g. `_guard_dispatch_icall` `0x6b77f0`).
 * Performs Win11 CFG bitmap validation (`GuardCfgBitmap` @ `nt_base + 0x12018b8`,
 * including non-16B `r10|1` pair check and fail tail-call to `0x6b7740`), while also
 * allowing targets in our appended `.btext` payload range `[nt_base + 0x1600000, nt_base + SizeOfImage)`.
 * Entry (x86_64_sysvcc): rdi=&mem, rsi=a0, rdx=a1, rcx=a2, r8=a3.
 */
.macro flex_cfg_check_rax
    movq    g_flex_image_base(%rip), %r10
    movq    %rax, %r11
    subq    %r10, %r11
    cmpq    $0x1600000, %r11
    jb      10f
    pushq   %rdx
    movslq  0x3c(%r10), %rdx
    movl    0x50(%r10, %rdx), %edx
    cmpq    %rdx, %r11
    popq    %rdx
    jb      30f
10:
    testq   %rax, %rax
    jge     .Lflex_cfg_fail
    movq    0x12018b8(%r10), %r11
    testq   %r11, %r11
    je      30f
    movq    %rax, %r10
    shrq    $9, %r10
    movq    (%r11, %r10, 8), %r11
    movq    %rax, %r10
    shrq    $3, %r10
    testb   $0x0f, %al
    jne     20f
    btq     %r10, %r11
    jae     .Lflex_cfg_fail
    jmp     30f
20:
    btrq    $0, %r10
    btq     %r10, %r11
    jae     .Lflex_cfg_fail
    orq     $1, %r10
    btq     %r10, %r11
    jae     .Lflex_cfg_fail
30:
    lfence
.endm

.Lflex_cfg_fail:
    movq    %rax, %rcx
    movq    g_flex_image_base(%rip), %r10
    addq    $0x6b7740, %r10
    jmpq    *%r10

.global flex_icall_rax_sp0
.def flex_icall_rax_sp0; .scl 2; .type 32; .endef
flex_icall_rax_sp0:
    movq    0x10(%rdi), %rax
    flex_cfg_check_rax
    movq    %rax, %rdi
    jmp     flex_sysv_call_x64_sp0

.global flex_icall_rax_sp8
.def flex_icall_rax_sp8; .scl 2; .type 32; .endef
flex_icall_rax_sp8:
    movq    0x10(%rdi), %rax
    movq    0x00(%rdi), %r9
    flex_cfg_check_rax
    movq    %rax, %rdi
    jmp     flex_sysv_call_x64_sp8

.global flex_icall_rax_sp14
.def flex_icall_rax_sp14; .scl 2; .type 32; .endef
flex_icall_rax_sp14:
    movq    0x10(%rdi), %rax
    movq    0x00(%rdi), %r9
    flex_cfg_check_rax
    movq    %rax, %rdi
    jmp     flex_sysv_call_x64_sp14

/* Win64 MS-x64 callable CFG target validator for pure-Blood dynamic indirect calls (`Hal.cfg_check`).
 * Entry (MS-x64): rcx = target fn_ptr. Validates against GuardCfgBitmap / .btext payload range,
 * executes `lfence`, and tail-jumps to `_guard_icall_bugcheck` (`nt_base + 0x6b7740`) on violation.
 */
.global hal_flex_cfg_check
.def hal_flex_cfg_check; .scl 2; .type 32; .endef
hal_flex_cfg_check:
    movq    %rcx, %rax
    flex_cfg_check_rax
    ret

/* Direct zero-hop indirect dispatch via `mem.rax` for `s2`/`s16`/`s24`/`lkf_big` callers
 * that cannot use fixed `sp0`/`sp8`/`sp14` tiers (replaces `f_sub_1406b77f0 -> fear_dispatch`).
 */
.global flex_icall_rax_sp
.def flex_icall_rax_sp; .scl 2; .type 32; .endef
flex_icall_rax_sp:
    movq    0x10(%rdi), %rax
    movq    0x00(%rdi), %r9
    flex_cfg_check_rax
    movq    %rax, %rdi
    jmp     flex_sysv_call_x64_sp

/* Zero-shadow-space x86_64_sysvcc shims for Blood trap/gs_base helpers so
 * internal sysvcc callers drop 32 B of dead MS-x64 shadow space per frame.
 */
.global flex_sysv_trap_integer_overflow
.def flex_sysv_trap_integer_overflow; .scl 2; .type 32; .endef
flex_sysv_trap_integer_overflow:
    movq    %rdi, %rcx
    subq    $0x28, %rsp
    callq   __blood_trap_integer_overflow
    addq    $0x28, %rsp
    ret

.global flex_sysv_read_gs_base
.def flex_sysv_read_gs_base; .scl 2; .type 32; .endef
flex_sysv_read_gs_base:
    subq    $0x28, %rsp
    callq   hal_read_gs_base
    addq    $0x28, %rsp
    ret

/* Zero-frame, page-boundary-guarded incoming stack-arg readers (`x86_64_sysvcc`).
 * Entry: rdi=old_sp (caller's mem.sp at entry), rsi=byte offset (0 or >= 40, <= 1024).
 * Lets `_hoist_sargs_from_lkf_ir` eliminate `flex_lkf_enter*` and 48..128 B of dead
 * top-of-frame slack across ~3,200 `sargs`/`sargs16` functions.
 */
.macro FLEX_SARG_LD name, width, load_ins, max_page_off
.global \name
.def \name; .scl 2; .type 32; .endef
\name:
    cmpq    $0x1000, %rdi
    jb      1f
    leaq    (%rdi, %rsi), %rdx
    cmpq    %rdi, %rdx
    jb      1f
    movl    %edi, %eax
    andl    $0xfff, %eax
    addl    %esi, %eax
    cmpl    $\max_page_off, %eax
    jbe     2f
    movq    %gs:0x188, %rax
    testq   %rax, %rax
    je      2f
    cmpq    0x30(%rax), %rdi
    jb      2f
    movq    0x38(%rax), %rax
    cmpq    %rax, %rdi
    jae     2f
    leaq    \width(%rdx), %rcx
    cmpq    %rdx, %rcx
    jb      1f
    cmpq    %rax, %rcx
    ja      1f
2:
    \load_ins
    ret
1:
    xorl    %eax, %eax
    ret
.endmacro

FLEX_SARG_LD flex_sarg_ld8,  1, "movzbq  (%rdx), %rax", 0xfff
FLEX_SARG_LD flex_sarg_ld16, 2, "movzwq  (%rdx), %rax", 0xffe
FLEX_SARG_LD flex_sarg_ld32, 4, "movl    (%rdx), %eax", 0xffc
FLEX_SARG_LD flex_sarg_ld64, 8, "movq    (%rdx), %rax", 0xff8

/* Hardware x86-64 div/idiv helpers for `__try` scopes (`x86_64_sysvcc`).
 * Raises real architectural `#DE` on divide-by-zero or signed overflow so
 * Win64 SEH catchpads/cleanuppads handle `STATUS_INTEGER_DIVIDE_BY_ZERO` /
 * `STATUS_INTEGER_OVERFLOW` faithfully instead of returning 0.
 */
.macro FLEX_SEH_DIV_FN name, body
.global \name
.def \name; .scl 2; .type 32; .endef
\name:
    \body
    ret
.endmacro

FLEX_SEH_DIV_FN flex_seh_div64_u,  "movq %rdi, %rax; xorl %edx, %edx; divq %rsi"
FLEX_SEH_DIV_FN flex_seh_rem64_u,  "movq %rdi, %rax; xorl %edx, %edx; divq %rsi; movq %rdx, %rax"
FLEX_SEH_DIV_FN flex_seh_div64_s,  "movq %rdi, %rax; cqto; idivq %rsi"
FLEX_SEH_DIV_FN flex_seh_rem64_s,  "movq %rdi, %rax; cqto; idivq %rsi; movq %rdx, %rax"
FLEX_SEH_DIV_FN flex_seh_div128_u, "movq %rdx, %rcx; movq %rdi, %rdx; movq %rsi, %rax; divq %rcx"
FLEX_SEH_DIV_FN flex_seh_rem128_u, "movq %rdx, %rcx; movq %rdi, %rdx; movq %rsi, %rax; divq %rcx; movq %rdx, %rax"
FLEX_SEH_DIV_FN flex_seh_div128_s, "movq %rdx, %rcx; movq %rdi, %rdx; movq %rsi, %rax; idivq %rcx"
FLEX_SEH_DIV_FN flex_seh_rem128_s, "movq %rdx, %rcx; movq %rdi, %rdx; movq %rsi, %rax; idivq %rcx; movq %rdx, %rax"

/* MSVC x64 ABI float-use marker referenced by LLVM for real SSE2 FP conversions
 * (cvtps2pd / cvtdq2ps / cvtdq2pd). Read-only to keep .data minimal.
 */
.section .rdata,"dr"
.p2align 2
.global _fltused
.def _fltused; .scl 2; .type 0; .endef
_fltused:
    .long 0x9875
.text
