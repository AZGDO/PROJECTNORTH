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
