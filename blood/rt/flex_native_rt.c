/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Wave 3 Freestanding Native Ring-0 x86-64 Runtime for `flex --native-x64`
 * drop-in `winload.efi`-bootable PE32+ `ntoskrnl_blood.exe`.
 *
 * Design guarantees:
 * - 100% self-contained freestanding MS-x64 Ring-0 C (ZERO libc, ZERO hal_x64.c,
 *   ZERO software window lookup table, ZERO gs:[0x58] TLS, ZERO g_flex_kstack_mask).
 * - Direct 1-instruction hardware CR3 loads/stores and real hardware atomics.
 * - Zero SSE/AVX register usage (safe at any IRQL and inside interrupt handlers).
 * - KASLR-safe via single DIR64-relocated `g_flex_image_base`.
 * - Bidirectional MS-x64 native call bridge (`flex_native_call_x64`) for external
 *   Microsoft `.sys` callbacks and non-Blood original `ntoskrnl` functions.
 * - Compiled with:
 *     clang --target=x86_64-unknown-windows-msvc -ffreestanding -fno-stack-protector
 *           -mno-red-zone -march=x86-64 -mno-avx -mno-sse -fno-builtin -O2
 *           -Wall -Wextra -Werror -c flex_native_rt.c
 */
#include "flex_native_rt.h"

#define FLEX_EXPORT __attribute__((dllexport, used))

/* ---------- Exported KASLR & Diagnostic Globals ---------- */

/* Patched automatically by a single PE32+ DIR64 relocation in `.reloc`
 * whenever `winload.efi` or `PROJECTNORTH` loads `ntoskrnl_blood.exe` at any
 * randomized KASLR virtual base.
 */
FLEX_EXPORT volatile uint64_t g_flex_image_base = 0x140000000ULL;
FLEX_EXPORT volatile uint64_t g_flex_native_trap_count = 0ULL;
FLEX_EXPORT volatile uint64_t g_flex_native_last_trap_kind = 0ULL;
FLEX_EXPORT volatile const FlexNativeP0Hooks *g_flex_native_p0_hooks = NULL;

/* ---------- KASLR Image Base & Stack-Local Re-Entrant Frame ---------- */

FLEX_EXPORT uint64_t flex_native_image_base(void) {
    return g_flex_image_base;
}

/* Returns 16-byte aligned top of a caller-allocated stack-local `[u64]` slice
 * (`buf + len`, leaving 128 bytes of MS-x64 shadow/arg headroom above `sp`).
 * Matches Blood 0.0.19 slice lowering: `fn native_frame_top(mut frame: [u64]) -> u64`.
 * 100% thread-, SMP-, and IRQ-reentrant (zero shared locks or global pools).
 */
FLEX_EXPORT uint64_t flex_native_frame_top(uint64_t *buf, uint64_t len) {
    if (buf == NULL || len <= 16u) {
        return (uint64_t)((uintptr_t)buf | 8ULL);
    }
    /* MS-x64 ABI invariant: on function entry, RSP % 16 == 8 (post-call retaddr slot).
     * Returning 16n + 0 misaligns MSVC `movaps`/`movdqa` frame slots by 8 bytes
     * (e.g. sub_140c2ac10 -> VslQuerySecureDevice+0x104f `movaps (%rdi), %xmm0`).
     */
    uintptr_t top = (uintptr_t)(buf + len) - 120u;
    return (uint64_t)(((top - 8u) & ~0xFULL) + 8u);
}

/* ---------- Direct 1-Instruction Hardware CR3 Memory Access ---------- */

#define FLEX_DEFINE_LOAD_STORE(bits, ty)                                         \
    FLEX_EXPORT ty flex_native_load_u##bits(uint64_t addr) {                     \
        return *(const volatile ty *)(uintptr_t)addr;                            \
    }                                                                            \
    FLEX_EXPORT void flex_native_store_u##bits(uint64_t addr, ty val) {          \
        *(volatile ty *)(uintptr_t)addr = val;                                   \
    }                                                                            \
    ty hal_flex_load_u##bits(uint64_t addr) {                                    \
        return *(const volatile ty *)(uintptr_t)addr;                            \
    }                                                                            \
    void hal_flex_store_u##bits(uint64_t addr, ty val) {                         \
        *(volatile ty *)(uintptr_t)addr = val;                                   \
    }

FLEX_DEFINE_LOAD_STORE(8,  uint8_t)
FLEX_DEFINE_LOAD_STORE(16, uint16_t)
FLEX_DEFINE_LOAD_STORE(32, uint32_t)
FLEX_DEFINE_LOAD_STORE(64, uint64_t)
#undef FLEX_DEFINE_LOAD_STORE

/* ---------- Bidirectional Native MS-x64 Indirect Call Bridge ---------- */

typedef uint64_t (*FlexNativeTargetFn)(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7
);

typedef uint64_t (*FlexNativeTargetFn28)(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15,
    uint64_t a16, uint64_t a17, uint64_t a18, uint64_t a19,
    uint64_t a20, uint64_t a21, uint64_t a22, uint64_t a23,
    uint64_t a24, uint64_t a25, uint64_t a26, uint64_t a27
);

FLEX_EXPORT uint64_t flex_native_call_x64(
    uint64_t target_va,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7
) {
    if (__builtin_expect(target_va < 0x1000ULL, 0)) {
        return 0u;
    }
    return ((FlexNativeTargetFn)(uintptr_t)target_va)(a0, a1, a2, a3, a4, a5, a6, a7);
}

/* Forward MS-x64 args a0..a27 (24 stack args at [sp+0x28 .. sp+0xe0]).
 * Covers every safe-caller -> bridge call in Win11 26H2 ntoskrnl.exe
 * (including sub_14037bccc -> sub_14037bd50 a15/a16, sub_1408050f0 a15,
 * EtwEnableTrace a17, sub_140b71fa8 a25, and sub_140c63194 a27).
 */
FLEX_EXPORT uint64_t flex_native_call_x64_sp(
    uint64_t target_va,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t sp
) {
    if (__builtin_expect(target_va < 0x1000ULL, 0)) {
        return 0u;
    }
    if (__builtin_expect(sp == 0u, 0)) {
        return ((FlexNativeTargetFn28)(uintptr_t)target_va)(
            a0, a1, a2, a3,
            0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
            0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
        );
    }
    const volatile uint64_t *s = (const volatile uint64_t *)(uintptr_t)(sp + 40u);
    return ((FlexNativeTargetFn28)(uintptr_t)target_va)(
        a0, a1, a2, a3,
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15],
        s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]
    );
}

/* ---------- Direct Hardware GS-Segment Access (Preemption/SMP-Safe) ---------- */

FLEX_EXPORT uint8_t flex_native_gs_load_u8(uint64_t off) {
    uint8_t v;
    __asm__ volatile("movb %%gs:(%1), %0" : "=q"(v) : "r"(off) : "memory");
    return v;
}

FLEX_EXPORT uint16_t flex_native_gs_load_u16(uint64_t off) {
    uint16_t v;
    __asm__ volatile("movw %%gs:(%1), %0" : "=r"(v) : "r"(off) : "memory");
    return v;
}

FLEX_EXPORT uint32_t flex_native_gs_load_u32(uint64_t off) {
    uint32_t v;
    __asm__ volatile("movl %%gs:(%1), %0" : "=r"(v) : "r"(off) : "memory");
    return v;
}

FLEX_EXPORT uint64_t flex_native_gs_load_u64(uint64_t off) {
    uint64_t v;
    __asm__ volatile("movq %%gs:(%1), %0" : "=r"(v) : "r"(off) : "memory");
    return v;
}

FLEX_EXPORT void flex_native_gs_store_u8(uint64_t off, uint8_t val) {
    __asm__ volatile("movb %1, %%gs:(%0)" : : "r"(off), "q"(val) : "memory");
}

FLEX_EXPORT void flex_native_gs_store_u16(uint64_t off, uint16_t val) {
    __asm__ volatile("movw %1, %%gs:(%0)" : : "r"(off), "r"(val) : "memory");
}

FLEX_EXPORT void flex_native_gs_store_u32(uint64_t off, uint32_t val) {
    __asm__ volatile("movl %1, %%gs:(%0)" : : "r"(off), "r"(val) : "memory");
}

FLEX_EXPORT void flex_native_gs_store_u64(uint64_t off, uint64_t val) {
    __asm__ volatile("movq %1, %%gs:(%0)" : : "r"(off), "r"(val) : "memory");
}

FLEX_EXPORT uint64_t flex_native_buf_ptr(const uint64_t *buf, uint64_t len) {
    (void)len;
    return (uint64_t)(uintptr_t)buf;
}

/* ---------- Direct Hardware SMP Atomics (SEQ_CST / LOCK-prefixed) ---------- */

#define FLEX_DEFINE_ATOMICS(bits, ty)                                            \
    ty hal_flex_cmpxchg_u##bits(uint64_t addr, ty expected, ty desired) {        \
        __atomic_compare_exchange_n((volatile ty *)(uintptr_t)addr, &expected,   \
                                    desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); \
        return expected;                                                         \
    }                                                                            \
    ty hal_flex_xadd_u##bits(uint64_t addr, ty val) {                            \
        return __atomic_fetch_add((volatile ty *)(uintptr_t)addr, val,           \
                                  __ATOMIC_SEQ_CST);                             \
    }                                                                            \
    ty hal_flex_xchg_u##bits(uint64_t addr, ty val) {                            \
        return __atomic_exchange_n((volatile ty *)(uintptr_t)addr, val,          \
                                   __ATOMIC_SEQ_CST);                            \
    }                                                                            \
    ty hal_flex_lock_rmw_u##bits(uint32_t op, uint64_t addr, ty val) {           \
        volatile ty *p = (volatile ty *)(uintptr_t)addr;                         \
        switch (op) {                                                            \
            case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);        \
            case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);        \
            case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);        \
            case 3u: return __atomic_fetch_or(p,  val, __ATOMIC_SEQ_CST);        \
            case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);        \
            default: return (ty)0u;                                              \
        }                                                                        \
    }

FLEX_DEFINE_ATOMICS(8,  uint8_t)
FLEX_DEFINE_ATOMICS(16, uint16_t)
FLEX_DEFINE_ATOMICS(32, uint32_t)
FLEX_DEFINE_ATOMICS(64, uint64_t)
#undef FLEX_DEFINE_ATOMICS

static inline uint64_t native_bt_word_offset(uint64_t bit, uint32_t shift) {
    int64_t sbit = (int64_t)bit;
    if (sbit >= 0) {
        return (uint64_t)sbit >> shift;
    }
    /* Portable floor division by 2^shift without signed right-shift UB. */
    return (uint64_t)(-1LL - (int64_t)((~(uint64_t)sbit) >> shift));
}

#define FLEX_DEFINE_LOCK_BT(bits, ty, shift_bits, shift_bytes, mask_bits)        \
    uint64_t hal_flex_lock_bt_u##bits(uint32_t op, uint64_t addr, uint64_t bit) {\
        uint64_t w_off = native_bt_word_offset(bit, (shift_bits));               \
        volatile ty *p = (volatile ty *)(uintptr_t)(addr + (w_off << (shift_bytes))); \
        ty mask = (ty)(((ty)1u) << (bit & (mask_bits)));                         \
        ty old;                                                                  \
        switch (op) {                                                            \
            case 0u: old = __atomic_fetch_or(p, mask, __ATOMIC_SEQ_CST); break;  \
            case 1u: old = __atomic_fetch_and(p, (ty)(~mask), __ATOMIC_SEQ_CST); break; \
            case 2u: old = __atomic_fetch_xor(p, mask, __ATOMIC_SEQ_CST); break; \
            default: return 0u;                                                  \
        }                                                                        \
        return ((old & mask) != 0u) ? 1u : 0u;                                   \
    }

FLEX_DEFINE_LOCK_BT(16, uint16_t, 4u, 1u, 15u)
FLEX_DEFINE_LOCK_BT(32, uint32_t, 5u, 2u, 31u)
FLEX_DEFINE_LOCK_BT(64, uint64_t, 6u, 3u, 63u)
#undef FLEX_DEFINE_LOCK_BT

void hal_flex_mfence(void) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

/* Stack-local IRQ/SMP-reentrant lock cmpxchg16b (zero CPUID overhead; prefer this
 * over legacy hal_flex_cmpxchg16b + old_lo/old_hi).
 * Matches Blood `mut out: [u64]` slice lowering (`out_ptr[0]=old_lo, out_ptr[1]=old_hi`).
 */
FLEX_EXPORT uint64_t flex_native_cmpxchg16b_out(
    uint64_t addr,
    uint64_t exp_lo,
    uint64_t exp_hi,
    uint64_t des_lo,
    uint64_t des_hi,
    uint64_t *out_ptr,
    uint64_t out_len
) {
    if (__builtin_expect(addr < 0x1000ULL || (addr & 15ULL) != 0ULL, 0)) {
        if (out_ptr != NULL && out_len >= 2u) {
            out_ptr[0] = 0u;
            out_ptr[1] = 0u;
        }
        return 0u;
    }
    uint64_t old_lo = exp_lo;
    uint64_t old_hi = exp_hi;
    uint64_t ok_reg = des_hi;
    __asm__ volatile(
        "pushq %%rbx\n\t"
        "movq %[dlo], %%rbx\n\t"
        "lock cmpxchg16b (%[ptr])\n\t"
        "popq %%rbx\n\t"
        "sete %%cl\n\t"
        "movzbl %%cl, %%ecx"
        : "+a"(old_lo), "+d"(old_hi), "+c"(ok_reg)
        : [ptr] "S"(addr), [dlo] "D"(des_lo)
        : "memory", "cc"
    );
    if (out_ptr != NULL && out_len >= 2u) {
        out_ptr[0] = old_lo;
        out_ptr[1] = old_hi;
    }
    return ok_reg;
}

typedef struct __attribute__((aligned(64))) NativeC16bSlot {
    uint64_t old_lo;
    uint64_t old_hi;
} NativeC16bSlot;

#define NATIVE_MAX_CPU_SLOTS 64u
static NativeC16bSlot g_native_c16b_slots[NATIVE_MAX_CPU_SLOTS];

static inline uint32_t native_apic_slot(void) {
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1u), "c"(0u));
    (void)a; (void)c; (void)d;
    return (b >> 24) & (NATIVE_MAX_CPU_SLOTS - 1u);
}

uint64_t hal_flex_cmpxchg16b(uint64_t addr, uint64_t exp_lo, uint64_t exp_hi, uint64_t des_lo, uint64_t des_hi) {
    uint32_t slot = native_apic_slot();
    uint64_t out[2] = { 0u, 0u };
    uint64_t ok = flex_native_cmpxchg16b_out(addr, exp_lo, exp_hi, des_lo, des_hi, out, 2u);
    g_native_c16b_slots[slot].old_lo = out[0];
    g_native_c16b_slots[slot].old_hi = out[1];
    return ok;
}

uint64_t hal_flex_cmpxchg16b_old_lo(void) {
    return g_native_c16b_slots[native_apic_slot()].old_lo;
}

uint64_t hal_flex_cmpxchg16b_old_hi(void) {
    return g_native_c16b_slots[native_apic_slot()].old_hi;
}

/* ---------- Hardware CPUID / MSR / Control / Port / Descriptor Ops ---------- */

#define FLEX_P0_HOOKS() ((const FlexNativeP0Hooks *)g_flex_native_p0_hooks)

uint32_t hal_flex_cpuid_reg(uint32_t leaf, uint32_t subleaf, uint32_t reg) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->cpuid_reg != NULL, 0)) {
        return hk->cpuid_reg(leaf, subleaf, reg);
    }
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(leaf), "c"(subleaf));
    switch (reg) {
        case 0u: return a;
        case 1u: return b;
        case 2u: return c;
        case 3u: return d;
        default: return 0u;
    }
}

uint64_t hal_rdmsr(uint32_t msr) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->rdmsr != NULL, 0)) {
        return hk->rdmsr(msr);
    }
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

void hal_wrmsr(uint32_t msr, uint64_t val) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->wrmsr != NULL, 0)) {
        hk->wrmsr(msr, val);
        return;
    }
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFFu);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi) : "memory");
}

#define FLEX_DEFINE_READ_CR(n)                                                   \
    uint64_t hal_read_cr##n(void) {                                              \
        const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();                           \
        if (__builtin_expect(hk != NULL && hk->read_cr != NULL, 0)) {            \
            return hk->read_cr(n##u);                                            \
        }                                                                        \
        uint64_t v;                                                              \
        __asm__ volatile("mov %%cr" #n ", %0" : "=r"(v));                        \
        return v;                                                                \
    }

#define FLEX_DEFINE_WRITE_CR(n)                                                  \
    void hal_write_cr##n(uint64_t val) {                                         \
        const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();                           \
        if (__builtin_expect(hk != NULL && hk->write_cr != NULL, 0)) {           \
            hk->write_cr(n##u, val);                                             \
            return;                                                              \
        }                                                                        \
        __asm__ volatile("mov %0, %%cr" #n : : "r"(val) : "memory");             \
    }

FLEX_DEFINE_READ_CR(0)
FLEX_DEFINE_READ_CR(2)
FLEX_DEFINE_READ_CR(3)
FLEX_DEFINE_READ_CR(4)
FLEX_DEFINE_READ_CR(8)
FLEX_DEFINE_WRITE_CR(0)
FLEX_DEFINE_WRITE_CR(3)
FLEX_DEFINE_WRITE_CR(4)
FLEX_DEFINE_WRITE_CR(8)
#undef FLEX_DEFINE_READ_CR
#undef FLEX_DEFINE_WRITE_CR

uint32_t hal_flex_in(uint16_t port, uint8_t width) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->port_in != NULL, 0)) {
        return hk->port_in(port, width);
    }
    if (width == 1u) {
        uint8_t v; __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port) : "memory"); return v;
    } else if (width == 2u) {
        uint16_t v; __asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"(port) : "memory"); return v;
    } else if (width == 4u) {
        uint32_t v; __asm__ volatile("inl %1, %0" : "=a"(v) : "Nd"(port) : "memory"); return v;
    }
    return 0u;
}

void hal_flex_out(uint16_t port, uint32_t val, uint8_t width) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->port_out != NULL, 0)) {
        hk->port_out(port, val, width);
        return;
    }
    if (width == 1u) {
        uint8_t v = (uint8_t)val; __asm__ volatile("outb %0, %1" : : "a"(v), "Nd"(port) : "memory");
    } else if (width == 2u) {
        uint16_t v = (uint16_t)val; __asm__ volatile("outw %0, %1" : : "a"(v), "Nd"(port) : "memory");
    } else if (width == 4u) {
        __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port) : "memory");
    }
}

void hal_cli(void) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->cli != NULL, 0)) { hk->cli(); return; }
    __asm__ volatile("cli" : : : "memory");
}

void hal_sti(void) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->sti != NULL, 0)) { hk->sti(); return; }
    __asm__ volatile("sti" : : : "memory");
}

void hal_pause(void) {
    __asm__ volatile("pause" : : : "memory");
}

uint64_t hal_rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

uint16_t hal_read_cs(void) { uint16_t v; __asm__ volatile("mov %%cs, %0" : "=r"(v)); return v; }
uint16_t hal_read_ds(void) { uint16_t v; __asm__ volatile("mov %%ds, %0" : "=r"(v)); return v; }
uint16_t hal_read_ss(void) { uint16_t v; __asm__ volatile("mov %%ss, %0" : "=r"(v)); return v; }

uint64_t hal_read_rflags(void) {
    uint64_t v;
    __asm__ volatile("pushfq; popq %0" : "=r"(v) : : "memory");
    return v;
}

void hal_flex_lgdt(uint64_t addr) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->lgdt != NULL, 0)) { hk->lgdt(addr); return; }
    if (addr < 0x1000ULL) return;
    __asm__ volatile("lgdt (%0)" : : "r"(addr) : "memory");
}

void hal_flex_lidt(uint64_t addr) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->lidt != NULL, 0)) { hk->lidt(addr); return; }
    if (addr < 0x1000ULL) return;
    __asm__ volatile("lidt (%0)" : : "r"(addr) : "memory");
}

FLEX_EXPORT void flex_native_sgdt(uint64_t addr) {
    if (addr < 0x1000ULL) return;
    __asm__ volatile("sgdt (%0)" : : "r"(addr) : "memory");
}

FLEX_EXPORT void flex_native_sidt(uint64_t addr) {
    if (addr < 0x1000ULL) return;
    __asm__ volatile("sidt (%0)" : : "r"(addr) : "memory");
}

void hal_asm_ltr(uint16_t sel) {
    __asm__ volatile("ltr %0" : : "r"(sel) : "memory");
}

void hal_flex_invlpg(uint64_t addr) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->invlpg != NULL, 0)) { hk->invlpg(addr); return; }
    if (addr < 0x1000ULL) return;
    __asm__ volatile("invlpg (%0)" : : "r"(addr) : "memory");
}

/* Cache FSGSBASE availability once Windows enables CR4.FSGSBASE (bit 16) so
 * wrappers that genuinely read gs:/fs: execute 1-2 cycle rdgsbase/rdfsbase
 * instead of a serializing ~150-cycle rdmsr / VM-exit.
 */
static uint8_t g_flex_fsgsbase_ready = 0u;

static inline int flex_can_use_fsgsbase(void) {
    if (__builtin_expect(g_flex_fsgsbase_ready != 0u, 1)) {
        return 1;
    }
    if ((hal_flex_cpuid_reg(7u, 0u, 1u) & 1u) != 0u &&
        (hal_read_cr4() & (1ULL << 16)) != 0u) {
        g_flex_fsgsbase_ready = 1u;
        return 1;
    }
    return 0;
}

uint64_t hal_read_gs_base(void) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->rdmsr != NULL, 0)) {
        return hk->rdmsr(0xC0000101u);
    }
    if (__builtin_expect(flex_can_use_fsgsbase(), 1)) {
        uint64_t v;
        __asm__ volatile(".byte 0xf3, 0x48, 0x0f, 0xae, 0xc8" : "=a"(v)); /* rdgsbase rax */
        return v;
    }
    return hal_rdmsr(0xC0000101u);
}
void hal_write_gs_base(uint64_t val) { hal_wrmsr(0xC0000101u, val); }
uint64_t hal_read_fs_base(void) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->rdmsr != NULL, 0)) {
        return hk->rdmsr(0xC0000100u);
    }
    if (__builtin_expect(flex_can_use_fsgsbase(), 1)) {
        uint64_t v;
        __asm__ volatile(".byte 0xf3, 0x48, 0x0f, 0xae, 0xc0" : "=a"(v)); /* rdfsbase rax */
        return v;
    }
    return hal_rdmsr(0xC0000100u);
}
void hal_write_fs_base(uint64_t val) { hal_wrmsr(0xC0000100u, val); }

void hal_flex_swapgs(void) {
    const FlexNativeP0Hooks *hk = FLEX_P0_HOOKS();
    if (__builtin_expect(hk != NULL && hk->swapgs != NULL, 0)) { hk->swapgs(); return; }
    __asm__ volatile("swapgs" : : : "memory");
}

uint64_t hal_flex_xgetbv(uint32_t idx) {
    if ((hal_read_cr4() & (1ULL << 18)) == 0u) {
        return 0u;
    }
    uint32_t lo = 0u, hi = 0u;
    __asm__ volatile(".byte 0x0f, 0x01, 0xd0" : "=a"(lo), "=d"(hi) : "c"(idx));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

uint64_t hal_flex_rdrand(void) {
    if ((hal_flex_cpuid_reg(1u, 0u, 2u) & (1u << 30)) != 0u) {
        uint64_t val = 0u;
        uint8_t ok = 0u;
        for (uint32_t retry = 0u; retry < 10u; retry++) {
            __asm__ volatile(".byte 0x48, 0x0f, 0xc7, 0xf0\n\t setc %1" : "=a"(val), "=q"(ok) : : "cc");
            if (ok != 0u) return val;
        }
    }
    uint64_t z = hal_rdtsc() + 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void hal_flex_trap(uint64_t kind) {
    __atomic_add_fetch(&g_flex_native_trap_count, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_flex_native_last_trap_kind, kind, __ATOMIC_RELEASE);
}

/* Fallback stub only if legacy non-stack-local wrapper ever links against flex_native_rt.c. */
uint64_t hal_flex_kstack_enter(void) {
    uint64_t cur_rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(cur_rsp));
    return (cur_rsp - 256u) & ~0xFULL;
}

void hal_flex_kstack_leave(uint64_t sp) {
    (void)sp;
}

/* ---------- Freestanding Compiler Intrinsic Memory Helpers ----------
 * Required by `lld-link /nodefaultlib` when LLVM lowers large struct copies/zeros.
 * Uses `rep movsb`/`rep stosb` on x86-64 for >= 64 B and unaligned-safe u64 loops
 * for smaller spans. Zero SSE/AVX register usage.
 */
typedef uint64_t __attribute__((may_alias, aligned(1))) flex_u64_ua;

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
#if defined(__x86_64__)
    if (n >= 64u) {
        size_t cnt = n;
        void *d_out = d;
        const void *s_out = s;
        __asm__ volatile("rep movsb"
                         : "+D"(d_out), "+S"(s_out), "+c"(cnt)
                         :
                         : "memory");
        return dst;
    }
#endif
    while (n >= 8u) {
        *(flex_u64_ua *)d = *(const flex_u64_ua *)s;
        d += 8u; s += 8u; n -= 8u;
    }
    while (n != 0u) {
        *d++ = *s++;
        n--;
    }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0u) {
        return dst;
    }
    uintptr_t ud = (uintptr_t)d;
    uintptr_t us = (uintptr_t)s;
    /* Only take memcpy (rep movsb) when ranges are strictly disjoint. */
    if ((ud < us && (us - ud) >= n) || (ud > us && (ud - us) >= n)) {
        return memcpy(dst, src, n);
    }
    if (ud < us) {
        while (n >= 8u) {
            *(flex_u64_ua *)d = *(const flex_u64_ua *)s;
            d += 8u; s += 8u; n -= 8u;
        }
        while (n != 0u) {
            *d++ = *s++;
            n--;
        }
        return dst;
    }
    d += n;
    s += n;
    while (n >= 8u) {
        d -= 8u; s -= 8u; n -= 8u;
        *(flex_u64_ua *)d = *(const flex_u64_ua *)s;
    }
    while (n != 0u) {
        *--d = *--s;
        n--;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
#if defined(__x86_64__)
    if (n >= 64u) {
        size_t cnt = n;
        void *d_out = d;
        __asm__ volatile("rep stosb"
                         : "+D"(d_out), "+c"(cnt)
                         : "a"(b)
                         : "memory");
        return dst;
    }
#endif
    if (n >= 8u) {
        uint64_t w = (uint64_t)b * 0x0101010101010101ULL;
        while (n >= 8u) {
            *(flex_u64_ua *)d = w;
            d += 8u; n -= 8u;
        }
    }
    while (n != 0u) {
        *d++ = b;
        n--;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    while (n >= 8u && *(const flex_u64_ua *)pa == *(const flex_u64_ua *)pb) {
        pa += 8u; pb += 8u; n -= 8u;
    }
    while (n != 0u) {
        if (*pa != *pb) return (int)*pa - (int)*pb;
        pa++; pb++; n--;
    }
    return 0;
}

/* ---------- Freestanding SMP-Safe Blood Runtime Hooks & Trap Handlers ----------
 * Satisfies all Blood LLVM IR runtime declarations in standalone payload.dll
 * without pulling in rt_efi.c / libc / OS TLS.
 *
 * CRITICAL SMP INVARIANT:
 *   __blood_rt_tls[0] == 0 and __blood_arena_base == 0, so Blood's @export
 *   prologue/epilogue executes ONLY read-only checks (0 global writes, 0 false
 *   sharing across all cores!).
 */
uint32_t _tls_index = 0u;
uint64_t __blood_rt_tls[64] __attribute__((aligned(64))) = { 0u };
uint64_t __blood_arena_base = 0u;
uint64_t __blood_arena_wm = 0u;
const uint64_t __blood_arena_cap = 0u;
uint64_t __blood_export_jmp[32] = { 0u };
uint64_t __blood_trap_code = 0u;
uint8_t  __blood_buf_empty[8] __attribute__((aligned(64))) = { 0u };
const char _blame_caller_sym[] = "caller";

void __blood_export_enter(void *xframe, void *owned_arena, uint64_t wm) { (void)xframe; (void)owned_arena; (void)wm; }
void __blood_export_leave(void *xframe) { (void)xframe; }
void __blood_arena_restore(uint64_t wm) { (void)wm; }
void __blood_arena_foreign_exit(void) {}
void __blood_arena_scratch_reset(void) {}
void __blood_trap_guard_reset(void) {}
void __blood_blame(const void *a, const void *b, int32_t c) { (void)a; (void)b; (void)c; }
void __blood_rt_write_err(const void *p, uint64_t n) { (void)p; (void)n; }
void __blood_rt_write_err_escaped(const void *p, uint64_t n, const void *e) { (void)p; (void)n; (void)e; }
uint64_t __blood_rt_state_get(uint8_t k) { (void)k; return 0u; }
void __blood_rt_state_set(uint8_t k, uint64_t v) { (void)k; (void)v; }
int32_t __blood_last_trap_code(void) { return (int32_t)__blood_trap_code; }

static void __attribute__((noreturn)) native_blood_trap(uint64_t kind) {
    hal_flex_trap(kind);
    __blood_trap_code = kind;
    for (;;) {
        __asm__ volatile("ud2" : : : "memory");
    }
}

void __blood_rt_trap(uint8_t code, uint64_t detail) {
    (void)detail;
    native_blood_trap(0xB1000000ULL | (uint64_t)code);
}
void __blood_fail_report(void) { native_blood_trap(0xB0000000ULL); }
void __blood_trap_bounds(const void *p, uint64_t idx, uint64_t len) { (void)p; (void)idx; (void)len; native_blood_trap(0xB0000001ULL); }
void __blood_trap_index_out_of_bounds(const void *p, uint64_t i, uint64_t l) { (void)p; (void)i; (void)l; native_blood_trap(0xB0000005ULL); }
void __blood_trap_overflow_among(const void *p, int32_t k) { (void)p; (void)k; native_blood_trap(0xB0000012ULL); }

#define NATIVE_BLOOD_TRAP(sym, code) \
    void sym(const void *p) { (void)p; native_blood_trap(code); }

NATIVE_BLOOD_TRAP(__blood_trap_integer_overflow,            0xB0000002ULL)
NATIVE_BLOOD_TRAP(__blood_trap_division_by_zero,            0xB0000003ULL)
NATIVE_BLOOD_TRAP(__blood_trap_bounds_check,                0xB0000004ULL)
NATIVE_BLOOD_TRAP(__blood_trap_shift_out_of_bounds,         0xB0000006ULL)
NATIVE_BLOOD_TRAP(__blood_trap_shift_overflow,              0xB0000007ULL)
NATIVE_BLOOD_TRAP(__blood_trap_cast_overflow,               0xB0000008ULL)
NATIVE_BLOOD_TRAP(__blood_trap_requires_violation,          0xB0000009ULL)
NATIVE_BLOOD_TRAP(__blood_trap_ensures_violation,           0xB000000AULL)
NATIVE_BLOOD_TRAP(__blood_trap_assertion_failed,            0xB000000BULL)
NATIVE_BLOOD_TRAP(__blood_trap_assert_failed,               0xB000000CULL)
NATIVE_BLOOD_TRAP(__blood_trap_null_pointer,                0xB000000DULL)
NATIVE_BLOOD_TRAP(__blood_trap_unreachable,                 0xB000000EULL)
NATIVE_BLOOD_TRAP(__blood_trap_panic,                       0xB000000FULL)
NATIVE_BLOOD_TRAP(__blood_trap_stack_overflow,              0xB0000010ULL)
NATIVE_BLOOD_TRAP(__blood_trap_budget_exceeded,             0xB0000011ULL)
NATIVE_BLOOD_TRAP(__blood_trap_arena_out_of_memory,         0xB0000013ULL)
NATIVE_BLOOD_TRAP(__blood_trap_step_budget_exceeded,        0xB0000014ULL)
NATIVE_BLOOD_TRAP(__blood_trap_utf8_boundary,               0xB0000015ULL)
NATIVE_BLOOD_TRAP(__blood_trap_heap_budget_exceeded,        0xB0000016ULL)
NATIVE_BLOOD_TRAP(__blood_trap_callback_off_thread,         0xB0000017ULL)
NATIVE_BLOOD_TRAP(__blood_trap_host_memory_limit,           0xB0000018ULL)
NATIVE_BLOOD_TRAP(__blood_trap_host_depth_limit,            0xB0000019ULL)
NATIVE_BLOOD_TRAP(__blood_trap_buffer_copy_budget_exceeded, 0xB000001AULL)
NATIVE_BLOOD_TRAP(__blood_trap_host_step_limit,             0xB000001BULL)
NATIVE_BLOOD_TRAP(__blood_trap_empty_read,                  0xB000001CULL)
NATIVE_BLOOD_TRAP(__blood_trap_use_after_free,              0xB000001DULL)
NATIVE_BLOOD_TRAP(__blood_trap_double_free,                 0xB000001EULL)
NATIVE_BLOOD_TRAP(__blood_trap_change_under_view,           0xB000001FULL)
NATIVE_BLOOD_TRAP(__blood_trap_deadlock,                    0xB0000020ULL)

#undef NATIVE_BLOOD_TRAP
