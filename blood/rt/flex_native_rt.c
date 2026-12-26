/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Wave 3 Freestanding Native Ring-0 x86-64 Runtime for `flex --native-x64`
 * drop-in `winload.efi`-bootable PE32+ `ntoskrnl_blood.exe`.
 *
 * Design guarantees:
 * - 100% self-contained freestanding MS-x64 Ring-0 C (ZERO libc, ZERO hal_x64.c,
 *   ZERO software window lookup table, ZERO gs:[0x58] TLS, ZERO g_flex_kstack_mask).
 * - Direct 1-instruction hardware CR3 loads/stores and real hardware atomics.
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
        return (uint64_t)((uintptr_t)buf & ~0xFULL);
    }
    uintptr_t top = (uintptr_t)(buf + len) - 128u;
    return (uint64_t)(top & ~0xFULL);
}

/* ---------- Direct 1-Instruction Hardware CR3 Memory Access ---------- */

FLEX_EXPORT uint8_t flex_native_load_u8(uint64_t addr) {
    return *(const volatile uint8_t *)(uintptr_t)addr;
}

FLEX_EXPORT uint16_t flex_native_load_u16(uint64_t addr) {
    return *(const volatile uint16_t *)(uintptr_t)addr;
}

FLEX_EXPORT uint32_t flex_native_load_u32(uint64_t addr) {
    return *(const volatile uint32_t *)(uintptr_t)addr;
}

FLEX_EXPORT uint64_t flex_native_load_u64(uint64_t addr) {
    return *(const volatile uint64_t *)(uintptr_t)addr;
}

FLEX_EXPORT void flex_native_store_u8(uint64_t addr, uint8_t val) {
    *(volatile uint8_t *)(uintptr_t)addr = val;
}

FLEX_EXPORT void flex_native_store_u16(uint64_t addr, uint16_t val) {
    *(volatile uint16_t *)(uintptr_t)addr = val;
}

FLEX_EXPORT void flex_native_store_u32(uint64_t addr, uint32_t val) {
    *(volatile uint32_t *)(uintptr_t)addr = val;
}

FLEX_EXPORT void flex_native_store_u64(uint64_t addr, uint64_t val) {
    *(volatile uint64_t *)(uintptr_t)addr = val;
}

/* Legacy `hal_flex_load/store` aliases (direct hardware CR3 pointers, zero window lookup). */
uint8_t  hal_flex_load_u8(uint64_t addr)  { return *(const volatile uint8_t  *)(uintptr_t)addr; }
uint16_t hal_flex_load_u16(uint64_t addr) { return *(const volatile uint16_t *)(uintptr_t)addr; }
uint32_t hal_flex_load_u32(uint64_t addr) { return *(const volatile uint32_t *)(uintptr_t)addr; }
uint64_t hal_flex_load_u64(uint64_t addr) { return *(const volatile uint64_t *)(uintptr_t)addr; }
void hal_flex_store_u8(uint64_t addr, uint8_t val)   { *(volatile uint8_t  *)(uintptr_t)addr = val; }
void hal_flex_store_u16(uint64_t addr, uint16_t val) { *(volatile uint16_t *)(uintptr_t)addr = val; }
void hal_flex_store_u32(uint64_t addr, uint32_t val) { *(volatile uint32_t *)(uintptr_t)addr = val; }
void hal_flex_store_u64(uint64_t addr, uint64_t val) { *(volatile uint64_t *)(uintptr_t)addr = val; }

/* ---------- Bidirectional Native MS-x64 Indirect Call Bridge ---------- */

typedef uint64_t (*FlexNativeTargetFn)(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7
);

FLEX_EXPORT uint64_t flex_native_call_x64(
    uint64_t target_va,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7
) {
    if (target_va < 0x1000ULL) {
        return 0u;
    }
    FlexNativeTargetFn fn = (FlexNativeTargetFn)(uintptr_t)target_va;
    return fn(a0, a1, a2, a3, a4, a5, a6, a7);
}

/* ---------- Direct Hardware SMP Atomics ---------- */

uint8_t hal_flex_cmpxchg_u8(uint64_t addr, uint8_t expected, uint8_t desired) {
    __atomic_compare_exchange_n((volatile uint8_t *)(uintptr_t)addr, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

uint16_t hal_flex_cmpxchg_u16(uint64_t addr, uint16_t expected, uint16_t desired) {
    __atomic_compare_exchange_n((volatile uint16_t *)(uintptr_t)addr, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

uint32_t hal_flex_cmpxchg_u32(uint64_t addr, uint32_t expected, uint32_t desired) {
    __atomic_compare_exchange_n((volatile uint32_t *)(uintptr_t)addr, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

uint64_t hal_flex_cmpxchg_u64(uint64_t addr, uint64_t expected, uint64_t desired) {
    __atomic_compare_exchange_n((volatile uint64_t *)(uintptr_t)addr, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

uint8_t hal_flex_xadd_u8(uint64_t addr, uint8_t val) {
    return __atomic_fetch_add((volatile uint8_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
}

uint16_t hal_flex_xadd_u16(uint64_t addr, uint16_t val) {
    return __atomic_fetch_add((volatile uint16_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
}

uint32_t hal_flex_xadd_u32(uint64_t addr, uint32_t val) {
    return __atomic_fetch_add((volatile uint32_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
}

uint64_t hal_flex_xadd_u64(uint64_t addr, uint64_t val) {
    return __atomic_fetch_add((volatile uint64_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
}

uint8_t hal_flex_xchg_u8(uint64_t addr, uint8_t val) {
    return __atomic_exchange_n((volatile uint8_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
}

uint16_t hal_flex_xchg_u16(uint64_t addr, uint16_t val) {
    return __atomic_exchange_n((volatile uint16_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
}

uint32_t hal_flex_xchg_u32(uint64_t addr, uint32_t val) {
    return __atomic_exchange_n((volatile uint32_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
}

uint64_t hal_flex_xchg_u64(uint64_t addr, uint64_t val) {
    return __atomic_exchange_n((volatile uint64_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
}

uint8_t hal_flex_lock_rmw_u8(uint32_t op, uint64_t addr, uint8_t val) {
    volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)addr;
    switch (op) {
        case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);
        case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);
        case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);
        case 3u: return __atomic_fetch_or(p, val, __ATOMIC_SEQ_CST);
        case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);
        default: return 0u;
    }
}

uint16_t hal_flex_lock_rmw_u16(uint32_t op, uint64_t addr, uint16_t val) {
    volatile uint16_t *p = (volatile uint16_t *)(uintptr_t)addr;
    switch (op) {
        case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);
        case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);
        case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);
        case 3u: return __atomic_fetch_or(p, val, __ATOMIC_SEQ_CST);
        case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);
        default: return 0u;
    }
}

uint32_t hal_flex_lock_rmw_u32(uint32_t op, uint64_t addr, uint32_t val) {
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)addr;
    switch (op) {
        case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);
        case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);
        case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);
        case 3u: return __atomic_fetch_or(p, val, __ATOMIC_SEQ_CST);
        case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);
        default: return 0u;
    }
}

uint64_t hal_flex_lock_rmw_u64(uint32_t op, uint64_t addr, uint64_t val) {
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)addr;
    switch (op) {
        case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);
        case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);
        case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);
        case 3u: return __atomic_fetch_or(p, val, __ATOMIC_SEQ_CST);
        case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);
        default: return 0u;
    }
}

static inline uint64_t native_bt_word_offset(uint64_t bit, uint32_t shift) {
    int64_t sbit = (int64_t)bit;
    if (sbit >= 0) {
        return (uint64_t)sbit >> shift;
    }
    return (uint64_t)(-1LL - (int64_t)((~(uint64_t)sbit) >> shift));
}

uint64_t hal_flex_lock_bt_u16(uint32_t op, uint64_t addr, uint64_t bit) {
    uint64_t w_off = native_bt_word_offset(bit, 4u);
    volatile uint16_t *p = (volatile uint16_t *)(uintptr_t)(addr + (w_off << 1u));
    uint16_t mask = (uint16_t)(1u << (bit & 15u));
    uint16_t old;
    switch (op) {
        case 0u: old = __atomic_fetch_or(p, mask, __ATOMIC_SEQ_CST); break;
        case 1u: old = __atomic_fetch_and(p, (uint16_t)(~mask), __ATOMIC_SEQ_CST); break;
        case 2u: old = __atomic_fetch_xor(p, mask, __ATOMIC_SEQ_CST); break;
        default: return 0u;
    }
    return ((old & mask) != 0u) ? 1u : 0u;
}

uint64_t hal_flex_lock_bt_u32(uint32_t op, uint64_t addr, uint64_t bit) {
    uint64_t w_off = native_bt_word_offset(bit, 5u);
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)(addr + (w_off << 2u));
    uint32_t mask = 1u << (bit & 31u);
    uint32_t old;
    switch (op) {
        case 0u: old = __atomic_fetch_or(p, mask, __ATOMIC_SEQ_CST); break;
        case 1u: old = __atomic_fetch_and(p, ~mask, __ATOMIC_SEQ_CST); break;
        case 2u: old = __atomic_fetch_xor(p, mask, __ATOMIC_SEQ_CST); break;
        default: return 0u;
    }
    return ((old & mask) != 0u) ? 1u : 0u;
}

uint64_t hal_flex_lock_bt_u64(uint32_t op, uint64_t addr, uint64_t bit) {
    uint64_t w_off = native_bt_word_offset(bit, 6u);
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)(addr + (w_off << 3u));
    uint64_t mask = 1ULL << (bit & 63u);
    uint64_t old;
    switch (op) {
        case 0u: old = __atomic_fetch_or(p, mask, __ATOMIC_SEQ_CST); break;
        case 1u: old = __atomic_fetch_and(p, ~mask, __ATOMIC_SEQ_CST); break;
        case 2u: old = __atomic_fetch_xor(p, mask, __ATOMIC_SEQ_CST); break;
        default: return 0u;
    }
    return ((old & mask) != 0u) ? 1u : 0u;
}

void hal_flex_mfence(void) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

/* Stack-local IRQ/SMP-reentrant lock cmpxchg16b (matches Blood `mut out: [u64]`
 * slice lowering -> `uint64_t *out_ptr, uint64_t out_len`; writes `out_ptr[0]=old_lo`,
 * `out_ptr[1]=old_hi`).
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
    if (addr < 0x1000ULL || (addr & 15ULL) != 0ULL) {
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

uint32_t hal_flex_cpuid_reg(uint32_t leaf, uint32_t subleaf, uint32_t reg) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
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
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->rdmsr != NULL, 0)) {
        return hk->rdmsr(msr);
    }
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

void hal_wrmsr(uint32_t msr, uint64_t val) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->wrmsr != NULL, 0)) {
        hk->wrmsr(msr, val);
        return;
    }
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFFu);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi) : "memory");
}

uint64_t hal_read_cr0(void) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->read_cr != NULL, 0)) return hk->read_cr(0u);
    uint64_t v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); return v;
}

uint64_t hal_read_cr2(void) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->read_cr != NULL, 0)) return hk->read_cr(2u);
    uint64_t v; __asm__ volatile("mov %%cr2, %0" : "=r"(v)); return v;
}

uint64_t hal_read_cr3(void) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->read_cr != NULL, 0)) return hk->read_cr(3u);
    uint64_t v; __asm__ volatile("mov %%cr3, %0" : "=r"(v)); return v;
}

uint64_t hal_read_cr4(void) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->read_cr != NULL, 0)) return hk->read_cr(4u);
    uint64_t v; __asm__ volatile("mov %%cr4, %0" : "=r"(v)); return v;
}

uint64_t hal_read_cr8(void) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->read_cr != NULL, 0)) return hk->read_cr(8u);
    uint64_t v; __asm__ volatile("mov %%cr8, %0" : "=r"(v)); return v;
}

void hal_write_cr0(uint64_t val) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->write_cr != NULL, 0)) { hk->write_cr(0u, val); return; }
    __asm__ volatile("mov %0, %%cr0" : : "r"(val) : "memory");
}

void hal_write_cr3(uint64_t val) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->write_cr != NULL, 0)) { hk->write_cr(3u, val); return; }
    __asm__ volatile("mov %0, %%cr3" : : "r"(val) : "memory");
}

void hal_write_cr4(uint64_t val) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->write_cr != NULL, 0)) { hk->write_cr(4u, val); return; }
    __asm__ volatile("mov %0, %%cr4" : : "r"(val) : "memory");
}

void hal_write_cr8(uint64_t val) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->write_cr != NULL, 0)) { hk->write_cr(8u, val); return; }
    __asm__ volatile("mov %0, %%cr8" : : "r"(val) : "memory");
}

uint32_t hal_flex_in(uint16_t port, uint8_t width) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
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
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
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
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->cli != NULL, 0)) { hk->cli(); return; }
    __asm__ volatile("cli" : : : "memory");
}

void hal_sti(void) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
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
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->lgdt != NULL, 0)) { hk->lgdt(addr); return; }
    if (addr < 0x1000ULL) return;
    __asm__ volatile("lgdt (%0)" : : "r"(addr) : "memory");
}

void hal_flex_lidt(uint64_t addr) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->lidt != NULL, 0)) { hk->lidt(addr); return; }
    if (addr < 0x1000ULL) return;
    __asm__ volatile("lidt (%0)" : : "r"(addr) : "memory");
}

void hal_asm_ltr(uint16_t sel) {
    __asm__ volatile("ltr %0" : : "r"(sel) : "memory");
}

void hal_flex_invlpg(uint64_t addr) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
    if (__builtin_expect(hk != NULL && hk->invlpg != NULL, 0)) { hk->invlpg(addr); return; }
    if (addr < 0x1000ULL) return;
    __asm__ volatile("invlpg (%0)" : : "r"(addr) : "memory");
}

uint64_t hal_read_gs_base(void) {
    return hal_rdmsr(0xC0000101u);
}

void hal_write_gs_base(uint64_t val) {
    hal_wrmsr(0xC0000101u, val);
}

uint64_t hal_read_fs_base(void) {
    return hal_rdmsr(0xC0000100u);
}

void hal_write_fs_base(uint64_t val) {
    hal_wrmsr(0xC0000100u, val);
}

void hal_flex_swapgs(void) {
    const FlexNativeP0Hooks *hk = (const FlexNativeP0Hooks *)g_flex_native_p0_hooks;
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
 */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0u; i < n; i++) d[i] = s[i];
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0u; i < n; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0u; i--) d[i - 1u] = s[i - 1u];
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    for (size_t i = 0u; i < n; i++) d[i] = b;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0u; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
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

void __blood_export_enter(void *xframe, void *owned_arena, uint64_t wm) {
    (void)xframe; (void)owned_arena; (void)wm;
}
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
void __blood_fail_report(void)                                             { native_blood_trap(0xB0000000ULL); }
void __blood_trap_bounds(const void *p, uint64_t idx, uint64_t len)        { (void)p; (void)idx; (void)len; native_blood_trap(0xB0000001ULL); }
void __blood_trap_integer_overflow(const void *p)                          { (void)p; native_blood_trap(0xB0000002ULL); }
void __blood_trap_division_by_zero(const void *p)                          { (void)p; native_blood_trap(0xB0000003ULL); }
void __blood_trap_bounds_check(const void *p)                              { (void)p; native_blood_trap(0xB0000004ULL); }
void __blood_trap_index_out_of_bounds(const void *p, uint64_t i, uint64_t l){ (void)p; (void)i; (void)l; native_blood_trap(0xB0000005ULL); }
void __blood_trap_shift_out_of_bounds(const void *p)                       { (void)p; native_blood_trap(0xB0000006ULL); }
void __blood_trap_shift_overflow(const void *p)                            { (void)p; native_blood_trap(0xB0000007ULL); }
void __blood_trap_cast_overflow(const void *p)                             { (void)p; native_blood_trap(0xB0000008ULL); }
void __blood_trap_requires_violation(const void *p)                        { (void)p; native_blood_trap(0xB0000009ULL); }
void __blood_trap_ensures_violation(const void *p)                         { (void)p; native_blood_trap(0xB000000AULL); }
void __blood_trap_assertion_failed(const void *p)                          { (void)p; native_blood_trap(0xB000000BULL); }
void __blood_trap_assert_failed(const void *p)                             { (void)p; native_blood_trap(0xB000000CULL); }
void __blood_trap_null_pointer(const void *p)                              { (void)p; native_blood_trap(0xB000000DULL); }
void __blood_trap_unreachable(const void *p)                               { (void)p; native_blood_trap(0xB000000EULL); }
void __blood_trap_panic(const void *p)                                     { (void)p; native_blood_trap(0xB000000FULL); }
void __blood_trap_stack_overflow(const void *p)                            { (void)p; native_blood_trap(0xB0000010ULL); }
void __blood_trap_budget_exceeded(const void *p)                           { (void)p; native_blood_trap(0xB0000011ULL); }
void __blood_trap_overflow_among(const void *p, int32_t k)                 { (void)p; (void)k; native_blood_trap(0xB0000012ULL); }
void __blood_trap_arena_out_of_memory(const void *p)                       { (void)p; native_blood_trap(0xB0000013ULL); }
void __blood_trap_step_budget_exceeded(const void *p)                      { (void)p; native_blood_trap(0xB0000014ULL); }
void __blood_trap_utf8_boundary(const void *p)                             { (void)p; native_blood_trap(0xB0000015ULL); }
void __blood_trap_heap_budget_exceeded(const void *p)                      { (void)p; native_blood_trap(0xB0000016ULL); }
void __blood_trap_callback_off_thread(const void *p)                       { (void)p; native_blood_trap(0xB0000017ULL); }
void __blood_trap_host_memory_limit(const void *p)                         { (void)p; native_blood_trap(0xB0000018ULL); }
void __blood_trap_host_depth_limit(const void *p)                          { (void)p; native_blood_trap(0xB0000019ULL); }
void __blood_trap_buffer_copy_budget_exceeded(const void *p)               { (void)p; native_blood_trap(0xB000001AULL); }
void __blood_trap_host_step_limit(const void *p)                           { (void)p; native_blood_trap(0xB000001BULL); }
void __blood_trap_empty_read(const void *p)                                { (void)p; native_blood_trap(0xB000001CULL); }
void __blood_trap_use_after_free(const void *p)                            { (void)p; native_blood_trap(0xB000001DULL); }
void __blood_trap_double_free(const void *p)                               { (void)p; native_blood_trap(0xB000001EULL); }
void __blood_trap_change_under_view(const void *p)                         { (void)p; native_blood_trap(0xB000001FULL); }
void __blood_trap_deadlock(const void *p)                                  { (void)p; native_blood_trap(0xB0000020ULL); }
