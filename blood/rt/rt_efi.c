/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Freestanding Blood runtime & bugcheck shim for UEFI / bare-metal x86-64.
 * Zero OS or CRT dependencies.
 */
#include "north_rt.h"

/* ---------- Compiler-required freestanding memory primitives ---------- */

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) {
            d[i] = s[i];
        }
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) {
            d[i - 1] = s[i - 1];
        }
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; i++) {
        d[i] = v;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

/* ---------- Tiny static bump pool (only if any code allocates) ---------- */

#define NORTH_RT_POOL_BYTES (256u * 1024u)
static uint8_t g_rt_pool[NORTH_RT_POOL_BYTES] __attribute__((aligned(16)));
static size_t g_rt_pool_pos = 0;

void *__blood_rt_bump_alloc(size_t size, size_t align) {
    if (align == 0) align = 16;
    size_t mask = align - 1;
    size_t p = (g_rt_pool_pos + mask) & ~mask;
    if (p + size > NORTH_RT_POOL_BYTES) {
        return NULL;
    }
    g_rt_pool_pos = p + size;
    return &g_rt_pool[p];
}

void *malloc(size_t size) {
    return __blood_rt_bump_alloc(size, 16);
}

void *calloc(size_t n, size_t size) {
    size_t total = n * size;
    void *p = __blood_rt_bump_alloc(total, 16);
    if (p) memset(p, 0, total);
    return p;
}

void free(void *ptr) {
    (void)ptr;
}

/* ---------- Single-core non-TLS Blood runtime state ---------- */
/* NOTE: build_blood_efi.py strips LLVM `thread_local` on Blood IR so no
 * gs:[0x58] TEB accesses are emitted. _tls_index is still provided as 0
 * in case any object links via cdylib fallback.
 */
uint32_t _tls_index = 0;
uint64_t __blood_rt_tls[64] = { 4294967296ULL };
uint64_t __blood_arena_base = 0;
uint64_t __blood_arena_wm = 0;
uint64_t __blood_export_jmp[32] = { 0 };
uint64_t __blood_trap_code = 0;
uint8_t __blood_buf_empty[8] __attribute__((aligned(64))) = { 0 };
const char _blame_caller_sym[] = "caller";

static void rt_bugcheck(const char *reason, uint64_t detail) __attribute__((noreturn));
static void rt_bugcheck(const char *reason, uint64_t detail) {
    hal_serial_write_cstr("NORTH: trap/bugcheck ");
    hal_serial_write_cstr(reason);
    hal_serial_write_cstr(" detail 0x");
    hal_serial_write_hex64(detail);
    hal_serial_write_cstr("\n");
    hal_halt_forever();
}

void __blood_blame(const void *a, const void *b, int32_t c) {
    (void)a; (void)b; (void)c;
}

void __blood_trap_integer_overflow(const void *p) {
    rt_bugcheck("integer_overflow", (uint64_t)(uintptr_t)p);
}

void __blood_trap_requires_violation(const void *p) {
    rt_bugcheck("requires_violation", (uint64_t)(uintptr_t)p);
}

void __blood_trap_division_by_zero(const void *p) {
    rt_bugcheck("division_by_zero", (uint64_t)(uintptr_t)p);
}

void __blood_trap_index_out_of_bounds(const void *p, uint64_t idx, uint64_t len) {
    (void)p;
    hal_serial_write_cstr("NORTH: trap/bugcheck index_oob idx 0x");
    hal_serial_write_hex64(idx);
    hal_serial_write_cstr(" len 0x");
    hal_serial_write_hex64(len);
    hal_serial_write_cstr("\n");
    hal_halt_forever();
}

void __blood_trap_null_pointer(const void *p) {
    rt_bugcheck("null_pointer", (uint64_t)(uintptr_t)p);
}

void __blood_trap_assert_failed(const void *p) {
    rt_bugcheck("assert_failed", (uint64_t)(uintptr_t)p);
}

void __blood_trap_assertion_failed(const void *p) {
    rt_bugcheck("assertion_failed", (uint64_t)(uintptr_t)p);
}

void __blood_arena_foreign_exit(void) {}

void __blood_trap_unreachable(const void *p) {
    rt_bugcheck("unreachable", (uint64_t)(uintptr_t)p);
}

void __blood_trap_panic(const void *p) {
    rt_bugcheck("panic", (uint64_t)(uintptr_t)p);
}

void __blood_trap_guard_reset(void) {}
void __blood_arena_restore(uint64_t wm) { __blood_arena_wm = wm; }
void __blood_arena_scratch_reset(void) {}

int32_t __blood_export_enter(void) { return 0; }
void __blood_export_leave(void) {}

int _setjmp(void *buf) {
    (void)buf;
    return 0;
}

void longjmp(void *buf, int val) {
    rt_bugcheck("longjmp", (uint64_t)(int64_t)val);
    (void)buf;
}

/* Optional stubs for Blood LLVM runtime references if pulled in */
void __blood_trap_cast_overflow(const void *p) {
    rt_bugcheck("cast_overflow", (uint64_t)(uintptr_t)p);
}

void __blood_trap_shift_overflow(const void *p) {
    rt_bugcheck("shift_overflow", (uint64_t)(uintptr_t)p);
}

void __blood_trap_shift_out_of_bounds(const void *p) {
    rt_bugcheck("shift_out_of_bounds", (uint64_t)(uintptr_t)p);
}

void __blood_trap_bounds(const void *p) {
    rt_bugcheck("bounds", (uint64_t)(uintptr_t)p);
}

void __blood_trap_bounds_check(const void *p) {
    rt_bugcheck("bounds_check", (uint64_t)(uintptr_t)p);
}

void __blood_trap_stack_overflow(const void *p) {
    rt_bugcheck("stack_overflow", (uint64_t)(uintptr_t)p);
}

void __blood_trap_budget_exceeded(const void *p) {
    rt_bugcheck("budget_exceeded", (uint64_t)(uintptr_t)p);
}

int32_t __blood_last_trap_code(void) {
    return (int32_t)__blood_trap_code;
}
