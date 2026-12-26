/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Freestanding Blood runtime & bugcheck shim for UEFI / bare-metal x86-64.
 * Zero OS or CRT dependencies; compiled with -ffreestanding -mno-sse -mno-avx.
 *
 * ABI / IRQL invariants:
 *   - No XMM/AVX registers are touched (safe at any IRQL and in UEFI callbacks).
 *   - Memory primitives handle arbitrary alignment and (for memmove) overlap.
 *   - Trap handlers serialize bugcheck diagnostics to COM1 and halt forever.
 */
#include "north_rt.h"

/* ---------- Compiler-required freestanding memory primitives ---------- */

typedef uint64_t __attribute__((may_alias, aligned(1))) rt_u64_ua;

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
        *(rt_u64_ua *)d = *(const rt_u64_ua *)s;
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
            *(rt_u64_ua *)d = *(const rt_u64_ua *)s;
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
        *(rt_u64_ua *)d = *(const rt_u64_ua *)s;
    }
    while (n != 0u) {
        *--d = *--s;
        n--;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
#if defined(__x86_64__)
    if (n >= 64u) {
        size_t cnt = n;
        void *d_out = d;
        __asm__ volatile("rep stosb"
                         : "+D"(d_out), "+c"(cnt)
                         : "a"(v)
                         : "memory");
        return dst;
    }
#endif
    if (n >= 8u) {
        uint64_t w = (uint64_t)v * 0x0101010101010101ULL;
        while (n >= 8u) {
            *(rt_u64_ua *)d = w;
            d += 8u; n -= 8u;
        }
    }
    while (n != 0u) {
        *d++ = v;
        n--;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    while (n >= 8u && *(const rt_u64_ua *)pa == *(const rt_u64_ua *)pb) {
        pa += 8u; pb += 8u; n -= 8u;
    }
    while (n != 0u) {
        if (*pa != *pb) {
            return (int)*pa - (int)*pb;
        }
        pa++; pb++; n--;
    }
    return 0;
}

/* ---------- Tiny static bump pool (only if any code allocates) ---------- */

#define NORTH_RT_POOL_BYTES (256u * 1024u)
static uint8_t g_rt_pool[NORTH_RT_POOL_BYTES] __attribute__((aligned(16)));
static size_t g_rt_pool_pos = 0u;

void *__blood_rt_bump_alloc(size_t size, size_t align) {
    if (align == 0u) align = 16u;
    /* Require power-of-two alignment for safe bitmask rounding. */
    if ((align & (align - 1u)) != 0u) return NULL;
    size_t mask = align - 1u;
    if (mask > ((size_t)-1) - g_rt_pool_pos) {
        return NULL;
    }
    size_t p = (g_rt_pool_pos + mask) & ~mask;
    if (p > NORTH_RT_POOL_BYTES || size > NORTH_RT_POOL_BYTES - p) {
        return NULL;
    }
    g_rt_pool_pos = p + size;
    return &g_rt_pool[p];
}

void *malloc(size_t size) {
    return __blood_rt_bump_alloc(size, 16u);
}

void *calloc(size_t n, size_t size) {
    if (size != 0u && n > NORTH_RT_POOL_BYTES / size) {
        return NULL;
    }
    size_t total = n * size;
    void *p = __blood_rt_bump_alloc(total, 16u);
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
uint32_t _tls_index = 0u;
uint64_t __blood_rt_tls[64] = { 4294967296ULL };
uint64_t __blood_arena_base = 0u;
uint64_t __blood_arena_wm = 0u;
uint64_t __blood_export_jmp[32] = { 0u };
uint64_t __blood_trap_code = 0u;
uint8_t __blood_buf_empty[8] __attribute__((aligned(64))) = { 0u };
const char _blame_caller_sym[] = "caller";

static void __attribute__((noreturn)) rt_bugcheck(const char *reason, uint64_t detail) {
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

void __blood_trap_index_out_of_bounds(const void *p, uint64_t idx, uint64_t len) {
    (void)p;
    hal_serial_write_cstr("NORTH: trap/bugcheck index_oob idx 0x");
    hal_serial_write_hex64(idx);
    hal_serial_write_cstr(" len 0x");
    hal_serial_write_hex64(len);
    hal_serial_write_cstr("\n");
    hal_halt_forever();
}

#define RT_DEFINE_TRAP(sym, label) \
    void sym(const void *p) { rt_bugcheck(label, (uint64_t)(uintptr_t)p); }

RT_DEFINE_TRAP(__blood_trap_integer_overflow,   "integer_overflow")
RT_DEFINE_TRAP(__blood_trap_requires_violation, "requires_violation")
RT_DEFINE_TRAP(__blood_trap_division_by_zero,   "division_by_zero")
RT_DEFINE_TRAP(__blood_trap_null_pointer,       "null_pointer")
RT_DEFINE_TRAP(__blood_trap_assert_failed,      "assert_failed")
RT_DEFINE_TRAP(__blood_trap_assertion_failed,   "assertion_failed")
RT_DEFINE_TRAP(__blood_trap_unreachable,        "unreachable")
RT_DEFINE_TRAP(__blood_trap_panic,              "panic")
RT_DEFINE_TRAP(__blood_trap_cast_overflow,      "cast_overflow")
RT_DEFINE_TRAP(__blood_trap_shift_overflow,     "shift_overflow")
RT_DEFINE_TRAP(__blood_trap_shift_out_of_bounds,"shift_out_of_bounds")
RT_DEFINE_TRAP(__blood_trap_bounds,             "bounds")
RT_DEFINE_TRAP(__blood_trap_bounds_check,       "bounds_check")
RT_DEFINE_TRAP(__blood_trap_stack_overflow,     "stack_overflow")
RT_DEFINE_TRAP(__blood_trap_budget_exceeded,    "budget_exceeded")

#undef RT_DEFINE_TRAP

void __blood_arena_foreign_exit(void) {}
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
    (void)buf;
    rt_bugcheck("longjmp", (uint64_t)(int64_t)val);
}

int32_t __blood_last_trap_code(void) {
    return (int32_t)__blood_trap_code;
}
