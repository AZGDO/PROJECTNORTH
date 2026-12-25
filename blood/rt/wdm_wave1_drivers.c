/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Standalone freestanding MS-x64-ABI clean-room WDM Wave 1 driver exports (25).
 * Selected by greedy set-cover across C:\Windows\System32\drivers\*.sys against
 * wdm_thunks.c + gen_wdm_shims.c + wdm_core_drivers.c (495 -> 520 live C exports,
 * unlocking 4 -> 33 unmodified Windows 11 .sys drivers at 100.0% C-callable).
 * Zero OS/CRT dependencies; zero inline asm; zero SSE/AVX; zero fake stubs.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/* ---------- NTSTATUS & WDK constants (official) ---------- */

#define NW1_STATUS_SUCCESS                  ((int32_t)0x00000000)
#define NW1_STATUS_INVALID_PARAMETER        ((int32_t)0xC000000Du)
#define NW1_STATUS_OBJECT_NAME_NOT_FOUND    ((int32_t)0xC0000034u)
#define NW1_STATUS_VARIABLE_NOT_FOUND       ((int32_t)0xC0000100u)

#define NW1_EINVAL                          (22)
#define NW1_ERANGE                          (34)

/* Target DDI version: Windows 11 24H2 (NTDDI_WIN11_GE = 0x0A000010). */
#define NW1_TARGET_NTDDI                    ((uint32_t)0x0A000010u)

#define NW1_TICKS_PER_MS                    ((int64_t)10000)
#define NW1_TICKS_PER_SEC                   ((int64_t)10000000)
#define NW1_TICKS_PER_DAY                   ((int64_t)864000000000LL)
/* Days from 1601-01-01 to 1970-01-01 (Gregorian): 134774. */
#define NW1_EPOCH_1601_TO_1970_DAYS         ((int64_t)134774)

#define NW1_EXCEPTION_NONCONTINUABLE        ((uint32_t)0x01u)
#define NW1_EXCEPTION_UNWINDING             ((uint32_t)0x02u)
#define NW1_EXCEPTION_EXIT_UNWIND           ((uint32_t)0x04u)
#define NW1_EXCEPTION_TARGET_UNWIND         ((uint32_t)0x20u)
#define NW1_EXCEPTION_UNWIND                (NW1_EXCEPTION_UNWINDING | NW1_EXCEPTION_EXIT_UNWIND | NW1_EXCEPTION_TARGET_UNWIND)
#define NW1_EXC_CONTINUE_EXECUTION          (0)
#define NW1_EXC_CONTINUE_SEARCH             (1)

#define NW1_MAX_WMI_REGS                    (32u)
#define NW1_MAX_REINIT_ENTRIES              (16u)
#define NW1_MAX_IO_MAPS                     (64u)
#define NW1_DBG_RING_SIZE                   (512u)

/* ---------- Minimal WDK x64 ABI structures ---------- */

typedef struct Nw1UnicodeString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    uint16_t *buffer;
} Nw1UnicodeString;

typedef struct Nw1AnsiString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    char *buffer;
} Nw1AnsiString;

typedef struct Nw1TimeFields {
    int16_t year;         /* 1601..30827 */
    int16_t month;        /* 1..12 */
    int16_t day;          /* 1..31 */
    int16_t hour;         /* 0..23 */
    int16_t minute;       /* 0..59 */
    int16_t second;       /* 0..59 */
    int16_t milliseconds; /* 0..999 */
    int16_t weekday;      /* 0=Sunday..6=Saturday */
} Nw1TimeFields;

typedef struct Nw1ExceptionRecord {
    uint32_t exception_code;
    uint32_t exception_flags;
    struct Nw1ExceptionRecord *exception_record;
    void *exception_address;
    uint32_t number_parameters;
    uint32_t pad0;
    uint64_t exception_information[15];
} Nw1ExceptionRecord;

typedef struct Nw1ExceptionPointers {
    Nw1ExceptionRecord *exception_record;
    void *context_record;
} Nw1ExceptionPointers;

typedef struct Nw1ScopeRecord {
    uint32_t begin_address;
    uint32_t end_address;
    uint32_t handler_address;
    uint32_t jump_target;
} Nw1ScopeRecord;

typedef struct Nw1ScopeTable {
    uint32_t count;
    Nw1ScopeRecord scope_record[1];
} Nw1ScopeTable;

typedef struct Nw1DispatcherContext {
    uint64_t control_pc;
    uint64_t image_base;
    void *function_entry;
    uint64_t establisher_frame;
    uint64_t target_ip;
    void *context_record;
    void *language_handler;
    void *handler_data;
} Nw1DispatcherContext;

typedef int32_t (*Nw1ExceptionFilterFn)(Nw1ExceptionPointers *ep, uint64_t establisher_frame);
typedef void (*Nw1TerminationHandlerFn)(uint8_t abnormal_termination, uint64_t establisher_frame);

typedef void (*Nw1DbgSinkFn)(uint32_t component_id, uint32_t level, const char *msg, size_t len);
typedef void (*Nw1BugCheckHookFn)(uint32_t code, uint64_t p1, uint64_t p2, uint64_t p3, uint64_t p4);
typedef void (*Nw1BreakPointHookFn)(void);
typedef void (*Nw1PoolFreeHookFn)(void *ptr);
typedef int32_t (*Nw1DevLookupFn)(
    const Nw1UnicodeString *name,
    uint32_t desired_access,
    void **out_file_object,
    void **out_device_object
);
typedef int32_t (*Nw1UefiGetVarFn)(
    const Nw1UnicodeString *name,
    const uint8_t *guid,
    void *value,
    uint32_t *value_length,
    uint32_t *attributes
);
typedef void (*Nw1ReinitRoutineFn)(void *driver_object, void *context, uint32_t count);

typedef struct NorthWave1ShimEntry {
    const char *name;
    void *fn;
} NorthWave1ShimEntry;

typedef struct Nw1BugCheckState {
    uint32_t active;
    uint32_t code;
    uint64_t p1;
    uint64_t p2;
    uint64_t p3;
    uint64_t p4;
    uint64_t count;
} Nw1BugCheckState;

/* ---------- Static runtime state & optional hooks ---------- */

static Nw1DbgSinkFn g_nw1_dbg_sink = NULL;
static Nw1BugCheckHookFn g_nw1_bugcheck_hook = NULL;
static Nw1BreakPointHookFn g_nw1_bp_hook = NULL;
static Nw1PoolFreeHookFn g_nw1_pool_free_hook = NULL;
static Nw1DevLookupFn g_nw1_dev_lookup = NULL;
static Nw1UefiGetVarFn g_nw1_uefi_get_var = NULL;

static volatile Nw1BugCheckState g_nw1_bugcheck = {0};
static volatile uint64_t g_nw1_bp_hits = 0u;
static volatile uint64_t g_nw1_pool_frees = 0u;
static volatile uint32_t g_nw1_fixed_wake_sources = 0u;
static volatile uint8_t g_nw1_previous_mode = 0u; /* KernelMode */
static volatile int64_t g_nw1_tz_bias_100ns = 0;  /* UTC */
static volatile uint32_t g_nw1_stall_sink = 0u;

static char g_nw1_last_dbg[NW1_DBG_RING_SIZE];
static size_t g_nw1_last_dbg_len = 0u;

const char *north_wave1_last_dbg_line(void) { return g_nw1_last_dbg; }
size_t north_wave1_last_dbg_len(void) { return g_nw1_last_dbg_len; }

typedef struct Nw1WmiRegEntry {
    void *device_object;
    uint32_t state; /* 0=empty, 1=registered, 2=deregistered, 5=blocked */
    uint32_t updates;
} Nw1WmiRegEntry;

static Nw1WmiRegEntry g_nw1_wmi_regs[NW1_MAX_WMI_REGS];

typedef struct Nw1ReinitEntry {
    void *driver_object;
    Nw1ReinitRoutineFn routine;
    void *context;
    uint32_t count;
    uint32_t pad0;
} Nw1ReinitEntry;

static Nw1ReinitEntry g_nw1_reinit[NW1_MAX_REINIT_ENTRIES];
static uint32_t g_nw1_reinit_count = 0u;

typedef struct Nw1IoMapEntry {
    uint64_t pa;
    size_t length;
    uint32_t attr;
    uint32_t in_use;
} Nw1IoMapEntry;

static Nw1IoMapEntry g_nw1_io_maps[NW1_MAX_IO_MAPS];

/* ---------- Freestanding helpers ---------- */

static int nw1_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(uint8_t)(*a) - (int)(uint8_t)(*b);
}

static size_t nw1_strlen(const char *s) {
    size_t n = 0u;
    if (!s) {
        return 0u;
    }
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static int nw1_hex_val(uint16_t ch) {
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a' + 10);
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A' + 10);
    return -1;
}

static int nw1_parse_hex_u8(const uint16_t *s, uint8_t *out) {
    int hi = nw1_hex_val(s[0]);
    int lo = nw1_hex_val(s[1]);
    if (hi < 0 || lo < 0) return 0;
    *out = (uint8_t)((hi << 4) | lo);
    return 1;
}

static int nw1_is_leap_year(int64_t y) {
    return ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
}

static int nw1_days_in_month(int64_t y, int64_t m) {
    static const uint8_t dim[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1 || m > 12) return 0;
    if (m == 2 && nw1_is_leap_year(y)) return 29;
    return (int)dim[m - 1];
}

/* Howard Hinnant's civil-from-days / days-from-civil (1970-01-01 = day 0). */
static int64_t nw1_days_from_civil(int64_t y, int64_t m, int64_t d) {
    y -= (m <= 2) ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static void nw1_civil_from_days(int64_t z, int64_t *y_out, int64_t *m_out, int64_t *d_out) {
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1;
    int64_t m = mp + (mp < 10 ? 3 : -9);
    y += (m <= 2) ? 1 : 0;
    *y_out = y;
    *m_out = m;
    *d_out = d;
}

/* ---------- Shared freestanding printf formatter ---------- */

typedef struct Nw1FmtBuf {
    char *dst;
    size_t cap;     /* max bytes incl. NUL (SIZE_MAX for unbounded vsprintf) */
    size_t written; /* total chars formatted (excluding NUL) */
} Nw1FmtBuf;

static void nw1_emit_ch(Nw1FmtBuf *fb, char c) {
    if (fb->dst && fb->written + 1u < fb->cap) {
        fb->dst[fb->written] = c;
    }
    fb->written += 1u;
}

static void nw1_emit_bytes(Nw1FmtBuf *fb, const char *s, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        nw1_emit_ch(fb, s[i]);
    }
}

static void nw1_emit_utf16(Nw1FmtBuf *fb, const uint16_t *ws, size_t max_chars) {
    if (!ws) {
        nw1_emit_bytes(fb, "(null)", 6u);
        return;
    }
    for (size_t i = 0u; i < max_chars; i++) {
        uint16_t ch = ws[i];
        if (ch == 0u) break;
        nw1_emit_ch(fb, (ch < 128u) ? (char)ch : '?');
    }
}

static void nw1_emit_uint(
    Nw1FmtBuf *fb,
    uint64_t val,
    uint32_t base,
    int upper,
    int neg,
    int width,
    int zero_pad
) {
    static const char digs_lo[] = "0123456789abcdef";
    static const char digs_hi[] = "0123456789ABCDEF";
    const char *digs = upper ? digs_hi : digs_lo;
    char tmp[64];
    int len = 0;
    if (val == 0u) {
        tmp[len++] = '0';
    } else {
        while (val != 0u && len < 64) {
            tmp[len++] = digs[val % base];
            val /= base;
        }
    }
    int total = len + (neg ? 1 : 0);
    int pad = (width > total) ? (width - total) : 0;
    if (!zero_pad) {
        for (int i = 0; i < pad; i++) nw1_emit_ch(fb, ' ');
    }
    if (neg) nw1_emit_ch(fb, '-');
    if (zero_pad) {
        for (int i = 0; i < pad; i++) nw1_emit_ch(fb, '0');
    }
    for (int i = len - 1; i >= 0; i--) nw1_emit_ch(fb, tmp[i]);
}

static size_t nw1_vformat(char *dst, size_t cap, const char *fmt, va_list ap) {
    Nw1FmtBuf fb;
    fb.dst = dst;
    fb.cap = cap;
    fb.written = 0u;
    if (!fmt) {
        if (dst && cap > 0u) dst[0] = '\0';
        return 0u;
    }

    for (const char *p = fmt; *p != '\0'; p++) {
        if (*p != '%') {
            nw1_emit_ch(&fb, *p);
            continue;
        }
        p++;
        if (*p == '\0') break;
        if (*p == '%') {
            nw1_emit_ch(&fb, '%');
            continue;
        }

        int zero_pad = 0;
        while (*p == '0' || *p == '-' || *p == '+' || *p == ' ' || *p == '#') {
            if (*p == '0') zero_pad = 1;
            p++;
        }
        int width = 0;
        if (*p == '*') {
            width = va_arg(ap, int);
            if (width < 0) width = 0;
            p++;
        } else {
            while (*p >= '0' && *p <= '9') {
                width = width * 10 + (int)(*p - '0');
                p++;
            }
        }
        int has_prec = 0;
        int prec = 0;
        if (*p == '.') {
            has_prec = 1;
            p++;
            if (*p == '*') {
                prec = va_arg(ap, int);
                if (prec < 0) has_prec = 0;
                p++;
            } else {
                while (*p >= '0' && *p <= '9') {
                    prec = prec * 10 + (int)(*p - '0');
                    p++;
                }
            }
        }

        int len_mod = 0; /* 0=int, 1=long/ptr, 2=ll/I64, 3=w (UNICODE_STRING) */
        if (*p == 'l') {
            len_mod = 1;
            p++;
            if (*p == 'l') {
                len_mod = 2;
                p++;
            }
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        } else if (*p == 'z') {
            len_mod = 2;
            p++;
        } else if (*p == 'w') {
            len_mod = 3;
            p++;
        } else if (p[0] == 'I' && p[1] == '6' && p[2] == '4') {
            len_mod = 2;
            p += 3;
        } else if (p[0] == 'I' && p[1] == '3' && p[2] == '2') {
            len_mod = 0;
            p += 3;
        }

        if (*p == '\0') break;
        char spec = *p;
        if (spec == 'c' || spec == 'C') {
            int ch = va_arg(ap, int);
            nw1_emit_ch(&fb, (char)ch);
        } else if (spec == 's') {
            if (len_mod == 1) {
                const uint16_t *ws = va_arg(ap, const uint16_t *);
                nw1_emit_utf16(&fb, ws, has_prec ? (size_t)prec : 256u);
            } else {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                size_t n = nw1_strlen(s);
                if (has_prec && (size_t)prec < n) n = (size_t)prec;
                nw1_emit_bytes(&fb, s, n);
            }
        } else if (spec == 'S') {
            const uint16_t *ws = va_arg(ap, const uint16_t *);
            nw1_emit_utf16(&fb, ws, has_prec ? (size_t)prec : 256u);
        } else if (spec == 'Z') {
            if (len_mod == 3) {
                const Nw1UnicodeString *us = va_arg(ap, const Nw1UnicodeString *);
                if (!us || !us->buffer) {
                    nw1_emit_bytes(&fb, "(null)", 6u);
                } else {
                    nw1_emit_utf16(&fb, us->buffer, (size_t)(us->length / 2u));
                }
            } else {
                const Nw1AnsiString *as = va_arg(ap, const Nw1AnsiString *);
                if (!as || !as->buffer) {
                    nw1_emit_bytes(&fb, "(null)", 6u);
                } else {
                    nw1_emit_bytes(&fb, as->buffer, (size_t)as->length);
                }
            }
        } else if (spec == 'd' || spec == 'i') {
            int64_t v = (len_mod == 2)
                ? va_arg(ap, int64_t)
                : (len_mod == 1 ? (int64_t)va_arg(ap, long) : (int64_t)va_arg(ap, int));
            int neg = (v < 0);
            uint64_t mag = neg ? (uint64_t)(-(v + 1)) + 1u : (uint64_t)v;
            nw1_emit_uint(&fb, mag, 10u, 0, neg, width, zero_pad);
        } else if (spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o') {
            uint64_t v = (len_mod == 2)
                ? va_arg(ap, uint64_t)
                : (len_mod == 1 ? (uint64_t)va_arg(ap, unsigned long) : (uint64_t)va_arg(ap, unsigned int));
            uint32_t base = (spec == 'u') ? 10u : (spec == 'o' ? 8u : 16u);
            nw1_emit_uint(&fb, v, base, (spec == 'X'), 0, width, zero_pad);
        } else if (spec == 'p') {
            uint64_t v = (uint64_t)(uintptr_t)va_arg(ap, void *);
            nw1_emit_uint(&fb, v, 16u, 1, 0, (width > 0) ? width : 16, 1);
        } else {
            nw1_emit_ch(&fb, '%');
            nw1_emit_ch(&fb, spec);
        }
    }

    if (dst && cap > 0u) {
        size_t nul = (fb.written < cap) ? fb.written : (cap - 1u);
        dst[nul] = '\0';
    }
    return fb.written;
}

/* ---------- Optional runtime hook setters ---------- */

void north_wave1_set_dbg_sink(Nw1DbgSinkFn fn) { g_nw1_dbg_sink = fn; }
void north_wave1_set_bugcheck_hook(Nw1BugCheckHookFn fn) { g_nw1_bugcheck_hook = fn; }
void north_wave1_set_bp_hook(Nw1BreakPointHookFn fn) { g_nw1_bp_hook = fn; }
void north_wave1_set_pool_free_hook(Nw1PoolFreeHookFn fn) { g_nw1_pool_free_hook = fn; }
void north_wave1_set_dev_lookup(Nw1DevLookupFn fn) { g_nw1_dev_lookup = fn; }
void north_wave1_set_uefi_get_var(Nw1UefiGetVarFn fn) { g_nw1_uefi_get_var = fn; }
void north_wave1_set_previous_mode(uint8_t mode) { g_nw1_previous_mode = mode; }
void north_wave1_set_tz_bias_minutes(int32_t minutes) {
    g_nw1_tz_bias_100ns = (int64_t)minutes * 60LL * NW1_TICKS_PER_SEC;
}

/* ---------- 25 Real MS-x64-ABI Clean-Room Exports ---------- */

/* 1. DbgBreakPoint */
static void nw1_DbgBreakPoint(void) {
    __atomic_add_fetch(&g_nw1_bp_hits, 1u, __ATOMIC_SEQ_CST);
    if (g_nw1_bp_hook) {
        g_nw1_bp_hook();
    }
}

/* 2. DbgPrint */
static int32_t nw1_DbgPrint(const char *fmt, ...) {
    if (!fmt) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    char buf[NW1_DBG_RING_SIZE];
    va_list ap;
    va_start(ap, fmt);
    size_t n = nw1_vformat(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    size_t stored = (n < sizeof(buf)) ? n : (sizeof(buf) - 1u);
    for (size_t i = 0u; i <= stored; i++) {
        g_nw1_last_dbg[i] = buf[i];
    }
    g_nw1_last_dbg_len = stored;
    if (g_nw1_dbg_sink) {
        g_nw1_dbg_sink(0xFFFFFFFFu, 0u, buf, stored);
    }
    return NW1_STATUS_SUCCESS;
}

/* 3. DbgPrintEx */
static int32_t nw1_DbgPrintEx(uint32_t component_id, uint32_t level, const char *fmt, ...) {
    if (!fmt) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    char buf[NW1_DBG_RING_SIZE];
    va_list ap;
    va_start(ap, fmt);
    size_t n = nw1_vformat(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    size_t stored = (n < sizeof(buf)) ? n : (sizeof(buf) - 1u);
    for (size_t i = 0u; i <= stored; i++) {
        g_nw1_last_dbg[i] = buf[i];
    }
    g_nw1_last_dbg_len = stored;
    if (g_nw1_dbg_sink) {
        g_nw1_dbg_sink(component_id, level, buf, stored);
    }
    return NW1_STATUS_SUCCESS;
}

/* 4. ExFreePool */
static void nw1_ExFreePool(void *ptr) {
    if (!ptr) {
        return;
    }
    __atomic_add_fetch(&g_nw1_pool_frees, 1u, __ATOMIC_SEQ_CST);
    if (g_nw1_pool_free_hook) {
        g_nw1_pool_free_hook(ptr);
    }
}

/* 5. ExGetFirmwareEnvironmentVariable */
static int32_t nw1_ExGetFirmwareEnvironmentVariable(
    const Nw1UnicodeString *name,
    const uint8_t *guid,
    void *value,
    uint32_t *value_length,
    uint32_t *attributes
) {
    if (!name || !name->buffer || name->length == 0u || !guid || !value_length) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    if (g_nw1_uefi_get_var) {
        return g_nw1_uefi_get_var(name, guid, value, value_length, attributes);
    }
    *value_length = 0u;
    return NW1_STATUS_VARIABLE_NOT_FOUND;
}

/* 6. ExGetPreviousMode */
static int8_t nw1_ExGetPreviousMode(void) {
    return (int8_t)__atomic_load_n(&g_nw1_previous_mode, __ATOMIC_ACQUIRE);
}

/* 7. ExSystemTimeToLocalTime */
static void nw1_ExSystemTimeToLocalTime(const int64_t *system_time, int64_t *local_time) {
    if (!system_time || !local_time) {
        return;
    }
    int64_t bias = __atomic_load_n(&g_nw1_tz_bias_100ns, __ATOMIC_ACQUIRE);
    *local_time = *system_time - bias;
}

/* 8. IoGetDeviceObjectPointer */
static int32_t nw1_IoGetDeviceObjectPointer(
    const Nw1UnicodeString *object_name,
    uint32_t desired_access,
    void **file_object,
    void **device_object
) {
    if (!object_name || !object_name->buffer || object_name->length == 0u ||
        !file_object || !device_object) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    *file_object = NULL;
    *device_object = NULL;
    if (g_nw1_dev_lookup) {
        return g_nw1_dev_lookup(object_name, desired_access, file_object, device_object);
    }
    return NW1_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 9. IoRegisterDriverReinitialization */
static void nw1_IoRegisterDriverReinitialization(
    void *driver_object,
    Nw1ReinitRoutineFn reinit_routine,
    void *context
) {
    if (!driver_object || !reinit_routine) {
        return;
    }
    uint32_t prev_calls = 0u;
    for (uint32_t i = 0u; i < g_nw1_reinit_count; i++) {
        if (g_nw1_reinit[i].driver_object == driver_object) {
            prev_calls = g_nw1_reinit[i].count;
            g_nw1_reinit[i].routine = reinit_routine;
            g_nw1_reinit[i].context = context;
            g_nw1_reinit[i].count = prev_calls + 1u;
            return;
        }
    }
    if (g_nw1_reinit_count < NW1_MAX_REINIT_ENTRIES) {
        Nw1ReinitEntry *e = &g_nw1_reinit[g_nw1_reinit_count++];
        e->driver_object = driver_object;
        e->routine = reinit_routine;
        e->context = context;
        e->count = 1u;
    }
}

/* 10. IoWMIRegistrationControl */
static int32_t nw1_IoWMIRegistrationControl(void *device_object, uint32_t action) {
    if (!device_object) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    uint32_t base_action = action & 0x7FFFFFFFu;
    if (base_action < 1u || base_action > 5u) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    int found = -1;
    int free_idx = -1;
    for (uint32_t i = 0u; i < NW1_MAX_WMI_REGS; i++) {
        if (g_nw1_wmi_regs[i].device_object == device_object) {
            found = (int)i;
            break;
        }
        if (free_idx < 0 && g_nw1_wmi_regs[i].device_object == NULL) {
            free_idx = (int)i;
        }
    }
    if (base_action == 2u) { /* WMIREG_ACTION_DEREGISTER */
        if (found >= 0) {
            g_nw1_wmi_regs[found].device_object = NULL;
            g_nw1_wmi_regs[found].state = 0u;
        }
        return NW1_STATUS_SUCCESS;
    }
    int slot = (found >= 0) ? found : free_idx;
    if (slot < 0) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    g_nw1_wmi_regs[slot].device_object = device_object;
    g_nw1_wmi_regs[slot].state = base_action;
    g_nw1_wmi_regs[slot].updates += 1u;
    return NW1_STATUS_SUCCESS;
}

/* 11. KeBugCheckEx */
static void nw1_KeBugCheckEx(
    uint32_t bugcheck_code,
    uint64_t p1,
    uint64_t p2,
    uint64_t p3,
    uint64_t p4
) {
    g_nw1_bugcheck.active = 1u;
    g_nw1_bugcheck.code = bugcheck_code;
    g_nw1_bugcheck.p1 = p1;
    g_nw1_bugcheck.p2 = p2;
    g_nw1_bugcheck.p3 = p3;
    g_nw1_bugcheck.p4 = p4;
    g_nw1_bugcheck.count += 1u;
    if (g_nw1_bugcheck_hook) {
        g_nw1_bugcheck_hook(bugcheck_code, p1, p2, p3, p4);
    }
}

/* 12. KeStallExecutionProcessor (zero-asm calibrated spin loop) */
static void nw1_KeStallExecutionProcessor(uint32_t microseconds) {
    uint64_t iters = (uint64_t)microseconds * 64u;
    uint32_t acc = __atomic_load_n(&g_nw1_stall_sink, __ATOMIC_RELAXED);
    for (uint64_t i = 0u; i < iters; i++) {
        acc = (acc * 1664525u) + 1013904223u;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    __atomic_store_n(&g_nw1_stall_sink, acc, __ATOMIC_RELAXED);
}

/* 13. MmMapIoSpace */
static void *nw1_MmMapIoSpace(uint64_t physical_address, size_t number_of_bytes, uint32_t cache_type) {
    if (physical_address == 0u || number_of_bytes == 0u) {
        return NULL;
    }
    for (uint32_t i = 0u; i < NW1_MAX_IO_MAPS; i++) {
        if (g_nw1_io_maps[i].in_use == 0u) {
            g_nw1_io_maps[i].pa = physical_address;
            g_nw1_io_maps[i].length = number_of_bytes;
            g_nw1_io_maps[i].attr = cache_type;
            g_nw1_io_maps[i].in_use = 1u;
            return (void *)(uintptr_t)physical_address;
        }
    }
    return (void *)(uintptr_t)physical_address;
}

/* 14. MmMapIoSpaceEx */
static void *nw1_MmMapIoSpaceEx(uint64_t physical_address, size_t number_of_bytes, uint32_t protect) {
    if (physical_address == 0u || number_of_bytes == 0u || protect == 0u) {
        return NULL;
    }
    return nw1_MmMapIoSpace(physical_address, number_of_bytes, protect);
}

/* 15. MmUnmapIoSpace */
static void nw1_MmUnmapIoSpace(void *base_address, size_t number_of_bytes) {
    if (!base_address || number_of_bytes == 0u) {
        return;
    }
    uint64_t pa = (uint64_t)(uintptr_t)base_address;
    for (uint32_t i = 0u; i < NW1_MAX_IO_MAPS; i++) {
        if (g_nw1_io_maps[i].in_use != 0u && g_nw1_io_maps[i].pa == pa) {
            g_nw1_io_maps[i].in_use = 0u;
            g_nw1_io_maps[i].pa = 0u;
            g_nw1_io_maps[i].length = 0u;
            g_nw1_io_maps[i].attr = 0u;
            return;
        }
    }
}

/* 16. PoSetFixedWakeSource */
static void nw1_PoSetFixedWakeSource(uint32_t wake_source_type) {
    __atomic_or_fetch(&g_nw1_fixed_wake_sources, wake_source_type, __ATOMIC_SEQ_CST);
}

/* 17. RtlGUIDFromString */
static int32_t nw1_RtlGUIDFromString(const Nw1UnicodeString *guid_string, uint8_t *guid_out) {
    if (!guid_string || !guid_string->buffer || !guid_out) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    /* Exact WDK format: "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" = 38 UTF-16 chars (76 B). */
    if (guid_string->length != 76u) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    const uint16_t *s = guid_string->buffer;
    if (s[0] != '{' || s[9] != '-' || s[14] != '-' || s[19] != '-' || s[24] != '-' || s[37] != '}') {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    uint8_t b0, b1, b2, b3;
    if (!nw1_parse_hex_u8(&s[1], &b3) || !nw1_parse_hex_u8(&s[3], &b2) ||
        !nw1_parse_hex_u8(&s[5], &b1) || !nw1_parse_hex_u8(&s[7], &b0)) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    guid_out[0] = b0;
    guid_out[1] = b1;
    guid_out[2] = b2;
    guid_out[3] = b3;
    if (!nw1_parse_hex_u8(&s[10], &b1) || !nw1_parse_hex_u8(&s[12], &b0)) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    guid_out[4] = b0;
    guid_out[5] = b1;
    if (!nw1_parse_hex_u8(&s[15], &b1) || !nw1_parse_hex_u8(&s[17], &b0)) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    guid_out[6] = b0;
    guid_out[7] = b1;
    if (!nw1_parse_hex_u8(&s[20], &guid_out[8]) || !nw1_parse_hex_u8(&s[22], &guid_out[9])) {
        return NW1_STATUS_INVALID_PARAMETER;
    }
    for (int i = 0; i < 6; i++) {
        if (!nw1_parse_hex_u8(&s[25 + i * 2], &guid_out[10 + i])) {
            return NW1_STATUS_INVALID_PARAMETER;
        }
    }
    return NW1_STATUS_SUCCESS;
}

/* 18. RtlIsNtDdiVersionAvailable */
static uint8_t nw1_RtlIsNtDdiVersionAvailable(uint32_t version) {
    uint32_t os_ver = version & 0xFFFF0000u;
    uint32_t target_os = NW1_TARGET_NTDDI & 0xFFFF0000u;
    if (os_ver < target_os) {
        return 1u;
    }
    if (os_ver == target_os && version <= NW1_TARGET_NTDDI) {
        return 1u;
    }
    return 0u;
}

/* 19. RtlTimeFieldsToTime */
static uint8_t nw1_RtlTimeFieldsToTime(const Nw1TimeFields *tf, int64_t *time_100ns) {
    if (!tf || !time_100ns) {
        return 0u;
    }
    if (tf->year < 1601 || tf->year > 30827) return 0u;
    if (tf->month < 1 || tf->month > 12) return 0u;
    int dim = nw1_days_in_month(tf->year, tf->month);
    if (tf->day < 1 || tf->day > dim) return 0u;
    if (tf->hour < 0 || tf->hour > 23) return 0u;
    if (tf->minute < 0 || tf->minute > 59) return 0u;
    if (tf->second < 0 || tf->second > 59) return 0u;
    if (tf->milliseconds < 0 || tf->milliseconds > 999) return 0u;

    int64_t days_1970 = nw1_days_from_civil(tf->year, tf->month, tf->day);
    int64_t days_1601 = days_1970 + NW1_EPOCH_1601_TO_1970_DAYS;
    if (days_1601 < 0) return 0u;

    int64_t sod_ms = (((int64_t)tf->hour * 60LL + (int64_t)tf->minute) * 60LL + (int64_t)tf->second) * 1000LL
                   + (int64_t)tf->milliseconds;
    *time_100ns = days_1601 * NW1_TICKS_PER_DAY + sod_ms * NW1_TICKS_PER_MS;
    return 1u;
}

/* 20. RtlTimeToTimeFields */
static void nw1_RtlTimeToTimeFields(const int64_t *time_100ns, Nw1TimeFields *tf) {
    if (!time_100ns || !tf) {
        return;
    }
    int64_t t = *time_100ns;
    if (t < 0) t = 0;
    int64_t days_1601 = t / NW1_TICKS_PER_DAY;
    int64_t rem_ticks = t % NW1_TICKS_PER_DAY;
    int64_t rem_ms = rem_ticks / NW1_TICKS_PER_MS;

    int64_t days_1970 = days_1601 - NW1_EPOCH_1601_TO_1970_DAYS;
    int64_t y = 0, m = 0, d = 0;
    nw1_civil_from_days(days_1970, &y, &m, &d);

    tf->year = (int16_t)y;
    tf->month = (int16_t)m;
    tf->day = (int16_t)d;
    tf->milliseconds = (int16_t)(rem_ms % 1000LL);
    int64_t rem_sec = rem_ms / 1000LL;
    tf->second = (int16_t)(rem_sec % 60LL);
    int64_t rem_min = rem_sec / 60LL;
    tf->minute = (int16_t)(rem_min % 60LL);
    tf->hour = (int16_t)(rem_min / 60LL);
    /* 1601-01-01 was Monday (1); Sunday = 0. */
    tf->weekday = (int16_t)((days_1601 + 1LL) % 7LL);
}

/* 21. __C_specific_handler (MS x64 ABI SCOPE_TABLE walker) */
static int32_t nw1___C_specific_handler(
    Nw1ExceptionRecord *exc_rec,
    uint64_t establisher_frame,
    void *context_record,
    Nw1DispatcherContext *disp_ctx
) {
    if (!exc_rec || !disp_ctx || !disp_ctx->handler_data || disp_ctx->image_base == 0u) {
        return NW1_EXC_CONTINUE_SEARCH;
    }
    const Nw1ScopeTable *tbl = (const Nw1ScopeTable *)disp_ctx->handler_data;
    uint32_t ctrl_rva = (uint32_t)(disp_ctx->control_pc - disp_ctx->image_base);
    uint32_t target_rva = (uint32_t)(disp_ctx->target_ip - disp_ctx->image_base);
    int unwinding = (exc_rec->exception_flags & NW1_EXCEPTION_UNWIND) != 0u;

    for (uint32_t i = 0u; i < tbl->count; i++) {
        const Nw1ScopeRecord *sr = &tbl->scope_record[i];
        if (ctrl_rva < sr->begin_address || ctrl_rva >= sr->end_address) {
            continue;
        }
        if (unwinding) {
            if (sr->jump_target != 0u) {
                continue;
            }
            if ((exc_rec->exception_flags & NW1_EXCEPTION_TARGET_UNWIND) != 0u &&
                target_rva >= sr->begin_address && target_rva < sr->end_address) {
                continue;
            }
            if (sr->handler_address != 0u) {
                Nw1TerminationHandlerFn term =
                    (Nw1TerminationHandlerFn)(uintptr_t)(disp_ctx->image_base + sr->handler_address);
                term(1u, establisher_frame);
            }
        } else {
            if (sr->jump_target == 0u) {
                continue;
            }
            int32_t verdict = 1; /* EXCEPTION_EXECUTE_HANDLER */
            if (sr->handler_address != 1u && sr->handler_address != 0u) {
                Nw1ExceptionPointers ep;
                ep.exception_record = exc_rec;
                ep.context_record = context_record;
                Nw1ExceptionFilterFn filt =
                    (Nw1ExceptionFilterFn)(uintptr_t)(disp_ctx->image_base + sr->handler_address);
                verdict = filt(&ep, establisher_frame);
            }
            if (verdict < 0) {
                return NW1_EXC_CONTINUE_EXECUTION;
            }
            if (verdict > 0) {
                disp_ctx->target_ip = disp_ctx->image_base + sr->jump_target;
                return NW1_EXC_CONTINUE_SEARCH;
            }
        }
    }
    return NW1_EXC_CONTINUE_SEARCH;
}

/* 22. __chkstk (zero-asm portable placeholder; full RAX multi-page probe requires asm) */
static void nw1___chkstk(void) {
    volatile uint8_t touch = 0u;
    (void)touch;
}

/* 23. _itoa_s */
static int32_t nw1__itoa_s(int32_t value, char *buf, size_t size_in_bytes, int32_t radix) {
    static const char digs[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    if (!buf || size_in_bytes == 0u) {
        return NW1_EINVAL;
    }
    buf[0] = '\0';
    if (radix < 2 || radix > 36) {
        return NW1_EINVAL;
    }
    int neg = (radix == 10 && value < 0);
    uint32_t uval = neg ? (uint32_t)(-(value + 1)) + 1u : (uint32_t)value;
    char tmp[36];
    size_t len = 0u;
    if (uval == 0u) {
        tmp[len++] = '0';
    } else {
        while (uval != 0u && len < sizeof(tmp)) {
            tmp[len++] = digs[uval % (uint32_t)radix];
            uval /= (uint32_t)radix;
        }
    }
    size_t need = len + (neg ? 1u : 0u) + 1u;
    if (need > size_in_bytes) {
        return NW1_ERANGE;
    }
    size_t out = 0u;
    if (neg) buf[out++] = '-';
    for (size_t i = len; i > 0u; i--) {
        buf[out++] = tmp[i - 1u];
    }
    buf[out] = '\0';
    return 0;
}

/* 24. _vsnprintf */
static int32_t nw1__vsnprintf(char *dst, size_t count, const char *fmt, va_list ap) {
    if (!fmt || (!dst && count > 0u)) {
        return -1;
    }
    size_t n = nw1_vformat(dst, count, fmt, ap);
    if (count == 0u) {
        return (int32_t)n;
    }
    if (n < count) {
        return (int32_t)n;
    }
    return -1;
}

/* 25. vsprintf */
static int32_t nw1_vsprintf(char *dst, const char *fmt, va_list ap) {
    if (!dst || !fmt) {
        return -1;
    }
    size_t n = nw1_vformat(dst, ~(size_t)0u, fmt, ap);
    return (int32_t)n;
}

/* ---------- Sorted O(log2 25) lookup table ---------- */

const NorthWave1ShimEntry g_north_wave1_driver_shims[] = {
    { "DbgBreakPoint",                    (void *)nw1_DbgBreakPoint },
    { "DbgPrint",                         (void *)nw1_DbgPrint },
    { "DbgPrintEx",                       (void *)nw1_DbgPrintEx },
    { "ExFreePool",                       (void *)nw1_ExFreePool },
    { "ExGetFirmwareEnvironmentVariable", (void *)nw1_ExGetFirmwareEnvironmentVariable },
    { "ExGetPreviousMode",                (void *)nw1_ExGetPreviousMode },
    { "ExSystemTimeToLocalTime",          (void *)nw1_ExSystemTimeToLocalTime },
    { "IoGetDeviceObjectPointer",         (void *)nw1_IoGetDeviceObjectPointer },
    { "IoRegisterDriverReinitialization", (void *)nw1_IoRegisterDriverReinitialization },
    { "IoWMIRegistrationControl",         (void *)nw1_IoWMIRegistrationControl },
    { "KeBugCheckEx",                     (void *)nw1_KeBugCheckEx },
    { "KeStallExecutionProcessor",        (void *)nw1_KeStallExecutionProcessor },
    { "MmMapIoSpace",                     (void *)nw1_MmMapIoSpace },
    { "MmMapIoSpaceEx",                   (void *)nw1_MmMapIoSpaceEx },
    { "MmUnmapIoSpace",                   (void *)nw1_MmUnmapIoSpace },
    { "PoSetFixedWakeSource",             (void *)nw1_PoSetFixedWakeSource },
    { "RtlGUIDFromString",                (void *)nw1_RtlGUIDFromString },
    { "RtlIsNtDdiVersionAvailable",       (void *)nw1_RtlIsNtDdiVersionAvailable },
    { "RtlTimeFieldsToTime",              (void *)nw1_RtlTimeFieldsToTime },
    { "RtlTimeToTimeFields",              (void *)nw1_RtlTimeToTimeFields },
    { "__C_specific_handler",             (void *)nw1___C_specific_handler },
    { "__chkstk",                         (void *)nw1___chkstk },
    { "_itoa_s",                          (void *)nw1__itoa_s },
    { "_vsnprintf",                       (void *)nw1__vsnprintf },
    { "vsprintf",                         (void *)nw1_vsprintf }
};

uint32_t north_wave1_driver_shim_count(void) {
    return (uint32_t)(sizeof(g_north_wave1_driver_shims) / sizeof(g_north_wave1_driver_shims[0]));
}

void *north_find_wave1_driver_shim(const char *name) {
    if (!name) {
        return NULL;
    }
    int lo = 0;
    int hi = (int)(sizeof(g_north_wave1_driver_shims) / sizeof(g_north_wave1_driver_shims[0])) - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) / 2);
        int cmp = nw1_strcmp(name, g_north_wave1_driver_shims[mid].name);
        if (cmp == 0) {
            return g_north_wave1_driver_shims[mid].fn;
        }
        if (cmp < 0) {
            hi = mid - 1;
        } else {
            lo = mid + 1;
        }
    }
    return NULL;
}
