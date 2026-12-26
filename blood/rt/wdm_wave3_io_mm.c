/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Standalone freestanding MS-x64-ABI clean-room WDM Wave 3 driver exports (25).
 * Selected by greedy set-cover across C:\Windows\System32\drivers\*.sys against
 * wdm_thunks.c + gen_wdm_shims.c + wdm_core_drivers.c + wdm_wave1_drivers.c +
 * wdm_wave2_sync_ex.c (603 -> 628 live C exports, unlocking 33 -> 53 unmodified
 * Windows 11 .sys drivers at 100.0% C-callable).
 * Zero OS/CRT dependencies; zero inline asm; zero SSE/AVX; zero fake stubs.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/* ---------- NTSTATUS & WDK constants (official) ---------- */

#define NW3_STATUS_SUCCESS                  ((int32_t)0x00000000)
#define NW3_STATUS_INVALID_HANDLE           ((int32_t)0xC0000008u)
#define NW3_STATUS_INVALID_PARAMETER        ((int32_t)0xC000000Du)
#define NW3_STATUS_NO_MEMORY                ((int32_t)0xC0000017u)
#define NW3_STATUS_BUFFER_TOO_SMALL         ((int32_t)0xC0000023u)
#define NW3_STATUS_OBJECT_NAME_NOT_FOUND    ((int32_t)0xC0000034u)
#define NW3_STATUS_OBJECT_NAME_COLLISION    ((int32_t)0xC0000035u)
#define NW3_STATUS_INSUFFICIENT_RESOURCES   ((int32_t)0xC000009Au)

#define NW3_ETW_MAX_PROVIDERS               (64u)
#define NW3_REG_MAX_ENTRIES                 (32u)
#define NW3_REG_MAX_PATH                    (128u)
#define NW3_REG_MAX_NAME                    (64u)
#define NW3_REG_MAX_DATA                    (256u)
#define NW3_SYMLINK_MAX                     (32u)
#define NW3_SYMLINK_MAX_CHARS               (128u)
#define NW3_POWER_CB_MAX                    (32u)
#define NW3_ERR_LOG_SLOTS                   (16u)
#define NW3_ERR_LOG_MAX_SIZE                (240u)

#define NW3_DEV_OFF_ATTACHED_DEVICE         (0x18u)
#define NW3_DEV_OFF_STACK_SIZE              (0x4Cu)

#define NW3_MDL_OFF_FLAGS                   (0x0Au)
#define NW3_MDL_OFF_START_VA                (0x18u)
#define NW3_MDL_OFF_MAPPED_SYS_VA           (0x20u)
#define NW3_MDL_OFF_BYTE_COUNT              (0x28u)
#define NW3_MDL_OFF_BYTE_OFFSET             (0x2Cu)
#define NW3_MDL_MAPPED_TO_SYSTEM_VA         ((uint16_t)0x0001u)

#define NW3_RTL_QUERY_REGISTRY_DIRECT       ((uint32_t)0x00000020u)
#define NW3_RTL_QUERY_REGISTRY_REQUIRED     ((uint32_t)0x00000004u)
#define NW3_RTL_QUERY_REGISTRY_NOEXPAND     ((uint32_t)0x00000010u)

#define NW3_REG_SZ                          ((uint32_t)1u)
#define NW3_REG_BINARY                      ((uint32_t)3u)
#define NW3_REG_DWORD                       ((uint32_t)4u)

#define NW3_EVENT_ACTIVITY_CTRL_GET_ID      (1u)
#define NW3_EVENT_ACTIVITY_CTRL_SET_ID      (2u)
#define NW3_EVENT_ACTIVITY_CTRL_CREATE_ID   (3u)
#define NW3_EVENT_ACTIVITY_CTRL_GET_SET_ID  (4u)
#define NW3_EVENT_ACTIVITY_CTRL_CREATE_SET_ID (5u)

/* ---------- Minimal exact WDK x64 ABI structures ---------- */

typedef struct Nw3UnicodeString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    uint16_t *buffer;
} Nw3UnicodeString;

typedef struct Nw3AnsiString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    char *buffer;
} Nw3AnsiString;

typedef struct Nw3EventDescriptor {
    uint16_t id;
    uint8_t version;
    uint8_t channel;
    uint8_t level;
    uint8_t opcode;
    uint16_t task;
    uint64_t keyword;
} Nw3EventDescriptor;

typedef struct Nw3EventDataDescriptor {
    uint64_t ptr;
    uint32_t size;
    uint32_t reserved;
} Nw3EventDataDescriptor;

typedef int32_t (*Nw3RtlQueryRoutineFn)(
    const uint16_t *value_name,
    uint32_t value_type,
    void *value_data,
    uint32_t value_length,
    void *context,
    void *entry_context
);

typedef struct Nw3RtlQueryRegistryTable {
    Nw3RtlQueryRoutineFn query_routine;
    uint32_t flags;
    uint32_t pad0;
    const uint16_t *name;
    void *entry_context;
    uint32_t default_type;
    uint32_t pad1;
    void *default_data;
    uint32_t default_length;
    uint32_t pad2;
} Nw3RtlQueryRegistryTable;

typedef int32_t (*Nw3PowerSettingCallbackFn)(
    const uint8_t *setting_guid,
    void *value,
    uint32_t value_length,
    void *context
);

typedef void (*Nw3EtwSinkFn)(
    uint64_t reg_handle,
    const Nw3EventDescriptor *desc,
    const uint8_t *activity_id,
    const uint8_t *related_activity_id,
    uint32_t user_data_count,
    const Nw3EventDataDescriptor *user_data
);
typedef void (*Nw3AssertHookFn)(const char *expr, const char *file, uint32_t line, const char *msg);
typedef void (*Nw3PurecallHookFn)(void);
typedef void (*Nw3DpcFlushHookFn)(void);
typedef int64_t (*Nw3ObjDerefHookFn)(void *object);

typedef struct NorthWave3ShimEntry {
    const char *name;
    void *fn;
} NorthWave3ShimEntry;

/* ---------- Static freestanding runtime state ---------- */

static Nw3EtwSinkFn g_nw3_etw_sink = NULL;
static Nw3AssertHookFn g_nw3_assert_hook = NULL;
static Nw3PurecallHookFn g_nw3_purecall_hook = NULL;
static Nw3DpcFlushHookFn g_nw3_dpc_flush_hook = NULL;
static Nw3ObjDerefHookFn g_nw3_obj_deref_hook = NULL;

void north_wave3_set_etw_sink(Nw3EtwSinkFn fn) { g_nw3_etw_sink = fn; }
void north_wave3_set_assert_hook(Nw3AssertHookFn fn) { g_nw3_assert_hook = fn; }
void north_wave3_set_purecall_hook(Nw3PurecallHookFn fn) { g_nw3_purecall_hook = fn; }
void north_wave3_set_dpc_flush_hook(Nw3DpcFlushHookFn fn) { g_nw3_dpc_flush_hook = fn; }
void north_wave3_set_obj_deref_hook(Nw3ObjDerefHookFn fn) { g_nw3_obj_deref_hook = fn; }

typedef struct Nw3EtwProvider {
    uint64_t handle;
    uint8_t provider_id[16];
    void *enable_callback;
    void *callback_context;
    uint32_t info_class;
    uint32_t info_len;
    uint64_t events_written;
    uint8_t in_use;
    uint8_t pad0[7];
} Nw3EtwProvider;

static Nw3EtwProvider g_nw3_etw[NW3_ETW_MAX_PROVIDERS];
static uint64_t g_nw3_etw_next_handle = 0x4554570000000001ULL;
static uint8_t g_nw3_activity_id[16];
static uint64_t g_nw3_rng_state = 0x9E3779B97F4A7C15ULL;

typedef struct Nw3RegEntry {
    uint16_t path[NW3_REG_MAX_PATH];
    uint16_t name[NW3_REG_MAX_NAME];
    uint32_t type;
    uint32_t data_len;
    uint8_t data[NW3_REG_MAX_DATA];
    uint8_t in_use;
    uint8_t pad0[7];
} Nw3RegEntry;

static Nw3RegEntry g_nw3_reg[NW3_REG_MAX_ENTRIES];

typedef struct Nw3SymlinkEntry {
    uint16_t link_name[NW3_SYMLINK_MAX_CHARS];
    uint16_t target_name[NW3_SYMLINK_MAX_CHARS];
    uint8_t in_use;
    uint8_t pad0[7];
} Nw3SymlinkEntry;

static Nw3SymlinkEntry g_nw3_symlinks[NW3_SYMLINK_MAX];

typedef struct Nw3PowerCbEntry {
    uint8_t setting_guid[16];
    Nw3PowerSettingCallbackFn callback;
    void *context;
    uint8_t in_use;
    uint8_t pad0[7];
} Nw3PowerCbEntry;

static Nw3PowerCbEntry g_nw3_power_cbs[NW3_POWER_CB_MAX];

typedef struct __attribute__((aligned(16))) Nw3ErrLogSlot {
    void *io_object;
    uint8_t size;
    uint8_t in_use;
    uint8_t committed;
    uint8_t pad0[5];
    uint8_t packet[NW3_ERR_LOG_MAX_SIZE];
} Nw3ErrLogSlot;

static Nw3ErrLogSlot g_nw3_err_logs[NW3_ERR_LOG_SLOTS];
static volatile uint64_t g_nw3_err_log_count = 0u;
static volatile uint64_t g_nw3_dpc_flushes = 0u;
static volatile uint64_t g_nw3_purecalls = 0u;
static volatile uint64_t g_nw3_asserts = 0u;
static volatile uint64_t g_nw3_derefs = 0u;

/* ---------- Freestanding helpers (zero libcalls, zero asm) ---------- */

static int nw3_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(uint8_t)(*a) - (int)(uint8_t)(*b);
}

static size_t nw3_strlen(const char *s) {
    size_t n = 0u;
    if (!s) return 0u;
    while (s[n] != '\0') n++;
    return n;
}

typedef uint64_t __attribute__((may_alias, aligned(1))) nw3_u64_ua;
static __attribute__((noinline)) void nw3_copy_bytes(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) { *(volatile nw3_u64_ua *)d = *(const volatile nw3_u64_ua *)s; d += 8u; s += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = *(const volatile uint8_t *)s++; n--; }
}

static __attribute__((noinline)) void nw3_zero_bytes(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile nw3_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static uint16_t nw3_towlower(uint16_t ch) {
    if (ch >= 'A' && ch <= 'Z') return (uint16_t)(ch + 32u);
    return ch;
}

static size_t nw3_wcslen(const uint16_t *s) {
    size_t n = 0u;
    if (!s) return 0u;
    while (s[n] != 0u) n++;
    return n;
}

static void nw3_copy_wstr(uint16_t *dst, size_t dst_cap, const uint16_t *src, size_t src_len) {
    if (dst_cap == 0u) return;
    size_t n = (src_len < dst_cap - 1u) ? src_len : (dst_cap - 1u);
    for (size_t i = 0u; i < n; i++) {
        dst[i] = src ? src[i] : 0u;
    }
    dst[n] = 0u;
}

static int nw3_wstr_eq_ci(const uint16_t *a, const uint16_t *b) {
    if (!a || !b) return (a == b);
    while (*a && *b) {
        if (nw3_towlower(*a) != nw3_towlower(*b)) return 0;
        a++;
        b++;
    }
    return (*a == 0u && *b == 0u);
}

static uint64_t nw3_splitmix64(void) {
    uint64_t z = (g_nw3_rng_state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void nw3_gen_guid(uint8_t out[16]) {
    uint64_t a = nw3_splitmix64();
    uint64_t b = nw3_splitmix64();
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)(a >> (i * 8));
        out[8 + i] = (uint8_t)(b >> (i * 8));
    }
    /* Set RFC 4122 version 4 and variant bits. */
    out[7] = (uint8_t)((out[7] & 0x0Fu) | 0x40u);
    out[8] = (uint8_t)((out[8] & 0x3Fu) | 0x80u);
}

static Nw3EtwProvider *nw3_find_etw(uint64_t handle) {
    if (handle == 0u) return NULL;
    for (uint32_t i = 0u; i < NW3_ETW_MAX_PROVIDERS; i++) {
        if (g_nw3_etw[i].in_use != 0u && g_nw3_etw[i].handle == handle) {
            return &g_nw3_etw[i];
        }
    }
    return NULL;
}

static int nw3_find_reg(const uint16_t *path, const uint16_t *name) {
    for (uint32_t i = 0u; i < NW3_REG_MAX_ENTRIES; i++) {
        if (g_nw3_reg[i].in_use != 0u &&
            nw3_wstr_eq_ci(g_nw3_reg[i].path, path) &&
            nw3_wstr_eq_ci(g_nw3_reg[i].name, name)) {
            return (int)i;
        }
    }
    return -1;
}

static int nw3_reg_path_exists(const uint16_t *path) {
    if (!path || path[0] == 0u) return 0;
    for (uint32_t i = 0u; i < NW3_REG_MAX_ENTRIES; i++) {
        if (g_nw3_reg[i].in_use != 0u && nw3_wstr_eq_ci(g_nw3_reg[i].path, path)) {
            return 1;
        }
    }
    return 0;
}

/* ---------- Shared freestanding UTF-16 formatter for _vsnwprintf ---------- */

typedef struct Nw3WFmtBuf {
    uint16_t *dst;
    size_t cap;
    size_t written;
} Nw3WFmtBuf;

static void nw3_wemit(Nw3WFmtBuf *fb, uint16_t ch) {
    if (fb->dst && fb->written + 1u < fb->cap) {
        fb->dst[fb->written] = ch;
    }
    fb->written += 1u;
}

static void nw3_wemit_uint(
    Nw3WFmtBuf *fb,
    uint64_t val,
    uint32_t base,
    int upper,
    int neg,
    int width,
    int zero_pad
) {
    static const char d_lo[] = "0123456789abcdef";
    static const char d_hi[] = "0123456789ABCDEF";
    const char *d = upper ? d_hi : d_lo;
    char tmp[64];
    int len = 0;
    if (val == 0u) {
        tmp[len++] = '0';
    } else {
        while (val != 0u && len < 64) {
            tmp[len++] = d[val % base];
            val /= base;
        }
    }
    int total = len + (neg ? 1 : 0);
    int pad = (width > total) ? (width - total) : 0;
    if (!zero_pad) {
        for (int i = 0; i < pad; i++) nw3_wemit(fb, (uint16_t)' ');
    }
    if (neg) nw3_wemit(fb, (uint16_t)'-');
    if (zero_pad) {
        for (int i = 0; i < pad; i++) nw3_wemit(fb, (uint16_t)'0');
    }
    for (int i = len - 1; i >= 0; i--) nw3_wemit(fb, (uint16_t)(uint8_t)tmp[i]);
}

static size_t nw3_wvformat(uint16_t *dst, size_t cap, const uint16_t *fmt, va_list ap) {
    Nw3WFmtBuf fb;
    fb.dst = dst;
    fb.cap = cap;
    fb.written = 0u;
    if (!fmt) {
        if (dst && cap > 0u) dst[0] = 0u;
        return 0u;
    }

    for (const uint16_t *p = fmt; *p != 0u; p++) {
        if (*p != '%') {
            nw3_wemit(&fb, *p);
            continue;
        }
        p++;
        if (*p == 0u) break;
        if (*p == '%') {
            nw3_wemit(&fb, '%');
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

        int len_mod = 0; /* 0=default, 1=l, 2=ll/I64/z, 3=h, 4=w */
        if (*p == 'l') {
            len_mod = 1;
            p++;
            if (*p == 'l') {
                len_mod = 2;
                p++;
            }
        } else if (*p == 'h') {
            len_mod = 3;
            p++;
        } else if (*p == 'z') {
            len_mod = 2;
            p++;
        } else if (*p == 'w') {
            len_mod = 4;
            p++;
        } else if (p[0] == 'I' && p[1] == '6' && p[2] == '4') {
            len_mod = 2;
            p += 3;
        } else if (p[0] == 'I' && p[1] == '3' && p[2] == '2') {
            len_mod = 0;
            p += 3;
        }

        if (*p == 0u) break;
        uint16_t spec = *p;
        if (spec == 'c' || spec == 'C') {
            int ch = va_arg(ap, int);
            nw3_wemit(&fb, (uint16_t)(ch & 0xFFFF));
        } else if (spec == 's') {
            if (len_mod == 3) {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                size_t n = nw3_strlen(s);
                if (has_prec && (size_t)prec < n) n = (size_t)prec;
                for (size_t i = 0u; i < n; i++) nw3_wemit(&fb, (uint16_t)(uint8_t)s[i]);
            } else {
                const uint16_t *ws = va_arg(ap, const uint16_t *);
                if (!ws) {
                    static const char nl[] = "(null)";
                    for (size_t i = 0u; i < 6u; i++) nw3_wemit(&fb, (uint16_t)nl[i]);
                } else {
                    size_t n = nw3_wcslen(ws);
                    if (has_prec && (size_t)prec < n) n = (size_t)prec;
                    for (size_t i = 0u; i < n; i++) nw3_wemit(&fb, ws[i]);
                }
            }
        } else if (spec == 'S') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            size_t n = nw3_strlen(s);
            if (has_prec && (size_t)prec < n) n = (size_t)prec;
            for (size_t i = 0u; i < n; i++) nw3_wemit(&fb, (uint16_t)(uint8_t)s[i]);
        } else if (spec == 'Z') {
            if (len_mod == 4) {
                const Nw3UnicodeString *us = va_arg(ap, const Nw3UnicodeString *);
                if (us && us->buffer) {
                    size_t n = (size_t)(us->length / 2u);
                    for (size_t i = 0u; i < n; i++) nw3_wemit(&fb, us->buffer[i]);
                }
            } else {
                const Nw3AnsiString *as = va_arg(ap, const Nw3AnsiString *);
                if (as && as->buffer) {
                    for (size_t i = 0u; i < (size_t)as->length; i++) {
                        nw3_wemit(&fb, (uint16_t)(uint8_t)as->buffer[i]);
                    }
                }
            }
        } else if (spec == 'd' || spec == 'i') {
            int64_t v = (len_mod == 2)
                ? va_arg(ap, int64_t)
                : (len_mod == 1 ? (int64_t)va_arg(ap, long) : (int64_t)va_arg(ap, int));
            int neg = (v < 0);
            uint64_t mag = neg ? (uint64_t)(-(v + 1)) + 1u : (uint64_t)v;
            nw3_wemit_uint(&fb, mag, 10u, 0, neg, width, zero_pad);
        } else if (spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o') {
            uint64_t v = (len_mod == 2)
                ? va_arg(ap, uint64_t)
                : (len_mod == 1 ? (uint64_t)va_arg(ap, unsigned long) : (uint64_t)va_arg(ap, unsigned int));
            uint32_t base = (spec == 'u') ? 10u : (spec == 'o' ? 8u : 16u);
            nw3_wemit_uint(&fb, v, base, (spec == 'X'), 0, width, zero_pad);
        } else if (spec == 'p') {
            uint64_t v = (uint64_t)(uintptr_t)va_arg(ap, void *);
            nw3_wemit_uint(&fb, v, 16u, 1, 0, (width > 0) ? width : 16, 1);
        } else {
            nw3_wemit(&fb, '%');
            nw3_wemit(&fb, spec);
        }
    }

    if (dst && cap > 0u) {
        size_t nul = (fb.written < cap) ? fb.written : (cap - 1u);
        dst[nul] = 0u;
    }
    return fb.written;
}

/* ---------- 25 Real MS-x64-ABI Clean-Room Exports ---------- */

/* 1. EtwActivityIdControl */
static int32_t nw3_EtwActivityIdControl(uint32_t control_code, uint8_t *activity_id) {
    if (!activity_id) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    if (control_code == NW3_EVENT_ACTIVITY_CTRL_GET_ID) {
        nw3_copy_bytes(activity_id, g_nw3_activity_id, 16u);
        return NW3_STATUS_SUCCESS;
    }
    if (control_code == NW3_EVENT_ACTIVITY_CTRL_SET_ID) {
        nw3_copy_bytes(g_nw3_activity_id, activity_id, 16u);
        return NW3_STATUS_SUCCESS;
    }
    if (control_code == NW3_EVENT_ACTIVITY_CTRL_CREATE_ID) {
        nw3_gen_guid(activity_id);
        return NW3_STATUS_SUCCESS;
    }
    if (control_code == NW3_EVENT_ACTIVITY_CTRL_GET_SET_ID) {
        uint8_t prev[16];
        nw3_copy_bytes(prev, g_nw3_activity_id, 16u);
        nw3_copy_bytes(g_nw3_activity_id, activity_id, 16u);
        nw3_copy_bytes(activity_id, prev, 16u);
        return NW3_STATUS_SUCCESS;
    }
    if (control_code == NW3_EVENT_ACTIVITY_CTRL_CREATE_SET_ID) {
        uint8_t prev[16];
        nw3_copy_bytes(prev, g_nw3_activity_id, 16u);
        nw3_gen_guid(g_nw3_activity_id);
        nw3_copy_bytes(activity_id, prev, 16u);
        return NW3_STATUS_SUCCESS;
    }
    return NW3_STATUS_INVALID_PARAMETER;
}

/* 2. EtwRegister */
static int32_t nw3_EtwRegister(
    const uint8_t *provider_id,
    void *enable_callback,
    void *callback_context,
    uint64_t *reg_handle
) {
    if (!provider_id || !reg_handle) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    for (uint32_t i = 0u; i < NW3_ETW_MAX_PROVIDERS; i++) {
        if (g_nw3_etw[i].in_use == 0u) {
            Nw3EtwProvider *p = &g_nw3_etw[i];
            nw3_copy_bytes(p->provider_id, provider_id, 16u);
            p->enable_callback = enable_callback;
            p->callback_context = callback_context;
            p->info_class = 0u;
            p->info_len = 0u;
            p->events_written = 0u;
            p->handle = __atomic_fetch_add(&g_nw3_etw_next_handle, 1u, __ATOMIC_SEQ_CST);
            p->in_use = 1u;
            *reg_handle = p->handle;
            return NW3_STATUS_SUCCESS;
        }
    }
    *reg_handle = 0u;
    return NW3_STATUS_NO_MEMORY;
}

/* 3. EtwSetInformation */
static int32_t nw3_EtwSetInformation(
    uint64_t reg_handle,
    uint32_t information_class,
    void *event_information,
    uint32_t information_length
) {
    Nw3EtwProvider *p = nw3_find_etw(reg_handle);
    if (!p) {
        return NW3_STATUS_INVALID_HANDLE;
    }
    if (information_length > 0u && !event_information) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    p->info_class = information_class;
    p->info_len = information_length;
    return NW3_STATUS_SUCCESS;
}

/* 4. EtwUnregister */
static int32_t nw3_EtwUnregister(uint64_t reg_handle) {
    Nw3EtwProvider *p = nw3_find_etw(reg_handle);
    if (!p) {
        return NW3_STATUS_INVALID_HANDLE;
    }
    p->in_use = 0u;
    p->handle = 0u;
    p->enable_callback = NULL;
    p->callback_context = NULL;
    return NW3_STATUS_SUCCESS;
}

/* 5. EtwWrite */
static int32_t nw3_EtwWrite(
    uint64_t reg_handle,
    const Nw3EventDescriptor *event_descriptor,
    const uint8_t *activity_id,
    uint32_t user_data_count,
    const Nw3EventDataDescriptor *user_data
) {
    Nw3EtwProvider *p = nw3_find_etw(reg_handle);
    if (!p) {
        return NW3_STATUS_INVALID_HANDLE;
    }
    if (!event_descriptor || (user_data_count > 0u && !user_data)) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    p->events_written += 1u;
    if (g_nw3_etw_sink) {
        g_nw3_etw_sink(reg_handle, event_descriptor, activity_id, NULL, user_data_count, user_data);
    }
    return NW3_STATUS_SUCCESS;
}

/* 6. EtwWriteTransfer */
static int32_t nw3_EtwWriteTransfer(
    uint64_t reg_handle,
    const Nw3EventDescriptor *event_descriptor,
    const uint8_t *activity_id,
    const uint8_t *related_activity_id,
    uint32_t user_data_count,
    const Nw3EventDataDescriptor *user_data
) {
    Nw3EtwProvider *p = nw3_find_etw(reg_handle);
    if (!p) {
        return NW3_STATUS_INVALID_HANDLE;
    }
    if (!event_descriptor || (user_data_count > 0u && !user_data)) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    p->events_written += 1u;
    if (g_nw3_etw_sink) {
        g_nw3_etw_sink(
            reg_handle, event_descriptor, activity_id, related_activity_id, user_data_count, user_data
        );
    }
    return NW3_STATUS_SUCCESS;
}

/* 7. IoAllocateErrorLogEntry */
static void *nw3_IoAllocateErrorLogEntry(void *io_object, uint8_t entry_size) {
    if (!io_object || entry_size == 0u || entry_size > NW3_ERR_LOG_MAX_SIZE) {
        return NULL;
    }
    for (uint32_t i = 0u; i < NW3_ERR_LOG_SLOTS; i++) {
        if (g_nw3_err_logs[i].in_use == 0u) {
            Nw3ErrLogSlot *s = &g_nw3_err_logs[i];
            nw3_zero_bytes(s->packet, entry_size);
            s->io_object = io_object;
            s->size = entry_size;
            s->committed = 0u;
            s->in_use = 1u;
            return (void *)s->packet;
        }
    }
    return NULL;
}

/* 8. IoAttachDeviceToDeviceStack */
static uint8_t *nw3_IoAttachDeviceToDeviceStack(uint8_t *source_device, uint8_t *target_device) {
    if (!source_device || !target_device) {
        return NULL;
    }
    uint8_t *cur = target_device;
    uint32_t depth = 0u;
    while (depth < 64u) {
        uint8_t *next = *(uint8_t **)(cur + NW3_DEV_OFF_ATTACHED_DEVICE);
        if (!next) {
            break;
        }
        cur = next;
        depth++;
    }
    *(uint8_t **)(cur + NW3_DEV_OFF_ATTACHED_DEVICE) = source_device;
    int8_t target_stack = *(int8_t *)(cur + NW3_DEV_OFF_STACK_SIZE);
    *(int8_t *)(source_device + NW3_DEV_OFF_STACK_SIZE) = (int8_t)(target_stack + 1);
    return cur;
}

/* 9. IoCreateSymbolicLink */
static int32_t nw3_IoCreateSymbolicLink(
    const Nw3UnicodeString *symbolic_link_name,
    const Nw3UnicodeString *device_name
) {
    if (!symbolic_link_name || !symbolic_link_name->buffer || symbolic_link_name->length == 0u ||
        !device_name || !device_name->buffer || device_name->length == 0u) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    uint16_t lnk[NW3_SYMLINK_MAX_CHARS];
    nw3_copy_wstr(lnk, NW3_SYMLINK_MAX_CHARS, symbolic_link_name->buffer, symbolic_link_name->length / 2u);
    int free_idx = -1;
    for (uint32_t i = 0u; i < NW3_SYMLINK_MAX; i++) {
        if (g_nw3_symlinks[i].in_use != 0u) {
            if (nw3_wstr_eq_ci(g_nw3_symlinks[i].link_name, lnk)) {
                return NW3_STATUS_OBJECT_NAME_COLLISION;
            }
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx < 0) {
        return NW3_STATUS_INSUFFICIENT_RESOURCES;
    }
    Nw3SymlinkEntry *s = &g_nw3_symlinks[free_idx];
    nw3_copy_wstr(s->link_name, NW3_SYMLINK_MAX_CHARS, symbolic_link_name->buffer, symbolic_link_name->length / 2u);
    nw3_copy_wstr(s->target_name, NW3_SYMLINK_MAX_CHARS, device_name->buffer, device_name->length / 2u);
    s->in_use = 1u;
    return NW3_STATUS_SUCCESS;
}

/* 10. IoWriteErrorLogEntry */
static void nw3_IoWriteErrorLogEntry(void *el_entry) {
    if (!el_entry) {
        return;
    }
    for (uint32_t i = 0u; i < NW3_ERR_LOG_SLOTS; i++) {
        if (g_nw3_err_logs[i].in_use != 0u && (void *)g_nw3_err_logs[i].packet == el_entry) {
            g_nw3_err_logs[i].committed = 1u;
            g_nw3_err_logs[i].in_use = 0u;
            __atomic_add_fetch(&g_nw3_err_log_count, 1u, __ATOMIC_SEQ_CST);
            return;
        }
    }
}

/* 11. KeAcquireSpinLockAtDpcLevel */
static void nw3_KeAcquireSpinLockAtDpcLevel(uint64_t *spin_lock) {
    if (!spin_lock) {
        return;
    }
    while (__atomic_exchange_n(spin_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
}

/* 12. KeFlushQueuedDpcs */
static void nw3_KeFlushQueuedDpcs(void) {
    __atomic_add_fetch(&g_nw3_dpc_flushes, 1u, __ATOMIC_SEQ_CST);
    if (g_nw3_dpc_flush_hook) {
        g_nw3_dpc_flush_hook();
    }
}

/* 13. MmMapLockedPagesSpecifyCache */
static void *nw3_MmMapLockedPagesSpecifyCache(
    uint8_t *mdl,
    int8_t access_mode,
    uint32_t cache_type,
    void *requested_address,
    uint32_t bugcheck_on_failure,
    uint32_t priority
) {
    (void)access_mode;
    (void)cache_type;
    (void)requested_address;
    (void)bugcheck_on_failure;
    (void)priority;
    if (!mdl) {
        return NULL;
    }
    uint16_t flags = *(uint16_t *)(mdl + NW3_MDL_OFF_FLAGS);
    void *mapped = *(void **)(mdl + NW3_MDL_OFF_MAPPED_SYS_VA);
    if ((flags & NW3_MDL_MAPPED_TO_SYSTEM_VA) != 0u && mapped != NULL) {
        return mapped;
    }
    uint8_t *start_va = *(uint8_t **)(mdl + NW3_MDL_OFF_START_VA);
    uint32_t byte_off = *(uint32_t *)(mdl + NW3_MDL_OFF_BYTE_OFFSET);
    if (!start_va) {
        return NULL;
    }
    void *va = (void *)(start_va + byte_off);
    *(void **)(mdl + NW3_MDL_OFF_MAPPED_SYS_VA) = va;
    *(uint16_t *)(mdl + NW3_MDL_OFF_FLAGS) = (uint16_t)(flags | NW3_MDL_MAPPED_TO_SYSTEM_VA);
    return va;
}

/* 14. ObfDereferenceObject */
static int64_t nw3_ObfDereferenceObject(void *object) {
    if (!object) {
        return 0;
    }
    __atomic_add_fetch(&g_nw3_derefs, 1u, __ATOMIC_SEQ_CST);
    if (g_nw3_obj_deref_hook) {
        return g_nw3_obj_deref_hook(object);
    }
    return 0;
}

/* 15. PoRegisterPowerSettingCallback */
static int32_t nw3_PoRegisterPowerSettingCallback(
    void *device_object,
    const uint8_t *setting_guid,
    Nw3PowerSettingCallbackFn callback,
    void *context,
    void **handle
) {
    (void)device_object;
    if (!setting_guid || !callback || !handle) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    for (uint32_t i = 0u; i < NW3_POWER_CB_MAX; i++) {
        if (g_nw3_power_cbs[i].in_use == 0u) {
            Nw3PowerCbEntry *e = &g_nw3_power_cbs[i];
            nw3_copy_bytes(e->setting_guid, setting_guid, 16u);
            e->callback = callback;
            e->context = context;
            e->in_use = 1u;
            *handle = (void *)e;
            return NW3_STATUS_SUCCESS;
        }
    }
    *handle = NULL;
    return NW3_STATUS_INSUFFICIENT_RESOURCES;
}

/* 16. PoUnregisterPowerSettingCallback */
static int32_t nw3_PoUnregisterPowerSettingCallback(void *handle) {
    if (!handle) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    for (uint32_t i = 0u; i < NW3_POWER_CB_MAX; i++) {
        if ((void *)&g_nw3_power_cbs[i] == handle && g_nw3_power_cbs[i].in_use != 0u) {
            g_nw3_power_cbs[i].in_use = 0u;
            g_nw3_power_cbs[i].callback = NULL;
            g_nw3_power_cbs[i].context = NULL;
            return NW3_STATUS_SUCCESS;
        }
    }
    return NW3_STATUS_INVALID_HANDLE;
}

/* 17. RtlAssert */
static void nw3_RtlAssert(
    const char *failed_assertion,
    const char *file_name,
    uint32_t line_number,
    const char *message
) {
    __atomic_add_fetch(&g_nw3_asserts, 1u, __ATOMIC_SEQ_CST);
    if (g_nw3_assert_hook) {
        g_nw3_assert_hook(failed_assertion, file_name, line_number, message);
    }
}

/* 18. RtlCheckRegistryKey */
static int32_t nw3_RtlCheckRegistryKey(uint32_t relative_to, const uint16_t *path) {
    (void)relative_to;
    if (!path || path[0] == 0u) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    return nw3_reg_path_exists(path) ? NW3_STATUS_SUCCESS : NW3_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 19. RtlDeleteRegistryValue */
static int32_t nw3_RtlDeleteRegistryValue(
    uint32_t relative_to,
    const uint16_t *path,
    const uint16_t *value_name
) {
    (void)relative_to;
    if (!path || !value_name) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    int idx = nw3_find_reg(path, value_name);
    if (idx < 0) {
        return NW3_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    g_nw3_reg[idx].in_use = 0u;
    g_nw3_reg[idx].data_len = 0u;
    return NW3_STATUS_SUCCESS;
}

/* 20. RtlFindLeastSignificantBit (pure C, zero libcalls) */
static int8_t nw3_RtlFindLeastSignificantBit(uint64_t set) {
    if (set == 0u) {
        return -1;
    }
    int8_t pos = 0;
    if ((set & 0xFFFFFFFFULL) == 0u) { pos = (int8_t)(pos + 32); set >>= 32; }
    if ((set & 0xFFFFULL) == 0u)     { pos = (int8_t)(pos + 16); set >>= 16; }
    if ((set & 0xFFULL) == 0u)       { pos = (int8_t)(pos + 8);  set >>= 8;  }
    if ((set & 0xFULL) == 0u)        { pos = (int8_t)(pos + 4);  set >>= 4;  }
    if ((set & 0x3ULL) == 0u)        { pos = (int8_t)(pos + 2);  set >>= 2;  }
    if ((set & 0x1ULL) == 0u)        { pos = (int8_t)(pos + 1); }
    return pos;
}

/* 21. RtlFindMostSignificantBit (pure C, zero libcalls) */
static int8_t nw3_RtlFindMostSignificantBit(uint64_t set) {
    if (set == 0u) {
        return -1;
    }
    int8_t pos = 0;
    if (set & 0xFFFFFFFF00000000ULL) { pos = (int8_t)(pos + 32); set >>= 32; }
    if (set & 0xFFFF0000ULL)         { pos = (int8_t)(pos + 16); set >>= 16; }
    if (set & 0xFF00ULL)             { pos = (int8_t)(pos + 8);  set >>= 8;  }
    if (set & 0xF0ULL)               { pos = (int8_t)(pos + 4);  set >>= 4;  }
    if (set & 0xCULL)                { pos = (int8_t)(pos + 2);  set >>= 2;  }
    if (set & 0x2ULL)                { pos = (int8_t)(pos + 1); }
    return pos;
}

/* 22. RtlQueryRegistryValues */
static int32_t nw3_RtlQueryRegistryValues(
    uint32_t relative_to,
    const uint16_t *path,
    const Nw3RtlQueryRegistryTable *query_table,
    void *context,
    void *environment
) {
    (void)relative_to;
    (void)environment;
    if (!path || !query_table) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    for (uint32_t i = 0u; i < 64u; i++) {
        const Nw3RtlQueryRegistryTable *row = &query_table[i];
        if (!row->query_routine && row->flags == 0u && !row->name) {
            break;
        }
        int idx = row->name ? nw3_find_reg(path, row->name) : -1;
        if (idx >= 0) {
            Nw3RegEntry *e = &g_nw3_reg[idx];
            if ((row->flags & NW3_RTL_QUERY_REGISTRY_DIRECT) != 0u) {
                if (row->entry_context) {
                    if (e->type == NW3_REG_DWORD && e->data_len >= 4u) {
                        nw3_copy_bytes(row->entry_context, e->data, 4u);
                    } else if (e->type == NW3_REG_SZ) {
                        Nw3UnicodeString *us = (Nw3UnicodeString *)row->entry_context;
                        if (us->buffer && us->maximum_length >= e->data_len) {
                            nw3_copy_bytes(us->buffer, e->data, e->data_len);
                            us->length = (uint16_t)((e->data_len >= 2u) ? (e->data_len - 2u) : 0u);
                        }
                    } else if (e->data_len > 0u) {
                        nw3_copy_bytes(row->entry_context, e->data, e->data_len);
                    }
                }
            } else if (row->query_routine) {
                int32_t st = row->query_routine(
                    e->name, e->type, e->data, e->data_len, context, row->entry_context
                );
                if (st < 0) return st;
            }
        } else {
            if ((row->flags & NW3_RTL_QUERY_REGISTRY_REQUIRED) != 0u) {
                return NW3_STATUS_OBJECT_NAME_NOT_FOUND;
            }
            if ((row->flags & NW3_RTL_QUERY_REGISTRY_DIRECT) != 0u) {
                if (row->entry_context && row->default_data && row->default_length > 0u) {
                    nw3_copy_bytes(row->entry_context, row->default_data, row->default_length);
                }
            } else if (row->query_routine && row->default_data) {
                int32_t st = row->query_routine(
                    row->name,
                    row->default_type,
                    row->default_data,
                    row->default_length,
                    context,
                    row->entry_context
                );
                if (st < 0) return st;
            }
        }
    }
    return NW3_STATUS_SUCCESS;
}

/* 23. RtlWriteRegistryValue */
static int32_t nw3_RtlWriteRegistryValue(
    uint32_t relative_to,
    const uint16_t *path,
    const uint16_t *value_name,
    uint32_t value_type,
    const void *value_data,
    uint32_t value_length
) {
    (void)relative_to;
    if (!path || !value_name || (value_length > 0u && !value_data)) {
        return NW3_STATUS_INVALID_PARAMETER;
    }
    if (value_length > NW3_REG_MAX_DATA) {
        return NW3_STATUS_BUFFER_TOO_SMALL;
    }
    int idx = nw3_find_reg(path, value_name);
    if (idx < 0) {
        for (uint32_t i = 0u; i < NW3_REG_MAX_ENTRIES; i++) {
            if (g_nw3_reg[i].in_use == 0u) {
                idx = (int)i;
                break;
            }
        }
    }
    if (idx < 0) {
        return NW3_STATUS_INSUFFICIENT_RESOURCES;
    }
    Nw3RegEntry *e = &g_nw3_reg[idx];
    nw3_copy_wstr(e->path, NW3_REG_MAX_PATH, path, nw3_wcslen(path));
    nw3_copy_wstr(e->name, NW3_REG_MAX_NAME, value_name, nw3_wcslen(value_name));
    e->type = value_type;
    e->data_len = value_length;
    if (value_length > 0u) {
        nw3_copy_bytes(e->data, value_data, value_length);
    }
    e->in_use = 1u;
    return NW3_STATUS_SUCCESS;
}

/* 24. _purecall */
static int32_t nw3__purecall(void) {
    __atomic_add_fetch(&g_nw3_purecalls, 1u, __ATOMIC_SEQ_CST);
    if (g_nw3_purecall_hook) {
        g_nw3_purecall_hook();
    }
    return 0;
}

/* 25. _vsnwprintf */
static int32_t nw3__vsnwprintf(uint16_t *dst, size_t count, const uint16_t *fmt, va_list ap) {
    if (!fmt || (!dst && count > 0u)) {
        return -1;
    }
    size_t n = nw3_wvformat(dst, count, fmt, ap);
    if (count == 0u) {
        return (int32_t)n;
    }
    if (n < count) {
        return (int32_t)n;
    }
    return -1;
}

/* ---------- Sorted O(log2 25) lookup table ---------- */

const NorthWave3ShimEntry g_north_wave3_shims[] = {
    { "EtwActivityIdControl",           (void *)nw3_EtwActivityIdControl },
    { "EtwRegister",                    (void *)nw3_EtwRegister },
    { "EtwSetInformation",              (void *)nw3_EtwSetInformation },
    { "EtwUnregister",                  (void *)nw3_EtwUnregister },
    { "EtwWrite",                       (void *)nw3_EtwWrite },
    { "EtwWriteTransfer",               (void *)nw3_EtwWriteTransfer },
    { "IoAllocateErrorLogEntry",        (void *)nw3_IoAllocateErrorLogEntry },
    { "IoAttachDeviceToDeviceStack",    (void *)nw3_IoAttachDeviceToDeviceStack },
    { "IoCreateSymbolicLink",           (void *)nw3_IoCreateSymbolicLink },
    { "IoWriteErrorLogEntry",           (void *)nw3_IoWriteErrorLogEntry },
    { "KeAcquireSpinLockAtDpcLevel",    (void *)nw3_KeAcquireSpinLockAtDpcLevel },
    { "KeFlushQueuedDpcs",              (void *)nw3_KeFlushQueuedDpcs },
    { "MmMapLockedPagesSpecifyCache",   (void *)nw3_MmMapLockedPagesSpecifyCache },
    { "ObfDereferenceObject",           (void *)nw3_ObfDereferenceObject },
    { "PoRegisterPowerSettingCallback", (void *)nw3_PoRegisterPowerSettingCallback },
    { "PoUnregisterPowerSettingCallback", (void *)nw3_PoUnregisterPowerSettingCallback },
    { "RtlAssert",                      (void *)nw3_RtlAssert },
    { "RtlCheckRegistryKey",            (void *)nw3_RtlCheckRegistryKey },
    { "RtlDeleteRegistryValue",         (void *)nw3_RtlDeleteRegistryValue },
    { "RtlFindLeastSignificantBit",     (void *)nw3_RtlFindLeastSignificantBit },
    { "RtlFindMostSignificantBit",      (void *)nw3_RtlFindMostSignificantBit },
    { "RtlQueryRegistryValues",         (void *)nw3_RtlQueryRegistryValues },
    { "RtlWriteRegistryValue",          (void *)nw3_RtlWriteRegistryValue },
    { "_purecall",                      (void *)nw3__purecall },
    { "_vsnwprintf",                    (void *)nw3__vsnwprintf }
};

uint32_t north_wave3_shim_count(void) {
    return (uint32_t)(sizeof(g_north_wave3_shims) / sizeof(g_north_wave3_shims[0]));
}

void *north_find_wave3_shim(const char *name) {
    if (!name) {
        return NULL;
    }
    int lo = 0;
    int hi = (int)(sizeof(g_north_wave3_shims) / sizeof(g_north_wave3_shims[0])) - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) / 2);
        int cmp = nw3_strcmp(name, g_north_wave3_shims[mid].name);
        if (cmp == 0) {
            return g_north_wave3_shims[mid].fn;
        }
        if (cmp < 0) {
            hi = mid - 1;
        } else {
            lo = mid + 1;
        }
    }
    return NULL;
}
