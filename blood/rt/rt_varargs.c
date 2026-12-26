/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Minimal freestanding MS-x64 variadic / va_list ABI exports for PROJECTNORTH.
 *
 * Blood 0.0.19 does not support C variadic (`...`) or `va_list` parameters, so
 * all 22 variadic/`va_list` WDM/CRT exports from waves 1/3/5/8/9 and bulk/bulk2
 * live here behind ONE narrow formatter (`va_fmt_a`) and ONE UTF-16 formatter
 * (`va_fmt_w`).
 *
 * Zero OS/CRT dependencies; compiled with -ffreestanding -mno-sse -mno-avx.
 * All symbols use the `nb_va_` prefix to avoid colliding with host libc or
 * compiler builtins during testing; WDM resolver maps original export names:
 *   DbgPrint              -> nb_va_DbgPrint              (w1)
 *   DbgPrintEx            -> nb_va_DbgPrintEx            (w1)
 *   _vsnprintf            -> nb_va__vsnprintf           (w1)
 *   vsprintf              -> nb_va_vsprintf              (w1)
 *   _vsnwprintf           -> nb_va__vsnwprintf          (w3)
 *   _vsnprintf_s          -> nb_va__vsnprintf_s         (w5)
 *   sprintf_s             -> nb_va_sprintf_s             (w8)
 *   vDbgPrintEx           -> nb_va_vDbgPrintEx           (w8)
 *   vsprintf_s            -> nb_va_vsprintf_s            (w8)
 *   _snwprintf            -> nb_va__snwprintf           (w9)
 *   swprintf_s            -> nb_va_swprintf_s            (w9)
 *   WmiTraceMessage       -> nb_va_WmiTraceMessage       (bulk)
 *   WmiTraceMessageVa     -> nb_va_WmiTraceMessageVa     (bulk)
 *   swscanf_s             -> nb_va_swscanf_s             (bulk)
 *   _snprintf             -> nb_va__snprintf            (bulk2)
 *   _snprintf_s           -> nb_va__snprintf_s          (bulk2)
 *   _snwprintf_s          -> nb_va__snwprintf_s         (bulk2)
 *   sprintf               -> nb_va_sprintf               (bulk2)
 *   sscanf_s              -> nb_va_sscanf_s              (bulk2)
 *   swprintf              -> nb_va_swprintf              (bulk2)
 *   vDbgPrintExWithPrefix -> nb_va_vDbgPrintExWithPrefix (bulk2)
 *   vswprintf_s           -> nb_va_vswprintf_s           (bulk2)
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#define NB_VA_STATUS_SUCCESS           ((int32_t)0x00000000)
#define NB_VA_STATUS_INVALID_HANDLE    ((int32_t)0xC0000008)
#define NB_VA_STATUS_INVALID_PARAMETER ((int32_t)0xC000000D)
#define NB_VA_TRUNCATE                 ((size_t)-1)

typedef struct NbVaAnsiString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad;
    const char *buffer;
} NbVaAnsiString;

typedef struct NbVaUnicodeString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad;
    const uint16_t *buffer;
} NbVaUnicodeString;

typedef void (*NbVaDbgSinkFn)(uint32_t comp_id, uint32_t level, const char *buf, size_t len);

/* Optional sink hooks registered by wave1 / wave8 pure-Blood modules. */
static NbVaDbgSinkFn g_va_w1_dbg_sink = (NbVaDbgSinkFn)0;
static NbVaDbgSinkFn g_va_w8_dbg_sink = (NbVaDbgSinkFn)0;

void rt_varargs_set_w1_dbg_hook(NbVaDbgSinkFn fn) { g_va_w1_dbg_sink = fn; }
void rt_varargs_set_w8_dbg_hook(NbVaDbgSinkFn fn) { g_va_w8_dbg_sink = fn; }

/* ---------- Shared formatting helpers ---------- */

static size_t va_strlen(const char *s) {
    size_t n = 0u;
    while (s[n] != '\0') n++;
    return n;
}

static size_t va_wcslen(const uint16_t *s) {
    size_t n = 0u;
    while (s[n] != 0u) n++;
    return n;
}

static void va_emit_a(char *dst, size_t cap, size_t *pos, char ch) {
    if (dst && cap > 0u && *pos + 1u < cap) {
        dst[*pos] = ch;
    }
    (*pos)++;
}

static void va_emit_w(uint16_t *dst, size_t cap, size_t *pos, uint16_t ch) {
    if (dst && cap > 0u && *pos + 1u < cap) {
        dst[*pos] = ch;
    }
    (*pos)++;
}

static void va_emit_bytes_a(char *dst, size_t cap, size_t *pos, const char *s, size_t n) {
    for (size_t i = 0u; i < n; i++) va_emit_a(dst, cap, pos, s[i]);
}

static void va_emit_utf16_as_a(char *dst, size_t cap, size_t *pos, const uint16_t *ws, size_t max_chars) {
    if (!ws) {
        va_emit_bytes_a(dst, cap, pos, "(null)", 6u);
        return;
    }
    for (size_t i = 0u; i < max_chars && ws[i] != 0u; i++) {
        uint16_t ch = ws[i];
        va_emit_a(dst, cap, pos, (ch < 128u) ? (char)ch : '?');
    }
}

static void va_emit_uint_a(
    char *dst, size_t cap, size_t *pos,
    uint64_t val, uint32_t base, int upper, int neg, int width, int zero_pad
) {
    static const char dl[] = "0123456789abcdef";
    static const char dh[] = "0123456789ABCDEF";
    const char *dg = upper ? dh : dl;
    char tmp[64];
    int len = 0;
    if (val == 0u) {
        tmp[len++] = '0';
    } else {
        while (val != 0u && len < 64) {
            tmp[len++] = dg[val % base];
            val /= base;
        }
    }
    int total = len + (neg ? 1 : 0);
    int pad = (width > total) ? (width - total) : 0;
    if (!zero_pad) {
        for (int i = 0; i < pad; i++) va_emit_a(dst, cap, pos, ' ');
    }
    if (neg) va_emit_a(dst, cap, pos, '-');
    if (zero_pad) {
        for (int i = 0; i < pad; i++) va_emit_a(dst, cap, pos, '0');
    }
    for (int i = len - 1; i >= 0; i--) va_emit_a(dst, cap, pos, tmp[i]);
}

static void va_emit_uint_w(
    uint16_t *dst, size_t cap, size_t *pos,
    uint64_t val, uint32_t base, int upper, int neg, int width, int zero_pad
) {
    static const char dl[] = "0123456789abcdef";
    static const char dh[] = "0123456789ABCDEF";
    const char *dg = upper ? dh : dl;
    uint16_t tmp[64];
    int len = 0;
    if (val == 0u) {
        tmp[len++] = '0';
    } else {
        while (val != 0u && len < 64) {
            tmp[len++] = (uint16_t)(uint8_t)dg[val % base];
            val /= base;
        }
    }
    int total = len + (neg ? 1 : 0);
    int pad = (width > total) ? (width - total) : 0;
    if (!zero_pad) {
        for (int i = 0; i < pad; i++) va_emit_w(dst, cap, pos, ' ');
    }
    if (neg) va_emit_w(dst, cap, pos, '-');
    if (zero_pad) {
        for (int i = 0; i < pad; i++) va_emit_w(dst, cap, pos, '0');
    }
    for (int i = len - 1; i >= 0; i--) va_emit_w(dst, cap, pos, tmp[i]);
}

static size_t va_fmt_a(char *dst, size_t cap, const char *fmt, va_list ap) {
    size_t pos = 0u;
    if (!fmt) {
        if (dst && cap > 0u) dst[0] = '\0';
        return 0u;
    }
    for (const char *p = fmt; *p != '\0'; p++) {
        if (*p != '%') {
            va_emit_a(dst, cap, &pos, *p);
            continue;
        }
        p++;
        if (*p == '\0') break;
        if (*p == '%') {
            va_emit_a(dst, cap, &pos, '%');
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
        int len_mod = 0; /* 0=int, 1=long, 2=ll/z/I64, 3=w */
        if (*p == 'l') {
            len_mod = 1;
            p++;
            if (*p == 'l') { len_mod = 2; p++; }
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
        char sp = *p;
        if (sp == 'c' || sp == 'C') {
            va_emit_a(dst, cap, &pos, (char)va_arg(ap, int));
        } else if (sp == 's') {
            if (len_mod == 1) {
                const uint16_t *ws = va_arg(ap, const uint16_t *);
                va_emit_utf16_as_a(dst, cap, &pos, ws, has_prec ? (size_t)prec : 256u);
            } else {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                size_t n = va_strlen(s);
                if (has_prec && (size_t)prec < n) n = (size_t)prec;
                va_emit_bytes_a(dst, cap, &pos, s, n);
            }
        } else if (sp == 'S') {
            const uint16_t *ws = va_arg(ap, const uint16_t *);
            va_emit_utf16_as_a(dst, cap, &pos, ws, has_prec ? (size_t)prec : 256u);
        } else if (sp == 'Z') {
            if (len_mod == 3) {
                const NbVaUnicodeString *us = va_arg(ap, const NbVaUnicodeString *);
                if (!us || !us->buffer) {
                    va_emit_bytes_a(dst, cap, &pos, "(null)", 6u);
                } else {
                    va_emit_utf16_as_a(dst, cap, &pos, us->buffer, (size_t)(us->length / 2u));
                }
            } else {
                const NbVaAnsiString *as = va_arg(ap, const NbVaAnsiString *);
                if (!as || !as->buffer) {
                    va_emit_bytes_a(dst, cap, &pos, "(null)", 6u);
                } else {
                    va_emit_bytes_a(dst, cap, &pos, as->buffer, (size_t)as->length);
                }
            }
        } else if (sp == 'd' || sp == 'i') {
            int64_t v = (len_mod == 2)
                ? va_arg(ap, int64_t)
                : (len_mod == 1 ? (int64_t)va_arg(ap, long) : (int64_t)va_arg(ap, int));
            int neg = (v < 0);
            uint64_t mag = neg ? (uint64_t)(-(v + 1)) + 1u : (uint64_t)v;
            va_emit_uint_a(dst, cap, &pos, mag, 10u, 0, neg, width, zero_pad);
        } else if (sp == 'u' || sp == 'x' || sp == 'X' || sp == 'o') {
            uint64_t v = (len_mod == 2)
                ? va_arg(ap, uint64_t)
                : (len_mod == 1 ? (uint64_t)va_arg(ap, unsigned long) : (uint64_t)va_arg(ap, unsigned int));
            uint32_t base = (sp == 'u') ? 10u : ((sp == 'o') ? 8u : 16u);
            va_emit_uint_a(dst, cap, &pos, v, base, (sp == 'X'), 0, width, zero_pad);
        } else if (sp == 'p') {
            uint64_t v = (uint64_t)(uintptr_t)va_arg(ap, void *);
            va_emit_uint_a(dst, cap, &pos, v, 16u, 1, 0, (width > 0) ? width : 16, 1);
        } else {
            va_emit_a(dst, cap, &pos, '%');
            va_emit_a(dst, cap, &pos, sp);
        }
    }
    if (dst && cap > 0u) {
        dst[(pos < cap) ? pos : (cap - 1u)] = '\0';
    }
    return pos;
}

static size_t va_fmt_w(uint16_t *dst, size_t cap, const uint16_t *fmt, va_list ap) {
    size_t pos = 0u;
    if (!fmt) {
        if (dst && cap > 0u) dst[0] = 0u;
        return 0u;
    }
    for (const uint16_t *p = fmt; *p != 0u; p++) {
        if (*p != '%') {
            va_emit_w(dst, cap, &pos, *p);
            continue;
        }
        p++;
        if (*p == 0u) break;
        if (*p == '%') {
            va_emit_w(dst, cap, &pos, '%');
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
        int len_mod = 0; /* 0=default, 1=l, 2=ll/z/I64, 3=h, 4=w */
        if (*p == 'l') {
            len_mod = 1;
            p++;
            if (*p == 'l') { len_mod = 2; p++; }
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
        uint16_t sp = *p;
        if (sp == 'c' || sp == 'C') {
            va_emit_w(dst, cap, &pos, (uint16_t)(va_arg(ap, int) & 0xFFFF));
        } else if (sp == 's' || sp == 'w') {
            if (sp == 's' && len_mod == 3) {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                size_t n = va_strlen(s);
                if (has_prec && (size_t)prec < n) n = (size_t)prec;
                for (size_t i = 0u; i < n; i++) va_emit_w(dst, cap, &pos, (uint16_t)(uint8_t)s[i]);
            } else {
                const uint16_t *ws = va_arg(ap, const uint16_t *);
                if (!ws) {
                    static const char nl[] = "(null)";
                    for (size_t i = 0u; i < 6u; i++) va_emit_w(dst, cap, &pos, (uint16_t)(uint8_t)nl[i]);
                } else {
                    size_t n = va_wcslen(ws);
                    if (has_prec && (size_t)prec < n) n = (size_t)prec;
                    for (size_t i = 0u; i < n; i++) va_emit_w(dst, cap, &pos, ws[i]);
                }
            }
        } else if (sp == 'S') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            size_t n = va_strlen(s);
            if (has_prec && (size_t)prec < n) n = (size_t)prec;
            for (size_t i = 0u; i < n; i++) va_emit_w(dst, cap, &pos, (uint16_t)(uint8_t)s[i]);
        } else if (sp == 'Z') {
            if (len_mod == 4) {
                const NbVaUnicodeString *us = va_arg(ap, const NbVaUnicodeString *);
                if (us && us->buffer) {
                    size_t n = (size_t)(us->length / 2u);
                    for (size_t i = 0u; i < n; i++) va_emit_w(dst, cap, &pos, us->buffer[i]);
                }
            } else {
                const NbVaAnsiString *as = va_arg(ap, const NbVaAnsiString *);
                if (as && as->buffer) {
                    for (size_t i = 0u; i < (size_t)as->length; i++) {
                        va_emit_w(dst, cap, &pos, (uint16_t)(uint8_t)as->buffer[i]);
                    }
                }
            }
        } else if (sp == 'd' || sp == 'i') {
            int64_t v = (len_mod == 2)
                ? va_arg(ap, int64_t)
                : (len_mod == 1 ? (int64_t)va_arg(ap, long) : (int64_t)va_arg(ap, int));
            int neg = (v < 0);
            uint64_t mag = neg ? (uint64_t)(-(v + 1)) + 1u : (uint64_t)v;
            va_emit_uint_w(dst, cap, &pos, mag, 10u, 0, neg, width, zero_pad);
        } else if (sp == 'u' || sp == 'x' || sp == 'X' || sp == 'o') {
            uint64_t v = (len_mod == 2)
                ? va_arg(ap, uint64_t)
                : (len_mod == 1 ? (uint64_t)va_arg(ap, unsigned long) : (uint64_t)va_arg(ap, unsigned int));
            uint32_t base = (sp == 'u') ? 10u : ((sp == 'o') ? 8u : 16u);
            va_emit_uint_w(dst, cap, &pos, v, base, (sp == 'X'), 0, width, zero_pad);
        } else if (sp == 'p') {
            uint64_t v = (uint64_t)(uintptr_t)va_arg(ap, void *);
            va_emit_uint_w(dst, cap, &pos, v, 16u, 1, 0, (width > 0) ? width : 16, 1);
        } else {
            va_emit_w(dst, cap, &pos, '%');
            va_emit_w(dst, cap, &pos, sp);
        }
    }
    if (dst && cap > 0u) {
        dst[(pos < cap) ? pos : (cap - 1u)] = 0u;
    }
    return pos;
}

static int32_t va_fmt_s_a(char *dst, size_t sz, size_t count, const char *fmt, va_list ap) {
    if (!dst || sz == 0u || !fmt) return -1;
    size_t limit = sz;
    if (count != NB_VA_TRUNCATE && count < sz - 1u) {
        limit = count + 1u;
    }
    size_t n = va_fmt_a(dst, limit, fmt, ap);
    if (n < limit) return (int32_t)n;
    if (count == NB_VA_TRUNCATE) dst[sz - 1u] = '\0';
    else dst[0] = '\0';
    return -1;
}

static int32_t va_fmt_s_w(uint16_t *dst, size_t sz, size_t count, const uint16_t *fmt, va_list ap) {
    if (!dst || sz == 0u || !fmt) return -1;
    size_t limit = sz;
    if (count != NB_VA_TRUNCATE && count < sz - 1u) {
        limit = count + 1u;
    }
    size_t n = va_fmt_w(dst, limit, fmt, ap);
    if (n < limit) return (int32_t)n;
    if (count == NB_VA_TRUNCATE) dst[sz - 1u] = 0u;
    else dst[0] = 0u;
    return -1;
}

/* ---------- 22 MS-x64 variadic / va_list ABI exports ---------- */

int32_t nb_va_DbgPrint(const char *fmt, ...) {
    if (!fmt) return NB_VA_STATUS_INVALID_PARAMETER;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    size_t n = va_fmt_a(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    size_t stored = (n < sizeof(buf)) ? n : (sizeof(buf) - 1u);
    if (g_va_w1_dbg_sink) g_va_w1_dbg_sink(0xFFFFFFFFu, 0u, buf, stored);
    return NB_VA_STATUS_SUCCESS;
}

int32_t nb_va_DbgPrintEx(uint32_t comp_id, uint32_t level, const char *fmt, ...) {
    if (!fmt) return NB_VA_STATUS_INVALID_PARAMETER;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    size_t n = va_fmt_a(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    size_t stored = (n < sizeof(buf)) ? n : (sizeof(buf) - 1u);
    if (g_va_w1_dbg_sink) g_va_w1_dbg_sink(comp_id, level, buf, stored);
    return NB_VA_STATUS_SUCCESS;
}

int32_t nb_va__vsnprintf(char *dst, size_t count, const char *fmt, va_list ap) {
    if (!fmt || (!dst && count > 0u)) return -1;
    size_t n = va_fmt_a(dst, count, fmt, ap);
    return (count == 0u || n < count) ? (int32_t)n : -1;
}

int32_t nb_va_vsprintf(char *dst, const char *fmt, va_list ap) {
    if (!dst || !fmt) return -1;
    return (int32_t)va_fmt_a(dst, ~(size_t)0u, fmt, ap);
}

int32_t nb_va__vsnwprintf(uint16_t *dst, size_t count, const uint16_t *fmt, va_list ap) {
    if (!fmt || (!dst && count > 0u)) return -1;
    size_t n = va_fmt_w(dst, count, fmt, ap);
    return (count == 0u || n < count) ? (int32_t)n : -1;
}

int32_t nb_va__vsnprintf_s(char *dst, size_t sz, size_t count, const char *fmt, va_list ap) {
    return va_fmt_s_a(dst, sz, count, fmt, ap);
}

int32_t nb_va_sprintf_s(char *dst, size_t sz, const char *fmt, ...) {
    if (!dst || sz == 0u || !fmt) return -1;
    va_list ap;
    va_start(ap, fmt);
    size_t n = va_fmt_a(dst, sz, fmt, ap);
    va_end(ap);
    if (n < sz) return (int32_t)n;
    dst[0] = '\0';
    return -1;
}

int32_t nb_va_vDbgPrintEx(uint32_t comp_id, uint32_t level, const char *fmt, va_list ap) {
    if (!fmt) return NB_VA_STATUS_INVALID_PARAMETER;
    char buf[256];
    size_t n = va_fmt_a(buf, sizeof(buf), fmt, ap);
    size_t stored = (n < sizeof(buf)) ? n : (sizeof(buf) - 1u);
    if (g_va_w8_dbg_sink) g_va_w8_dbg_sink(comp_id, level, buf, stored);
    return NB_VA_STATUS_SUCCESS;
}

int32_t nb_va_vsprintf_s(char *dst, size_t sz, const char *fmt, va_list ap) {
    if (!dst || sz == 0u || !fmt) return -1;
    size_t n = va_fmt_a(dst, sz, fmt, ap);
    if (n < sz) return (int32_t)n;
    dst[0] = '\0';
    return -1;
}

int32_t nb_va__snwprintf(uint16_t *buf, size_t count, const uint16_t *fmt, ...) {
    if (!fmt) return -1;
    va_list ap;
    va_start(ap, fmt);
    size_t n = va_fmt_w(buf, count, fmt, ap);
    va_end(ap);
    return (int32_t)n;
}

int32_t nb_va_swprintf_s(uint16_t *buf, size_t count, const uint16_t *fmt, ...) {
    if (!buf || count == 0u || !fmt) return -1;
    va_list ap;
    va_start(ap, fmt);
    size_t n = va_fmt_w(buf, count, fmt, ap);
    va_end(ap);
    if (n < count) return (int32_t)n;
    buf[0] = 0u;
    return -1;
}

int32_t nb_va_WmiTraceMessage(uint64_t h, uint32_t flags, const uint8_t *guid, uint16_t num, ...) {
    (void)flags; (void)guid; (void)num;
    return (h != 0u) ? NB_VA_STATUS_SUCCESS : NB_VA_STATUS_INVALID_HANDLE;
}

int32_t nb_va_WmiTraceMessageVa(uint64_t h, uint32_t flags, const uint8_t *guid, uint16_t num, va_list ap) {
    (void)flags; (void)guid; (void)num; (void)ap;
    return (h != 0u) ? NB_VA_STATUS_SUCCESS : NB_VA_STATUS_INVALID_HANDLE;
}

int32_t nb_va_swscanf_s(const uint16_t *s, const uint16_t *fmt, ...) {
    (void)s; (void)fmt;
    return 0;
}

int32_t nb_va__snprintf(char *dst, size_t count, const char *fmt, ...) {
    if (!fmt || (!dst && count > 0u)) return -1;
    va_list ap;
    va_start(ap, fmt);
    size_t n = va_fmt_a(dst, count, fmt, ap);
    va_end(ap);
    return (n < count) ? (int32_t)n : -1;
}

int32_t nb_va__snprintf_s(char *dst, size_t sz, size_t count, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int32_t r = va_fmt_s_a(dst, sz, count, fmt, ap);
    va_end(ap);
    return r;
}

int32_t nb_va__snwprintf_s(uint16_t *dst, size_t sz, size_t count, const uint16_t *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int32_t r = va_fmt_s_w(dst, sz, count, fmt, ap);
    va_end(ap);
    return r;
}

int32_t nb_va_sprintf(char *dst, const char *fmt, ...) {
    if (!dst || !fmt) return -1;
    va_list ap;
    va_start(ap, fmt);
    size_t n = va_fmt_a(dst, ~(size_t)0u, fmt, ap);
    va_end(ap);
    return (int32_t)n;
}

int32_t nb_va_sscanf_s(const char *s, const char *fmt, ...) {
    (void)s; (void)fmt;
    return 0;
}

int32_t nb_va_swprintf(uint16_t *dst, size_t count, const uint16_t *fmt, ...) {
    if (!dst || count == 0u || !fmt) return -1;
    va_list ap;
    va_start(ap, fmt);
    size_t n = va_fmt_w(dst, count, fmt, ap);
    va_end(ap);
    return (n < count) ? (int32_t)n : -1;
}

int32_t nb_va_vDbgPrintExWithPrefix(const char *pfx, uint32_t cid, uint32_t lvl, const char *fmt, va_list ap) {
    (void)pfx; (void)cid; (void)lvl;
    if (!fmt) return NB_VA_STATUS_INVALID_PARAMETER;
    char buf[256];
    (void)va_fmt_a(buf, sizeof(buf), fmt, ap);
    return NB_VA_STATUS_SUCCESS;
}

int32_t nb_va_vswprintf_s(uint16_t *dst, size_t count, const uint16_t *fmt, va_list ap) {
    if (!dst || count == 0u || !fmt) return -1;
    size_t n = va_fmt_w(dst, count, fmt, ap);
    if (n < count) return (int32_t)n;
    dst[0] = 0u;
    return -1;
}
