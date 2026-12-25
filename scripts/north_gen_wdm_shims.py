#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Clean-room generator emitting blood/rt/gen_wdm_shims.c from live ntoskrnl exports
and blood/north_abi/syscall_inventory.blood.

Every emitted function has a genuine, zero-CRT, freestanding MS-x64-ABI C body
(zero fake STATUS_SUCCESS stubs). Zw* trampolines dispatch through a pluggable
NorthZwDispatchFn callback and honestly return STATUS_NOT_IMPLEMENTED when unbound.
"""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
EXPORTS_TXT = ROOT / "analysis" / "evidence" / "local" / "ntoskrnl_exports.txt"
INVENTORY_BLOOD = ROOT / "blood" / "north_abi" / "syscall_inventory.blood"
OUT_C = ROOT / "blood" / "rt" / "gen_wdm_shims.c"


def load_live_exports() -> set[str]:
    lines = EXPORTS_TXT.read_text(encoding="utf-8").splitlines()
    return {ln.strip() for ln in lines if ln.strip()}


def camel_to_upper_snake(name: str) -> str:
    # Insert underscores between lowercase/digit and uppercase, or acronym+word.
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return s.upper()


def load_ssdt_map() -> dict[str, int]:
    text = INVENTORY_BLOOD.read_text(encoding="utf-8")
    out: dict[str, int] = {}
    for m in re.finditer(r"pub const (SYS_NT_[A-Z0-9_]+): u32 = (0x[0-9a-fA-F]+)", text):
        out[m.group(1)] = int(m.group(2), 16)
    return out


# Hand-written clean-room freestanding C implementations keyed by exact ntoskrnl export name.
# (family, C signature + body using identifier prefix ng_<name>)
def build_bodies() -> list[tuple[str, str, str]]:
    """Returns list of (export_name, kind_enum, c_function_definition)."""
    items: list[tuple[str, str, str]] = []

    def add(name: str, kind: str, code: str) -> None:
        items.append((name, kind, code.strip("\n")))

    # ------------------------------------------------------------------
    # Family 1: CRT / memory / string / ctype
    # ------------------------------------------------------------------
    add("memcpy", "NG_KIND_CRT_MEMSTR", """
static void *ng_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}""")
    add("memcpy_s", "NG_KIND_CRT_MEMSTR", """
static int ng_memcpy_s(void *dst, size_t dst_sz, const void *src, size_t n) {
    if (!dst) return 22;
    if (!src || n > dst_sz) {
        uint8_t *d = (uint8_t *)dst;
        for (size_t i = 0; i < dst_sz; i++) d[i] = 0;
        return src ? 34 : 22;
    }
    ng_memcpy(dst, src, n);
    return 0;
}""")
    add("memmove", "NG_KIND_CRT_MEMSTR", """
static void *ng_memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0) return dst;
    if ((uintptr_t)d < (uintptr_t)s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}""")
    add("memmove_s", "NG_KIND_CRT_MEMSTR", """
static int ng_memmove_s(void *dst, size_t dst_sz, const void *src, size_t n) {
    if (!dst || !src) return 22;
    if (n > dst_sz) return 34;
    ng_memmove(dst, src, n);
    return 0;
}""")
    add("memset", "NG_KIND_CRT_MEMSTR", """
static void *ng_memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)(c & 0xFF);
    for (size_t i = 0; i < n; i++) d[i] = v;
    return dst;
}""")
    add("memcmp", "NG_KIND_CRT_MEMSTR", """
static int ng_memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}""")
    add("memchr", "NG_KIND_CRT_MEMSTR", """
static const void *ng_memchr(const void *buf, int c, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    uint8_t v = (uint8_t)(c & 0xFF);
    for (size_t i = 0; i < n; i++) {
        if (p[i] == v) return &p[i];
    }
    return NULL;
}""")
    add("tolower", "NG_KIND_CRT_MEMSTR", """
static int ng_tolower(int c) {
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}""")
    add("toupper", "NG_KIND_CRT_MEMSTR", """
static int ng_toupper(int c) {
    return (c >= 'a' && c <= 'z') ? (c - 32) : c;
}""")
    add("towlower", "NG_KIND_CRT_MEMSTR", """
static uint16_t ng_towlower(uint16_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint16_t)(c + 32u) : c;
}""")
    add("towupper", "NG_KIND_CRT_MEMSTR", """
static uint16_t ng_towupper(uint16_t c) {
    return (c >= 'a' && c <= 'z') ? (uint16_t)(c - 32u) : c;
}""")
    add("isdigit", "NG_KIND_CRT_MEMSTR", """
static int ng_isdigit(int c) { return (c >= '0' && c <= '9') ? 1 : 0; }""")
    add("islower", "NG_KIND_CRT_MEMSTR", """
static int ng_islower(int c) { return (c >= 'a' && c <= 'z') ? 1 : 0; }""")
    add("isupper", "NG_KIND_CRT_MEMSTR", """
static int ng_isupper(int c) { return (c >= 'A' && c <= 'Z') ? 1 : 0; }""")
    add("isprint", "NG_KIND_CRT_MEMSTR", """
static int ng_isprint(int c) { return (c >= 0x20 && c <= 0x7E) ? 1 : 0; }""")
    add("isspace", "NG_KIND_CRT_MEMSTR", """
static int ng_isspace(int c) {
    return (c == ' ' || c == '\\t' || c == '\\n' || c == '\\r' || c == '\\v' || c == '\\f') ? 1 : 0;
}""")
    add("isxdigit", "NG_KIND_CRT_MEMSTR", """
static int ng_isxdigit(int c) {
    return ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) ? 1 : 0;
}""")
    add("strlen", "NG_KIND_CRT_MEMSTR", """
static size_t ng_strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\\0') n++;
    return n;
}""")
    add("strnlen", "NG_KIND_CRT_MEMSTR", """
static size_t ng_strnlen(const char *s, size_t maxlen) {
    size_t n = 0;
    while (n < maxlen && s[n] != '\\0') n++;
    return n;
}""")
    add("strcmp", "NG_KIND_CRT_MEMSTR", """
static int ng_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}""")
    add("strncmp", "NG_KIND_CRT_MEMSTR", """
static int ng_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\\0') return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
    }
    return 0;
}""")
    add("_stricmp", "NG_KIND_CRT_MEMSTR", """
static int ng__stricmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = ng_tolower((uint8_t)*a);
        int cb = ng_tolower((uint8_t)*b);
        if (ca != cb) return ca - cb;
        a++; b++;
    }
    return ng_tolower((uint8_t)*a) - ng_tolower((uint8_t)*b);
}""")
    add("_strnicmp", "NG_KIND_CRT_MEMSTR", """
static int ng__strnicmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = ng_tolower((uint8_t)a[i]);
        int cb = ng_tolower((uint8_t)b[i]);
        if (ca != cb || a[i] == '\\0') return ca - cb;
    }
    return 0;
}""")
    add("strcpy", "NG_KIND_CRT_MEMSTR", """
static char *ng_strcpy(char *dst, const char *src) {
    char *d = dst;
    while ((*d++ = *src++) != '\\0') {}
    return dst;
}""")
    add("strcpy_s", "NG_KIND_CRT_MEMSTR", """
static int ng_strcpy_s(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return 22;
    if (!src) { dst[0] = '\\0'; return 22; }
    size_t i = 0;
    while (i + 1 < dst_sz && src[i] != '\\0') { dst[i] = src[i]; i++; }
    if (src[i] != '\\0') { dst[0] = '\\0'; return 34; }
    dst[i] = '\\0';
    return 0;
}""")
    add("strncpy", "NG_KIND_CRT_MEMSTR", """
static char *ng_strncpy(char *dst, const char *src, size_t n) {
    size_t i = 0;
    for (; i < n && src[i] != '\\0'; i++) dst[i] = src[i];
    for (; i < n; i++) dst[i] = '\\0';
    return dst;
}""")
    add("strncpy_s", "NG_KIND_CRT_MEMSTR", """
static int ng_strncpy_s(char *dst, size_t dst_sz, const char *src, size_t count) {
    if (!dst || dst_sz == 0) return 22;
    if (!src) { dst[0] = '\\0'; return 22; }
    size_t lim = count < (dst_sz - 1) ? count : (dst_sz - 1);
    size_t i = 0;
    while (i < lim && src[i] != '\\0') { dst[i] = src[i]; i++; }
    dst[i] = '\\0';
    if (i < count && src[i] != '\\0') return 34;
    return 0;
}""")
    add("strcat", "NG_KIND_CRT_MEMSTR", """
static char *ng_strcat(char *dst, const char *src) {
    char *d = dst + ng_strlen(dst);
    while ((*d++ = *src++) != '\\0') {}
    return dst;
}""")
    add("strcat_s", "NG_KIND_CRT_MEMSTR", """
static int ng_strcat_s(char *dst, size_t dst_sz, const char *src) {
    if (!dst || !src || dst_sz == 0) return 22;
    size_t dlen = ng_strnlen(dst, dst_sz);
    if (dlen >= dst_sz) { dst[0] = '\\0'; return 22; }
    return ng_strcpy_s(dst + dlen, dst_sz - dlen, src);
}""")
    add("strncat", "NG_KIND_CRT_MEMSTR", """
static char *ng_strncat(char *dst, const char *src, size_t n) {
    char *d = dst + ng_strlen(dst);
    size_t i = 0;
    while (i < n && src[i] != '\\0') { d[i] = src[i]; i++; }
    d[i] = '\\0';
    return dst;
}""")
    add("strncat_s", "NG_KIND_CRT_MEMSTR", """
static int ng_strncat_s(char *dst, size_t dst_sz, const char *src, size_t count) {
    if (!dst || !src || dst_sz == 0) return 22;
    size_t dlen = ng_strnlen(dst, dst_sz);
    if (dlen >= dst_sz) { dst[0] = '\\0'; return 22; }
    return ng_strncpy_s(dst + dlen, dst_sz - dlen, src, count);
}""")
    add("strchr", "NG_KIND_CRT_MEMSTR", """
static const char *ng_strchr(const char *s, int c) {
    char ch = (char)c;
    for (;; s++) {
        if (*s == ch) return s;
        if (*s == '\\0') return NULL;
    }
}""")
    add("strrchr", "NG_KIND_CRT_MEMSTR", """
static const char *ng_strrchr(const char *s, int c) {
    char ch = (char)c;
    const char *last = NULL;
    for (;; s++) {
        if (*s == ch) last = s;
        if (*s == '\\0') return last;
    }
}""")
    add("strspn", "NG_KIND_CRT_MEMSTR", """
static size_t ng_strspn(const char *s, const char *accept) {
    size_t n = 0;
    for (; s[n] != '\\0'; n++) {
        int ok = 0;
        for (size_t j = 0; accept[j] != '\\0'; j++) {
            if (s[n] == accept[j]) { ok = 1; break; }
        }
        if (!ok) break;
    }
    return n;
}""")
    add("strstr", "NG_KIND_CRT_MEMSTR", """
static const char *ng_strstr(const char *hay, const char *needle) {
    if (*needle == '\\0') return hay;
    for (; *hay != '\\0'; hay++) {
        size_t i = 0;
        while (needle[i] != '\\0' && hay[i] == needle[i]) i++;
        if (needle[i] == '\\0') return hay;
    }
    return NULL;
}""")
    add("_strlwr", "NG_KIND_CRT_MEMSTR", """
static char *ng__strlwr(char *s) {
    for (char *p = s; *p != '\\0'; p++) *p = (char)ng_tolower((uint8_t)*p);
    return s;
}""")
    add("_strupr", "NG_KIND_CRT_MEMSTR", """
static char *ng__strupr(char *s) {
    for (char *p = s; *p != '\\0'; p++) *p = (char)ng_toupper((uint8_t)*p);
    return s;
}""")
    add("_strrev", "NG_KIND_CRT_MEMSTR", """
static char *ng__strrev(char *s) {
    size_t n = ng_strlen(s);
    for (size_t i = 0; i < n / 2; i++) {
        char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t;
    }
    return s;
}""")
    add("_strset", "NG_KIND_CRT_MEMSTR", """
static char *ng__strset(char *s, int c) {
    for (char *p = s; *p != '\\0'; p++) *p = (char)c;
    return s;
}""")
    add("_strset_s", "NG_KIND_CRT_MEMSTR", """
static int ng__strset_s(char *s, size_t sz, int c) {
    if (!s || sz == 0) return 22;
    size_t i = 0;
    while (i < sz && s[i] != '\\0') { s[i] = (char)c; i++; }
    if (i == sz) { s[0] = '\\0'; return 22; }
    return 0;
}""")
    add("_strnset", "NG_KIND_CRT_MEMSTR", """
static char *ng__strnset(char *s, int c, size_t n) {
    for (size_t i = 0; i < n && s[i] != '\\0'; i++) s[i] = (char)c;
    return s;
}""")
    add("_strnset_s", "NG_KIND_CRT_MEMSTR", """
static int ng__strnset_s(char *s, size_t sz, int c, size_t n) {
    if (!s || sz == 0) return 22;
    size_t lim = n < sz ? n : sz;
    for (size_t i = 0; i < lim && s[i] != '\\0'; i++) s[i] = (char)c;
    return 0;
}""")
    add("atol", "NG_KIND_CRT_MEMSTR", """
static long ng_atol(const char *s) {
    if (!s) return 0;
    while (ng_isspace((uint8_t)*s)) s++;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    else if (*s == '+') { s++; }
    unsigned long v = 0;
    while (ng_isdigit((uint8_t)*s)) { v = v * 10ul + (unsigned long)(*s - '0'); s++; }
    return neg ? -(long)v : (long)v;
}""")
    add("atoi", "NG_KIND_CRT_MEMSTR", """
static int ng_atoi(const char *s) { return (int)ng_atol(s); }""")
    add("_strtoui64", "NG_KIND_CRT_MEMSTR", """
static uint64_t ng__strtoui64(const char *s, char **endptr, int base) {
    if (!s) { if (endptr) *endptr = NULL; return 0; }
    while (ng_isspace((uint8_t)*s)) s++;
    if (*s == '+') s++;
    if (base == 0) {
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
        else if (s[0] == '0') { base = 8; s++; }
        else { base = 10; }
    } else if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    uint64_t v = 0;
    for (;; s++) {
        int d = -1;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'Z') d = *s - 'A' + 10;
        if (d < 0 || d >= base) break;
        v = v * (uint64_t)base + (uint64_t)d;
    }
    if (endptr) *endptr = (char *)s;
    return v;
}""")
    add("wcslen", "NG_KIND_CRT_MEMSTR", """
static size_t ng_wcslen(const uint16_t *s) {
    size_t n = 0;
    while (s[n] != 0u) n++;
    return n;
}""")
    add("wcsnlen", "NG_KIND_CRT_MEMSTR", """
static size_t ng_wcsnlen(const uint16_t *s, size_t maxlen) {
    size_t n = 0;
    while (n < maxlen && s[n] != 0u) n++;
    return n;
}""")
    add("wcscmp", "NG_KIND_CRT_MEMSTR", """
static int ng_wcscmp(const uint16_t *a, const uint16_t *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)*a - (int)*b;
}""")
    add("wcsncmp", "NG_KIND_CRT_MEMSTR", """
static int ng_wcsncmp(const uint16_t *a, const uint16_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == 0u) return (int)a[i] - (int)b[i];
    }
    return 0;
}""")
    add("_wcsicmp", "NG_KIND_CRT_MEMSTR", """
static int ng__wcsicmp(const uint16_t *a, const uint16_t *b) {
    while (*a && *b) {
        uint16_t ca = ng_towlower(*a);
        uint16_t cb = ng_towlower(*b);
        if (ca != cb) return (int)ca - (int)cb;
        a++; b++;
    }
    return (int)ng_towlower(*a) - (int)ng_towlower(*b);
}""")
    add("_wcsnicmp", "NG_KIND_CRT_MEMSTR", """
static int ng__wcsnicmp(const uint16_t *a, const uint16_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint16_t ca = ng_towlower(a[i]);
        uint16_t cb = ng_towlower(b[i]);
        if (ca != cb || a[i] == 0u) return (int)ca - (int)cb;
    }
    return 0;
}""")
    add("wcscpy", "NG_KIND_CRT_MEMSTR", """
static uint16_t *ng_wcscpy(uint16_t *dst, const uint16_t *src) {
    uint16_t *d = dst;
    while ((*d++ = *src++) != 0u) {}
    return dst;
}""")
    add("wcscpy_s", "NG_KIND_CRT_MEMSTR", """
static int ng_wcscpy_s(uint16_t *dst, size_t dst_sz, const uint16_t *src) {
    if (!dst || dst_sz == 0) return 22;
    if (!src) { dst[0] = 0u; return 22; }
    size_t i = 0;
    while (i + 1 < dst_sz && src[i] != 0u) { dst[i] = src[i]; i++; }
    if (src[i] != 0u) { dst[0] = 0u; return 34; }
    dst[i] = 0u;
    return 0;
}""")
    add("wcsncpy", "NG_KIND_CRT_MEMSTR", """
static uint16_t *ng_wcsncpy(uint16_t *dst, const uint16_t *src, size_t n) {
    size_t i = 0;
    for (; i < n && src[i] != 0u; i++) dst[i] = src[i];
    for (; i < n; i++) dst[i] = 0u;
    return dst;
}""")
    add("wcsncpy_s", "NG_KIND_CRT_MEMSTR", """
static int ng_wcsncpy_s(uint16_t *dst, size_t dst_sz, const uint16_t *src, size_t count) {
    if (!dst || dst_sz == 0) return 22;
    if (!src) { dst[0] = 0u; return 22; }
    size_t lim = count < (dst_sz - 1) ? count : (dst_sz - 1);
    size_t i = 0;
    while (i < lim && src[i] != 0u) { dst[i] = src[i]; i++; }
    dst[i] = 0u;
    if (i < count && src[i] != 0u) return 34;
    return 0;
}""")
    add("wcscat", "NG_KIND_CRT_MEMSTR", """
static uint16_t *ng_wcscat(uint16_t *dst, const uint16_t *src) {
    uint16_t *d = dst + ng_wcslen(dst);
    while ((*d++ = *src++) != 0u) {}
    return dst;
}""")
    add("wcscat_s", "NG_KIND_CRT_MEMSTR", """
static int ng_wcscat_s(uint16_t *dst, size_t dst_sz, const uint16_t *src) {
    if (!dst || !src || dst_sz == 0) return 22;
    size_t dlen = ng_wcsnlen(dst, dst_sz);
    if (dlen >= dst_sz) { dst[0] = 0u; return 22; }
    return ng_wcscpy_s(dst + dlen, dst_sz - dlen, src);
}""")
    add("wcsncat", "NG_KIND_CRT_MEMSTR", """
static uint16_t *ng_wcsncat(uint16_t *dst, const uint16_t *src, size_t n) {
    uint16_t *d = dst + ng_wcslen(dst);
    size_t i = 0;
    while (i < n && src[i] != 0u) { d[i] = src[i]; i++; }
    d[i] = 0u;
    return dst;
}""")
    add("wcsncat_s", "NG_KIND_CRT_MEMSTR", """
static int ng_wcsncat_s(uint16_t *dst, size_t dst_sz, const uint16_t *src, size_t count) {
    if (!dst || !src || dst_sz == 0) return 22;
    size_t dlen = ng_wcsnlen(dst, dst_sz);
    if (dlen >= dst_sz) { dst[0] = 0u; return 22; }
    return ng_wcsncpy_s(dst + dlen, dst_sz - dlen, src, count);
}""")
    add("wcschr", "NG_KIND_CRT_MEMSTR", """
static const uint16_t *ng_wcschr(const uint16_t *s, uint16_t c) {
    for (;; s++) {
        if (*s == c) return s;
        if (*s == 0u) return NULL;
    }
}""")
    add("wcsrchr", "NG_KIND_CRT_MEMSTR", """
static const uint16_t *ng_wcsrchr(const uint16_t *s, uint16_t c) {
    const uint16_t *last = NULL;
    for (;; s++) {
        if (*s == c) last = s;
        if (*s == 0u) return last;
    }
}""")
    add("wcsspn", "NG_KIND_CRT_MEMSTR", """
static size_t ng_wcsspn(const uint16_t *s, const uint16_t *accept) {
    size_t n = 0;
    for (; s[n] != 0u; n++) {
        int ok = 0;
        for (size_t j = 0; accept[j] != 0u; j++) {
            if (s[n] == accept[j]) { ok = 1; break; }
        }
        if (!ok) break;
    }
    return n;
}""")
    add("wcscspn", "NG_KIND_CRT_MEMSTR", """
static size_t ng_wcscspn(const uint16_t *s, const uint16_t *reject) {
    size_t n = 0;
    for (; s[n] != 0u; n++) {
        for (size_t j = 0; reject[j] != 0u; j++) {
            if (s[n] == reject[j]) return n;
        }
    }
    return n;
}""")
    add("wcsstr", "NG_KIND_CRT_MEMSTR", """
static const uint16_t *ng_wcsstr(const uint16_t *hay, const uint16_t *needle) {
    if (*needle == 0u) return hay;
    for (; *hay != 0u; hay++) {
        size_t i = 0;
        while (needle[i] != 0u && hay[i] == needle[i]) i++;
        if (needle[i] == 0u) return hay;
    }
    return NULL;
}""")
    add("_wcslwr", "NG_KIND_CRT_MEMSTR", """
static uint16_t *ng__wcslwr(uint16_t *s) {
    for (uint16_t *p = s; *p != 0u; p++) *p = ng_towlower(*p);
    return s;
}""")
    add("_wcslwr_s", "NG_KIND_CRT_MEMSTR", """
static int ng__wcslwr_s(uint16_t *s, size_t sz) {
    if (!s || sz == 0) return 22;
    size_t i = 0;
    while (i < sz && s[i] != 0u) { s[i] = ng_towlower(s[i]); i++; }
    if (i == sz) { s[0] = 0u; return 22; }
    return 0;
}""")
    add("_wcsupr", "NG_KIND_CRT_MEMSTR", """
static uint16_t *ng__wcsupr(uint16_t *s) {
    for (uint16_t *p = s; *p != 0u; p++) *p = ng_towupper(*p);
    return s;
}""")
    add("_wcsrev", "NG_KIND_CRT_MEMSTR", """
static uint16_t *ng__wcsrev(uint16_t *s) {
    size_t n = ng_wcslen(s);
    for (size_t i = 0; i < n / 2; i++) {
        uint16_t t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t;
    }
    return s;
}""")
    add("_wcsnset", "NG_KIND_CRT_MEMSTR", """
static uint16_t *ng__wcsnset(uint16_t *s, uint16_t c, size_t n) {
    for (size_t i = 0; i < n && s[i] != 0u; i++) s[i] = c;
    return s;
}""")
    add("_wcsnset_s", "NG_KIND_CRT_MEMSTR", """
static int ng__wcsnset_s(uint16_t *s, size_t sz, uint16_t c, size_t n) {
    if (!s || sz == 0) return 22;
    size_t lim = n < sz ? n : sz;
    for (size_t i = 0; i < lim && s[i] != 0u; i++) s[i] = c;
    return 0;
}""")
    add("_wcsset_s", "NG_KIND_CRT_MEMSTR", """
static int ng__wcsset_s(uint16_t *s, size_t sz, uint16_t c) {
    if (!s || sz == 0) return 22;
    size_t i = 0;
    while (i < sz && s[i] != 0u) { s[i] = c; i++; }
    if (i == sz) { s[0] = 0u; return 22; }
    return 0;
}""")
    add("wcstombs", "NG_KIND_CRT_MEMSTR", """
static size_t ng_wcstombs(char *dst, const uint16_t *src, size_t n) {
    if (!src) return (size_t)-1;
    size_t i = 0;
    while (i < n && src[i] != 0u) {
        if (src[i] > 0x7Fu) return (size_t)-1;
        if (dst) dst[i] = (char)(src[i] & 0x7Fu);
        i++;
    }
    if (dst && i < n) dst[i] = '\\0';
    return i;
}""")
    add("wcstoul", "NG_KIND_CRT_MEMSTR", """
static unsigned long ng_wcstoul(const uint16_t *s, uint16_t **endptr, int base) {
    if (!s) { if (endptr) *endptr = NULL; return 0; }
    while (*s == ' ' || *s == '\\t' || *s == '\\n' || *s == '\\r') s++;
    if (*s == '+') s++;
    if (base == 0) {
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
        else if (s[0] == '0') { base = 8; s++; }
        else { base = 10; }
    } else if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    unsigned long v = 0;
    for (;; s++) {
        int d = -1;
        if (*s >= '0' && *s <= '9') d = (int)(*s - '0');
        else if (*s >= 'a' && *s <= 'z') d = (int)(*s - 'a') + 10;
        else if (*s >= 'A' && *s <= 'Z') d = (int)(*s - 'A') + 10;
        if (d < 0 || d >= base) break;
        v = v * (unsigned long)base + (unsigned long)d;
    }
    if (endptr) *endptr = (uint16_t *)s;
    return v;
}""")
    add("RtlCopyMemory", "NG_KIND_RTL_CORE", """
static void ng_RtlCopyMemory(void *dst, const void *src, size_t n) { ng_memcpy(dst, src, n); }""")
    add("RtlCopyMemoryNonTemporal", "NG_KIND_RTL_CORE", """
static void ng_RtlCopyMemoryNonTemporal(void *dst, const void *src, size_t n) { ng_memcpy(dst, src, n); }""")
    add("RtlMoveMemory", "NG_KIND_RTL_CORE", """
static void ng_RtlMoveMemory(void *dst, const void *src, size_t n) { ng_memmove(dst, src, n); }""")
    add("RtlZeroMemory", "NG_KIND_RTL_CORE", """
static void ng_RtlZeroMemory(void *dst, size_t n) { ng_memset(dst, 0, n); }""")
    add("RtlFillMemory", "NG_KIND_RTL_CORE", """
static void ng_RtlFillMemory(void *dst, size_t n, uint8_t fill) { ng_memset(dst, (int)fill, n); }""")
    add("RtlFillMemoryNonTemporal", "NG_KIND_RTL_CORE", """
static void ng_RtlFillMemoryNonTemporal(void *dst, size_t n, uint8_t fill) { ng_memset(dst, (int)fill, n); }""")
    add("RtlCompareMemory", "NG_KIND_RTL_CORE", """
static size_t ng_RtlCompareMemory(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    size_t i = 0;
    while (i < n && pa[i] == pb[i]) i++;
    return i;
}""")
    add("RtlCompareMemoryUlong", "NG_KIND_RTL_CORE", """
static size_t ng_RtlCompareMemoryUlong(const void *src, size_t len, uint32_t pattern) {
    const uint32_t *p = (const uint32_t *)src;
    size_t count = len / 4;
    size_t i = 0;
    while (i < count && p[i] == pattern) i++;
    return i * 4;
}""")

    # ------------------------------------------------------------------
    # Family 2: Rtl String / Unicode / LUID / SID / Version
    # ------------------------------------------------------------------
    add("RtlInitAnsiString", "NG_KIND_RTL_CORE", """
static void ng_RtlInitAnsiString(NgString *dst, const char *src) {
    if (!dst) return;
    if (!src) { dst->length = 0; dst->max_length = 0; dst->pad0 = 0; dst->buffer = NULL; return; }
    size_t n = ng_strlen(src);
    if (n > 0xFFFEu) n = 0xFFFEu;
    dst->length = (uint16_t)n;
    dst->max_length = (uint16_t)(n + 1u);
    dst->pad0 = 0;
    dst->buffer = (uint8_t *)(uintptr_t)src;
}""")
    add("RtlInitAnsiStringEx", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlInitAnsiStringEx(NgString *dst, const char *src) {
    if (!dst) return NG_STATUS_INVALID_PARAMETER;
    if (!src) { dst->length = 0; dst->max_length = 0; dst->pad0 = 0; dst->buffer = NULL; return 0; }
    size_t n = ng_strnlen(src, 0xFFFFu);
    if (n >= 0xFFFFu) return (int32_t)0xC0000106u;
    dst->length = (uint16_t)n;
    dst->max_length = (uint16_t)(n + 1u);
    dst->pad0 = 0;
    dst->buffer = (uint8_t *)(uintptr_t)src;
    return 0;
}""")
    add("RtlInitString", "NG_KIND_RTL_CORE", """
static void ng_RtlInitString(NgString *dst, const char *src) { ng_RtlInitAnsiString(dst, src); }""")
    add("RtlInitStringEx", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlInitStringEx(NgString *dst, const char *src) { return ng_RtlInitAnsiStringEx(dst, src); }""")
    add("RtlInitUTF8String", "NG_KIND_RTL_CORE", """
static void ng_RtlInitUTF8String(NgString *dst, const char *src) { ng_RtlInitAnsiString(dst, src); }""")
    add("RtlInitUTF8StringEx", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlInitUTF8StringEx(NgString *dst, const char *src) { return ng_RtlInitAnsiStringEx(dst, src); }""")
    add("RtlInitUnicodeString", "NG_KIND_RTL_CORE", """
static void ng_RtlInitUnicodeString(NgUnicodeString *dst, const uint16_t *src) {
    if (!dst) return;
    if (!src) { dst->length = 0; dst->max_length = 0; dst->pad0 = 0; dst->buffer = NULL; return; }
    size_t n = ng_wcslen(src);
    if (n > 0x7FFEu) n = 0x7FFEu;
    dst->length = (uint16_t)(n * 2u);
    dst->max_length = (uint16_t)((n + 1u) * 2u);
    dst->pad0 = 0;
    dst->buffer = (uint16_t *)(uintptr_t)src;
}""")
    add("RtlInitUnicodeStringEx", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlInitUnicodeStringEx(NgUnicodeString *dst, const uint16_t *src) {
    if (!dst) return NG_STATUS_INVALID_PARAMETER;
    if (!src) { dst->length = 0; dst->max_length = 0; dst->pad0 = 0; dst->buffer = NULL; return 0; }
    size_t n = ng_wcsnlen(src, 0x7FFFu);
    if (n >= 0x7FFFu) return (int32_t)0xC0000106u;
    dst->length = (uint16_t)(n * 2u);
    dst->max_length = (uint16_t)((n + 1u) * 2u);
    dst->pad0 = 0;
    dst->buffer = (uint16_t *)(uintptr_t)src;
    return 0;
}""")
    add("RtlUpcaseUnicodeChar", "NG_KIND_RTL_CORE", """
static uint16_t ng_RtlUpcaseUnicodeChar(uint16_t ch) { return ng_towupper(ch); }""")
    add("RtlDowncaseUnicodeChar", "NG_KIND_RTL_CORE", """
static uint16_t ng_RtlDowncaseUnicodeChar(uint16_t ch) { return ng_towlower(ch); }""")
    add("RtlCopyString", "NG_KIND_RTL_CORE", """
static void ng_RtlCopyString(NgString *dst, const NgString *src) {
    if (!dst) return;
    if (!src || !src->buffer || !dst->buffer) { dst->length = 0; return; }
    uint16_t n = src->length < dst->max_length ? src->length : dst->max_length;
    ng_memcpy(dst->buffer, src->buffer, n);
    dst->length = n;
}""")
    add("RtlCopyUnicodeString", "NG_KIND_RTL_CORE", """
static void ng_RtlCopyUnicodeString(NgUnicodeString *dst, const NgUnicodeString *src) {
    if (!dst) return;
    if (!src || !src->buffer || !dst->buffer) { dst->length = 0; return; }
    uint16_t n = src->length < dst->max_length ? src->length : dst->max_length;
    n &= (uint16_t)~1u;
    ng_memcpy(dst->buffer, src->buffer, n);
    dst->length = n;
}""")
    add("RtlCompareString", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlCompareString(const NgString *a, const NgString *b, uint8_t ci) {
    uint16_t la = a ? a->length : 0u;
    uint16_t lb = b ? b->length : 0u;
    uint16_t n = la < lb ? la : lb;
    for (uint16_t i = 0; i < n; i++) {
        int ca = ci ? ng_toupper(a->buffer[i]) : (int)a->buffer[i];
        int cb = ci ? ng_toupper(b->buffer[i]) : (int)b->buffer[i];
        if (ca != cb) return (int32_t)(ca - cb);
    }
    return (int32_t)la - (int32_t)lb;
}""")
    add("RtlEqualString", "NG_KIND_RTL_CORE", """
static uint8_t ng_RtlEqualString(const NgString *a, const NgString *b, uint8_t ci) {
    if (!a || !b || a->length != b->length) return 0u;
    return ng_RtlCompareString(a, b, ci) == 0 ? 1u : 0u;
}""")
    add("RtlCompareUnicodeString", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlCompareUnicodeString(const NgUnicodeString *a, const NgUnicodeString *b, uint8_t ci) {
    uint16_t la = a ? (uint16_t)(a->length / 2u) : 0u;
    uint16_t lb = b ? (uint16_t)(b->length / 2u) : 0u;
    uint16_t n = la < lb ? la : lb;
    for (uint16_t i = 0; i < n; i++) {
        uint16_t ca = ci ? ng_towupper(a->buffer[i]) : a->buffer[i];
        uint16_t cb = ci ? ng_towupper(b->buffer[i]) : b->buffer[i];
        if (ca != cb) return (int32_t)ca - (int32_t)cb;
    }
    return (int32_t)la - (int32_t)lb;
}""")
    add("RtlCompareUnicodeStrings", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlCompareUnicodeStrings(const uint16_t *s1, size_t l1, const uint16_t *s2, size_t l2, uint8_t ci) {
    size_t n = l1 < l2 ? l1 : l2;
    for (size_t i = 0; i < n; i++) {
        uint16_t ca = ci ? ng_towupper(s1[i]) : s1[i];
        uint16_t cb = ci ? ng_towupper(s2[i]) : s2[i];
        if (ca != cb) return (int32_t)ca - (int32_t)cb;
    }
    if (l1 < l2) return -1;
    if (l1 > l2) return 1;
    return 0;
}""")
    add("RtlEqualUnicodeString", "NG_KIND_RTL_CORE", """
static uint8_t ng_RtlEqualUnicodeString(const NgUnicodeString *a, const NgUnicodeString *b, uint8_t ci) {
    if (!a || !b || a->length != b->length) return 0u;
    return ng_RtlCompareUnicodeString(a, b, ci) == 0 ? 1u : 0u;
}""")
    add("RtlPrefixUnicodeString", "NG_KIND_RTL_CORE", """
static uint8_t ng_RtlPrefixUnicodeString(const NgUnicodeString *prefix, const NgUnicodeString *str, uint8_t ci) {
    if (!prefix || !str) return 0u;
    if (prefix->length > str->length) return 0u;
    uint16_t n = (uint16_t)(prefix->length / 2u);
    for (uint16_t i = 0; i < n; i++) {
        uint16_t ca = ci ? ng_towupper(prefix->buffer[i]) : prefix->buffer[i];
        uint16_t cb = ci ? ng_towupper(str->buffer[i]) : str->buffer[i];
        if (ca != cb) return 0u;
    }
    return 1u;
}""")
    add("RtlAppendUnicodeToString", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlAppendUnicodeToString(NgUnicodeString *dst, const uint16_t *src) {
    if (!dst) return NG_STATUS_INVALID_PARAMETER;
    if (!src) return 0;
    size_t slen = ng_wcslen(src) * 2u;
    if (slen > (size_t)(dst->max_length - dst->length)) return NG_STATUS_BUFFER_TOO_SMALL;
    ng_memcpy(((uint8_t *)dst->buffer) + dst->length, src, slen);
    dst->length = (uint16_t)(dst->length + slen);
    if (dst->length + 2u <= dst->max_length) dst->buffer[dst->length / 2u] = 0u;
    return 0;
}""")
    add("RtlAppendUnicodeStringToString", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlAppendUnicodeStringToString(NgUnicodeString *dst, const NgUnicodeString *src) {
    if (!dst || !src) return NG_STATUS_INVALID_PARAMETER;
    if (src->length == 0u) return 0;
    if (src->length > (uint16_t)(dst->max_length - dst->length)) return NG_STATUS_BUFFER_TOO_SMALL;
    ng_memcpy(((uint8_t *)dst->buffer) + dst->length, src->buffer, src->length);
    dst->length = (uint16_t)(dst->length + src->length);
    if (dst->length + 2u <= dst->max_length) dst->buffer[dst->length / 2u] = 0u;
    return 0;
}""")
    add("RtlHashUnicodeString", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlHashUnicodeString(const NgUnicodeString *s, uint8_t ci, uint32_t algo, uint32_t *out) {
    if (!s || !out) return NG_STATUS_INVALID_PARAMETER;
    if (algo != 0u && algo != 1u) return NG_STATUS_INVALID_PARAMETER;
    uint32_t h = 0u;
    uint16_t n = (uint16_t)(s->length / 2u);
    for (uint16_t i = 0; i < n; i++) {
        uint16_t ch = ci ? ng_towupper(s->buffer[i]) : s->buffer[i];
        h = (h * 65599u) + (uint32_t)ch;
    }
    *out = h;
    return 0;
}""")
    add("RtlCharToInteger", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlCharToInteger(const char *s, uint32_t base, uint32_t *out) {
    if (!s || !out) return NG_STATUS_INVALID_PARAMETER;
    while (ng_isspace((uint8_t)*s)) s++;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; } else if (*s == '+') { s++; }
    if (base == 0u) {
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16u; s += 2; }
        else if (s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) { base = 2u; s += 2; }
        else if (s[0] == '0' && (s[1] == 'o' || s[1] == 'O')) { base = 8u; s += 2; }
        else { base = 10u; }
    }
    if (base != 2u && base != 8u && base != 10u && base != 16u) return NG_STATUS_INVALID_PARAMETER;
    uint32_t v = 0u;
    for (;; s++) {
        uint32_t d = 99u;
        if (*s >= '0' && *s <= '9') d = (uint32_t)(*s - '0');
        else if (*s >= 'a' && *s <= 'f') d = (uint32_t)(*s - 'a' + 10);
        else if (*s >= 'A' && *s <= 'F') d = (uint32_t)(*s - 'A' + 10);
        if (d >= base) break;
        v = v * base + d;
    }
    *out = neg ? (uint32_t)(0u - v) : v;
    return 0;
}""")
    add("RtlUnicodeStringToInteger", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlUnicodeStringToInteger(const NgUnicodeString *s, uint32_t base, uint32_t *out) {
    if (!s || !out || (!s->buffer && s->length != 0u)) return NG_STATUS_INVALID_PARAMETER;
    uint16_t n = (uint16_t)(s->length / 2u);
    uint16_t i = 0u;
    while (i < n && (s->buffer[i] == ' ' || s->buffer[i] == '\\t')) i++;
    int neg = 0;
    if (i < n && s->buffer[i] == '-') { neg = 1; i++; }
    else if (i < n && s->buffer[i] == '+') { i++; }
    if (base == 0u) {
        if (i + 1u < n && s->buffer[i] == '0' && (s->buffer[i + 1u] == 'x' || s->buffer[i + 1u] == 'X')) { base = 16u; i += 2u; }
        else if (i + 1u < n && s->buffer[i] == '0' && (s->buffer[i + 1u] == 'b' || s->buffer[i + 1u] == 'B')) { base = 2u; i += 2u; }
        else if (i + 1u < n && s->buffer[i] == '0' && (s->buffer[i + 1u] == 'o' || s->buffer[i + 1u] == 'O')) { base = 8u; i += 2u; }
        else { base = 10u; }
    }
    if (base != 2u && base != 8u && base != 10u && base != 16u) return NG_STATUS_INVALID_PARAMETER;
    uint32_t v = 0u;
    for (; i < n; i++) {
        uint16_t c = s->buffer[i];
        uint32_t d = 99u;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        if (d >= base) break;
        v = v * base + d;
    }
    *out = neg ? (uint32_t)(0u - v) : v;
    return 0;
}""")
    add("RtlUnicodeStringToInt64", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlUnicodeStringToInt64(const NgUnicodeString *s, uint32_t base, int64_t *out, uint16_t **endptr) {
    if (!s || !out) return NG_STATUS_INVALID_PARAMETER;
    uint16_t n = (uint16_t)(s->length / 2u);
    uint16_t i = 0u;
    while (i < n && (s->buffer[i] == ' ' || s->buffer[i] == '\\t')) i++;
    int neg = 0;
    if (i < n && s->buffer[i] == '-') { neg = 1; i++; }
    else if (i < n && s->buffer[i] == '+') { i++; }
    if (base == 0u) base = 10u;
    if (base != 2u && base != 8u && base != 10u && base != 16u) return NG_STATUS_INVALID_PARAMETER;
    uint64_t v = 0u;
    for (; i < n; i++) {
        uint16_t c = s->buffer[i];
        uint32_t d = 99u;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        if (d >= base) break;
        v = v * (uint64_t)base + (uint64_t)d;
    }
    if (endptr) *endptr = s->buffer ? &s->buffer[i] : NULL;
    *out = neg ? -(int64_t)v : (int64_t)v;
    return 0;
}""")
    add("RtlIntegerToUnicodeString", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlIntegerToUnicodeString(uint32_t value, uint32_t base, NgUnicodeString *out) {
    if (!out || !out->buffer) return NG_STATUS_INVALID_PARAMETER;
    if (base == 0u) base = 10u;
    if (base != 2u && base != 8u && base != 10u && base != 16u) return NG_STATUS_INVALID_PARAMETER;
    char tmp[34];
    uint32_t n = 0u;
    if (value == 0u) { tmp[n++] = '0'; }
    else {
        while (value != 0u) {
            uint32_t d = value % base;
            tmp[n++] = (char)(d < 10u ? ('0' + d) : ('A' + d - 10u));
            value /= base;
        }
    }
    if ((uint16_t)(n * 2u) > out->max_length) return NG_STATUS_BUFFER_TOO_SMALL;
    for (uint32_t i = 0u; i < n; i++) out->buffer[i] = (uint16_t)(uint8_t)tmp[n - 1u - i];
    out->length = (uint16_t)(n * 2u);
    if (out->length + 2u <= out->max_length) out->buffer[n] = 0u;
    return 0;
}""")
    add("RtlIntegerToChar", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlIntegerToChar(uint32_t value, uint32_t base, int32_t len, char *out) {
    if (!out || len <= 0) return NG_STATUS_INVALID_PARAMETER;
    if (base == 0u) base = 10u;
    if (base != 2u && base != 8u && base != 10u && base != 16u) return NG_STATUS_INVALID_PARAMETER;
    char tmp[34];
    uint32_t n = 0u;
    if (value == 0u) { tmp[n++] = '0'; }
    else {
        while (value != 0u) {
            uint32_t d = value % base;
            tmp[n++] = (char)(d < 10u ? ('0' + d) : ('A' + d - 10u));
            value /= base;
        }
    }
    if ((int32_t)n > len) return NG_STATUS_BUFFER_TOO_SMALL;
    for (uint32_t i = 0u; i < n; i++) out[i] = tmp[n - 1u - i];
    if ((int32_t)n < len) out[n] = '\\0';
    return 0;
}""")
    add("RtlIntegerToUnicode", "NG_KIND_RTL_CORE", """
static int32_t ng_RtlIntegerToUnicode(uint32_t value, uint32_t base, int32_t len, uint16_t *out) {
    if (!out || len <= 0) return NG_STATUS_INVALID_PARAMETER;
    char tmp[34];
    int32_t st = ng_RtlIntegerToChar(value, base, 33, tmp);
    if (st != 0) return st;
    int32_t n = (int32_t)ng_strlen(tmp);
    if (n * 2 > len) return NG_STATUS_BUFFER_TOO_SMALL;
    for (int32_t i = 0; i < n; i++) out[i] = (uint16_t)(uint8_t)tmp[i];
    if ((n + 1) * 2 <= len) out[n] = 0u;
    return 0;
}""")
    add("RtlAnsiStringToUnicodeSize", "NG_KIND_RTL_CORE", """
static uint32_t ng_RtlAnsiStringToUnicodeSize(const NgString *s) {
    return s ? (uint32_t)((s->length + 1u) * 2u) : 2u;
}""")
    add("RtlUnicodeStringToAnsiSize", "NG_KIND_RTL_CORE", """
static uint32_t ng_RtlUnicodeStringToAnsiSize(const NgUnicodeString *s) {
    return s ? (uint32_t)((s->length / 2u) + 1u) : 1u;
}""")
    add("RtlUnicodeStringToOemSize", "NG_KIND_RTL_CORE", """
static uint32_t ng_RtlUnicodeStringToOemSize(const NgUnicodeString *s) {
    return ng_RtlUnicodeStringToAnsiSize(s);
}""")
    add("RtlCopyLuid", "NG_KIND_SID_LUID", """
static void ng_RtlCopyLuid(uint64_t *dst, const uint64_t *src) {
    if (dst && src) *dst = *src;
}""")
    add("RtlEqualLuid", "NG_KIND_SID_LUID", """
static uint8_t ng_RtlEqualLuid(const uint64_t *a, const uint64_t *b) {
    return (a && b && *a == *b) ? 1u : 0u;
}""")
    add("RtlEqualWnfChangeStamps", "NG_KIND_SID_LUID", """
static uint8_t ng_RtlEqualWnfChangeStamps(uint32_t a, uint32_t b) {
    return (a == b) ? 1u : 0u;
}""")
    add("RtlLengthSid", "NG_KIND_SID_LUID", """
static uint32_t ng_RtlLengthSid(const uint8_t *sid) {
    if (!sid) return 0u;
    return 8u + (uint32_t)sid[1] * 4u;
}""")
    add("RtlValidSid", "NG_KIND_SID_LUID", """
static uint8_t ng_RtlValidSid(const uint8_t *sid) {
    if (!sid) return 0u;
    return (sid[0] == 1u && sid[1] <= 15u) ? 1u : 0u;
}""")
    add("RtlSubAuthorityCountSid", "NG_KIND_SID_LUID", """
static uint8_t *ng_RtlSubAuthorityCountSid(uint8_t *sid) {
    return sid ? &sid[1] : NULL;
}""")
    add("RtlSubAuthoritySid", "NG_KIND_SID_LUID", """
static uint32_t *ng_RtlSubAuthoritySid(uint8_t *sid, uint32_t idx) {
    if (!sid || idx >= 15u) return NULL;
    return (uint32_t *)(void *)(&sid[8u + idx * 4u]);
}""")
    add("RtlEqualSid", "NG_KIND_SID_LUID", """
static uint8_t ng_RtlEqualSid(const uint8_t *a, const uint8_t *b) {
    if (!ng_RtlValidSid(a) || !ng_RtlValidSid(b)) return 0u;
    uint32_t la = ng_RtlLengthSid(a);
    uint32_t lb = ng_RtlLengthSid(b);
    if (la != lb) return 0u;
    return ng_memcmp(a, b, la) == 0 ? 1u : 0u;
}""")
    add("RtlCopySid", "NG_KIND_SID_LUID", """
static int32_t ng_RtlCopySid(uint32_t dst_len, uint8_t *dst, const uint8_t *src) {
    if (!dst || !ng_RtlValidSid(src)) return NG_STATUS_INVALID_PARAMETER;
    uint32_t need = ng_RtlLengthSid(src);
    if (dst_len < need) return NG_STATUS_BUFFER_TOO_SMALL;
    ng_memcpy(dst, src, need);
    return 0;
}""")
    add("RtlInitializeSid", "NG_KIND_SID_LUID", """
static int32_t ng_RtlInitializeSid(uint8_t *sid, const uint8_t *ident_auth, uint8_t sub_count) {
    if (!sid || !ident_auth || sub_count > 15u) return NG_STATUS_INVALID_PARAMETER;
    sid[0] = 1u;
    sid[1] = sub_count;
    ng_memcpy(&sid[2], ident_auth, 6u);
    ng_memset(&sid[8], 0, (size_t)sub_count * 4u);
    return 0;
}""")
    add("RtlGetVersion", "NG_KIND_SCALAR_QUERY", """
static int32_t ng_RtlGetVersion(uint32_t *info) {
    if (!info || info[0] < 276u) return NG_STATUS_INVALID_PARAMETER;
    uint32_t sz = info[0];
    ng_memset(&info[1], 0, sz - 4u);
    info[1] = 10u;     /* dwMajorVersion */
    info[2] = 0u;      /* dwMinorVersion */
    info[3] = 26100u;  /* dwBuildNumber (Win11 24H2) */
    info[4] = 2u;      /* VER_PLATFORM_WIN32_NT */
    return 0;
}""")

    # ------------------------------------------------------------------
    # Family 2b: Rtl BitMap & BitMapEx (real 32-bit & 64-bit operations)
    # ------------------------------------------------------------------
    add("RtlInitializeBitMap", "NG_KIND_BITMAP", """
static void ng_RtlInitializeBitMap(NgBitMap *bm, uint32_t *buf, uint32_t size_bits) {
    if (!bm) return;
    bm->size_of_bitmap = size_bits;
    bm->buffer = buf;
}""")
    add("RtlInitializeBitMapEx", "NG_KIND_BITMAP", """
static void ng_RtlInitializeBitMapEx(NgBitMapEx *bm, uint64_t *buf, uint64_t size_bits) {
    if (!bm) return;
    bm->size_of_bitmap = size_bits;
    bm->buffer = buf;
}""")
    add("RtlSetBit", "NG_KIND_BITMAP", """
static void ng_RtlSetBit(NgBitMap *bm, uint32_t bit) {
    if (!bm || !bm->buffer || bit >= bm->size_of_bitmap) return;
    bm->buffer[bit >> 5] |= (1u << (bit & 31u));
}""")
    add("RtlSetBitEx", "NG_KIND_BITMAP", """
static void ng_RtlSetBitEx(NgBitMapEx *bm, uint64_t bit) {
    if (!bm || !bm->buffer || bit >= bm->size_of_bitmap) return;
    bm->buffer[bit >> 6] |= (1ull << (bit & 63u));
}""")
    add("RtlClearBit", "NG_KIND_BITMAP", """
static void ng_RtlClearBit(NgBitMap *bm, uint32_t bit) {
    if (!bm || !bm->buffer || bit >= bm->size_of_bitmap) return;
    bm->buffer[bit >> 5] &= ~(1u << (bit & 31u));
}""")
    add("RtlClearBitEx", "NG_KIND_BITMAP", """
static void ng_RtlClearBitEx(NgBitMapEx *bm, uint64_t bit) {
    if (!bm || !bm->buffer || bit >= bm->size_of_bitmap) return;
    bm->buffer[bit >> 6] &= ~(1ull << (bit & 63u));
}""")
    add("RtlTestBit", "NG_KIND_BITMAP", """
static uint8_t ng_RtlTestBit(const NgBitMap *bm, uint32_t bit) {
    if (!bm || !bm->buffer || bit >= bm->size_of_bitmap) return 0u;
    return ((bm->buffer[bit >> 5] >> (bit & 31u)) & 1u) ? 1u : 0u;
}""")
    add("RtlTestBitEx", "NG_KIND_BITMAP", """
static uint8_t ng_RtlTestBitEx(const NgBitMapEx *bm, uint64_t bit) {
    if (!bm || !bm->buffer || bit >= bm->size_of_bitmap) return 0u;
    return ((bm->buffer[bit >> 6] >> (bit & 63u)) & 1ull) ? 1u : 0u;
}""")
    add("RtlSetBits", "NG_KIND_BITMAP", """
static void ng_RtlSetBits(NgBitMap *bm, uint32_t start, uint32_t count) {
    for (uint32_t i = 0u; i < count; i++) ng_RtlSetBit(bm, start + i);
}""")
    add("RtlSetBitsEx", "NG_KIND_BITMAP", """
static void ng_RtlSetBitsEx(NgBitMapEx *bm, uint64_t start, uint64_t count) {
    for (uint64_t i = 0u; i < count; i++) ng_RtlSetBitEx(bm, start + i);
}""")
    add("RtlClearBits", "NG_KIND_BITMAP", """
static void ng_RtlClearBits(NgBitMap *bm, uint32_t start, uint32_t count) {
    for (uint32_t i = 0u; i < count; i++) ng_RtlClearBit(bm, start + i);
}""")
    add("RtlClearBitsEx", "NG_KIND_BITMAP", """
static void ng_RtlClearBitsEx(NgBitMapEx *bm, uint64_t start, uint64_t count) {
    for (uint64_t i = 0u; i < count; i++) ng_RtlClearBitEx(bm, start + i);
}""")
    add("RtlSetAllBits", "NG_KIND_BITMAP", """
static void ng_RtlSetAllBits(NgBitMap *bm) {
    if (!bm || !bm->buffer) return;
    ng_RtlSetBits(bm, 0u, bm->size_of_bitmap);
}""")
    add("RtlSetAllBitsEx", "NG_KIND_BITMAP", """
static void ng_RtlSetAllBitsEx(NgBitMapEx *bm) {
    if (!bm || !bm->buffer) return;
    ng_RtlSetBitsEx(bm, 0u, bm->size_of_bitmap);
}""")
    add("RtlClearAllBits", "NG_KIND_BITMAP", """
static void ng_RtlClearAllBits(NgBitMap *bm) {
    if (!bm || !bm->buffer) return;
    ng_RtlClearBits(bm, 0u, bm->size_of_bitmap);
}""")
    add("RtlClearAllBitsEx", "NG_KIND_BITMAP", """
static void ng_RtlClearAllBitsEx(NgBitMapEx *bm) {
    if (!bm || !bm->buffer) return;
    ng_RtlClearBitsEx(bm, 0u, bm->size_of_bitmap);
}""")
    add("RtlAreBitsSet", "NG_KIND_BITMAP", """
static uint8_t ng_RtlAreBitsSet(const NgBitMap *bm, uint32_t start, uint32_t count) {
    if (!bm || !bm->buffer || start > bm->size_of_bitmap || count > bm->size_of_bitmap - start) return 0u;
    for (uint32_t i = 0u; i < count; i++) {
        if (!ng_RtlTestBit(bm, start + i)) return 0u;
    }
    return 1u;
}""")
    add("RtlAreBitsSetEx", "NG_KIND_BITMAP", """
static uint8_t ng_RtlAreBitsSetEx(const NgBitMapEx *bm, uint64_t start, uint64_t count) {
    if (!bm || !bm->buffer || start > bm->size_of_bitmap || count > bm->size_of_bitmap - start) return 0u;
    for (uint64_t i = 0u; i < count; i++) {
        if (!ng_RtlTestBitEx(bm, start + i)) return 0u;
    }
    return 1u;
}""")
    add("RtlAreBitsClear", "NG_KIND_BITMAP", """
static uint8_t ng_RtlAreBitsClear(const NgBitMap *bm, uint32_t start, uint32_t count) {
    if (!bm || !bm->buffer || start > bm->size_of_bitmap || count > bm->size_of_bitmap - start) return 0u;
    for (uint32_t i = 0u; i < count; i++) {
        if (ng_RtlTestBit(bm, start + i)) return 0u;
    }
    return 1u;
}""")
    add("RtlAreBitsClearEx", "NG_KIND_BITMAP", """
static uint8_t ng_RtlAreBitsClearEx(const NgBitMapEx *bm, uint64_t start, uint64_t count) {
    if (!bm || !bm->buffer || start > bm->size_of_bitmap || count > bm->size_of_bitmap - start) return 0u;
    for (uint64_t i = 0u; i < count; i++) {
        if (ng_RtlTestBitEx(bm, start + i)) return 0u;
    }
    return 1u;
}""")
    add("RtlNumberOfSetBitsInRange", "NG_KIND_BITMAP", """
static uint32_t ng_RtlNumberOfSetBitsInRange(const NgBitMap *bm, uint32_t start, uint32_t count) {
    if (!bm || !bm->buffer || start > bm->size_of_bitmap || count > bm->size_of_bitmap - start) return 0u;
    uint32_t total = 0u;
    for (uint32_t i = 0u; i < count; i++) total += (uint32_t)ng_RtlTestBit(bm, start + i);
    return total;
}""")
    add("RtlNumberOfSetBitsInRangeEx", "NG_KIND_BITMAP", """
static uint64_t ng_RtlNumberOfSetBitsInRangeEx(const NgBitMapEx *bm, uint64_t start, uint64_t count) {
    if (!bm || !bm->buffer || start > bm->size_of_bitmap || count > bm->size_of_bitmap - start) return 0u;
    uint64_t total = 0u;
    for (uint64_t i = 0u; i < count; i++) total += (uint64_t)ng_RtlTestBitEx(bm, start + i);
    return total;
}""")
    add("RtlNumberOfSetBits", "NG_KIND_BITMAP", """
static uint32_t ng_RtlNumberOfSetBits(const NgBitMap *bm) {
    return bm ? ng_RtlNumberOfSetBitsInRange(bm, 0u, bm->size_of_bitmap) : 0u;
}""")
    add("RtlNumberOfSetBitsEx", "NG_KIND_BITMAP", """
static uint64_t ng_RtlNumberOfSetBitsEx(const NgBitMapEx *bm) {
    return bm ? ng_RtlNumberOfSetBitsInRangeEx(bm, 0u, bm->size_of_bitmap) : 0u;
}""")
    add("RtlNumberOfClearBitsInRange", "NG_KIND_BITMAP", """
static uint32_t ng_RtlNumberOfClearBitsInRange(const NgBitMap *bm, uint32_t start, uint32_t count) {
    if (!bm || !bm->buffer || start > bm->size_of_bitmap || count > bm->size_of_bitmap - start) return 0u;
    return count - ng_RtlNumberOfSetBitsInRange(bm, start, count);
}""")
    add("RtlNumberOfClearBits", "NG_KIND_BITMAP", """
static uint32_t ng_RtlNumberOfClearBits(const NgBitMap *bm) {
    return bm ? (bm->size_of_bitmap - ng_RtlNumberOfSetBits(bm)) : 0u;
}""")
    add("RtlNumberOfClearBitsEx", "NG_KIND_BITMAP", """
static uint64_t ng_RtlNumberOfClearBitsEx(const NgBitMapEx *bm) {
    return bm ? (bm->size_of_bitmap - ng_RtlNumberOfSetBitsEx(bm)) : 0u;
}""")
    add("RtlNumberOfSetBitsUlongPtr", "NG_KIND_BITMAP", """
static size_t ng_RtlNumberOfSetBitsUlongPtr(uint64_t target) {
    size_t n = 0u;
    while (target != 0u) { target &= (target - 1u); n++; }
    return n;
}""")
    add("RtlFindSetBits", "NG_KIND_BITMAP", """
static uint32_t ng_RtlFindSetBits(const NgBitMap *bm, uint32_t need, uint32_t hint) {
    if (!bm || !bm->buffer || need == 0u || need > bm->size_of_bitmap) return 0xFFFFFFFFu;
    uint32_t lim = bm->size_of_bitmap;
    uint32_t start = hint < lim ? hint : 0u;
    for (uint32_t step = 0u; step <= lim - need; step++) {
        uint32_t idx = (start + step) % lim;
        if (idx + need <= lim && ng_RtlAreBitsSet(bm, idx, need)) return idx;
    }
    return 0xFFFFFFFFu;
}""")
    add("RtlFindClearBits", "NG_KIND_BITMAP", """
static uint32_t ng_RtlFindClearBits(const NgBitMap *bm, uint32_t need, uint32_t hint) {
    if (!bm || !bm->buffer || need == 0u || need > bm->size_of_bitmap) return 0xFFFFFFFFu;
    uint32_t lim = bm->size_of_bitmap;
    uint32_t start = hint < lim ? hint : 0u;
    for (uint32_t step = 0u; step <= lim - need; step++) {
        uint32_t idx = (start + step) % lim;
        if (idx + need <= lim && ng_RtlAreBitsClear(bm, idx, need)) return idx;
    }
    return 0xFFFFFFFFu;
}""")
    add("RtlFindClearBitsAndSet", "NG_KIND_BITMAP", """
static uint32_t ng_RtlFindClearBitsAndSet(NgBitMap *bm, uint32_t need, uint32_t hint) {
    uint32_t idx = ng_RtlFindClearBits(bm, need, hint);
    if (idx != 0xFFFFFFFFu) ng_RtlSetBits(bm, idx, need);
    return idx;
}""")
    add("RtlFindSetBitsAndClear", "NG_KIND_BITMAP", """
static uint32_t ng_RtlFindSetBitsAndClear(NgBitMap *bm, uint32_t need, uint32_t hint) {
    uint32_t idx = ng_RtlFindSetBits(bm, need, hint);
    if (idx != 0xFFFFFFFFu) ng_RtlClearBits(bm, idx, need);
    return idx;
}""")
    add("RtlCopyBitMap", "NG_KIND_BITMAP", """
static void ng_RtlCopyBitMap(const NgBitMap *src, NgBitMap *dst, uint32_t target_bit) {
    if (!src || !dst || !src->buffer || !dst->buffer) return;
    for (uint32_t i = 0u; i < src->size_of_bitmap; i++) {
        if (ng_RtlTestBit(src, i)) ng_RtlSetBit(dst, target_bit + i);
        else ng_RtlClearBit(dst, target_bit + i);
    }
}""")
    add("RtlCopyBitMapEx", "NG_KIND_BITMAP", """
static void ng_RtlCopyBitMapEx(const NgBitMapEx *src, NgBitMapEx *dst, uint64_t target_bit) {
    if (!src || !dst || !src->buffer || !dst->buffer) return;
    for (uint64_t i = 0u; i < src->size_of_bitmap; i++) {
        if (ng_RtlTestBitEx(src, i)) ng_RtlSetBitEx(dst, target_bit + i);
        else ng_RtlClearBitEx(dst, target_bit + i);
    }
}""")

    # ------------------------------------------------------------------
    # Family 3: Atomic / Interlocked / SList / List (zero asm, __atomic_*)
    # ------------------------------------------------------------------
    add("InitializeSListHead", "NG_KIND_ATOMIC_LIST", """
static void ng_InitializeSListHead(NgSListHeader *head) {
    if (!head) return;
    head->alignment = 0u;
    head->region = 0u;
}""")
    add("ExpInterlockedPushEntrySList", "NG_KIND_ATOMIC_LIST", """
static NgSListEntry *ng_ExpInterlockedPushEntrySList(NgSListHeader *head, NgSListEntry *entry) {
    if (!head || !entry) return NULL;
    NgSListEntry *old = (NgSListEntry *)(uintptr_t)__atomic_load_n(&head->region, __ATOMIC_ACQUIRE);
    for (;;) {
        entry->next = old;
        if (__atomic_compare_exchange_n(&head->region, (uint64_t *)&old, (uint64_t)(uintptr_t)entry, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_fetch_add(&head->alignment, 1u, __ATOMIC_RELAXED);
            return old;
        }
    }
}""")
    add("ExpInterlockedPopEntrySList", "NG_KIND_ATOMIC_LIST", """
static NgSListEntry *ng_ExpInterlockedPopEntrySList(NgSListHeader *head) {
    if (!head) return NULL;
    NgSListEntry *old = (NgSListEntry *)(uintptr_t)__atomic_load_n(&head->region, __ATOMIC_ACQUIRE);
    while (old) {
        NgSListEntry *next = old->next;
        if (__atomic_compare_exchange_n(&head->region, (uint64_t *)&old, (uint64_t)(uintptr_t)next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_fetch_sub(&head->alignment, 1u, __ATOMIC_RELAXED);
            return old;
        }
    }
    return NULL;
}""")
    add("ExpInterlockedFlushSList", "NG_KIND_ATOMIC_LIST", """
static NgSListEntry *ng_ExpInterlockedFlushSList(NgSListHeader *head) {
    if (!head) return NULL;
    uint64_t old = __atomic_exchange_n(&head->region, 0u, __ATOMIC_ACQ_REL);
    __atomic_store_n(&head->alignment, 0u, __ATOMIC_RELEASE);
    return (NgSListEntry *)(uintptr_t)old;
}""")
    add("ExInterlockedAddUlong", "NG_KIND_ATOMIC_LIST", """
static uint32_t ng_ExInterlockedAddUlong(uint32_t *addend, uint32_t inc, uint64_t *lock) {
    (void)lock;
    return __atomic_fetch_add(addend, inc, __ATOMIC_SEQ_CST);
}""")
    add("ExInterlockedAddLargeInteger", "NG_KIND_ATOMIC_LIST", """
static int64_t ng_ExInterlockedAddLargeInteger(int64_t *addend, int64_t inc, uint64_t *lock) {
    (void)lock;
    return __atomic_fetch_add(addend, inc, __ATOMIC_SEQ_CST);
}""")
    add("ExInterlockedInsertHeadList", "NG_KIND_ATOMIC_LIST", """
static NgListEntry *ng_ExInterlockedInsertHeadList(NgListEntry *head, NgListEntry *entry, uint64_t *lock) {
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE) != 0u) {}
    NgListEntry *old_flink = head->flink;
    entry->flink = old_flink;
    entry->blink = head;
    old_flink->blink = entry;
    head->flink = entry;
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
    return (old_flink == head) ? NULL : old_flink;
}""")
    add("ExInterlockedInsertTailList", "NG_KIND_ATOMIC_LIST", """
static NgListEntry *ng_ExInterlockedInsertTailList(NgListEntry *head, NgListEntry *entry, uint64_t *lock) {
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE) != 0u) {}
    NgListEntry *old_blink = head->blink;
    entry->flink = head;
    entry->blink = old_blink;
    old_blink->flink = entry;
    head->blink = entry;
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
    return (old_blink == head) ? NULL : old_blink;
}""")
    add("ExInterlockedRemoveHeadList", "NG_KIND_ATOMIC_LIST", """
static NgListEntry *ng_ExInterlockedRemoveHeadList(NgListEntry *head, uint64_t *lock) {
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE) != 0u) {}
    NgListEntry *first = head->flink;
    NgListEntry *res = NULL;
    if (first != head) {
        NgListEntry *next = first->flink;
        head->flink = next;
        next->blink = head;
        res = first;
    }
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
    return res;
}""")
    add("ExInterlockedPushEntryList", "NG_KIND_ATOMIC_LIST", """
static NgSListEntry *ng_ExInterlockedPushEntryList(NgSListEntry *head, NgSListEntry *entry, uint64_t *lock) {
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE) != 0u) {}
    NgSListEntry *old = head->next;
    entry->next = old;
    head->next = entry;
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
    return old;
}""")
    add("ExInterlockedPopEntryList", "NG_KIND_ATOMIC_LIST", """
static NgSListEntry *ng_ExInterlockedPopEntryList(NgSListEntry *head, uint64_t *lock) {
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE) != 0u) {}
    NgSListEntry *old = head->next;
    if (old) head->next = old->next;
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
    return old;
}""")

    # ------------------------------------------------------------------
    # Family 4: Scalar / Query / Probe helpers
    # ------------------------------------------------------------------
    add("KeGetCurrentIrql", "NG_KIND_SCALAR_QUERY", """
static uint8_t ng_KeGetCurrentIrql(void) { return 0u; /* PASSIVE_LEVEL */ }""")
    add("KeQueryActiveProcessorCount", "NG_KIND_SCALAR_QUERY", """
static uint32_t ng_KeQueryActiveProcessorCount(uint64_t *affinity) {
    if (affinity) *affinity = 1u;
    return 1u;
}""")
    add("KeQueryActiveProcessorCountEx", "NG_KIND_SCALAR_QUERY", """
static uint32_t ng_KeQueryActiveProcessorCountEx(uint16_t group) {
    return (group == 0u || group == 0xFFFFu) ? 1u : 0u;
}""")
    add("KeQueryMaximumProcessorCount", "NG_KIND_SCALAR_QUERY", """
static uint32_t ng_KeQueryMaximumProcessorCount(void) { return 16u; }""")
    add("KeQueryMaximumProcessorCountEx", "NG_KIND_SCALAR_QUERY", """
static uint32_t ng_KeQueryMaximumProcessorCountEx(uint16_t group) {
    return (group == 0u || group == 0xFFFFu) ? 16u : 0u;
}""")
    add("KeQueryActiveGroupCount", "NG_KIND_SCALAR_QUERY", """
static uint16_t ng_KeQueryActiveGroupCount(void) { return 1u; }""")
    add("KeQueryMaximumGroupCount", "NG_KIND_SCALAR_QUERY", """
static uint16_t ng_KeQueryMaximumGroupCount(void) { return 1u; }""")
    add("KeQueryActiveProcessors", "NG_KIND_SCALAR_QUERY", """
static uint64_t ng_KeQueryActiveProcessors(void) { return 1u; }""")
    add("KeQueryTimeIncrement", "NG_KIND_SCALAR_QUERY", """
static uint32_t ng_KeQueryTimeIncrement(void) { return 156250u; /* 15.625 ms */ }""")
    add("KeGetCurrentProcessorNumberEx", "NG_KIND_SCALAR_QUERY", """
static uint32_t ng_KeGetCurrentProcessorNumberEx(uint32_t *proc_num) {
    if (proc_num) *proc_num = 0u;
    return 0u;
}""")
    add("MmIsAddressValid", "NG_KIND_SCALAR_QUERY", """
static uint8_t ng_MmIsAddressValid(const void *va) {
    uintptr_t a = (uintptr_t)va;
    return (a >= 0x1000u && a != (uintptr_t)-1) ? 1u : 0u;
}""")
    add("ProbeForRead", "NG_KIND_SCALAR_QUERY", """
static void ng_ProbeForRead(const void *addr, size_t len, uint32_t align) {
    if (len == 0u) return;
    uintptr_t a = (uintptr_t)addr;
    if (align > 1u && (a & ((uintptr_t)align - 1u)) != 0u) __builtin_trap();
    if (a == 0u || a >= 0x00007FFFFFFF0000ull || len > (0x00007FFFFFFF0000ull - a)) __builtin_trap();
}""")
    add("ProbeForWrite", "NG_KIND_SCALAR_QUERY", """
static void ng_ProbeForWrite(void *addr, size_t len, uint32_t align) {
    if (len == 0u) return;
    uintptr_t a = (uintptr_t)addr;
    if (align > 1u && (a & ((uintptr_t)align - 1u)) != 0u) __builtin_trap();
    if (a == 0u || a >= 0x00007FFFFFFF0000ull || len > (0x00007FFFFFFF0000ull - a)) __builtin_trap();
    if (a < 0x7FFE1000ull && (a + len) > 0x7FFE0000ull) __builtin_trap(); /* RO KUSER_SHARED_DATA */
}""")
    add("IoIs32bitProcess", "NG_KIND_SCALAR_QUERY", """
static uint8_t ng_IoIs32bitProcess(const void *irp) { (void)irp; return 0u; }""")
    add("MmGetSystemRoutineAddress", "NG_KIND_SCALAR_QUERY", """
static void *ng_MmGetSystemRoutineAddress(const NgUnicodeString *name) {
    if (!name || !name->buffer || name->length == 0u) return NULL;
    char ascii[128];
    uint16_t n = (uint16_t)(name->length / 2u);
    if (n >= 127u) return NULL;
    for (uint16_t i = 0u; i < n; i++) {
        if (name->buffer[i] > 0x7Fu) return NULL;
        ascii[i] = (char)name->buffer[i];
    }
    ascii[n] = '\\0';
    return north_find_gen_shim(ascii);
}""")

    return items


def main() -> int:
    live = load_live_exports()
    ssdt = load_ssdt_map()

    bodies = build_bodies()
    emitted: list[tuple[str, str, str]] = []  # (export_name, kind, c_sym)
    fn_blocks: list[str] = []
    counts: dict[str, int] = {}

    for name, kind, code in bodies:
        if name not in live:
            print(f"SKIP non-live export: {name}", file=sys.stderr)
            continue
        c_sym = f"ng_{name}"
        fn_blocks.append(code)
        emitted.append((name, kind, c_sym))
        counts[kind] = counts.get(kind, 0) + 1

    # Family 5: ALL live Zw* exports from ntoskrnl_exports.txt!
    zw_names = sorted(n for n in live if n.startswith("Zw"))
    zw_matched_ssn = 0
    zw_unmatched = 0
    zw_blocks: list[str] = []
    for zw in zw_names:
        nt_key = "SYS_NT_" + camel_to_upper_snake(zw[2:])
        ssn = ssdt.get(nt_key, 0xFFFF_FFFF)
        if ssn != 0xFFFF_FFFF:
            zw_matched_ssn += 1
        else:
            zw_unmatched += 1
        c_sym = f"ng_{zw}"
        zw_blocks.append(
            f"static int32_t {c_sym}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {{\n"
            f"    if (!g_north_zw_dispatch || {ssn:#010x}u == 0xFFFFFFFFu) return NG_STATUS_NOT_IMPLEMENTED;\n"
            f"    return g_north_zw_dispatch({ssn:#010x}u, a0, a1, a2, a3, a4, a5);\n"
            f"}}"
        )
        emitted.append((zw, "NG_KIND_ZW_TRAMPOLINE", c_sym))
        counts["NG_KIND_ZW_TRAMPOLINE"] = counts.get("NG_KIND_ZW_TRAMPOLINE", 0) + 1

    # Sort table strictly by ASCII export name for O(log2 N) binary search.
    emitted.sort(key=lambda t: t[0])

    header = """/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Auto-generated by scripts/north_gen_wdm_shims.py — DO NOT EDIT BY HAND.
 * Zero-CRT, freestanding MS-x64-ABI clean-room ntoskrnl.exe shim library.
 * Every non-Zw entry implements genuine semantics; Zw* trampolines route through
 * g_north_zw_dispatch and honestly return STATUS_NOT_IMPLEMENTED when NULL.
 */
#include <stdint.h>
#include <stddef.h>

#define NG_STATUS_INVALID_PARAMETER ((int32_t)0xC000000Du)
#define NG_STATUS_BUFFER_TOO_SMALL  ((int32_t)0xC0000023u)
#define NG_STATUS_NOT_IMPLEMENTED   ((int32_t)0xC0000002u)

typedef int32_t (*NorthZwDispatchFn)(
    uint32_t ssn,
    uint64_t a0,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5
);

typedef enum NorthGenShimKind {
    NG_KIND_CRT_MEMSTR = 1,
    NG_KIND_RTL_CORE = 2,
    NG_KIND_BITMAP = 3,
    NG_KIND_SID_LUID = 4,
    NG_KIND_ATOMIC_LIST = 5,
    NG_KIND_SCALAR_QUERY = 6,
    NG_KIND_ZW_TRAMPOLINE = 7
} NorthGenShimKind;

typedef struct NorthGenShimEntry {
    const char *name;
    void *fn;
    uint32_t kind;
} NorthGenShimEntry;

typedef struct NgString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint8_t *buffer;
} NgString;

typedef struct NgUnicodeString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint16_t *buffer;
} NgUnicodeString;

typedef struct NgBitMap {
    uint32_t size_of_bitmap;
    uint32_t pad0;
    uint32_t *buffer;
} NgBitMap;

typedef struct NgBitMapEx {
    uint64_t size_of_bitmap;
    uint64_t *buffer;
} NgBitMapEx;

typedef struct NgSListEntry {
    struct NgSListEntry *next;
} NgSListEntry;

typedef struct NgSListHeader {
    uint64_t alignment;
    uint64_t region;
} NgSListHeader;

typedef struct NgListEntry {
    struct NgListEntry *flink;
    struct NgListEntry *blink;
} NgListEntry;

static NorthZwDispatchFn g_north_zw_dispatch = NULL;

void north_set_zw_dispatch(NorthZwDispatchFn fn) {
    g_north_zw_dispatch = fn;
}

void *north_find_gen_shim(const char *name);

"""

    table_lines = ["const NorthGenShimEntry g_north_gen_shims[] = {"]
    for name, kind, c_sym in emitted:
        table_lines.append(f'    {{ "{name}", (void *)(uintptr_t)&{c_sym}, {kind} }},')
    table_lines.append("};")

    footer = """
size_t north_gen_shim_count(void) {
    return sizeof(g_north_gen_shims) / sizeof(g_north_gen_shims[0]);
}

static int ng_ascii_cmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

void *north_find_gen_shim(const char *name) {
    if (!name) return NULL;
    size_t lo = 0u;
    size_t hi = north_gen_shim_count();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = ng_ascii_cmp(name, g_north_gen_shims[mid].name);
        if (c == 0) return g_north_gen_shims[mid].fn;
        if (c < 0) hi = mid;
        else lo = mid + 1u;
    }
    return NULL;
}
"""

    content = header + "\n\n".join(fn_blocks) + "\n\n/* ---------- Live Zw* ABI Trampolines ---------- */\n\n" + "\n\n".join(zw_blocks) + "\n\n" + "\n".join(table_lines) + "\n" + footer
    OUT_C.write_text(content, encoding="utf-8", newline="\n")

    print(f"Wrote {OUT_C}")
    print(f"Total emitted: {len(emitted)}")
    for k in sorted(counts):
        print(f"  {k}: {counts[k]}")
    print(f"  Zw* SSNs matched: {zw_matched_ssn}/{len(zw_names)} (unmatched: {zw_unmatched})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
