/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Wave 9 Standalone Freestanding MS-x64-ABI WDM Runtime:
 * 60 high-frequency & single-blocker missing live ntoskrnl.exe exports across:
 *   CRT (2), Ex (9), FsRtl (10), Io (13), Ke (8), Mm (5), Rtl (8), Se (4), Tm (1) = 60.
 *
 * Zero OS/CRT dependencies, zero inline asm, zero SSE/AVX, zero overlap with
 * wdm_thunks.c, gen_wdm_shims.c, wdm_core_drivers.c, wdm_wave1..8*.c, and
 * wdm_flex_tiny.c.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>

#define W9_STATUS_SUCCESS                 ((int32_t)0x00000000u)
#define W9_STATUS_NOT_SUPPORTED           ((int32_t)0xC00000BBu)
#define W9_STATUS_INVALID_HANDLE          ((int32_t)0xC0000008u)
#define W9_STATUS_INVALID_PARAMETER       ((int32_t)0xC000000Du)
#define W9_STATUS_NO_MEMORY               ((int32_t)0xC0000017u)
#define W9_STATUS_BUFFER_TOO_SMALL        ((int32_t)0xC0000023u)
#define W9_STATUS_OBJECT_NAME_NOT_FOUND   ((int32_t)0xC0000034u)
#define W9_STATUS_INSUFFICIENT_RESOURCES  ((int32_t)0xC000009Au)
#define W9_STATUS_UNSUCCESSFUL            ((int32_t)0xC0000001u)

#define W9_SD_SELF_RELATIVE               0x8000u
#define W9_SD_OWNER_DEFAULTED             0x0001u
#define W9_SD_GROUP_DEFAULTED             0x0002u
#define W9_SD_DACL_PRESENT                0x0004u
#define W9_SD_SACL_PRESENT                0x0010u
#define W9_SD_SACL_DEFAULTED              0x0020u

#define W9_GENERIC_READ                   0x80000000u
#define W9_GENERIC_WRITE                  0x40000000u
#define W9_GENERIC_EXECUTE                0x20000000u
#define W9_GENERIC_ALL                    0x10000000u

#define W9_RUN_ONCE_COMPLETE              2ull
#define W9_RUN_ONCE_IN_PROGRESS           1ull

typedef struct NorthWave9ShimEntry {
    const char *name;
    void *fn;
} NorthWave9ShimEntry;

typedef struct W9UnicodeString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint16_t *buffer;
} W9UnicodeString;

typedef struct W9ObjectAttributes {
    uint32_t length;
    uint32_t pad0;
    void *root_directory;
    W9UnicodeString *object_name;
    uint32_t attributes;
    uint32_t pad1;
    void *security_descriptor;
    void *security_quality_of_service;
} W9ObjectAttributes;

typedef struct W9GenericMapping {
    uint32_t generic_read;
    uint32_t generic_write;
    uint32_t generic_execute;
    uint32_t generic_all;
} W9GenericMapping;

typedef struct W9SdHeader {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t control;
    uint32_t owner;
    uint32_t group;
    uint32_t sacl;
    uint32_t dacl;
} W9SdHeader;

typedef struct W9SdAbsolute {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t control;
    uint32_t pad0;
    void *owner;
    void *group;
    void *sacl;
    void *dacl;
} W9SdAbsolute;

typedef struct W9AclHeader {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t acl_size;
    uint16_t ace_count;
    uint16_t sbz2;
} W9AclHeader;

typedef struct W9DeviceObj {
    int16_t type;
    uint16_t size;
    int32_t reference_count;
    void *driver_object;
    void *next_device;
    void *attached_device;
} W9DeviceObj;

typedef struct W9WorkItem {
    void *io_object;
    void *routine;
    void *context;
    uint32_t queue_type;
    uint32_t in_use;
} W9WorkItem;

typedef struct W9LockQueueHandle {
    void *next;
    void *lock;
    uint8_t old_irql;
    uint8_t pad[7];
} W9LockQueueHandle;

typedef struct W9ProcessorNumber {
    uint16_t group;
    uint8_t number;
    uint8_t reserved;
} W9ProcessorNumber;

typedef struct W9SListHeader {
    uint64_t alignment;
    uint64_t region;
} W9SListHeader;

typedef struct W9Luid {
    uint32_t low_part;
    int32_t high_part;
} W9Luid;

typedef struct W9LuidAndAttributes {
    W9Luid luid;
    uint32_t attributes;
} W9LuidAndAttributes;

typedef struct W9PrivilegeSet {
    uint32_t privilege_count;
    uint32_t control;
    W9LuidAndAttributes privilege[1];
} W9PrivilegeSet;

typedef struct W9FastMutex {
    int32_t count;
    uint32_t pad0;
    void *owner;
    uint32_t contention;
    uint32_t pad1;
} W9FastMutex;

typedef void (*W9CallbackFn)(void *cb_ctx, void *arg1, void *arg2);
typedef uint32_t (*W9RunOnceFn)(uint64_t *run_once, void *param, void **ctx);

typedef struct W9ExCallbackObj {
    uint16_t name[64];
    uint16_t name_chars;
    uint16_t in_use;
    uint32_t pad0;
    int32_t refs;
    uint32_t allow_multiple;
    struct {
        W9CallbackFn fn;
        void *ctx;
        uint32_t in_use;
        uint32_t pad0;
    } regs[8];
} W9ExCallbackObj;

typedef struct W9ExCallbackReg {
    W9ExCallbackObj *obj;
    uint32_t slot;
    uint32_t in_use;
} W9ExCallbackReg;

/* ---------- Exported Data Globals (5) ---------- */

static uint64_t g_w9_device_object_type_body = 0x444556544F424A30ull;
static uint64_t g_w9_token_object_type_body  = 0x544F4B4E4F424A30ull;
static uint64_t g_w9_tm_tx_object_type_body  = 0x544D54584F424A30ull;

void *g_w9_io_device_object_type = (void *)&g_w9_device_object_type_body;
void *g_w9_se_token_object_type  = (void *)&g_w9_token_object_type_body;
void *g_w9_tm_transaction_object_type = (void *)&g_w9_tm_tx_object_type_body;
const void *g_w9_mm_bad_pointer  = (const void *)(uintptr_t)0xFFFFFFFFFFFF0000ull;
const void *g_w9_mm_system_range_start = (const void *)(uintptr_t)0xFFFF800000000000ull;

/* ---------- Freestanding Backing Pool & State ---------- */

static uint8_t g_w9_pool[32768] __attribute__((aligned(16)));
static size_t g_w9_pool_pos = 0u;
static uint8_t g_w9_system_process[64] __attribute__((aligned(16)));
static void *g_w9_top_level_irp = NULL;
static W9ExCallbackObj g_w9_cb_objs[16];
static W9ExCallbackReg g_w9_cb_regs[32];

typedef uint64_t __attribute__((may_alias, aligned(1))) w9_u64_ua;
static __attribute__((noinline)) void w9_zero(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile w9_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static __attribute__((noinline)) void w9_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) { *(volatile w9_u64_ua *)d = *(const volatile w9_u64_ua *)s; d += 8u; s += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = *(const volatile uint8_t *)s++; n--; }
}

static void *w9_alloc(size_t bytes, uint32_t tag) {
    size_t aligned = (bytes + 15u) & ~(size_t)15u;
    size_t need = aligned + 16u;
    size_t pos = __atomic_fetch_add(&g_w9_pool_pos, need, __ATOMIC_RELAXED);
    if (pos > sizeof(g_w9_pool) || need > sizeof(g_w9_pool) - pos) return NULL;
    uint8_t *raw = &g_w9_pool[pos];
    ((uint64_t *)raw)[0] = (uint64_t)aligned;
    ((uint32_t *)raw)[2] = tag;
    ((uint32_t *)raw)[3] = 0x5739504Cu; /* "W9PL" */
    w9_zero(raw + 16u, aligned);
    return raw + 16u;
}

static void w9_free(void *ptr) {
    if (!ptr) return;
    uintptr_t a = (uintptr_t)ptr;
    if (a >= (uintptr_t)&g_w9_pool[16] && a < (uintptr_t)&g_w9_pool[sizeof(g_w9_pool)]) {
        uint8_t *hdr = ((uint8_t *)ptr) - 16u;
        if (((uint32_t *)hdr)[3] == 0x5739504Cu) ((uint32_t *)hdr)[3] = 0xDEAD5739u;
    }
}

static uint16_t w9_upcase_ascii(uint16_t c) {
    if (c >= 'a' && c <= 'z') return (uint16_t)(c - 32u);
    return c;
}

static int w9_ustr_eq_ci(const uint16_t *a, uint16_t alen, const uint16_t *b, uint16_t blen) {
    if (alen != blen) return 0;
    for (uint16_t i = 0u; i < alen; i++) {
        if (w9_upcase_ascii(a[i]) != w9_upcase_ascii(b[i])) return 0;
    }
    return 1;
}

/* ---------- FsRtl* (10) ---------- */

static void w9_FsRtlInitializeOplock(void **oplock) {
    if (oplock) *oplock = NULL;
}

static void w9_FsRtlUninitializeOplock(void **oplock) {
    if (oplock) *oplock = NULL;
}

static uint8_t w9_FsRtlCurrentBatchOplock(void **oplock) {
    if (!oplock || !*oplock) return 0u;
    return 1u;
}

static uint8_t w9_FsRtlOplockIsFastIoPossible(void **oplock) {
    if (!oplock || !*oplock) return 1u; /* no oplock -> fast I/O allowed */
    return 0u;
}

static uint8_t w9_FsRtlIsTotalDeviceFailure(int32_t status) {
    uint32_t s = (uint32_t)status;
    return (uint8_t)((s == 0xC000000Eu /* NO_SUCH_DEVICE */ ||
                      s == 0xC0000010u /* INVALID_DEVICE_REQUEST */ ||
                      s == 0xC000009Cu /* DEVICE_DATA_ERROR */ ||
                      s == 0xC000009Du /* DEVICE_NOT_CONNECTED */ ||
                      s == 0xC0000185u /* IO_DEVICE_ERROR */) ? 1u : 0u);
}

static int32_t w9_FsRtlNormalizeNtstatus(int32_t exception, int32_t generic_exception) {
    switch ((uint32_t)exception) {
        case 0xC0000005u:
        case 0xC0000006u:
        case 0xC0000017u:
        case 0xC00000FDu:
        case 0x80000002u:
            return exception;
        default:
            return generic_exception ? generic_exception : W9_STATUS_UNSUCCESSFUL;
    }
}

static void w9_FsRtlNotifyInitializeSync(void **notify_sync) {
    if (!notify_sync) return;
    W9FastMutex *fm = (W9FastMutex *)w9_alloc(sizeof(W9FastMutex), 0x534E7346u);
    if (fm) fm->count = 1;
    *notify_sync = fm;
}

static void w9_FsRtlNotifyUninitializeSync(void **notify_sync) {
    if (!notify_sync || !*notify_sync) return;
    w9_free(*notify_sync);
    *notify_sync = NULL;
}

static uint8_t w9_FsRtlMdlReadCompleteDev(void *file_obj, void *mdl_chain, void *dev_obj) {
    (void)file_obj; (void)dev_obj;
    if (!mdl_chain) return 0u;
    w9_free(mdl_chain);
    return 1u;
}

static uint8_t w9_FsRtlMdlWriteCompleteDev(void *file_obj, const int64_t *offset, void *mdl_chain, void *dev_obj) {
    (void)file_obj; (void)offset; (void)dev_obj;
    if (!mdl_chain) return 0u;
    w9_free(mdl_chain);
    return 1u;
}

/* ---------- Io* (12: 11 fn + 1 data global) ---------- */

static uint8_t w9_IoIsWdmVersionAvailable(uint8_t major, uint8_t minor) {
    if (major < 6u) return 1u;
    if (major == 6u && minor == 0u) return 1u; /* Windows Vista+/10/11 WDM 6.0 */
    return 0u;
}

static uint32_t w9_IoSizeofWorkItem(void) {
    return (uint32_t)sizeof(W9WorkItem);
}

static void w9_IoInitializeWorkItem(void *io_object, W9WorkItem *wi) {
    if (!wi) return;
    w9_zero(wi, sizeof(*wi));
    wi->io_object = io_object;
    wi->in_use = 1u;
}

static void w9_IoUninitializeWorkItem(W9WorkItem *wi) {
    if (!wi) return;
    w9_zero(wi, sizeof(*wi));
}

static void *w9_IoGetTopLevelIrp(void) {
    return __atomic_load_n(&g_w9_top_level_irp, __ATOMIC_ACQUIRE);
}

static void w9_IoSetTopLevelIrp(void *irp) {
    __atomic_store_n(&g_w9_top_level_irp, irp, __ATOMIC_RELEASE);
}

static void *w9_IoGetRequestorProcess(const void *irp) {
    (void)irp;
    return (void *)&g_w9_system_process[0];
}

static uint32_t w9_IoGetRequestorProcessId(const void *irp) {
    (void)irp;
    return 4u; /* System PID */
}

static uint32_t w9_IoGetIoPriorityHint(const void *irp) {
    (void)irp;
    return 2u; /* IoPriorityNormal */
}

static W9DeviceObj *w9_IoGetDeviceAttachmentBaseRef(W9DeviceObj *dev) {
    if (!dev) return NULL;
    __atomic_fetch_add(&dev->reference_count, 1, __ATOMIC_RELAXED);
    return dev;
}

static void w9_IoGetStackLimits(uintptr_t *low_limit, uintptr_t *high_limit) {
    uint64_t marker = 0u;
    uintptr_t cur = (uintptr_t)&marker;
    if (low_limit) *low_limit = (cur > 0x6000u) ? (cur - 0x6000u) : 0u;
    if (high_limit) *high_limit = cur + 0x2000u;
}

static int32_t w9_IoGetDeviceInterfaceAlias(
    const W9UnicodeString *symbolic_link_name,
    const void *alias_interface_guid,
    W9UnicodeString *alias_symbolic_link_name
) {
    if (!symbolic_link_name || !alias_interface_guid || !alias_symbolic_link_name) {
        return W9_STATUS_INVALID_PARAMETER;
    }
    w9_zero(alias_symbolic_link_name, sizeof(*alias_symbolic_link_name));
    return W9_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* ---------- Rtl* (8) ---------- */

typedef struct W9RtlAvlTable {
    uint8_t balanced_root[32];
    void *ordered_pointer;
    uint32_t which_ordered_element;
    uint32_t number_elements;
    uint32_t depth_of_tree;
    uint32_t pad0;
    void *restart_key;
    uint32_t delete_count;
    uint32_t pad1;
    void *compare_routine;
    void *allocate_routine;
    void *free_routine;
    void *table_context;
} W9RtlAvlTable;

static void w9_RtlInitializeGenericTableAvl(
    W9RtlAvlTable *table,
    void *compare_fn,
    void *alloc_fn,
    void *free_fn,
    void *table_ctx
) {
    if (!table) return;
    w9_zero(table, sizeof(*table));
    table->compare_routine = compare_fn;
    table->allocate_routine = alloc_fn;
    table->free_routine = free_fn;
    table->table_context = table_ctx;
}

static void w9_RtlMapGenericMask(uint32_t *access_mask, const W9GenericMapping *map) {
    if (!access_mask || !map) return;
    uint32_t m = *access_mask;
    if (m & W9_GENERIC_READ)    m |= map->generic_read;
    if (m & W9_GENERIC_WRITE)   m |= map->generic_write;
    if (m & W9_GENERIC_EXECUTE) m |= map->generic_execute;
    if (m & W9_GENERIC_ALL)     m |= map->generic_all;
    m &= ~(W9_GENERIC_READ | W9_GENERIC_WRITE | W9_GENERIC_EXECUTE | W9_GENERIC_ALL);
    *access_mask = m;
}

static uint8_t w9_RtlCreateUnicodeString(W9UnicodeString *dst, const uint16_t *src) {
    if (!dst) return 0u;
    if (!src) {
        dst->length = 0u;
        dst->max_length = 0u;
        dst->pad0 = 0u;
        dst->buffer = NULL;
        return 1u;
    }
    size_t chars = 0u;
    while (src[chars] != 0u && chars < 32766u) chars++;
    size_t bytes = (chars + 1u) * 2u;
    uint16_t *buf = (uint16_t *)w9_alloc(bytes, 0x72747355u);
    if (!buf) return 0u;
    w9_copy(buf, src, bytes);
    dst->length = (uint16_t)(chars * 2u);
    dst->max_length = (uint16_t)bytes;
    dst->pad0 = 0u;
    dst->buffer = buf;
    return 1u;
}

static int32_t w9_RtlGetOwnerSecurityDescriptor(const void *sd_ptr, void **owner, uint8_t *defaulted) {
    if (!sd_ptr || !owner || !defaulted) return W9_STATUS_INVALID_PARAMETER;
    const W9SdHeader *hdr = (const W9SdHeader *)sd_ptr;
    if (hdr->revision != 1u) return W9_STATUS_INVALID_PARAMETER;
    *defaulted = (hdr->control & W9_SD_OWNER_DEFAULTED) ? 1u : 0u;
    if (hdr->control & W9_SD_SELF_RELATIVE) {
        *owner = hdr->owner ? (void *)(((uint8_t *)(uintptr_t)sd_ptr) + hdr->owner) : NULL;
    } else {
        *owner = ((const W9SdAbsolute *)sd_ptr)->owner;
    }
    return W9_STATUS_SUCCESS;
}

static int32_t w9_RtlGetGroupSecurityDescriptor(const void *sd_ptr, void **group, uint8_t *defaulted) {
    if (!sd_ptr || !group || !defaulted) return W9_STATUS_INVALID_PARAMETER;
    const W9SdHeader *hdr = (const W9SdHeader *)sd_ptr;
    if (hdr->revision != 1u) return W9_STATUS_INVALID_PARAMETER;
    *defaulted = (hdr->control & W9_SD_GROUP_DEFAULTED) ? 1u : 0u;
    if (hdr->control & W9_SD_SELF_RELATIVE) {
        *group = hdr->group ? (void *)(((uint8_t *)(uintptr_t)sd_ptr) + hdr->group) : NULL;
    } else {
        *group = ((const W9SdAbsolute *)sd_ptr)->group;
    }
    return W9_STATUS_SUCCESS;
}

static int32_t w9_RtlGetSaclSecurityDescriptor(const void *sd_ptr, uint8_t *present, void **sacl, uint8_t *defaulted) {
    if (!sd_ptr || !present || !sacl || !defaulted) return W9_STATUS_INVALID_PARAMETER;
    const W9SdHeader *hdr = (const W9SdHeader *)sd_ptr;
    if (hdr->revision != 1u) return W9_STATUS_INVALID_PARAMETER;
    if ((hdr->control & W9_SD_SACL_PRESENT) == 0u) {
        *present = 0u; *sacl = NULL; *defaulted = 0u;
        return W9_STATUS_SUCCESS;
    }
    *present = 1u;
    *defaulted = (hdr->control & W9_SD_SACL_DEFAULTED) ? 1u : 0u;
    if (hdr->control & W9_SD_SELF_RELATIVE) {
        *sacl = hdr->sacl ? (void *)(((uint8_t *)(uintptr_t)sd_ptr) + hdr->sacl) : NULL;
    } else {
        *sacl = ((const W9SdAbsolute *)sd_ptr)->sacl;
    }
    return W9_STATUS_SUCCESS;
}

static uint16_t w9_RtlCaptureStackBackTrace(uint32_t skip, uint32_t capture, void **trace, uint32_t *hash) {
    (void)skip; (void)capture; (void)trace;
    if (hash) *hash = 0u;
    return 0u;
}

static uint8_t w9_RtlIsStateSeparationEnabled(void) {
    return 0u;
}

/* ---------- CRT UTF-16 Formatting (2) ---------- */

static void w9_emit_ch(uint16_t *buf, size_t cap, size_t *pos, uint16_t ch) {
    if (buf && *pos + 1u < cap) buf[*pos] = ch;
    (*pos)++;
}

static void w9_emit_uint(uint16_t *buf, size_t cap, size_t *pos, uint64_t val, uint32_t base, int upper, int width, uint16_t pad_ch) {
    static const char lo[] = "0123456789abcdef";
    static const char hi[] = "0123456789ABCDEF";
    const char *digits = upper ? hi : lo;
    uint16_t tmp[32];
    int len = 0;
    if (val == 0u) tmp[len++] = '0';
    while (val != 0u && len < 32) {
        tmp[len++] = (uint16_t)digits[val % base];
        val /= base;
    }
    while (len < width) { w9_emit_ch(buf, cap, pos, pad_ch); width--; }
    for (int i = len - 1; i >= 0; i--) w9_emit_ch(buf, cap, pos, tmp[i]);
}

static int w9_vsnwprintf_impl(uint16_t *buf, size_t cap, const uint16_t *fmt, va_list ap) {
    if (!fmt) return -1;
    size_t pos = 0u;
    for (size_t i = 0u; fmt[i] != 0u; i++) {
        if (fmt[i] != '%') { w9_emit_ch(buf, cap, &pos, fmt[i]); continue; }
        i++;
        if (fmt[i] == 0u) break;
        if (fmt[i] == '%') { w9_emit_ch(buf, cap, &pos, '%'); continue; }
        uint16_t pad_ch = ' ';
        if (fmt[i] == '0') { pad_ch = '0'; i++; }
        int width = 0;
        while (fmt[i] >= '0' && fmt[i] <= '9') { width = width * 10 + (int)(fmt[i] - '0'); i++; }
        int is_long = 0;
        while (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z' || fmt[i] == 'I') {
            if (fmt[i] == 'l' || fmt[i] == 'z') is_long++;
            i++;
        }
        uint16_t spec = fmt[i];
        if (spec == 's' || spec == 'w') {
            const uint16_t *ws = va_arg(ap, const uint16_t *);
            if (!ws) ws = (const uint16_t *)u"(null)";
            while (*ws) w9_emit_ch(buf, cap, &pos, *ws++);
        } else if (spec == 'S') {
            const char *as = va_arg(ap, const char *);
            if (!as) as = "(null)";
            while (*as) w9_emit_ch(buf, cap, &pos, (uint16_t)(uint8_t)*as++);
        } else if (spec == 'c') {
            uint16_t ch = (uint16_t)va_arg(ap, unsigned int);
            w9_emit_ch(buf, cap, &pos, ch);
        } else if (spec == 'd' || spec == 'i') {
            int64_t v = (is_long >= 2) ? va_arg(ap, int64_t) : (int64_t)va_arg(ap, int32_t);
            if (v < 0) { w9_emit_ch(buf, cap, &pos, '-'); w9_emit_uint(buf, cap, &pos, (uint64_t)(-v), 10u, 0, width > 0 ? width - 1 : 0, pad_ch); }
            else w9_emit_uint(buf, cap, &pos, (uint64_t)v, 10u, 0, width, pad_ch);
        } else if (spec == 'u') {
            uint64_t v = (is_long >= 2) ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, uint32_t);
            w9_emit_uint(buf, cap, &pos, v, 10u, 0, width, pad_ch);
        } else if (spec == 'x' || spec == 'X') {
            uint64_t v = (is_long >= 2) ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, uint32_t);
            w9_emit_uint(buf, cap, &pos, v, 16u, spec == 'X', width, pad_ch);
        } else if (spec == 'p') {
            uint64_t v = (uint64_t)(uintptr_t)va_arg(ap, void *);
            w9_emit_uint(buf, cap, &pos, v, 16u, 1, 16, '0');
        } else {
            w9_emit_ch(buf, cap, &pos, spec);
        }
    }
    if (buf && cap > 0u) buf[(pos < cap) ? pos : (cap - 1u)] = 0u;
    return (int)pos;
}

static int w9_snwprintf(uint16_t *buf, size_t count, const uint16_t *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = w9_vsnwprintf_impl(buf, count, fmt, ap);
    va_end(ap);
    return r;
}

static int w9_swprintf_s(uint16_t *buf, size_t count, const uint16_t *fmt, ...) {
    if (!buf || count == 0u || !fmt) return -1;
    va_list ap;
    va_start(ap, fmt);
    int r = w9_vsnwprintf_impl(buf, count, fmt, ap);
    va_end(ap);
    if (r < 0 || (size_t)r >= count) { buf[0] = 0u; return -1; }
    return r;
}

/* ---------- Ke* (8) ---------- */

typedef void (*W9CalloutFn)(void *param);

static int32_t w9_KeExpandKernelStackAndCallout(W9CalloutFn callout, void *param, size_t size) {
    (void)size;
    if (!callout) return W9_STATUS_INVALID_PARAMETER;
    callout(param);
    return W9_STATUS_SUCCESS;
}

static int32_t w9_KeExpandKernelStackAndCalloutEx(
    W9CalloutFn callout,
    void *param,
    size_t size,
    uint8_t wait,
    void *context
) {
    (void)size; (void)wait; (void)context;
    if (!callout) return W9_STATUS_INVALID_PARAMETER;
    callout(param);
    return W9_STATUS_SUCCESS;
}

static uint8_t w9_KeTestSpinLock(uint64_t *lock) {
    if (!lock) return 1u;
    return (uint8_t)(__atomic_load_n(lock, __ATOMIC_ACQUIRE) == 0ull ? 1u : 0u);
}

static uint16_t w9_KeGetCurrentNodeNumber(void) { return 0u; }

static int32_t w9_KeGetProcessorNumberFromIndex(uint32_t idx, W9ProcessorNumber *pn) {
    if (!pn || idx >= 64u) return W9_STATUS_INVALID_PARAMETER;
    pn->group = 0u;
    pn->number = (uint8_t)idx;
    pn->reserved = 0u;
    return W9_STATUS_SUCCESS;
}

static uint32_t w9_KeGetRecommendedSharedDataAlignment(void) { return 64u; }

static void w9_KeReleaseInStackQueuedSpinLockFromDpcLevel(W9LockQueueHandle *h) {
    if (h && h->lock) {
        __atomic_store_n((uint64_t *)h->lock, 0ull, __ATOMIC_RELEASE);
        h->lock = NULL;
    }
}

static void w9_KeFlushIoBuffers(void *mdl, uint8_t read_op, uint8_t dma_op) {
    (void)mdl; (void)read_op; (void)dma_op;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

/* ---------- Ex* (9) ---------- */

static void *w9_ExAllocatePool3(uint64_t flags, size_t bytes, uint32_t tag, const void *ext_params, uint32_t param_count) {
    (void)flags; (void)ext_params; (void)param_count;
    return w9_alloc(bytes ? bytes : 1u, tag);
}

static void w9_ExReleasePushLockEx(uint64_t *push_lock, uint32_t flags) {
    (void)flags;
    if (push_lock) __atomic_store_n(push_lock, 0ull, __ATOMIC_RELEASE);
}

static uint8_t w9_ExTryConvertSharedSpinLockExclusive(int32_t *spin_lock) {
    if (!spin_lock) return 0u;
    int32_t expected = 1;
    return (uint8_t)(__atomic_compare_exchange_n(spin_lock, &expected, (int32_t)0x80000000u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? 1u : 0u);
}

static void w9_ExReInitializeRundownProtection(uint64_t *rp) {
    if (rp) __atomic_store_n(rp, 0ull, __ATOMIC_RELEASE);
}

static void w9_ExRundownCompleted(uint64_t *rp) {
    if (rp) __atomic_store_n(rp, 1ull, __ATOMIC_RELEASE);
}

static int32_t w9_ExCreateCallback(
    W9ExCallbackObj **out_obj,
    const W9ObjectAttributes *obj_attrs,
    uint8_t create,
    uint8_t allow_multiple
) {
    if (!out_obj || !obj_attrs) return W9_STATUS_INVALID_PARAMETER;
    *out_obj = NULL;
    const W9UnicodeString *nm = obj_attrs->object_name;
    uint16_t chars = (nm && nm->buffer) ? (uint16_t)(nm->length / 2u) : 0u;
    if (chars > 64u) chars = 64u;
    if (chars > 0u) {
        for (uint32_t i = 0u; i < 16u; i++) {
            if (g_w9_cb_objs[i].in_use && w9_ustr_eq_ci(g_w9_cb_objs[i].name, g_w9_cb_objs[i].name_chars, nm->buffer, chars)) {
                __atomic_fetch_add(&g_w9_cb_objs[i].refs, 1, __ATOMIC_RELAXED);
                *out_obj = &g_w9_cb_objs[i];
                return W9_STATUS_SUCCESS;
            }
        }
    }
    if (!create) return W9_STATUS_OBJECT_NAME_NOT_FOUND;
    for (uint32_t i = 0u; i < 16u; i++) {
        if (!g_w9_cb_objs[i].in_use) {
            w9_zero(&g_w9_cb_objs[i], sizeof(g_w9_cb_objs[i]));
            if (chars > 0u) w9_copy(g_w9_cb_objs[i].name, nm->buffer, (size_t)chars * 2u);
            g_w9_cb_objs[i].name_chars = chars;
            g_w9_cb_objs[i].in_use = 1u;
            g_w9_cb_objs[i].refs = 1;
            g_w9_cb_objs[i].allow_multiple = allow_multiple;
            *out_obj = &g_w9_cb_objs[i];
            return W9_STATUS_SUCCESS;
        }
    }
    return W9_STATUS_INSUFFICIENT_RESOURCES;
}

static W9ExCallbackReg *w9_ExRegisterCallback(W9ExCallbackObj *obj, W9CallbackFn fn, void *ctx) {
    if (!obj || !fn || !obj->in_use) return NULL;
    uint32_t slot = 8u;
    for (uint32_t i = 0u; i < 8u; i++) {
        if (!obj->regs[i].in_use) { slot = i; break; }
    }
    if (slot == 8u) return NULL;
    for (uint32_t r = 0u; r < 32u; r++) {
        if (!g_w9_cb_regs[r].in_use) {
            obj->regs[slot].fn = fn;
            obj->regs[slot].ctx = ctx;
            obj->regs[slot].in_use = 1u;
            g_w9_cb_regs[r].obj = obj;
            g_w9_cb_regs[r].slot = slot;
            g_w9_cb_regs[r].in_use = 1u;
            return &g_w9_cb_regs[r];
        }
    }
    return NULL;
}

static void w9_ExUnregisterCallback(W9ExCallbackReg *reg) {
    if (!reg || !reg->in_use || !reg->obj) return;
    if (reg->slot < 8u) w9_zero(&reg->obj->regs[reg->slot], sizeof(reg->obj->regs[0]));
    w9_zero(reg, sizeof(*reg));
}

static void w9_ExNotifyCallback(W9ExCallbackObj *obj, void *arg1, void *arg2) {
    if (!obj || !obj->in_use) return;
    for (uint32_t i = 0u; i < 8u; i++) {
        if (obj->regs[i].in_use && obj->regs[i].fn) {
            obj->regs[i].fn(obj->regs[i].ctx, arg1, arg2);
        }
    }
}

/* ---------- Se* (4: 3 fn + 1 data global) ---------- */

static void w9_SeFreePrivileges(W9PrivilegeSet *privs) {
    w9_free(privs);
}

static int32_t w9_SeAppendPrivileges(void *access_state, const W9PrivilegeSet *privs) {
    if (!access_state || !privs) return W9_STATUS_INVALID_PARAMETER;
    return W9_STATUS_SUCCESS;
}

static uint8_t w9_SePrivilegeCheck(W9PrivilegeSet *required, void *subject_ctx, int8_t mode) {
    (void)mode;
    if (!required || !subject_ctx) return 0u;
    if (required->privilege_count == 0u) return 1u;
    for (uint32_t i = 0u; i < required->privilege_count; i++) {
        W9Luid l = required->privilege[i].luid;
        if (l.high_part != 0 || l.low_part < 1u || l.low_part > 36u) return 0u;
    }
    return 1u;
}

/* ---------- Mm* (5: 3 fn + 2 data globals) ---------- */

static uint8_t w9_MmIsThisAnNtAsSystem(void) { return 0u; }
static uint32_t w9_MmQuerySystemSize(void) { return 2u; /* MmLargeSystem */ }

static uint8_t w9_MmIsNonPagedSystemAddressValid(const void *va) {
    uintptr_t a = (uintptr_t)va;
    return (uint8_t)(a >= 0xFFFF800000000000ull ? 1u : 0u);
}

/* ---------- Strictly ASCII-sorted lookup table (60 exports) ---------- */

const NorthWave9ShimEntry g_north_wave9_shims[] = {
    { "ExAllocatePool3", (void *)(uintptr_t)&w9_ExAllocatePool3 },
    { "ExCreateCallback", (void *)(uintptr_t)&w9_ExCreateCallback },
    { "ExNotifyCallback", (void *)(uintptr_t)&w9_ExNotifyCallback },
    { "ExReInitializeRundownProtection", (void *)(uintptr_t)&w9_ExReInitializeRundownProtection },
    { "ExRegisterCallback", (void *)(uintptr_t)&w9_ExRegisterCallback },
    { "ExReleasePushLockEx", (void *)(uintptr_t)&w9_ExReleasePushLockEx },
    { "ExRundownCompleted", (void *)(uintptr_t)&w9_ExRundownCompleted },
    { "ExTryConvertSharedSpinLockExclusive", (void *)(uintptr_t)&w9_ExTryConvertSharedSpinLockExclusive },
    { "ExUnregisterCallback", (void *)(uintptr_t)&w9_ExUnregisterCallback },
    { "FsRtlCurrentBatchOplock", (void *)(uintptr_t)&w9_FsRtlCurrentBatchOplock },
    { "FsRtlInitializeOplock", (void *)(uintptr_t)&w9_FsRtlInitializeOplock },
    { "FsRtlIsTotalDeviceFailure", (void *)(uintptr_t)&w9_FsRtlIsTotalDeviceFailure },
    { "FsRtlMdlReadCompleteDev", (void *)(uintptr_t)&w9_FsRtlMdlReadCompleteDev },
    { "FsRtlMdlWriteCompleteDev", (void *)(uintptr_t)&w9_FsRtlMdlWriteCompleteDev },
    { "FsRtlNormalizeNtstatus", (void *)(uintptr_t)&w9_FsRtlNormalizeNtstatus },
    { "FsRtlNotifyInitializeSync", (void *)(uintptr_t)&w9_FsRtlNotifyInitializeSync },
    { "FsRtlNotifyUninitializeSync", (void *)(uintptr_t)&w9_FsRtlNotifyUninitializeSync },
    { "FsRtlOplockIsFastIoPossible", (void *)(uintptr_t)&w9_FsRtlOplockIsFastIoPossible },
    { "FsRtlUninitializeOplock", (void *)(uintptr_t)&w9_FsRtlUninitializeOplock },
    { "IoDeviceObjectType", (void *)(uintptr_t)&g_w9_io_device_object_type },
    { "IoGetDeviceAttachmentBaseRef", (void *)(uintptr_t)&w9_IoGetDeviceAttachmentBaseRef },
    { "IoGetDeviceInterfaceAlias", (void *)(uintptr_t)&w9_IoGetDeviceInterfaceAlias },
    { "IoGetIoPriorityHint", (void *)(uintptr_t)&w9_IoGetIoPriorityHint },
    { "IoGetRequestorProcess", (void *)(uintptr_t)&w9_IoGetRequestorProcess },
    { "IoGetRequestorProcessId", (void *)(uintptr_t)&w9_IoGetRequestorProcessId },
    { "IoGetStackLimits", (void *)(uintptr_t)&w9_IoGetStackLimits },
    { "IoGetTopLevelIrp", (void *)(uintptr_t)&w9_IoGetTopLevelIrp },
    { "IoInitializeWorkItem", (void *)(uintptr_t)&w9_IoInitializeWorkItem },
    { "IoIsWdmVersionAvailable", (void *)(uintptr_t)&w9_IoIsWdmVersionAvailable },
    { "IoSetTopLevelIrp", (void *)(uintptr_t)&w9_IoSetTopLevelIrp },
    { "IoSizeofWorkItem", (void *)(uintptr_t)&w9_IoSizeofWorkItem },
    { "IoUninitializeWorkItem", (void *)(uintptr_t)&w9_IoUninitializeWorkItem },
    { "KeExpandKernelStackAndCallout", (void *)(uintptr_t)&w9_KeExpandKernelStackAndCallout },
    { "KeExpandKernelStackAndCalloutEx", (void *)(uintptr_t)&w9_KeExpandKernelStackAndCalloutEx },
    { "KeFlushIoBuffers", (void *)(uintptr_t)&w9_KeFlushIoBuffers },
    { "KeGetCurrentNodeNumber", (void *)(uintptr_t)&w9_KeGetCurrentNodeNumber },
    { "KeGetProcessorNumberFromIndex", (void *)(uintptr_t)&w9_KeGetProcessorNumberFromIndex },
    { "KeGetRecommendedSharedDataAlignment", (void *)(uintptr_t)&w9_KeGetRecommendedSharedDataAlignment },
    { "KeReleaseInStackQueuedSpinLockFromDpcLevel", (void *)(uintptr_t)&w9_KeReleaseInStackQueuedSpinLockFromDpcLevel },
    { "KeTestSpinLock", (void *)(uintptr_t)&w9_KeTestSpinLock },
    { "MmBadPointer", (void *)(uintptr_t)&g_w9_mm_bad_pointer },
    { "MmIsNonPagedSystemAddressValid", (void *)(uintptr_t)&w9_MmIsNonPagedSystemAddressValid },
    { "MmIsThisAnNtAsSystem", (void *)(uintptr_t)&w9_MmIsThisAnNtAsSystem },
    { "MmQuerySystemSize", (void *)(uintptr_t)&w9_MmQuerySystemSize },
    { "MmSystemRangeStart", (void *)(uintptr_t)&g_w9_mm_system_range_start },
    { "RtlCaptureStackBackTrace", (void *)(uintptr_t)&w9_RtlCaptureStackBackTrace },
    { "RtlCreateUnicodeString", (void *)(uintptr_t)&w9_RtlCreateUnicodeString },
    { "RtlGetGroupSecurityDescriptor", (void *)(uintptr_t)&w9_RtlGetGroupSecurityDescriptor },
    { "RtlGetOwnerSecurityDescriptor", (void *)(uintptr_t)&w9_RtlGetOwnerSecurityDescriptor },
    { "RtlGetSaclSecurityDescriptor", (void *)(uintptr_t)&w9_RtlGetSaclSecurityDescriptor },
    { "RtlInitializeGenericTableAvl", (void *)(uintptr_t)&w9_RtlInitializeGenericTableAvl },
    { "RtlIsStateSeparationEnabled", (void *)(uintptr_t)&w9_RtlIsStateSeparationEnabled },
    { "RtlMapGenericMask", (void *)(uintptr_t)&w9_RtlMapGenericMask },
    { "SeAppendPrivileges", (void *)(uintptr_t)&w9_SeAppendPrivileges },
    { "SeFreePrivileges", (void *)(uintptr_t)&w9_SeFreePrivileges },
    { "SePrivilegeCheck", (void *)(uintptr_t)&w9_SePrivilegeCheck },
    { "SeTokenObjectType", (void *)(uintptr_t)&g_w9_se_token_object_type },
    { "TmTransactionObjectType", (void *)(uintptr_t)&g_w9_tm_transaction_object_type },
    { "_snwprintf", (void *)(uintptr_t)&w9_snwprintf },
    { "swprintf_s", (void *)(uintptr_t)&w9_swprintf_s },
};

size_t north_wave9_shim_count(void) {
    return sizeof(g_north_wave9_shims) / sizeof(g_north_wave9_shims[0]);
}

static int w9_ascii_cmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

void *north_find_wave9_shim(const char *name) {
    if (!name) return NULL;
    size_t lo = 0u;
    size_t hi = north_wave9_shim_count();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = w9_ascii_cmp(name, g_north_wave9_shims[mid].name);
        if (c == 0) return g_north_wave9_shims[mid].fn;
        if (c < 0) hi = mid;
        else lo = mid + 1u;
    }
    return NULL;
}
