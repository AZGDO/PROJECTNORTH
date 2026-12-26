/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Wave 7 Standalone Freestanding MS-x64-ABI WDM Runtime:
 * 60 highest-frequency missing live ntoskrnl.exe exports across:
 *   FsRtl (14), Cm (7), Ps (10), Se (8), Ob (8), Mm (6), Ke (7) = 60.
 *
 * Zero OS/CRT dependencies, zero inline asm, zero SSE/AVX, zero overlap with
 * wdm_thunks.c, gen_wdm_shims.c, wdm_core_drivers.c, wdm_wave1..5*.c,
 * wdm_flex_tiny.c, and wdm_wave6_greedy.c.
 */
#include <stdint.h>
#include <stddef.h>

#define W7_STATUS_SUCCESS                 ((int32_t)0x00000000u)
#define W7_STATUS_TIMEOUT                 ((int32_t)0x00000102u)
#define W7_STATUS_INVALID_INFO_CLASS      ((int32_t)0xC0000003u)
#define W7_STATUS_INFO_LENGTH_MISMATCH    ((int32_t)0xC0000004u)
#define W7_STATUS_INVALID_HANDLE          ((int32_t)0xC0000008u)
#define W7_STATUS_INVALID_PARAMETER       ((int32_t)0xC000000Du)
#define W7_STATUS_NO_MEMORY               ((int32_t)0xC0000017u)
#define W7_STATUS_ACCESS_DENIED           ((int32_t)0xC0000022u)
#define W7_STATUS_BUFFER_TOO_SMALL        ((int32_t)0xC0000023u)
#define W7_STATUS_INVALID_SECURITY_DESCR  ((int32_t)0xC0000079u)
#define W7_STATUS_INSUFFICIENT_RESOURCES  ((int32_t)0xC000009Au)
#define W7_STATUS_CANCELLED               ((int32_t)0xC0000120u)
#define W7_STATUS_NO_SECURITY_ON_OBJECT   ((int32_t)0xC00000D7u)
#define W7_STATUS_NOT_FOUND               ((int32_t)0xC0000225u)

#define W7_SD_SELF_RELATIVE               0x8000u
#define W7_SD_DACL_PRESENT                0x0004u
#define W7_ACCESS_ALLOWED_ACE_TYPE        0u
#define W7_ACCESS_DENIED_ACE_TYPE         1u

typedef struct NorthWave7ShimEntry {
    const char *name;
    void *fn;
} NorthWave7ShimEntry;

typedef struct W7UnicodeString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint16_t *buffer;
} W7UnicodeString;

typedef struct W7Guid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t data4[8];
} W7Guid;

typedef struct W7Luid {
    uint32_t low_part;
    int32_t high_part;
} W7Luid;

typedef struct W7ListEntry {
    struct W7ListEntry *flink;
    struct W7ListEntry *blink;
} W7ListEntry;

typedef struct W7EcpHeader {
    uint32_t signature;
    uint32_t spare;
    W7ListEntry list_entry;
    W7Guid ecp_type;
    void *cleanup_callback;
    uint32_t flags;
    uint32_t size;
    void *list_head;
} W7EcpHeader;

typedef struct W7EcpList {
    uint32_t signature;
    uint32_t flags;
    W7ListEntry ecp_list;
} W7EcpList;

typedef struct W7Mdl {
    struct W7Mdl *next;
    int16_t size;
    int16_t mdl_flags;
    uint32_t pad0;
    void *process;
    void *mapped_system_va;
    void *start_va;
    uint32_t byte_count;
    uint32_t byte_offset;
} W7Mdl;

typedef struct W7Irp {
    int16_t type;
    uint16_t size;
    uint8_t pad0[4];
    void *mdl_address;
    uint32_t flags;
    uint32_t pad1;
    uint8_t pad2[16];
    int32_t io_status;
    uint32_t pad3;
    uint64_t io_info;
    uint8_t pad4[20];
    uint8_t cancel;
    uint8_t pad5[3];
    void *cancel_routine;
    void *user_buffer;
    uint8_t tail_pad[16];
    void *ecp_list;
} W7Irp;

typedef struct W7DispHeader {
    uint8_t type;
    uint8_t flags;
    uint8_t size;
    uint8_t inserted;
    int32_t signal_state;
} W7DispHeader;

typedef struct W7GuardedMutex {
    int32_t count;
    uint32_t pad0;
    void *owner;
    uint32_t contention;
    uint32_t pad1;
    W7DispHeader event_hdr;
    uint16_t kernel_apc_disable;
    uint16_t special_apc_disable;
} W7GuardedMutex;

typedef struct W7SdHeader {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t control;
    uint32_t owner;
    uint32_t group;
    uint32_t sacl;
    uint32_t dacl;
} W7SdHeader;

typedef struct W7SdAbsolute {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t control;
    uint32_t pad0;
    void *owner;
    void *group;
    void *sacl;
    void *dacl;
} W7SdAbsolute;

typedef struct W7AclHeader {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t acl_size;
    uint16_t ace_count;
    uint16_t sbz2;
} W7AclHeader;

typedef struct W7AceHeader {
    uint8_t ace_type;
    uint8_t ace_flags;
    uint16_t ace_size;
} W7AceHeader;

typedef struct W7SubjectContext {
    void *client_token;
    uint32_t impersonation_level;
    uint32_t pad0;
    void *primary_token;
    void *process_audit_id;
} W7SubjectContext;

typedef struct W7CmCallbackSlot {
    uint64_t cookie;
    void *function;
    void *context;
    W7UnicodeString altitude;
    uint32_t in_use;
    uint32_t pad0;
} W7CmCallbackSlot;

typedef struct W7HiveNotifSlot {
    void *callback;
    void *context;
    void *handle;
    uint32_t in_use;
    uint32_t pad0;
} W7HiveNotifSlot;

typedef struct W7MappingSlot {
    void *base;
    size_t bytes;
    uint32_t in_use;
    uint32_t pad0;
} W7MappingSlot;

typedef struct W7GroupAffinity {
    uint64_t mask;
    uint16_t group;
    uint16_t reserved[3];
} W7GroupAffinity;

typedef void (*W7EcpCleanupFn)(void *ecp_ctx, const W7Guid *ecp_type);
typedef void (*W7TeardownHookFn)(void *fcb_header);

/* ---------- Exported Data Globals (2) ---------- */

const uintptr_t g_w7_mm_highest_user_address = (uintptr_t)0x00007FFFFFFEFFFFull;
const uintptr_t g_w7_mm_user_probe_address = (uintptr_t)0x00007FFFFFFF0000ull;

/* ---------- Freestanding Backing State ---------- */

static uint8_t g_w7_pool[65536] __attribute__((aligned(16)));
static size_t g_w7_pool_pos = 0u;
static uint8_t g_w7_mapping_pool[32768] __attribute__((aligned(4096)));
static W7MappingSlot g_w7_mapping_slots[16];
static W7CmCallbackSlot g_w7_cm_callbacks[32];
static volatile uint64_t g_w7_cm_cookie_seq = 100ull;
static W7HiveNotifSlot g_w7_hive_notifs[16];
static volatile uint64_t g_w7_hive_seq = 0x2000ull;
static uint8_t g_w7_system_process[128] __attribute__((aligned(16)));
static struct { uint32_t type; int32_t refs; uint32_t session_id; uint32_t is_admin; } g_w7_system_token = { 1u, 1, 0u, 1u };
static volatile uint64_t g_w7_subject_lock = 0ull;
static volatile uint64_t g_w7_teardown_calls = 0ull;
static W7TeardownHookFn g_w7_teardown_hook = NULL;
static volatile uint32_t g_w7_in_dpc = 0u;
static volatile uint32_t g_w7_apcs_disabled = 0u;
static volatile uint64_t g_w7_last_ob_tag = 0ull;
static W7GroupAffinity g_w7_thread_affinity = { 1ull, 0u, { 0u, 0u, 0u } };
static void *g_w7_proc_notify_ex[16];

const W7GroupAffinity *north_wave7_current_affinity(void) {
    return &g_w7_thread_affinity;
}

void north_wave7_set_teardown_hook(W7TeardownHookFn fn) { g_w7_teardown_hook = fn; }
void north_wave7_set_exec_flags(uint32_t in_dpc, uint32_t apcs_disabled) {
    __atomic_store_n(&g_w7_in_dpc, in_dpc ? 1u : 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_w7_apcs_disabled, apcs_disabled ? 1u : 0u, __ATOMIC_RELEASE);
}

typedef uint64_t __attribute__((may_alias, aligned(1))) w7_u64_ua;
static __attribute__((noinline)) void w7_zero(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile w7_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static __attribute__((noinline)) void w7_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) { *(volatile w7_u64_ua *)d = *(const volatile w7_u64_ua *)s; d += 8u; s += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = *(const volatile uint8_t *)s++; n--; }
}

static void *w7_alloc(size_t bytes, uint32_t tag) {
    size_t aligned = (bytes + 15u) & ~(size_t)15u;
    size_t need = aligned + 16u;
    size_t pos = __atomic_fetch_add(&g_w7_pool_pos, need, __ATOMIC_RELAXED);
    if (pos > sizeof(g_w7_pool) || need > sizeof(g_w7_pool) - pos) return NULL;
    uint8_t *raw = &g_w7_pool[pos];
    ((uint64_t *)raw)[0] = (uint64_t)aligned;
    ((uint32_t *)raw)[2] = tag;
    ((uint32_t *)raw)[3] = 0x5737504Cu; /* "W7PL" */
    w7_zero(raw + 16u, aligned);
    return raw + 16u;
}

static void w7_free(void *ptr) {
    if (!ptr) return;
    uintptr_t a = (uintptr_t)ptr;
    if (a >= (uintptr_t)&g_w7_pool[16] && a < (uintptr_t)&g_w7_pool[sizeof(g_w7_pool)]) {
        uint8_t *hdr = ((uint8_t *)ptr) - 16u;
        if (((uint32_t *)hdr)[3] == 0x5737504Cu) ((uint32_t *)hdr)[3] = 0xDEAD5737u;
    }
}

static int w7_guid_eq(const W7Guid *a, const W7Guid *b) {
    if (!a || !b) return 0;
    if (a->data1 != b->data1 || a->data2 != b->data2 || a->data3 != b->data3) return 0;
    for (int i = 0; i < 8; i++) {
        if (a->data4[i] != b->data4[i]) return 0;
    }
    return 1;
}

static uint16_t w7_upcase(uint16_t ch, const uint16_t *table) {
    if (table && ch < 256u) return table[ch];
    if (ch >= 'a' && ch <= 'z') return (uint16_t)(ch - 32u);
    if (ch >= 0xE0u && ch <= 0xFEu && ch != 0xF7u) return (uint16_t)(ch - 32u);
    return ch;
}

/* ---------- FsRtl* (14) ---------- */

static int32_t w7_FsRtlAllocateExtraCreateParameterList(uint32_t flags, W7EcpList **out) {
    if (!out) return W7_STATUS_INVALID_PARAMETER;
    W7EcpList *lst = (W7EcpList *)w7_alloc(sizeof(W7EcpList), 0x4C706345u);
    if (!lst) return W7_STATUS_INSUFFICIENT_RESOURCES;
    lst->signature = 0x4C706345u;
    lst->flags = flags;
    lst->ecp_list.flink = &lst->ecp_list;
    lst->ecp_list.blink = &lst->ecp_list;
    *out = lst;
    return W7_STATUS_SUCCESS;
}

static void w7_FsRtlFreeExtraCreateParameterList(W7EcpList *lst) {
    if (!lst) return;
    W7ListEntry *cur = lst->ecp_list.flink;
    while (cur && cur != &lst->ecp_list) {
        W7ListEntry *next = cur->flink;
        W7EcpHeader *hdr = (W7EcpHeader *)((uint8_t *)cur - offsetof(W7EcpHeader, list_entry));
        void *ctx = (void *)(hdr + 1);
        if (hdr->cleanup_callback) {
            ((W7EcpCleanupFn)(uintptr_t)hdr->cleanup_callback)(ctx, &hdr->ecp_type);
        }
        w7_free(hdr);
        cur = next;
    }
    w7_free(lst);
}

static int32_t w7_FsRtlAllocateExtraCreateParameter(
    const W7Guid *ecp_type,
    uint32_t size,
    uint32_t flags,
    void *cleanup_cb,
    uint32_t pool_tag,
    void **ecp_ctx
) {
    if (!ecp_type || !ecp_ctx) return W7_STATUS_INVALID_PARAMETER;
    W7EcpHeader *hdr = (W7EcpHeader *)w7_alloc(sizeof(W7EcpHeader) + (size_t)size, pool_tag ? pool_tag : 0x48706345u);
    if (!hdr) return W7_STATUS_INSUFFICIENT_RESOURCES;
    hdr->signature = 0x48706345u;
    hdr->ecp_type = *ecp_type;
    hdr->cleanup_callback = cleanup_cb;
    hdr->flags = flags;
    hdr->size = size;
    hdr->list_entry.flink = &hdr->list_entry;
    hdr->list_entry.blink = &hdr->list_entry;
    *ecp_ctx = (void *)(hdr + 1);
    return W7_STATUS_SUCCESS;
}

static void w7_FsRtlFreeExtraCreateParameter(void *ecp_ctx) {
    if (!ecp_ctx) return;
    W7EcpHeader *hdr = ((W7EcpHeader *)ecp_ctx) - 1;
    if (hdr->signature != 0x48706345u) return;
    if (hdr->cleanup_callback) {
        ((W7EcpCleanupFn)(uintptr_t)hdr->cleanup_callback)(ecp_ctx, &hdr->ecp_type);
    }
    w7_free(hdr);
}

static int32_t w7_FsRtlInsertExtraCreateParameter(W7EcpList *lst, void *ecp_ctx) {
    if (!lst || !ecp_ctx) return W7_STATUS_INVALID_PARAMETER;
    W7EcpHeader *hdr = ((W7EcpHeader *)ecp_ctx) - 1;
    if (hdr->signature != 0x48706345u) return W7_STATUS_INVALID_PARAMETER;
    W7ListEntry *tail = lst->ecp_list.blink;
    hdr->list_entry.flink = &lst->ecp_list;
    hdr->list_entry.blink = tail;
    tail->flink = &hdr->list_entry;
    lst->ecp_list.blink = &hdr->list_entry;
    hdr->list_head = lst;
    return W7_STATUS_SUCCESS;
}

static int32_t w7_FsRtlFindExtraCreateParameter(const W7EcpList *lst, const W7Guid *ecp_type, void **ecp_ctx, uint32_t *size) {
    if (!lst || !ecp_type) return W7_STATUS_INVALID_PARAMETER;
    const W7ListEntry *cur = lst->ecp_list.flink;
    while (cur && cur != &lst->ecp_list) {
        W7EcpHeader *hdr = (W7EcpHeader *)((uint8_t *)(uintptr_t)cur - offsetof(W7EcpHeader, list_entry));
        if (hdr->signature == 0x48706345u && w7_guid_eq(&hdr->ecp_type, ecp_type)) {
            if (ecp_ctx) *ecp_ctx = (void *)(hdr + 1);
            if (size) *size = hdr->size;
            return W7_STATUS_SUCCESS;
        }
        cur = cur->flink;
    }
    if (ecp_ctx) *ecp_ctx = NULL;
    if (size) *size = 0u;
    return W7_STATUS_NOT_FOUND;
}

static int32_t w7_FsRtlGetEcpListFromIrp(const W7Irp *irp, W7EcpList **out) {
    if (!out) return W7_STATUS_INVALID_PARAMETER;
    *out = NULL;
    if (!irp) return W7_STATUS_INVALID_PARAMETER;
    if (!irp->ecp_list) return W7_STATUS_NOT_FOUND;
    *out = (W7EcpList *)irp->ecp_list;
    return W7_STATUS_SUCCESS;
}

static int32_t w7_FsRtlCancellableWaitForSingleObject(void *obj, const int64_t *timeout, W7Irp *irp) {
    if (!obj) return W7_STATUS_INVALID_PARAMETER;
    if (irp && irp->cancel) return W7_STATUS_CANCELLED;
    W7DispHeader *hdr = (W7DispHeader *)obj;
    if (__atomic_load_n(&hdr->signal_state, __ATOMIC_ACQUIRE) > 0) return W7_STATUS_SUCCESS;
    (void)timeout;
    return W7_STATUS_TIMEOUT;
}

static uint8_t w7_FsRtlDoesNameContainWildCards(const W7UnicodeString *name) {
    if (!name || !name->buffer) return 0u;
    size_t n = (size_t)name->length / 2u;
    for (size_t i = 0u; i < n; i++) {
        uint16_t c = name->buffer[i];
        if (c == '*' || c == '?' || c == '<' || c == '>' || c == '"') return 1u;
    }
    return 0u;
}

static void w7_FsRtlDissectName(const W7UnicodeString *path, W7UnicodeString *first, W7UnicodeString *remaining) {
    if (first) { first->length = 0u; first->max_length = 0u; first->pad0 = 0u; first->buffer = NULL; }
    if (remaining) { remaining->length = 0u; remaining->max_length = 0u; remaining->pad0 = 0u; remaining->buffer = NULL; }
    if (!path || !path->buffer || path->length == 0u) return;
    size_t n = (size_t)path->length / 2u;
    size_t start = 0u;
    if (path->buffer[0] == '\\') start = 1u;
    if (start >= n) return;
    size_t sep = start;
    while (sep < n && path->buffer[sep] != '\\') sep++;
    if (first) {
        first->buffer = &path->buffer[start];
        first->length = (uint16_t)((sep - start) * 2u);
        first->max_length = first->length;
    }
    if (remaining && sep < n && (sep + 1u) < n) {
        remaining->buffer = &path->buffer[sep + 1u];
        remaining->length = (uint16_t)((n - (sep + 1u)) * 2u);
        remaining->max_length = remaining->length;
    }
}

static uint8_t w7_FsRtlIsNameInExpression(
    const W7UnicodeString *expr,
    const W7UnicodeString *name,
    uint8_t ignore_case,
    const uint16_t *upcase_table
) {
    if (!expr || !name) return 0u;
    size_t el = (size_t)expr->length / 2u;
    size_t nl = (size_t)name->length / 2u;
    size_t ei = 0u, ni = 0u;
    size_t star_ei = (size_t)-1, star_ni = 0u;
    while (ni < nl) {
        uint16_t ec = (ei < el) ? expr->buffer[ei] : 0u;
        uint16_t nc = name->buffer[ni];
        if (ei < el && (ec == '*' || ec == '<')) {
            star_ei = ei++;
            star_ni = ni;
        } else if (ei < el && (ec == '?' || ec == '>' || (ec == '"' && nc == '.') ||
                   ((ignore_case ? w7_upcase(ec, upcase_table) : ec) ==
                    (ignore_case ? w7_upcase(nc, upcase_table) : nc)))) {
            ei++;
            ni++;
        } else if (star_ei != (size_t)-1) {
            ei = star_ei + 1u;
            ni = ++star_ni;
        } else {
            return 0u;
        }
    }
    while (ei < el && (expr->buffer[ei] == '*' || expr->buffer[ei] == '<' || expr->buffer[ei] == '"')) ei++;
    return (uint8_t)(ei == el ? 1u : 0u);
}

static uint8_t w7_FsRtlIsNtstatusExpected(int32_t status) {
    switch ((uint32_t)status) {
        case 0x80000002u: /* STATUS_DATATYPE_MISALIGNMENT */
        case 0xC0000005u: /* STATUS_ACCESS_VIOLATION */
        case 0xC0000006u: /* STATUS_IN_PAGE_ERROR */
        case 0xC000001Du: /* STATUS_ILLEGAL_INSTRUCTION */
        case 0xC0000025u: /* STATUS_NONCONTINUABLE_EXCEPTION */
        case 0xC0000026u: /* STATUS_INVALID_DISPOSITION */
        case 0xC0000096u: /* STATUS_PRIVILEGED_INSTRUCTION */
        case 0xC00000FDu: /* STATUS_STACK_OVERFLOW */
        case 0xC0000194u: /* STATUS_POSSIBLE_DEADLOCK */
        case 0xC0000420u: /* STATUS_ASSERTION_FAILURE */
            return 0u;
        default:
            return 1u;
    }
}

static int32_t w7_FsRtlGetVirtualDiskNestingLevel(void *dev_obj, uint32_t *nesting, uint32_t *flags) {
    if (!dev_obj || !nesting) return W7_STATUS_INVALID_PARAMETER;
    *nesting = 0u;
    if (flags) *flags = 0u;
    return W7_STATUS_SUCCESS;
}

static void w7_FsRtlTeardownPerStreamContexts(void *advanced_fcb_header) {
    if (!advanced_fcb_header) return;
    __atomic_fetch_add(&g_w7_teardown_calls, 1ull, __ATOMIC_RELAXED);
    if (g_w7_teardown_hook) g_w7_teardown_hook(advanced_fcb_header);
}

/* ---------- Cm* (7) ---------- */

static void w7_CmGetCallbackVersion(uint32_t *major, uint32_t *minor) {
    if (major) *major = 1u;
    if (minor) *minor = 0u;
}

static int32_t w7_CmRegisterCallbackEx(
    void *fn,
    const W7UnicodeString *altitude,
    void *driver,
    void *ctx,
    int64_t *cookie,
    void *reserved
) {
    (void)driver; (void)reserved;
    if (!fn || !cookie) return W7_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < 32u; i++) {
        if (!g_w7_cm_callbacks[i].in_use) {
            uint64_t ck = __atomic_fetch_add(&g_w7_cm_cookie_seq, 1ull, __ATOMIC_RELAXED);
            g_w7_cm_callbacks[i].cookie = ck;
            g_w7_cm_callbacks[i].function = fn;
            g_w7_cm_callbacks[i].context = ctx;
            if (altitude) g_w7_cm_callbacks[i].altitude = *altitude;
            else w7_zero(&g_w7_cm_callbacks[i].altitude, sizeof(W7UnicodeString));
            g_w7_cm_callbacks[i].in_use = 1u;
            *cookie = (int64_t)ck;
            return W7_STATUS_SUCCESS;
        }
    }
    return W7_STATUS_INSUFFICIENT_RESOURCES;
}

static int32_t w7_CmRegisterCallback(void *fn, void *ctx, int64_t *cookie) {
    return w7_CmRegisterCallbackEx(fn, NULL, NULL, ctx, cookie, NULL);
}

static int32_t w7_CmUnRegisterCallback(int64_t cookie) {
    uint64_t target = (uint64_t)cookie;
    for (uint32_t i = 0u; i < 32u; i++) {
        if (g_w7_cm_callbacks[i].in_use && g_w7_cm_callbacks[i].cookie == target) {
            w7_zero(&g_w7_cm_callbacks[i], sizeof(g_w7_cm_callbacks[i]));
            return W7_STATUS_SUCCESS;
        }
    }
    return W7_STATUS_NOT_FOUND;
}

static int32_t w7_CmCallbackGetKeyObjectIDEx(
    const int64_t *cookie,
    void *obj,
    uint64_t *obj_id,
    const W7UnicodeString **obj_name,
    uint32_t flags
) {
    (void)flags;
    if (!cookie || !obj) return W7_STATUS_INVALID_PARAMETER;
    if (obj_id) *obj_id = (uint64_t)(uintptr_t)obj;
    if (obj_name) *obj_name = NULL;
    return W7_STATUS_NOT_FOUND;
}

static void w7_CmCallbackReleaseKeyObjectIDEx(const W7UnicodeString *obj_name) {
    if (obj_name) w7_free((void *)(uintptr_t)obj_name);
}

static int32_t w7_CmRegisterMachineHiveLoadedNotification(void *cb, void *ctx, void **handle) {
    if (!cb || !handle) return W7_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < 16u; i++) {
        if (!g_w7_hive_notifs[i].in_use) {
            void *h = (void *)(uintptr_t)__atomic_fetch_add(&g_w7_hive_seq, 4ull, __ATOMIC_RELAXED);
            g_w7_hive_notifs[i].callback = cb;
            g_w7_hive_notifs[i].context = ctx;
            g_w7_hive_notifs[i].handle = h;
            g_w7_hive_notifs[i].in_use = 1u;
            *handle = h;
            return W7_STATUS_SUCCESS;
        }
    }
    return W7_STATUS_INSUFFICIENT_RESOURCES;
}

/* ---------- Ps* (10) ---------- */

static void *w7_PsGetCurrentProcessId(void) { return (void *)(uintptr_t)4u; }
static void *w7_PsGetCurrentThreadId(void) { return (void *)(uintptr_t)8u; }

static void *w7_PsGetProcessId(void *proc) {
    if (!proc) return NULL;
    return (void *)(uintptr_t)4u;
}

static uint32_t w7_PsGetProcessSessionId(void *proc) {
    (void)proc;
    return 0u;
}

static void *w7_PsGetThreadProcess(void *thread) {
    (void)thread;
    return (void *)&g_w7_system_process[0];
}

static int32_t w7_PsSetCreateProcessNotifyRoutineEx(void *routine, uint8_t remove) {
    if (!routine) return W7_STATUS_INVALID_PARAMETER;
    if (remove) {
        for (uint32_t i = 0u; i < 16u; i++) {
            if (g_w7_proc_notify_ex[i] == routine) {
                g_w7_proc_notify_ex[i] = NULL;
                return W7_STATUS_SUCCESS;
            }
        }
        return W7_STATUS_INVALID_PARAMETER;
    }
    for (uint32_t i = 0u; i < 16u; i++) {
        if (g_w7_proc_notify_ex[i] == routine) return W7_STATUS_INVALID_PARAMETER;
    }
    for (uint32_t i = 0u; i < 16u; i++) {
        if (!g_w7_proc_notify_ex[i]) {
            g_w7_proc_notify_ex[i] = routine;
            return W7_STATUS_SUCCESS;
        }
    }
    return W7_STATUS_INSUFFICIENT_RESOURCES;
}

static uint8_t w7_PsIsThreadTerminating(void *thread) {
    (void)thread;
    return 0u;
}

static void *w7_PsReferencePrimaryToken(void *proc) {
    (void)proc;
    __atomic_fetch_add(&g_w7_system_token.refs, 1, __ATOMIC_RELAXED);
    return (void *)&g_w7_system_token;
}

static void w7_PsDereferencePrimaryToken(void *token) {
    if (token == (void *)&g_w7_system_token) {
        __atomic_fetch_sub(&g_w7_system_token.refs, 1, __ATOMIC_RELAXED);
    }
}

static void w7_PsDereferenceImpersonationToken(void *token) {
    if (token == (void *)&g_w7_system_token) {
        __atomic_fetch_sub(&g_w7_system_token.refs, 1, __ATOMIC_RELAXED);
    }
}

/* ---------- Se* (8) ---------- */

static void w7_SeLockSubjectContext(W7SubjectContext *ctx) {
    (void)ctx;
    while (__atomic_exchange_n(&g_w7_subject_lock, 1ull, __ATOMIC_ACQUIRE) != 0ull) {}
}

static void w7_SeUnlockSubjectContext(W7SubjectContext *ctx) {
    (void)ctx;
    __atomic_store_n(&g_w7_subject_lock, 0ull, __ATOMIC_RELEASE);
}

static uint32_t w7_sd_total_len(const void *sd_ptr) {
    if (!sd_ptr) return 0u;
    const W7SdHeader *hdr = (const W7SdHeader *)sd_ptr;
    const uint8_t *base = (const uint8_t *)sd_ptr;
    if (hdr->revision != 1u) return 0u;
    uint32_t total = 20u;
    if (hdr->control & W7_SD_SELF_RELATIVE) {
        if (hdr->owner) { uint32_t l = 8u + (uint32_t)base[hdr->owner + 1u] * 4u; total += (l + 3u) & ~3u; }
        if (hdr->group) { uint32_t l = 8u + (uint32_t)base[hdr->group + 1u] * 4u; total += (l + 3u) & ~3u; }
        if (hdr->sacl) { uint32_t l = ((const W7AclHeader *)(base + hdr->sacl))->acl_size; total += (l + 3u) & ~3u; }
        if (hdr->dacl) { uint32_t l = ((const W7AclHeader *)(base + hdr->dacl))->acl_size; total += (l + 3u) & ~3u; }
        return total;
    }
    return (uint32_t)sizeof(W7SdAbsolute);
}

static uint8_t w7_SeAccessCheck(
    const void *sd_ptr,
    W7SubjectContext *subject,
    uint8_t subject_locked,
    uint32_t desired_access,
    uint32_t prev_granted,
    void **privileges,
    const void *generic_map,
    int8_t access_mode,
    uint32_t *granted_access,
    int32_t *access_status
) {
    (void)subject_locked; (void)prev_granted; (void)privileges; (void)access_mode;
    if (!sd_ptr || !subject || !generic_map || !granted_access || !access_status) {
        if (granted_access) *granted_access = 0u;
        if (access_status) *access_status = W7_STATUS_INVALID_PARAMETER;
        return 0u;
    }
    const W7SdHeader *hdr = (const W7SdHeader *)sd_ptr;
    if (hdr->revision != 1u) {
        *granted_access = 0u;
        *access_status = W7_STATUS_INVALID_SECURITY_DESCR;
        return 0u;
    }
    if ((hdr->control & W7_SD_DACL_PRESENT) == 0u) {
        *granted_access = desired_access;
        *access_status = W7_STATUS_SUCCESS;
        return 1u;
    }
    const W7AclHeader *dacl = (hdr->control & W7_SD_SELF_RELATIVE)
        ? (hdr->dacl ? (const W7AclHeader *)(((const uint8_t *)sd_ptr) + hdr->dacl) : NULL)
        : (const W7AclHeader *)((const W7SdAbsolute *)sd_ptr)->dacl;
    if (!dacl) {
        *granted_access = desired_access;
        *access_status = W7_STATUS_SUCCESS;
        return 1u;
    }
    uint32_t remaining = desired_access;
    uint32_t allowed = 0u;
    const uint8_t *cur = ((const uint8_t *)dacl) + sizeof(W7AclHeader);
    const uint8_t *end = ((const uint8_t *)dacl) + dacl->acl_size;
    for (uint16_t i = 0u; i < dacl->ace_count && cur + 8u <= end; i++) {
        const W7AceHeader *ace = (const W7AceHeader *)cur;
        if (ace->ace_size < 8u || cur + ace->ace_size > end) break;
        uint32_t mask = *(const uint32_t *)(cur + 4u);
        if (ace->ace_type == W7_ACCESS_DENIED_ACE_TYPE && (remaining & mask)) {
            *granted_access = 0u;
            *access_status = W7_STATUS_ACCESS_DENIED;
            return 0u;
        }
        if (ace->ace_type == W7_ACCESS_ALLOWED_ACE_TYPE) {
            allowed |= (remaining & mask);
            remaining &= ~mask;
        }
        cur += ace->ace_size;
    }
    if (remaining == 0u) {
        *granted_access = allowed | desired_access;
        *access_status = W7_STATUS_SUCCESS;
        return 1u;
    }
    *granted_access = 0u;
    *access_status = W7_STATUS_ACCESS_DENIED;
    return 0u;
}

static int32_t w7_SeCaptureSecurityDescriptor(
    const void *in_sd,
    int8_t mode,
    uint32_t pool_type,
    uint8_t force_capture,
    void **out_sd
) {
    (void)mode; (void)pool_type; (void)force_capture;
    if (!out_sd) return W7_STATUS_INVALID_PARAMETER;
    if (!in_sd) { *out_sd = NULL; return W7_STATUS_SUCCESS; }
    uint32_t sz = w7_sd_total_len(in_sd);
    if (sz == 0u) return W7_STATUS_INVALID_SECURITY_DESCR;
    void *copy = w7_alloc(sz, 0x64536553u);
    if (!copy) return W7_STATUS_NO_MEMORY;
    w7_copy(copy, in_sd, sz);
    *out_sd = copy;
    return W7_STATUS_SUCCESS;
}

static int32_t w7_SeQueryAuthenticationIdToken(void *token, W7Luid *auth_id) {
    if (!token || !auth_id) return W7_STATUS_INVALID_PARAMETER;
    auth_id->low_part = 0x3E7u; /* SYSTEM_LUID */
    auth_id->high_part = 0;
    return W7_STATUS_SUCCESS;
}

static int32_t w7_SeQueryInformationToken(void *token, uint32_t info_class, void **out_info) {
    if (!token || !out_info) return W7_STATUS_INVALID_PARAMETER;
    *out_info = NULL;
    switch (info_class) {
        case 8u: { /* TokenType */
            uint32_t *v = (uint32_t *)w7_alloc(sizeof(uint32_t), 0x69546553u);
            if (!v) return W7_STATUS_NO_MEMORY;
            *v = 1u; /* TokenPrimary */
            *out_info = v;
            return W7_STATUS_SUCCESS;
        }
        case 9u: { /* TokenImpersonationLevel */
            uint32_t *v = (uint32_t *)w7_alloc(sizeof(uint32_t), 0x69546553u);
            if (!v) return W7_STATUS_NO_MEMORY;
            *v = 2u; /* SecurityImpersonation */
            *out_info = v;
            return W7_STATUS_SUCCESS;
        }
        case 12u: { /* TokenSessionId */
            uint32_t *v = (uint32_t *)w7_alloc(sizeof(uint32_t), 0x69546553u);
            if (!v) return W7_STATUS_NO_MEMORY;
            *v = 0u;
            *out_info = v;
            return W7_STATUS_SUCCESS;
        }
        case 20u: { /* TokenElevation */
            uint32_t *v = (uint32_t *)w7_alloc(sizeof(uint32_t), 0x69546553u);
            if (!v) return W7_STATUS_NO_MEMORY;
            *v = 1u;
            *out_info = v;
            return W7_STATUS_SUCCESS;
        }
        case 29u: { /* TokenIsAppContainer */
            uint32_t *v = (uint32_t *)w7_alloc(sizeof(uint32_t), 0x69546553u);
            if (!v) return W7_STATUS_NO_MEMORY;
            *v = 0u;
            *out_info = v;
            return W7_STATUS_SUCCESS;
        }
        default:
            return W7_STATUS_INVALID_INFO_CLASS;
    }
}

static uint8_t w7_SeAccessCheckFromState(
    const void *sd_ptr,
    W7SubjectContext *subject,
    uint8_t subject_locked,
    uint32_t desired_access,
    uint32_t prev_granted,
    void **privileges,
    const void *generic_map,
    int8_t access_mode,
    uint32_t *granted_access,
    int32_t *access_status
) {
    return w7_SeAccessCheck(
        sd_ptr, subject, subject_locked, desired_access, prev_granted,
        privileges, generic_map, access_mode, granted_access, access_status
    );
}

static uint8_t w7_SeTokenIsAdmin(void *token) {
    if (!token) return 0u;
    if (token == (void *)&g_w7_system_token) return (uint8_t)g_w7_system_token.is_admin;
    return 0u;
}

/* ---------- Ob* (8) ---------- */

static uint8_t w7_ObIsKernelHandle(void *handle) {
    intptr_t v = (intptr_t)handle;
    if (v >= 0) return 0u;
    if (v == -1 || v == -2) return 0u;
    return 1u;
}

static int32_t w7_ObCloseHandle(void *handle, int8_t prev_mode) {
    (void)prev_mode;
    if (!handle || handle == (void *)(uintptr_t)-1 || handle == (void *)(uintptr_t)-2) {
        return W7_STATUS_INVALID_HANDLE;
    }
    return W7_STATUS_SUCCESS;
}

static int32_t w7_ObGetObjectSecurity(void *obj, void **sd, uint8_t *allocated) {
    if (sd) *sd = NULL;
    if (allocated) *allocated = 0u;
    if (!obj || !sd || !allocated) return W7_STATUS_INVALID_PARAMETER;
    return W7_STATUS_NO_SECURITY_ON_OBJECT;
}

static int32_t w7_ObQueryNameString(void *obj, W7UnicodeString *info, uint32_t len, uint32_t *ret_len) {
    if (!obj || !ret_len) return W7_STATUS_INVALID_PARAMETER;
    *ret_len = (uint32_t)sizeof(W7UnicodeString);
    if (!info || len < (uint32_t)sizeof(W7UnicodeString)) return W7_STATUS_INFO_LENGTH_MISMATCH;
    info->length = 0u;
    info->max_length = (uint16_t)(len - (uint32_t)sizeof(W7UnicodeString));
    info->pad0 = 0u;
    info->buffer = NULL;
    return W7_STATUS_SUCCESS;
}

static int64_t w7_ObfReferenceObjectWithTag(void *obj, uint32_t tag) {
    __atomic_store_n(&g_w7_last_ob_tag, (uint64_t)tag, __ATOMIC_RELAXED);
    if (!obj) return 0;
    return (int64_t)__atomic_fetch_add((int32_t *)((uint8_t *)obj + 4u), 1, __ATOMIC_RELAXED) + 1;
}

static int64_t w7_ObfDereferenceObjectWithTag(void *obj, uint32_t tag) {
    __atomic_store_n(&g_w7_last_ob_tag, (uint64_t)tag, __ATOMIC_RELAXED);
    if (!obj) return 0;
    return (int64_t)__atomic_fetch_sub((int32_t *)((uint8_t *)obj + 4u), 1, __ATOMIC_RELAXED) - 1;
}

static int32_t w7_ObReferenceObjectByPointer(void *obj, uint32_t access, void *type, int8_t mode) {
    (void)access; (void)type; (void)mode;
    if (!obj) return W7_STATUS_INVALID_PARAMETER;
    w7_ObfReferenceObjectWithTag(obj, 0x746C6644u);
    return W7_STATUS_SUCCESS;
}

static int32_t w7_ObReferenceObjectByHandleWithTag(
    void *handle,
    uint32_t access,
    void *type,
    int8_t mode,
    uint32_t tag,
    void **obj,
    void *info
) {
    (void)access; (void)type; (void)mode; (void)info;
    __atomic_store_n(&g_w7_last_ob_tag, (uint64_t)tag, __ATOMIC_RELAXED);
    if (!handle || !obj) return W7_STATUS_INVALID_HANDLE;
    *obj = handle;
    return W7_STATUS_SUCCESS;
}

/* ---------- Mm* (6: 4 functions + 2 data globals) ---------- */

static size_t w7_MmSizeOfMdl(void *base, size_t len) {
    uintptr_t off = ((uintptr_t)base) & 0xFFFu;
    size_t pages = (len == 0u) ? 0u : ((off + len + 4095u) >> 12);
    return sizeof(W7Mdl) + pages * sizeof(uintptr_t);
}

static int64_t w7_MmGetPhysicalAddress(void *va) {
    uintptr_t a = (uintptr_t)va;
    if (a >= 0xFFFF800000000000ull) return (int64_t)(a - 0xFFFF800000000000ull);
    return (int64_t)a;
}

static void *w7_MmAllocateMappingAddress(size_t bytes, uint32_t tag) {
    (void)tag;
    if (bytes == 0u || bytes > sizeof(g_w7_mapping_pool)) return NULL;
    size_t align_bytes = (bytes + 4095u) & ~(size_t)4095u;
    size_t offset = 0u;
    for (uint32_t i = 0u; i < 16u; i++) {
        if (g_w7_mapping_slots[i].in_use) {
            uintptr_t end = ((uintptr_t)g_w7_mapping_slots[i].base - (uintptr_t)g_w7_mapping_pool) + g_w7_mapping_slots[i].bytes;
            if (end > offset) offset = end;
        }
    }
    if (offset + align_bytes > sizeof(g_w7_mapping_pool)) return NULL;
    for (uint32_t i = 0u; i < 16u; i++) {
        if (!g_w7_mapping_slots[i].in_use) {
            void *p = &g_w7_mapping_pool[offset];
            g_w7_mapping_slots[i].base = p;
            g_w7_mapping_slots[i].bytes = align_bytes;
            g_w7_mapping_slots[i].in_use = 1u;
            return p;
        }
    }
    return NULL;
}

static void w7_MmFreeMappingAddress(void *base, uint32_t tag) {
    (void)tag;
    if (!base) return;
    for (uint32_t i = 0u; i < 16u; i++) {
        if (g_w7_mapping_slots[i].in_use && g_w7_mapping_slots[i].base == base) {
            w7_zero(&g_w7_mapping_slots[i], sizeof(g_w7_mapping_slots[i]));
            return;
        }
    }
}

/* ---------- Ke* (7) ---------- */

static void w7_KeInitializeGuardedMutex(W7GuardedMutex *gm) {
    if (!gm) return;
    w7_zero(gm, sizeof(*gm));
    gm->count = 1;
}

static void w7_KeAcquireGuardedMutex(W7GuardedMutex *gm) {
    if (!gm) return;
    while (__atomic_exchange_n(&gm->count, 0, __ATOMIC_ACQUIRE) == 0) {
        __atomic_fetch_add(&gm->contention, 1u, __ATOMIC_RELAXED);
    }
    gm->owner = (void *)(uintptr_t)8u;
    gm->special_apc_disable = (uint16_t)(gm->special_apc_disable - 1u);
}

static void w7_KeReleaseGuardedMutex(W7GuardedMutex *gm) {
    if (!gm) return;
    gm->owner = NULL;
    gm->special_apc_disable = (uint16_t)(gm->special_apc_disable + 1u);
    __atomic_store_n(&gm->count, 1, __ATOMIC_RELEASE);
}

static uint8_t w7_KeAreAllApcsDisabled(void) {
    return (uint8_t)__atomic_load_n(&g_w7_apcs_disabled, __ATOMIC_ACQUIRE);
}

static uint8_t w7_KeIsExecutingDpc(void) {
    return (uint8_t)__atomic_load_n(&g_w7_in_dpc, __ATOMIC_ACQUIRE);
}

static uint16_t w7_KeQueryHighestNodeNumber(void) {
    return 0u;
}

static void w7_KeRevertToUserGroupAffinityThread(const W7GroupAffinity *prev) {
    if (!prev) return;
    g_w7_thread_affinity = *prev;
}

/* ---------- Strictly ASCII-sorted lookup table (60 exports) ---------- */

const NorthWave7ShimEntry g_north_wave7_shims[] = {
    { "CmCallbackGetKeyObjectIDEx", (void *)(uintptr_t)&w7_CmCallbackGetKeyObjectIDEx },
    { "CmCallbackReleaseKeyObjectIDEx", (void *)(uintptr_t)&w7_CmCallbackReleaseKeyObjectIDEx },
    { "CmGetCallbackVersion", (void *)(uintptr_t)&w7_CmGetCallbackVersion },
    { "CmRegisterCallback", (void *)(uintptr_t)&w7_CmRegisterCallback },
    { "CmRegisterCallbackEx", (void *)(uintptr_t)&w7_CmRegisterCallbackEx },
    { "CmRegisterMachineHiveLoadedNotification", (void *)(uintptr_t)&w7_CmRegisterMachineHiveLoadedNotification },
    { "CmUnRegisterCallback", (void *)(uintptr_t)&w7_CmUnRegisterCallback },
    { "FsRtlAllocateExtraCreateParameter", (void *)(uintptr_t)&w7_FsRtlAllocateExtraCreateParameter },
    { "FsRtlAllocateExtraCreateParameterList", (void *)(uintptr_t)&w7_FsRtlAllocateExtraCreateParameterList },
    { "FsRtlCancellableWaitForSingleObject", (void *)(uintptr_t)&w7_FsRtlCancellableWaitForSingleObject },
    { "FsRtlDissectName", (void *)(uintptr_t)&w7_FsRtlDissectName },
    { "FsRtlDoesNameContainWildCards", (void *)(uintptr_t)&w7_FsRtlDoesNameContainWildCards },
    { "FsRtlFindExtraCreateParameter", (void *)(uintptr_t)&w7_FsRtlFindExtraCreateParameter },
    { "FsRtlFreeExtraCreateParameter", (void *)(uintptr_t)&w7_FsRtlFreeExtraCreateParameter },
    { "FsRtlFreeExtraCreateParameterList", (void *)(uintptr_t)&w7_FsRtlFreeExtraCreateParameterList },
    { "FsRtlGetEcpListFromIrp", (void *)(uintptr_t)&w7_FsRtlGetEcpListFromIrp },
    { "FsRtlGetVirtualDiskNestingLevel", (void *)(uintptr_t)&w7_FsRtlGetVirtualDiskNestingLevel },
    { "FsRtlInsertExtraCreateParameter", (void *)(uintptr_t)&w7_FsRtlInsertExtraCreateParameter },
    { "FsRtlIsNameInExpression", (void *)(uintptr_t)&w7_FsRtlIsNameInExpression },
    { "FsRtlIsNtstatusExpected", (void *)(uintptr_t)&w7_FsRtlIsNtstatusExpected },
    { "FsRtlTeardownPerStreamContexts", (void *)(uintptr_t)&w7_FsRtlTeardownPerStreamContexts },
    { "KeAcquireGuardedMutex", (void *)(uintptr_t)&w7_KeAcquireGuardedMutex },
    { "KeAreAllApcsDisabled", (void *)(uintptr_t)&w7_KeAreAllApcsDisabled },
    { "KeInitializeGuardedMutex", (void *)(uintptr_t)&w7_KeInitializeGuardedMutex },
    { "KeIsExecutingDpc", (void *)(uintptr_t)&w7_KeIsExecutingDpc },
    { "KeQueryHighestNodeNumber", (void *)(uintptr_t)&w7_KeQueryHighestNodeNumber },
    { "KeReleaseGuardedMutex", (void *)(uintptr_t)&w7_KeReleaseGuardedMutex },
    { "KeRevertToUserGroupAffinityThread", (void *)(uintptr_t)&w7_KeRevertToUserGroupAffinityThread },
    { "MmAllocateMappingAddress", (void *)(uintptr_t)&w7_MmAllocateMappingAddress },
    { "MmFreeMappingAddress", (void *)(uintptr_t)&w7_MmFreeMappingAddress },
    { "MmGetPhysicalAddress", (void *)(uintptr_t)&w7_MmGetPhysicalAddress },
    { "MmHighestUserAddress", (void *)(uintptr_t)&g_w7_mm_highest_user_address },
    { "MmSizeOfMdl", (void *)(uintptr_t)&w7_MmSizeOfMdl },
    { "MmUserProbeAddress", (void *)(uintptr_t)&g_w7_mm_user_probe_address },
    { "ObCloseHandle", (void *)(uintptr_t)&w7_ObCloseHandle },
    { "ObGetObjectSecurity", (void *)(uintptr_t)&w7_ObGetObjectSecurity },
    { "ObIsKernelHandle", (void *)(uintptr_t)&w7_ObIsKernelHandle },
    { "ObQueryNameString", (void *)(uintptr_t)&w7_ObQueryNameString },
    { "ObReferenceObjectByHandleWithTag", (void *)(uintptr_t)&w7_ObReferenceObjectByHandleWithTag },
    { "ObReferenceObjectByPointer", (void *)(uintptr_t)&w7_ObReferenceObjectByPointer },
    { "ObfDereferenceObjectWithTag", (void *)(uintptr_t)&w7_ObfDereferenceObjectWithTag },
    { "ObfReferenceObjectWithTag", (void *)(uintptr_t)&w7_ObfReferenceObjectWithTag },
    { "PsDereferenceImpersonationToken", (void *)(uintptr_t)&w7_PsDereferenceImpersonationToken },
    { "PsDereferencePrimaryToken", (void *)(uintptr_t)&w7_PsDereferencePrimaryToken },
    { "PsGetCurrentProcessId", (void *)(uintptr_t)&w7_PsGetCurrentProcessId },
    { "PsGetCurrentThreadId", (void *)(uintptr_t)&w7_PsGetCurrentThreadId },
    { "PsGetProcessId", (void *)(uintptr_t)&w7_PsGetProcessId },
    { "PsGetProcessSessionId", (void *)(uintptr_t)&w7_PsGetProcessSessionId },
    { "PsGetThreadProcess", (void *)(uintptr_t)&w7_PsGetThreadProcess },
    { "PsIsThreadTerminating", (void *)(uintptr_t)&w7_PsIsThreadTerminating },
    { "PsReferencePrimaryToken", (void *)(uintptr_t)&w7_PsReferencePrimaryToken },
    { "PsSetCreateProcessNotifyRoutineEx", (void *)(uintptr_t)&w7_PsSetCreateProcessNotifyRoutineEx },
    { "SeAccessCheck", (void *)(uintptr_t)&w7_SeAccessCheck },
    { "SeAccessCheckFromState", (void *)(uintptr_t)&w7_SeAccessCheckFromState },
    { "SeCaptureSecurityDescriptor", (void *)(uintptr_t)&w7_SeCaptureSecurityDescriptor },
    { "SeLockSubjectContext", (void *)(uintptr_t)&w7_SeLockSubjectContext },
    { "SeQueryAuthenticationIdToken", (void *)(uintptr_t)&w7_SeQueryAuthenticationIdToken },
    { "SeQueryInformationToken", (void *)(uintptr_t)&w7_SeQueryInformationToken },
    { "SeTokenIsAdmin", (void *)(uintptr_t)&w7_SeTokenIsAdmin },
    { "SeUnlockSubjectContext", (void *)(uintptr_t)&w7_SeUnlockSubjectContext },
};

size_t north_wave7_shim_count(void) {
    return sizeof(g_north_wave7_shims) / sizeof(g_north_wave7_shims[0]);
}

static int w7_ascii_cmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

void *north_find_wave7_shim(const char *name) {
    if (!name) return NULL;
    size_t lo = 0u;
    size_t hi = north_wave7_shim_count();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = w7_ascii_cmp(name, g_north_wave7_shims[mid].name);
        if (c == 0) return g_north_wave7_shims[mid].fn;
        if (c < 0) hi = mid;
        else lo = mid + 1u;
    }
    return NULL;
}
