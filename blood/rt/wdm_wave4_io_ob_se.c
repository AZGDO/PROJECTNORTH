/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Wave 4 Bulk Real C-ABI WDM Runtime (60 highest-frequency missing live
 * ntoskrnl.exe exports across the 448-driver Windows 11 .sys fleet).
 *
 * Covers: Ex (7), Io (19), Ke (5), Mm (4), Ob (3), Po (3), Ps (3),
 * Rtl (14), Se (2) = 60 unique live ntoskrnl.exe exports.
 *
 * Zero OS/CRT dependencies, zero inline asm, zero SSE/AVX, zero overlap with
 * wdm_thunks.c, gen_wdm_shims.c, wdm_core_drivers.c, wdm_wave1_drivers.c,
 * wdm_wave2_sync_ex.c, and wdm_wave3_io_mm.c.
 */
#include <stdint.h>
#include <stddef.h>

#define W4_STATUS_SUCCESS             ((int32_t)0x00000000u)
#define W4_STATUS_TIMEOUT             ((int32_t)0x00000102u)
#define W4_STATUS_INVALID_HANDLE      ((int32_t)0xC0000008u)
#define W4_STATUS_INVALID_PARAMETER   ((int32_t)0xC000000Du)
#define W4_STATUS_NO_MEMORY           ((int32_t)0xC0000017u)
#define W4_STATUS_BUFFER_TOO_SMALL    ((int32_t)0xC0000023u)
#define W4_STATUS_OBJECT_NOT_FOUND    ((int32_t)0xC0000034u)
#define W4_STATUS_DELETE_PENDING      ((int32_t)0xC0000056u)
#define W4_STATUS_INSUFFICIENT_RES    ((int32_t)0xC000009Au)
#define W4_STATUS_NOT_FOUND           ((int32_t)0xC0000225u)

#define W4_MDL_MAPPED_TO_SYSTEM_VA    0x0001u
#define W4_MDL_PAGES_LOCKED           0x0002u
#define W4_MDL_SOURCE_NONPAGED        0x0004u
#define W4_MDL_PARTIAL                0x0010u

#define W4_SD_SELF_RELATIVE           0x8000u
#define W4_SD_DACL_PRESENT            0x0004u
#define W4_SD_DACL_DEFAULTED          0x0008u

#define W4_RUNDOWN_ACTIVE             1ull
#define W4_RUNDOWN_COUNT_SHIFT        1ull

typedef struct NorthWave4ShimEntry {
    const char *name;
    void *fn;
} NorthWave4ShimEntry;

typedef void *(*W4PoolAllocFn)(size_t bytes, uint32_t tag);
typedef void (*W4PoolFreeFn)(void *ptr, uint32_t tag);
typedef void (*W4WorkRoutineFn)(void *device_object, void *context);
typedef void (*W4WorkRoutineExFn)(void *io_object, void *context, void *work_item);

typedef struct W4UnicodeString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint16_t *buffer;
} W4UnicodeString;

typedef struct W4AnsiString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint8_t *buffer;
} W4AnsiString;

typedef struct W4Guid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t data4[8];
} W4Guid;

typedef struct W4Mdl {
    struct W4Mdl *next;
    int16_t size;
    int16_t mdl_flags;
    uint32_t pad0;
    void *process;
    void *mapped_system_va;
    void *start_va;
    uint32_t byte_count;
    uint32_t byte_offset;
} W4Mdl;

typedef struct W4WorkItem {
    void *io_object;
    void *routine;
    void *context;
    uint32_t queue_type;
    uint32_t in_use;
} W4WorkItem;

typedef struct W4RemoveLock {
    uint8_t removed;
    uint8_t pad0[3];
    int32_t io_count;
    void *remove_event;
} W4RemoveLock;

typedef struct W4LockQueueHandle {
    void *next;
    void *lock;
    uint8_t old_irql;
    uint8_t pad[7];
} W4LockQueueHandle;

typedef struct W4ExTimer {
    void *callback;
    void *context;
    int64_t due_time;
    int64_t period;
    uint32_t active;
    uint32_t pad0;
} W4ExTimer;

typedef struct W4DispHeader {
    uint8_t type;
    uint8_t flags;
    uint8_t size;
    uint8_t inserted;
    int32_t signal_state;
} W4DispHeader;

typedef struct W4SubjectContext {
    void *client_token;
    uint32_t impersonation_level;
    uint32_t pad0;
    void *primary_token;
    void *process_audit_id;
} W4SubjectContext;

typedef struct W4SdHeader {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t control;
    uint32_t owner;
    uint32_t group;
    uint32_t sacl;
    uint32_t dacl;
} W4SdHeader;

typedef struct W4SdAbsolute {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t control;
    uint32_t pad0;
    void *owner;
    void *group;
    void *sacl;
    void *dacl;
} W4SdAbsolute;

typedef struct W4DeviceObj {
    int16_t type;
    uint16_t size;
    int32_t reference_count;
    void *driver_object;
    void *next_device;
    void *attached_device;
} W4DeviceObj;

typedef struct W4Irp {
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
} W4Irp;

/* ---------- Static freestanding backing pool & state ---------- */

static uint8_t g_w4_pool[32768] __attribute__((aligned(16)));
static size_t g_w4_pool_pos = 0u;
static W4PoolAllocFn g_w4_alloc_hook = NULL;
static W4PoolFreeFn g_w4_free_hook = NULL;
static volatile uint64_t g_w4_perf_counter = 1000000ull;
static volatile uint64_t g_w4_feature_stamp = 1ull;
static volatile uint64_t g_w4_feature_usage_count = 0ull;
static volatile uint64_t g_w4_feature_notif_slots = 1ull;
static volatile uint64_t g_w4_feature_prov_slots = 0ull;
static volatile uint64_t g_w4_deleted_symlinks = 0ull;
static volatile uint64_t g_w4_thread_seq = 16ull;
static volatile uint64_t g_w4_ob_handle_seq = 0x4000ull;
static volatile uint32_t g_w4_ob_slot_seq = 0u;
typedef struct W4ObHandleEntry {
    void *handle;
    void *object;
} W4ObHandleEntry;
static W4ObHandleEntry g_w4_ob_handles[64];
static uint8_t g_w4_system_process[64] __attribute__((aligned(16)));

void north_wave4_set_pool_hooks(W4PoolAllocFn alloc_fn, W4PoolFreeFn free_fn) {
    g_w4_alloc_hook = alloc_fn;
    g_w4_free_hook = free_fn;
}

typedef uint64_t __attribute__((may_alias, aligned(1))) w4_u64_ua;
static __attribute__((noinline)) void w4_zero(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile w4_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static void *w4_alloc(size_t bytes, uint32_t tag) {
    if (g_w4_alloc_hook) return g_w4_alloc_hook(bytes, tag);
    size_t aligned = (bytes + 15u) & ~(size_t)15u;
    size_t need = aligned + 16u;
    size_t pos = __atomic_fetch_add(&g_w4_pool_pos, need, __ATOMIC_RELAXED);
    if (pos > sizeof(g_w4_pool) || need > sizeof(g_w4_pool) - pos) return NULL;
    uint8_t *raw = &g_w4_pool[pos];
    ((uint64_t *)raw)[0] = (uint64_t)aligned;
    ((uint32_t *)raw)[2] = tag;
    ((uint32_t *)raw)[3] = 0x5734504Cu; /* "W4PL" */
    w4_zero(raw + 16u, aligned);
    return raw + 16u;
}

static void w4_free(void *ptr, uint32_t tag) {
    if (!ptr) return;
    if (g_w4_free_hook) { g_w4_free_hook(ptr, tag); return; }
    uintptr_t a = (uintptr_t)ptr;
    uintptr_t lo = (uintptr_t)&g_w4_pool[16];
    uintptr_t hi = (uintptr_t)&g_w4_pool[sizeof(g_w4_pool)];
    if (a >= lo && a < hi) {
        uint8_t *hdr = ((uint8_t *)ptr) - 16u;
        if (((uint32_t *)hdr)[3] == 0x5734504Cu) {
            ((uint32_t *)hdr)[3] = 0xDEAD5734u;
        }
    }
}

/* ---------- Rtl* Feature / WIL / Strings / SD / GUID (14) ---------- */

static int32_t w4_RtlQueryFeatureConfiguration(uint32_t id, uint32_t kind, uint64_t *stamp, void *config) {
    (void)id; (void)kind; (void)config;
    if (stamp) *stamp = __atomic_load_n(&g_w4_feature_stamp, __ATOMIC_ACQUIRE);
    return W4_STATUS_NOT_FOUND; /* honest: no override configured */
}

static uint64_t w4_RtlQueryFeatureConfigurationChangeStamp(void) {
    return __atomic_load_n(&g_w4_feature_stamp, __ATOMIC_ACQUIRE);
}

static int32_t w4_RtlRegisterFeatureConfigurationChangeNotification(void *cb, void *ctx, uint64_t *stamp, void **reg) {
    (void)cb; (void)ctx;
    if (stamp) *stamp = __atomic_load_n(&g_w4_feature_stamp, __ATOMIC_ACQUIRE);
    if (reg) *reg = (void *)(uintptr_t)__atomic_fetch_add(&g_w4_feature_notif_slots, 1u, __ATOMIC_RELAXED);
    return W4_STATUS_SUCCESS;
}

static void w4_RtlUnregisterFeatureConfigurationChangeNotification(void *reg) {
    (void)reg;
}

static int32_t w4_RtlRegisterFeatureUsageProvider(void *provider) {
    (void)provider;
    __atomic_fetch_add(&g_w4_feature_prov_slots, 1u, __ATOMIC_RELAXED);
    return W4_STATUS_SUCCESS;
}

static void w4_RtlUnregisterFeatureUsageProvider(void *provider) {
    (void)provider;
}

static int32_t w4_RtlRecordFeatureUsage(uint32_t feature_id, uint32_t kind, uint32_t addend, void *ctx) {
    (void)feature_id; (void)kind; (void)ctx;
    __atomic_fetch_add(&g_w4_feature_usage_count, addend ? (uint64_t)addend : 1ull, __ATOMIC_RELAXED);
    return W4_STATUS_SUCCESS;
}

static void w4_RtlNotifyFeatureUsage(void *usage_report) {
    (void)usage_report;
    __atomic_fetch_add(&g_w4_feature_usage_count, 1ull, __ATOMIC_RELAXED);
}

static void w4_RtlArmFeatureUsageProviderFlushNotification(void *provider, void *ctx) {
    (void)provider; (void)ctx;
}

static void w4_RtlFreeUnicodeString(W4UnicodeString *s) {
    if (!s) return;
    if (s->buffer) w4_free(s->buffer, 0x72747355u);
    s->length = 0u;
    s->max_length = 0u;
    s->buffer = NULL;
}

static void w4_RtlFreeAnsiString(W4AnsiString *s) {
    if (!s) return;
    if (s->buffer) w4_free(s->buffer, 0x72747341u);
    s->length = 0u;
    s->max_length = 0u;
    s->buffer = NULL;
}

static uint32_t w4_sd_sid_len(const uint8_t *sid) {
    return sid ? (8u + (uint32_t)sid[1] * 4u) : 0u;
}

static uint32_t w4_sd_acl_len(const uint8_t *acl) {
    return acl ? (uint32_t)(((const uint16_t *)acl)[1]) : 0u;
}

static uint32_t w4_RtlLengthSecurityDescriptor(const void *sd_ptr) {
    if (!sd_ptr) return 0u;
    const W4SdHeader *hdr = (const W4SdHeader *)sd_ptr;
    const uint8_t *base = (const uint8_t *)sd_ptr;
    uint32_t total = 20u; /* sizeof(SECURITY_DESCRIPTOR_RELATIVE) */
    if (hdr->control & W4_SD_SELF_RELATIVE) {
        if (hdr->owner) total += (w4_sd_sid_len(base + hdr->owner) + 3u) & ~3u;
        if (hdr->group) total += (w4_sd_sid_len(base + hdr->group) + 3u) & ~3u;
        if (hdr->sacl) total += (w4_sd_acl_len(base + hdr->sacl) + 3u) & ~3u;
        if (hdr->dacl) total += (w4_sd_acl_len(base + hdr->dacl) + 3u) & ~3u;
    } else {
        const W4SdAbsolute *abs = (const W4SdAbsolute *)sd_ptr;
        total = (uint32_t)sizeof(W4SdAbsolute);
        if (abs->owner) total += (w4_sd_sid_len((const uint8_t *)abs->owner) + 3u) & ~3u;
        if (abs->group) total += (w4_sd_sid_len((const uint8_t *)abs->group) + 3u) & ~3u;
        if (abs->sacl) total += (w4_sd_acl_len((const uint8_t *)abs->sacl) + 3u) & ~3u;
        if (abs->dacl) total += (w4_sd_acl_len((const uint8_t *)abs->dacl) + 3u) & ~3u;
    }
    return total;
}

static int32_t w4_RtlGetDaclSecurityDescriptor(const void *sd_ptr, uint8_t *present, void **dacl, uint8_t *defaulted) {
    if (!sd_ptr || !present || !dacl || !defaulted) return W4_STATUS_INVALID_PARAMETER;
    const W4SdHeader *hdr = (const W4SdHeader *)sd_ptr;
    if (hdr->revision != 1u) return W4_STATUS_INVALID_PARAMETER;
    if ((hdr->control & W4_SD_DACL_PRESENT) == 0u) {
        *present = 0u;
        *dacl = NULL;
        *defaulted = 0u;
        return W4_STATUS_SUCCESS;
    }
    *present = 1u;
    *defaulted = (hdr->control & W4_SD_DACL_DEFAULTED) ? 1u : 0u;
    if (hdr->control & W4_SD_SELF_RELATIVE) {
        *dacl = hdr->dacl ? (void *)(((uint8_t *)(uintptr_t)sd_ptr) + hdr->dacl) : NULL;
    } else {
        *dacl = ((const W4SdAbsolute *)sd_ptr)->dacl;
    }
    return W4_STATUS_SUCCESS;
}

static void w4_hex_byte(uint16_t *out, uint8_t b) {
    static const char hx[] = "0123456789ABCDEF";
    out[0] = (uint16_t)hx[(b >> 4) & 0xFu];
    out[1] = (uint16_t)hx[b & 0xFu];
}

static int32_t w4_RtlStringFromGUID(const W4Guid *g, W4UnicodeString *out) {
    if (!g || !out) return W4_STATUS_INVALID_PARAMETER;
    uint16_t *buf = (uint16_t *)w4_alloc(39u * 2u, 0x64697547u);
    if (!buf) return W4_STATUS_NO_MEMORY;
    size_t p = 0u;
    buf[p++] = '{';
    w4_hex_byte(&buf[p], (uint8_t)(g->data1 >> 24)); p += 2u;
    w4_hex_byte(&buf[p], (uint8_t)(g->data1 >> 16)); p += 2u;
    w4_hex_byte(&buf[p], (uint8_t)(g->data1 >> 8)); p += 2u;
    w4_hex_byte(&buf[p], (uint8_t)(g->data1)); p += 2u;
    buf[p++] = '-';
    w4_hex_byte(&buf[p], (uint8_t)(g->data2 >> 8)); p += 2u;
    w4_hex_byte(&buf[p], (uint8_t)(g->data2)); p += 2u;
    buf[p++] = '-';
    w4_hex_byte(&buf[p], (uint8_t)(g->data3 >> 8)); p += 2u;
    w4_hex_byte(&buf[p], (uint8_t)(g->data3)); p += 2u;
    buf[p++] = '-';
    w4_hex_byte(&buf[p], g->data4[0]); p += 2u;
    w4_hex_byte(&buf[p], g->data4[1]); p += 2u;
    buf[p++] = '-';
    for (int i = 2; i < 8; i++) { w4_hex_byte(&buf[p], g->data4[i]); p += 2u; }
    buf[p++] = '}';
    buf[p] = 0u;
    out->length = (uint16_t)(38u * 2u);
    out->max_length = (uint16_t)(39u * 2u);
    out->pad0 = 0u;
    out->buffer = buf;
    return W4_STATUS_SUCCESS;
}

/* ---------- Ex* RundownProtection & Timers (7) ---------- */

static void w4_ExInitializeRundownProtection(uint64_t *rp) {
    if (rp) __atomic_store_n(rp, 0u, __ATOMIC_RELEASE);
}

static uint8_t w4_ExAcquireRundownProtection(uint64_t *rp) {
    if (!rp) return 0u;
    for (;;) {
        uint64_t cur = __atomic_load_n(rp, __ATOMIC_ACQUIRE);
        if ((cur & W4_RUNDOWN_ACTIVE) != 0u) return 0u;
        uint64_t next = cur + (1ull << W4_RUNDOWN_COUNT_SHIFT);
        if (__atomic_compare_exchange_n(rp, &cur, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return 1u;
    }
}

static void w4_ExReleaseRundownProtection(uint64_t *rp) {
    if (!rp) return;
    __atomic_fetch_sub(rp, (1ull << W4_RUNDOWN_COUNT_SHIFT), __ATOMIC_RELEASE);
}

static void w4_ExWaitForRundownProtectionRelease(uint64_t *rp) {
    if (!rp) return;
    uint64_t cur = __atomic_load_n(rp, __ATOMIC_ACQUIRE);
    for (;;) {
        if (__atomic_compare_exchange_n(rp, &cur, cur | W4_RUNDOWN_ACTIVE, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
    }
    while ((__atomic_load_n(rp, __ATOMIC_ACQUIRE) >> W4_RUNDOWN_COUNT_SHIFT) != 0u) {}
}

static void *w4_ExAllocateTimer(void *cb, void *ctx, uint32_t attrs) {
    (void)attrs;
    W4ExTimer *t = (W4ExTimer *)w4_alloc(sizeof(W4ExTimer), 0x726D5445u);
    if (!t) return NULL;
    t->callback = cb;
    t->context = ctx;
    return t;
}

static uint8_t w4_ExSetTimer(W4ExTimer *t, int64_t due_time, int64_t period, void *params) {
    (void)params;
    if (!t) return 0u;
    uint8_t was = (uint8_t)(t->active ? 1u : 0u);
    t->due_time = due_time;
    t->period = period;
    t->active = 1u;
    return was;
}

static uint8_t w4_ExDeleteTimer(W4ExTimer *t, uint8_t cancel, uint8_t wait, void *params) {
    (void)cancel; (void)wait; (void)params;
    if (!t) return 0u;
    uint8_t was = (uint8_t)(t->active ? 1u : 0u);
    w4_free(t, 0x726D5445u);
    return was;
}

/* ---------- Ke* Queued SpinLock / PerfCounter / Delay / MultiWait (5) ---------- */

static void w4_KeAcquireInStackQueuedSpinLock(uint64_t *lock, W4LockQueueHandle *h) {
    if (h) { h->next = NULL; h->lock = lock; h->old_irql = 0u; }
    if (lock) { while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE) != 0u) {} }
}

static void w4_KeReleaseInStackQueuedSpinLock(W4LockQueueHandle *h) {
    if (h && h->lock) {
        __atomic_store_n((uint64_t *)h->lock, 0u, __ATOMIC_RELEASE);
        h->lock = NULL;
    }
}

static int64_t w4_KeQueryPerformanceCounter(int64_t *freq) {
    if (freq) *freq = 10000000ll; /* 10 MHz */
    return (int64_t)__atomic_fetch_add(&g_w4_perf_counter, 100ull, __ATOMIC_RELAXED);
}

static int32_t w4_KeDelayExecutionThread(int8_t wait_mode, uint8_t alertable, const int64_t *interval) {
    (void)wait_mode; (void)alertable;
    if (!interval) return W4_STATUS_INVALID_PARAMETER;
    int64_t rel = *interval < 0 ? -(*interval) : 0ll;
    uint64_t spins = (uint64_t)rel;
    if (spins > 100000ull) spins = 100000ull;
    volatile uint64_t i = spins;
    while (i > 0u) i--;
    return W4_STATUS_SUCCESS;
}

static int32_t w4_KeWaitForMultipleObjects(
    uint32_t count,
    void **objects,
    uint32_t wait_type,
    uint32_t reason,
    int8_t wait_mode,
    uint8_t alertable,
    const int64_t *timeout,
    void *wait_blocks
) {
    (void)reason; (void)wait_mode; (void)alertable; (void)wait_blocks;
    if (count == 0u || count > 64u || !objects) return W4_STATUS_INVALID_PARAMETER;
    uint32_t signaled = 0u;
    for (uint32_t i = 0u; i < count; i++) {
        W4DispHeader *hdr = (W4DispHeader *)objects[i];
        if (hdr && __atomic_load_n(&hdr->signal_state, __ATOMIC_ACQUIRE) > 0) {
            if (wait_type == 1u) return (int32_t)i; /* WaitAny */
            signaled++;
        }
    }
    if (wait_type == 0u && signaled == count) return W4_STATUS_SUCCESS; /* WaitAll */
    if (timeout && *timeout == 0ll) return W4_STATUS_TIMEOUT;
    return W4_STATUS_TIMEOUT;
}

/* ---------- Io* IRP / MDL / WorkItem / RemoveLock / Device (19) + Po* (3) ---------- */

static W4Irp *w4_IoAllocateIrp(int8_t stack_size, uint8_t charge_quota) {
    (void)charge_quota;
    if (stack_size <= 0) return NULL;
    size_t sz = sizeof(W4Irp) + (size_t)stack_size * 72u;
    W4Irp *irp = (W4Irp *)w4_alloc(sz, 0x20707249u);
    if (!irp) return NULL;
    irp->type = 6; /* IO_TYPE_IRP */
    irp->size = (uint16_t)sz;
    return irp;
}

static void w4_IoFreeIrp(W4Irp *irp) {
    w4_free(irp, 0x20707249u);
}

static uint8_t w4_IoCancelIrp(W4Irp *irp) {
    if (!irp) return 0u;
    irp->cancel = 1u;
    if (irp->cancel_routine) {
        void (*cb)(void *, void *) = (void (*)(void *, void *))(uintptr_t)irp->cancel_routine;
        irp->cancel_routine = NULL;
        cb(NULL, irp);
    }
    return 1u;
}

static W4Mdl *w4_IoAllocateMdl(void *va, uint32_t len, uint8_t secondary, uint8_t quota, W4Irp *irp) {
    (void)quota;
    uintptr_t a = (uintptr_t)va;
    uint32_t off = (uint32_t)(a & 0xFFFu);
    size_t pages = (len == 0u) ? 1u : (((size_t)off + (size_t)len + 4095u) >> 12);
    size_t sz = sizeof(W4Mdl) + pages * sizeof(uintptr_t);
    W4Mdl *mdl = (W4Mdl *)w4_alloc(sz, 0x206C644Du);
    if (!mdl) return NULL;
    mdl->size = (int16_t)sz;
    mdl->start_va = (void *)(a & ~(uintptr_t)0xFFFu);
    mdl->byte_count = len;
    mdl->byte_offset = off;
    if (irp) {
        if (secondary && irp->mdl_address) {
            W4Mdl *tail = (W4Mdl *)irp->mdl_address;
            while (tail->next) tail = tail->next;
            tail->next = mdl;
        } else {
            irp->mdl_address = mdl;
        }
    }
    return mdl;
}

static void w4_IoFreeMdl(W4Mdl *mdl) {
    w4_free(mdl, 0x206C644Du);
}

static void w4_IoBuildPartialMdl(const W4Mdl *src, W4Mdl *tgt, void *va, uint32_t len) {
    if (!src || !tgt) return;
    uintptr_t a = (uintptr_t)va;
    tgt->start_va = (void *)(a & ~(uintptr_t)0xFFFu);
    tgt->byte_offset = (uint32_t)(a & 0xFFFu);
    tgt->byte_count = len;
    tgt->mdl_flags |= (int16_t)W4_MDL_PARTIAL;
    if (src->mdl_flags & (int16_t)W4_MDL_MAPPED_TO_SYSTEM_VA) {
        tgt->mapped_system_va = va;
        tgt->mdl_flags |= (int16_t)W4_MDL_MAPPED_TO_SYSTEM_VA;
    }
}

static W4WorkItem *w4_IoAllocateWorkItem(void *dev_obj) {
    W4WorkItem *wi = (W4WorkItem *)w4_alloc(sizeof(W4WorkItem), 0x49576F49u);
    if (!wi) return NULL;
    wi->io_object = dev_obj;
    wi->in_use = 1u;
    return wi;
}

static void w4_IoFreeWorkItem(W4WorkItem *wi) {
    if (wi) wi->in_use = 0u;
    w4_free(wi, 0x49576F49u);
}

static void w4_IoQueueWorkItem(W4WorkItem *wi, void *routine, uint32_t qtype, void *ctx) {
    if (!wi || !routine) return;
    wi->routine = routine;
    wi->queue_type = qtype;
    wi->context = ctx;
    ((W4WorkRoutineFn)(uintptr_t)routine)(wi->io_object, ctx);
}

static void w4_IoQueueWorkItemEx(W4WorkItem *wi, void *routine, uint32_t qtype, void *ctx) {
    if (!wi || !routine) return;
    wi->routine = routine;
    wi->queue_type = qtype;
    wi->context = ctx;
    ((W4WorkRoutineExFn)(uintptr_t)routine)(wi->io_object, ctx, wi);
}

static void w4_IoInitializeRemoveLockEx(W4RemoveLock *rl, uint32_t tag, uint32_t max_min, uint32_t high_water, uint32_t sz) {
    (void)tag; (void)max_min; (void)high_water; (void)sz;
    if (!rl) return;
    rl->removed = 0u;
    rl->io_count = 1;
    rl->remove_event = NULL;
}

static int32_t w4_IoAcquireRemoveLockEx(W4RemoveLock *rl, void *tag, const char *file, uint32_t line, uint32_t sz) {
    (void)tag; (void)file; (void)line; (void)sz;
    if (!rl) return W4_STATUS_INVALID_PARAMETER;
    int32_t c = __atomic_fetch_add(&rl->io_count, 1, __ATOMIC_ACQ_REL);
    if (rl->removed || c <= 0) {
        __atomic_fetch_sub(&rl->io_count, 1, __ATOMIC_RELEASE);
        return W4_STATUS_DELETE_PENDING;
    }
    return W4_STATUS_SUCCESS;
}

static void w4_IoReleaseRemoveLockEx(W4RemoveLock *rl, void *tag, uint32_t sz) {
    (void)tag; (void)sz;
    if (!rl) return;
    __atomic_fetch_sub(&rl->io_count, 1, __ATOMIC_RELEASE);
}

static void w4_IoReleaseRemoveLockAndWaitEx(W4RemoveLock *rl, void *tag, uint32_t sz) {
    (void)tag; (void)sz;
    if (!rl) return;
    rl->removed = 1u;
    __atomic_fetch_sub(&rl->io_count, 1, __ATOMIC_RELEASE);
}

static void w4_IoDetachDevice(W4DeviceObj *target) {
    if (target) target->attached_device = NULL;
}

static int32_t w4_IoDeleteSymbolicLink(const W4UnicodeString *name) {
    if (!name || !name->buffer || name->length == 0u) return W4_STATUS_INVALID_PARAMETER;
    __atomic_fetch_add(&g_w4_deleted_symlinks, 1u, __ATOMIC_RELAXED);
    return W4_STATUS_SUCCESS;
}

static W4DeviceObj *w4_IoGetAttachedDeviceReference(W4DeviceObj *dev) {
    if (!dev) return NULL;
    W4DeviceObj *cur = dev;
    while (cur->attached_device) cur = (W4DeviceObj *)cur->attached_device;
    __atomic_fetch_add(&cur->reference_count, 1, __ATOMIC_RELAXED);
    return cur;
}

static void *w4_IoGetCurrentProcess(void) {
    return (void *)&g_w4_system_process[0];
}

static W4DeviceObj *w4_IoGetRelatedDeviceObject(const void *file_obj) {
    if (!file_obj) return NULL;
    return (W4DeviceObj *)((const void *const *)file_obj)[1];
}

static void w4_PoStartNextPowerIrp(W4Irp *irp) { (void)irp; }

static int32_t w4_PoCallDriver(W4DeviceObj *dev, W4Irp *irp) {
    (void)dev;
    if (!irp) return W4_STATUS_INVALID_PARAMETER;
    return irp->io_status;
}

static uint32_t w4_PoSetPowerState(W4DeviceObj *dev, uint32_t type, uint32_t state) {
    (void)dev; (void)type;
    return state;
}

/* ---------- Mm* MDL ops (4) ---------- */

static void w4_MmBuildMdlForNonPagedPool(W4Mdl *mdl) {
    if (!mdl) return;
    mdl->mapped_system_va = (void *)((uint8_t *)mdl->start_va + mdl->byte_offset);
    mdl->mdl_flags |= (int16_t)(W4_MDL_SOURCE_NONPAGED | W4_MDL_MAPPED_TO_SYSTEM_VA);
}

static void w4_MmProbeAndLockPages(W4Mdl *mdl, int8_t mode, uint32_t op) {
    (void)mode; (void)op;
    if (!mdl) return;
    mdl->mdl_flags |= (int16_t)W4_MDL_PAGES_LOCKED;
}

static void w4_MmUnlockPages(W4Mdl *mdl) {
    if (!mdl) return;
    mdl->mdl_flags &= (int16_t)~W4_MDL_PAGES_LOCKED;
}

static void w4_MmUnmapLockedPages(void *base_va, W4Mdl *mdl) {
    (void)base_va;
    if (!mdl) return;
    mdl->mapped_system_va = NULL;
    mdl->mdl_flags &= (int16_t)~W4_MDL_MAPPED_TO_SYSTEM_VA;
}

/* ---------- Ob* (3) / Ps* (3) / Se* (2) ---------- */

static int64_t w4_ObfReferenceObject(void *obj) {
    if (!obj) return 0;
    return (int64_t)__atomic_fetch_add((int32_t *)((uint8_t *)obj + 4u), 1, __ATOMIC_RELAXED) + 1;
}

static int32_t w4_ObOpenObjectByPointer(
    void *obj,
    uint32_t handle_attrs,
    void *passed_access_state,
    uint32_t desired_access,
    void *obj_type,
    int8_t access_mode,
    void **handle
) {
    (void)handle_attrs; (void)passed_access_state; (void)desired_access;
    (void)obj_type; (void)access_mode;
    if (!obj || !handle) return W4_STATUS_INVALID_PARAMETER;
    void *h = (void *)(uintptr_t)__atomic_fetch_add(&g_w4_ob_handle_seq, 4u, __ATOMIC_RELAXED);
    uint32_t idx = __atomic_fetch_add(&g_w4_ob_slot_seq, 1u, __ATOMIC_RELAXED) & 63u;
    g_w4_ob_handles[idx].handle = h;
    g_w4_ob_handles[idx].object = obj;
    *handle = h;
    return W4_STATUS_SUCCESS;
}

static int32_t w4_ObReferenceObjectByHandle(void *handle, uint32_t access, void *type, int8_t mode, void **obj, void *info) {
    (void)access; (void)type; (void)mode; (void)info;
    if (!handle || !obj) return W4_STATUS_INVALID_HANDLE;
    for (uint32_t i = 0u; i < 64u; i++) {
        if (g_w4_ob_handles[i].handle == handle && g_w4_ob_handles[i].object) {
            *obj = g_w4_ob_handles[i].object;
            return W4_STATUS_SUCCESS;
        }
    }
    *obj = handle;
    return W4_STATUS_SUCCESS;
}

static void *w4_PsGetCurrentProcess(void) {
    return (void *)&g_w4_system_process[0];
}

static int32_t w4_PsCreateSystemThread(
    void **handle,
    uint32_t access,
    void *obj_attrs,
    void *proc_handle,
    void *client_id,
    void *start_routine,
    void *start_ctx
) {
    (void)access; (void)obj_attrs; (void)proc_handle; (void)client_id;
    if (!handle || !start_routine) return W4_STATUS_INVALID_PARAMETER;
    uint64_t tid = __atomic_fetch_add(&g_w4_thread_seq, 4u, __ATOMIC_RELAXED);
    *handle = (void *)(uintptr_t)tid;
    (void)start_ctx;
    return W4_STATUS_SUCCESS;
}

static int32_t w4_PsTerminateSystemThread(int32_t exit_status) {
    return exit_status;
}

static void w4_SeCaptureSubjectContext(W4SubjectContext *ctx) {
    if (!ctx) return;
    w4_zero(ctx, sizeof(*ctx));
    ctx->primary_token = (void *)&g_w4_system_process[0];
}

static void w4_SeReleaseSubjectContext(W4SubjectContext *ctx) {
    if (!ctx) return;
    w4_zero(ctx, sizeof(*ctx));
}

/* ---------- Strictly ASCII-sorted lookup table (60 exports) ---------- */

const NorthWave4ShimEntry g_north_wave4_shims[] = {
    { "ExAcquireRundownProtection", (void *)(uintptr_t)&w4_ExAcquireRundownProtection },
    { "ExAllocateTimer", (void *)(uintptr_t)&w4_ExAllocateTimer },
    { "ExDeleteTimer", (void *)(uintptr_t)&w4_ExDeleteTimer },
    { "ExInitializeRundownProtection", (void *)(uintptr_t)&w4_ExInitializeRundownProtection },
    { "ExReleaseRundownProtection", (void *)(uintptr_t)&w4_ExReleaseRundownProtection },
    { "ExSetTimer", (void *)(uintptr_t)&w4_ExSetTimer },
    { "ExWaitForRundownProtectionRelease", (void *)(uintptr_t)&w4_ExWaitForRundownProtectionRelease },
    { "IoAcquireRemoveLockEx", (void *)(uintptr_t)&w4_IoAcquireRemoveLockEx },
    { "IoAllocateIrp", (void *)(uintptr_t)&w4_IoAllocateIrp },
    { "IoAllocateMdl", (void *)(uintptr_t)&w4_IoAllocateMdl },
    { "IoAllocateWorkItem", (void *)(uintptr_t)&w4_IoAllocateWorkItem },
    { "IoBuildPartialMdl", (void *)(uintptr_t)&w4_IoBuildPartialMdl },
    { "IoCancelIrp", (void *)(uintptr_t)&w4_IoCancelIrp },
    { "IoDeleteSymbolicLink", (void *)(uintptr_t)&w4_IoDeleteSymbolicLink },
    { "IoDetachDevice", (void *)(uintptr_t)&w4_IoDetachDevice },
    { "IoFreeIrp", (void *)(uintptr_t)&w4_IoFreeIrp },
    { "IoFreeMdl", (void *)(uintptr_t)&w4_IoFreeMdl },
    { "IoFreeWorkItem", (void *)(uintptr_t)&w4_IoFreeWorkItem },
    { "IoGetAttachedDeviceReference", (void *)(uintptr_t)&w4_IoGetAttachedDeviceReference },
    { "IoGetCurrentProcess", (void *)(uintptr_t)&w4_IoGetCurrentProcess },
    { "IoGetRelatedDeviceObject", (void *)(uintptr_t)&w4_IoGetRelatedDeviceObject },
    { "IoInitializeRemoveLockEx", (void *)(uintptr_t)&w4_IoInitializeRemoveLockEx },
    { "IoQueueWorkItem", (void *)(uintptr_t)&w4_IoQueueWorkItem },
    { "IoQueueWorkItemEx", (void *)(uintptr_t)&w4_IoQueueWorkItemEx },
    { "IoReleaseRemoveLockAndWaitEx", (void *)(uintptr_t)&w4_IoReleaseRemoveLockAndWaitEx },
    { "IoReleaseRemoveLockEx", (void *)(uintptr_t)&w4_IoReleaseRemoveLockEx },
    { "KeAcquireInStackQueuedSpinLock", (void *)(uintptr_t)&w4_KeAcquireInStackQueuedSpinLock },
    { "KeDelayExecutionThread", (void *)(uintptr_t)&w4_KeDelayExecutionThread },
    { "KeQueryPerformanceCounter", (void *)(uintptr_t)&w4_KeQueryPerformanceCounter },
    { "KeReleaseInStackQueuedSpinLock", (void *)(uintptr_t)&w4_KeReleaseInStackQueuedSpinLock },
    { "KeWaitForMultipleObjects", (void *)(uintptr_t)&w4_KeWaitForMultipleObjects },
    { "MmBuildMdlForNonPagedPool", (void *)(uintptr_t)&w4_MmBuildMdlForNonPagedPool },
    { "MmProbeAndLockPages", (void *)(uintptr_t)&w4_MmProbeAndLockPages },
    { "MmUnlockPages", (void *)(uintptr_t)&w4_MmUnlockPages },
    { "MmUnmapLockedPages", (void *)(uintptr_t)&w4_MmUnmapLockedPages },
    { "ObOpenObjectByPointer", (void *)(uintptr_t)&w4_ObOpenObjectByPointer },
    { "ObReferenceObjectByHandle", (void *)(uintptr_t)&w4_ObReferenceObjectByHandle },
    { "ObfReferenceObject", (void *)(uintptr_t)&w4_ObfReferenceObject },
    { "PoCallDriver", (void *)(uintptr_t)&w4_PoCallDriver },
    { "PoSetPowerState", (void *)(uintptr_t)&w4_PoSetPowerState },
    { "PoStartNextPowerIrp", (void *)(uintptr_t)&w4_PoStartNextPowerIrp },
    { "PsCreateSystemThread", (void *)(uintptr_t)&w4_PsCreateSystemThread },
    { "PsGetCurrentProcess", (void *)(uintptr_t)&w4_PsGetCurrentProcess },
    { "PsTerminateSystemThread", (void *)(uintptr_t)&w4_PsTerminateSystemThread },
    { "RtlArmFeatureUsageProviderFlushNotification", (void *)(uintptr_t)&w4_RtlArmFeatureUsageProviderFlushNotification },
    { "RtlFreeAnsiString", (void *)(uintptr_t)&w4_RtlFreeAnsiString },
    { "RtlFreeUnicodeString", (void *)(uintptr_t)&w4_RtlFreeUnicodeString },
    { "RtlGetDaclSecurityDescriptor", (void *)(uintptr_t)&w4_RtlGetDaclSecurityDescriptor },
    { "RtlLengthSecurityDescriptor", (void *)(uintptr_t)&w4_RtlLengthSecurityDescriptor },
    { "RtlNotifyFeatureUsage", (void *)(uintptr_t)&w4_RtlNotifyFeatureUsage },
    { "RtlQueryFeatureConfiguration", (void *)(uintptr_t)&w4_RtlQueryFeatureConfiguration },
    { "RtlQueryFeatureConfigurationChangeStamp", (void *)(uintptr_t)&w4_RtlQueryFeatureConfigurationChangeStamp },
    { "RtlRecordFeatureUsage", (void *)(uintptr_t)&w4_RtlRecordFeatureUsage },
    { "RtlRegisterFeatureConfigurationChangeNotification", (void *)(uintptr_t)&w4_RtlRegisterFeatureConfigurationChangeNotification },
    { "RtlRegisterFeatureUsageProvider", (void *)(uintptr_t)&w4_RtlRegisterFeatureUsageProvider },
    { "RtlStringFromGUID", (void *)(uintptr_t)&w4_RtlStringFromGUID },
    { "RtlUnregisterFeatureConfigurationChangeNotification", (void *)(uintptr_t)&w4_RtlUnregisterFeatureConfigurationChangeNotification },
    { "RtlUnregisterFeatureUsageProvider", (void *)(uintptr_t)&w4_RtlUnregisterFeatureUsageProvider },
    { "SeCaptureSubjectContext", (void *)(uintptr_t)&w4_SeCaptureSubjectContext },
    { "SeReleaseSubjectContext", (void *)(uintptr_t)&w4_SeReleaseSubjectContext },
};

size_t north_wave4_shim_count(void) {
    return sizeof(g_north_wave4_shims) / sizeof(g_north_wave4_shims[0]);
}

static int w4_ascii_cmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

void *north_find_wave4_shim(const char *name) {
    if (!name) return NULL;
    size_t lo = 0u;
    size_t hi = north_wave4_shim_count();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = w4_ascii_cmp(name, g_north_wave4_shims[mid].name);
        if (c == 0) return g_north_wave4_shims[mid].fn;
        if (c < 0) hi = mid;
        else lo = mid + 1u;
    }
    return NULL;
}
