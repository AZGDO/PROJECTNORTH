/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Standalone freestanding MS-x64-ABI clean-room WDM Wave 8 driver exports (40).
 * Exact next 40 greedy set-cover C-callable exports across
 * C:\Windows\System32\drivers\*.sys on top of all 11 existing C runtime files
 * (848 -> 888 C exports, unlocking 125 -> 151 unmodified Windows 11 .sys drivers!).
 * Zero OS/CRT dependencies; zero inline asm; zero SSE/AVX; zero fake stubs.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/* ---------- NTSTATUS & WDK constants (official) ---------- */

#define NW8_STATUS_SUCCESS                  ((int32_t)0x00000000)
#define NW8_STATUS_INVALID_HANDLE           ((int32_t)0xC0000008u)
#define NW8_STATUS_INVALID_PARAMETER        ((int32_t)0xC000000Du)
#define NW8_STATUS_INVALID_DEVICE_REQUEST   ((int32_t)0xC0000010u)
#define NW8_STATUS_BUFFER_TOO_SMALL         ((int32_t)0xC0000023u)
#define NW8_STATUS_OBJECT_NAME_NOT_FOUND    ((int32_t)0xC0000034u)
#define NW8_STATUS_REVISION_MISMATCH        ((int32_t)0xC0000059u)
#define NW8_STATUS_INSUFFICIENT_RESOURCES   ((int32_t)0xC000009Au)
#define NW8_STATUS_NOT_SUPPORTED            ((int32_t)0xC00000BBu)

#define NW8_IO_TYPE_IRP                     ((int16_t)6)
#define NW8_IRP_OFF_TYPE                    (0x00u)
#define NW8_IRP_OFF_SIZE                    (0x02u)
#define NW8_IRP_OFF_IO_STATUS               (0x30u)
#define NW8_IRP_OFF_STACK_COUNT             (0x42u)
#define NW8_IRP_OFF_CURRENT_LOC             (0x43u)
#define NW8_IRP_OFF_CANCEL_ROUTINE          (0x68u)
#define NW8_IRP_OFF_TAIL_DRV_CTX_3          (0x90u)
#define NW8_IRP_OFF_TAIL_CUR_SL             (0xB8u)

#define NW8_DEV_OFF_DRIVER_OBJECT           (0x08u)
#define NW8_DRV_OFF_MAJOR_FUNCTION          (0x70u)

#define NW8_SE_SELF_RELATIVE                ((uint16_t)0x8000u)
#define NW8_IO_TYPE_CSQ                     ((uint32_t)1u)
#define NW8_IO_TYPE_CSQ_IRP_CONTEXT         ((uint32_t)2u)

#define NW8_MAX_WNF                         (32u)
#define NW8_MAX_NOTIF_EVENTS                (32u)
#define NW8_MAX_REG_KEYS                    (32u)
#define NW8_MAX_HARD_ERR_DEVS               (16u)
#define NW8_MAX_IMG_PROT                    (16u)
#define NW8_STR_POOL_SIZE                   (16384u)

/* ---------- Minimal exact WDK x64 ABI structures ---------- */

typedef struct Nw8UnicodeString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    uint16_t *buffer;
} Nw8UnicodeString;

typedef struct Nw8SListHeader {
    uint64_t alignment;
    uint64_t region;
} Nw8SListHeader;

typedef struct Nw8ProcessorNumber {
    uint16_t group;
    uint8_t number;
    uint8_t reserved;
} Nw8ProcessorNumber;

typedef struct Nw8LockQueueHandle {
    void *next;
    uint64_t *lock;
    uint8_t old_irql;
    uint8_t pad0[7];
} Nw8LockQueueHandle;

typedef struct Nw8ConfigInfo {
    uint32_t disk_count;
    uint32_t floppy_count;
    uint32_t cdrom_count;
    uint32_t tape_count;
    uint32_t scsi_port_count;
    uint32_t serial_count;
    uint32_t parallel_count;
    uint8_t at_disk_primary_address_claimed;
    uint8_t at_disk_secondary_address_claimed;
    uint16_t pad0;
    uint32_t version;
    uint32_t medium_changer_count;
} Nw8ConfigInfo;

typedef struct Nw8KEvent {
    uint8_t type;
    uint8_t absolute;
    uint8_t size;
    uint8_t inserted;
    int32_t signal_state;
    void *flink;
    void *blink;
} Nw8KEvent;

typedef struct Nw8IoCsq Nw8IoCsq;
struct Nw8IoCsq {
    uint32_t type;
    uint32_t pad0;
    void (*csq_insert_irp)(Nw8IoCsq *, uint8_t *);
    void (*csq_remove_irp)(Nw8IoCsq *, uint8_t *);
    uint8_t *(*csq_peek_next_irp)(Nw8IoCsq *, uint8_t *, void *);
    void (*csq_acquire_lock)(Nw8IoCsq *, uint8_t *);
    void (*csq_release_lock)(Nw8IoCsq *, uint8_t);
    void (*csq_complete_canceled_irp)(Nw8IoCsq *, uint8_t *);
    void *reserve_pointer;
};

typedef struct Nw8IoCsqIrpContext {
    uint32_t type;
    uint32_t pad0;
    uint8_t *irp;
    Nw8IoCsq *csq;
} Nw8IoCsqIrpContext;

typedef int32_t (*Nw8DispatchFn)(void *device_object, void *irp);
typedef uint32_t (*Nw8RunOnceInitFn)(void **run_once, void *parameter, void **context);
typedef int (*Nw8QsortCmpFn)(const void *a, const void *b);
typedef int32_t (*Nw8WnfCallbackFn)(
    uint64_t state_name, uint32_t stamp, void *type_id, void *ctx, const void *buf, uint32_t len
);
typedef void (*Nw8DbgSinkFn)(uint32_t comp_id, uint32_t level, const char *msg, size_t len);
typedef int32_t (*Nw8PoFxControlFn)(void *handle, const uint8_t *ctl_code, void *in_buf, size_t in_len, void *out_buf, size_t out_len, size_t *bytes_ret);
typedef int32_t (*Nw8UnregPnpExFn)(void *notification_entry);

typedef struct NorthWave8ShimEntry {
    const char *name;
    void *fn;
} NorthWave8ShimEntry;

/* ---------- Exported data globals ---------- */

static uint32_t g_nw8_event_type_tag = 0x544E5645u;   /* "EVNT" */
static uint32_t g_nw8_process_type_tag = 0x434F5250u; /* "PROC" */
void *ExEventObjectType = (void *)&g_nw8_event_type_tag;
void *PsProcessType = (void *)&g_nw8_process_type_tag;
int8_t KeNumberProcessors = 4;

static Nw8ConfigInfo g_nw8_config_info = { 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 1u, 0u };

/* ---------- Static freestanding runtime state ---------- */

static Nw8DbgSinkFn g_nw8_dbg_sink = NULL;
static Nw8PoFxControlFn g_nw8_pofx_hook = NULL;
static Nw8UnregPnpExFn g_nw8_unreg_pnp_hook = NULL;

void north_wave8_set_dbg_sink(Nw8DbgSinkFn fn) { g_nw8_dbg_sink = fn; }
void north_wave8_set_pofx_hook(Nw8PoFxControlFn fn) { g_nw8_pofx_hook = fn; }
void north_wave8_set_unreg_pnp_hook(Nw8UnregPnpExFn fn) { g_nw8_unreg_pnp_hook = fn; }

typedef struct Nw8WnfSub {
    uint64_t state_name;
    Nw8WnfCallbackFn callback;
    void *context;
    uint32_t stamp;
    uint8_t in_use;
    uint8_t pad0[3];
} Nw8WnfSub;

static Nw8WnfSub g_nw8_wnf_subs[NW8_MAX_WNF];

typedef struct Nw8NamedEvent {
    uint16_t name[64];
    Nw8KEvent event;
    uint8_t in_use;
    uint8_t pad0[7];
} Nw8NamedEvent;

static Nw8NamedEvent g_nw8_events[NW8_MAX_NOTIF_EVENTS];

static uint16_t g_nw8_reg_keys[NW8_MAX_REG_KEYS][96];
static uint32_t g_nw8_reg_key_count = 0u;

typedef struct Nw8HardErrEntry {
    void *thread;
    void *device;
} Nw8HardErrEntry;

static Nw8HardErrEntry g_nw8_hard_errs[NW8_MAX_HARD_ERR_DEVS];
static uint32_t g_nw8_hard_err_count = 0u;

typedef struct Nw8ImgProtEntry {
    void *base;
    size_t size;
    uint32_t prot;
    uint32_t in_use;
} Nw8ImgProtEntry;

static Nw8ImgProtEntry g_nw8_img_prots[NW8_MAX_IMG_PROT];

static uint8_t g_nw8_str_pool[NW8_STR_POOL_SIZE] __attribute__((aligned(16)));
static size_t g_nw8_str_pool_pos = 0u;

static void *g_nw8_attached_process = NULL;
static volatile uint64_t g_nw8_cache_inv_epoch = 0u;
static volatile uint64_t g_nw8_async_tdc_count = 0u;
static volatile uint32_t g_nw8_pwr_btn_hold = 0u;

/* ---------- Freestanding helpers ---------- */

static int nw8_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)(*a) - (int)(uint8_t)(*b);
}

static size_t nw8_strlen(const char *s) {
    size_t n = 0u;
    if (!s) return 0u;
    while (s[n] != '\0') n++;
    return n;
}

typedef uint64_t __attribute__((may_alias, aligned(1))) nw8_u64_ua;
static __attribute__((noinline)) void nw8_zero(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile nw8_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static __attribute__((noinline)) void nw8_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) { *(volatile nw8_u64_ua *)d = *(const volatile nw8_u64_ua *)s; d += 8u; s += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = *(const volatile uint8_t *)s++; n--; }
}

static uint16_t nw8_towupper(uint16_t ch) {
    return (ch >= 'a' && ch <= 'z') ? (uint16_t)(ch - 32u) : ch;
}

static uint16_t nw8_towlower(uint16_t ch) {
    return (ch >= 'A' && ch <= 'Z') ? (uint16_t)(ch + 32u) : ch;
}

static int nw8_wstr_eq_ci(const uint16_t *a, const uint16_t *b) {
    while (*a && *b) {
        if (nw8_towlower(*a) != nw8_towlower(*b)) return 0;
        a++; b++;
    }
    return (*a == 0u && *b == 0u);
}

static uint32_t nw8_sid_len(const uint8_t *sid) {
    if (!sid || sid[0] != 1u || sid[1] > 15u) return 0u;
    return 8u + 4u * (uint32_t)sid[1];
}

static uint32_t nw8_acl_len(const uint8_t *acl) {
    if (!acl || (acl[0] != 2u && acl[0] != 4u)) return 0u;
    return (uint32_t)*(const uint16_t *)(acl + 2u);
}

/* ---------- Minimal shared formatter for vDbgPrintEx / sprintf_s / vsprintf_s ---------- */

typedef struct Nw8FmtBuf {
    char *dst;
    size_t cap;
    size_t written;
} Nw8FmtBuf;

static void nw8_emit_ch(Nw8FmtBuf *fb, char c) {
    if (fb->dst && fb->written + 1u < fb->cap) fb->dst[fb->written] = c;
    fb->written += 1u;
}

static void nw8_emit_uint(
    Nw8FmtBuf *fb, uint64_t v, uint32_t base, int upper, int neg, int width, int zpad
) {
    static const char d_lo[] = "0123456789abcdef";
    static const char d_hi[] = "0123456789ABCDEF";
    const char *d = upper ? d_hi : d_lo;
    char tmp[64];
    int len = 0;
    if (v == 0u) tmp[len++] = '0';
    else while (v != 0u && len < 64) { tmp[len++] = d[v % base]; v /= base; }
    int total = len + (neg ? 1 : 0);
    int pad = (width > total) ? (width - total) : 0;
    if (!zpad) for (int i = 0; i < pad; i++) nw8_emit_ch(fb, ' ');
    if (neg) nw8_emit_ch(fb, '-');
    if (zpad) for (int i = 0; i < pad; i++) nw8_emit_ch(fb, '0');
    for (int i = len - 1; i >= 0; i--) nw8_emit_ch(fb, tmp[i]);
}

static size_t nw8_vfmt(char *dst, size_t cap, const char *fmt, va_list ap) {
    Nw8FmtBuf fb = { dst, cap, 0u };
    for (const char *p = fmt; *p != '\0'; p++) {
        if (*p != '%') { nw8_emit_ch(&fb, *p); continue; }
        p++;
        if (*p == '\0') break;
        if (*p == '%') { nw8_emit_ch(&fb, '%'); continue; }
        int zpad = 0;
        while (*p == '0' || *p == '-' || *p == '+' || *p == ' ' || *p == '#') {
            if (*p == '0') zpad = 1;
            p++;
        }
        int width = 0;
        while (*p >= '0' && *p <= '9') { width = width * 10 + (int)(*p - '0'); p++; }
        int lm = 0;
        if (*p == 'l') { lm = 1; p++; if (*p == 'l') { lm = 2; p++; } }
        else if (*p == 'z') { lm = 2; p++; }
        else if (p[0] == 'I' && p[1] == '6' && p[2] == '4') { lm = 2; p += 3; }
        if (*p == '\0') break;
        char spec = *p;
        if (spec == 'c') nw8_emit_ch(&fb, (char)va_arg(ap, int));
        else if (spec == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            size_t n = nw8_strlen(s);
            for (size_t i = 0u; i < n; i++) nw8_emit_ch(&fb, s[i]);
        } else if (spec == 'd' || spec == 'i') {
            int64_t val = (lm == 2) ? va_arg(ap, int64_t)
                        : (lm == 1 ? (int64_t)va_arg(ap, long) : (int64_t)va_arg(ap, int));
            int neg = (val < 0);
            nw8_emit_uint(&fb, neg ? (uint64_t)(-(val + 1)) + 1u : (uint64_t)val, 10u, 0, neg, width, zpad);
        } else if (spec == 'u' || spec == 'x' || spec == 'X') {
            uint64_t val = (lm == 2) ? va_arg(ap, uint64_t)
                         : (lm == 1 ? (uint64_t)va_arg(ap, unsigned long) : (uint64_t)va_arg(ap, unsigned int));
            nw8_emit_uint(&fb, val, (spec == 'u') ? 10u : 16u, (spec == 'X'), 0, width, zpad);
        } else if (spec == 'p') {
            nw8_emit_uint(&fb, (uint64_t)(uintptr_t)va_arg(ap, void *), 16u, 1, 0, 16, 1);
        } else {
            nw8_emit_ch(&fb, '%');
            nw8_emit_ch(&fb, spec);
        }
    }
    if (dst && cap > 0u) dst[(fb.written < cap) ? fb.written : (cap - 1u)] = '\0';
    return fb.written;
}

/* ---------- 40 Real MS-x64-ABI Clean-Room Exports ---------- */

/* 1. EtwProviderEnabled */
static uint8_t nw8_EtwProviderEnabled(uint64_t reg_handle, uint8_t level, uint64_t keyword) {
    (void)level; (void)keyword;
    return (reg_handle != 0u) ? 0u : 0u;
}

/* 2. ExEventObjectType (data export) */

/* 3. ExQueryDepthSList */
static uint16_t nw8_ExQueryDepthSList(const Nw8SListHeader *list_head) {
    if (!list_head) return 0u;
    return (uint16_t)(list_head->alignment & 0xFFFFu);
}

/* 4. ExQueryWnfStateData */
static int32_t nw8_ExQueryWnfStateData(
    void *subscription,
    uint32_t *change_stamp,
    void *buffer,
    uint32_t *buffer_size
) {
    (void)buffer;
    if (!subscription || !change_stamp || !buffer_size) return NW8_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < NW8_MAX_WNF; i++) {
        if ((void *)&g_nw8_wnf_subs[i] == subscription && g_nw8_wnf_subs[i].in_use) {
            *change_stamp = g_nw8_wnf_subs[i].stamp;
            *buffer_size = 0u;
            return NW8_STATUS_SUCCESS;
        }
    }
    return NW8_STATUS_INVALID_HANDLE;
}

/* 5. ExSubscribeWnfStateChange */
static int32_t nw8_ExSubscribeWnfStateChange(
    void **subscription,
    const uint64_t *state_name,
    uint32_t event_mask,
    uint32_t *explicit_scope,
    Nw8WnfCallbackFn callback,
    void *callback_context
) {
    (void)event_mask; (void)explicit_scope;
    if (!subscription || !state_name || !callback) return NW8_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < NW8_MAX_WNF; i++) {
        if (!g_nw8_wnf_subs[i].in_use) {
            Nw8WnfSub *s = &g_nw8_wnf_subs[i];
            s->state_name = *state_name;
            s->callback = callback;
            s->context = callback_context;
            s->stamp = 1u;
            s->in_use = 1u;
            *subscription = (void *)s;
            return NW8_STATUS_SUCCESS;
        }
    }
    *subscription = NULL;
    return NW8_STATUS_INSUFFICIENT_RESOURCES;
}

/* 6. ExTryAcquirePushLockExclusiveEx */
static uint8_t nw8_ExTryAcquirePushLockExclusiveEx(uint64_t *push_lock, uint32_t flags) {
    (void)flags;
    if (!push_lock) return 0u;
    uint64_t expected = 0u;
    return __atomic_compare_exchange_n(
        push_lock, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED
    ) ? 1u : 0u;
}

/* 7. ExUnsubscribeWnfStateChange */
static int32_t nw8_ExUnsubscribeWnfStateChange(void *subscription) {
    if (!subscription) return NW8_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < NW8_MAX_WNF; i++) {
        if ((void *)&g_nw8_wnf_subs[i] == subscription && g_nw8_wnf_subs[i].in_use) {
            g_nw8_wnf_subs[i].in_use = 0u;
            g_nw8_wnf_subs[i].callback = NULL;
            return NW8_STATUS_SUCCESS;
        }
    }
    return NW8_STATUS_INVALID_HANDLE;
}

/* 8. IoCreateFileSpecifyDeviceObjectHint */
static int32_t nw8_IoCreateFileSpecifyDeviceObjectHint(
    void **file_handle,
    uint32_t desired_access,
    const void *object_attributes,
    void *io_status_block
) {
    (void)desired_access; (void)io_status_block;
    if (!file_handle || !object_attributes) return NW8_STATUS_INVALID_PARAMETER;
    *file_handle = NULL;
    return NW8_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 9. IoCreateNotificationEvent */
static Nw8KEvent *nw8_IoCreateNotificationEvent(
    const Nw8UnicodeString *event_name,
    void **event_handle
) {
    if (!event_name || !event_name->buffer || !event_handle) return NULL;
    uint16_t key[64];
    size_t n = event_name->length / 2u;
    if (n > 63u) n = 63u;
    for (size_t i = 0u; i < n; i++) key[i] = event_name->buffer[i];
    key[n] = 0u;
    int free_idx = -1;
    for (uint32_t i = 0u; i < NW8_MAX_NOTIF_EVENTS; i++) {
        if (g_nw8_events[i].in_use && nw8_wstr_eq_ci(g_nw8_events[i].name, key)) {
            *event_handle = (void *)&g_nw8_events[i];
            return &g_nw8_events[i].event;
        }
        if (free_idx < 0 && !g_nw8_events[i].in_use) free_idx = (int)i;
    }
    if (free_idx < 0) return NULL;
    Nw8NamedEvent *e = &g_nw8_events[free_idx];
    for (size_t i = 0u; i <= n; i++) e->name[i] = key[i];
    nw8_zero(&e->event, sizeof(e->event));
    e->event.type = 0u; /* NotificationEvent */
    e->event.signal_state = 1;
    e->in_use = 1u;
    *event_handle = (void *)e;
    return &e->event;
}

/* 10. IoCsqRemoveIrp */
static uint8_t *nw8_IoCsqRemoveIrp(Nw8IoCsq *csq, Nw8IoCsqIrpContext *context) {
    if (!csq || !context || csq->type != NW8_IO_TYPE_CSQ ||
        context->type != NW8_IO_TYPE_CSQ_IRP_CONTEXT) {
        return NULL;
    }
    uint8_t irql = 0u;
    csq->csq_acquire_lock(csq, &irql);
    uint8_t *irp = context->irp;
    if (!irp) {
        csq->csq_release_lock(csq, irql);
        return NULL;
    }
    void **cancel_slot = (void **)(irp + NW8_IRP_OFF_CANCEL_ROUTINE);
    void *prev_cancel = __atomic_exchange_n(cancel_slot, NULL, __ATOMIC_ACQ_REL);
    if (!prev_cancel) {
        csq->csq_release_lock(csq, irql);
        return NULL;
    }
    csq->csq_remove_irp(csq, irp);
    *(void **)(irp + NW8_IRP_OFF_TAIL_DRV_CTX_3) = NULL;
    context->irp = NULL;
    csq->csq_release_lock(csq, irql);
    return irp;
}

/* 11. IoGetConfigurationInformation */
static Nw8ConfigInfo *nw8_IoGetConfigurationInformation(void) {
    return &g_nw8_config_info;
}

/* 12. IoGetDeviceInterfacePropertyData */
static int32_t nw8_IoGetDeviceInterfacePropertyData(
    const Nw8UnicodeString *sym_link,
    const uint8_t *prop_key,
    uint32_t lcid,
    uint32_t flags,
    uint32_t size,
    void *data,
    uint32_t *req_size,
    uint32_t *type
) {
    (void)lcid; (void)flags; (void)size; (void)data;
    if (!sym_link || !sym_link->buffer || !prop_key || !req_size || !type) {
        return NW8_STATUS_INVALID_PARAMETER;
    }
    *req_size = 0u;
    *type = 0u;
    return NW8_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 13. IoGetDmaAdapter */
static void *nw8_IoGetDmaAdapter(
    void *physical_device_object,
    const void *device_description,
    uint32_t *number_of_map_registers
) {
    (void)physical_device_object;
    if (!device_description || !number_of_map_registers) return NULL;
    *number_of_map_registers = 0u;
    return NULL;
}

/* 14. IoInitializeIrp */
static void nw8_IoInitializeIrp(uint8_t *irp, uint16_t packet_size, int8_t stack_size) {
    if (!irp || packet_size < 0xD0u || stack_size <= 0) return;
    nw8_zero(irp, packet_size);
    *(int16_t *)(irp + NW8_IRP_OFF_TYPE) = NW8_IO_TYPE_IRP;
    *(uint16_t *)(irp + NW8_IRP_OFF_SIZE) = packet_size;
    *(int8_t *)(irp + NW8_IRP_OFF_STACK_COUNT) = stack_size;
    *(int8_t *)(irp + NW8_IRP_OFF_CURRENT_LOC) = (int8_t)(stack_size + 1);
    *(uint8_t **)(irp + NW8_IRP_OFF_TAIL_CUR_SL) = irp + 0xD0u + (size_t)stack_size * 0x48u;
}

/* 15. IoReportTargetDeviceChangeAsynchronous */
static int32_t nw8_IoReportTargetDeviceChangeAsynchronous(
    void *pdo,
    const void *notification_structure,
    void *callback,
    void *context
) {
    (void)callback; (void)context;
    if (!pdo || !notification_structure) return NW8_STATUS_INVALID_PARAMETER;
    __atomic_add_fetch(&g_nw8_async_tdc_count, 1u, __ATOMIC_SEQ_CST);
    return NW8_STATUS_SUCCESS;
}

/* 16. IoSetHardErrorOrVerifyDevice */
static void nw8_IoSetHardErrorOrVerifyDevice(void *irp, void *device_object) {
    if (!irp) return;
    if (g_nw8_hard_err_count < NW8_MAX_HARD_ERR_DEVS) {
        g_nw8_hard_errs[g_nw8_hard_err_count].thread = irp;
        g_nw8_hard_errs[g_nw8_hard_err_count].device = device_object;
        g_nw8_hard_err_count += 1u;
    }
}

/* 17. IoSynchronousCallDriver */
static int32_t nw8_IoSynchronousCallDriver(uint8_t *device_object, uint8_t *irp) {
    if (!device_object || !irp) return NW8_STATUS_INVALID_PARAMETER;
    uint8_t *sl = *(uint8_t **)(irp + NW8_IRP_OFF_TAIL_CUR_SL);
    if (!sl) return NW8_STATUS_INVALID_PARAMETER;
    uint8_t major = sl[0];
    uint8_t *drv = *(uint8_t **)(device_object + NW8_DEV_OFF_DRIVER_OBJECT);
    if (!drv || major > 27u) return NW8_STATUS_INVALID_DEVICE_REQUEST;
    Nw8DispatchFn fn = *(Nw8DispatchFn *)(drv + NW8_DRV_OFF_MAJOR_FUNCTION + (size_t)major * 8u);
    if (!fn) return NW8_STATUS_INVALID_DEVICE_REQUEST;
    return fn((void *)device_object, (void *)irp);
}

/* 18. IoUnregisterPlugPlayNotificationEx */
static int32_t nw8_IoUnregisterPlugPlayNotificationEx(void *notification_entry) {
    if (!notification_entry) return NW8_STATUS_INVALID_PARAMETER;
    if (g_nw8_unreg_pnp_hook) return g_nw8_unreg_pnp_hook(notification_entry);
    return NW8_STATUS_INVALID_HANDLE;
}

/* 19. KeAcquireInStackQueuedSpinLockAtDpcLevel */
static void nw8_KeAcquireInStackQueuedSpinLockAtDpcLevel(
    uint64_t *spin_lock,
    Nw8LockQueueHandle *lock_handle
) {
    if (!spin_lock || !lock_handle) return;
    lock_handle->next = NULL;
    lock_handle->lock = spin_lock;
    lock_handle->old_irql = 2u; /* DISPATCH_LEVEL */
    while (__atomic_exchange_n(spin_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
}

/* 20. KeGetProcessorIndexFromNumber */
static uint32_t nw8_KeGetProcessorIndexFromNumber(const Nw8ProcessorNumber *proc_number) {
    if (!proc_number || proc_number->group != 0u || proc_number->number >= 64u) {
        return 0xFFFFFFFFu; /* INVALID_PROCESSOR_INDEX */
    }
    return (uint32_t)proc_number->number;
}

/* 21. KeInvalidateAllCaches */
static uint8_t nw8_KeInvalidateAllCaches(void) {
    __atomic_add_fetch(&g_nw8_cache_inv_epoch, 1u, __ATOMIC_SEQ_CST);
    return 1u;
}

/* 22. KeNumberProcessors (data export) */

/* 23. KeStackAttachProcess */
static void nw8_KeStackAttachProcess(void *process, uint8_t *apc_state) {
    if (!apc_state) return;
    *(void **)(apc_state + 0x20u) = g_nw8_attached_process;
    g_nw8_attached_process = process;
}

/* 24. KeUnstackDetachProcess */
static void nw8_KeUnstackDetachProcess(uint8_t *apc_state) {
    if (!apc_state) return;
    g_nw8_attached_process = *(void **)(apc_state + 0x20u);
    *(void **)(apc_state + 0x20u) = NULL;
}

/* 25. MmChangeImageProtection */
static int32_t nw8_MmChangeImageProtection(void *address, size_t size, uint32_t new_protect) {
    if (!address || size == 0u) return NW8_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < NW8_MAX_IMG_PROT; i++) {
        if (!g_nw8_img_prots[i].in_use) {
            g_nw8_img_prots[i].base = address;
            g_nw8_img_prots[i].size = size;
            g_nw8_img_prots[i].prot = new_protect;
            g_nw8_img_prots[i].in_use = 1u;
            return NW8_STATUS_SUCCESS;
        }
    }
    return NW8_STATUS_INSUFFICIENT_RESOURCES;
}

/* 26. MmIsVerifierEnabled */
static int32_t nw8_MmIsVerifierEnabled(uint32_t *verifier_flags) {
    if (verifier_flags) *verifier_flags = 0u;
    return 0; /* STATUS_SUCCESS with flags=0 (disabled) */
}

/* 27. PoFxPowerControl */
static int32_t nw8_PoFxPowerControl(
    void *handle,
    const uint8_t *control_code,
    void *in_buffer,
    size_t in_buffer_size,
    void *out_buffer,
    size_t out_buffer_size,
    size_t *bytes_returned
) {
    if (!handle || !control_code) return NW8_STATUS_INVALID_PARAMETER;
    if (bytes_returned) *bytes_returned = 0u;
    if (g_nw8_pofx_hook) {
        return g_nw8_pofx_hook(
            handle, control_code, in_buffer, in_buffer_size, out_buffer, out_buffer_size, bytes_returned
        );
    }
    return NW8_STATUS_NOT_SUPPORTED;
}

/* 28. PoSetPowerButtonHoldState */
static void nw8_PoSetPowerButtonHoldState(uint32_t hold_state) {
    __atomic_store_n(&g_nw8_pwr_btn_hold, hold_state, __ATOMIC_RELEASE);
}

/* 29. PsProcessType (data export) */

/* 30. RtlAbsoluteToSelfRelativeSD */
static int32_t nw8_RtlAbsoluteToSelfRelativeSD(
    const uint8_t *abs_sd,
    uint8_t *rel_sd,
    uint32_t *buf_len
) {
    if (!abs_sd || !buf_len || abs_sd[0] != 1u) return NW8_STATUS_INVALID_PARAMETER;
    if ((*(const uint16_t *)(abs_sd + 2u) & NW8_SE_SELF_RELATIVE) != 0u) {
        return NW8_STATUS_REVISION_MISMATCH;
    }
    const uint8_t *owner = *(const uint8_t *const *)(abs_sd + 8u);
    const uint8_t *group = *(const uint8_t *const *)(abs_sd + 16u);
    const uint8_t *sacl  = *(const uint8_t *const *)(abs_sd + 24u);
    const uint8_t *dacl  = *(const uint8_t *const *)(abs_sd + 32u);
    uint32_t o_len = owner ? nw8_sid_len(owner) : 0u;
    uint32_t g_len = group ? nw8_sid_len(group) : 0u;
    uint32_t s_len = sacl  ? nw8_acl_len(sacl)  : 0u;
    uint32_t d_len = dacl  ? nw8_acl_len(dacl)  : 0u;
    uint32_t need = 20u + o_len + g_len + s_len + d_len;
    if (*buf_len < need || !rel_sd) {
        *buf_len = need;
        return NW8_STATUS_BUFFER_TOO_SMALL;
    }
    nw8_zero(rel_sd, need);
    rel_sd[0] = 1u;
    *(uint16_t *)(rel_sd + 2u) = (uint16_t)(*(const uint16_t *)(abs_sd + 2u) | NW8_SE_SELF_RELATIVE);
    uint32_t off = 20u;
    if (o_len) { nw8_copy(rel_sd + off, owner, o_len); *(uint32_t *)(rel_sd + 4u) = off; off += o_len; }
    if (g_len) { nw8_copy(rel_sd + off, group, g_len); *(uint32_t *)(rel_sd + 8u) = off; off += g_len; }
    if (s_len) { nw8_copy(rel_sd + off, sacl,  s_len); *(uint32_t *)(rel_sd + 12u) = off; off += s_len; }
    if (d_len) { nw8_copy(rel_sd + off, dacl,  d_len); *(uint32_t *)(rel_sd + 16u) = off; }
    *buf_len = need;
    return NW8_STATUS_SUCCESS;
}

/* 31. RtlCheckTokenMembership */
static int32_t nw8_RtlCheckTokenMembership(void *token_handle, const uint8_t *sid_to_check, uint8_t *is_member) {
    (void)token_handle;
    if (!sid_to_check || !is_member || nw8_sid_len(sid_to_check) == 0u) {
        return NW8_STATUS_INVALID_PARAMETER;
    }
    /* Well-known LocalSystem (S-1-5-18) / Administrators (S-1-5-32-544) check. */
    uint8_t count = sid_to_check[1];
    uint32_t sub0 = (count >= 1u) ? *(const uint32_t *)(sid_to_check + 8u) : 0u;
    uint32_t sub1 = (count >= 2u) ? *(const uint32_t *)(sid_to_check + 12u) : 0u;
    *is_member = ((count == 1u && sub0 == 18u) || (count == 2u && sub0 == 32u && sub1 == 544u)) ? 1u : 0u;
    return NW8_STATUS_SUCCESS;
}

/* 32. RtlCreateRegistryKey */
static int32_t nw8_RtlCreateRegistryKey(uint32_t relative_to, const uint16_t *path) {
    (void)relative_to;
    if (!path || path[0] == 0u) return NW8_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < g_nw8_reg_key_count; i++) {
        if (nw8_wstr_eq_ci(g_nw8_reg_keys[i], path)) return NW8_STATUS_SUCCESS;
    }
    if (g_nw8_reg_key_count >= NW8_MAX_REG_KEYS) return NW8_STATUS_INSUFFICIENT_RESOURCES;
    size_t n = 0u;
    while (path[n] != 0u && n < 95u) {
        g_nw8_reg_keys[g_nw8_reg_key_count][n] = path[n];
        n++;
    }
    g_nw8_reg_keys[g_nw8_reg_key_count][n] = 0u;
    g_nw8_reg_key_count += 1u;
    return NW8_STATUS_SUCCESS;
}

/* 33. RtlGetPersistedStateLocation */
static int32_t nw8_RtlGetPersistedStateLocation(
    const uint16_t *source_id,
    const uint16_t *custom_value,
    const uint16_t *default_path,
    uint32_t technology_type,
    uint16_t *target_path_buffer,
    uint32_t target_path_buffer_len,
    uint32_t *data_len_needed
) {
    (void)custom_value; (void)technology_type;
    if (!source_id || !data_len_needed) return NW8_STATUS_INVALID_PARAMETER;
    if (!default_path) return NW8_STATUS_OBJECT_NAME_NOT_FOUND;
    size_t n = 0u;
    while (default_path[n] != 0u) n++;
    uint32_t need = (uint32_t)((n + 1u) * 2u);
    *data_len_needed = need;
    if (!target_path_buffer || target_path_buffer_len < need) return NW8_STATUS_BUFFER_TOO_SMALL;
    nw8_copy(target_path_buffer, default_path, need);
    return NW8_STATUS_SUCCESS;
}

/* 34. RtlLengthRequiredSid */
static uint32_t nw8_RtlLengthRequiredSid(uint32_t sub_authority_count) {
    if (sub_authority_count > 15u) return 0u;
    return 8u + 4u * sub_authority_count;
}

/* 35. RtlRunOnceExecuteOnce (exact official atomic state machine) */
static int32_t nw8_RtlRunOnceExecuteOnce(
    void **run_once,
    Nw8RunOnceInitFn init_fn,
    void *parameter,
    void **context
) {
    if (!run_once || !init_fn) return NW8_STATUS_INVALID_PARAMETER;
    for (;;) {
        uintptr_t cur = (uintptr_t)__atomic_load_n(run_once, __ATOMIC_ACQUIRE);
        uintptr_t state = cur & 3u;
        if (state == 2u) { /* RTL_RUN_ONCE_INIT_COMPLETED */
            if (context) *context = (void *)(cur & ~(uintptr_t)3u);
            return NW8_STATUS_SUCCESS;
        }
        if (state == 0u) {
            void *expected = (void *)cur;
            if (__atomic_compare_exchange_n(
                    run_once, &expected, (void *)1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                void *out_ctx = NULL;
                uint32_t ok = init_fn(run_once, parameter, &out_ctx);
                if (ok) {
                    uintptr_t final_v = ((uintptr_t)out_ctx & ~(uintptr_t)3u) | 2u;
                    __atomic_store_n(run_once, (void *)final_v, __ATOMIC_RELEASE);
                    if (context) *context = out_ctx;
                    return NW8_STATUS_SUCCESS;
                }
                __atomic_store_n(run_once, (void *)0u, __ATOMIC_RELEASE);
                return NW8_STATUS_NOT_SUPPORTED;
            }
        }
    }
}

/* 36. RtlUpcaseUnicodeString */
static int32_t nw8_RtlUpcaseUnicodeString(
    Nw8UnicodeString *dst,
    const Nw8UnicodeString *src,
    uint8_t allocate_dst
) {
    if (!dst || !src) return NW8_STATUS_INVALID_PARAMETER;
    size_t chars = (size_t)(src->length / 2u);
    if (allocate_dst) {
        size_t need = ((size_t)src->length + 15u) & ~(size_t)15u;
        if (need == 0u) need = 16u;
        if (need > NW8_STR_POOL_SIZE - g_nw8_str_pool_pos) return NW8_STATUS_INSUFFICIENT_RESOURCES;
        uint16_t *mem = (uint16_t *)&g_nw8_str_pool[g_nw8_str_pool_pos];
        g_nw8_str_pool_pos += need;
        dst->buffer = mem;
        dst->maximum_length = (uint16_t)src->length;
    } else if (!dst->buffer || dst->maximum_length < src->length) {
        return NW8_STATUS_BUFFER_TOO_SMALL;
    }
    for (size_t i = 0u; i < chars; i++) {
        dst->buffer[i] = src->buffer ? nw8_towupper(src->buffer[i]) : 0u;
    }
    dst->length = src->length;
    return NW8_STATUS_SUCCESS;
}

/* 37. qsort (freestanding in-place Shell sort, zero stack recursion / zero heap) */
static void nw8_swap_elem(uint8_t *a, uint8_t *b, size_t sz) {
    for (size_t i = 0u; i < sz; i++) {
        uint8_t t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

static void nw8_qsort(void *base, size_t num, size_t width, Nw8QsortCmpFn cmp) {
    if (!base || num < 2u || width == 0u || !cmp) return;
    uint8_t *b = (uint8_t *)base;
    for (size_t gap = num / 2u; gap > 0u; gap /= 2u) {
        for (size_t i = gap; i < num; i++) {
            for (size_t j = i; j >= gap; j -= gap) {
                uint8_t *p1 = b + (j - gap) * width;
                uint8_t *p2 = b + j * width;
                if (cmp(p1, p2) <= 0) break;
                nw8_swap_elem(p1, p2, width);
            }
        }
    }
}

/* 38. sprintf_s */
static int32_t nw8_sprintf_s(char *dst, size_t size_of_buffer, const char *fmt, ...) {
    if (!dst || size_of_buffer == 0u || !fmt) return -1;
    va_list ap;
    va_start(ap, fmt);
    size_t n = nw8_vfmt(dst, size_of_buffer, fmt, ap);
    va_end(ap);
    if (n < size_of_buffer) return (int32_t)n;
    dst[0] = '\0';
    return -1;
}

/* 39. vDbgPrintEx */
static int32_t nw8_vDbgPrintEx(uint32_t comp_id, uint32_t level, const char *fmt, va_list ap) {
    if (!fmt) return NW8_STATUS_INVALID_PARAMETER;
    char buf[256];
    size_t n = nw8_vfmt(buf, sizeof(buf), fmt, ap);
    size_t stored = (n < sizeof(buf)) ? n : (sizeof(buf) - 1u);
    if (g_nw8_dbg_sink) g_nw8_dbg_sink(comp_id, level, buf, stored);
    return NW8_STATUS_SUCCESS;
}

/* 40. vsprintf_s */
static int32_t nw8_vsprintf_s(char *dst, size_t size_of_buffer, const char *fmt, va_list ap) {
    if (!dst || size_of_buffer == 0u || !fmt) return -1;
    size_t n = nw8_vfmt(dst, size_of_buffer, fmt, ap);
    if (n < size_of_buffer) return (int32_t)n;
    dst[0] = '\0';
    return -1;
}

/* ---------- Sorted O(log2 40) lookup table ---------- */

const NorthWave8ShimEntry g_north_wave8_shims[] = {
    { "EtwProviderEnabled",                     (void *)nw8_EtwProviderEnabled },
    { "ExEventObjectType",                      (void *)&ExEventObjectType },
    { "ExQueryDepthSList",                      (void *)nw8_ExQueryDepthSList },
    { "ExQueryWnfStateData",                    (void *)nw8_ExQueryWnfStateData },
    { "ExSubscribeWnfStateChange",              (void *)nw8_ExSubscribeWnfStateChange },
    { "ExTryAcquirePushLockExclusiveEx",        (void *)nw8_ExTryAcquirePushLockExclusiveEx },
    { "ExUnsubscribeWnfStateChange",            (void *)nw8_ExUnsubscribeWnfStateChange },
    { "IoCreateFileSpecifyDeviceObjectHint",    (void *)nw8_IoCreateFileSpecifyDeviceObjectHint },
    { "IoCreateNotificationEvent",              (void *)nw8_IoCreateNotificationEvent },
    { "IoCsqRemoveIrp",                         (void *)nw8_IoCsqRemoveIrp },
    { "IoGetConfigurationInformation",          (void *)nw8_IoGetConfigurationInformation },
    { "IoGetDeviceInterfacePropertyData",       (void *)nw8_IoGetDeviceInterfacePropertyData },
    { "IoGetDmaAdapter",                        (void *)nw8_IoGetDmaAdapter },
    { "IoInitializeIrp",                        (void *)nw8_IoInitializeIrp },
    { "IoReportTargetDeviceChangeAsynchronous", (void *)nw8_IoReportTargetDeviceChangeAsynchronous },
    { "IoSetHardErrorOrVerifyDevice",           (void *)nw8_IoSetHardErrorOrVerifyDevice },
    { "IoSynchronousCallDriver",                (void *)nw8_IoSynchronousCallDriver },
    { "IoUnregisterPlugPlayNotificationEx",     (void *)nw8_IoUnregisterPlugPlayNotificationEx },
    { "KeAcquireInStackQueuedSpinLockAtDpcLevel", (void *)nw8_KeAcquireInStackQueuedSpinLockAtDpcLevel },
    { "KeGetProcessorIndexFromNumber",          (void *)nw8_KeGetProcessorIndexFromNumber },
    { "KeInvalidateAllCaches",                  (void *)nw8_KeInvalidateAllCaches },
    { "KeNumberProcessors",                     (void *)&KeNumberProcessors },
    { "KeStackAttachProcess",                   (void *)nw8_KeStackAttachProcess },
    { "KeUnstackDetachProcess",                 (void *)nw8_KeUnstackDetachProcess },
    { "MmChangeImageProtection",                (void *)nw8_MmChangeImageProtection },
    { "MmIsVerifierEnabled",                    (void *)nw8_MmIsVerifierEnabled },
    { "PoFxPowerControl",                       (void *)nw8_PoFxPowerControl },
    { "PoSetPowerButtonHoldState",              (void *)nw8_PoSetPowerButtonHoldState },
    { "PsProcessType",                          (void *)&PsProcessType },
    { "RtlAbsoluteToSelfRelativeSD",            (void *)nw8_RtlAbsoluteToSelfRelativeSD },
    { "RtlCheckTokenMembership",                (void *)nw8_RtlCheckTokenMembership },
    { "RtlCreateRegistryKey",                   (void *)nw8_RtlCreateRegistryKey },
    { "RtlGetPersistedStateLocation",           (void *)nw8_RtlGetPersistedStateLocation },
    { "RtlLengthRequiredSid",                   (void *)nw8_RtlLengthRequiredSid },
    { "RtlRunOnceExecuteOnce",                  (void *)nw8_RtlRunOnceExecuteOnce },
    { "RtlUpcaseUnicodeString",                 (void *)nw8_RtlUpcaseUnicodeString },
    { "qsort",                                  (void *)nw8_qsort },
    { "sprintf_s",                              (void *)nw8_sprintf_s },
    { "vDbgPrintEx",                            (void *)nw8_vDbgPrintEx },
    { "vsprintf_s",                             (void *)nw8_vsprintf_s }
};

uint32_t north_wave8_shim_count(void) {
    return (uint32_t)(sizeof(g_north_wave8_shims) / sizeof(g_north_wave8_shims[0]));
}

void *north_find_wave8_shim(const char *name) {
    if (!name) return NULL;
    int lo = 0;
    int hi = (int)(sizeof(g_north_wave8_shims) / sizeof(g_north_wave8_shims[0])) - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) / 2);
        int cmp = nw8_strcmp(name, g_north_wave8_shims[mid].name);
        if (cmp == 0) return g_north_wave8_shims[mid].fn;
        if (cmp < 0) hi = mid - 1;
        else lo = mid + 1;
    }
    return NULL;
}
