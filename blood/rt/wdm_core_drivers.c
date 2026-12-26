/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Standalone freestanding MS-x64-ABI clean-room WDM core driver exports (19).
 * Unblocks real unmodified Windows 11 fs_rec.sys (9) + beep.sys (10) on top of
 * blood/rt/wdm_thunks.c and blood/rt/gen_wdm_shims.c.
 * Zero OS/CRT dependencies; zero fake STATUS_SUCCESS stubs.
 */
#include <stddef.h>
#include <stdint.h>

/* ---------- NTSTATUS & WDK constants (official) ---------- */

#define NCD_STATUS_SUCCESS                  ((int32_t)0x00000000)
#define NCD_STATUS_TIMEOUT                  ((int32_t)0x00000102)
#define NCD_STATUS_PENDING                  ((int32_t)0x00000103)
#define NCD_STATUS_INVALID_PARAMETER        ((int32_t)0xC000000Du)
#define NCD_STATUS_INVALID_DEVICE_REQUEST   ((int32_t)0xC0000010u)

#define NCD_PASSIVE_LEVEL                   ((uint8_t)0u)
#define NCD_DISPATCH_LEVEL                  ((uint8_t)2u)

#define NCD_IO_TYPE_IRP                     ((int16_t)6)
#define NCD_IO_TYPE_CSQ                     ((uint32_t)1u)
#define NCD_IO_TYPE_CSQ_IRP_CONTEXT         ((uint32_t)2u)

#define NCD_IRP_MJ_READ                     ((uint8_t)0x03u)
#define NCD_IRP_MJ_WRITE                    ((uint8_t)0x04u)
#define NCD_IRP_MJ_DEVICE_CONTROL           ((uint8_t)0x0Eu)
#define NCD_IRP_MJ_INTERNAL_DEVICE_CONTROL  ((uint8_t)0x0Fu)
#define NCD_IRP_MJ_MAXIMUM_FUNCTION         ((uint8_t)0x1Bu)

#define NCD_EVENT_SYNCHRONIZATION           ((uint8_t)1u)

#define NCD_POOL_MAGIC                      ((uint32_t)0x4E434450u) /* "NCDP" */
#define NCD_POOL_CAPACITY                   (65536u)
#define NCD_IRP_SLOTS                       (16u)
#define NCD_IRP_SYSBUF_SIZE                 (4096u)
#define NCD_MAX_FS_DEVICES                  (32u)
#define NCD_MAX_STARTIO_ATTRS               (32u)

/* ---------- Minimal exact WDK x64 ABI layouts ---------- */

typedef struct NcdListEntry {
    struct NcdListEntry *flink;
    struct NcdListEntry *blink;
} NcdListEntry;

typedef struct NcdKDeviceQueueEntry {
    NcdListEntry device_list_entry; /* +0x00 (16 B) */
    uint32_t sort_key;              /* +0x10 */
    uint8_t inserted;               /* +0x14 */
    uint8_t pad0[3];                /* +0x15 */
} NcdKDeviceQueueEntry;             /* 24 B */

typedef struct NcdKDeviceQueue {
    int16_t type;                   /* +0x00 */
    uint16_t size;                  /* +0x02 */
    uint32_t pad0;                  /* +0x04 */
    NcdListEntry device_list_head;  /* +0x08 (16 B) */
    uint64_t lock;                  /* +0x18 */
    uint8_t busy;                   /* +0x20 */
    uint8_t pad1[7];                /* +0x21 */
} NcdKDeviceQueue;                  /* 40 B */

typedef struct NcdIoStatusBlock {
    int32_t status;                 /* +0x00 */
    uint32_t pad0;                  /* +0x04 */
    uint64_t information;           /* +0x08 */
} NcdIoStatusBlock;                 /* 16 B */

typedef struct NcdKEvent {
    uint8_t type;                   /* +0x00 */
    uint8_t absolute;               /* +0x01 */
    uint8_t size;                   /* +0x02 */
    uint8_t inserted;               /* +0x03 */
    int32_t signal_state;           /* +0x04 */
    NcdListEntry wait_list_head;    /* +0x08 */
} NcdKEvent;                        /* 24 B */

typedef int32_t (*NcdDispatchFn)(void *device_object, void *irp);
typedef void (*NcdStartIoFn)(void *device_object, void *irp);
typedef void (*NcdCancelFn)(void *device_object, void *irp);

typedef struct NcdIoCsq NcdIoCsq;

typedef void (*NcdCsqInsertIrpFn)(NcdIoCsq *csq, uint8_t *irp);
typedef void (*NcdCsqRemoveIrpFn)(NcdIoCsq *csq, uint8_t *irp);
typedef uint8_t *(*NcdCsqPeekNextIrpFn)(NcdIoCsq *csq, uint8_t *irp, void *peek_context);
typedef void (*NcdCsqAcquireLockFn)(NcdIoCsq *csq, uint8_t *irql);
typedef void (*NcdCsqReleaseLockFn)(NcdIoCsq *csq, uint8_t irql);
typedef void (*NcdCsqCompleteCanceledIrpFn)(NcdIoCsq *csq, uint8_t *irp);

struct NcdIoCsq {
    uint32_t type;                                          /* +0x00 */
    uint32_t pad0;                                          /* +0x04 */
    NcdCsqInsertIrpFn csq_insert_irp;                       /* +0x08 */
    NcdCsqRemoveIrpFn csq_remove_irp;                       /* +0x10 */
    NcdCsqPeekNextIrpFn csq_peek_next_irp;                  /* +0x18 */
    NcdCsqAcquireLockFn csq_acquire_lock;                   /* +0x20 */
    NcdCsqReleaseLockFn csq_release_lock;                   /* +0x28 */
    NcdCsqCompleteCanceledIrpFn csq_complete_canceled_irp;  /* +0x30 */
    void *reserve_pointer;                                  /* +0x38 */
};                                                          /* 64 B */

typedef struct NcdIoCsqIrpContext {
    uint32_t type;      /* +0x00 */
    uint32_t pad0;      /* +0x04 */
    uint8_t *irp;       /* +0x08 */
    NcdIoCsq *csq;      /* +0x10 */
} NcdIoCsqIrpContext;   /* 24 B */

/* Exact x64 WDK field offsets used on opaque DRIVER_OBJECT / DEVICE_OBJECT / IRP / IO_STACK_LOCATION */
#define DRV_OFF_START_IO          (0x60u)
#define DRV_OFF_MAJOR_FUNCTION    (0x70u)

#define DEV_OFF_REF_COUNT         (0x04u)
#define DEV_OFF_DRIVER_OBJECT     (0x08u)
#define DEV_OFF_CURRENT_IRP       (0x20u)
#define DEV_OFF_STACK_SIZE        (0x4Cu)
#define DEV_OFF_DEVICE_QUEUE      (0x68u)

#define IRP_SIZE_BYTES            (0xD0u)
#define IRP_OFF_TYPE              (0x00u)
#define IRP_OFF_SIZE              (0x02u)
#define IRP_OFF_ASSOC_SYS_BUF     (0x18u)
#define IRP_OFF_IO_STATUS         (0x30u)
#define IRP_OFF_STACK_COUNT       (0x42u)
#define IRP_OFF_CURRENT_LOC       (0x43u)
#define IRP_OFF_CANCEL            (0x44u)
#define IRP_OFF_CANCEL_IRQL       (0x45u)
#define IRP_OFF_USER_IOSB         (0x48u)
#define IRP_OFF_USER_EVENT        (0x50u)
#define IRP_OFF_CANCEL_ROUTINE    (0x68u)
#define IRP_OFF_USER_BUFFER       (0x70u)
#define IRP_OFF_TAIL_DEV_Q_ENTRY  (0x78u)
#define IRP_OFF_TAIL_DRV_CTX_3    (0x90u)
#define IRP_OFF_TAIL_CUR_SL       (0xB8u)

#define SL_SIZE_BYTES             (0x48u)
#define SL_OFF_MAJOR_FN           (0x00u)
#define SL_OFF_PARAM_0            (0x08u) /* Length / OutputBufferLength */
#define SL_OFF_PARAM_1            (0x10u) /* Key / InputBufferLength */
#define SL_OFF_PARAM_2            (0x18u) /* ByteOffset / IoControlCode */
#define SL_OFF_PARAM_3            (0x20u) /* Type3InputBuffer */
#define SL_OFF_DEVICE_OBJECT      (0x28u)

/* ---------- Export table type ---------- */

typedef struct NorthCoreShimEntry {
    const char *name;
    void *fn;
} NorthCoreShimEntry;

/* ---------- Static freestanding runtime state ---------- */

typedef struct __attribute__((aligned(16))) NcdPoolHdr {
    uint64_t size;
    uint32_t tag;
    uint32_t magic;
} NcdPoolHdr;

static uint8_t g_ncd_pool[NCD_POOL_CAPACITY] __attribute__((aligned(16)));
static size_t g_ncd_pool_pos = 0u;

typedef struct __attribute__((aligned(16))) NcdIrpSlot {
    uint8_t irp[IRP_SIZE_BYTES];
    uint8_t stack[SL_SIZE_BYTES];
    uint8_t sys_buf[NCD_IRP_SYSBUF_SIZE];
    uint8_t in_use;
    uint8_t pad0[15];
} NcdIrpSlot;

static NcdIrpSlot g_ncd_irp_slots[NCD_IRP_SLOTS];
static uint32_t g_ncd_irp_rr = 0u;

static uint8_t *g_ncd_fs_devices[NCD_MAX_FS_DEVICES];
static uint32_t g_ncd_fs_count = 0u;

typedef struct NcdStartIoAttr {
    uint8_t *device_object;
    uint8_t deferred_start_io;
    uint8_t non_cancelable;
    uint8_t in_start_io;
    uint8_t pad0[5];
} NcdStartIoAttr;

static NcdStartIoAttr g_ncd_startio_attrs[NCD_MAX_STARTIO_ATTRS];

static volatile uint8_t g_ncd_irql = NCD_PASSIVE_LEVEL;
static volatile int32_t g_ncd_critical_depth = 0;

/* ---------- Freestanding byte helpers (prevent external memset/memcpy emission) ---------- */

typedef uint64_t __attribute__((may_alias, aligned(1))) ncd_u64_ua;
static __attribute__((noinline)) void ncd_zero(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile ncd_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static __attribute__((noinline)) void ncd_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) { *(volatile ncd_u64_ua *)d = *(const volatile ncd_u64_ua *)s; d += 8u; s += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = *(const volatile uint8_t *)s++; n--; }
}

static int ncd_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(uint8_t)(*a) - (int)(uint8_t)(*b);
}

static NcdIrpSlot *ncd_alloc_irp_slot(void) {
    for (uint32_t i = 0u; i < NCD_IRP_SLOTS; i++) {
        uint32_t idx = (g_ncd_irp_rr + i) % NCD_IRP_SLOTS;
        if (g_ncd_irp_slots[idx].in_use == 0u) {
            g_ncd_irp_rr = (idx + 1u) % NCD_IRP_SLOTS;
            NcdIrpSlot *slot = &g_ncd_irp_slots[idx];
            ncd_zero(slot->irp, sizeof(slot->irp));
            ncd_zero(slot->stack, sizeof(slot->stack));
            slot->in_use = 1u;
            return slot;
        }
    }
    /* All slots occupied: recycle oldest slot round-robin rather than hanging. */
    uint32_t idx = g_ncd_irp_rr;
    g_ncd_irp_rr = (idx + 1u) % NCD_IRP_SLOTS;
    NcdIrpSlot *slot = &g_ncd_irp_slots[idx];
    ncd_zero(slot->irp, sizeof(slot->irp));
    ncd_zero(slot->stack, sizeof(slot->stack));
    slot->in_use = 1u;
    return slot;
}

static void ncd_init_list_head_if_empty(NcdKDeviceQueue *q) {
    if (q->device_list_head.flink == NULL || q->device_list_head.blink == NULL) {
        q->device_list_head.flink = &q->device_list_head;
        q->device_list_head.blink = &q->device_list_head;
    }
}

static void ncd_spin_acquire(uint64_t *lock) {
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        /* single-core / cooperative spin */
    }
}

static void ncd_spin_release(uint64_t *lock) {
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
}

static NcdStartIoAttr *ncd_find_or_alloc_startio_attr(uint8_t *dev, int create) {
    int free_idx = -1;
    for (uint32_t i = 0u; i < NCD_MAX_STARTIO_ATTRS; i++) {
        if (g_ncd_startio_attrs[i].device_object == dev) {
            return &g_ncd_startio_attrs[i];
        }
        if (free_idx < 0 && g_ncd_startio_attrs[i].device_object == NULL) {
            free_idx = (int)i;
        }
    }
    if (create && free_idx >= 0) {
        NcdStartIoAttr *a = &g_ncd_startio_attrs[free_idx];
        a->device_object = dev;
        a->deferred_start_io = 0u;
        a->non_cancelable = 0u;
        a->in_start_io = 0u;
        return a;
    }
    return NULL;
}

/* ---------- 1. ExAllocatePoolWithTag ---------- */

static void *ncd_ExAllocatePoolWithTag(uint32_t pool_type, size_t number_of_bytes, uint32_t tag) {
    (void)pool_type;
    size_t req = (number_of_bytes == 0u) ? 16u : number_of_bytes;
    if (req > NCD_POOL_CAPACITY) {
        return NULL;
    }
    size_t aligned = (req + 15u) & ~(size_t)15u;
    size_t need = sizeof(NcdPoolHdr) + aligned;
    if (need > NCD_POOL_CAPACITY - g_ncd_pool_pos) {
        return NULL;
    }
    NcdPoolHdr *hdr = (NcdPoolHdr *)&g_ncd_pool[g_ncd_pool_pos];
    g_ncd_pool_pos += need;
    hdr->size = (uint64_t)number_of_bytes;
    hdr->tag = tag;
    hdr->magic = NCD_POOL_MAGIC;
    void *user = (void *)(hdr + 1);
    ncd_zero(user, aligned);
    return user;
}

/* ---------- 2. KfRaiseIrql / KeLowerIrql ---------- */

static uint8_t ncd_KfRaiseIrql(uint8_t new_irql) {
    uint8_t old = __atomic_load_n(&g_ncd_irql, __ATOMIC_RELAXED);
    if (new_irql > old) {
        __atomic_store_n(&g_ncd_irql, new_irql, __ATOMIC_SEQ_CST);
    }
    return old;
}

static void ncd_KeLowerIrql(uint8_t new_irql) {
    __atomic_store_n(&g_ncd_irql, new_irql, __ATOMIC_RELEASE);
}

/* ---------- 3. KeEnterCriticalRegion / KeLeaveCriticalRegion ---------- */

static void ncd_KeEnterCriticalRegion(void) {
    __atomic_add_fetch(&g_ncd_critical_depth, 1, __ATOMIC_ACQUIRE);
}

static void ncd_KeLeaveCriticalRegion(void) {
    int32_t cur = __atomic_load_n(&g_ncd_critical_depth, __ATOMIC_RELAXED);
    if (cur > 0) {
        __atomic_sub_fetch(&g_ncd_critical_depth, 1, __ATOMIC_RELEASE);
    }
}

/* ---------- 4. KeWaitForSingleObject ---------- */

static int32_t ncd_KeWaitForSingleObject(
    void *object,
    uint32_t wait_reason,
    int8_t wait_mode,
    uint8_t alertable,
    const int64_t *timeout
) {
    (void)wait_reason;
    (void)wait_mode;
    (void)alertable;
    if (!object) {
        return NCD_STATUS_INVALID_PARAMETER;
    }
    NcdKEvent *ev = (NcdKEvent *)object;
    int32_t state = __atomic_load_n(&ev->signal_state, __ATOMIC_ACQUIRE);
    if (state > 0) {
        if (ev->type == NCD_EVENT_SYNCHRONIZATION) {
            __atomic_store_n(&ev->signal_state, 0, __ATOMIC_RELEASE);
        }
        return NCD_STATUS_SUCCESS;
    }
    if (timeout && *timeout == 0) {
        return NCD_STATUS_TIMEOUT;
    }
    return NCD_STATUS_TIMEOUT;
}

/* ---------- 5. IoRegisterFileSystem / IoUnregisterFileSystem ---------- */

static void ncd_IoRegisterFileSystem(uint8_t *device_object) {
    if (!device_object) {
        return;
    }
    for (uint32_t i = 0u; i < g_ncd_fs_count; i++) {
        if (g_ncd_fs_devices[i] == device_object) {
            return;
        }
    }
    if (g_ncd_fs_count >= NCD_MAX_FS_DEVICES) {
        return;
    }
    /* Match NT semantics: newly registered FS devices prepend at the front. */
    for (uint32_t i = g_ncd_fs_count; i > 0u; i--) {
        g_ncd_fs_devices[i] = g_ncd_fs_devices[i - 1u];
    }
    g_ncd_fs_devices[0] = device_object;
    g_ncd_fs_count += 1u;
    *(int32_t *)(device_object + DEV_OFF_REF_COUNT) += 1;
}

static void ncd_IoUnregisterFileSystem(uint8_t *device_object) {
    if (!device_object) {
        return;
    }
    for (uint32_t i = 0u; i < g_ncd_fs_count; i++) {
        if (g_ncd_fs_devices[i] == device_object) {
            for (uint32_t j = i; j + 1u < g_ncd_fs_count; j++) {
                g_ncd_fs_devices[j] = g_ncd_fs_devices[j + 1u];
            }
            g_ncd_fs_count -= 1u;
            g_ncd_fs_devices[g_ncd_fs_count] = NULL;
            int32_t *rc = (int32_t *)(device_object + DEV_OFF_REF_COUNT);
            if (*rc > 0) {
                *rc -= 1;
            }
            return;
        }
    }
}

/* ---------- 6. IoBuildDeviceIoControlRequest / IoBuildSynchronousFsdRequest / IofCallDriver ---------- */

static uint8_t *ncd_IoBuildDeviceIoControlRequest(
    uint32_t io_control_code,
    uint8_t *device_object,
    void *input_buffer,
    uint32_t input_buffer_length,
    void *output_buffer,
    uint32_t output_buffer_length,
    uint8_t internal_device_io_control,
    void *event,
    NcdIoStatusBlock *io_status_block
) {
    if (!device_object) {
        return NULL;
    }
    NcdIrpSlot *slot = ncd_alloc_irp_slot();
    uint8_t *irp = slot->irp;
    uint8_t *sl = slot->stack;

    int8_t stack_sz = *(int8_t *)(device_object + DEV_OFF_STACK_SIZE);
    if (stack_sz <= 0) {
        stack_sz = 1;
    }
    *(int16_t *)(irp + IRP_OFF_TYPE) = NCD_IO_TYPE_IRP;
    *(uint16_t *)(irp + IRP_OFF_SIZE) = (uint16_t)IRP_SIZE_BYTES;
    *(int8_t *)(irp + IRP_OFF_STACK_COUNT) = stack_sz;
    *(int8_t *)(irp + IRP_OFF_CURRENT_LOC) = 1;
    *(int32_t *)(irp + IRP_OFF_IO_STATUS) = NCD_STATUS_PENDING;
    *(uint64_t *)(irp + IRP_OFF_IO_STATUS + 8u) = 0u;
    *(void **)(irp + IRP_OFF_USER_IOSB) = (void *)io_status_block;
    *(void **)(irp + IRP_OFF_USER_EVENT) = event;
    *(uint8_t **)(irp + IRP_OFF_TAIL_CUR_SL) = sl;

    sl[SL_OFF_MAJOR_FN] = internal_device_io_control
        ? NCD_IRP_MJ_INTERNAL_DEVICE_CONTROL
        : NCD_IRP_MJ_DEVICE_CONTROL;
    *(uint32_t *)(sl + SL_OFF_PARAM_0) = output_buffer_length;
    *(uint32_t *)(sl + SL_OFF_PARAM_1) = input_buffer_length;
    *(uint32_t *)(sl + SL_OFF_PARAM_2) = io_control_code;
    *(uint8_t **)(sl + SL_OFF_DEVICE_OBJECT) = device_object;

    uint32_t method = io_control_code & 3u;
    if (method == 0u) {
        /* METHOD_BUFFERED */
        if (input_buffer && input_buffer_length > 0u) {
            size_t cp = (input_buffer_length <= NCD_IRP_SYSBUF_SIZE)
                ? (size_t)input_buffer_length
                : (size_t)NCD_IRP_SYSBUF_SIZE;
            ncd_copy(slot->sys_buf, input_buffer, cp);
            *(void **)(irp + IRP_OFF_ASSOC_SYS_BUF) = (void *)slot->sys_buf;
        } else if (output_buffer_length > 0u) {
            ncd_zero(slot->sys_buf,
                     (output_buffer_length <= NCD_IRP_SYSBUF_SIZE)
                         ? (size_t)output_buffer_length
                         : (size_t)NCD_IRP_SYSBUF_SIZE);
            *(void **)(irp + IRP_OFF_ASSOC_SYS_BUF) = (void *)slot->sys_buf;
        }
        *(void **)(irp + IRP_OFF_USER_BUFFER) = output_buffer;
    } else if (method == 3u) {
        /* METHOD_NEITHER */
        *(void **)(sl + SL_OFF_PARAM_3) = input_buffer;
        *(void **)(irp + IRP_OFF_USER_BUFFER) = output_buffer;
    } else {
        /* METHOD_IN_DIRECT / METHOD_OUT_DIRECT */
        *(void **)(irp + IRP_OFF_ASSOC_SYS_BUF) = input_buffer;
        *(void **)(irp + IRP_OFF_USER_BUFFER) = output_buffer;
    }

    return irp;
}

static uint8_t *ncd_IoBuildSynchronousFsdRequest(
    uint32_t major_function,
    uint8_t *device_object,
    void *buffer,
    uint32_t length,
    const int64_t *starting_offset,
    void *event,
    NcdIoStatusBlock *io_status_block
) {
    if (!device_object || major_function > NCD_IRP_MJ_MAXIMUM_FUNCTION) {
        return NULL;
    }
    NcdIrpSlot *slot = ncd_alloc_irp_slot();
    uint8_t *irp = slot->irp;
    uint8_t *sl = slot->stack;

    int8_t stack_sz = *(int8_t *)(device_object + DEV_OFF_STACK_SIZE);
    if (stack_sz <= 0) {
        stack_sz = 1;
    }
    *(int16_t *)(irp + IRP_OFF_TYPE) = NCD_IO_TYPE_IRP;
    *(uint16_t *)(irp + IRP_OFF_SIZE) = (uint16_t)IRP_SIZE_BYTES;
    *(int8_t *)(irp + IRP_OFF_STACK_COUNT) = stack_sz;
    *(int8_t *)(irp + IRP_OFF_CURRENT_LOC) = 1;
    *(int32_t *)(irp + IRP_OFF_IO_STATUS) = NCD_STATUS_PENDING;
    *(uint64_t *)(irp + IRP_OFF_IO_STATUS + 8u) = 0u;
    *(void **)(irp + IRP_OFF_USER_IOSB) = (void *)io_status_block;
    *(void **)(irp + IRP_OFF_USER_EVENT) = event;
    *(void **)(irp + IRP_OFF_ASSOC_SYS_BUF) = buffer;
    *(void **)(irp + IRP_OFF_USER_BUFFER) = buffer;
    *(uint8_t **)(irp + IRP_OFF_TAIL_CUR_SL) = sl;

    sl[SL_OFF_MAJOR_FN] = (uint8_t)major_function;
    *(uint8_t **)(sl + SL_OFF_DEVICE_OBJECT) = device_object;
    if (major_function == NCD_IRP_MJ_READ || major_function == NCD_IRP_MJ_WRITE) {
        *(uint32_t *)(sl + SL_OFF_PARAM_0) = length;
        *(uint32_t *)(sl + SL_OFF_PARAM_1) = 0u;
        *(int64_t *)(sl + SL_OFF_PARAM_2) = starting_offset ? *starting_offset : 0;
    }

    return irp;
}

static int32_t ncd_IofCallDriver(uint8_t *device_object, uint8_t *irp) {
    if (!device_object || !irp) {
        return NCD_STATUS_INVALID_PARAMETER;
    }
    uint8_t *sl = *(uint8_t **)(irp + IRP_OFF_TAIL_CUR_SL);
    if (!sl) {
        *(int32_t *)(irp + IRP_OFF_IO_STATUS) = NCD_STATUS_INVALID_PARAMETER;
        return NCD_STATUS_INVALID_PARAMETER;
    }
    uint8_t major = sl[SL_OFF_MAJOR_FN];
    if (major > NCD_IRP_MJ_MAXIMUM_FUNCTION) {
        *(int32_t *)(irp + IRP_OFF_IO_STATUS) = NCD_STATUS_INVALID_DEVICE_REQUEST;
        return NCD_STATUS_INVALID_DEVICE_REQUEST;
    }
    *(uint8_t **)(sl + SL_OFF_DEVICE_OBJECT) = device_object;
    uint8_t *drv = *(uint8_t **)(device_object + DEV_OFF_DRIVER_OBJECT);
    if (!drv) {
        *(int32_t *)(irp + IRP_OFF_IO_STATUS) = NCD_STATUS_INVALID_DEVICE_REQUEST;
        return NCD_STATUS_INVALID_DEVICE_REQUEST;
    }
    NcdDispatchFn fn = *(NcdDispatchFn *)(drv + DRV_OFF_MAJOR_FUNCTION + (size_t)major * 8u);
    if (!fn) {
        *(int32_t *)(irp + IRP_OFF_IO_STATUS) = NCD_STATUS_INVALID_DEVICE_REQUEST;
        return NCD_STATUS_INVALID_DEVICE_REQUEST;
    }
    return fn((void *)device_object, (void *)irp);
}

/* ---------- 7. IO_CSQ (IoCsqInitialize / IoCsqInsertIrp / IoCsqRemoveNextIrp) ---------- */

static void ncd_csq_cancel_routine(void *device_object, void *irp_v) {
    (void)device_object;
    uint8_t *irp = (uint8_t *)irp_v;
    if (!irp) {
        return;
    }
    void *drv_ctx = *(void **)(irp + IRP_OFF_TAIL_DRV_CTX_3);
    if (!drv_ctx) {
        return;
    }
    uint32_t tag = *(uint32_t *)drv_ctx;
    NcdIoCsq *csq = NULL;
    NcdIoCsqIrpContext *ctx = NULL;
    if (tag == NCD_IO_TYPE_CSQ_IRP_CONTEXT) {
        ctx = (NcdIoCsqIrpContext *)drv_ctx;
        csq = ctx->csq;
    } else if (tag == NCD_IO_TYPE_CSQ) {
        csq = (NcdIoCsq *)drv_ctx;
    }
    if (!csq) {
        return;
    }
    uint8_t irql = irp[IRP_OFF_CANCEL_IRQL];
    csq->csq_acquire_lock(csq, &irql);
    csq->csq_remove_irp(csq, irp);
    *(void **)(irp + IRP_OFF_TAIL_DRV_CTX_3) = NULL;
    if (ctx) {
        ctx->irp = NULL;
    }
    csq->csq_release_lock(csq, irql);
    csq->csq_complete_canceled_irp(csq, irp);
}

static int32_t ncd_IoCsqInitialize(
    NcdIoCsq *csq,
    NcdCsqInsertIrpFn csq_insert_irp,
    NcdCsqRemoveIrpFn csq_remove_irp,
    NcdCsqPeekNextIrpFn csq_peek_next_irp,
    NcdCsqAcquireLockFn csq_acquire_lock,
    NcdCsqReleaseLockFn csq_release_lock,
    NcdCsqCompleteCanceledIrpFn csq_complete_canceled_irp
) {
    if (!csq || !csq_insert_irp || !csq_remove_irp || !csq_peek_next_irp ||
        !csq_acquire_lock || !csq_release_lock || !csq_complete_canceled_irp) {
        return NCD_STATUS_INVALID_PARAMETER;
    }
    csq->type = NCD_IO_TYPE_CSQ;
    csq->pad0 = 0u;
    csq->csq_insert_irp = csq_insert_irp;
    csq->csq_remove_irp = csq_remove_irp;
    csq->csq_peek_next_irp = csq_peek_next_irp;
    csq->csq_acquire_lock = csq_acquire_lock;
    csq->csq_release_lock = csq_release_lock;
    csq->csq_complete_canceled_irp = csq_complete_canceled_irp;
    csq->reserve_pointer = NULL;
    return NCD_STATUS_SUCCESS;
}

static void ncd_IoCsqInsertIrp(NcdIoCsq *csq, uint8_t *irp, NcdIoCsqIrpContext *context) {
    if (!csq || !irp || csq->type != NCD_IO_TYPE_CSQ) {
        return;
    }
    uint8_t irql = NCD_PASSIVE_LEVEL;
    csq->csq_acquire_lock(csq, &irql);
    if (context) {
        context->type = NCD_IO_TYPE_CSQ_IRP_CONTEXT;
        context->pad0 = 0u;
        context->irp = irp;
        context->csq = csq;
        *(NcdIoCsqIrpContext **)(irp + IRP_OFF_TAIL_DRV_CTX_3) = context;
    } else {
        *(void **)(irp + IRP_OFF_TAIL_DRV_CTX_3) = (void *)csq;
    }
    csq->csq_insert_irp(csq, irp);
    void **cancel_slot = (void **)(irp + IRP_OFF_CANCEL_ROUTINE);
    __atomic_store_n(cancel_slot, (void *)ncd_csq_cancel_routine, __ATOMIC_RELEASE);

    if (irp[IRP_OFF_CANCEL] != 0u) {
        void *prev = __atomic_exchange_n(cancel_slot, NULL, __ATOMIC_ACQ_REL);
        if (prev != NULL) {
            csq->csq_remove_irp(csq, irp);
            *(void **)(irp + IRP_OFF_TAIL_DRV_CTX_3) = NULL;
            if (context) {
                context->irp = NULL;
            }
            csq->csq_release_lock(csq, irql);
            csq->csq_complete_canceled_irp(csq, irp);
            return;
        }
    }
    csq->csq_release_lock(csq, irql);
}

static uint8_t *ncd_IoCsqRemoveNextIrp(NcdIoCsq *csq, void *peek_context) {
    if (!csq || csq->type != NCD_IO_TYPE_CSQ) {
        return NULL;
    }
    uint8_t irql = NCD_PASSIVE_LEVEL;
    uint8_t *prev = NULL;
    csq->csq_acquire_lock(csq, &irql);
    for (;;) {
        uint8_t *irp = csq->csq_peek_next_irp(csq, prev, peek_context);
        if (!irp) {
            csq->csq_release_lock(csq, irql);
            return NULL;
        }
        void **cancel_slot = (void **)(irp + IRP_OFF_CANCEL_ROUTINE);
        void *prev_cancel = __atomic_exchange_n(cancel_slot, NULL, __ATOMIC_ACQ_REL);
        if (prev_cancel == NULL) {
            prev = irp;
            continue;
        }
        csq->csq_remove_irp(csq, irp);
        void *drv_ctx = *(void **)(irp + IRP_OFF_TAIL_DRV_CTX_3);
        if (drv_ctx && drv_ctx != (void *)csq) {
            NcdIoCsqIrpContext *ctx = (NcdIoCsqIrpContext *)drv_ctx;
            if (ctx->type == NCD_IO_TYPE_CSQ_IRP_CONTEXT) {
                ctx->irp = NULL;
            }
        }
        *(void **)(irp + IRP_OFF_TAIL_DRV_CTX_3) = NULL;
        csq->csq_release_lock(csq, irql);
        return irp;
    }
}

/* ---------- 8. KDEVICE_QUEUE & StartIo ---------- */

static NcdKDeviceQueueEntry *ncd_KeRemoveDeviceQueue(NcdKDeviceQueue *queue) {
    if (!queue) {
        return NULL;
    }
    ncd_init_list_head_if_empty(queue);
    NcdListEntry *head = &queue->device_list_head;
    if (head->flink == head) {
        queue->busy = 0u;
        return NULL;
    }
    NcdListEntry *node = head->flink;
    NcdListEntry *next = node->flink;
    head->flink = next;
    next->blink = head;
    node->flink = node;
    node->blink = node;
    NcdKDeviceQueueEntry *entry = (NcdKDeviceQueueEntry *)node;
    entry->inserted = 0u;
    return entry;
}

static uint8_t ncd_KeRemoveEntryDeviceQueue(
    NcdKDeviceQueue *queue,
    NcdKDeviceQueueEntry *entry
) {
    if (!queue || !entry || entry->inserted == 0u) {
        return 0u;
    }
    NcdListEntry *node = &entry->device_list_entry;
    NcdListEntry *prev = node->blink;
    NcdListEntry *next = node->flink;
    if (prev && next) {
        prev->flink = next;
        next->blink = prev;
    }
    node->flink = node;
    node->blink = node;
    entry->inserted = 0u;
    return 1u;
}

static void ncd_insert_queue_entry_locked(
    NcdKDeviceQueue *queue,
    NcdKDeviceQueueEntry *entry,
    const uint32_t *sort_key
) {
    ncd_init_list_head_if_empty(queue);
    NcdListEntry *head = &queue->device_list_head;
    NcdListEntry *node = &entry->device_list_entry;
    if (sort_key) {
        uint32_t key = *sort_key;
        entry->sort_key = key;
        NcdListEntry *cur = head->blink;
        while (cur != head) {
            NcdKDeviceQueueEntry *cur_e = (NcdKDeviceQueueEntry *)cur;
            if (cur_e->sort_key <= key) {
                break;
            }
            cur = cur->blink;
        }
        NcdListEntry *after = cur->flink;
        node->flink = after;
        node->blink = cur;
        cur->flink = node;
        after->blink = node;
    } else {
        entry->sort_key = 0u;
        NcdListEntry *tail = head->blink;
        node->flink = head;
        node->blink = tail;
        tail->flink = node;
        head->blink = node;
    }
    entry->inserted = 1u;
}

static void ncd_IoSetStartIoAttributes(
    uint8_t *device_object,
    uint8_t deferred_start_io,
    uint8_t non_cancelable
) {
    if (!device_object) {
        return;
    }
    NcdStartIoAttr *attr = ncd_find_or_alloc_startio_attr(device_object, 1);
    if (!attr) {
        return;
    }
    attr->deferred_start_io = (deferred_start_io != 0u) ? 1u : 0u;
    attr->non_cancelable = (non_cancelable != 0u) ? 1u : 0u;
}

static void ncd_invoke_start_io(uint8_t *device_object, uint8_t *irp) {
    uint8_t *drv = *(uint8_t **)(device_object + DEV_OFF_DRIVER_OBJECT);
    if (!drv) {
        return;
    }
    NcdStartIoFn start_io = *(NcdStartIoFn *)(drv + DRV_OFF_START_IO);
    if (!start_io) {
        return;
    }
    NcdStartIoAttr *attr = ncd_find_or_alloc_startio_attr(device_object, 0);
    if (attr) {
        attr->in_start_io = 1u;
    }
    start_io((void *)device_object, (void *)irp);
    if (attr) {
        attr->in_start_io = 0u;
    }
}

static void ncd_IoStartPacket(
    uint8_t *device_object,
    uint8_t *irp,
    const uint32_t *key,
    NcdCancelFn cancel_function
) {
    if (!device_object || !irp) {
        return;
    }
    NcdKDeviceQueue *q = (NcdKDeviceQueue *)(device_object + DEV_OFF_DEVICE_QUEUE);
    uint8_t old_irql = ncd_KfRaiseIrql(NCD_DISPATCH_LEVEL);
    ncd_spin_acquire(&q->lock);
    ncd_init_list_head_if_empty(q);

    NcdStartIoAttr *attr = ncd_find_or_alloc_startio_attr(device_object, 0);
    uint8_t non_cancel = (attr && attr->non_cancelable != 0u) ? 1u : 0u;
    void **cancel_slot = (void **)(irp + IRP_OFF_CANCEL_ROUTINE);
    if (!non_cancel && cancel_function) {
        __atomic_store_n(cancel_slot, (void *)cancel_function, __ATOMIC_RELEASE);
        if (irp[IRP_OFF_CANCEL] != 0u) {
            void *prev = __atomic_exchange_n(cancel_slot, NULL, __ATOMIC_ACQ_REL);
            if (prev != NULL) {
                irp[IRP_OFF_CANCEL_IRQL] = old_irql;
                ncd_spin_release(&q->lock);
                cancel_function((void *)device_object, (void *)irp);
                ncd_KeLowerIrql(old_irql);
                return;
            }
        }
    }

    if (q->busy == 0u) {
        q->busy = 1u;
        *(uint8_t **)(device_object + DEV_OFF_CURRENT_IRP) = irp;
        ncd_spin_release(&q->lock);
        ncd_invoke_start_io(device_object, irp);
        ncd_KeLowerIrql(old_irql);
    } else {
        NcdKDeviceQueueEntry *entry = (NcdKDeviceQueueEntry *)(irp + IRP_OFF_TAIL_DEV_Q_ENTRY);
        ncd_insert_queue_entry_locked(q, entry, key);
        ncd_spin_release(&q->lock);
        ncd_KeLowerIrql(old_irql);
    }
}

static void ncd_IoStartNextPacket(uint8_t *device_object, uint8_t cancelable) {
    if (!device_object) {
        return;
    }
    NcdKDeviceQueue *q = (NcdKDeviceQueue *)(device_object + DEV_OFF_DEVICE_QUEUE);
    uint8_t old_irql = ncd_KfRaiseIrql(NCD_DISPATCH_LEVEL);
    ncd_spin_acquire(&q->lock);
    *(uint8_t **)(device_object + DEV_OFF_CURRENT_IRP) = NULL;

    NcdKDeviceQueueEntry *entry = ncd_KeRemoveDeviceQueue(q);
    if (!entry) {
        ncd_spin_release(&q->lock);
        ncd_KeLowerIrql(old_irql);
        return;
    }
    uint8_t *next_irp = ((uint8_t *)entry) - IRP_OFF_TAIL_DEV_Q_ENTRY;
    if (cancelable) {
        __atomic_store_n((void **)(next_irp + IRP_OFF_CANCEL_ROUTINE), NULL, __ATOMIC_RELEASE);
    }
    *(uint8_t **)(device_object + DEV_OFF_CURRENT_IRP) = next_irp;
    ncd_spin_release(&q->lock);
    ncd_invoke_start_io(device_object, next_irp);
    ncd_KeLowerIrql(old_irql);
}

/* ---------- Sorted O(log2 19) lookup table ---------- */

const NorthCoreShimEntry g_north_core_driver_shims[] = {
    { "ExAllocatePoolWithTag",         (void *)ncd_ExAllocatePoolWithTag },
    { "IoBuildDeviceIoControlRequest", (void *)ncd_IoBuildDeviceIoControlRequest },
    { "IoBuildSynchronousFsdRequest",  (void *)ncd_IoBuildSynchronousFsdRequest },
    { "IoCsqInitialize",               (void *)ncd_IoCsqInitialize },
    { "IoCsqInsertIrp",                (void *)ncd_IoCsqInsertIrp },
    { "IoCsqRemoveNextIrp",            (void *)ncd_IoCsqRemoveNextIrp },
    { "IoRegisterFileSystem",          (void *)ncd_IoRegisterFileSystem },
    { "IoSetStartIoAttributes",        (void *)ncd_IoSetStartIoAttributes },
    { "IoStartNextPacket",             (void *)ncd_IoStartNextPacket },
    { "IoStartPacket",                 (void *)ncd_IoStartPacket },
    { "IoUnregisterFileSystem",        (void *)ncd_IoUnregisterFileSystem },
    { "IofCallDriver",                 (void *)ncd_IofCallDriver },
    { "KeEnterCriticalRegion",         (void *)ncd_KeEnterCriticalRegion },
    { "KeLeaveCriticalRegion",         (void *)ncd_KeLeaveCriticalRegion },
    { "KeLowerIrql",                   (void *)ncd_KeLowerIrql },
    { "KeRemoveDeviceQueue",           (void *)ncd_KeRemoveDeviceQueue },
    { "KeRemoveEntryDeviceQueue",      (void *)ncd_KeRemoveEntryDeviceQueue },
    { "KeWaitForSingleObject",         (void *)ncd_KeWaitForSingleObject },
    { "KfRaiseIrql",                   (void *)ncd_KfRaiseIrql }
};

uint32_t north_core_driver_shim_count(void) {
    return (uint32_t)(sizeof(g_north_core_driver_shims) / sizeof(g_north_core_driver_shims[0]));
}

void *north_find_core_driver_shim(const char *name) {
    if (!name) {
        return NULL;
    }
    int lo = 0;
    int hi = (int)(sizeof(g_north_core_driver_shims) / sizeof(g_north_core_driver_shims[0])) - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) / 2);
        int cmp = ncd_strcmp(name, g_north_core_driver_shims[mid].name);
        if (cmp == 0) {
            return g_north_core_driver_shims[mid].fn;
        }
        if (cmp < 0) {
            hi = mid - 1;
        } else {
            lo = mid + 1;
        }
    }
    return NULL;
}
