/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Freestanding WDK x64 ntoskrnl.exe import thunks (28 real MS x64 ABI thunks)
 * + live PE32+ .sys driver loader & executor for PROJECTNORTH QEMU verification.
 * Zero OS/CRT dependencies; compiled with -ffreestanding -mno-red-zone -mno-sse -mno-avx.
 */
#include "north_rt.h"
#include "gen_export_index.h"

extern size_t north_gen_shim_count(void);
extern void *north_find_gen_shim(const char *name);
extern uint32_t north_core_driver_shim_count(void);
extern void *north_find_core_driver_shim(const char *name);
extern uint32_t north_wave1_driver_shim_count(void);
extern void *north_find_wave1_driver_shim(const char *name);
extern uint32_t north_wave2_shim_count(void);
extern void *north_find_wave2_shim(const char *name);
extern uint32_t north_wave3_shim_count(void);
extern void *north_find_wave3_shim(const char *name);
extern uint32_t north_wave4_shim_count(void);
extern void *north_find_wave4_shim(const char *name);
extern uint32_t north_wave5_shim_count(void);
extern void *north_find_wave5_shim(const char *name);
extern uint32_t north_wave6_shim_count(void);
extern void *north_find_wave6_shim(const char *name);
extern size_t north_wave7_shim_count(void);
extern void *north_find_wave7_shim(const char *name);
extern uint32_t north_wave8_shim_count(void);
extern void *north_find_wave8_shim(const char *name);
extern size_t north_wave9_shim_count(void);
extern void *north_find_wave9_shim(const char *name);
extern size_t north_wave10_shim_count(void);
extern void *north_find_wave10_shim(const char *name);
extern uint32_t north_gen_bulk_shim_count(void);
extern void *north_find_gen_bulk_shim(const char *name);
typedef struct NorthAutospecEntry {
    const char *name;
    uint64_t addr;
    const char *target;
    uint8_t kind;
} NorthAutospecEntry;
extern uint32_t north_autospec_bulk_count(void);
extern const NorthAutospecEntry *north_find_autospec_bulk(const char *name);
extern uint32_t north_flex_tiny_shim_count(void);
extern uint64_t north_find_flex_tiny_shim(const char *name);
extern void north_chkstk_probe(void);

/* ---------- WDK x64 ABI structures (minimal exact offsets) ---------- */

typedef struct WdkUnicodeString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    uint16_t *buffer;
} WdkUnicodeString;

typedef int32_t (*WdmDriverEntryFn)(void *driver_object, void *registry_path);
typedef int32_t (*WdmDispatchFn)(void *device_object, void *irp);
typedef void (*WdmUnloadFn)(void *driver_object);

/* DRIVER_OBJECT (336 B = 0x150): DeviceObject @ +0x08, DriverStart @ +0x18, DriverSize @ +0x20, DriverExtension @ +0x30, DriverUnload @ +0x68, MajorFunction[28] @ +0x70 */
static uint8_t g_drv_obj[0x150] __attribute__((aligned(16)));
/* DRIVER_EXTENSION (96 B = 0x60): DriverObject @ +0x00, AddDevice @ +0x08, ServiceKeyName @ +0x18 */
static uint8_t g_drv_ext[0x60] __attribute__((aligned(16)));
/* DEVICE_OBJECT (336 B = 0x150): Type @ +0x00, Size @ +0x02, DriverObject @ +0x08, DeviceExtension @ +0x40, DeviceType @ +0x48 */
static uint8_t g_dev_obj[0x150] __attribute__((aligned(16)));
/* Dedicated zeroed DeviceExtension backing IoCreateDevice (avoids perturbing g_wdm_pool counters). */
static uint8_t g_dev_ext[4096] __attribute__((aligned(16)));
/* IRP (208 B = 0xD0): IoStatus.Status @ +0x30 (i32), IoStatus.Information @ +0x38 (u64) */
static uint8_t g_irp[0xD0] __attribute__((aligned(16)));
static WdkUnicodeString g_reg_path;
static uint16_t g_reg_path_chars[] = {
    '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'N', 'o', 'r', 't', 'h', 'T', 'e', 's', 't', 0
};

/* Three 64 KiB 4 KiB-aligned .bss executable arenas for live synthetic PE32+ .sys images */
static uint8_t g_drv_arena[65536] __attribute__((aligned(4096)));
static uint8_t g_drv_arena2[65536] __attribute__((aligned(4096)));
static uint8_t g_drv_arena3[65536] __attribute__((aligned(4096)));
/* 256 KiB 4 KiB-aligned .bss executable arena for live real unmodified .sys DriverEntry execution */
static uint8_t g_real_drv_arena[262144] __attribute__((aligned(4096)));
/* 512 KiB static .bss buffer for raw .sys bytes read via live AHCI DMA */
static uint8_t g_sys_raw_buf[524288] __attribute__((aligned(16)));
/* 32 KiB static .bss pool backing ExAllocatePool2 / ExFreePoolWithTag */
static uint8_t g_wdm_pool[32768] __attribute__((aligned(16)));
static size_t g_wdm_pool_pos = 0;

typedef struct __attribute__((aligned(16))) WdmPoolHdr {
    uint64_t size;
    uint32_t tag;
    uint32_t magic;
} WdmPoolHdr;

#define WDM_POOL_MAGIC 0x57444D50u /* "WDMP" */

static volatile uint64_t g_wdm_create_count = 0;
static volatile uint64_t g_wdm_delete_count = 0;
static volatile uint64_t g_wdm_complete_count = 0;
static volatile uint64_t g_wdm_pool_alloc_count = 0;
static volatile uint64_t g_wdm_pool_free_count = 0;
static volatile uint64_t g_wdm_pool_bad_free = 0;
static volatile uint64_t g_wdm_spin_locks = 0;
static volatile uint64_t g_wdm_event_sets = 0;
static volatile uint64_t g_wdm_mutex_ops = 0;
static volatile uint64_t g_wdm_page_lock_depth = 0;
static volatile uint64_t g_wdm_sec_applied = 0;
static volatile uint64_t g_wdm_cancel_locks = 0;
static volatile uint8_t g_wdm_cancel_locked = 0;
static volatile uint64_t g_wdm_page_entire_count = 0;
static volatile uint32_t g_wdm_last_dev_type = 0;
static volatile uint16_t g_wdm_last_dev_name_len = 0;
static uint8_t g_wdm_page_lock_token = 1u;

uint64_t hal_sys_raw_buf_ptr(void) {
    return (uint64_t)(uintptr_t)&g_sys_raw_buf[0];
}

uint64_t hal_sys_raw_buf_size(void) {
    return (uint64_t)sizeof(g_sys_raw_buf);
}

uint64_t hal_wdm_thunk_count(void) {
    return 28u;
}

uint64_t hal_wdm_total_c_exports(void) {
    static const char *const k_core[] = {
        "RtlInitUnicodeString", "IoCreateDevice", "IoDeleteDevice", "IofCompleteRequest",
        "KeInitializeSpinLock", "KeAcquireSpinLockRaiseToDpc", "KeReleaseSpinLock",
        "KeInitializeEvent", "KeSetEvent", "ExAcquireFastMutex", "ExReleaseFastMutex",
        "ExAllocatePool2", "ExFreePoolWithTag", "RtlCreateSecurityDescriptor",
        "MmLockPagableDataSection", "MmUnlockPagableImageSection",
        "RtlLengthSid", "RtlCreateAcl", "RtlAddAccessAllowedAce",
        "RtlSetDaclSecurityDescriptor", "ObSetSecurityObjectByPointer",
        "IoAcquireCancelSpinLock", "IoReleaseCancelSpinLock",
        "IoGetRequestorSessionId", "KeResetEvent", "KeReadStateEvent",
        "MmPageEntireDriver", "ExInitializeFastMutex"
    };
    /* Sanity-check O(log2 3361) export index integration. */
    if (north_find_export("IoCreateDevice") < 0) {
        return 0u;
    }
    uint64_t total = (uint64_t)north_gen_shim_count()
                   + (uint64_t)north_core_driver_shim_count()
                   + (uint64_t)north_wave1_driver_shim_count()
                   + (uint64_t)north_wave2_shim_count()
                   + (uint64_t)north_wave3_shim_count()
                   + (uint64_t)north_wave4_shim_count()
                   + (uint64_t)north_wave5_shim_count()
                   + (uint64_t)north_wave6_shim_count()
                   + (uint64_t)north_wave7_shim_count()
                   + (uint64_t)north_wave8_shim_count()
                   + (uint64_t)north_wave9_shim_count()
                   + (uint64_t)north_wave10_shim_count()
                   + (uint64_t)north_gen_bulk_shim_count()
                   + (uint64_t)north_autospec_bulk_count()
                   + (uint64_t)north_flex_tiny_shim_count();
    /* Deduplicate known cross-module overlaps honestly via live table lookup. */
    static const char *const k_as_overlaps[] = {
        "IoReadOperationCount", "IoReadTransferCount",
        "IoWriteOperationCount", "IoWriteTransferCount"
    };
    for (size_t i = 0; i < sizeof(k_as_overlaps) / sizeof(k_as_overlaps[0]); i++) {
        if (north_find_gen_bulk_shim(k_as_overlaps[i]) != NULL
         && north_find_autospec_bulk(k_as_overlaps[i]) != NULL) {
            total -= 1u;
        }
    }
    for (size_t i = 0; i < sizeof(k_core) / sizeof(k_core[0]); i++) {
        if (north_find_gen_shim(k_core[i]) == NULL
         && north_find_core_driver_shim(k_core[i]) == NULL
         && north_find_wave1_driver_shim(k_core[i]) == NULL
         && north_find_wave2_shim(k_core[i]) == NULL
         && north_find_wave3_shim(k_core[i]) == NULL
         && north_find_wave4_shim(k_core[i]) == NULL
         && north_find_wave5_shim(k_core[i]) == NULL
         && north_find_wave6_shim(k_core[i]) == NULL
         && north_find_wave7_shim(k_core[i]) == NULL
         && north_find_wave8_shim(k_core[i]) == NULL
         && north_find_wave9_shim(k_core[i]) == NULL
         && north_find_wave10_shim(k_core[i]) == NULL
         && north_find_gen_bulk_shim(k_core[i]) == NULL
         && north_find_autospec_bulk(k_core[i]) == NULL
         && north_find_flex_tiny_shim(k_core[i]) == 0u) {
            total += 1u;
        }
    }
    return total;
}

/* ---------- 28 Real compiled MS x64 ABI ntoskrnl.exe export thunks ---------- */

static void nt_thunk_RtlInitUnicodeString(WdkUnicodeString *dest, uint16_t *src) {
    if (!dest) return;
    if (!src) {
        dest->length = 0u;
        dest->maximum_length = 0u;
        dest->pad0 = 0u;
        dest->buffer = NULL;
        return;
    }
    uint32_t n = 0u;
    while (n < 256u && src[n] != 0u) n++;
    dest->length = (uint16_t)(n * 2u);
    dest->maximum_length = (uint16_t)((n + 1u) * 2u);
    dest->pad0 = 0u;
    dest->buffer = src;
}

static int32_t nt_thunk_IoCreateDevice(
    void *driver_object,
    uint32_t device_extension_size,
    WdkUnicodeString *device_name,
    uint32_t device_type,
    uint32_t device_characteristics,
    uint8_t exclusive,
    void **out_device_object
) {
    (void)device_extension_size;
    (void)device_characteristics;
    (void)exclusive;
    if (!driver_object || !out_device_object) {
        return (int32_t)0xC000000Du;
    }
    if (device_extension_size > sizeof(g_dev_ext)) {
        return (int32_t)0xC000009Au; /* STATUS_INSUFFICIENT_RESOURCES */
    }
    memset(g_dev_obj, 0, sizeof(g_dev_obj));
    if (device_extension_size > 0u) {
        memset(g_dev_ext, 0, device_extension_size);
    }
    *(int16_t *)(g_dev_obj + 0x00) = 3; /* IO_TYPE_DEVICE */
    *(uint16_t *)(g_dev_obj + 0x02) = (uint16_t)sizeof(g_dev_obj);
    *(void **)(g_dev_obj + 0x08) = driver_object;
    *(void **)(g_dev_obj + 0x40) = (device_extension_size > 0u) ? (void *)g_dev_ext : NULL;
    *(uint32_t *)(g_dev_obj + 0x48) = device_type;
    *(uint8_t *)(g_dev_obj + 0x4C) = 1u; /* StackSize */
    *(void **)((uint8_t *)driver_object + 0x08) = (void *)g_dev_obj;
    *out_device_object = (void *)g_dev_obj;
    g_wdm_last_dev_type = device_type;
    g_wdm_last_dev_name_len = device_name ? device_name->length : 0u;
    g_wdm_create_count += 1u;
    return 0;
}

static void nt_thunk_IoDeleteDevice(void *device_object) {
    if (!device_object) return;
    g_wdm_delete_count += 1u;
}

static void nt_thunk_IofCompleteRequest(void *irp, int8_t priority_boost) {
    (void)irp;
    (void)priority_boost;
    g_wdm_complete_count += 1u;
}

static void nt_thunk_KeInitializeSpinLock(uint64_t *spin_lock) {
    if (spin_lock) *spin_lock = 0u;
}

static uint8_t nt_thunk_KeAcquireSpinLockRaiseToDpc(uint64_t *spin_lock) {
    if (spin_lock) *spin_lock = 1u;
    g_wdm_spin_locks += 1u;
    return 0u; /* prev IRQL PASSIVE_LEVEL */
}

static void nt_thunk_KeReleaseSpinLock(uint64_t *spin_lock, uint8_t new_irql) {
    (void)new_irql;
    if (spin_lock) *spin_lock = 0u;
}

static void nt_thunk_KeInitializeEvent(uint8_t *event, int32_t type, uint8_t state) {
    if (!event) return;
    memset(event, 0, 24u);
    event[0] = (uint8_t)type;
    *(int32_t *)(event + 4u) = (state != 0u) ? 1 : 0;
}

static int32_t nt_thunk_KeSetEvent(uint8_t *event, int32_t increment, uint8_t wait) {
    (void)increment;
    (void)wait;
    if (!event) return 0;
    int32_t prev = *(int32_t *)(event + 4u);
    *(int32_t *)(event + 4u) = 1;
    g_wdm_event_sets += 1u;
    return prev;
}

static void nt_thunk_ExAcquireFastMutex(uint8_t *fast_mutex) {
    if (fast_mutex) *(int32_t *)fast_mutex = 0;
    g_wdm_mutex_ops += 1u;
}

static void nt_thunk_ExReleaseFastMutex(uint8_t *fast_mutex) {
    if (fast_mutex) *(int32_t *)fast_mutex = 1;
    g_wdm_mutex_ops += 1u;
}

static void *nt_thunk_ExAllocatePool2(uint64_t flags, size_t size, uint32_t tag) {
    size_t aligned = (size + 15u) & ~(size_t)15u;
    if (aligned == 0u || sizeof(WdmPoolHdr) + aligned > sizeof(g_wdm_pool) - g_wdm_pool_pos) {
        return NULL;
    }
    WdmPoolHdr *hdr = (WdmPoolHdr *)&g_wdm_pool[g_wdm_pool_pos];
    hdr->size = (uint64_t)size;
    hdr->tag = tag;
    hdr->magic = WDM_POOL_MAGIC;
    void *user = (void *)(hdr + 1);
    g_wdm_pool_pos += sizeof(WdmPoolHdr) + aligned;
    if ((flags & 0x2ULL) == 0u) {
        memset(user, 0, size);
    }
    g_wdm_pool_alloc_count += 1u;
    return user;
}

static void nt_thunk_ExFreePoolWithTag(void *ptr, uint32_t tag) {
    if (!ptr) return;
    uintptr_t p = (uintptr_t)ptr;
    uintptr_t base = (uintptr_t)&g_wdm_pool[sizeof(WdmPoolHdr)];
    uintptr_t end = (uintptr_t)&g_wdm_pool[sizeof(g_wdm_pool)];
    if (p < base || p >= end) {
        g_wdm_pool_bad_free += 1u;
        return;
    }
    WdmPoolHdr *hdr = ((WdmPoolHdr *)ptr) - 1;
    if (hdr->magic != WDM_POOL_MAGIC || (tag != 0u && hdr->tag != tag)) {
        g_wdm_pool_bad_free += 1u;
        return;
    }
    hdr->magic = 0u;
    g_wdm_pool_free_count += 1u;
}

static int32_t nt_thunk_RtlCreateSecurityDescriptor(uint8_t *sd, uint32_t revision) {
    if (!sd || revision != 1u) {
        return (int32_t)0xC0000058u; /* STATUS_UNKNOWN_REVISION */
    }
    memset(sd, 0, 40u);
    sd[0] = 1u;
    return 0;
}

static void *nt_thunk_MmLockPagableDataSection(void *addr) {
    (void)addr;
    g_wdm_page_lock_depth += 1u;
    return (void *)&g_wdm_page_lock_token;
}

static void nt_thunk_MmUnlockPagableImageSection(void *handle) {
    (void)handle;
    if (g_wdm_page_lock_depth > 0u) {
        g_wdm_page_lock_depth -= 1u;
    }
}

static uint32_t nt_thunk_RtlLengthSid(const uint8_t *sid) {
    if (!sid || sid[0] != 1u || sid[1] > 15u) {
        return 0u;
    }
    return 8u + 4u * (uint32_t)sid[1];
}

static int32_t nt_thunk_RtlCreateAcl(uint8_t *acl, uint32_t acl_length, uint32_t acl_revision) {
    if (!acl || acl_length < 8u || acl_length > 0xFFFFu || (acl_revision != 2u && acl_revision != 4u)) {
        return (int32_t)0xC000000Du; /* STATUS_INVALID_PARAMETER */
    }
    memset(acl, 0, acl_length);
    acl[0] = (uint8_t)acl_revision;
    *(uint16_t *)(acl + 2u) = (uint16_t)acl_length;
    *(uint16_t *)(acl + 4u) = 0u;
    return 0;
}

static int32_t nt_thunk_RtlAddAccessAllowedAce(
    uint8_t *acl,
    uint32_t ace_revision,
    uint32_t access_mask,
    const uint8_t *sid
) {
    if (!acl || !sid || (ace_revision != 2u && ace_revision != 4u)) {
        return (int32_t)0xC000000Du;
    }
    uint32_t sid_len = nt_thunk_RtlLengthSid(sid);
    if (sid_len == 0u) {
        return (int32_t)0xC0000078u; /* STATUS_INVALID_SID */
    }
    uint16_t acl_size = *(uint16_t *)(acl + 2u);
    uint16_t ace_count = *(uint16_t *)(acl + 4u);
    uint32_t offset = 8u;
    for (uint16_t i = 0u; i < ace_count; i++) {
        if (offset + 4u > acl_size) return (int32_t)0xC0000077u; /* STATUS_INVALID_ACL */
        uint16_t cur_sz = *(uint16_t *)(acl + offset + 2u);
        if (cur_sz < 4u || offset + cur_sz > acl_size) return (int32_t)0xC0000077u;
        offset += cur_sz;
    }
    uint32_t ace_size = 8u + sid_len;
    if (ace_size > 0xFFFFu || offset + ace_size > acl_size) {
        return (int32_t)0xC0000099u; /* STATUS_ALLOTTED_SPACE_EXCEEDED */
    }
    acl[offset + 0u] = 0u; /* ACCESS_ALLOWED_ACE_TYPE */
    acl[offset + 1u] = 0u; /* AceFlags */
    *(uint16_t *)(acl + offset + 2u) = (uint16_t)ace_size;
    *(uint32_t *)(acl + offset + 4u) = access_mask;
    memcpy(acl + offset + 8u, sid, sid_len);
    *(uint16_t *)(acl + 4u) = (uint16_t)(ace_count + 1u);
    return 0;
}

static int32_t nt_thunk_RtlSetDaclSecurityDescriptor(
    uint8_t *sd,
    uint8_t dacl_present,
    void *dacl,
    uint8_t dacl_defaulted
) {
    if (!sd || sd[0] != 1u) {
        return (int32_t)0xC0000058u; /* STATUS_UNKNOWN_REVISION */
    }
    uint16_t control = *(uint16_t *)(sd + 2u);
    if (dacl_present != 0u) {
        control = (uint16_t)(control | 0x0004u); /* SE_DACL_PRESENT */
        *(void **)(sd + 32u) = dacl;
        if (dacl_defaulted != 0u) {
            control = (uint16_t)(control | 0x0008u); /* SE_DACL_DEFAULTED */
        } else {
            control = (uint16_t)(control & (uint16_t)~0x0008u);
        }
    } else {
        control = (uint16_t)(control & (uint16_t)~(0x0004u | 0x0008u));
        *(void **)(sd + 32u) = NULL;
    }
    *(uint16_t *)(sd + 2u) = control;
    return 0;
}

static int32_t nt_thunk_ObSetSecurityObjectByPointer(
    void *object,
    uint32_t security_information,
    const void *security_descriptor
) {
    (void)security_information;
    if (!object || !security_descriptor) {
        return (int32_t)0xC000000Du;
    }
    g_wdm_sec_applied += 1u;
    return 0;
}

static void nt_thunk_IoAcquireCancelSpinLock(uint8_t *irql) {
    if (irql) *irql = 0u; /* PASSIVE_LEVEL */
    g_wdm_cancel_locked = 1u;
    g_wdm_cancel_locks += 1u;
}

static void nt_thunk_IoReleaseCancelSpinLock(uint8_t irql) {
    (void)irql;
    g_wdm_cancel_locked = 0u;
}

static int32_t nt_thunk_IoGetRequestorSessionId(const void *irp, uint32_t *out_session_id) {
    if (!irp || !out_session_id) {
        return (int32_t)0xC000000Du;
    }
    *out_session_id = 0u;
    return 0;
}

static int32_t nt_thunk_KeResetEvent(uint8_t *event) {
    if (!event) return 0;
    int32_t prev = *(int32_t *)(event + 4u);
    *(int32_t *)(event + 4u) = 0;
    return prev;
}

static int32_t nt_thunk_KeReadStateEvent(const uint8_t *event) {
    if (!event) return 0;
    return *(const int32_t *)(event + 4u);
}

static void *nt_thunk_MmPageEntireDriver(void *addr) {
    g_wdm_page_entire_count += 1u;
    return addr;
}

static void nt_thunk_ExInitializeFastMutex(uint8_t *fast_mutex) {
    if (!fast_mutex) return;
    memset(fast_mutex, 0, 56u);
    *(int32_t *)fast_mutex = 1; /* FM_LOCK_BIT */
}

/* ---------- Little-endian & case-insensitive ASCII helpers ---------- */

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p) {
    return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32);
}

static int ascii_eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        char ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return 0;
    }
    return *a == '\0' && *b == '\0';
}

static uint64_t resolve_nt_export_depth(const char *name, uint32_t depth) {
    if (!name || depth > 3u) return 0u;
    if (ascii_eq_ci(name, "RtlInitUnicodeString"))         return (uint64_t)(uintptr_t)&nt_thunk_RtlInitUnicodeString;
    if (ascii_eq_ci(name, "IoCreateDevice"))               return (uint64_t)(uintptr_t)&nt_thunk_IoCreateDevice;
    if (ascii_eq_ci(name, "IoDeleteDevice"))               return (uint64_t)(uintptr_t)&nt_thunk_IoDeleteDevice;
    if (ascii_eq_ci(name, "IofCompleteRequest"))           return (uint64_t)(uintptr_t)&nt_thunk_IofCompleteRequest;
    if (ascii_eq_ci(name, "KeInitializeSpinLock"))         return (uint64_t)(uintptr_t)&nt_thunk_KeInitializeSpinLock;
    if (ascii_eq_ci(name, "KeAcquireSpinLockRaiseToDpc"))  return (uint64_t)(uintptr_t)&nt_thunk_KeAcquireSpinLockRaiseToDpc;
    if (ascii_eq_ci(name, "KeReleaseSpinLock"))            return (uint64_t)(uintptr_t)&nt_thunk_KeReleaseSpinLock;
    if (ascii_eq_ci(name, "KeInitializeEvent"))            return (uint64_t)(uintptr_t)&nt_thunk_KeInitializeEvent;
    if (ascii_eq_ci(name, "KeSetEvent"))                   return (uint64_t)(uintptr_t)&nt_thunk_KeSetEvent;
    if (ascii_eq_ci(name, "ExAcquireFastMutex"))           return (uint64_t)(uintptr_t)&nt_thunk_ExAcquireFastMutex;
    if (ascii_eq_ci(name, "ExReleaseFastMutex"))           return (uint64_t)(uintptr_t)&nt_thunk_ExReleaseFastMutex;
    if (ascii_eq_ci(name, "ExAllocatePool2"))              return (uint64_t)(uintptr_t)&nt_thunk_ExAllocatePool2;
    if (ascii_eq_ci(name, "ExFreePoolWithTag"))            return (uint64_t)(uintptr_t)&nt_thunk_ExFreePoolWithTag;
    if (ascii_eq_ci(name, "RtlCreateSecurityDescriptor"))  return (uint64_t)(uintptr_t)&nt_thunk_RtlCreateSecurityDescriptor;
    if (ascii_eq_ci(name, "MmLockPagableDataSection"))      return (uint64_t)(uintptr_t)&nt_thunk_MmLockPagableDataSection;
    if (ascii_eq_ci(name, "MmUnlockPagableImageSection"))   return (uint64_t)(uintptr_t)&nt_thunk_MmUnlockPagableImageSection;
    if (ascii_eq_ci(name, "RtlLengthSid"))                  return (uint64_t)(uintptr_t)&nt_thunk_RtlLengthSid;
    if (ascii_eq_ci(name, "RtlCreateAcl"))                  return (uint64_t)(uintptr_t)&nt_thunk_RtlCreateAcl;
    if (ascii_eq_ci(name, "RtlAddAccessAllowedAce"))        return (uint64_t)(uintptr_t)&nt_thunk_RtlAddAccessAllowedAce;
    if (ascii_eq_ci(name, "RtlSetDaclSecurityDescriptor"))  return (uint64_t)(uintptr_t)&nt_thunk_RtlSetDaclSecurityDescriptor;
    if (ascii_eq_ci(name, "ObSetSecurityObjectByPointer"))  return (uint64_t)(uintptr_t)&nt_thunk_ObSetSecurityObjectByPointer;
    if (ascii_eq_ci(name, "IoAcquireCancelSpinLock"))       return (uint64_t)(uintptr_t)&nt_thunk_IoAcquireCancelSpinLock;
    if (ascii_eq_ci(name, "IoReleaseCancelSpinLock"))       return (uint64_t)(uintptr_t)&nt_thunk_IoReleaseCancelSpinLock;
    if (ascii_eq_ci(name, "IoGetRequestorSessionId"))       return (uint64_t)(uintptr_t)&nt_thunk_IoGetRequestorSessionId;
    if (ascii_eq_ci(name, "KeResetEvent"))                  return (uint64_t)(uintptr_t)&nt_thunk_KeResetEvent;
    if (ascii_eq_ci(name, "KeReadStateEvent"))              return (uint64_t)(uintptr_t)&nt_thunk_KeReadStateEvent;
    if (ascii_eq_ci(name, "MmPageEntireDriver"))            return (uint64_t)(uintptr_t)&nt_thunk_MmPageEntireDriver;
    if (ascii_eq_ci(name, "ExInitializeFastMutex"))         return (uint64_t)(uintptr_t)&nt_thunk_ExInitializeFastMutex;
    if (ascii_eq_ci(name, "__chkstk"))                      return (uint64_t)(uintptr_t)&north_chkstk_probe;
    void *core_fn = north_find_core_driver_shim(name);
    if (core_fn != NULL) {
        return (uint64_t)(uintptr_t)core_fn;
    }
    void *w1_fn = north_find_wave1_driver_shim(name);
    if (w1_fn != NULL) {
        return (uint64_t)(uintptr_t)w1_fn;
    }
    void *w2_fn = north_find_wave2_shim(name);
    if (w2_fn != NULL) {
        return (uint64_t)(uintptr_t)w2_fn;
    }
    void *w3_fn = north_find_wave3_shim(name);
    if (w3_fn != NULL) {
        return (uint64_t)(uintptr_t)w3_fn;
    }
    void *w4_fn = north_find_wave4_shim(name);
    if (w4_fn != NULL) {
        return (uint64_t)(uintptr_t)w4_fn;
    }
    void *w5_fn = north_find_wave5_shim(name);
    if (w5_fn != NULL) {
        return (uint64_t)(uintptr_t)w5_fn;
    }
    void *w6_fn = north_find_wave6_shim(name);
    if (w6_fn != NULL) {
        return (uint64_t)(uintptr_t)w6_fn;
    }
    void *w7_fn = north_find_wave7_shim(name);
    if (w7_fn != NULL) {
        return (uint64_t)(uintptr_t)w7_fn;
    }
    void *w8_fn = north_find_wave8_shim(name);
    if (w8_fn != NULL) {
        return (uint64_t)(uintptr_t)w8_fn;
    }
    void *w9_fn = north_find_wave9_shim(name);
    if (w9_fn != NULL) {
        return (uint64_t)(uintptr_t)w9_fn;
    }
    void *w10_fn = north_find_wave10_shim(name);
    if (w10_fn != NULL) {
        return (uint64_t)(uintptr_t)w10_fn;
    }
    void *gb_fn = north_find_gen_bulk_shim(name);
    if (gb_fn != NULL) {
        return (uint64_t)(uintptr_t)gb_fn;
    }
    const NorthAutospecEntry *as_ent = north_find_autospec_bulk(name);
    if (as_ent != NULL) {
        if (as_ent->addr != 0u) {
            return as_ent->addr;
        }
        if (as_ent->target != NULL) {
            return resolve_nt_export_depth(as_ent->target, depth + 1u);
        }
    }
    uint64_t ft_fn = north_find_flex_tiny_shim(name);
    if (ft_fn != 0u) {
        return ft_fn;
    }
    if (north_find_export(name) >= 0) {
        void *gen_fn = north_find_gen_shim(name);
        if (gen_fn != NULL) {
            return (uint64_t)(uintptr_t)gen_fn;
        }
    }
    return 0u;
}

static uint64_t resolve_nt_export(const char *name) {
    return resolve_nt_export_depth(name, 0u);
}

/* ---------- Shared PE32+ .sys Loader & Executor ---------- */

static uint32_t load_pe_sys_into_arena_ex(
    const uint8_t *raw,
    uint64_t raw_len,
    uint8_t *arena,
    size_t arena_size,
    uint64_t *out_entry_va,
    uint32_t *out_image_size
) {
    if (!raw || raw_len < 0x100u) return 1u;
    if (rd_u16(raw) != 0x5A4Du) return 2u;
    uint32_t e_lfanew = rd_u32(raw + 0x3C);
    if ((uint64_t)e_lfanew + 24u + 112u > raw_len) return 3u;
    if (rd_u32(raw + e_lfanew) != 0x00004550u) return 4u;
    const uint8_t *coff = raw + e_lfanew + 4u;
    uint16_t machine = rd_u16(coff + 0u);
    uint16_t num_sections = rd_u16(coff + 2u);
    uint16_t opt_size = rd_u16(coff + 16u);
    if (machine != 0x8664u || opt_size < 112u) return 5u;
    const uint8_t *opt = coff + 20u;
    if (rd_u16(opt + 0u) != 0x020Bu) return 6u;
    uint32_t entry_rva = rd_u32(opt + 16u);
    uint64_t image_base = rd_u64(opt + 24u);
    uint32_t size_of_image = rd_u32(opt + 56u);
    uint32_t size_of_headers = rd_u32(opt + 60u);
    uint16_t subsystem = rd_u16(opt + 68u);
    uint32_t num_rvas = rd_u32(opt + 108u);
    if (subsystem != 1u) return 7u;
    if (size_of_image == 0u || size_of_image > arena_size || size_of_headers > raw_len) return 8u;

    memset(arena, 0, arena_size);
    memcpy(arena, raw, size_of_headers);
    const uint8_t *sec_tbl = opt + opt_size;
    if ((uint64_t)(sec_tbl - raw) + (uint64_t)num_sections * 40u > raw_len) return 9u;
    for (uint16_t i = 0; i < num_sections; i++) {
        const uint8_t *s = sec_tbl + (uint64_t)i * 40u;
        uint32_t va = rd_u32(s + 12u);
        uint32_t rsize = rd_u32(s + 16u);
        uint32_t rptr = rd_u32(s + 20u);
        if (rsize == 0u) continue;
        if ((uint64_t)rptr + rsize > raw_len || (uint64_t)va + rsize > size_of_image) return 10u;
        memcpy(arena + va, raw + rptr, rsize);
    }

    uint64_t load_base = (uint64_t)(uintptr_t)arena;
    uint64_t delta = load_base - image_base;
    if (delta != 0u && num_rvas > 5u) {
        uint32_t reloc_rva = rd_u32(opt + 112u + 5u * 8u);
        uint32_t reloc_size = rd_u32(opt + 112u + 5u * 8u + 4u);
        uint64_t pos = reloc_rva;
        uint64_t end = (uint64_t)reloc_rva + reloc_size;
        while (reloc_rva != 0u && pos + 8u <= end && end <= size_of_image) {
            uint32_t page_rva = rd_u32(arena + pos);
            uint32_t blk_size = rd_u32(arena + pos + 4u);
            if (blk_size < 8u || pos + blk_size > end) break;
            for (uint32_t off = 8u; off + 2u <= blk_size; off += 2u) {
                uint16_t ent = rd_u16(arena + pos + off);
                uint16_t kind = ent >> 12;
                uint32_t target_rva = page_rva + (uint32_t)(ent & 0x0FFFu);
                if (kind == 10u && (uint64_t)target_rva + 8u <= size_of_image) {
                    *(uint64_t *)(arena + target_rva) += delta;
                } else if (kind == 3u && (uint64_t)target_rva + 4u <= size_of_image) {
                    *(uint32_t *)(arena + target_rva) += (uint32_t)delta;
                }
            }
            pos += blk_size;
        }
    }

    if (num_rvas > 1u) {
        uint32_t imp_rva = rd_u32(opt + 112u + 1u * 8u);
        if (imp_rva != 0u) {
            uint64_t desc_off = imp_rva;
            while (desc_off + 20u <= size_of_image) {
                const uint8_t *d = arena + desc_off;
                uint32_t oft = rd_u32(d + 0u);
                uint32_t name_rva = rd_u32(d + 12u);
                uint32_t ft = rd_u32(d + 16u);
                if (oft == 0u && name_rva == 0u && ft == 0u) break;
                const char *dll = (const char *)(arena + name_rva);
                if (!ascii_eq_ci(dll, "ntoskrnl.exe") && !ascii_eq_ci(dll, "hal.dll")) return 11u;
                uint32_t lookup = (oft != 0u) ? oft : ft;
                uint32_t ti = 0u;
                for (;;) {
                    uint64_t thunk_val = rd_u64(arena + lookup + (uint64_t)ti * 8u);
                    if (thunk_val == 0u) break;
                    if ((thunk_val & (1ULL << 63)) != 0u) return 12u;
                    const char *sym = (const char *)(arena + (uint32_t)thunk_val + 2u);
                    uint64_t resolved = resolve_nt_export(sym);
                    if (resolved == 0u) return 13u;
                    *(uint64_t *)(arena + ft + (uint64_t)ti * 8u) = resolved;
                    ti++;
                }
                desc_off += 20u;
            }
        }
    }

    /* Initialize PE32+ Load Config SecurityCookie (standard Windows kernel loader step
     * performed by MmLoadSystemImage / LdrInitSecurityCookie before calling GsDriverEntry). */
    if (num_rvas > 10u) {
        uint32_t lc_rva = rd_u32(opt + 112u + 10u * 8u);
        uint32_t lc_size = rd_u32(opt + 112u + 10u * 8u + 4u);
        if (lc_rva != 0u && lc_size >= 0x60u && (uint64_t)lc_rva + 0x60u <= size_of_image) {
            uint64_t lc_struct_size = (uint64_t)rd_u32(arena + lc_rva);
            if (lc_struct_size >= 0x60u) {
                uint64_t cookie_va = rd_u64(arena + lc_rva + 0x58u);
                if (cookie_va >= load_base && cookie_va + 8u <= load_base + size_of_image) {
                    uint64_t *cookie_ptr = (uint64_t *)(uintptr_t)cookie_va;
                    if (*cookie_ptr == 0u || *cookie_ptr == 0x00002B992DDFA232ULL) {
                        uint64_t c = (hal_rdtsc() ^ (load_base * 0x9E3779B97F4A7C15ULL)) & 0x0000FFFFFFFFFFFFULL;
                        if (c == 0u || c == 0x00002B992DDFA232ULL) {
                            c = 0x00005A7E1C39B2D1ULL;
                        }
                        *cookie_ptr = c;
                    }
                }
            }
        }
    }

    *out_entry_va = load_base + entry_rva;
    if (out_image_size) *out_image_size = size_of_image;
    return 0u;
}

static uint32_t load_pe_sys_into_arena(
    const uint8_t *raw,
    uint64_t raw_len,
    uint8_t *arena,
    size_t arena_size,
    uint64_t *out_entry_va
) {
    return load_pe_sys_into_arena_ex(raw, raw_len, arena, arena_size, out_entry_va, NULL);
}

static void reset_wdm_state(void) {
    g_wdm_create_count = 0u;
    g_wdm_delete_count = 0u;
    g_wdm_complete_count = 0u;
    g_wdm_pool_alloc_count = 0u;
    g_wdm_pool_free_count = 0u;
    g_wdm_pool_bad_free = 0u;
    g_wdm_spin_locks = 0u;
    g_wdm_event_sets = 0u;
    g_wdm_mutex_ops = 0u;
    g_wdm_page_lock_depth = 0u;
    g_wdm_sec_applied = 0u;
    g_wdm_cancel_locks = 0u;
    g_wdm_cancel_locked = 0u;
    g_wdm_page_entire_count = 0u;
    g_wdm_pool_pos = 0u;
    memset(g_drv_obj, 0, sizeof(g_drv_obj));
    memset(g_drv_ext, 0, sizeof(g_drv_ext));
    memset(g_dev_obj, 0, sizeof(g_dev_obj));
    memset(g_irp, 0, sizeof(g_irp));
    g_wdm_last_dev_type = 0u;
    g_wdm_last_dev_name_len = 0u;
    *(int16_t *)(g_drv_obj + 0x00) = 4; /* IO_TYPE_DRIVER */
    *(uint16_t *)(g_drv_obj + 0x02) = (uint16_t)sizeof(g_drv_obj);
    *(void **)(g_drv_obj + 0x30) = (void *)g_drv_ext;
    *(void **)(g_drv_ext + 0x00) = (void *)g_drv_obj;
    nt_thunk_RtlInitUnicodeString(&g_reg_path, g_reg_path_chars);
    memcpy(g_drv_ext + 0x18, &g_reg_path, sizeof(g_reg_path));
    memcpy(g_drv_obj + 0x38, &g_reg_path, sizeof(g_reg_path));
    *(void **)(g_drv_obj + 0x48) = (void *)&g_reg_path;
}

static void run_driver_common(
    uint64_t raw_ptr,
    uint64_t raw_len,
    uint8_t *arena,
    size_t arena_size,
    uint64_t expected_info,
    int call_unload,
    HalSysDrvResult *out
) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->entry_status = 0xFFFFFFFFu;
    out->ioctl_status = 0xFFFFFFFFu;
    out->irp_status = 0xFFFFFFFFu;

    uint64_t entry_va = 0u;
    uint32_t err = load_pe_sys_into_arena((const uint8_t *)(uintptr_t)raw_ptr, raw_len, arena, arena_size, &entry_va);
    if (err != 0u) {
        out->stage_error = err;
        return;
    }

    reset_wdm_state();
    WdmDriverEntryFn entry_fn = (WdmDriverEntryFn)(uintptr_t)entry_va;
    int32_t est = entry_fn((void *)g_drv_obj, (void *)&g_reg_path);
    out->entry_status = (uint32_t)est;
    out->create_count = g_wdm_create_count;
    if (est != 0) {
        out->stage_error = 14u;
        return;
    }

    WdmDispatchFn ioctl_fn = *(WdmDispatchFn *)(g_drv_obj + 0x70u + 14u * 8u);
    if (!ioctl_fn) {
        out->stage_error = 15u;
        return;
    }
    int32_t dst = ioctl_fn((void *)g_dev_obj, (void *)g_irp);
    out->ioctl_status = (uint32_t)dst;
    out->complete_count = g_wdm_complete_count;
    out->irp_status = (uint32_t)(*(int32_t *)(g_irp + 0x30u));
    out->irp_info = *(uint64_t *)(g_irp + 0x38u);

    if (call_unload) {
        WdmUnloadFn unload_fn = *(WdmUnloadFn *)(g_drv_obj + 0x68u);
        if (!unload_fn) {
            out->stage_error = 16u;
            return;
        }
        unload_fn((void *)g_drv_obj);
        out->delete_count = g_wdm_delete_count;
    }

    int ok = (out->entry_status == 0u
           && out->create_count == 1u
           && out->complete_count == 1u
           && out->ioctl_status == 0u
           && out->irp_status == 0u
           && out->irp_info == expected_info);
    if (call_unload) {
        ok = ok && (out->delete_count == 1u)
                && (g_wdm_pool_bad_free == 0u)
                && (g_wdm_pool_alloc_count == g_wdm_pool_free_count);
    }
    out->ok = ok ? 1u : 0u;
}

void hal_load_and_run_sys_driver(uint64_t raw_ptr, uint64_t raw_len, HalSysDrvResult *out) {
    run_driver_common(raw_ptr, raw_len, g_drv_arena, sizeof(g_drv_arena), 0x1337u, 0, out);
}

void hal_load_and_run_wdm_full(uint64_t raw_ptr, uint64_t raw_len, HalSysDrvResult *out) {
    run_driver_common(raw_ptr, raw_len, g_drv_arena2, sizeof(g_drv_arena2), 0xBEEFu, 1, out);
}

void hal_load_and_run_part_drv(uint64_t raw_ptr, uint64_t raw_len, HalSysDrvResult *out) {
    run_driver_common(raw_ptr, raw_len, g_drv_arena3, sizeof(g_drv_arena3), 0xCAFEu, 1, out);
    if (out && out->ok == 1u && g_wdm_cancel_locked != 0u) {
        out->ok = 0u;
    }
}

void hal_exec_real_sys_driver(uint64_t raw_ptr, uint64_t raw_len, HalRealSysExecResult *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->entry_status = 0xFFFFFFFFu;

    uint64_t entry_va = 0u;
    uint32_t image_size = 0u;
    uint32_t err = load_pe_sys_into_arena_ex(
        (const uint8_t *)(uintptr_t)raw_ptr,
        raw_len,
        g_real_drv_arena,
        sizeof(g_real_drv_arena),
        &entry_va,
        &image_size
    );
    if (err != 0u) {
        out->stage_error = err;
        return;
    }

    uint64_t load_base = (uint64_t)(uintptr_t)g_real_drv_arena;
    out->image_base = load_base;
    out->entry_va = entry_va;
    out->image_size = image_size;

    reset_wdm_state();
    *(void **)(g_drv_obj + 0x18) = (void *)g_real_drv_arena; /* DriverStart */
    *(uint32_t *)(g_drv_obj + 0x20) = image_size;            /* DriverSize */
    *(void **)(g_drv_obj + 0x58) = (void *)(uintptr_t)entry_va; /* DriverInit */

    /* Log exact mapped base/entry before jumping into real driver code so any trap shows exact RVA. */
    hal_serial_write_cstr("NORTH: real_sys_map base 0x");
    hal_serial_write_hex64(load_base);
    hal_serial_write_cstr(" entry 0x");
    hal_serial_write_hex64(entry_va);
    hal_serial_write_cstr(" size ");
    hal_serial_write_dec64((uint64_t)image_size);
    hal_serial_write_cstr("\n");

    WdmDriverEntryFn entry_fn = (WdmDriverEntryFn)(uintptr_t)entry_va;
    int32_t est = entry_fn((void *)g_drv_obj, (void *)&g_reg_path);
    out->entry_status = (uint32_t)est;
    out->add_device_va = *(uint64_t *)(g_drv_ext + 0x08);
    out->unload_va = *(uint64_t *)(g_drv_obj + 0x68);
    out->create_count = g_wdm_create_count;
    out->dev_type = g_wdm_last_dev_type;
    out->ok = (est == 0) ? 1u : 0u;
}

/* Convert PE32+ RVA to raw file offset using section headers (read-only import verifier). */
static uint64_t pe_rva_to_off(
    const uint8_t *raw,
    uint64_t raw_len,
    const uint8_t *sec_tbl,
    uint16_t num_sections,
    uint32_t rva
) {
    (void)raw;
    for (uint16_t i = 0u; i < num_sections; i++) {
        const uint8_t *s = sec_tbl + (uint64_t)i * 40u;
        uint32_t vsize = rd_u32(s + 8u);
        uint32_t va = rd_u32(s + 12u);
        uint32_t rsize = rd_u32(s + 16u);
        uint32_t rptr = rd_u32(s + 20u);
        uint32_t span = (vsize > rsize) ? vsize : rsize;
        if (rva >= va && rva < va + span) {
            uint64_t off = (uint64_t)rptr + (uint64_t)(rva - va);
            if (off < raw_len) return off;
        }
    }
    if ((uint64_t)rva < raw_len) return (uint64_t)rva;
    return raw_len;
}

void hal_verify_pe_sys_imports(uint64_t raw_ptr, uint64_t raw_len, HalSysImportCheck *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    const uint8_t *raw = (const uint8_t *)(uintptr_t)raw_ptr;
    if (!raw || raw_len < 0x100u || rd_u16(raw) != 0x5A4Du) {
        out->stage_error = 1u;
        return;
    }
    uint32_t e_lfanew = rd_u32(raw + 0x3Cu);
    if ((uint64_t)e_lfanew + 24u + 112u > raw_len || rd_u32(raw + e_lfanew) != 0x00004550u) {
        out->stage_error = 2u;
        return;
    }
    const uint8_t *coff = raw + e_lfanew + 4u;
    uint16_t machine = rd_u16(coff + 0u);
    uint16_t num_sections = rd_u16(coff + 2u);
    uint16_t opt_size = rd_u16(coff + 16u);
    const uint8_t *opt = coff + 20u;
    if (machine != 0x8664u || opt_size < 112u || rd_u16(opt) != 0x020Bu) {
        out->stage_error = 3u;
        return;
    }
    uint32_t num_rvas = rd_u32(opt + 108u);
    if (num_rvas <= 1u) {
        return;
    }
    const uint8_t *sec_tbl = opt + opt_size;
    if ((uint64_t)(sec_tbl - raw) + (uint64_t)num_sections * 40u > raw_len) {
        out->stage_error = 4u;
        return;
    }
    /* Exception directory (.pdata, DataDirectory[3]): 12-byte RUNTIME_FUNCTION entries. */
    if (num_rvas > 3u) {
        uint32_t pdata_rva = rd_u32(opt + 112u + 3u * 8u);
        uint32_t pdata_size = rd_u32(opt + 112u + 3u * 8u + 4u);
        if (pdata_rva != 0u && pdata_size >= 12u) {
            out->pdata_entries = pdata_size / 12u;
        }
    }
    /* Base relocation directory (DataDirectory[5]): count IMAGE_REL_BASED_DIR64 (kind 10). */
    if (num_rvas > 5u) {
        uint32_t reloc_rva = rd_u32(opt + 112u + 5u * 8u);
        uint32_t reloc_size = rd_u32(opt + 112u + 5u * 8u + 4u);
        if (reloc_rva != 0u && reloc_size >= 8u) {
            uint64_t r_off = pe_rva_to_off(raw, raw_len, sec_tbl, num_sections, reloc_rva);
            uint64_t r_end = r_off + reloc_size;
            if (r_end > raw_len) r_end = raw_len;
            while (r_off + 8u <= r_end) {
                uint32_t blk_size = rd_u32(raw + r_off + 4u);
                if (blk_size < 8u || r_off + blk_size > r_end) break;
                for (uint32_t bo = 8u; bo + 2u <= blk_size; bo += 2u) {
                    uint16_t ent = rd_u16(raw + r_off + bo);
                    if ((ent >> 12) == 10u) {
                        out->dir64_relocs += 1u;
                    }
                }
                r_off += blk_size;
            }
        }
    }
    uint32_t imp_rva = rd_u32(opt + 112u + 8u);
    if (imp_rva == 0u) return;
    uint64_t desc_off = pe_rva_to_off(raw, raw_len, sec_tbl, num_sections, imp_rva);
    while (desc_off + 20u <= raw_len) {
        const uint8_t *d = raw + desc_off;
        uint32_t oft = rd_u32(d + 0u);
        uint32_t name_rva = rd_u32(d + 12u);
        uint32_t ft = rd_u32(d + 16u);
        if (oft == 0u && name_rva == 0u && ft == 0u) break;
        uint64_t dll_off = pe_rva_to_off(raw, raw_len, sec_tbl, num_sections, name_rva);
        if (dll_off < raw_len) {
            const char *dll = (const char *)(raw + dll_off);
            if (ascii_eq_ci(dll, "ntoskrnl.exe") || ascii_eq_ci(dll, "hal.dll")) {
                uint32_t lookup_rva = (oft != 0u) ? oft : ft;
                uint64_t l_off = pe_rva_to_off(raw, raw_len, sec_tbl, num_sections, lookup_rva);
                for (uint32_t ti = 0u; l_off + (uint64_t)ti * 8u + 8u <= raw_len; ti++) {
                    uint64_t tv = rd_u64(raw + l_off + (uint64_t)ti * 8u);
                    if (tv == 0u) break;
                    out->total += 1u;
                    if ((tv & (1ULL << 63)) != 0u) {
                        out->unresolved += 1u;
                        continue;
                    }
                    uint64_t sym_off = pe_rva_to_off(raw, raw_len, sec_tbl, num_sections, (uint32_t)tv + 2u);
                    if (sym_off >= raw_len) {
                        out->unresolved += 1u;
                        continue;
                    }
                    const char *sym = (const char *)(raw + sym_off);
                    if (resolve_nt_export(sym) != 0u) {
                        out->resolved += 1u;
                    } else {
                        out->unresolved += 1u;
                    }
                }
            }
        }
        desc_off += 20u;
    }
}
