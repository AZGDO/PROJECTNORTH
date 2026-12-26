/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Wave 10 Standalone Freestanding MS-x64-ABI WDM Runtime:
 * Unlocks Windows 11 Core Storage Stack (volmgr.sys, partmgr.sys, mountmgr.sys)
 * + 8 high-leverage shared Classpnp/msfs/cdfs exports = 62 live exports.
 *
 * Zero OS/CRT dependencies, zero inline asm, zero SSE/AVX, zero overlap with
 * wdm_thunks.c, gen_wdm_shims.c, wdm_core_drivers.c, wdm_wave1..9*.c, and
 * wdm_flex_tiny.c.
 */
#include <stdint.h>
#include <stddef.h>

#define W10_STATUS_SUCCESS                 ((int32_t)0x00000000u)
#define W10_STATUS_INVALID_PARAMETER       ((int32_t)0xC000000Du)
#define W10_STATUS_NO_MEMORY               ((int32_t)0xC0000017u)
#define W10_STATUS_BUFFER_TOO_SMALL        ((int32_t)0xC0000023u)
#define W10_STATUS_OBJECT_NAME_NOT_FOUND   ((int32_t)0xC0000034u)
#define W10_STATUS_OBJECT_NAME_COLLISION   ((int32_t)0xC0000035u)
#define W10_STATUS_INVALID_SECURITY_DESCR  ((int32_t)0xC0000079u)
#define W10_STATUS_INSUFFICIENT_RESOURCES  ((int32_t)0xC000009Au)
#define W10_STATUS_NOT_IMPLEMENTED         ((int32_t)0xC0000002u)
#define W10_STATUS_NOT_FOUND               ((int32_t)0xC0000225u)
#define W10_STATUS_NOT_SUPPORTED           ((int32_t)0xC00000BBu)
#define W10_STATUS_ALREADY_REGISTERED      ((int32_t)0xC0000718u)

#define W10_SD_SELF_RELATIVE               0x8000u
#define W10_SD_GROUP_DEFAULTED             0x0002u
#define W10_SD_SACL_PRESENT                0x0010u
#define W10_SD_SACL_DEFAULTED              0x0020u

#define W10_RUNDOWN_ACTIVE                 1ull
#define W10_RUNDOWN_COUNT_SHIFT            1ull

typedef struct NorthWave10ShimEntry {
    const char *name;
    void *fn;
} NorthWave10ShimEntry;

typedef struct W10UnicodeString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint16_t *buffer;
} W10UnicodeString;

typedef struct W10SdHeader {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t control;
    uint32_t owner;
    uint32_t group;
    uint32_t sacl;
    uint32_t dacl;
} W10SdHeader;

typedef struct W10SdAbsolute {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t control;
    uint32_t pad0;
    void *owner;
    void *group;
    void *sacl;
    void *dacl;
} W10SdAbsolute;

typedef struct W10AclHeader {
    uint8_t revision;
    uint8_t sbz1;
    uint16_t acl_size;
    uint16_t ace_count;
    uint16_t sbz2;
} W10AclHeader;

typedef struct W10Irp {
    int16_t type;
    uint16_t size;
    uint8_t pad0[4];
    void *mdl_address;
    uint32_t flags;
    uint32_t pad1;
    void *master_irp;
    uint8_t pad2[8];
    int32_t io_status;
    uint32_t pad3;
    uint64_t io_info;
} W10Irp;

typedef struct W10CacheAwareRundown {
    uint64_t count;
    uint32_t pool_tag;
    uint32_t number;
} W10CacheAwareRundown;

typedef struct W10RtlAvlTable {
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
} W10RtlAvlTable;

typedef int32_t (*W10AvlCompareFn)(W10RtlAvlTable *tbl, void *a, void *b);
typedef void *(*W10AvlAllocFn)(W10RtlAvlTable *tbl, uint32_t bytes);
typedef void (*W10AvlFreeFn)(W10RtlAvlTable *tbl, void *buf);
typedef void (*W10SiloCleanupFn)(void *ctx);
typedef void (*W10BootReinitFn)(void *drv_obj, void *ctx, uint32_t count);

typedef struct W10AvlSlot {
    W10RtlAvlTable *table;
    void *node;
    void *data;
    uint32_t in_use;
    uint32_t pad0;
} W10AvlSlot;

typedef struct W10SiloCtxHdr {
    uint32_t magic;
    int32_t refs;
    uint32_t size;
    uint32_t pad0;
    W10SiloCleanupFn cleanup;
} W10SiloCtxHdr;

typedef struct W10SiloSlotEntry {
    uint32_t in_use;
    uint32_t pad0;
    void *permanent_ctx;
} W10SiloSlotEntry;

typedef struct W10ShutdownReg {
    void *device_obj;
    uint32_t last_chance;
    uint32_t in_use;
} W10ShutdownReg;

/* ---------- Exported Data Globals (3) ---------- */

static uint64_t g_w10_job_type_body = 0x4A4F42544F424A30ull;
void *g_w10_ps_job_type = (void *)&g_w10_job_type_body;
uint8_t g_w10_kd_debugger_not_present = 1u;

/* Official NTFS/FAT/HPFS/LFN legal ANSI character flags (0x01=FAT, 0x02=NTFS, 0x04=HPFS, 0x08=wild, 0x10=LFN) */
const uint8_t g_w10_fsrtl_legal_ansi_chars[128] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x16,0x17,0x08,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x08,0x16,0x16,0x17,0x16,0x00,
    0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x00,0x16,0x08,0x16,0x08,0x08,
    0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,
    0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x16,0x00,0x16,0x17,0x17,
    0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,
    0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x17,0x00,0x17,0x17,0x17,
};

/* ---------- Freestanding Backing State ---------- */

static uint8_t g_w10_pool[65536] __attribute__((aligned(16)));
static size_t g_w10_pool_pos = 0u;
static volatile uint64_t g_w10_vpb_lock = 0ull;
static volatile uint32_t g_w10_hard_errors_disabled = 0u;
static volatile void *g_w10_current_silo = NULL;
static uint64_t g_w10_host_silo_body = 0x53494C4F484F5354ull;
static W10SiloSlotEntry g_w10_silo_slots[32];
static W10AvlSlot g_w10_avl_slots[128];
static W10ShutdownReg g_w10_shutdown_regs[32];
static struct { void *drv; W10BootReinitFn fn; void *ctx; uint32_t in_use; } g_w10_boot_reinit[16];
static volatile uint64_t g_w10_arc_count = 0ull;
static volatile uint64_t g_w10_symlink2_count = 0ull;
static volatile uint32_t g_w10_assoc_irp_seq = 1u;

typedef uint64_t __attribute__((may_alias, aligned(1))) w10_u64_ua;
static __attribute__((noinline)) void w10_zero(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile w10_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static __attribute__((noinline)) void w10_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) { *(volatile w10_u64_ua *)d = *(const volatile w10_u64_ua *)s; d += 8u; s += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = *(const volatile uint8_t *)s++; n--; }
}

static void *w10_alloc(size_t bytes, uint32_t tag) {
    size_t aligned = (bytes + 15u) & ~(size_t)15u;
    size_t need = aligned + 16u;
    size_t pos = __atomic_fetch_add(&g_w10_pool_pos, need, __ATOMIC_RELAXED);
    if (pos > sizeof(g_w10_pool) || need > sizeof(g_w10_pool) - pos) return NULL;
    uint8_t *raw = &g_w10_pool[pos];
    ((uint64_t *)raw)[0] = (uint64_t)aligned;
    ((uint32_t *)raw)[2] = tag;
    ((uint32_t *)raw)[3] = 0x5741504Cu;
    w10_zero(raw + 16u, aligned);
    return raw + 16u;
}

static void w10_free(void *ptr) {
    if (!ptr) return;
    uintptr_t a = (uintptr_t)ptr;
    if (a >= (uintptr_t)&g_w10_pool[16] && a < (uintptr_t)&g_w10_pool[sizeof(g_w10_pool)]) {
        uint8_t *hdr = ((uint8_t *)ptr) - 16u;
        if (((uint32_t *)hdr)[3] == 0x5741504Cu) ((uint32_t *)hdr)[3] = 0xDEAD5741u;
    }
}

/* ---------- Ex* Cache-Aware Rundown & SoftBoot (8) ---------- */

static size_t w10_ExSizeOfRundownProtectionCacheAware(void) {
    return sizeof(W10CacheAwareRundown);
}

static void w10_ExInitializeRundownProtectionCacheAware(W10CacheAwareRundown *rp, size_t bytes) {
    if (!rp || bytes < sizeof(*rp)) return;
    w10_zero(rp, sizeof(*rp));
}

static void w10_ExReInitializeRundownProtectionCacheAware(W10CacheAwareRundown *rp) {
    if (rp) __atomic_store_n(&rp->count, 0ull, __ATOMIC_RELEASE);
}

static W10CacheAwareRundown *w10_ExAllocateCacheAwareRundownProtection(uint32_t pool_type, uint32_t tag) {
    (void)pool_type;
    W10CacheAwareRundown *rp = (W10CacheAwareRundown *)w10_alloc(sizeof(*rp), tag ? tag : 0x61437845u);
    if (rp) rp->pool_tag = tag;
    return rp;
}

static void w10_ExFreeCacheAwareRundownProtection(W10CacheAwareRundown *rp) {
    w10_free(rp);
}

static uint8_t w10_ExAcquireRundownProtectionCacheAware(W10CacheAwareRundown *rp) {
    if (!rp) return 0u;
    for (;;) {
        uint64_t cur = __atomic_load_n(&rp->count, __ATOMIC_ACQUIRE);
        if ((cur & W10_RUNDOWN_ACTIVE) != 0u) return 0u;
        uint64_t next = cur + (1ull << W10_RUNDOWN_COUNT_SHIFT);
        if (__atomic_compare_exchange_n(&rp->count, &cur, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return 1u;
    }
}

static void w10_ExReleaseRundownProtectionCacheAware(W10CacheAwareRundown *rp) {
    if (!rp) return;
    __atomic_fetch_sub(&rp->count, (1ull << W10_RUNDOWN_COUNT_SHIFT), __ATOMIC_RELEASE);
}

static void w10_ExWaitForRundownProtectionReleaseCacheAware(W10CacheAwareRundown *rp) {
    if (!rp) return;
    uint64_t cur = __atomic_load_n(&rp->count, __ATOMIC_ACQUIRE);
    for (;;) {
        if (__atomic_compare_exchange_n(&rp->count, &cur, cur | W10_RUNDOWN_ACTIVE, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
    }
    while ((__atomic_load_n(&rp->count, __ATOMIC_ACQUIRE) >> W10_RUNDOWN_COUNT_SHIFT) != 0u) {}
}

static uint8_t w10_ExIsSoftBoot(void) { return 0u; }

/* ---------- FsRtl* (2: 1 fn + 1 data global) ---------- */

static uint8_t w10_FsRtlIsSystemPagingFile(const void *file_obj) {
    (void)file_obj;
    return 0u;
}

/* ---------- Io* Storage / Mount / VPB / Shutdown / IRP (20) ---------- */

static void w10_IoAcquireVpbSpinLock(uint8_t *old_irql) {
    if (old_irql) *old_irql = 0u;
    while (__atomic_exchange_n(&g_w10_vpb_lock, 1ull, __ATOMIC_ACQUIRE) != 0ull) {}
}

static void w10_IoReleaseVpbSpinLock(uint8_t old_irql) {
    (void)old_irql;
    __atomic_store_n(&g_w10_vpb_lock, 0ull, __ATOMIC_RELEASE);
}

static void w10_IoAdjustStackSizeForRedirection(void *target_dev, void *src_dev, void *pad) {
    (void)target_dev; (void)src_dev; (void)pad;
}

static int32_t w10_IoGetBootDiskInformationLite(void *boot_info, uint32_t size) {
    if (!boot_info || size < 16u) return W10_STATUS_INVALID_PARAMETER;
    w10_zero(boot_info, size);
    return W10_STATUS_NOT_FOUND;
}

static W10Irp *w10_IoMakeAssociatedIrp(W10Irp *master_irp, int8_t stack_size) {
    if (!master_irp || stack_size <= 0) return NULL;
    size_t sz = sizeof(W10Irp) + (size_t)stack_size * 72u;
    W10Irp *irp = (W10Irp *)w10_alloc(sz, 0x72496F49u);
    if (!irp) return NULL;
    irp->type = 6;
    irp->size = (uint16_t)sz;
    irp->master_irp = master_irp;
    irp->flags = 0x08u; /* IRP_ASSOCIATED_IRP */
    __atomic_fetch_add(&g_w10_assoc_irp_seq, 1u, __ATOMIC_RELAXED);
    return irp;
}

static void w10_IoSetMasterIrpStatus(W10Irp *master_irp, int32_t status) {
    if (!master_irp) return;
    if (status < 0 && master_irp->io_status >= 0) master_irp->io_status = status;
}

static int32_t w10_IoPropagateIrpExtensionEx(W10Irp *dst, const W10Irp *src, uint32_t flags, void *ctx) {
    (void)flags; (void)ctx;
    if (!dst || !src) return W10_STATUS_INVALID_PARAMETER;
    return W10_STATUS_SUCCESS;
}

static void *w10_IoGetGenericIrpExtension(const W10Irp *irp, uint32_t type) {
    (void)irp; (void)type;
    return NULL;
}

static int32_t w10_IoSetGenericIrpExtension(W10Irp *irp, uint32_t type, void *ext) {
    (void)type; (void)ext;
    if (!irp) return W10_STATUS_INVALID_PARAMETER;
    return W10_STATUS_NOT_SUPPORTED;
}

static uint8_t w10_IoIsActivityTracingEnabled(void) { return 0u; }

static int32_t w10_IoCreateArcName(void *dev_obj) {
    if (!dev_obj) return W10_STATUS_INVALID_PARAMETER;
    __atomic_fetch_add(&g_w10_arc_count, 1ull, __ATOMIC_RELAXED);
    return W10_STATUS_SUCCESS;
}

static int32_t w10_IoCreateSymbolicLink2(const W10UnicodeString *sym_name, const W10UnicodeString *dev_name, uint32_t flags) {
    (void)flags;
    if (!sym_name || !dev_name || !sym_name->buffer || !dev_name->buffer) return W10_STATUS_INVALID_PARAMETER;
    __atomic_fetch_add(&g_w10_symlink2_count, 1ull, __ATOMIC_RELAXED);
    return W10_STATUS_SUCCESS;
}

static int32_t w10_IoRegisterShutdownNotification(void *dev_obj) {
    if (!dev_obj) return W10_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < 32u; i++) {
        if (!g_w10_shutdown_regs[i].in_use) {
            g_w10_shutdown_regs[i].device_obj = dev_obj;
            g_w10_shutdown_regs[i].last_chance = 0u;
            g_w10_shutdown_regs[i].in_use = 1u;
            return W10_STATUS_SUCCESS;
        }
    }
    return W10_STATUS_INSUFFICIENT_RESOURCES;
}

static int32_t w10_IoRegisterLastChanceShutdownNotification(void *dev_obj) {
    if (!dev_obj) return W10_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < 32u; i++) {
        if (!g_w10_shutdown_regs[i].in_use) {
            g_w10_shutdown_regs[i].device_obj = dev_obj;
            g_w10_shutdown_regs[i].last_chance = 1u;
            g_w10_shutdown_regs[i].in_use = 1u;
            return W10_STATUS_SUCCESS;
        }
    }
    return W10_STATUS_INSUFFICIENT_RESOURCES;
}

static void w10_IoUnregisterShutdownNotification(void *dev_obj) {
    if (!dev_obj) return;
    for (uint32_t i = 0u; i < 32u; i++) {
        if (g_w10_shutdown_regs[i].in_use && g_w10_shutdown_regs[i].device_obj == dev_obj) {
            w10_zero(&g_w10_shutdown_regs[i], sizeof(g_w10_shutdown_regs[i]));
        }
    }
}

static void w10_IoRegisterBootDriverReinitialization(void *drv_obj, W10BootReinitFn fn, void *ctx) {
    if (!drv_obj || !fn) return;
    for (uint32_t i = 0u; i < 16u; i++) {
        if (!g_w10_boot_reinit[i].in_use) {
            g_w10_boot_reinit[i].drv = drv_obj;
            g_w10_boot_reinit[i].fn = fn;
            g_w10_boot_reinit[i].ctx = ctx;
            g_w10_boot_reinit[i].in_use = 1u;
            return;
        }
    }
}

static int32_t w10_IoReportDetectedDevice(
    void *drv_obj, uint32_t iface_type, uint32_t bus_num, uint32_t slot_num,
    void *res_list, void *res_req, uint8_t res_assigned, void **dev_obj
) {
    (void)iface_type; (void)bus_num; (void)slot_num; (void)res_list; (void)res_req; (void)res_assigned;
    if (!drv_obj || !dev_obj) return W10_STATUS_INVALID_PARAMETER;
    *dev_obj = NULL;
    return W10_STATUS_NOT_SUPPORTED;
}

static int32_t w10_IoVolumeDeviceToDosName(void *vol_dev, W10UnicodeString *dos_name) {
    if (!vol_dev || !dos_name) return W10_STATUS_INVALID_PARAMETER;
    w10_zero(dos_name, sizeof(*dos_name));
    return W10_STATUS_NOT_FOUND;
}

static uint8_t w10_IoSetThreadHardErrorMode(uint8_t enable) {
    uint32_t prev_disabled = __atomic_exchange_n(&g_w10_hard_errors_disabled, enable ? 0u : 1u, __ATOMIC_ACQ_REL);
    return (uint8_t)(prev_disabled ? 0u : 1u);
}

static int32_t w10_IoCreateFile(
    void **file_handle, uint32_t access, void *obj_attrs, void *io_status,
    const int64_t *alloc_size, uint32_t attrs, uint32_t share, uint32_t disp,
    uint32_t opts, void *ea_buf, uint32_t ea_len, uint32_t create_type,
    void *extra_params, uint32_t internal_opts
) {
    (void)access; (void)io_status; (void)alloc_size; (void)attrs; (void)share; (void)disp;
    (void)opts; (void)ea_buf; (void)ea_len; (void)create_type; (void)extra_params; (void)internal_opts;
    if (!file_handle || !obj_attrs) return W10_STATUS_INVALID_PARAMETER;
    *file_handle = NULL;
    return W10_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* ---------- Mm* / Ob* / Po* (6) ---------- */

static void w10_MmResetDriverPaging(void *addr_in_section) { (void)addr_in_section; }

static void w10_ObDereferenceObjectDeferDelete(void *obj) {
    if (!obj) return;
    __atomic_fetch_sub((int32_t *)((uint8_t *)obj + 4u), 1, __ATOMIC_RELEASE);
}

static uint8_t w10_ObReferenceObjectSafe(void *obj) {
    if (!obj) return 0u;
    int32_t *rc = (int32_t *)((uint8_t *)obj + 4u);
    for (;;) {
        int32_t cur = __atomic_load_n(rc, __ATOMIC_ACQUIRE);
        if (cur <= 0) return 0u;
        if (__atomic_compare_exchange_n(rc, &cur, cur + 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return 1u;
    }
}

static int32_t w10_ObIsDosDeviceLocallyMapped(uint32_t index, uint8_t *mapped) {
    (void)index;
    if (!mapped) return W10_STATUS_INVALID_PARAMETER;
    *mapped = 0u;
    return W10_STATUS_SUCCESS;
}

static uint8_t w10_PoEnergyEstimationEnabled(void) { return 0u; }

static uint32_t w10_PoQueryWatchdogTime(void *pdo, uint32_t *wd_time) {
    if (!pdo || !wd_time) return 0u;
    *wd_time = 0u;
    return 0u;
}

/* ---------- Ps* Silo / HardErrors / Power (14: 13 fn + 1 data global) ---------- */

static void w10_PsUpdateComponentPower(void *eprocess, void *component, uint64_t power_units) {
    (void)eprocess; (void)component; (void)power_units;
}

static uint8_t w10_PsGetThreadHardErrorsAreDisabled(void *ethread) {
    (void)ethread;
    return (uint8_t)__atomic_load_n(&g_w10_hard_errors_disabled, __ATOMIC_ACQUIRE);
}

static void w10_PsSetThreadHardErrorsAreDisabled(void *ethread, uint8_t disabled) {
    (void)ethread;
    __atomic_store_n(&g_w10_hard_errors_disabled, disabled ? 1u : 0u, __ATOMIC_RELEASE);
}

static void *w10_PsGetHostSilo(void) {
    return (void *)&g_w10_host_silo_body;
}

static void *w10_PsGetJobSilo(void *job) {
    return job ? job : (void *)&g_w10_host_silo_body;
}

static uint8_t w10_PsIsHostSilo(void *silo) {
    return (uint8_t)((!silo || silo == (void *)&g_w10_host_silo_body) ? 1u : 0u);
}

static void *w10_PsAttachSiloToCurrentThread(void *silo) {
    return (void *)__atomic_exchange_n(&g_w10_current_silo, silo, __ATOMIC_ACQ_REL);
}

static void w10_PsDetachSiloFromCurrentThread(void *prev_silo) {
    __atomic_store_n(&g_w10_current_silo, prev_silo, __ATOMIC_RELEASE);
}

static uint32_t w10_PsAllocSiloContextSlot(uint32_t flags, uint32_t *slot) {
    (void)flags;
    if (!slot) return (uint32_t)W10_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < 32u; i++) {
        if (!g_w10_silo_slots[i].in_use) {
            g_w10_silo_slots[i].in_use = 1u;
            g_w10_silo_slots[i].permanent_ctx = NULL;
            *slot = i;
            return (uint32_t)W10_STATUS_SUCCESS;
        }
    }
    return (uint32_t)W10_STATUS_INSUFFICIENT_RESOURCES;
}

static uint32_t w10_PsFreeSiloContextSlot(uint32_t slot) {
    if (slot >= 32u || !g_w10_silo_slots[slot].in_use) return (uint32_t)W10_STATUS_INVALID_PARAMETER;
    g_w10_silo_slots[slot].in_use = 0u;
    g_w10_silo_slots[slot].permanent_ctx = NULL;
    return (uint32_t)W10_STATUS_SUCCESS;
}

static int32_t w10_PsCreateSiloContext(void *silo, uint32_t size, uint32_t pool_type, W10SiloCleanupFn cleanup, void **out_ctx) {
    (void)silo; (void)pool_type;
    if (!out_ctx) return W10_STATUS_INVALID_PARAMETER;
    W10SiloCtxHdr *hdr = (W10SiloCtxHdr *)w10_alloc(sizeof(W10SiloCtxHdr) + (size_t)size, 0x78436953u);
    if (!hdr) return W10_STATUS_NO_MEMORY;
    hdr->magic = 0x53494C4Fu;
    hdr->refs = 1;
    hdr->size = size;
    hdr->cleanup = cleanup;
    *out_ctx = (void *)(hdr + 1);
    return W10_STATUS_SUCCESS;
}

static void w10_PsDereferenceSiloContext(void *ctx) {
    if (!ctx) return;
    W10SiloCtxHdr *hdr = ((W10SiloCtxHdr *)ctx) - 1;
    if (hdr->magic != 0x53494C4Fu) return;
    if (__atomic_sub_fetch(&hdr->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (hdr->cleanup) hdr->cleanup(ctx);
        w10_free(hdr);
    }
}

static int32_t w10_PsInsertPermanentSiloContext(void *silo, uint32_t slot, void *ctx) {
    (void)silo;
    if (slot >= 32u || !g_w10_silo_slots[slot].in_use || !ctx) return W10_STATUS_INVALID_PARAMETER;
    if (g_w10_silo_slots[slot].permanent_ctx) return W10_STATUS_OBJECT_NAME_COLLISION;
    W10SiloCtxHdr *hdr = ((W10SiloCtxHdr *)ctx) - 1;
    if (hdr->magic == 0x53494C4Fu) __atomic_fetch_add(&hdr->refs, 1, __ATOMIC_RELAXED);
    g_w10_silo_slots[slot].permanent_ctx = ctx;
    return W10_STATUS_SUCCESS;
}

/* ---------- Rtl* CRC32 / AVL / SD / Trust / CRT (9) ---------- */

static uint32_t w10_RtlComputeCrc32(uint32_t initial, const void *buf, size_t len) {
    if (!buf && len > 0u) return initial;
    const uint8_t *p = (const uint8_t *)buf;
    uint32_t crc = ~initial;
    for (size_t i = 0u; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static void *w10_RtlLookupElementGenericTableAvl(W10RtlAvlTable *tbl, void *buf) {
    if (!tbl || !buf || !tbl->compare_routine) return NULL;
    W10AvlCompareFn cmp = (W10AvlCompareFn)(uintptr_t)tbl->compare_routine;
    for (uint32_t i = 0u; i < 128u; i++) {
        if (g_w10_avl_slots[i].in_use && g_w10_avl_slots[i].table == tbl) {
            if (cmp(tbl, buf, g_w10_avl_slots[i].data) == 2) { /* GenericEqual = 2 */
                return g_w10_avl_slots[i].data;
            }
        }
    }
    return NULL;
}

static void *w10_RtlInsertElementGenericTableAvl(W10RtlAvlTable *tbl, void *buf, uint32_t size, uint8_t *new_elem) {
    if (new_elem) *new_elem = 0u;
    if (!tbl || !buf || !tbl->compare_routine || !tbl->allocate_routine) return NULL;
    void *existing = w10_RtlLookupElementGenericTableAvl(tbl, buf);
    if (existing) return existing;
    W10AvlAllocFn alloc_fn = (W10AvlAllocFn)(uintptr_t)tbl->allocate_routine;
    for (uint32_t i = 0u; i < 128u; i++) {
        if (!g_w10_avl_slots[i].in_use) {
            uint8_t *node = (uint8_t *)alloc_fn(tbl, 32u + size);
            if (!node) return NULL;
            void *data = (void *)(node + 32u);
            w10_copy(data, buf, size);
            g_w10_avl_slots[i].table = tbl;
            g_w10_avl_slots[i].node = node;
            g_w10_avl_slots[i].data = data;
            g_w10_avl_slots[i].in_use = 1u;
            tbl->number_elements++;
            if (new_elem) *new_elem = 1u;
            return data;
        }
    }
    return NULL;
}

static uint8_t w10_RtlDeleteElementGenericTableAvl(W10RtlAvlTable *tbl, void *buf) {
    if (!tbl || !buf || !tbl->compare_routine) return 0u;
    W10AvlCompareFn cmp = (W10AvlCompareFn)(uintptr_t)tbl->compare_routine;
    W10AvlFreeFn free_fn = (W10AvlFreeFn)(uintptr_t)tbl->free_routine;
    for (uint32_t i = 0u; i < 128u; i++) {
        if (g_w10_avl_slots[i].in_use && g_w10_avl_slots[i].table == tbl) {
            if (cmp(tbl, buf, g_w10_avl_slots[i].data) == 2) {
                void *node = g_w10_avl_slots[i].node;
                w10_zero(&g_w10_avl_slots[i], sizeof(g_w10_avl_slots[i]));
                if (tbl->number_elements > 0u) tbl->number_elements--;
                tbl->delete_count++;
                if (free_fn && node) free_fn(tbl, node);
                return 1u;
            }
        }
    }
    return 0u;
}

static int32_t w10_RtlSetGroupSecurityDescriptor(void *sd_ptr, void *group, uint8_t defaulted) {
    if (!sd_ptr) return W10_STATUS_INVALID_PARAMETER;
    W10SdHeader *hdr = (W10SdHeader *)sd_ptr;
    if (hdr->revision != 1u || (hdr->control & W10_SD_SELF_RELATIVE)) return W10_STATUS_INVALID_SECURITY_DESCR;
    ((W10SdAbsolute *)sd_ptr)->group = group;
    if (defaulted) hdr->control |= W10_SD_GROUP_DEFAULTED;
    else hdr->control &= (uint16_t)~W10_SD_GROUP_DEFAULTED;
    return W10_STATUS_SUCCESS;
}

static int32_t w10_RtlSetSaclSecurityDescriptor(void *sd_ptr, uint8_t present, void *sacl, uint8_t defaulted) {
    if (!sd_ptr) return W10_STATUS_INVALID_PARAMETER;
    W10SdHeader *hdr = (W10SdHeader *)sd_ptr;
    if (hdr->revision != 1u || (hdr->control & W10_SD_SELF_RELATIVE)) return W10_STATUS_INVALID_SECURITY_DESCR;
    if (!present) {
        hdr->control &= (uint16_t)~(W10_SD_SACL_PRESENT | W10_SD_SACL_DEFAULTED);
        ((W10SdAbsolute *)sd_ptr)->sacl = NULL;
        return W10_STATUS_SUCCESS;
    }
    hdr->control |= W10_SD_SACL_PRESENT;
    ((W10SdAbsolute *)sd_ptr)->sacl = sacl;
    if (defaulted) hdr->control |= W10_SD_SACL_DEFAULTED;
    else hdr->control &= (uint16_t)~W10_SD_SACL_DEFAULTED;
    return W10_STATUS_SUCCESS;
}

static int32_t w10_RtlAddProcessTrustLabelAce(
    W10AclHeader *acl, uint32_t ace_rev, uint32_t ace_flags,
    const uint8_t *sid, uint32_t ace_type, uint32_t mask
) {
    (void)ace_rev;
    if (!acl || !sid) return W10_STATUS_INVALID_PARAMETER;
    uint32_t sid_len = 8u + (uint32_t)sid[1] * 4u;
    uint32_t ace_sz = 8u + sid_len;
    uint32_t used = sizeof(W10AclHeader);
    uint8_t *cur = ((uint8_t *)acl) + sizeof(W10AclHeader);
    for (uint16_t i = 0u; i < acl->ace_count; i++) {
        uint16_t sz = *(const uint16_t *)(cur + 2u);
        if (sz < 8u || used + sz > acl->acl_size) break;
        used += sz;
        cur += sz;
    }
    if (used + ace_sz > acl->acl_size) return W10_STATUS_BUFFER_TOO_SMALL;
    cur[0] = (uint8_t)ace_type;
    cur[1] = (uint8_t)ace_flags;
    *(uint16_t *)(cur + 2u) = (uint16_t)ace_sz;
    *(uint32_t *)(cur + 4u) = mask;
    w10_copy(cur + 8u, sid, sid_len);
    acl->ace_count++;
    return W10_STATUS_SUCCESS;
}

static int32_t w10_RtlCheckPortableOperatingSystem(uint8_t *is_portable) {
    if (!is_portable) return W10_STATUS_INVALID_PARAMETER;
    *is_portable = 0u;
    return W10_STATUS_SUCCESS;
}

static int32_t w10_RtlCreateSystemVolumeInformationFolder(const W10UnicodeString *vol_root) {
    if (!vol_root || !vol_root->buffer) return W10_STATUS_INVALID_PARAMETER;
    return W10_STATUS_NOT_IMPLEMENTED;
}

static int w10_itow_s(int32_t value, uint16_t *buf, size_t size_in_words, int32_t radix) {
    if (!buf || size_in_words == 0u || radix < 2 || radix > 36) return 22; /* EINVAL */
    static const char digits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    uint16_t tmp[40];
    size_t len = 0u;
    int neg = (value < 0 && radix == 10);
    uint32_t u = neg ? (uint32_t)(-(int64_t)value) : (uint32_t)value;
    if (u == 0u) tmp[len++] = '0';
    while (u != 0u && len < 40u) {
        tmp[len++] = (uint16_t)digits[u % (uint32_t)radix];
        u /= (uint32_t)radix;
    }
    if (neg) tmp[len++] = '-';
    if (len + 1u > size_in_words) { buf[0] = 0u; return 34; /* ERANGE */ }
    for (size_t i = 0u; i < len; i++) buf[i] = tmp[len - 1u - i];
    buf[len] = 0u;
    return 0;
}

/* ---------- Strictly ASCII-sorted lookup table (62 exports) ---------- */

const NorthWave10ShimEntry g_north_wave10_shims[] = {
    { "ExAcquireRundownProtectionCacheAware", (void *)(uintptr_t)&w10_ExAcquireRundownProtectionCacheAware },
    { "ExAllocateCacheAwareRundownProtection", (void *)(uintptr_t)&w10_ExAllocateCacheAwareRundownProtection },
    { "ExFreeCacheAwareRundownProtection", (void *)(uintptr_t)&w10_ExFreeCacheAwareRundownProtection },
    { "ExInitializeRundownProtectionCacheAware", (void *)(uintptr_t)&w10_ExInitializeRundownProtectionCacheAware },
    { "ExIsSoftBoot", (void *)(uintptr_t)&w10_ExIsSoftBoot },
    { "ExReInitializeRundownProtectionCacheAware", (void *)(uintptr_t)&w10_ExReInitializeRundownProtectionCacheAware },
    { "ExReleaseRundownProtectionCacheAware", (void *)(uintptr_t)&w10_ExReleaseRundownProtectionCacheAware },
    { "ExSizeOfRundownProtectionCacheAware", (void *)(uintptr_t)&w10_ExSizeOfRundownProtectionCacheAware },
    { "ExWaitForRundownProtectionReleaseCacheAware", (void *)(uintptr_t)&w10_ExWaitForRundownProtectionReleaseCacheAware },
    { "FsRtlIsSystemPagingFile", (void *)(uintptr_t)&w10_FsRtlIsSystemPagingFile },
    { "FsRtlLegalAnsiCharacterArray", (void *)(uintptr_t)&g_w10_fsrtl_legal_ansi_chars[0] },
    { "IoAcquireVpbSpinLock", (void *)(uintptr_t)&w10_IoAcquireVpbSpinLock },
    { "IoAdjustStackSizeForRedirection", (void *)(uintptr_t)&w10_IoAdjustStackSizeForRedirection },
    { "IoCreateArcName", (void *)(uintptr_t)&w10_IoCreateArcName },
    { "IoCreateFile", (void *)(uintptr_t)&w10_IoCreateFile },
    { "IoCreateSymbolicLink2", (void *)(uintptr_t)&w10_IoCreateSymbolicLink2 },
    { "IoGetBootDiskInformationLite", (void *)(uintptr_t)&w10_IoGetBootDiskInformationLite },
    { "IoGetGenericIrpExtension", (void *)(uintptr_t)&w10_IoGetGenericIrpExtension },
    { "IoIsActivityTracingEnabled", (void *)(uintptr_t)&w10_IoIsActivityTracingEnabled },
    { "IoMakeAssociatedIrp", (void *)(uintptr_t)&w10_IoMakeAssociatedIrp },
    { "IoPropagateIrpExtensionEx", (void *)(uintptr_t)&w10_IoPropagateIrpExtensionEx },
    { "IoRegisterBootDriverReinitialization", (void *)(uintptr_t)&w10_IoRegisterBootDriverReinitialization },
    { "IoRegisterLastChanceShutdownNotification", (void *)(uintptr_t)&w10_IoRegisterLastChanceShutdownNotification },
    { "IoRegisterShutdownNotification", (void *)(uintptr_t)&w10_IoRegisterShutdownNotification },
    { "IoReleaseVpbSpinLock", (void *)(uintptr_t)&w10_IoReleaseVpbSpinLock },
    { "IoReportDetectedDevice", (void *)(uintptr_t)&w10_IoReportDetectedDevice },
    { "IoSetGenericIrpExtension", (void *)(uintptr_t)&w10_IoSetGenericIrpExtension },
    { "IoSetMasterIrpStatus", (void *)(uintptr_t)&w10_IoSetMasterIrpStatus },
    { "IoSetThreadHardErrorMode", (void *)(uintptr_t)&w10_IoSetThreadHardErrorMode },
    { "IoUnregisterShutdownNotification", (void *)(uintptr_t)&w10_IoUnregisterShutdownNotification },
    { "IoVolumeDeviceToDosName", (void *)(uintptr_t)&w10_IoVolumeDeviceToDosName },
    { "KdDebuggerNotPresent", (void *)(uintptr_t)&g_w10_kd_debugger_not_present },
    { "MmResetDriverPaging", (void *)(uintptr_t)&w10_MmResetDriverPaging },
    { "ObDereferenceObjectDeferDelete", (void *)(uintptr_t)&w10_ObDereferenceObjectDeferDelete },
    { "ObIsDosDeviceLocallyMapped", (void *)(uintptr_t)&w10_ObIsDosDeviceLocallyMapped },
    { "ObReferenceObjectSafe", (void *)(uintptr_t)&w10_ObReferenceObjectSafe },
    { "PoEnergyEstimationEnabled", (void *)(uintptr_t)&w10_PoEnergyEstimationEnabled },
    { "PoQueryWatchdogTime", (void *)(uintptr_t)&w10_PoQueryWatchdogTime },
    { "PsAllocSiloContextSlot", (void *)(uintptr_t)&w10_PsAllocSiloContextSlot },
    { "PsAttachSiloToCurrentThread", (void *)(uintptr_t)&w10_PsAttachSiloToCurrentThread },
    { "PsCreateSiloContext", (void *)(uintptr_t)&w10_PsCreateSiloContext },
    { "PsDereferenceSiloContext", (void *)(uintptr_t)&w10_PsDereferenceSiloContext },
    { "PsDetachSiloFromCurrentThread", (void *)(uintptr_t)&w10_PsDetachSiloFromCurrentThread },
    { "PsFreeSiloContextSlot", (void *)(uintptr_t)&w10_PsFreeSiloContextSlot },
    { "PsGetHostSilo", (void *)(uintptr_t)&w10_PsGetHostSilo },
    { "PsGetJobSilo", (void *)(uintptr_t)&w10_PsGetJobSilo },
    { "PsGetThreadHardErrorsAreDisabled", (void *)(uintptr_t)&w10_PsGetThreadHardErrorsAreDisabled },
    { "PsInsertPermanentSiloContext", (void *)(uintptr_t)&w10_PsInsertPermanentSiloContext },
    { "PsIsHostSilo", (void *)(uintptr_t)&w10_PsIsHostSilo },
    { "PsJobType", (void *)(uintptr_t)&g_w10_ps_job_type },
    { "PsSetThreadHardErrorsAreDisabled", (void *)(uintptr_t)&w10_PsSetThreadHardErrorsAreDisabled },
    { "PsUpdateComponentPower", (void *)(uintptr_t)&w10_PsUpdateComponentPower },
    { "RtlAddProcessTrustLabelAce", (void *)(uintptr_t)&w10_RtlAddProcessTrustLabelAce },
    { "RtlCheckPortableOperatingSystem", (void *)(uintptr_t)&w10_RtlCheckPortableOperatingSystem },
    { "RtlComputeCrc32", (void *)(uintptr_t)&w10_RtlComputeCrc32 },
    { "RtlCreateSystemVolumeInformationFolder", (void *)(uintptr_t)&w10_RtlCreateSystemVolumeInformationFolder },
    { "RtlDeleteElementGenericTableAvl", (void *)(uintptr_t)&w10_RtlDeleteElementGenericTableAvl },
    { "RtlInsertElementGenericTableAvl", (void *)(uintptr_t)&w10_RtlInsertElementGenericTableAvl },
    { "RtlLookupElementGenericTableAvl", (void *)(uintptr_t)&w10_RtlLookupElementGenericTableAvl },
    { "RtlSetGroupSecurityDescriptor", (void *)(uintptr_t)&w10_RtlSetGroupSecurityDescriptor },
    { "RtlSetSaclSecurityDescriptor", (void *)(uintptr_t)&w10_RtlSetSaclSecurityDescriptor },
    { "_itow_s", (void *)(uintptr_t)&w10_itow_s },
};

size_t north_wave10_shim_count(void) {
    return sizeof(g_north_wave10_shims) / sizeof(g_north_wave10_shims[0]);
}

static int w10_ascii_cmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

void *north_find_wave10_shim(const char *name) {
    if (!name) return NULL;
    size_t lo = 0u;
    size_t hi = north_wave10_shim_count();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = w10_ascii_cmp(name, g_north_wave10_shims[mid].name);
        if (c == 0) return g_north_wave10_shims[mid].fn;
        if (c < 0) hi = mid;
        else lo = mid + 1u;
    }
    return NULL;
}
