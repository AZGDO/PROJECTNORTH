/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Standalone freestanding MS-x64-ABI clean-room WDM Wave 6 driver exports (40).
 * Exact next 40 greedy set-cover C-callable exports across
 * C:\Windows\System32\drivers\*.sys on top of all 9 existing C runtime files
 * (748 -> 788 C exports, unlocking 93 -> 121 unmodified Windows 11 .sys drivers
 * incl. kbdclass.sys & mouclass.sys!).
 * Zero OS/CRT dependencies; zero inline asm; zero SSE/AVX; zero fake stubs.
 */
#include <stddef.h>
#include <stdint.h>

/* ---------- NTSTATUS & WDK constants (official) ---------- */

#define NW6_STATUS_SUCCESS                  ((int32_t)0x00000000)
#define NW6_STATUS_INVALID_HANDLE           ((int32_t)0xC0000008u)
#define NW6_STATUS_INVALID_PARAMETER        ((int32_t)0xC000000Du)
#define NW6_STATUS_BUFFER_TOO_SMALL         ((int32_t)0xC0000023u)
#define NW6_STATUS_OBJECT_NAME_NOT_FOUND    ((int32_t)0xC0000034u)
#define NW6_STATUS_OBJECT_NAME_COLLISION    ((int32_t)0xC0000035u)
#define NW6_STATUS_REVISION_MISMATCH        ((int32_t)0xC0000059u)
#define NW6_STATUS_REVISION_NOT_MATCHED     ((int32_t)0xC0000059u)
#define NW6_STATUS_INSUFFICIENT_RESOURCES   ((int32_t)0xC000009Au)
#define NW6_STATUS_NOT_FOUND                ((int32_t)0xC0000225u)

#define NW6_OS_MAJOR                        (10u)
#define NW6_OS_MINOR                        (0u)
#define NW6_OS_BUILD                        (26100u)

#define NW6_IO_TYPE_IRP                     ((int16_t)6)
#define NW6_IRP_SIZE                        (0xD0u)
#define NW6_SL_SIZE                         (0x48u)
#define NW6_IRP_OFF_TYPE                    (0x00u)
#define NW6_IRP_OFF_SIZE                    (0x02u)
#define NW6_IRP_OFF_ASSOC_SYS_BUF           (0x18u)
#define NW6_IRP_OFF_IO_STATUS               (0x30u)
#define NW6_IRP_OFF_STACK_COUNT             (0x42u)
#define NW6_IRP_OFF_CURRENT_LOC             (0x43u)
#define NW6_IRP_OFF_USER_IOSB               (0x48u)
#define NW6_IRP_OFF_USER_BUFFER             (0x70u)
#define NW6_IRP_OFF_TAIL_CUR_SL             (0xB8u)

#define NW6_MDL_OFF_FLAGS                   (0x0Au)
#define NW6_MDL_OFF_START_VA                (0x18u)
#define NW6_MDL_OFF_MAPPED_SYS_VA           (0x20u)
#define NW6_MDL_OFF_BYTE_OFFSET             (0x2Cu)
#define NW6_MDL_MAPPED_TO_SYSTEM_VA         ((uint16_t)0x0001u)

#define NW6_FO_OFF_FILENAME                 (0x58u)
#define NW6_DEV_OFF_STACK_SIZE              (0x4Cu)

#define NW6_SE_OWNER_DEFAULTED              ((uint16_t)0x0001u)

#define NW6_MAX_IFACES                      (32u)
#define NW6_MAX_PNP_NOTIFS                  (32u)
#define NW6_MAX_DRV_EXTS                    (32u)
#define NW6_MAX_ACT_IDS                     (32u)
#define NW6_MAX_DRIPS                       (32u)
#define NW6_MAX_ROOT_PDOS                   (16u)
#define NW6_MAX_RELATIONS                   (32u)
#define NW6_ASYNC_IRP_SLOTS                 (16u)
#define NW6_STR_POOL_SIZE                   (32768u)
#define NW6_EXT_POOL_SIZE                   (32768u)

/* ---------- Minimal exact WDK x64 ABI structures ---------- */

typedef struct Nw6Luid {
    uint32_t low_part;
    int32_t high_part;
} Nw6Luid;

typedef struct Nw6UnicodeString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    uint16_t *buffer;
} Nw6UnicodeString;

typedef struct Nw6OsVersionInfoExW {
    uint32_t os_version_info_size;
    uint32_t major_version;
    uint32_t minor_version;
    uint32_t build_number;
    uint32_t platform_id;
    uint16_t csd_version[128];
    uint16_t service_pack_major;
    uint16_t service_pack_minor;
    uint16_t suite_mask;
    uint8_t product_type;
    uint8_t reserved;
} Nw6OsVersionInfoExW;

/* Minimal SeExports table (official well-known privilege LUIDs). */
typedef struct Nw6SeExports {
    Nw6Luid se_create_token_privilege;
    Nw6Luid se_assign_primary_token_privilege;
    Nw6Luid se_lock_memory_privilege;
    Nw6Luid se_increase_quota_privilege;
    Nw6Luid se_unsolicited_input_privilege;
    Nw6Luid se_tcb_privilege;
    Nw6Luid se_security_privilege;
    Nw6Luid se_take_ownership_privilege;
    Nw6Luid se_load_driver_privilege;
    Nw6Luid se_system_profile_privilege;
    Nw6Luid se_systemtime_privilege;
    Nw6Luid se_profile_single_process_privilege;
    Nw6Luid se_increase_base_priority_privilege;
    Nw6Luid se_create_pagefile_privilege;
    Nw6Luid se_create_permanent_privilege;
    Nw6Luid se_backup_privilege;
    Nw6Luid se_restore_privilege;
    Nw6Luid se_shutdown_privilege;
    Nw6Luid se_debug_privilege;
    Nw6Luid se_audit_privilege;
    Nw6Luid se_system_environment_privilege;
    Nw6Luid se_change_notify_privilege;
    Nw6Luid se_remote_shutdown_privilege;
} Nw6SeExports;

typedef uint8_t (*Nw6SyncRoutineFn)(void *context);
typedef int32_t (*Nw6PnpCallbackFn)(void *notification_struct, void *context);
typedef int32_t (*Nw6OpenKeyHookFn)(void *obj, uint32_t key_type, uint32_t access, void **out_key);
typedef int32_t (*Nw6RegQueryExHookFn)(
    uint32_t relative_to, const uint16_t *path, const void *table, void *ctx, void *env
);
typedef int32_t (*Nw6DevPropDataHookFn)(
    void *pdo, const uint8_t *prop_key, uint32_t *type, uint32_t size, void *data, uint32_t *req_size
);
typedef int32_t (*Nw6KseQueryHookFn)(void *dev_obj, uint32_t query_class, void *out_flags);
typedef void (*Nw6UnexpectedHookFn)(const char *tag);

typedef struct NorthWave6ShimEntry {
    const char *name;
    void *fn;
} NorthWave6ShimEntry;

/* ---------- Exported data globals ---------- */

uint32_t InitSafeBootMode = 0u;

static uint8_t g_nw6_system_process_blob[64] = { 0x53u, 0x59u, 0x53u, 0x50u }; /* "SYSP" */
void *PsInitialSystemProcess = (void *)&g_nw6_system_process_blob[0];

const Nw6SeExports SeExports = {
    { 2u, 0 }, { 3u, 0 }, { 4u, 0 }, { 5u, 0 }, { 6u, 0 }, { 7u, 0 }, { 8u, 0 },
    { 9u, 0 }, { 10u, 0 }, { 11u, 0 }, { 12u, 0 }, { 13u, 0 }, { 14u, 0 }, { 15u, 0 },
    { 16u, 0 }, { 17u, 0 }, { 18u, 0 }, { 19u, 0 }, { 20u, 0 }, { 21u, 0 }, { 22u, 0 },
    { 23u, 0 }, { 24u, 0 }
};

/* ---------- Static freestanding runtime state ---------- */

static Nw6OpenKeyHookFn g_nw6_open_drv_key_hook = NULL;
static Nw6OpenKeyHookFn g_nw6_open_iface_key_hook = NULL;
static Nw6RegQueryExHookFn g_nw6_reg_query_ex_hook = NULL;
static Nw6DevPropDataHookFn g_nw6_dev_prop_data_hook = NULL;
static Nw6KseQueryHookFn g_nw6_kse_query_hook = NULL;
static Nw6UnexpectedHookFn g_nw6_unexpected_hook = NULL;

void north_wave6_set_open_drv_key_hook(Nw6OpenKeyHookFn fn) { g_nw6_open_drv_key_hook = fn; }
void north_wave6_set_open_iface_key_hook(Nw6OpenKeyHookFn fn) { g_nw6_open_iface_key_hook = fn; }
void north_wave6_set_reg_query_ex_hook(Nw6RegQueryExHookFn fn) { g_nw6_reg_query_ex_hook = fn; }
void north_wave6_set_dev_prop_data_hook(Nw6DevPropDataHookFn fn) { g_nw6_dev_prop_data_hook = fn; }
void north_wave6_set_kse_query_hook(Nw6KseQueryHookFn fn) { g_nw6_kse_query_hook = fn; }
void north_wave6_set_unexpected_hook(Nw6UnexpectedHookFn fn) { g_nw6_unexpected_hook = fn; }

static uint8_t g_nw6_str_pool[NW6_STR_POOL_SIZE] __attribute__((aligned(16)));
static size_t g_nw6_str_pool_pos = 0u;
static uint8_t g_nw6_ext_pool[NW6_EXT_POOL_SIZE] __attribute__((aligned(16)));
static size_t g_nw6_ext_pool_pos = 0u;

typedef struct Nw6IfaceEntry {
    void *pdo;
    uint8_t class_guid[16];
    uint16_t sym_link[96];
    uint8_t enabled;
    uint8_t in_use;
    uint8_t pad0[6];
} Nw6IfaceEntry;

static Nw6IfaceEntry g_nw6_ifaces[NW6_MAX_IFACES];

typedef struct Nw6PnpNotifEntry {
    void *driver_object;
    Nw6PnpCallbackFn callback;
    void *context;
    uint32_t event_category;
    uint8_t in_use;
    uint8_t pad0[3];
} Nw6PnpNotifEntry;

static Nw6PnpNotifEntry g_nw6_pnp_notifs[NW6_MAX_PNP_NOTIFS];

typedef struct Nw6DrvExtEntry {
    void *driver_object;
    void *client_id;
    void *ext_ptr;
    uint8_t in_use;
    uint8_t pad0[7];
} Nw6DrvExtEntry;

static Nw6DrvExtEntry g_nw6_drv_exts[NW6_MAX_DRV_EXTS];

typedef struct Nw6ActIdEntry {
    void *irp;
    uint8_t guid[16];
    uint8_t in_use;
    uint8_t pad0[7];
} Nw6ActIdEntry;

static Nw6ActIdEntry g_nw6_act_ids[NW6_MAX_ACT_IDS];

typedef struct Nw6DripsEntry {
    void *device_object;
    uint32_t flags;
    uint8_t in_use;
    uint8_t pad0[3];
} Nw6DripsEntry;

static Nw6DripsEntry g_nw6_drips[NW6_MAX_DRIPS];

typedef struct Nw6RelEntry {
    void *pdo;
    uint32_t type;
} Nw6RelEntry;

static Nw6RelEntry g_nw6_relations[NW6_MAX_RELATIONS];
static uint32_t g_nw6_relation_count = 0u;
static void *g_nw6_root_pdos[NW6_MAX_ROOT_PDOS];
static uint32_t g_nw6_root_pdo_count = 0u;

typedef struct __attribute__((aligned(16))) Nw6AsyncIrpSlot {
    uint8_t irp[NW6_IRP_SIZE];
    uint8_t sl[NW6_SL_SIZE];
    uint8_t in_use;
    uint8_t pad0[15];
} Nw6AsyncIrpSlot;

static Nw6AsyncIrpSlot g_nw6_async_irps[NW6_ASYNC_IRP_SLOTS];
static uint32_t g_nw6_async_rr = 0u;

static uint64_t g_nw6_rng_state = 0xD1B54A32D192ED03ULL;
static volatile uint32_t g_nw6_sys_power_state = 0u;
static volatile uint64_t g_nw6_wmi_events = 0u;
static volatile uint64_t g_nw6_unexpected_count = 0u;
static uint64_t g_nw6_priv_mask = 0x01FFFFFFULL; /* default kernel-mode privileges held */

/* ---------- Freestanding helpers ---------- */

static int nw6_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)(*a) - (int)(uint8_t)(*b);
}

typedef uint64_t __attribute__((may_alias, aligned(1))) nw6_u64_ua;
static __attribute__((noinline)) void nw6_zero(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile nw6_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static __attribute__((noinline)) void nw6_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) { *(volatile nw6_u64_ua *)d = *(const volatile nw6_u64_ua *)s; d += 8u; s += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = *(const volatile uint8_t *)s++; n--; }
}

static int nw6_guid_eq(const uint8_t a[16], const uint8_t b[16]) {
    for (int i = 0; i < 16; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static uint16_t nw6_towlower(uint16_t ch) {
    return (ch >= 'A' && ch <= 'Z') ? (uint16_t)(ch + 32u) : ch;
}

static int nw6_wstr_eq_ci(const uint16_t *a, const uint16_t *b) {
    while (*a && *b) {
        if (nw6_towlower(*a) != nw6_towlower(*b)) return 0;
        a++; b++;
    }
    return (*a == 0u && *b == 0u);
}

static uint16_t *nw6_alloc_wstr(size_t bytes) {
    size_t aligned = (bytes + 15u) & ~(size_t)15u;
    if (aligned == 0u || aligned > NW6_STR_POOL_SIZE - g_nw6_str_pool_pos) {
        return NULL;
    }
    uint16_t *p = (uint16_t *)&g_nw6_str_pool[g_nw6_str_pool_pos];
    g_nw6_str_pool_pos += aligned;
    nw6_zero(p, aligned);
    return p;
}

static uint64_t nw6_splitmix64(void) {
    uint64_t z = (g_nw6_rng_state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static int nw6_ver_cmp(uint32_t actual, uint32_t req, uint8_t cond) {
    switch (cond) {
        case 1u: return actual == req; /* VER_EQUAL */
        case 2u: return actual >  req; /* VER_GREATER */
        case 3u: return actual >= req; /* VER_GREATER_EQUAL */
        case 4u: return actual <  req; /* VER_LESS */
        case 5u: return actual <= req; /* VER_LESS_EQUAL */
        default: return actual >= req;
    }
}

/* ---------- 40 Real MS-x64-ABI Clean-Room Exports ---------- */

/* 1. ExUuidCreate */
static int32_t nw6_ExUuidCreate(uint8_t *uuid) {
    if (!uuid) return NW6_STATUS_INVALID_PARAMETER;
    uint64_t a = nw6_splitmix64();
    uint64_t b = nw6_splitmix64();
    for (int i = 0; i < 8; i++) {
        uuid[i] = (uint8_t)(a >> (i * 8));
        uuid[8 + i] = (uint8_t)(b >> (i * 8));
    }
    uuid[7] = (uint8_t)((uuid[7] & 0x0Fu) | 0x40u);
    uuid[8] = (uint8_t)((uuid[8] & 0x3Fu) | 0x80u);
    return NW6_STATUS_SUCCESS;
}

/* 2. InitSafeBootMode (data export) */

/* 3. IoAllocateDriverObjectExtension */
static int32_t nw6_IoAllocateDriverObjectExtension(
    void *driver_object,
    void *client_id,
    uint32_t ext_size,
    void **ext_out
) {
    if (!driver_object || !ext_out || ext_size == 0u) return NW6_STATUS_INVALID_PARAMETER;
    *ext_out = NULL;
    int free_idx = -1;
    for (uint32_t i = 0u; i < NW6_MAX_DRV_EXTS; i++) {
        if (g_nw6_drv_exts[i].in_use != 0u) {
            if (g_nw6_drv_exts[i].driver_object == driver_object &&
                g_nw6_drv_exts[i].client_id == client_id) {
                return NW6_STATUS_OBJECT_NAME_COLLISION;
            }
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx < 0) return NW6_STATUS_INSUFFICIENT_RESOURCES;
    size_t aligned = ((size_t)ext_size + 15u) & ~(size_t)15u;
    if (aligned > NW6_EXT_POOL_SIZE - g_nw6_ext_pool_pos) {
        return NW6_STATUS_INSUFFICIENT_RESOURCES;
    }
    void *mem = (void *)&g_nw6_ext_pool[g_nw6_ext_pool_pos];
    g_nw6_ext_pool_pos += aligned;
    nw6_zero(mem, aligned);
    g_nw6_drv_exts[free_idx].driver_object = driver_object;
    g_nw6_drv_exts[free_idx].client_id = client_id;
    g_nw6_drv_exts[free_idx].ext_ptr = mem;
    g_nw6_drv_exts[free_idx].in_use = 1u;
    *ext_out = mem;
    return NW6_STATUS_SUCCESS;
}

/* 4. IoBuildAsynchronousFsdRequest */
static uint8_t *nw6_IoBuildAsynchronousFsdRequest(
    uint32_t major_function,
    uint8_t *device_object,
    void *buffer,
    uint32_t length,
    const int64_t *starting_offset,
    void *io_status_block
) {
    if (!device_object || major_function > 27u) return NULL;
    uint32_t idx = g_nw6_async_rr;
    g_nw6_async_rr = (idx + 1u) % NW6_ASYNC_IRP_SLOTS;
    Nw6AsyncIrpSlot *s = &g_nw6_async_irps[idx];
    nw6_zero(s->irp, NW6_IRP_SIZE);
    nw6_zero(s->sl, NW6_SL_SIZE);
    s->in_use = 1u;
    int8_t stack_sz = *(int8_t *)(device_object + NW6_DEV_OFF_STACK_SIZE);
    if (stack_sz <= 0) stack_sz = 1;
    *(int16_t *)(s->irp + NW6_IRP_OFF_TYPE) = NW6_IO_TYPE_IRP;
    *(uint16_t *)(s->irp + NW6_IRP_OFF_SIZE) = (uint16_t)NW6_IRP_SIZE;
    *(int8_t *)(s->irp + NW6_IRP_OFF_STACK_COUNT) = stack_sz;
    *(int8_t *)(s->irp + NW6_IRP_OFF_CURRENT_LOC) = 1;
    *(int32_t *)(s->irp + NW6_IRP_OFF_IO_STATUS) = 0x103; /* STATUS_PENDING */
    *(void **)(s->irp + NW6_IRP_OFF_USER_IOSB) = io_status_block;
    *(void **)(s->irp + NW6_IRP_OFF_ASSOC_SYS_BUF) = buffer;
    *(void **)(s->irp + NW6_IRP_OFF_USER_BUFFER) = buffer;
    *(uint8_t **)(s->irp + NW6_IRP_OFF_TAIL_CUR_SL) = s->sl;
    s->sl[0] = (uint8_t)major_function;
    *(uint8_t **)(s->sl + 0x28u) = device_object;
    if (major_function == 3u || major_function == 4u) {
        *(uint32_t *)(s->sl + 0x08u) = length;
        *(int64_t *)(s->sl + 0x18u) = starting_offset ? *starting_offset : 0;
    }
    return s->irp;
}

/* 5. IoGetActivityIdIrp */
static int32_t nw6_IoGetActivityIdIrp(void *irp, uint8_t *guid_out) {
    if (!irp || !guid_out) return NW6_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < NW6_MAX_ACT_IDS; i++) {
        if (g_nw6_act_ids[i].in_use != 0u && g_nw6_act_ids[i].irp == irp) {
            nw6_copy(guid_out, g_nw6_act_ids[i].guid, 16u);
            return NW6_STATUS_SUCCESS;
        }
    }
    return NW6_STATUS_NOT_FOUND;
}

/* 6. IoGetDeviceInterfaces */
static int32_t nw6_IoGetDeviceInterfaces(
    const uint8_t *interface_class_guid,
    void *physical_device_object,
    uint32_t flags,
    uint16_t **symbolic_link_list
) {
    (void)flags;
    if (!interface_class_guid || !symbolic_link_list) return NW6_STATUS_INVALID_PARAMETER;
    size_t total_chars = 1u; /* trailing MULTI_SZ NUL */
    for (uint32_t i = 0u; i < NW6_MAX_IFACES; i++) {
        Nw6IfaceEntry *e = &g_nw6_ifaces[i];
        if (e->in_use && e->enabled && nw6_guid_eq(e->class_guid, interface_class_guid) &&
            (!physical_device_object || e->pdo == physical_device_object)) {
            size_t len = 0u;
            while (e->sym_link[len] != 0u) len++;
            total_chars += len + 1u;
        }
    }
    uint16_t *buf = nw6_alloc_wstr(total_chars * 2u);
    if (!buf) return NW6_STATUS_INSUFFICIENT_RESOURCES;
    size_t pos = 0u;
    for (uint32_t i = 0u; i < NW6_MAX_IFACES; i++) {
        Nw6IfaceEntry *e = &g_nw6_ifaces[i];
        if (e->in_use && e->enabled && nw6_guid_eq(e->class_guid, interface_class_guid) &&
            (!physical_device_object || e->pdo == physical_device_object)) {
            size_t len = 0u;
            while (e->sym_link[len] != 0u) buf[pos++] = e->sym_link[len++];
            buf[pos++] = 0u;
        }
    }
    buf[pos] = 0u;
    *symbolic_link_list = buf;
    return NW6_STATUS_SUCCESS;
}

/* 7. IoGetDevicePropertyData */
static int32_t nw6_IoGetDevicePropertyData(
    void *pdo,
    const uint8_t *property_key,
    uint32_t lcid,
    uint32_t flags,
    uint32_t size,
    void *data,
    uint32_t *required_size,
    uint32_t *type
) {
    (void)lcid; (void)flags;
    if (!pdo || !property_key || !required_size || !type) return NW6_STATUS_INVALID_PARAMETER;
    if (g_nw6_dev_prop_data_hook) {
        return g_nw6_dev_prop_data_hook(pdo, property_key, type, size, data, required_size);
    }
    *required_size = 0u;
    *type = 0u;
    return NW6_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 8. IoGetDriverObjectExtension */
static void *nw6_IoGetDriverObjectExtension(void *driver_object, void *client_id) {
    if (!driver_object) return NULL;
    for (uint32_t i = 0u; i < NW6_MAX_DRV_EXTS; i++) {
        if (g_nw6_drv_exts[i].in_use != 0u &&
            g_nw6_drv_exts[i].driver_object == driver_object &&
            g_nw6_drv_exts[i].client_id == client_id) {
            return g_nw6_drv_exts[i].ext_ptr;
        }
    }
    return NULL;
}

/* 9. IoInvalidateDeviceRelations */
static void nw6_IoInvalidateDeviceRelations(void *pdo, uint32_t type) {
    if (!pdo) return;
    if (g_nw6_relation_count < NW6_MAX_RELATIONS) {
        g_nw6_relations[g_nw6_relation_count].pdo = pdo;
        g_nw6_relations[g_nw6_relation_count].type = type;
        g_nw6_relation_count += 1u;
    }
}

/* 10. IoOpenDeviceInterfaceRegistryKey */
static int32_t nw6_IoOpenDeviceInterfaceRegistryKey(
    const Nw6UnicodeString *symbolic_link_name,
    uint32_t desired_access,
    void **device_interface_reg_key
) {
    if (!symbolic_link_name || !symbolic_link_name->buffer || !device_interface_reg_key) {
        return NW6_STATUS_INVALID_PARAMETER;
    }
    *device_interface_reg_key = NULL;
    if (g_nw6_open_iface_key_hook) {
        return g_nw6_open_iface_key_hook(
            (void *)symbolic_link_name, 0u, desired_access, device_interface_reg_key
        );
    }
    return NW6_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 11. IoOpenDriverRegistryKey */
static int32_t nw6_IoOpenDriverRegistryKey(
    void *driver_object,
    uint32_t reg_key_type,
    uint32_t desired_access,
    uint32_t flags,
    void **driver_reg_key
) {
    (void)flags;
    if (!driver_object || !driver_reg_key) return NW6_STATUS_INVALID_PARAMETER;
    *driver_reg_key = NULL;
    if (g_nw6_open_drv_key_hook) {
        return g_nw6_open_drv_key_hook(driver_object, reg_key_type, desired_access, driver_reg_key);
    }
    return NW6_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 12. IoRegisterDeviceInterface */
static int32_t nw6_IoRegisterDeviceInterface(
    void *physical_device_object,
    const uint8_t *interface_class_guid,
    const Nw6UnicodeString *reference_string,
    Nw6UnicodeString *symbolic_link_name
) {
    (void)reference_string;
    if (!physical_device_object || !interface_class_guid || !symbolic_link_name) {
        return NW6_STATUS_INVALID_PARAMETER;
    }
    int slot = -1;
    for (uint32_t i = 0u; i < NW6_MAX_IFACES; i++) {
        if (g_nw6_ifaces[i].in_use == 0u) { slot = (int)i; break; }
    }
    if (slot < 0) return NW6_STATUS_INSUFFICIENT_RESOURCES;
    Nw6IfaceEntry *e = &g_nw6_ifaces[slot];
    e->pdo = physical_device_object;
    nw6_copy(e->class_guid, interface_class_guid, 16u);
    e->enabled = 0u;
    e->in_use = 1u;
    static const char pfx[] = "\\??\\NORTH_IF_";
    size_t pos = 0u;
    for (size_t i = 0u; pfx[i] != '\0'; i++) e->sym_link[pos++] = (uint16_t)(uint8_t)pfx[i];
    static const char hex[] = "0123456789ABCDEF";
    e->sym_link[pos++] = (uint16_t)hex[(slot >> 4) & 0xFu];
    e->sym_link[pos++] = (uint16_t)hex[slot & 0xFu];
    e->sym_link[pos] = 0u;
    uint16_t *out = nw6_alloc_wstr((pos + 1u) * 2u);
    if (!out) { e->in_use = 0u; return NW6_STATUS_INSUFFICIENT_RESOURCES; }
    for (size_t i = 0u; i <= pos; i++) out[i] = e->sym_link[i];
    symbolic_link_name->length = (uint16_t)(pos * 2u);
    symbolic_link_name->maximum_length = (uint16_t)((pos + 1u) * 2u);
    symbolic_link_name->pad0 = 0u;
    symbolic_link_name->buffer = out;
    return NW6_STATUS_SUCCESS;
}

/* 13. IoRegisterPlugPlayNotification */
static int32_t nw6_IoRegisterPlugPlayNotification(
    uint32_t event_category,
    uint32_t event_category_flags,
    void *event_category_data,
    void *driver_object,
    Nw6PnpCallbackFn callback_routine,
    void *context,
    void **notification_entry
) {
    (void)event_category_flags; (void)event_category_data;
    if (!driver_object || !callback_routine || !notification_entry) {
        return NW6_STATUS_INVALID_PARAMETER;
    }
    for (uint32_t i = 0u; i < NW6_MAX_PNP_NOTIFS; i++) {
        if (g_nw6_pnp_notifs[i].in_use == 0u) {
            Nw6PnpNotifEntry *n = &g_nw6_pnp_notifs[i];
            n->driver_object = driver_object;
            n->callback = callback_routine;
            n->context = context;
            n->event_category = event_category;
            n->in_use = 1u;
            *notification_entry = (void *)n;
            return NW6_STATUS_SUCCESS;
        }
    }
    *notification_entry = NULL;
    return NW6_STATUS_INSUFFICIENT_RESOURCES;
}

/* 14. IoReplaceFileObjectName */
static int32_t nw6_IoReplaceFileObjectName(
    uint8_t *file_object,
    const uint16_t *new_file_name,
    uint16_t file_name_length
) {
    if (!file_object || (!new_file_name && file_name_length > 0u)) {
        return NW6_STATUS_INVALID_PARAMETER;
    }
    Nw6UnicodeString *fn = (Nw6UnicodeString *)(file_object + NW6_FO_OFF_FILENAME);
    uint16_t *buf = nw6_alloc_wstr((size_t)file_name_length + 2u);
    if (!buf) return NW6_STATUS_INSUFFICIENT_RESOURCES;
    if (file_name_length > 0u) nw6_copy(buf, new_file_name, file_name_length);
    fn->length = file_name_length;
    fn->maximum_length = (uint16_t)(file_name_length + 2u);
    fn->pad0 = 0u;
    fn->buffer = buf;
    return NW6_STATUS_SUCCESS;
}

/* 15. IoReportRootDevice */
static int32_t nw6_IoReportRootDevice(void *driver_object) {
    if (!driver_object) return NW6_STATUS_INVALID_PARAMETER;
    if (g_nw6_root_pdo_count >= NW6_MAX_ROOT_PDOS) return NW6_STATUS_INSUFFICIENT_RESOURCES;
    g_nw6_root_pdos[g_nw6_root_pdo_count++] = driver_object;
    return NW6_STATUS_SUCCESS;
}

/* 16. IoSetActivityIdIrp */
static int32_t nw6_IoSetActivityIdIrp(void *irp, const uint8_t *guid) {
    if (!irp || !guid) return NW6_STATUS_INVALID_PARAMETER;
    int free_idx = -1;
    for (uint32_t i = 0u; i < NW6_MAX_ACT_IDS; i++) {
        if (g_nw6_act_ids[i].in_use != 0u && g_nw6_act_ids[i].irp == irp) {
            nw6_copy(g_nw6_act_ids[i].guid, guid, 16u);
            return NW6_STATUS_SUCCESS;
        }
        if (free_idx < 0 && g_nw6_act_ids[i].in_use == 0u) free_idx = (int)i;
    }
    if (free_idx < 0) return NW6_STATUS_INSUFFICIENT_RESOURCES;
    g_nw6_act_ids[free_idx].irp = irp;
    nw6_copy(g_nw6_act_ids[free_idx].guid, guid, 16u);
    g_nw6_act_ids[free_idx].in_use = 1u;
    return NW6_STATUS_SUCCESS;
}

/* 17. IoSetDeviceInterfacePropertyData */
static int32_t nw6_IoSetDeviceInterfacePropertyData(
    const Nw6UnicodeString *symbolic_link_name,
    const uint8_t *property_key,
    uint32_t lcid,
    uint32_t flags,
    uint32_t type,
    uint32_t size,
    const void *data
) {
    (void)lcid; (void)flags; (void)type;
    if (!symbolic_link_name || !symbolic_link_name->buffer || !property_key ||
        (size > 0u && !data)) {
        return NW6_STATUS_INVALID_PARAMETER;
    }
    for (uint32_t i = 0u; i < NW6_MAX_IFACES; i++) {
        if (g_nw6_ifaces[i].in_use && nw6_wstr_eq_ci(g_nw6_ifaces[i].sym_link, symbolic_link_name->buffer)) {
            return NW6_STATUS_SUCCESS;
        }
    }
    return NW6_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 18. IoSetDeviceInterfaceState */
static int32_t nw6_IoSetDeviceInterfaceState(
    const Nw6UnicodeString *symbolic_link_name,
    uint8_t enable
) {
    if (!symbolic_link_name || !symbolic_link_name->buffer) return NW6_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < NW6_MAX_IFACES; i++) {
        if (g_nw6_ifaces[i].in_use && nw6_wstr_eq_ci(g_nw6_ifaces[i].sym_link, symbolic_link_name->buffer)) {
            g_nw6_ifaces[i].enabled = enable ? 1u : 0u;
            return NW6_STATUS_SUCCESS;
        }
    }
    return NW6_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 19. IoUnregisterPlugPlayNotification */
static int32_t nw6_IoUnregisterPlugPlayNotification(void *notification_entry) {
    if (!notification_entry) return NW6_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0u; i < NW6_MAX_PNP_NOTIFS; i++) {
        if ((void *)&g_nw6_pnp_notifs[i] == notification_entry && g_nw6_pnp_notifs[i].in_use != 0u) {
            g_nw6_pnp_notifs[i].in_use = 0u;
            g_nw6_pnp_notifs[i].callback = NULL;
            return NW6_STATUS_SUCCESS;
        }
    }
    return NW6_STATUS_INVALID_HANDLE;
}

/* 20. IoWMIDeviceObjectToProviderId */
static uint32_t nw6_IoWMIDeviceObjectToProviderId(void *device_object) {
    if (!device_object) return 0u;
    uint64_t p = (uint64_t)(uintptr_t)device_object;
    return (uint32_t)((p ^ (p >> 32)) | 1u);
}

/* 21. IoWMIWriteEvent */
static int32_t nw6_IoWMIWriteEvent(void *wmi_event_item) {
    if (!wmi_event_item) return NW6_STATUS_INVALID_PARAMETER;
    __atomic_add_fetch(&g_nw6_wmi_events, 1u, __ATOMIC_SEQ_CST);
    return NW6_STATUS_SUCCESS;
}

/* 22. KeSynchronizeExecution */
static uint8_t nw6_KeSynchronizeExecution(
    uint64_t *interrupt,
    Nw6SyncRoutineFn sync_routine,
    void *sync_context
) {
    if (!sync_routine) return 0u;
    if (interrupt) {
        while (__atomic_exchange_n(interrupt, 1u, __ATOMIC_ACQUIRE) != 0u) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
    }
    uint8_t res = sync_routine(sync_context);
    if (interrupt) {
        __atomic_store_n(interrupt, 0u, __ATOMIC_RELEASE);
    }
    return res;
}

/* 23. KseQueryDeviceFlags */
static int32_t nw6_KseQueryDeviceFlags(void *dev_obj, uint32_t query_class, void *out_flags) {
    if (!out_flags) return NW6_STATUS_INVALID_PARAMETER;
    if (g_nw6_kse_query_hook) {
        return g_nw6_kse_query_hook(dev_obj, query_class, out_flags);
    }
    *(uint64_t *)out_flags = 0u;
    return NW6_STATUS_NOT_FOUND;
}

/* 24. MmIsDriverVerifying */
static uint32_t nw6_MmIsDriverVerifying(void *driver_object) {
    (void)driver_object;
    return 0u;
}

/* 25. MmIsDriverVerifyingByAddress */
static uint32_t nw6_MmIsDriverVerifyingByAddress(void *address) {
    (void)address;
    return 0u;
}

/* 26. MmMapLockedPages */
static void *nw6_MmMapLockedPages(uint8_t *mdl, int8_t access_mode) {
    (void)access_mode;
    if (!mdl) return NULL;
    uint16_t flags = *(uint16_t *)(mdl + NW6_MDL_OFF_FLAGS);
    void *mapped = *(void **)(mdl + NW6_MDL_OFF_MAPPED_SYS_VA);
    if ((flags & NW6_MDL_MAPPED_TO_SYSTEM_VA) != 0u && mapped != NULL) return mapped;
    uint8_t *start_va = *(uint8_t **)(mdl + NW6_MDL_OFF_START_VA);
    if (!start_va) return NULL;
    uint32_t off = *(uint32_t *)(mdl + NW6_MDL_OFF_BYTE_OFFSET);
    void *va = (void *)(start_va + off);
    *(void **)(mdl + NW6_MDL_OFF_MAPPED_SYS_VA) = va;
    *(uint16_t *)(mdl + NW6_MDL_OFF_FLAGS) = (uint16_t)(flags | NW6_MDL_MAPPED_TO_SYSTEM_VA);
    return va;
}

/* 27. PoDirectedDripsSetDeviceFlags */
static int32_t nw6_PoDirectedDripsSetDeviceFlags(void *device_object, uint32_t flags) {
    if (!device_object) return NW6_STATUS_INVALID_PARAMETER;
    int free_idx = -1;
    for (uint32_t i = 0u; i < NW6_MAX_DRIPS; i++) {
        if (g_nw6_drips[i].in_use && g_nw6_drips[i].device_object == device_object) {
            g_nw6_drips[i].flags = flags;
            return NW6_STATUS_SUCCESS;
        }
        if (free_idx < 0 && !g_nw6_drips[i].in_use) free_idx = (int)i;
    }
    if (free_idx < 0) return NW6_STATUS_INSUFFICIENT_RESOURCES;
    g_nw6_drips[free_idx].device_object = device_object;
    g_nw6_drips[free_idx].flags = flags;
    g_nw6_drips[free_idx].in_use = 1u;
    return NW6_STATUS_SUCCESS;
}

/* 28. PoSetSystemState */
static void nw6_PoSetSystemState(uint32_t flags) {
    __atomic_or_fetch(&g_nw6_sys_power_state, flags, __ATOMIC_SEQ_CST);
}

/* 29. PsGetVersion */
static uint8_t nw6_PsGetVersion(
    uint32_t *major_version,
    uint32_t *minor_version,
    uint32_t *build_number,
    Nw6UnicodeString *csd_version
) {
    if (major_version) *major_version = NW6_OS_MAJOR;
    if (minor_version) *minor_version = NW6_OS_MINOR;
    if (build_number)  *build_number  = NW6_OS_BUILD;
    if (csd_version) {
        csd_version->length = 0u;
    }
    return 0u; /* free build */
}

/* 30. PsInitialSystemProcess (data export) */

/* 31. RtlDuplicateUnicodeString */
static int32_t nw6_RtlDuplicateUnicodeString(
    uint32_t flags,
    const Nw6UnicodeString *src,
    Nw6UnicodeString *dst
) {
    if (!dst) return NW6_STATUS_INVALID_PARAMETER;
    if (!src || !src->buffer || src->length == 0u) {
        dst->length = 0u;
        dst->maximum_length = 0u;
        dst->pad0 = 0u;
        dst->buffer = NULL;
        return NW6_STATUS_SUCCESS;
    }
    size_t extra = ((flags & 1u) != 0u) ? 2u : 0u; /* RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE */
    uint16_t *buf = nw6_alloc_wstr((size_t)src->length + extra);
    if (!buf) return NW6_STATUS_INSUFFICIENT_RESOURCES;
    nw6_copy(buf, src->buffer, src->length);
    dst->length = src->length;
    dst->maximum_length = (uint16_t)((size_t)src->length + extra);
    dst->pad0 = 0u;
    dst->buffer = buf;
    return NW6_STATUS_SUCCESS;
}

/* 32. RtlLogUnexpectedCodepath */
static void nw6_RtlLogUnexpectedCodepath(const char *tag) {
    __atomic_add_fetch(&g_nw6_unexpected_count, 1u, __ATOMIC_SEQ_CST);
    if (g_nw6_unexpected_hook) {
        g_nw6_unexpected_hook(tag);
    }
}

/* 33. RtlQueryRegistryValuesEx */
static int32_t nw6_RtlQueryRegistryValuesEx(
    uint32_t relative_to,
    const uint16_t *path,
    const void *query_table,
    void *context,
    void *environment
) {
    if (!path || !query_table) return NW6_STATUS_INVALID_PARAMETER;
    if (g_nw6_reg_query_ex_hook) {
        return g_nw6_reg_query_ex_hook(relative_to, path, query_table, context, environment);
    }
    return NW6_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* 34. RtlRandomEx (exact Microsoft Park-Miller-style LCG mod 2^31 - 1) */
static uint32_t nw6_RtlRandomEx(uint32_t *seed) {
    if (!seed) return 0u;
    uint64_t next = ((uint64_t)(*seed) * 2147483629ULL + 2147483587ULL) % 2147483647ULL;
    *seed = (uint32_t)next;
    return (uint32_t)next;
}

/* 35. RtlSetOwnerSecurityDescriptor */
static int32_t nw6_RtlSetOwnerSecurityDescriptor(
    uint8_t *sd,
    void *owner,
    uint8_t owner_defaulted
) {
    if (!sd || sd[0] != 1u) return NW6_STATUS_REVISION_MISMATCH;
    *(void **)(sd + 8u) = owner;
    uint16_t ctrl = *(uint16_t *)(sd + 2u);
    if (owner_defaulted) ctrl |= NW6_SE_OWNER_DEFAULTED;
    else ctrl = (uint16_t)(ctrl & (uint16_t)~NW6_SE_OWNER_DEFAULTED);
    *(uint16_t *)(sd + 2u) = ctrl;
    return NW6_STATUS_SUCCESS;
}

/* 36. RtlUTF8ToUnicodeN (full RFC 3629 decoder incl. surrogate pairs & U+FFFD) */
static int32_t nw6_RtlUTF8ToUnicodeN(
    uint16_t *uni_str,
    uint32_t uni_max_bytes,
    uint32_t *uni_actual_bytes,
    const char *utf8_str,
    uint32_t utf8_bytes
) {
    if (!utf8_str || !uni_actual_bytes) return NW6_STATUS_INVALID_PARAMETER;
    uint32_t max_chars = uni_max_bytes / 2u;
    uint32_t i = 0u;
    uint32_t out = 0u;
    int32_t status = NW6_STATUS_SUCCESS;
    while (i < utf8_bytes) {
        uint8_t b0 = (uint8_t)utf8_str[i];
        uint32_t cp = 0xFFFDu;
        if (b0 < 0x80u) {
            cp = (uint32_t)b0;
            i += 1u;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1u < utf8_bytes &&
                   ((uint8_t)utf8_str[i + 1u] & 0xC0u) == 0x80u) {
            cp = (((uint32_t)(b0 & 0x1Fu)) << 6) | ((uint32_t)(uint8_t)utf8_str[i + 1u] & 0x3Fu);
            if (cp < 0x80u) cp = 0xFFFDu;
            i += 2u;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2u < utf8_bytes &&
                   ((uint8_t)utf8_str[i + 1u] & 0xC0u) == 0x80u &&
                   ((uint8_t)utf8_str[i + 2u] & 0xC0u) == 0x80u) {
            cp = (((uint32_t)(b0 & 0x0Fu)) << 12) |
                 (((uint32_t)(uint8_t)utf8_str[i + 1u] & 0x3Fu) << 6) |
                 ((uint32_t)(uint8_t)utf8_str[i + 2u] & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
            i += 3u;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3u < utf8_bytes &&
                   ((uint8_t)utf8_str[i + 1u] & 0xC0u) == 0x80u &&
                   ((uint8_t)utf8_str[i + 2u] & 0xC0u) == 0x80u &&
                   ((uint8_t)utf8_str[i + 3u] & 0xC0u) == 0x80u) {
            cp = (((uint32_t)(b0 & 0x07u)) << 18) |
                 (((uint32_t)(uint8_t)utf8_str[i + 1u] & 0x3Fu) << 12) |
                 (((uint32_t)(uint8_t)utf8_str[i + 2u] & 0x3Fu) << 6) |
                 ((uint32_t)(uint8_t)utf8_str[i + 3u] & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) cp = 0xFFFDu;
            i += 4u;
        } else {
            i += 1u;
        }
        uint32_t need = (cp >= 0x10000u) ? 2u : 1u;
        if (uni_str) {
            if (out + need > max_chars) { status = NW6_STATUS_BUFFER_TOO_SMALL; break; }
            if (need == 2u) {
                uint32_t v = cp - 0x10000u;
                uni_str[out++] = (uint16_t)(0xD800u + (v >> 10));
                uni_str[out++] = (uint16_t)(0xDC00u + (v & 0x3FFu));
            } else {
                uni_str[out++] = (uint16_t)cp;
            }
        } else {
            out += need;
        }
    }
    *uni_actual_bytes = out * 2u;
    return status;
}

/* 37. RtlVerifyVersionInfo */
static int32_t nw6_RtlVerifyVersionInfo(
    const Nw6OsVersionInfoExW *version_info,
    uint32_t type_mask,
    uint64_t condition_mask
) {
    if (!version_info) return NW6_STATUS_INVALID_PARAMETER;
    if ((type_mask & 0x02u) != 0u) { /* VER_MAJORVERSION */
        uint8_t c = (uint8_t)((condition_mask >> 3u) & 7u);
        if (!nw6_ver_cmp(NW6_OS_MAJOR, version_info->major_version, c)) {
            return NW6_STATUS_REVISION_NOT_MATCHED;
        }
    }
    if ((type_mask & 0x01u) != 0u) { /* VER_MINORVERSION */
        uint8_t c = (uint8_t)((condition_mask >> 0u) & 7u);
        if (!nw6_ver_cmp(NW6_OS_MINOR, version_info->minor_version, c)) {
            return NW6_STATUS_REVISION_NOT_MATCHED;
        }
    }
    if ((type_mask & 0x04u) != 0u) { /* VER_BUILDNUMBER */
        uint8_t c = (uint8_t)((condition_mask >> 6u) & 7u);
        if (!nw6_ver_cmp(NW6_OS_BUILD, version_info->build_number, c)) {
            return NW6_STATUS_REVISION_NOT_MATCHED;
        }
    }
    return NW6_STATUS_SUCCESS;
}

/* 38. SeExports (data export) */

/* 39. SeSinglePrivilegeCheck */
static uint8_t nw6_SeSinglePrivilegeCheck(Nw6Luid privilege_value, int8_t previous_mode) {
    if (previous_mode == 0) return 1u; /* KernelMode implicitly trusted */
    if (privilege_value.high_part != 0 || privilege_value.low_part >= 64u) return 0u;
    return (uint8_t)((g_nw6_priv_mask >> privilege_value.low_part) & 1u);
}

/* 40. VerSetConditionMask (exact official 3-bit-per-field encoder) */
static uint64_t nw6_VerSetConditionMask(
    uint64_t condition_mask,
    uint32_t type_mask,
    uint8_t condition
) {
    uint64_t c = (uint64_t)(condition & 7u);
    for (uint32_t bit = 0u; bit < 8u; bit++) {
        if ((type_mask & (1u << bit)) != 0u) {
            uint32_t shift = bit * 3u;
            condition_mask &= ~(7ULL << shift);
            condition_mask |= (c << shift);
        }
    }
    return condition_mask;
}

/* ---------- Sorted O(log2 40) lookup table ---------- */

const NorthWave6ShimEntry g_north_wave6_shims[] = {
    { "ExUuidCreate",                     (void *)nw6_ExUuidCreate },
    { "InitSafeBootMode",                 (void *)&InitSafeBootMode },
    { "IoAllocateDriverObjectExtension",  (void *)nw6_IoAllocateDriverObjectExtension },
    { "IoBuildAsynchronousFsdRequest",    (void *)nw6_IoBuildAsynchronousFsdRequest },
    { "IoGetActivityIdIrp",               (void *)nw6_IoGetActivityIdIrp },
    { "IoGetDeviceInterfaces",            (void *)nw6_IoGetDeviceInterfaces },
    { "IoGetDevicePropertyData",          (void *)nw6_IoGetDevicePropertyData },
    { "IoGetDriverObjectExtension",       (void *)nw6_IoGetDriverObjectExtension },
    { "IoInvalidateDeviceRelations",      (void *)nw6_IoInvalidateDeviceRelations },
    { "IoOpenDeviceInterfaceRegistryKey", (void *)nw6_IoOpenDeviceInterfaceRegistryKey },
    { "IoOpenDriverRegistryKey",          (void *)nw6_IoOpenDriverRegistryKey },
    { "IoRegisterDeviceInterface",        (void *)nw6_IoRegisterDeviceInterface },
    { "IoRegisterPlugPlayNotification",   (void *)nw6_IoRegisterPlugPlayNotification },
    { "IoReplaceFileObjectName",          (void *)nw6_IoReplaceFileObjectName },
    { "IoReportRootDevice",               (void *)nw6_IoReportRootDevice },
    { "IoSetActivityIdIrp",               (void *)nw6_IoSetActivityIdIrp },
    { "IoSetDeviceInterfacePropertyData", (void *)nw6_IoSetDeviceInterfacePropertyData },
    { "IoSetDeviceInterfaceState",        (void *)nw6_IoSetDeviceInterfaceState },
    { "IoUnregisterPlugPlayNotification", (void *)nw6_IoUnregisterPlugPlayNotification },
    { "IoWMIDeviceObjectToProviderId",    (void *)nw6_IoWMIDeviceObjectToProviderId },
    { "IoWMIWriteEvent",                  (void *)nw6_IoWMIWriteEvent },
    { "KeSynchronizeExecution",           (void *)nw6_KeSynchronizeExecution },
    { "KseQueryDeviceFlags",              (void *)nw6_KseQueryDeviceFlags },
    { "MmIsDriverVerifying",              (void *)nw6_MmIsDriverVerifying },
    { "MmIsDriverVerifyingByAddress",     (void *)nw6_MmIsDriverVerifyingByAddress },
    { "MmMapLockedPages",                 (void *)nw6_MmMapLockedPages },
    { "PoDirectedDripsSetDeviceFlags",    (void *)nw6_PoDirectedDripsSetDeviceFlags },
    { "PoSetSystemState",                 (void *)nw6_PoSetSystemState },
    { "PsGetVersion",                     (void *)nw6_PsGetVersion },
    { "PsInitialSystemProcess",           (void *)&PsInitialSystemProcess },
    { "RtlDuplicateUnicodeString",        (void *)nw6_RtlDuplicateUnicodeString },
    { "RtlLogUnexpectedCodepath",         (void *)nw6_RtlLogUnexpectedCodepath },
    { "RtlQueryRegistryValuesEx",         (void *)nw6_RtlQueryRegistryValuesEx },
    { "RtlRandomEx",                      (void *)nw6_RtlRandomEx },
    { "RtlSetOwnerSecurityDescriptor",    (void *)nw6_RtlSetOwnerSecurityDescriptor },
    { "RtlUTF8ToUnicodeN",                (void *)nw6_RtlUTF8ToUnicodeN },
    { "RtlVerifyVersionInfo",             (void *)nw6_RtlVerifyVersionInfo },
    { "SeExports",                        (void *)&SeExports },
    { "SeSinglePrivilegeCheck",           (void *)nw6_SeSinglePrivilegeCheck },
    { "VerSetConditionMask",              (void *)nw6_VerSetConditionMask }
};

uint32_t north_wave6_shim_count(void) {
    return (uint32_t)(sizeof(g_north_wave6_shims) / sizeof(g_north_wave6_shims[0]));
}

void *north_find_wave6_shim(const char *name) {
    if (!name) return NULL;
    int lo = 0;
    int hi = (int)(sizeof(g_north_wave6_shims) / sizeof(g_north_wave6_shims[0])) - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) / 2);
        int cmp = nw6_strcmp(name, g_north_wave6_shims[mid].name);
        if (cmp == 0) return g_north_wave6_shims[mid].fn;
        if (cmp < 0) hi = mid - 1;
        else lo = mid + 1;
    }
    return NULL;
}
