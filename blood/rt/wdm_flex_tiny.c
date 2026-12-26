// SPDX-License-Identifier: MIT OR Apache-2.0
// Auto-generated standalone freestanding MS-x64-ABI tiny constant/NTSTATUS
// thunks from analysis/evidence/local/ntoskrnl_export_facts.json
// (evidence_class: target-binary-fact). Zero pseudocode.

#include <stdint.h>

typedef struct NorthFlexTinyShim {
    const char *name;
    uint64_t addr;
} NorthFlexTinyShim;

static int ft_strcmp_ascii(const char *a, const char *b) {
    while (*a && *b && *a == *b) { ++a; ++b; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

/* Shared constant-return stubs (replaces 30 identical single-line functions). */
static uint32_t ft_ret_0x00000000(void) { return 0x00000000u; }
static uint32_t ft_ret_0x00000004(void) { return 0x00000004u; }
static uint32_t ft_ret_0x00000005(void) { return 0x00000005u; }
static uint32_t ft_ret_0x00000008(void) { return 0x00000008u; }
static uint32_t ft_ret_0x00000010(void) { return 0x00000010u; }
static uint32_t ft_ret_0x00000100(void) { return 0x00000100u; }
static uint32_t ft_ret_0xC0000002(void) { return 0xC0000002u; } /* STATUS_NOT_IMPLEMENTED */
static uint32_t ft_ret_0xC000000E(void) { return 0xC000000Eu; } /* STATUS_NO_SUCH_DEVICE */
static uint32_t ft_ret_0xC00000BB(void) { return 0xC00000BBu; } /* STATUS_NOT_SUPPORTED */

const NorthFlexTinyShim g_north_flex_tiny_shims[] = {
    { "CcTestControl", (uint64_t)(uintptr_t)&ft_ret_0xC0000002 },
    { "ExGetFfaInterface", (uint64_t)(uintptr_t)&ft_ret_0x00000000 },
    { "ExSizeOfAutoExpandPushLock", (uint64_t)(uintptr_t)&ft_ret_0x00000010 },
    { "ExStopSharingAddressSpaceWithDevice", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "ExStopSharingSystemAddressSpaceWithDevice", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "FsRtlSyncVolumes", (uint64_t)(uintptr_t)&ft_ret_0x00000000 },
    { "IoGetDriverProxyEndpointWrapper", (uint64_t)(uintptr_t)&ft_ret_0x00000000 },
    { "IoRegisterDriverProxyEndpoints", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "IoSizeofGenericIrpExtension", (uint64_t)(uintptr_t)&ft_ret_0x00000004 },
    { "IofGetDriverProxyWrapperFromEndpoint", (uint64_t)(uintptr_t)&ft_ret_0xC0000002 },
    { "KeQueryHeteroCpuPolicyThread", (uint64_t)(uintptr_t)&ft_ret_0x00000005 },
    { "KeRestoreFloatingPointState", (uint64_t)(uintptr_t)&ft_ret_0x00000000 },
    { "KeSaveFloatingPointState", (uint64_t)(uintptr_t)&ft_ret_0x00000000 },
    { "KeSetHeteroCpuPolicyThread", (uint64_t)(uintptr_t)&ft_ret_0x00000008 },
    { "LpcReplyWaitReplyPort", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "LpcRequestWaitReplyPort", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "LpcRequestWaitReplyPortEx", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "MmAddVerifierSpecialThunks", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "MmAddVerifierThunks", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "MmConfigureGraphicsPtes", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "MmMapUserAddressesToPage", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "MmSetBankedSection", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "NtVdmControl", (uint64_t)(uintptr_t)&ft_ret_0xC0000002 },
    { "ObGetFilterVersion", (uint64_t)(uintptr_t)&ft_ret_0x00000100 },
    { "PoCancelDeviceNotify", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "PoRegisterDeviceNotify", (uint64_t)(uintptr_t)&ft_ret_0xC00000BB },
    { "SeAdjustObjectSecurity", (uint64_t)(uintptr_t)&ft_ret_0xC0000002 },
    { "SeUnRegisterAndFreeAccessCheckDebugContext", (uint64_t)(uintptr_t)&ft_ret_0xC0000002 },
    { "SkIsSecureKernel", (uint64_t)(uintptr_t)&ft_ret_0xC0000002 },
    { "XIPDispatch", (uint64_t)(uintptr_t)&ft_ret_0xC000000E },
};

uint32_t north_flex_tiny_shim_count(void) {
    return 30u;
}

uint64_t north_find_flex_tiny_shim(const char *name) {
    if (!name) return 0u;
    int lo = 0;
    int hi = 29;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        int cmp = ft_strcmp_ascii(name, g_north_flex_tiny_shims[mid].name);
        if (cmp == 0) return g_north_flex_tiny_shims[mid].addr;
        if (cmp < 0) hi = mid - 1;
        else lo = mid + 1;
    }
    return 0u;
}
