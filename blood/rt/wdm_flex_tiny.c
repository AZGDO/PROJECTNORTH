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

static uint32_t ft_thunk_CcTestControl(void) { return 0xC0000002u; } /* ret_ntstatus(0xc0000002) */
static uint32_t ft_thunk_ExGetFfaInterface(void) { return 0x00000000u; } /* ret_const_0 */
static uint32_t ft_thunk_ExSizeOfAutoExpandPushLock(void) { return 0x00000010u; } /* ret_const_u32(0x10) */
static uint32_t ft_thunk_ExStopSharingAddressSpaceWithDevice(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_ExStopSharingSystemAddressSpaceWithDevice(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_FsRtlSyncVolumes(void) { return 0x00000000u; } /* ret_const_0 */
static uint32_t ft_thunk_IoGetDriverProxyEndpointWrapper(void) { return 0x00000000u; } /* ret_const_0 */
static uint32_t ft_thunk_IoRegisterDriverProxyEndpoints(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_IoSizeofGenericIrpExtension(void) { return 0x00000004u; } /* ret_const_u32(0x4) */
static uint32_t ft_thunk_IofGetDriverProxyWrapperFromEndpoint(void) { return 0xC0000002u; } /* ret_ntstatus(0xc0000002) */
static uint32_t ft_thunk_KeQueryHeteroCpuPolicyThread(void) { return 0x00000005u; } /* ret_const_u32(0x5) */
static uint32_t ft_thunk_KeRestoreFloatingPointState(void) { return 0x00000000u; } /* ret_const_0 */
static uint32_t ft_thunk_KeSaveFloatingPointState(void) { return 0x00000000u; } /* ret_const_0 */
static uint32_t ft_thunk_KeSetHeteroCpuPolicyThread(void) { return 0x00000008u; } /* ret_const_u32(0x8) */
static uint32_t ft_thunk_LpcReplyWaitReplyPort(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_LpcRequestWaitReplyPort(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_LpcRequestWaitReplyPortEx(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_MmAddVerifierSpecialThunks(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_MmAddVerifierThunks(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_MmConfigureGraphicsPtes(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_MmMapUserAddressesToPage(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_MmSetBankedSection(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_NtVdmControl(void) { return 0xC0000002u; } /* ret_ntstatus(0xc0000002) */
static uint32_t ft_thunk_ObGetFilterVersion(void) { return 0x00000100u; } /* ret_const_u32(0x100) */
static uint32_t ft_thunk_PoCancelDeviceNotify(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_PoRegisterDeviceNotify(void) { return 0xC00000BBu; } /* ret_ntstatus(0xc00000bb) */
static uint32_t ft_thunk_SeAdjustObjectSecurity(void) { return 0xC0000002u; } /* ret_ntstatus(0xc0000002) */
static uint32_t ft_thunk_SeUnRegisterAndFreeAccessCheckDebugContext(void) { return 0xC0000002u; } /* ret_ntstatus(0xc0000002) */
static uint32_t ft_thunk_SkIsSecureKernel(void) { return 0xC0000002u; } /* ret_ntstatus(0xc0000002) */
static uint32_t ft_thunk_XIPDispatch(void) { return 0xC000000Eu; } /* ret_ntstatus(0xc000000e) */

static const NorthFlexTinyShim g_north_flex_tiny_shims[] = {
    { "CcTestControl", (uint64_t)(uintptr_t)&ft_thunk_CcTestControl },
    { "ExGetFfaInterface", (uint64_t)(uintptr_t)&ft_thunk_ExGetFfaInterface },
    { "ExSizeOfAutoExpandPushLock", (uint64_t)(uintptr_t)&ft_thunk_ExSizeOfAutoExpandPushLock },
    { "ExStopSharingAddressSpaceWithDevice", (uint64_t)(uintptr_t)&ft_thunk_ExStopSharingAddressSpaceWithDevice },
    { "ExStopSharingSystemAddressSpaceWithDevice", (uint64_t)(uintptr_t)&ft_thunk_ExStopSharingSystemAddressSpaceWithDevice },
    { "FsRtlSyncVolumes", (uint64_t)(uintptr_t)&ft_thunk_FsRtlSyncVolumes },
    { "IoGetDriverProxyEndpointWrapper", (uint64_t)(uintptr_t)&ft_thunk_IoGetDriverProxyEndpointWrapper },
    { "IoRegisterDriverProxyEndpoints", (uint64_t)(uintptr_t)&ft_thunk_IoRegisterDriverProxyEndpoints },
    { "IoSizeofGenericIrpExtension", (uint64_t)(uintptr_t)&ft_thunk_IoSizeofGenericIrpExtension },
    { "IofGetDriverProxyWrapperFromEndpoint", (uint64_t)(uintptr_t)&ft_thunk_IofGetDriverProxyWrapperFromEndpoint },
    { "KeQueryHeteroCpuPolicyThread", (uint64_t)(uintptr_t)&ft_thunk_KeQueryHeteroCpuPolicyThread },
    { "KeRestoreFloatingPointState", (uint64_t)(uintptr_t)&ft_thunk_KeRestoreFloatingPointState },
    { "KeSaveFloatingPointState", (uint64_t)(uintptr_t)&ft_thunk_KeSaveFloatingPointState },
    { "KeSetHeteroCpuPolicyThread", (uint64_t)(uintptr_t)&ft_thunk_KeSetHeteroCpuPolicyThread },
    { "LpcReplyWaitReplyPort", (uint64_t)(uintptr_t)&ft_thunk_LpcReplyWaitReplyPort },
    { "LpcRequestWaitReplyPort", (uint64_t)(uintptr_t)&ft_thunk_LpcRequestWaitReplyPort },
    { "LpcRequestWaitReplyPortEx", (uint64_t)(uintptr_t)&ft_thunk_LpcRequestWaitReplyPortEx },
    { "MmAddVerifierSpecialThunks", (uint64_t)(uintptr_t)&ft_thunk_MmAddVerifierSpecialThunks },
    { "MmAddVerifierThunks", (uint64_t)(uintptr_t)&ft_thunk_MmAddVerifierThunks },
    { "MmConfigureGraphicsPtes", (uint64_t)(uintptr_t)&ft_thunk_MmConfigureGraphicsPtes },
    { "MmMapUserAddressesToPage", (uint64_t)(uintptr_t)&ft_thunk_MmMapUserAddressesToPage },
    { "MmSetBankedSection", (uint64_t)(uintptr_t)&ft_thunk_MmSetBankedSection },
    { "NtVdmControl", (uint64_t)(uintptr_t)&ft_thunk_NtVdmControl },
    { "ObGetFilterVersion", (uint64_t)(uintptr_t)&ft_thunk_ObGetFilterVersion },
    { "PoCancelDeviceNotify", (uint64_t)(uintptr_t)&ft_thunk_PoCancelDeviceNotify },
    { "PoRegisterDeviceNotify", (uint64_t)(uintptr_t)&ft_thunk_PoRegisterDeviceNotify },
    { "SeAdjustObjectSecurity", (uint64_t)(uintptr_t)&ft_thunk_SeAdjustObjectSecurity },
    { "SeUnRegisterAndFreeAccessCheckDebugContext", (uint64_t)(uintptr_t)&ft_thunk_SeUnRegisterAndFreeAccessCheckDebugContext },
    { "SkIsSecureKernel", (uint64_t)(uintptr_t)&ft_thunk_SkIsSecureKernel },
    { "XIPDispatch", (uint64_t)(uintptr_t)&ft_thunk_XIPDispatch },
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
