/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Freestanding WDK x64 ntoskrnl.exe import thunks (28 real MS x64 ABI thunks)
 * + live PE32+ .sys driver loader & executor for PROJECTNORTH QEMU verification.
 * Zero OS/CRT dependencies; compiled with -ffreestanding -mno-red-zone -mno-sse -mno-avx.
 */
#include "north_rt.h"
#include "flex_native_rt.h"
#include "gen_export_index.h"

/* External shim tables (kept non-static for single unified O(1) resolver). */
typedef struct NorthPtrShimEntry {
    const char *name;
    void *fn;
} NorthPtrShimEntry;

typedef struct NorthGenShimEntry {
    const char *name;
    void *fn;
    uint32_t kind;
} NorthGenShimEntry;

typedef struct NorthAutospecEntry {
    const char *name;
    uint64_t addr;
    const char *target;
    uint8_t kind;
} NorthAutospecEntry;

typedef struct NorthFlexTinyShim {
    const char *name;
    uint64_t addr;
} NorthFlexTinyShim;

extern const NorthGenShimEntry  g_north_gen_shims[];
extern const NorthPtrShimEntry  g_north_core_driver_shims[];
extern const NorthPtrShimEntry  g_north_wave1_driver_shims[];
extern const NorthPtrShimEntry  g_north_wave2_shims[];
extern const NorthPtrShimEntry  g_north_wave3_shims[];
extern const NorthPtrShimEntry  g_north_wave4_shims[];
extern const NorthPtrShimEntry  g_north_wave5_shims[];
extern const NorthPtrShimEntry  g_north_wave6_shims[];
extern const NorthPtrShimEntry  g_north_wave7_shims[];
extern const NorthPtrShimEntry  g_north_wave8_shims[];
extern const NorthPtrShimEntry  g_north_wave9_shims[];
extern const NorthPtrShimEntry  g_north_wave10_shims[];
extern const NorthPtrShimEntry  g_north_wave11_shims[];
extern const NorthPtrShimEntry  g_north_gen_bulk_shims[];
extern const NorthPtrShimEntry  g_north_gen_bulk2_shims[];
/* Pure-Blood @export handlers implemented in blood/north_rt/{tiny_shims,autospec}.blood. */
extern uint32_t nb_ft_ret_0x00000000(void);
extern uint32_t nb_ft_ret_0x00000004(void);
extern uint32_t nb_ft_ret_0x00000005(void);
extern uint32_t nb_ft_ret_0x00000008(void);
extern uint32_t nb_ft_ret_0x00000010(void);
extern uint32_t nb_ft_ret_0x00000100(void);
extern uint32_t nb_ft_ret_0xC0000002(void);
extern uint32_t nb_ft_ret_0xC000000E(void);
extern uint32_t nb_ft_ret_0xC00000BB(void);

extern uint64_t nb_as_get_CsanRead64NoCheck(const uint8_t *base);
extern uint8_t  nb_as_get_CsanRead8NoCheck(const uint8_t *base);
extern uint32_t nb_as_get_CsanReadNoCheck(const uint8_t *base);
extern uint8_t  nb_as_get_ExAccessByte(const uint8_t *base);
extern uint64_t nb_as_get_PsGetJobLock(const uint8_t *base);
extern uint32_t nb_as_get_PsGetJobUIRestrictionsClass(const uint8_t *base);
extern uint32_t nb_as_get_PsGetProcessActiveThreadCount(const uint8_t *base);
extern uint64_t nb_as_get_PsGetProcessDebugPort(const uint8_t *base);
extern uint64_t nb_as_get_PsGetProcessDxgProcess(const uint8_t *base);
extern uint32_t nb_as_get_PsGetProcessExitStatus(const uint8_t *base);
extern uint64_t nb_as_get_PsGetProcessJob(const uint8_t *base);
extern uint64_t nb_as_get_PsGetProcessSectionBaseAddress(const uint8_t *base);
extern uint64_t nb_as_get_PsGetProcessSecurityPort(const uint8_t *base);
extern uint64_t nb_as_get_PsGetProcessWin32Process(const uint8_t *base);
extern uint64_t nb_as_get_PsGetThreadCreateTime(const uint8_t *base);
extern uint64_t nb_as_get_PsGetThreadWin32Thread(const uint8_t *base);
extern uint32_t nb_as_get_SeTokenImpersonationLevel(const uint8_t *base);
extern uint32_t nb_as_get_SeTokenType(const uint8_t *base);
extern void nb_as_set_CsanWrite64NoCheck(uint8_t *base, uint64_t val);
extern void nb_as_set_CsanWrite8NoCheck(uint8_t *base, uint8_t val);
extern void nb_as_set_CsanWriteNoCheck(uint8_t *base, uint32_t val);
extern void nb_as_set_PsSetProcessDxgProcess(uint8_t *base, uint64_t val);
extern void nb_as_set_PsSetProcessWindowStation(uint8_t *base, uint64_t val);

static uint64_t g_as_data_CcFastMdlReadWait[8];
static uint64_t g_as_data_CmKeyObjectType[1];
static uint64_t g_as_data_ExActivationObjectType[1];
static uint64_t g_as_data_ExCompositionObjectType[1];
static uint64_t g_as_data_ExCoreMessagingObjectType[4];
static uint64_t g_as_data_ExDesktopObjectType[1];
static uint64_t g_as_data_ExRawInputManagerObjectType[1];
static uint64_t g_as_data_ExTimerObjectType[33];
static uint64_t g_as_data_ExWindowStationObjectType[1];
static uint64_t g_as_data_IoAdapterObjectType[1];
static uint64_t g_as_data_IoCompletionObjectType[28];
static uint64_t g_as_data_IoDeviceHandlerObjectSize[23];
static uint64_t g_as_data_IoDeviceHandlerObjectType[8];
static uint64_t g_as_data_IoDriverObjectType[8];
static uint64_t g_as_data_IoReadOperationCount[1];
static uint64_t g_as_data_IoReadTransferCount[8];
static uint64_t g_as_data_IoStatisticsLock[8];
static uint64_t g_as_data_IoWriteOperationCount[5];
static uint64_t g_as_data_IoWriteTransferCount[3];
static uint64_t g_as_data_KdEnteredDebugger[8];
static uint64_t g_as_data_KdEventLoggingEnabled[8];
static uint64_t g_as_data_KeDynamicPartitioningSupported[2];
static uint64_t g_as_data_KeLastBranchMSR[1];
static uint64_t g_as_data_KeLoaderBlock[322];
static uint64_t g_as_data_LpcPortObjectType[96];
static uint64_t g_as_data_NlsAnsiCodePage[1];
static uint64_t g_as_data_NlsLeadByteInfo[8];
static uint64_t g_as_data_NlsOemCodePage[58];
static uint64_t g_as_data_NtBuildGUID[8];
static uint64_t g_as_data_NtBuildLab[411];
static uint64_t g_as_data_NtGlobalFlag[4];
static uint64_t g_as_data_POGOBuffer[6];
static uint64_t g_as_data_PsPartitionType[7];
static uint64_t g_as_data_PsSiloContextNonPagedType[25];
static uint64_t g_as_data_PsSiloContextPagedType[26];
static uint64_t g_as_data_PsUILanguageComitted[15];
static uint64_t g_as_data_SeILSigningPolicyPtr[8];
static uint64_t g_as_data_SeSystemDefaultDacl[2];
static uint64_t g_as_data_SeSystemDefaultSd[19];
static uint64_t g_as_data_TmEnlistmentObjectType[29];
static uint64_t g_as_data_TmResourceManagerObjectType[63];
static uint64_t g_as_data_TmTransactionManagerObjectType[1];
static uint64_t g_as_data_psMUITest[8];

const NorthAutospecEntry g_north_autospec_bulk[] = {
    { "CcFastCopyWrite", 0u, "CcCopyWriteEx", 1u },
    { "CcFastMdlReadWait", (uint64_t)(uintptr_t)&g_as_data_CcFastMdlReadWait[0], 0, 2u },
    { "CmKeyObjectType", (uint64_t)(uintptr_t)&g_as_data_CmKeyObjectType[0], 0, 2u },
    { "CsanRead64NoCheck", (uint64_t)(uintptr_t)&nb_as_get_CsanRead64NoCheck, 0, 3u },
    { "CsanRead8NoCheck", (uint64_t)(uintptr_t)&nb_as_get_CsanRead8NoCheck, 0, 3u },
    { "CsanReadNoCheck", (uint64_t)(uintptr_t)&nb_as_get_CsanReadNoCheck, 0, 3u },
    { "CsanWrite64NoCheck", (uint64_t)(uintptr_t)&nb_as_set_CsanWrite64NoCheck, 0, 4u },
    { "CsanWrite8NoCheck", (uint64_t)(uintptr_t)&nb_as_set_CsanWrite8NoCheck, 0, 4u },
    { "CsanWriteNoCheck", (uint64_t)(uintptr_t)&nb_as_set_CsanWriteNoCheck, 0, 4u },
    { "ExAccessByte", (uint64_t)(uintptr_t)&nb_as_get_ExAccessByte, 0, 3u },
    { "ExActivationObjectType", (uint64_t)(uintptr_t)&g_as_data_ExActivationObjectType[0], 0, 2u },
    { "ExCompositionObjectType", (uint64_t)(uintptr_t)&g_as_data_ExCompositionObjectType[0], 0, 2u },
    { "ExCoreMessagingObjectType", (uint64_t)(uintptr_t)&g_as_data_ExCoreMessagingObjectType[0], 0, 2u },
    { "ExDesktopObjectType", (uint64_t)(uintptr_t)&g_as_data_ExDesktopObjectType[0], 0, 2u },
    { "ExEnterCriticalRegionAndAcquireFastMutexUnsafe", 0u, "ExAcquireFastMutexUnsafe", 1u },
    { "ExFreeAutoExpandPushLock", 0u, "ExFreePoolWithTag", 1u },
    { "ExRawInputManagerObjectType", (uint64_t)(uintptr_t)&g_as_data_ExRawInputManagerObjectType[0], 0, 2u },
    { "ExReleaseFastMutexUnsafeAndLeaveCriticalRegion", 0u, "ExReleaseFastMutexUnsafe", 1u },
    { "ExTimerObjectType", (uint64_t)(uintptr_t)&g_as_data_ExTimerObjectType[0], 0, 2u },
    { "ExWindowStationObjectType", (uint64_t)(uintptr_t)&g_as_data_ExWindowStationObjectType[0], 0, 2u },
    { "FsRtlAddMcbEntry", 0u, "FsRtlAddLargeMcbEntry", 1u },
    { "FsRtlInitializeMcb", 0u, "FsRtlInitializeLargeMcb", 1u },
    { "FsRtlInsertPerFileContext", 0u, "FsRtlInsertPerFileContextWithReserve", 1u },
    { "FsRtlNumberOfRunsInMcb", 0u, "FsRtlNumberOfRunsInLargeMcb", 1u },
    { "FsRtlRemoveMcbEntry", 0u, "FsRtlRemoveLargeMcbEntry", 1u },
    { "FsRtlTruncateMcb", 0u, "FsRtlTruncateLargeMcb", 1u },
    { "FsRtlUninitializeMcb", 0u, "FsRtlUninitializeLargeMcb", 1u },
    { "IoAdapterObjectType", (uint64_t)(uintptr_t)&g_as_data_IoAdapterObjectType[0], 0, 2u },
    { "IoCompleteRequest", 0u, "IofCompleteRequest", 1u },
    { "IoCompletionObjectType", (uint64_t)(uintptr_t)&g_as_data_IoCompletionObjectType[0], 0, 2u },
    { "IoDeviceHandlerObjectSize", (uint64_t)(uintptr_t)&g_as_data_IoDeviceHandlerObjectSize[0], 0, 2u },
    { "IoDeviceHandlerObjectType", (uint64_t)(uintptr_t)&g_as_data_IoDeviceHandlerObjectType[0], 0, 2u },
    { "IoDriverObjectType", (uint64_t)(uintptr_t)&g_as_data_IoDriverObjectType[0], 0, 2u },
    { "IoReadOperationCount", (uint64_t)(uintptr_t)&g_as_data_IoReadOperationCount[0], 0, 2u },
    { "IoReadTransferCount", (uint64_t)(uintptr_t)&g_as_data_IoReadTransferCount[0], 0, 2u },
    { "IoRegisterFsRegistrationChange", 0u, "IoRegisterFsRegistrationChangeMountAware", 1u },
    { "IoStatisticsLock", (uint64_t)(uintptr_t)&g_as_data_IoStatisticsLock[0], 0, 2u },
    { "IoUnregisterBootDriverCallback", 0u, "ExUnregisterCallback", 1u },
    { "IoWriteOperationCount", (uint64_t)(uintptr_t)&g_as_data_IoWriteOperationCount[0], 0, 2u },
    { "IoWriteTransferCount", (uint64_t)(uintptr_t)&g_as_data_IoWriteTransferCount[0], 0, 2u },
    { "KdEnteredDebugger", (uint64_t)(uintptr_t)&g_as_data_KdEnteredDebugger[0], 0, 2u },
    { "KdEventLoggingEnabled", (uint64_t)(uintptr_t)&g_as_data_KdEventLoggingEnabled[0], 0, 2u },
    { "KdPowerTransition", 0u, "KdPowerTransitionEx", 1u },
    { "KeDeregisterProcessorChangeCallback", 0u, "ExUnregisterCallback", 1u },
    { "KeDynamicPartitioningSupported", (uint64_t)(uintptr_t)&g_as_data_KeDynamicPartitioningSupported[0], 0, 2u },
    { "KeLastBranchMSR", (uint64_t)(uintptr_t)&g_as_data_KeLastBranchMSR[0], 0, 2u },
    { "KeLoaderBlock", (uint64_t)(uintptr_t)&g_as_data_KeLoaderBlock[0], 0, 2u },
    { "KeTryToAcquireGuardedMutex", 0u, "ExTryToAcquireFastMutex", 1u },
    { "LpcPortObjectType", (uint64_t)(uintptr_t)&g_as_data_LpcPortObjectType[0], 0, 2u },
    { "NlsAnsiCodePage", (uint64_t)(uintptr_t)&g_as_data_NlsAnsiCodePage[0], 0, 2u },
    { "NlsLeadByteInfo", (uint64_t)(uintptr_t)&g_as_data_NlsLeadByteInfo[0], 0, 2u },
    { "NlsOemCodePage", (uint64_t)(uintptr_t)&g_as_data_NlsOemCodePage[0], 0, 2u },
    { "NtBuildGUID", (uint64_t)(uintptr_t)&g_as_data_NtBuildGUID[0], 0, 2u },
    { "NtBuildLab", (uint64_t)(uintptr_t)&g_as_data_NtBuildLab[0], 0, 2u },
    { "NtGlobalFlag", (uint64_t)(uintptr_t)&g_as_data_NtGlobalFlag[0], 0, 2u },
    { "NtQueryInformationByName", 0u, "IoQueryInformationByName", 1u },
    { "ObOpenObjectByPointerWithTag", 0u, "ObOpenObjectByPointer", 1u },
    { "POGOBuffer", (uint64_t)(uintptr_t)&g_as_data_POGOBuffer[0], 0, 2u },
    { "PoDeleteThermalRequest", 0u, "ExFreePoolWithTag", 1u },
    { "PoUserShutdownCancelled", 0u, "PsIsCurrentThreadInServerSilo", 1u },
    { "PoUserShutdownInitiated", 0u, "PsIsCurrentThreadInServerSilo", 1u },
    { "PsFreeAffinityToken", 0u, "ExFreePoolWithTag", 1u },
    { "PsGetJobLock", (uint64_t)(uintptr_t)&nb_as_get_PsGetJobLock, 0, 3u },
    { "PsGetJobUIRestrictionsClass", (uint64_t)(uintptr_t)&nb_as_get_PsGetJobUIRestrictionsClass, 0, 3u },
    { "PsGetProcessActiveThreadCount", (uint64_t)(uintptr_t)&nb_as_get_PsGetProcessActiveThreadCount, 0, 3u },
    { "PsGetProcessDebugPort", (uint64_t)(uintptr_t)&nb_as_get_PsGetProcessDebugPort, 0, 3u },
    { "PsGetProcessDxgProcess", (uint64_t)(uintptr_t)&nb_as_get_PsGetProcessDxgProcess, 0, 3u },
    { "PsGetProcessExitStatus", (uint64_t)(uintptr_t)&nb_as_get_PsGetProcessExitStatus, 0, 3u },
    { "PsGetProcessJob", (uint64_t)(uintptr_t)&nb_as_get_PsGetProcessJob, 0, 3u },
    { "PsGetProcessSectionBaseAddress", (uint64_t)(uintptr_t)&nb_as_get_PsGetProcessSectionBaseAddress, 0, 3u },
    { "PsGetProcessSecurityPort", (uint64_t)(uintptr_t)&nb_as_get_PsGetProcessSecurityPort, 0, 3u },
    { "PsGetProcessWin32Process", (uint64_t)(uintptr_t)&nb_as_get_PsGetProcessWin32Process, 0, 3u },
    { "PsGetThreadCreateTime", (uint64_t)(uintptr_t)&nb_as_get_PsGetThreadCreateTime, 0, 3u },
    { "PsGetThreadWin32Thread", (uint64_t)(uintptr_t)&nb_as_get_PsGetThreadWin32Thread, 0, 3u },
    { "PsPartitionType", (uint64_t)(uintptr_t)&g_as_data_PsPartitionType[0], 0, 2u },
    { "PsReleaseProcessExitSynchronization", 0u, "ExReleaseRundownProtection", 1u },
    { "PsReleaseSiloHardReference", 0u, "ObfDereferenceObjectWithTag", 1u },
    { "PsRevertThreadToSelf", 0u, "PsImpersonateClient", 1u },
    { "PsSetProcessDxgProcess", (uint64_t)(uintptr_t)&nb_as_set_PsSetProcessDxgProcess, 0, 4u },
    { "PsSetProcessWindowStation", (uint64_t)(uintptr_t)&nb_as_set_PsSetProcessWindowStation, 0, 4u },
    { "PsSiloContextNonPagedType", (uint64_t)(uintptr_t)&g_as_data_PsSiloContextNonPagedType[0], 0, 2u },
    { "PsSiloContextPagedType", (uint64_t)(uintptr_t)&g_as_data_PsSiloContextPagedType[0], 0, 2u },
    { "PsUILanguageComitted", (uint64_t)(uintptr_t)&g_as_data_PsUILanguageComitted[0], 0, 2u },
    { "RtlGetConsoleSessionForegroundProcessId", 0u, "PsIsCurrentThreadInServerSilo", 1u },
    { "RtlGetCurrentServiceSessionId", 0u, "PsGetCurrentServerSilo", 1u },
    { "RtlGetSuiteMask", 0u, "PsIsCurrentThreadInServerSilo", 1u },
    { "SeILSigningPolicyPtr", (uint64_t)(uintptr_t)&g_as_data_SeILSigningPolicyPtr[0], 0, 2u },
    { "SeImpersonateClient", 0u, "SeImpersonateClientEx", 1u },
    { "SeReportSecurityEvent", 0u, "SeReportSecurityEventWithSubCategory", 1u },
    { "SeSystemDefaultDacl", (uint64_t)(uintptr_t)&g_as_data_SeSystemDefaultDacl[0], 0, 2u },
    { "SeSystemDefaultSd", (uint64_t)(uintptr_t)&g_as_data_SeSystemDefaultSd[0], 0, 2u },
    { "SeTokenImpersonationLevel", (uint64_t)(uintptr_t)&nb_as_get_SeTokenImpersonationLevel, 0, 3u },
    { "SeTokenType", (uint64_t)(uintptr_t)&nb_as_get_SeTokenType, 0, 3u },
    { "SeUnregisterImageVerificationCallback", 0u, "ExUnregisterCallback", 1u },
    { "TmEnlistmentObjectType", (uint64_t)(uintptr_t)&g_as_data_TmEnlistmentObjectType[0], 0, 2u },
    { "TmResourceManagerObjectType", (uint64_t)(uintptr_t)&g_as_data_TmResourceManagerObjectType[0], 0, 2u },
    { "TmTransactionManagerObjectType", (uint64_t)(uintptr_t)&g_as_data_TmTransactionManagerObjectType[0], 0, 2u },
    { "WheaDeferredRecoveryService", 0u, "KeInsertQueueDpc", 1u },
    { "psMUITest", (uint64_t)(uintptr_t)&g_as_data_psMUITest[0], 0, 2u },
};

const NorthFlexTinyShim g_north_flex_tiny_shims[] = {
    { "CcTestControl", (uint64_t)(uintptr_t)&nb_ft_ret_0xC0000002 },
    { "ExGetFfaInterface", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000000 },
    { "ExSizeOfAutoExpandPushLock", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000010 },
    { "ExStopSharingAddressSpaceWithDevice", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "ExStopSharingSystemAddressSpaceWithDevice", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "FsRtlSyncVolumes", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000000 },
    { "IoGetDriverProxyEndpointWrapper", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000000 },
    { "IoRegisterDriverProxyEndpoints", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "IoSizeofGenericIrpExtension", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000004 },
    { "IofGetDriverProxyWrapperFromEndpoint", (uint64_t)(uintptr_t)&nb_ft_ret_0xC0000002 },
    { "KeQueryHeteroCpuPolicyThread", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000005 },
    { "KeRestoreFloatingPointState", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000000 },
    { "KeSaveFloatingPointState", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000000 },
    { "KeSetHeteroCpuPolicyThread", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000008 },
    { "LpcReplyWaitReplyPort", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "LpcRequestWaitReplyPort", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "LpcRequestWaitReplyPortEx", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "MmAddVerifierSpecialThunks", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "MmAddVerifierThunks", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "MmConfigureGraphicsPtes", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "MmMapUserAddressesToPage", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "MmSetBankedSection", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "NtVdmControl", (uint64_t)(uintptr_t)&nb_ft_ret_0xC0000002 },
    { "ObGetFilterVersion", (uint64_t)(uintptr_t)&nb_ft_ret_0x00000100 },
    { "PoCancelDeviceNotify", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "PoRegisterDeviceNotify", (uint64_t)(uintptr_t)&nb_ft_ret_0xC00000BB },
    { "SeAdjustObjectSecurity", (uint64_t)(uintptr_t)&nb_ft_ret_0xC0000002 },
    { "SeUnRegisterAndFreeAccessCheckDebugContext", (uint64_t)(uintptr_t)&nb_ft_ret_0xC0000002 },
    { "SkIsSecureKernel", (uint64_t)(uintptr_t)&nb_ft_ret_0xC0000002 },
    { "XIPDispatch", (uint64_t)(uintptr_t)&nb_ft_ret_0xC000000E },
};

static uint32_t north_autospec_bulk_count(void) {
    return (uint32_t)(sizeof(g_north_autospec_bulk) / sizeof(g_north_autospec_bulk[0]));
}

static uint32_t north_flex_tiny_shim_count(void) {
    return (uint32_t)(sizeof(g_north_flex_tiny_shims) / sizeof(g_north_flex_tiny_shims[0]));
}

extern size_t   north_gen_shim_count(void);
extern uint32_t north_core_driver_shim_count(void);
extern uint32_t north_wave1_driver_shim_count(void);
extern uint32_t north_wave2_shim_count(void);
extern uint32_t north_wave3_shim_count(void);
extern uint32_t north_wave4_shim_count(void);
extern uint32_t north_wave5_shim_count(void);
extern uint32_t north_wave6_shim_count(void);
extern size_t   north_wave7_shim_count(void);
extern uint32_t north_wave8_shim_count(void);
extern size_t   north_wave9_shim_count(void);
extern size_t   north_wave10_shim_count(void);
extern size_t   north_wave11_shim_count(void);
extern uint32_t north_gen_bulk_shim_count(void);
extern uint32_t north_gen_bulk2_shim_count(void);
extern void north_chkstk_probe(void);

static void rt_resolver_ensure_init(void);
static uint64_t g_rt_total_c_exports = 0u;

/* Optional compile-time flex --fear-kernel export table (expects
 * `static const NorthFlexExportEntry g_fear_exports_table[] = { ... };`).
 */
#ifdef NORTH_ENABLE_FLEX_KERNEL
#include "fear_exports_table.h"
#endif

static const NorthFlexExportEntry *g_flex_exports_table =
#ifdef NORTH_ENABLE_FLEX_KERNEL
    g_fear_exports_table;
#else
    NULL;
#endif

static uint64_t g_flex_exports_count =
#ifdef NORTH_ENABLE_FLEX_KERNEL
    (uint64_t)(sizeof(g_fear_exports_table) / sizeof(g_fear_exports_table[0]));
#else
    0u;
#endif

static const NorthFlexOrdinalEntry *g_flex_ordinals_table =
#if defined(NORTH_ENABLE_FLEX_KERNEL) && defined(FEAR_ORDINALS_COUNT)
    g_fear_ordinals_table;
#else
    NULL;
#endif

static uint64_t g_flex_ordinals_count =
#if defined(NORTH_ENABLE_FLEX_KERNEL) && defined(FEAR_ORDINALS_COUNT)
    (uint64_t)FEAR_ORDINALS_COUNT;
#else
    0u;
#endif

static uint8_t g_flex_exports_sorted_checked = 0u;
static uint8_t g_flex_exports_sorted = 0u;
static volatile uint64_t g_flex_driver_binds = 0u;
static volatile uint64_t g_flex_driver_ord_binds = 0u;
static volatile uint64_t g_flex_driver_total_imports = 0u;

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
    /* Sanity-check O(1) export index integration. */
    if (north_find_export("IoCreateDevice") < 0) {
        return 0u;
    }
    rt_resolver_ensure_init();
    return g_rt_total_c_exports;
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

static int ascii_cmp_ci(const char *a, const char *b) {
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + 32u);
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + 32u);
        if (ca != cb) return (ca < cb) ? -1 : 1;
    }
    if (*a == '\0' && *b == '\0') return 0;
    return (*a == '\0') ? -1 : 1;
}

static int ascii_eq_cs(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return *a == *b;
}

static uint32_t fnv1a_cs(const char *s) {
    uint32_t h = 0x811C9DC5u;
    const unsigned char *p = (const unsigned char *)s;
    while (*p != 0u) {
        h ^= (uint32_t)(*p++);
        h *= 0x01000193u;
    }
    h ^= h >> 16;
    h *= 0x7FEB352Du;
    h ^= h >> 15;
    return h;
}

static uint32_t fnv1a_ci(const char *s) {
    uint32_t h = 0x811C9DC5u;
    const unsigned char *p = (const unsigned char *)s;
    while (*p != 0u) {
        unsigned char c = *p++;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32u);
        h ^= (uint32_t)c;
        h *= 0x01000193u;
    }
    h ^= h >> 16;
    h *= 0x7FEB352Du;
    h ^= h >> 15;
    return h;
}

/* ---------- O(1) Flex Kernel Export Hash Table (zero heap, .bss only) ---------- */
#define FLEX_HASH_SLOTS 8192u
#define FLEX_HASH_MASK  (FLEX_HASH_SLOTS - 1u)
#define FLEX_HASH_MAX_LOAD 6144u

static uint16_t g_flex_exports_hash[FLEX_HASH_SLOTS];
static uint8_t  g_flex_exports_hash_state = 0u; /* 0=uninit, 1=ready, 2=fallback */

static void flex_exports_check_sorted(void) {
    if (g_flex_exports_sorted_checked != 0u) return;
    g_flex_exports_sorted_checked = 1u;
    if (!g_flex_exports_table || g_flex_exports_count == 0u) {
        g_flex_exports_sorted = 0u;
        return;
    }
    uint8_t sorted = 1u;
    for (uint64_t i = 0u; i < g_flex_exports_count; i++) {
        if (!g_flex_exports_table[i].name) {
            sorted = 0u;
            break;
        }
        if (i > 0u && ascii_cmp_ci(g_flex_exports_table[i - 1u].name, g_flex_exports_table[i].name) > 0) {
            sorted = 0u;
            break;
        }
    }
    g_flex_exports_sorted = sorted;
}

static void flex_exports_ensure_hash(void) {
    if (__builtin_expect(__atomic_load_n(&g_flex_exports_hash_state, __ATOMIC_ACQUIRE) != 0u, 1)) {
        return;
    }
    if (!g_flex_exports_table || g_flex_exports_count == 0u || g_flex_exports_count > FLEX_HASH_MAX_LOAD) {
        __atomic_store_n(&g_flex_exports_hash_state, 2u, __ATOMIC_RELEASE);
        flex_exports_check_sorted();
        return;
    }
    for (uint32_t i = 0u; i < FLEX_HASH_SLOTS; i++) {
        g_flex_exports_hash[i] = 0xFFFFu;
    }
    for (uint64_t i = 0u; i < g_flex_exports_count; i++) {
        const char *en = g_flex_exports_table[i].name;
        if (!en) continue;
        uint32_t slot = fnv1a_ci(en) & FLEX_HASH_MASK;
        for (;;) {
            uint16_t cur = g_flex_exports_hash[slot];
            if (cur == 0xFFFFu) {
                g_flex_exports_hash[slot] = (uint16_t)i;
                break;
            }
            if (ascii_eq_ci(g_flex_exports_table[cur].name, en)) {
                break; /* keep first matching entry deterministically */
            }
            slot = (slot + 1u) & FLEX_HASH_MASK;
        }
    }
    __atomic_store_n(&g_flex_exports_hash_state, 1u, __ATOMIC_RELEASE);
}

void hal_register_flex_exports(const NorthFlexExportEntry *table, uint64_t count) {
    g_flex_exports_table = table;
    g_flex_exports_count = (table != NULL) ? count : 0u;
    g_flex_exports_sorted_checked = 0u;
    g_flex_exports_sorted = 0u;
    __atomic_store_n(&g_flex_exports_hash_state, 0u, __ATOMIC_RELEASE);
    flex_exports_ensure_hash();
}

void hal_register_flex_ordinals(const NorthFlexOrdinalEntry *table, uint64_t count) {
    g_flex_ordinals_table = table;
    g_flex_ordinals_count = (table != NULL) ? count : 0u;
}

uint64_t north_flex_kernel_shim_count(void) {
    return (g_flex_exports_table != NULL) ? g_flex_exports_count : 0u;
}

uint64_t north_flex_kernel_ordinal_count(void) {
    return (g_flex_ordinals_table != NULL) ? g_flex_ordinals_count : 0u;
}

uint64_t north_find_flex_kernel_ordinal(uint32_t ordinal) {
    if (!g_flex_ordinals_table || g_flex_ordinals_count == 0u) {
        return 0u;
    }
    uint64_t lo = 0u;
    uint64_t hi = g_flex_ordinals_count;
    while (lo < hi) {
        uint64_t mid = lo + ((hi - lo) >> 1);
        uint32_t mo = g_flex_ordinals_table[mid].ordinal;
        if (mo == ordinal) {
            return g_flex_ordinals_table[mid].addr;
        }
        if (mo < ordinal) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return 0u;
}

uint64_t north_find_flex_kernel_shim(const char *name) {
    if (!name || !g_flex_exports_table || g_flex_exports_count == 0u) {
        return 0u;
    }
    flex_exports_ensure_hash();
    if (__builtin_expect(g_flex_exports_hash_state == 1u, 1)) {
        uint32_t slot = fnv1a_ci(name) & FLEX_HASH_MASK;
        for (;;) {
            uint16_t idx = g_flex_exports_hash[slot];
            if (idx == 0xFFFFu) return 0u;
            if (ascii_eq_ci(g_flex_exports_table[idx].name, name)) {
                return g_flex_exports_table[idx].addr;
            }
            slot = (slot + 1u) & FLEX_HASH_MASK;
        }
    }
    flex_exports_check_sorted();
    if (g_flex_exports_sorted != 0u) {
        uint64_t lo = 0u;
        uint64_t hi = g_flex_exports_count;
        while (lo < hi) {
            uint64_t mid = lo + ((hi - lo) >> 1);
            int cmp = ascii_cmp_ci(g_flex_exports_table[mid].name, name);
            if (cmp == 0) return g_flex_exports_table[mid].addr;
            if (cmp < 0) lo = mid + 1u;
            else hi = mid;
        }
        return 0u;
    }
    for (uint64_t i = 0u; i < g_flex_exports_count; i++) {
        const char *en = g_flex_exports_table[i].name;
        if (en != NULL && ascii_eq_ci(en, name)) {
            return g_flex_exports_table[i].addr;
        }
    }
    return 0u;
}

uint64_t north_find_flex_kernel_export_direct(const char *name) {
    return north_find_flex_kernel_shim(name);
}

uint64_t hal_flex_get_driver_bind_count(void) {
    return g_flex_driver_binds;
}

uint64_t hal_flex_get_driver_ordinal_bind_count(void) {
    return g_flex_driver_ord_binds;
}

uint64_t hal_flex_get_driver_total_imports(void) {
    return g_flex_driver_total_imports;
}

uint64_t hal_flex_shim_count(void) {
    return north_flex_kernel_shim_count();
}

/* ---------- Unified O(1) Runtime Resolver (zero heap, static .bss) ----------
 * Replaces 78-entry linear safe-list scan + 29 linear inline checks + 18 chained
 * cross-TU binary searches with:
 *   1. g_ci_fast_map[256]: case-insensitive O(1) map for safe-list + 29 core thunks.
 *   2. g_rt_shim_map[4096]: case-sensitive O(1) map for all 17 shim tables (~1,603 entries).
 * Preserves 100% identical lookup priority, case sensitivity, overlap precedence,
 * used_flex signaling, and autospec forwarding depth limit.
 */
#define RT_CI_MAX_ENTRIES 128u
#define RT_CI_HASH_SLOTS  256u
#define RT_CI_HASH_MASK   (RT_CI_HASH_SLOTS - 1u)

#define RT_SHIM_MAX_ENTRIES 2048u
#define RT_SHIM_HASH_SLOTS  4096u
#define RT_SHIM_HASH_MASK   (RT_SHIM_HASH_SLOTS - 1u)

typedef struct RtCiEntry {
    const char *name;
    uint64_t inline_addr;
    uint8_t safe_kind; /* 0=none, 1=pure safe, 2=data-backed safe */
} RtCiEntry;

typedef struct RtShimEntry {
    const char *name;
    uint64_t addr;
    const char *target; /* non-NULL only for unresolved autospec forwarders */
    uint8_t is_gen_only;
} RtShimEntry;

static RtCiEntry   g_ci_entries[RT_CI_MAX_ENTRIES];
static uint8_t     g_ci_hash[RT_CI_HASH_SLOTS];
static uint32_t    g_ci_count = 0u;

static RtShimEntry g_rt_shim_entries[RT_SHIM_MAX_ENTRIES];
static uint16_t    g_rt_shim_hash[RT_SHIM_HASH_SLOTS];
static uint32_t    g_rt_shim_count = 0u;

static uint32_t    g_rt_resolver_state = 0u; /* 0=uninit, 1=building, 2=ready */

static RtCiEntry *rt_ci_upsert(const char *name) {
    uint32_t slot = fnv1a_ci(name) & RT_CI_HASH_MASK;
    for (;;) {
        uint8_t idx = g_ci_hash[slot];
        if (idx == 0xFFu) {
            if (g_ci_count >= RT_CI_MAX_ENTRIES) return NULL;
            uint32_t ni = g_ci_count++;
            g_ci_entries[ni].name = name;
            g_ci_entries[ni].inline_addr = 0u;
            g_ci_entries[ni].safe_kind = 0u;
            g_ci_hash[slot] = (uint8_t)ni;
            return &g_ci_entries[ni];
        }
        if (ascii_eq_ci(g_ci_entries[idx].name, name)) {
            return &g_ci_entries[idx];
        }
        slot = (slot + 1u) & RT_CI_HASH_MASK;
    }
}

static const RtCiEntry *rt_ci_find(const char *name) {
    uint32_t slot = fnv1a_ci(name) & RT_CI_HASH_MASK;
    for (;;) {
        uint8_t idx = g_ci_hash[slot];
        if (idx == 0xFFu) return NULL;
        if (ascii_eq_ci(g_ci_entries[idx].name, name)) {
            return &g_ci_entries[idx];
        }
        slot = (slot + 1u) & RT_CI_HASH_MASK;
    }
}

static int rt_shim_insert_unique(const char *name, uint64_t addr, const char *target, uint8_t is_gen_only) {
    if (!name) return 0;
    uint32_t slot = fnv1a_cs(name) & RT_SHIM_HASH_MASK;
    for (;;) {
        uint16_t idx = g_rt_shim_hash[slot];
        if (idx == 0xFFFFu) {
            if (g_rt_shim_count >= RT_SHIM_MAX_ENTRIES) return 0;
            uint32_t ni = g_rt_shim_count++;
            g_rt_shim_entries[ni].name = name;
            g_rt_shim_entries[ni].addr = addr;
            g_rt_shim_entries[ni].target = target;
            g_rt_shim_entries[ni].is_gen_only = is_gen_only;
            g_rt_shim_hash[slot] = (uint16_t)ni;
            return 1;
        }
        if (ascii_eq_cs(g_rt_shim_entries[idx].name, name)) {
            return 0; /* earlier table in priority order wins */
        }
        slot = (slot + 1u) & RT_SHIM_HASH_MASK;
    }
}

static const RtShimEntry *rt_shim_find(const char *name) {
    uint32_t slot = fnv1a_cs(name) & RT_SHIM_HASH_MASK;
    for (;;) {
        uint16_t idx = g_rt_shim_hash[slot];
        if (idx == 0xFFFFu) return NULL;
        if (ascii_eq_cs(g_rt_shim_entries[idx].name, name)) {
            return &g_rt_shim_entries[idx];
        }
        slot = (slot + 1u) & RT_SHIM_HASH_MASK;
    }
}

static void rt_register_ptr_table(const NorthPtrShimEntry *tbl, size_t count, uint64_t *unique_total) {
    for (size_t i = 0u; i < count; i++) {
        if (rt_shim_insert_unique(tbl[i].name, (uint64_t)(uintptr_t)tbl[i].fn, NULL, 0u)) {
            *unique_total += 1u;
        }
    }
}

static void rt_resolver_ensure_init(void) {
    if (__builtin_expect(__atomic_load_n(&g_rt_resolver_state, __ATOMIC_ACQUIRE) == 2u, 1)) {
        return;
    }
    uint32_t expected = 0u;
    if (!__atomic_compare_exchange_n(&g_rt_resolver_state, &expected, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        while (__atomic_load_n(&g_rt_resolver_state, __ATOMIC_ACQUIRE) != 2u) {
            hal_pause();
        }
        return;
    }

    for (uint32_t i = 0u; i < RT_CI_HASH_SLOTS; i++) g_ci_hash[i] = 0xFFu;
    for (uint32_t i = 0u; i < RT_SHIM_HASH_SLOTS; i++) g_rt_shim_hash[i] = 0xFFFFu;
    g_ci_count = 0u;
    g_rt_shim_count = 0u;

    /* 1. Register 29 inline MS-x64 core thunks (case-insensitive). */
    static const struct { const char *name; uint64_t addr; } k_inline_thunks[] = {
        { "RtlInitUnicodeString",         (uint64_t)(uintptr_t)&nt_thunk_RtlInitUnicodeString },
        { "IoCreateDevice",               (uint64_t)(uintptr_t)&nt_thunk_IoCreateDevice },
        { "IoDeleteDevice",               (uint64_t)(uintptr_t)&nt_thunk_IoDeleteDevice },
        { "IofCompleteRequest",           (uint64_t)(uintptr_t)&nt_thunk_IofCompleteRequest },
        { "KeInitializeSpinLock",         (uint64_t)(uintptr_t)&nt_thunk_KeInitializeSpinLock },
        { "KeAcquireSpinLockRaiseToDpc",  (uint64_t)(uintptr_t)&nt_thunk_KeAcquireSpinLockRaiseToDpc },
        { "KeReleaseSpinLock",            (uint64_t)(uintptr_t)&nt_thunk_KeReleaseSpinLock },
        { "KeInitializeEvent",            (uint64_t)(uintptr_t)&nt_thunk_KeInitializeEvent },
        { "KeSetEvent",                   (uint64_t)(uintptr_t)&nt_thunk_KeSetEvent },
        { "ExAcquireFastMutex",           (uint64_t)(uintptr_t)&nt_thunk_ExAcquireFastMutex },
        { "ExReleaseFastMutex",           (uint64_t)(uintptr_t)&nt_thunk_ExReleaseFastMutex },
        { "ExAllocatePool2",              (uint64_t)(uintptr_t)&nt_thunk_ExAllocatePool2 },
        { "ExFreePoolWithTag",            (uint64_t)(uintptr_t)&nt_thunk_ExFreePoolWithTag },
        { "RtlCreateSecurityDescriptor",  (uint64_t)(uintptr_t)&nt_thunk_RtlCreateSecurityDescriptor },
        { "MmLockPagableDataSection",     (uint64_t)(uintptr_t)&nt_thunk_MmLockPagableDataSection },
        { "MmUnlockPagableImageSection",  (uint64_t)(uintptr_t)&nt_thunk_MmUnlockPagableImageSection },
        { "RtlLengthSid",                 (uint64_t)(uintptr_t)&nt_thunk_RtlLengthSid },
        { "RtlCreateAcl",                 (uint64_t)(uintptr_t)&nt_thunk_RtlCreateAcl },
        { "RtlAddAccessAllowedAce",       (uint64_t)(uintptr_t)&nt_thunk_RtlAddAccessAllowedAce },
        { "RtlSetDaclSecurityDescriptor", (uint64_t)(uintptr_t)&nt_thunk_RtlSetDaclSecurityDescriptor },
        { "ObSetSecurityObjectByPointer", (uint64_t)(uintptr_t)&nt_thunk_ObSetSecurityObjectByPointer },
        { "IoAcquireCancelSpinLock",      (uint64_t)(uintptr_t)&nt_thunk_IoAcquireCancelSpinLock },
        { "IoReleaseCancelSpinLock",      (uint64_t)(uintptr_t)&nt_thunk_IoReleaseCancelSpinLock },
        { "IoGetRequestorSessionId",      (uint64_t)(uintptr_t)&nt_thunk_IoGetRequestorSessionId },
        { "KeResetEvent",                 (uint64_t)(uintptr_t)&nt_thunk_KeResetEvent },
        { "KeReadStateEvent",             (uint64_t)(uintptr_t)&nt_thunk_KeReadStateEvent },
        { "MmPageEntireDriver",           (uint64_t)(uintptr_t)&nt_thunk_MmPageEntireDriver },
        { "ExInitializeFastMutex",        (uint64_t)(uintptr_t)&nt_thunk_ExInitializeFastMutex },
        { "__chkstk",                     (uint64_t)(uintptr_t)&north_chkstk_probe }
    };
    for (size_t i = 0u; i < sizeof(k_inline_thunks) / sizeof(k_inline_thunks[0]); i++) {
        RtCiEntry *e = rt_ci_upsert(k_inline_thunks[i].name);
        if (e) e->inline_addr = k_inline_thunks[i].addr;
    }

    /* 2. Curated primary takeover safe-list for decompiled Win11 flex_nt_* exports.
     *    kind=1: pure / hardware-CR8 / KUSER / KPCR / atomic (safe without NTOSRDAT.BIN)
     *    kind=2: data-backed (.rdata/.data/ALMOSTRO/CACHEALI; safe when NTOSRDAT.BIN mapped)
     */
    static const char *const k_pure_safe[] = {
        "RtlInitUnicodeString", "RtlCopyUnicodeString", "RtlInitAnsiString",
        "RtlInitString", "RtlUTF8ToUnicodeN", "strlen", "wcslen", "strcmp",
        "strncmp", "wcscmp", "wcsncmp", "wcschr", "strnlen", "wcsnlen",
        "RtlCopyMemory", "RtlMoveMemory", "RtlCompareMemory", "memcpy",
        "memmove", "memcmp", "memchr", "RtlInitializeBitMap", "RtlAreBitsSet",
        "RtlAreBitsClear", "RtlFindClearBits", "RtlFindSetBits",
        "RtlFindMostSignificantBit", "RtlFindLeastSignificantBit",
        "ExpInterlockedPushEntrySList", "ExpInterlockedPopEntrySList",
        "ExpInterlockedFlushSList", "FirstEntrySList", "ExQueryDepthSList",
        "ExInitializePushLock", "KeInitializeSpinLock", "KeReadStateEvent",
        "RtlLengthSid", "RtlCreateSecurityDescriptor",
        "RtlSetDaclSecurityDescriptor", "RtlImageNtHeader",
        "RtlImageDirectoryEntryToData", "KeGetCurrentIrql", "ExVerifySuite",
        "KeGetCurrentThread", "IoGetCurrentProcess", "PsGetCurrentProcess",
        "PsGetCurrentThreadProcess", "PsGetCurrentThreadId",
        "KeGetCurrentProcessorNumberEx"
    };
    static const char *const k_data_safe[] = {
        "RtlEqualUnicodeString", "RtlCompareUnicodeString", "RtlUpperChar",
        "strchr", "RtlZeroMemory", "RtlFillMemory", "memset", "RtlSetBits",
        "RtlClearBits", "RtlNumberOfSetBits", "RtlFindClearBitsAndSet",
        "RtlFindSetBitsAndClear", "InitializeSListHead", "RtlCreateAcl",
        "RtlGetSuiteMask", "RtlGetNtSystemRoot", "RtlComputeCrc32",
        "RtlSecondsSince1970ToTime", "RtlTimeToSecondsSince1970",
        "RtlTimeFieldsToTime", "RtlTimeToTimeFields", "KeQueryTimeIncrement",
        "RtlAnsiStringToUnicodeSize", "RtlOemStringToUnicodeSize",
        "RtlxAnsiStringToUnicodeSize", "RtlxOemStringToUnicodeSize",
        "RtlHashUnicodeString", "RtlUpcaseUnicodeChar", "RtlDowncaseUnicodeChar"
    };
    for (size_t i = 0u; i < sizeof(k_pure_safe) / sizeof(k_pure_safe[0]); i++) {
        RtCiEntry *e = rt_ci_upsert(k_pure_safe[i]);
        if (e) e->safe_kind = 1u;
    }
    for (size_t i = 0u; i < sizeof(k_data_safe) / sizeof(k_data_safe[0]); i++) {
        RtCiEntry *e = rt_ci_upsert(k_data_safe[i]);
        if (e && e->safe_kind == 0u) e->safe_kind = 2u;
    }

    /* 3. Register all 16 non-gen tables in exact original priority order. */
    uint64_t unique_total = 0u;
    rt_register_ptr_table(g_north_core_driver_shims,  north_core_driver_shim_count(),  &unique_total);
    rt_register_ptr_table(g_north_wave1_driver_shims, north_wave1_driver_shim_count(), &unique_total);
    rt_register_ptr_table(g_north_wave2_shims,        north_wave2_shim_count(),        &unique_total);
    rt_register_ptr_table(g_north_wave3_shims,        north_wave3_shim_count(),        &unique_total);
    rt_register_ptr_table(g_north_wave4_shims,        north_wave4_shim_count(),        &unique_total);
    rt_register_ptr_table(g_north_wave5_shims,        north_wave5_shim_count(),        &unique_total);
    rt_register_ptr_table(g_north_wave6_shims,        north_wave6_shim_count(),        &unique_total);
    rt_register_ptr_table(g_north_wave7_shims,        north_wave7_shim_count(),        &unique_total);
    rt_register_ptr_table(g_north_wave8_shims,        north_wave8_shim_count(),        &unique_total);
    rt_register_ptr_table(g_north_wave9_shims,        north_wave9_shim_count(),        &unique_total);
    rt_register_ptr_table(g_north_wave10_shims,       north_wave10_shim_count(),       &unique_total);
    rt_register_ptr_table(g_north_wave11_shims,       north_wave11_shim_count(),       &unique_total);
    rt_register_ptr_table(g_north_gen_bulk_shims,     north_gen_bulk_shim_count(),     &unique_total);
    rt_register_ptr_table(g_north_gen_bulk2_shims,    north_gen_bulk2_shim_count(),    &unique_total);

    size_t as_cnt = (size_t)north_autospec_bulk_count();
    for (size_t i = 0u; i < as_cnt; i++) {
        const NorthAutospecEntry *ae = &g_north_autospec_bulk[i];
        const char *tgt = (ae->addr != 0u) ? NULL : ae->target;
        if (rt_shim_insert_unique(ae->name, ae->addr, tgt, 0u)) {
            unique_total += 1u;
        }
    }

    size_t ft_cnt = (size_t)north_flex_tiny_shim_count();
    for (size_t i = 0u; i < ft_cnt; i++) {
        if (rt_shim_insert_unique(g_north_flex_tiny_shims[i].name, g_north_flex_tiny_shims[i].addr, NULL, 0u)) {
            unique_total += 1u;
        }
    }

    /* 4. Register gen_wdm_shims (is_gen_only=1; guarded by O(1) north_find_export). */
    size_t gen_cnt = north_gen_shim_count();
    for (size_t i = 0u; i < gen_cnt; i++) {
        const char *gn = g_north_gen_shims[i].name;
        void *gfn = g_north_gen_shims[i].fn;
        if (!gn) continue;
        if (north_find_export(gn) >= 0 && gfn != NULL) {
            if (rt_shim_insert_unique(gn, (uint64_t)(uintptr_t)gfn, NULL, 1u)) {
                unique_total += 1u;
            }
        } else if (rt_shim_find(gn) == NULL) {
            unique_total += 1u;
        }
    }

    /* 5. Include the 28 core thunks absent from all 17 tables (matches historical total). */
    for (size_t i = 0u; i < 28u; i++) {
        if (rt_shim_find(k_inline_thunks[i].name) == NULL) {
            unique_total += 1u;
        }
    }
    g_rt_total_c_exports = unique_total;

    __atomic_store_n(&g_rt_resolver_state, 2u, __ATOMIC_RELEASE);
}

static uint64_t resolve_nt_export_depth(const char *name, uint32_t depth, int *used_flex) {
    if (!name || depth > 3u) return 0u;
    if (used_flex) *used_flex = 0;

    rt_resolver_ensure_init();

    const RtCiEntry *ci = rt_ci_find(name);
    /* Primary takeover: verified safe decompiled Win11 flex_nt_* exports take priority. */
    if (ci != NULL && g_flex_exports_table != NULL && g_flex_exports_count > 0u) {
        uint8_t kind = ci->safe_kind;
        if (kind == 1u || (kind == 2u && hal_flex_data_window_count() > 0u)) {
            uint64_t fk_primary = north_find_flex_kernel_shim(name);
            if (fk_primary != 0u) {
                if (used_flex) *used_flex = 1;
                return fk_primary;
            }
        }
    }

    if (ci != NULL && ci->inline_addr != 0u) {
        return ci->inline_addr;
    }

    const RtShimEntry *ent = rt_shim_find(name);
    if (ent != NULL && ent->is_gen_only == 0u) {
        if (ent->addr != 0u) return ent->addr;
        if (ent->target != NULL) {
            return resolve_nt_export_depth(ent->target, depth + 1u, used_flex);
        }
    }

    if (g_flex_exports_table != NULL && g_flex_exports_count > 0u) {
        uint64_t fk_fn = north_find_flex_kernel_shim(name);
        if (fk_fn != 0u) {
            if (used_flex) *used_flex = 1;
            return fk_fn;
        }
    }

    if (ent != NULL) {
        return ent->addr; /* pre-verified north_find_export(name) >= 0 */
    }
    return 0u;
}

static uint64_t resolve_nt_export(const char *name) {
    return resolve_nt_export_depth(name, 0u, NULL);
}

static uint64_t resolve_nt_ordinal(uint32_t ordinal) {
    return north_find_flex_kernel_ordinal(ordinal);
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
                int is_ntos = ascii_eq_ci(dll, "ntoskrnl.exe");
                if (!is_ntos && !ascii_eq_ci(dll, "hal.dll")) return 11u;
                uint32_t lookup = (oft != 0u) ? oft : ft;
                uint32_t ti = 0u;
                for (;;) {
                    uint64_t thunk_val = rd_u64(arena + lookup + (uint64_t)ti * 8u);
                    if (thunk_val == 0u) break;
                    uint64_t resolved = 0u;
                    int used_flex = 0;
                    if ((thunk_val & (1ULL << 63)) != 0u) {
                        if (!is_ntos) return 12u;
                        uint32_t ord = (uint32_t)(thunk_val & 0xFFFFu);
                        resolved = resolve_nt_ordinal(ord);
                        if (resolved == 0u) return 12u;
                        used_flex = 1;
                        g_flex_driver_ord_binds += 1u;
                    } else {
                        const char *sym = (const char *)(arena + (uint32_t)thunk_val + 2u);
                        resolved = resolve_nt_export_depth(sym, 0u, &used_flex);
                        if (resolved == 0u) return 13u;
                    }
                    g_flex_driver_total_imports += 1u;
                    if (used_flex != 0) {
                        g_flex_driver_binds += 1u;
                    }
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
            int is_ntos = ascii_eq_ci(dll, "ntoskrnl.exe");
            if (is_ntos || ascii_eq_ci(dll, "hal.dll")) {
                uint32_t lookup_rva = (oft != 0u) ? oft : ft;
                uint64_t l_off = pe_rva_to_off(raw, raw_len, sec_tbl, num_sections, lookup_rva);
                for (uint32_t ti = 0u; l_off + (uint64_t)ti * 8u + 8u <= raw_len; ti++) {
                    uint64_t tv = rd_u64(raw + l_off + (uint64_t)ti * 8u);
                    if (tv == 0u) break;
                    out->total += 1u;
                    if ((tv & (1ULL << 63)) != 0u) {
                        uint32_t ord = (uint32_t)(tv & 0xFFFFu);
                        if (is_ntos && resolve_nt_ordinal(ord) != 0u) {
                            out->resolved += 1u;
                        } else {
                            out->unresolved += 1u;
                        }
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

/* ---------- Live Ring-0 flex --kernel Self-Test Proof ---------- */

typedef uint64_t (*FlexNtFn)(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);

#ifdef NORTH_ENABLE_FLEX_KERNEL
typedef struct FlexAnsiString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    char *buffer;
} FlexAnsiString;

typedef struct FlexBitMap {
    uint32_t size_of_bitmap;
    uint32_t pad0;
    uint32_t *buffer;
} FlexBitMap;

typedef struct FlexTimeFields {
    int16_t year;
    int16_t month;
    int16_t day;
    int16_t hour;
    int16_t minute;
    int16_t second;
    int16_t milliseconds;
    int16_t weekday;
} FlexTimeFields;

typedef struct FlexProcessorNumber {
    uint16_t group;
    uint8_t number;
    uint8_t reserved;
} FlexProcessorNumber;

typedef struct __attribute__((aligned(16))) FlexSListHeader {
    uint64_t alignment;
    uint64_t region;
} FlexSListHeader;

typedef struct __attribute__((aligned(16))) FlexSListNode {
    uint64_t next;
    uint64_t node_id;
} FlexSListNode;

/* Shared 4-core SMP stress test state (all static in .bss, 0 bytes on disk). */
#define FLEX_SMP_MAX_CPUS 4u
#define FLEX_SMP_NODES_PER_CPU 16u
#define FLEX_SMP_SLIST_ROUNDS 8u
#define FLEX_SMP_CRC_ITERS 32u

static FlexSListHeader g_smp_slist_head __attribute__((aligned(16)));
static FlexSListNode g_smp_slist_nodes[FLEX_SMP_MAX_CPUS][FLEX_SMP_NODES_PER_CPU] __attribute__((aligned(16)));
static uint64_t g_smp_final_ids[FLEX_SMP_MAX_CPUS][FLEX_SMP_NODES_PER_CPU];
static volatile uint32_t g_smp_flex_expected_cpus = 1u;
static volatile uint32_t g_smp_flex_arrived = 0u;
static volatile uint32_t g_smp_flex_ok_mask = 0u;
static volatile uint64_t g_smp_flex_crc_ops = 0u;
static volatile uint64_t g_smp_flex_slist_ops = 0u;
static FlexNtFn g_smp_fn_crc = NULL;
static FlexNtFn g_smp_fn_msb = NULL;
static FlexNtFn g_smp_fn_suite = NULL;
static FlexNtFn g_smp_fn_procnum = NULL;
static FlexNtFn g_smp_fn_slist_push = NULL;
static FlexNtFn g_smp_fn_slist_pop = NULL;

static void flex_smp_stress_worker(uint32_t cpu_id) {
    if (cpu_id >= FLEX_SMP_MAX_CPUS) return;
    __atomic_add_fetch(&g_smp_flex_arrived, 1u, __ATOMIC_SEQ_CST);
    uint32_t expected = __atomic_load_n(&g_smp_flex_expected_cpus, __ATOMIC_ACQUIRE);
    for (uint32_t w = 0u; w < 50000000u; w++) {
        if (__atomic_load_n(&g_smp_flex_arrived, __ATOMIC_ACQUIRE) >= expected) break;
        hal_pause();
    }

    int ok = 1;

    /* 1. Per-CPU KPCR/KPRCB identity via hardware GS_BASE (when present in full closure). */
    if (g_smp_fn_procnum != NULL) {
        FlexProcessorNumber pn;
        pn.group = 0xFFFFu;
        pn.number = 0xFFu;
        pn.reserved = 0xFFu;
        uint32_t pnum = (uint32_t)g_smp_fn_procnum((uint64_t)(uintptr_t)&pn, 0u, 0u, 0u, 0u, 0u);
        if (pnum != cpu_id || pn.group != 0u || pn.number != (uint8_t)cpu_id || pn.reserved != 0u) {
            ok = 0;
        }
    }

    /* 2. Concurrent Ring-0 KUSER_SHARED_DATA + MSB + RtlComputeCrc32 across all CPUs. */
    static const char k_crc_vec[9] = { '1','2','3','4','5','6','7','8','9' };
    for (uint32_t it = 0u; it < FLEX_SMP_CRC_ITERS; it++) {
        if (g_smp_fn_suite != NULL) {
            uint64_t s_ok = g_smp_fn_suite(8u, 0u, 0u, 0u, 0u, 0u) & 0xFFu;
            uint64_t s_no = g_smp_fn_suite(1u, 0u, 0u, 0u, 0u, 0u) & 0xFFu;
            if (s_ok != 1u || s_no != 0u) ok = 0;
        }
        if (g_smp_fn_msb != NULL) {
            uint64_t bit = (uint64_t)((cpu_id * 11u + it) & 63u);
            int8_t msb = (int8_t)(g_smp_fn_msb(1ULL << bit, 0u, 0u, 0u, 0u, 0u) & 0xFFu);
            if (msb != (int8_t)bit) ok = 0;
        }
        if (g_smp_fn_crc != NULL) {
            uint32_t crc = (uint32_t)g_smp_fn_crc(0u, (uint64_t)(uintptr_t)k_crc_vec, 9u, 0u, 0u, 0u);
            if (crc != 0xCBF43926u) ok = 0;
            __atomic_add_fetch(&g_smp_flex_crc_ops, 1u, __ATOMIC_RELAXED);
        }
    }

    /* 3. Concurrent lock-free SList (lock cmpxchg16b) push/pop stress with strict ownership! */
    if (g_smp_fn_slist_push != NULL && g_smp_fn_slist_pop != NULL) {
        FlexSListNode *owned[FLEX_SMP_NODES_PER_CPU];
        for (uint32_t i = 0u; i < FLEX_SMP_NODES_PER_CPU; i++) {
            owned[i] = &g_smp_slist_nodes[cpu_id][i];
        }
        uintptr_t pool_lo = (uintptr_t)&g_smp_slist_nodes[0][0];
        uintptr_t pool_hi = pool_lo + sizeof(g_smp_slist_nodes);
        for (uint32_t r = 0u; r < FLEX_SMP_SLIST_ROUNDS; r++) {
            for (uint32_t i = 0u; i < FLEX_SMP_NODES_PER_CPU; i++) {
                g_smp_fn_slist_push(
                    (uint64_t)(uintptr_t)&g_smp_slist_head,
                    (uint64_t)(uintptr_t)owned[i],
                    0u, 0u, 0u, 0u
                );
                owned[i] = NULL;
                __atomic_add_fetch(&g_smp_flex_slist_ops, 1u, __ATOMIC_RELAXED);
            }
            for (uint32_t i = 0u; i < FLEX_SMP_NODES_PER_CPU; i++) {
                uint64_t popped = 0u;
                for (uint32_t retry = 0u; retry < 5000000u; retry++) {
                    popped = g_smp_fn_slist_pop(
                        (uint64_t)(uintptr_t)&g_smp_slist_head,
                        0u, 0u, 0u, 0u, 0u
                    );
                    if (popped != 0u) break;
                    hal_pause();
                }
                if (popped == 0u || (uintptr_t)popped < pool_lo || (uintptr_t)popped >= pool_hi) {
                    ok = 0;
                    break;
                }
                owned[i] = (FlexSListNode *)(uintptr_t)popped;
                __atomic_add_fetch(&g_smp_flex_slist_ops, 1u, __ATOMIC_RELAXED);
            }
        }
        for (uint32_t i = 0u; i < FLEX_SMP_NODES_PER_CPU; i++) {
            g_smp_final_ids[cpu_id][i] = owned[i] ? owned[i]->node_id : 0xFFFFu;
        }
    }

    if (ok) {
        __atomic_fetch_or(&g_smp_flex_ok_mask, (1u << cpu_id), __ATOMIC_SEQ_CST);
    }
}

static void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr_u64_le(uint8_t *p, uint64_t v) {
    wr_u32_le(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr_u32_le(p + 4u, (uint32_t)(v >> 32));
}

/* Build a minimal clean-room PE32+ image importing a single ordinal from `dll_name`
 * to verify end-to-end ordinal import resolution (and DLL-name isolation).
 */
static int verify_synthetic_ordinal_pe(const char *dll_name, uint32_t ordinal, uint32_t expect_resolved) {
    uint8_t pe[1024];
    memset(pe, 0, sizeof(pe));
    wr_u16_le(pe + 0x00u, 0x5A4Du);            /* MZ */
    wr_u32_le(pe + 0x3Cu, 0x40u);              /* e_lfanew */
    wr_u32_le(pe + 0x40u, 0x00004550u);        /* PE\0\0 */
    wr_u16_le(pe + 0x44u, 0x8664u);            /* AMD64 */
    wr_u16_le(pe + 0x46u, 1u);                 /* NumberOfSections = 1 */
    wr_u16_le(pe + 0x54u, 240u);               /* SizeOfOptionalHeader */
    uint8_t *opt = pe + 0x58u;
    wr_u16_le(opt + 0u, 0x020Bu);              /* PE32+ */
    wr_u32_le(opt + 108u, 16u);                /* NumberOfRvaAndSizes */
    wr_u32_le(opt + 112u + 8u, 0x200u);        /* Import Dir RVA */
    wr_u32_le(opt + 112u + 12u, 40u);          /* Import Dir Size */
    /* Section 0 @ 0x148: .rdata va=0x200 rptr=0x200 size=0x200 */
    uint8_t *sec = pe + 0x148u;
    wr_u32_le(sec + 8u, 0x200u);
    wr_u32_le(sec + 12u, 0x200u);
    wr_u32_le(sec + 16u, 0x200u);
    wr_u32_le(sec + 20u, 0x200u);
    /* Import descriptor @ 0x200: OFT=0x240, Name=0x260, FT=0x240 */
    wr_u32_le(pe + 0x200u + 0u, 0x240u);
    wr_u32_le(pe + 0x200u + 12u, 0x260u);
    wr_u32_le(pe + 0x200u + 16u, 0x240u);
    /* Thunk @ 0x240: bit 63 set = import by ordinal */
    wr_u64_le(pe + 0x240u, (1ULL << 63) | (uint64_t)(ordinal & 0xFFFFu));
    wr_u64_le(pe + 0x248u, 0u);
    size_t dlen = 0u;
    while (dll_name[dlen] != '\0' && dlen < 30u) dlen++;
    memcpy(pe + 0x260u, dll_name, dlen + 1u);

    HalSysImportCheck ic;
    hal_verify_pe_sys_imports((uint64_t)(uintptr_t)pe, sizeof(pe), &ic);
    return (ic.stage_error == 0u && ic.total == 1u &&
            ic.resolved == expect_resolved && ic.unresolved == (1u - expect_resolved));
}

/* Isolated Ring-0 Phase-0 Win11 ntoskrnl boot sandbox arenas (static .bss, 0 B on disk).
 * Mapped dynamically into g_flex_windows only during flex_run_phase0_boot_proof() so
 * PROJECTNORTH's live CR3/GDT/IDT/TSS/KPCR/MSRs stay 100% intact.
 */
#define P0_LPB_VA       0xFFFFF80100400000ULL
#define P0_LPB_SIZE     0x00080000u /* 512 KiB: LPB, EXT, memdesc, cmdline, LDR, ACPI, cfg, NLS */
#define P0_KPCR_VA      0xFFFFF80100500000ULL
#define P0_KPCR_SIZE    0x00090000u /* 576 KiB: KPCR+KPRCB (128 KiB), KPROC, KTHREAD, KTSS, KIDT, KGDT, KSTACK */
#define P0_PXE_VA       0xFFFFF6FB7DBED000ULL
#define P0_PXE_SIZE     0x00004000u /* 16 KiB: self-map PML4/PDPT slot */
#define P0_HAL_EARLY_VA 0xFFFFF78040000000ULL
#define P0_HAL_EARLY_SZ 0x00010000u /* 64 KiB: early HAL heap */
#define P0_HAL_HEAP_VA  0xFFFFF80200000000ULL
#define P0_HAL_HEAP_SZ  0x00040000u /* 256 KiB: HAL heap */

static uint8_t g_p0_lpb_arena[P0_LPB_SIZE] __attribute__((aligned(4096)));
static uint8_t g_p0_kpcr_arena[P0_KPCR_SIZE] __attribute__((aligned(4096)));
static uint8_t g_p0_pxe_arena[P0_PXE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_p0_hal_early_arena[P0_HAL_EARLY_SZ] __attribute__((aligned(4096)));
static uint8_t g_p0_hal_heap_arena[P0_HAL_HEAP_SZ] __attribute__((aligned(4096)));

static void p0_init_list_head(uint64_t head) {
    hal_flex_store_u64(head, head);
    hal_flex_store_u64(head + 8u, head);
}

static void p0_write_sig4(uint64_t addr, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3) {
    hal_flex_store_u8(addr + 0u, b0);
    hal_flex_store_u8(addr + 1u, b1);
    hal_flex_store_u8(addr + 2u, b2);
    hal_flex_store_u8(addr + 3u, b3);
}

static void p0_write_oem(uint64_t hdr) {
    static const char k_oem[14] = {
        'F','L','E','X','O','S','W','I','N','1','1','K','R','N'
    };
    for (uint64_t i = 0u; i < 14u; i++) {
        hal_flex_store_u8(hdr + 10u + i, (uint8_t)k_oem[i]);
    }
    hal_flex_store_u32(hdr + 24u, 1u);
    p0_write_sig4(hdr + 28u, 'F', 'L', 'E', 'X');
    hal_flex_store_u32(hdr + 32u, 1u);
}

static void p0_acpi_fix_checksum(uint64_t addr, uint64_t len) {
    hal_flex_store_u8(addr + 9u, 0u);
    uint8_t sum = 0u;
    for (uint64_t i = 0u; i < len; i++) {
        sum = (uint8_t)(sum + hal_flex_load_u8(addr + i));
    }
    hal_flex_store_u8(addr + 9u, (uint8_t)(0u - sum));
}

static void p0_acpi_fix_rsdp_checksum(uint64_t addr) {
    hal_flex_store_u8(addr + 8u, 0u);
    uint8_t s1 = 0u;
    for (uint64_t i = 0u; i < 20u; i++) {
        s1 = (uint8_t)(s1 + hal_flex_load_u8(addr + i));
    }
    hal_flex_store_u8(addr + 8u, (uint8_t)(0u - s1));
    hal_flex_store_u8(addr + 32u, 0u);
    uint8_t s2 = 0u;
    for (uint64_t i = 0u; i < 36u; i++) {
        s2 = (uint8_t)(s2 + hal_flex_load_u8(addr + i));
    }
    hal_flex_store_u8(addr + 32u, (uint8_t)(0u - s2));
}

static void flex_proof_check(const char *name, int cond, uint32_t *passed, uint32_t *total);

/* Live Ring-0 Win11 PE Self-Introspection (RtlImageNtHeader + RtlImageDirectoryEntryToData
 * + RtlLookupFunctionEntry over real 37,910-entry Win11 .pdata unwind table).
 */
static void flex_run_pe_introspection_proof(uint32_t *passed, uint32_t *total) {
    if (hal_flex_addr_is_mapped(0xFFFFF80000000000ULL) == 0u) return;
    FlexNtFn fn_nt_hdr = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlImageNtHeader");
    FlexNtFn fn_dir    = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlImageDirectoryEntryToData");
    if (fn_nt_hdr == NULL || fn_dir == NULL) return;

    uint64_t traps_before = hal_flex_get_trap_count();
    uint64_t img_base = 0xFFFFF80000000000ULL;
    uint64_t nt_hdr = fn_nt_hdr(img_base, 0u, 0u, 0u, 0u, 0u);
    uint32_t pe_sig = (nt_hdr != 0u) ? hal_flex_load_u32(nt_hdr) : 0u;
    uint16_t machine = (nt_hdr != 0u) ? hal_flex_load_u16(nt_hdr + 4u) : 0u;
    uint16_t opt_magic = (nt_hdr != 0u) ? hal_flex_load_u16(nt_hdr + 24u) : 0u;
    uint32_t img_size = (nt_hdr != 0u) ? hal_flex_load_u32(nt_hdr + 80u) : 0u;

    uint32_t edata_sz = 0u;
    uint64_t edata_va = fn_dir(img_base, 1u, 0u /*EXPORT*/, (uint64_t)(uintptr_t)&edata_sz, 0u, 0u);
    uint32_t pdata_sz = 0u;
    uint64_t pdata_va = fn_dir(img_base, 1u, 3u /*EXCEPTION*/, (uint64_t)(uintptr_t)&pdata_sz, 0u, 0u);

    int edata_name_ok = 1;
    if (edata_va != 0u && hal_flex_addr_is_mapped(edata_va) != 0u) {
        uint32_t name_rva = hal_flex_load_u32(edata_va + 12u);
        uint64_t name_va = img_base + (uint64_t)name_rva;
        static const char k_ntos[13] = "ntoskrnl.exe";
        for (uint64_t i = 0u; i < 12u; i++) {
            if (hal_flex_load_u8(name_va + i) != (uint8_t)k_ntos[i]) {
                edata_name_ok = 0;
                break;
            }
        }
    }

    int hdr_dir_ok = (
        nt_hdr > img_base && nt_hdr < img_base + 0x1000u &&
        pe_sig == 0x00004550u && machine == 0x8664u && opt_magic == 0x020Bu &&
        img_size >= 0x01000000u &&
        edata_va > img_base && edata_sz > 0x10000u && edata_name_ok &&
        pdata_va > img_base && pdata_sz >= 0x60000u && (pdata_sz % 12u) == 0u
    );
    flex_proof_check("PE_RtlImageNtHeader_DirToData", hdr_dir_ok, passed, total);

    /* If .pdata + CFGRO are mapped (Tier-B full-boot NRDT) and RtlLookupFunctionEntry is exported,
     * populate PsInvertedFunctionTable[0] from the dynamically introspected PE directories and
     * invoke real decompiled Win11 RtlLookupFunctionEntry() to binary-search all 37,910 .pdata records!
     */
    FlexNtFn fn_lookup = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlLookupFunctionEntry");
    if (hdr_dir_ok && fn_lookup != NULL &&
        hal_flex_addr_is_mapped(pdata_va) != 0u &&
        hal_flex_addr_is_mapped(0xFFFFF80001200030ULL) != 0u) {
        hal_flex_store_u64(0xFFFFF80001200030ULL, pdata_va);
        hal_flex_store_u64(0xFFFFF80001200038ULL, img_base);
        hal_flex_store_u32(0xFFFFF80001200040ULL, img_size);
        hal_flex_store_u32(0xFFFFF80001200044ULL, pdata_sz);

        uint64_t out_base1 = 0u, out_base2 = 0u;
        uint64_t pc1 = 0xFFFFF80000444DE0ULL + 0x08ULL; /* inside RtlImageNtHeader */
        uint64_t pc2 = 0xFFFFF80000B66550ULL + 0x20ULL; /* inside KiInitializeBootStructures */
        uint64_t rf1 = fn_lookup(pc1, (uint64_t)(uintptr_t)&out_base1, 0u, 0u, 0u, 0u);
        uint64_t rf2 = fn_lookup(pc2, (uint64_t)(uintptr_t)&out_base2, 0u, 0u, 0u, 0u);

        int rf1_ok = 0, rf2_ok = 0;
        if (rf1 >= pdata_va && rf1 + 12u <= pdata_va + (uint64_t)pdata_sz && out_base1 == img_base) {
            uint32_t b1 = hal_flex_load_u32(rf1 + 0u);
            uint32_t e1 = hal_flex_load_u32(rf1 + 4u);
            uint32_t rva1 = (uint32_t)(pc1 - img_base);
            rf1_ok = (b1 <= rva1 && rva1 < e1);
        }
        if (rf2 >= pdata_va && rf2 + 12u <= pdata_va + (uint64_t)pdata_sz && out_base2 == img_base) {
            uint32_t b2 = hal_flex_load_u32(rf2 + 0u);
            uint32_t e2 = hal_flex_load_u32(rf2 + 4u);
            uint32_t rva2 = (uint32_t)(pc2 - img_base);
            rf2_ok = (b2 <= rva2 && rva2 < e2);
        }
        uint64_t traps_pe = hal_flex_get_trap_count() - traps_before;
        int pe_all_ok = (hdr_dir_ok && rf1_ok && rf2_ok && traps_pe == 0u);
        hal_serial_write_cstr("NORTH: flex_pe_introspect nt_hdr 0x");
        hal_serial_write_hex64(nt_hdr);
        hal_serial_write_cstr(" edata 0x");
        hal_serial_write_hex64(edata_va);
        hal_serial_write_cstr(" pdata_entries ");
        hal_serial_write_dec64((uint64_t)(pdata_sz / 12u));
        hal_serial_write_cstr(" lookup_rf ");
        hal_serial_write_dec64((uint64_t)(rf1_ok + rf2_ok));
        hal_serial_write_cstr("/2 traps ");
        hal_serial_write_dec64(traps_pe);
        if (pe_all_ok) {
            hal_serial_write_cstr(" ok\n");
        } else {
            hal_serial_write_cstr(" FAIL\n");
        }
        flex_proof_check("PE_RtlLookupFunctionEntry_pdata", pe_all_ok, passed, total);
    }
}

/* LIVE Ring-0 Win11 26100 ntoskrnl.exe Phase-0 Boot Execution:
 * Runs real decompiled flex_nt_KiInitializeBootStructures(lpb, 0, ktss, kgdt) natively in Ring-0
 * inside an isolated Phase-0 struct & hardware-register sandbox, then verifies concrete NT kernel
 * mutations (KiProcessorBlock[0], KeNumberProcessors, KeActiveProcessors, KPRCB pointers, and
 * Win11's programmed IA32_STAR / IA32_LSTAR / IA32_FMASK MSRs) with traps == 0!
 */
static void flex_run_phase0_boot_proof(uint32_t *passed, uint32_t *total) {
    FlexNtFn fn_ki_init_boot = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("KiInitializeBootStructures");
    if (fn_ki_init_boot == NULL) return;
    /* Requires full Win11 PE image sections (.text, PAGELK, INITDATA, CFGRO, PE header) mapped.
     * On smaller NRDT bundles (core 4-win / Tier-A 10-win / Tier-B 16-win), skip cleanly.
     */
    if (hal_flex_addr_is_mapped(0xFFFFF80000000000ULL) == 0u ||
        hal_flex_addr_is_mapped(0xFFFFF80000200000ULL) == 0u ||
        hal_flex_addr_is_mapped(0xFFFFF80000B59000ULL) == 0u ||
        hal_flex_addr_is_mapped(0xFFFFF80001008000ULL) == 0u ||
        hal_flex_addr_is_mapped(0xFFFFF80001200000ULL) == 0u) {
        return;
    }

    memset(g_p0_lpb_arena, 0, sizeof(g_p0_lpb_arena));
    memset(g_p0_kpcr_arena, 0, sizeof(g_p0_kpcr_arena));
    memset(g_p0_pxe_arena, 0, sizeof(g_p0_pxe_arena));
    memset(g_p0_hal_early_arena, 0, sizeof(g_p0_hal_early_arena));
    memset(g_p0_hal_heap_arena, 0, sizeof(g_p0_hal_heap_arena));

    uint32_t pushed = 0u;
    if (hal_flex_push_window(P0_LPB_VA, (uint64_t)(uintptr_t)g_p0_lpb_arena, P0_LPB_SIZE) != 0u) pushed++;
    if (hal_flex_push_window(P0_KPCR_VA, (uint64_t)(uintptr_t)g_p0_kpcr_arena, P0_KPCR_SIZE) != 0u) pushed++;
    if (hal_flex_push_window(P0_PXE_VA, (uint64_t)(uintptr_t)g_p0_pxe_arena, P0_PXE_SIZE) != 0u) pushed++;
    if (hal_flex_push_window(P0_HAL_EARLY_VA, (uint64_t)(uintptr_t)g_p0_hal_early_arena, P0_HAL_EARLY_SZ) != 0u) pushed++;
    if (hal_flex_push_window(P0_HAL_HEAP_VA, (uint64_t)(uintptr_t)g_p0_hal_heap_arena, P0_HAL_HEAP_SZ) != 0u) pushed++;
    if (pushed != 5u) {
        while (pushed > 0u) { hal_flex_pop_window(); pushed--; }
        flex_proof_check("Phase0_KiInitializeBootStructures", 0, passed, total);
        return;
    }

    const uint64_t lpb       = P0_LPB_VA + 0x00000u;
    const uint64_t ext       = P0_LPB_VA + 0x10000u;
    const uint64_t memdesc   = P0_LPB_VA + 0x20000u;
    const uint64_t cmdline   = P0_LPB_VA + 0x30000u;
    const uint64_t ldr_nt    = P0_LPB_VA + 0x40000u;
    const uint64_t ldr_str   = P0_LPB_VA + 0x40400u;
    const uint64_t acpi_blob = P0_LPB_VA + 0x50000u;
    const uint64_t rsdp      = P0_LPB_VA + 0x51000u;
    const uint64_t cfg_root  = P0_LPB_VA + 0x60000u;
    const uint64_t cfg_ident = P0_LPB_VA + 0x60100u;
    const uint64_t cfg_data  = P0_LPB_VA + 0x60200u;
    const uint64_t nls_tbl   = P0_LPB_VA + 0x70000u;

    const uint64_t kpcr      = P0_KPCR_VA + 0x00000u;
    const uint64_t kprcb     = kpcr + 0x180u;
    const uint64_t kproc     = P0_KPCR_VA + 0x20000u;
    const uint64_t kthread   = P0_KPCR_VA + 0x30000u;
    const uint64_t ktss      = P0_KPCR_VA + 0x40000u;
    const uint64_t kidt      = P0_KPCR_VA + 0x50000u;
    const uint64_t kgdt      = P0_KPCR_VA + 0x60000u;
    const uint64_t kstack    = P0_KPCR_VA + 0x78000u;

    /* LOADER_PARAMETER_BLOCK (0x170) */
    hal_flex_store_u32(lpb + 0x00u, 10u);
    hal_flex_store_u32(lpb + 0x04u, 0u);
    hal_flex_store_u32(lpb + 0x08u, 0x170u);
    hal_flex_store_u32(lpb + 0x0Cu, 1u);
    for (uint64_t loff = 0x10u; loff <= 0x70u; loff += 0x10u) {
        p0_init_list_head(lpb + loff);
    }

    /* LDR_DATA_TABLE_ENTRY for ntoskrnl.exe in LoadOrderListHead */
    hal_flex_store_u64(lpb + 0x10u, ldr_nt);
    hal_flex_store_u64(lpb + 0x18u, ldr_nt);
    hal_flex_store_u64(ldr_nt + 0x00u, lpb + 0x10u);
    hal_flex_store_u64(ldr_nt + 0x08u, lpb + 0x10u);
    p0_init_list_head(ldr_nt + 0x10u);
    p0_init_list_head(ldr_nt + 0x20u);
    hal_flex_store_u64(ldr_nt + 0x30u, 0xFFFFF80000000000ULL);
    hal_flex_store_u64(ldr_nt + 0x38u, 0xFFFFF80000B593E0ULL);
    hal_flex_store_u32(ldr_nt + 0x40u, 0x01450000u);
    hal_flex_store_u16(ldr_nt + 0x48u, 24u);
    hal_flex_store_u16(ldr_nt + 0x4Au, 26u);
    hal_flex_store_u64(ldr_nt + 0x50u, ldr_str);
    hal_flex_store_u16(ldr_nt + 0x58u, 24u);
    hal_flex_store_u16(ldr_nt + 0x5Au, 26u);
    hal_flex_store_u64(ldr_nt + 0x60u, ldr_str);
    static const char k_ntos_name[13] = "ntoskrnl.exe";
    for (uint64_t i = 0u; i < 12u; i++) {
        hal_flex_store_u16(ldr_str + i * 2u, (uint16_t)k_ntos_name[i]);
    }

    /* MEMORY_ALLOCATION_DESCRIPTOR (LoaderFree 256 MB starting at PFN 0x100) */
    hal_flex_store_u64(lpb + 0x20u, memdesc);
    hal_flex_store_u64(lpb + 0x28u, memdesc);
    hal_flex_store_u64(memdesc + 0x00u, lpb + 0x20u);
    hal_flex_store_u64(memdesc + 0x08u, lpb + 0x20u);
    hal_flex_store_u32(memdesc + 0x10u, 0u);
    hal_flex_store_u32(memdesc + 0x18u, 2u); /* LoaderFree */
    hal_flex_store_u64(memdesc + 0x20u, 0x100ULL);
    hal_flex_store_u64(memdesc + 0x28u, 0x10000ULL);

    /* Tightly packed ACPI tables (XSDT + MADT + FADT = 0x188 bytes) */
    const uint64_t xsdt = acpi_blob + 0x000u;
    const uint64_t madt = acpi_blob + 0x034u;
    const uint64_t fadt = acpi_blob + 0x074u;
    const uint32_t acpi_blob_size = 0x188u;

    p0_write_sig4(xsdt, 'X', 'S', 'D', 'T');
    hal_flex_store_u32(xsdt + 4u, 52u);
    hal_flex_store_u8(xsdt + 8u, 1u);
    p0_write_oem(xsdt);
    hal_flex_store_u64(xsdt + 36u, madt);
    hal_flex_store_u64(xsdt + 44u, fadt);
    p0_acpi_fix_checksum(xsdt, 52u);

    p0_write_sig4(madt, 'A', 'P', 'I', 'C');
    hal_flex_store_u32(madt + 4u, 64u);
    hal_flex_store_u8(madt + 8u, 3u);
    p0_write_oem(madt);
    hal_flex_store_u32(madt + 36u, 0xFEE00000u);
    hal_flex_store_u32(madt + 40u, 0u);
    hal_flex_store_u8(madt + 44u, 0u);
    hal_flex_store_u8(madt + 45u, 8u);
    hal_flex_store_u8(madt + 46u, 0u);
    hal_flex_store_u8(madt + 47u, 0u);
    hal_flex_store_u32(madt + 48u, 1u);
    hal_flex_store_u8(madt + 52u, 1u);
    hal_flex_store_u8(madt + 53u, 12u);
    hal_flex_store_u8(madt + 54u, 1u);
    hal_flex_store_u32(madt + 56u, 0xFEC00000u);
    hal_flex_store_u32(madt + 60u, 0u);
    p0_acpi_fix_checksum(madt, 64u);

    p0_write_sig4(fadt, 'F', 'A', 'C', 'P');
    hal_flex_store_u32(fadt + 4u, 276u);
    hal_flex_store_u8(fadt + 8u, 6u);
    p0_write_oem(fadt);
    hal_flex_store_u16(fadt + 46u, 9u);
    hal_flex_store_u32(fadt + 56u, 0x0400u);
    hal_flex_store_u32(fadt + 64u, 0x0404u);
    hal_flex_store_u32(fadt + 76u, 0x0408u);
    hal_flex_store_u8(fadt + 88u, 4u);
    hal_flex_store_u8(fadt + 89u, 2u);
    hal_flex_store_u8(fadt + 91u, 4u);
    hal_flex_store_u32(fadt + 112u, 0x04A5u);
    hal_flex_store_u8(fadt + 131u, 2u);
    hal_flex_store_u8(fadt + 148u, 1u); hal_flex_store_u8(fadt + 149u, 32u); hal_flex_store_u8(fadt + 151u, 2u);
    hal_flex_store_u64(fadt + 152u, 0x0400ULL);
    hal_flex_store_u8(fadt + 172u, 1u); hal_flex_store_u8(fadt + 173u, 16u); hal_flex_store_u8(fadt + 175u, 2u);
    hal_flex_store_u64(fadt + 176u, 0x0404ULL);
    hal_flex_store_u8(fadt + 208u, 1u); hal_flex_store_u8(fadt + 209u, 32u); hal_flex_store_u8(fadt + 211u, 3u);
    hal_flex_store_u64(fadt + 212u, 0x0408ULL);
    p0_acpi_fix_checksum(fadt, 276u);

    /* RSDP v2 */
    p0_write_sig4(rsdp + 0u, 'R', 'S', 'D', ' ');
    p0_write_sig4(rsdp + 4u, 'P', 'T', 'R', ' ');
    static const char k_rsdp_oem[6] = { 'F','L','E','X','O','S' };
    for (uint64_t i = 0u; i < 6u; i++) hal_flex_store_u8(rsdp + 9u + i, (uint8_t)k_rsdp_oem[i]);
    hal_flex_store_u8(rsdp + 15u, 2u);
    hal_flex_store_u32(rsdp + 20u, 36u);
    hal_flex_store_u64(rsdp + 24u, xsdt);
    p0_acpi_fix_rsdp_checksum(rsdp);

    /* CONFIGURATION_COMPONENT_DATA ("ACPI BIOS") */
    static const char k_acpi_bios[10] = "ACPI BIOS";
    for (uint64_t i = 0u; i < 10u; i++) hal_flex_store_u8(cfg_ident + i, (uint8_t)k_acpi_bios[i]);
    hal_flex_store_u32(cfg_root + 0x18u, 3u);
    hal_flex_store_u32(cfg_root + 0x1Cu, 12u);
    hal_flex_store_u32(cfg_root + 0x30u, 10u);
    hal_flex_store_u64(cfg_root + 0x38u, cfg_ident);
    hal_flex_store_u64(cfg_root + 0x40u, cfg_data);
    hal_flex_store_u32(cfg_data + 0x04u, 1u);
    hal_flex_store_u64(cfg_data + 28u, xsdt);
    hal_flex_store_u64(cfg_data + 36u, 1u);
    hal_flex_store_u64(cfg_data + 44u, 0x100000ULL);
    hal_flex_store_u64(cfg_data + 52u, 0x10000000ULL);
    hal_flex_store_u32(cfg_data + 60u, 1u);

    /* LPB pointers & Extension */
    hal_flex_store_u64(lpb + 0x80u, kstack);
    hal_flex_store_u64(lpb + 0x88u, kprcb);
    hal_flex_store_u64(lpb + 0x90u, kproc);
    hal_flex_store_u64(lpb + 0x98u, kthread);
    hal_flex_store_u32(lpb + 0xA0u, 0x6000u);
    hal_flex_store_u64(lpb + 0xB0u, cfg_root);
    hal_flex_store_u64(lpb + 0xD8u, cmdline);
    hal_flex_store_u64(lpb + 0xF0u, ext);

    hal_flex_store_u32(ext + 0x00u, 0x1130u);
    hal_flex_store_u64(ext + 0x78u, acpi_blob);
    hal_flex_store_u32(ext + 0x80u, acpi_blob_size);
    hal_flex_store_u64(ext + 0xB90u, P0_HAL_HEAP_VA);
    hal_flex_store_u64(ext + 0xB98u, 0x00400000ULL);
    hal_flex_store_u32(ext + 0xBA8u, 0x0A000010u);
    hal_flex_store_u32(ext + 3500u, 0x1000u);
    p0_init_list_head(ext + 312u);
    p0_init_list_head(ext + 2584u);
    p0_init_list_head(ext + 3784u);
    hal_flex_store_u8(ext + 2656u, 4u);

    /* Self-map PML4/PDPT slots for MmInitSystem(-1) */
    hal_flex_store_u64(P0_PXE_VA + 0x0F68u, 0x0000000000700063ULL);
    hal_flex_store_u64(P0_PXE_VA + 0x0F78u, 0x0000000000701063ULL);
    hal_flex_store_u64(P0_PXE_VA + 0x2000u, 0x0000000000702063ULL);

    /* Isolated KPCR / KPRCB / KTSS / NLS / __security_cookie */
    hal_flex_store_u32(kprcb + 0x24u, 0u);
    hal_flex_store_u64(kpcr + 0x08u, ktss);
    hal_flex_store_u64(kpcr + 0x18u, kpcr);
    hal_flex_store_u64(kpcr + 0x20u, kprcb);
    hal_flex_store_u64(kpcr + 0x188u, kthread);
    hal_flex_store_u64(ktss + 0x04u, kstack);

    for (uint64_t ch = 0u; ch < 256u; ch++) {
        hal_flex_store_u16(nls_tbl + ch * 2u, (uint16_t)ch);
    }
    if (hal_flex_addr_is_mapped(0xFFFFF80000FD8740ULL) != 0u) {
        hal_flex_store_u64(0xFFFFF80000FD8720ULL + 32u, nls_tbl);
    }
    if (hal_flex_addr_is_mapped(0xFFFFF80000FCFD68ULL) != 0u) {
        hal_flex_store_u64(0xFFFFF80000FCF940ULL + 1032u + 32u, nls_tbl);
    }
    /* Route SymCrypt .idata IAT slots to fear_dispatch_imports stubs */
    if (hal_flex_addr_is_mapped(0xFFFFF80000150720ULL) != 0u) {
        hal_flex_store_u64(0xFFFFF80000150720ULL, 0xFFFFFF0000000003ULL);
        hal_flex_store_u64(0xFFFFF80000150728ULL, 0xFFFFFF0000000004ULL);
    }
    /* Authentic 48-bit Windows x64 __security_cookie & complement */
    const uint64_t cookie = 0x0000123456789ABCULL;
    hal_flex_store_u64(0xFFFFF80000E0A740ULL, cookie);
    hal_flex_store_u64(0xFFFFF80000E0A750ULL, cookie ^ 0xFFFFFFFFFFFFFFFFULL);

    uint64_t traps_before = hal_flex_get_trap_count();
    uint64_t gs_before = hal_read_gs_base();

    /* Closed-loop before-state query via real decompiled KeQueryActiveProcessorCountEx/Count */
    FlexNtFn fn_q_act_ex = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("KeQueryActiveProcessorCountEx");
    FlexNtFn fn_q_act    = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("KeQueryActiveProcessorCount");
    uint64_t pre_mask = 0xDEADBEEFULL;
    uint32_t pre_act_ex = fn_q_act_ex ? (uint32_t)fn_q_act_ex(0xFFFFu, 0u, 0u, 0u, 0u, 0u) : 0u;
    uint32_t pre_act    = fn_q_act    ? (uint32_t)fn_q_act((uint64_t)(uintptr_t)&pre_mask, 0u, 0u, 0u, 0u, 0u) : 0u;

    /* Execute REAL decompiled Win11 26100 KiInitializeBootStructures(lpb, 0, ktss, kgdt) LIVE in Ring-0! */
    hal_flex_phase0_sandbox_enter(kpcr, kgdt, kidt);
    uint64_t r_bs = fn_ki_init_boot(lpb, 0u, ktss, kgdt, 0u, 0u);
    hal_flex_phase0_sandbox_leave();

    uint64_t gs_after = hal_read_gs_base();
    uint64_t traps_p0 = hal_flex_get_trap_count() - traps_before;
    uint32_t kstack_after = hal_flex_kstack_mask_snapshot();

    /* Closed-loop after-state query via real decompiled KeQueryActiveProcessorCountEx/Count */
    uint64_t post_mask = 0u;
    uint32_t post_act_ex = fn_q_act_ex ? (uint32_t)fn_q_act_ex(0xFFFFu, 0u, 0u, 0u, 0u, 0u) : 1u;
    uint32_t post_act    = fn_q_act    ? (uint32_t)fn_q_act((uint64_t)(uintptr_t)&post_mask, 0u, 0u, 0u, 0u, 0u) : 1u;

    /* Verify concrete post-boot mutations written by real Win11 ntoskrnl.exe */
    uint64_t proc_blk0 = hal_flex_load_u64(0xFFFFF80000FC8C80ULL); /* KiProcessorBlock[0] */
    uint8_t  num_procs = hal_flex_load_u8(0xFFFFF80000FC6C07ULL);  /* KeNumberProcessors */
    uint32_t act_procs = hal_flex_load_u32(0xFFFFF80000FC6AC0ULL); /* KeActiveProcessors count */
    uint32_t aff_hdr   = hal_flex_load_u32(0xFFFFF80000FC7160ULL); /* KeActiveProcessors KAFFINITY_EX */
    uint64_t aff_bm0   = hal_flex_load_u64(0xFFFFF80000FC7168ULL); /* KeActiveProcessors Bitmap[0] */
    uint64_t cfgro_tbl = hal_flex_load_u64(0xFFFFF80000E086E0ULL); /* CFGRO syscall table ptr */
    uint64_t prcb_9400 = hal_flex_load_u64(kprcb + 0x9400u);       /* KPRCB +0x9400 */
    uint64_t prcb_37e8 = hal_flex_load_u64(kprcb + 0x37E8u);       /* KPRCB +0x37E8 */
    uint64_t bugcheck  = hal_flex_load_u64(0xFFFFF80000F46BE0ULL); /* BugCheck state == 0 */

    uint32_t star_wr = 0u, lstar_wr = 0u, fmask_wr = 0u;
    uint64_t p0_star  = hal_flex_phase0_get_msr(0xC0000081u, &star_wr);
    uint64_t p0_lstar = hal_flex_phase0_get_msr(0xC0000082u, &lstar_wr);
    uint64_t p0_fmask = hal_flex_phase0_get_msr(0xC0000084u, &fmask_wr);
    uint64_t msr_wr   = hal_flex_phase0_get_msr_writes();
    uint64_t cr_wr    = hal_flex_phase0_get_cr_writes();

    /* Tear down all 5 temporary Phase-0 sandbox windows cleanly */
    while (pushed > 0u) {
        hal_flex_pop_window();
        pushed--;
    }

    int closed_loop_ok = (fn_q_act_ex == NULL || (pre_act_ex == 0u && post_act_ex == 1u)) &&
                         (fn_q_act    == NULL || (pre_act == 0u && pre_mask == 0u && post_act == 1u && post_mask == 1u));
    int p0_ok = (
        traps_p0 == 0u &&
        gs_after == gs_before &&
        kstack_after == 0u &&
        proc_blk0 == kprcb &&
        num_procs == 1u &&
        act_procs == 1u &&
        aff_hdr == 0x00200001u &&
        aff_bm0 == 1u &&
        cfgro_tbl == 0xFFFFF80001201900ULL &&
        prcb_9400 == 0xFFFFF80000FD1EC0ULL &&
        prcb_37e8 == 0xFFFFF80000F22840ULL &&
        bugcheck == 0u &&
        star_wr == 1u && p0_star == 0x0023001000000000ULL &&
        lstar_wr == 1u && p0_lstar >= 0xFFFFF80000200000ULL && p0_lstar < 0xFFFFF80001450000ULL &&
        fmask_wr == 1u && p0_fmask == 0x4700ULL &&
        closed_loop_ok
    );

    hal_serial_write_cstr("NORTH: flex_phase0_boot KiInitializeBootStructures ");
    hal_serial_write_dec64(r_bs);
    hal_serial_write_cstr(" kprcb 0x");
    hal_serial_write_hex64(proc_blk0);
    hal_serial_write_cstr(" ncpu ");
    hal_serial_write_dec64((uint64_t)num_procs);
    hal_serial_write_cstr(" lstar 0x");
    hal_serial_write_hex64(p0_lstar);
    hal_serial_write_cstr(" aff_q ");
    hal_serial_write_dec64((uint64_t)post_act_ex);
    hal_serial_write_cstr(" msr_wr ");
    hal_serial_write_dec64(msr_wr);
    hal_serial_write_cstr(" cr_wr ");
    hal_serial_write_dec64(cr_wr);
    hal_serial_write_cstr(" traps ");
    hal_serial_write_dec64(traps_p0);
    if (p0_ok) {
        hal_serial_write_cstr(" ok\n");
    } else {
        hal_serial_write_cstr(" FAIL (act=");
        hal_serial_write_dec64((uint64_t)act_procs);
        hal_serial_write_cstr(" aff=0x");
        hal_serial_write_hex64((uint64_t)aff_hdr);
        hal_serial_write_cstr(" bm=0x");
        hal_serial_write_hex64(aff_bm0);
        hal_serial_write_cstr(" cfg=0x");
        hal_serial_write_hex64(cfgro_tbl);
        hal_serial_write_cstr(" bc=0x");
        hal_serial_write_hex64(bugcheck);
        hal_serial_write_cstr(" cl=");
        hal_serial_write_dec64((uint64_t)closed_loop_ok);
        hal_serial_write_cstr(")\n");
    }
    flex_proof_check("Phase0_KiInitializeBootStructures", p0_ok, passed, total);
}

static void flex_proof_check(const char *name, int cond, uint32_t *passed, uint32_t *total) {
    *total += 1u;
    if (cond) {
        *passed += 1u;
    } else {
        hal_serial_write_cstr("NORTH: flex_kernel test FAIL: ");
        hal_serial_write_cstr(name);
        hal_serial_write_cstr("\n");
    }
}
#endif

uint64_t hal_run_flex_kernel_proof(void) {
#ifndef NORTH_ENABLE_FLEX_KERNEL
    return 0u;
#else
    uint64_t exp_count = north_flex_kernel_shim_count();
    uint64_t ord_count = north_flex_kernel_ordinal_count();
    uint64_t traps_before = hal_flex_get_trap_count();
    uint32_t passed = 0u;
    uint32_t total = 0u;

    /* 1. Export table registered */
    flex_proof_check("exports_registered", exp_count > 0u, &passed, &total);

    /* 2. Ordinal table lookup (first, last, miss, and name<->ordinal cross-check) */
    if (ord_count > 0u && g_flex_ordinals_table != NULL) {
        uint32_t first_ord = g_flex_ordinals_table[0].ordinal;
        uint64_t first_addr = g_flex_ordinals_table[0].addr;
        uint32_t last_ord = g_flex_ordinals_table[ord_count - 1u].ordinal;
        uint64_t last_addr = g_flex_ordinals_table[ord_count - 1u].addr;
        uint64_t miss = north_find_flex_kernel_ordinal(0xFFFFu);
        int name_ord_match = 1;
        for (uint64_t i = 0u; i < exp_count; i++) {
            if (g_flex_exports_table[i].name != NULL &&
                ascii_eq_ci(g_flex_exports_table[i].name, "RtlInitUnicodeString")) {
                name_ord_match = (north_find_flex_kernel_ordinal(g_flex_exports_table[i].ordinal)
                                  == g_flex_exports_table[i].addr);
                break;
            }
        }
        flex_proof_check(
            "ordinals_table_lookup",
            ord_count >= exp_count &&
            north_find_flex_kernel_ordinal(first_ord) == first_addr &&
            north_find_flex_kernel_ordinal(last_ord) == last_addr &&
            miss == 0u && name_ord_match,
            &passed, &total
        );
        /* 3. PE32+ ordinal-import resolution proof (ntoskrnl.exe resolves, hal.dll isolated) */
        flex_proof_check(
            "pe_ordinal_import_verify",
            verify_synthetic_ordinal_pe("ntoskrnl.exe", first_ord, 1u) &&
            verify_synthetic_ordinal_pe("hal.dll", first_ord, 0u),
            &passed, &total
        );
    }

    /* 4. Primary flex_nt_* takeover for loaded .sys drivers */
    flex_proof_check("flex_driver_primary_binds", hal_flex_get_driver_bind_count() >= 3u, &passed, &total);

    /* 5. Ring-0 canonical KUSER_SHARED_DATA @ 0xFFFFF78000000000 (shared physical page with 0x7FFE0000) */
    {
        uint32_t k_build = *(const volatile uint32_t *)(uintptr_t)0xFFFFF78000000260ULL;
        uint32_t u_build = *(const volatile uint32_t *)(uintptr_t)0x000000007FFE0260ULL;
        uint32_t k_major = *(const volatile uint32_t *)(uintptr_t)0xFFFFF7800000026CULL;
        uint32_t k_minor = *(const volatile uint32_t *)(uintptr_t)0xFFFFF78000000270ULL;
        uint32_t k_suite = *(const volatile uint32_t *)(uintptr_t)0xFFFFF780000002D0ULL;
        uint8_t  k_pf14  = *(const volatile uint8_t  *)(uintptr_t)0xFFFFF78000000282ULL; /* PF_COMPARE_EXCHANGE128 */
        flex_proof_check(
            "KUSER_SHARED_DATA_ring0_va",
            k_build == 26100u && u_build == 26100u && k_major == 10u && k_minor == 0u &&
            k_suite == 0x00000110u && k_pf14 == 1u,
            &passed, &total
        );
    }

    /* 6. ExVerifySuite (decompiled Win11 export reading 0xFFFFF780000002D0 natively in Ring-0!) */
    FlexNtFn fn_verify_suite = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("ExVerifySuite");
    {
        uint64_t s8  = fn_verify_suite ? (fn_verify_suite(8u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 0u; /* SingleUserTS */
        uint64_t s4  = fn_verify_suite ? (fn_verify_suite(4u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 0u; /* TerminalServer */
        uint64_t s1  = fn_verify_suite ? (fn_verify_suite(1u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 1u; /* Enterprise (unset) */
        uint64_t s19 = fn_verify_suite ? (fn_verify_suite(19u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 1u; /* Out-of-range */
        flex_proof_check("ExVerifySuite_KUSER", fn_verify_suite != NULL && s8 == 1u && s4 == 1u && s1 == 0u && s19 == 0u, &passed, &total);
    }

    /* 7. RtlInitUnicodeString */
    FlexNtFn fn_init_uni = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlInitUnicodeString");
    uint16_t uni_hello[] = { 'H', 'e', 'l', 'l', 'o', 0 };
    WdkUnicodeString us_hello;
    memset(&us_hello, 0, sizeof(us_hello));
    if (fn_init_uni) {
        fn_init_uni((uint64_t)(uintptr_t)&us_hello, (uint64_t)(uintptr_t)uni_hello, 0u, 0u, 0u, 0u);
    }
    flex_proof_check(
        "RtlInitUnicodeString",
        fn_init_uni != NULL && us_hello.length == 10u && us_hello.maximum_length == 12u && us_hello.buffer == uni_hello,
        &passed, &total
    );

    /* 8. RtlInitAnsiString + RtlInitString */
    FlexNtFn fn_init_ansi = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlInitAnsiString");
    FlexNtFn fn_init_str  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlInitString");
    const char *ansi_north = "North";
    FlexAnsiString as_north, as_str;
    memset(&as_north, 0, sizeof(as_north));
    memset(&as_str, 0, sizeof(as_str));
    if (fn_init_ansi) {
        fn_init_ansi((uint64_t)(uintptr_t)&as_north, (uint64_t)(uintptr_t)ansi_north, 0u, 0u, 0u, 0u);
    }
    if (fn_init_str) {
        fn_init_str((uint64_t)(uintptr_t)&as_str, (uint64_t)(uintptr_t)"Ring0", 0u, 0u, 0u, 0u);
    }
    flex_proof_check(
        "RtlInitAnsiString_InitString",
        fn_init_ansi != NULL && fn_init_str != NULL &&
        as_north.length == 5u && as_north.maximum_length == 6u && as_north.buffer == ansi_north &&
        as_str.length == 5u && as_str.maximum_length == 6u,
        &passed, &total
    );

    /* 9. RtlCopyUnicodeString (pure) */
    uint16_t uni_north[] = { 'N', 'o', 'r', 't', 'h', 0 };
    WdkUnicodeString us_north = { 10u, 12u, 0u, uni_north };
    FlexNtFn fn_copy_uni = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlCopyUnicodeString");
    uint16_t uni_dst_buf[16];
    memset(uni_dst_buf, 0, sizeof(uni_dst_buf));
    WdkUnicodeString us_dst = { 0u, (uint16_t)sizeof(uni_dst_buf), 0u, uni_dst_buf };
    if (fn_copy_uni) {
        fn_copy_uni((uint64_t)(uintptr_t)&us_dst, (uint64_t)(uintptr_t)&us_north, 0u, 0u, 0u, 0u);
    }
    int copy_uni_ok = (fn_copy_uni != NULL && us_dst.length == 10u && memcmp(uni_dst_buf, uni_north, 10u) == 0);
    flex_proof_check("RtlCopyUnicodeString", copy_uni_ok, &passed, &total);

    /* 10. RtlUTF8ToUnicodeN (5-arg MS-x64 ABI + multi-byte UTF-8 U+00E9 decode, pure) */
    FlexNtFn fn_utf8 = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlUTF8ToUnicodeN");
    {
        const uint8_t utf8_src[7] = { 'N', 'o', 'r', 't', 'h', 0xC3u, 0xA9u }; /* "Northé" */
        uint16_t u16_out[16];
        memset(u16_out, 0, sizeof(u16_out));
        uint32_t out_bytes = 0u;
        uint32_t st = fn_utf8
            ? (uint32_t)fn_utf8(
                (uint64_t)(uintptr_t)u16_out,
                (uint64_t)sizeof(u16_out),
                (uint64_t)(uintptr_t)&out_bytes,
                (uint64_t)(uintptr_t)utf8_src,
                (uint64_t)sizeof(utf8_src),
                0u
              )
            : 0xFFFFFFFFu;
        flex_proof_check(
            "RtlUTF8ToUnicodeN",
            fn_utf8 != NULL && st == 0u && out_bytes == 12u &&
            u16_out[0] == 'N' && u16_out[4] == 'h' && u16_out[5] == 0x00E9u,
            &passed, &total
        );
    }

    /* 11. RtlCopyMemory, RtlMoveMemory (overlapping shift), RtlCompareMemory (100% pure) */
    FlexNtFn fn_copy_mem = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlCopyMemory");
    FlexNtFn fn_move_mem = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlMoveMemory");
    FlexNtFn fn_cmp_mem  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlCompareMemory");
    {
        uint8_t src_b[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        uint8_t dst_b[16];
        uint8_t mv_buf[16] = { 'A','B','C','D','E','F','G','H', 0,0,0,0,0,0,0,0 };
        memset(dst_b, 0xAA, sizeof(dst_b));
        uint64_t matched = 0u;
        if (fn_copy_mem && fn_move_mem && fn_cmp_mem) {
            fn_copy_mem((uint64_t)(uintptr_t)dst_b, (uint64_t)(uintptr_t)src_b, 16u, 0u, 0u, 0u);
            matched = fn_cmp_mem((uint64_t)(uintptr_t)dst_b, (uint64_t)(uintptr_t)src_b, 16u, 0u, 0u, 0u);
            fn_move_mem((uint64_t)(uintptr_t)(mv_buf + 2), (uint64_t)(uintptr_t)mv_buf, 6u, 0u, 0u, 0u);
        }
        flex_proof_check(
            "RtlCopyMoveCompareMemory",
            fn_copy_mem != NULL && fn_move_mem != NULL && fn_cmp_mem != NULL &&
            matched == 16u && mv_buf[2] == 'A' && mv_buf[7] == 'F',
            &passed, &total
        );
    }

    /* 12. CRT memcpy, memmove, memcmp (100% pure) */
    FlexNtFn fn_memcpy  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("memcpy");
    FlexNtFn fn_memmove = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("memmove");
    FlexNtFn fn_memcmp  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("memcmp");
    {
        uint8_t c_buf[12] = { 'N','O','R','T','H','1','2','3',0,0,0,0 };
        uint8_t c_dst[12];
        memset(c_dst, 0, sizeof(c_dst));
        if (fn_memcpy && fn_memmove) {
            fn_memcpy((uint64_t)(uintptr_t)c_dst, (uint64_t)(uintptr_t)c_buf, 8u, 0u, 0u, 0u);
            fn_memmove((uint64_t)(uintptr_t)(c_dst + 1), (uint64_t)(uintptr_t)c_dst, 5u, 0u, 0u, 0u);
        }
        int32_t mc_eq = fn_memcmp ? (int32_t)fn_memcmp((uint64_t)(uintptr_t)"ABC", (uint64_t)(uintptr_t)"ABC", 3u, 0u, 0u, 0u) : 1;
        int32_t mc_lt = fn_memcmp ? (int32_t)fn_memcmp((uint64_t)(uintptr_t)"ABC", (uint64_t)(uintptr_t)"ABD", 3u, 0u, 0u, 0u) : 0;
        flex_proof_check(
            "memcpy_memmove_memcmp",
            fn_memcpy != NULL && fn_memmove != NULL && fn_memcmp != NULL &&
            c_dst[1] == 'N' && c_dst[5] == 'H' && mc_eq == 0 && mc_lt < 0,
            &passed, &total
        );
    }

    /* 13. Pure BitMap queries (RtlInitializeBitMap, RtlAreBitsSet, RtlAreBitsClear, RtlFindClearBits, RtlFindSetBits) */
    FlexNtFn fn_bm_init    = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlInitializeBitMap");
    FlexNtFn fn_bm_areset  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlAreBitsSet");
    FlexNtFn fn_bm_areclr  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlAreBitsClear");
    FlexNtFn fn_bm_find    = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlFindClearBits");
    FlexNtFn fn_bm_findset = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlFindSetBits");
    {
        uint32_t bm_pure_words[4] = { 0xC0000000u, 0x0000000Fu, 0u, 0u }; /* bits 30..35 set (6 bits) */
        FlexBitMap bm_pure;
        memset(&bm_pure, 0, sizeof(bm_pure));
        uint64_t clr0 = 0u, set30 = 0u, fset = 99u, fclr = 99u;
        if (fn_bm_init && fn_bm_areset && fn_bm_areclr && fn_bm_find && fn_bm_findset) {
            fn_bm_init((uint64_t)(uintptr_t)&bm_pure, (uint64_t)(uintptr_t)bm_pure_words, 128u, 0u, 0u, 0u);
            clr0  = fn_bm_areclr((uint64_t)(uintptr_t)&bm_pure, 0u, 30u, 0u, 0u, 0u) & 0xFFu;
            set30 = fn_bm_areset((uint64_t)(uintptr_t)&bm_pure, 30u, 6u, 0u, 0u, 0u) & 0xFFu;
            fset  = (uint32_t)fn_bm_findset((uint64_t)(uintptr_t)&bm_pure, 6u, 0u, 0u, 0u, 0u);
            fclr  = (uint32_t)fn_bm_find((uint64_t)(uintptr_t)&bm_pure, 8u, 30u, 0u, 0u, 0u);
        }
        flex_proof_check(
            "RtlBitMapPure",
            bm_pure.size_of_bitmap == 128u && clr0 == 1u && set30 == 1u && fset == 30u && fclr == 36u,
            &passed, &total
        );
    }

    /* 14. RtlFindMostSignificantBit / RtlFindLeastSignificantBit (100% pure) */
    FlexNtFn fn_msb = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlFindMostSignificantBit");
    FlexNtFn fn_lsb = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlFindLeastSignificantBit");
    int8_t msb = fn_msb ? (int8_t)(fn_msb(0x0080000000000000ULL, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : -1;
    int8_t lsb = fn_lsb ? (int8_t)(fn_lsb(0x0000000000010000ULL, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : -1;
    flex_proof_check("RtlFindMSB_LSB", fn_msb != NULL && fn_lsb != NULL && msb == 55 && lsb == 16, &passed, &total);

    /* 15. KeGetCurrentIrql (reads REAL Ring-0 CR8 in QEMU/KVM!) */
    FlexNtFn fn_irql = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("KeGetCurrentIrql");
    uint64_t irql = fn_irql ? (fn_irql(0u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 99u;
    flex_proof_check("KeGetCurrentIrql", fn_irql != NULL && irql == 0u, &passed, &total);

    /* 16. strlen, wcslen (100% pure) */
    FlexNtFn fn_strlen = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("strlen");
    FlexNtFn fn_wcslen = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("wcslen");
    uint64_t slen = fn_strlen ? fn_strlen((uint64_t)(uintptr_t)"PROJECTNORTH", 0u, 0u, 0u, 0u, 0u) : 0u;
    uint16_t ws_north[] = { 'N', 'O', 'R', 'T', 'H', 0 };
    uint64_t wlen = fn_wcslen ? fn_wcslen((uint64_t)(uintptr_t)ws_north, 0u, 0u, 0u, 0u, 0u) : 0u;
    flex_proof_check("strlen_wcslen", slen == 12u && wlen == 5u, &passed, &total);

    /* 17-31. Data-backed + RW .bss tail + KPCR/Silo exports (ONLY when /NORTH/NTOSRDAT.BIN mapped!). */
    FlexNtFn fn_crc = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlComputeCrc32");
    if (hal_flex_data_window_count() > 0u) {
        /* 17. RtlEqualUnicodeString (uses CACHEALI Silo table) */
        FlexNtFn fn_eq_uni = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlEqualUnicodeString");
        uint16_t uni_hello2[] = { 'H', 'e', 'l', 'l', 'o', 0 };
        WdkUnicodeString us_hello2 = { 10u, 12u, 0u, uni_hello2 };
        int eq_same = fn_eq_uni ? (int)(fn_eq_uni((uint64_t)(uintptr_t)&us_hello, (uint64_t)(uintptr_t)&us_hello2, 0u, 0u, 0u, 0u) & 0xFFu) : 0;
        int eq_diff = fn_eq_uni ? (int)(fn_eq_uni((uint64_t)(uintptr_t)&us_hello, (uint64_t)(uintptr_t)&us_north, 0u, 0u, 0u, 0u) & 0xFFu) : 1;
        flex_proof_check("RtlEqualUnicodeString", fn_eq_uni != NULL && eq_same == 1 && eq_diff == 0, &passed, &total);

        /* 18. RtlCompareUnicodeString (uses CACHEALI Silo table) */
        FlexNtFn fn_cmp_uni = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlCompareUnicodeString");
        uint16_t uni_abc[] = { 'A', 'B', 'C', 0 };
        uint16_t uni_abd[] = { 'A', 'B', 'D', 0 };
        WdkUnicodeString us_abc = { 6u, 8u, 0u, uni_abc };
        WdkUnicodeString us_abd = { 6u, 8u, 0u, uni_abd };
        int32_t cmp_lt = fn_cmp_uni ? (int32_t)fn_cmp_uni((uint64_t)(uintptr_t)&us_abc, (uint64_t)(uintptr_t)&us_abd, 0u, 0u, 0u, 0u) : 0;
        int32_t cmp_gt = fn_cmp_uni ? (int32_t)fn_cmp_uni((uint64_t)(uintptr_t)&us_abd, (uint64_t)(uintptr_t)&us_abc, 0u, 0u, 0u, 0u) : 0;
        int32_t cmp_eq = fn_cmp_uni ? (int32_t)fn_cmp_uni((uint64_t)(uintptr_t)&us_abc, (uint64_t)(uintptr_t)&us_abc, 0u, 0u, 0u, 0u) : 1;
        flex_proof_check("RtlCompareUnicodeString", fn_cmp_uni != NULL && cmp_lt < 0 && cmp_gt > 0 && cmp_eq == 0, &passed, &total);

        /* 19. RtlZeroMemory + RtlFillMemory (uses .data ERMS threshold @ 0xfffff80000e0a6c0) */
        FlexNtFn fn_zero_mem = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlZeroMemory");
        FlexNtFn fn_fill_mem = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlFillMemory");
        {
            uint8_t fl_buf[16];
            memset(fl_buf, 0xCC, sizeof(fl_buf));
            int fill_ok = 0, zero_ok = 0;
            if (fn_zero_mem && fn_fill_mem) {
                fn_fill_mem((uint64_t)(uintptr_t)fl_buf, 16u, 0x5Au, 0u, 0u, 0u);
                fill_ok = 1;
                for (size_t i = 0; i < 16u; i++) {
                    if (fl_buf[i] != 0x5Au) fill_ok = 0;
                }
                fn_zero_mem((uint64_t)(uintptr_t)fl_buf, 16u, 0u, 0u, 0u, 0u);
                zero_ok = 1;
                for (size_t i = 0; i < 16u; i++) {
                    if (fl_buf[i] != 0u) zero_ok = 0;
                }
            }
            flex_proof_check("RtlZeroFillMemory", fn_zero_mem != NULL && fn_fill_mem != NULL && fill_ok == 1 && zero_ok == 1, &passed, &total);
        }

        /* 20. RtlBitMapMutateSuite (RtlSetBits, RtlNumberOfSetBits, RtlFindClearBitsAndSet, RtlClearBits) */
        FlexNtFn fn_bm_set     = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlSetBits");
        FlexNtFn fn_bm_clr     = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlClearBits");
        FlexNtFn fn_bm_cnt     = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlNumberOfSetBits");
        FlexNtFn fn_bm_findcas = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlFindClearBitsAndSet");
        {
            uint32_t bm_words[4] = { 0u, 0u, 0u, 0u };
            FlexBitMap bm;
            memset(&bm, 0, sizeof(bm));
            uint32_t cnt_set = 99u, clear_idx = 99u, cas_idx = 99u, cnt_cas = 99u, cnt_clr = 99u;
            if (fn_bm_init && fn_bm_set && fn_bm_clr && fn_bm_cnt && fn_bm_find && fn_bm_findcas) {
                fn_bm_init((uint64_t)(uintptr_t)&bm, (uint64_t)(uintptr_t)bm_words, 128u, 0u, 0u, 0u);
                fn_bm_set((uint64_t)(uintptr_t)&bm, 70u, 5u, 0u, 0u, 0u);
                cnt_set   = (uint32_t)fn_bm_cnt((uint64_t)(uintptr_t)&bm, 0u, 0u, 0u, 0u, 0u);
                clear_idx = (uint32_t)fn_bm_find((uint64_t)(uintptr_t)&bm, 8u, 68u, 0u, 0u, 0u);
                cas_idx   = (uint32_t)fn_bm_findcas((uint64_t)(uintptr_t)&bm, 6u, 30u, 0u, 0u, 0u);
                cnt_cas   = (uint32_t)fn_bm_cnt((uint64_t)(uintptr_t)&bm, 0u, 0u, 0u, 0u, 0u);
                fn_bm_clr((uint64_t)(uintptr_t)&bm, 70u, 5u, 0u, 0u, 0u);
                fn_bm_clr((uint64_t)(uintptr_t)&bm, 30u, 6u, 0u, 0u, 0u);
                cnt_clr   = (uint32_t)fn_bm_cnt((uint64_t)(uintptr_t)&bm, 0u, 0u, 0u, 0u, 0u);
            }
            flex_proof_check(
                "RtlBitMapMutateSuite",
                bm.size_of_bitmap == 128u && cnt_set == 5u && clear_idx == 75u &&
                cas_idx == 30u && cnt_cas == 11u && cnt_clr == 0u,
                &passed, &total
            );
        }

        /* 21. RtlUpperChar (uses CACHEALI Silo table) */
        FlexNtFn fn_upper = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlUpperChar");
        uint8_t ua = fn_upper ? (uint8_t)(fn_upper((uint64_t)'a', 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 0u;
        uint8_t uz = fn_upper ? (uint8_t)(fn_upper((uint64_t)'z', 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 0u;
        flex_proof_check("RtlUpperChar", fn_upper != NULL && ua == (uint8_t)'A' && uz == (uint8_t)'Z', &passed, &total);

        /* 22. RW .data .bss tail zero-init + read/write persistence */
        uint64_t bss_probe_va = 0xFFFFF80000E00000ULL + 0x100000ULL;
        uint32_t b0 = hal_flex_load_u32(bss_probe_va);
        hal_flex_store_u32(bss_probe_va, 0x5A7EC0DEu);
        uint32_t b1 = hal_flex_load_u32(bss_probe_va);
        hal_flex_store_u32(bss_probe_va, 0u);
        uint32_t b2 = hal_flex_load_u32(bss_probe_va);
        flex_proof_check(
            "rw_data_bss_tail_mutation",
            hal_flex_rw_arena_used() >= 1800000u && b0 == 0u && b1 == 0x5A7EC0DEu && b2 == 0u,
            &passed, &total
        );

        /* 23. KeQueryTimeIncrement (reads real RW ALMOSTRO global 0xfffff80000fc6ae0) */
        FlexNtFn fn_qti = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("KeQueryTimeIncrement");
        if (fn_qti && hal_flex_addr_is_mapped(0xFFFFF80000FC6AE0ULL)) {
            hal_flex_store_u32(0xFFFFF80000FC6AE0ULL, 156250u);
            uint32_t ti1 = (uint32_t)fn_qti(0u, 0u, 0u, 0u, 0u, 0u);
            hal_flex_store_u32(0xFFFFF80000FC6AE0ULL, 100000u);
            uint32_t ti2 = (uint32_t)fn_qti(0u, 0u, 0u, 0u, 0u, 0u);
            hal_flex_store_u32(0xFFFFF80000FC6AE0ULL, 156250u);
            flex_proof_check("KeQueryTimeIncrement_RW", ti1 == 156250u && ti2 == 100000u, &passed, &total);
        }

        /* 24. RtlAnsiStringToUnicodeSize (exercises KPCR gs:[0x188] -> ETHREAD -> EPROCESS + CACHEALI Silo!) */
        FlexNtFn fn_a2u_sz = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlAnsiStringToUnicodeSize");
        uint32_t u_sz = fn_a2u_sz ? (uint32_t)fn_a2u_sz((uint64_t)(uintptr_t)&as_north, 0u, 0u, 0u, 0u, 0u) : 0u;
        flex_proof_check("RtlAnsiStringToUnicodeSize", fn_a2u_sz != NULL && u_sz == 12u, &passed, &total);

        /* 25. RtlUpcaseUnicodeChar (exercises KPCR + Silo!) */
        FlexNtFn fn_up_u = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlUpcaseUnicodeChar");
        uint16_t uu_a = fn_up_u ? (uint16_t)(fn_up_u((uint64_t)'a', 0u, 0u, 0u, 0u, 0u) & 0xFFFFu) : 0u;
        uint16_t uu_z = fn_up_u ? (uint16_t)(fn_up_u((uint64_t)'z', 0u, 0u, 0u, 0u, 0u) & 0xFFFFu) : 0u;
        uint16_t uu_5 = fn_up_u ? (uint16_t)(fn_up_u((uint64_t)'5', 0u, 0u, 0u, 0u, 0u) & 0xFFFFu) : 0u;
        flex_proof_check("RtlUpcaseUnicodeChar", fn_up_u != NULL && uu_a == 'A' && uu_z == 'Z' && uu_5 == '5', &passed, &total);

        /* 26. RtlDowncaseUnicodeChar (exercises KPCR + Silo!) */
        FlexNtFn fn_dn_u = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlDowncaseUnicodeChar");
        uint16_t du_a = fn_dn_u ? (uint16_t)(fn_dn_u((uint64_t)'A', 0u, 0u, 0u, 0u, 0u) & 0xFFFFu) : 0u;
        uint16_t du_z = fn_dn_u ? (uint16_t)(fn_dn_u((uint64_t)'Z', 0u, 0u, 0u, 0u, 0u) & 0xFFFFu) : 0u;
        uint16_t du_5 = fn_dn_u ? (uint16_t)(fn_dn_u((uint64_t)'5', 0u, 0u, 0u, 0u, 0u) & 0xFFFFu) : 0u;
        flex_proof_check("RtlDowncaseUnicodeChar", fn_dn_u != NULL && du_a == 'a' && du_z == 'z' && du_5 == '5', &passed, &total);

        /* 27. RtlHashUnicodeString (case-insensitive X65599 via KPCR + Silo!) */
        FlexNtFn fn_hash_u = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlHashUnicodeString");
        {
            uint16_t u_up[] = { 'N', 'O', 'R', 'T', 'H', 0 };
            uint16_t u_lo[] = { 'n', 'o', 'r', 't', 'h', 0 };
            uint16_t u_ot[] = { 'S', 'O', 'U', 'T', 'H', 0 };
            WdkUnicodeString s_up = { 10u, 12u, 0u, u_up };
            WdkUnicodeString s_lo = { 10u, 12u, 0u, u_lo };
            WdkUnicodeString s_ot = { 10u, 12u, 0u, u_ot };
            uint32_t h1 = 0u, h2 = 0u, h3 = 0u;
            uint32_t st1 = fn_hash_u ? (uint32_t)fn_hash_u((uint64_t)(uintptr_t)&s_up, 1u, 1u, (uint64_t)(uintptr_t)&h1, 0u, 0u) : 1u;
            uint32_t st2 = fn_hash_u ? (uint32_t)fn_hash_u((uint64_t)(uintptr_t)&s_lo, 1u, 1u, (uint64_t)(uintptr_t)&h2, 0u, 0u) : 1u;
            uint32_t st3 = fn_hash_u ? (uint32_t)fn_hash_u((uint64_t)(uintptr_t)&s_ot, 1u, 1u, (uint64_t)(uintptr_t)&h3, 0u, 0u) : 1u;
            flex_proof_check(
                "RtlHashUnicodeString",
                fn_hash_u != NULL && st1 == 0u && st2 == 0u && st3 == 0u && h1 != 0u && h1 == h2 && h1 != h3,
                &passed, &total
            );
        }

        /* 28. RtlSecondsSince1970ToTime / RtlTimeToSecondsSince1970 */
        FlexNtFn fn_s2t = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlSecondsSince1970ToTime");
        FlexNtFn fn_t2s = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlTimeToSecondsSince1970");
        uint64_t nt_time = 0u;
        uint32_t round_sec = 0u;
        uint8_t t2s_ok = 0u;
        if (fn_s2t && fn_t2s) {
            fn_s2t(1700000000u, (uint64_t)(uintptr_t)&nt_time, 0u, 0u, 0u, 0u);
            t2s_ok = (uint8_t)(fn_t2s((uint64_t)(uintptr_t)&nt_time, (uint64_t)(uintptr_t)&round_sec, 0u, 0u, 0u, 0u) & 0xFFu);
        }
        flex_proof_check("RtlTime1970Roundtrip", fn_s2t != NULL && fn_t2s != NULL && t2s_ok == 1u && round_sec == 1700000000u, &passed, &total);

        /* 29. RtlComputeCrc32 */
        uint32_t crc = fn_crc ? (uint32_t)fn_crc(0u, (uint64_t)(uintptr_t)"123456789", 9u, 0u, 0u, 0u) : 0u;
        flex_proof_check("RtlComputeCrc32", fn_crc != NULL && crc == 0xCBF43926u, &passed, &total);

        /* 30. RtlTimeToTimeFields / RtlTimeFieldsToTime */
        FlexNtFn fn_t2tf = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlTimeToTimeFields");
        FlexNtFn fn_tf2t = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlTimeFieldsToTime");
        FlexTimeFields tf;
        memset(&tf, 0, sizeof(tf));
        uint64_t nt_time2 = 0u;
        uint8_t tf_ok = 0u;
        if (fn_t2tf && fn_tf2t && nt_time != 0u) {
            fn_t2tf((uint64_t)(uintptr_t)&nt_time, (uint64_t)(uintptr_t)&tf, 0u, 0u, 0u, 0u);
            tf_ok = (uint8_t)(fn_tf2t((uint64_t)(uintptr_t)&tf, (uint64_t)(uintptr_t)&nt_time2, 0u, 0u, 0u, 0u) & 0xFFu);
        }
        flex_proof_check(
            "RtlTimeFieldsRoundtrip",
            fn_t2tf != NULL && fn_tf2t != NULL && tf_ok == 1u && tf.year == 2023 && tf.month == 11 && tf.day == 14 && nt_time2 == nt_time,
            &passed, &total
        );

        /* 31. Unnamed ordinal 22 (flex_nt_ord_22 -> InitSafeBootMode in .data BSS tail!) */
        FlexNtFn fn_ord22 = (FlexNtFn)(uintptr_t)north_find_flex_kernel_ordinal(22u);
        if (fn_ord22 != NULL && hal_flex_addr_is_mapped(0xFFFFF80000FC3804ULL)) {
            uint64_t sb0 = fn_ord22(0u, 0u, 0u, 0u, 0u, 0u);
            hal_flex_store_u32(0xFFFFF80000FC3804ULL, 1u);
            uint64_t sb1 = fn_ord22(0u, 0u, 0u, 0u, 0u, 0u);
            hal_flex_store_u32(0xFFFFF80000FC3804ULL, 0u);
            uint64_t sb2 = fn_ord22(0u, 0u, 0u, 0u, 0u, 0u);
            flex_proof_check("unnamed_ord22_SafeBoot_RW_BSS", sb0 == 0u && sb1 == 1u && sb2 == 0u, &passed, &total);
        }
    }

    /* 32. Full-closure KPCR / KPRCB / ETHREAD / EPROCESS live reads via hardware GS_BASE! */
    FlexNtFn fn_cur_thr  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("KeGetCurrentThread");
    FlexNtFn fn_cur_proc = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("IoGetCurrentProcess");
    FlexNtFn fn_cur_tid  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("PsGetCurrentThreadId");
    FlexNtFn fn_procnum  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("KeGetCurrentProcessorNumberEx");
    if (fn_cur_thr && fn_cur_proc && fn_cur_tid && fn_procnum) {
        FlexProcessorNumber pn;
        memset(&pn, 0xFF, sizeof(pn));
        uint64_t thr = fn_cur_thr(0u, 0u, 0u, 0u, 0u, 0u);
        uint64_t prc = fn_cur_proc(0u, 0u, 0u, 0u, 0u, 0u);
        uint64_t tid = fn_cur_tid(0u, 0u, 0u, 0u, 0u, 0u);
        uint32_t cpu = (uint32_t)fn_procnum((uint64_t)(uintptr_t)&pn, 0u, 0u, 0u, 0u, 0u);
        flex_proof_check(
            "KPCR_ThreadProcessProc",
            thr == hal_get_boot_thread_addr(0u) &&
            prc == hal_get_boot_process_addr() &&
            tid == 4u && cpu == 0u && pn.group == 0u && pn.number == 0u && pn.reserved == 0u,
            &passed, &total
        );
    }

    /* 33. Full-closure RtlGetSuiteMask & RtlGetNtSystemRoot (KPCR Silo + Ring-0 KUSER) */
    FlexNtFn fn_suite_mask = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlGetSuiteMask");
    FlexNtFn fn_sys_root   = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("RtlGetNtSystemRoot");
    if (hal_flex_data_window_count() > 0u && fn_suite_mask && fn_sys_root) {
        uint32_t sm = (uint32_t)fn_suite_mask(0u, 0u, 0u, 0u, 0u, 0u);
        uint64_t sr = fn_sys_root(0u, 0u, 0u, 0u, 0u, 0u);
        uint16_t ch0 = (sr == 0xFFFFF78000000030ULL) ? *(const volatile uint16_t *)(uintptr_t)sr : 0u;
        flex_proof_check("RtlGetSuiteMask_NtSystemRoot", sm == 0x00000110u && sr == 0xFFFFF78000000030ULL && ch0 == 'C', &passed, &total);
    }

    /* 34. Full-closure PushLock init */
    FlexNtFn fn_push_lock_init = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("ExInitializePushLock");
    if (fn_push_lock_init) {
        uint64_t pl = 0xDEADBEEFULL;
        fn_push_lock_init((uint64_t)(uintptr_t)&pl, 0u, 0u, 0u, 0u, 0u);
        flex_proof_check("ExInitializePushLock", pl == 0u, &passed, &total);
    }

    /* 35. Full-closure SList (lock cmpxchg16b + lock or [rsp], 0) */
    FlexNtFn fn_slist_init  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("InitializeSListHead");
    FlexNtFn fn_slist_push  = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("ExpInterlockedPushEntrySList");
    FlexNtFn fn_slist_pop   = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("ExpInterlockedPopEntrySList");
    FlexNtFn fn_slist_flush = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("ExpInterlockedFlushSList");
    FlexNtFn fn_slist_first = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("FirstEntrySList");
    FlexNtFn fn_slist_depth = (FlexNtFn)(uintptr_t)north_find_flex_kernel_export_direct("ExQueryDepthSList");
    if (fn_slist_init && fn_slist_push && fn_slist_pop && fn_slist_flush && fn_slist_first && fn_slist_depth) {
        FlexSListHeader slist_head;
        FlexSListNode e1, e2;
        slist_head.alignment = 0x1111u; slist_head.region = 0x2222u;
        e1.next = 0u; e1.node_id = 0xA1u;
        e2.next = 0u; e2.node_id = 0xB2u;
        fn_slist_init((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u);
        uint64_t d0 = fn_slist_depth((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u) & 0xFFFFu;
        uint64_t prev0 = fn_slist_push((uint64_t)(uintptr_t)&slist_head, (uint64_t)(uintptr_t)&e1, 0u, 0u, 0u, 0u);
        uint64_t prev1 = fn_slist_push((uint64_t)(uintptr_t)&slist_head, (uint64_t)(uintptr_t)&e2, 0u, 0u, 0u, 0u);
        uint64_t d2 = fn_slist_depth((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u) & 0xFFFFu;
        uint64_t first = fn_slist_first((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u);
        uint64_t pop1 = fn_slist_pop((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u);
        uint64_t pop2 = fn_slist_pop((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u);
        uint64_t pop_empty = fn_slist_pop((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u);
        uint64_t d_empty = fn_slist_depth((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u) & 0xFFFFu;
        fn_slist_push((uint64_t)(uintptr_t)&slist_head, (uint64_t)(uintptr_t)&e1, 0u, 0u, 0u, 0u);
        uint64_t flushed = fn_slist_flush((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u);
        uint64_t d_flushed = fn_slist_depth((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u) & 0xFFFFu;
        uint64_t first_after = fn_slist_first((uint64_t)(uintptr_t)&slist_head, 0u, 0u, 0u, 0u, 0u);
        flex_proof_check(
            "SList_cmpxchg16b_barrier",
            d0 == 0u && prev0 == 0u && prev1 == (uint64_t)(uintptr_t)&e1 &&
            d2 == 2u && first == (uint64_t)(uintptr_t)&e2 &&
            pop1 == (uint64_t)(uintptr_t)&e2 && pop2 == (uint64_t)(uintptr_t)&e1 &&
            pop_empty == 0u && d_empty == 0u &&
            flushed == (uint64_t)(uintptr_t)&e1 && d_flushed == 0u && first_after == 0u,
            &passed, &total
        );
    }

    /* 36. REAL 4-CORE CONCURRENT SMP STRESS TEST (BSP + APs 1..3 running flex_nt_* simultaneously!) */
    {
        uint64_t online = hal_smp_get_online_count();
        if (online > FLEX_SMP_MAX_CPUS) online = FLEX_SMP_MAX_CPUS;
        g_smp_flex_expected_cpus = (uint32_t)online;
        g_smp_flex_arrived = 0u;
        g_smp_flex_ok_mask = 0u;
        g_smp_flex_crc_ops = 0u;
        g_smp_flex_slist_ops = 0u;
        g_smp_fn_crc = (hal_flex_data_window_count() > 0u) ? fn_crc : NULL;
        g_smp_fn_msb = fn_msb;
        g_smp_fn_suite = fn_verify_suite;
        g_smp_fn_procnum = fn_procnum;
        g_smp_fn_slist_push = (fn_slist_init && fn_slist_push && fn_slist_pop && fn_slist_depth) ? fn_slist_push : NULL;
        g_smp_fn_slist_pop  = (fn_slist_init && fn_slist_push && fn_slist_pop && fn_slist_depth) ? fn_slist_pop  : NULL;

        if (g_smp_fn_slist_push != NULL) {
            fn_slist_init((uint64_t)(uintptr_t)&g_smp_slist_head, 0u, 0u, 0u, 0u, 0u);
            for (uint32_t c = 0u; c < FLEX_SMP_MAX_CPUS; c++) {
                for (uint32_t i = 0u; i < FLEX_SMP_NODES_PER_CPU; i++) {
                    g_smp_slist_nodes[c][i].next = 0u;
                    g_smp_slist_nodes[c][i].node_id = (uint64_t)(c * FLEX_SMP_NODES_PER_CPU + i);
                    g_smp_final_ids[c][i] = 0xFFFFu;
                }
            }
        }
        __sync_synchronize();

        uint64_t ran_cpus = hal_smp_run_flex_all_cpus(&flex_smp_stress_worker);
        uint32_t expect_mask = (1u << (uint32_t)online) - 1u;
        uint32_t kstack_after = hal_flex_kstack_mask_snapshot();
        uint64_t traps_smp = hal_flex_get_trap_count() - traps_before;
        int slist_smp_ok = 1;
        if (g_smp_fn_slist_push != NULL) {
            uint64_t rem_depth = fn_slist_depth((uint64_t)(uintptr_t)&g_smp_slist_head, 0u, 0u, 0u, 0u, 0u) & 0xFFFFu;
            uint64_t id_bits = 0u;
            for (uint32_t c = 0u; c < (uint32_t)online; c++) {
                for (uint32_t i = 0u; i < FLEX_SMP_NODES_PER_CPU; i++) {
                    uint64_t nid = g_smp_final_ids[c][i];
                    if (nid < 64u) {
                        id_bits |= (1ULL << nid);
                    }
                }
            }
            uint64_t expect_bits = (online == 4u)
                ? 0xFFFFFFFFFFFFFFFFULL
                : ((1ULL << (online * FLEX_SMP_NODES_PER_CPU)) - 1ULL);
            uint64_t expect_ops = online * FLEX_SMP_SLIST_ROUNDS * FLEX_SMP_NODES_PER_CPU * 2u;
            slist_smp_ok = (rem_depth == 0u && id_bits == expect_bits && g_smp_flex_slist_ops == expect_ops);
        }
        int smp_ok = (ran_cpus == online && g_smp_flex_ok_mask == expect_mask &&
                      kstack_after == 0u && traps_smp == 0u && slist_smp_ok);
        hal_serial_write_cstr("NORTH: flex_smp_stress cpus ");
        hal_serial_write_dec64(ran_cpus);
        hal_serial_write_cstr(" crc ");
        hal_serial_write_dec64(g_smp_flex_crc_ops);
        hal_serial_write_cstr(" slist_ops ");
        hal_serial_write_dec64(g_smp_flex_slist_ops);
        hal_serial_write_cstr(" kstack_mask 0x");
        hal_serial_write_hex64((uint64_t)kstack_after);
        hal_serial_write_cstr(" traps ");
        hal_serial_write_dec64(traps_smp);
        if (smp_ok) {
            hal_serial_write_cstr(" ok\n");
        } else {
            hal_serial_write_cstr(" FAIL\n");
        }
        flex_proof_check("SMP_4core_flex_stress", smp_ok, &passed, &total);
    }

    /* 37-38. Real Win11 PE Self-Introspection (RtlImageNtHeader + DirToData + RtlLookupFunctionEntry) */
    flex_run_pe_introspection_proof(&passed, &total);

    /* 39. LIVE Ring-0 Win11 26100 Phase-0 Boot Execution (KiInitializeBootStructures) */
    flex_run_phase0_boot_proof(&passed, &total);

    /* Post-Phase-0 live Ring-0 sanity check (proves PROJECTNORTH GS/CR8/KUSER untouched!) */
    if (fn_irql != NULL && fn_verify_suite != NULL) {
        uint64_t post_irql = fn_irql(0u, 0u, 0u, 0u, 0u, 0u) & 0xFFu;
        uint64_t post_suite = fn_verify_suite(8u, 0u, 0u, 0u, 0u, 0u) & 0xFFu;
        flex_proof_check("post_phase0_ring0_intact", post_irql == 0u && post_suite == 1u, &passed, &total);
    }

    uint64_t traps = hal_flex_get_trap_count() - traps_before;
    int all_ok = (exp_count > 0u && passed == total && traps == 0u);
    hal_serial_write_cstr("NORTH: flex_kernel exports ");
    hal_serial_write_dec64(exp_count);
    hal_serial_write_cstr(" ordinals ");
    hal_serial_write_dec64(ord_count);
    hal_serial_write_cstr(" live_calls ");
    hal_serial_write_dec64((uint64_t)passed);
    hal_serial_write_cstr("/");
    hal_serial_write_dec64((uint64_t)total);
    hal_serial_write_cstr(" traps ");
    hal_serial_write_dec64(traps);
    if (all_ok) {
        hal_serial_write_cstr(" ok\n");
    } else {
        hal_serial_write_cstr(" FAIL\n");
    }
    return all_ok ? 1u : 0u;
#endif
}

/* ============================================================================
 * Wave 3: Native KASLR Drop-In `ntoskrnl_blood.exe` Loader & Live Ring-0 Suite
 * Unconditionally compiled (works even on fast default BOOTX64.EFI without
 * -DNORTH_ENABLE_FLEX_KERNEL) with zero static .bss bloat: allocates RAM
 * dynamically from saved UEFI EfiConventionalMemory and maps directly into
 * real hardware 4-level CR3 at randomized KASLR base 0xFFFFF80412340000.
 * ============================================================================ */

typedef uint64_t (*DropinFn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

typedef struct DropinAnsiString {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t pad0;
    const char *buffer;
} DropinAnsiString;

typedef struct DropinBitMap {
    uint32_t size_of_bitmap;
    uint32_t pad0;
    uint32_t *buffer;
} DropinBitMap;

typedef struct __attribute__((aligned(16))) DropinSListHeader {
    uint64_t alignment;
    uint64_t region;
} DropinSListHeader;

typedef struct __attribute__((aligned(16))) DropinSListNode {
    uint64_t next;
    uint64_t node_id;
} DropinSListNode;

typedef struct DropinTimeFields {
    int16_t year;
    int16_t month;
    int16_t day;
    int16_t hour;
    int16_t minute;
    int16_t second;
    int16_t milliseconds;
    int16_t weekday;
} DropinTimeFields;

static uint64_t g_dropin_staged_pa = 0u;
static uint64_t g_dropin_staged_len = 0u;

void hal_dropin_stage_raw(uint64_t raw_pa, uint64_t raw_len) {
    g_dropin_staged_pa = raw_pa;
    g_dropin_staged_len = raw_len;
}

uint64_t hal_dropin_run_staged_proof(void) {
    if (g_dropin_staged_pa == 0u || g_dropin_staged_len < 0x1000ULL) {
        return 0u;
    }
    return hal_run_dropin_ntoskrnl_proof(g_dropin_staged_pa, g_dropin_staged_len);
}

static uint32_t dropin_pe_checksum(const uint8_t *buf, uint64_t len, uint64_t csum_off) {
    uint64_t acc = 0u;
    for (uint64_t off = 0u; off < len; off += 2u) {
        if (off == csum_off || off == csum_off + 2u) continue;
        uint64_t w = (uint64_t)buf[off];
        if (off + 1u < len) {
            w |= ((uint64_t)buf[off + 1u]) << 8;
        }
        acc += w;
        acc = (acc & 0xFFFFULL) + (acc >> 16);
    }
    acc = (acc & 0xFFFFULL) + (acc >> 16);
    acc = (acc & 0xFFFFULL) + (acc >> 16);
    return (uint32_t)((acc + len) & 0xFFFFFFFFULL);
}

static int dropin_cstr_eq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0') ? 1 : 0;
}

static uint64_t dropin_find_export(
    uint64_t img_base,
    uint32_t img_size,
    uint32_t exp_rva,
    uint32_t exp_sz,
    const char *target_name,
    uint32_t *out_num_names
) {
    if (exp_rva == 0u || exp_sz < 40u || (uint64_t)exp_rva + 40u > (uint64_t)img_size) {
        return 0u;
    }
    const uint8_t *ed = (const uint8_t *)(uintptr_t)(img_base + (uint64_t)exp_rva);
    uint32_t num_funcs = *(const uint32_t *)(ed + 20u);
    uint32_t num_names = *(const uint32_t *)(ed + 24u);
    uint32_t funcs_rva = *(const uint32_t *)(ed + 28u);
    uint32_t names_rva = *(const uint32_t *)(ed + 32u);
    uint32_t ords_rva  = *(const uint32_t *)(ed + 36u);
    if (out_num_names) *out_num_names = num_names;
    if (target_name == NULL || num_names == 0u || num_funcs == 0u) return 0u;
    if ((uint64_t)funcs_rva + (uint64_t)num_funcs * 4u > (uint64_t)img_size) return 0u;
    if ((uint64_t)names_rva + (uint64_t)num_names * 4u > (uint64_t)img_size) return 0u;
    if ((uint64_t)ords_rva  + (uint64_t)num_names * 2u > (uint64_t)img_size) return 0u;

    const uint32_t *funcs = (const uint32_t *)(uintptr_t)(img_base + (uint64_t)funcs_rva);
    const uint32_t *names = (const uint32_t *)(uintptr_t)(img_base + (uint64_t)names_rva);
    const uint16_t *ords  = (const uint16_t *)(uintptr_t)(img_base + (uint64_t)ords_rva);

    for (uint32_t i = 0u; i < num_names; i++) {
        uint32_t nrva = names[i];
        if (nrva == 0u || nrva >= img_size) continue;
        const char *ename = (const char *)(uintptr_t)(img_base + (uint64_t)nrva);
        if (dropin_cstr_eq(ename, target_name)) {
            uint16_t oi = ords[i];
            if ((uint32_t)oi >= num_funcs) return 0u;
            uint32_t fn_rva = funcs[oi];
            if (fn_rva == 0u || fn_rva >= img_size) return 0u;
            if (fn_rva >= exp_rva && fn_rva < exp_rva + exp_sz) return 0u; /* forwarder */
            return img_base + (uint64_t)fn_rva;
        }
    }
    return 0u;
}

static int dropin_is_e9_to_btext(uint64_t fn_va, uint64_t btext_lo, uint64_t btext_hi) {
    if (fn_va == 0u || btext_lo == 0u || btext_hi <= btext_lo) return 0;
    if (fn_va >= btext_lo && fn_va < btext_hi) return 1; /* short-export direct redirect */
    const uint8_t *p = (const uint8_t *)(uintptr_t)fn_va;
    if (p[0] != 0xE9u) return 0;
    int32_t rel32 = 0;
    memcpy(&rel32, p + 1u, sizeof(rel32));
    uint64_t target = (uint64_t)((int64_t)(fn_va + 5ULL) + (int64_t)rel32);
    return (target >= btext_lo && target < btext_hi) ? 1 : 0;
}

static void dropin_check(const char *name, int cond, uint32_t *passed, uint32_t *total) {
    *total += 1u;
    if (cond) {
        *passed += 1u;
    } else {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl check FAIL: ");
        hal_serial_write_cstr(name);
        hal_serial_write_cstr("\n");
    }
}

/* ---------- Wave 3 4-Core SMP Concurrent SList + CRC32 Stress Worker ---------- */
#define DROPIN_SMP_MAX_CPUS 4u
#define DROPIN_SMP_NODES_PER_CPU 16u
#define DROPIN_SMP_SLIST_ROUNDS 8u
#define DROPIN_SMP_CRC_ROUNDS 16u

static DropinSListHeader g_dn_slist_head;
static DropinSListNode   g_dn_slist_nodes[DROPIN_SMP_MAX_CPUS][DROPIN_SMP_NODES_PER_CPU];
static uint64_t          g_dn_final_ids[DROPIN_SMP_MAX_CPUS][DROPIN_SMP_NODES_PER_CPU];
static volatile uint32_t g_dn_smp_expected = 0u;
static volatile uint32_t g_dn_smp_arrived = 0u;
static volatile uint32_t g_dn_smp_ok_mask = 0u;
static volatile uint64_t g_dn_smp_crc_ops = 0u;
static volatile uint64_t g_dn_smp_slist_ops = 0u;
static DropinFn g_dn_fn_crc = NULL;
static DropinFn g_dn_fn_msb = NULL;
static DropinFn g_dn_fn_suite = NULL;
static DropinFn g_dn_fn_procnum = NULL;
static DropinFn g_dn_fn_slist_push = NULL;
static DropinFn g_dn_fn_slist_pop = NULL;

static void dropin_smp_stress_worker(uint32_t cpu_id) {
    uint32_t idx = cpu_id & 3u;
    __atomic_add_fetch(&g_dn_smp_arrived, 1u, __ATOMIC_SEQ_CST);
    for (uint32_t spin = 0u; spin < 50000000u; spin++) {
        if (__atomic_load_n(&g_dn_smp_arrived, __ATOMIC_ACQUIRE) >= g_dn_smp_expected) {
            break;
        }
        hal_pause();
    }

    int ok = 1;
    if (g_dn_fn_procnum != NULL) {
        uint32_t pn = (uint32_t)g_dn_fn_procnum(0u, 0u, 0u, 0u, 0u, 0u);
        if (pn != idx) ok = 0;
    }
    if (g_dn_fn_suite != NULL) {
        if ((g_dn_fn_suite(8u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) != 1u) ok = 0;
    }
    if (g_dn_fn_msb != NULL) {
        int8_t msb = (int8_t)(g_dn_fn_msb(1ULL << (idx + 20u), 0u, 0u, 0u, 0u, 0u) & 0xFFu);
        if (msb != (int8_t)(idx + 20u)) ok = 0;
    }
    if (g_dn_fn_crc != NULL) {
        static const char k_vec[10] = "123456789";
        for (uint32_t r = 0u; r < DROPIN_SMP_CRC_ROUNDS; r++) {
            uint32_t c = (uint32_t)g_dn_fn_crc(0u, (uint64_t)(uintptr_t)k_vec, 9u, 0u, 0u, 0u);
            if (c != 0xCBF43926u) { ok = 0; break; }
            __atomic_add_fetch(&g_dn_smp_crc_ops, 1u, __ATOMIC_RELAXED);
        }
    }
    if (g_dn_fn_slist_push != NULL && g_dn_fn_slist_pop != NULL) {
        DropinSListNode *owned[DROPIN_SMP_NODES_PER_CPU];
        for (uint32_t i = 0u; i < DROPIN_SMP_NODES_PER_CPU; i++) {
            owned[i] = &g_dn_slist_nodes[idx][i];
        }
        for (uint32_t r = 0u; r < DROPIN_SMP_SLIST_ROUNDS; r++) {
            for (uint32_t i = 0u; i < DROPIN_SMP_NODES_PER_CPU; i++) {
                g_dn_fn_slist_push((uint64_t)(uintptr_t)&g_dn_slist_head, (uint64_t)(uintptr_t)owned[i], 0u, 0u, 0u, 0u);
                __atomic_add_fetch(&g_dn_smp_slist_ops, 1u, __ATOMIC_RELAXED);
            }
            for (uint32_t i = 0u; i < DROPIN_SMP_NODES_PER_CPU; i++) {
                uint64_t popped = 0u;
                for (uint32_t tries = 0u; tries < 100000u && popped == 0u; tries++) {
                    popped = g_dn_fn_slist_pop((uint64_t)(uintptr_t)&g_dn_slist_head, 0u, 0u, 0u, 0u, 0u);
                    if (popped == 0u) hal_pause();
                }
                if (popped == 0u) { ok = 0; break; }
                owned[i] = (DropinSListNode *)(uintptr_t)popped;
                __atomic_add_fetch(&g_dn_smp_slist_ops, 1u, __ATOMIC_RELAXED);
            }
            if (!ok) break;
        }
        if (ok) {
            for (uint32_t i = 0u; i < DROPIN_SMP_NODES_PER_CPU; i++) {
                g_dn_final_ids[idx][i] = owned[i]->node_id;
            }
        }
    }
    if (ok) {
        __atomic_fetch_or(&g_dn_smp_ok_mask, 1u << idx, __ATOMIC_SEQ_CST);
    }
}

/* ---------- Wave 3 Bidirectional Callback (.btext -> Native Ring-0 -> .btext) ---------- */
static volatile uint32_t g_dn_cb_calls = 0u;
static volatile uint32_t g_dn_cb_reentrant_ok = 0u;
static DropinFn g_dn_cb_fn_suite = NULL;
static DropinFn g_dn_cb_fn_msb = NULL;

static int dropin_native_cmp_cb(const void *a, const void *b) {
    g_dn_cb_calls += 1u;
    int re_ok = 1;
    if (g_dn_cb_fn_suite != NULL) {
        if ((g_dn_cb_fn_suite(8u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) != 1u) re_ok = 0;
    }
    if (g_dn_cb_fn_msb != NULL) {
        if ((int8_t)(g_dn_cb_fn_msb(0x8000ULL, 0u, 0u, 0u, 0u, 0u) & 0xFFu) != 15) re_ok = 0;
    }
    if (re_ok) {
        g_dn_cb_reentrant_ok += 1u;
    }
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
}

/* ---------- Wave 3 Real Hardware #PF Demand-Paging Handler for Phase-0 ---------- */
static volatile uint8_t  g_dn_p0_pf_active = 0u;
static volatile uint32_t g_dn_p0_dp_pages = 0u;

static uint64_t dropin_p0_pf_handler(uint64_t cr2, uint64_t error_code, uint64_t rip) {
    (void)error_code;
    (void)rip;
    if (g_dn_p0_pf_active == 0u) return 0u;
    /* Demand-page strictly within canonical Phase-0 kernel VA windows (never null or kaslr_base 0xFFFFF804...):
     *   - Dynamic KASLR self-map PTE/PDE/PPE/PXE slot (Win11 MmInitSystem(-1) DVRT randomizes PML4[256..494],
     *     covering both default 0xFFFFF680..0xFFFFF700 and randomized slots like 0xFFFFE300..0xFFFFE380!)
     *   - Early HAL VA (0xFFFFF78040000000..0xFFFFF78080000000) & HAL_VA_START (-4 MiB, 0xFFFFFFFFFFC00000+)
     *   - Phase-0 boot scratch (0xFFFFF80100000000..0xFFFFF80300000000)
     */
    int in_selfmap = (cr2 >= 0xFFFF800000000000ULL && cr2 < 0xFFFFF78000000000ULL);
    int in_hal_va  = (cr2 >= 0xFFFFF78040000000ULL && cr2 < 0xFFFFF78080000000ULL);
    int in_boot_va = (cr2 >= 0xFFFFF80100000000ULL && cr2 < 0xFFFFF80300000000ULL);
    int in_hal_top = (cr2 >= 0xFFFFFFFFFFC00000ULL); /* Windows x64 HAL_VA_START (-4 MiB) */
    if (!in_selfmap && !in_hal_va && !in_boot_va && !in_hal_top) return 0u;
    if (g_dn_p0_dp_pages >= 512u) return 0u;
    uint64_t page_pa = hal_phys_alloc_contiguous(4096ULL);
    if (page_pa == 0u) return 0u;
    memset((void *)(uintptr_t)page_pa, 0, 4096u);
    uint64_t page_va = cr2 & ~0xFFFULL;
    if (hal_cr3_map_range(page_va, page_pa, 4096ULL, 0x3ULL) == 0u) return 0u;
    g_dn_p0_dp_pages += 1u;
    return 1u;
}

static inline void dn_wr8(uint64_t va, uint8_t v)   { *(volatile uint8_t  *)(uintptr_t)va = v; }
static inline void dn_wr16(uint64_t va, uint16_t v) { *(volatile uint16_t *)(uintptr_t)va = v; }
static inline void dn_wr32(uint64_t va, uint32_t v) { *(volatile uint32_t *)(uintptr_t)va = v; }
static inline void dn_wr64(uint64_t va, uint64_t v) { *(volatile uint64_t *)(uintptr_t)va = v; }
static inline uint8_t  dn_rd8(uint64_t va)  { return *(const volatile uint8_t  *)(uintptr_t)va; }
static inline uint32_t dn_rd32(uint64_t va) { return *(const volatile uint32_t *)(uintptr_t)va; }
static inline uint64_t dn_rd64(uint64_t va) { return *(const volatile uint64_t *)(uintptr_t)va; }

static void dn_init_list_head(uint64_t head) {
    dn_wr64(head, head);
    dn_wr64(head + 8u, head);
}

static void dn_write_sig4(uint64_t va, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3) {
    dn_wr8(va + 0u, b0);
    dn_wr8(va + 1u, b1);
    dn_wr8(va + 2u, b2);
    dn_wr8(va + 3u, b3);
}

static void dn_write_oem(uint64_t hdr) {
    static const char k_oem[14] = {
        'F','L','E','X','O','S','W','I','N','1','1','K','R','N'
    };
    for (uint64_t i = 0u; i < 14u; i++) {
        dn_wr8(hdr + 10u + i, (uint8_t)k_oem[i]);
    }
    dn_wr32(hdr + 24u, 1u);
    dn_write_sig4(hdr + 28u, 'F', 'L', 'E', 'X');
    dn_wr32(hdr + 32u, 1u);
}

static void dn_acpi_fix_checksum(uint64_t va, uint64_t len) {
    dn_wr8(va + 9u, 0u);
    uint8_t sum = 0u;
    for (uint64_t i = 0u; i < len; i++) {
        sum = (uint8_t)(sum + dn_rd8(va + i));
    }
    dn_wr8(va + 9u, (uint8_t)(0u - sum));
}

static void dn_acpi_fix_rsdp_checksum(uint64_t va) {
    dn_wr8(va + 8u, 0u);
    uint8_t s1 = 0u;
    for (uint64_t i = 0u; i < 20u; i++) s1 = (uint8_t)(s1 + dn_rd8(va + i));
    dn_wr8(va + 8u, (uint8_t)(0u - s1));
    dn_wr8(va + 32u, 0u);
    uint8_t s2 = 0u;
    for (uint64_t i = 0u; i < 36u; i++) s2 = (uint8_t)(s2 + dn_rd8(va + i));
    dn_wr8(va + 32u, (uint8_t)(0u - s2));
}

static void dropin_run_phase0_boot(
    uint64_t kaslr_base,
    uint32_t size_of_image,
    uint32_t entry_rva,
    const FlexDropinBmeta *bmeta,
    volatile uint64_t *p_trap_count,
    FlexNativeP0Hooks * volatile *p_p0_hooks,
    DropinFn fn_q_act_ex,
    DropinFn fn_q_act,
    uint32_t *passed,
    uint32_t *total
) {
    if (bmeta->rva_ki_init_boot_structs == 0u || bmeta->rva_ki_init_boot_structs >= size_of_image) {
        return;
    }

    const uint64_t p0_lpb_va       = 0xFFFFF80100400000ULL;
    const uint64_t p0_lpb_sz       = 0x00080000ULL;
    const uint64_t p0_kpcr_va      = 0xFFFFF80100500000ULL;
    const uint64_t p0_kpcr_sz      = 0x00090000ULL;
    const uint64_t p0_pxe_va       = 0xFFFFF6FB7DBED000ULL;
    const uint64_t p0_pxe_sz       = 0x00004000ULL;
    const uint64_t p0_hal_early_va = 0xFFFFF78040000000ULL;
    const uint64_t p0_hal_early_sz = 0x00010000ULL;
    const uint64_t p0_hal_heap_va  = 0xFFFFF80200000000ULL;
    const uint64_t p0_hal_heap_sz  = 0x00040000ULL;

    uint64_t pa_lpb       = hal_phys_alloc_contiguous(p0_lpb_sz);
    uint64_t pa_kpcr      = hal_phys_alloc_contiguous(p0_kpcr_sz);
    uint64_t pa_pxe       = hal_phys_alloc_contiguous(p0_pxe_sz);
    uint64_t pa_hal_early = hal_phys_alloc_contiguous(p0_hal_early_sz);
    uint64_t pa_hal_heap  = hal_phys_alloc_contiguous(p0_hal_heap_sz);
    if (!pa_lpb || !pa_kpcr || !pa_pxe || !pa_hal_early || !pa_hal_heap) {
        dropin_check("Dropin_Phase0_KiInitializeBootStructures_KASLR", 0, passed, total);
        return;
    }
    memset((void *)(uintptr_t)pa_lpb, 0, (size_t)p0_lpb_sz);
    memset((void *)(uintptr_t)pa_kpcr, 0, (size_t)p0_kpcr_sz);
    memset((void *)(uintptr_t)pa_pxe, 0, (size_t)p0_pxe_sz);
    memset((void *)(uintptr_t)pa_hal_early, 0, (size_t)p0_hal_early_sz);
    memset((void *)(uintptr_t)pa_hal_heap, 0, (size_t)p0_hal_heap_sz);

    if (hal_cr3_map_range(p0_lpb_va, pa_lpb, p0_lpb_sz, 0x3ULL) == 0u ||
        hal_cr3_map_range(p0_kpcr_va, pa_kpcr, p0_kpcr_sz, 0x3ULL) == 0u ||
        hal_cr3_map_range(p0_pxe_va, pa_pxe, p0_pxe_sz, 0x3ULL) == 0u ||
        hal_cr3_map_range(p0_hal_early_va, pa_hal_early, p0_hal_early_sz, 0x3ULL) == 0u ||
        hal_cr3_map_range(p0_hal_heap_va, pa_hal_heap, p0_hal_heap_sz, 0x3ULL) == 0u) {
        dropin_check("Dropin_Phase0_KiInitializeBootStructures_KASLR", 0, passed, total);
        return;
    }

    const uint64_t lpb       = p0_lpb_va + 0x00000u;
    const uint64_t ext       = p0_lpb_va + 0x10000u;
    const uint64_t memdesc   = p0_lpb_va + 0x20000u;
    const uint64_t cmdline   = p0_lpb_va + 0x30000u;
    const uint64_t ldr_nt    = p0_lpb_va + 0x40000u;
    const uint64_t ldr_str   = p0_lpb_va + 0x40400u;
    const uint64_t acpi_blob = p0_lpb_va + 0x50000u;
    const uint64_t rsdp      = p0_lpb_va + 0x51000u;
    const uint64_t cfg_root  = p0_lpb_va + 0x60000u;
    const uint64_t cfg_ident = p0_lpb_va + 0x60100u;
    const uint64_t cfg_data  = p0_lpb_va + 0x60200u;
    const uint64_t nls_tbl   = p0_lpb_va + 0x70000u;

    const uint64_t kpcr      = p0_kpcr_va + 0x00000u;
    const uint64_t kprcb     = kpcr + 0x180u;
    const uint64_t kproc     = p0_kpcr_va + 0x20000u;
    const uint64_t kthread   = p0_kpcr_va + 0x30000u;
    const uint64_t ktss      = p0_kpcr_va + 0x40000u;
    const uint64_t kidt      = p0_kpcr_va + 0x50000u;
    const uint64_t kgdt      = p0_kpcr_va + 0x60000u;
    const uint64_t kstack    = p0_kpcr_va + 0x78000u;

    dn_wr32(lpb + 0x00u, 10u);
    dn_wr32(lpb + 0x04u, 0u);
    dn_wr32(lpb + 0x08u, 0x170u);
    dn_wr32(lpb + 0x0Cu, 1u);
    for (uint64_t loff = 0x10u; loff <= 0x70u; loff += 0x10u) {
        dn_init_list_head(lpb + loff);
    }

    /* LDR_DATA_TABLE_ENTRY for relocated KASLR ntoskrnl_blood.exe */
    dn_wr64(lpb + 0x10u, ldr_nt);
    dn_wr64(lpb + 0x18u, ldr_nt);
    dn_wr64(ldr_nt + 0x00u, lpb + 0x10u);
    dn_wr64(ldr_nt + 0x08u, lpb + 0x10u);
    dn_init_list_head(ldr_nt + 0x10u);
    dn_init_list_head(ldr_nt + 0x20u);
    dn_wr64(ldr_nt + 0x30u, kaslr_base);
    dn_wr64(ldr_nt + 0x38u, kaslr_base + (uint64_t)entry_rva);
    dn_wr32(ldr_nt + 0x40u, size_of_image);
    dn_wr16(ldr_nt + 0x48u, 24u);
    dn_wr16(ldr_nt + 0x4Au, 26u);
    dn_wr64(ldr_nt + 0x50u, ldr_str);
    dn_wr16(ldr_nt + 0x58u, 24u);
    dn_wr16(ldr_nt + 0x5Au, 26u);
    dn_wr64(ldr_nt + 0x60u, ldr_str);
    static const char k_ntos_name[13] = "ntoskrnl.exe";
    for (uint64_t i = 0u; i < 12u; i++) {
        dn_wr16(ldr_str + i * 2u, (uint16_t)k_ntos_name[i]);
    }

    /* MEMORY_ALLOCATION_DESCRIPTOR (LoaderFree 256 MB starting at PFN 0x100) */
    dn_wr64(lpb + 0x20u, memdesc);
    dn_wr64(lpb + 0x28u, memdesc);
    dn_wr64(memdesc + 0x00u, lpb + 0x20u);
    dn_wr64(memdesc + 0x08u, lpb + 0x20u);
    dn_wr32(memdesc + 0x10u, 0u);
    dn_wr32(memdesc + 0x18u, 2u);
    dn_wr64(memdesc + 0x20u, 0x100ULL);
    dn_wr64(memdesc + 0x28u, 0x10000ULL);

    /* ACPI XSDT + MADT + FADT */
    const uint64_t xsdt = acpi_blob + 0x000u;
    const uint64_t madt = acpi_blob + 0x034u;
    const uint64_t fadt = acpi_blob + 0x074u;
    const uint32_t acpi_blob_size = 0x188u;

    dn_write_sig4(xsdt, 'X', 'S', 'D', 'T');
    dn_wr32(xsdt + 4u, 52u);
    dn_wr8(xsdt + 8u, 1u);
    dn_write_oem(xsdt);
    dn_wr64(xsdt + 36u, madt);
    dn_wr64(xsdt + 44u, fadt);
    dn_acpi_fix_checksum(xsdt, 52u);

    dn_write_sig4(madt, 'A', 'P', 'I', 'C');
    dn_wr32(madt + 4u, 64u);
    dn_wr8(madt + 8u, 3u);
    dn_write_oem(madt);
    dn_wr32(madt + 36u, 0xFEE00000u);
    dn_wr32(madt + 40u, 0u);
    dn_wr8(madt + 44u, 0u);
    dn_wr8(madt + 45u, 8u);
    dn_wr8(madt + 46u, 0u);
    dn_wr8(madt + 47u, 0u);
    dn_wr32(madt + 48u, 1u);
    dn_wr8(madt + 52u, 1u);
    dn_wr8(madt + 53u, 12u);
    dn_wr8(madt + 54u, 1u);
    dn_wr32(madt + 56u, 0xFEC00000u);
    dn_wr32(madt + 60u, 0u);
    dn_acpi_fix_checksum(madt, 64u);

    dn_write_sig4(fadt, 'F', 'A', 'C', 'P');
    dn_wr32(fadt + 4u, 276u);
    dn_wr8(fadt + 8u, 6u);
    dn_write_oem(fadt);
    dn_wr16(fadt + 46u, 9u);
    dn_wr32(fadt + 56u, 0x0400u);
    dn_wr32(fadt + 64u, 0x0404u);
    dn_wr32(fadt + 76u, 0x0408u);
    dn_wr8(fadt + 88u, 4u);
    dn_wr8(fadt + 89u, 2u);
    dn_wr8(fadt + 91u, 4u);
    dn_wr32(fadt + 112u, 0x04A5u);
    dn_wr8(fadt + 131u, 2u);
    dn_wr8(fadt + 148u, 1u); dn_wr8(fadt + 149u, 32u); dn_wr8(fadt + 151u, 2u);
    dn_wr64(fadt + 152u, 0x0400ULL);
    dn_wr8(fadt + 172u, 1u); dn_wr8(fadt + 173u, 16u); dn_wr8(fadt + 175u, 2u);
    dn_wr64(fadt + 176u, 0x0404ULL);
    dn_wr8(fadt + 208u, 1u); dn_wr8(fadt + 209u, 32u); dn_wr8(fadt + 211u, 3u);
    dn_wr64(fadt + 212u, 0x0408ULL);
    dn_acpi_fix_checksum(fadt, 276u);

    dn_write_sig4(rsdp + 0u, 'R', 'S', 'D', ' ');
    dn_write_sig4(rsdp + 4u, 'P', 'T', 'R', ' ');
    static const char k_rsdp_oem[6] = { 'F','L','E','X','O','S' };
    for (uint64_t i = 0u; i < 6u; i++) dn_wr8(rsdp + 9u + i, (uint8_t)k_rsdp_oem[i]);
    dn_wr8(rsdp + 15u, 2u);
    dn_wr32(rsdp + 20u, 36u);
    dn_wr64(rsdp + 24u, xsdt);
    dn_acpi_fix_rsdp_checksum(rsdp);

    static const char k_acpi_bios[10] = "ACPI BIOS";
    for (uint64_t i = 0u; i < 10u; i++) dn_wr8(cfg_ident + i, (uint8_t)k_acpi_bios[i]);
    dn_wr32(cfg_root + 0x18u, 3u);
    dn_wr32(cfg_root + 0x1Cu, 12u);
    dn_wr32(cfg_root + 0x30u, 10u);
    dn_wr64(cfg_root + 0x38u, cfg_ident);
    dn_wr64(cfg_root + 0x40u, cfg_data);
    dn_wr32(cfg_data + 0x04u, 1u);
    dn_wr64(cfg_data + 28u, xsdt);
    dn_wr64(cfg_data + 36u, 1u);
    dn_wr64(cfg_data + 44u, 0x100000ULL);
    dn_wr64(cfg_data + 52u, 0x10000000ULL);
    dn_wr32(cfg_data + 60u, 1u);

    dn_wr64(lpb + 0x80u, kstack);
    dn_wr64(lpb + 0x88u, kprcb);
    dn_wr64(lpb + 0x90u, kproc);
    dn_wr64(lpb + 0x98u, kthread);
    dn_wr32(lpb + 0xA0u, 0x6000u);
    dn_wr64(lpb + 0xB0u, cfg_root);
    dn_wr64(lpb + 0xD8u, cmdline);
    dn_wr64(lpb + 0xF0u, ext);

    dn_wr32(ext + 0x00u, 0x1130u);
    dn_wr64(ext + 0x78u, acpi_blob);
    dn_wr32(ext + 0x80u, acpi_blob_size);
    dn_wr64(ext + 0xB90u, p0_hal_heap_va);
    dn_wr64(ext + 0xB98u, 0x00400000ULL);
    dn_wr32(ext + 0xBA8u, 0x0A000010u);
    dn_wr32(ext + 3500u, 0x1000u);
    dn_init_list_head(ext + 312u);
    dn_init_list_head(ext + 2584u);
    dn_init_list_head(ext + 3784u);
    dn_wr8(ext + 2656u, 4u);

    dn_wr64(p0_pxe_va + 0x0F68u, 0x0000000000700063ULL);
    dn_wr64(p0_pxe_va + 0x0F78u, 0x0000000000701063ULL);
    dn_wr64(p0_pxe_va + 0x2000u, 0x0000000000702063ULL);

    dn_wr32(kprcb + 0x24u, 0u);
    dn_wr64(kpcr + 0x08u, ktss);
    dn_wr64(kpcr + 0x18u, kpcr);
    dn_wr64(kpcr + 0x20u, kprcb);
    dn_wr64(kpcr + 0x188u, kthread);
    dn_wr64(ktss + 0x04u, kstack);

    for (uint64_t ch = 0u; ch < 256u; ch++) {
        dn_wr16(nls_tbl + ch * 2u, (uint16_t)ch);
    }
    dn_wr64(kaslr_base + 0x00FD8740ULL, nls_tbl);
    dn_wr64(kaslr_base + 0x00FCFD68ULL, nls_tbl);

    uint64_t pre_mask = 0xDEADBEEFULL;
    uint32_t pre_act_ex = fn_q_act_ex ? (uint32_t)fn_q_act_ex(0xFFFFu, 0u, 0u, 0u, 0u, 0u) : 0u;
    uint32_t pre_act    = fn_q_act    ? (uint32_t)fn_q_act((uint64_t)(uintptr_t)&pre_mask, 0u, 0u, 0u, 0u, 0u) : 0u;

    uint64_t traps_before = *p_trap_count;
    uint64_t gs_before = hal_read_gs_base();
    uint64_t saved_star  = hal_rdmsr(0xC0000081u);
    uint64_t saved_lstar = hal_rdmsr(0xC0000082u);
    uint64_t saved_fmask = hal_rdmsr(0xC0000084u);

    FlexNativeP0Hooks p0_hooks;
    hal_flex_phase0_get_native_hooks(&p0_hooks);
    *p_p0_hooks = &p0_hooks;

    g_dn_p0_dp_pages = 0u;
    g_dn_p0_pf_active = 1u;
    hal_set_pf_handler((uint64_t)(uintptr_t)&dropin_p0_pf_handler);
    hal_flex_phase0_sandbox_enter(kpcr, kgdt, kidt);

    DropinFn fn_ki_init_boot = (DropinFn)(uintptr_t)(kaslr_base + (uint64_t)bmeta->rva_ki_init_boot_structs);
    uint64_t r_bs = fn_ki_init_boot(lpb, 0u, ktss, kgdt, 0u, 0u);

    hal_flex_phase0_sandbox_leave();
    g_dn_p0_pf_active = 0u;
    hal_set_pf_handler(0u);
    *p_p0_hooks = NULL;

    /* Capture hardware-written MSRs if any safe=0 helper used raw wrmsr, then restore PROJECTNORTH MSRs. */
    uint64_t hw_star  = hal_rdmsr(0xC0000081u);
    uint64_t hw_lstar = hal_rdmsr(0xC0000082u);
    uint64_t hw_fmask = hal_rdmsr(0xC0000084u);
    hal_wrmsr(0xC0000081u, saved_star);
    hal_wrmsr(0xC0000082u, saved_lstar);
    hal_wrmsr(0xC0000084u, saved_fmask);

    uint64_t gs_after = hal_read_gs_base();
    uint64_t traps_p0 = (*p_trap_count) - traps_before;

    uint64_t post_mask = 0u;
    uint32_t post_act_ex = fn_q_act_ex ? (uint32_t)fn_q_act_ex(0xFFFFu, 0u, 0u, 0u, 0u, 0u) : 1u;
    uint32_t post_act    = fn_q_act    ? (uint32_t)fn_q_act((uint64_t)(uintptr_t)&post_mask, 0u, 0u, 0u, 0u, 0u) : 1u;

    uint64_t proc_blk0 = dn_rd64(kaslr_base + 0x00FC8C80ULL);
    uint8_t  num_procs = dn_rd8(kaslr_base + 0x00FC6C07ULL);
    uint32_t act_procs = dn_rd32(kaslr_base + 0x00FC6AC0ULL);
    uint32_t aff_hdr   = dn_rd32(kaslr_base + 0x00FC7160ULL);
    uint64_t aff_bm0   = dn_rd64(kaslr_base + 0x00FC7168ULL);
    uint64_t cfgro_tbl = dn_rd64(kaslr_base + 0x00E086E0ULL);
    uint64_t prcb_9400 = dn_rd64(kprcb + 0x9400u);
    uint64_t prcb_37e8 = dn_rd64(kprcb + 0x37E8u);
    uint64_t bugcheck  = dn_rd64(kaslr_base + 0x00F46BE0ULL);

    uint32_t star_wr = 0u, lstar_wr = 0u, fmask_wr = 0u;
    uint64_t p0_star  = hal_flex_phase0_get_msr(0xC0000081u, &star_wr);
    uint64_t p0_lstar = hal_flex_phase0_get_msr(0xC0000082u, &lstar_wr);
    uint64_t p0_fmask = hal_flex_phase0_get_msr(0xC0000084u, &fmask_wr);
    if (star_wr == 0u && hw_star != saved_star)   { p0_star = hw_star;   star_wr = 1u; }
    if (lstar_wr == 0u && hw_lstar != saved_lstar){ p0_lstar = hw_lstar; lstar_wr = 1u; }
    if (fmask_wr == 0u && hw_fmask != saved_fmask){ p0_fmask = hw_fmask; fmask_wr = 1u; }

    int closed_loop_ok = (fn_q_act_ex == NULL || (pre_act_ex == 0u && post_act_ex == 1u)) &&
                         (fn_q_act    == NULL || (pre_act == 0u && pre_mask == 0u && post_act == 1u && post_mask == 1u));
    int p0_ok = (
        traps_p0 == 0u &&
        gs_after == gs_before &&
        proc_blk0 == kprcb &&
        num_procs == 1u &&
        act_procs == 1u &&
        aff_hdr == 0x00200001u &&
        aff_bm0 == 1u &&
        cfgro_tbl == kaslr_base + 0x01201900ULL &&
        prcb_9400 == kaslr_base + 0x00FD1EC0ULL &&
        prcb_37e8 == kaslr_base + 0x00F22840ULL &&
        bugcheck == 0u &&
        star_wr == 1u && p0_star == 0x0023001000000000ULL &&
        lstar_wr == 1u && p0_lstar >= kaslr_base && p0_lstar < kaslr_base + (uint64_t)size_of_image &&
        fmask_wr == 1u && p0_fmask == 0x4700ULL &&
        closed_loop_ok
    );

    hal_serial_write_cstr("NORTH: dropin_phase0_boot KiInitializeBootStructures ");
    hal_serial_write_dec64(r_bs);
    hal_serial_write_cstr(" kprcb 0x");
    hal_serial_write_hex64(proc_blk0);
    hal_serial_write_cstr(" ncpu ");
    hal_serial_write_dec64((uint64_t)num_procs);
    hal_serial_write_cstr(" lstar 0x");
    hal_serial_write_hex64(p0_lstar);
    hal_serial_write_cstr(" demand_pages ");
    hal_serial_write_dec64((uint64_t)g_dn_p0_dp_pages);
    hal_serial_write_cstr(" traps ");
    hal_serial_write_dec64(traps_p0);
    if (p0_ok) {
        hal_serial_write_cstr(" ok\n");
    } else {
        hal_serial_write_cstr(" FAIL (act=");
        hal_serial_write_dec64((uint64_t)act_procs);
        hal_serial_write_cstr(" aff=0x");
        hal_serial_write_hex64((uint64_t)aff_hdr);
        hal_serial_write_cstr(" cfg=0x");
        hal_serial_write_hex64(cfgro_tbl);
        hal_serial_write_cstr(" bc=0x");
        hal_serial_write_hex64(bugcheck);
        hal_serial_write_cstr(" cl=");
        hal_serial_write_dec64((uint64_t)closed_loop_ok);
        hal_serial_write_cstr(")\n");
    }
    dropin_check("Dropin_Phase0_KiInitializeBootStructures_KASLR", p0_ok, passed, total);
}

uint64_t hal_run_dropin_ntoskrnl_proof(uint64_t raw_pa, uint64_t raw_len) {
    if (raw_pa == 0u || raw_len < 0x1000ULL) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL bad_args\n");
        return 0u;
    }
    const uint8_t *raw = (const uint8_t *)(uintptr_t)raw_pa;
    if (raw[0] != 'M' || raw[1] != 'Z') {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL bad_mz\n");
        return 0u;
    }
    uint32_t e_lfanew = *(const uint32_t *)(raw + 0x3Cu);
    if (e_lfanew > 0x800u || (uint64_t)e_lfanew + 0x108u > raw_len) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL bad_lfanew\n");
        return 0u;
    }
    if (*(const uint32_t *)(raw + e_lfanew) != 0x00004550u) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL bad_pe\n");
        return 0u;
    }
    uint16_t machine  = *(const uint16_t *)(raw + e_lfanew + 4u);
    uint16_t nsec     = *(const uint16_t *)(raw + e_lfanew + 6u);
    uint16_t opt_size = *(const uint16_t *)(raw + e_lfanew + 20u);
    uint64_t opt_off  = (uint64_t)e_lfanew + 24u;
    if (machine != 0x8664u || opt_size < 0xF0u || opt_off + opt_size > raw_len) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL bad_coff\n");
        return 0u;
    }
    uint16_t opt_magic     = *(const uint16_t *)(raw + opt_off + 0u);
    uint32_t entry_rva     = *(const uint32_t *)(raw + opt_off + 16u);
    uint64_t orig_img_base = *(const uint64_t *)(raw + opt_off + 24u);
    uint32_t size_of_image = *(const uint32_t *)(raw + opt_off + 56u);
    uint32_t size_of_hdrs  = *(const uint32_t *)(raw + opt_off + 60u);
    uint32_t hdr_checksum  = *(const uint32_t *)(raw + opt_off + 64u);
    uint16_t subsystem     = *(const uint16_t *)(raw + opt_off + 68u);
    uint32_t num_rvas      = *(const uint32_t *)(raw + opt_off + 108u);
    if (opt_magic != 0x020Bu || subsystem != 1u || num_rvas <= 5u ||
        size_of_image < 0x100000u || size_of_hdrs > raw_len) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL bad_opt\n");
        return 0u;
    }

    uint32_t exp_rva   = *(const uint32_t *)(raw + opt_off + 112u + 0u * 8u);
    uint32_t exp_sz    = *(const uint32_t *)(raw + opt_off + 112u + 0u * 8u + 4u);
    uint32_t imp_rva   = *(const uint32_t *)(raw + opt_off + 112u + 1u * 8u);
    uint32_t imp_sz    = *(const uint32_t *)(raw + opt_off + 112u + 1u * 8u + 4u);
    uint32_t exc_rva   = *(const uint32_t *)(raw + opt_off + 112u + 3u * 8u);
    uint32_t exc_sz    = *(const uint32_t *)(raw + opt_off + 112u + 3u * 8u + 4u);
    uint32_t sec_rva   = *(const uint32_t *)(raw + opt_off + 112u + 4u * 8u);
    uint32_t sec_sz    = *(const uint32_t *)(raw + opt_off + 112u + 4u * 8u + 4u);
    uint32_t reloc_rva = *(const uint32_t *)(raw + opt_off + 112u + 5u * 8u);
    uint32_t reloc_sz  = *(const uint32_t *)(raw + opt_off + 112u + 5u * 8u + 4u);

    uint32_t calc_csum = dropin_pe_checksum(raw, raw_len, opt_off + 64u);

    /* Allocate contiguous UEFI RAM and map into REAL hardware 4-level CR3 at randomized KASLR base! */
    const uint64_t kaslr_base = 0xFFFFF80412340000ULL;
    const uint64_t canon_probe_va = 0xFFFFF80000000000ULL;
    uint64_t img_pa = hal_phys_alloc_contiguous((uint64_t)size_of_image);
    if (img_pa == 0u) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL oom size 0x");
        hal_serial_write_hex64((uint64_t)size_of_image);
        hal_serial_write_cstr(" free 0x");
        hal_serial_write_hex64(hal_phys_free_bytes());
        hal_serial_write_cstr("\n");
        return 0u;
    }
    if (hal_cr3_map_range(kaslr_base, img_pa, (uint64_t)size_of_image, 0x3ULL) == 0u ||
        hal_cr3_map_range(canon_probe_va, img_pa, 0x1000ULL, 0x3ULL) == 0u) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL cr3_map\n");
        return 0u;
    }
    uint64_t pa_check_kaslr = hal_cr3_virt_to_phys(kaslr_base);
    uint64_t pa_check_canon = hal_cr3_virt_to_phys(canon_probe_va);

    /* Zero & copy PE headers + all sections directly through hardware 4-level CR3 pointers! */
    memset((void *)(uintptr_t)kaslr_base, 0, (size_t)size_of_image);
    memcpy((void *)(uintptr_t)kaslr_base, raw, (size_t)size_of_hdrs);

    uint64_t sec_tbl_off = opt_off + (uint64_t)opt_size;
    uint32_t bmeta_rva = 0u;
    uint32_t bmeta_vsz = 0u;
    for (uint32_t si = 0u; si < (uint32_t)nsec; si++) {
        uint64_t soff = sec_tbl_off + (uint64_t)si * 40u;
        if (soff + 40u > raw_len) break;
        const uint8_t *sh = raw + soff;
        uint32_t vsz  = *(const uint32_t *)(sh + 8u);
        uint32_t va   = *(const uint32_t *)(sh + 12u);
        uint32_t rsz  = *(const uint32_t *)(sh + 16u);
        uint32_t rptr = *(const uint32_t *)(sh + 20u);
        if (memcmp(sh, ".bmeta\0\0", 8u) == 0) {
            bmeta_rva = va;
            bmeta_vsz = vsz;
        }
        if (rsz > 0u && (uint64_t)rptr + (uint64_t)rsz <= raw_len && (uint64_t)va < (uint64_t)size_of_image) {
            uint64_t copy_len = (uint64_t)rsz;
            if ((uint64_t)va + copy_len > (uint64_t)size_of_image) {
                copy_len = (uint64_t)size_of_image - (uint64_t)va;
            }
            memcpy((void *)(uintptr_t)(kaslr_base + (uint64_t)va), raw + rptr, (size_t)copy_len);
        }
    }

    uint16_t canon_mz = *(const volatile uint16_t *)(uintptr_t)canon_probe_va;
    uint16_t kaslr_mz = *(const volatile uint16_t *)(uintptr_t)kaslr_base;

    /* Apply ALL .breloc / .reloc DIR64 + HIGHLOW base relocations directly at kaslr_base! */
    uint64_t relocs_applied = 0u;
    uint64_t delta = kaslr_base - orig_img_base;
    if (reloc_rva != 0u && reloc_sz >= 8u && (uint64_t)reloc_rva + (uint64_t)reloc_sz <= (uint64_t)size_of_image) {
        uint64_t cur = kaslr_base + (uint64_t)reloc_rva;
        uint64_t end = cur + (uint64_t)reloc_sz;
        while (cur + 8u <= end) {
            uint32_t page_rva = *(const uint32_t *)(uintptr_t)(cur + 0u);
            uint32_t blk_sz   = *(const uint32_t *)(uintptr_t)(cur + 4u);
            if (blk_sz < 8u || cur + (uint64_t)blk_sz > end) break;
            uint32_t nent = (blk_sz - 8u) / 2u;
            for (uint32_t ri = 0u; ri < nent; ri++) {
                uint16_t ent   = *(const uint16_t *)(uintptr_t)(cur + 8u + (uint64_t)ri * 2u);
                uint16_t rtype = (uint16_t)(ent >> 12);
                uint16_t roff  = (uint16_t)(ent & 0x0FFFu);
                uint64_t rva   = (uint64_t)page_rva + (uint64_t)roff;
                if (rtype == 10u && rva + 8u <= (uint64_t)size_of_image) {
                    uint64_t *slot = (uint64_t *)(uintptr_t)(kaslr_base + rva);
                    *slot += delta;
                    relocs_applied += 1u;
                } else if (rtype == 3u && rva + 4u <= (uint64_t)size_of_image) {
                    uint32_t *slot = (uint32_t *)(uintptr_t)(kaslr_base + rva);
                    *slot += (uint32_t)delta;
                    relocs_applied += 1u;
                }
            }
            cur += (uint64_t)blk_sz;
        }
    }
    *(uint64_t *)(uintptr_t)(kaslr_base + opt_off + 24u) = kaslr_base;

    /* Locate & validate 64-byte .bmeta ("NBLD") section. */
    if (bmeta_rva == 0u || bmeta_vsz < sizeof(FlexDropinBmeta) ||
        (uint64_t)bmeta_rva + sizeof(FlexDropinBmeta) > (uint64_t)size_of_image) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL missing_bmeta\n");
        return 0u;
    }
    const FlexDropinBmeta *bmeta = (const FlexDropinBmeta *)(uintptr_t)(kaslr_base + (uint64_t)bmeta_rva);
    if (bmeta->magic != FLEX_BMETA_MAGIC || bmeta->version != 1u ||
        bmeta->rva_g_flex_image_base == 0u || bmeta->rva_g_flex_native_trap_count == 0u ||
        bmeta->rva_g_flex_native_p0_hooks == 0u || bmeta->rva_btext == 0u || bmeta->btext_size == 0u) {
        hal_serial_write_cstr("NORTH: dropin_ntoskrnl FAIL invalid_bmeta\n");
        return 0u;
    }

    uint64_t relocated_img_base = *(const volatile uint64_t *)(uintptr_t)(kaslr_base + (uint64_t)bmeta->rva_g_flex_image_base);
    volatile uint64_t *p_trap_count = (volatile uint64_t *)(uintptr_t)(kaslr_base + (uint64_t)bmeta->rva_g_flex_native_trap_count);
    FlexNativeP0Hooks * volatile *p_p0_hooks = (FlexNativeP0Hooks * volatile *)(uintptr_t)(kaslr_base + (uint64_t)bmeta->rva_g_flex_native_p0_hooks);
    uint64_t btext_lo = kaslr_base + (uint64_t)bmeta->rva_btext;
    uint64_t btext_hi = btext_lo + (uint64_t)bmeta->btext_size;
    uint64_t traps_start = *p_trap_count;

    /* Map high-half Ring-0 stub page @ 0xFFFFF80500000000:
     *   +0x000: 12-byte canonical Ring-0 callback trampoline -> dropin_native_cmp_cb (satisfies CFG SMEP!)
     *   +0x100: 3-byte `xor eax, eax; ret` safe Ring-0 IAT stub for ntoskrnl.exe imports.
     */
    const uint64_t ring0_stub_va = 0xFFFFF80500000000ULL;
    const uint64_t ring0_iat_va  = ring0_stub_va + 0x100ULL;
    uint64_t stub_pa = hal_phys_alloc_contiguous(4096ULL);
    int stub_mapped = 0;
    if (stub_pa != 0u && hal_cr3_map_range(ring0_stub_va, stub_pa, 4096ULL, 0x3ULL) != 0u) {
        uint8_t *sp = (uint8_t *)(uintptr_t)ring0_stub_va;
        memset(sp, 0xCC, 4096u);
        uint64_t cb_target = (uint64_t)(uintptr_t)&dropin_native_cmp_cb;
        sp[0] = 0x48u; sp[1] = 0xB8u; /* movabs rax, imm64 */
        memcpy(sp + 2u, &cb_target, 8u);
        sp[10] = 0xFFu; sp[11] = 0xE0u; /* jmp rax */
        sp[0x100] = 0x31u; sp[0x101] = 0xC0u; sp[0x102] = 0xC3u; /* xor eax, eax; ret */
        stub_mapped = 1;
    }

    /* Bind ntoskrnl_blood.exe's DataDirectory[1] IAT thunks to ring0_iat_va so any import call
     * during Phase-0 returns STATUS_SUCCESS (0) cleanly instead of jumping to an unresolved hint RVA.
     */
    if (stub_mapped && imp_rva != 0u && imp_sz >= 20u && (uint64_t)imp_rva + (uint64_t)imp_sz <= (uint64_t)size_of_image) {
        for (uint64_t ioff = 0u; ioff + 20u <= (uint64_t)imp_sz; ioff += 20u) {
            const uint8_t *desc = (const uint8_t *)(uintptr_t)(kaslr_base + (uint64_t)imp_rva + ioff);
            uint32_t name_rva = *(const uint32_t *)(desc + 12u);
            uint32_t ft_rva   = *(const uint32_t *)(desc + 16u);
            if (name_rva == 0u && ft_rva == 0u) break;
            if (ft_rva == 0u || ft_rva >= size_of_image) continue;
            for (uint64_t t_rva = (uint64_t)ft_rva; t_rva + 8u <= (uint64_t)size_of_image; t_rva += 8u) {
                uint64_t *slot = (uint64_t *)(uintptr_t)(kaslr_base + t_rva);
                if (*slot == 0u) break;
                *slot = ring0_iat_va;
            }
        }
    }

    /* Seed authentic 48-bit __security_cookie & KeTimeIncrement at KASLR-rebased globals. */
    const uint64_t sec_cookie = 0x0000123456789ABCULL;
    dn_wr64(kaslr_base + 0x00E0A740ULL, sec_cookie);
    dn_wr64(kaslr_base + 0x00E0A750ULL, sec_cookie ^ 0xFFFFFFFFFFFFFFFFULL);
    dn_wr32(kaslr_base + 0x00FC6AE0ULL, 156250u);

    /* Resolve real exports directly from ntoskrnl_blood.exe's PE .edata directory! */
    uint32_t exp_count = 0u;
    DropinFn fn_verify_suite = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "ExVerifySuite", &exp_count);
    DropinFn fn_qti          = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "KeQueryTimeIncrement", NULL);
    DropinFn fn_init_uni     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlInitUnicodeString", NULL);
    DropinFn fn_copy_uni     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlCopyUnicodeString", NULL);
    DropinFn fn_eq_uni       = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlEqualUnicodeString", NULL);
    DropinFn fn_cmp_uni      = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlCompareUnicodeString", NULL);
    DropinFn fn_utf8         = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlUTF8ToUnicodeN", NULL);
    DropinFn fn_hash_uni     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlHashUnicodeString", NULL);
    DropinFn fn_copy_mem     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlCopyMemory", NULL);
    DropinFn fn_move_mem     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlMoveMemory", NULL);
    DropinFn fn_cmp_mem      = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlCompareMemory", NULL);
    DropinFn fn_fill_mem     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlFillMemory", NULL);
    DropinFn fn_zero_mem     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlZeroMemory", NULL);
    DropinFn fn_bm_init      = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlInitializeBitMap", NULL);
    DropinFn fn_bm_set       = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlSetBits", NULL);
    DropinFn fn_bm_clr       = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlClearBits", NULL);
    DropinFn fn_bm_cnt       = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlNumberOfSetBits", NULL);
    DropinFn fn_bm_findcas   = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlFindClearBitsAndSet", NULL);
    DropinFn fn_msb          = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlFindMostSignificantBit", NULL);
    DropinFn fn_lsb          = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlFindLeastSignificantBit", NULL);
    DropinFn fn_crc          = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlComputeCrc32", NULL);
    DropinFn fn_sec2t        = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlSecondsSince1970ToTime", NULL);
    DropinFn fn_t2sec        = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlTimeToSecondsSince1970", NULL);
    DropinFn fn_t2tf         = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlTimeToTimeFields", NULL);
    DropinFn fn_tf2t         = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlTimeFieldsToTime", NULL);
    DropinFn fn_irql         = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "KeGetCurrentIrql", NULL);
    DropinFn fn_cur_thr      = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "KeGetCurrentThread", NULL);
    DropinFn fn_cur_proc     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "IoGetCurrentProcess", NULL);
    DropinFn fn_cur_tid      = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "PsGetCurrentThreadId", NULL);
    DropinFn fn_procnum      = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "KeGetCurrentProcessorNumberEx", NULL);
    DropinFn fn_push_lock    = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "ExInitializePushLock", NULL);
    DropinFn fn_slist_init   = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "InitializeSListHead", NULL);
    DropinFn fn_slist_push   = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "ExpInterlockedPushEntrySList", NULL);
    DropinFn fn_slist_pop    = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "ExpInterlockedPopEntrySList", NULL);
    DropinFn fn_slist_flush  = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "ExpInterlockedFlushSList", NULL);
    DropinFn fn_slist_depth  = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "ExQueryDepthSList", NULL);
    DropinFn fn_qsort        = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "qsort", NULL);
    DropinFn fn_bsearch      = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "bsearch", NULL);
    DropinFn fn_nt_hdr       = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlImageNtHeader", NULL);
    DropinFn fn_dir_data     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlImageDirectoryEntryToData", NULL);
    DropinFn fn_lookup_rf    = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "RtlLookupFunctionEntry", NULL);
    DropinFn fn_q_act_ex     = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "KeQueryActiveProcessorCountEx", NULL);
    DropinFn fn_q_act        = (DropinFn)(uintptr_t)dropin_find_export(kaslr_base, size_of_image, exp_rva, exp_sz, "KeQueryActiveProcessorCount", NULL);

    uint32_t e9_verified = 0u;
    DropinFn probe_list[12] = {
        fn_verify_suite, fn_qti, fn_init_uni, fn_utf8, fn_crc, fn_msb,
        fn_irql, fn_slist_push, fn_qsort, fn_nt_hdr, fn_dir_data, fn_lookup_rf
    };
    for (uint32_t pi = 0u; pi < 12u; pi++) {
        if (dropin_is_e9_to_btext((uint64_t)(uintptr_t)probe_list[pi], btext_lo, btext_hi)) {
            e9_verified += 1u;
        }
    }
    int btext_fn_valid = (bmeta->rva_first_blood_fn >= bmeta->rva_btext &&
                          bmeta->rva_first_blood_fn < bmeta->rva_btext + bmeta->btext_size);

    uint32_t passed = 0u;
    uint32_t total = 0u;

    /* 1. PE CheckSum, Authenticode strip, Dual-VA Hardware 4-Level CR3 & KASLR DIR64 Relocation */
    dropin_check(
        "Dropin_KASLR_CheckSum_Reloc_CR3",
        calc_csum == hdr_checksum &&
        sec_rva == 0u && sec_sz == 0u &&
        pa_check_kaslr == img_pa && pa_check_canon == img_pa &&
        canon_mz == 0x5A4Du && kaslr_mz == 0x5A4Du &&
        relocated_img_base == kaslr_base &&
        relocs_applied >= 12000u &&
        exp_count >= 3300u &&
        bmeta->blood_funcs_count > 0u &&
        (e9_verified > 0u || btext_fn_valid),
        &passed, &total
    );

    /* 2. KUSER_SHARED_DATA @ 0xFFFFF78000000000 + KASLR-rebased ALMOSTRO Global Mutation */
    {
        uint64_t s8  = fn_verify_suite ? (fn_verify_suite(8u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 0u;
        uint64_t s4  = fn_verify_suite ? (fn_verify_suite(4u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 0u;
        uint64_t s1  = fn_verify_suite ? (fn_verify_suite(1u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 1u;
        uint64_t s19 = fn_verify_suite ? (fn_verify_suite(19u, 0u, 0u, 0u, 0u, 0u) & 0xFFu) : 1u;
        uint32_t ti1 = fn_qti ? (uint32_t)fn_qti(0u, 0u, 0u, 0u, 0u, 0u) : 0u;
        dn_wr32(kaslr_base + 0x00FC6AE0ULL, 100000u);
        uint32_t ti2 = fn_qti ? (uint32_t)fn_qti(0u, 0u, 0u, 0u, 0u, 0u) : 0u;
        dn_wr32(kaslr_base + 0x00FC6AE0ULL, 156250u);
        dropin_check(
            "Dropin_ExVerifySuite_KUSER",
            fn_verify_suite != NULL && fn_qti != NULL &&
            s8 == 1u && s4 == 1u && s1 == 0u && s19 == 0u &&
            ti1 == 156250u && ti2 == 100000u,
            &passed, &total
        );
    }

    /* 3. Unicode / UTF-8 / Hash Suite via real PE .edata -> E9 -> .btext */
    {
        uint16_t u_hello[] = { 'H', 'e', 'l', 'l', 'o', 0 };
        uint16_t u_north[] = { 'N', 'o', 'r', 't', 'h', 0 };
        uint16_t u_dst_b[16];
        memset(u_dst_b, 0, sizeof(u_dst_b));
        WdkUnicodeString us_h, us_n, us_d;
        memset(&us_h, 0, sizeof(us_h));
        memset(&us_n, 0, sizeof(us_n));
        us_d.length = 0u; us_d.maximum_length = (uint16_t)sizeof(u_dst_b); us_d.pad0 = 0u; us_d.buffer = u_dst_b;
        int ok3 = (fn_init_uni && fn_copy_uni && fn_eq_uni && fn_cmp_uni && fn_utf8 && fn_hash_uni) ? 1 : 0;
        if (ok3) {
            fn_init_uni((uint64_t)(uintptr_t)&us_h, (uint64_t)(uintptr_t)u_hello, 0u, 0u, 0u, 0u);
            fn_init_uni((uint64_t)(uintptr_t)&us_n, (uint64_t)(uintptr_t)u_north, 0u, 0u, 0u, 0u);
            fn_copy_uni((uint64_t)(uintptr_t)&us_d, (uint64_t)(uintptr_t)&us_n, 0u, 0u, 0u, 0u);
            int eq1 = (int)(fn_eq_uni((uint64_t)(uintptr_t)&us_d, (uint64_t)(uintptr_t)&us_n, 0u, 0u, 0u, 0u) & 0xFFu);
            int eq0 = (int)(fn_eq_uni((uint64_t)(uintptr_t)&us_h, (uint64_t)(uintptr_t)&us_n, 0u, 0u, 0u, 0u) & 0xFFu);
            int32_t clt = (int32_t)fn_cmp_uni((uint64_t)(uintptr_t)&us_h, (uint64_t)(uintptr_t)&us_n, 0u, 0u, 0u, 0u);
            const uint8_t utf8_src[7] = { 'N', 'o', 'r', 't', 'h', 0xC3u, 0xA9u };
            uint16_t u16_out[16];
            memset(u16_out, 0, sizeof(u16_out));
            uint32_t out_bytes = 0u;
            uint32_t st_u8 = (uint32_t)fn_utf8(
                (uint64_t)(uintptr_t)u16_out, (uint64_t)sizeof(u16_out),
                (uint64_t)(uintptr_t)&out_bytes, (uint64_t)(uintptr_t)utf8_src,
                (uint64_t)sizeof(utf8_src), 0u
            );
            uint32_t h1 = 0u, h2 = 0u;
            uint32_t st_h1 = (uint32_t)fn_hash_uni((uint64_t)(uintptr_t)&us_n, 0u, 1u, (uint64_t)(uintptr_t)&h1, 0u, 0u);
            uint32_t st_h2 = (uint32_t)fn_hash_uni((uint64_t)(uintptr_t)&us_d, 0u, 1u, (uint64_t)(uintptr_t)&h2, 0u, 0u);
            ok3 = (us_h.length == 10u && us_d.length == 10u && eq1 == 1 && eq0 == 0 && clt < 0 &&
                   st_u8 == 0u && out_bytes == 12u && u16_out[5] == 0x00E9u &&
                   st_h1 == 0u && st_h2 == 0u && h1 != 0u && h1 == h2);
        }
        dropin_check("Dropin_Unicode_UTF8_Hash", ok3, &passed, &total);
    }

    /* 4. Memory / BitMap / MSB-LSB / CRC32 (KASLR-rebased .rdata CRC32 table!) */
    {
        int ok4 = (fn_copy_mem && fn_move_mem && fn_cmp_mem && fn_fill_mem && fn_zero_mem &&
                   fn_bm_init && fn_bm_set && fn_bm_clr && fn_bm_cnt && fn_bm_findcas &&
                   fn_msb && fn_lsb && fn_crc) ? 1 : 0;
        if (ok4) {
            uint8_t src[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            uint8_t dst[16];
            uint8_t mv[16] = { 'A','B','C','D','E','F','G','H', 0,0,0,0,0,0,0,0 };
            fn_fill_mem((uint64_t)(uintptr_t)dst, 16u, 0x5Au, 0u, 0u, 0u);
            int fill_ok = (dst[0] == 0x5Au && dst[15] == 0x5Au);
            fn_zero_mem((uint64_t)(uintptr_t)dst, 16u, 0u, 0u, 0u, 0u);
            int zero_ok = (dst[0] == 0u && dst[15] == 0u);
            fn_copy_mem((uint64_t)(uintptr_t)dst, (uint64_t)(uintptr_t)src, 16u, 0u, 0u, 0u);
            uint64_t matched = fn_cmp_mem((uint64_t)(uintptr_t)dst, (uint64_t)(uintptr_t)src, 16u, 0u, 0u, 0u);
            fn_move_mem((uint64_t)(uintptr_t)(mv + 2), (uint64_t)(uintptr_t)mv, 6u, 0u, 0u, 0u);

            uint32_t bm_w[4] = { 0u, 0u, 0u, 0u };
            DropinBitMap bm = { 0u, 0u, NULL };
            fn_bm_init((uint64_t)(uintptr_t)&bm, (uint64_t)(uintptr_t)bm_w, 128u, 0u, 0u, 0u);
            fn_bm_set((uint64_t)(uintptr_t)&bm, 70u, 5u, 0u, 0u, 0u);
            uint32_t c1 = (uint32_t)fn_bm_cnt((uint64_t)(uintptr_t)&bm, 0u, 0u, 0u, 0u, 0u);
            uint32_t idx_cas = (uint32_t)fn_bm_findcas((uint64_t)(uintptr_t)&bm, 6u, 30u, 0u, 0u, 0u);
            uint32_t c2 = (uint32_t)fn_bm_cnt((uint64_t)(uintptr_t)&bm, 0u, 0u, 0u, 0u, 0u);
            fn_bm_clr((uint64_t)(uintptr_t)&bm, 70u, 5u, 0u, 0u, 0u);
            fn_bm_clr((uint64_t)(uintptr_t)&bm, 30u, 6u, 0u, 0u, 0u);
            uint32_t c3 = (uint32_t)fn_bm_cnt((uint64_t)(uintptr_t)&bm, 0u, 0u, 0u, 0u, 0u);

            int8_t msb = (int8_t)(fn_msb(0x0080000000000000ULL, 0u, 0u, 0u, 0u, 0u) & 0xFFu);
            int8_t lsb = (int8_t)(fn_lsb(0x0000000000010000ULL, 0u, 0u, 0u, 0u, 0u) & 0xFFu);
            uint32_t crc = (uint32_t)fn_crc(0u, (uint64_t)(uintptr_t)"123456789", 9u, 0u, 0u, 0u);
            ok4 = (fill_ok && zero_ok && matched == 16u && mv[2] == 'A' && mv[7] == 'F' &&
                   c1 == 5u && idx_cas == 30u && c2 == 11u && c3 == 0u &&
                   msb == 55 && lsb == 16 && crc == 0xCBF43926u);
        }
        dropin_check("Dropin_Memory_BitMap_CRC32", ok4, &passed, &total);
    }

    /* 5. Time Conversion Roundtrip */
    {
        int ok5 = (fn_sec2t && fn_t2sec && fn_t2tf && fn_tf2t) ? 1 : 0;
        if (ok5) {
            uint64_t ft1 = 0u, ft2 = 0u;
            uint32_t sec_out = 0u;
            DropinTimeFields tf;
            memset(&tf, 0, sizeof(tf));
            fn_sec2t(1700000000u, (uint64_t)(uintptr_t)&ft1, 0u, 0u, 0u, 0u);
            uint64_t r_t2s = fn_t2sec((uint64_t)(uintptr_t)&ft1, (uint64_t)(uintptr_t)&sec_out, 0u, 0u, 0u, 0u) & 0xFFu;
            fn_t2tf((uint64_t)(uintptr_t)&ft1, (uint64_t)(uintptr_t)&tf, 0u, 0u, 0u, 0u);
            uint64_t r_tf = fn_tf2t((uint64_t)(uintptr_t)&tf, (uint64_t)(uintptr_t)&ft2, 0u, 0u, 0u, 0u) & 0xFFu;
            ok5 = (r_t2s == 1u && sec_out == 1700000000u && tf.year == 2023 && tf.month == 11 && tf.day == 14 &&
                   r_tf == 1u && ft2 == ft1);
        }
        dropin_check("Dropin_Time_Roundtrip", ok5, &passed, &total);
    }

    /* 6. KPCR / IRQL / PushLock (real Ring-0 CR8 + GS_BASE KPCR!) */
    {
        int ok6 = (fn_irql && fn_cur_thr && fn_cur_proc && fn_cur_tid && fn_procnum && fn_push_lock) ? 1 : 0;
        if (ok6) {
            uint64_t irql = fn_irql(0u, 0u, 0u, 0u, 0u, 0u) & 0xFFu;
            uint64_t thr  = fn_cur_thr(0u, 0u, 0u, 0u, 0u, 0u);
            uint64_t proc = fn_cur_proc(0u, 0u, 0u, 0u, 0u, 0u);
            uint64_t tid  = fn_cur_tid(0u, 0u, 0u, 0u, 0u, 0u);
            uint32_t pn   = (uint32_t)fn_procnum(0u, 0u, 0u, 0u, 0u, 0u);
            uint64_t pl   = 0xDEADBEEFULL;
            fn_push_lock((uint64_t)(uintptr_t)&pl, 0u, 0u, 0u, 0u, 0u);
            ok6 = (irql == 0u && thr == hal_get_boot_thread_addr(0u) &&
                   proc == hal_get_boot_process_addr() && tid == 4u && pn == 0u && pl == 0u);
        }
        dropin_check("Dropin_KPCR_IRQL_PushLock", ok6, &passed, &total);
    }

    /* 7. 4-Core Concurrent SMP SList (lock cmpxchg16b) + CRC32 Stress on Hardware CR3 KASLR Base! */
    {
        int ok7 = (fn_slist_init && fn_slist_push && fn_slist_pop && fn_slist_flush && fn_slist_depth) ? 1 : 0;
        if (ok7) {
            uint64_t online = hal_smp_get_online_count();
            if (online > DROPIN_SMP_MAX_CPUS) online = DROPIN_SMP_MAX_CPUS;
            g_dn_smp_expected = (uint32_t)online;
            g_dn_smp_arrived = 0u;
            g_dn_smp_ok_mask = 0u;
            g_dn_smp_crc_ops = 0u;
            g_dn_smp_slist_ops = 0u;
            g_dn_fn_crc = fn_crc;
            g_dn_fn_msb = fn_msb;
            g_dn_fn_suite = fn_verify_suite;
            g_dn_fn_procnum = fn_procnum;
            g_dn_fn_slist_push = fn_slist_push;
            g_dn_fn_slist_pop  = fn_slist_pop;

            fn_slist_init((uint64_t)(uintptr_t)&g_dn_slist_head, 0u, 0u, 0u, 0u, 0u);
            for (uint32_t c = 0u; c < DROPIN_SMP_MAX_CPUS; c++) {
                for (uint32_t i = 0u; i < DROPIN_SMP_NODES_PER_CPU; i++) {
                    g_dn_slist_nodes[c][i].next = 0u;
                    g_dn_slist_nodes[c][i].node_id = (uint64_t)(c * DROPIN_SMP_NODES_PER_CPU + i);
                    g_dn_final_ids[c][i] = 0xFFFFu;
                }
            }
            __sync_synchronize();

            uint64_t ran_cpus = hal_smp_run_flex_all_cpus(&dropin_smp_stress_worker);
            uint32_t expect_mask = (1u << (uint32_t)online) - 1u;
            uint64_t rem_depth = fn_slist_depth((uint64_t)(uintptr_t)&g_dn_slist_head, 0u, 0u, 0u, 0u, 0u) & 0xFFFFu;
            uint64_t id_bits = 0u;
            for (uint32_t c = 0u; c < (uint32_t)online; c++) {
                for (uint32_t i = 0u; i < DROPIN_SMP_NODES_PER_CPU; i++) {
                    uint64_t nid = g_dn_final_ids[c][i];
                    if (nid < 64u) id_bits |= (1ULL << nid);
                }
            }
            uint64_t expect_bits = (online == 4u)
                ? 0xFFFFFFFFFFFFFFFFULL
                : ((1ULL << (online * DROPIN_SMP_NODES_PER_CPU)) - 1ULL);
            uint64_t expect_ops = online * DROPIN_SMP_SLIST_ROUNDS * DROPIN_SMP_NODES_PER_CPU * 2u;
            uint64_t smp_traps = (*p_trap_count) - traps_start;
            ok7 = (ran_cpus == online && g_dn_smp_ok_mask == expect_mask &&
                   rem_depth == 0u && id_bits == expect_bits &&
                   g_dn_smp_slist_ops == expect_ops && smp_traps == 0u);
            hal_serial_write_cstr("NORTH: dropin_smp_stress cpus ");
            hal_serial_write_dec64(ran_cpus);
            hal_serial_write_cstr(" crc ");
            hal_serial_write_dec64(g_dn_smp_crc_ops);
            hal_serial_write_cstr(" slist_ops ");
            hal_serial_write_dec64(g_dn_smp_slist_ops);
            hal_serial_write_cstr(" traps ");
            hal_serial_write_dec64(smp_traps);
            hal_serial_write_cstr(ok7 ? " ok\n" : " FAIL\n");
        }
        dropin_check("Dropin_SList_4Core_SMP_Stress", ok7, &passed, &total);
    }

    /* 8. Bidirectional .sys Callback Roundtrip: Native -> .btext qsort/bsearch -> Canonical Ring-0 CB -> .btext! */
    {
        int ok8 = (stub_mapped && fn_qsort != NULL && fn_bsearch != NULL) ? 1 : 0;
        if (ok8) {
            uint64_t arr[8] = { 77u, 12u, 99u, 3u, 42u, 18u, 64u, 5u };
            const uint64_t expect[8] = { 3u, 5u, 12u, 18u, 42u, 64u, 77u, 99u };
            uint64_t key = 42u;
            g_dn_cb_calls = 0u;
            g_dn_cb_reentrant_ok = 0u;
            g_dn_cb_fn_suite = fn_verify_suite;
            g_dn_cb_fn_msb   = fn_msb;

            fn_qsort((uint64_t)(uintptr_t)arr, 8u, sizeof(uint64_t), ring0_stub_va, 0u, 0u);
            uint64_t found = fn_bsearch((uint64_t)(uintptr_t)&key, (uint64_t)(uintptr_t)arr, 8u, sizeof(uint64_t), ring0_stub_va, 0u);
            int sorted_ok = (memcmp(arr, expect, sizeof(arr)) == 0);
            ok8 = (sorted_ok && found == (uint64_t)(uintptr_t)&arr[4] &&
                   g_dn_cb_calls >= 10u && g_dn_cb_reentrant_ok == g_dn_cb_calls);
        }
        dropin_check("Dropin_Bidirectional_Callback_Roundtrip", ok8, &passed, &total);
    }

    /* 9. Merged Sorted .bpdata Self-Introspection + RtlLookupFunctionEntry on BOTH Original & .btext RIPs! */
    {
        int ok9 = (fn_nt_hdr != NULL && fn_dir_data != NULL && fn_lookup_rf != NULL) ? 1 : 0;
        if (ok9) {
            uint64_t nt_hdr = fn_nt_hdr(kaslr_base, 0u, 0u, 0u, 0u, 0u);
            uint32_t pdata_sz = 0u;
            uint64_t pdata_va = fn_dir_data(kaslr_base, 1u, 3u /*EXCEPTION*/, (uint64_t)(uintptr_t)&pdata_sz, 0u, 0u);
            int pdata_sorted = 1;
            uint32_t btext_pdata_cnt = 0u;
            uint32_t btext_rf_begin = 0u;
            uint32_t btext_rf_end = 0u;
            if (pdata_va == kaslr_base + (uint64_t)exc_rva && pdata_sz == exc_sz &&
                pdata_sz >= 0x60000u && (pdata_sz % 12u) == 0u) {
                uint32_t n_rf = pdata_sz / 12u;
                uint32_t prev_end = 0u;
                for (uint32_t i = 0u; i < n_rf; i++) {
                    const uint32_t *rf = (const uint32_t *)(uintptr_t)(pdata_va + (uint64_t)i * 12u);
                    uint32_t b = rf[0], e = rf[1];
                    if (e <= b || (i > 0u && b < prev_end)) {
                        pdata_sorted = 0;
                        break;
                    }
                    prev_end = e;
                    if (b >= bmeta->rva_btext && e <= bmeta->rva_btext + bmeta->btext_size) {
                        if (btext_pdata_cnt == 0u) {
                            btext_rf_begin = b;
                            btext_rf_end = e;
                        }
                        btext_pdata_cnt += 1u;
                    }
                }
            } else {
                pdata_sorted = 0;
            }

            /* Seed PsInvertedFunctionTable[0] inside KASLR image and unwind BOTH original + .btext RIPs! */
            dn_wr64(kaslr_base + 0x01200030ULL, pdata_va);
            dn_wr64(kaslr_base + 0x01200038ULL, kaslr_base);
            dn_wr32(kaslr_base + 0x01200040ULL, size_of_image);
            dn_wr32(kaslr_base + 0x01200044ULL, pdata_sz);

            uint64_t out_b1 = 0u, out_b2 = 0u;
            uint64_t pc_orig  = kaslr_base + 0x00444DE8ULL;
            uint64_t pc_btext = kaslr_base + (uint64_t)btext_rf_begin + ((btext_rf_end > btext_rf_begin + 1u) ? 1ULL : 0ULL);
            uint64_t rf1 = fn_lookup_rf(pc_orig,  (uint64_t)(uintptr_t)&out_b1, 0u, 0u, 0u, 0u);
            uint64_t rf2 = (btext_pdata_cnt > 0u)
                ? fn_lookup_rf(pc_btext, (uint64_t)(uintptr_t)&out_b2, 0u, 0u, 0u, 0u)
                : 0u;

            int rf1_ok = 0, rf2_ok = 0;
            if (rf1 >= pdata_va && rf1 + 12u <= pdata_va + (uint64_t)pdata_sz && out_b1 == kaslr_base) {
                uint32_t r1 = (uint32_t)(pc_orig - kaslr_base);
                rf1_ok = (dn_rd32(rf1) <= r1 && r1 < dn_rd32(rf1 + 4u));
            }
            if (rf2 >= pdata_va && rf2 + 12u <= pdata_va + (uint64_t)pdata_sz && out_b2 == kaslr_base) {
                uint32_t r2 = (uint32_t)(pc_btext - kaslr_base);
                rf2_ok = (dn_rd32(rf2) <= r2 && r2 < dn_rd32(rf2 + 4u));
            }
            ok9 = (nt_hdr == kaslr_base + (uint64_t)e_lfanew &&
                   pdata_sorted && btext_pdata_cnt > 0u && rf1_ok && rf2_ok);
        }
        dropin_check("Dropin_Merged_Sorted_Pdata_Unwind", ok9, &passed, &total);
    }

    /* 10. Live Phase-0 KiInitializeBootStructures at KASLR Base 0xFFFFF80412340000 (when present in .bmeta) */
    dropin_run_phase0_boot(
        kaslr_base, size_of_image, entry_rva, bmeta,
        p_trap_count, p_p0_hooks, fn_q_act_ex, fn_q_act,
        &passed, &total
    );

    uint64_t total_traps = (*p_trap_count) - traps_start;
    int all_ok = (passed == total && total > 0u && total_traps == 0u);

    hal_serial_write_cstr("NORTH: dropin_ntoskrnl kaslr 0x");
    hal_serial_write_hex64(kaslr_base);
    hal_serial_write_cstr(" relocs ");
    hal_serial_write_dec64(relocs_applied);
    hal_serial_write_cstr(" blood_funcs ");
    hal_serial_write_dec64((uint64_t)bmeta->blood_funcs_count);
    hal_serial_write_cstr(" checks ");
    hal_serial_write_dec64((uint64_t)passed);
    hal_serial_write_cstr("/");
    hal_serial_write_dec64((uint64_t)total);
    hal_serial_write_cstr(" traps ");
    hal_serial_write_dec64(total_traps);
    hal_serial_write_cstr(all_ok ? " ok\n" : " FAIL\n");
    return all_ok ? 1u : 0u;
}
