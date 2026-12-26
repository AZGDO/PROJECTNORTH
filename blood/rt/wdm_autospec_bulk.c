// SPDX-License-Identifier: MIT OR Apache-2.0
// Auto-generated standalone freestanding MS-x64-ABI bulk handlers from
// analysis/evidence/local/pending_export_specs.json (evidence_class: target-binary-fact).
// Strictly excludes KeBugCheck* panic paths. Zero asm, zero SSE/AVX, zero undefs.

#include <stdint.h>

typedef struct NorthAutospecEntry {
    const char *name;
    uint64_t addr;
    const char *target; /* non-NULL for forward_wrapper descriptors */
    uint8_t kind;       /* 1=forward, 2=data_global, 3=getter, 4=setter */
} NorthAutospecEntry;

static int ab_strcmp(const char *a, const char *b) {
    while (*a && *b && *a == *b) { ++a; ++b; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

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

/* Typed field getter/setter helpers (shared macro definitions). */
#define AS_DEFINE_GET(name, ret_ty, off) \
    static ret_ty as_get_##name(const uint8_t *base) { \
        return base ? *(const ret_ty *)(const void *)(base + (off)) : (ret_ty)0u; \
    }
#define AS_DEFINE_GET_PTR(name, off) \
    static uint64_t as_get_##name(const uint8_t *base) { \
        return base ? (uint64_t)(uintptr_t)(base + (off)) : 0u; \
    }
#define AS_DEFINE_SET(name, val_ty, off) \
    static void as_set_##name(uint8_t *base, val_ty val) { \
        if (base) *(val_ty *)(void *)(base + (off)) = val; \
    }

AS_DEFINE_GET(CsanRead64NoCheck, uint64_t, 0)
AS_DEFINE_GET(CsanRead8NoCheck, uint8_t, 0)
AS_DEFINE_GET(CsanReadNoCheck, uint32_t, 0)
AS_DEFINE_GET(ExAccessByte, uint8_t, 0)
AS_DEFINE_GET_PTR(PsGetJobLock, 56)
AS_DEFINE_GET(PsGetJobUIRestrictionsClass, uint32_t, 544)
AS_DEFINE_GET(PsGetProcessActiveThreadCount, uint32_t, 896)
AS_DEFINE_GET(PsGetProcessDebugPort, uint64_t, 776)
AS_DEFINE_GET(PsGetProcessDxgProcess, uint64_t, 1760)
AS_DEFINE_GET(PsGetProcessExitStatus, uint32_t, 1364)
AS_DEFINE_GET(PsGetProcessJob, uint64_t, 672)
AS_DEFINE_GET(PsGetProcessSectionBaseAddress, uint64_t, 688)
AS_DEFINE_GET(PsGetProcessSecurityPort, uint64_t, 840)
AS_DEFINE_GET(PsGetProcessWin32Process, uint64_t, 664)
AS_DEFINE_GET(PsGetThreadCreateTime, uint64_t, 1216)
AS_DEFINE_GET(PsGetThreadWin32Thread, uint64_t, 456)
AS_DEFINE_GET(SeTokenImpersonationLevel, uint32_t, 196)
AS_DEFINE_GET(SeTokenType, uint32_t, 192)

AS_DEFINE_SET(CsanWrite64NoCheck, uint64_t, 0)
AS_DEFINE_SET(CsanWrite8NoCheck, uint8_t, 0)
AS_DEFINE_SET(CsanWriteNoCheck, uint32_t, 0)
AS_DEFINE_SET(PsSetProcessDxgProcess, uint64_t, 1760)
AS_DEFINE_SET(PsSetProcessWindowStation, uint64_t, 712)

const NorthAutospecEntry g_north_autospec_bulk[] = {
    { "CcFastCopyWrite", 0u, "CcCopyWriteEx", 1u },
    { "CcFastMdlReadWait", (uint64_t)(uintptr_t)&g_as_data_CcFastMdlReadWait[0], 0, 2u },
    { "CmKeyObjectType", (uint64_t)(uintptr_t)&g_as_data_CmKeyObjectType[0], 0, 2u },
    { "CsanRead64NoCheck", (uint64_t)(uintptr_t)&as_get_CsanRead64NoCheck, 0, 3u },
    { "CsanRead8NoCheck", (uint64_t)(uintptr_t)&as_get_CsanRead8NoCheck, 0, 3u },
    { "CsanReadNoCheck", (uint64_t)(uintptr_t)&as_get_CsanReadNoCheck, 0, 3u },
    { "CsanWrite64NoCheck", (uint64_t)(uintptr_t)&as_set_CsanWrite64NoCheck, 0, 4u },
    { "CsanWrite8NoCheck", (uint64_t)(uintptr_t)&as_set_CsanWrite8NoCheck, 0, 4u },
    { "CsanWriteNoCheck", (uint64_t)(uintptr_t)&as_set_CsanWriteNoCheck, 0, 4u },
    { "ExAccessByte", (uint64_t)(uintptr_t)&as_get_ExAccessByte, 0, 3u },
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
    { "PsGetJobLock", (uint64_t)(uintptr_t)&as_get_PsGetJobLock, 0, 3u },
    { "PsGetJobUIRestrictionsClass", (uint64_t)(uintptr_t)&as_get_PsGetJobUIRestrictionsClass, 0, 3u },
    { "PsGetProcessActiveThreadCount", (uint64_t)(uintptr_t)&as_get_PsGetProcessActiveThreadCount, 0, 3u },
    { "PsGetProcessDebugPort", (uint64_t)(uintptr_t)&as_get_PsGetProcessDebugPort, 0, 3u },
    { "PsGetProcessDxgProcess", (uint64_t)(uintptr_t)&as_get_PsGetProcessDxgProcess, 0, 3u },
    { "PsGetProcessExitStatus", (uint64_t)(uintptr_t)&as_get_PsGetProcessExitStatus, 0, 3u },
    { "PsGetProcessJob", (uint64_t)(uintptr_t)&as_get_PsGetProcessJob, 0, 3u },
    { "PsGetProcessSectionBaseAddress", (uint64_t)(uintptr_t)&as_get_PsGetProcessSectionBaseAddress, 0, 3u },
    { "PsGetProcessSecurityPort", (uint64_t)(uintptr_t)&as_get_PsGetProcessSecurityPort, 0, 3u },
    { "PsGetProcessWin32Process", (uint64_t)(uintptr_t)&as_get_PsGetProcessWin32Process, 0, 3u },
    { "PsGetThreadCreateTime", (uint64_t)(uintptr_t)&as_get_PsGetThreadCreateTime, 0, 3u },
    { "PsGetThreadWin32Thread", (uint64_t)(uintptr_t)&as_get_PsGetThreadWin32Thread, 0, 3u },
    { "PsPartitionType", (uint64_t)(uintptr_t)&g_as_data_PsPartitionType[0], 0, 2u },
    { "PsReleaseProcessExitSynchronization", 0u, "ExReleaseRundownProtection", 1u },
    { "PsReleaseSiloHardReference", 0u, "ObfDereferenceObjectWithTag", 1u },
    { "PsRevertThreadToSelf", 0u, "PsImpersonateClient", 1u },
    { "PsSetProcessDxgProcess", (uint64_t)(uintptr_t)&as_set_PsSetProcessDxgProcess, 0, 4u },
    { "PsSetProcessWindowStation", (uint64_t)(uintptr_t)&as_set_PsSetProcessWindowStation, 0, 4u },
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
    { "SeTokenImpersonationLevel", (uint64_t)(uintptr_t)&as_get_SeTokenImpersonationLevel, 0, 3u },
    { "SeTokenType", (uint64_t)(uintptr_t)&as_get_SeTokenType, 0, 3u },
    { "SeUnregisterImageVerificationCallback", 0u, "ExUnregisterCallback", 1u },
    { "TmEnlistmentObjectType", (uint64_t)(uintptr_t)&g_as_data_TmEnlistmentObjectType[0], 0, 2u },
    { "TmResourceManagerObjectType", (uint64_t)(uintptr_t)&g_as_data_TmResourceManagerObjectType[0], 0, 2u },
    { "TmTransactionManagerObjectType", (uint64_t)(uintptr_t)&g_as_data_TmTransactionManagerObjectType[0], 0, 2u },
    { "WheaDeferredRecoveryService", 0u, "KeInsertQueueDpc", 1u },
    { "psMUITest", (uint64_t)(uintptr_t)&g_as_data_psMUITest[0], 0, 2u },
};

uint32_t north_autospec_bulk_count(void) {
    return 99u;
}

const NorthAutospecEntry *north_find_autospec_bulk(const char *name) {
    if (!name) return 0;
    int lo = 0;
    int hi = 98;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        int cmp = ab_strcmp(name, g_north_autospec_bulk[mid].name);
        if (cmp == 0) return &g_north_autospec_bulk[mid];
        if (cmp < 0) hi = mid - 1;
        else lo = mid + 1;
    }
    return 0;
}
