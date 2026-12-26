/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Generated data-only WDM export registration tables & thin MS-x64 init hook.
 * ZERO C logic: replaces C shim pointer tables from gen_wdm_shims.c,
 * gen_wdm_bulk{,2}.c, wdm_core_drivers.c, and wdm_wave1..11*.c.
 *
 * Entries: 1028 ptr-table + 450 gen-table (36 lazy data-getter patches),
 *          1478 unique export names (32262 B deduplicated string pool).
 */

.section .rdata,"dr"
.p2align 0
.Lwdm_str_pool:
    .asciz "ExAllocatePoolWithTag" /* +0 */
    .asciz "IoBuildDeviceIoControlRequest" /* +22 */
    .asciz "IoBuildSynchronousFsdRequest" /* +52 */
    .asciz "IoCsqInitialize" /* +81 */
    .asciz "IoCsqInsertIrp" /* +97 */
    .asciz "IoCsqRemoveNextIrp" /* +112 */
    .asciz "IoRegisterFileSystem" /* +131 */
    .asciz "IoSetStartIoAttributes" /* +152 */
    .asciz "IoStartNextPacket" /* +175 */
    .asciz "IoStartPacket" /* +193 */
    .asciz "IoUnregisterFileSystem" /* +207 */
    .asciz "IofCallDriver" /* +230 */
    .asciz "KeEnterCriticalRegion" /* +244 */
    .asciz "KeLeaveCriticalRegion" /* +266 */
    .asciz "KeLowerIrql" /* +288 */
    .asciz "KeRemoveDeviceQueue" /* +300 */
    .asciz "KeRemoveEntryDeviceQueue" /* +320 */
    .asciz "KeWaitForSingleObject" /* +345 */
    .asciz "KfRaiseIrql" /* +367 */
    .asciz "DbgBreakPoint" /* +379 */
    .asciz "DbgPrint" /* +393 */
    .asciz "DbgPrintEx" /* +402 */
    .asciz "ExFreePool" /* +413 */
    .asciz "ExGetFirmwareEnvironmentVariable" /* +424 */
    .asciz "ExGetPreviousMode" /* +457 */
    .asciz "ExSystemTimeToLocalTime" /* +475 */
    .asciz "IoGetDeviceObjectPointer" /* +499 */
    .asciz "IoRegisterDriverReinitialization" /* +524 */
    .asciz "IoWMIRegistrationControl" /* +557 */
    .asciz "KeBugCheckEx" /* +582 */
    .asciz "KeStallExecutionProcessor" /* +595 */
    .asciz "MmMapIoSpace" /* +621 */
    .asciz "MmMapIoSpaceEx" /* +634 */
    .asciz "MmUnmapIoSpace" /* +649 */
    .asciz "PoSetFixedWakeSource" /* +664 */
    .asciz "RtlGUIDFromString" /* +685 */
    .asciz "RtlIsNtDdiVersionAvailable" /* +703 */
    .asciz "RtlTimeFieldsToTime" /* +730 */
    .asciz "RtlTimeToTimeFields" /* +750 */
    .asciz "__C_specific_handler" /* +770 */
    .asciz "__chkstk" /* +791 */
    .asciz "_itoa_s" /* +800 */
    .asciz "_vsnprintf" /* +808 */
    .asciz "vsprintf" /* +819 */
    .asciz "ExAcquireFastMutexUnsafe" /* +828 */
    .asciz "ExAcquirePushLockExclusiveEx" /* +853 */
    .asciz "ExAcquirePushLockSharedEx" /* +882 */
    .asciz "ExAcquireResourceExclusiveLite" /* +908 */
    .asciz "ExAcquireResourceSharedLite" /* +939 */
    .asciz "ExAcquireSpinLockExclusive" /* +967 */
    .asciz "ExAcquireSpinLockExclusiveAtDpcLevel" /* +994 */
    .asciz "ExAcquireSpinLockShared" /* +1031 */
    .asciz "ExAcquireSpinLockSharedAtDpcLevel" /* +1055 */
    .asciz "ExAllocateFromLookasideListEx" /* +1089 */
    .asciz "ExAllocateFromNPagedLookasideList" /* +1119 */
    .asciz "ExAllocateFromPagedLookasideList" /* +1153 */
    .asciz "ExConvertPushLockExclusiveToShared" /* +1186 */
    .asciz "ExDeleteLookasideListEx" /* +1221 */
    .asciz "ExDeleteNPagedLookasideList" /* +1245 */
    .asciz "ExDeletePagedLookasideList" /* +1273 */
    .asciz "ExDeleteResourceLite" /* +1300 */
    .asciz "ExFreePool2" /* +1321 */
    .asciz "ExFreeToLookasideListEx" /* +1333 */
    .asciz "ExFreeToNPagedLookasideList" /* +1357 */
    .asciz "ExFreeToPagedLookasideList" /* +1385 */
    .asciz "ExInitializeLookasideListEx" /* +1412 */
    .asciz "ExInitializeNPagedLookasideList" /* +1440 */
    .asciz "ExInitializePagedLookasideList" /* +1472 */
    .asciz "ExInitializePushLock" /* +1503 */
    .asciz "ExInitializeResourceLite" /* +1524 */
    .asciz "ExIsResourceAcquiredExclusiveLite" /* +1549 */
    .asciz "ExIsResourceAcquiredSharedLite" /* +1583 */
    .asciz "ExReleaseFastMutexUnsafe" /* +1614 */
    .asciz "ExReleasePushLockExclusiveEx" /* +1639 */
    .asciz "ExReleasePushLockSharedEx" /* +1668 */
    .asciz "ExReleaseResourceAndLeaveCriticalRegion" /* +1694 */
    .asciz "ExReleaseResourceForThreadLite" /* +1734 */
    .asciz "ExReleaseResourceLite" /* +1765 */
    .asciz "ExReleaseSpinLockExclusive" /* +1787 */
    .asciz "ExReleaseSpinLockExclusiveFromDpcLevel" /* +1814 */
    .asciz "ExReleaseSpinLockShared" /* +1853 */
    .asciz "ExReleaseSpinLockSharedFromDpcLevel" /* +1877 */
    .asciz "ExTryToAcquireFastMutex" /* +1913 */
    .asciz "ExTryToAcquireResourceExclusiveLite" /* +1937 */
    .asciz "KeBugCheck" /* +1973 */
    .asciz "KeCancelTimer" /* +1984 */
    .asciz "KeCancelTimer2" /* +1998 */
    .asciz "KeClearEvent" /* +2013 */
    .asciz "KeInitializeDeviceQueue" /* +2026 */
    .asciz "KeInitializeDpc" /* +2050 */
    .asciz "KeInitializeMutant" /* +2066 */
    .asciz "KeInitializeMutex" /* +2085 */
    .asciz "KeInitializeQueue" /* +2103 */
    .asciz "KeInitializeSemaphore" /* +2121 */
    .asciz "KeInitializeThreadedDpc" /* +2143 */
    .asciz "KeInitializeTimer" /* +2167 */
    .asciz "KeInitializeTimer2" /* +2185 */
    .asciz "KeInitializeTimerEx" /* +2204 */
    .asciz "KeInsertByKeyDeviceQueue" /* +2224 */
    .asciz "KeInsertDeviceQueue" /* +2249 */
    .asciz "KeInsertHeadQueue" /* +2269 */
    .asciz "KeInsertQueue" /* +2287 */
    .asciz "KeInsertQueueDpc" /* +2301 */
    .asciz "KeQueryInterruptTimePrecise" /* +2318 */
    .asciz "KeQuerySystemTimePrecise" /* +2346 */
    .asciz "KeQueryUnbiasedInterruptTime" /* +2371 */
    .asciz "KeQueryUnbiasedInterruptTimePrecise" /* +2400 */
    .asciz "KeReadStateMutant" /* +2436 */
    .asciz "KeReadStateMutex" /* +2454 */
    .asciz "KeReadStateQueue" /* +2471 */
    .asciz "KeReadStateSemaphore" /* +2488 */
    .asciz "KeReadStateTimer" /* +2509 */
    .asciz "KeReleaseMutant" /* +2526 */
    .asciz "KeReleaseMutex" /* +2542 */
    .asciz "KeReleaseSemaphore" /* +2557 */
    .asciz "KeReleaseSpinLockForDpc" /* +2576 */
    .asciz "KeReleaseSpinLockFromDpcLevel" /* +2600 */
    .asciz "KeRemoveQueue" /* +2630 */
    .asciz "KeRemoveQueueDpc" /* +2644 */
    .asciz "KeRundownQueue" /* +2661 */
    .asciz "KeSetCoalescableTimer" /* +2676 */
    .asciz "KeSetImportanceDpc" /* +2698 */
    .asciz "KeSetTargetProcessorDpc" /* +2717 */
    .asciz "KeSetTimer" /* +2741 */
    .asciz "KeSetTimerEx" /* +2752 */
    .asciz "RtlAnsiStringToUnicodeString" /* +2765 */
    .asciz "RtlUnicodeStringToAnsiString" /* +2794 */
    .asciz "EtwActivityIdControl" /* +2823 */
    .asciz "EtwRegister" /* +2844 */
    .asciz "EtwSetInformation" /* +2856 */
    .asciz "EtwUnregister" /* +2874 */
    .asciz "EtwWrite" /* +2888 */
    .asciz "EtwWriteTransfer" /* +2897 */
    .asciz "IoAllocateErrorLogEntry" /* +2914 */
    .asciz "IoAttachDeviceToDeviceStack" /* +2938 */
    .asciz "IoCreateSymbolicLink" /* +2966 */
    .asciz "IoWriteErrorLogEntry" /* +2987 */
    .asciz "KeAcquireSpinLockAtDpcLevel" /* +3008 */
    .asciz "KeFlushQueuedDpcs" /* +3036 */
    .asciz "MmMapLockedPagesSpecifyCache" /* +3054 */
    .asciz "ObfDereferenceObject" /* +3083 */
    .asciz "PoRegisterPowerSettingCallback" /* +3104 */
    .asciz "PoUnregisterPowerSettingCallback" /* +3135 */
    .asciz "RtlAssert" /* +3168 */
    .asciz "RtlCheckRegistryKey" /* +3178 */
    .asciz "RtlDeleteRegistryValue" /* +3198 */
    .asciz "RtlFindLeastSignificantBit" /* +3221 */
    .asciz "RtlFindMostSignificantBit" /* +3248 */
    .asciz "RtlQueryRegistryValues" /* +3274 */
    .asciz "RtlWriteRegistryValue" /* +3297 */
    .asciz "_purecall" /* +3319 */
    .asciz "_vsnwprintf" /* +3329 */
    .asciz "ExAcquireRundownProtection" /* +3341 */
    .asciz "ExAllocateTimer" /* +3368 */
    .asciz "ExDeleteTimer" /* +3384 */
    .asciz "ExInitializeRundownProtection" /* +3398 */
    .asciz "ExReleaseRundownProtection" /* +3428 */
    .asciz "ExSetTimer" /* +3455 */
    .asciz "ExWaitForRundownProtectionRelease" /* +3466 */
    .asciz "IoAcquireRemoveLockEx" /* +3500 */
    .asciz "IoAllocateIrp" /* +3522 */
    .asciz "IoAllocateMdl" /* +3536 */
    .asciz "IoAllocateWorkItem" /* +3550 */
    .asciz "IoBuildPartialMdl" /* +3569 */
    .asciz "IoCancelIrp" /* +3587 */
    .asciz "IoDeleteSymbolicLink" /* +3599 */
    .asciz "IoDetachDevice" /* +3620 */
    .asciz "IoFreeIrp" /* +3635 */
    .asciz "IoFreeMdl" /* +3645 */
    .asciz "IoFreeWorkItem" /* +3655 */
    .asciz "IoGetAttachedDeviceReference" /* +3670 */
    .asciz "IoGetCurrentProcess" /* +3699 */
    .asciz "IoGetRelatedDeviceObject" /* +3719 */
    .asciz "IoInitializeRemoveLockEx" /* +3744 */
    .asciz "IoQueueWorkItem" /* +3769 */
    .asciz "IoQueueWorkItemEx" /* +3785 */
    .asciz "IoReleaseRemoveLockAndWaitEx" /* +3803 */
    .asciz "IoReleaseRemoveLockEx" /* +3832 */
    .asciz "KeAcquireInStackQueuedSpinLock" /* +3854 */
    .asciz "KeDelayExecutionThread" /* +3885 */
    .asciz "KeQueryPerformanceCounter" /* +3908 */
    .asciz "KeReleaseInStackQueuedSpinLock" /* +3934 */
    .asciz "KeWaitForMultipleObjects" /* +3965 */
    .asciz "MmBuildMdlForNonPagedPool" /* +3990 */
    .asciz "MmProbeAndLockPages" /* +4016 */
    .asciz "MmUnlockPages" /* +4036 */
    .asciz "MmUnmapLockedPages" /* +4050 */
    .asciz "ObOpenObjectByPointer" /* +4069 */
    .asciz "ObReferenceObjectByHandle" /* +4091 */
    .asciz "ObfReferenceObject" /* +4117 */
    .asciz "PoCallDriver" /* +4136 */
    .asciz "PoSetPowerState" /* +4149 */
    .asciz "PoStartNextPowerIrp" /* +4165 */
    .asciz "PsCreateSystemThread" /* +4185 */
    .asciz "PsGetCurrentProcess" /* +4206 */
    .asciz "PsTerminateSystemThread" /* +4226 */
    .asciz "RtlArmFeatureUsageProviderFlushNotification" /* +4250 */
    .asciz "RtlFreeAnsiString" /* +4294 */
    .asciz "RtlFreeUnicodeString" /* +4312 */
    .asciz "RtlGetDaclSecurityDescriptor" /* +4333 */
    .asciz "RtlLengthSecurityDescriptor" /* +4362 */
    .asciz "RtlNotifyFeatureUsage" /* +4390 */
    .asciz "RtlQueryFeatureConfiguration" /* +4412 */
    .asciz "RtlQueryFeatureConfigurationChangeStamp" /* +4441 */
    .asciz "RtlRecordFeatureUsage" /* +4481 */
    .asciz "RtlRegisterFeatureConfigurationChangeNotification" /* +4503 */
    .asciz "RtlRegisterFeatureUsageProvider" /* +4553 */
    .asciz "RtlStringFromGUID" /* +4585 */
    .asciz "RtlUnregisterFeatureConfigurationChangeNotification" /* +4603 */
    .asciz "RtlUnregisterFeatureUsageProvider" /* +4655 */
    .asciz "SeCaptureSubjectContext" /* +4689 */
    .asciz "SeReleaseSubjectContext" /* +4713 */
    .asciz "DbgkWerCaptureLiveKernelDump" /* +4737 */
    .asciz "ExAllocatePoolWithQuotaTag" /* +4766 */
    .asciz "ExCancelTimer" /* +4793 */
    .asciz "ExIsManufacturingModeEnabled" /* +4807 */
    .asciz "ExQueueWorkItem" /* +4836 */
    .asciz "HalDispatchTable" /* +4852 */
    .asciz "HalGetBusDataByOffset" /* +4869 */
    .asciz "IoFileObjectType" /* +4891 */
    .asciz "IoForwardIrpSynchronously" /* +4908 */
    .asciz "IoGetDeviceProperty" /* +4934 */
    .asciz "IoGetFileObjectGenericMapping" /* +4954 */
    .asciz "IoGetLowerDeviceObject" /* +4984 */
    .asciz "IoInvalidateDeviceState" /* +5007 */
    .asciz "IoOpenDeviceRegistryKey" /* +5031 */
    .asciz "IoQueryFullDriverPath" /* +5055 */
    .asciz "IoReuseIrp" /* +5077 */
    .asciz "IoSetCompletionRoutineEx" /* +5088 */
    .asciz "IoSetDevicePropertyData" /* +5113 */
    .asciz "KdRefreshDebuggerNotPresent" /* +5137 */
    .asciz "KeSetPriorityThread" /* +5165 */
    .asciz "PoRequestPowerIrp" /* +5185 */
    .asciz "RtlAnsiCharToUnicodeChar" /* +5203 */
    .asciz "RtlFindMessage" /* +5228 */
    .asciz "RtlGetProductInfo" /* +5243 */
    .asciz "RtlUnicodeToMultiByteN" /* +5261 */
    .asciz "RtlUnicodeToUTF8N" /* +5284 */
    .asciz "RtlValidSecurityDescriptor" /* +5302 */
    .asciz "RtlxAnsiStringToUnicodeSize" /* +5329 */
    .asciz "RtlxUnicodeStringToAnsiSize" /* +5357 */
    .asciz "_vsnprintf_s" /* +5385 */
    .asciz "ExUuidCreate" /* +5398 */
    .asciz "InitSafeBootMode" /* +5411 */
    .asciz "IoAllocateDriverObjectExtension" /* +5428 */
    .asciz "IoBuildAsynchronousFsdRequest" /* +5460 */
    .asciz "IoGetActivityIdIrp" /* +5490 */
    .asciz "IoGetDeviceInterfaces" /* +5509 */
    .asciz "IoGetDevicePropertyData" /* +5531 */
    .asciz "IoGetDriverObjectExtension" /* +5555 */
    .asciz "IoInvalidateDeviceRelations" /* +5582 */
    .asciz "IoOpenDeviceInterfaceRegistryKey" /* +5610 */
    .asciz "IoOpenDriverRegistryKey" /* +5643 */
    .asciz "IoRegisterDeviceInterface" /* +5667 */
    .asciz "IoRegisterPlugPlayNotification" /* +5693 */
    .asciz "IoReplaceFileObjectName" /* +5724 */
    .asciz "IoReportRootDevice" /* +5748 */
    .asciz "IoSetActivityIdIrp" /* +5767 */
    .asciz "IoSetDeviceInterfacePropertyData" /* +5786 */
    .asciz "IoSetDeviceInterfaceState" /* +5819 */
    .asciz "IoUnregisterPlugPlayNotification" /* +5845 */
    .asciz "IoWMIDeviceObjectToProviderId" /* +5878 */
    .asciz "IoWMIWriteEvent" /* +5908 */
    .asciz "KeSynchronizeExecution" /* +5924 */
    .asciz "KseQueryDeviceFlags" /* +5947 */
    .asciz "MmIsDriverVerifying" /* +5967 */
    .asciz "MmIsDriverVerifyingByAddress" /* +5987 */
    .asciz "MmMapLockedPages" /* +6016 */
    .asciz "PoDirectedDripsSetDeviceFlags" /* +6033 */
    .asciz "PoSetSystemState" /* +6063 */
    .asciz "PsGetVersion" /* +6080 */
    .asciz "PsInitialSystemProcess" /* +6093 */
    .asciz "RtlDuplicateUnicodeString" /* +6116 */
    .asciz "RtlLogUnexpectedCodepath" /* +6142 */
    .asciz "RtlQueryRegistryValuesEx" /* +6167 */
    .asciz "RtlRandomEx" /* +6192 */
    .asciz "RtlSetOwnerSecurityDescriptor" /* +6204 */
    .asciz "RtlUTF8ToUnicodeN" /* +6234 */
    .asciz "RtlVerifyVersionInfo" /* +6252 */
    .asciz "SeExports" /* +6273 */
    .asciz "SeSinglePrivilegeCheck" /* +6283 */
    .asciz "VerSetConditionMask" /* +6306 */
    .asciz "CmCallbackGetKeyObjectIDEx" /* +6326 */
    .asciz "CmCallbackReleaseKeyObjectIDEx" /* +6353 */
    .asciz "CmGetCallbackVersion" /* +6384 */
    .asciz "CmRegisterCallback" /* +6405 */
    .asciz "CmRegisterCallbackEx" /* +6424 */
    .asciz "CmRegisterMachineHiveLoadedNotification" /* +6445 */
    .asciz "CmUnRegisterCallback" /* +6485 */
    .asciz "FsRtlAllocateExtraCreateParameter" /* +6506 */
    .asciz "FsRtlAllocateExtraCreateParameterList" /* +6540 */
    .asciz "FsRtlCancellableWaitForSingleObject" /* +6578 */
    .asciz "FsRtlDissectName" /* +6614 */
    .asciz "FsRtlDoesNameContainWildCards" /* +6631 */
    .asciz "FsRtlFindExtraCreateParameter" /* +6661 */
    .asciz "FsRtlFreeExtraCreateParameter" /* +6691 */
    .asciz "FsRtlFreeExtraCreateParameterList" /* +6721 */
    .asciz "FsRtlGetEcpListFromIrp" /* +6755 */
    .asciz "FsRtlGetVirtualDiskNestingLevel" /* +6778 */
    .asciz "FsRtlInsertExtraCreateParameter" /* +6810 */
    .asciz "FsRtlIsNameInExpression" /* +6842 */
    .asciz "FsRtlIsNtstatusExpected" /* +6866 */
    .asciz "FsRtlTeardownPerStreamContexts" /* +6890 */
    .asciz "KeAcquireGuardedMutex" /* +6921 */
    .asciz "KeAreAllApcsDisabled" /* +6943 */
    .asciz "KeInitializeGuardedMutex" /* +6964 */
    .asciz "KeIsExecutingDpc" /* +6989 */
    .asciz "KeQueryHighestNodeNumber" /* +7006 */
    .asciz "KeReleaseGuardedMutex" /* +7031 */
    .asciz "KeRevertToUserGroupAffinityThread" /* +7053 */
    .asciz "MmAllocateMappingAddress" /* +7087 */
    .asciz "MmFreeMappingAddress" /* +7112 */
    .asciz "MmGetPhysicalAddress" /* +7133 */
    .asciz "MmHighestUserAddress" /* +7154 */
    .asciz "MmSizeOfMdl" /* +7175 */
    .asciz "MmUserProbeAddress" /* +7187 */
    .asciz "ObCloseHandle" /* +7206 */
    .asciz "ObGetObjectSecurity" /* +7220 */
    .asciz "ObIsKernelHandle" /* +7240 */
    .asciz "ObQueryNameString" /* +7257 */
    .asciz "ObReferenceObjectByHandleWithTag" /* +7275 */
    .asciz "ObReferenceObjectByPointer" /* +7308 */
    .asciz "ObfDereferenceObjectWithTag" /* +7335 */
    .asciz "ObfReferenceObjectWithTag" /* +7363 */
    .asciz "PsDereferenceImpersonationToken" /* +7389 */
    .asciz "PsDereferencePrimaryToken" /* +7421 */
    .asciz "PsGetCurrentProcessId" /* +7447 */
    .asciz "PsGetCurrentThreadId" /* +7469 */
    .asciz "PsGetProcessId" /* +7490 */
    .asciz "PsGetProcessSessionId" /* +7505 */
    .asciz "PsGetThreadProcess" /* +7527 */
    .asciz "PsIsThreadTerminating" /* +7546 */
    .asciz "PsReferencePrimaryToken" /* +7568 */
    .asciz "PsSetCreateProcessNotifyRoutineEx" /* +7592 */
    .asciz "SeAccessCheck" /* +7626 */
    .asciz "SeAccessCheckFromState" /* +7640 */
    .asciz "SeCaptureSecurityDescriptor" /* +7663 */
    .asciz "SeLockSubjectContext" /* +7691 */
    .asciz "SeQueryAuthenticationIdToken" /* +7712 */
    .asciz "SeQueryInformationToken" /* +7741 */
    .asciz "SeTokenIsAdmin" /* +7765 */
    .asciz "SeUnlockSubjectContext" /* +7780 */
    .asciz "EtwProviderEnabled" /* +7803 */
    .asciz "ExEventObjectType" /* +7822 */
    .asciz "ExQueryDepthSList" /* +7840 */
    .asciz "ExQueryWnfStateData" /* +7858 */
    .asciz "ExSubscribeWnfStateChange" /* +7878 */
    .asciz "ExTryAcquirePushLockExclusiveEx" /* +7904 */
    .asciz "ExUnsubscribeWnfStateChange" /* +7936 */
    .asciz "IoCreateFileSpecifyDeviceObjectHint" /* +7964 */
    .asciz "IoCreateNotificationEvent" /* +8000 */
    .asciz "IoCsqRemoveIrp" /* +8026 */
    .asciz "IoGetConfigurationInformation" /* +8041 */
    .asciz "IoGetDeviceInterfacePropertyData" /* +8071 */
    .asciz "IoGetDmaAdapter" /* +8104 */
    .asciz "IoInitializeIrp" /* +8120 */
    .asciz "IoReportTargetDeviceChangeAsynchronous" /* +8136 */
    .asciz "IoSetHardErrorOrVerifyDevice" /* +8175 */
    .asciz "IoSynchronousCallDriver" /* +8204 */
    .asciz "IoUnregisterPlugPlayNotificationEx" /* +8228 */
    .asciz "KeAcquireInStackQueuedSpinLockAtDpcLevel" /* +8263 */
    .asciz "KeGetProcessorIndexFromNumber" /* +8304 */
    .asciz "KeInvalidateAllCaches" /* +8334 */
    .asciz "KeNumberProcessors" /* +8356 */
    .asciz "KeStackAttachProcess" /* +8375 */
    .asciz "KeUnstackDetachProcess" /* +8396 */
    .asciz "MmChangeImageProtection" /* +8419 */
    .asciz "MmIsVerifierEnabled" /* +8443 */
    .asciz "PoFxPowerControl" /* +8463 */
    .asciz "PoSetPowerButtonHoldState" /* +8480 */
    .asciz "PsProcessType" /* +8506 */
    .asciz "RtlAbsoluteToSelfRelativeSD" /* +8520 */
    .asciz "RtlCheckTokenMembership" /* +8548 */
    .asciz "RtlCreateRegistryKey" /* +8572 */
    .asciz "RtlGetPersistedStateLocation" /* +8593 */
    .asciz "RtlLengthRequiredSid" /* +8622 */
    .asciz "RtlRunOnceExecuteOnce" /* +8643 */
    .asciz "RtlUpcaseUnicodeString" /* +8665 */
    .asciz "qsort" /* +8688 */
    .asciz "sprintf_s" /* +8694 */
    .asciz "vDbgPrintEx" /* +8704 */
    .asciz "vsprintf_s" /* +8716 */
    .asciz "ExAllocatePool3" /* +8727 */
    .asciz "ExCreateCallback" /* +8743 */
    .asciz "ExNotifyCallback" /* +8760 */
    .asciz "ExReInitializeRundownProtection" /* +8777 */
    .asciz "ExRegisterCallback" /* +8809 */
    .asciz "ExReleasePushLockEx" /* +8828 */
    .asciz "ExRundownCompleted" /* +8848 */
    .asciz "ExTryConvertSharedSpinLockExclusive" /* +8867 */
    .asciz "ExUnregisterCallback" /* +8903 */
    .asciz "FsRtlCurrentBatchOplock" /* +8924 */
    .asciz "FsRtlInitializeOplock" /* +8948 */
    .asciz "FsRtlIsTotalDeviceFailure" /* +8970 */
    .asciz "FsRtlMdlReadCompleteDev" /* +8996 */
    .asciz "FsRtlMdlWriteCompleteDev" /* +9020 */
    .asciz "FsRtlNormalizeNtstatus" /* +9045 */
    .asciz "FsRtlNotifyInitializeSync" /* +9068 */
    .asciz "FsRtlNotifyUninitializeSync" /* +9094 */
    .asciz "FsRtlOplockIsFastIoPossible" /* +9122 */
    .asciz "FsRtlUninitializeOplock" /* +9150 */
    .asciz "IoDeviceObjectType" /* +9174 */
    .asciz "IoGetDeviceAttachmentBaseRef" /* +9193 */
    .asciz "IoGetDeviceInterfaceAlias" /* +9222 */
    .asciz "IoGetIoPriorityHint" /* +9248 */
    .asciz "IoGetRequestorProcess" /* +9268 */
    .asciz "IoGetRequestorProcessId" /* +9290 */
    .asciz "IoGetStackLimits" /* +9314 */
    .asciz "IoGetTopLevelIrp" /* +9331 */
    .asciz "IoInitializeWorkItem" /* +9348 */
    .asciz "IoIsWdmVersionAvailable" /* +9369 */
    .asciz "IoSetTopLevelIrp" /* +9393 */
    .asciz "IoSizeofWorkItem" /* +9410 */
    .asciz "IoUninitializeWorkItem" /* +9427 */
    .asciz "KeExpandKernelStackAndCallout" /* +9450 */
    .asciz "KeExpandKernelStackAndCalloutEx" /* +9480 */
    .asciz "KeFlushIoBuffers" /* +9512 */
    .asciz "KeGetCurrentNodeNumber" /* +9529 */
    .asciz "KeGetProcessorNumberFromIndex" /* +9552 */
    .asciz "KeGetRecommendedSharedDataAlignment" /* +9582 */
    .asciz "KeReleaseInStackQueuedSpinLockFromDpcLevel" /* +9618 */
    .asciz "KeTestSpinLock" /* +9661 */
    .asciz "MmBadPointer" /* +9676 */
    .asciz "MmIsNonPagedSystemAddressValid" /* +9689 */
    .asciz "MmIsThisAnNtAsSystem" /* +9720 */
    .asciz "MmQuerySystemSize" /* +9741 */
    .asciz "MmSystemRangeStart" /* +9759 */
    .asciz "RtlCaptureStackBackTrace" /* +9778 */
    .asciz "RtlCreateUnicodeString" /* +9803 */
    .asciz "RtlGetGroupSecurityDescriptor" /* +9826 */
    .asciz "RtlGetOwnerSecurityDescriptor" /* +9856 */
    .asciz "RtlGetSaclSecurityDescriptor" /* +9886 */
    .asciz "RtlInitializeGenericTableAvl" /* +9915 */
    .asciz "RtlIsStateSeparationEnabled" /* +9944 */
    .asciz "RtlMapGenericMask" /* +9972 */
    .asciz "SeAppendPrivileges" /* +9990 */
    .asciz "SeFreePrivileges" /* +10009 */
    .asciz "SePrivilegeCheck" /* +10026 */
    .asciz "SeTokenObjectType" /* +10043 */
    .asciz "TmTransactionObjectType" /* +10061 */
    .asciz "_snwprintf" /* +10085 */
    .asciz "swprintf_s" /* +10096 */
    .asciz "ExAcquireRundownProtectionCacheAware" /* +10107 */
    .asciz "ExAllocateCacheAwareRundownProtection" /* +10144 */
    .asciz "ExFreeCacheAwareRundownProtection" /* +10182 */
    .asciz "ExInitializeRundownProtectionCacheAware" /* +10216 */
    .asciz "ExIsSoftBoot" /* +10256 */
    .asciz "ExReInitializeRundownProtectionCacheAware" /* +10269 */
    .asciz "ExReleaseRundownProtectionCacheAware" /* +10311 */
    .asciz "ExSizeOfRundownProtectionCacheAware" /* +10348 */
    .asciz "ExWaitForRundownProtectionReleaseCacheAware" /* +10384 */
    .asciz "FsRtlIsSystemPagingFile" /* +10428 */
    .asciz "FsRtlLegalAnsiCharacterArray" /* +10452 */
    .asciz "IoAcquireVpbSpinLock" /* +10481 */
    .asciz "IoAdjustStackSizeForRedirection" /* +10502 */
    .asciz "IoCreateArcName" /* +10534 */
    .asciz "IoCreateFile" /* +10550 */
    .asciz "IoCreateSymbolicLink2" /* +10563 */
    .asciz "IoGetBootDiskInformationLite" /* +10585 */
    .asciz "IoGetGenericIrpExtension" /* +10614 */
    .asciz "IoIsActivityTracingEnabled" /* +10639 */
    .asciz "IoMakeAssociatedIrp" /* +10666 */
    .asciz "IoPropagateIrpExtensionEx" /* +10686 */
    .asciz "IoRegisterBootDriverReinitialization" /* +10712 */
    .asciz "IoRegisterLastChanceShutdownNotification" /* +10749 */
    .asciz "IoRegisterShutdownNotification" /* +10790 */
    .asciz "IoReleaseVpbSpinLock" /* +10821 */
    .asciz "IoReportDetectedDevice" /* +10842 */
    .asciz "IoSetGenericIrpExtension" /* +10865 */
    .asciz "IoSetMasterIrpStatus" /* +10890 */
    .asciz "IoSetThreadHardErrorMode" /* +10911 */
    .asciz "IoUnregisterShutdownNotification" /* +10936 */
    .asciz "IoVolumeDeviceToDosName" /* +10969 */
    .asciz "KdDebuggerNotPresent" /* +10993 */
    .asciz "MmResetDriverPaging" /* +11014 */
    .asciz "ObDereferenceObjectDeferDelete" /* +11034 */
    .asciz "ObIsDosDeviceLocallyMapped" /* +11065 */
    .asciz "ObReferenceObjectSafe" /* +11092 */
    .asciz "PoEnergyEstimationEnabled" /* +11114 */
    .asciz "PoQueryWatchdogTime" /* +11140 */
    .asciz "PsAllocSiloContextSlot" /* +11160 */
    .asciz "PsAttachSiloToCurrentThread" /* +11183 */
    .asciz "PsCreateSiloContext" /* +11211 */
    .asciz "PsDereferenceSiloContext" /* +11231 */
    .asciz "PsDetachSiloFromCurrentThread" /* +11256 */
    .asciz "PsFreeSiloContextSlot" /* +11286 */
    .asciz "PsGetHostSilo" /* +11308 */
    .asciz "PsGetJobSilo" /* +11322 */
    .asciz "PsGetThreadHardErrorsAreDisabled" /* +11335 */
    .asciz "PsInsertPermanentSiloContext" /* +11368 */
    .asciz "PsIsHostSilo" /* +11397 */
    .asciz "PsJobType" /* +11410 */
    .asciz "PsSetThreadHardErrorsAreDisabled" /* +11420 */
    .asciz "PsUpdateComponentPower" /* +11453 */
    .asciz "RtlAddProcessTrustLabelAce" /* +11476 */
    .asciz "RtlCheckPortableOperatingSystem" /* +11503 */
    .asciz "RtlComputeCrc32" /* +11535 */
    .asciz "RtlCreateSystemVolumeInformationFolder" /* +11551 */
    .asciz "RtlDeleteElementGenericTableAvl" /* +11590 */
    .asciz "RtlInsertElementGenericTableAvl" /* +11622 */
    .asciz "RtlLookupElementGenericTableAvl" /* +11654 */
    .asciz "RtlSetGroupSecurityDescriptor" /* +11686 */
    .asciz "RtlSetSaclSecurityDescriptor" /* +11716 */
    .asciz "_itow_s" /* +11745 */
    .asciz "ExTryConvertPushLockSharedToExclusiveEx" /* +11753 */
    .asciz "IoGetIoAttributionHandle" /* +11793 */
    .asciz "IoPropagateActivityIdToThread" /* +11818 */
    .asciz "IoReadPartitionTableEx" /* +11848 */
    .asciz "IoRecordIoAttribution" /* +11871 */
    .asciz "IoRegisterPriorityCallback" /* +11893 */
    .asciz "IoUnregisterPriorityCallback" /* +11920 */
    .asciz "MmCopyVirtualMemory" /* +11949 */
    .asciz "NtDuplicateObject" /* +11969 */
    .asciz "NtFreeVirtualMemory" /* +11987 */
    .asciz "ObLogSecurityDescriptor" /* +12007 */
    .asciz "PcwAddInstance" /* +12031 */
    .asciz "PsChargeProcessPagedPoolQuota" /* +12046 */
    .asciz "PsGetPermanentSiloContext" /* +12076 */
    .asciz "PsGetSiloMonitorContextSlot" /* +12102 */
    .asciz "PsRegisterSiloMonitor" /* +12130 */
    .asciz "PsReturnProcessPagedPoolQuota" /* +12152 */
    .asciz "PsSetCreateProcessNotifyRoutineEx2" /* +12182 */
    .asciz "PsStartSiloMonitor" /* +12217 */
    .asciz "PsUnregisterSiloMonitor" /* +12236 */
    .asciz "RtlConvertSidToUnicodeString" /* +12260 */
    .asciz "RtlFindUnicodePrefix" /* +12289 */
    .asciz "RtlGetAppContainerParent" /* +12310 */
    .asciz "RtlGetAppContainerSidType" /* +12335 */
    .asciz "RtlInitializeUnicodePrefix" /* +12361 */
    .asciz "RtlInsertUnicodePrefix" /* +12388 */
    .asciz "RtlMapSecurityErrorToNtStatus" /* +12411 */
    .asciz "RtlRemoveUnicodePrefix" /* +12441 */
    .asciz "SeAssignSecurity" /* +12464 */
    .asciz "SeCreateAccessState" /* +12481 */
    .asciz "SeCreateClientSecurity" /* +12501 */
    .asciz "SeDeleteAccessState" /* +12524 */
    .asciz "SeDeleteClientSecurity" /* +12544 */
    .asciz "SeOpenObjectAuditAlarm" /* +12567 */
    .asciz "SeQuerySecurityDescriptorInfo" /* +12590 */
    .asciz "SeSetSecurityDescriptorInfo" /* +12620 */
    .asciz "SeSetSessionIdTokenWithLinked" /* +12648 */
    .asciz "EmClientQueryRuleState" /* +12678 */
    .asciz "EtwEventEnabled" /* +12701 */
    .asciz "EtwTelemetryCoverageReport" /* +12717 */
    .asciz "EtwWriteEx" /* +12744 */
    .asciz "EtwWriteString" /* +12755 */
    .asciz "ExAcquireRundownProtectionEx" /* +12770 */
    .asciz "ExAcquireSharedStarveExclusive" /* +12799 */
    .asciz "ExAcquireSharedWaitForExclusive" /* +12830 */
    .asciz "ExAllocatePool" /* +12862 */
    .asciz "ExAllocatePoolWithQuota" /* +12877 */
    .asciz "ExAllocatePoolWithTagPriority" /* +12901 */
    .asciz "ExDisableResourceBoostLite" /* +12931 */
    .asciz "ExEnterCriticalRegionAndAcquireResourceExclusive" /* +12958 */
    .asciz "ExEnterCriticalRegionAndAcquireResourceShared" /* +13007 */
    .asciz "ExFlushLookasideListEx" /* +13053 */
    .asciz "ExGetExclusiveWaiterCount" /* +13076 */
    .asciz "ExGetSharedWaiterCount" /* +13102 */
    .asciz "ExGetSystemFirmwareTable" /* +13125 */
    .asciz "ExQueryTimerResolution" /* +13150 */
    .asciz "ExRaiseAccessViolation" /* +13173 */
    .asciz "ExRaiseDatatypeMisalignment" /* +13196 */
    .asciz "ExRaiseStatus" /* +13224 */
    .asciz "ExRegisterExtension" /* +13238 */
    .asciz "ExReleaseRundownProtectionEx" /* +13258 */
    .asciz "ExRundownCompletedCacheAware" /* +13287 */
    .asciz "ExSetFirmwareEnvironmentVariable" /* +13316 */
    .asciz "ExSetResourceOwnerPointer" /* +13349 */
    .asciz "ExSetResourceOwnerPointerEx" /* +13375 */
    .asciz "ExSetTimerResolution" /* +13403 */
    .asciz "ExTryQueueWorkItem" /* +13424 */
    .asciz "ExUnregisterExtension" /* +13443 */
    .asciz "FsRtlQueryMaximumVirtualDiskNestingLevel" /* +13465 */
    .asciz "FsRtlValidateReparsePointBuffer" /* +13506 */
    .asciz "HalPrivateDispatchTable" /* +13538 */
    .asciz "HalSetBusDataByOffset" /* +13562 */
    .asciz "HalTranslateBusAddress" /* +13584 */
    .asciz "InbvCheckDisplayOwnership" /* +13607 */
    .asciz "InbvEnableBootDriver" /* +13633 */
    .asciz "InbvNotifyDisplayOwnershipLost" /* +13654 */
    .asciz "InbvSetTextColor" /* +13685 */
    .asciz "IoClearActivityIdThread" /* +13702 */
    .asciz "IoConnectInterrupt" /* +13726 */
    .asciz "IoCreateUnprotectedSymbolicLink" /* +13745 */
    .asciz "IoCsqInitializeEx" /* +13777 */
    .asciz "IoCsqInsertIrpEx" /* +13795 */
    .asciz "IoDecrementKeepAliveCount" /* +13812 */
    .asciz "IoDisconnectInterrupt" /* +13838 */
    .asciz "IoEnumerateDeviceObjectList" /* +13860 */
    .asciz "IoFreeErrorLogEntry" /* +13888 */
    .asciz "IoGetActivityIdThread" /* +13908 */
    .asciz "IoGetAffinityInterrupt" /* +13930 */
    .asciz "IoGetAttachedDevice" /* +13953 */
    .asciz "IoGetDeviceToVerify" /* +13973 */
    .asciz "IoGetInitiatorProcess" /* +13993 */
    .asciz "IoGetPagingIoPriority" /* +14015 */
    .asciz "IoIncrementKeepAliveCount" /* +14037 */
    .asciz "IoInitializeTimer" /* +14063 */
    .asciz "IoIsFileObjectIgnoringSharing" /* +14081 */
    .asciz "IoIsInitiator32bitProcess" /* +14111 */
    .asciz "IoIsOperationSynchronous" /* +14137 */
    .asciz "IoIsSystemThread" /* +14162 */
    .asciz "IoQueryDeviceDescription" /* +14179 */
    .asciz "IoRaiseInformationalHardError" /* +14204 */
    .asciz "IoReadOperationCount" /* +14234 */
    .asciz "IoReadTransferCount" /* +14255 */
    .asciz "IoReportResourceUsage" /* +14275 */
    .asciz "IoSetActivityIdThread" /* +14297 */
    .asciz "IoSetDeviceToVerify" /* +14319 */
    .asciz "IoStartTimer" /* +14339 */
    .asciz "IoSteerInterrupt" /* +14352 */
    .asciz "IoStopTimer" /* +14369 */
    .asciz "IoThreadToProcess" /* +14381 */
    .asciz "IoValidateDeviceIoControlAccess" /* +14399 */
    .asciz "IoWMIExecuteMethod" /* +14431 */
    .asciz "IoWMIOpenBlock" /* +14450 */
    .asciz "IoWMIQueryAllData" /* +14465 */
    .asciz "IoWMISetNotificationCallback" /* +14483 */
    .asciz "IoWithinStackLimits" /* +14512 */
    .asciz "IoWriteOperationCount" /* +14532 */
    .asciz "IoWriteTransferCount" /* +14554 */
    .asciz "KdComPortInUse" /* +14575 */
    .asciz "KdDebuggerEnabled" /* +14590 */
    .asciz "KdPollBreakIn" /* +14608 */
    .asciz "KeAcquireGuardedMutexUnsafe" /* +14622 */
    .asciz "KeAlertThread" /* +14650 */
    .asciz "KeAreApcsDisabled" /* +14664 */
    .asciz "KeConvertAuxiliaryCounterToPerformanceCounter" /* +14682 */
    .asciz "KeConvertPerformanceCounterToAuxiliaryCounter" /* +14728 */
    .asciz "KeDeregisterBugCheckCallback" /* +14774 */
    .asciz "KeDeregisterBugCheckReasonCallback" /* +14803 */
    .asciz "KeFreeCalloutStack" /* +14838 */
    .asciz "KeInitializeApc" /* +14857 */
    .asciz "KeInsertQueueApc" /* +14873 */
    .asciz "KePulseEvent" /* +14890 */
    .asciz "KeQueryDpcWatchdogInformation" /* +14903 */
    .asciz "KeQueryGroupAffinity" /* +14933 */
    .asciz "KeQueryNodeActiveAffinity" /* +14954 */
    .asciz "KeQueryPriorityThread" /* +14980 */
    .asciz "KeQueryRuntimeThread" /* +15002 */
    .asciz "KeQueryTotalCycleTimeThread" /* +15023 */
    .asciz "KeRegisterBugCheckCallback" /* +15051 */
    .asciz "KeRegisterBugCheckReasonCallback" /* +15078 */
    .asciz "KeReleaseGuardedMutexUnsafe" /* +15111 */
    .asciz "KeRestoreExtendedProcessorState" /* +15139 */
    .asciz "KeRevertToUserAffinityThreadEx" /* +15171 */
    .asciz "KeSaveExtendedProcessorState" /* +15202 */
    .asciz "KeSetActualBasePriorityThread" /* +15231 */
    .asciz "KeSetBasePriorityThread" /* +15261 */
    .asciz "KeSetSystemAffinityThreadEx" /* +15285 */
    .asciz "KeSetSystemGroupAffinityThread" /* +15313 */
    .asciz "KeSetTargetProcessorDpcEx" /* +15344 */
    .asciz "KeShouldYieldProcessor" /* +15370 */
    .asciz "KeTryToAcquireInStackQueuedSpinLockAtDpcLevel" /* +15393 */
    .asciz "KeTryToAcquireSpinLockAtDpcLevel" /* +15439 */
    .asciz "KiBugCheckData" /* +15472 */
    .asciz "MmAddPhysicalMemory" /* +15487 */
    .asciz "MmAllocateContiguousMemory" /* +15507 */
    .asciz "MmAllocateContiguousMemorySpecifyCache" /* +15534 */
    .asciz "MmAllocateContiguousNodeMemory" /* +15573 */
    .asciz "MmAllocateNodePagesForMdlEx" /* +15604 */
    .asciz "MmAllocateNonCachedMemory" /* +15632 */
    .asciz "MmAllocatePagesForMdl" /* +15658 */
    .asciz "MmAllocatePagesForMdlEx" /* +15680 */
    .asciz "MmAreMdlPagesCached" /* +15704 */
    .asciz "MmCreateMdl" /* +15724 */
    .asciz "MmFlushImageSection" /* +15736 */
    .asciz "MmFreeContiguousMemory" /* +15756 */
    .asciz "MmFreeContiguousMemorySpecifyCache" /* +15779 */
    .asciz "MmFreeNonCachedMemory" /* +15814 */
    .asciz "MmFreePagesFromMdl" /* +15836 */
    .asciz "MmFreePagesFromMdlEx" /* +15855 */
    .asciz "MmGetPhysicalMemoryRanges" /* +15876 */
    .asciz "MmGetVirtualForPhysical" /* +15902 */
    .asciz "MmIsRecursiveIoFault" /* +15926 */
    .asciz "MmLockPagableSectionByHandle" /* +15947 */
    .asciz "MmMapLockedPagesWithReservedMapping" /* +15976 */
    .asciz "MmMapMdl" /* +16012 */
    .asciz "MmMapMemoryDumpMdl" /* +16021 */
    .asciz "MmProtectMdlSystemAddress" /* +16040 */
    .asciz "MmRemovePhysicalMemory" /* +16066 */
    .asciz "MmUnmapReservedMapping" /* +16089 */
    .asciz "NlsMbCodePageTag" /* +16112 */
    .asciz "NlsMbOemCodePageTag" /* +16129 */
    .asciz "NlsOemLeadByteInfo" /* +16149 */
    .asciz "NtBuildNumber" /* +16168 */
    .asciz "NtClose" /* +16182 */
    .asciz "NtCreateFile" /* +16190 */
    .asciz "NtQueryInformationFile" /* +16203 */
    .asciz "NtWaitForSingleObject" /* +16226 */
    .asciz "ObDereferenceSecurityDescriptor" /* +16248 */
    .asciz "ObDuplicateObject" /* +16280 */
    .asciz "ObReferenceSecurityDescriptor" /* +16298 */
    .asciz "ObReleaseObjectSecurity" /* +16328 */
    .asciz "PcwCloseInstance" /* +16352 */
    .asciz "PcwCreateInstance" /* +16369 */
    .asciz "PcwRegister" /* +16387 */
    .asciz "PcwUnregister" /* +16399 */
    .asciz "PoClearPowerRequest" /* +16413 */
    .asciz "PoCreatePowerRequest" /* +16433 */
    .asciz "PoDeletePowerRequest" /* +16454 */
    .asciz "PoFxNotifySurprisePowerOn" /* +16475 */
    .asciz "PoRegisterDeviceForIdleDetection" /* +16501 */
    .asciz "PoRegisterSystemState" /* +16534 */
    .asciz "PoSetDeviceBusyEx" /* +16556 */
    .asciz "PoSetPowerRequest" /* +16574 */
    .asciz "PoSetSystemWakeDevice" /* +16592 */
    .asciz "PoUnregisterSystemState" /* +16614 */
    .asciz "PsChargeProcessPoolQuota" /* +16638 */
    .asciz "PsGetCurrentProcessSessionId" /* +16663 */
    .asciz "PsGetCurrentSilo" /* +16692 */
    .asciz "PsGetProcessCreateTimeQuadPart" /* +16709 */
    .asciz "PsGetProcessImageFileName" /* +16740 */
    .asciz "PsGetProcessInheritedFromUniqueProcessId" /* +16766 */
    .asciz "PsGetProcessSequenceNumber" /* +16807 */
    .asciz "PsGetProcessWin32WindowStation" /* +16834 */
    .asciz "PsGetSiloContainerId" /* +16865 */
    .asciz "PsGetSiloIdentifier" /* +16886 */
    .asciz "PsGetThreadId" /* +16906 */
    .asciz "PsGetThreadProcessId" /* +16920 */
    .asciz "PsGetThreadSessionId" /* +16941 */
    .asciz "PsIsProtectedProcess" /* +16962 */
    .asciz "PsIsSystemProcess" /* +16983 */
    .asciz "PsLookupProcessByProcessId" /* +17001 */
    .asciz "PsLookupThreadByThreadId" /* +17028 */
    .asciz "PsReferenceImpersonationToken" /* +17053 */
    .asciz "PsReturnPoolQuota" /* +17083 */
    .asciz "PsSetCreateProcessNotifyRoutine" /* +17101 */
    .asciz "PsThreadType" /* +17133 */
    .asciz "RtlAddAccessAllowedAceEx" /* +17146 */
    .asciz "RtlAddMandatoryAce" /* +17171 */
    .asciz "RtlAreAllAccessesGranted" /* +17190 */
    .asciz "RtlAreAnyAccessesGranted" /* +17215 */
    .asciz "RtlAvlInsertNodeEx" /* +17240 */
    .asciz "RtlAvlRemoveNode" /* +17259 */
    .asciz "RtlCopyLuidAndAttributesArray" /* +17276 */
    .asciz "RtlFormatCurrentUserKeyPath" /* +17306 */
    .asciz "RtlFreeOemString" /* +17334 */
    .asciz "RtlGenerateClass5Guid" /* +17351 */
    .asciz "RtlGetActiveConsoleId" /* +17373 */
    .asciz "RtlGetCallersAddress" /* +17395 */
    .asciz "RtlGetControlSecurityDescriptor" /* +17416 */
    .asciz "RtlGetDefaultCodePage" /* +17448 */
    .asciz "RtlGetEnabledExtendedFeatures" /* +17470 */
    .asciz "RtlGetNtProductType" /* +17500 */
    .asciz "RtlGetNtSystemRoot" /* +17520 */
    .asciz "RtlImageDirectoryEntryToData" /* +17539 */
    .asciz "RtlImageNtHeader" /* +17568 */
    .asciz "RtlInt64ToUnicodeString" /* +17585 */
    .asciz "RtlIpv4AddressToStringA" /* +17609 */
    .asciz "RtlIpv4AddressToStringW" /* +17633 */
    .asciz "RtlIpv4StringToAddressA" /* +17657 */
    .asciz "RtlIpv4StringToAddressW" /* +17681 */
    .asciz "RtlIpv6AddressToStringA" /* +17705 */
    .asciz "RtlIpv6AddressToStringW" /* +17729 */
    .asciz "RtlIpv6StringToAddressA" /* +17753 */
    .asciz "RtlIpv6StringToAddressW" /* +17777 */
    .asciz "RtlIsMultiSessionSku" /* +17801 */
    .asciz "RtlMultiByteToUnicodeN" /* +17822 */
    .asciz "RtlNtStatusToDosError" /* +17845 */
    .asciz "RtlNtStatusToDosErrorNoTeb" /* +17867 */
    .asciz "RtlOemToUnicodeN" /* +17894 */
    .asciz "RtlRaiseException" /* +17911 */
    .asciz "RtlRbInsertNodeEx" /* +17929 */
    .asciz "RtlRbRemoveNode" /* +17947 */
    .asciz "RtlRbReplaceNode" /* +17963 */
    .asciz "RtlRunOnceInitialize" /* +17980 */
    .asciz "RtlSetPortableOperatingSystem" /* +18001 */
    .asciz "RtlUnicodeToMultiByteSize" /* +18031 */
    .asciz "RtlUnicodeToOemN" /* +18057 */
    .asciz "RtlValidRelativeSecurityDescriptor" /* +18074 */
    .asciz "SeCaptureSubjectContextEx" /* +18109 */
    .asciz "SeConvertStringSecurityDescriptorToSecurityDescriptor" /* +18135 */
    .asciz "SeDeassignSecurity" /* +18189 */
    .asciz "SeQuerySessionIdToken" /* +18208 */
    .asciz "SeReleaseSecurityDescriptor" /* +18230 */
    .asciz "SeTokenIsRestricted" /* +18258 */
    .asciz "SeValidSecurityDescriptor" /* +18278 */
    .asciz "WheaConfigureErrorSource" /* +18304 */
    .asciz "WheaReportHwError" /* +18329 */
    .asciz "WmiTraceMessage" /* +18347 */
    .asciz "WmiTraceMessageVa" /* +18363 */
    .asciz "_i64tow_s" /* +18381 */
    .asciz "_local_unwind" /* +18391 */
    .asciz "_ui64tow_s" /* +18405 */
    .asciz "_ultow_s" /* +18416 */
    .asciz "bsearch" /* +18425 */
    .asciz "iswdigit" /* +18433 */
    .asciz "iswspace" /* +18442 */
    .asciz "qsort_s" /* +18451 */
    .asciz "strtok_s" /* +18459 */
    .asciz "swscanf_s" /* +18468 */
    .asciz "AlpcCreateSecurityContext" /* +18478 */
    .asciz "AlpcGetMessageAttribute" /* +18504 */
    .asciz "AlpcInitializeMessageAttribute" /* +18528 */
    .asciz "CmCallbackGetKeyObjectID" /* +18559 */
    .asciz "DbgBreakPointWithStatus" /* +18584 */
    .asciz "DbgPrompt" /* +18608 */
    .asciz "DifRegisterClassDriverPlugin" /* +18618 */
    .asciz "ExAcquireRundownProtectionCacheAwareEx" /* +18647 */
    .asciz "ExNotifyBootDeviceRemoval" /* +18686 */
    .asciz "ExRegisterBootDevice" /* +18712 */
    .asciz "ExReleaseRundownProtectionCacheAwareEx" /* +18733 */
    .asciz "ExSemaphoreObjectType" /* +18772 */
    .asciz "ExShareAddressSpaceWithDevice" /* +18794 */
    .asciz "ExShareSystemAddressSpaceWithDevice" /* +18824 */
    .asciz "FirstEntrySList" /* +18860 */
    .asciz "FsRtlIsNameInUnUpcasedExpression" /* +18876 */
    .asciz "HalDisableInterrupt" /* +18909 */
    .asciz "HalDmaAllocateCrashDumpRegistersEx" /* +18929 */
    .asciz "HalDmaFreeCrashDumpRegistersEx" /* +18964 */
    .asciz "HalEnableInterrupt" /* +18995 */
    .asciz "HvlInvokeHypercall" /* +19014 */
    .asciz "IoAllocateController" /* +19033 */
    .asciz "IoAllocateIrpEx" /* +19054 */
    .asciz "IoAllocateSfioStreamIdentifier" /* +19070 */
    .asciz "IoCheckShareAccess" /* +19101 */
    .asciz "IoCleanupIrp" /* +19120 */
    .asciz "IoConnectInterruptEx" /* +19133 */
    .asciz "IoConvertFileHandleToKernelHandle" /* +19154 */
    .asciz "IoCreateController" /* +19188 */
    .asciz "IoCreateDriver" /* +19207 */
    .asciz "IoCreateFileEx" /* +19222 */
    .asciz "IoDeleteController" /* +19237 */
    .asciz "IoDeleteDriver" /* +19256 */
    .asciz "IoDisconnectInterruptEx" /* +19271 */
    .asciz "IoFreeController" /* +19295 */
    .asciz "IoFreeSfioStreamIdentifier" /* +19312 */
    .asciz "IoGetDeviceDirectory" /* +19339 */
    .asciz "IoGetDeviceNumaNode" /* +19360 */
    .asciz "IoGetIrpExtraCreateParameter" /* +19380 */
    .asciz "IoGetSfioStreamIdentifier" /* +19409 */
    .asciz "IoPropagateIrpExtension" /* +19435 */
    .asciz "IoQueryFileDosDeviceName" /* +19459 */
    .asciz "IoQueueWorkItemToNode" /* +19484 */
    .asciz "IoRemoveShareAccess" /* +19506 */
    .asciz "IoReportInterruptActive" /* +19526 */
    .asciz "IoReportInterruptInactive" /* +19550 */
    .asciz "IoReportResourceForDetection" /* +19576 */
    .asciz "IoRequestDeviceEject" /* +19605 */
    .asciz "IoRequestDeviceRemovalForReset" /* +19626 */
    .asciz "IoReserveDependency" /* +19657 */
    .asciz "IoResolveDependency" /* +19677 */
    .asciz "IoSetIoAttributionIrp" /* +19697 */
    .asciz "IoSetIoCompletion" /* +19719 */
    .asciz "IoSetIoCompletionEx" /* +19737 */
    .asciz "IoSetIoPriorityHint" /* +19757 */
    .asciz "IoSetShareAccess" /* +19777 */
    .asciz "IoTryQueueWorkItem" /* +19794 */
    .asciz "KeAcquireInterruptSpinLock" /* +19813 */
    .asciz "KeAcquireSpinLockForDpc" /* +19840 */
    .asciz "KeAddTriageDumpDataBlock" /* +19864 */
    .asciz "KeAllocateCalloutStackEx" /* +19889 */
    .asciz "KeAttachProcess" /* +19914 */
    .asciz "KeCapturePersistentThreadState" /* +19930 */
    .asciz "KeDetachProcess" /* +19961 */
    .asciz "KeEnterGuardedRegion" /* +19977 */
    .asciz "KeInitializeTriageDumpDataArray" /* +19998 */
    .asciz "KeLeaveGuardedRegion" /* +20030 */
    .asciz "KeQueryLogicalProcessorRelationship" /* +20051 */
    .asciz "KeReleaseInterruptSpinLock" /* +20087 */
    .asciz "KeRemoveByKeyDeviceQueueIfBusy" /* +20114 */
    .asciz "KeRemoveQueueEx" /* +20145 */
    .asciz "KeRevertToUserAffinityThread" /* +20161 */
    .asciz "KeSetSelectedCpuSetsThread" /* +20190 */
    .asciz "KeSetSystemAffinityThread" /* +20217 */
    .asciz "KeSweepLocalCaches" /* +20243 */
    .asciz "KseRegisterShimEx" /* +20262 */
    .asciz "KseUnregisterShim" /* +20280 */
    .asciz "LdrAccessResource" /* +20298 */
    .asciz "LdrFindResource_U" /* +20316 */
    .asciz "LdrResSearchResource" /* +20334 */
    .asciz "Mm64BitPhysicalAddress" /* +20355 */
    .asciz "MmAllocateMdlForIoSpace" /* +20378 */
    .asciz "MmIsDriverSuspectForVerifier" /* +20402 */
    .asciz "MmLoadSystemImage" /* +20431 */
    .asciz "MmMapMemoryDumpMdlEx" /* +20449 */
    .asciz "MmMapViewOfSection" /* +20470 */
    .asciz "MmMdlPageContentsState" /* +20489 */
    .asciz "MmProbeAndLockSelectedPages" /* +20512 */
    .asciz "MmSectionObjectType" /* +20540 */
    .asciz "MmSecureVirtualMemory" /* +20560 */
    .asciz "MmUnloadSystemImage" /* +20582 */
    .asciz "MmUnmapViewOfSection" /* +20602 */
    .asciz "MmUnsecureVirtualMemory" /* +20623 */
    .asciz "NtCreateEvent" /* +20647 */
    .asciz "NtQueryInformationProcess" /* +20661 */
    .asciz "NtQuerySystemInformation" /* +20687 */
    .asciz "NtSetSecurityObject" /* +20712 */
    .asciz "ObRegisterCallbacks" /* +20732 */
    .asciz "ObUnRegisterCallbacks" /* +20752 */
    .asciz "PoDisableSleepStates" /* +20774 */
    .asciz "PoFxActivateComponent" /* +20795 */
    .asciz "PoFxAddComponentRelation" /* +20817 */
    .asciz "PoFxCompleteDevicePowerNotRequired" /* +20842 */
    .asciz "PoFxCompleteDirectedPowerDown" /* +20877 */
    .asciz "PoFxCompleteIdleCondition" /* +20907 */
    .asciz "PoFxCompleteIdleState" /* +20933 */
    .asciz "PoFxIdleComponent" /* +20955 */
    .asciz "PoFxPowerOnCrashdumpDevice" /* +20973 */
    .asciz "PoFxRegisterCrashdumpDevice" /* +21000 */
    .asciz "PoFxRegisterDevice" /* +21028 */
    .asciz "PoFxRegisterDripsWatchdogCallback" /* +21047 */
    .asciz "PoFxRegisterPrimaryDevice" /* +21081 */
    .asciz "PoFxRemoveComponentRelation" /* +21107 */
    .asciz "PoFxReportDevicePoweredOn" /* +21135 */
    .asciz "PoFxSetComponentLatency" /* +21161 */
    .asciz "PoFxSetComponentResidency" /* +21185 */
    .asciz "PoFxSetComponentWake" /* +21211 */
    .asciz "PoFxSetDeviceIdleTimeout" /* +21232 */
    .asciz "PoFxStartDevicePowerManagement" /* +21257 */
    .asciz "PoFxUnregisterDevice" /* +21288 */
    .asciz "PoGetSystemWake" /* +21309 */
    .asciz "PoRegisterCoalescingCallback" /* +21325 */
    .asciz "PoRegisterSstNotificationHandler" /* +21354 */
    .asciz "PoSetHiberRange" /* +21387 */
    .asciz "PoSetSystemWake" /* +21403 */
    .asciz "PoUnregisterCoalescingCallback" /* +21419 */
    .asciz "PoUnregisterSstNotificationHandler" /* +21450 */
    .asciz "PsChargeProcessWakeCounter" /* +21485 */
    .asciz "PsGetCurrentServerSilo" /* +21512 */
    .asciz "PsGetCurrentThreadTeb" /* +21535 */
    .asciz "PsGetProcessPeb" /* +21557 */
    .asciz "PsGetProcessProtection" /* +21573 */
    .asciz "PsGetProcessServerSilo" /* +21596 */
    .asciz "PsGetProcessWow64Process" /* +21619 */
    .asciz "PsGetServerSiloServiceSessionId" /* +21644 */
    .asciz "PsGetThreadServerSilo" /* +21676 */
    .asciz "PsImpersonateClient" /* +21698 */
    .asciz "PsIsCurrentThreadInServerSilo" /* +21718 */
    .asciz "PsIsSystemThread" /* +21748 */
    .asciz "PsLoadedModuleList" /* +21765 */
    .asciz "PsQueryProcessAttributesByToken" /* +21784 */
    .asciz "PsReleaseProcessWakeCounter" /* +21816 */
    .asciz "PsRemoveLoadImageNotifyRoutine" /* +21844 */
    .asciz "PsResumeProcess" /* +21875 */
    .asciz "PsRevertToSelf" /* +21891 */
    .asciz "PsSetLoadImageNotifyRoutine" /* +21906 */
    .asciz "PsSuspendProcess" /* +21934 */
    .asciz "PsWrapApcWow64Thread" /* +21951 */
    .asciz "RtlAddAce" /* +21972 */
    .asciz "RtlAppendStringToString" /* +21982 */
    .asciz "RtlCapabilityCheck" /* +22006 */
    .asciz "RtlCaptureContext" /* +22025 */
    .asciz "RtlCheckTokenCapability" /* +22043 */
    .asciz "RtlCheckTokenMembershipEx" /* +22067 */
    .asciz "RtlCmDecodeMemIoResource" /* +22093 */
    .asciz "RtlCmEncodeMemIoResource" /* +22118 */
    .asciz "RtlContractHashTable" /* +22143 */
    .asciz "RtlCreateHashTable" /* +22164 */
    .asciz "RtlDelete" /* +22183 */
    .asciz "RtlDeleteElementGenericTable" /* +22193 */
    .asciz "RtlDeleteHashTable" /* +22222 */
    .asciz "RtlDowncaseUnicodeString" /* +22241 */
    .asciz "RtlEndEnumerationHashTable" /* +22266 */
    .asciz "RtlEndWeakEnumerationHashTable" /* +22293 */
    .asciz "RtlEnumerateEntryHashTable" /* +22324 */
    .asciz "RtlEnumerateGenericTableAvl" /* +22351 */
    .asciz "RtlEnumerateGenericTableWithoutSplayingAvl" /* +22379 */
    .asciz "RtlExpandHashTable" /* +22422 */
    .asciz "RtlFindExportedRoutineByName" /* +22441 */
    .asciz "RtlFindNextForwardRunClear" /* +22470 */
    .asciz "RtlFindUnicodeSubstring" /* +22497 */
    .asciz "RtlFlushNonVolatileMemory" /* +22521 */
    .asciz "RtlFreeNonVolatileToken" /* +22547 */
    .asciz "RtlGetAce" /* +22571 */
    .asciz "RtlGetAcesBufferSize" /* +22581 */
    .asciz "RtlGetElementGenericTableAvl" /* +22602 */
    .asciz "RtlGetNextEntryHashTable" /* +22631 */
    .asciz "RtlGetNonVolatileToken" /* +22656 */
    .asciz "RtlInitEnumerationHashTable" /* +22679 */
    .asciz "RtlInitWeakEnumerationHashTable" /* +22707 */
    .asciz "RtlInitializeGenericTable" /* +22739 */
    .asciz "RtlInsertElementGenericTable" /* +22765 */
    .asciz "RtlInsertElementGenericTableFullAvl" /* +22794 */
    .asciz "RtlInsertEntryHashTable" /* +22830 */
    .asciz "RtlIoEncodeMemIoResource" /* +22854 */
    .asciz "RtlIpv4AddressToStringExA" /* +22879 */
    .asciz "RtlIpv4AddressToStringExW" /* +22905 */
    .asciz "RtlIpv6AddressToStringExA" /* +22931 */
    .asciz "RtlIpv6AddressToStringExW" /* +22957 */
    .asciz "RtlIsGenericTableEmptyAvl" /* +22983 */
    .asciz "RtlIsNameLegalDOS8Dot3" /* +23009 */
    .asciz "RtlLookupElementGenericTable" /* +23032 */
    .asciz "RtlLookupElementGenericTableFullAvl" /* +23061 */
    .asciz "RtlLookupEntryHashTable" /* +23097 */
    .asciz "RtlNumberGenericTableElementsAvl" /* +23121 */
    .asciz "RtlOemStringToUnicodeString" /* +23154 */
    .asciz "RtlQueryPackageClaims" /* +23182 */
    .asciz "RtlQueryPackageIdentity" /* +23204 */
    .asciz "RtlRaiseStatus" /* +23228 */
    .asciz "RtlRandom" /* +23243 */
    .asciz "RtlRemoveEntryHashTable" /* +23253 */
    .asciz "RtlSelfRelativeToAbsoluteSD" /* +23277 */
    .asciz "RtlSplay" /* +23305 */
    .asciz "RtlSystemTimeToLocalTime" /* +23314 */
    .asciz "RtlUpcaseUnicodeStringToOemString" /* +23339 */
    .asciz "RtlWalkFrameChain" /* +23373 */
    .asciz "RtlWeaklyEnumerateEntryHashTable" /* +23391 */
    .asciz "RtlWriteNonVolatileMemory" /* +23424 */
    .asciz "SeAccessCheckFromStateEx" /* +23450 */
    .asciz "SeAccessCheckWithHint" /* +23475 */
    .asciz "SeAssignSecurityEx" /* +23497 */
    .asciz "SeCompareSigningLevels" /* +23516 */
    .asciz "SeCreateClientSecurityFromSubjectContext" /* +23539 */
    .asciz "SeGetLinkedToken" /* +23580 */
    .asciz "SeImpersonateClientEx" /* +23597 */
    .asciz "SeLocateProcessImageName" /* +23619 */
    .asciz "SePublicDefaultDacl" /* +23644 */
    .asciz "SeQuerySecurityAttributesToken" /* +23664 */
    .asciz "SeReportSecurityEventWithSubCategory" /* +23695 */
    .asciz "SeSetAuditParameter" /* +23732 */
    .asciz "VfQueryDispatchTable" /* +23752 */
    .asciz "VslCreateSecureSection" /* +23773 */
    .asciz "VslDeleteSecureSection" /* +23796 */
    .asciz "VslQuerySecureDevice" /* +23819 */
    .asciz "WmiQueryTraceInformation" /* +23840 */
    .asciz "_snprintf" /* +23865 */
    .asciz "_snprintf_s" /* +23875 */
    .asciz "_snwprintf_s" /* +23887 */
    .asciz "bsearch_s" /* +23900 */
    .asciz "rand" /* +23910 */
    .asciz "sprintf" /* +23915 */
    .asciz "srand" /* +23923 */
    .asciz "sscanf_s" /* +23929 */
    .asciz "swprintf" /* +23938 */
    .asciz "vDbgPrintExWithPrefix" /* +23947 */
    .asciz "vswprintf_s" /* +23969 */
    .asciz "ExInterlockedAddLargeInteger" /* +23981 */
    .asciz "ExInterlockedAddUlong" /* +24010 */
    .asciz "ExInterlockedInsertHeadList" /* +24032 */
    .asciz "ExInterlockedInsertTailList" /* +24060 */
    .asciz "ExInterlockedPopEntryList" /* +24088 */
    .asciz "ExInterlockedPushEntryList" /* +24114 */
    .asciz "ExInterlockedRemoveHeadList" /* +24141 */
    .asciz "ExpInterlockedFlushSList" /* +24169 */
    .asciz "ExpInterlockedPopEntrySList" /* +24194 */
    .asciz "ExpInterlockedPushEntrySList" /* +24222 */
    .asciz "InitializeSListHead" /* +24251 */
    .asciz "IoIs32bitProcess" /* +24271 */
    .asciz "KeGetCurrentIrql" /* +24288 */
    .asciz "KeGetCurrentProcessorNumberEx" /* +24305 */
    .asciz "KeQueryActiveGroupCount" /* +24335 */
    .asciz "KeQueryActiveProcessorCount" /* +24359 */
    .asciz "KeQueryActiveProcessorCountEx" /* +24387 */
    .asciz "KeQueryActiveProcessors" /* +24417 */
    .asciz "KeQueryMaximumGroupCount" /* +24441 */
    .asciz "KeQueryMaximumProcessorCount" /* +24466 */
    .asciz "KeQueryMaximumProcessorCountEx" /* +24495 */
    .asciz "KeQueryTimeIncrement" /* +24526 */
    .asciz "MmGetSystemRoutineAddress" /* +24547 */
    .asciz "MmIsAddressValid" /* +24573 */
    .asciz "ProbeForRead" /* +24590 */
    .asciz "ProbeForWrite" /* +24603 */
    .asciz "RtlAnsiStringToUnicodeSize" /* +24617 */
    .asciz "RtlAppendUnicodeStringToString" /* +24644 */
    .asciz "RtlAppendUnicodeToString" /* +24675 */
    .asciz "RtlAreBitsClear" /* +24700 */
    .asciz "RtlAreBitsClearEx" /* +24716 */
    .asciz "RtlAreBitsSet" /* +24734 */
    .asciz "RtlAreBitsSetEx" /* +24748 */
    .asciz "RtlCharToInteger" /* +24764 */
    .asciz "RtlClearAllBits" /* +24781 */
    .asciz "RtlClearAllBitsEx" /* +24797 */
    .asciz "RtlClearBit" /* +24815 */
    .asciz "RtlClearBitEx" /* +24827 */
    .asciz "RtlClearBits" /* +24841 */
    .asciz "RtlClearBitsEx" /* +24854 */
    .asciz "RtlCompareMemory" /* +24869 */
    .asciz "RtlCompareMemoryUlong" /* +24886 */
    .asciz "RtlCompareString" /* +24908 */
    .asciz "RtlCompareUnicodeString" /* +24925 */
    .asciz "RtlCompareUnicodeStrings" /* +24949 */
    .asciz "RtlCopyBitMap" /* +24974 */
    .asciz "RtlCopyBitMapEx" /* +24988 */
    .asciz "RtlCopyLuid" /* +25004 */
    .asciz "RtlCopyMemory" /* +25016 */
    .asciz "RtlCopyMemoryNonTemporal" /* +25030 */
    .asciz "RtlCopySid" /* +25055 */
    .asciz "RtlCopyString" /* +25066 */
    .asciz "RtlCopyUnicodeString" /* +25080 */
    .asciz "RtlDowncaseUnicodeChar" /* +25101 */
    .asciz "RtlEqualLuid" /* +25124 */
    .asciz "RtlEqualSid" /* +25137 */
    .asciz "RtlEqualString" /* +25149 */
    .asciz "RtlEqualUnicodeString" /* +25164 */
    .asciz "RtlEqualWnfChangeStamps" /* +25186 */
    .asciz "RtlFillMemory" /* +25210 */
    .asciz "RtlFillMemoryNonTemporal" /* +25224 */
    .asciz "RtlFindClearBits" /* +25249 */
    .asciz "RtlFindClearBitsAndSet" /* +25266 */
    .asciz "RtlFindSetBits" /* +25289 */
    .asciz "RtlFindSetBitsAndClear" /* +25304 */
    .asciz "RtlGetVersion" /* +25327 */
    .asciz "RtlHashUnicodeString" /* +25341 */
    .asciz "RtlInitAnsiString" /* +25362 */
    .asciz "RtlInitAnsiStringEx" /* +25380 */
    .asciz "RtlInitString" /* +25400 */
    .asciz "RtlInitStringEx" /* +25414 */
    .asciz "RtlInitUTF8String" /* +25430 */
    .asciz "RtlInitUTF8StringEx" /* +25448 */
    .asciz "RtlInitUnicodeString" /* +25468 */
    .asciz "RtlInitUnicodeStringEx" /* +25489 */
    .asciz "RtlInitializeBitMap" /* +25512 */
    .asciz "RtlInitializeBitMapEx" /* +25532 */
    .asciz "RtlInitializeSid" /* +25554 */
    .asciz "RtlIntegerToChar" /* +25571 */
    .asciz "RtlIntegerToUnicode" /* +25588 */
    .asciz "RtlIntegerToUnicodeString" /* +25608 */
    .asciz "RtlLengthSid" /* +25634 */
    .asciz "RtlMoveMemory" /* +25647 */
    .asciz "RtlNumberOfClearBits" /* +25661 */
    .asciz "RtlNumberOfClearBitsEx" /* +25682 */
    .asciz "RtlNumberOfClearBitsInRange" /* +25705 */
    .asciz "RtlNumberOfSetBits" /* +25733 */
    .asciz "RtlNumberOfSetBitsEx" /* +25752 */
    .asciz "RtlNumberOfSetBitsInRange" /* +25773 */
    .asciz "RtlNumberOfSetBitsInRangeEx" /* +25799 */
    .asciz "RtlNumberOfSetBitsUlongPtr" /* +25827 */
    .asciz "RtlPrefixUnicodeString" /* +25854 */
    .asciz "RtlSetAllBits" /* +25877 */
    .asciz "RtlSetAllBitsEx" /* +25891 */
    .asciz "RtlSetBit" /* +25907 */
    .asciz "RtlSetBitEx" /* +25917 */
    .asciz "RtlSetBits" /* +25929 */
    .asciz "RtlSetBitsEx" /* +25940 */
    .asciz "RtlSubAuthorityCountSid" /* +25953 */
    .asciz "RtlSubAuthoritySid" /* +25977 */
    .asciz "RtlTestBit" /* +25996 */
    .asciz "RtlTestBitEx" /* +26007 */
    .asciz "RtlUnicodeStringToAnsiSize" /* +26020 */
    .asciz "RtlUnicodeStringToInt64" /* +26047 */
    .asciz "RtlUnicodeStringToInteger" /* +26071 */
    .asciz "RtlUnicodeStringToOemSize" /* +26097 */
    .asciz "RtlUpcaseUnicodeChar" /* +26123 */
    .asciz "RtlValidSid" /* +26144 */
    .asciz "RtlZeroMemory" /* +26156 */
    .asciz "ZwAccessCheckAndAuditAlarm" /* +26170 */
    .asciz "ZwAddBootEntry" /* +26197 */
    .asciz "ZwAddDriverEntry" /* +26212 */
    .asciz "ZwAdjustPrivilegesToken" /* +26229 */
    .asciz "ZwAlertThread" /* +26253 */
    .asciz "ZwAllocateLocallyUniqueId" /* +26267 */
    .asciz "ZwAllocateReserveObject" /* +26293 */
    .asciz "ZwAllocateVirtualMemory" /* +26317 */
    .asciz "ZwAllocateVirtualMemoryEx" /* +26341 */
    .asciz "ZwAlpcAcceptConnectPort" /* +26367 */
    .asciz "ZwAlpcCancelMessage" /* +26391 */
    .asciz "ZwAlpcConnectPort" /* +26411 */
    .asciz "ZwAlpcConnectPortEx" /* +26429 */
    .asciz "ZwAlpcCreatePort" /* +26449 */
    .asciz "ZwAlpcCreatePortSection" /* +26466 */
    .asciz "ZwAlpcCreateResourceReserve" /* +26490 */
    .asciz "ZwAlpcCreateSectionView" /* +26518 */
    .asciz "ZwAlpcCreateSecurityContext" /* +26542 */
    .asciz "ZwAlpcDeletePortSection" /* +26570 */
    .asciz "ZwAlpcDeleteResourceReserve" /* +26594 */
    .asciz "ZwAlpcDeleteSectionView" /* +26622 */
    .asciz "ZwAlpcDeleteSecurityContext" /* +26646 */
    .asciz "ZwAlpcDisconnectPort" /* +26674 */
    .asciz "ZwAlpcOpenSenderProcess" /* +26695 */
    .asciz "ZwAlpcOpenSenderThread" /* +26719 */
    .asciz "ZwAlpcQueryInformation" /* +26742 */
    .asciz "ZwAlpcQueryInformationMessage" /* +26765 */
    .asciz "ZwAlpcSendWaitReceivePort" /* +26795 */
    .asciz "ZwAlpcSetInformation" /* +26821 */
    .asciz "ZwAssignProcessToJobObject" /* +26842 */
    .asciz "ZwAssociateWaitCompletionPacket" /* +26869 */
    .asciz "ZwCancelIoFile" /* +26901 */
    .asciz "ZwCancelIoFileEx" /* +26916 */
    .asciz "ZwCancelTimer" /* +26933 */
    .asciz "ZwCancelWaitCompletionPacket" /* +26947 */
    .asciz "ZwClearEvent" /* +26976 */
    .asciz "ZwClose" /* +26989 */
    .asciz "ZwCloseObjectAuditAlarm" /* +26997 */
    .asciz "ZwCommitComplete" /* +27021 */
    .asciz "ZwCommitEnlistment" /* +27038 */
    .asciz "ZwCommitRegistryTransaction" /* +27057 */
    .asciz "ZwCommitTransaction" /* +27085 */
    .asciz "ZwCompareTokens" /* +27105 */
    .asciz "ZwConnectPort" /* +27121 */
    .asciz "ZwCreateCpuPartition" /* +27135 */
    .asciz "ZwCreateCrossVmEvent" /* +27156 */
    .asciz "ZwCreateDirectoryObject" /* +27177 */
    .asciz "ZwCreateEnlistment" /* +27201 */
    .asciz "ZwCreateEvent" /* +27220 */
    .asciz "ZwCreateFile" /* +27234 */
    .asciz "ZwCreateIoCompletion" /* +27247 */
    .asciz "ZwCreateJobObject" /* +27268 */
    .asciz "ZwCreateKey" /* +27286 */
    .asciz "ZwCreateKeyTransacted" /* +27298 */
    .asciz "ZwCreatePartition" /* +27320 */
    .asciz "ZwCreateProcessEx" /* +27338 */
    .asciz "ZwCreateProfileEx" /* +27356 */
    .asciz "ZwCreateRegistryTransaction" /* +27374 */
    .asciz "ZwCreateResourceManager" /* +27402 */
    .asciz "ZwCreateSection" /* +27426 */
    .asciz "ZwCreateSectionEx" /* +27442 */
    .asciz "ZwCreateSemaphore" /* +27460 */
    .asciz "ZwCreateSymbolicLinkObject" /* +27478 */
    .asciz "ZwCreateTimer" /* +27505 */
    .asciz "ZwCreateTransaction" /* +27519 */
    .asciz "ZwCreateTransactionManager" /* +27539 */
    .asciz "ZwCreateWaitCompletionPacket" /* +27566 */
    .asciz "ZwCreateWnfStateName" /* +27595 */
    .asciz "ZwDeleteBootEntry" /* +27616 */
    .asciz "ZwDeleteDriverEntry" /* +27634 */
    .asciz "ZwDeleteFile" /* +27654 */
    .asciz "ZwDeleteKey" /* +27667 */
    .asciz "ZwDeleteValueKey" /* +27679 */
    .asciz "ZwDeleteWnfStateData" /* +27696 */
    .asciz "ZwDeleteWnfStateName" /* +27717 */
    .asciz "ZwDeviceIoControlFile" /* +27738 */
    .asciz "ZwDisplayString" /* +27760 */
    .asciz "ZwDuplicateObject" /* +27776 */
    .asciz "ZwDuplicateToken" /* +27794 */
    .asciz "ZwEnumerateBootEntries" /* +27811 */
    .asciz "ZwEnumerateDriverEntries" /* +27834 */
    .asciz "ZwEnumerateKey" /* +27859 */
    .asciz "ZwEnumerateTransactionObject" /* +27874 */
    .asciz "ZwEnumerateValueKey" /* +27903 */
    .asciz "ZwFlushBuffersFile" /* +27923 */
    .asciz "ZwFlushBuffersFileEx" /* +27942 */
    .asciz "ZwFlushInstructionCache" /* +27963 */
    .asciz "ZwFlushKey" /* +27987 */
    .asciz "ZwFlushVirtualMemory" /* +27998 */
    .asciz "ZwFreeVirtualMemory" /* +28019 */
    .asciz "ZwFsControlFile" /* +28039 */
    .asciz "ZwGetCachedSigningLevel" /* +28055 */
    .asciz "ZwGetNextProcess" /* +28079 */
    .asciz "ZwGetNextThread" /* +28096 */
    .asciz "ZwGetNotificationResourceManager" /* +28112 */
    .asciz "ZwGetWriteWatch" /* +28145 */
    .asciz "ZwImpersonateAnonymousToken" /* +28161 */
    .asciz "ZwInitiatePowerAction" /* +28189 */
    .asciz "ZwIsProcessInJob" /* +28211 */
    .asciz "ZwLoadDriver" /* +28228 */
    .asciz "ZwLoadKey" /* +28241 */
    .asciz "ZwLoadKeyEx" /* +28251 */
    .asciz "ZwLockFile" /* +28263 */
    .asciz "ZwLockProductActivationKeys" /* +28274 */
    .asciz "ZwLockVirtualMemory" /* +28302 */
    .asciz "ZwMakeTemporaryObject" /* +28322 */
    .asciz "ZwManageHotPatch" /* +28344 */
    .asciz "ZwManagePartition" /* +28361 */
    .asciz "ZwMapViewOfSection" /* +28379 */
    .asciz "ZwMapViewOfSectionEx" /* +28398 */
    .asciz "ZwModifyBootEntry" /* +28419 */
    .asciz "ZwModifyDriverEntry" /* +28437 */
    .asciz "ZwNotifyChangeDirectoryFile" /* +28457 */
    .asciz "ZwNotifyChangeDirectoryFileEx" /* +28485 */
    .asciz "ZwNotifyChangeKey" /* +28515 */
    .asciz "ZwNotifyChangeSession" /* +28533 */
    .asciz "ZwOpenCpuPartition" /* +28555 */
    .asciz "ZwOpenDirectoryObject" /* +28574 */
    .asciz "ZwOpenEnlistment" /* +28596 */
    .asciz "ZwOpenEvent" /* +28613 */
    .asciz "ZwOpenFile" /* +28625 */
    .asciz "ZwOpenJobObject" /* +28636 */
    .asciz "ZwOpenKey" /* +28652 */
    .asciz "ZwOpenKeyEx" /* +28662 */
    .asciz "ZwOpenKeyTransacted" /* +28674 */
    .asciz "ZwOpenKeyTransactedEx" /* +28694 */
    .asciz "ZwOpenPartition" /* +28716 */
    .asciz "ZwOpenProcess" /* +28732 */
    .asciz "ZwOpenProcessToken" /* +28746 */
    .asciz "ZwOpenProcessTokenEx" /* +28765 */
    .asciz "ZwOpenRegistryTransaction" /* +28786 */
    .asciz "ZwOpenResourceManager" /* +28812 */
    .asciz "ZwOpenSection" /* +28834 */
    .asciz "ZwOpenSession" /* +28848 */
    .asciz "ZwOpenSymbolicLinkObject" /* +28862 */
    .asciz "ZwOpenThread" /* +28887 */
    .asciz "ZwOpenThreadToken" /* +28900 */
    .asciz "ZwOpenThreadTokenEx" /* +28918 */
    .asciz "ZwOpenTimer" /* +28938 */
    .asciz "ZwOpenTransaction" /* +28950 */
    .asciz "ZwOpenTransactionManager" /* +28968 */
    .asciz "ZwPowerInformation" /* +28993 */
    .asciz "ZwPrePrepareComplete" /* +29012 */
    .asciz "ZwPrePrepareEnlistment" /* +29033 */
    .asciz "ZwPrepareComplete" /* +29056 */
    .asciz "ZwPrepareEnlistment" /* +29074 */
    .asciz "ZwPropagationComplete" /* +29094 */
    .asciz "ZwPropagationFailed" /* +29116 */
    .asciz "ZwProtectVirtualMemory" /* +29136 */
    .asciz "ZwPulseEvent" /* +29159 */
    .asciz "ZwQueryBootEntryOrder" /* +29172 */
    .asciz "ZwQueryBootOptions" /* +29194 */
    .asciz "ZwQueryDefaultLocale" /* +29213 */
    .asciz "ZwQueryDefaultUILanguage" /* +29234 */
    .asciz "ZwQueryDirectoryFile" /* +29259 */
    .asciz "ZwQueryDirectoryFileEx" /* +29280 */
    .asciz "ZwQueryDirectoryObject" /* +29303 */
    .asciz "ZwQueryDriverEntryOrder" /* +29326 */
    .asciz "ZwQueryEaFile" /* +29350 */
    .asciz "ZwQueryFullAttributesFile" /* +29364 */
    .asciz "ZwQueryInformationByName" /* +29390 */
    .asciz "ZwQueryInformationCpuPartition" /* +29415 */
    .asciz "ZwQueryInformationEnlistment" /* +29446 */
    .asciz "ZwQueryInformationFile" /* +29475 */
    .asciz "ZwQueryInformationJobObject" /* +29498 */
    .asciz "ZwQueryInformationProcess" /* +29526 */
    .asciz "ZwQueryInformationResourceManager" /* +29552 */
    .asciz "ZwQueryInformationThread" /* +29586 */
    .asciz "ZwQueryInformationToken" /* +29611 */
    .asciz "ZwQueryInformationTransaction" /* +29635 */
    .asciz "ZwQueryInformationTransactionManager" /* +29665 */
    .asciz "ZwQueryInstallUILanguage" /* +29702 */
    .asciz "ZwQueryIntervalProfile" /* +29727 */
    .asciz "ZwQueryKey" /* +29750 */
    .asciz "ZwQueryLicenseValue" /* +29761 */
    .asciz "ZwQueryObject" /* +29781 */
    .asciz "ZwQueryQuotaInformationFile" /* +29795 */
    .asciz "ZwQuerySection" /* +29823 */
    .asciz "ZwQuerySecurityAttributesToken" /* +29838 */
    .asciz "ZwQuerySecurityObject" /* +29869 */
    .asciz "ZwQuerySecurityPolicy" /* +29891 */
    .asciz "ZwQuerySymbolicLinkObject" /* +29913 */
    .asciz "ZwQuerySystemEnvironmentValueEx" /* +29939 */
    .asciz "ZwQuerySystemInformation" /* +29971 */
    .asciz "ZwQuerySystemInformationEx" /* +29996 */
    .asciz "ZwQueryTimerResolution" /* +30023 */
    .asciz "ZwQueryValueKey" /* +30046 */
    .asciz "ZwQueryVirtualMemory" /* +30062 */
    .asciz "ZwQueryVolumeInformationFile" /* +30083 */
    .asciz "ZwQueryWnfStateData" /* +30112 */
    .asciz "ZwQueryWnfStateNameInformation" /* +30132 */
    .asciz "ZwReadFile" /* +30163 */
    .asciz "ZwReadOnlyEnlistment" /* +30174 */
    .asciz "ZwRecoverEnlistment" /* +30195 */
    .asciz "ZwRecoverResourceManager" /* +30215 */
    .asciz "ZwRecoverTransactionManager" /* +30240 */
    .asciz "ZwReleaseSemaphore" /* +30268 */
    .asciz "ZwRemoveIoCompletion" /* +30287 */
    .asciz "ZwRemoveIoCompletionEx" /* +30308 */
    .asciz "ZwRenameKey" /* +30331 */
    .asciz "ZwReplaceKey" /* +30343 */
    .asciz "ZwRequestPort" /* +30356 */
    .asciz "ZwRequestWaitReplyPort" /* +30370 */
    .asciz "ZwResetEvent" /* +30393 */
    .asciz "ZwResetWriteWatch" /* +30406 */
    .asciz "ZwRestoreKey" /* +30424 */
    .asciz "ZwResumeThread" /* +30437 */
    .asciz "ZwRollbackComplete" /* +30452 */
    .asciz "ZwRollbackEnlistment" /* +30471 */
    .asciz "ZwRollbackRegistryTransaction" /* +30492 */
    .asciz "ZwRollbackTransaction" /* +30522 */
    .asciz "ZwSaveKey" /* +30544 */
    .asciz "ZwSaveKeyEx" /* +30554 */
    .asciz "ZwSecureConnectPort" /* +30566 */
    .asciz "ZwSetBootEntryOrder" /* +30586 */
    .asciz "ZwSetBootOptions" /* +30606 */
    .asciz "ZwSetCachedSigningLevel" /* +30623 */
    .asciz "ZwSetDefaultLocale" /* +30647 */
    .asciz "ZwSetDefaultUILanguage" /* +30666 */
    .asciz "ZwSetDriverEntryOrder" /* +30689 */
    .asciz "ZwSetEaFile" /* +30711 */
    .asciz "ZwSetEvent" /* +30723 */
    .asciz "ZwSetInformationCpuPartition" /* +30734 */
    .asciz "ZwSetInformationEnlistment" /* +30763 */
    .asciz "ZwSetInformationFile" /* +30790 */
    .asciz "ZwSetInformationJobObject" /* +30811 */
    .asciz "ZwSetInformationKey" /* +30837 */
    .asciz "ZwSetInformationObject" /* +30857 */
    .asciz "ZwSetInformationProcess" /* +30880 */
    .asciz "ZwSetInformationResourceManager" /* +30904 */
    .asciz "ZwSetInformationThread" /* +30936 */
    .asciz "ZwSetInformationToken" /* +30959 */
    .asciz "ZwSetInformationTransaction" /* +30981 */
    .asciz "ZwSetInformationVirtualMemory" /* +31009 */
    .asciz "ZwSetIntervalProfile" /* +31039 */
    .asciz "ZwSetIoCompletion" /* +31060 */
    .asciz "ZwSetIoCompletionEx" /* +31078 */
    .asciz "ZwSetQuotaInformationFile" /* +31098 */
    .asciz "ZwSetSecurityObject" /* +31124 */
    .asciz "ZwSetSystemEnvironmentValueEx" /* +31144 */
    .asciz "ZwSetSystemInformation" /* +31174 */
    .asciz "ZwSetSystemTime" /* +31197 */
    .asciz "ZwSetTimer" /* +31213 */
    .asciz "ZwSetTimerEx" /* +31224 */
    .asciz "ZwSetTimerResolution" /* +31237 */
    .asciz "ZwSetValueKey" /* +31258 */
    .asciz "ZwSetVolumeInformationFile" /* +31272 */
    .asciz "ZwStartProfile" /* +31299 */
    .asciz "ZwStopProfile" /* +31314 */
    .asciz "ZwSuspendThread" /* +31328 */
    .asciz "ZwSystemDebugControl" /* +31344 */
    .asciz "ZwTerminateJobObject" /* +31365 */
    .asciz "ZwTerminateProcess" /* +31386 */
    .asciz "ZwTraceControl" /* +31405 */
    .asciz "ZwTraceEvent" /* +31420 */
    .asciz "ZwTranslateFilePath" /* +31433 */
    .asciz "ZwUnloadDriver" /* +31453 */
    .asciz "ZwUnloadKey" /* +31468 */
    .asciz "ZwUnloadKey2" /* +31480 */
    .asciz "ZwUnloadKeyEx" /* +31493 */
    .asciz "ZwUnlockFile" /* +31507 */
    .asciz "ZwUnlockVirtualMemory" /* +31520 */
    .asciz "ZwUnmapViewOfSection" /* +31542 */
    .asciz "ZwUpdateWnfStateData" /* +31563 */
    .asciz "ZwWaitForMultipleObjects" /* +31584 */
    .asciz "ZwWaitForSingleObject" /* +31609 */
    .asciz "ZwWriteFile" /* +31631 */
    .asciz "ZwYieldExecution" /* +31643 */
    .asciz "_stricmp" /* +31660 */
    .asciz "_strlwr" /* +31669 */
    .asciz "_strnicmp" /* +31677 */
    .asciz "_strnset" /* +31687 */
    .asciz "_strnset_s" /* +31696 */
    .asciz "_strrev" /* +31707 */
    .asciz "_strset" /* +31715 */
    .asciz "_strset_s" /* +31723 */
    .asciz "_strtoui64" /* +31733 */
    .asciz "_strupr" /* +31744 */
    .asciz "_wcsicmp" /* +31752 */
    .asciz "_wcslwr" /* +31761 */
    .asciz "_wcslwr_s" /* +31769 */
    .asciz "_wcsnicmp" /* +31779 */
    .asciz "_wcsnset" /* +31789 */
    .asciz "_wcsnset_s" /* +31798 */
    .asciz "_wcsrev" /* +31809 */
    .asciz "_wcsset_s" /* +31817 */
    .asciz "_wcsupr" /* +31827 */
    .asciz "atoi" /* +31835 */
    .asciz "atol" /* +31840 */
    .asciz "isdigit" /* +31845 */
    .asciz "islower" /* +31853 */
    .asciz "isprint" /* +31861 */
    .asciz "isspace" /* +31869 */
    .asciz "isupper" /* +31877 */
    .asciz "isxdigit" /* +31885 */
    .asciz "memchr" /* +31894 */
    .asciz "memcmp" /* +31901 */
    .asciz "memcpy" /* +31908 */
    .asciz "memcpy_s" /* +31915 */
    .asciz "memmove" /* +31924 */
    .asciz "memmove_s" /* +31932 */
    .asciz "memset" /* +31942 */
    .asciz "strcat" /* +31949 */
    .asciz "strcat_s" /* +31956 */
    .asciz "strchr" /* +31965 */
    .asciz "strcmp" /* +31972 */
    .asciz "strcpy" /* +31979 */
    .asciz "strcpy_s" /* +31986 */
    .asciz "strlen" /* +31995 */
    .asciz "strncat" /* +32002 */
    .asciz "strncat_s" /* +32010 */
    .asciz "strncmp" /* +32020 */
    .asciz "strncpy" /* +32028 */
    .asciz "strncpy_s" /* +32036 */
    .asciz "strnlen" /* +32046 */
    .asciz "strrchr" /* +32054 */
    .asciz "strspn" /* +32062 */
    .asciz "strstr" /* +32069 */
    .asciz "tolower" /* +32076 */
    .asciz "toupper" /* +32084 */
    .asciz "towlower" /* +32092 */
    .asciz "towupper" /* +32101 */
    .asciz "wcscat" /* +32110 */
    .asciz "wcscat_s" /* +32117 */
    .asciz "wcschr" /* +32126 */
    .asciz "wcscmp" /* +32133 */
    .asciz "wcscpy" /* +32140 */
    .asciz "wcscpy_s" /* +32147 */
    .asciz "wcscspn" /* +32156 */
    .asciz "wcslen" /* +32164 */
    .asciz "wcsncat" /* +32171 */
    .asciz "wcsncat_s" /* +32179 */
    .asciz "wcsncmp" /* +32189 */
    .asciz "wcsncpy" /* +32197 */
    .asciz "wcsncpy_s" /* +32205 */
    .asciz "wcsnlen" /* +32215 */
    .asciz "wcsrchr" /* +32223 */
    .asciz "wcsspn" /* +32231 */
    .asciz "wcsstr" /* +32238 */
    .asciz "wcstombs" /* +32245 */
    .asciz "wcstoul" /* +32254 */

.p2align 3
.Lwdm_data_patches:
    .quad nb_w511_data_HalDispatchTable
    .long 3480, 0
    .quad nb_w511_data_IoFileObjectType
    .long 3512, 0
    .quad nb_w511_data_InitSafeBootMode
    .long 3896, 0
    .quad nb_w511_data_PsInitialSystemProcess
    .long 4344, 0
    .quad nb_w511_data_SeExports
    .long 4472, 0
    .quad nb_w511_data_MmHighestUserAddress
    .long 5016, 0
    .quad nb_w511_data_MmUserProbeAddress
    .long 5048, 0
    .quad nb_w511_data_ExEventObjectType
    .long 5496, 0
    .quad nb_w511_data_KeNumberProcessors
    .long 5816, 0
    .quad nb_w511_data_PsProcessType
    .long 5928, 0
    .quad nb_w511_data_IoDeviceObjectType
    .long 6424, 0
    .quad nb_w511_data_MmBadPointer
    .long 6760, 0
    .quad nb_w511_data_MmSystemRangeStart
    .long 6824, 0
    .quad nb_w511_data_SeTokenObjectType
    .long 7016, 0
    .quad nb_w511_data_TmTransactionObjectType
    .long 7032, 0
    .quad nb_w511_data_FsRtlLegalAnsiCharacterArray
    .long 7240, 0
    .quad nb_w511_data_KdDebuggerNotPresent
    .long 7576, 0
    .quad nb_w511_data_PsJobType
    .long 7864, 0
    .quad nb_blk_data_HalPrivateDispatchTable
    .long 9192, 0
    .quad nb_blk_data_IoReadOperationCount
    .long 9672, 0
    .quad nb_blk_data_IoReadTransferCount
    .long 9688, 0
    .quad nb_blk_data_IoWriteOperationCount
    .long 9912, 0
    .quad nb_blk_data_IoWriteTransferCount
    .long 9928, 0
    .quad nb_blk_data_KdComPortInUse
    .long 9944, 0
    .quad nb_blk_data_KdDebuggerEnabled
    .long 9960, 0
    .quad nb_blk_data_KiBugCheckData
    .long 10488, 0
    .quad nb_blk_data_NlsMbCodePageTag
    .long 10920, 0
    .quad nb_blk_data_NlsMbOemCodePageTag
    .long 10936, 0
    .quad nb_blk_data_NlsOemLeadByteInfo
    .long 10952, 0
    .quad nb_blk_data_NtBuildNumber
    .long 10968, 0
    .quad nb_blk_data_PsThreadType
    .long 11656, 0
    .quad nb_blk_data_ExSemaphoreObjectType
    .long 12856, 0
    .quad nb_blk_data_Mm64BitPhysicalAddress
    .long 13960, 0
    .quad nb_blk_data_MmSectionObjectType
    .long 14088, 0
    .quad nb_blk_data_PsLoadedModuleList
    .long 14904, 0
    .quad nb_blk_data_SePublicDefaultDacl
    .long 16136, 0

.p2align 3
.global g_wdm_gen_shims
g_wdm_gen_shims:
    .quad .Lwdm_str_pool+23981, nb_gs_ExInterlockedAddLargeInteger
    .long 5, 0
    .quad .Lwdm_str_pool+24010, nb_gs_ExInterlockedAddUlong
    .long 5, 0
    .quad .Lwdm_str_pool+24032, nb_gs_ExInterlockedInsertHeadList
    .long 5, 0
    .quad .Lwdm_str_pool+24060, nb_gs_ExInterlockedInsertTailList
    .long 5, 0
    .quad .Lwdm_str_pool+24088, nb_gs_ExInterlockedPopEntryList
    .long 5, 0
    .quad .Lwdm_str_pool+24114, nb_gs_ExInterlockedPushEntryList
    .long 5, 0
    .quad .Lwdm_str_pool+24141, nb_gs_ExInterlockedRemoveHeadList
    .long 5, 0
    .quad .Lwdm_str_pool+24169, nb_gs_ExpInterlockedFlushSList
    .long 5, 0
    .quad .Lwdm_str_pool+24194, nb_gs_ExpInterlockedPopEntrySList
    .long 5, 0
    .quad .Lwdm_str_pool+24222, nb_gs_ExpInterlockedPushEntrySList
    .long 5, 0
    .quad .Lwdm_str_pool+24251, nb_gs_InitializeSListHead
    .long 5, 0
    .quad .Lwdm_str_pool+24271, nb_gs_ret_u8_0
    .long 6, 0
    .quad .Lwdm_str_pool+24288, nb_gs_ret_u8_0
    .long 6, 0
    .quad .Lwdm_str_pool+24305, nb_gs_KeGetCurrentProcessorNumberEx
    .long 6, 0
    .quad .Lwdm_str_pool+24335, nb_gs_ret_u16_1
    .long 6, 0
    .quad .Lwdm_str_pool+24359, nb_gs_KeQueryActiveProcessorCount
    .long 6, 0
    .quad .Lwdm_str_pool+24387, nb_gs_KeQueryActiveProcessorCountEx
    .long 6, 0
    .quad .Lwdm_str_pool+24417, nb_gs_KeQueryActiveProcessors
    .long 6, 0
    .quad .Lwdm_str_pool+24441, nb_gs_ret_u16_1
    .long 6, 0
    .quad .Lwdm_str_pool+24466, nb_gs_KeQueryMaximumProcessorCount
    .long 6, 0
    .quad .Lwdm_str_pool+24495, nb_gs_KeQueryMaximumProcessorCountEx
    .long 6, 0
    .quad .Lwdm_str_pool+24526, nb_gs_KeQueryTimeIncrement
    .long 6, 0
    .quad .Lwdm_str_pool+24547, nb_gs_MmGetSystemRoutineAddress
    .long 6, 0
    .quad .Lwdm_str_pool+24573, nb_gs_MmIsAddressValid
    .long 6, 0
    .quad .Lwdm_str_pool+24590, nb_gs_ProbeForRead
    .long 6, 0
    .quad .Lwdm_str_pool+24603, nb_gs_ProbeForWrite
    .long 6, 0
    .quad .Lwdm_str_pool+24617, nb_gs_RtlAnsiStringToUnicodeSize
    .long 2, 0
    .quad .Lwdm_str_pool+24644, nb_gs_RtlAppendUnicodeStringToString
    .long 2, 0
    .quad .Lwdm_str_pool+24675, nb_gs_RtlAppendUnicodeToString
    .long 2, 0
    .quad .Lwdm_str_pool+24700, nb_gs_RtlAreBitsClear
    .long 3, 0
    .quad .Lwdm_str_pool+24716, nb_gs_RtlAreBitsClearEx
    .long 3, 0
    .quad .Lwdm_str_pool+24734, nb_gs_RtlAreBitsSet
    .long 3, 0
    .quad .Lwdm_str_pool+24748, nb_gs_RtlAreBitsSetEx
    .long 3, 0
    .quad .Lwdm_str_pool+24764, nb_gs_RtlCharToInteger
    .long 2, 0
    .quad .Lwdm_str_pool+24781, nb_gs_RtlClearAllBits
    .long 3, 0
    .quad .Lwdm_str_pool+24797, nb_gs_RtlClearAllBitsEx
    .long 3, 0
    .quad .Lwdm_str_pool+24815, nb_gs_RtlClearBit
    .long 3, 0
    .quad .Lwdm_str_pool+24827, nb_gs_RtlClearBitEx
    .long 3, 0
    .quad .Lwdm_str_pool+24841, nb_gs_RtlClearBits
    .long 3, 0
    .quad .Lwdm_str_pool+24854, nb_gs_RtlClearBitsEx
    .long 3, 0
    .quad .Lwdm_str_pool+24869, nb_gs_RtlCompareMemory
    .long 2, 0
    .quad .Lwdm_str_pool+24886, nb_gs_RtlCompareMemoryUlong
    .long 2, 0
    .quad .Lwdm_str_pool+24908, nb_gs_RtlCompareString
    .long 2, 0
    .quad .Lwdm_str_pool+24925, nb_gs_RtlCompareUnicodeString
    .long 2, 0
    .quad .Lwdm_str_pool+24949, nb_gs_RtlCompareUnicodeStrings
    .long 2, 0
    .quad .Lwdm_str_pool+24974, nb_gs_RtlCopyBitMap
    .long 3, 0
    .quad .Lwdm_str_pool+24988, nb_gs_RtlCopyBitMapEx
    .long 3, 0
    .quad .Lwdm_str_pool+25004, nb_gs_RtlCopyLuid
    .long 4, 0
    .quad .Lwdm_str_pool+25016, nb_gs_memcpy
    .long 2, 0
    .quad .Lwdm_str_pool+25030, nb_gs_memcpy
    .long 2, 0
    .quad .Lwdm_str_pool+25055, nb_gs_RtlCopySid
    .long 4, 0
    .quad .Lwdm_str_pool+25066, nb_gs_RtlCopyString
    .long 2, 0
    .quad .Lwdm_str_pool+25080, nb_gs_RtlCopyUnicodeString
    .long 2, 0
    .quad .Lwdm_str_pool+25101, nb_gs_towlower
    .long 2, 0
    .quad .Lwdm_str_pool+25124, nb_gs_RtlEqualLuid
    .long 4, 0
    .quad .Lwdm_str_pool+25137, nb_gs_RtlEqualSid
    .long 4, 0
    .quad .Lwdm_str_pool+25149, nb_gs_RtlEqualString
    .long 2, 0
    .quad .Lwdm_str_pool+25164, nb_gs_RtlEqualUnicodeString
    .long 2, 0
    .quad .Lwdm_str_pool+25186, nb_gs_RtlEqualWnfChangeStamps
    .long 4, 0
    .quad .Lwdm_str_pool+25210, nb_gs_RtlFillMemory
    .long 2, 0
    .quad .Lwdm_str_pool+25224, nb_gs_RtlFillMemory
    .long 2, 0
    .quad .Lwdm_str_pool+25249, nb_gs_RtlFindClearBits
    .long 3, 0
    .quad .Lwdm_str_pool+25266, nb_gs_RtlFindClearBitsAndSet
    .long 3, 0
    .quad .Lwdm_str_pool+25289, nb_gs_RtlFindSetBits
    .long 3, 0
    .quad .Lwdm_str_pool+25304, nb_gs_RtlFindSetBitsAndClear
    .long 3, 0
    .quad .Lwdm_str_pool+25327, nb_gs_RtlGetVersion
    .long 6, 0
    .quad .Lwdm_str_pool+25341, nb_gs_RtlHashUnicodeString
    .long 2, 0
    .quad .Lwdm_str_pool+25362, nb_gs_RtlInitAnsiString
    .long 2, 0
    .quad .Lwdm_str_pool+25380, nb_gs_RtlInitAnsiStringEx
    .long 2, 0
    .quad .Lwdm_str_pool+25400, nb_gs_RtlInitAnsiString
    .long 2, 0
    .quad .Lwdm_str_pool+25414, nb_gs_RtlInitAnsiStringEx
    .long 2, 0
    .quad .Lwdm_str_pool+25430, nb_gs_RtlInitAnsiString
    .long 2, 0
    .quad .Lwdm_str_pool+25448, nb_gs_RtlInitAnsiStringEx
    .long 2, 0
    .quad .Lwdm_str_pool+25468, nb_gs_RtlInitUnicodeString
    .long 2, 0
    .quad .Lwdm_str_pool+25489, nb_gs_RtlInitUnicodeStringEx
    .long 2, 0
    .quad .Lwdm_str_pool+25512, nb_gs_RtlInitializeBitMap
    .long 3, 0
    .quad .Lwdm_str_pool+25532, nb_gs_RtlInitializeBitMapEx
    .long 3, 0
    .quad .Lwdm_str_pool+25554, nb_gs_RtlInitializeSid
    .long 4, 0
    .quad .Lwdm_str_pool+25571, nb_gs_RtlIntegerToChar
    .long 2, 0
    .quad .Lwdm_str_pool+25588, nb_gs_RtlIntegerToUnicode
    .long 2, 0
    .quad .Lwdm_str_pool+25608, nb_gs_RtlIntegerToUnicodeString
    .long 2, 0
    .quad .Lwdm_str_pool+25634, nb_gs_RtlLengthSid
    .long 4, 0
    .quad .Lwdm_str_pool+25647, nb_gs_memmove
    .long 2, 0
    .quad .Lwdm_str_pool+25661, nb_gs_RtlNumberOfClearBits
    .long 3, 0
    .quad .Lwdm_str_pool+25682, nb_gs_RtlNumberOfClearBitsEx
    .long 3, 0
    .quad .Lwdm_str_pool+25705, nb_gs_RtlNumberOfClearBitsInRange
    .long 3, 0
    .quad .Lwdm_str_pool+25733, nb_gs_RtlNumberOfSetBits
    .long 3, 0
    .quad .Lwdm_str_pool+25752, nb_gs_RtlNumberOfSetBitsEx
    .long 3, 0
    .quad .Lwdm_str_pool+25773, nb_gs_RtlNumberOfSetBitsInRange
    .long 3, 0
    .quad .Lwdm_str_pool+25799, nb_gs_RtlNumberOfSetBitsInRangeEx
    .long 3, 0
    .quad .Lwdm_str_pool+25827, nb_gs_RtlNumberOfSetBitsUlongPtr
    .long 3, 0
    .quad .Lwdm_str_pool+25854, nb_gs_RtlPrefixUnicodeString
    .long 2, 0
    .quad .Lwdm_str_pool+25877, nb_gs_RtlSetAllBits
    .long 3, 0
    .quad .Lwdm_str_pool+25891, nb_gs_RtlSetAllBitsEx
    .long 3, 0
    .quad .Lwdm_str_pool+25907, nb_gs_RtlSetBit
    .long 3, 0
    .quad .Lwdm_str_pool+25917, nb_gs_RtlSetBitEx
    .long 3, 0
    .quad .Lwdm_str_pool+25929, nb_gs_RtlSetBits
    .long 3, 0
    .quad .Lwdm_str_pool+25940, nb_gs_RtlSetBitsEx
    .long 3, 0
    .quad .Lwdm_str_pool+25953, nb_gs_RtlSubAuthorityCountSid
    .long 4, 0
    .quad .Lwdm_str_pool+25977, nb_gs_RtlSubAuthoritySid
    .long 4, 0
    .quad .Lwdm_str_pool+25996, nb_gs_RtlTestBit
    .long 3, 0
    .quad .Lwdm_str_pool+26007, nb_gs_RtlTestBitEx
    .long 3, 0
    .quad .Lwdm_str_pool+26020, nb_gs_RtlUnicodeStringToAnsiSize
    .long 2, 0
    .quad .Lwdm_str_pool+26047, nb_gs_RtlUnicodeStringToInt64
    .long 2, 0
    .quad .Lwdm_str_pool+26071, nb_gs_RtlUnicodeStringToInteger
    .long 2, 0
    .quad .Lwdm_str_pool+26097, nb_gs_RtlUnicodeStringToAnsiSize
    .long 2, 0
    .quad .Lwdm_str_pool+26123, nb_gs_towupper
    .long 2, 0
    .quad .Lwdm_str_pool+26144, nb_gs_RtlValidSid
    .long 4, 0
    .quad .Lwdm_str_pool+26156, nb_gs_RtlZeroMemory
    .long 2, 0
    .quad .Lwdm_str_pool+26170, nb_gs_ZwAccessCheckAndAuditAlarm
    .long 7, 0
    .quad .Lwdm_str_pool+26197, nb_gs_ZwAddBootEntry
    .long 7, 0
    .quad .Lwdm_str_pool+26212, nb_gs_ZwAddDriverEntry
    .long 7, 0
    .quad .Lwdm_str_pool+26229, nb_gs_ZwAdjustPrivilegesToken
    .long 7, 0
    .quad .Lwdm_str_pool+26253, nb_gs_ZwAlertThread
    .long 7, 0
    .quad .Lwdm_str_pool+26267, nb_gs_ZwAllocateLocallyUniqueId
    .long 7, 0
    .quad .Lwdm_str_pool+26293, nb_gs_ZwAllocateReserveObject
    .long 7, 0
    .quad .Lwdm_str_pool+26317, nb_gs_ZwAllocateVirtualMemory
    .long 7, 0
    .quad .Lwdm_str_pool+26341, nb_gs_ZwAllocateVirtualMemoryEx
    .long 7, 0
    .quad .Lwdm_str_pool+26367, nb_gs_ZwAlpcAcceptConnectPort
    .long 7, 0
    .quad .Lwdm_str_pool+26391, nb_gs_ZwAlpcCancelMessage
    .long 7, 0
    .quad .Lwdm_str_pool+26411, nb_gs_ZwAlpcConnectPort
    .long 7, 0
    .quad .Lwdm_str_pool+26429, nb_gs_ZwAlpcConnectPortEx
    .long 7, 0
    .quad .Lwdm_str_pool+26449, nb_gs_ZwAlpcCreatePort
    .long 7, 0
    .quad .Lwdm_str_pool+26466, nb_gs_ZwAlpcCreatePortSection
    .long 7, 0
    .quad .Lwdm_str_pool+26490, nb_gs_ZwAlpcCreateResourceReserve
    .long 7, 0
    .quad .Lwdm_str_pool+26518, nb_gs_ZwAlpcCreateSectionView
    .long 7, 0
    .quad .Lwdm_str_pool+26542, nb_gs_ZwAlpcCreateSecurityContext
    .long 7, 0
    .quad .Lwdm_str_pool+26570, nb_gs_ZwAlpcDeletePortSection
    .long 7, 0
    .quad .Lwdm_str_pool+26594, nb_gs_ZwAlpcDeleteResourceReserve
    .long 7, 0
    .quad .Lwdm_str_pool+26622, nb_gs_ZwAlpcDeleteSectionView
    .long 7, 0
    .quad .Lwdm_str_pool+26646, nb_gs_ZwAlpcDeleteSecurityContext
    .long 7, 0
    .quad .Lwdm_str_pool+26674, nb_gs_ZwAlpcDisconnectPort
    .long 7, 0
    .quad .Lwdm_str_pool+26695, nb_gs_ZwAlpcOpenSenderProcess
    .long 7, 0
    .quad .Lwdm_str_pool+26719, nb_gs_ZwAlpcOpenSenderThread
    .long 7, 0
    .quad .Lwdm_str_pool+26742, nb_gs_ZwAlpcQueryInformation
    .long 7, 0
    .quad .Lwdm_str_pool+26765, nb_gs_ZwAlpcQueryInformationMessage
    .long 7, 0
    .quad .Lwdm_str_pool+26795, nb_gs_ZwAlpcSendWaitReceivePort
    .long 7, 0
    .quad .Lwdm_str_pool+26821, nb_gs_ZwAlpcSetInformation
    .long 7, 0
    .quad .Lwdm_str_pool+26842, nb_gs_ZwAssignProcessToJobObject
    .long 7, 0
    .quad .Lwdm_str_pool+26869, nb_gs_ZwAssociateWaitCompletionPacket
    .long 7, 0
    .quad .Lwdm_str_pool+26901, nb_gs_ZwCancelIoFile
    .long 7, 0
    .quad .Lwdm_str_pool+26916, nb_gs_ZwCancelIoFileEx
    .long 7, 0
    .quad .Lwdm_str_pool+26933, nb_gs_ZwCancelTimer
    .long 7, 0
    .quad .Lwdm_str_pool+26947, nb_gs_ZwCancelWaitCompletionPacket
    .long 7, 0
    .quad .Lwdm_str_pool+26976, nb_gs_ZwClearEvent
    .long 7, 0
    .quad .Lwdm_str_pool+26989, nb_gs_ZwClose
    .long 7, 0
    .quad .Lwdm_str_pool+26997, nb_gs_ZwCloseObjectAuditAlarm
    .long 7, 0
    .quad .Lwdm_str_pool+27021, nb_gs_ZwCommitComplete
    .long 7, 0
    .quad .Lwdm_str_pool+27038, nb_gs_ZwCommitEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+27057, nb_gs_ZwCommitRegistryTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+27085, nb_gs_ZwCommitTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+27105, nb_gs_ZwCompareTokens
    .long 7, 0
    .quad .Lwdm_str_pool+27121, nb_gs_ZwConnectPort
    .long 7, 0
    .quad .Lwdm_str_pool+27135, nb_gs_ZwCreateCpuPartition
    .long 7, 0
    .quad .Lwdm_str_pool+27156, nb_gs_ZwCreateCrossVmEvent
    .long 7, 0
    .quad .Lwdm_str_pool+27177, nb_gs_ZwCreateDirectoryObject
    .long 7, 0
    .quad .Lwdm_str_pool+27201, nb_gs_ZwCreateEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+27220, nb_gs_ZwCreateEvent
    .long 7, 0
    .quad .Lwdm_str_pool+27234, nb_gs_ZwCreateFile
    .long 7, 0
    .quad .Lwdm_str_pool+27247, nb_gs_ZwCreateIoCompletion
    .long 7, 0
    .quad .Lwdm_str_pool+27268, nb_gs_ZwCreateJobObject
    .long 7, 0
    .quad .Lwdm_str_pool+27286, nb_gs_ZwCreateKey
    .long 7, 0
    .quad .Lwdm_str_pool+27298, nb_gs_ZwCreateKeyTransacted
    .long 7, 0
    .quad .Lwdm_str_pool+27320, nb_gs_ZwCreatePartition
    .long 7, 0
    .quad .Lwdm_str_pool+27338, nb_gs_ZwCreateProcessEx
    .long 7, 0
    .quad .Lwdm_str_pool+27356, nb_gs_ZwCreateProfileEx
    .long 7, 0
    .quad .Lwdm_str_pool+27374, nb_gs_ZwCreateRegistryTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+27402, nb_gs_ZwCreateResourceManager
    .long 7, 0
    .quad .Lwdm_str_pool+27426, nb_gs_ZwCreateSection
    .long 7, 0
    .quad .Lwdm_str_pool+27442, nb_gs_ZwCreateSectionEx
    .long 7, 0
    .quad .Lwdm_str_pool+27460, nb_gs_ZwCreateSemaphore
    .long 7, 0
    .quad .Lwdm_str_pool+27478, nb_gs_ZwCreateSymbolicLinkObject
    .long 7, 0
    .quad .Lwdm_str_pool+27505, nb_gs_ZwCreateTimer
    .long 7, 0
    .quad .Lwdm_str_pool+27519, nb_gs_ZwCreateTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+27539, nb_gs_ZwCreateTransactionManager
    .long 7, 0
    .quad .Lwdm_str_pool+27566, nb_gs_ZwCreateWaitCompletionPacket
    .long 7, 0
    .quad .Lwdm_str_pool+27595, nb_gs_ZwCreateWnfStateName
    .long 7, 0
    .quad .Lwdm_str_pool+27616, nb_gs_ZwDeleteBootEntry
    .long 7, 0
    .quad .Lwdm_str_pool+27634, nb_gs_ZwDeleteDriverEntry
    .long 7, 0
    .quad .Lwdm_str_pool+27654, nb_gs_ZwDeleteFile
    .long 7, 0
    .quad .Lwdm_str_pool+27667, nb_gs_ZwDeleteKey
    .long 7, 0
    .quad .Lwdm_str_pool+27679, nb_gs_ZwDeleteValueKey
    .long 7, 0
    .quad .Lwdm_str_pool+27696, nb_gs_ZwDeleteWnfStateData
    .long 7, 0
    .quad .Lwdm_str_pool+27717, nb_gs_ZwDeleteWnfStateName
    .long 7, 0
    .quad .Lwdm_str_pool+27738, nb_gs_ZwDeviceIoControlFile
    .long 7, 0
    .quad .Lwdm_str_pool+27760, nb_gs_ZwDisplayString
    .long 7, 0
    .quad .Lwdm_str_pool+27776, nb_gs_ZwDuplicateObject
    .long 7, 0
    .quad .Lwdm_str_pool+27794, nb_gs_ZwDuplicateToken
    .long 7, 0
    .quad .Lwdm_str_pool+27811, nb_gs_ZwEnumerateBootEntries
    .long 7, 0
    .quad .Lwdm_str_pool+27834, nb_gs_ZwEnumerateDriverEntries
    .long 7, 0
    .quad .Lwdm_str_pool+27859, nb_gs_ZwEnumerateKey
    .long 7, 0
    .quad .Lwdm_str_pool+27874, nb_gs_ZwEnumerateTransactionObject
    .long 7, 0
    .quad .Lwdm_str_pool+27903, nb_gs_ZwEnumerateValueKey
    .long 7, 0
    .quad .Lwdm_str_pool+27923, nb_gs_ZwFlushBuffersFile
    .long 7, 0
    .quad .Lwdm_str_pool+27942, nb_gs_ZwFlushBuffersFileEx
    .long 7, 0
    .quad .Lwdm_str_pool+27963, nb_gs_ZwFlushInstructionCache
    .long 7, 0
    .quad .Lwdm_str_pool+27987, nb_gs_ZwFlushKey
    .long 7, 0
    .quad .Lwdm_str_pool+27998, nb_gs_ZwFlushVirtualMemory
    .long 7, 0
    .quad .Lwdm_str_pool+28019, nb_gs_ZwFreeVirtualMemory
    .long 7, 0
    .quad .Lwdm_str_pool+28039, nb_gs_ZwFsControlFile
    .long 7, 0
    .quad .Lwdm_str_pool+28055, nb_gs_ZwGetCachedSigningLevel
    .long 7, 0
    .quad .Lwdm_str_pool+28079, nb_gs_ZwGetNextProcess
    .long 7, 0
    .quad .Lwdm_str_pool+28096, nb_gs_ZwGetNextThread
    .long 7, 0
    .quad .Lwdm_str_pool+28112, nb_gs_ZwGetNotificationResourceManager
    .long 7, 0
    .quad .Lwdm_str_pool+28145, nb_gs_ZwGetWriteWatch
    .long 7, 0
    .quad .Lwdm_str_pool+28161, nb_gs_ZwImpersonateAnonymousToken
    .long 7, 0
    .quad .Lwdm_str_pool+28189, nb_gs_ZwInitiatePowerAction
    .long 7, 0
    .quad .Lwdm_str_pool+28211, nb_gs_ZwIsProcessInJob
    .long 7, 0
    .quad .Lwdm_str_pool+28228, nb_gs_ZwLoadDriver
    .long 7, 0
    .quad .Lwdm_str_pool+28241, nb_gs_ZwLoadKey
    .long 7, 0
    .quad .Lwdm_str_pool+28251, nb_gs_ZwLoadKeyEx
    .long 7, 0
    .quad .Lwdm_str_pool+28263, nb_gs_ZwLockFile
    .long 7, 0
    .quad .Lwdm_str_pool+28274, nb_gs_ZwLockProductActivationKeys
    .long 7, 0
    .quad .Lwdm_str_pool+28302, nb_gs_ZwLockVirtualMemory
    .long 7, 0
    .quad .Lwdm_str_pool+28322, nb_gs_ZwMakeTemporaryObject
    .long 7, 0
    .quad .Lwdm_str_pool+28344, nb_gs_ZwManageHotPatch
    .long 7, 0
    .quad .Lwdm_str_pool+28361, nb_gs_ZwManagePartition
    .long 7, 0
    .quad .Lwdm_str_pool+28379, nb_gs_ZwMapViewOfSection
    .long 7, 0
    .quad .Lwdm_str_pool+28398, nb_gs_ZwMapViewOfSectionEx
    .long 7, 0
    .quad .Lwdm_str_pool+28419, nb_gs_ZwModifyBootEntry
    .long 7, 0
    .quad .Lwdm_str_pool+28437, nb_gs_ZwModifyDriverEntry
    .long 7, 0
    .quad .Lwdm_str_pool+28457, nb_gs_ZwNotifyChangeDirectoryFile
    .long 7, 0
    .quad .Lwdm_str_pool+28485, nb_gs_ZwNotifyChangeDirectoryFileEx
    .long 7, 0
    .quad .Lwdm_str_pool+28515, nb_gs_ZwNotifyChangeKey
    .long 7, 0
    .quad .Lwdm_str_pool+28533, nb_gs_ZwNotifyChangeSession
    .long 7, 0
    .quad .Lwdm_str_pool+28555, nb_gs_ZwOpenCpuPartition
    .long 7, 0
    .quad .Lwdm_str_pool+28574, nb_gs_ZwOpenDirectoryObject
    .long 7, 0
    .quad .Lwdm_str_pool+28596, nb_gs_ZwOpenEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+28613, nb_gs_ZwOpenEvent
    .long 7, 0
    .quad .Lwdm_str_pool+28625, nb_gs_ZwOpenFile
    .long 7, 0
    .quad .Lwdm_str_pool+28636, nb_gs_ZwOpenJobObject
    .long 7, 0
    .quad .Lwdm_str_pool+28652, nb_gs_ZwOpenKey
    .long 7, 0
    .quad .Lwdm_str_pool+28662, nb_gs_ZwOpenKeyEx
    .long 7, 0
    .quad .Lwdm_str_pool+28674, nb_gs_ZwOpenKeyTransacted
    .long 7, 0
    .quad .Lwdm_str_pool+28694, nb_gs_ZwOpenKeyTransactedEx
    .long 7, 0
    .quad .Lwdm_str_pool+28716, nb_gs_ZwOpenPartition
    .long 7, 0
    .quad .Lwdm_str_pool+28732, nb_gs_ZwOpenProcess
    .long 7, 0
    .quad .Lwdm_str_pool+28746, nb_gs_ZwOpenProcessToken
    .long 7, 0
    .quad .Lwdm_str_pool+28765, nb_gs_ZwOpenProcessTokenEx
    .long 7, 0
    .quad .Lwdm_str_pool+28786, nb_gs_ZwOpenRegistryTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+28812, nb_gs_ZwOpenResourceManager
    .long 7, 0
    .quad .Lwdm_str_pool+28834, nb_gs_ZwOpenSection
    .long 7, 0
    .quad .Lwdm_str_pool+28848, nb_gs_ZwOpenSession
    .long 7, 0
    .quad .Lwdm_str_pool+28862, nb_gs_ZwOpenSymbolicLinkObject
    .long 7, 0
    .quad .Lwdm_str_pool+28887, nb_gs_ZwOpenThread
    .long 7, 0
    .quad .Lwdm_str_pool+28900, nb_gs_ZwOpenThreadToken
    .long 7, 0
    .quad .Lwdm_str_pool+28918, nb_gs_ZwOpenThreadTokenEx
    .long 7, 0
    .quad .Lwdm_str_pool+28938, nb_gs_ZwOpenTimer
    .long 7, 0
    .quad .Lwdm_str_pool+28950, nb_gs_ZwOpenTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+28968, nb_gs_ZwOpenTransactionManager
    .long 7, 0
    .quad .Lwdm_str_pool+28993, nb_gs_ZwPowerInformation
    .long 7, 0
    .quad .Lwdm_str_pool+29012, nb_gs_ZwPrePrepareComplete
    .long 7, 0
    .quad .Lwdm_str_pool+29033, nb_gs_ZwPrePrepareEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+29056, nb_gs_ZwPrepareComplete
    .long 7, 0
    .quad .Lwdm_str_pool+29074, nb_gs_ZwPrepareEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+29094, nb_gs_ZwPropagationComplete
    .long 7, 0
    .quad .Lwdm_str_pool+29116, nb_gs_ZwPropagationFailed
    .long 7, 0
    .quad .Lwdm_str_pool+29136, nb_gs_ZwProtectVirtualMemory
    .long 7, 0
    .quad .Lwdm_str_pool+29159, nb_gs_ZwPulseEvent
    .long 7, 0
    .quad .Lwdm_str_pool+29172, nb_gs_ZwQueryBootEntryOrder
    .long 7, 0
    .quad .Lwdm_str_pool+29194, nb_gs_ZwQueryBootOptions
    .long 7, 0
    .quad .Lwdm_str_pool+29213, nb_gs_ZwQueryDefaultLocale
    .long 7, 0
    .quad .Lwdm_str_pool+29234, nb_gs_ZwQueryDefaultUILanguage
    .long 7, 0
    .quad .Lwdm_str_pool+29259, nb_gs_ZwQueryDirectoryFile
    .long 7, 0
    .quad .Lwdm_str_pool+29280, nb_gs_ZwQueryDirectoryFileEx
    .long 7, 0
    .quad .Lwdm_str_pool+29303, nb_gs_ZwQueryDirectoryObject
    .long 7, 0
    .quad .Lwdm_str_pool+29326, nb_gs_ZwQueryDriverEntryOrder
    .long 7, 0
    .quad .Lwdm_str_pool+29350, nb_gs_ZwQueryEaFile
    .long 7, 0
    .quad .Lwdm_str_pool+29364, nb_gs_ZwQueryFullAttributesFile
    .long 7, 0
    .quad .Lwdm_str_pool+29390, nb_gs_ZwQueryInformationByName
    .long 7, 0
    .quad .Lwdm_str_pool+29415, nb_gs_ZwQueryInformationCpuPartition
    .long 7, 0
    .quad .Lwdm_str_pool+29446, nb_gs_ZwQueryInformationEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+29475, nb_gs_ZwQueryInformationFile
    .long 7, 0
    .quad .Lwdm_str_pool+29498, nb_gs_ZwQueryInformationJobObject
    .long 7, 0
    .quad .Lwdm_str_pool+29526, nb_gs_ZwQueryInformationProcess
    .long 7, 0
    .quad .Lwdm_str_pool+29552, nb_gs_ZwQueryInformationResourceManager
    .long 7, 0
    .quad .Lwdm_str_pool+29586, nb_gs_ZwQueryInformationThread
    .long 7, 0
    .quad .Lwdm_str_pool+29611, nb_gs_ZwQueryInformationToken
    .long 7, 0
    .quad .Lwdm_str_pool+29635, nb_gs_ZwQueryInformationTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+29665, nb_gs_ZwQueryInformationTransactionManager
    .long 7, 0
    .quad .Lwdm_str_pool+29702, nb_gs_ZwQueryInstallUILanguage
    .long 7, 0
    .quad .Lwdm_str_pool+29727, nb_gs_ZwQueryIntervalProfile
    .long 7, 0
    .quad .Lwdm_str_pool+29750, nb_gs_ZwQueryKey
    .long 7, 0
    .quad .Lwdm_str_pool+29761, nb_gs_ZwQueryLicenseValue
    .long 7, 0
    .quad .Lwdm_str_pool+29781, nb_gs_ZwQueryObject
    .long 7, 0
    .quad .Lwdm_str_pool+29795, nb_gs_ZwQueryQuotaInformationFile
    .long 7, 0
    .quad .Lwdm_str_pool+29823, nb_gs_ZwQuerySection
    .long 7, 0
    .quad .Lwdm_str_pool+29838, nb_gs_ZwQuerySecurityAttributesToken
    .long 7, 0
    .quad .Lwdm_str_pool+29869, nb_gs_ZwQuerySecurityObject
    .long 7, 0
    .quad .Lwdm_str_pool+29891, nb_gs_ZwQuerySecurityPolicy
    .long 7, 0
    .quad .Lwdm_str_pool+29913, nb_gs_ZwQuerySymbolicLinkObject
    .long 7, 0
    .quad .Lwdm_str_pool+29939, nb_gs_ZwQuerySystemEnvironmentValueEx
    .long 7, 0
    .quad .Lwdm_str_pool+29971, nb_gs_ZwQuerySystemInformation
    .long 7, 0
    .quad .Lwdm_str_pool+29996, nb_gs_ZwQuerySystemInformationEx
    .long 7, 0
    .quad .Lwdm_str_pool+30023, nb_gs_ZwQueryTimerResolution
    .long 7, 0
    .quad .Lwdm_str_pool+30046, nb_gs_ZwQueryValueKey
    .long 7, 0
    .quad .Lwdm_str_pool+30062, nb_gs_ZwQueryVirtualMemory
    .long 7, 0
    .quad .Lwdm_str_pool+30083, nb_gs_ZwQueryVolumeInformationFile
    .long 7, 0
    .quad .Lwdm_str_pool+30112, nb_gs_ZwQueryWnfStateData
    .long 7, 0
    .quad .Lwdm_str_pool+30132, nb_gs_ZwQueryWnfStateNameInformation
    .long 7, 0
    .quad .Lwdm_str_pool+30163, nb_gs_ZwReadFile
    .long 7, 0
    .quad .Lwdm_str_pool+30174, nb_gs_ZwReadOnlyEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+30195, nb_gs_ZwRecoverEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+30215, nb_gs_ZwRecoverResourceManager
    .long 7, 0
    .quad .Lwdm_str_pool+30240, nb_gs_ZwRecoverTransactionManager
    .long 7, 0
    .quad .Lwdm_str_pool+30268, nb_gs_ZwReleaseSemaphore
    .long 7, 0
    .quad .Lwdm_str_pool+30287, nb_gs_ZwRemoveIoCompletion
    .long 7, 0
    .quad .Lwdm_str_pool+30308, nb_gs_ZwRemoveIoCompletionEx
    .long 7, 0
    .quad .Lwdm_str_pool+30331, nb_gs_ZwRenameKey
    .long 7, 0
    .quad .Lwdm_str_pool+30343, nb_gs_ZwReplaceKey
    .long 7, 0
    .quad .Lwdm_str_pool+30356, nb_gs_ZwRequestPort
    .long 7, 0
    .quad .Lwdm_str_pool+30370, nb_gs_ZwRequestWaitReplyPort
    .long 7, 0
    .quad .Lwdm_str_pool+30393, nb_gs_ZwResetEvent
    .long 7, 0
    .quad .Lwdm_str_pool+30406, nb_gs_ZwResetWriteWatch
    .long 7, 0
    .quad .Lwdm_str_pool+30424, nb_gs_ZwRestoreKey
    .long 7, 0
    .quad .Lwdm_str_pool+30437, nb_gs_ZwResumeThread
    .long 7, 0
    .quad .Lwdm_str_pool+30452, nb_gs_ZwRollbackComplete
    .long 7, 0
    .quad .Lwdm_str_pool+30471, nb_gs_ZwRollbackEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+30492, nb_gs_ZwRollbackRegistryTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+30522, nb_gs_ZwRollbackTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+30544, nb_gs_ZwSaveKey
    .long 7, 0
    .quad .Lwdm_str_pool+30554, nb_gs_ZwSaveKeyEx
    .long 7, 0
    .quad .Lwdm_str_pool+30566, nb_gs_ZwSecureConnectPort
    .long 7, 0
    .quad .Lwdm_str_pool+30586, nb_gs_ZwSetBootEntryOrder
    .long 7, 0
    .quad .Lwdm_str_pool+30606, nb_gs_ZwSetBootOptions
    .long 7, 0
    .quad .Lwdm_str_pool+30623, nb_gs_ZwSetCachedSigningLevel
    .long 7, 0
    .quad .Lwdm_str_pool+30647, nb_gs_ZwSetDefaultLocale
    .long 7, 0
    .quad .Lwdm_str_pool+30666, nb_gs_ZwSetDefaultUILanguage
    .long 7, 0
    .quad .Lwdm_str_pool+30689, nb_gs_ZwSetDriverEntryOrder
    .long 7, 0
    .quad .Lwdm_str_pool+30711, nb_gs_ZwSetEaFile
    .long 7, 0
    .quad .Lwdm_str_pool+30723, nb_gs_ZwSetEvent
    .long 7, 0
    .quad .Lwdm_str_pool+30734, nb_gs_ZwSetInformationCpuPartition
    .long 7, 0
    .quad .Lwdm_str_pool+30763, nb_gs_ZwSetInformationEnlistment
    .long 7, 0
    .quad .Lwdm_str_pool+30790, nb_gs_ZwSetInformationFile
    .long 7, 0
    .quad .Lwdm_str_pool+30811, nb_gs_ZwSetInformationJobObject
    .long 7, 0
    .quad .Lwdm_str_pool+30837, nb_gs_ZwSetInformationKey
    .long 7, 0
    .quad .Lwdm_str_pool+30857, nb_gs_ZwSetInformationObject
    .long 7, 0
    .quad .Lwdm_str_pool+30880, nb_gs_ZwSetInformationProcess
    .long 7, 0
    .quad .Lwdm_str_pool+30904, nb_gs_ZwSetInformationResourceManager
    .long 7, 0
    .quad .Lwdm_str_pool+30936, nb_gs_ZwSetInformationThread
    .long 7, 0
    .quad .Lwdm_str_pool+30959, nb_gs_ZwSetInformationToken
    .long 7, 0
    .quad .Lwdm_str_pool+30981, nb_gs_ZwSetInformationTransaction
    .long 7, 0
    .quad .Lwdm_str_pool+31009, nb_gs_ZwSetInformationVirtualMemory
    .long 7, 0
    .quad .Lwdm_str_pool+31039, nb_gs_ZwSetIntervalProfile
    .long 7, 0
    .quad .Lwdm_str_pool+31060, nb_gs_ZwSetIoCompletion
    .long 7, 0
    .quad .Lwdm_str_pool+31078, nb_gs_ZwSetIoCompletionEx
    .long 7, 0
    .quad .Lwdm_str_pool+31098, nb_gs_ZwSetQuotaInformationFile
    .long 7, 0
    .quad .Lwdm_str_pool+31124, nb_gs_ZwSetSecurityObject
    .long 7, 0
    .quad .Lwdm_str_pool+31144, nb_gs_ZwSetSystemEnvironmentValueEx
    .long 7, 0
    .quad .Lwdm_str_pool+31174, nb_gs_ZwSetSystemInformation
    .long 7, 0
    .quad .Lwdm_str_pool+31197, nb_gs_ZwSetSystemTime
    .long 7, 0
    .quad .Lwdm_str_pool+31213, nb_gs_ZwSetTimer
    .long 7, 0
    .quad .Lwdm_str_pool+31224, nb_gs_ZwSetTimerEx
    .long 7, 0
    .quad .Lwdm_str_pool+31237, nb_gs_ZwSetTimerResolution
    .long 7, 0
    .quad .Lwdm_str_pool+31258, nb_gs_ZwSetValueKey
    .long 7, 0
    .quad .Lwdm_str_pool+31272, nb_gs_ZwSetVolumeInformationFile
    .long 7, 0
    .quad .Lwdm_str_pool+31299, nb_gs_ZwStartProfile
    .long 7, 0
    .quad .Lwdm_str_pool+31314, nb_gs_ZwStopProfile
    .long 7, 0
    .quad .Lwdm_str_pool+31328, nb_gs_ZwSuspendThread
    .long 7, 0
    .quad .Lwdm_str_pool+31344, nb_gs_ZwSystemDebugControl
    .long 7, 0
    .quad .Lwdm_str_pool+31365, nb_gs_ZwTerminateJobObject
    .long 7, 0
    .quad .Lwdm_str_pool+31386, nb_gs_ZwTerminateProcess
    .long 7, 0
    .quad .Lwdm_str_pool+31405, nb_gs_ZwTraceControl
    .long 7, 0
    .quad .Lwdm_str_pool+31420, nb_gs_ZwTraceEvent
    .long 7, 0
    .quad .Lwdm_str_pool+31433, nb_gs_ZwTranslateFilePath
    .long 7, 0
    .quad .Lwdm_str_pool+31453, nb_gs_ZwUnloadDriver
    .long 7, 0
    .quad .Lwdm_str_pool+31468, nb_gs_ZwUnloadKey
    .long 7, 0
    .quad .Lwdm_str_pool+31480, nb_gs_ZwUnloadKey2
    .long 7, 0
    .quad .Lwdm_str_pool+31493, nb_gs_ZwUnloadKeyEx
    .long 7, 0
    .quad .Lwdm_str_pool+31507, nb_gs_ZwUnlockFile
    .long 7, 0
    .quad .Lwdm_str_pool+31520, nb_gs_ZwUnlockVirtualMemory
    .long 7, 0
    .quad .Lwdm_str_pool+31542, nb_gs_ZwUnmapViewOfSection
    .long 7, 0
    .quad .Lwdm_str_pool+31563, nb_gs_ZwUpdateWnfStateData
    .long 7, 0
    .quad .Lwdm_str_pool+31584, nb_gs_ZwWaitForMultipleObjects
    .long 7, 0
    .quad .Lwdm_str_pool+31609, nb_gs_ZwWaitForSingleObject
    .long 7, 0
    .quad .Lwdm_str_pool+31631, nb_gs_ZwWriteFile
    .long 7, 0
    .quad .Lwdm_str_pool+31643, nb_gs_ZwYieldExecution
    .long 7, 0
    .quad .Lwdm_str_pool+31660, nb_gs__stricmp
    .long 1, 0
    .quad .Lwdm_str_pool+31669, nb_gs__strlwr
    .long 1, 0
    .quad .Lwdm_str_pool+31677, nb_gs__strnicmp
    .long 1, 0
    .quad .Lwdm_str_pool+31687, nb_gs__strnset
    .long 1, 0
    .quad .Lwdm_str_pool+31696, nb_gs__strnset_s
    .long 1, 0
    .quad .Lwdm_str_pool+31707, nb_gs__strrev
    .long 1, 0
    .quad .Lwdm_str_pool+31715, nb_gs__strset
    .long 1, 0
    .quad .Lwdm_str_pool+31723, nb_gs__strset_s
    .long 1, 0
    .quad .Lwdm_str_pool+31733, nb_gs__strtoui64
    .long 1, 0
    .quad .Lwdm_str_pool+31744, nb_gs__strupr
    .long 1, 0
    .quad .Lwdm_str_pool+31752, nb_gs__wcsicmp
    .long 1, 0
    .quad .Lwdm_str_pool+31761, nb_gs__wcslwr
    .long 1, 0
    .quad .Lwdm_str_pool+31769, nb_gs__wcslwr_s
    .long 1, 0
    .quad .Lwdm_str_pool+31779, nb_gs__wcsnicmp
    .long 1, 0
    .quad .Lwdm_str_pool+31789, nb_gs__wcsnset
    .long 1, 0
    .quad .Lwdm_str_pool+31798, nb_gs__wcsnset_s
    .long 1, 0
    .quad .Lwdm_str_pool+31809, nb_gs__wcsrev
    .long 1, 0
    .quad .Lwdm_str_pool+31817, nb_gs__wcsset_s
    .long 1, 0
    .quad .Lwdm_str_pool+31827, nb_gs__wcsupr
    .long 1, 0
    .quad .Lwdm_str_pool+31835, nb_gs_atol
    .long 1, 0
    .quad .Lwdm_str_pool+31840, nb_gs_atol
    .long 1, 0
    .quad .Lwdm_str_pool+31845, nb_gs_isdigit
    .long 1, 0
    .quad .Lwdm_str_pool+31853, nb_gs_islower
    .long 1, 0
    .quad .Lwdm_str_pool+31861, nb_gs_isprint
    .long 1, 0
    .quad .Lwdm_str_pool+31869, nb_gs_isspace
    .long 1, 0
    .quad .Lwdm_str_pool+31877, nb_gs_isupper
    .long 1, 0
    .quad .Lwdm_str_pool+31885, nb_gs_isxdigit
    .long 1, 0
    .quad .Lwdm_str_pool+31894, nb_gs_memchr
    .long 1, 0
    .quad .Lwdm_str_pool+31901, nb_gs_memcmp
    .long 1, 0
    .quad .Lwdm_str_pool+31908, nb_gs_memcpy
    .long 1, 0
    .quad .Lwdm_str_pool+31915, nb_gs_memcpy_s
    .long 1, 0
    .quad .Lwdm_str_pool+31924, nb_gs_memmove
    .long 1, 0
    .quad .Lwdm_str_pool+31932, nb_gs_memmove_s
    .long 1, 0
    .quad .Lwdm_str_pool+31942, nb_gs_memset
    .long 1, 0
    .quad .Lwdm_str_pool+31949, nb_gs_strcat
    .long 1, 0
    .quad .Lwdm_str_pool+31956, nb_gs_strcat_s
    .long 1, 0
    .quad .Lwdm_str_pool+31965, nb_gs_strchr
    .long 1, 0
    .quad .Lwdm_str_pool+31972, nb_gs_strcmp
    .long 1, 0
    .quad .Lwdm_str_pool+31979, nb_gs_strcpy
    .long 1, 0
    .quad .Lwdm_str_pool+31986, nb_gs_strcpy_s
    .long 1, 0
    .quad .Lwdm_str_pool+31995, nb_gs_strlen
    .long 1, 0
    .quad .Lwdm_str_pool+32002, nb_gs_strncat
    .long 1, 0
    .quad .Lwdm_str_pool+32010, nb_gs_strncat_s
    .long 1, 0
    .quad .Lwdm_str_pool+32020, nb_gs_strncmp
    .long 1, 0
    .quad .Lwdm_str_pool+32028, nb_gs_strncpy
    .long 1, 0
    .quad .Lwdm_str_pool+32036, nb_gs_strncpy_s
    .long 1, 0
    .quad .Lwdm_str_pool+32046, nb_gs_strnlen
    .long 1, 0
    .quad .Lwdm_str_pool+32054, nb_gs_strrchr
    .long 1, 0
    .quad .Lwdm_str_pool+32062, nb_gs_strspn
    .long 1, 0
    .quad .Lwdm_str_pool+32069, nb_gs_strstr
    .long 1, 0
    .quad .Lwdm_str_pool+32076, nb_gs_tolower
    .long 1, 0
    .quad .Lwdm_str_pool+32084, nb_gs_toupper
    .long 1, 0
    .quad .Lwdm_str_pool+32092, nb_gs_towlower
    .long 1, 0
    .quad .Lwdm_str_pool+32101, nb_gs_towupper
    .long 1, 0
    .quad .Lwdm_str_pool+32110, nb_gs_wcscat
    .long 1, 0
    .quad .Lwdm_str_pool+32117, nb_gs_wcscat_s
    .long 1, 0
    .quad .Lwdm_str_pool+32126, nb_gs_wcschr
    .long 1, 0
    .quad .Lwdm_str_pool+32133, nb_gs_wcscmp
    .long 1, 0
    .quad .Lwdm_str_pool+32140, nb_gs_wcscpy
    .long 1, 0
    .quad .Lwdm_str_pool+32147, nb_gs_wcscpy_s
    .long 1, 0
    .quad .Lwdm_str_pool+32156, nb_gs_wcscspn
    .long 1, 0
    .quad .Lwdm_str_pool+32164, nb_gs_wcslen
    .long 1, 0
    .quad .Lwdm_str_pool+32171, nb_gs_wcsncat
    .long 1, 0
    .quad .Lwdm_str_pool+32179, nb_gs_wcsncat_s
    .long 1, 0
    .quad .Lwdm_str_pool+32189, nb_gs_wcsncmp
    .long 1, 0
    .quad .Lwdm_str_pool+32197, nb_gs_wcsncpy
    .long 1, 0
    .quad .Lwdm_str_pool+32205, nb_gs_wcsncpy_s
    .long 1, 0
    .quad .Lwdm_str_pool+32215, nb_gs_wcsnlen
    .long 1, 0
    .quad .Lwdm_str_pool+32223, nb_gs_wcsrchr
    .long 1, 0
    .quad .Lwdm_str_pool+32231, nb_gs_wcsspn
    .long 1, 0
    .quad .Lwdm_str_pool+32238, nb_gs_wcsstr
    .long 1, 0
    .quad .Lwdm_str_pool+32245, nb_gs_wcstombs
    .long 1, 0
    .quad .Lwdm_str_pool+32254, nb_gs_wcstoul
    .long 1, 0

.data
.p2align 3
.global g_wdm_ptr_shims
g_wdm_ptr_shims:
    .quad .Lwdm_str_pool+0, nb_w14_ex_alloc_pool_tag
    .quad .Lwdm_str_pool+22, nb_w14_io_build_ioctl_req
    .quad .Lwdm_str_pool+52, nb_w14_io_build_sync_fsd_req
    .quad .Lwdm_str_pool+81, nb_w14_io_csq_init
    .quad .Lwdm_str_pool+97, nb_w14_io_csq_insert_irp
    .quad .Lwdm_str_pool+112, nb_w14_io_csq_remove_next_irp
    .quad .Lwdm_str_pool+131, nb_w14_io_register_fs
    .quad .Lwdm_str_pool+152, nb_w14_io_set_startio_attrs
    .quad .Lwdm_str_pool+175, nb_w14_io_start_next_packet
    .quad .Lwdm_str_pool+193, nb_w14_io_start_packet
    .quad .Lwdm_str_pool+207, nb_w14_io_unregister_fs
    .quad .Lwdm_str_pool+230, nb_w14_iof_call_driver
    .quad .Lwdm_str_pool+244, nb_w14_ke_enter_crit_region
    .quad .Lwdm_str_pool+266, nb_w14_ke_leave_crit_region
    .quad .Lwdm_str_pool+288, nb_w14_ke_lower_irql
    .quad .Lwdm_str_pool+300, nb_w14_ke_remove_dev_queue
    .quad .Lwdm_str_pool+320, nb_w14_ke_remove_entry_dev_queue
    .quad .Lwdm_str_pool+345, nb_w14_ke_wait_single
    .quad .Lwdm_str_pool+367, nb_w14_kf_raise_irql
    .quad .Lwdm_str_pool+379, nb_w14_dbg_break_point
    .quad .Lwdm_str_pool+393, nb_va_DbgPrint
    .quad .Lwdm_str_pool+402, nb_va_DbgPrintEx
    .quad .Lwdm_str_pool+413, nb_w14_ex_free_pool
    .quad .Lwdm_str_pool+424, nb_w14_ex_get_fw_env_var
    .quad .Lwdm_str_pool+457, nb_w14_ex_get_prev_mode
    .quad .Lwdm_str_pool+475, nb_w14_ex_sys_time_to_local
    .quad .Lwdm_str_pool+499, nb_w14_io_get_dev_obj_ptr
    .quad .Lwdm_str_pool+524, nb_w14_io_register_drv_reinit
    .quad .Lwdm_str_pool+557, nb_w14_io_wmi_reg_ctrl
    .quad .Lwdm_str_pool+582, nb_w14_ke_bugcheck_ex
    .quad .Lwdm_str_pool+595, nb_w14_ke_stall_exec_proc
    .quad .Lwdm_str_pool+621, nb_w14_mm_map_io_space
    .quad .Lwdm_str_pool+634, nb_w14_mm_map_io_space_ex
    .quad .Lwdm_str_pool+649, nb_w14_mm_unmap_io_space
    .quad .Lwdm_str_pool+664, nb_w14_po_set_fixed_wake_src
    .quad .Lwdm_str_pool+685, nb_w14_rtl_guid_from_string
    .quad .Lwdm_str_pool+703, nb_w14_rtl_is_ntddi_avail
    .quad .Lwdm_str_pool+730, nb_w14_rtl_time_fields_to_time
    .quad .Lwdm_str_pool+750, nb_w14_rtl_time_to_time_fields
    .quad .Lwdm_str_pool+770, nb_w14_c_specific_handler
    .quad .Lwdm_str_pool+791, north_chkstk_probe
    .quad .Lwdm_str_pool+800, nb_w14_itoa_s
    .quad .Lwdm_str_pool+808, nb_va__vsnprintf
    .quad .Lwdm_str_pool+819, nb_va_vsprintf
    .quad .Lwdm_str_pool+828, nb_w14_ex_acq_fast_mutex_unsafe
    .quad .Lwdm_str_pool+853, nb_w14_u64_spin_lock
    .quad .Lwdm_str_pool+882, nb_w14_ex_acq_push_shared
    .quad .Lwdm_str_pool+908, nb_w14_ex_acq_res_excl
    .quad .Lwdm_str_pool+939, nb_w14_ex_acq_res_shared
    .quad .Lwdm_str_pool+967, nb_w14_ex_acq_spin_excl
    .quad .Lwdm_str_pool+994, nb_w14_ex_acq_spin_excl
    .quad .Lwdm_str_pool+1031, nb_w14_ex_acq_spin_shared
    .quad .Lwdm_str_pool+1055, nb_w14_ex_acq_spin_shared
    .quad .Lwdm_str_pool+1089, nb_w14_ex_alloc_lookaside
    .quad .Lwdm_str_pool+1119, nb_w14_ex_alloc_lookaside
    .quad .Lwdm_str_pool+1153, nb_w14_ex_alloc_lookaside
    .quad .Lwdm_str_pool+1186, nb_w14_ex_conv_push_excl_to_sh
    .quad .Lwdm_str_pool+1221, nb_w14_ex_del_lookaside
    .quad .Lwdm_str_pool+1245, nb_w14_ex_del_lookaside
    .quad .Lwdm_str_pool+1273, nb_w14_ex_del_lookaside
    .quad .Lwdm_str_pool+1300, nb_w14_ex_zero_res
    .quad .Lwdm_str_pool+1321, nb_w14_ex_free_pool2
    .quad .Lwdm_str_pool+1333, nb_w14_ex_free_lookaside
    .quad .Lwdm_str_pool+1357, nb_w14_ex_free_lookaside
    .quad .Lwdm_str_pool+1385, nb_w14_ex_free_lookaside
    .quad .Lwdm_str_pool+1412, nb_w14_ex_init_lookaside_ex
    .quad .Lwdm_str_pool+1440, nb_w14_ex_init_np_lookaside
    .quad .Lwdm_str_pool+1472, nb_w14_ex_init_p_lookaside
    .quad .Lwdm_str_pool+1503, nb_w14_u64_store_zero
    .quad .Lwdm_str_pool+1524, nb_w14_ex_zero_res
    .quad .Lwdm_str_pool+1549, nb_w14_ex_is_res_acq_excl
    .quad .Lwdm_str_pool+1583, nb_w14_ex_is_res_acq_shared
    .quad .Lwdm_str_pool+1614, nb_w14_ex_rel_fast_mutex_unsafe
    .quad .Lwdm_str_pool+1639, nb_w14_u64_store_zero
    .quad .Lwdm_str_pool+1668, nb_w14_ex_rel_push_shared
    .quad .Lwdm_str_pool+1694, nb_w14_ex_rel_res
    .quad .Lwdm_str_pool+1734, nb_w14_ex_rel_res
    .quad .Lwdm_str_pool+1765, nb_w14_ex_rel_res
    .quad .Lwdm_str_pool+1787, nb_w14_ex_rel_spin_excl
    .quad .Lwdm_str_pool+1814, nb_w14_ex_rel_spin_excl
    .quad .Lwdm_str_pool+1853, nb_w14_ex_rel_spin_shared
    .quad .Lwdm_str_pool+1877, nb_w14_ex_rel_spin_shared
    .quad .Lwdm_str_pool+1913, nb_w14_ex_try_acq_fast_mutex
    .quad .Lwdm_str_pool+1937, nb_w14_ex_acq_res_excl
    .quad .Lwdm_str_pool+1973, nb_w14_ke_bugcheck
    .quad .Lwdm_str_pool+1984, nb_w14_ke_cancel_timer
    .quad .Lwdm_str_pool+1998, nb_w14_ke_cancel_timer
    .quad .Lwdm_str_pool+2013, nb_w14_ke_clear_event
    .quad .Lwdm_str_pool+2026, nb_w14_ke_init_dev_queue
    .quad .Lwdm_str_pool+2050, nb_w14_ke_init_dpc
    .quad .Lwdm_str_pool+2066, nb_w14_ke_init_mutant
    .quad .Lwdm_str_pool+2085, nb_w14_ke_init_mutex
    .quad .Lwdm_str_pool+2103, nb_w14_ke_init_queue
    .quad .Lwdm_str_pool+2121, nb_w14_ke_init_semaphore
    .quad .Lwdm_str_pool+2143, nb_w14_ke_init_threaded_dpc
    .quad .Lwdm_str_pool+2167, nb_w14_ke_init_timer
    .quad .Lwdm_str_pool+2185, nb_w14_ke_init_timer2
    .quad .Lwdm_str_pool+2204, nb_w14_ke_init_timer_ex
    .quad .Lwdm_str_pool+2224, nb_w14_ke_insert_by_key_dev_q
    .quad .Lwdm_str_pool+2249, nb_w14_ke_insert_dev_queue
    .quad .Lwdm_str_pool+2269, nb_w14_ke_insert_head_queue
    .quad .Lwdm_str_pool+2287, nb_w14_ke_insert_queue
    .quad .Lwdm_str_pool+2301, nb_w14_ke_insert_queue_dpc
    .quad .Lwdm_str_pool+2318, nb_w14_ke_query_int_time_precise
    .quad .Lwdm_str_pool+2346, nb_w14_ke_query_sys_time_precise
    .quad .Lwdm_str_pool+2371, nb_w14_ke_query_unb_int_time
    .quad .Lwdm_str_pool+2400, nb_w14_ke_query_int_time_precise
    .quad .Lwdm_str_pool+2436, nb_w14_ke_read_disp_state
    .quad .Lwdm_str_pool+2454, nb_w14_ke_read_disp_state
    .quad .Lwdm_str_pool+2471, nb_w14_ke_read_disp_state
    .quad .Lwdm_str_pool+2488, nb_w14_ke_read_disp_state
    .quad .Lwdm_str_pool+2509, nb_w14_ke_read_state_timer
    .quad .Lwdm_str_pool+2526, nb_w14_ke_release_mutant
    .quad .Lwdm_str_pool+2542, nb_w14_ke_release_mutex
    .quad .Lwdm_str_pool+2557, nb_w14_ke_release_semaphore
    .quad .Lwdm_str_pool+2576, nb_w14_u64_store_zero
    .quad .Lwdm_str_pool+2600, nb_w14_u64_store_zero
    .quad .Lwdm_str_pool+2630, nb_w14_ke_remove_queue
    .quad .Lwdm_str_pool+2644, nb_w14_ke_remove_queue_dpc
    .quad .Lwdm_str_pool+2661, nb_w14_ke_rundown_queue
    .quad .Lwdm_str_pool+2676, nb_w14_ke_set_coalescable_timer
    .quad .Lwdm_str_pool+2698, nb_w14_ke_set_importance_dpc
    .quad .Lwdm_str_pool+2717, nb_w14_ke_set_target_proc_dpc
    .quad .Lwdm_str_pool+2741, nb_w14_ke_set_timer
    .quad .Lwdm_str_pool+2752, nb_w14_ke_set_timer_ex
    .quad .Lwdm_str_pool+2765, nb_w14_rtl_ansi_to_unicode
    .quad .Lwdm_str_pool+2794, nb_w14_rtl_unicode_to_ansi
    .quad .Lwdm_str_pool+2823, nb_w14_etw_activity_id_ctrl
    .quad .Lwdm_str_pool+2844, nb_w14_etw_register
    .quad .Lwdm_str_pool+2856, nb_w14_etw_set_info
    .quad .Lwdm_str_pool+2874, nb_w14_etw_unregister
    .quad .Lwdm_str_pool+2888, nb_w14_etw_write
    .quad .Lwdm_str_pool+2897, nb_w14_etw_write_transfer
    .quad .Lwdm_str_pool+2914, nb_w14_io_alloc_err_log
    .quad .Lwdm_str_pool+2938, nb_w14_io_attach_dev_stack
    .quad .Lwdm_str_pool+2966, nb_w14_io_create_symlink
    .quad .Lwdm_str_pool+2987, nb_w14_io_write_err_log
    .quad .Lwdm_str_pool+3008, nb_w14_u64_spin_lock
    .quad .Lwdm_str_pool+3036, nb_w14_ke_flush_queued_dpcs
    .quad .Lwdm_str_pool+3054, nb_w14_mm_map_locked_pages
    .quad .Lwdm_str_pool+3083, nb_w14_obf_deref_object
    .quad .Lwdm_str_pool+3104, nb_w14_po_reg_power_cb
    .quad .Lwdm_str_pool+3135, nb_w14_po_unreg_power_cb
    .quad .Lwdm_str_pool+3168, nb_w14_rtl_assert
    .quad .Lwdm_str_pool+3178, nb_w14_rtl_check_reg_key
    .quad .Lwdm_str_pool+3198, nb_w14_rtl_delete_reg_val
    .quad .Lwdm_str_pool+3221, nb_w14_rtl_find_lsb
    .quad .Lwdm_str_pool+3248, nb_w14_rtl_find_msb
    .quad .Lwdm_str_pool+3274, nb_w14_rtl_query_reg_vals
    .quad .Lwdm_str_pool+3297, nb_w14_rtl_write_reg_val
    .quad .Lwdm_str_pool+3319, nb_w14_purecall
    .quad .Lwdm_str_pool+3329, nb_va__vsnwprintf
    .quad .Lwdm_str_pool+3341, nb_w14_ex_acq_rundown
    .quad .Lwdm_str_pool+3368, nb_w14_ex_alloc_timer
    .quad .Lwdm_str_pool+3384, nb_w14_ex_del_timer
    .quad .Lwdm_str_pool+3398, nb_w14_u64_store_zero
    .quad .Lwdm_str_pool+3428, nb_w14_ex_rel_rundown
    .quad .Lwdm_str_pool+3455, nb_w14_ex_set_timer
    .quad .Lwdm_str_pool+3466, nb_w14_ex_wait_rundown_rel
    .quad .Lwdm_str_pool+3500, nb_w14_io_acq_remove_lock_ex
    .quad .Lwdm_str_pool+3522, nb_w14_io_alloc_irp
    .quad .Lwdm_str_pool+3536, nb_w14_io_alloc_mdl
    .quad .Lwdm_str_pool+3550, nb_w14_io_alloc_work_item
    .quad .Lwdm_str_pool+3569, nb_w14_io_build_partial_mdl
    .quad .Lwdm_str_pool+3587, nb_w14_io_cancel_irp
    .quad .Lwdm_str_pool+3599, nb_w14_io_delete_symlink
    .quad .Lwdm_str_pool+3620, nb_w14_io_detach_device
    .quad .Lwdm_str_pool+3635, nb_w14_io_free_irp
    .quad .Lwdm_str_pool+3645, nb_w14_io_free_mdl
    .quad .Lwdm_str_pool+3655, nb_w14_io_free_work_item
    .quad .Lwdm_str_pool+3670, nb_w14_io_get_attached_dev_ref
    .quad .Lwdm_str_pool+3699, nb_w14_get_current_process
    .quad .Lwdm_str_pool+3719, nb_w14_io_get_related_dev_obj
    .quad .Lwdm_str_pool+3744, nb_w14_io_init_remove_lock_ex
    .quad .Lwdm_str_pool+3769, nb_w14_io_queue_work_item
    .quad .Lwdm_str_pool+3785, nb_w14_io_queue_work_item_ex
    .quad .Lwdm_str_pool+3803, nb_w14_io_rel_remove_lock_wait
    .quad .Lwdm_str_pool+3832, nb_w14_io_rel_remove_lock_ex
    .quad .Lwdm_str_pool+3854, nb_w14_ke_acq_queued_spin
    .quad .Lwdm_str_pool+3885, nb_w14_ke_delay_exec_thread
    .quad .Lwdm_str_pool+3908, nb_w14_ke_query_perf_counter
    .quad .Lwdm_str_pool+3934, nb_w14_ke_rel_queued_spin
    .quad .Lwdm_str_pool+3965, nb_w14_ke_wait_multiple
    .quad .Lwdm_str_pool+3990, nb_w14_mm_build_mdl_np
    .quad .Lwdm_str_pool+4016, nb_w14_mm_probe_and_lock_pages
    .quad .Lwdm_str_pool+4036, nb_w14_mm_unlock_pages
    .quad .Lwdm_str_pool+4050, nb_w14_mm_unmap_locked_pages
    .quad .Lwdm_str_pool+4069, nb_w14_ob_open_obj_by_ptr
    .quad .Lwdm_str_pool+4091, nb_w14_ob_ref_obj_by_handle
    .quad .Lwdm_str_pool+4117, nb_w14_obf_ref_object
    .quad .Lwdm_str_pool+4136, nb_w14_po_call_driver
    .quad .Lwdm_str_pool+4149, nb_w14_po_set_power_state
    .quad .Lwdm_str_pool+4165, nb_w14_noop
    .quad .Lwdm_str_pool+4185, nb_w14_ps_create_sys_thread
    .quad .Lwdm_str_pool+4206, nb_w14_get_current_process
    .quad .Lwdm_str_pool+4226, nb_w14_ps_term_sys_thread
    .quad .Lwdm_str_pool+4250, nb_w14_noop
    .quad .Lwdm_str_pool+4294, nb_w14_rtl_free_ansi_string
    .quad .Lwdm_str_pool+4312, nb_w14_rtl_free_unicode_string
    .quad .Lwdm_str_pool+4333, nb_w14_rtl_get_dacl_sd
    .quad .Lwdm_str_pool+4362, nb_w14_rtl_length_sd
    .quad .Lwdm_str_pool+4390, nb_w14_rtl_notify_feat_usage
    .quad .Lwdm_str_pool+4412, nb_w14_rtl_query_feat_cfg
    .quad .Lwdm_str_pool+4441, nb_w14_rtl_query_feat_stamp
    .quad .Lwdm_str_pool+4481, nb_w14_rtl_record_feat_usage
    .quad .Lwdm_str_pool+4503, nb_w14_rtl_reg_feat_notif
    .quad .Lwdm_str_pool+4553, nb_w14_rtl_reg_feat_provider
    .quad .Lwdm_str_pool+4585, nb_w14_rtl_string_from_guid
    .quad .Lwdm_str_pool+4603, nb_w14_noop
    .quad .Lwdm_str_pool+4655, nb_w14_noop
    .quad .Lwdm_str_pool+4689, nb_w14_se_capture_subj_ctx
    .quad .Lwdm_str_pool+4713, nb_w14_se_release_subj_ctx
    .quad .Lwdm_str_pool+4737, nb_w511_DbgkWerCaptureLiveKernelDump
    .quad .Lwdm_str_pool+4766, nb_w511_ExAllocatePoolWithQuotaTag
    .quad .Lwdm_str_pool+4793, nb_w511_ExCancelTimer
    .quad .Lwdm_str_pool+4807, nb_w511_ExIsManufacturingModeEnabled
    .quad .Lwdm_str_pool+4836, nb_w511_ExQueueWorkItem
    .quad .Lwdm_str_pool+4852, 0
    .quad .Lwdm_str_pool+4869, nb_w511_HalGetBusDataByOffset
    .quad .Lwdm_str_pool+4891, 0
    .quad .Lwdm_str_pool+4908, nb_w511_IoForwardIrpSynchronously
    .quad .Lwdm_str_pool+4934, nb_w511_IoGetDeviceProperty
    .quad .Lwdm_str_pool+4954, nb_w511_IoGetFileObjectGenericMapping
    .quad .Lwdm_str_pool+4984, nb_w511_IoGetLowerDeviceObject
    .quad .Lwdm_str_pool+5007, nb_w511_IoInvalidateDeviceState
    .quad .Lwdm_str_pool+5031, nb_w511_IoOpenDeviceRegistryKey
    .quad .Lwdm_str_pool+5055, nb_w511_IoQueryFullDriverPath
    .quad .Lwdm_str_pool+5077, nb_w511_IoReuseIrp
    .quad .Lwdm_str_pool+5088, nb_w511_IoSetCompletionRoutineEx
    .quad .Lwdm_str_pool+5113, nb_w511_IoSetDevicePropertyData
    .quad .Lwdm_str_pool+5137, nb_w511_KdRefreshDebuggerNotPresent
    .quad .Lwdm_str_pool+5165, nb_w511_KeSetPriorityThread
    .quad .Lwdm_str_pool+5185, nb_w511_PoRequestPowerIrp
    .quad .Lwdm_str_pool+5203, nb_w511_RtlAnsiCharToUnicodeChar
    .quad .Lwdm_str_pool+5228, nb_w511_RtlFindMessage
    .quad .Lwdm_str_pool+5243, nb_w511_RtlGetProductInfo
    .quad .Lwdm_str_pool+5261, nb_w511_RtlUnicodeToMultiByteN
    .quad .Lwdm_str_pool+5284, nb_w511_RtlUnicodeToUTF8N
    .quad .Lwdm_str_pool+5302, nb_w511_RtlValidSecurityDescriptor
    .quad .Lwdm_str_pool+5329, nb_w511_RtlxAnsiStringToUnicodeSize
    .quad .Lwdm_str_pool+5357, nb_w511_RtlxUnicodeStringToAnsiSize
    .quad .Lwdm_str_pool+5385, nb_va__vsnprintf_s
    .quad .Lwdm_str_pool+5398, nb_w511_ExUuidCreate
    .quad .Lwdm_str_pool+5411, 0
    .quad .Lwdm_str_pool+5428, nb_w511_IoAllocateDriverObjectExtension
    .quad .Lwdm_str_pool+5460, nb_w511_IoBuildAsynchronousFsdRequest
    .quad .Lwdm_str_pool+5490, nb_w511_IoGetActivityIdIrp
    .quad .Lwdm_str_pool+5509, nb_w511_IoGetDeviceInterfaces
    .quad .Lwdm_str_pool+5531, nb_w511_IoGetDevicePropertyData
    .quad .Lwdm_str_pool+5555, nb_w511_IoGetDriverObjectExtension
    .quad .Lwdm_str_pool+5582, nb_w511_IoInvalidateDeviceRelations
    .quad .Lwdm_str_pool+5610, nb_w511_IoOpenDeviceInterfaceRegistryKey
    .quad .Lwdm_str_pool+5643, nb_w511_IoOpenDriverRegistryKey
    .quad .Lwdm_str_pool+5667, nb_w511_IoRegisterDeviceInterface
    .quad .Lwdm_str_pool+5693, nb_w511_IoRegisterPlugPlayNotification
    .quad .Lwdm_str_pool+5724, nb_w511_IoReplaceFileObjectName
    .quad .Lwdm_str_pool+5748, nb_w511_IoReportRootDevice
    .quad .Lwdm_str_pool+5767, nb_w511_IoSetActivityIdIrp
    .quad .Lwdm_str_pool+5786, nb_w511_IoSetDeviceInterfacePropertyData
    .quad .Lwdm_str_pool+5819, nb_w511_IoSetDeviceInterfaceState
    .quad .Lwdm_str_pool+5845, nb_w511_IoUnregisterPlugPlayNotification
    .quad .Lwdm_str_pool+5878, nb_w511_IoWMIDeviceObjectToProviderId
    .quad .Lwdm_str_pool+5908, nb_w511_IoWMIWriteEvent
    .quad .Lwdm_str_pool+5924, nb_w511_KeSynchronizeExecution
    .quad .Lwdm_str_pool+5947, nb_w511_KseQueryDeviceFlags
    .quad .Lwdm_str_pool+5967, nb_w511_ret_0_u32
    .quad .Lwdm_str_pool+5987, nb_w511_ret_0_u32
    .quad .Lwdm_str_pool+6016, nb_w511_MmMapLockedPages
    .quad .Lwdm_str_pool+6033, nb_w511_PoDirectedDripsSetDeviceFlags
    .quad .Lwdm_str_pool+6063, nb_w511_PoSetSystemState
    .quad .Lwdm_str_pool+6080, nb_w511_PsGetVersion
    .quad .Lwdm_str_pool+6093, 0
    .quad .Lwdm_str_pool+6116, nb_w511_RtlDuplicateUnicodeString
    .quad .Lwdm_str_pool+6142, nb_w511_RtlLogUnexpectedCodepath
    .quad .Lwdm_str_pool+6167, nb_w511_RtlQueryRegistryValuesEx
    .quad .Lwdm_str_pool+6192, nb_w511_RtlRandomEx
    .quad .Lwdm_str_pool+6204, nb_w511_RtlSetOwnerSecurityDescriptor
    .quad .Lwdm_str_pool+6234, nb_w511_RtlUTF8ToUnicodeN
    .quad .Lwdm_str_pool+6252, nb_w511_RtlVerifyVersionInfo
    .quad .Lwdm_str_pool+6273, 0
    .quad .Lwdm_str_pool+6283, nb_w511_SeSinglePrivilegeCheck
    .quad .Lwdm_str_pool+6306, nb_w511_VerSetConditionMask
    .quad .Lwdm_str_pool+6326, nb_w511_CmCallbackGetKeyObjectIDEx
    .quad .Lwdm_str_pool+6353, nb_w511_CmCallbackReleaseKeyObjectIDEx
    .quad .Lwdm_str_pool+6384, nb_w511_CmGetCallbackVersion
    .quad .Lwdm_str_pool+6405, nb_w511_CmRegisterCallback
    .quad .Lwdm_str_pool+6424, nb_w511_CmRegisterCallbackEx
    .quad .Lwdm_str_pool+6445, nb_w511_CmRegisterMachineHiveLoadedNotification
    .quad .Lwdm_str_pool+6485, nb_w511_CmUnRegisterCallback
    .quad .Lwdm_str_pool+6506, nb_w511_FsRtlAllocateExtraCreateParameter
    .quad .Lwdm_str_pool+6540, nb_w511_FsRtlAllocateExtraCreateParameterList
    .quad .Lwdm_str_pool+6578, nb_w511_FsRtlCancellableWaitForSingleObject
    .quad .Lwdm_str_pool+6614, nb_w511_FsRtlDissectName
    .quad .Lwdm_str_pool+6631, nb_w511_FsRtlDoesNameContainWildCards
    .quad .Lwdm_str_pool+6661, nb_w511_FsRtlFindExtraCreateParameter
    .quad .Lwdm_str_pool+6691, nb_w511_FsRtlFreeExtraCreateParameter
    .quad .Lwdm_str_pool+6721, nb_w511_FsRtlFreeExtraCreateParameterList
    .quad .Lwdm_str_pool+6755, nb_w511_FsRtlGetEcpListFromIrp
    .quad .Lwdm_str_pool+6778, nb_w511_FsRtlGetVirtualDiskNestingLevel
    .quad .Lwdm_str_pool+6810, nb_w511_FsRtlInsertExtraCreateParameter
    .quad .Lwdm_str_pool+6842, nb_w511_FsRtlIsNameInExpression
    .quad .Lwdm_str_pool+6866, nb_w511_FsRtlIsNtstatusExpected
    .quad .Lwdm_str_pool+6890, nb_w511_FsRtlTeardownPerStreamContexts
    .quad .Lwdm_str_pool+6921, nb_w511_KeAcquireGuardedMutex
    .quad .Lwdm_str_pool+6943, nb_w511_KeAreAllApcsDisabled
    .quad .Lwdm_str_pool+6964, nb_w511_KeInitializeGuardedMutex
    .quad .Lwdm_str_pool+6989, nb_w511_KeIsExecutingDpc
    .quad .Lwdm_str_pool+7006, nb_w511_ret_0_u16
    .quad .Lwdm_str_pool+7031, nb_w511_KeReleaseGuardedMutex
    .quad .Lwdm_str_pool+7053, nb_w511_KeRevertToUserGroupAffinityThread
    .quad .Lwdm_str_pool+7087, nb_w511_MmAllocateMappingAddress
    .quad .Lwdm_str_pool+7112, nb_w511_MmFreeMappingAddress
    .quad .Lwdm_str_pool+7133, nb_w511_MmGetPhysicalAddress
    .quad .Lwdm_str_pool+7154, 0
    .quad .Lwdm_str_pool+7175, nb_w511_MmSizeOfMdl
    .quad .Lwdm_str_pool+7187, 0
    .quad .Lwdm_str_pool+7206, nb_w511_ObCloseHandle
    .quad .Lwdm_str_pool+7220, nb_w511_ObGetObjectSecurity
    .quad .Lwdm_str_pool+7240, nb_w511_ObIsKernelHandle
    .quad .Lwdm_str_pool+7257, nb_w511_ObQueryNameString
    .quad .Lwdm_str_pool+7275, nb_w511_ObReferenceObjectByHandleWithTag
    .quad .Lwdm_str_pool+7308, nb_w511_ObReferenceObjectByPointer
    .quad .Lwdm_str_pool+7335, nb_w511_ObfDereferenceObjectWithTag
    .quad .Lwdm_str_pool+7363, nb_w511_ObfReferenceObjectWithTag
    .quad .Lwdm_str_pool+7389, nb_w511_PsDereferenceToken
    .quad .Lwdm_str_pool+7421, nb_w511_PsDereferenceToken
    .quad .Lwdm_str_pool+7447, nb_w511_ret_4_u64
    .quad .Lwdm_str_pool+7469, nb_w511_ret_8_u64
    .quad .Lwdm_str_pool+7490, nb_w511_PsGetProcessId
    .quad .Lwdm_str_pool+7505, nb_w511_ret_0_u32
    .quad .Lwdm_str_pool+7527, nb_w511_get_sys_process
    .quad .Lwdm_str_pool+7546, nb_w511_ret_0_u8
    .quad .Lwdm_str_pool+7568, nb_w511_PsReferencePrimaryToken
    .quad .Lwdm_str_pool+7592, nb_w511_PsSetCreateProcessNotifyRoutineEx
    .quad .Lwdm_str_pool+7626, nb_w511_SeAccessCheck
    .quad .Lwdm_str_pool+7640, nb_w511_SeAccessCheck
    .quad .Lwdm_str_pool+7663, nb_w511_SeCaptureSecurityDescriptor
    .quad .Lwdm_str_pool+7691, nb_w511_SeLockSubjectContext
    .quad .Lwdm_str_pool+7712, nb_w511_SeQueryAuthenticationIdToken
    .quad .Lwdm_str_pool+7741, nb_w511_SeQueryInformationToken
    .quad .Lwdm_str_pool+7765, nb_w511_SeTokenIsAdmin
    .quad .Lwdm_str_pool+7780, nb_w511_SeUnlockSubjectContext
    .quad .Lwdm_str_pool+7803, nb_w511_ret_0_u8
    .quad .Lwdm_str_pool+7822, 0
    .quad .Lwdm_str_pool+7840, nb_w511_ExQueryDepthSList
    .quad .Lwdm_str_pool+7858, nb_w511_ExQueryWnfStateData
    .quad .Lwdm_str_pool+7878, nb_w511_ExSubscribeWnfStateChange
    .quad .Lwdm_str_pool+7904, nb_w511_ExTryAcquirePushLockExclusiveEx
    .quad .Lwdm_str_pool+7936, nb_w511_ExUnsubscribeWnfStateChange
    .quad .Lwdm_str_pool+7964, nb_w511_IoCreateFileSpecifyDeviceObjectHint
    .quad .Lwdm_str_pool+8000, nb_w511_IoCreateNotificationEvent
    .quad .Lwdm_str_pool+8026, nb_w511_IoCsqRemoveIrp
    .quad .Lwdm_str_pool+8041, nb_w511_IoGetConfigurationInformation
    .quad .Lwdm_str_pool+8071, nb_w511_IoGetDeviceInterfacePropertyData
    .quad .Lwdm_str_pool+8104, nb_w511_IoGetDmaAdapter
    .quad .Lwdm_str_pool+8120, nb_w511_IoInitializeIrp
    .quad .Lwdm_str_pool+8136, nb_w511_IoReportTargetDeviceChangeAsynchronous
    .quad .Lwdm_str_pool+8175, nb_w511_IoSetHardErrorOrVerifyDevice
    .quad .Lwdm_str_pool+8204, nb_w511_IoSynchronousCallDriver
    .quad .Lwdm_str_pool+8228, nb_w511_IoUnregisterPlugPlayNotificationEx
    .quad .Lwdm_str_pool+8263, nb_w511_KeAcquireInStackQueuedSpinLockAtDpcLevel
    .quad .Lwdm_str_pool+8304, nb_w511_KeGetProcessorIndexFromNumber
    .quad .Lwdm_str_pool+8334, nb_w511_KeInvalidateAllCaches
    .quad .Lwdm_str_pool+8356, 0
    .quad .Lwdm_str_pool+8375, nb_w511_KeStackAttachProcess
    .quad .Lwdm_str_pool+8396, nb_w511_KeUnstackDetachProcess
    .quad .Lwdm_str_pool+8419, nb_w511_MmChangeImageProtection
    .quad .Lwdm_str_pool+8443, nb_w511_MmIsVerifierEnabled
    .quad .Lwdm_str_pool+8463, nb_w511_PoFxPowerControl
    .quad .Lwdm_str_pool+8480, nb_w511_PoSetPowerButtonHoldState
    .quad .Lwdm_str_pool+8506, 0
    .quad .Lwdm_str_pool+8520, nb_w511_RtlAbsoluteToSelfRelativeSD
    .quad .Lwdm_str_pool+8548, nb_w511_RtlCheckTokenMembership
    .quad .Lwdm_str_pool+8572, nb_w511_RtlCreateRegistryKey
    .quad .Lwdm_str_pool+8593, nb_w511_RtlGetPersistedStateLocation
    .quad .Lwdm_str_pool+8622, nb_w511_RtlLengthRequiredSid
    .quad .Lwdm_str_pool+8643, nb_w511_RtlRunOnceExecuteOnce
    .quad .Lwdm_str_pool+8665, nb_w511_RtlUpcaseUnicodeString
    .quad .Lwdm_str_pool+8688, nb_w511_qsort
    .quad .Lwdm_str_pool+8694, nb_va_sprintf_s
    .quad .Lwdm_str_pool+8704, nb_va_vDbgPrintEx
    .quad .Lwdm_str_pool+8716, nb_va_vsprintf_s
    .quad .Lwdm_str_pool+8727, nb_w511_ExAllocatePool3
    .quad .Lwdm_str_pool+8743, nb_w511_ExCreateCallback
    .quad .Lwdm_str_pool+8760, nb_w511_ExNotifyCallback
    .quad .Lwdm_str_pool+8777, nb_w511_atomic_store0_u64
    .quad .Lwdm_str_pool+8809, nb_w511_ExRegisterCallback
    .quad .Lwdm_str_pool+8828, nb_w511_atomic_store0_u64
    .quad .Lwdm_str_pool+8848, nb_w511_ExRundownCompleted
    .quad .Lwdm_str_pool+8867, nb_w511_ExTryConvertSharedSpinLockExclusive
    .quad .Lwdm_str_pool+8903, nb_w511_ExUnregisterCallback
    .quad .Lwdm_str_pool+8924, nb_w511_FsRtlCurrentBatchOplock
    .quad .Lwdm_str_pool+8948, nb_w511_zero_ptr_slot
    .quad .Lwdm_str_pool+8970, nb_w511_FsRtlIsTotalDeviceFailure
    .quad .Lwdm_str_pool+8996, nb_w511_FsRtlMdlReadCompleteDev
    .quad .Lwdm_str_pool+9020, nb_w511_FsRtlMdlWriteCompleteDev
    .quad .Lwdm_str_pool+9045, nb_w511_FsRtlNormalizeNtstatus
    .quad .Lwdm_str_pool+9068, nb_w511_FsRtlNotifyInitializeSync
    .quad .Lwdm_str_pool+9094, nb_w511_FsRtlNotifyUninitializeSync
    .quad .Lwdm_str_pool+9122, nb_w511_FsRtlOplockIsFastIoPossible
    .quad .Lwdm_str_pool+9150, nb_w511_zero_ptr_slot
    .quad .Lwdm_str_pool+9174, 0
    .quad .Lwdm_str_pool+9193, nb_w511_IoGetDeviceAttachmentBaseRef
    .quad .Lwdm_str_pool+9222, nb_w511_IoGetDeviceInterfaceAlias
    .quad .Lwdm_str_pool+9248, nb_w511_ret_2_u32
    .quad .Lwdm_str_pool+9268, nb_w511_get_sys_process
    .quad .Lwdm_str_pool+9290, nb_w511_ret_4_u64
    .quad .Lwdm_str_pool+9314, nb_w511_IoGetStackLimits
    .quad .Lwdm_str_pool+9331, nb_w511_IoGetTopLevelIrp
    .quad .Lwdm_str_pool+9348, nb_w511_IoInitializeWorkItem
    .quad .Lwdm_str_pool+9369, nb_w511_IoIsWdmVersionAvailable
    .quad .Lwdm_str_pool+9393, nb_w511_IoSetTopLevelIrp
    .quad .Lwdm_str_pool+9410, nb_w511_IoSizeofWorkItem
    .quad .Lwdm_str_pool+9427, nb_w511_IoUninitializeWorkItem
    .quad .Lwdm_str_pool+9450, nb_w511_KeExpandKernelStackAndCallout
    .quad .Lwdm_str_pool+9480, nb_w511_KeExpandKernelStackAndCallout
    .quad .Lwdm_str_pool+9512, nb_w511_KeFlushIoBuffers
    .quad .Lwdm_str_pool+9529, nb_w511_ret_0_u16
    .quad .Lwdm_str_pool+9552, nb_w511_KeGetProcessorNumberFromIndex
    .quad .Lwdm_str_pool+9582, nb_w511_KeGetRecommendedSharedDataAlignment
    .quad .Lwdm_str_pool+9618, nb_w511_KeReleaseInStackQueuedSpinLockFromDpcLevel
    .quad .Lwdm_str_pool+9661, nb_w511_KeTestSpinLock
    .quad .Lwdm_str_pool+9676, 0
    .quad .Lwdm_str_pool+9689, nb_w511_MmIsNonPagedSystemAddressValid
    .quad .Lwdm_str_pool+9720, nb_w511_ret_0_u8
    .quad .Lwdm_str_pool+9741, nb_w511_ret_2_u32
    .quad .Lwdm_str_pool+9759, 0
    .quad .Lwdm_str_pool+9778, nb_w511_RtlCaptureStackBackTrace
    .quad .Lwdm_str_pool+9803, nb_w511_RtlCreateUnicodeString
    .quad .Lwdm_str_pool+9826, nb_w511_RtlGetGroupSecurityDescriptor
    .quad .Lwdm_str_pool+9856, nb_w511_RtlGetOwnerSecurityDescriptor
    .quad .Lwdm_str_pool+9886, nb_w511_RtlGetSaclSecurityDescriptor
    .quad .Lwdm_str_pool+9915, nb_w511_RtlInitializeGenericTableAvl
    .quad .Lwdm_str_pool+9944, nb_w511_ret_0_u8
    .quad .Lwdm_str_pool+9972, nb_w511_RtlMapGenericMask
    .quad .Lwdm_str_pool+9990, nb_w511_SeAppendPrivileges
    .quad .Lwdm_str_pool+10009, nb_w511_SeFreePrivileges
    .quad .Lwdm_str_pool+10026, nb_w511_SePrivilegeCheck
    .quad .Lwdm_str_pool+10043, 0
    .quad .Lwdm_str_pool+10061, 0
    .quad .Lwdm_str_pool+10085, nb_va__snwprintf
    .quad .Lwdm_str_pool+10096, nb_va_swprintf_s
    .quad .Lwdm_str_pool+10107, nb_w511_ExAcquireRundownProtectionCacheAware
    .quad .Lwdm_str_pool+10144, nb_w511_ExAllocateCacheAwareRundownProtection
    .quad .Lwdm_str_pool+10182, nb_w511_ExFreeCacheAwareRundownProtection
    .quad .Lwdm_str_pool+10216, nb_w511_ExInitializeRundownProtectionCacheAware
    .quad .Lwdm_str_pool+10256, nb_w511_ret_0_u8
    .quad .Lwdm_str_pool+10269, nb_w511_atomic_store0_u64
    .quad .Lwdm_str_pool+10311, nb_w511_ExReleaseRundownProtectionCacheAware
    .quad .Lwdm_str_pool+10348, nb_w511_ExSizeOfRundownProtectionCacheAware
    .quad .Lwdm_str_pool+10384, nb_w511_ExWaitForRundownProtectionReleaseCacheAware
    .quad .Lwdm_str_pool+10428, nb_w511_ret_0_u8
    .quad .Lwdm_str_pool+10452, 0
    .quad .Lwdm_str_pool+10481, nb_w511_IoAcquireVpbSpinLock
    .quad .Lwdm_str_pool+10502, nb_w511_noop
    .quad .Lwdm_str_pool+10534, nb_w511_IoCreateArcName
    .quad .Lwdm_str_pool+10550, nb_w511_IoCreateFile
    .quad .Lwdm_str_pool+10563, nb_w511_IoCreateSymbolicLink2
    .quad .Lwdm_str_pool+10585, nb_w511_IoGetBootDiskInformationLite
    .quad .Lwdm_str_pool+10614, nb_w511_ret_0_u64
    .quad .Lwdm_str_pool+10639, nb_w511_ret_0_u8
    .quad .Lwdm_str_pool+10666, nb_w511_IoMakeAssociatedIrp
    .quad .Lwdm_str_pool+10686, nb_w511_IoPropagateIrpExtensionEx
    .quad .Lwdm_str_pool+10712, nb_w511_IoRegisterBootDriverReinitialization
    .quad .Lwdm_str_pool+10749, nb_w511_IoRegisterLastChanceShutdownNotification
    .quad .Lwdm_str_pool+10790, nb_w511_IoRegisterShutdownNotification
    .quad .Lwdm_str_pool+10821, nb_w511_IoReleaseVpbSpinLock
    .quad .Lwdm_str_pool+10842, nb_w511_IoReportDetectedDevice
    .quad .Lwdm_str_pool+10865, nb_w511_IoSetGenericIrpExtension
    .quad .Lwdm_str_pool+10890, nb_w511_IoSetMasterIrpStatus
    .quad .Lwdm_str_pool+10911, nb_w511_IoSetThreadHardErrorMode
    .quad .Lwdm_str_pool+10936, nb_w511_IoUnregisterShutdownNotification
    .quad .Lwdm_str_pool+10969, nb_w511_IoVolumeDeviceToDosName
    .quad .Lwdm_str_pool+10993, 0
    .quad .Lwdm_str_pool+11014, nb_w511_noop
    .quad .Lwdm_str_pool+11034, nb_w511_ObDereferenceObjectDeferDelete
    .quad .Lwdm_str_pool+11065, nb_w511_ObIsDosDeviceLocallyMapped
    .quad .Lwdm_str_pool+11092, nb_w511_ObReferenceObjectSafe
    .quad .Lwdm_str_pool+11114, nb_w511_ret_0_u8
    .quad .Lwdm_str_pool+11140, nb_w511_PoQueryWatchdogTime
    .quad .Lwdm_str_pool+11160, nb_w511_PsAllocSiloContextSlot
    .quad .Lwdm_str_pool+11183, nb_w511_PsAttachSiloToCurrentThread
    .quad .Lwdm_str_pool+11211, nb_w511_PsCreateSiloContext
    .quad .Lwdm_str_pool+11231, nb_w511_PsDereferenceSiloContext
    .quad .Lwdm_str_pool+11256, nb_w511_PsDetachSiloFromCurrentThread
    .quad .Lwdm_str_pool+11286, nb_w511_PsFreeSiloContextSlot
    .quad .Lwdm_str_pool+11308, nb_w511_PsGetHostSilo
    .quad .Lwdm_str_pool+11322, nb_w511_PsGetJobSilo
    .quad .Lwdm_str_pool+11335, nb_w511_PsGetThreadHardErrorsAreDisabled
    .quad .Lwdm_str_pool+11368, nb_w511_PsInsertPermanentSiloContext
    .quad .Lwdm_str_pool+11397, nb_w511_PsIsHostSilo
    .quad .Lwdm_str_pool+11410, 0
    .quad .Lwdm_str_pool+11420, nb_w511_PsSetThreadHardErrorsAreDisabled
    .quad .Lwdm_str_pool+11453, nb_w511_noop
    .quad .Lwdm_str_pool+11476, nb_w511_RtlAddProcessTrustLabelAce
    .quad .Lwdm_str_pool+11503, nb_w511_RtlCheckPortableOperatingSystem
    .quad .Lwdm_str_pool+11535, nb_w511_RtlComputeCrc32
    .quad .Lwdm_str_pool+11551, nb_w511_RtlCreateSystemVolumeInformationFolder
    .quad .Lwdm_str_pool+11590, nb_w511_RtlDeleteElementGenericTableAvl
    .quad .Lwdm_str_pool+11622, nb_w511_RtlInsertElementGenericTableAvl
    .quad .Lwdm_str_pool+11654, nb_w511_RtlLookupElementGenericTableAvl
    .quad .Lwdm_str_pool+11686, nb_w511_RtlSetGroupSecurityDescriptor
    .quad .Lwdm_str_pool+11716, nb_w511_RtlSetSaclSecurityDescriptor
    .quad .Lwdm_str_pool+11745, nb_w511__itow_s
    .quad .Lwdm_str_pool+11753, nb_w511_ExTryConvertPushLockSharedToExclusiveEx
    .quad .Lwdm_str_pool+11793, nb_w511_IoGetIoAttributionHandle
    .quad .Lwdm_str_pool+11818, nb_w511_IoPropagateActivityIdToThread
    .quad .Lwdm_str_pool+11848, nb_w511_IoReadPartitionTableEx
    .quad .Lwdm_str_pool+11871, nb_w511_IoRecordIoAttribution
    .quad .Lwdm_str_pool+11893, nb_w511_IoRegisterPriorityCallback
    .quad .Lwdm_str_pool+11920, nb_w511_IoUnregisterPriorityCallback
    .quad .Lwdm_str_pool+11949, nb_w511_MmCopyVirtualMemory
    .quad .Lwdm_str_pool+11969, nb_w511_NtDuplicateObject
    .quad .Lwdm_str_pool+11987, nb_w511_NtFreeVirtualMemory
    .quad .Lwdm_str_pool+12007, nb_w511_ObLogSecurityDescriptor
    .quad .Lwdm_str_pool+12031, nb_w511_PcwAddInstance
    .quad .Lwdm_str_pool+12046, nb_w511_PsChargeProcessPagedPoolQuota
    .quad .Lwdm_str_pool+12076, nb_w511_PsGetPermanentSiloContext
    .quad .Lwdm_str_pool+12102, nb_w511_PsGetSiloMonitorContextSlot
    .quad .Lwdm_str_pool+12130, nb_w511_PsRegisterSiloMonitor
    .quad .Lwdm_str_pool+12152, nb_w511_PsReturnProcessPagedPoolQuota
    .quad .Lwdm_str_pool+12182, nb_w511_PsSetCreateProcessNotifyRoutineEx2
    .quad .Lwdm_str_pool+12217, nb_w511_PsStartSiloMonitor
    .quad .Lwdm_str_pool+12236, nb_w511_PsUnregisterSiloMonitor
    .quad .Lwdm_str_pool+12260, nb_w511_RtlConvertSidToUnicodeString
    .quad .Lwdm_str_pool+12289, nb_w511_RtlFindUnicodePrefix
    .quad .Lwdm_str_pool+12310, nb_w511_RtlGetAppContainerParent
    .quad .Lwdm_str_pool+12335, nb_w511_RtlGetAppContainerSidType
    .quad .Lwdm_str_pool+12361, nb_w511_RtlInitializeUnicodePrefix
    .quad .Lwdm_str_pool+12388, nb_w511_RtlInsertUnicodePrefix
    .quad .Lwdm_str_pool+12411, nb_w511_RtlMapSecurityErrorToNtStatus
    .quad .Lwdm_str_pool+12441, nb_w511_RtlRemoveUnicodePrefix
    .quad .Lwdm_str_pool+12464, nb_w511_SeAssignSecurity
    .quad .Lwdm_str_pool+12481, nb_w511_SeCreateAccessState
    .quad .Lwdm_str_pool+12501, nb_w511_SeCreateClientSecurity
    .quad .Lwdm_str_pool+12524, nb_w511_SeDeleteAccessState
    .quad .Lwdm_str_pool+12544, nb_w511_SeDeleteClientSecurity
    .quad .Lwdm_str_pool+12567, nb_w511_SeOpenObjectAuditAlarm
    .quad .Lwdm_str_pool+12590, nb_w511_SeQuerySecurityDescriptorInfo
    .quad .Lwdm_str_pool+12620, nb_w511_SeSetSecurityDescriptorInfo
    .quad .Lwdm_str_pool+12648, nb_w511_SeSetSessionIdTokenWithLinked
    .quad .Lwdm_str_pool+12678, nb_blk_EmClientQueryRuleState
    .quad .Lwdm_str_pool+12701, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+12717, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+12744, nb_blk_EtwWriteEx
    .quad .Lwdm_str_pool+12755, nb_blk_stub_nz_ok_inv_handle
    .quad .Lwdm_str_pool+12770, nb_blk_ExAcquireRundownProtectionEx
    .quad .Lwdm_str_pool+12799, nb_blk_ExAcquireSharedStarveExclusive
    .quad .Lwdm_str_pool+12830, nb_blk_ExAcquireSharedStarveExclusive
    .quad .Lwdm_str_pool+12862, nb_blk_ExAllocatePool
    .quad .Lwdm_str_pool+12877, nb_blk_ExAllocatePool
    .quad .Lwdm_str_pool+12901, nb_blk_ExAllocatePool
    .quad .Lwdm_str_pool+12931, nb_blk_stub_noop
    .quad .Lwdm_str_pool+12958, nb_blk_ExEnterCriticalRegionAndAcquireResource
    .quad .Lwdm_str_pool+13007, nb_blk_ExEnterCriticalRegionAndAcquireResource
    .quad .Lwdm_str_pool+13053, nb_blk_stub_noop
    .quad .Lwdm_str_pool+13076, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+13102, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+13125, nb_blk_ExGetSystemFirmwareTable
    .quad .Lwdm_str_pool+13150, nb_blk_ExQueryTimerResolution
    .quad .Lwdm_str_pool+13173, nb_blk_ExRaiseAccessViolation
    .quad .Lwdm_str_pool+13196, nb_blk_ExRaiseDatatypeMisalignment
    .quad .Lwdm_str_pool+13224, nb_blk_ExRaiseStatus
    .quad .Lwdm_str_pool+13238, nb_blk_ExRegisterExtension
    .quad .Lwdm_str_pool+13258, nb_blk_ExReleaseRundownProtectionEx
    .quad .Lwdm_str_pool+13287, nb_blk_ExRundownCompletedCacheAware
    .quad .Lwdm_str_pool+13316, nb_blk_ExSetFirmwareEnvironmentVariable
    .quad .Lwdm_str_pool+13349, nb_blk_stub_noop
    .quad .Lwdm_str_pool+13375, nb_blk_stub_noop
    .quad .Lwdm_str_pool+13403, nb_blk_ExSetTimerResolution
    .quad .Lwdm_str_pool+13424, nb_blk_stub_nz_u8
    .quad .Lwdm_str_pool+13443, nb_blk_stub_noop
    .quad .Lwdm_str_pool+13465, nb_blk_stub_ret_2
    .quad .Lwdm_str_pool+13506, nb_blk_FsRtlValidateReparsePointBuffer
    .quad .Lwdm_str_pool+13538, 0
    .quad .Lwdm_str_pool+13562, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+13584, nb_blk_HalTranslateBusAddress
    .quad .Lwdm_str_pool+13607, nb_blk_InbvCheckDisplayOwnership
    .quad .Lwdm_str_pool+13633, nb_blk_InbvEnableBootDriver
    .quad .Lwdm_str_pool+13654, nb_blk_InbvNotifyDisplayOwnershipLost
    .quad .Lwdm_str_pool+13685, nb_blk_InbvSetTextColor
    .quad .Lwdm_str_pool+13702, nb_blk_stub_noop
    .quad .Lwdm_str_pool+13726, nb_blk_IoConnectInterrupt
    .quad .Lwdm_str_pool+13745, nb_blk_IoCreateUnprotectedSymbolicLink
    .quad .Lwdm_str_pool+13777, nb_blk_IoCsqInitializeEx
    .quad .Lwdm_str_pool+13795, nb_blk_IoCsqInsertIrpEx
    .quad .Lwdm_str_pool+13812, nb_blk_IoDecrementKeepAliveCount
    .quad .Lwdm_str_pool+13838, nb_blk_stub_noop
    .quad .Lwdm_str_pool+13860, nb_blk_IoEnumerateDeviceObjectList
    .quad .Lwdm_str_pool+13888, nb_blk_stub_noop
    .quad .Lwdm_str_pool+13908, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+13930, nb_blk_IoGetAffinityInterrupt
    .quad .Lwdm_str_pool+13953, nb_blk_IoGetAttachedDevice
    .quad .Lwdm_str_pool+13973, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+13993, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14015, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14037, nb_blk_IoIncrementKeepAliveCount
    .quad .Lwdm_str_pool+14063, nb_blk_IoInitializeTimer
    .quad .Lwdm_str_pool+14081, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14111, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14137, nb_blk_IoIsOperationSynchronous
    .quad .Lwdm_str_pool+14162, nb_blk_stub_ret_1
    .quad .Lwdm_str_pool+14179, nb_blk_IoQueryDeviceDescription
    .quad .Lwdm_str_pool+14204, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14234, 0
    .quad .Lwdm_str_pool+14255, 0
    .quad .Lwdm_str_pool+14275, nb_blk_IoReportResourceUsage
    .quad .Lwdm_str_pool+14297, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14319, nb_blk_stub_noop
    .quad .Lwdm_str_pool+14339, nb_blk_IoStartTimer
    .quad .Lwdm_str_pool+14352, nb_blk_IoSteerInterrupt
    .quad .Lwdm_str_pool+14369, nb_blk_IoStopTimer
    .quad .Lwdm_str_pool+14381, nb_blk_IoThreadToProcess
    .quad .Lwdm_str_pool+14399, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+14431, nb_blk_IoWMIExecuteMethod
    .quad .Lwdm_str_pool+14450, nb_blk_IoWMIOpenBlock
    .quad .Lwdm_str_pool+14465, nb_blk_IoWMIQueryAllData
    .quad .Lwdm_str_pool+14483, nb_blk_IoWMISetNotificationCallback
    .quad .Lwdm_str_pool+14512, nb_blk_IoWithinStackLimits
    .quad .Lwdm_str_pool+14532, 0
    .quad .Lwdm_str_pool+14554, 0
    .quad .Lwdm_str_pool+14575, 0
    .quad .Lwdm_str_pool+14590, 0
    .quad .Lwdm_str_pool+14608, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14622, nb_blk_KeAcquireGuardedMutexUnsafe
    .quad .Lwdm_str_pool+14650, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14664, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+14682, nb_blk_KeConvertCounter
    .quad .Lwdm_str_pool+14728, nb_blk_KeConvertCounter
    .quad .Lwdm_str_pool+14774, nb_blk_KeDeregisterBugCheckReasonCallback
    .quad .Lwdm_str_pool+14803, nb_blk_KeDeregisterBugCheckReasonCallback
    .quad .Lwdm_str_pool+14838, nb_blk_stub_noop
    .quad .Lwdm_str_pool+14857, nb_blk_KeInitializeApc
    .quad .Lwdm_str_pool+14873, nb_blk_KeInsertQueueApc
    .quad .Lwdm_str_pool+14890, nb_blk_KePulseEvent
    .quad .Lwdm_str_pool+14903, nb_blk_KeQueryDpcWatchdogInformation
    .quad .Lwdm_str_pool+14933, nb_blk_KeQueryGroupAffinity
    .quad .Lwdm_str_pool+14954, nb_blk_KeQueryNodeActiveAffinity
    .quad .Lwdm_str_pool+14980, nb_blk_KeQueryPriorityThread
    .quad .Lwdm_str_pool+15002, nb_blk_KeQueryRuntimeThread
    .quad .Lwdm_str_pool+15023, nb_blk_KeQueryTotalCycleTimeThread
    .quad .Lwdm_str_pool+15051, nb_blk_KeRegisterBugCheckReasonCallback
    .quad .Lwdm_str_pool+15078, nb_blk_KeRegisterBugCheckReasonCallback
    .quad .Lwdm_str_pool+15111, nb_blk_KeReleaseGuardedMutexUnsafe
    .quad .Lwdm_str_pool+15139, nb_blk_stub_noop
    .quad .Lwdm_str_pool+15171, nb_blk_KeRevertToUserAffinityThreadEx
    .quad .Lwdm_str_pool+15202, nb_blk_KeSaveExtendedProcessorState
    .quad .Lwdm_str_pool+15231, nb_blk_KeSetActualBasePriorityThread
    .quad .Lwdm_str_pool+15261, nb_blk_KeSetBasePriorityThread
    .quad .Lwdm_str_pool+15285, nb_blk_KeSetSystemAffinityThreadEx
    .quad .Lwdm_str_pool+15313, nb_blk_KeSetSystemGroupAffinityThread
    .quad .Lwdm_str_pool+15344, nb_blk_KeSetTargetProcessorDpcEx
    .quad .Lwdm_str_pool+15370, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+15393, nb_blk_KeTryToAcquireSpinLockAtDpcLevel
    .quad .Lwdm_str_pool+15439, nb_blk_KeTryToAcquireSpinLockAtDpcLevel
    .quad .Lwdm_str_pool+15472, 0
    .quad .Lwdm_str_pool+15487, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+15507, nb_blk_MmAllocateContiguousMemory
    .quad .Lwdm_str_pool+15534, nb_blk_MmAllocateContiguousMemory
    .quad .Lwdm_str_pool+15573, nb_blk_MmAllocateContiguousMemory
    .quad .Lwdm_str_pool+15604, nb_blk_MmAllocatePagesForMdl
    .quad .Lwdm_str_pool+15632, nb_blk_MmAllocateContiguousMemory
    .quad .Lwdm_str_pool+15658, nb_blk_MmAllocatePagesForMdl
    .quad .Lwdm_str_pool+15680, nb_blk_MmAllocatePagesForMdl
    .quad .Lwdm_str_pool+15704, nb_blk_stub_nz_u8
    .quad .Lwdm_str_pool+15724, nb_blk_MmCreateMdl
    .quad .Lwdm_str_pool+15736, nb_blk_stub_ret_1
    .quad .Lwdm_str_pool+15756, nb_blk_stub_noop
    .quad .Lwdm_str_pool+15779, nb_blk_stub_noop
    .quad .Lwdm_str_pool+15814, nb_blk_stub_noop
    .quad .Lwdm_str_pool+15836, nb_blk_MmFreePagesFromMdl
    .quad .Lwdm_str_pool+15855, nb_blk_MmFreePagesFromMdl
    .quad .Lwdm_str_pool+15876, nb_blk_MmGetPhysicalMemoryRanges
    .quad .Lwdm_str_pool+15902, nb_blk_stub_ret_a0
    .quad .Lwdm_str_pool+15926, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+15947, nb_blk_MmLockPagableSectionByHandle
    .quad .Lwdm_str_pool+15976, nb_blk_MmMapLockedPagesWithReservedMapping
    .quad .Lwdm_str_pool+16012, nb_blk_MmMapMdl
    .quad .Lwdm_str_pool+16021, nb_blk_MmMapMemoryDumpMdl
    .quad .Lwdm_str_pool+16040, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+16066, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+16089, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16112, 0
    .quad .Lwdm_str_pool+16129, 0
    .quad .Lwdm_str_pool+16149, 0
    .quad .Lwdm_str_pool+16168, 0
    .quad .Lwdm_str_pool+16182, nb_blk_stub_ret_invalid_handle
    .quad .Lwdm_str_pool+16190, nb_blk_IoCreateFileEx
    .quad .Lwdm_str_pool+16203, nb_blk_stub_ret_invalid_handle
    .quad .Lwdm_str_pool+16226, nb_blk_stub_ret_invalid_handle
    .quad .Lwdm_str_pool+16248, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16280, nb_blk_ObDuplicateObject
    .quad .Lwdm_str_pool+16298, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16328, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16352, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16369, nb_blk_PcwCreateInstance
    .quad .Lwdm_str_pool+16387, nb_blk_PcwRegister
    .quad .Lwdm_str_pool+16399, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16413, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+16433, nb_blk_PoCreatePowerRequest
    .quad .Lwdm_str_pool+16454, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16475, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16501, nb_blk_PoRegisterDeviceForIdleDetection
    .quad .Lwdm_str_pool+16534, nb_blk_PoRegisterSystemState
    .quad .Lwdm_str_pool+16556, nb_blk_PoSetDeviceBusyEx
    .quad .Lwdm_str_pool+16574, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+16592, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16614, nb_blk_stub_noop
    .quad .Lwdm_str_pool+16638, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+16663, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+16692, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+16709, nb_blk_stub_ret_win_create_time
    .quad .Lwdm_str_pool+16740, nb_blk_PsGetProcessImageFileName
    .quad .Lwdm_str_pool+16766, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+16807, nb_blk_stub_ret_1
    .quad .Lwdm_str_pool+16834, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+16865, nb_blk_PsGetSiloContainerId
    .quad .Lwdm_str_pool+16886, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+16906, nb_blk_stub_ret_4
    .quad .Lwdm_str_pool+16920, nb_blk_stub_ret_4
    .quad .Lwdm_str_pool+16941, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+16962, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+16983, nb_blk_stub_nz_u8
    .quad .Lwdm_str_pool+17001, nb_blk_PsLookupById
    .quad .Lwdm_str_pool+17028, nb_blk_PsLookupById
    .quad .Lwdm_str_pool+17053, nb_blk_PsReferenceImpersonationToken
    .quad .Lwdm_str_pool+17083, nb_blk_stub_noop
    .quad .Lwdm_str_pool+17101, nb_blk_PsSetCreateProcessNotifyRoutine
    .quad .Lwdm_str_pool+17133, 0
    .quad .Lwdm_str_pool+17146, nb_blk_RtlAddAccessAllowedAceEx
    .quad .Lwdm_str_pool+17171, nb_blk_RtlAddMandatoryAce
    .quad .Lwdm_str_pool+17190, nb_blk_RtlAreAllAccessesGranted
    .quad .Lwdm_str_pool+17215, nb_blk_RtlAreAnyAccessesGranted
    .quad .Lwdm_str_pool+17240, nb_blk_RtlAvlInsertNodeEx
    .quad .Lwdm_str_pool+17259, nb_blk_RtlAvlRemoveNode
    .quad .Lwdm_str_pool+17276, nb_blk_RtlCopyLuidAndAttributesArray
    .quad .Lwdm_str_pool+17306, nb_blk_RtlFormatCurrentUserKeyPath
    .quad .Lwdm_str_pool+17334, nb_blk_RtlFreeOemString
    .quad .Lwdm_str_pool+17351, nb_blk_RtlGenerateClass5Guid
    .quad .Lwdm_str_pool+17373, nb_blk_stub_ret_1
    .quad .Lwdm_str_pool+17395, nb_blk_RtlGetCallersAddress
    .quad .Lwdm_str_pool+17416, nb_blk_RtlGetControlSecurityDescriptor
    .quad .Lwdm_str_pool+17448, nb_blk_RtlGetDefaultCodePage
    .quad .Lwdm_str_pool+17470, nb_blk_RtlGetEnabledExtendedFeatures
    .quad .Lwdm_str_pool+17500, nb_blk_RtlGetNtProductType
    .quad .Lwdm_str_pool+17520, nb_blk_RtlGetNtSystemRoot
    .quad .Lwdm_str_pool+17539, nb_blk_RtlImageDirectoryEntryToData
    .quad .Lwdm_str_pool+17568, nb_blk_RtlImageNtHeader
    .quad .Lwdm_str_pool+17585, nb_blk_RtlInt64ToUnicodeString
    .quad .Lwdm_str_pool+17609, nb_blk_RtlIpv4AddressToStringA
    .quad .Lwdm_str_pool+17633, nb_blk_RtlIpv4AddressToStringW
    .quad .Lwdm_str_pool+17657, nb_blk_RtlIpv4StringToAddressA
    .quad .Lwdm_str_pool+17681, nb_blk_RtlIpv4StringToAddressW
    .quad .Lwdm_str_pool+17705, nb_blk_RtlIpv6AddressToStringA
    .quad .Lwdm_str_pool+17729, nb_blk_RtlIpv6AddressToStringW
    .quad .Lwdm_str_pool+17753, nb_blk_RtlIpv6StringToAddressA
    .quad .Lwdm_str_pool+17777, nb_blk_RtlIpv6StringToAddressW
    .quad .Lwdm_str_pool+17801, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+17822, nb_blk_RtlMultiByteToUnicodeN
    .quad .Lwdm_str_pool+17845, nb_blk_RtlNtStatusToDosError
    .quad .Lwdm_str_pool+17867, nb_blk_RtlNtStatusToDosError
    .quad .Lwdm_str_pool+17894, nb_blk_RtlMultiByteToUnicodeN
    .quad .Lwdm_str_pool+17911, nb_blk_RtlRaiseException
    .quad .Lwdm_str_pool+17929, nb_blk_RtlRbInsertNodeEx
    .quad .Lwdm_str_pool+17947, nb_blk_RtlRbRemoveNode
    .quad .Lwdm_str_pool+17963, nb_blk_RtlRbReplaceNode
    .quad .Lwdm_str_pool+17980, nb_blk_RtlRunOnceInitialize
    .quad .Lwdm_str_pool+18001, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+18031, nb_blk_RtlUnicodeToMultiByteSize
    .quad .Lwdm_str_pool+18057, nb_blk_RtlUnicodeToOemN
    .quad .Lwdm_str_pool+18074, nb_blk_RtlValidRelativeSecurityDescriptor
    .quad .Lwdm_str_pool+18109, nb_blk_SeCaptureSubjectContextEx
    .quad .Lwdm_str_pool+18135, nb_blk_SeConvertStringSDToSD
    .quad .Lwdm_str_pool+18189, nb_blk_SeDeassignSecurity
    .quad .Lwdm_str_pool+18208, nb_blk_SeQuerySessionIdToken
    .quad .Lwdm_str_pool+18230, nb_blk_stub_noop
    .quad .Lwdm_str_pool+18258, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+18278, nb_blk_SeValidSecurityDescriptor
    .quad .Lwdm_str_pool+18304, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+18329, nb_blk_stub_nz_ns_inv_param
    .quad .Lwdm_str_pool+18347, nb_va_WmiTraceMessage
    .quad .Lwdm_str_pool+18363, nb_va_WmiTraceMessageVa
    .quad .Lwdm_str_pool+18381, nb_blk__i64tow_s
    .quad .Lwdm_str_pool+18391, nb_blk_stub_noop
    .quad .Lwdm_str_pool+18405, nb_blk__ui64tow_s
    .quad .Lwdm_str_pool+18416, nb_blk__ultow_s
    .quad .Lwdm_str_pool+18425, nb_blk_bsearch
    .quad .Lwdm_str_pool+18433, nb_blk_iswdigit
    .quad .Lwdm_str_pool+18442, nb_blk_iswspace
    .quad .Lwdm_str_pool+18451, nb_blk_qsort_s
    .quad .Lwdm_str_pool+18459, nb_blk_strtok_s
    .quad .Lwdm_str_pool+18468, nb_va_swscanf_s
    .quad .Lwdm_str_pool+18478, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+18504, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+18528, nb_blk_AlpcInitializeMessageAttribute
    .quad .Lwdm_str_pool+18559, nb_blk_CmCallbackGetKeyObjectID
    .quad .Lwdm_str_pool+18584, nb_blk_DbgBreakPointWithStatus
    .quad .Lwdm_str_pool+18608, nb_blk_DbgPrompt
    .quad .Lwdm_str_pool+18618, nb_blk_stub_nz_ns_inv_param
    .quad .Lwdm_str_pool+18647, nb_blk_ExAcquireRundownProtectionEx
    .quad .Lwdm_str_pool+18686, nb_blk_stub_noop
    .quad .Lwdm_str_pool+18712, nb_blk_ExRegisterBootDevice
    .quad .Lwdm_str_pool+18733, nb_blk_ExReleaseRundownProtectionEx
    .quad .Lwdm_str_pool+18772, 0
    .quad .Lwdm_str_pool+18794, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+18824, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+18860, nb_blk_FirstEntrySList
    .quad .Lwdm_str_pool+18876, nb_blk_FsRtlIsNameInUnUpcasedExpression
    .quad .Lwdm_str_pool+18909, nb_blk_stub_noop
    .quad .Lwdm_str_pool+18929, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+18964, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+18995, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+19014, nb_blk_stub_ret_1
    .quad .Lwdm_str_pool+19033, nb_blk_IoAllocateController
    .quad .Lwdm_str_pool+19054, nb_blk_IoAllocateIrpEx
    .quad .Lwdm_str_pool+19070, nb_blk_IoAllocateSfioStreamIdentifier
    .quad .Lwdm_str_pool+19101, nb_blk_IoCheckShareAccess
    .quad .Lwdm_str_pool+19120, nb_blk_IoCleanupIrp
    .quad .Lwdm_str_pool+19133, nb_blk_stub_nz_ns_inv_param
    .quad .Lwdm_str_pool+19154, nb_blk_IoConvertFileHandleToKernelHandle
    .quad .Lwdm_str_pool+19188, nb_blk_IoCreateController
    .quad .Lwdm_str_pool+19207, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+19222, nb_blk_IoCreateFileEx
    .quad .Lwdm_str_pool+19237, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19256, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19271, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19295, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19312, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+19339, nb_blk_IoGetDeviceDirectory
    .quad .Lwdm_str_pool+19360, nb_blk_IoGetDeviceNumaNode
    .quad .Lwdm_str_pool+19380, nb_blk_IoGetIrpExtraCreateParameter
    .quad .Lwdm_str_pool+19409, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+19435, nb_blk_IoPropagateIrpExtension
    .quad .Lwdm_str_pool+19459, nb_blk_IoQueryFileDosDeviceName
    .quad .Lwdm_str_pool+19484, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19506, nb_blk_IoRemoveShareAccess
    .quad .Lwdm_str_pool+19526, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19550, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19576, nb_blk_IoReportResourceForDetection
    .quad .Lwdm_str_pool+19605, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19626, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+19657, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+19677, nb_blk_IoResolveDependency
    .quad .Lwdm_str_pool+19697, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+19719, nb_blk_stub_nz_ok_inv_handle
    .quad .Lwdm_str_pool+19737, nb_blk_stub_nz_ok_inv_handle
    .quad .Lwdm_str_pool+19757, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+19777, nb_blk_IoSetShareAccess
    .quad .Lwdm_str_pool+19794, nb_blk_IoTryQueueWorkItem
    .quad .Lwdm_str_pool+19813, nb_blk_stub_ret_2
    .quad .Lwdm_str_pool+19840, nb_blk_KeAcquireSpinLockForDpc
    .quad .Lwdm_str_pool+19864, nb_blk_KeAddTriageDumpDataBlock
    .quad .Lwdm_str_pool+19889, nb_blk_KeAllocateCalloutStackEx
    .quad .Lwdm_str_pool+19914, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19930, nb_blk_KeCapturePersistentThreadState
    .quad .Lwdm_str_pool+19961, nb_blk_stub_noop
    .quad .Lwdm_str_pool+19977, nb_blk_KeEnterGuardedRegion
    .quad .Lwdm_str_pool+19998, nb_blk_KeInitializeTriageDumpDataArray
    .quad .Lwdm_str_pool+20030, nb_blk_KeLeaveGuardedRegion
    .quad .Lwdm_str_pool+20051, nb_blk_KeQueryLogicalProcessorRelationship
    .quad .Lwdm_str_pool+20087, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20114, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+20145, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+20161, nb_blk_KeRevertToUserAffinityThread
    .quad .Lwdm_str_pool+20190, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+20217, nb_blk_KeSetSystemAffinityThread
    .quad .Lwdm_str_pool+20243, nb_blk_KeSweepLocalCaches
    .quad .Lwdm_str_pool+20262, nb_blk_KseRegisterShimEx
    .quad .Lwdm_str_pool+20280, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+20298, nb_blk_LdrAccessResource
    .quad .Lwdm_str_pool+20316, nb_blk_LdrFindResource_U
    .quad .Lwdm_str_pool+20334, nb_blk_LdrResSearchResource
    .quad .Lwdm_str_pool+20355, 0
    .quad .Lwdm_str_pool+20378, nb_blk_MmAllocateMdlForIoSpace
    .quad .Lwdm_str_pool+20402, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+20431, nb_blk_MmLoadSystemImage
    .quad .Lwdm_str_pool+20449, nb_blk_stub_ret_a0
    .quad .Lwdm_str_pool+20470, nb_blk_MmMapViewOfSection
    .quad .Lwdm_str_pool+20489, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+20512, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20540, 0
    .quad .Lwdm_str_pool+20560, nb_blk_stub_ret_a0
    .quad .Lwdm_str_pool+20582, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+20602, nb_blk_MmUnmapViewOfSection
    .quad .Lwdm_str_pool+20623, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20647, nb_blk_NtCreateEvent
    .quad .Lwdm_str_pool+20661, nb_blk_NtQueryInformationProcess
    .quad .Lwdm_str_pool+20687, nb_blk_NtQuerySystemInformation
    .quad .Lwdm_str_pool+20712, nb_blk_NtSetSecurityObject
    .quad .Lwdm_str_pool+20732, nb_blk_ObRegisterCallbacks
    .quad .Lwdm_str_pool+20752, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20774, nb_blk_PoDisableSleepStates
    .quad .Lwdm_str_pool+20795, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20817, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20842, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20877, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20907, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20933, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20955, nb_blk_stub_noop
    .quad .Lwdm_str_pool+20973, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+21000, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+21028, nb_blk_PoFxRegisterDevice
    .quad .Lwdm_str_pool+21047, nb_blk_PoFxRegisterDripsWatchdogCallback
    .quad .Lwdm_str_pool+21081, nb_blk_PoFxRegisterPrimaryDevice
    .quad .Lwdm_str_pool+21107, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21135, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21161, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21185, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21211, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21232, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21257, nb_blk_PoFxStartDevicePowerManagement
    .quad .Lwdm_str_pool+21288, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21309, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21325, nb_blk_PoRegisterCoalescingCallback
    .quad .Lwdm_str_pool+21354, nb_blk_PoRegisterSstNotificationHandler
    .quad .Lwdm_str_pool+21387, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21403, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21419, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21450, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21485, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21512, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21535, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21557, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21573, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21596, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21619, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21644, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21676, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21698, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21718, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21748, nb_blk_stub_ret_1
    .quad .Lwdm_str_pool+21765, 0
    .quad .Lwdm_str_pool+21784, nb_blk_PsQueryProcessAttributesByToken
    .quad .Lwdm_str_pool+21816, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21844, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+21875, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+21891, nb_blk_stub_noop
    .quad .Lwdm_str_pool+21906, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+21934, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+21951, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+21972, nb_blk_RtlAddAce
    .quad .Lwdm_str_pool+21982, nb_blk_RtlAppendStringToString
    .quad .Lwdm_str_pool+22006, nb_blk_RtlCapabilityCheck
    .quad .Lwdm_str_pool+22025, nb_blk_RtlCaptureContext
    .quad .Lwdm_str_pool+22043, nb_blk_RtlCapabilityCheck
    .quad .Lwdm_str_pool+22067, nb_blk_RtlCheckTokenMembershipEx
    .quad .Lwdm_str_pool+22093, nb_blk_RtlCmDecodeMemIoResource
    .quad .Lwdm_str_pool+22118, nb_blk_RtlCmEncodeMemIoResource
    .quad .Lwdm_str_pool+22143, nb_blk_stub_nz_u8
    .quad .Lwdm_str_pool+22164, nb_blk_RtlCreateHashTable
    .quad .Lwdm_str_pool+22183, nb_blk_RtlDelete
    .quad .Lwdm_str_pool+22193, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+22222, nb_blk_RtlDeleteHashTable
    .quad .Lwdm_str_pool+22241, nb_blk_RtlDowncaseUnicodeString
    .quad .Lwdm_str_pool+22266, nb_blk_RtlEndEnumerationHashTable
    .quad .Lwdm_str_pool+22293, nb_blk_RtlEndEnumerationHashTable
    .quad .Lwdm_str_pool+22324, nb_blk_RtlEnumerateEntryHashTable
    .quad .Lwdm_str_pool+22351, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+22379, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+22422, nb_blk_stub_nz_u8
    .quad .Lwdm_str_pool+22441, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+22470, nb_blk_RtlFindNextForwardRunClear
    .quad .Lwdm_str_pool+22497, nb_blk_RtlFindUnicodeSubstring
    .quad .Lwdm_str_pool+22521, nb_blk_RtlFlushNonVolatileMemory
    .quad .Lwdm_str_pool+22547, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+22571, nb_blk_RtlGetAce
    .quad .Lwdm_str_pool+22581, nb_blk_RtlGetAcesBufferSize
    .quad .Lwdm_str_pool+22602, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+22631, nb_blk_RtlGetNextEntryHashTable
    .quad .Lwdm_str_pool+22656, nb_blk_RtlGetNonVolatileToken
    .quad .Lwdm_str_pool+22679, nb_blk_RtlInitEnumerationHashTable
    .quad .Lwdm_str_pool+22707, nb_blk_RtlInitEnumerationHashTable
    .quad .Lwdm_str_pool+22739, nb_blk_RtlInitializeGenericTable
    .quad .Lwdm_str_pool+22765, nb_blk_RtlInsertElementGenericTable
    .quad .Lwdm_str_pool+22794, nb_blk_RtlInsertElementGenericTable
    .quad .Lwdm_str_pool+22830, nb_blk_RtlInsertEntryHashTable
    .quad .Lwdm_str_pool+22854, nb_blk_RtlIoEncodeMemIoResource
    .quad .Lwdm_str_pool+22879, nb_blk_RtlIpv4AddressToStringExA
    .quad .Lwdm_str_pool+22905, nb_blk_RtlIpv4AddressToStringExW
    .quad .Lwdm_str_pool+22931, nb_blk_RtlIpv6AddressToStringExA
    .quad .Lwdm_str_pool+22957, nb_blk_RtlIpv6AddressToStringExW
    .quad .Lwdm_str_pool+22983, nb_blk_RtlIsGenericTableEmptyAvl
    .quad .Lwdm_str_pool+23009, nb_blk_RtlIsNameLegalDOS8Dot3
    .quad .Lwdm_str_pool+23032, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+23061, nb_blk_RtlLookupElementGenericTableFullAvl
    .quad .Lwdm_str_pool+23097, nb_blk_RtlLookupEntryHashTable
    .quad .Lwdm_str_pool+23121, nb_blk_RtlNumberGenericTableElementsAvl
    .quad .Lwdm_str_pool+23154, nb_blk_RtlOemStringToUnicodeString
    .quad .Lwdm_str_pool+23182, nb_blk_RtlQueryPackageClaims
    .quad .Lwdm_str_pool+23204, nb_blk_RtlQueryPackageIdentity
    .quad .Lwdm_str_pool+23228, nb_blk_RtlRaiseStatus
    .quad .Lwdm_str_pool+23243, nb_blk_RtlRandom
    .quad .Lwdm_str_pool+23253, nb_blk_RtlRemoveEntryHashTable
    .quad .Lwdm_str_pool+23277, nb_blk_RtlSelfRelativeToAbsoluteSD
    .quad .Lwdm_str_pool+23305, nb_blk_stub_ret_a0
    .quad .Lwdm_str_pool+23314, nb_blk_RtlSystemTimeToLocalTime
    .quad .Lwdm_str_pool+23339, nb_blk_RtlUpcaseUnicodeStringToOemString
    .quad .Lwdm_str_pool+23373, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+23391, nb_blk_RtlEnumerateEntryHashTable
    .quad .Lwdm_str_pool+23424, nb_blk_RtlWriteNonVolatileMemory
    .quad .Lwdm_str_pool+23450, nb_blk_SeAccessCheckFromStateEx
    .quad .Lwdm_str_pool+23475, nb_blk_SeAccessCheckWithHint
    .quad .Lwdm_str_pool+23497, nb_blk_SeAssignSecurityEx
    .quad .Lwdm_str_pool+23516, nb_blk_SeCompareSigningLevels
    .quad .Lwdm_str_pool+23539, nb_blk_SeCreateClientSecurityFromSubjectContext
    .quad .Lwdm_str_pool+23580, nb_blk_SeGetLinkedToken
    .quad .Lwdm_str_pool+23597, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+23619, nb_blk_SeLocateProcessImageName
    .quad .Lwdm_str_pool+23644, 0
    .quad .Lwdm_str_pool+23664, nb_blk_SeQuerySecurityAttributesToken
    .quad .Lwdm_str_pool+23695, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+23732, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+23752, nb_blk_stub_ret_0
    .quad .Lwdm_str_pool+23773, nb_blk_VslCreateSecureSection
    .quad .Lwdm_str_pool+23796, nb_blk_stub_nz_ok_inv_param
    .quad .Lwdm_str_pool+23819, nb_blk_stub_ret_not_supported
    .quad .Lwdm_str_pool+23840, nb_blk_WmiQueryTraceInformation
    .quad .Lwdm_str_pool+23865, nb_va__snprintf
    .quad .Lwdm_str_pool+23875, nb_va__snprintf_s
    .quad .Lwdm_str_pool+23887, nb_va__snwprintf_s
    .quad .Lwdm_str_pool+23900, nb_blk_bsearch_s
    .quad .Lwdm_str_pool+23910, nb_blk_rand
    .quad .Lwdm_str_pool+23915, nb_va_sprintf
    .quad .Lwdm_str_pool+23923, nb_blk_srand
    .quad .Lwdm_str_pool+23929, nb_va_sscanf_s
    .quad .Lwdm_str_pool+23938, nb_va_swprintf
    .quad .Lwdm_str_pool+23947, nb_va_vDbgPrintExWithPrefix
    .quad .Lwdm_str_pool+23969, nb_va_vswprintf_s

.bss
.p2align 2
g_wdm_tables_inited:
    .space 4

.text

/* NbVaDbgSinkFn(comp_id=%ecx, level=%edx, buf=%r8, len=%r9)
 * -> nb_w14_w1_dbg_commit(buf=%rcx, len=%rdx, comp_id=%r8d, level=%r9d) */
.global nb_w1_dbg_trampoline
.p2align 4
nb_w1_dbg_trampoline:
    movl %ecx, %r10d
    movl %edx, %r11d
    movq %r8,  %rcx
    movq %r9,  %rdx
    movl %r10d, %r8d
    movl %r11d, %r9d
    jmp  nb_w14_w1_dbg_commit

/* Forward wave-8 dbg sink lookup dynamically so later set_w8_dbg_sink calls work. */
.global nb_w8_dbg_trampoline
.p2align 4
nb_w8_dbg_trampoline:
    pushq %rcx
    pushq %rdx
    pushq %r8
    pushq %r9
    subq  $40, %rsp       /* 32B shadow + 8B align (entry rsp%16==8, 4 pushes=32B) */
    call  nb_w511_get_w8_dbg_sink
    addq  $40, %rsp
    popq  %r9
    popq  %r8
    popq  %rdx
    popq  %rcx
    testq %rax, %rax
    jz    1f
    jmp   *%rax
1:
    ret

/* Idempotent one-time registration of pure-Blood WDM tables, data getters, and hooks. */
.global hal_wdm_tables_init
.p2align 4
hal_wdm_tables_init:
    movl $1, %eax
    xchgl %eax, g_wdm_tables_inited(%rip)
    testl %eax, %eax
    jnz  .Lwdm_init_done
    pushq %rbx
    pushq %r12
    pushq %r13
    subq  $32, %rsp       /* 3 pushes=24B -> rsp%16==0; 32B shadow space */

    /* 1. Patch 36 lazy data-export slab pointers into g_wdm_ptr_shims. */
    leaq .Lwdm_data_patches(%rip), %r12
    leaq g_wdm_ptr_shims(%rip), %r13
    movl $36, %ebx
.Lwdm_patch_loop:
    movq 0(%r12), %rax
    call *%rax
    movl 8(%r12), %ecx
    movq %rax, (%r13, %rcx, 1)
    addq $16, %r12
    decl %ebx
    jnz  .Lwdm_patch_loop

    /* 2. Wire CSQ cancel callback & variadic debug hooks. */
    leaq nb_blk_csq_cancel_cb(%rip), %rcx
    call nb_blk_set_csq_cancel_cb
    leaq nb_w1_dbg_trampoline(%rip), %rcx
    call rt_varargs_set_w1_dbg_hook
    leaq nb_w8_dbg_trampoline(%rip), %rcx
    call rt_varargs_set_w8_dbg_hook

    /* 3. Populate nb_gs_find_gen_shim O(1) table (450 entries). */
    leaq g_wdm_gen_shims(%rip), %r12
    movl $450, %ebx
.Lwdm_gen_loop:
    movq 0(%r12), %rcx
    movq 8(%r12), %rdx
    call nb_gs_register_gen_shim
    addq $24, %r12
    decl %ebx
    jnz  .Lwdm_gen_loop

    /* 4. Register unified resolver ptr-table & gen-table in exact wdm_thunks.c order. */
    leaq g_wdm_ptr_shims(%rip), %rcx
    movl $1028, %edx
    call hal_wdm_register_ptr_table
    leaq g_wdm_gen_shims(%rip), %rcx
    movl $450, %edx
    call hal_wdm_register_gen_table

    addq  $32, %rsp
    popq  %r13
    popq  %r12
    popq  %rbx
.Lwdm_init_done:
    ret
