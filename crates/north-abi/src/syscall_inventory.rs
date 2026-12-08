// SPDX-License-Identifier: MIT OR Apache-2.0
//! Generated independent-reference x64 NT system-service number inventory.
//!
//! These are externally published inventory facts only. They do not imply
//! implementation, parameter signatures, validation order, or semantics.

/// One versioned externally published system-service number fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ServiceNumberFact {
    pub name: &'static str,
    pub windows11_24h2: u16,
    pub windows_server2025: u16,
}

pub const SERVICE_NUMBER_FACT_COUNT: usize = 489;

pub const SERVICE_NUMBER_FACTS: [ServiceNumberFact; SERVICE_NUMBER_FACT_COUNT] = [
    ServiceNumberFact {
        name: "NtAcceptConnectPort",
        windows11_24h2: 0x0002,
        windows_server2025: 0x0002,
    },
    ServiceNumberFact {
        name: "NtAccessCheck",
        windows11_24h2: 0x0000,
        windows_server2025: 0x0000,
    },
    ServiceNumberFact {
        name: "NtAccessCheckAndAuditAlarm",
        windows11_24h2: 0x0029,
        windows_server2025: 0x0029,
    },
    ServiceNumberFact {
        name: "NtAccessCheckByType",
        windows11_24h2: 0x0063,
        windows_server2025: 0x0063,
    },
    ServiceNumberFact {
        name: "NtAccessCheckByTypeAndAuditAlarm",
        windows11_24h2: 0x0059,
        windows_server2025: 0x0059,
    },
    ServiceNumberFact {
        name: "NtAccessCheckByTypeResultList",
        windows11_24h2: 0x0064,
        windows_server2025: 0x0064,
    },
    ServiceNumberFact {
        name: "NtAccessCheckByTypeResultListAndAuditAlarm",
        windows11_24h2: 0x0065,
        windows_server2025: 0x0065,
    },
    ServiceNumberFact {
        name: "NtAccessCheckByTypeResultListAndAuditAlarmByHandle",
        windows11_24h2: 0x0066,
        windows_server2025: 0x0066,
    },
    ServiceNumberFact {
        name: "NtAcquireCrossVmMutant",
        windows11_24h2: 0x0067,
        windows_server2025: 0x0067,
    },
    ServiceNumberFact {
        name: "NtAcquireProcessActivityReference",
        windows11_24h2: 0x0068,
        windows_server2025: 0x0068,
    },
    ServiceNumberFact {
        name: "NtAddAtom",
        windows11_24h2: 0x0047,
        windows_server2025: 0x0047,
    },
    ServiceNumberFact {
        name: "NtAddAtomEx",
        windows11_24h2: 0x0069,
        windows_server2025: 0x0069,
    },
    ServiceNumberFact {
        name: "NtAddBootEntry",
        windows11_24h2: 0x006a,
        windows_server2025: 0x006a,
    },
    ServiceNumberFact {
        name: "NtAddDriverEntry",
        windows11_24h2: 0x006b,
        windows_server2025: 0x006b,
    },
    ServiceNumberFact {
        name: "NtAdjustGroupsToken",
        windows11_24h2: 0x006c,
        windows_server2025: 0x006c,
    },
    ServiceNumberFact {
        name: "NtAdjustPrivilegesToken",
        windows11_24h2: 0x0041,
        windows_server2025: 0x0041,
    },
    ServiceNumberFact {
        name: "NtAdjustTokenClaimsAndDeviceGroups",
        windows11_24h2: 0x006d,
        windows_server2025: 0x006d,
    },
    ServiceNumberFact {
        name: "NtAlertMultipleThreadByThreadId",
        windows11_24h2: 0x006e,
        windows_server2025: 0x006e,
    },
    ServiceNumberFact {
        name: "NtAlertResumeThread",
        windows11_24h2: 0x006f,
        windows_server2025: 0x006f,
    },
    ServiceNumberFact {
        name: "NtAlertThread",
        windows11_24h2: 0x0070,
        windows_server2025: 0x0070,
    },
    ServiceNumberFact {
        name: "NtAlertThreadByThreadId",
        windows11_24h2: 0x0071,
        windows_server2025: 0x0071,
    },
    ServiceNumberFact {
        name: "NtAlertThreadByThreadIdEx",
        windows11_24h2: 0x0072,
        windows_server2025: 0x0072,
    },
    ServiceNumberFact {
        name: "NtAllocateLocallyUniqueId",
        windows11_24h2: 0x0073,
        windows_server2025: 0x0073,
    },
    ServiceNumberFact {
        name: "NtAllocateReserveObject",
        windows11_24h2: 0x0074,
        windows_server2025: 0x0074,
    },
    ServiceNumberFact {
        name: "NtAllocateUserPhysicalPages",
        windows11_24h2: 0x0075,
        windows_server2025: 0x0075,
    },
    ServiceNumberFact {
        name: "NtAllocateUserPhysicalPagesEx",
        windows11_24h2: 0x0076,
        windows_server2025: 0x0076,
    },
    ServiceNumberFact {
        name: "NtAllocateUuids",
        windows11_24h2: 0x0077,
        windows_server2025: 0x0077,
    },
    ServiceNumberFact {
        name: "NtAllocateVirtualMemory",
        windows11_24h2: 0x0018,
        windows_server2025: 0x0018,
    },
    ServiceNumberFact {
        name: "NtAllocateVirtualMemoryEx",
        windows11_24h2: 0x0078,
        windows_server2025: 0x0078,
    },
    ServiceNumberFact {
        name: "NtAlpcAcceptConnectPort",
        windows11_24h2: 0x0079,
        windows_server2025: 0x0079,
    },
    ServiceNumberFact {
        name: "NtAlpcCancelMessage",
        windows11_24h2: 0x007a,
        windows_server2025: 0x007a,
    },
    ServiceNumberFact {
        name: "NtAlpcConnectPort",
        windows11_24h2: 0x007b,
        windows_server2025: 0x007b,
    },
    ServiceNumberFact {
        name: "NtAlpcConnectPortEx",
        windows11_24h2: 0x007c,
        windows_server2025: 0x007c,
    },
    ServiceNumberFact {
        name: "NtAlpcCreatePort",
        windows11_24h2: 0x007d,
        windows_server2025: 0x007d,
    },
    ServiceNumberFact {
        name: "NtAlpcCreatePortSection",
        windows11_24h2: 0x007e,
        windows_server2025: 0x007e,
    },
    ServiceNumberFact {
        name: "NtAlpcCreateResourceReserve",
        windows11_24h2: 0x007f,
        windows_server2025: 0x007f,
    },
    ServiceNumberFact {
        name: "NtAlpcCreateSectionView",
        windows11_24h2: 0x0080,
        windows_server2025: 0x0080,
    },
    ServiceNumberFact {
        name: "NtAlpcCreateSecurityContext",
        windows11_24h2: 0x0081,
        windows_server2025: 0x0081,
    },
    ServiceNumberFact {
        name: "NtAlpcDeletePortSection",
        windows11_24h2: 0x0082,
        windows_server2025: 0x0082,
    },
    ServiceNumberFact {
        name: "NtAlpcDeleteResourceReserve",
        windows11_24h2: 0x0083,
        windows_server2025: 0x0083,
    },
    ServiceNumberFact {
        name: "NtAlpcDeleteSectionView",
        windows11_24h2: 0x0084,
        windows_server2025: 0x0084,
    },
    ServiceNumberFact {
        name: "NtAlpcDeleteSecurityContext",
        windows11_24h2: 0x0085,
        windows_server2025: 0x0085,
    },
    ServiceNumberFact {
        name: "NtAlpcDisconnectPort",
        windows11_24h2: 0x0086,
        windows_server2025: 0x0086,
    },
    ServiceNumberFact {
        name: "NtAlpcImpersonateClientContainerOfPort",
        windows11_24h2: 0x0087,
        windows_server2025: 0x0087,
    },
    ServiceNumberFact {
        name: "NtAlpcImpersonateClientOfPort",
        windows11_24h2: 0x0088,
        windows_server2025: 0x0088,
    },
    ServiceNumberFact {
        name: "NtAlpcOpenSenderProcess",
        windows11_24h2: 0x0089,
        windows_server2025: 0x0089,
    },
    ServiceNumberFact {
        name: "NtAlpcOpenSenderThread",
        windows11_24h2: 0x008a,
        windows_server2025: 0x008a,
    },
    ServiceNumberFact {
        name: "NtAlpcQueryInformation",
        windows11_24h2: 0x008b,
        windows_server2025: 0x008b,
    },
    ServiceNumberFact {
        name: "NtAlpcQueryInformationMessage",
        windows11_24h2: 0x008c,
        windows_server2025: 0x008c,
    },
    ServiceNumberFact {
        name: "NtAlpcRevokeSecurityContext",
        windows11_24h2: 0x008d,
        windows_server2025: 0x008d,
    },
    ServiceNumberFact {
        name: "NtAlpcSendWaitReceivePort",
        windows11_24h2: 0x008e,
        windows_server2025: 0x008e,
    },
    ServiceNumberFact {
        name: "NtAlpcSetInformation",
        windows11_24h2: 0x008f,
        windows_server2025: 0x008f,
    },
    ServiceNumberFact {
        name: "NtApphelpCacheControl",
        windows11_24h2: 0x004c,
        windows_server2025: 0x004c,
    },
    ServiceNumberFact {
        name: "NtAreMappedFilesTheSame",
        windows11_24h2: 0x0090,
        windows_server2025: 0x0090,
    },
    ServiceNumberFact {
        name: "NtAssignProcessToJobObject",
        windows11_24h2: 0x0091,
        windows_server2025: 0x0091,
    },
    ServiceNumberFact {
        name: "NtAssociateWaitCompletionPacket",
        windows11_24h2: 0x0092,
        windows_server2025: 0x0092,
    },
    ServiceNumberFact {
        name: "NtCallEnclave",
        windows11_24h2: 0x0093,
        windows_server2025: 0x0093,
    },
    ServiceNumberFact {
        name: "NtCallbackReturn",
        windows11_24h2: 0x0005,
        windows_server2025: 0x0005,
    },
    ServiceNumberFact {
        name: "NtCancelIoFile",
        windows11_24h2: 0x005d,
        windows_server2025: 0x005d,
    },
    ServiceNumberFact {
        name: "NtCancelIoFileEx",
        windows11_24h2: 0x0094,
        windows_server2025: 0x0094,
    },
    ServiceNumberFact {
        name: "NtCancelSynchronousIoFile",
        windows11_24h2: 0x0095,
        windows_server2025: 0x0095,
    },
    ServiceNumberFact {
        name: "NtCancelTimer",
        windows11_24h2: 0x0061,
        windows_server2025: 0x0061,
    },
    ServiceNumberFact {
        name: "NtCancelTimer2",
        windows11_24h2: 0x0096,
        windows_server2025: 0x0096,
    },
    ServiceNumberFact {
        name: "NtCancelWaitCompletionPacket",
        windows11_24h2: 0x0097,
        windows_server2025: 0x0097,
    },
    ServiceNumberFact {
        name: "NtChangeProcessState",
        windows11_24h2: 0x0098,
        windows_server2025: 0x0098,
    },
    ServiceNumberFact {
        name: "NtChangeThreadState",
        windows11_24h2: 0x0099,
        windows_server2025: 0x0099,
    },
    ServiceNumberFact {
        name: "NtClearEvent",
        windows11_24h2: 0x003e,
        windows_server2025: 0x003e,
    },
    ServiceNumberFact {
        name: "NtClose",
        windows11_24h2: 0x000f,
        windows_server2025: 0x000f,
    },
    ServiceNumberFact {
        name: "NtCloseObjectAuditAlarm",
        windows11_24h2: 0x003b,
        windows_server2025: 0x003b,
    },
    ServiceNumberFact {
        name: "NtCommitComplete",
        windows11_24h2: 0x009a,
        windows_server2025: 0x009a,
    },
    ServiceNumberFact {
        name: "NtCommitEnlistment",
        windows11_24h2: 0x009b,
        windows_server2025: 0x009b,
    },
    ServiceNumberFact {
        name: "NtCommitRegistryTransaction",
        windows11_24h2: 0x009c,
        windows_server2025: 0x009c,
    },
    ServiceNumberFact {
        name: "NtCommitTransaction",
        windows11_24h2: 0x009d,
        windows_server2025: 0x009d,
    },
    ServiceNumberFact {
        name: "NtCompactKeys",
        windows11_24h2: 0x009e,
        windows_server2025: 0x009e,
    },
    ServiceNumberFact {
        name: "NtCompareObjects",
        windows11_24h2: 0x009f,
        windows_server2025: 0x009f,
    },
    ServiceNumberFact {
        name: "NtCompareSigningLevels",
        windows11_24h2: 0x00a0,
        windows_server2025: 0x00a0,
    },
    ServiceNumberFact {
        name: "NtCompareTokens",
        windows11_24h2: 0x00a1,
        windows_server2025: 0x00a1,
    },
    ServiceNumberFact {
        name: "NtCompleteConnectPort",
        windows11_24h2: 0x00a2,
        windows_server2025: 0x00a2,
    },
    ServiceNumberFact {
        name: "NtCompressKey",
        windows11_24h2: 0x00a3,
        windows_server2025: 0x00a3,
    },
    ServiceNumberFact {
        name: "NtConnectPort",
        windows11_24h2: 0x00a4,
        windows_server2025: 0x00a4,
    },
    ServiceNumberFact {
        name: "NtContinue",
        windows11_24h2: 0x0043,
        windows_server2025: 0x0043,
    },
    ServiceNumberFact {
        name: "NtContinueEx",
        windows11_24h2: 0x00a5,
        windows_server2025: 0x00a5,
    },
    ServiceNumberFact {
        name: "NtConvertBetweenAuxiliaryCounterAndPerformanceCounter",
        windows11_24h2: 0x00a6,
        windows_server2025: 0x00a6,
    },
    ServiceNumberFact {
        name: "NtCopyFileChunk",
        windows11_24h2: 0x00a7,
        windows_server2025: 0x00a7,
    },
    ServiceNumberFact {
        name: "NtCreateCpuPartition",
        windows11_24h2: 0x00a8,
        windows_server2025: 0x00a8,
    },
    ServiceNumberFact {
        name: "NtCreateCrossVmEvent",
        windows11_24h2: 0x00a9,
        windows_server2025: 0x00a9,
    },
    ServiceNumberFact {
        name: "NtCreateCrossVmMutant",
        windows11_24h2: 0x00aa,
        windows_server2025: 0x00aa,
    },
    ServiceNumberFact {
        name: "NtCreateDebugObject",
        windows11_24h2: 0x00ab,
        windows_server2025: 0x00ab,
    },
    ServiceNumberFact {
        name: "NtCreateDirectoryObject",
        windows11_24h2: 0x00ac,
        windows_server2025: 0x00ac,
    },
    ServiceNumberFact {
        name: "NtCreateDirectoryObjectEx",
        windows11_24h2: 0x00ad,
        windows_server2025: 0x00ad,
    },
    ServiceNumberFact {
        name: "NtCreateEnclave",
        windows11_24h2: 0x00ae,
        windows_server2025: 0x00ae,
    },
    ServiceNumberFact {
        name: "NtCreateEnlistment",
        windows11_24h2: 0x00af,
        windows_server2025: 0x00af,
    },
    ServiceNumberFact {
        name: "NtCreateEvent",
        windows11_24h2: 0x0048,
        windows_server2025: 0x0048,
    },
    ServiceNumberFact {
        name: "NtCreateEventPair",
        windows11_24h2: 0x00b0,
        windows_server2025: 0x00b0,
    },
    ServiceNumberFact {
        name: "NtCreateFile",
        windows11_24h2: 0x0055,
        windows_server2025: 0x0055,
    },
    ServiceNumberFact {
        name: "NtCreateIRTimer",
        windows11_24h2: 0x00b1,
        windows_server2025: 0x00b1,
    },
    ServiceNumberFact {
        name: "NtCreateIoCompletion",
        windows11_24h2: 0x00b2,
        windows_server2025: 0x00b2,
    },
    ServiceNumberFact {
        name: "NtCreateIoRing",
        windows11_24h2: 0x00b3,
        windows_server2025: 0x00b3,
    },
    ServiceNumberFact {
        name: "NtCreateJobObject",
        windows11_24h2: 0x00b4,
        windows_server2025: 0x00b4,
    },
    ServiceNumberFact {
        name: "NtCreateJobSet",
        windows11_24h2: 0x00b5,
        windows_server2025: 0x00b5,
    },
    ServiceNumberFact {
        name: "NtCreateKey",
        windows11_24h2: 0x001d,
        windows_server2025: 0x001d,
    },
    ServiceNumberFact {
        name: "NtCreateKeyTransacted",
        windows11_24h2: 0x00b6,
        windows_server2025: 0x00b6,
    },
    ServiceNumberFact {
        name: "NtCreateKeyedEvent",
        windows11_24h2: 0x00b7,
        windows_server2025: 0x00b7,
    },
    ServiceNumberFact {
        name: "NtCreateLowBoxToken",
        windows11_24h2: 0x00b8,
        windows_server2025: 0x00b8,
    },
    ServiceNumberFact {
        name: "NtCreateMailslotFile",
        windows11_24h2: 0x00b9,
        windows_server2025: 0x00b9,
    },
    ServiceNumberFact {
        name: "NtCreateMutant",
        windows11_24h2: 0x00ba,
        windows_server2025: 0x00ba,
    },
    ServiceNumberFact {
        name: "NtCreateNamedPipeFile",
        windows11_24h2: 0x00bb,
        windows_server2025: 0x00bb,
    },
    ServiceNumberFact {
        name: "NtCreatePagingFile",
        windows11_24h2: 0x00bc,
        windows_server2025: 0x00bc,
    },
    ServiceNumberFact {
        name: "NtCreatePartition",
        windows11_24h2: 0x00bd,
        windows_server2025: 0x00bd,
    },
    ServiceNumberFact {
        name: "NtCreatePort",
        windows11_24h2: 0x00be,
        windows_server2025: 0x00be,
    },
    ServiceNumberFact {
        name: "NtCreatePrivateNamespace",
        windows11_24h2: 0x00bf,
        windows_server2025: 0x00bf,
    },
    ServiceNumberFact {
        name: "NtCreateProcess",
        windows11_24h2: 0x00c0,
        windows_server2025: 0x00c0,
    },
    ServiceNumberFact {
        name: "NtCreateProcessEx",
        windows11_24h2: 0x004d,
        windows_server2025: 0x004d,
    },
    ServiceNumberFact {
        name: "NtCreateProcessStateChange",
        windows11_24h2: 0x00c1,
        windows_server2025: 0x00c1,
    },
    ServiceNumberFact {
        name: "NtCreateProfile",
        windows11_24h2: 0x00c2,
        windows_server2025: 0x00c2,
    },
    ServiceNumberFact {
        name: "NtCreateProfileEx",
        windows11_24h2: 0x00c3,
        windows_server2025: 0x00c3,
    },
    ServiceNumberFact {
        name: "NtCreateRegistryTransaction",
        windows11_24h2: 0x00c4,
        windows_server2025: 0x00c4,
    },
    ServiceNumberFact {
        name: "NtCreateResourceManager",
        windows11_24h2: 0x00c5,
        windows_server2025: 0x00c5,
    },
    ServiceNumberFact {
        name: "NtCreateSection",
        windows11_24h2: 0x004a,
        windows_server2025: 0x004a,
    },
    ServiceNumberFact {
        name: "NtCreateSectionEx",
        windows11_24h2: 0x00c6,
        windows_server2025: 0x00c6,
    },
    ServiceNumberFact {
        name: "NtCreateSemaphore",
        windows11_24h2: 0x00c7,
        windows_server2025: 0x00c7,
    },
    ServiceNumberFact {
        name: "NtCreateSymbolicLinkObject",
        windows11_24h2: 0x00c8,
        windows_server2025: 0x00c8,
    },
    ServiceNumberFact {
        name: "NtCreateThread",
        windows11_24h2: 0x004e,
        windows_server2025: 0x004e,
    },
    ServiceNumberFact {
        name: "NtCreateThreadEx",
        windows11_24h2: 0x00c9,
        windows_server2025: 0x00c9,
    },
    ServiceNumberFact {
        name: "NtCreateThreadStateChange",
        windows11_24h2: 0x00ca,
        windows_server2025: 0x00ca,
    },
    ServiceNumberFact {
        name: "NtCreateTimer",
        windows11_24h2: 0x00cb,
        windows_server2025: 0x00cb,
    },
    ServiceNumberFact {
        name: "NtCreateTimer2",
        windows11_24h2: 0x00cc,
        windows_server2025: 0x00cc,
    },
    ServiceNumberFact {
        name: "NtCreateToken",
        windows11_24h2: 0x00cd,
        windows_server2025: 0x00cd,
    },
    ServiceNumberFact {
        name: "NtCreateTokenEx",
        windows11_24h2: 0x00ce,
        windows_server2025: 0x00ce,
    },
    ServiceNumberFact {
        name: "NtCreateTransaction",
        windows11_24h2: 0x00cf,
        windows_server2025: 0x00cf,
    },
    ServiceNumberFact {
        name: "NtCreateTransactionManager",
        windows11_24h2: 0x00d0,
        windows_server2025: 0x00d0,
    },
    ServiceNumberFact {
        name: "NtCreateUserProcess",
        windows11_24h2: 0x00d1,
        windows_server2025: 0x00d1,
    },
    ServiceNumberFact {
        name: "NtCreateWaitCompletionPacket",
        windows11_24h2: 0x00d2,
        windows_server2025: 0x00d2,
    },
    ServiceNumberFact {
        name: "NtCreateWaitablePort",
        windows11_24h2: 0x00d3,
        windows_server2025: 0x00d3,
    },
    ServiceNumberFact {
        name: "NtCreateWnfStateName",
        windows11_24h2: 0x00d4,
        windows_server2025: 0x00d4,
    },
    ServiceNumberFact {
        name: "NtCreateWorkerFactory",
        windows11_24h2: 0x00d5,
        windows_server2025: 0x00d5,
    },
    ServiceNumberFact {
        name: "NtDebugActiveProcess",
        windows11_24h2: 0x00d6,
        windows_server2025: 0x00d6,
    },
    ServiceNumberFact {
        name: "NtDebugContinue",
        windows11_24h2: 0x00d7,
        windows_server2025: 0x00d7,
    },
    ServiceNumberFact {
        name: "NtDelayExecution",
        windows11_24h2: 0x0034,
        windows_server2025: 0x0034,
    },
    ServiceNumberFact {
        name: "NtDeleteAtom",
        windows11_24h2: 0x00d8,
        windows_server2025: 0x00d8,
    },
    ServiceNumberFact {
        name: "NtDeleteBootEntry",
        windows11_24h2: 0x00d9,
        windows_server2025: 0x00d9,
    },
    ServiceNumberFact {
        name: "NtDeleteDriverEntry",
        windows11_24h2: 0x00da,
        windows_server2025: 0x00da,
    },
    ServiceNumberFact {
        name: "NtDeleteFile",
        windows11_24h2: 0x00db,
        windows_server2025: 0x00db,
    },
    ServiceNumberFact {
        name: "NtDeleteKey",
        windows11_24h2: 0x00dc,
        windows_server2025: 0x00dc,
    },
    ServiceNumberFact {
        name: "NtDeleteObjectAuditAlarm",
        windows11_24h2: 0x00dd,
        windows_server2025: 0x00dd,
    },
    ServiceNumberFact {
        name: "NtDeletePrivateNamespace",
        windows11_24h2: 0x00de,
        windows_server2025: 0x00de,
    },
    ServiceNumberFact {
        name: "NtDeleteValueKey",
        windows11_24h2: 0x00df,
        windows_server2025: 0x00df,
    },
    ServiceNumberFact {
        name: "NtDeleteWnfStateData",
        windows11_24h2: 0x00e0,
        windows_server2025: 0x00e0,
    },
    ServiceNumberFact {
        name: "NtDeleteWnfStateName",
        windows11_24h2: 0x00e1,
        windows_server2025: 0x00e1,
    },
    ServiceNumberFact {
        name: "NtDeviceIoControlFile",
        windows11_24h2: 0x0007,
        windows_server2025: 0x0007,
    },
    ServiceNumberFact {
        name: "NtDirectGraphicsCall",
        windows11_24h2: 0x00e2,
        windows_server2025: 0x00e2,
    },
    ServiceNumberFact {
        name: "NtDisableLastKnownGood",
        windows11_24h2: 0x00e3,
        windows_server2025: 0x00e3,
    },
    ServiceNumberFact {
        name: "NtDisplayString",
        windows11_24h2: 0x00e4,
        windows_server2025: 0x00e4,
    },
    ServiceNumberFact {
        name: "NtDrawText",
        windows11_24h2: 0x00e5,
        windows_server2025: 0x00e5,
    },
    ServiceNumberFact {
        name: "NtDuplicateObject",
        windows11_24h2: 0x003c,
        windows_server2025: 0x003c,
    },
    ServiceNumberFact {
        name: "NtDuplicateToken",
        windows11_24h2: 0x0042,
        windows_server2025: 0x0042,
    },
    ServiceNumberFact {
        name: "NtEnableLastKnownGood",
        windows11_24h2: 0x00e6,
        windows_server2025: 0x00e6,
    },
    ServiceNumberFact {
        name: "NtEnumerateBootEntries",
        windows11_24h2: 0x00e7,
        windows_server2025: 0x00e7,
    },
    ServiceNumberFact {
        name: "NtEnumerateDriverEntries",
        windows11_24h2: 0x00e8,
        windows_server2025: 0x00e8,
    },
    ServiceNumberFact {
        name: "NtEnumerateKey",
        windows11_24h2: 0x0032,
        windows_server2025: 0x0032,
    },
    ServiceNumberFact {
        name: "NtEnumerateSystemEnvironmentValuesEx",
        windows11_24h2: 0x00e9,
        windows_server2025: 0x00e9,
    },
    ServiceNumberFact {
        name: "NtEnumerateTransactionObject",
        windows11_24h2: 0x00ea,
        windows_server2025: 0x00ea,
    },
    ServiceNumberFact {
        name: "NtEnumerateValueKey",
        windows11_24h2: 0x0013,
        windows_server2025: 0x0013,
    },
    ServiceNumberFact {
        name: "NtExtendSection",
        windows11_24h2: 0x00eb,
        windows_server2025: 0x00eb,
    },
    ServiceNumberFact {
        name: "NtFilterBootOption",
        windows11_24h2: 0x00ec,
        windows_server2025: 0x00ec,
    },
    ServiceNumberFact {
        name: "NtFilterToken",
        windows11_24h2: 0x00ed,
        windows_server2025: 0x00ed,
    },
    ServiceNumberFact {
        name: "NtFilterTokenEx",
        windows11_24h2: 0x00ee,
        windows_server2025: 0x00ee,
    },
    ServiceNumberFact {
        name: "NtFindAtom",
        windows11_24h2: 0x0014,
        windows_server2025: 0x0014,
    },
    ServiceNumberFact {
        name: "NtFlushBuffersFile",
        windows11_24h2: 0x004b,
        windows_server2025: 0x004b,
    },
    ServiceNumberFact {
        name: "NtFlushBuffersFileEx",
        windows11_24h2: 0x00ef,
        windows_server2025: 0x00ef,
    },
    ServiceNumberFact {
        name: "NtFlushInstallUILanguage",
        windows11_24h2: 0x00f0,
        windows_server2025: 0x00f0,
    },
    ServiceNumberFact {
        name: "NtFlushInstructionCache",
        windows11_24h2: 0x00f1,
        windows_server2025: 0x00f1,
    },
    ServiceNumberFact {
        name: "NtFlushKey",
        windows11_24h2: 0x00f2,
        windows_server2025: 0x00f2,
    },
    ServiceNumberFact {
        name: "NtFlushProcessWriteBuffers",
        windows11_24h2: 0x00f3,
        windows_server2025: 0x00f3,
    },
    ServiceNumberFact {
        name: "NtFlushVirtualMemory",
        windows11_24h2: 0x00f4,
        windows_server2025: 0x00f4,
    },
    ServiceNumberFact {
        name: "NtFlushWriteBuffer",
        windows11_24h2: 0x00f5,
        windows_server2025: 0x00f5,
    },
    ServiceNumberFact {
        name: "NtFreeUserPhysicalPages",
        windows11_24h2: 0x00f6,
        windows_server2025: 0x00f6,
    },
    ServiceNumberFact {
        name: "NtFreeVirtualMemory",
        windows11_24h2: 0x001e,
        windows_server2025: 0x001e,
    },
    ServiceNumberFact {
        name: "NtFreezeRegistry",
        windows11_24h2: 0x00f7,
        windows_server2025: 0x00f7,
    },
    ServiceNumberFact {
        name: "NtFreezeTransactions",
        windows11_24h2: 0x00f8,
        windows_server2025: 0x00f8,
    },
    ServiceNumberFact {
        name: "NtFsControlFile",
        windows11_24h2: 0x0039,
        windows_server2025: 0x0039,
    },
    ServiceNumberFact {
        name: "NtGetCachedSigningLevel",
        windows11_24h2: 0x00f9,
        windows_server2025: 0x00f9,
    },
    ServiceNumberFact {
        name: "NtGetCompleteWnfStateSubscription",
        windows11_24h2: 0x00fa,
        windows_server2025: 0x00fa,
    },
    ServiceNumberFact {
        name: "NtGetContextThread",
        windows11_24h2: 0x00fb,
        windows_server2025: 0x00fb,
    },
    ServiceNumberFact {
        name: "NtGetCurrentProcessorNumber",
        windows11_24h2: 0x00fc,
        windows_server2025: 0x00fc,
    },
    ServiceNumberFact {
        name: "NtGetCurrentProcessorNumberEx",
        windows11_24h2: 0x00fd,
        windows_server2025: 0x00fd,
    },
    ServiceNumberFact {
        name: "NtGetDevicePowerState",
        windows11_24h2: 0x00fe,
        windows_server2025: 0x00fe,
    },
    ServiceNumberFact {
        name: "NtGetMUIRegistryInfo",
        windows11_24h2: 0x00ff,
        windows_server2025: 0x00ff,
    },
    ServiceNumberFact {
        name: "NtGetNextProcess",
        windows11_24h2: 0x0100,
        windows_server2025: 0x0100,
    },
    ServiceNumberFact {
        name: "NtGetNextThread",
        windows11_24h2: 0x0101,
        windows_server2025: 0x0101,
    },
    ServiceNumberFact {
        name: "NtGetNlsSectionPtr",
        windows11_24h2: 0x0102,
        windows_server2025: 0x0102,
    },
    ServiceNumberFact {
        name: "NtGetNotificationResourceManager",
        windows11_24h2: 0x0103,
        windows_server2025: 0x0103,
    },
    ServiceNumberFact {
        name: "NtGetWriteWatch",
        windows11_24h2: 0x0104,
        windows_server2025: 0x0104,
    },
    ServiceNumberFact {
        name: "NtImpersonateAnonymousToken",
        windows11_24h2: 0x0105,
        windows_server2025: 0x0105,
    },
    ServiceNumberFact {
        name: "NtImpersonateClientOfPort",
        windows11_24h2: 0x001f,
        windows_server2025: 0x001f,
    },
    ServiceNumberFact {
        name: "NtImpersonateThread",
        windows11_24h2: 0x0106,
        windows_server2025: 0x0106,
    },
    ServiceNumberFact {
        name: "NtInitializeEnclave",
        windows11_24h2: 0x0107,
        windows_server2025: 0x0107,
    },
    ServiceNumberFact {
        name: "NtInitializeNlsFiles",
        windows11_24h2: 0x0108,
        windows_server2025: 0x0108,
    },
    ServiceNumberFact {
        name: "NtInitializeRegistry",
        windows11_24h2: 0x0109,
        windows_server2025: 0x0109,
    },
    ServiceNumberFact {
        name: "NtInitiatePowerAction",
        windows11_24h2: 0x010a,
        windows_server2025: 0x010a,
    },
    ServiceNumberFact {
        name: "NtIsProcessInJob",
        windows11_24h2: 0x004f,
        windows_server2025: 0x004f,
    },
    ServiceNumberFact {
        name: "NtIsSystemResumeAutomatic",
        windows11_24h2: 0x010b,
        windows_server2025: 0x010b,
    },
    ServiceNumberFact {
        name: "NtIsUILanguageComitted",
        windows11_24h2: 0x010c,
        windows_server2025: 0x010c,
    },
    ServiceNumberFact {
        name: "NtListenPort",
        windows11_24h2: 0x010d,
        windows_server2025: 0x010d,
    },
    ServiceNumberFact {
        name: "NtLoadDriver",
        windows11_24h2: 0x010e,
        windows_server2025: 0x010e,
    },
    ServiceNumberFact {
        name: "NtLoadEnclaveData",
        windows11_24h2: 0x010f,
        windows_server2025: 0x010f,
    },
    ServiceNumberFact {
        name: "NtLoadKey",
        windows11_24h2: 0x0110,
        windows_server2025: 0x0110,
    },
    ServiceNumberFact {
        name: "NtLoadKey2",
        windows11_24h2: 0x0111,
        windows_server2025: 0x0111,
    },
    ServiceNumberFact {
        name: "NtLoadKey3",
        windows11_24h2: 0x0112,
        windows_server2025: 0x0112,
    },
    ServiceNumberFact {
        name: "NtLoadKeyEx",
        windows11_24h2: 0x0113,
        windows_server2025: 0x0113,
    },
    ServiceNumberFact {
        name: "NtLockFile",
        windows11_24h2: 0x0114,
        windows_server2025: 0x0114,
    },
    ServiceNumberFact {
        name: "NtLockProductActivationKeys",
        windows11_24h2: 0x0115,
        windows_server2025: 0x0115,
    },
    ServiceNumberFact {
        name: "NtLockRegistryKey",
        windows11_24h2: 0x0116,
        windows_server2025: 0x0116,
    },
    ServiceNumberFact {
        name: "NtLockVirtualMemory",
        windows11_24h2: 0x0117,
        windows_server2025: 0x0117,
    },
    ServiceNumberFact {
        name: "NtMakePermanentObject",
        windows11_24h2: 0x0118,
        windows_server2025: 0x0118,
    },
    ServiceNumberFact {
        name: "NtMakeTemporaryObject",
        windows11_24h2: 0x0119,
        windows_server2025: 0x0119,
    },
    ServiceNumberFact {
        name: "NtManageHotPatch",
        windows11_24h2: 0x011a,
        windows_server2025: 0x011a,
    },
    ServiceNumberFact {
        name: "NtManagePartition",
        windows11_24h2: 0x011b,
        windows_server2025: 0x011b,
    },
    ServiceNumberFact {
        name: "NtMapCMFModule",
        windows11_24h2: 0x011c,
        windows_server2025: 0x011c,
    },
    ServiceNumberFact {
        name: "NtMapUserPhysicalPages",
        windows11_24h2: 0x011d,
        windows_server2025: 0x011d,
    },
    ServiceNumberFact {
        name: "NtMapUserPhysicalPagesScatter",
        windows11_24h2: 0x0003,
        windows_server2025: 0x0003,
    },
    ServiceNumberFact {
        name: "NtMapViewOfSection",
        windows11_24h2: 0x0028,
        windows_server2025: 0x0028,
    },
    ServiceNumberFact {
        name: "NtMapViewOfSectionEx",
        windows11_24h2: 0x011e,
        windows_server2025: 0x011e,
    },
    ServiceNumberFact {
        name: "NtModifyBootEntry",
        windows11_24h2: 0x011f,
        windows_server2025: 0x011f,
    },
    ServiceNumberFact {
        name: "NtModifyDriverEntry",
        windows11_24h2: 0x0120,
        windows_server2025: 0x0120,
    },
    ServiceNumberFact {
        name: "NtNotifyChangeDirectoryFile",
        windows11_24h2: 0x0121,
        windows_server2025: 0x0121,
    },
    ServiceNumberFact {
        name: "NtNotifyChangeDirectoryFileEx",
        windows11_24h2: 0x0122,
        windows_server2025: 0x0122,
    },
    ServiceNumberFact {
        name: "NtNotifyChangeKey",
        windows11_24h2: 0x0123,
        windows_server2025: 0x0123,
    },
    ServiceNumberFact {
        name: "NtNotifyChangeMultipleKeys",
        windows11_24h2: 0x0124,
        windows_server2025: 0x0124,
    },
    ServiceNumberFact {
        name: "NtNotifyChangeSession",
        windows11_24h2: 0x0125,
        windows_server2025: 0x0125,
    },
    ServiceNumberFact {
        name: "NtOpenCpuPartition",
        windows11_24h2: 0x0126,
        windows_server2025: 0x0126,
    },
    ServiceNumberFact {
        name: "NtOpenDirectoryObject",
        windows11_24h2: 0x0058,
        windows_server2025: 0x0058,
    },
    ServiceNumberFact {
        name: "NtOpenEnlistment",
        windows11_24h2: 0x0127,
        windows_server2025: 0x0127,
    },
    ServiceNumberFact {
        name: "NtOpenEvent",
        windows11_24h2: 0x0040,
        windows_server2025: 0x0040,
    },
    ServiceNumberFact {
        name: "NtOpenEventPair",
        windows11_24h2: 0x0128,
        windows_server2025: 0x0128,
    },
    ServiceNumberFact {
        name: "NtOpenFile",
        windows11_24h2: 0x0033,
        windows_server2025: 0x0033,
    },
    ServiceNumberFact {
        name: "NtOpenIoCompletion",
        windows11_24h2: 0x0129,
        windows_server2025: 0x0129,
    },
    ServiceNumberFact {
        name: "NtOpenJobObject",
        windows11_24h2: 0x012a,
        windows_server2025: 0x012a,
    },
    ServiceNumberFact {
        name: "NtOpenKey",
        windows11_24h2: 0x0012,
        windows_server2025: 0x0012,
    },
    ServiceNumberFact {
        name: "NtOpenKeyEx",
        windows11_24h2: 0x012b,
        windows_server2025: 0x012b,
    },
    ServiceNumberFact {
        name: "NtOpenKeyTransacted",
        windows11_24h2: 0x012c,
        windows_server2025: 0x012c,
    },
    ServiceNumberFact {
        name: "NtOpenKeyTransactedEx",
        windows11_24h2: 0x012d,
        windows_server2025: 0x012d,
    },
    ServiceNumberFact {
        name: "NtOpenKeyedEvent",
        windows11_24h2: 0x012e,
        windows_server2025: 0x012e,
    },
    ServiceNumberFact {
        name: "NtOpenMutant",
        windows11_24h2: 0x012f,
        windows_server2025: 0x012f,
    },
    ServiceNumberFact {
        name: "NtOpenObjectAuditAlarm",
        windows11_24h2: 0x0130,
        windows_server2025: 0x0130,
    },
    ServiceNumberFact {
        name: "NtOpenPartition",
        windows11_24h2: 0x0131,
        windows_server2025: 0x0131,
    },
    ServiceNumberFact {
        name: "NtOpenPrivateNamespace",
        windows11_24h2: 0x0132,
        windows_server2025: 0x0132,
    },
    ServiceNumberFact {
        name: "NtOpenProcess",
        windows11_24h2: 0x0026,
        windows_server2025: 0x0026,
    },
    ServiceNumberFact {
        name: "NtOpenProcessToken",
        windows11_24h2: 0x0133,
        windows_server2025: 0x0133,
    },
    ServiceNumberFact {
        name: "NtOpenProcessTokenEx",
        windows11_24h2: 0x0030,
        windows_server2025: 0x0030,
    },
    ServiceNumberFact {
        name: "NtOpenRegistryTransaction",
        windows11_24h2: 0x0134,
        windows_server2025: 0x0134,
    },
    ServiceNumberFact {
        name: "NtOpenResourceManager",
        windows11_24h2: 0x0135,
        windows_server2025: 0x0135,
    },
    ServiceNumberFact {
        name: "NtOpenSection",
        windows11_24h2: 0x0037,
        windows_server2025: 0x0037,
    },
    ServiceNumberFact {
        name: "NtOpenSemaphore",
        windows11_24h2: 0x0136,
        windows_server2025: 0x0136,
    },
    ServiceNumberFact {
        name: "NtOpenSession",
        windows11_24h2: 0x0137,
        windows_server2025: 0x0137,
    },
    ServiceNumberFact {
        name: "NtOpenSymbolicLinkObject",
        windows11_24h2: 0x0138,
        windows_server2025: 0x0138,
    },
    ServiceNumberFact {
        name: "NtOpenThread",
        windows11_24h2: 0x0139,
        windows_server2025: 0x0139,
    },
    ServiceNumberFact {
        name: "NtOpenThreadToken",
        windows11_24h2: 0x0024,
        windows_server2025: 0x0024,
    },
    ServiceNumberFact {
        name: "NtOpenThreadTokenEx",
        windows11_24h2: 0x002f,
        windows_server2025: 0x002f,
    },
    ServiceNumberFact {
        name: "NtOpenTimer",
        windows11_24h2: 0x013a,
        windows_server2025: 0x013a,
    },
    ServiceNumberFact {
        name: "NtOpenTransaction",
        windows11_24h2: 0x013b,
        windows_server2025: 0x013b,
    },
    ServiceNumberFact {
        name: "NtOpenTransactionManager",
        windows11_24h2: 0x013c,
        windows_server2025: 0x013c,
    },
    ServiceNumberFact {
        name: "NtPlugPlayControl",
        windows11_24h2: 0x013d,
        windows_server2025: 0x013d,
    },
    ServiceNumberFact {
        name: "NtPowerInformation",
        windows11_24h2: 0x005f,
        windows_server2025: 0x005f,
    },
    ServiceNumberFact {
        name: "NtPrePrepareComplete",
        windows11_24h2: 0x013e,
        windows_server2025: 0x013e,
    },
    ServiceNumberFact {
        name: "NtPrePrepareEnlistment",
        windows11_24h2: 0x013f,
        windows_server2025: 0x013f,
    },
    ServiceNumberFact {
        name: "NtPrepareComplete",
        windows11_24h2: 0x0140,
        windows_server2025: 0x0140,
    },
    ServiceNumberFact {
        name: "NtPrepareEnlistment",
        windows11_24h2: 0x0141,
        windows_server2025: 0x0141,
    },
    ServiceNumberFact {
        name: "NtPrivilegeCheck",
        windows11_24h2: 0x0142,
        windows_server2025: 0x0142,
    },
    ServiceNumberFact {
        name: "NtPrivilegeObjectAuditAlarm",
        windows11_24h2: 0x0143,
        windows_server2025: 0x0143,
    },
    ServiceNumberFact {
        name: "NtPrivilegedServiceAuditAlarm",
        windows11_24h2: 0x0144,
        windows_server2025: 0x0144,
    },
    ServiceNumberFact {
        name: "NtPropagationComplete",
        windows11_24h2: 0x0145,
        windows_server2025: 0x0145,
    },
    ServiceNumberFact {
        name: "NtPropagationFailed",
        windows11_24h2: 0x0146,
        windows_server2025: 0x0146,
    },
    ServiceNumberFact {
        name: "NtProtectVirtualMemory",
        windows11_24h2: 0x0050,
        windows_server2025: 0x0050,
    },
    ServiceNumberFact {
        name: "NtPssCaptureVaSpaceBulk",
        windows11_24h2: 0x0147,
        windows_server2025: 0x0147,
    },
    ServiceNumberFact {
        name: "NtPulseEvent",
        windows11_24h2: 0x0148,
        windows_server2025: 0x0148,
    },
    ServiceNumberFact {
        name: "NtQueryAttributesFile",
        windows11_24h2: 0x003d,
        windows_server2025: 0x003d,
    },
    ServiceNumberFact {
        name: "NtQueryAuxiliaryCounterFrequency",
        windows11_24h2: 0x0149,
        windows_server2025: 0x0149,
    },
    ServiceNumberFact {
        name: "NtQueryBootEntryOrder",
        windows11_24h2: 0x014a,
        windows_server2025: 0x014a,
    },
    ServiceNumberFact {
        name: "NtQueryBootOptions",
        windows11_24h2: 0x014b,
        windows_server2025: 0x014b,
    },
    ServiceNumberFact {
        name: "NtQueryDebugFilterState",
        windows11_24h2: 0x014c,
        windows_server2025: 0x014c,
    },
    ServiceNumberFact {
        name: "NtQueryDefaultLocale",
        windows11_24h2: 0x0015,
        windows_server2025: 0x0015,
    },
    ServiceNumberFact {
        name: "NtQueryDefaultUILanguage",
        windows11_24h2: 0x0044,
        windows_server2025: 0x0044,
    },
    ServiceNumberFact {
        name: "NtQueryDirectoryFile",
        windows11_24h2: 0x0035,
        windows_server2025: 0x0035,
    },
    ServiceNumberFact {
        name: "NtQueryDirectoryFileEx",
        windows11_24h2: 0x014d,
        windows_server2025: 0x014d,
    },
    ServiceNumberFact {
        name: "NtQueryDirectoryObject",
        windows11_24h2: 0x014e,
        windows_server2025: 0x014e,
    },
    ServiceNumberFact {
        name: "NtQueryDriverEntryOrder",
        windows11_24h2: 0x014f,
        windows_server2025: 0x014f,
    },
    ServiceNumberFact {
        name: "NtQueryEaFile",
        windows11_24h2: 0x0150,
        windows_server2025: 0x0150,
    },
    ServiceNumberFact {
        name: "NtQueryEvent",
        windows11_24h2: 0x0056,
        windows_server2025: 0x0056,
    },
    ServiceNumberFact {
        name: "NtQueryFullAttributesFile",
        windows11_24h2: 0x0151,
        windows_server2025: 0x0151,
    },
    ServiceNumberFact {
        name: "NtQueryInformationAtom",
        windows11_24h2: 0x0152,
        windows_server2025: 0x0152,
    },
    ServiceNumberFact {
        name: "NtQueryInformationByName",
        windows11_24h2: 0x0153,
        windows_server2025: 0x0153,
    },
    ServiceNumberFact {
        name: "NtQueryInformationCpuPartition",
        windows11_24h2: 0x0154,
        windows_server2025: 0x0154,
    },
    ServiceNumberFact {
        name: "NtQueryInformationEnlistment",
        windows11_24h2: 0x0155,
        windows_server2025: 0x0155,
    },
    ServiceNumberFact {
        name: "NtQueryInformationFile",
        windows11_24h2: 0x0011,
        windows_server2025: 0x0011,
    },
    ServiceNumberFact {
        name: "NtQueryInformationJobObject",
        windows11_24h2: 0x0156,
        windows_server2025: 0x0156,
    },
    ServiceNumberFact {
        name: "NtQueryInformationPort",
        windows11_24h2: 0x0157,
        windows_server2025: 0x0157,
    },
    ServiceNumberFact {
        name: "NtQueryInformationProcess",
        windows11_24h2: 0x0019,
        windows_server2025: 0x0019,
    },
    ServiceNumberFact {
        name: "NtQueryInformationResourceManager",
        windows11_24h2: 0x0158,
        windows_server2025: 0x0158,
    },
    ServiceNumberFact {
        name: "NtQueryInformationThread",
        windows11_24h2: 0x0025,
        windows_server2025: 0x0025,
    },
    ServiceNumberFact {
        name: "NtQueryInformationToken",
        windows11_24h2: 0x0021,
        windows_server2025: 0x0021,
    },
    ServiceNumberFact {
        name: "NtQueryInformationTransaction",
        windows11_24h2: 0x0159,
        windows_server2025: 0x0159,
    },
    ServiceNumberFact {
        name: "NtQueryInformationTransactionManager",
        windows11_24h2: 0x015a,
        windows_server2025: 0x015a,
    },
    ServiceNumberFact {
        name: "NtQueryInformationWorkerFactory",
        windows11_24h2: 0x015b,
        windows_server2025: 0x015b,
    },
    ServiceNumberFact {
        name: "NtQueryInstallUILanguage",
        windows11_24h2: 0x015c,
        windows_server2025: 0x015c,
    },
    ServiceNumberFact {
        name: "NtQueryIntervalProfile",
        windows11_24h2: 0x015d,
        windows_server2025: 0x015d,
    },
    ServiceNumberFact {
        name: "NtQueryIoCompletion",
        windows11_24h2: 0x015e,
        windows_server2025: 0x015e,
    },
    ServiceNumberFact {
        name: "NtQueryIoRingCapabilities",
        windows11_24h2: 0x015f,
        windows_server2025: 0x015f,
    },
    ServiceNumberFact {
        name: "NtQueryKey",
        windows11_24h2: 0x0016,
        windows_server2025: 0x0016,
    },
    ServiceNumberFact {
        name: "NtQueryLicenseValue",
        windows11_24h2: 0x0160,
        windows_server2025: 0x0160,
    },
    ServiceNumberFact {
        name: "NtQueryMultipleValueKey",
        windows11_24h2: 0x0161,
        windows_server2025: 0x0161,
    },
    ServiceNumberFact {
        name: "NtQueryMutant",
        windows11_24h2: 0x0162,
        windows_server2025: 0x0162,
    },
    ServiceNumberFact {
        name: "NtQueryObject",
        windows11_24h2: 0x0010,
        windows_server2025: 0x0010,
    },
    ServiceNumberFact {
        name: "NtQueryOpenSubKeys",
        windows11_24h2: 0x0163,
        windows_server2025: 0x0163,
    },
    ServiceNumberFact {
        name: "NtQueryOpenSubKeysEx",
        windows11_24h2: 0x0164,
        windows_server2025: 0x0164,
    },
    ServiceNumberFact {
        name: "NtQueryPerformanceCounter",
        windows11_24h2: 0x0031,
        windows_server2025: 0x0031,
    },
    ServiceNumberFact {
        name: "NtQueryPortInformationProcess",
        windows11_24h2: 0x0165,
        windows_server2025: 0x0165,
    },
    ServiceNumberFact {
        name: "NtQueryQuotaInformationFile",
        windows11_24h2: 0x0166,
        windows_server2025: 0x0166,
    },
    ServiceNumberFact {
        name: "NtQuerySection",
        windows11_24h2: 0x0051,
        windows_server2025: 0x0051,
    },
    ServiceNumberFact {
        name: "NtQuerySecurityAttributesToken",
        windows11_24h2: 0x0167,
        windows_server2025: 0x0167,
    },
    ServiceNumberFact {
        name: "NtQuerySecurityObject",
        windows11_24h2: 0x0168,
        windows_server2025: 0x0168,
    },
    ServiceNumberFact {
        name: "NtQuerySecurityPolicy",
        windows11_24h2: 0x0169,
        windows_server2025: 0x0169,
    },
    ServiceNumberFact {
        name: "NtQuerySemaphore",
        windows11_24h2: 0x016a,
        windows_server2025: 0x016a,
    },
    ServiceNumberFact {
        name: "NtQuerySymbolicLinkObject",
        windows11_24h2: 0x016b,
        windows_server2025: 0x016b,
    },
    ServiceNumberFact {
        name: "NtQuerySystemEnvironmentValue",
        windows11_24h2: 0x016c,
        windows_server2025: 0x016c,
    },
    ServiceNumberFact {
        name: "NtQuerySystemEnvironmentValueEx",
        windows11_24h2: 0x016d,
        windows_server2025: 0x016d,
    },
    ServiceNumberFact {
        name: "NtQuerySystemInformation",
        windows11_24h2: 0x0036,
        windows_server2025: 0x0036,
    },
    ServiceNumberFact {
        name: "NtQuerySystemInformationEx",
        windows11_24h2: 0x016e,
        windows_server2025: 0x016e,
    },
    ServiceNumberFact {
        name: "NtQuerySystemTime",
        windows11_24h2: 0x005a,
        windows_server2025: 0x005a,
    },
    ServiceNumberFact {
        name: "NtQueryTimer",
        windows11_24h2: 0x0038,
        windows_server2025: 0x0038,
    },
    ServiceNumberFact {
        name: "NtQueryTimerResolution",
        windows11_24h2: 0x016f,
        windows_server2025: 0x016f,
    },
    ServiceNumberFact {
        name: "NtQueryValueKey",
        windows11_24h2: 0x0017,
        windows_server2025: 0x0017,
    },
    ServiceNumberFact {
        name: "NtQueryVirtualMemory",
        windows11_24h2: 0x0023,
        windows_server2025: 0x0023,
    },
    ServiceNumberFact {
        name: "NtQueryVolumeInformationFile",
        windows11_24h2: 0x0049,
        windows_server2025: 0x0049,
    },
    ServiceNumberFact {
        name: "NtQueryWnfStateData",
        windows11_24h2: 0x0170,
        windows_server2025: 0x0170,
    },
    ServiceNumberFact {
        name: "NtQueryWnfStateNameInformation",
        windows11_24h2: 0x0171,
        windows_server2025: 0x0171,
    },
    ServiceNumberFact {
        name: "NtQueueApcThread",
        windows11_24h2: 0x0045,
        windows_server2025: 0x0045,
    },
    ServiceNumberFact {
        name: "NtQueueApcThreadEx",
        windows11_24h2: 0x0172,
        windows_server2025: 0x0172,
    },
    ServiceNumberFact {
        name: "NtQueueApcThreadEx2",
        windows11_24h2: 0x0173,
        windows_server2025: 0x0173,
    },
    ServiceNumberFact {
        name: "NtRaiseException",
        windows11_24h2: 0x0174,
        windows_server2025: 0x0174,
    },
    ServiceNumberFact {
        name: "NtRaiseHardError",
        windows11_24h2: 0x0175,
        windows_server2025: 0x0175,
    },
    ServiceNumberFact {
        name: "NtReadFile",
        windows11_24h2: 0x0006,
        windows_server2025: 0x0006,
    },
    ServiceNumberFact {
        name: "NtReadFileScatter",
        windows11_24h2: 0x002e,
        windows_server2025: 0x002e,
    },
    ServiceNumberFact {
        name: "NtReadOnlyEnlistment",
        windows11_24h2: 0x0176,
        windows_server2025: 0x0176,
    },
    ServiceNumberFact {
        name: "NtReadRequestData",
        windows11_24h2: 0x0054,
        windows_server2025: 0x0054,
    },
    ServiceNumberFact {
        name: "NtReadVirtualMemory",
        windows11_24h2: 0x003f,
        windows_server2025: 0x003f,
    },
    ServiceNumberFact {
        name: "NtReadVirtualMemoryEx",
        windows11_24h2: 0x0177,
        windows_server2025: 0x0177,
    },
    ServiceNumberFact {
        name: "NtRecoverEnlistment",
        windows11_24h2: 0x0178,
        windows_server2025: 0x0178,
    },
    ServiceNumberFact {
        name: "NtRecoverResourceManager",
        windows11_24h2: 0x0179,
        windows_server2025: 0x0179,
    },
    ServiceNumberFact {
        name: "NtRecoverTransactionManager",
        windows11_24h2: 0x017a,
        windows_server2025: 0x017a,
    },
    ServiceNumberFact {
        name: "NtRegisterProtocolAddressInformation",
        windows11_24h2: 0x017b,
        windows_server2025: 0x017b,
    },
    ServiceNumberFact {
        name: "NtRegisterThreadTerminatePort",
        windows11_24h2: 0x017c,
        windows_server2025: 0x017c,
    },
    ServiceNumberFact {
        name: "NtReleaseKeyedEvent",
        windows11_24h2: 0x017d,
        windows_server2025: 0x017d,
    },
    ServiceNumberFact {
        name: "NtReleaseMutant",
        windows11_24h2: 0x0020,
        windows_server2025: 0x0020,
    },
    ServiceNumberFact {
        name: "NtReleaseSemaphore",
        windows11_24h2: 0x000a,
        windows_server2025: 0x000a,
    },
    ServiceNumberFact {
        name: "NtReleaseWorkerFactoryWorker",
        windows11_24h2: 0x017e,
        windows_server2025: 0x017e,
    },
    ServiceNumberFact {
        name: "NtRemoveIoCompletion",
        windows11_24h2: 0x0009,
        windows_server2025: 0x0009,
    },
    ServiceNumberFact {
        name: "NtRemoveIoCompletionEx",
        windows11_24h2: 0x017f,
        windows_server2025: 0x017f,
    },
    ServiceNumberFact {
        name: "NtRemoveProcessDebug",
        windows11_24h2: 0x0180,
        windows_server2025: 0x0180,
    },
    ServiceNumberFact {
        name: "NtRenameKey",
        windows11_24h2: 0x0181,
        windows_server2025: 0x0181,
    },
    ServiceNumberFact {
        name: "NtRenameTransactionManager",
        windows11_24h2: 0x0182,
        windows_server2025: 0x0182,
    },
    ServiceNumberFact {
        name: "NtReplaceKey",
        windows11_24h2: 0x0183,
        windows_server2025: 0x0183,
    },
    ServiceNumberFact {
        name: "NtReplacePartitionUnit",
        windows11_24h2: 0x0184,
        windows_server2025: 0x0184,
    },
    ServiceNumberFact {
        name: "NtReplyPort",
        windows11_24h2: 0x000c,
        windows_server2025: 0x000c,
    },
    ServiceNumberFact {
        name: "NtReplyWaitReceivePort",
        windows11_24h2: 0x000b,
        windows_server2025: 0x000b,
    },
    ServiceNumberFact {
        name: "NtReplyWaitReceivePortEx",
        windows11_24h2: 0x002b,
        windows_server2025: 0x002b,
    },
    ServiceNumberFact {
        name: "NtReplyWaitReplyPort",
        windows11_24h2: 0x0185,
        windows_server2025: 0x0185,
    },
    ServiceNumberFact {
        name: "NtRequestPort",
        windows11_24h2: 0x0186,
        windows_server2025: 0x0186,
    },
    ServiceNumberFact {
        name: "NtRequestWaitReplyPort",
        windows11_24h2: 0x0022,
        windows_server2025: 0x0022,
    },
    ServiceNumberFact {
        name: "NtResetEvent",
        windows11_24h2: 0x0187,
        windows_server2025: 0x0187,
    },
    ServiceNumberFact {
        name: "NtResetWriteWatch",
        windows11_24h2: 0x0188,
        windows_server2025: 0x0188,
    },
    ServiceNumberFact {
        name: "NtRestoreKey",
        windows11_24h2: 0x0189,
        windows_server2025: 0x0189,
    },
    ServiceNumberFact {
        name: "NtResumeProcess",
        windows11_24h2: 0x018a,
        windows_server2025: 0x018a,
    },
    ServiceNumberFact {
        name: "NtResumeThread",
        windows11_24h2: 0x0052,
        windows_server2025: 0x0052,
    },
    ServiceNumberFact {
        name: "NtRevertContainerImpersonation",
        windows11_24h2: 0x018b,
        windows_server2025: 0x018b,
    },
    ServiceNumberFact {
        name: "NtRollbackComplete",
        windows11_24h2: 0x018c,
        windows_server2025: 0x018c,
    },
    ServiceNumberFact {
        name: "NtRollbackEnlistment",
        windows11_24h2: 0x018d,
        windows_server2025: 0x018d,
    },
    ServiceNumberFact {
        name: "NtRollbackRegistryTransaction",
        windows11_24h2: 0x018e,
        windows_server2025: 0x018e,
    },
    ServiceNumberFact {
        name: "NtRollbackTransaction",
        windows11_24h2: 0x018f,
        windows_server2025: 0x018f,
    },
    ServiceNumberFact {
        name: "NtRollforwardTransactionManager",
        windows11_24h2: 0x0190,
        windows_server2025: 0x0190,
    },
    ServiceNumberFact {
        name: "NtSaveKey",
        windows11_24h2: 0x0191,
        windows_server2025: 0x0191,
    },
    ServiceNumberFact {
        name: "NtSaveKeyEx",
        windows11_24h2: 0x0192,
        windows_server2025: 0x0192,
    },
    ServiceNumberFact {
        name: "NtSaveMergedKeys",
        windows11_24h2: 0x0193,
        windows_server2025: 0x0193,
    },
    ServiceNumberFact {
        name: "NtSecureConnectPort",
        windows11_24h2: 0x0194,
        windows_server2025: 0x0194,
    },
    ServiceNumberFact {
        name: "NtSerializeBoot",
        windows11_24h2: 0x0195,
        windows_server2025: 0x0195,
    },
    ServiceNumberFact {
        name: "NtSetBootEntryOrder",
        windows11_24h2: 0x0196,
        windows_server2025: 0x0196,
    },
    ServiceNumberFact {
        name: "NtSetBootOptions",
        windows11_24h2: 0x0197,
        windows_server2025: 0x0197,
    },
    ServiceNumberFact {
        name: "NtSetCachedSigningLevel",
        windows11_24h2: 0x0198,
        windows_server2025: 0x0198,
    },
    ServiceNumberFact {
        name: "NtSetCachedSigningLevel2",
        windows11_24h2: 0x0199,
        windows_server2025: 0x0199,
    },
    ServiceNumberFact {
        name: "NtSetContextThread",
        windows11_24h2: 0x019a,
        windows_server2025: 0x019a,
    },
    ServiceNumberFact {
        name: "NtSetDebugFilterState",
        windows11_24h2: 0x019b,
        windows_server2025: 0x019b,
    },
    ServiceNumberFact {
        name: "NtSetDefaultHardErrorPort",
        windows11_24h2: 0x019c,
        windows_server2025: 0x019c,
    },
    ServiceNumberFact {
        name: "NtSetDefaultLocale",
        windows11_24h2: 0x019d,
        windows_server2025: 0x019d,
    },
    ServiceNumberFact {
        name: "NtSetDefaultUILanguage",
        windows11_24h2: 0x019e,
        windows_server2025: 0x019e,
    },
    ServiceNumberFact {
        name: "NtSetDriverEntryOrder",
        windows11_24h2: 0x019f,
        windows_server2025: 0x019f,
    },
    ServiceNumberFact {
        name: "NtSetEaFile",
        windows11_24h2: 0x01a0,
        windows_server2025: 0x01a0,
    },
    ServiceNumberFact {
        name: "NtSetEvent",
        windows11_24h2: 0x000e,
        windows_server2025: 0x000e,
    },
    ServiceNumberFact {
        name: "NtSetEventBoostPriority",
        windows11_24h2: 0x002d,
        windows_server2025: 0x002d,
    },
    ServiceNumberFact {
        name: "NtSetEventEx",
        windows11_24h2: 0x01a1,
        windows_server2025: 0x01a1,
    },
    ServiceNumberFact {
        name: "NtSetHighEventPair",
        windows11_24h2: 0x01a2,
        windows_server2025: 0x01a2,
    },
    ServiceNumberFact {
        name: "NtSetHighWaitLowEventPair",
        windows11_24h2: 0x01a3,
        windows_server2025: 0x01a3,
    },
    ServiceNumberFact {
        name: "NtSetIRTimer",
        windows11_24h2: 0x01a4,
        windows_server2025: 0x01a4,
    },
    ServiceNumberFact {
        name: "NtSetInformationCpuPartition",
        windows11_24h2: 0x01a5,
        windows_server2025: 0x01a5,
    },
    ServiceNumberFact {
        name: "NtSetInformationDebugObject",
        windows11_24h2: 0x01a6,
        windows_server2025: 0x01a6,
    },
    ServiceNumberFact {
        name: "NtSetInformationEnlistment",
        windows11_24h2: 0x01a7,
        windows_server2025: 0x01a7,
    },
    ServiceNumberFact {
        name: "NtSetInformationFile",
        windows11_24h2: 0x0027,
        windows_server2025: 0x0027,
    },
    ServiceNumberFact {
        name: "NtSetInformationIoRing",
        windows11_24h2: 0x01a8,
        windows_server2025: 0x01a8,
    },
    ServiceNumberFact {
        name: "NtSetInformationJobObject",
        windows11_24h2: 0x01a9,
        windows_server2025: 0x01a9,
    },
    ServiceNumberFact {
        name: "NtSetInformationKey",
        windows11_24h2: 0x01aa,
        windows_server2025: 0x01aa,
    },
    ServiceNumberFact {
        name: "NtSetInformationObject",
        windows11_24h2: 0x005c,
        windows_server2025: 0x005c,
    },
    ServiceNumberFact {
        name: "NtSetInformationProcess",
        windows11_24h2: 0x001c,
        windows_server2025: 0x001c,
    },
    ServiceNumberFact {
        name: "NtSetInformationResourceManager",
        windows11_24h2: 0x01ab,
        windows_server2025: 0x01ab,
    },
    ServiceNumberFact {
        name: "NtSetInformationSymbolicLink",
        windows11_24h2: 0x01ac,
        windows_server2025: 0x01ac,
    },
    ServiceNumberFact {
        name: "NtSetInformationThread",
        windows11_24h2: 0x000d,
        windows_server2025: 0x000d,
    },
    ServiceNumberFact {
        name: "NtSetInformationToken",
        windows11_24h2: 0x01ad,
        windows_server2025: 0x01ad,
    },
    ServiceNumberFact {
        name: "NtSetInformationTransaction",
        windows11_24h2: 0x01ae,
        windows_server2025: 0x01ae,
    },
    ServiceNumberFact {
        name: "NtSetInformationTransactionManager",
        windows11_24h2: 0x01af,
        windows_server2025: 0x01af,
    },
    ServiceNumberFact {
        name: "NtSetInformationVirtualMemory",
        windows11_24h2: 0x01b0,
        windows_server2025: 0x01b0,
    },
    ServiceNumberFact {
        name: "NtSetInformationWorkerFactory",
        windows11_24h2: 0x01b1,
        windows_server2025: 0x01b1,
    },
    ServiceNumberFact {
        name: "NtSetIntervalProfile",
        windows11_24h2: 0x01b2,
        windows_server2025: 0x01b2,
    },
    ServiceNumberFact {
        name: "NtSetIoCompletion",
        windows11_24h2: 0x01b3,
        windows_server2025: 0x01b3,
    },
    ServiceNumberFact {
        name: "NtSetIoCompletionEx",
        windows11_24h2: 0x01b4,
        windows_server2025: 0x01b4,
    },
    ServiceNumberFact {
        name: "NtSetLdtEntries",
        windows11_24h2: 0x01b5,
        windows_server2025: 0x01b5,
    },
    ServiceNumberFact {
        name: "NtSetLowEventPair",
        windows11_24h2: 0x01b6,
        windows_server2025: 0x01b6,
    },
    ServiceNumberFact {
        name: "NtSetLowWaitHighEventPair",
        windows11_24h2: 0x01b7,
        windows_server2025: 0x01b7,
    },
    ServiceNumberFact {
        name: "NtSetQuotaInformationFile",
        windows11_24h2: 0x01b8,
        windows_server2025: 0x01b8,
    },
    ServiceNumberFact {
        name: "NtSetSecurityObject",
        windows11_24h2: 0x01b9,
        windows_server2025: 0x01b9,
    },
    ServiceNumberFact {
        name: "NtSetSystemEnvironmentValue",
        windows11_24h2: 0x01ba,
        windows_server2025: 0x01ba,
    },
    ServiceNumberFact {
        name: "NtSetSystemEnvironmentValueEx",
        windows11_24h2: 0x01bb,
        windows_server2025: 0x01bb,
    },
    ServiceNumberFact {
        name: "NtSetSystemInformation",
        windows11_24h2: 0x01bc,
        windows_server2025: 0x01bc,
    },
    ServiceNumberFact {
        name: "NtSetSystemPowerState",
        windows11_24h2: 0x01bd,
        windows_server2025: 0x01bd,
    },
    ServiceNumberFact {
        name: "NtSetSystemTime",
        windows11_24h2: 0x01be,
        windows_server2025: 0x01be,
    },
    ServiceNumberFact {
        name: "NtSetThreadExecutionState",
        windows11_24h2: 0x01bf,
        windows_server2025: 0x01bf,
    },
    ServiceNumberFact {
        name: "NtSetTimer",
        windows11_24h2: 0x0062,
        windows_server2025: 0x0062,
    },
    ServiceNumberFact {
        name: "NtSetTimer2",
        windows11_24h2: 0x01c0,
        windows_server2025: 0x01c0,
    },
    ServiceNumberFact {
        name: "NtSetTimerEx",
        windows11_24h2: 0x01c1,
        windows_server2025: 0x01c1,
    },
    ServiceNumberFact {
        name: "NtSetTimerResolution",
        windows11_24h2: 0x01c2,
        windows_server2025: 0x01c2,
    },
    ServiceNumberFact {
        name: "NtSetUuidSeed",
        windows11_24h2: 0x01c3,
        windows_server2025: 0x01c3,
    },
    ServiceNumberFact {
        name: "NtSetValueKey",
        windows11_24h2: 0x0060,
        windows_server2025: 0x0060,
    },
    ServiceNumberFact {
        name: "NtSetVolumeInformationFile",
        windows11_24h2: 0x01c4,
        windows_server2025: 0x01c4,
    },
    ServiceNumberFact {
        name: "NtSetWnfProcessNotificationEvent",
        windows11_24h2: 0x01c5,
        windows_server2025: 0x01c5,
    },
    ServiceNumberFact {
        name: "NtShutdownSystem",
        windows11_24h2: 0x01c6,
        windows_server2025: 0x01c6,
    },
    ServiceNumberFact {
        name: "NtShutdownWorkerFactory",
        windows11_24h2: 0x01c7,
        windows_server2025: 0x01c7,
    },
    ServiceNumberFact {
        name: "NtSignalAndWaitForSingleObject",
        windows11_24h2: 0x01c8,
        windows_server2025: 0x01c8,
    },
    ServiceNumberFact {
        name: "NtSinglePhaseReject",
        windows11_24h2: 0x01c9,
        windows_server2025: 0x01c9,
    },
    ServiceNumberFact {
        name: "NtStartProfile",
        windows11_24h2: 0x01ca,
        windows_server2025: 0x01ca,
    },
    ServiceNumberFact {
        name: "NtStopProfile",
        windows11_24h2: 0x01cb,
        windows_server2025: 0x01cb,
    },
    ServiceNumberFact {
        name: "NtSubmitIoRing",
        windows11_24h2: 0x01cc,
        windows_server2025: 0x01cc,
    },
    ServiceNumberFact {
        name: "NtSubscribeWnfStateChange",
        windows11_24h2: 0x01cd,
        windows_server2025: 0x01cd,
    },
    ServiceNumberFact {
        name: "NtSuspendProcess",
        windows11_24h2: 0x01ce,
        windows_server2025: 0x01ce,
    },
    ServiceNumberFact {
        name: "NtSuspendThread",
        windows11_24h2: 0x01cf,
        windows_server2025: 0x01cf,
    },
    ServiceNumberFact {
        name: "NtSystemDebugControl",
        windows11_24h2: 0x01d0,
        windows_server2025: 0x01d0,
    },
    ServiceNumberFact {
        name: "NtTerminateEnclave",
        windows11_24h2: 0x01d1,
        windows_server2025: 0x01d1,
    },
    ServiceNumberFact {
        name: "NtTerminateJobObject",
        windows11_24h2: 0x01d2,
        windows_server2025: 0x01d2,
    },
    ServiceNumberFact {
        name: "NtTerminateProcess",
        windows11_24h2: 0x002c,
        windows_server2025: 0x002c,
    },
    ServiceNumberFact {
        name: "NtTerminateThread",
        windows11_24h2: 0x0053,
        windows_server2025: 0x0053,
    },
    ServiceNumberFact {
        name: "NtTestAlert",
        windows11_24h2: 0x01d3,
        windows_server2025: 0x01d3,
    },
    ServiceNumberFact {
        name: "NtThawRegistry",
        windows11_24h2: 0x01d4,
        windows_server2025: 0x01d4,
    },
    ServiceNumberFact {
        name: "NtThawTransactions",
        windows11_24h2: 0x01d5,
        windows_server2025: 0x01d5,
    },
    ServiceNumberFact {
        name: "NtTraceControl",
        windows11_24h2: 0x01d6,
        windows_server2025: 0x01d6,
    },
    ServiceNumberFact {
        name: "NtTraceEvent",
        windows11_24h2: 0x005e,
        windows_server2025: 0x005e,
    },
    ServiceNumberFact {
        name: "NtTranslateFilePath",
        windows11_24h2: 0x01d7,
        windows_server2025: 0x01d7,
    },
    ServiceNumberFact {
        name: "NtUmsThreadYield",
        windows11_24h2: 0x01d8,
        windows_server2025: 0x01d8,
    },
    ServiceNumberFact {
        name: "NtUnloadDriver",
        windows11_24h2: 0x01d9,
        windows_server2025: 0x01d9,
    },
    ServiceNumberFact {
        name: "NtUnloadKey",
        windows11_24h2: 0x01da,
        windows_server2025: 0x01da,
    },
    ServiceNumberFact {
        name: "NtUnloadKey2",
        windows11_24h2: 0x01db,
        windows_server2025: 0x01db,
    },
    ServiceNumberFact {
        name: "NtUnloadKeyEx",
        windows11_24h2: 0x01dc,
        windows_server2025: 0x01dc,
    },
    ServiceNumberFact {
        name: "NtUnlockFile",
        windows11_24h2: 0x01dd,
        windows_server2025: 0x01dd,
    },
    ServiceNumberFact {
        name: "NtUnlockVirtualMemory",
        windows11_24h2: 0x01de,
        windows_server2025: 0x01de,
    },
    ServiceNumberFact {
        name: "NtUnmapViewOfSection",
        windows11_24h2: 0x002a,
        windows_server2025: 0x002a,
    },
    ServiceNumberFact {
        name: "NtUnmapViewOfSectionEx",
        windows11_24h2: 0x01df,
        windows_server2025: 0x01df,
    },
    ServiceNumberFact {
        name: "NtUnsubscribeWnfStateChange",
        windows11_24h2: 0x01e0,
        windows_server2025: 0x01e0,
    },
    ServiceNumberFact {
        name: "NtUpdateWnfStateData",
        windows11_24h2: 0x01e1,
        windows_server2025: 0x01e1,
    },
    ServiceNumberFact {
        name: "NtVdmControl",
        windows11_24h2: 0x01e2,
        windows_server2025: 0x01e2,
    },
    ServiceNumberFact {
        name: "NtWaitForAlertByThreadId",
        windows11_24h2: 0x01e3,
        windows_server2025: 0x01e3,
    },
    ServiceNumberFact {
        name: "NtWaitForDebugEvent",
        windows11_24h2: 0x01e4,
        windows_server2025: 0x01e4,
    },
    ServiceNumberFact {
        name: "NtWaitForKeyedEvent",
        windows11_24h2: 0x01e5,
        windows_server2025: 0x01e5,
    },
    ServiceNumberFact {
        name: "NtWaitForMultipleObjects",
        windows11_24h2: 0x005b,
        windows_server2025: 0x005b,
    },
    ServiceNumberFact {
        name: "NtWaitForMultipleObjects32",
        windows11_24h2: 0x001a,
        windows_server2025: 0x001a,
    },
    ServiceNumberFact {
        name: "NtWaitForSingleObject",
        windows11_24h2: 0x0004,
        windows_server2025: 0x0004,
    },
    ServiceNumberFact {
        name: "NtWaitForWorkViaWorkerFactory",
        windows11_24h2: 0x01e6,
        windows_server2025: 0x01e6,
    },
    ServiceNumberFact {
        name: "NtWaitHighEventPair",
        windows11_24h2: 0x01e7,
        windows_server2025: 0x01e7,
    },
    ServiceNumberFact {
        name: "NtWaitLowEventPair",
        windows11_24h2: 0x01e8,
        windows_server2025: 0x01e8,
    },
    ServiceNumberFact {
        name: "NtWorkerFactoryWorkerReady",
        windows11_24h2: 0x0001,
        windows_server2025: 0x0001,
    },
    ServiceNumberFact {
        name: "NtWriteFile",
        windows11_24h2: 0x0008,
        windows_server2025: 0x0008,
    },
    ServiceNumberFact {
        name: "NtWriteFileGather",
        windows11_24h2: 0x001b,
        windows_server2025: 0x001b,
    },
    ServiceNumberFact {
        name: "NtWriteRequestData",
        windows11_24h2: 0x0057,
        windows_server2025: 0x0057,
    },
    ServiceNumberFact {
        name: "NtWriteVirtualMemory",
        windows11_24h2: 0x003a,
        windows_server2025: 0x003a,
    },
    ServiceNumberFact {
        name: "NtYieldExecution",
        windows11_24h2: 0x0046,
        windows_server2025: 0x0046,
    },
];

/// Manager that owns a system-service family in the x64 NT syscall table.
///
/// This is name-based ownership metadata for planning, dispatch grouping, and
/// test coverage. It is `inference`-class evidence: it does not claim which
/// image implements a service, nor a parameter signature, validation order,
/// or runtime semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SyscallManager {
    Ob,
    Mm,
    Ps,
    Io,
    Cm,
    Se,
    Ex,
    Ke,
    Alpc,
    Ktm,
    Etw,
    Dbg,
    Power,
    Job,
    Misc,
}

impl SyscallManager {
    /// Every manager, in declaration order.
    pub const ALL: [Self; 15] = [
        Self::Ob,
        Self::Mm,
        Self::Ps,
        Self::Io,
        Self::Cm,
        Self::Se,
        Self::Ex,
        Self::Ke,
        Self::Alpc,
        Self::Ktm,
        Self::Etw,
        Self::Dbg,
        Self::Power,
        Self::Job,
        Self::Misc,
    ];
}

/// One `(name prefix, owning manager)` classification rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyscallManagerRule {
    /// Case-sensitive prefix of an `Nt*` service name.
    pub prefix: &'static str,
    /// Manager that owns services whose name starts with `prefix`.
    pub manager: SyscallManager,
}

impl SyscallManagerRule {
    const fn new(prefix: &'static str, manager: SyscallManager) -> Self {
        Self { prefix, manager }
    }
}

/// Documented prefix rule table for the 489-entry x64 NT service inventory.
///
/// Matching is case-sensitive and the **longest** matching prefix wins, so a
/// specific family (`NtOpenKeyedEvent`) overrides a broader one (`NtOpenKey`).
/// The table is intentionally explicit: every entry in [`SERVICE_NUMBER_FACTS`]
/// matches at least one rule, every rule is the longest match for at least one
/// entry, and there is no implicit fallback. A new service family requires a
/// deliberate rule addition.
///
/// The table is `inference`-class ownership metadata derived from service-name
/// families and the NT component conventionally responsible for them. It is
/// not `official`, `target-binary-fact`, or `black-box` evidence, and it must
/// not be used to justify a behavioral claim.
pub const SYSCALL_MANAGER_RULES: &[SyscallManagerRule] = &[
    // Ob: object-manager handles, namespace directories, private namespaces,
    // and symbolic links. Audit-alarm and token services that mention an
    // object are Se rules below.
    SyscallManagerRule::new("NtClose", SyscallManager::Ob),
    SyscallManagerRule::new("NtCompareObjects", SyscallManager::Ob),
    SyscallManagerRule::new("NtCreateDirectoryObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtCreatePrivateNamespace", SyscallManager::Ob),
    SyscallManagerRule::new("NtCreateSymbolicLinkObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtDeletePrivateNamespace", SyscallManager::Ob),
    SyscallManagerRule::new("NtDuplicateObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtMakePermanentObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtMakeTemporaryObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtOpenDirectoryObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtOpenPrivateNamespace", SyscallManager::Ob),
    SyscallManagerRule::new("NtOpenSymbolicLinkObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtQueryDirectoryObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtQueryObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtQuerySymbolicLinkObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtSetInformationObject", SyscallManager::Ob),
    SyscallManagerRule::new("NtSetInformationSymbolicLink", SyscallManager::Ob),
    // Mm: virtual memory, sections, physical pages, memory partitions,
    // sessions, enclaves, and cross-VM shared objects.
    SyscallManagerRule::new("NtAcquireCrossVmMutant", SyscallManager::Mm),
    SyscallManagerRule::new("NtAllocateReserveObject", SyscallManager::Mm),
    SyscallManagerRule::new("NtAllocateUserPhysicalPages", SyscallManager::Mm),
    SyscallManagerRule::new("NtAllocateVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtAreMappedFilesTheSame", SyscallManager::Mm),
    SyscallManagerRule::new("NtCallEnclave", SyscallManager::Mm),
    SyscallManagerRule::new("NtCreateCrossVmEvent", SyscallManager::Mm),
    SyscallManagerRule::new("NtCreateCrossVmMutant", SyscallManager::Mm),
    SyscallManagerRule::new("NtCreateEnclave", SyscallManager::Mm),
    SyscallManagerRule::new("NtCreatePagingFile", SyscallManager::Mm),
    SyscallManagerRule::new("NtCreatePartition", SyscallManager::Mm),
    SyscallManagerRule::new("NtCreateSection", SyscallManager::Mm),
    SyscallManagerRule::new("NtExtendSection", SyscallManager::Mm),
    SyscallManagerRule::new("NtFlushVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtFreeUserPhysicalPages", SyscallManager::Mm),
    SyscallManagerRule::new("NtFreeVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtGetWriteWatch", SyscallManager::Mm),
    SyscallManagerRule::new("NtInitializeEnclave", SyscallManager::Mm),
    SyscallManagerRule::new("NtLoadEnclaveData", SyscallManager::Mm),
    SyscallManagerRule::new("NtLockVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtManagePartition", SyscallManager::Mm),
    SyscallManagerRule::new("NtMapUserPhysicalPages", SyscallManager::Mm),
    SyscallManagerRule::new("NtMapViewOfSection", SyscallManager::Mm),
    SyscallManagerRule::new("NtOpenPartition", SyscallManager::Mm),
    SyscallManagerRule::new("NtOpenSection", SyscallManager::Mm),
    SyscallManagerRule::new("NtOpenSession", SyscallManager::Mm),
    SyscallManagerRule::new("NtProtectVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtPssCaptureVaSpaceBulk", SyscallManager::Mm),
    SyscallManagerRule::new("NtQuerySection", SyscallManager::Mm),
    SyscallManagerRule::new("NtQueryVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtReadVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtResetWriteWatch", SyscallManager::Mm),
    SyscallManagerRule::new("NtSetInformationVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtTerminateEnclave", SyscallManager::Mm),
    SyscallManagerRule::new("NtUnlockVirtualMemory", SyscallManager::Mm),
    SyscallManagerRule::new("NtUnmapViewOfSection", SyscallManager::Mm),
    SyscallManagerRule::new("NtWriteVirtualMemory", SyscallManager::Mm),
    // Ps: processes, threads, APCs, alerts, execution contexts, and
    // process/thread state changes. Token handles opened through the process or
    // thread are Se rules below.
    SyscallManagerRule::new("NtAcquireProcessActivityReference", SyscallManager::Ps),
    SyscallManagerRule::new("NtAlertMultipleThreadByThreadId", SyscallManager::Ps),
    SyscallManagerRule::new("NtAlertResumeThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtAlertThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtChangeProcessState", SyscallManager::Ps),
    SyscallManagerRule::new("NtChangeThreadState", SyscallManager::Ps),
    SyscallManagerRule::new("NtCreateProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtCreateThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtCreateUserProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtGetContextThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtGetNextProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtGetNextThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtImpersonateThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtOpenProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtOpenThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtQueryInformationProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtQueryInformationThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtQueueApcThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtResumeProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtResumeThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtRevertContainerImpersonation", SyscallManager::Ps),
    SyscallManagerRule::new("NtSetContextThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtSetInformationProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtSetInformationThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtSuspendProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtSuspendThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtTerminateProcess", SyscallManager::Ps),
    SyscallManagerRule::new("NtTerminateThread", SyscallManager::Ps),
    SyscallManagerRule::new("NtTestAlert", SyscallManager::Ps),
    SyscallManagerRule::new("NtUmsThreadYield", SyscallManager::Ps),
    // Io: files, devices, drivers, IRPs, I/O completion, and Plug and Play.
    SyscallManagerRule::new("NtAssociateWaitCompletionPacket", SyscallManager::Io),
    SyscallManagerRule::new("NtCancelIoFile", SyscallManager::Io),
    SyscallManagerRule::new("NtCancelSynchronousIoFile", SyscallManager::Io),
    SyscallManagerRule::new("NtCancelWaitCompletionPacket", SyscallManager::Io),
    SyscallManagerRule::new("NtCopyFileChunk", SyscallManager::Io),
    SyscallManagerRule::new("NtCreateFile", SyscallManager::Io),
    SyscallManagerRule::new("NtCreateIoCompletion", SyscallManager::Io),
    SyscallManagerRule::new("NtCreateIoRing", SyscallManager::Io),
    SyscallManagerRule::new("NtCreateMailslotFile", SyscallManager::Io),
    SyscallManagerRule::new("NtCreateNamedPipeFile", SyscallManager::Io),
    SyscallManagerRule::new("NtCreateWaitCompletionPacket", SyscallManager::Io),
    SyscallManagerRule::new("NtDeleteFile", SyscallManager::Io),
    SyscallManagerRule::new("NtDeviceIoControlFile", SyscallManager::Io),
    SyscallManagerRule::new("NtFlushBuffersFile", SyscallManager::Io),
    SyscallManagerRule::new("NtFsControlFile", SyscallManager::Io),
    SyscallManagerRule::new("NtLoadDriver", SyscallManager::Io),
    SyscallManagerRule::new("NtLockFile", SyscallManager::Io),
    SyscallManagerRule::new("NtNotifyChangeDirectoryFile", SyscallManager::Io),
    SyscallManagerRule::new("NtNotifyChangeSession", SyscallManager::Io),
    SyscallManagerRule::new("NtOpenFile", SyscallManager::Io),
    SyscallManagerRule::new("NtOpenIoCompletion", SyscallManager::Io),
    SyscallManagerRule::new("NtPlugPlayControl", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryAttributesFile", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryDirectoryFile", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryEaFile", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryFullAttributesFile", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryInformationByName", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryInformationFile", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryIoCompletion", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryIoRingCapabilities", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryQuotaInformationFile", SyscallManager::Io),
    SyscallManagerRule::new("NtQueryVolumeInformationFile", SyscallManager::Io),
    SyscallManagerRule::new("NtReadFile", SyscallManager::Io),
    SyscallManagerRule::new("NtRemoveIoCompletion", SyscallManager::Io),
    SyscallManagerRule::new("NtSetEaFile", SyscallManager::Io),
    SyscallManagerRule::new("NtSetInformationFile", SyscallManager::Io),
    SyscallManagerRule::new("NtSetInformationIoRing", SyscallManager::Io),
    SyscallManagerRule::new("NtSetIoCompletion", SyscallManager::Io),
    SyscallManagerRule::new("NtSetQuotaInformationFile", SyscallManager::Io),
    SyscallManagerRule::new("NtSetVolumeInformationFile", SyscallManager::Io),
    SyscallManagerRule::new("NtSubmitIoRing", SyscallManager::Io),
    SyscallManagerRule::new("NtUnloadDriver", SyscallManager::Io),
    SyscallManagerRule::new("NtUnlockFile", SyscallManager::Io),
    SyscallManagerRule::new("NtWriteFile", SyscallManager::Io),
    // Cm: registry keys, values, hives, and registry transactions.
    SyscallManagerRule::new("NtCommitRegistryTransaction", SyscallManager::Cm),
    SyscallManagerRule::new("NtCompactKeys", SyscallManager::Cm),
    SyscallManagerRule::new("NtCompressKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtCreateKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtCreateRegistryTransaction", SyscallManager::Cm),
    SyscallManagerRule::new("NtDeleteKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtDeleteValueKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtDisableLastKnownGood", SyscallManager::Cm),
    SyscallManagerRule::new("NtEnableLastKnownGood", SyscallManager::Cm),
    SyscallManagerRule::new("NtEnumerateKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtEnumerateValueKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtFlushKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtFreezeRegistry", SyscallManager::Cm),
    SyscallManagerRule::new("NtInitializeRegistry", SyscallManager::Cm),
    SyscallManagerRule::new("NtLoadKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtLockRegistryKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtNotifyChangeKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtNotifyChangeMultipleKeys", SyscallManager::Cm),
    SyscallManagerRule::new("NtOpenKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtOpenRegistryTransaction", SyscallManager::Cm),
    SyscallManagerRule::new("NtQueryKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtQueryMultipleValueKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtQueryOpenSubKeys", SyscallManager::Cm),
    SyscallManagerRule::new("NtQueryValueKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtRenameKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtReplaceKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtRestoreKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtRollbackRegistryTransaction", SyscallManager::Cm),
    SyscallManagerRule::new("NtSaveKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtSaveMergedKeys", SyscallManager::Cm),
    SyscallManagerRule::new("NtSetInformationKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtSetValueKey", SyscallManager::Cm),
    SyscallManagerRule::new("NtThawRegistry", SyscallManager::Cm),
    SyscallManagerRule::new("NtUnloadKey", SyscallManager::Cm),
    // Se: tokens, access checks, privileges, auditing, and signing levels.
    SyscallManagerRule::new("NtAccessCheck", SyscallManager::Se),
    SyscallManagerRule::new("NtAdjustGroupsToken", SyscallManager::Se),
    SyscallManagerRule::new("NtAdjustPrivilegesToken", SyscallManager::Se),
    SyscallManagerRule::new("NtAdjustTokenClaimsAndDeviceGroups", SyscallManager::Se),
    SyscallManagerRule::new("NtCloseObjectAuditAlarm", SyscallManager::Se),
    SyscallManagerRule::new("NtCompareSigningLevels", SyscallManager::Se),
    SyscallManagerRule::new("NtCompareTokens", SyscallManager::Se),
    SyscallManagerRule::new("NtCreateLowBoxToken", SyscallManager::Se),
    SyscallManagerRule::new("NtCreateToken", SyscallManager::Se),
    SyscallManagerRule::new("NtDeleteObjectAuditAlarm", SyscallManager::Se),
    SyscallManagerRule::new("NtDuplicateToken", SyscallManager::Se),
    SyscallManagerRule::new("NtFilterToken", SyscallManager::Se),
    SyscallManagerRule::new("NtGetCachedSigningLevel", SyscallManager::Se),
    SyscallManagerRule::new("NtImpersonateAnonymousToken", SyscallManager::Se),
    SyscallManagerRule::new("NtOpenObjectAuditAlarm", SyscallManager::Se),
    SyscallManagerRule::new("NtOpenProcessToken", SyscallManager::Se),
    SyscallManagerRule::new("NtOpenThreadToken", SyscallManager::Se),
    SyscallManagerRule::new("NtPrivilegeCheck", SyscallManager::Se),
    SyscallManagerRule::new("NtPrivilegeObjectAuditAlarm", SyscallManager::Se),
    SyscallManagerRule::new("NtPrivilegedServiceAuditAlarm", SyscallManager::Se),
    SyscallManagerRule::new("NtQueryInformationToken", SyscallManager::Se),
    SyscallManagerRule::new("NtQuerySecurity", SyscallManager::Se),
    SyscallManagerRule::new("NtSetCachedSigningLevel", SyscallManager::Se),
    SyscallManagerRule::new("NtSetInformationToken", SyscallManager::Se),
    SyscallManagerRule::new("NtSetSecurityObject", SyscallManager::Se),
    // Ex: atoms, NLS/MUI, worker factories, system information, UUIDs, and
    // hard-error services.
    SyscallManagerRule::new("NtAddAtom", SyscallManager::Ex),
    SyscallManagerRule::new("NtAllocateLocallyUniqueId", SyscallManager::Ex),
    SyscallManagerRule::new("NtAllocateUuids", SyscallManager::Ex),
    SyscallManagerRule::new("NtCreateWorkerFactory", SyscallManager::Ex),
    SyscallManagerRule::new("NtDeleteAtom", SyscallManager::Ex),
    SyscallManagerRule::new("NtEnumerateSystemEnvironmentValuesEx", SyscallManager::Ex),
    SyscallManagerRule::new("NtFindAtom", SyscallManager::Ex),
    SyscallManagerRule::new("NtFlushInstallUILanguage", SyscallManager::Ex),
    SyscallManagerRule::new("NtGetMUIRegistryInfo", SyscallManager::Ex),
    SyscallManagerRule::new("NtGetNlsSectionPtr", SyscallManager::Ex),
    SyscallManagerRule::new("NtInitializeNlsFiles", SyscallManager::Ex),
    SyscallManagerRule::new("NtIsUILanguageComitted", SyscallManager::Ex),
    SyscallManagerRule::new("NtQueryDefaultLocale", SyscallManager::Ex),
    SyscallManagerRule::new("NtQueryDefaultUILanguage", SyscallManager::Ex),
    SyscallManagerRule::new("NtQueryInformationAtom", SyscallManager::Ex),
    SyscallManagerRule::new("NtQueryInformationWorkerFactory", SyscallManager::Ex),
    SyscallManagerRule::new("NtQueryInstallUILanguage", SyscallManager::Ex),
    SyscallManagerRule::new("NtQuerySystemEnvironmentValue", SyscallManager::Ex),
    SyscallManagerRule::new("NtQuerySystemInformation", SyscallManager::Ex),
    SyscallManagerRule::new("NtRaiseHardError", SyscallManager::Ex),
    SyscallManagerRule::new("NtReleaseWorkerFactoryWorker", SyscallManager::Ex),
    SyscallManagerRule::new("NtSetDefaultHardErrorPort", SyscallManager::Ex),
    SyscallManagerRule::new("NtSetDefaultLocale", SyscallManager::Ex),
    SyscallManagerRule::new("NtSetDefaultUILanguage", SyscallManager::Ex),
    SyscallManagerRule::new("NtSetInformationWorkerFactory", SyscallManager::Ex),
    SyscallManagerRule::new("NtSetSystemEnvironmentValue", SyscallManager::Ex),
    SyscallManagerRule::new("NtSetSystemInformation", SyscallManager::Ex),
    SyscallManagerRule::new("NtSetUuidSeed", SyscallManager::Ex),
    SyscallManagerRule::new("NtShutdownWorkerFactory", SyscallManager::Ex),
    SyscallManagerRule::new("NtWaitForWorkViaWorkerFactory", SyscallManager::Ex),
    SyscallManagerRule::new("NtWorkerFactoryWorkerReady", SyscallManager::Ex),
    // Ke: dispatcher objects, timers, profiles, processor state and counters,
    // exceptions, and processor cache/buffer flushes.
    SyscallManagerRule::new("NtCallbackReturn", SyscallManager::Ke),
    SyscallManagerRule::new("NtCancelTimer", SyscallManager::Ke),
    SyscallManagerRule::new("NtClearEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtContinue", SyscallManager::Ke),
    SyscallManagerRule::new(
        "NtConvertBetweenAuxiliaryCounterAndPerformanceCounter",
        SyscallManager::Ke,
    ),
    SyscallManagerRule::new("NtCreateCpuPartition", SyscallManager::Ke),
    SyscallManagerRule::new("NtCreateEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtCreateEventPair", SyscallManager::Ke),
    SyscallManagerRule::new("NtCreateIRTimer", SyscallManager::Ke),
    SyscallManagerRule::new("NtCreateKeyedEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtCreateMutant", SyscallManager::Ke),
    SyscallManagerRule::new("NtCreateProfile", SyscallManager::Ke),
    SyscallManagerRule::new("NtCreateSemaphore", SyscallManager::Ke),
    SyscallManagerRule::new("NtCreateTimer", SyscallManager::Ke),
    SyscallManagerRule::new("NtDelayExecution", SyscallManager::Ke),
    SyscallManagerRule::new("NtFlushInstructionCache", SyscallManager::Ke),
    SyscallManagerRule::new("NtFlushProcessWriteBuffers", SyscallManager::Ke),
    SyscallManagerRule::new("NtFlushWriteBuffer", SyscallManager::Ke),
    SyscallManagerRule::new("NtGetCurrentProcessorNumber", SyscallManager::Ke),
    SyscallManagerRule::new("NtOpenCpuPartition", SyscallManager::Ke),
    SyscallManagerRule::new("NtOpenEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtOpenEventPair", SyscallManager::Ke),
    SyscallManagerRule::new("NtOpenKeyedEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtOpenMutant", SyscallManager::Ke),
    SyscallManagerRule::new("NtOpenSemaphore", SyscallManager::Ke),
    SyscallManagerRule::new("NtOpenTimer", SyscallManager::Ke),
    SyscallManagerRule::new("NtPulseEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtQueryAuxiliaryCounterFrequency", SyscallManager::Ke),
    SyscallManagerRule::new("NtQueryEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtQueryInformationCpuPartition", SyscallManager::Ke),
    SyscallManagerRule::new("NtQueryIntervalProfile", SyscallManager::Ke),
    SyscallManagerRule::new("NtQueryMutant", SyscallManager::Ke),
    SyscallManagerRule::new("NtQueryPerformanceCounter", SyscallManager::Ke),
    SyscallManagerRule::new("NtQuerySemaphore", SyscallManager::Ke),
    SyscallManagerRule::new("NtQuerySystemTime", SyscallManager::Ke),
    SyscallManagerRule::new("NtQueryTimer", SyscallManager::Ke),
    SyscallManagerRule::new("NtRaiseException", SyscallManager::Ke),
    SyscallManagerRule::new("NtReleaseKeyedEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtReleaseMutant", SyscallManager::Ke),
    SyscallManagerRule::new("NtReleaseSemaphore", SyscallManager::Ke),
    SyscallManagerRule::new("NtResetEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetHighEventPair", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetHighWaitLowEventPair", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetIRTimer", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetInformationCpuPartition", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetIntervalProfile", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetLdtEntries", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetLowEventPair", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetLowWaitHighEventPair", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetSystemTime", SyscallManager::Ke),
    SyscallManagerRule::new("NtSetTimer", SyscallManager::Ke),
    SyscallManagerRule::new("NtSignalAndWaitForSingleObject", SyscallManager::Ke),
    SyscallManagerRule::new("NtStartProfile", SyscallManager::Ke),
    SyscallManagerRule::new("NtStopProfile", SyscallManager::Ke),
    SyscallManagerRule::new("NtWaitForAlertByThreadId", SyscallManager::Ke),
    SyscallManagerRule::new("NtWaitForMultipleObjects", SyscallManager::Ke),
    SyscallManagerRule::new("NtWaitForSingleObject", SyscallManager::Ke),
    SyscallManagerRule::new("NtWaitHighEventPair", SyscallManager::Ke),
    SyscallManagerRule::new("NtWaitForKeyedEvent", SyscallManager::Ke),
    SyscallManagerRule::new("NtWaitLowEventPair", SyscallManager::Ke),
    SyscallManagerRule::new("NtYieldExecution", SyscallManager::Ke),
    // Alpc: advanced local procedure call ports, messages, security contexts,
    // and the legacy LPC port and port-message services they superseded.
    SyscallManagerRule::new("NtAlpc", SyscallManager::Alpc),
    SyscallManagerRule::new("NtAcceptConnectPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtCompleteConnectPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtConnectPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtCreatePort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtCreateWaitablePort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtImpersonateClientOfPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtListenPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtQueryInformationPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtQueryPortInformationProcess", SyscallManager::Alpc),
    SyscallManagerRule::new("NtReadRequestData", SyscallManager::Alpc),
    SyscallManagerRule::new("NtRegisterThreadTerminatePort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtReplyPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtReplyWaitReceivePort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtReplyWaitReplyPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtRequestPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtRequestWaitReplyPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtSecureConnectPort", SyscallManager::Alpc),
    SyscallManagerRule::new("NtWriteRequestData", SyscallManager::Alpc),
    // Ktm: transactions, enlistments, resource managers, and transaction
    // managers.
    SyscallManagerRule::new("NtCommitComplete", SyscallManager::Ktm),
    SyscallManagerRule::new("NtCommitEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtCommitTransaction", SyscallManager::Ktm),
    SyscallManagerRule::new("NtCreateEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtCreateResourceManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtCreateTransaction", SyscallManager::Ktm),
    SyscallManagerRule::new("NtCreateTransactionManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtEnumerateTransactionObject", SyscallManager::Ktm),
    SyscallManagerRule::new("NtFreezeTransactions", SyscallManager::Ktm),
    SyscallManagerRule::new("NtGetNotificationResourceManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtOpenEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtOpenResourceManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtOpenTransaction", SyscallManager::Ktm),
    SyscallManagerRule::new("NtOpenTransactionManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtPrePrepareComplete", SyscallManager::Ktm),
    SyscallManagerRule::new("NtPrePrepareEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtPrepareComplete", SyscallManager::Ktm),
    SyscallManagerRule::new("NtPrepareEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtPropagationComplete", SyscallManager::Ktm),
    SyscallManagerRule::new("NtPropagationFailed", SyscallManager::Ktm),
    SyscallManagerRule::new("NtQueryInformationEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtQueryInformationResourceManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtQueryInformationTransaction", SyscallManager::Ktm),
    SyscallManagerRule::new("NtReadOnlyEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtRecoverEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtRecoverResourceManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtRecoverTransactionManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtRenameTransactionManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtRollbackComplete", SyscallManager::Ktm),
    SyscallManagerRule::new("NtRollbackEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtRollbackTransaction", SyscallManager::Ktm),
    SyscallManagerRule::new("NtRollforwardTransactionManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtSetInformationEnlistment", SyscallManager::Ktm),
    SyscallManagerRule::new("NtSetInformationResourceManager", SyscallManager::Ktm),
    SyscallManagerRule::new("NtSetInformationTransaction", SyscallManager::Ktm),
    SyscallManagerRule::new("NtSinglePhaseReject", SyscallManager::Ktm),
    SyscallManagerRule::new("NtThawTransactions", SyscallManager::Ktm),
    // Etw: event tracing.
    SyscallManagerRule::new("NtTraceControl", SyscallManager::Etw),
    SyscallManagerRule::new("NtTraceEvent", SyscallManager::Etw),
    // Dbg: debug objects, debugger attachment, and debug filter state.
    SyscallManagerRule::new("NtCreateDebugObject", SyscallManager::Dbg),
    SyscallManagerRule::new("NtDebugActiveProcess", SyscallManager::Dbg),
    SyscallManagerRule::new("NtDebugContinue", SyscallManager::Dbg),
    SyscallManagerRule::new("NtQueryDebugFilterState", SyscallManager::Dbg),
    SyscallManagerRule::new("NtRemoveProcessDebug", SyscallManager::Dbg),
    SyscallManagerRule::new("NtSetDebugFilterState", SyscallManager::Dbg),
    SyscallManagerRule::new("NtSetInformationDebugObject", SyscallManager::Dbg),
    SyscallManagerRule::new("NtSystemDebugControl", SyscallManager::Dbg),
    SyscallManagerRule::new("NtWaitForDebugEvent", SyscallManager::Dbg),
    // Power: system and device power state transitions.
    SyscallManagerRule::new("NtGetDevicePowerState", SyscallManager::Power),
    SyscallManagerRule::new("NtInitiatePowerAction", SyscallManager::Power),
    SyscallManagerRule::new("NtIsSystemResumeAutomatic", SyscallManager::Power),
    SyscallManagerRule::new("NtPowerInformation", SyscallManager::Power),
    SyscallManagerRule::new("NtSetSystemPowerState", SyscallManager::Power),
    SyscallManagerRule::new("NtSetThreadExecutionState", SyscallManager::Power),
    SyscallManagerRule::new("NtShutdownSystem", SyscallManager::Power),
    // Job: job objects.
    SyscallManagerRule::new("NtAssignProcessToJobObject", SyscallManager::Job),
    SyscallManagerRule::new("NtCreateJobObject", SyscallManager::Job),
    SyscallManagerRule::new("NtCreateJobSet", SyscallManager::Job),
    SyscallManagerRule::new("NtIsProcessInJob", SyscallManager::Job),
    SyscallManagerRule::new("NtOpenJobObject", SyscallManager::Job),
    SyscallManagerRule::new("NtQueryInformationJobObject", SyscallManager::Job),
    SyscallManagerRule::new("NtSetInformationJobObject", SyscallManager::Job),
    SyscallManagerRule::new("NtTerminateJobObject", SyscallManager::Job),
    // Misc: services that span managers or belong to facilities outside the
    // manager set above: boot configuration, WNF, display/VDM, apphelp, hot
    // patching, licensing, module mapping, and partition-unit replacement.
    SyscallManagerRule::new("NtAddBootEntry", SyscallManager::Misc),
    SyscallManagerRule::new("NtAddDriverEntry", SyscallManager::Misc),
    SyscallManagerRule::new("NtApphelpCacheControl", SyscallManager::Misc),
    SyscallManagerRule::new("NtCreateWnfStateName", SyscallManager::Misc),
    SyscallManagerRule::new("NtDeleteBootEntry", SyscallManager::Misc),
    SyscallManagerRule::new("NtDeleteDriverEntry", SyscallManager::Misc),
    SyscallManagerRule::new("NtDeleteWnfStateData", SyscallManager::Misc),
    SyscallManagerRule::new("NtDeleteWnfStateName", SyscallManager::Misc),
    SyscallManagerRule::new("NtDirectGraphicsCall", SyscallManager::Misc),
    SyscallManagerRule::new("NtDisplayString", SyscallManager::Misc),
    SyscallManagerRule::new("NtDrawText", SyscallManager::Misc),
    SyscallManagerRule::new("NtEnumerateBootEntries", SyscallManager::Misc),
    SyscallManagerRule::new("NtEnumerateDriverEntries", SyscallManager::Misc),
    SyscallManagerRule::new("NtFilterBootOption", SyscallManager::Misc),
    SyscallManagerRule::new("NtGetCompleteWnfStateSubscription", SyscallManager::Misc),
    SyscallManagerRule::new("NtLockProductActivationKeys", SyscallManager::Misc),
    SyscallManagerRule::new("NtManageHotPatch", SyscallManager::Misc),
    SyscallManagerRule::new("NtMapCMFModule", SyscallManager::Misc),
    SyscallManagerRule::new("NtModifyBootEntry", SyscallManager::Misc),
    SyscallManagerRule::new("NtModifyDriverEntry", SyscallManager::Misc),
    SyscallManagerRule::new("NtQueryBootEntryOrder", SyscallManager::Misc),
    SyscallManagerRule::new("NtQueryBootOptions", SyscallManager::Misc),
    SyscallManagerRule::new("NtQueryDriverEntryOrder", SyscallManager::Misc),
    SyscallManagerRule::new("NtQueryLicenseValue", SyscallManager::Misc),
    SyscallManagerRule::new("NtQueryWnfStateData", SyscallManager::Misc),
    SyscallManagerRule::new("NtQueryWnfStateNameInformation", SyscallManager::Misc),
    SyscallManagerRule::new("NtRegisterProtocolAddressInformation", SyscallManager::Misc),
    SyscallManagerRule::new("NtReplacePartitionUnit", SyscallManager::Misc),
    SyscallManagerRule::new("NtSerializeBoot", SyscallManager::Misc),
    SyscallManagerRule::new("NtSetBootEntryOrder", SyscallManager::Misc),
    SyscallManagerRule::new("NtSetBootOptions", SyscallManager::Misc),
    SyscallManagerRule::new("NtSetDriverEntryOrder", SyscallManager::Misc),
    SyscallManagerRule::new("NtSetWnfProcessNotificationEvent", SyscallManager::Misc),
    SyscallManagerRule::new("NtSubscribeWnfStateChange", SyscallManager::Misc),
    SyscallManagerRule::new("NtTranslateFilePath", SyscallManager::Misc),
    SyscallManagerRule::new("NtUnsubscribeWnfStateChange", SyscallManager::Misc),
    SyscallManagerRule::new("NtUpdateWnfStateData", SyscallManager::Misc),
    SyscallManagerRule::new("NtVdmControl", SyscallManager::Misc),
];

/// Returns the longest matching rule for `name`, or `None` if no rule matches.
fn matching_rule(name: &str) -> Option<&'static SyscallManagerRule> {
    SYSCALL_MANAGER_RULES
        .iter()
        .filter(|rule| name.starts_with(rule.prefix))
        .max_by_key(|rule| rule.prefix.len())
}

/// Classifies an `Nt*` service name by the longest matching prefix rule.
///
/// Matching is case-sensitive and purely name-based. `None` means the name is
/// not covered by [`SYSCALL_MANAGER_RULES`]; the inventory tests require every
/// entry in [`SERVICE_NUMBER_FACTS`] to classify.
#[must_use]
pub fn classify_syscall(name: &str) -> Option<SyscallManager> {
    matching_rule(name).map(|rule| rule.manager)
}

impl ServiceNumberFact {
    /// Manager classification for this service name, if a rule matches.
    #[must_use]
    pub fn manager(&self) -> Option<SyscallManager> {
        classify_syscall(self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_has_expected_count_uniqueness_and_anchor_facts() {
        assert_eq!(SERVICE_NUMBER_FACTS.len(), 489);
        assert!(SERVICE_NUMBER_FACTS
            .windows(2)
            .all(|pair| pair[0].name < pair[1].name));
        let mut numbers = SERVICE_NUMBER_FACTS.map(|fact| fact.windows11_24h2);
        numbers.sort_unstable();
        assert!(numbers.windows(2).all(|pair| pair[0] != pair[1]));
        let close = SERVICE_NUMBER_FACTS
            .iter()
            .find(|fact| fact.name == "NtClose")
            .unwrap();
        assert_eq!(close.windows11_24h2, 0x000f);
        let create_event = SERVICE_NUMBER_FACTS
            .iter()
            .find(|fact| fact.name == "NtCreateEvent")
            .unwrap();
        assert_eq!(create_event.windows11_24h2, 0x0048);
    }

    #[test]
    fn every_inventory_entry_is_classified() {
        let mut classified = 0usize;
        for fact in &SERVICE_NUMBER_FACTS {
            assert!(
                fact.manager().is_some(),
                "service has no matching manager rule: {}",
                fact.name
            );
            classified += 1;
        }
        assert_eq!(classified, SERVICE_NUMBER_FACTS.len());
        assert_eq!(SERVICE_NUMBER_FACTS.len(), SERVICE_NUMBER_FACT_COUNT);
        assert_eq!(SERVICE_NUMBER_FACT_COUNT, 489);
    }

    #[test]
    fn per_manager_counts_match_the_rule_table() {
        // Derived from SYSCALL_MANAGER_RULES with longest-prefix matching.
        let expected = [
            (SyscallManager::Ob, 18),
            (SyscallManager::Mm, 44),
            (SyscallManager::Ps, 38),
            (SyscallManager::Io, 52),
            (SyscallManager::Cm, 45),
            (SyscallManager::Se, 38),
            (SyscallManager::Ex, 35),
            (SyscallManager::Ke, 74),
            (SyscallManager::Alpc, 42),
            (SyscallManager::Ktm, 39),
            (SyscallManager::Etw, 2),
            (SyscallManager::Dbg, 9),
            (SyscallManager::Power, 7),
            (SyscallManager::Job, 8),
            (SyscallManager::Misc, 38),
        ];
        assert_eq!(expected.len(), SyscallManager::ALL.len());
        let mut total = 0usize;
        for (manager, expected_count) in expected {
            assert!(SyscallManager::ALL.contains(&manager));
            let actual = SERVICE_NUMBER_FACTS
                .iter()
                .filter(|fact| fact.manager() == Some(manager))
                .count();
            assert_eq!(actual, expected_count, "manager {manager:?}");
            total += actual;
        }
        assert_eq!(total, SERVICE_NUMBER_FACTS.len());
    }

    #[test]
    fn longest_prefix_wins_over_broader_family_rules() {
        assert_eq!(classify_syscall("NtOpenKey"), Some(SyscallManager::Cm));
        assert_eq!(
            classify_syscall("NtOpenKeyedEvent"),
            Some(SyscallManager::Ke)
        );
        assert_eq!(classify_syscall("NtOpenProcess"), Some(SyscallManager::Ps));
        assert_eq!(
            classify_syscall("NtOpenProcessTokenEx"),
            Some(SyscallManager::Se)
        );
        assert_eq!(
            classify_syscall("NtAlpcImpersonateClientOfPort"),
            Some(SyscallManager::Alpc)
        );
        assert_eq!(classify_syscall("NtNotAService"), None);
    }

    #[test]
    fn prefix_rules_are_unique_and_each_is_the_longest_match_for_some_entry() {
        for (index, rule) in SYSCALL_MANAGER_RULES.iter().enumerate() {
            let later = SYSCALL_MANAGER_RULES.get(index + 1..).unwrap_or_default();
            assert!(
                !later.iter().any(|other| other.prefix == rule.prefix),
                "duplicate prefix: {}",
                rule.prefix
            );
        }
        for rule in SYSCALL_MANAGER_RULES {
            assert!(
                SERVICE_NUMBER_FACTS
                    .iter()
                    .any(|fact| matching_rule(fact.name) == Some(rule)),
                "rule never wins for any inventory entry: {}",
                rule.prefix
            );
        }
    }
}
