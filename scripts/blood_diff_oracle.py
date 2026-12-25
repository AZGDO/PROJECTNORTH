#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Clean-room live Windows ntdll.dll differential black-box oracle (v2).

Runs 200+ safe, non-destructive native NT system-service probes directly via
ctypes against the running host Windows kernel across all 15 categories
(Ob, Ke/Ex, Mm, Cm, Io, Se, Ps/Job/Dbg, Alpc/Lpc, Ktm/Power/Misc), writes
exact NTSTATUS values and observable metadata to gitignored
`analysis/evidence/local/win26300_diff_oracle_v2.json`, and prints a summary.
"""

from __future__ import annotations

import argparse
import ctypes
import json
from pathlib import Path
import platform
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "analysis" / "evidence" / "local" / "win26300_diff_oracle_v2.json"

NTSTATUS = ctypes.c_uint32
HANDLE = ctypes.c_void_p
ULONG = ctypes.c_uint32
USHORT = ctypes.c_uint16
SIZE_T = ctypes.c_size_t
ULONG_PTR = ctypes.c_size_t
LONGLONG = ctypes.c_int64
PVOID = ctypes.c_void_p

OBJ_CASE_INSENSITIVE = 0x0000_0040
EVENT_ALL_ACCESS = 0x001F_0003
SEMAPHORE_ALL_ACCESS = 0x001F_0003
MUTANT_ALL_ACCESS = 0x001F_0001
TIMER_ALL_ACCESS = 0x001F_0003
DIRECTORY_ALL_ACCESS = 0x000F_000F
SYMBOLIC_LINK_ALL_ACCESS = 0x000F_0001
IO_COMPLETION_ALL_ACCESS = 0x001F_0003
KEY_ALL_ACCESS = 0x000F_003F
SECTION_ALL_ACCESS = 0x000F_001F
TOKEN_ALL_ACCESS = 0x000F_01FF
TOKEN_QUERY = 0x0008
TOKEN_DUPLICATE = 0x0002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
THREAD_QUERY_LIMITED_INFORMATION = 0x0800
JOB_OBJECT_ALL_ACCESS = 0x001F_001F
DEBUG_ALL_ACCESS = 0x001F_000F
DUPLICATE_SAME_ACCESS = 0x0000_0002
DUPLICATE_CLOSE_SOURCE = 0x0000_0001
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
SEC_COMMIT = 0x0800_0000
PAGE_READWRITE = 0x04
PAGE_READONLY = 0x02

CURRENT_PROCESS = HANDLE(ctypes.c_size_t(-1).value)
CURRENT_THREAD = HANDLE(ctypes.c_size_t(-2).value)
INVALID_HANDLE = HANDLE(0xDEAD_BEE0)


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", USHORT),
        ("MaximumLength", USHORT),
        ("Buffer", ctypes.c_wchar_p),
    ]


class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("RootDirectory", HANDLE),
        ("ObjectName", ctypes.POINTER(UNICODE_STRING)),
        ("Attributes", ULONG),
        ("SecurityDescriptor", PVOID),
        ("SecurityQualityOfService", PVOID),
    ]


class CLIENT_ID(ctypes.Structure):
    _fields_ = [
        ("UniqueProcess", HANDLE),
        ("UniqueThread", HANDLE),
    ]


class OBJECT_HANDLE_FLAG_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Inherit", ctypes.c_ubyte),
        ("ProtectFromClose", ctypes.c_ubyte),
    ]


class LUID(ctypes.Structure):
    _fields_ = [
        ("LowPart", ULONG),
        ("HighPart", ctypes.c_int32),
    ]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Luid", LUID),
        ("Attributes", ULONG),
    ]


class PRIVILEGE_SET(ctypes.Structure):
    _fields_ = [
        ("PrivilegeCount", ULONG),
        ("Control", ULONG),
        ("Privilege", LUID_AND_ATTRIBUTES * 1),
    ]


class IO_STATUS_BLOCK(ctypes.Structure):
    _fields_ = [
        ("Status", ULONG_PTR),
        ("Information", ULONG_PTR),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", PVOID),
        ("AllocationBase", PVOID),
        ("AllocationProtect", ULONG),
        ("PartitionId", USHORT),
        ("RegionSize", SIZE_T),
        ("State", ULONG),
        ("Protect", ULONG),
        ("Type", ULONG),
    ]


class LARGE_INTEGER(ctypes.Structure):
    _fields_ = [("QuadPart", LONGLONG)]


class SECURITY_QUALITY_OF_SERVICE(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("ImpersonationLevel", ULONG),
        ("ContextTrackingMode", ctypes.c_ubyte),
        ("EffectiveOnly", ctypes.c_ubyte),
    ]


def make_us(text: str) -> tuple[UNICODE_STRING, Any]:
    buf = ctypes.create_unicode_buffer(text)
    byte_len = len(text.encode("utf-16-le"))
    us = UNICODE_STRING(byte_len, byte_len + 2, ctypes.cast(buf, ctypes.c_wchar_p))
    return us, buf


def make_oa(
    name: UNICODE_STRING | None = None,
    root: HANDLE | None = None,
    attributes: int = 0,
) -> OBJECT_ATTRIBUTES:
    oa = OBJECT_ATTRIBUTES()
    oa.Length = ctypes.sizeof(OBJECT_ATTRIBUTES)
    oa.RootDirectory = root if root is not None else HANDLE(0)
    oa.ObjectName = ctypes.pointer(name) if name is not None else ctypes.POINTER(UNICODE_STRING)()
    oa.Attributes = attributes
    oa.SecurityDescriptor = None
    oa.SecurityQualityOfService = None
    return oa


def hex_status(v: int) -> str:
    return f"0x{v & 0xFFFF_FFFF:08X}"


def bind(dll: Any, name: str, argtypes: list[Any], restype: Any = NTSTATUS) -> Any | None:
    fn = getattr(dll, name, None)
    if fn is None:
        return None
    fn.argtypes = argtypes
    fn.restype = restype
    return fn


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    if sys.platform != "win32":
        print("error: blood_diff_oracle.py requires live Windows", file=sys.stderr)
        return 1

    ntdll = ctypes.WinDLL("ntdll")

    # Bind all safe prototypes.
    nt_close = bind(ntdll, "NtClose", [HANDLE])
    nt_dup = bind(ntdll, "NtDuplicateObject", [HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE), ULONG, ULONG, ULONG])
    nt_query_obj = bind(ntdll, "NtQueryObject", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_set_obj = bind(ntdll, "NtSetInformationObject", [HANDLE, ULONG, PVOID, ULONG])
    nt_create_dir = bind(ntdll, "NtCreateDirectoryObject", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_create_dir_ex = bind(ntdll, "NtCreateDirectoryObjectEx", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), HANDLE, ULONG])
    nt_open_dir = bind(ntdll, "NtOpenDirectoryObject", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_query_dir = bind(ntdll, "NtQueryDirectoryObject", [HANDLE, PVOID, ULONG, ctypes.c_ubyte, ctypes.c_ubyte, ctypes.POINTER(ULONG), ctypes.POINTER(ULONG)])
    nt_create_sym = bind(ntdll, "NtCreateSymbolicLinkObject", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.POINTER(UNICODE_STRING)])
    nt_open_sym = bind(ntdll, "NtOpenSymbolicLinkObject", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_query_sym = bind(ntdll, "NtQuerySymbolicLinkObject", [HANDLE, ctypes.POINTER(UNICODE_STRING), ctypes.POINTER(ULONG)])
    nt_make_temp = bind(ntdll, "NtMakeTemporaryObject", [HANDLE])
    nt_make_perm = bind(ntdll, "NtMakePermanentObject", [HANDLE])
    nt_cmp_obj = bind(ntdll, "NtCompareObjects", [HANDLE, HANDLE])

    nt_create_ev = bind(ntdll, "NtCreateEvent", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, ctypes.c_ubyte])
    nt_open_ev = bind(ntdll, "NtOpenEvent", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_set_ev = bind(ntdll, "NtSetEvent", [HANDLE, ctypes.POINTER(ctypes.c_int32)])
    nt_reset_ev = bind(ntdll, "NtResetEvent", [HANDLE, ctypes.POINTER(ctypes.c_int32)])
    nt_clear_ev = bind(ntdll, "NtClearEvent", [HANDLE])
    nt_pulse_ev = bind(ntdll, "NtPulseEvent", [HANDLE, ctypes.POINTER(ctypes.c_int32)])
    nt_query_ev = bind(ntdll, "NtQueryEvent", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])

    nt_create_sem = bind(ntdll, "NtCreateSemaphore", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.c_int32, ctypes.c_int32])
    nt_open_sem = bind(ntdll, "NtOpenSemaphore", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_rel_sem = bind(ntdll, "NtReleaseSemaphore", [HANDLE, ctypes.c_int32, ctypes.POINTER(ctypes.c_int32)])
    nt_query_sem = bind(ntdll, "NtQuerySemaphore", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])

    nt_create_mut = bind(ntdll, "NtCreateMutant", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.c_ubyte])
    nt_open_mut = bind(ntdll, "NtOpenMutant", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_rel_mut = bind(ntdll, "NtReleaseMutant", [HANDLE, ctypes.POINTER(ctypes.c_int32)])
    nt_query_mut = bind(ntdll, "NtQueryMutant", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])

    nt_create_tmr = bind(ntdll, "NtCreateTimer", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG])
    nt_create_tmr2 = bind(ntdll, "NtCreateTimer2", [ctypes.POINTER(HANDLE), PVOID, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, ULONG])
    nt_open_tmr = bind(ntdll, "NtOpenTimer", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_set_tmr = bind(ntdll, "NtSetTimer", [HANDLE, ctypes.POINTER(LARGE_INTEGER), PVOID, PVOID, ctypes.c_ubyte, ctypes.c_int32, ctypes.POINTER(ctypes.c_ubyte)])
    nt_cancel_tmr = bind(ntdll, "NtCancelTimer", [HANDLE, ctypes.POINTER(ctypes.c_ubyte)])
    nt_query_tmr = bind(ntdll, "NtQueryTimer", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])

    nt_wait_single = bind(ntdll, "NtWaitForSingleObject", [HANDLE, ctypes.c_ubyte, ctypes.POINTER(LARGE_INTEGER)])
    nt_wait_multi = bind(ntdll, "NtWaitForMultipleObjects", [ULONG, ctypes.POINTER(HANDLE), ULONG, ctypes.c_ubyte, ctypes.POINTER(LARGE_INTEGER)])
    nt_sig_wait = bind(ntdll, "NtSignalAndWaitForSingleObject", [HANDLE, HANDLE, ctypes.c_ubyte, ctypes.POINTER(LARGE_INTEGER)])

    nt_add_atom = bind(ntdll, "NtAddAtom", [ctypes.c_wchar_p, ULONG, ctypes.POINTER(USHORT)])
    nt_find_atom = bind(ntdll, "NtFindAtom", [ctypes.c_wchar_p, ULONG, ctypes.POINTER(USHORT)])
    nt_query_atom = bind(ntdll, "NtQueryInformationAtom", [USHORT, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_del_atom = bind(ntdll, "NtDeleteAtom", [USHORT])

    nt_query_tmr_res = bind(ntdll, "NtQueryTimerResolution", [ctypes.POINTER(ULONG), ctypes.POINTER(ULONG), ctypes.POINTER(ULONG)])
    nt_yield = bind(ntdll, "NtYieldExecution", [])
    nt_test_alert = bind(ntdll, "NtTestAlert", [])
    nt_alert_thr = bind(ntdll, "NtAlertThread", [HANDLE])
    nt_alloc_luid = bind(ntdll, "NtAllocateLocallyUniqueId", [ctypes.POINTER(LUID)])
    nt_query_time = bind(ntdll, "NtQuerySystemTime", [ctypes.POINTER(LONGLONG)])
    nt_query_pc = bind(ntdll, "NtQueryPerformanceCounter", [ctypes.POINTER(LONGLONG), ctypes.POINTER(LONGLONG)])
    nt_query_aux_freq = bind(ntdll, "NtQueryAuxiliaryCounterFrequency", [ctypes.POINTER(LONGLONG)])
    nt_cur_cpu = bind(ntdll, "NtGetCurrentProcessorNumber", [], restype=ULONG)
    nt_query_sysinfo = bind(ntdll, "NtQuerySystemInformation", [ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_query_sysinfo_ex = bind(ntdll, "NtQuerySystemInformationEx", [ULONG, PVOID, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_query_dbg_flt = bind(ntdll, "NtQueryDebugFilterState", [ULONG, ULONG])
    nt_raise_hard_err = bind(ntdll, "NtRaiseHardError", [NTSTATUS, ULONG, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_create_ep = bind(ntdll, "NtCreateEventPair", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_open_ep = bind(ntdll, "NtOpenEventPair", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])

    nt_alloc_vm = bind(ntdll, "NtAllocateVirtualMemory", [HANDLE, ctypes.POINTER(PVOID), ULONG_PTR, ctypes.POINTER(SIZE_T), ULONG, ULONG])
    nt_query_vm = bind(ntdll, "NtQueryVirtualMemory", [HANDLE, PVOID, ULONG, PVOID, SIZE_T, ctypes.POINTER(SIZE_T)])
    nt_prot_vm = bind(ntdll, "NtProtectVirtualMemory", [HANDLE, ctypes.POINTER(PVOID), ctypes.POINTER(SIZE_T), ULONG, ctypes.POINTER(ULONG)])
    nt_lock_vm = bind(ntdll, "NtLockVirtualMemory", [HANDLE, ctypes.POINTER(PVOID), ctypes.POINTER(SIZE_T), ULONG])
    nt_unlock_vm = bind(ntdll, "NtUnlockVirtualMemory", [HANDLE, ctypes.POINTER(PVOID), ctypes.POINTER(SIZE_T), ULONG])
    nt_flush_vm = bind(ntdll, "NtFlushVirtualMemory", [HANDLE, ctypes.POINTER(PVOID), ctypes.POINTER(SIZE_T), ctypes.POINTER(IO_STATUS_BLOCK)])
    nt_free_vm = bind(ntdll, "NtFreeVirtualMemory", [HANDLE, ctypes.POINTER(PVOID), ctypes.POINTER(SIZE_T), ULONG])
    nt_create_sec = bind(ntdll, "NtCreateSection", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.POINTER(LARGE_INTEGER), ULONG, ULONG, HANDLE])
    nt_open_sec = bind(ntdll, "NtOpenSection", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_query_sec = bind(ntdll, "NtQuerySection", [HANDLE, ULONG, PVOID, SIZE_T, ctypes.POINTER(SIZE_T)])
    nt_map_view = bind(ntdll, "NtMapViewOfSection", [HANDLE, HANDLE, ctypes.POINTER(PVOID), ULONG_PTR, SIZE_T, ctypes.POINTER(LARGE_INTEGER), ctypes.POINTER(SIZE_T), ULONG, ULONG, ULONG])
    nt_unmap_view = bind(ntdll, "NtUnmapViewOfSection", [HANDLE, PVOID])
    nt_same_map = bind(ntdll, "NtAreMappedFilesTheSame", [PVOID, PVOID])

    nt_create_key = bind(ntdll, "NtCreateKey", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, ctypes.POINTER(UNICODE_STRING), ULONG, ctypes.POINTER(ULONG)])
    nt_open_key = bind(ntdll, "NtOpenKey", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_open_key_ex = bind(ntdll, "NtOpenKeyEx", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG])
    nt_set_val = bind(ntdll, "NtSetValueKey", [HANDLE, ctypes.POINTER(UNICODE_STRING), ULONG, ULONG, PVOID, ULONG])
    nt_query_val = bind(ntdll, "NtQueryValueKey", [HANDLE, ctypes.POINTER(UNICODE_STRING), ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_enum_key = bind(ntdll, "NtEnumerateKey", [HANDLE, ULONG, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_enum_val = bind(ntdll, "NtEnumerateValueKey", [HANDLE, ULONG, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_query_key = bind(ntdll, "NtQueryKey", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_del_val = bind(ntdll, "NtDeleteValueKey", [HANDLE, ctypes.POINTER(UNICODE_STRING)])
    nt_del_key = bind(ntdll, "NtDeleteKey", [HANDLE])
    nt_flush_key = bind(ntdll, "NtFlushKey", [HANDLE])
    nt_rename_key = bind(ntdll, "NtRenameKey", [HANDLE, ctypes.POINTER(UNICODE_STRING)])
    nt_lock_key = bind(ntdll, "NtLockRegistryKey", [HANDLE])
    nt_compact_keys = bind(ntdll, "NtCompactKeys", [ULONG, ctypes.POINTER(HANDLE)])
    rtl_cu_path = bind(ntdll, "RtlFormatCurrentUserKeyPath", [ctypes.POINTER(UNICODE_STRING)])
    rtl_free_us = bind(ntdll, "RtlFreeUnicodeString", [ctypes.POINTER(UNICODE_STRING)], restype=None)

    nt_create_iocp = bind(ntdll, "NtCreateIoCompletion", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG])
    nt_open_iocp = bind(ntdll, "NtOpenIoCompletion", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_set_iocp = bind(ntdll, "NtSetIoCompletion", [HANDLE, PVOID, PVOID, NTSTATUS, ULONG_PTR])
    nt_query_iocp = bind(ntdll, "NtQueryIoCompletion", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_rem_iocp = bind(ntdll, "NtRemoveIoCompletion", [HANDLE, ctypes.POINTER(PVOID), ctypes.POINTER(PVOID), ctypes.POINTER(IO_STATUS_BLOCK), ctypes.POINTER(LARGE_INTEGER)])
    nt_create_ke = bind(ntdll, "NtCreateKeyedEvent", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG])
    nt_open_ke = bind(ntdll, "NtOpenKeyedEvent", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_wait_ke = bind(ntdll, "NtWaitForKeyedEvent", [HANDLE, PVOID, ctypes.c_ubyte, ctypes.POINTER(LARGE_INTEGER)])
    nt_rel_ke = bind(ntdll, "NtReleaseKeyedEvent", [HANDLE, PVOID, ctypes.c_ubyte, ctypes.POINTER(LARGE_INTEGER)])
    nt_create_file = bind(ntdll, "NtCreateFile", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.POINTER(IO_STATUS_BLOCK), ctypes.POINTER(LARGE_INTEGER), ULONG, ULONG, ULONG, ULONG, PVOID, ULONG])
    nt_open_file = bind(ntdll, "NtOpenFile", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.POINTER(IO_STATUS_BLOCK), ULONG, ULONG])
    nt_query_attr = bind(ntdll, "NtQueryAttributesFile", [ctypes.POINTER(OBJECT_ATTRIBUTES), PVOID])
    nt_cancel_io = bind(ntdll, "NtCancelIoFile", [HANDLE, ctypes.POINTER(IO_STATUS_BLOCK)])
    nt_cancel_io_ex = bind(ntdll, "NtCancelIoFileEx", [HANDLE, ctypes.POINTER(IO_STATUS_BLOCK), ctypes.POINTER(IO_STATUS_BLOCK)])
    nt_query_ioring = bind(ntdll, "NtQueryIoRingCapabilities", [ULONG, PVOID])

    nt_open_ptok = bind(ntdll, "NtOpenProcessToken", [HANDLE, ULONG, ctypes.POINTER(HANDLE)])
    nt_open_ptok_ex = bind(ntdll, "NtOpenProcessTokenEx", [HANDLE, ULONG, ULONG, ctypes.POINTER(HANDLE)])
    nt_open_ttok = bind(ntdll, "NtOpenThreadToken", [HANDLE, ULONG, ctypes.c_ubyte, ctypes.POINTER(HANDLE)])
    nt_open_ttok_ex = bind(ntdll, "NtOpenThreadTokenEx", [HANDLE, ULONG, ctypes.c_ubyte, ULONG, ctypes.POINTER(HANDLE)])
    nt_dup_tok = bind(ntdll, "NtDuplicateToken", [HANDLE, ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.c_ubyte, ULONG, ctypes.POINTER(HANDLE)])
    nt_query_tok = bind(ntdll, "NtQueryInformationToken", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_priv_chk = bind(ntdll, "NtPrivilegeCheck", [HANDLE, ctypes.POINTER(PRIVILEGE_SET), ctypes.POINTER(ctypes.c_ubyte)])
    nt_cmp_tok = bind(ntdll, "NtCompareTokens", [HANDLE, HANDLE, ctypes.POINTER(ctypes.c_ubyte)])
    nt_cmp_sig = bind(ntdll, "NtCompareSigningLevels", [ctypes.c_ubyte, ctypes.c_ubyte])

    nt_open_proc = bind(ntdll, "NtOpenProcess", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.POINTER(CLIENT_ID)])
    nt_open_thr = bind(ntdll, "NtOpenThread", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.POINTER(CLIENT_ID)])
    nt_query_proc = bind(ntdll, "NtQueryInformationProcess", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_query_thr = bind(ntdll, "NtQueryInformationThread", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_create_job = bind(ntdll, "NtCreateJobObject", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)])
    nt_assign_job = bind(ntdll, "NtAssignProcessToJobObject", [HANDLE, HANDLE])
    nt_in_job = bind(ntdll, "NtIsProcessInJob", [HANDLE, HANDLE])
    nt_query_job = bind(ntdll, "NtQueryInformationJobObject", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_set_job = bind(ntdll, "NtSetInformationJobObject", [HANDLE, ULONG, PVOID, ULONG])
    nt_term_job = bind(ntdll, "NtTerminateJobObject", [HANDLE, NTSTATUS])
    nt_create_dbg = bind(ntdll, "NtCreateDebugObject", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG])
    nt_set_dbg = bind(ntdll, "NtSetInformationDebugObject", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])

    nt_create_port = bind(ntdll, "NtCreatePort", [ctypes.POINTER(HANDLE), ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, ULONG, ULONG])
    nt_alpc_create = bind(ntdll, "NtAlpcCreatePort", [ctypes.POINTER(HANDLE), ctypes.POINTER(OBJECT_ATTRIBUTES), PVOID])
    nt_query_port = bind(ntdll, "NtQueryInformationPort", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_alpc_qinfo = bind(ntdll, "NtAlpcQueryInformation", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_alpc_qmsg = bind(ntdll, "NtAlpcQueryInformationMessage", [HANDLE, PVOID, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_alpc_rsv = bind(ntdll, "NtAlpcCreateResourceReserve", [HANDLE, ULONG, SIZE_T, ctypes.POINTER(HANDLE)])

    nt_power_info = bind(ntdll, "NtPowerInformation", [ULONG, PVOID, ULONG, PVOID, ULONG])
    nt_create_tx = bind(ntdll, "NtCreateTransaction", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), PVOID, HANDLE, ULONG, ULONG, ULONG, ctypes.POINTER(LARGE_INTEGER), ctypes.POINTER(UNICODE_STRING)])
    nt_open_tx = bind(ntdll, "NtOpenTransaction", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), PVOID, HANDLE])
    nt_query_tx = bind(ntdll, "NtQueryInformationTransaction", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_commit_tx = bind(ntdll, "NtCommitTransaction", [HANDLE, ctypes.c_ubyte])
    nt_rollback_tx = bind(ntdll, "NtRollbackTransaction", [HANDLE, ctypes.c_ubyte])
    nt_create_tm = bind(ntdll, "NtCreateTransactionManager", [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.POINTER(UNICODE_STRING), ULONG, ULONG])
    nt_query_tm = bind(ntdll, "NtQueryInformationTransactionManager", [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])
    nt_resume_auto = bind(ntdll, "NtIsSystemResumeAutomatic", [], restype=ctypes.c_ubyte)
    nt_dev_pwr = bind(ntdll, "NtGetDevicePowerState", [HANDLE, ctypes.POINTER(ULONG)])
    nt_def_locale = bind(ntdll, "NtQueryDefaultLocale", [ctypes.c_ubyte, ctypes.POINTER(ULONG)])
    nt_def_uilang = bind(ntdll, "NtQueryDefaultUILanguage", [ctypes.POINTER(USHORT)])
    nt_inst_uilang = bind(ntdll, "NtQueryInstallUILanguage", [ctypes.POINTER(USHORT)])
    nt_query_wnf = bind(ntdll, "NtQueryWnfStateData", [PVOID, PVOID, PVOID, ctypes.POINTER(ULONG), PVOID, ctypes.POINTER(ULONG)])
    nt_trace_ctl = bind(ntdll, "NtTraceControl", [ULONG, PVOID, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)])

    # Live Windows version
    class RTL_OSVERSIONINFOW(ctypes.Structure):
        _fields_ = [
            ("dwOSVersionInfoSize", ULONG),
            ("dwMajorVersion", ULONG),
            ("dwMinorVersion", ULONG),
            ("dwBuildNumber", ULONG),
            ("dwPlatformId", ULONG),
            ("szCSDVersion", ctypes.c_wchar * 128),
        ]

    ver = RTL_OSVERSIONINFOW()
    ver.dwOSVersionInfoSize = ctypes.sizeof(ver)
    ntdll.RtlGetVersion(ctypes.byref(ver))

    cases: list[dict[str, Any]] = []

    def rec(cat: str, api: str, case: str, status: int, **extra: Any) -> None:
        row: dict[str, Any] = {
            "category": cat,
            "api": api,
            "case": case,
            "ntstatus": int(status) & 0xFFFF_FFFF,
            "ntstatus_hex": hex_status(status),
        }
        row.update(extra)
        cases.append(row)

    ret_len = ULONG(0)
    oa = make_oa()
    zero_to = LARGE_INTEGER(0)
    buf = ctypes.create_string_buffer(4096)

    # ==================== 1. Ob ====================
    rec("Ob", "NtClose", "invalid_handle", nt_close(INVALID_HANDLE))
    rec("Ob", "NtClose", "null_handle", nt_close(HANDLE(0)))
    h_ev = HANDLE(0)
    rec("Ke", "NtCreateEvent", "unnamed_notif", nt_create_ev(ctypes.byref(h_ev), EVENT_ALL_ACCESS, ctypes.byref(oa), 0, 0))
    h_dup = HANDLE(0)
    rec("Ob", "NtDuplicateObject", "invalid_src", nt_dup(CURRENT_PROCESS, INVALID_HANDLE, CURRENT_PROCESS, ctypes.byref(h_dup), 0, 0, DUPLICATE_SAME_ACCESS))
    rec("Ob", "NtDuplicateObject", "invalid_dst_proc", nt_dup(CURRENT_PROCESS, h_ev, INVALID_HANDLE, ctypes.byref(h_dup), 0, 0, DUPLICATE_SAME_ACCESS))
    rec("Ob", "NtDuplicateObject", "bad_options", nt_dup(CURRENT_PROCESS, h_ev, CURRENT_PROCESS, ctypes.byref(h_dup), 0, 0, 0x8000_0000))
    rec("Ob", "NtDuplicateObject", "same_access_ok", nt_dup(CURRENT_PROCESS, h_ev, CURRENT_PROCESS, ctypes.byref(h_dup), 0, 0, DUPLICATE_SAME_ACCESS))
    rec("Ob", "NtCompareObjects", "same_obj_eq", nt_cmp_obj(h_ev, h_dup))
    rec("Ob", "NtCompareObjects", "invalid_lhs", nt_cmp_obj(INVALID_HANDLE, h_ev))
    fl_on = OBJECT_HANDLE_FLAG_INFORMATION(0, 1)
    fl_off = OBJECT_HANDLE_FLAG_INFORMATION(0, 0)
    rec("Ob", "NtSetInformationObject", "set_protect", nt_set_obj(h_dup, 4, ctypes.byref(fl_on), 2))
    rec("Ob", "NtClose", "protected_handle", nt_close(h_dup))
    rec("Ob", "NtSetInformationObject", "bad_class", nt_set_obj(h_dup, 99, ctypes.byref(fl_on), 2))
    rec("Ob", "NtSetInformationObject", "short_buf", nt_set_obj(h_dup, 4, ctypes.byref(fl_on), 1))
    rec("Ob", "NtSetInformationObject", "clear_protect", nt_set_obj(h_dup, 4, ctypes.byref(fl_off), 2))
    h_dup2 = HANDLE(0)
    rec("Ob", "NtDuplicateObject", "close_source", nt_dup(CURRENT_PROCESS, h_dup, CURRENT_PROCESS, ctypes.byref(h_dup2), 0, 0, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE))
    if h_dup2.value:
        nt_close(h_dup2)

    rec("Ob", "NtQueryObject", "invalid_handle", nt_query_obj(INVALID_HANDLE, 0, buf, 56, ctypes.byref(ret_len)))
    rec("Ob", "NtQueryObject", "basic_exact_56", nt_query_obj(h_ev, 0, buf, 56, ctypes.byref(ret_len)), ret=ret_len.value)
    rec("Ob", "NtQueryObject", "basic_short_4", nt_query_obj(h_ev, 0, buf, 4, ctypes.byref(ret_len)))
    rec("Ob", "NtQueryObject", "name_info_256", nt_query_obj(h_ev, 1, buf, 256, ctypes.byref(ret_len)), ret=ret_len.value)
    rec("Ob", "NtQueryObject", "type_info_256", nt_query_obj(h_ev, 2, buf, 256, ctypes.byref(ret_len)), ret=ret_len.value)
    rec("Ob", "NtQueryObject", "handle_flag_2", nt_query_obj(h_ev, 4, buf, 2, ctypes.byref(ret_len)))
    rec("Ob", "NtQueryObject", "invalid_class", nt_query_obj(h_ev, 99, buf, 256, ctypes.byref(ret_len)))

    h_dir = HANDLE(0)
    rec("Ob", "NtCreateDirectoryObject", "unnamed", nt_create_dir(ctypes.byref(h_dir), DIRECTORY_ALL_ACCESS, ctypes.byref(oa)))
    if h_dir.value:
        ctx_idx = ULONG(0)
        rec("Ob", "NtQueryDirectoryObject", "empty_dir", nt_query_dir(h_dir, buf, 256, 1, 1, ctypes.byref(ctx_idx), ctypes.byref(ret_len)))
        sname, _sb = make_us("DiffLink")
        tname, _tb = make_us(r"\??")
        soa = make_oa(sname, root=h_dir, attributes=OBJ_CASE_INSENSITIVE)
        h_sym = HANDLE(0)
        rec("Ob", "NtCreateSymbolicLinkObject", "relative_ok", nt_create_sym(ctypes.byref(h_sym), SYMBOLIC_LINK_ALL_ACCESS, ctypes.byref(soa), ctypes.byref(tname)))
        if h_sym.value:
            out_sbuf = ctypes.create_unicode_buffer(128)
            out_us = UNICODE_STRING(0, 256, ctypes.cast(out_sbuf, ctypes.c_wchar_p))
            rec("Ob", "NtQuerySymbolicLinkObject", "valid", nt_query_sym(h_sym, ctypes.byref(out_us), ctypes.byref(ret_len)), len=out_us.Length)
            h_sym2 = HANDLE(0)
            rec("Ob", "NtOpenSymbolicLinkObject", "relative_ok", nt_open_sym(ctypes.byref(h_sym2), 1, ctypes.byref(soa)))
            if h_sym2.value:
                nt_close(h_sym2)
            rec("Ob", "NtMakeTemporaryObject", "valid", nt_make_temp(h_sym))
            rec("Ob", "NtMakePermanentObject", "no_priv_or_ok", nt_make_perm(h_sym))
            rec("Ob", "NtCompareObjects", "diff_types", nt_cmp_obj(h_ev, h_sym))
            nt_close(h_sym)
        nt_close(h_dir)
    if nt_create_dir_ex:
        h_dex = HANDLE(0)
        rec("Ob", "NtCreateDirectoryObjectEx", "unnamed", nt_create_dir_ex(ctypes.byref(h_dex), DIRECTORY_ALL_ACCESS, ctypes.byref(oa), HANDLE(0), 0))
        if h_dex.value:
            nt_close(h_dex)
    miss_n, _mnb = make_us(r"\BaseNamedObjects\ProjectNorthNoSuchDir_XYZ")
    miss_oa = make_oa(miss_n, attributes=OBJ_CASE_INSENSITIVE)
    h_tmp = HANDLE(0)
    rec("Ob", "NtOpenDirectoryObject", "missing", nt_open_dir(ctypes.byref(h_tmp), 1, ctypes.byref(miss_oa)))
    bno_n, _bnob = make_us(r"\BaseNamedObjects")
    bno_oa = make_oa(bno_n, attributes=OBJ_CASE_INSENSITIVE)
    rec("Ob", "NtOpenDirectoryObject", "base_named_objects", nt_open_dir(ctypes.byref(h_tmp), 1, ctypes.byref(bno_oa)))
    if h_tmp.value:
        nt_close(h_tmp)

    # ==================== 2. Ke / Ex ====================
    prev = ctypes.c_int32(-1)
    rec("Ke", "NtOpenEvent", "missing", nt_open_ev(ctypes.byref(h_tmp), EVENT_ALL_ACCESS, ctypes.byref(miss_oa)))
    rec("Ke", "NtSetEvent", "valid", nt_set_ev(h_ev, ctypes.byref(prev)), prev=prev.value)
    rec("Ke", "NtSetEvent", "invalid_handle", nt_set_ev(INVALID_HANDLE, ctypes.byref(prev)))
    rec("Ke", "NtQueryEvent", "basic_ok", nt_query_ev(h_ev, 0, buf, 8, ctypes.byref(ret_len)))
    rec("Ke", "NtQueryEvent", "short_buf", nt_query_ev(h_ev, 0, buf, 4, ctypes.byref(ret_len)))
    rec("Ke", "NtQueryEvent", "invalid_class", nt_query_ev(h_ev, 99, buf, 8, ctypes.byref(ret_len)))
    rec("Ke", "NtQueryEvent", "invalid_handle", nt_query_ev(INVALID_HANDLE, 0, buf, 8, ctypes.byref(ret_len)))
    rec("Ke", "NtWaitForSingleObject", "signaled_zero_to", nt_wait_single(h_ev, 0, ctypes.byref(zero_to)))
    rec("Ke", "NtResetEvent", "valid", nt_reset_ev(h_ev, ctypes.byref(prev)), prev=prev.value)
    rec("Ke", "NtWaitForSingleObject", "unsignaled_zero_to", nt_wait_single(h_ev, 0, ctypes.byref(zero_to)))
    rec("Ke", "NtClearEvent", "valid", nt_clear_ev(h_ev))
    rec("Ke", "NtPulseEvent", "valid", nt_pulse_ev(h_ev, ctypes.byref(prev)))
    rec("Ke", "NtResetEvent", "invalid_handle", nt_reset_ev(INVALID_HANDLE, ctypes.byref(prev)))
    rec("Ke", "NtClearEvent", "invalid_handle", nt_clear_ev(INVALID_HANDLE))
    rec("Ke", "NtPulseEvent", "invalid_handle", nt_pulse_ev(INVALID_HANDLE, ctypes.byref(prev)))
    rec("Ke", "NtWaitForSingleObject", "invalid_handle", nt_wait_single(INVALID_HANDLE, 0, ctypes.byref(zero_to)))
    h_arr = (HANDLE * 1)(h_ev)
    rec("Ke", "NtWaitForMultipleObjects", "count_0", nt_wait_multi(0, h_arr, 1, 0, ctypes.byref(zero_to)))
    rec("Ke", "NtWaitForMultipleObjects", "count_65", nt_wait_multi(65, h_arr, 1, 0, ctypes.byref(zero_to)))
    rec("Ke", "NtSignalAndWaitForSingleObject", "invalid_handles", nt_sig_wait(INVALID_HANDLE, INVALID_HANDLE, 0, ctypes.byref(zero_to)))
    nt_close(h_ev)

    h_sem = HANDLE(0)
    rec("Ke", "NtCreateSemaphore", "bad_init_gt_max", nt_create_sem(ctypes.byref(h_sem), SEMAPHORE_ALL_ACCESS, ctypes.byref(oa), 3, 2))
    rec("Ke", "NtCreateSemaphore", "bad_max_0", nt_create_sem(ctypes.byref(h_sem), SEMAPHORE_ALL_ACCESS, ctypes.byref(oa), 0, 0))
    rec("Ke", "NtCreateSemaphore", "valid_1_of_2", nt_create_sem(ctypes.byref(h_sem), SEMAPHORE_ALL_ACCESS, ctypes.byref(oa), 1, 2))
    rec("Ke", "NtOpenSemaphore", "missing", nt_open_sem(ctypes.byref(h_tmp), SEMAPHORE_ALL_ACCESS, ctypes.byref(miss_oa)))
    if h_sem.value:
        rec("Ke", "NtReleaseSemaphore", "count_0", nt_rel_sem(h_sem, 0, ctypes.byref(prev)))
        rec("Ke", "NtReleaseSemaphore", "count_neg", nt_rel_sem(h_sem, -1, ctypes.byref(prev)))
        rec("Ke", "NtReleaseSemaphore", "ok", nt_rel_sem(h_sem, 1, ctypes.byref(prev)))
        rec("Ke", "NtReleaseSemaphore", "limit_exceeded", nt_rel_sem(h_sem, 1, ctypes.byref(prev)))
        rec("Ke", "NtQuerySemaphore", "basic_ok", nt_query_sem(h_sem, 0, buf, 8, ctypes.byref(ret_len)))
        rec("Ke", "NtQuerySemaphore", "short_buf", nt_query_sem(h_sem, 0, buf, 4, ctypes.byref(ret_len)))
        rec("Ke", "NtQuerySemaphore", "invalid_class", nt_query_sem(h_sem, 99, buf, 8, ctypes.byref(ret_len)))
        nt_close(h_sem)

    h_mut = HANDLE(0)
    rec("Ke", "NtCreateMutant", "unnamed_unowned", nt_create_mut(ctypes.byref(h_mut), MUTANT_ALL_ACCESS, ctypes.byref(oa), 0))
    rec("Ke", "NtOpenMutant", "missing", nt_open_mut(ctypes.byref(h_tmp), MUTANT_ALL_ACCESS, ctypes.byref(miss_oa)))
    if h_mut.value:
        rec("Ke", "NtReleaseMutant", "not_owned", nt_rel_mut(h_mut, ctypes.byref(prev)))
        rec("Ke", "NtQueryMutant", "basic_ok", nt_query_mut(h_mut, 0, buf, 8, ctypes.byref(ret_len)))
        rec("Ke", "NtQueryMutant", "short_buf", nt_query_mut(h_mut, 0, buf, 4, ctypes.byref(ret_len)))
        rec("Ke", "NtQueryMutant", "invalid_class", nt_query_mut(h_mut, 99, buf, 8, ctypes.byref(ret_len)))
        nt_close(h_mut)
    h_mut2 = HANDLE(0)
    rec("Ke", "NtCreateMutant", "unnamed_owned", nt_create_mut(ctypes.byref(h_mut2), MUTANT_ALL_ACCESS, ctypes.byref(oa), 1))
    if h_mut2.value:
        rec("Ke", "NtReleaseMutant", "owned_ok", nt_rel_mut(h_mut2, ctypes.byref(prev)))
        nt_close(h_mut2)

    h_tmr = HANDLE(0)
    rec("Ke", "NtCreateTimer", "notif_ok", nt_create_tmr(ctypes.byref(h_tmr), TIMER_ALL_ACCESS, ctypes.byref(oa), 0))
    rec("Ke", "NtOpenTimer", "missing", nt_open_tmr(ctypes.byref(h_tmp), TIMER_ALL_ACCESS, ctypes.byref(miss_oa)))
    if h_tmr.value:
        due = LARGE_INTEGER(-10_000_000)
        cst = ctypes.c_ubyte(0)
        rec("Ke", "NtSetTimer", "relative_ok", nt_set_tmr(h_tmr, ctypes.byref(due), None, None, 0, 0, ctypes.byref(cst)))
        rec("Ke", "NtQueryTimer", "basic_ok", nt_query_tmr(h_tmr, 0, buf, 16, ctypes.byref(ret_len)))
        rec("Ke", "NtQueryTimer", "short_buf", nt_query_tmr(h_tmr, 0, buf, 4, ctypes.byref(ret_len)))
        rec("Ke", "NtQueryTimer", "invalid_class", nt_query_tmr(h_tmr, 99, buf, 16, ctypes.byref(ret_len)))
        rec("Ke", "NtCancelTimer", "armed_ok", nt_cancel_tmr(h_tmr, ctypes.byref(cst)))
        nt_close(h_tmr)
    if nt_create_tmr2:
        h_tmr2 = HANDLE(0)
        rec("Ke", "NtCreateTimer2", "ok", nt_create_tmr2(ctypes.byref(h_tmr2), None, None, 0, TIMER_ALL_ACCESS))
        if h_tmr2.value:
            nt_close(h_tmr2)

    atom_id = USHORT(0)
    atom_s = "ProjectNorthOracleAtom"
    rec("Ex", "NtAddAtom", "valid", nt_add_atom(atom_s, len(atom_s) * 2, ctypes.byref(atom_id)))
    if atom_id.value:
        found = USHORT(0)
        rec("Ex", "NtFindAtom", "found", nt_find_atom(atom_s, len(atom_s) * 2, ctypes.byref(found)))
        rec("Ex", "NtQueryInformationAtom", "basic_ok", nt_query_atom(atom_id.value, 0, buf, 128, ctypes.byref(ret_len)))
        rec("Ex", "NtQueryInformationAtom", "invalid_class", nt_query_atom(atom_id.value, 99, buf, 128, ctypes.byref(ret_len)))
        rec("Ex", "NtDeleteAtom", "valid", nt_del_atom(atom_id.value))
    rec("Ex", "NtFindAtom", "missing", nt_find_atom("NoSuchNorthAtomXYZ", 36, ctypes.byref(atom_id)))

    max_r, min_r, cur_r = ULONG(0), ULONG(0), ULONG(0)
    rec("Ex", "NtQueryTimerResolution", "valid", nt_query_tmr_res(ctypes.byref(max_r), ctypes.byref(min_r), ctypes.byref(cur_r)))
    rec("Ke", "NtYieldExecution", "call", nt_yield())
    rec("Ke", "NtTestAlert", "unalerted", nt_test_alert())
    rec("Ke", "NtAlertThread", "invalid_handle", nt_alert_thr(INVALID_HANDLE))
    luid = LUID()
    rec("Ex", "NtAllocateLocallyUniqueId", "valid", nt_alloc_luid(ctypes.byref(luid)))
    tval = LONGLONG(0)
    rec("Ex", "NtQuerySystemTime", "valid", nt_query_time(ctypes.byref(tval)))
    pc, pf = LONGLONG(0), LONGLONG(0)
    rec("Ex", "NtQueryPerformanceCounter", "valid", nt_query_pc(ctypes.byref(pc), ctypes.byref(pf)))
    if nt_query_aux_freq:
        af = LONGLONG(0)
        rec("Ex", "NtQueryAuxiliaryCounterFrequency", "valid", nt_query_aux_freq(ctypes.byref(af)))
    rec("Ke", "NtGetCurrentProcessorNumber", "call", 0, cpu=nt_cur_cpu())
    for cls, blen, label in [
        (0, 64, "basic_64"), (0, 8, "basic_short"), (1, 12, "proc_12"), (2, 128, "perf_128"),
        (3, 48, "tod_48"), (5, 4096, "process_4096"), (8, 4096, "proc_perf_4096"),
        (21, 128, "file_cache_128"), (35, 2, "kdbg_2"), (50, 16, "reg_quota_16"),
        (103, 8, "code_integ_8"), (999, 64, "invalid_999"),
    ]:
        rec("Ex", "NtQuerySystemInformation", label, nt_query_sysinfo(cls, buf, blen, ctypes.byref(ret_len)), ret=ret_len.value)
    if nt_query_sysinfo_ex:
        rec("Ex", "NtQuerySystemInformationEx", "invalid_class", nt_query_sysinfo_ex(999, None, 0, buf, 64, ctypes.byref(ret_len)))
    rec("Ex", "NtQueryDebugFilterState", "call", nt_query_dbg_flt(0, 0))
    resp = ULONG(0)
    rec("Ex", "NtRaiseHardError", "bad_response_opt", nt_raise_hard_err(0, 0, 0, None, 99, ctypes.byref(resp)))
    if nt_create_ep:
        rec("Ke", "NtCreateEventPair", "retired_or_ok", nt_create_ep(ctypes.byref(h_tmp), EVENT_ALL_ACCESS, ctypes.byref(oa)))
        if h_tmp.value:
            nt_close(h_tmp)
    if nt_open_ep:
        rec("Ke", "NtOpenEventPair", "missing_or_retired", nt_open_ep(ctypes.byref(h_tmp), EVENT_ALL_ACCESS, ctypes.byref(miss_oa)))

    # ==================== 3. Mm ====================
    base = PVOID(0)
    reg = SIZE_T(4096)
    rec("Mm", "NtAllocateVirtualMemory", "bad_zero_bits", nt_alloc_vm(CURRENT_PROCESS, ctypes.byref(base), 64, ctypes.byref(reg), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))
    reg = SIZE_T(4096)
    rec("Mm", "NtAllocateVirtualMemory", "bad_protect", nt_alloc_vm(CURRENT_PROCESS, ctypes.byref(base), 0, ctypes.byref(reg), MEM_RESERVE | MEM_COMMIT, 0xFFFF))
    reg = SIZE_T(0)
    rec("Mm", "NtAllocateVirtualMemory", "zero_size", nt_alloc_vm(CURRENT_PROCESS, ctypes.byref(base), 0, ctypes.byref(reg), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))
    base = PVOID(0)
    reg = SIZE_T(4096)
    rec("Mm", "NtAllocateVirtualMemory", "ok_4k_rw", nt_alloc_vm(CURRENT_PROCESS, ctypes.byref(base), 0, ctypes.byref(reg), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))
    if base.value:
        mbi = MEMORY_BASIC_INFORMATION()
        mret = SIZE_T(0)
        rec("Mm", "NtQueryVirtualMemory", "basic_ok", nt_query_vm(CURRENT_PROCESS, base, 0, ctypes.byref(mbi), 48, ctypes.byref(mret)))
        rec("Mm", "NtQueryVirtualMemory", "short_8", nt_query_vm(CURRENT_PROCESS, base, 0, ctypes.byref(mbi), 8, ctypes.byref(mret)))
        rec("Mm", "NtQueryVirtualMemory", "invalid_class", nt_query_vm(CURRENT_PROCESS, base, 99, ctypes.byref(mbi), 48, ctypes.byref(mret)))
        rec("Mm", "NtQueryVirtualMemory", "bad_addr", nt_query_vm(CURRENT_PROCESS, PVOID(0xFFFF_FFFF_0000_0000), 0, ctypes.byref(mbi), 48, ctypes.byref(mret)))
        old_p = ULONG(0)
        pbase = PVOID(base.value)
        psz = SIZE_T(4096)
        rec("Mm", "NtProtectVirtualMemory", "bad_protect", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(pbase), ctypes.byref(psz), 0xFFFF, ctypes.byref(old_p)))
        rec("Mm", "NtProtectVirtualMemory", "rw_to_ro", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(pbase), ctypes.byref(psz), PAGE_READONLY, ctypes.byref(old_p)))
        pbase = PVOID(base.value); psz = SIZE_T(4096)
        rec("Mm", "NtLockVirtualMemory", "process_lock", nt_lock_vm(CURRENT_PROCESS, ctypes.byref(pbase), ctypes.byref(psz), 1))
        pbase = PVOID(base.value); psz = SIZE_T(4096)
        rec("Mm", "NtUnlockVirtualMemory", "process_unlock", nt_unlock_vm(CURRENT_PROCESS, ctypes.byref(pbase), ctypes.byref(psz), 1))
        iosb = IO_STATUS_BLOCK()
        pbase = PVOID(base.value); psz = SIZE_T(4096)
        rec("Mm", "NtFlushVirtualMemory", "ok", nt_flush_vm(CURRENT_PROCESS, ctypes.byref(pbase), ctypes.byref(psz), ctypes.byref(iosb)))
        pbase = PVOID(base.value); psz = SIZE_T(0)
        rec("Mm", "NtFreeVirtualMemory", "bad_type", nt_free_vm(CURRENT_PROCESS, ctypes.byref(pbase), ctypes.byref(psz), 0))
        pbase = PVOID(base.value); psz = SIZE_T(0)
        rec("Mm", "NtFreeVirtualMemory", "release_ok", nt_free_vm(CURRENT_PROCESS, ctypes.byref(pbase), ctypes.byref(psz), MEM_RELEASE))

    sec_sz = LARGE_INTEGER(4096)
    h_sec = HANDLE(0)
    rec("Mm", "NtCreateSection", "bad_protect", nt_create_sec(ctypes.byref(h_sec), SECTION_ALL_ACCESS, ctypes.byref(oa), ctypes.byref(sec_sz), 0xFFFF, SEC_COMMIT, HANDLE(0)))
    zero_sz = LARGE_INTEGER(0)
    rec("Mm", "NtCreateSection", "zero_size", nt_create_sec(ctypes.byref(h_sec), SECTION_ALL_ACCESS, ctypes.byref(oa), ctypes.byref(zero_sz), PAGE_READWRITE, SEC_COMMIT, HANDLE(0)))
    rec("Mm", "NtCreateSection", "ok_4k_rw", nt_create_sec(ctypes.byref(h_sec), SECTION_ALL_ACCESS, ctypes.byref(oa), ctypes.byref(sec_sz), PAGE_READWRITE, SEC_COMMIT, HANDLE(0)))
    rec("Mm", "NtOpenSection", "missing", nt_open_sec(ctypes.byref(h_tmp), SECTION_ALL_ACCESS, ctypes.byref(miss_oa)))
    if h_sec.value:
        sret = SIZE_T(0)
        rec("Mm", "NtQuerySection", "basic_ok", nt_query_sec(h_sec, 0, buf, 24, ctypes.byref(sret)))
        rec("Mm", "NtQuerySection", "short_8", nt_query_sec(h_sec, 0, buf, 8, ctypes.byref(sret)))
        rec("Mm", "NtQuerySection", "invalid_class", nt_query_sec(h_sec, 99, buf, 24, ctypes.byref(sret)))
        nt_close(h_sec)
    rec("Mm", "NtMapViewOfSection", "invalid_handle", nt_map_view(INVALID_HANDLE, CURRENT_PROCESS, ctypes.byref(base), 0, 0, None, ctypes.byref(reg), 2, 0, PAGE_READWRITE))
    rec("Mm", "NtUnmapViewOfSection", "invalid_addr", nt_unmap_view(CURRENT_PROCESS, PVOID(0x1000)))
    rec("Mm", "NtAreMappedFilesTheSame", "null_addrs", nt_same_map(None, None))

    # ==================== 4. Cm ====================
    cu_path = UNICODE_STRING()
    if rtl_cu_path(ctypes.byref(cu_path)) == 0:
        try:
            cu_str = ctypes.wstring_at(cu_path.Buffer, cu_path.Length // 2)
            p_path = cu_str + r"\Software\ProjectNorthDiffProbe"
            kn, _kb = make_us(p_path)
            koa = make_oa(kn, attributes=OBJ_CASE_INSENSITIVE)
            h_key = HANDLE(0)
            disp = ULONG(0)
            rec("Cm", "NtCreateKey", "hkcu_probe", nt_create_key(ctypes.byref(h_key), KEY_ALL_ACCESS, ctypes.byref(koa), 0, None, 0, ctypes.byref(disp)), disp=disp.value)
            rec("Cm", "NtOpenKey", "missing", nt_open_key(ctypes.byref(h_tmp), KEY_ALL_ACCESS, ctypes.byref(miss_oa)))
            if nt_open_key_ex:
                rec("Cm", "NtOpenKeyEx", "missing", nt_open_key_ex(ctypes.byref(h_tmp), KEY_ALL_ACCESS, ctypes.byref(miss_oa), 0))
            if h_key.value:
                try:
                    vn, _vb = make_us("ProbeDword")
                    dv = ULONG(0x1234_5678)
                    rec("Cm", "NtSetValueKey", "dword_ok", nt_set_val(h_key, ctypes.byref(vn), 0, 4, ctypes.byref(dv), 4))
                    for vcls in (0, 1, 2, 3):
                        rec("Cm", "NtQueryValueKey", f"class_{vcls}_ok", nt_query_val(h_key, ctypes.byref(vn), vcls, buf, 128, ctypes.byref(ret_len)))
                    mn, _mb = make_us("NoSuchVal")
                    rec("Cm", "NtQueryValueKey", "missing", nt_query_val(h_key, ctypes.byref(mn), 1, buf, 128, ctypes.byref(ret_len)))
                    rec("Cm", "NtQueryValueKey", "short_buf", nt_query_val(h_key, ctypes.byref(vn), 1, buf, 4, ctypes.byref(ret_len)))
                    rec("Cm", "NtEnumerateKey", "oob_0", nt_enum_key(h_key, 0, 0, buf, 128, ctypes.byref(ret_len)))
                    rec("Cm", "NtEnumerateValueKey", "index_0_ok", nt_enum_val(h_key, 0, 0, buf, 128, ctypes.byref(ret_len)))
                    rec("Cm", "NtEnumerateValueKey", "oob_1", nt_enum_val(h_key, 1, 0, buf, 128, ctypes.byref(ret_len)))
                    for kcls in (0, 1, 2):
                        rec("Cm", "NtQueryKey", f"class_{kcls}_ok", nt_query_key(h_key, kcls, buf, 128, ctypes.byref(ret_len)))
                    rec("Cm", "NtQueryKey", "invalid_class", nt_query_key(h_key, 99, buf, 128, ctypes.byref(ret_len)))
                    rec("Cm", "NtQueryKey", "short_buf", nt_query_key(h_key, 0, buf, 4, ctypes.byref(ret_len)))
                    rec("Cm", "NtFlushKey", "ok", nt_flush_key(h_key))
                    rec("Cm", "NtDeleteValueKey", "missing", nt_del_val(h_key, ctypes.byref(mn)))
                    rec("Cm", "NtDeleteValueKey", "ok", nt_del_val(h_key, ctypes.byref(vn)))
                    rec("Cm", "NtDeleteKey", "ok", nt_del_key(h_key))
                finally:
                    nt_close(h_key)
            rn_us, _rnb = make_us("NewName")
            rec("Cm", "NtRenameKey", "invalid_handle", nt_rename_key(INVALID_HANDLE, ctypes.byref(rn_us)))
            if nt_lock_key:
                rec("Cm", "NtLockRegistryKey", "invalid_handle", nt_lock_key(INVALID_HANDLE))
            rec("Cm", "NtCompactKeys", "null_array_nonzero", nt_compact_keys(1, None))
        finally:
            rtl_free_us(ctypes.byref(cu_path))

    # ==================== 5. Io ====================
    h_cp = HANDLE(0)
    rec("Io", "NtCreateIoCompletion", "ok", nt_create_iocp(ctypes.byref(h_cp), IO_COMPLETION_ALL_ACCESS, ctypes.byref(oa), 1))
    rec("Io", "NtOpenIoCompletion", "missing", nt_open_iocp(ctypes.byref(h_tmp), IO_COMPLETION_ALL_ACCESS, ctypes.byref(miss_oa)))
    if h_cp.value:
        rec("Io", "NtSetIoCompletion", "ok", nt_set_iocp(h_cp, PVOID(0x1111), PVOID(0x2222), 0, 99))
        rec("Io", "NtQueryIoCompletion", "depth_ok", nt_query_iocp(h_cp, 0, buf, 4, ctypes.byref(ret_len)))
        rec("Io", "NtQueryIoCompletion", "short_buf", nt_query_iocp(h_cp, 0, buf, 2, ctypes.byref(ret_len)))
        rec("Io", "NtQueryIoCompletion", "invalid_class", nt_query_iocp(h_cp, 99, buf, 4, ctypes.byref(ret_len)))
        ok_k, ok_c = PVOID(0), PVOID(0)
        iosb = IO_STATUS_BLOCK()
        rec("Io", "NtRemoveIoCompletion", "ok", nt_rem_iocp(h_cp, ctypes.byref(ok_k), ctypes.byref(ok_c), ctypes.byref(iosb), ctypes.byref(zero_to)))
        rec("Io", "NtRemoveIoCompletion", "timeout", nt_rem_iocp(h_cp, ctypes.byref(ok_k), ctypes.byref(ok_c), ctypes.byref(iosb), ctypes.byref(zero_to)))
        nt_close(h_cp)
    h_ke = HANDLE(0)
    rec("Io", "NtCreateKeyedEvent", "ok", nt_create_ke(ctypes.byref(h_ke), EVENT_ALL_ACCESS, ctypes.byref(oa), 0))
    rec("Io", "NtOpenKeyedEvent", "missing", nt_open_ke(ctypes.byref(h_tmp), EVENT_ALL_ACCESS, ctypes.byref(miss_oa)))
    rec("Io", "NtWaitForKeyedEvent", "invalid_handle", nt_wait_ke(INVALID_HANDLE, PVOID(0x100), 0, ctypes.byref(zero_to)))
    rec("Io", "NtReleaseKeyedEvent", "invalid_handle", nt_rel_ke(INVALID_HANDLE, PVOID(0x100), 0, ctypes.byref(zero_to)))
    if h_ke.value:
        nt_close(h_ke)
    iosb = IO_STATUS_BLOCK()
    bad_fn, _bfb = make_us(r"\??\C:\__ProjectNorthNoSuchDir__\file.bin")
    bad_foa = make_oa(bad_fn, attributes=OBJ_CASE_INSENSITIVE)
    rec("Io", "NtCreateFile", "bad_path", nt_create_file(ctypes.byref(h_tmp), 0x8000_0000, ctypes.byref(bad_foa), ctypes.byref(iosb), None, 0, 1, 1, 0, None, 0))
    rec("Io", "NtOpenFile", "bad_path", nt_open_file(ctypes.byref(h_tmp), 0x8000_0000, ctypes.byref(bad_foa), ctypes.byref(iosb), 1, 0))
    rec("Io", "NtQueryAttributesFile", "missing", nt_query_attr(ctypes.byref(bad_foa), buf))
    rec("Io", "NtCancelIoFile", "invalid_handle", nt_cancel_io(INVALID_HANDLE, ctypes.byref(iosb)))
    rec("Io", "NtCancelIoFileEx", "invalid_handle", nt_cancel_io_ex(INVALID_HANDLE, None, ctypes.byref(iosb)))
    if nt_query_ioring:
        rec("Io", "NtQueryIoRingCapabilities", "valid_256", nt_query_ioring(256, buf))
        rec("Io", "NtQueryIoRingCapabilities", "short_4", nt_query_ioring(4, buf))

    # ==================== 6. Se ====================
    h_tok = HANDLE(0)
    rec("Se", "NtOpenProcessToken", "ok", nt_open_ptok(CURRENT_PROCESS, TOKEN_QUERY | TOKEN_DUPLICATE, ctypes.byref(h_tok)))
    h_tok_ex = HANDLE(0)
    rec("Se", "NtOpenProcessTokenEx", "ok", nt_open_ptok_ex(CURRENT_PROCESS, TOKEN_QUERY, 0, ctypes.byref(h_tok_ex)))
    if h_tok_ex.value:
        nt_close(h_tok_ex)
    rec("Se", "NtOpenThreadToken", "no_token", nt_open_ttok(CURRENT_THREAD, TOKEN_QUERY, 1, ctypes.byref(h_tmp)))
    rec("Se", "NtOpenThreadTokenEx", "no_token", nt_open_ttok_ex(CURRENT_THREAD, TOKEN_QUERY, 1, 0, ctypes.byref(h_tmp)))
    if h_tok.value:
        h_dtok = HANDLE(0)
        sqos = SECURITY_QUALITY_OF_SERVICE(ctypes.sizeof(SECURITY_QUALITY_OF_SERVICE), 2, 0, 0)
        doa = make_oa()
        doa.SecurityQualityOfService = ctypes.cast(ctypes.pointer(sqos), PVOID)
        rec("Se", "NtDuplicateToken", "impersonation_ok", nt_dup_tok(h_tok, TOKEN_QUERY, ctypes.byref(doa), 0, 2, ctypes.byref(h_dtok)))
        if h_dtok.value:
            nt_close(h_dtok)
        bad_sqos = SECURITY_QUALITY_OF_SERVICE(ctypes.sizeof(SECURITY_QUALITY_OF_SERVICE), 99, 0, 0)
        doa.SecurityQualityOfService = ctypes.cast(ctypes.pointer(bad_sqos), PVOID)
        rec("Se", "NtDuplicateToken", "bad_level", nt_dup_tok(h_tok, TOKEN_QUERY, ctypes.byref(doa), 0, 2, ctypes.byref(h_dtok)))
        for tcls in (1, 2, 3, 4, 6, 8, 9, 10, 12, 18, 20, 999):
            rec("Se", "NtQueryInformationToken", f"class_{tcls}", nt_query_tok(h_tok, tcls, buf, 4096, ctypes.byref(ret_len)))
        rec("Se", "NtQueryInformationToken", "user_short_4", nt_query_tok(h_tok, 1, buf, 4, ctypes.byref(ret_len)))
        ps = PRIVILEGE_SET()
        ps.PrivilegeCount = 1; ps.Control = 1; ps.Privilege[0].Luid = LUID(7, 0); ps.Privilege[0].Attributes = 0
        pres = ctypes.c_ubyte(0)
        rec("Se", "NtPrivilegeCheck", "se_tcb", nt_priv_chk(h_tok, ctypes.byref(ps), ctypes.byref(pres)))
        eq = ctypes.c_ubyte(0)
        rec("Se", "NtCompareTokens", "invalid_handle", nt_cmp_tok(INVALID_HANDLE, h_tok, ctypes.byref(eq)))
        rec("Se", "NtCompareTokens", "same_token", nt_cmp_tok(h_tok, h_tok, ctypes.byref(eq)))
        nt_close(h_tok)
    if nt_cmp_sig:
        rec("Se", "NtCompareSigningLevels", "equal_8", nt_cmp_sig(8, 8))
        rec("Se", "NtCompareSigningLevels", "lt_4_8", nt_cmp_sig(4, 8))

    # ==================== 7. Ps / Job / Dbg ====================
    rec("Ps", "NtOpenProcess", "null_mix", nt_open_proc(ctypes.byref(h_tmp), PROCESS_QUERY_LIMITED_INFORMATION, ctypes.byref(oa), None))
    bad_cid = CLIENT_ID(HANDLE(0xFFFF_FFF0), HANDLE(0))
    rec("Ps", "NtOpenProcess", "bad_cid", nt_open_proc(ctypes.byref(h_tmp), PROCESS_QUERY_LIMITED_INFORMATION, ctypes.byref(oa), ctypes.byref(bad_cid)))
    rec("Ps", "NtOpenThread", "null_mix", nt_open_thr(ctypes.byref(h_tmp), THREAD_QUERY_LIMITED_INFORMATION, ctypes.byref(oa), None))
    bad_tid = CLIENT_ID(HANDLE(0), HANDLE(0xFFFF_FFF0))
    rec("Ps", "NtOpenThread", "bad_cid", nt_open_thr(ctypes.byref(h_tmp), THREAD_QUERY_LIMITED_INFORMATION, ctypes.byref(oa), ctypes.byref(bad_tid)))
    for pcls in (0, 1, 2, 3, 4, 7, 18, 20, 21, 22, 24, 26, 27, 33, 34, 37, 39, 43, 999):
        rec("Ps", "NtQueryInformationProcess", f"class_{pcls}", nt_query_proc(CURRENT_PROCESS, pcls, buf, 256, ctypes.byref(ret_len)))
    rec("Ps", "NtQueryInformationProcess", "basic_short_8", nt_query_proc(CURRENT_PROCESS, 0, buf, 8, ctypes.byref(ret_len)))
    for tcls in (0, 1, 9, 12, 17, 20, 23, 24, 38, 999):
        rec("Ps", "NtQueryInformationThread", f"class_{tcls}", nt_query_thr(CURRENT_THREAD, tcls, buf, 256, ctypes.byref(ret_len)))
    rec("Ps", "NtQueryInformationThread", "basic_short_8", nt_query_thr(CURRENT_THREAD, 0, buf, 8, ctypes.byref(ret_len)))

    h_job = HANDLE(0)
    rec("Job", "NtCreateJobObject", "unnamed", nt_create_job(ctypes.byref(h_job), JOB_OBJECT_ALL_ACCESS, ctypes.byref(oa)))
    if h_job.value:
        rec("Job", "NtIsProcessInJob", "not_member", nt_in_job(CURRENT_PROCESS, h_job))
        rec("Job", "NtQueryInformationJobObject", "basic_acct_48", nt_query_job(h_job, 1, buf, 48, ctypes.byref(ret_len)))
        rec("Job", "NtQueryInformationJobObject", "invalid_class", nt_query_job(h_job, 99, buf, 48, ctypes.byref(ret_len)))
        rec("Job", "NtSetInformationJobObject", "invalid_class", nt_set_job(h_job, 99, buf, 48))
        rec("Job", "NtTerminateJobObject", "empty_ok", nt_term_job(h_job, 0))
        nt_close(h_job)
    h_dbg = HANDLE(0)
    rec("Dbg", "NtCreateDebugObject", "ok", nt_create_dbg(ctypes.byref(h_dbg), DEBUG_ALL_ACCESS, ctypes.byref(oa), 0))
    if h_dbg.value:
        rec("Dbg", "NtSetInformationDebugObject", "invalid_class", nt_set_dbg(h_dbg, 99, buf, 4, ctypes.byref(ret_len)))
        nt_close(h_dbg)

    # ==================== 8. Alpc / Lpc ====================
    rec("Alpc", "NtCreatePort", "bad_oa_null", nt_create_port(ctypes.byref(h_tmp), None, 256, 256, 0))
    if nt_alpc_create:
        h_alpc = HANDLE(0)
        rec("Alpc", "NtAlpcCreatePort", "unnamed_ok", nt_alpc_create(ctypes.byref(h_alpc), ctypes.byref(oa), None))
        if h_alpc.value:
            rec("Alpc", "NtAlpcQueryInformation", "invalid_class", nt_alpc_qinfo(h_alpc, 99, buf, 64, ctypes.byref(ret_len)))
            nt_close(h_alpc)
    rec("Alpc", "NtQueryInformationPort", "invalid_handle", nt_query_port(INVALID_HANDLE, 0, buf, 64, ctypes.byref(ret_len)))
    if nt_alpc_qinfo:
        rec("Alpc", "NtAlpcQueryInformation", "invalid_handle", nt_alpc_qinfo(INVALID_HANDLE, 0, buf, 64, ctypes.byref(ret_len)))
    if nt_alpc_qmsg:
        rec("Alpc", "NtAlpcQueryInformationMessage", "invalid_handle", nt_alpc_qmsg(INVALID_HANDLE, buf, 0, buf, 64, ctypes.byref(ret_len)))
    if nt_alpc_rsv:
        rh = HANDLE(0)
        rec("Alpc", "NtAlpcCreateResourceReserve", "invalid_handle", nt_alpc_rsv(INVALID_HANDLE, 0, 64, ctypes.byref(rh)))

    # ==================== 9. Ktm / Power / Misc ====================
    rec("Power", "NtPowerInformation", "invalid_level", nt_power_info(999, None, 0, buf, 64))
    rec("Power", "NtPowerInformation", "short_buf", nt_power_info(11, None, 0, buf, 1))
    rec("Power", "NtIsSystemResumeAutomatic", "call", 0, val=nt_resume_auto())
    ds = ULONG(0)
    rec("Power", "NtGetDevicePowerState", "invalid_handle", nt_dev_pwr(INVALID_HANDLE, ctypes.byref(ds)))
    h_tx = HANDLE(0)
    rec("Ktm", "NtCreateTransaction", "ok", nt_create_tx(ctypes.byref(h_tx), 0x001F_003F, ctypes.byref(oa), None, HANDLE(0), 0, 0, 0, None, None))
    if h_tx.value:
        rec("Ktm", "NtQueryInformationTransaction", "basic_ok", nt_query_tx(h_tx, 0, buf, 64, ctypes.byref(ret_len)))
        rec("Ktm", "NtCommitTransaction", "ok", nt_commit_tx(h_tx, 1))
        nt_close(h_tx)
    h_tx2 = HANDLE(0)
    if nt_create_tx(ctypes.byref(h_tx2), 0x001F_003F, ctypes.byref(oa), None, HANDLE(0), 0, 0, 0, None, None) == 0 and h_tx2.value:
        rec("Ktm", "NtRollbackTransaction", "ok", nt_rollback_tx(h_tx2, 1))
        nt_close(h_tx2)
    h_tm = HANDLE(0)
    rec("Ktm", "NtCreateTransactionManager", "volatile_ok", nt_create_tm(ctypes.byref(h_tm), 0x001F_003F, None, None, 1, 0))
    if h_tm.value:
        rec("Ktm", "NtQueryInformationTransactionManager", "basic_ok", nt_query_tm(h_tm, 0, buf, 64, ctypes.byref(ret_len)))
        nt_close(h_tm)
    loc = ULONG(0)
    rec("Misc", "NtQueryDefaultLocale", "system", nt_def_locale(0, ctypes.byref(loc)), lcid=hex(loc.value))
    lang = USHORT(0)
    rec("Misc", "NtQueryDefaultUILanguage", "ok", nt_def_uilang(ctypes.byref(lang)), lang=hex(lang.value))
    rec("Misc", "NtQueryInstallUILanguage", "ok", nt_inst_uilang(ctypes.byref(lang)), lang=hex(lang.value))
    if nt_query_wnf:
        cs = ULONG(0); wsz = ULONG(0)
        rec("Misc", "NtQueryWnfStateData", "invalid_name", nt_query_wnf(buf, None, None, ctypes.byref(cs), buf, ctypes.byref(wsz)))
    if nt_trace_ctl:
        rec("Misc", "NtTraceControl", "invalid_func", nt_trace_ctl(999, None, 0, None, 0, ctypes.byref(ret_len)))

    # ==================== 6. Wave 4 (300+ deep matrix) ====================
    # 6a. NtAllocateVirtualMemory protection & alloc_type matrix
    for pname, prot in (
        ("noaccess", 0x01),
        ("readonly", 0x02),
        ("readwrite", 0x04),
        ("exec_read", 0x20),
        ("exec_rw", 0x40),
        ("guard_rw", 0x104),
        ("bad_ff", 0xFF),
    ):
        b_m = PVOID(0)
        sz_m = SIZE_T(4096)
        st_m = nt_alloc_vm(CURRENT_PROCESS, ctypes.byref(b_m), 0, ctypes.byref(sz_m), MEM_RESERVE | MEM_COMMIT, prot)
        rec("Mm", "NtAllocateVirtualMemory", f"prot_{pname}", st_m)
        if st_m == 0 and b_m.value:
            sz_f = SIZE_T(0)
            nt_free_vm(CURRENT_PROCESS, ctypes.byref(b_m), ctypes.byref(sz_f), MEM_RELEASE)
    b_m = PVOID(0); sz_m = SIZE_T(4096)
    rec("Mm", "NtAllocateVirtualMemory", "alloc_type_0", nt_alloc_vm(CURRENT_PROCESS, ctypes.byref(b_m), 0, ctypes.byref(sz_m), 0, 0x04))
    b_m = PVOID(0); sz_m = SIZE_T(4096)
    rec("Mm", "NtAllocateVirtualMemory", "alloc_type_bad", nt_alloc_vm(CURRENT_PROCESS, ctypes.byref(b_m), 0, ctypes.byref(sz_m), 0x800000, 0x04))

    # 6b. NtCreateSection + NtMapViewOfSection + NtAreMappedFilesTheSame + NtUnmapViewOfSection
    h_sec_w4 = HANDLE(0)
    sec_sz_w4 = LARGE_INTEGER(4096)
    st_s4 = nt_create_sec(ctypes.byref(h_sec_w4), SECTION_ALL_ACCESS, None, ctypes.byref(sec_sz_w4), 0x04, 0x0800_0000, HANDLE(0))
    rec("Mm", "NtCreateSection", "pagefile_4k_ok", st_s4)
    if st_s4 == 0 and h_sec_w4.value:
        v1 = PVOID(0); vsz1 = SIZE_T(0)
        st_m1 = nt_map_view(h_sec_w4, CURRENT_PROCESS, ctypes.byref(v1), 0, 0, None, ctypes.byref(vsz1), 2, 0, 0x04)
        rec("Mm", "NtMapViewOfSection", "view1_ok", st_m1)
        v2 = PVOID(0); vsz2 = SIZE_T(0)
        st_m2 = nt_map_view(h_sec_w4, CURRENT_PROCESS, ctypes.byref(v2), 0, 0, None, ctypes.byref(vsz2), 2, 0, 0x04)
        rec("Mm", "NtMapViewOfSection", "view2_ok", st_m2)
        if st_m1 == 0 and v1.value and st_m2 == 0 and v2.value:
            rec("Mm", "NtAreMappedFilesTheSame", "same_pagefile_views", nt_same_map(v1, v2))
            rec("Mm", "NtAreMappedFilesTheSame", "same_view_self", nt_same_map(v1, v1))
        if st_m2 == 0 and v2.value:
            rec("Mm", "NtUnmapViewOfSection", "view2_ok", nt_unmap_view(CURRENT_PROCESS, v2))
        if st_m1 == 0 and v1.value:
            rec("Mm", "NtUnmapViewOfSection", "view1_ok", nt_unmap_view(CURRENT_PROCESS, v1))
        nt_close(h_sec_w4)
    rec("Mm", "NtCreateSection", "bad_alloc_attr", nt_create_sec(ctypes.byref(h_sec_w4), SECTION_ALL_ACCESS, None, ctypes.byref(sec_sz_w4), 0x04, 0x0000_0001, HANDLE(0)))

    # 6c. NtQueryVolumeInformationFile edge cases
    nt_qvol = bind(ntdll, "NtQueryVolumeInformationFile", [HANDLE, ctypes.POINTER(IO_STATUS_BLOCK), PVOID, ULONG, ULONG])
    if nt_qvol:
        iosb_v = IO_STATUS_BLOCK(0, 0)
        rec("Io", "NtQueryVolumeInformationFile", "invalid_handle", nt_qvol(INVALID_HANDLE, ctypes.byref(iosb_v), buf, 64, 1))
        rec("Io", "NtQueryVolumeInformationFile", "invalid_class_bad_h", nt_qvol(INVALID_HANDLE, ctypes.byref(iosb_v), buf, 64, 99))
        rec("Io", "NtQueryVolumeInformationFile", "null_iosb_bad_h", nt_qvol(INVALID_HANDLE, None, buf, 64, 1))

    # 6d. Ke sync edge-case error ordering (Mutant / Semaphore / Timer)
    rec("Ke", "NtCreateTimer", "bad_type_2", nt_create_tmr(ctypes.byref(h_tmp), TIMER_ALL_ACCESS, None, 2))
    rec("Ke", "NtCreateTimer", "bad_type_99", nt_create_tmr(ctypes.byref(h_tmp), TIMER_ALL_ACCESS, None, 99))
    rec("Ke", "NtSetTimer", "invalid_handle", nt_set_tmr(INVALID_HANDLE, ctypes.byref(LARGE_INTEGER(-100000)), None, None, 0, 0, None))
    rec("Ke", "NtCancelTimer", "invalid_handle", nt_cancel_tmr(INVALID_HANDLE, None))
    rec("Ke", "NtQueryTimer", "invalid_handle", nt_query_tmr(INVALID_HANDLE, 0, buf, 16, ctypes.byref(ret_len)))
    rec("Ke", "NtCreateSemaphore", "bad_max_neg", nt_create_sem(ctypes.byref(h_tmp), SEMAPHORE_ALL_ACCESS, None, 0, -1))
    rec("Ke", "NtCreateSemaphore", "bad_init_neg", nt_create_sem(ctypes.byref(h_tmp), SEMAPHORE_ALL_ACCESS, None, -1, 2))
    rec("Ke", "NtReleaseSemaphore", "invalid_handle", nt_rel_sem(INVALID_HANDLE, 1, None))
    rec("Ke", "NtQuerySemaphore", "invalid_handle", nt_query_sem(INVALID_HANDLE, 0, buf, 8, ctypes.byref(ret_len)))
    rec("Ke", "NtReleaseMutant", "invalid_handle", nt_rel_mut(INVALID_HANDLE, None))
    rec("Ke", "NtQueryMutant", "invalid_handle", nt_query_mut(INVALID_HANDLE, 0, buf, 8, ctypes.byref(ret_len)))

    # 6e. Deep NtQueryInformation{Process,Thread,Token} class matrices
    for pcls in (5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 23, 25, 28, 29, 30, 31, 32):
        rec("Ps", "NtQueryInformationProcess", f"ext_class_{pcls}", nt_query_proc(CURRENT_PROCESS, pcls, buf, 256, ctypes.byref(ret_len)))
    for tcls in (2, 3, 4, 5, 6, 7, 8, 10, 11, 13, 14, 15, 16, 18, 19):
        rec("Ps", "NtQueryInformationThread", f"ext_class_{tcls}", nt_query_thr(CURRENT_THREAD, tcls, buf, 256, ctypes.byref(ret_len)))
    h_tok_w4 = HANDLE(0)
    if nt_open_ptok(CURRENT_PROCESS, TOKEN_QUERY, ctypes.byref(h_tok_w4)) == 0 and h_tok_w4.value:
        for tkcls in (5, 7, 11, 13, 14, 15, 16, 17, 19, 21, 22, 24, 25):
            rec("Se", "NtQueryInformationToken", f"ext_class_{tkcls}", nt_query_tok(h_tok_w4, tkcls, buf, 256, ctypes.byref(ret_len)))
        nt_close(h_tok_w4)

    # ==================== 7. Wave 11 (400+ matrix) ====================
    nt_rvm = bind(ntdll, "NtReadVirtualMemory", [HANDLE, PVOID, PVOID, SIZE_T, ctypes.POINTER(SIZE_T)])
    nt_wvm = bind(ntdll, "NtWriteVirtualMemory", [HANDLE, PVOID, PVOID, SIZE_T, ctypes.POINTER(SIZE_T)])
    nt_ext_sec = bind(ntdll, "NtExtendSection", [HANDLE, ctypes.POINTER(LARGE_INTEGER)])

    # 7a. Cross-type mismatch matrix using a live Event handle
    h_ev_w11 = HANDLE(0)
    rec("Ke", "NtCreateEvent", "w11_ok", nt_create_ev(ctypes.byref(h_ev_w11), EVENT_ALL_ACCESS, None, 0, 0))
    rec("Ke", "NtCreateEvent", "bad_type_2", nt_create_ev(ctypes.byref(h_tmp), EVENT_ALL_ACCESS, None, 2, 0))
    rec("Ke", "NtCreateEvent", "bad_type_99", nt_create_ev(ctypes.byref(h_tmp), EVENT_ALL_ACCESS, None, 99, 0))
    rec("Ke", "NtCreateEvent", "sync_signaled", nt_create_ev(ctypes.byref(h_tmp), EVENT_ALL_ACCESS, None, 1, 1))
    if h_tmp.value:
        nt_close(h_tmp)
        h_tmp = HANDLE(0)
    if h_ev_w11.value:
        rec("Ke", "NtQuerySemaphore", "wrong_type_event", nt_query_sem(h_ev_w11, 0, buf, 8, ctypes.byref(ret_len)))
        rec("Ke", "NtQueryMutant", "wrong_type_event", nt_query_mut(h_ev_w11, 0, buf, 8, ctypes.byref(ret_len)))
        rec("Ke", "NtQueryTimer", "wrong_type_event", nt_query_tmr(h_ev_w11, 0, buf, 16, ctypes.byref(ret_len)))
        rec("Ke", "NtReleaseSemaphore", "wrong_type_event", nt_rel_sem(h_ev_w11, 1, None))
        rec("Ke", "NtReleaseMutant", "wrong_type_event", nt_rel_mut(h_ev_w11, None))
        sret11 = SIZE_T(0)
        rec("Mm", "NtQuerySection", "wrong_type_event", nt_query_sec(h_ev_w11, 0, buf, 24, ctypes.byref(sret11)))
        rec("Io", "NtQueryIoCompletion", "wrong_type_event", nt_query_iocp(h_ev_w11, 0, buf, 4, ctypes.byref(ret_len)))
        rec("Se", "NtQueryInformationToken", "wrong_type_event", nt_query_tok(h_ev_w11, 1, buf, 64, ctypes.byref(ret_len)))
        # NtQueryObject classes 0..4 + short + invalid handle
        rec("Ob", "NtQueryObject", "cls0_ok", nt_query_obj(h_ev_w11, 0, buf, 56, ctypes.byref(ret_len)))
        rec("Ob", "NtQueryObject", "cls1_ok", nt_query_obj(h_ev_w11, 1, buf, 256, ctypes.byref(ret_len)))
        rec("Ob", "NtQueryObject", "cls2_ok", nt_query_obj(h_ev_w11, 2, buf, 256, ctypes.byref(ret_len)))
        rec("Ob", "NtQueryObject", "cls3_types_256", nt_query_obj(h_ev_w11, 3, buf, 256, ctypes.byref(ret_len)))
        rec("Ob", "NtQueryObject", "cls4_flags_short_1", nt_query_obj(h_ev_w11, 4, buf, 1, ctypes.byref(ret_len)))
        rec("Ob", "NtQueryObject", "cls4_flags_ok_2", nt_query_obj(h_ev_w11, 4, buf, 2, ctypes.byref(ret_len)))
        rec("Ob", "NtQueryObject", "cls99_invalid_h", nt_query_obj(INVALID_HANDLE, 99, buf, 64, ctypes.byref(ret_len)))
        rec("Ob", "NtMakeTemporaryObject", "invalid_handle", nt_make_temp(INVALID_HANDLE))
        rec("Ob", "NtMakePermanentObject", "invalid_handle", nt_make_perm(INVALID_HANDLE))
        rec("Ob", "NtQueryDirectoryObject", "wrong_type_event", nt_query_dir(h_ev_w11, buf, 256, 1, 1, ctypes.byref(ret_len), ctypes.byref(ret_len)))
        rec("Ob", "NtQuerySymbolicLinkObject", "wrong_type_event", nt_query_sym(h_ev_w11, ctypes.byref(miss_n), ctypes.byref(ret_len)))
        nt_close(h_ev_w11)

    # 7b. Ke/Io invalid-handle extras
    rec("Ke", "NtQueryEvent", "invalid_class_bad_h", nt_query_ev(INVALID_HANDLE, 99, buf, 8, ctypes.byref(ret_len)))
    rec("Ke", "NtQuerySemaphore", "invalid_class_bad_h", nt_query_sem(INVALID_HANDLE, 99, buf, 8, ctypes.byref(ret_len)))
    rec("Ke", "NtQueryMutant", "invalid_class_bad_h", nt_query_mut(INVALID_HANDLE, 99, buf, 8, ctypes.byref(ret_len)))
    rec("Ke", "NtQueryTimer", "invalid_class_bad_h", nt_query_tmr(INVALID_HANDLE, 99, buf, 16, ctypes.byref(ret_len)))
    rec("Io", "NtQueryIoCompletion", "invalid_handle", nt_query_iocp(INVALID_HANDLE, 0, buf, 4, ctypes.byref(ret_len)))
    rec("Io", "NtQueryIoCompletion", "invalid_class_bad_h", nt_query_iocp(INVALID_HANDLE, 99, buf, 4, ctypes.byref(ret_len)))
    rec("Io", "NtRemoveIoCompletion", "invalid_handle", nt_rem_iocp(INVALID_HANDLE, ctypes.byref(PVOID(0)), ctypes.byref(PVOID(0)), ctypes.byref(IO_STATUS_BLOCK(0, 0)), ctypes.byref(LARGE_INTEGER(0))))

    # 7c. Mm: Protect / Read / Write / QuerySection / ExtendSection matrices
    pb = PVOID(0); psz = SIZE_T(4096)
    if nt_alloc_vm(CURRENT_PROCESS, ctypes.byref(pb), 0, ctypes.byref(psz), MEM_RESERVE | MEM_COMMIT, 0x04) == 0 and pb.value:
        oldp = ULONG(0)
        p_t = PVOID(pb.value); s_t = SIZE_T(4096)
        rec("Mm", "NtProtectVirtualMemory", "rw_to_ro_ok", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(p_t), ctypes.byref(s_t), 0x02, ctypes.byref(oldp)))
        rec("Mm", "NtProtectVirtualMemory", "ro_to_rw_ok", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(p_t), ctypes.byref(s_t), 0x04, ctypes.byref(oldp)))
        rec("Mm", "NtProtectVirtualMemory", "rw_to_rx_ok", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(p_t), ctypes.byref(s_t), 0x20, ctypes.byref(oldp)))
        rec("Mm", "NtProtectVirtualMemory", "rx_to_noaccess_ok", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(p_t), ctypes.byref(s_t), 0x01, ctypes.byref(oldp)))
        rec("Mm", "NtProtectVirtualMemory", "noaccess_to_rw_ok", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(p_t), ctypes.byref(s_t), 0x04, ctypes.byref(oldp)))
        rec("Mm", "NtProtectVirtualMemory", "bad_prot_ff", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(p_t), ctypes.byref(s_t), 0xFF, ctypes.byref(oldp)))
        p_bad = PVOID(0x1000); s_bad = SIZE_T(4096)
        rec("Mm", "NtProtectVirtualMemory", "unmapped_base", nt_prot_vm(CURRENT_PROCESS, ctypes.byref(p_bad), ctypes.byref(s_bad), 0x04, ctypes.byref(oldp)))
        if nt_rvm:
            rd_n = SIZE_T(0); dst_r = ctypes.create_string_buffer(16)
            rec("Mm", "NtReadVirtualMemory", "self_ok_8", nt_rvm(CURRENT_PROCESS, pb, dst_r, 8, ctypes.byref(rd_n)))
            rec("Mm", "NtReadVirtualMemory", "zero_len", nt_rvm(CURRENT_PROCESS, pb, dst_r, 0, ctypes.byref(rd_n)))
            rec("Mm", "NtReadVirtualMemory", "bad_addr", nt_rvm(CURRENT_PROCESS, PVOID(0x1000), dst_r, 8, ctypes.byref(rd_n)))
            rec("Mm", "NtReadVirtualMemory", "invalid_proc", nt_rvm(INVALID_HANDLE, pb, dst_r, 8, ctypes.byref(rd_n)))
        if nt_wvm:
            wr_n = SIZE_T(0); src_w = ctypes.create_string_buffer(b"NORTH123")
            rec("Mm", "NtWriteVirtualMemory", "self_ok_8", nt_wvm(CURRENT_PROCESS, pb, src_w, 8, ctypes.byref(wr_n)))
            rec("Mm", "NtWriteVirtualMemory", "zero_len", nt_wvm(CURRENT_PROCESS, pb, src_w, 0, ctypes.byref(wr_n)))
            rec("Mm", "NtWriteVirtualMemory", "bad_addr", nt_wvm(CURRENT_PROCESS, PVOID(0x1000), src_w, 8, ctypes.byref(wr_n)))
            rec("Mm", "NtWriteVirtualMemory", "invalid_proc", nt_wvm(INVALID_HANDLE, pb, src_w, 8, ctypes.byref(wr_n)))
        s_free = SIZE_T(0)
        nt_free_vm(CURRENT_PROCESS, ctypes.byref(pb), ctypes.byref(s_free), MEM_RELEASE)

    # 7d. Section query/extend matrix
    h_sec11 = HANDLE(0)
    sz11 = LARGE_INTEGER(4096)
    if nt_create_sec(ctypes.byref(h_sec11), SECTION_ALL_ACCESS, None, ctypes.byref(sz11), 0x04, 0x0800_0000, HANDLE(0)) == 0 and h_sec11.value:
        sret11 = SIZE_T(0)
        rec("Mm", "NtQuerySection", "cls0_ok", nt_query_sec(h_sec11, 0, buf, 24, ctypes.byref(sret11)))
        rec("Mm", "NtQuerySection", "cls0_short_8", nt_query_sec(h_sec11, 0, buf, 8, ctypes.byref(sret11)))
        rec("Mm", "NtQuerySection", "cls1_image_on_pagefile", nt_query_sec(h_sec11, 1, buf, 64, ctypes.byref(sret11)))
        rec("Mm", "NtQuerySection", "cls99_invalid", nt_query_sec(h_sec11, 99, buf, 64, ctypes.byref(sret11)))
        rec("Mm", "NtQuerySection", "invalid_handle", nt_query_sec(INVALID_HANDLE, 0, buf, 24, ctypes.byref(sret11)))
        if nt_ext_sec:
            ex_big = LARGE_INTEGER(8192)
            ex_small = LARGE_INTEGER(4096)
            rec("Mm", "NtExtendSection", "grow_8k_ok", nt_ext_sec(h_sec11, ctypes.byref(ex_big)))
            rec("Mm", "NtExtendSection", "same_4k_ok", nt_ext_sec(h_sec11, ctypes.byref(ex_small)))
            rec("Mm", "NtExtendSection", "invalid_handle", nt_ext_sec(INVALID_HANDLE, ctypes.byref(ex_big)))
        nt_close(h_sec11)

    # 7e. DuplicateObject on Directory & SymbolicLink
    h_dir11 = HANDLE(0)
    if nt_create_dir(ctypes.byref(h_dir11), DIRECTORY_ALL_ACCESS, ctypes.byref(oa)) == 0 and h_dir11.value:
        h_dup11 = HANDLE(0)
        rec("Ob", "NtDuplicateObject", "dir_dup_ok", nt_dup(CURRENT_PROCESS, h_dir11, CURRENT_PROCESS, ctypes.byref(h_dup11), 0, 0, DUPLICATE_SAME_ACCESS))
        if h_dup11.value:
            nt_close(h_dup11)
        nt_close(h_dir11)

    # ==================== 8. Wave 12 (450+ matrix) ====================
    h_ev12 = HANDLE(0)
    nt_create_ev(ctypes.byref(h_ev12), EVENT_ALL_ACCESS, None, 0, 0)
    if h_ev12.value:
        # 8a. Cm invalid handle & wrong-type matrix
        rec("Cm", "NtQueryKey", "invalid_handle", nt_query_key(INVALID_HANDLE, 0, buf, 128, ctypes.byref(ret_len)))
        rec("Cm", "NtQueryKey", "wrong_type_event", nt_query_key(h_ev12, 0, buf, 128, ctypes.byref(ret_len)))
        rec("Cm", "NtQueryKey", "invalid_class_bad_h", nt_query_key(INVALID_HANDLE, 99, buf, 128, ctypes.byref(ret_len)))
        rec("Cm", "NtEnumerateKey", "invalid_handle", nt_enum_key(INVALID_HANDLE, 0, 0, buf, 128, ctypes.byref(ret_len)))
        rec("Cm", "NtEnumerateKey", "wrong_type_event", nt_enum_key(h_ev12, 0, 0, buf, 128, ctypes.byref(ret_len)))
        rec("Cm", "NtEnumerateValueKey", "invalid_handle", nt_enum_val(INVALID_HANDLE, 0, 0, buf, 128, ctypes.byref(ret_len)))
        rec("Cm", "NtEnumerateValueKey", "wrong_type_event", nt_enum_val(h_ev12, 0, 0, buf, 128, ctypes.byref(ret_len)))
        rec("Cm", "NtDeleteKey", "invalid_handle", nt_del_key(INVALID_HANDLE))
        rec("Cm", "NtDeleteKey", "wrong_type_event", nt_del_key(h_ev12))
        rec("Cm", "NtFlushKey", "invalid_handle", nt_flush_key(INVALID_HANDLE))
        rec("Cm", "NtFlushKey", "wrong_type_event", nt_flush_key(h_ev12))
        vn12, _vb12 = make_us("NoVal12")
        rec("Cm", "NtDeleteValueKey", "invalid_handle", nt_del_val(INVALID_HANDLE, ctypes.byref(vn12)))
        rec("Cm", "NtDeleteValueKey", "wrong_type_event", nt_del_val(h_ev12, ctypes.byref(vn12)))
        rec("Cm", "NtQueryValueKey", "invalid_handle", nt_query_val(INVALID_HANDLE, ctypes.byref(vn12), 1, buf, 128, ctypes.byref(ret_len)))

        # 8b. Io wrong-type & IoRing matrix
        rec("Io", "NtCreateIoCompletion", "invalid_max_neg", nt_create_iocp(ctypes.byref(h_tmp), IO_COMPLETION_ALL_ACCESS, None, 0xFFFF_FFFF))
        rec("Io", "NtSetIoCompletion", "invalid_handle", nt_set_iocp(INVALID_HANDLE, PVOID(1), PVOID(2), 0, 0))
        rec("Io", "NtSetIoCompletion", "wrong_type_event", nt_set_iocp(h_ev12, PVOID(1), PVOID(2), 0, 0))
        rec("Io", "NtRemoveIoCompletion", "wrong_type_event", nt_rem_iocp(h_ev12, ctypes.byref(PVOID(0)), ctypes.byref(PVOID(0)), ctypes.byref(IO_STATUS_BLOCK(0, 0)), ctypes.byref(LARGE_INTEGER(0))))
        rec("Io", "NtWaitForKeyedEvent", "wrong_type_event", nt_wait_ke(h_ev12, PVOID(0x100), 0, ctypes.byref(LARGE_INTEGER(0))))
        rec("Io", "NtReleaseKeyedEvent", "wrong_type_event", nt_rel_ke(h_ev12, PVOID(0x100), 0, ctypes.byref(LARGE_INTEGER(0))))
        rec("Io", "NtCancelIoFile", "wrong_type_event", nt_cancel_io(h_ev12, ctypes.byref(IO_STATUS_BLOCK(0, 0))))
        rec("Io", "NtCancelIoFileEx", "wrong_type_event", nt_cancel_io_ex(h_ev12, None, ctypes.byref(IO_STATUS_BLOCK(0, 0))))
        if nt_query_ioring:
            for rsz in (0, 8, 12, 16):
                rec("Io", "NtQueryIoRingCapabilities", f"size_{rsz}", nt_query_ioring(rsz, buf))

        # 8c. Se invalid/wrong-type matrix
        rec("Se", "NtOpenProcessToken", "invalid_proc", nt_open_ptok(INVALID_HANDLE, TOKEN_QUERY, ctypes.byref(h_tmp)))
        rec("Se", "NtOpenProcessTokenEx", "invalid_proc", nt_open_ptok_ex(INVALID_HANDLE, TOKEN_QUERY, 0, ctypes.byref(h_tmp)))
        rec("Se", "NtOpenProcessTokenEx", "bad_attrs", nt_open_ptok_ex(CURRENT_PROCESS, TOKEN_QUERY, 0x8000_0000, ctypes.byref(h_tmp)))
        rec("Se", "NtOpenThreadToken", "invalid_thr", nt_open_ttok(INVALID_HANDLE, TOKEN_QUERY, 1, ctypes.byref(h_tmp)))
        rec("Se", "NtOpenThreadTokenEx", "invalid_thr", nt_open_ttok_ex(INVALID_HANDLE, TOKEN_QUERY, 1, 0, ctypes.byref(h_tmp)))
        rec("Se", "NtDuplicateToken", "invalid_handle", nt_dup_tok(INVALID_HANDLE, TOKEN_QUERY, None, 0, 2, ctypes.byref(h_tmp)))
        rec("Se", "NtDuplicateToken", "wrong_type_event", nt_dup_tok(h_ev12, TOKEN_QUERY, None, 0, 2, ctypes.byref(h_tmp)))
        rec("Se", "NtDuplicateToken", "bad_type_99", nt_dup_tok(h_ev12, TOKEN_QUERY, None, 0, 99, ctypes.byref(h_tmp)))
        ps12 = PRIVILEGE_SET(1, 0, (LUID_AND_ATTRIBUTES * 1)(LUID_AND_ATTRIBUTES(LUID(7, 0), 0)))
        res12 = ctypes.c_ubyte(0)
        rec("Se", "NtPrivilegeCheck", "invalid_handle", nt_priv_chk(INVALID_HANDLE, ctypes.byref(ps12), ctypes.byref(res12)))
        rec("Se", "NtPrivilegeCheck", "wrong_type_event", nt_priv_chk(h_ev12, ctypes.byref(ps12), ctypes.byref(res12)))
        eq12 = ctypes.c_ubyte(0)
        rec("Se", "NtCompareTokens", "wrong_type_event", nt_cmp_tok(h_ev12, h_ev12, ctypes.byref(eq12)))

        # 8d. Job / Dbg / Ps invalid & wrong-type matrix
        rec("Job", "NtQueryInformationJobObject", "invalid_handle", nt_query_job(INVALID_HANDLE, 1, buf, 48, ctypes.byref(ret_len)))
        rec("Job", "NtQueryInformationJobObject", "wrong_type_event", nt_query_job(h_ev12, 1, buf, 48, ctypes.byref(ret_len)))
        rec("Job", "NtSetInformationJobObject", "invalid_handle", nt_set_job(INVALID_HANDLE, 2, buf, 48))
        rec("Job", "NtSetInformationJobObject", "wrong_type_event", nt_set_job(h_ev12, 2, buf, 48))
        rec("Job", "NtTerminateJobObject", "invalid_handle", nt_term_job(INVALID_HANDLE, 0))
        rec("Job", "NtTerminateJobObject", "wrong_type_event", nt_term_job(h_ev12, 0))
        rec("Job", "NtIsProcessInJob", "invalid_proc", nt_in_job(INVALID_HANDLE, HANDLE(0)))
        rec("Job", "NtIsProcessInJob", "invalid_job", nt_in_job(CURRENT_PROCESS, INVALID_HANDLE))
        rec("Dbg", "NtSetInformationDebugObject", "invalid_handle", nt_set_dbg(INVALID_HANDLE, 1, buf, 4, ctypes.byref(ret_len)))
        rec("Dbg", "NtSetInformationDebugObject", "wrong_type_event", nt_set_dbg(h_ev12, 1, buf, 4, ctypes.byref(ret_len)))

        # 8e. Alpc wrong-type matrix
        if nt_query_port:
            rec("Alpc", "NtQueryInformationPort", "wrong_type_event", nt_query_port(h_ev12, 0, buf, 64, ctypes.byref(ret_len)))
            rec("Alpc", "NtQueryInformationPort", "cls99_bad_h", nt_query_port(INVALID_HANDLE, 99, buf, 64, ctypes.byref(ret_len)))
        if nt_alpc_qinfo:
            rec("Alpc", "NtAlpcQueryInformation", "wrong_type_event", nt_alpc_qinfo(h_ev12, 0, buf, 64, ctypes.byref(ret_len)))
            rec("Alpc", "NtAlpcQueryInformation", "cls99_bad_h", nt_alpc_qinfo(INVALID_HANDLE, 99, buf, 64, ctypes.byref(ret_len)))
        if nt_alpc_rsv:
            rec("Alpc", "NtAlpcCreateResourceReserve", "wrong_type_event", nt_alpc_rsv(h_ev12, 0, 64, ctypes.byref(h_tmp)))
            rec("Alpc", "NtAlpcCreateResourceReserve", "zero_size_bad_h", nt_alpc_rsv(INVALID_HANDLE, 0, 0, ctypes.byref(h_tmp)))

        nt_close(h_ev12)

    # Write JSON report
    args.out.parent.mkdir(parents=True, exist_ok=True)
    cats: dict[str, int] = {}
    for row in cases:
        cats[row["category"]] = cats.get(row["category"], 0) + 1
    report = {
        "schema": "projectnorth-diff-oracle-v2",
        "os": platform.platform(),
        "windows_version": {
            "major": ver.dwMajorVersion,
            "minor": ver.dwMinorVersion,
            "build": ver.dwBuildNumber,
        },
        "case_count": len(cases),
        "category_counts": cats,
        "cases": cases,
    }
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Live Windows build: {ver.dwMajorVersion}.{ver.dwMinorVersion}.{ver.dwBuildNumber}")
    print(f"Wrote {len(cases)} live probes -> {args.out}")
    print("Categories:", json.dumps(cats, sort_keys=True))

    # Binary payload oracle snapshot (7 core NT structs)
    payload_out = args.out.parent / "win26300_payload_oracle.json"
    pbuf = ctypes.create_string_buffer(256)
    pret = ULONG(0)
    payloads: dict[str, dict[str, object]] = {}

    st_sb = nt_query_sysinfo(0, pbuf, 64, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["SystemBasicInformation"] = {
        "ntstatus_hex": f"0x{st_sb & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "timer_resolution_0x04": int.from_bytes(raw[0x04:0x08], "little"),
        "page_size_0x08": int.from_bytes(raw[0x08:0x0C], "little"),
        "lowest_page_0x10": int.from_bytes(raw[0x10:0x14], "little"),
        "alloc_granularity_0x18": int.from_bytes(raw[0x18:0x1C], "little"),
        "min_user_addr_0x20": f"0x{int.from_bytes(raw[0x20:0x28], 'little'):016X}",
        "max_user_addr_0x28": f"0x{int.from_bytes(raw[0x28:0x30], 'little'):016X}",
        "active_mask_nonzero_0x30": int.from_bytes(raw[0x30:0x38], "little") != 0,
        "num_processors_ge_1_0x38": raw[0x38] >= 1,
    }

    st_sp = nt_query_sysinfo(1, pbuf, 12, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["SystemProcessorInformation"] = {
        "ntstatus_hex": f"0x{st_sp & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "processor_architecture_0x00": int.from_bytes(raw[0x00:0x02], "little"),
        "processor_level_0x02": int.from_bytes(raw[0x02:0x04], "little"),
    }

    st_tod = nt_query_sysinfo(3, pbuf, 48, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["SystemTimeOfDayInformation"] = {
        "ntstatus_hex": f"0x{st_tod & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "boot_time_nonzero_0x00": int.from_bytes(raw[0x00:0x08], "little") != 0,
        "current_time_nonzero_0x08": int.from_bytes(raw[0x08:0x10], "little") != 0,
    }

    st_pbi = nt_query_proc(CURRENT_PROCESS, 0, pbuf, 48, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["ProcessBasicInformation"] = {
        "ntstatus_hex": f"0x{st_pbi & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "exit_status_0x00": int.from_bytes(raw[0x00:0x04], "little"),
        "peb_nonzero_0x08": int.from_bytes(raw[0x08:0x10], "little") != 0,
        "unique_pid_nonzero_0x20": int.from_bytes(raw[0x20:0x28], "little") != 0,
    }

    st_tbi = nt_query_thr(CURRENT_THREAD, 0, pbuf, 48, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["ThreadBasicInformation"] = {
        "ntstatus_hex": f"0x{st_tbi & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "exit_status_0x00": int.from_bytes(raw[0x00:0x04], "little"),
        "teb_nonzero_0x08": int.from_bytes(raw[0x08:0x10], "little") != 0,
        "cid_pid_nonzero_0x10": int.from_bytes(raw[0x10:0x18], "little") != 0,
        "cid_tid_nonzero_0x18": int.from_bytes(raw[0x18:0x20], "little") != 0,
    }

    hp = HANDLE(0)
    nt_create_ev(ctypes.byref(hp), EVENT_ALL_ACCESS, None, 0, 0)
    st_obi = nt_query_obj(hp, 0, pbuf, 56, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    nt_close(hp)
    payloads["ObjectBasicInformation"] = {
        "ntstatus_hex": f"0x{st_obi & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "handle_count_0x08": int.from_bytes(raw[0x08:0x0C], "little"),
        "pointer_count_ge_1_0x0c": int.from_bytes(raw[0x0C:0x10], "little") >= 1,
    }

    mret = ctypes.c_size_t(0)
    st_mbi = nt_query_vm(CURRENT_PROCESS, ctypes.cast(pbuf, PVOID), 0, pbuf, 48, ctypes.byref(mret))
    raw = pbuf.raw[: mret.value]
    payloads["MemoryBasicInformation"] = {
        "ntstatus_hex": f"0x{st_mbi & 0xFFFF_FFFF:08X}",
        "return_length": mret.value,
        "state_0x20": f"0x{int.from_bytes(raw[0x20:0x24], 'little'):X}",
        "protect_0x24": f"0x{int.from_bytes(raw[0x24:0x28], 'little'):X}",
        "mem_type_0x28": f"0x{int.from_bytes(raw[0x28:0x2C], 'little'):X}",
    }

    # 8. SystemKernelDebuggerInformation (class 35, 2 B)
    st_kd = nt_query_sysinfo(35, pbuf, 2, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["SystemKernelDebuggerInformation"] = {
        "ntstatus_hex": f"0x{st_kd & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "enabled_0x00": raw[0],
        "not_present_0x01": raw[1],
    }

    # 9. SystemRegistryQuotaInformation (class 37, 16 B)
    st_rq = nt_query_sysinfo(37, pbuf, 16, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["SystemRegistryQuotaInformation"] = {
        "ntstatus_hex": f"0x{st_rq & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "allowed_nonzero_0x00": int.from_bytes(raw[0x00:0x04], "little") != 0,
        "used_nonzero_0x04": int.from_bytes(raw[0x04:0x08], "little") != 0,
        "paged_pool_nonzero_0x08": int.from_bytes(raw[0x08:0x10], "little") != 0,
    }

    # 10. SystemCodeIntegrityInformation (class 103, 8 B; requires Length=8 on input)
    ctypes.memset(pbuf, 0, 16)
    pbuf[0] = 8
    st_ci = nt_query_sysinfo(103, pbuf, 8, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["SystemCodeIntegrityInformation"] = {
        "ntstatus_hex": f"0x{st_ci & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "length_0x00": int.from_bytes(raw[0x00:0x04], "little"),
        "options_nonzero_0x04": int.from_bytes(raw[0x04:0x08], "little") != 0,
    }

    # 11-14. TokenType (8), TokenImpersonationLevel (9), TokenStatistics (10), TokenElevation (20)
    h_ptok = HANDLE(0)
    if nt_open_ptok(CURRENT_PROCESS, TOKEN_QUERY | TOKEN_DUPLICATE, ctypes.byref(h_ptok)) == 0 and h_ptok.value:
        ctypes.memset(pbuf, 0, 64)
        st_t8 = nt_query_tok(h_ptok, 8, pbuf, 4, ctypes.byref(pret))
        payloads["TokenType"] = {
            "ntstatus_hex": f"0x{st_t8 & 0xFFFF_FFFF:08X}",
            "return_length": pret.value,
            "token_type_0x00": int.from_bytes(pbuf.raw[0:4], "little"),
        }

        ctypes.memset(pbuf, 0, 64)
        st_t9_prim = nt_query_tok(h_ptok, 9, pbuf, 4, ctypes.byref(pret))
        imp_level_val = -1
        st_t9_imp = -1
        h_itok = HANDLE(0)
        sq_p = SECURITY_QUALITY_OF_SERVICE(ctypes.sizeof(SECURITY_QUALITY_OF_SERVICE), 2, 0, 0)
        oa_p = OBJECT_ATTRIBUTES(
            ctypes.sizeof(OBJECT_ATTRIBUTES), None, None, 0, None,
            ctypes.cast(ctypes.byref(sq_p), PVOID),
        )
        if nt_dup_tok(h_ptok, TOKEN_QUERY, ctypes.byref(oa_p), 0, 2, ctypes.byref(h_itok)) == 0 and h_itok.value:
            ctypes.memset(pbuf, 0, 64)
            st_t9_imp = nt_query_tok(h_itok, 9, pbuf, 4, ctypes.byref(pret))
            imp_level_val = int.from_bytes(pbuf.raw[0:4], "little")
            nt_close(h_itok)
        payloads["TokenImpersonationLevel"] = {
            "primary_ntstatus_hex": f"0x{st_t9_prim & 0xFFFF_FFFF:08X}",
            "impersonation_ntstatus_hex": f"0x{st_t9_imp & 0xFFFF_FFFF:08X}",
            "return_length": pret.value,
            "impersonation_level_0x00": imp_level_val,
        }

        ctypes.memset(pbuf, 0, 64)
        st_t10 = nt_query_tok(h_ptok, 10, pbuf, 56, ctypes.byref(pret))
        raw = pbuf.raw[: pret.value]
        payloads["TokenStatistics"] = {
            "ntstatus_hex": f"0x{st_t10 & 0xFFFF_FFFF:08X}",
            "return_length": pret.value,
            "token_id_nonzero_0x00": int.from_bytes(raw[0x00:0x08], "little") != 0,
            "auth_id_nonzero_0x08": int.from_bytes(raw[0x08:0x10], "little") != 0,
            "token_type_0x18": int.from_bytes(raw[0x18:0x1C], "little"),
            "group_count_gt_0_0x28": int.from_bytes(raw[0x28:0x2C], "little") > 0,
            "priv_count_gt_0_0x2c": int.from_bytes(raw[0x2C:0x30], "little") > 0,
            "modified_id_nonzero_0x30": int.from_bytes(raw[0x30:0x38], "little") != 0,
        }

        ctypes.memset(pbuf, 0, 64)
        st_t20 = nt_query_tok(h_ptok, 20, pbuf, 4, ctypes.byref(pret))
        payloads["TokenElevation"] = {
            "ntstatus_hex": f"0x{st_t20 & 0xFFFF_FFFF:08X}",
            "return_length": pret.value,
            "is_elevated_bool_0x00": int.from_bytes(pbuf.raw[0:4], "little") in (0, 1),
        }

        big_pbuf = ctypes.create_string_buffer(2048)
        st_t2 = nt_query_tok(h_ptok, 2, big_pbuf, 2048, ctypes.byref(pret))
        payloads["TokenGroups"] = {
            "ntstatus_hex": f"0x{st_t2 & 0xFFFF_FFFF:08X}",
            "return_length": pret.value,
            "group_count_gt_0_0x00": int.from_bytes(big_pbuf.raw[0:4], "little") > 0,
        }

        st_t3 = nt_query_tok(h_ptok, 3, big_pbuf, 2048, ctypes.byref(pret))
        payloads["TokenPrivileges"] = {
            "ntstatus_hex": f"0x{st_t3 & 0xFFFF_FFFF:08X}",
            "return_length": pret.value,
            "privilege_count_gt_0_0x00": int.from_bytes(big_pbuf.raw[0:4], "little") > 0,
        }
        nt_close(h_ptok)

    # 17-18. ProcessTimes (class 4, 32 B) & ThreadTimes (class 1, 32 B)
    ctypes.memset(pbuf, 0, 64)
    st_pt = nt_query_proc(CURRENT_PROCESS, 4, pbuf, 32, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["ProcessTimes"] = {
        "ntstatus_hex": f"0x{st_pt & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "creation_time_nonzero_0x00": int.from_bytes(raw[0x00:0x08], "little") != 0,
        "exit_time_0x08": int.from_bytes(raw[0x08:0x10], "little"),
    }

    ctypes.memset(pbuf, 0, 64)
    st_tt = nt_query_thr(CURRENT_THREAD, 1, pbuf, 32, ctypes.byref(pret))
    raw = pbuf.raw[: pret.value]
    payloads["ThreadTimes"] = {
        "ntstatus_hex": f"0x{st_tt & 0xFFFF_FFFF:08X}",
        "return_length": pret.value,
        "creation_time_nonzero_0x00": int.from_bytes(raw[0x00:0x08], "little") != 0,
        "exit_time_0x08": int.from_bytes(raw[0x08:0x10], "little"),
    }

    payload_report = {
        "schema": "projectnorth-payload-oracle-v1",
        "os": platform.platform(),
        "windows_version": {
            "major": ver.dwMajorVersion,
            "minor": ver.dwMinorVersion,
            "build": ver.dwBuildNumber,
        },
        "payload_count": len(payloads),
        "payloads": payloads,
    }
    payload_out.write_text(json.dumps(payload_report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(payloads)} live binary payload snapshots -> {payload_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
