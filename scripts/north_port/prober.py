"""Data-driven live Windows black-box prober for NT information-class families.

Sweeps a class range against unmodified local `ntdll.dll` and emits a
structured Behavioral Contract IR JSON suitable for `contract2rust`.

Evidence class: `black-box` (AGENTS.md Section 2).
Only runs live probes on Windows; safely importable on Linux/macOS for CI.
"""

from __future__ import annotations

import ctypes
import datetime
import json
import pathlib
import platform
import sys
from typing import Any

STATUS_SUCCESS = 0x0000_0000
STATUS_DATATYPE_MISALIGNMENT = 0x8000_0002
STATUS_INVALID_INFO_CLASS = 0xC000_0003
STATUS_INFO_LENGTH_MISMATCH = 0xC000_0004
STATUS_ACCESS_DENIED = 0xC000_0022
STATUS_BUFFER_TOO_SMALL = 0xC000_0023
STATUS_NOT_IMPLEMENTED = 0xC000_0002
STATUS_NOT_SUPPORTED = 0xC000_00BB
STATUS_PRIVILEGE_NOT_HELD = 0xC000_0061

LENGTH_ERROR_STATUSES = {STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_TOO_SMALL}
EARLY_EXIT_UNSUPPORTED_STATUSES = {
    STATUS_INVALID_INFO_CLASS,
    STATUS_NOT_IMPLEMENTED,
    STATUS_NOT_SUPPORTED,
    STATUS_PRIVILEGE_NOT_HELD,
    STATUS_ACCESS_DENIED,
}

# Safe, fast default harvest class ranges for live Windows ntdll black-box sweeps.
DEFAULT_HARVEST_RANGES: dict[str, str] = {
    "object": "0..=4",
    "process": "0..96",
    "thread": "0..64",
    "token": "1..50",
    "system": "0..128",
}

DEFAULT_PROBE_LENGTHS = [
    0,
    1,
    2,
    4,
    8,
    12,
    16,
    20,
    24,
    28,
    32,
    40,
    44,
    48,
    56,
    64,
    72,
    80,
    96,
    112,
    128,
    192,
    256,
    512,
    1024,
    4096,
]

# Publicly documented NT information-class names (optional human-readable labels).
KNOWN_CLASS_NAMES: dict[str, dict[int, str]] = {
    "process": {
        0: "ProcessBasicInformation",
        1: "ProcessQuotaLimits",
        2: "ProcessIoCounters",
        3: "ProcessVmCounters",
        4: "ProcessTimes",
        7: "ProcessDebugPort",
        12: "ProcessSessionInformation",
        18: "ProcessDefaultHardErrorMode",
        19: "ProcessIoPortHandlers",
        20: "ProcessPooledUsageAndLimits",
        22: "ProcessUserModeIOPL",
        24: "ProcessPriorityClass",
        26: "ProcessWow64Information",
        27: "ProcessImageFileName",
        28: "ProcessLUIDDeviceMapsEnabled",
        29: "ProcessBreakOnTermination",
        30: "ProcessDebugObjectHandle",
        31: "ProcessDebugFlags",
        32: "ProcessHandleTracing",
        33: "ProcessIoPriority",
        34: "ProcessExecuteFlags",
        36: "ProcessCookie",
        37: "ProcessImageInformation",
        39: "ProcessPriorityBoost",
        43: "ProcessImageFileNameWin32",
        45: "ProcessAffinityUpdateMode",
        46: "ProcessMemoryAllocationMode",
        47: "ProcessGroupInformation",
        49: "ProcessConsoleHostProcess",
        50: "ProcessWindowInformation",
        51: "ProcessHandleInformation",
        52: "ProcessMitigationPolicy",
        60: "ProcessCommandLineInformation",
        61: "ProcessProtectionInformation",
    },
    "thread": {
        0: "ThreadBasicInformation",
        1: "ThreadTimes",
        9: "ThreadQuerySetWin32StartAddress",
        12: "ThreadPriorityBoost",
        16: "ThreadIsIoPending",
        17: "ThreadHideFromDebugger",
        21: "ThreadLastSystemCall",
        22: "ThreadIoPriority",
        23: "ThreadCycleTime",
        24: "ThreadPagePriority",
        26: "ThreadTebInformation",
        27: "ThreadCSwitchMon",
        28: "ThreadCSwitchPmu",
        38: "ThreadNameInformation",
    },
    "system": {
        0: "SystemBasicInformation",
        1: "SystemProcessorInformation",
        2: "SystemPerformanceInformation",
        3: "SystemTimeOfDayInformation",
        5: "SystemProcessInformation",
        8: "SystemProcessorPerformanceInformation",
        11: "SystemModuleInformation",
        16: "SystemHandleInformation",
        21: "SystemFileCacheInformation",
        23: "SystemInterruptInformation",
        33: "SystemExceptionInformation",
        35: "SystemKernelDebuggerInformation",
        37: "SystemRegistryQuotaInformation",
        45: "SystemLookasideInformation",
    },
    "object": {
        0: "ObjectBasicInformation",
        1: "ObjectNameInformation",
        2: "ObjectTypeInformation",
        3: "ObjectTypesInformation",
        4: "ObjectHandleFlagInformation",
    },
    "token": {
        1: "TokenUser",
        2: "TokenGroups",
        3: "TokenPrivileges",
        4: "TokenOwner",
        5: "TokenPrimaryGroup",
        6: "TokenDefaultDacl",
        7: "TokenSource",
        8: "TokenType",
        9: "TokenImpersonationLevel",
        10: "TokenStatistics",
        12: "TokenSessionId",
        18: "TokenElevationType",
        20: "TokenElevation",
        25: "TokenIntegrityLevel",
        29: "TokenIsAppContainer",
    },
}

FAMILY_ACCESS_CANDIDATES: dict[str, list[int]] = {
    "process": [0x0, 0x0400, 0x1000, 0x0010, 0x1400],
    "thread": [0x0, 0x0040, 0x0800, 0x0008, 0x0840],
    "object": [0x0, 0x0001, 0x0002, 0x0002_0000, 0x001F_0003],
    "token": [0x0, 0x0008, 0x0010, 0x0001],
    "system": [],
}

FAMILY_SYSCALL_NAME: dict[str, str] = {
    "process": "NtQueryInformationProcess",
    "thread": "NtQueryInformationThread",
    "system": "NtQuerySystemInformation",
    "object": "NtQueryObject",
    "token": "NtQueryInformationToken",
}


def parse_class_spec(spec: str) -> list[int]:
    """Parse specs like `0..32`, `0,2,7,12..16` into a sorted deduplicated list."""
    result: set[int] = set()
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        if ".." in token:
            start_s, end_s = token.split("..", 1)
            inclusive = end_s.startswith("=")
            if inclusive:
                end_s = end_s[1:]
            start = int(start_s, 0)
            end = int(end_s, 0) + (1 if inclusive else 0)
            for idx in range(start, end):
                result.add(idx)
        else:
            result.add(int(token, 0))
    return sorted(result)


def _hx(val: int) -> str:
    return f"0x{val & 0xFFFF_FFFF:08X}"


def _written_ranges(before: bytes, after: bytes) -> list[list[int]]:
    ranges: list[list[int]] = []
    start: int | None = None
    for idx, (b0, b1) in enumerate(zip(before, after)):
        if b0 != b1:
            if start is None:
                start = idx
        elif start is not None:
            ranges.append([start, idx])
            start = None
    if start is not None:
        ranges.append([start, len(after)])
    return ranges


class _WindowsNtCaller:
    """Thin ctypes wrapper over local ntdll.dll for black-box probes."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError("live ntdll black-box probing requires a Windows host")
        from ctypes import wintypes as wt

        self.wt = wt
        self.nt = ctypes.windll.ntdll
        self.nt.NtDuplicateObject.argtypes = [
            wt.HANDLE,
            wt.HANDLE,
            wt.HANDLE,
            wt.LPVOID,
            wt.ULONG,
            wt.ULONG,
            wt.ULONG,
        ]
        self.nt.NtDuplicateObject.restype = wt.ULONG
        self.nt.NtClose.argtypes = [wt.HANDLE]
        self.nt.NtClose.restype = wt.ULONG
        self.nt.NtQueryInformationProcess.argtypes = [
            wt.HANDLE,
            wt.ULONG,
            wt.LPVOID,
            wt.ULONG,
            wt.LPVOID,
        ]
        self.nt.NtQueryInformationProcess.restype = wt.ULONG
        self.nt.NtQueryInformationThread.argtypes = [
            wt.HANDLE,
            wt.ULONG,
            wt.LPVOID,
            wt.ULONG,
            wt.LPVOID,
        ]
        self.nt.NtQueryInformationThread.restype = wt.ULONG
        self.nt.NtQuerySystemInformation.argtypes = [
            wt.ULONG,
            wt.LPVOID,
            wt.ULONG,
            wt.LPVOID,
        ]
        self.nt.NtQuerySystemInformation.restype = wt.ULONG
        self.nt.NtQueryObject.argtypes = [
            wt.HANDLE,
            wt.ULONG,
            wt.LPVOID,
            wt.ULONG,
            wt.LPVOID,
        ]
        self.nt.NtQueryObject.restype = wt.ULONG
        self.nt.NtQueryInformationToken.argtypes = [
            wt.HANDLE,
            wt.ULONG,
            wt.LPVOID,
            wt.ULONG,
            wt.LPVOID,
        ]
        self.nt.NtQueryInformationToken.restype = wt.ULONG
        self.nt.NtCreateEvent.argtypes = [
            wt.LPVOID,
            wt.ULONG,
            wt.LPVOID,
            wt.ULONG,
            ctypes.c_ubyte,
        ]
        self.nt.NtCreateEvent.restype = wt.ULONG
        self.nt.NtOpenProcessToken.argtypes = [wt.HANDLE, wt.ULONG, wt.LPVOID]
        self.nt.NtOpenProcessToken.restype = wt.ULONG

    def open_default_handle(self, family: str) -> tuple[int | None, bool]:
        """Returns (handle, should_close)."""
        if family == "process":
            return (-1, False)
        if family == "thread":
            return (-2, False)
        if family == "system":
            return (None, False)
        if family == "object":
            h = self.wt.HANDLE()
            status = self.nt.NtCreateEvent(ctypes.byref(h), 0x001F_0003, None, 0, 0)
            if status != STATUS_SUCCESS:
                raise RuntimeError(f"NtCreateEvent failed: {_hx(status)}")
            return (h.value, True)
        if family == "token":
            h = self.wt.HANDLE()
            status = self.nt.NtOpenProcessToken(self.wt.HANDLE(-1), 0x0008, ctypes.byref(h))
            if status != STATUS_SUCCESS:
                raise RuntimeError(f"NtOpenProcessToken failed: {_hx(status)}")
            return (h.value, True)
        raise ValueError(f"unsupported family: {family}")

    def duplicate_handle(self, source: int, access: int) -> tuple[int, int | None]:
        out = self.wt.HANDLE()
        status = self.nt.NtDuplicateObject(
            self.wt.HANDLE(-1),
            self.wt.HANDLE(source),
            self.wt.HANDLE(-1),
            ctypes.byref(out),
            access,
            0,
            0,
        )
        return (status & 0xFFFF_FFFF, out.value if status == STATUS_SUCCESS else None)

    def close(self, handle: int) -> None:
        self.nt.NtClose(self.wt.HANDLE(handle))

    def query(
        self,
        family: str,
        handle: int | None,
        class_id: int,
        length: int,
        misalign: int = 0,
        null_retlen: bool = False,
    ) -> dict[str, Any]:
        alloc = max(length + misalign + 16, 16)
        raw = (ctypes.c_ubyte * alloc)()
        sentinel = 0xA5
        for idx in range(alloc):
            raw[idx] = sentinel
        base_addr = ctypes.addressof(raw)
        # Ensure base_addr is 8-aligned before adding misalign
        align_pad = (8 - (base_addr % 8)) % 8
        ptr_val = base_addr + align_pad + misalign
        buf_ptr = ctypes.c_void_p(ptr_val)
        ret_len = self.wt.ULONG(0xDEAD_BEEF)
        ret_ptr = None if null_retlen else ctypes.byref(ret_len)

        if family == "process":
            status = self.nt.NtQueryInformationProcess(
                self.wt.HANDLE(handle), class_id, buf_ptr, length, ret_ptr
            )
        elif family == "thread":
            status = self.nt.NtQueryInformationThread(
                self.wt.HANDLE(handle), class_id, buf_ptr, length, ret_ptr
            )
        elif family == "system":
            status = self.nt.NtQuerySystemInformation(class_id, buf_ptr, length, ret_ptr)
        elif family == "object":
            status = self.nt.NtQueryObject(
                self.wt.HANDLE(handle), class_id, buf_ptr, length, ret_ptr
            )
        elif family == "token":
            status = self.nt.NtQueryInformationToken(
                self.wt.HANDLE(handle), class_id, buf_ptr, length, ret_ptr
            )
        else:
            raise ValueError(f"unsupported family: {family}")

        slice_start = align_pad + misalign
        after = bytes(raw[slice_start : slice_start + length])
        before = bytes([sentinel] * length)
        written = _written_ranges(before, after) if (status == STATUS_SUCCESS and length <= 256) else []
        return {
            "status": status & 0xFFFF_FFFF,
            "status_hex": _hx(status),
            "return_length": None if null_retlen else int(ret_len.value),
            "written_ranges": written,
        }


def probe_family(family: str, class_ids: list[int]) -> dict[str, Any]:
    """Run an automated live black-box sweep for `family` over `class_ids`."""
    caller = _WindowsNtCaller()
    default_handle, should_close = caller.open_default_handle(family)

    # Pre-duplicate handles for each candidate access mask
    access_handles: list[tuple[int, int]] = []
    try:
        if default_handle is not None:
            for mask in FAMILY_ACCESS_CANDIDATES.get(family, []):
                st, dup = caller.duplicate_handle(default_handle, mask)
                if st == STATUS_SUCCESS and dup is not None:
                    access_handles.append((mask, dup))

        contracts: list[dict[str, Any]] = []
        for class_id in class_ids:
            contracts.append(
                _probe_single_class(caller, family, default_handle, access_handles, class_id)
            )
    finally:
        for _, h in access_handles:
            caller.close(h)
        if should_close and default_handle is not None:
            caller.close(default_handle)

    winver = sys.getwindowsversion()
    return {
        "schema_version": 1,
        "evidence_class": "black-box",
        "family": family,
        "syscall": FAMILY_SYSCALL_NAME[family],
        "host_os": {
            "platform": platform.platform(),
            "major": winver.major,
            "minor": winver.minor,
            "build": winver.build,
        },
        "probed_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "contracts": contracts,
    }


def _probe_single_class(
    caller: _WindowsNtCaller,
    family: str,
    default_handle: int | None,
    access_handles: list[tuple[int, int]],
    class_id: int,
    max_hint_bytes: int = 16384,
) -> dict[str, Any]:
    name = KNOWN_CLASS_NAMES.get(family, {}).get(class_id, f"{family.capitalize()}Class{class_id}")

    # Fast pre-check on 3 sentinel lengths (0, 4, 64) to skip unsupported/invalid classes
    # without issuing 26 redundant syscalls per unsupported class.
    fast_probe = [0, 4, 64]
    results: dict[int, dict[str, Any]] = {}
    for length in fast_probe:
        results[length] = caller.query(family, default_handle, class_id, length)
    fast_statuses = {results[l]["status"] for l in fast_probe}
    if len(fast_statuses) == 1:
        only_status = next(iter(fast_statuses))
        if only_status in EARLY_EXIT_UNSUPPORTED_STATUSES:
            return {
                "class_id": class_id,
                "name": name,
                "supported": False,
                "unsupported_status": only_status,
                "unsupported_status_hex": _hx(only_status),
                "length_rule": {"kind": "any"},
                "length_error": STATUS_INFO_LENGTH_MISMATCH,
                "alignment": 1,
                "required_access_any": 0,
                "validation_order": "AccessThenLength",
                "null_retlen_accepted": None,
                "written_ranges": [],
            }

    # Phase 1: sweep default lengths and discover Windows-hinted return lengths
    lengths_to_try = list(DEFAULT_PROBE_LENGTHS)
    for l in fast_probe:
        res = results[l]
        ret_len = res["return_length"]
        if (
            res["status"] in LENGTH_ERROR_STATUSES
            and ret_len is not None
            and 0 < ret_len <= max_hint_bytes
            and ret_len != 0xDEAD_BEEF
        ):
            for extra in (ret_len - 1, ret_len, ret_len + 1, ret_len + 4, ret_len + 8):
                if 0 <= extra <= max_hint_bytes and extra not in results:
                    lengths_to_try.append(extra)

    idx = 0
    while idx < len(lengths_to_try):
        length = lengths_to_try[idx]
        idx += 1
        if length in results or length < 0 or length > max_hint_bytes:
            continue
        res = caller.query(family, default_handle, class_id, length)
        results[length] = res
        ret_len = res["return_length"]
        if (
            res["status"] in LENGTH_ERROR_STATUSES
            and ret_len is not None
            and 0 < ret_len <= max_hint_bytes
            and ret_len != 0xDEAD_BEEF
        ):
            for extra in (ret_len - 1, ret_len, ret_len + 1, ret_len + 4, ret_len + 8):
                if 0 <= extra <= max_hint_bytes and extra not in results:
                    lengths_to_try.append(extra)

    success_lengths = sorted(l for l, r in results.items() if r["status"] == STATUS_SUCCESS)
    length_err_statuses = [r["status"] for r in results.values() if r["status"] in LENGTH_ERROR_STATUSES]
    primary_length_err = (
        max(set(length_err_statuses), key=length_err_statuses.count)
        if length_err_statuses
        else STATUS_INFO_LENGTH_MISMATCH
    )

    if not success_lengths:
        statuses = [r["status"] for r in results.values()]
        dominant = max(set(statuses), key=statuses.count)
        return {
            "class_id": class_id,
            "name": name,
            "supported": False,
            "unsupported_status": dominant,
            "unsupported_status_hex": _hx(dominant),
            "length_rule": {"kind": "any"},
            "length_error": primary_length_err,
            "alignment": 1,
            "required_access_any": 0,
            "validation_order": "AccessThenLength",
            "null_retlen_accepted": None,
            "written_ranges": [],
        }

    min_ok = success_lengths[0]
    # Check whether sizes strictly above min_ok keep succeeding (variable/min rule) or fail (exact rule)
    max_tested = max(results.keys())
    larger_tested = [l for l in sorted(results.keys()) if l > min_ok]
    larger_all_ok = bool(larger_tested) and all(results[l]["status"] == STATUS_SUCCESS for l in larger_tested)

    if larger_all_ok and results[max_tested]["status"] == STATUS_SUCCESS:
        length_rule: dict[str, Any] = {"kind": "min", "min": min_ok}
    elif len(success_lengths) == 1:
        length_rule = {"kind": "exact", "length": success_lengths[0]}
    else:
        length_rule = {"kind": "exact_one_of", "lengths": success_lengths}

    # Phase 2: alignment probe at a known-good length
    alignment = 1
    for offset, req_align in ((1, 2), (2, 4), (4, 8)):
        mis = caller.query(family, default_handle, class_id, min_ok, misalign=offset)
        if mis["status"] == STATUS_DATATYPE_MISALIGNMENT:
            alignment = req_align
    # Check if alignment error beats length error (misalign=1 with non-zero wrong length)
    validation_order = "AccessThenLength"
    if alignment > 1:
        bad_len = (min_ok - 1) if min_ok > 1 else (min_ok + 1)
        mis_bad_len = caller.query(family, default_handle, class_id, bad_len, misalign=1)
        if mis_bad_len["status"] == STATUS_DATATYPE_MISALIGNMENT:
            validation_order = "AlignmentThenAccessThenLength"

    # Phase 3: null ReturnLength tolerance
    null_ret = caller.query(family, default_handle, class_id, min_ok, null_retlen=True)
    null_retlen_accepted = null_ret["status"] == STATUS_SUCCESS

    # Phase 4: access-mask probe across duplicated handles
    required_access_any = 0
    access_observations: dict[str, str] = {}
    if access_handles:
        zero_denied = False
        allowed_single_bits: list[int] = []
        for mask, h in access_handles:
            ar = caller.query(family, h, class_id, min_ok)
            access_observations[f"0x{mask:X}"] = ar["status_hex"]
            if mask == 0 and ar["status"] == STATUS_ACCESS_DENIED:
                zero_denied = True
            elif mask != 0 and (mask & (mask - 1)) == 0 and ar["status"] == STATUS_SUCCESS:
                allowed_single_bits.append(mask)
        if zero_denied and allowed_single_bits:
            for bit in allowed_single_bits:
                required_access_any |= bit

    return {
        "class_id": class_id,
        "name": name,
        "supported": True,
        "unsupported_status": None,
        "unsupported_status_hex": None,
        "length_rule": length_rule,
        "length_error": primary_length_err,
        "length_error_hex": _hx(primary_length_err),
        "alignment": alignment,
        "required_access_any": required_access_any,
        "required_access_any_hex": f"0x{required_access_any:X}",
        "validation_order": validation_order,
        "null_retlen_accepted": null_retlen_accepted,
        "written_ranges": results[min_ok]["written_ranges"],
        "access_observations": access_observations,
    }


def write_probe_ir(data: dict[str, Any], out_path: pathlib.Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
