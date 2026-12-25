#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Auto-Oracle v2: fast, safe, non-destructive Cartesian sweep of 24 more NT APIs
against live unmodified Windows ntdll.dll.

Outputs compact matrix to gitignored `analysis/evidence/local/win26300_auto_oracle_v2.json`.
"""

from __future__ import annotations

import collections
import ctypes
from ctypes import wintypes
import json
import pathlib
import sys
import tempfile
import time
import winreg

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_PATH = REPO_ROOT / "analysis" / "evidence" / "local" / "win26300_auto_oracle_v2.json"

HANDLE_STATES = ("null", "invalid", "valid", "wrong_type")
HANDLE_STATES_SAFE_NO_VALID = ("null", "invalid", "wrong_type")
INFO_CLASSES = tuple(range(25))  # 0..24
BUFFER_LENS = (0, 1, 4, 8, 16, 64, 256)

INVALID_HANDLE = ctypes.c_void_p(0xDEAD_BEE0).value
CURRENT_PROCESS = ctypes.c_void_p(-1).value
CURRENT_THREAD = ctypes.c_void_p(-2).value

SYNCHRONIZE = 0x0010_0000
EVENT_ALL_ACCESS = 0x001F_0003
SEMAPHORE_ALL_ACCESS = 0x001F_0003
MUTANT_ALL_ACCESS = 0x001F_0001
TIMER_ALL_ACCESS = 0x001F_0003
JOB_OBJECT_ALL_ACCESS = 0x001F_001F
GENERIC_READ = 0x8000_0000
GENERIC_WRITE = 0x4000_0000
FILE_SHARE_READ_WRITE_DELETE = 0x07
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
DUPLICATE_SAME_ACCESS = 0x0000_0002

TEMP_REG_SUBKEY = r"Software\ProjectNorthAutoOracleV2"


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("RootDirectory", wintypes.HANDLE),
        ("ObjectName", ctypes.POINTER(UNICODE_STRING)),
        ("Attributes", wintypes.ULONG),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class LARGE_INTEGER(ctypes.Structure):
    _fields_ = [("QuadPart", ctypes.c_int64)]


class IO_STATUS_BLOCK(ctypes.Structure):
    _fields_ = [
        ("Status", wintypes.ULONG),
        ("Reserved", ctypes.c_ulong),
        ("Information", ctypes.c_size_t),
    ]


class RTL_OSVERSIONINFOW(ctypes.Structure):
    _fields_ = [
        ("dwOSVersionInfoSize", wintypes.ULONG),
        ("dwMajorVersion", wintypes.ULONG),
        ("dwMinorVersion", wintypes.ULONG),
        ("dwBuildNumber", wintypes.ULONG),
        ("dwPlatformId", wintypes.ULONG),
        ("szCSDVersion", wintypes.WCHAR * 128),
    ]


def u32_hex(val: int) -> str:
    return f"0x{val & 0xFFFF_FFFF:08x}"


def get_windows_version(ntdll: ctypes.WinDLL) -> dict[str, object]:
    info = RTL_OSVERSIONINFOW()
    info.dwOSVersionInfoSize = ctypes.sizeof(info)
    ntdll.RtlGetVersion.argtypes = [ctypes.POINTER(RTL_OSVERSIONINFOW)]
    ntdll.RtlGetVersion.restype = wintypes.LONG
    if ntdll.RtlGetVersion(ctypes.byref(info)) == 0:
        return {
            "major": int(info.dwMajorVersion),
            "minor": int(info.dwMinorVersion),
            "build": int(info.dwBuildNumber),
            "string": f"{info.dwMajorVersion}.{info.dwMinorVersion}.{info.dwBuildNumber}",
        }
    v = sys.getwindowsversion()
    return {
        "major": v.major,
        "minor": v.minor,
        "build": v.build,
        "string": f"{v.major}.{v.minor}.{v.build}",
    }


def setup_signatures(ntdll: ctypes.WinDLL) -> None:
    vp = ctypes.c_void_p
    ul = wintypes.ULONG
    lg = wintypes.LONG
    bl = wintypes.BOOLEAN
    pul = ctypes.POINTER(wintypes.ULONG)
    plg = ctypes.POINTER(wintypes.LONG)
    ph = ctypes.POINTER(wintypes.HANDLE)
    poa = ctypes.POINTER(OBJECT_ATTRIBUTES)
    pli = ctypes.POINTER(LARGE_INTEGER)
    piosb = ctypes.POINTER(IO_STATUS_BLOCK)
    pushort = ctypes.POINTER(wintypes.USHORT)

    ntdll.NtClose.argtypes = [vp]
    ntdll.NtClose.restype = lg

    ntdll.NtCreateEvent.argtypes = [ph, ul, poa, ul, bl]
    ntdll.NtCreateEvent.restype = lg
    ntdll.NtCreateSemaphore.argtypes = [ph, ul, poa, lg, lg]
    ntdll.NtCreateSemaphore.restype = lg
    ntdll.NtCreateMutant.argtypes = [ph, ul, poa, bl]
    ntdll.NtCreateMutant.restype = lg
    ntdll.NtCreateTimer.argtypes = [ph, ul, poa, ul]
    ntdll.NtCreateTimer.restype = lg
    ntdll.NtCreateJobObject.argtypes = [ph, ul, poa]
    ntdll.NtCreateJobObject.restype = lg
    ntdll.NtAlpcCreatePort.argtypes = [ph, poa, vp]
    ntdll.NtAlpcCreatePort.restype = lg

    # 24 target NT APIs
    ntdll.NtSetEvent.argtypes = [vp, plg]
    ntdll.NtSetEvent.restype = lg
    ntdll.NtResetEvent.argtypes = [vp, plg]
    ntdll.NtResetEvent.restype = lg
    ntdll.NtPulseEvent.argtypes = [vp, plg]
    ntdll.NtPulseEvent.restype = lg
    ntdll.NtReleaseSemaphore.argtypes = [vp, lg, plg]
    ntdll.NtReleaseSemaphore.restype = lg
    ntdll.NtReleaseMutant.argtypes = [vp, plg]
    ntdll.NtReleaseMutant.restype = lg
    ntdll.NtCancelTimer.argtypes = [vp, ctypes.POINTER(bl)]
    ntdll.NtCancelTimer.restype = lg
    ntdll.NtWaitForSingleObject.argtypes = [vp, bl, pli]
    ntdll.NtWaitForSingleObject.restype = lg
    ntdll.NtDuplicateObject.argtypes = [vp, vp, vp, ph, ul, ul, ul]
    ntdll.NtDuplicateObject.restype = lg

    ntdll.NtQueryInformationFile.argtypes = [vp, piosb, vp, ul, ul]
    ntdll.NtQueryInformationFile.restype = lg
    ntdll.NtSetInformationFile.argtypes = [vp, piosb, vp, ul, ul]
    ntdll.NtSetInformationFile.restype = lg
    ntdll.NtQueryInformationJobObject.argtypes = [vp, ul, vp, ul, pul]
    ntdll.NtQueryInformationJobObject.restype = lg
    ntdll.NtSetInformationJobObject.argtypes = [vp, ul, vp, ul]
    ntdll.NtSetInformationJobObject.restype = lg
    ntdll.NtQueryInformationPort.argtypes = [vp, ul, vp, ul, pul]
    ntdll.NtQueryInformationPort.restype = lg

    ntdll.NtSetInformationThread.argtypes = [vp, ul, vp, ul]
    ntdll.NtSetInformationThread.restype = lg
    ntdll.NtSetInformationProcess.argtypes = [vp, ul, vp, ul]
    ntdll.NtSetInformationProcess.restype = lg
    ntdll.NtSetInformationObject.argtypes = [vp, ul, vp, ul]
    ntdll.NtSetInformationObject.restype = lg
    ntdll.NtSetInformationKey.argtypes = [vp, ul, vp, ul]
    ntdll.NtSetInformationKey.restype = lg

    ntdll.NtQueryDebugFilterState.argtypes = [ul, ul]
    ntdll.NtQueryDebugFilterState.restype = ul
    ntdll.NtSetDebugFilterState.argtypes = [ul, ul, bl]
    ntdll.NtSetDebugFilterState.restype = lg
    ntdll.NtQueryDefaultLocale.argtypes = [bl, pul]
    ntdll.NtQueryDefaultLocale.restype = lg
    ntdll.NtQueryDefaultUILanguage.argtypes = [pushort]
    ntdll.NtQueryDefaultUILanguage.restype = lg
    ntdll.NtQueryPerformanceCounter.argtypes = [pli, pli]
    ntdll.NtQueryPerformanceCounter.restype = lg
    ntdll.NtQuerySystemTime.argtypes = [pli]
    ntdll.NtQuerySystemTime.restype = lg
    ntdll.NtQueryTimerResolution.argtypes = [pul, pul, pul]
    ntdll.NtQueryTimerResolution.restype = lg


def create_temp_handles(
    ntdll: ctypes.WinDLL, kernel32: ctypes.WinDLL, tmp_dir: pathlib.Path
) -> tuple[dict[str, int], list[int]]:
    handles: dict[str, int] = {}
    to_close: list[int] = []

    def try_create(name: str, fn) -> None:
        h = wintypes.HANDLE()
        if fn(ctypes.byref(h)) == 0 and h.value:
            handles[name] = int(h.value)
            to_close.append(int(h.value))

    oa = OBJECT_ATTRIBUTES()
    oa.Length = ctypes.sizeof(OBJECT_ATTRIBUTES)

    try_create("event", lambda ph: ntdll.NtCreateEvent(ph, EVENT_ALL_ACCESS, ctypes.byref(oa), 0, False))
    try_create("semaphore", lambda ph: ntdll.NtCreateSemaphore(ph, SEMAPHORE_ALL_ACCESS, ctypes.byref(oa), 1, 8))
    try_create("mutant", lambda ph: ntdll.NtCreateMutant(ph, MUTANT_ALL_ACCESS, ctypes.byref(oa), False))
    try_create("timer", lambda ph: ntdll.NtCreateTimer(ph, TIMER_ALL_ACCESS, ctypes.byref(oa), 0))
    try_create("job", lambda ph: ntdll.NtCreateJobObject(ph, JOB_OBJECT_ALL_ACCESS, ctypes.byref(oa)))
    try_create("port", lambda ph: ntdll.NtAlpcCreatePort(ph, None, None))

    # Temp file inside temporary directory
    tmp_file = tmp_dir / "oracle_v2.tmp"
    tmp_file.write_bytes(b"PROJECTNORTH-V2")
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    fh = kernel32.CreateFileW(
        str(tmp_file),
        GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        FILE_SHARE_READ_WRITE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if fh and fh != ctypes.c_void_p(-1).value:
        handles["file"] = int(fh)
        to_close.append(int(fh))

    # Temp registry key under HKCU
    key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, TEMP_REG_SUBKEY, 0, winreg.KEY_ALL_ACCESS)
    handles["key"] = int(key.Detach())
    to_close.append(handles["key"])

    handles["process"] = int(CURRENT_PROCESS)
    handles["thread"] = int(CURRENT_THREAD)
    return handles, to_close


def delete_temp_reg_key() -> None:
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, TEMP_REG_SUBKEY)
    except OSError:
        pass


def main() -> int:
    if sys.platform != "win32":
        print("error: scripts/north_auto_oracle_v2.py requires Windows", file=sys.stderr)
        return 2

    ntdll = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32")
    setup_signatures(ntdll)
    os_ver = get_windows_version(ntdll)

    out_buf = ctypes.create_string_buffer(512)
    prev_lg = wintypes.LONG(0)
    prev_bl = wintypes.BOOLEAN(0)
    ret_ul = wintypes.ULONG(0)
    out_u16 = wintypes.USHORT(0)
    out_ul1 = wintypes.ULONG(0)
    out_ul2 = wintypes.ULONG(0)
    out_ul3 = wintypes.ULONG(0)
    out_li1 = LARGE_INTEGER(0)
    out_li2 = LARGE_INTEGER(0)
    zero_timeout = LARGE_INTEGER(0)
    iosb = IO_STATUS_BLOCK()
    dup_h = wintypes.HANDLE(0)

    records: list[list[object]] = []
    per_api_counts: collections.Counter[str] = collections.Counter()
    unique_statuses: set[str] = set()
    status_histogram: collections.Counter[str] = collections.Counter()

    def record(api: str, hstate: str, iclass: int, blen: int, status: int, retlen: int) -> None:
        st_hex = u32_hex(status)
        records.append([api, hstate, iclass, blen, st_hex, retlen])
        per_api_counts[api] += 1
        unique_statuses.add(st_hex)
        status_histogram[st_hex] += 1

    trace = "--trace" in sys.argv
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="north_auto_oracle_v2_") as td:
        handles, to_close = create_temp_handles(ntdll, kernel32, pathlib.Path(td))
        try:
            def h_for(kind: str, state: str) -> int:
                if state == "null":
                    return 0
                if state == "invalid":
                    return INVALID_HANDLE
                if state == "valid":
                    return handles.get(kind, 0)
                # Guaranteed wrong type for every tested object kind.
                if kind == "event":
                    return handles.get("semaphore", 0)
                if kind == "key":
                    return handles.get("event", 0)
                return handles.get("key", handles.get("event", 0))

            # 1-3: NtSetEvent, NtResetEvent, NtPulseEvent (temp event)
            for name, fn in (
                ("NtSetEvent", ntdll.NtSetEvent),
                ("NtResetEvent", ntdll.NtResetEvent),
                ("NtPulseEvent", ntdll.NtPulseEvent),
            ):
                if trace:
                    print(f"START {name}", flush=True)
                for hs in HANDLE_STATES:
                    hv = h_for("event", hs)
                    for use_prev in (0, 1):
                        prev_lg.value = 0
                        p = ctypes.byref(prev_lg) if use_prev else None
                        st = fn(hv, p)
                        record(name, hs, use_prev, 4 if use_prev else 0, st, int(prev_lg.value))

            # 4: NtReleaseSemaphore (temp semaphore, release_count in [0, 1, -1])
            if trace:
                print("START NtReleaseSemaphore", flush=True)
            for hs in HANDLE_STATES:
                hv = h_for("semaphore", hs)
                for rcnt in (-1, 0, 1):
                    for use_prev in (0, 1):
                        prev_lg.value = 0
                        p = ctypes.byref(prev_lg) if use_prev else None
                        st = ntdll.NtReleaseSemaphore(hv, rcnt, p)
                        record("NtReleaseSemaphore", hs, rcnt, 4 if use_prev else 0, st, int(prev_lg.value))

            # 5: NtReleaseMutant (temp mutant)
            if trace:
                print("START NtReleaseMutant", flush=True)
            for hs in HANDLE_STATES:
                hv = h_for("mutant", hs)
                for use_prev in (0, 1):
                    prev_lg.value = 0
                    p = ctypes.byref(prev_lg) if use_prev else None
                    st = ntdll.NtReleaseMutant(hv, p)
                    record("NtReleaseMutant", hs, use_prev, 4 if use_prev else 0, st, int(prev_lg.value))

            # 6: NtCancelTimer (temp timer)
            if trace:
                print("START NtCancelTimer", flush=True)
            for hs in HANDLE_STATES:
                hv = h_for("timer", hs)
                for use_prev in (0, 1):
                    prev_bl.value = 0
                    p = ctypes.byref(prev_bl) if use_prev else None
                    st = ntdll.NtCancelTimer(hv, p)
                    record("NtCancelTimer", hs, use_prev, 1 if use_prev else 0, st, int(prev_bl.value))

            # 7: NtWaitForSingleObject (ALWAYS zero timeout, never blocks!)
            if trace:
                print("START NtWaitForSingleObject", flush=True)
            for hs in HANDLE_STATES:
                hv = h_for("event", hs)
                for alertable in (0, 1):
                    st = ntdll.NtWaitForSingleObject(hv, bool(alertable), ctypes.byref(zero_timeout))
                    record("NtWaitForSingleObject", hs, alertable, 8, st, 0)

            # 8: NtDuplicateObject (never DUPLICATE_CLOSE_SOURCE; close returned handle immediately)
            if trace:
                print("START NtDuplicateObject", flush=True)
            for hs in HANDLE_STATES:
                src_h = h_for("event", hs)
                for opts in (0, DUPLICATE_SAME_ACCESS):
                    for use_out in (0, 1):
                        dup_h.value = None
                        ph = ctypes.byref(dup_h) if use_out else None
                        st = ntdll.NtDuplicateObject(
                            CURRENT_PROCESS, src_h, CURRENT_PROCESS, ph, 0, 0, opts
                        )
                        record("NtDuplicateObject", hs, opts, 8 if use_out else 0, st, 0)
                        if st == 0 and dup_h.value:
                            ntdll.NtClose(dup_h.value)

            # 9-10: NtQueryInformationFile, NtSetInformationFile (temp file only, zeroed buf)
            for name, fn in (
                ("NtQueryInformationFile", ntdll.NtQueryInformationFile),
                ("NtSetInformationFile", ntdll.NtSetInformationFile),
            ):
                if trace:
                    print(f"START {name}", flush=True)
                for hs in HANDLE_STATES:
                    if hs == "valid" and "file" not in handles:
                        continue
                    hv = h_for("file", hs)
                    for iclass in INFO_CLASSES:
                        for blen in BUFFER_LENS:
                            if blen > 0:
                                ctypes.memset(out_buf, 0, blen)
                            iosb.Status = 0
                            iosb.Information = 0
                            st = fn(hv, ctypes.byref(iosb), out_buf, blen, iclass)
                            record(name, hs, iclass, blen, st, int(iosb.Information))

            # 11: NtQueryInformationJobObject (temp anonymous job)
            if trace:
                print("START NtQueryInformationJobObject", flush=True)
            for hs in HANDLE_STATES:
                if hs == "valid" and "job" not in handles:
                    continue
                hv = h_for("job", hs)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        ret_ul.value = 0
                        st = ntdll.NtQueryInformationJobObject(
                            hv, iclass, out_buf, blen, ctypes.byref(ret_ul)
                        )
                        record("NtQueryInformationJobObject", hs, iclass, blen, st, int(ret_ul.value))

            # 12: NtSetInformationJobObject (temp anonymous job)
            if trace:
                print("START NtSetInformationJobObject", flush=True)
            for hs in HANDLE_STATES:
                if hs == "valid" and "job" not in handles:
                    continue
                hv = h_for("job", hs)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        st = ntdll.NtSetInformationJobObject(hv, iclass, out_buf, blen)
                        record("NtSetInformationJobObject", hs, iclass, blen, st, 0)

            # 13: NtQueryInformationPort (temp ALPC port)
            if trace:
                print("START NtQueryInformationPort", flush=True)
            for hs in HANDLE_STATES:
                if hs == "valid" and "port" not in handles:
                    continue
                hv = h_for("port", hs)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        ret_ul.value = 0
                        st = ntdll.NtQueryInformationPort(
                            hv, iclass, out_buf, blen, ctypes.byref(ret_ul)
                        )
                        record("NtQueryInformationPort", hs, iclass, blen, st, int(ret_ul.value))

            # 14-15: NtSetInformationThread / NtSetInformationProcess (SAFE: no valid handle mutation!)
            for name, kind, fn in (
                ("NtSetInformationThread", "thread", ntdll.NtSetInformationThread),
                ("NtSetInformationProcess", "process", ntdll.NtSetInformationProcess),
            ):
                if trace:
                    print(f"START {name}", flush=True)
                for hs in HANDLE_STATES_SAFE_NO_VALID:
                    hv = h_for(kind, hs)
                    for iclass in INFO_CLASSES:
                        for blen in BUFFER_LENS:
                            if blen > 0:
                                ctypes.memset(out_buf, 0, blen)
                            st = fn(hv, iclass, out_buf, blen)
                            record(name, hs, iclass, blen, st, 0)

            # 16: NtSetInformationObject (temp event, zeroed buf)
            if trace:
                print("START NtSetInformationObject", flush=True)
            for hs in HANDLE_STATES:
                hv = h_for("event", hs)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        st = ntdll.NtSetInformationObject(hv, iclass, out_buf, blen)
                        record("NtSetInformationObject", hs, iclass, blen, st, 0)

            # 17: NtSetInformationKey (temp HKCU key, deleted in finally)
            if trace:
                print("START NtSetInformationKey", flush=True)
            for hs in HANDLE_STATES:
                hv = h_for("key", hs)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        st = ntdll.NtSetInformationKey(hv, iclass, out_buf, blen)
                        record("NtSetInformationKey", hs, iclass, blen, st, 0)

            # 18: NtQueryDebugFilterState
            if trace:
                print("START NtQueryDebugFilterState", flush=True)
            for comp_id in (0, 1, 10, 100, 999):
                for level in (0, 1, 2, 3, 31, 32):
                    st = ntdll.NtQueryDebugFilterState(comp_id, level)
                    record("NtQueryDebugFilterState", "na", comp_id, level, st, 0)

            # 19: NtSetDebugFilterState (state=False only)
            if trace:
                print("START NtSetDebugFilterState", flush=True)
            for comp_id in (0, 1, 100, 999):
                for level in (0, 1, 31, 32):
                    st = ntdll.NtSetDebugFilterState(comp_id, level, False)
                    record("NtSetDebugFilterState", "na", comp_id, level, st, 0)

            # 20: NtQueryDefaultLocale
            if trace:
                print("START NtQueryDefaultLocale", flush=True)
            for user_prof in (0, 1):
                for use_ptr in (0, 1):
                    ret_ul.value = 0
                    p = ctypes.byref(ret_ul) if use_ptr else None
                    st = ntdll.NtQueryDefaultLocale(bool(user_prof), p)
                    record("NtQueryDefaultLocale", "na", user_prof, 4 if use_ptr else 0, st, int(ret_ul.value))

            # 21: NtQueryDefaultUILanguage
            if trace:
                print("START NtQueryDefaultUILanguage", flush=True)
            for use_ptr in (0, 1):
                out_u16.value = 0
                p = ctypes.byref(out_u16) if use_ptr else None
                st = ntdll.NtQueryDefaultUILanguage(p)
                record("NtQueryDefaultUILanguage", "na", 0, 2 if use_ptr else 0, st, int(out_u16.value))

            # 22: NtQueryPerformanceCounter
            if trace:
                print("START NtQueryPerformanceCounter", flush=True)
            for use_cnt in (0, 1):
                for use_freq in (0, 1):
                    out_li1.QuadPart = 0
                    out_li2.QuadPart = 0
                    pc = ctypes.byref(out_li1) if use_cnt else None
                    pf = ctypes.byref(out_li2) if use_freq else None
                    st = ntdll.NtQueryPerformanceCounter(pc, pf)
                    record("NtQueryPerformanceCounter", "na", use_cnt, 8 if use_freq else 0, st, 0)

            # 23: NtQuerySystemTime
            if trace:
                print("START NtQuerySystemTime", flush=True)
            for use_ptr in (0, 1):
                out_li1.QuadPart = 0
                p = ctypes.byref(out_li1) if use_ptr else None
                st = ntdll.NtQuerySystemTime(p)
                record("NtQuerySystemTime", "na", 0, 8 if use_ptr else 0, st, 0)

            # 24: NtQueryTimerResolution
            if trace:
                print("START NtQueryTimerResolution", flush=True)
            for mask in range(8):
                p1 = ctypes.byref(out_ul1) if (mask & 1) else None
                p2 = ctypes.byref(out_ul2) if (mask & 2) else None
                p3 = ctypes.byref(out_ul3) if (mask & 4) else None
                st = ntdll.NtQueryTimerResolution(p1, p2, p3)
                record("NtQueryTimerResolution", "na", mask, 12 if mask == 7 else 0, st, 0)
        finally:
            for hv in reversed(to_close):
                try:
                    ntdll.NtClose(hv)
                except OSError:
                    pass
            delete_temp_reg_key()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    payload = {
        "schema": "projectnorth.auto_oracle.v2",
        "os_version": os_ver,
        "handle_states": list(HANDLE_STATES),
        "info_classes": list(INFO_CLASSES),
        "buffer_lens": list(BUFFER_LENS),
        "total_probes": len(records),
        "elapsed_ms": elapsed_ms,
        "unique_ntstatus_count": len(unique_statuses),
        "unique_ntstatuses": sorted(unique_statuses),
        "top_ntstatuses": dict(status_histogram.most_common(12)),
        "per_api_counts": dict(sorted(per_api_counts.items())),
        "handle_availability": sorted(handles.keys()),
        "record_format": ["api", "handle_state", "info_class", "buffer_len", "ntstatus", "return_length"],
        "records": records,
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"os_version: {os_ver['string']}")
    print(f"total_probes: {len(records)}")
    print(f"elapsed_ms: {elapsed_ms}")
    print(f"unique_ntstatuses: {len(unique_statuses)}")
    print(f"output: {OUT_PATH}")
    print(f"handles_created: {', '.join(sorted(handles.keys()))}")
    print("per_api_counts:")
    for api, cnt in sorted(per_api_counts.items()):
        print(f"  {api}: {cnt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
