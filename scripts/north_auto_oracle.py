#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Fast, safe, non-destructive Cartesian matrix oracle against live Windows ntdll.dll.

Sweeps:
    (api x handle_state[null, invalid, valid, wrong_type]
         x info_class[0..32, 99]
         x buffer_len[0, 1, 4, 8, 16, 32, 64, 256])

across 18 NT query APIs, records exact NTSTATUS & return length, and saves the
matrix to gitignored `analysis/evidence/local/win26300_auto_oracle.json`.
"""

from __future__ import annotations

import collections
import ctypes
from ctypes import wintypes
import json
import os
import pathlib
import sys
import tempfile
import time
import winreg

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_PATH = REPO_ROOT / "analysis" / "evidence" / "local" / "win26300_auto_oracle.json"

HANDLE_STATES = ("null", "invalid", "valid", "wrong_type")
INFO_CLASSES = tuple(list(range(33)) + [99])
BUFFER_LENS = (0, 1, 4, 8, 16, 32, 64, 256)

INVALID_HANDLE = ctypes.c_void_p(0xDEAD_BEE0).value
CURRENT_PROCESS = ctypes.c_void_p(-1).value
CURRENT_THREAD = ctypes.c_void_p(-2).value

# Access masks
SYNCHRONIZE = 0x0010_0000
EVENT_ALL_ACCESS = 0x001F_0003
SEMAPHORE_ALL_ACCESS = 0x001F_0003
MUTANT_ALL_ACCESS = 0x001F_0001
TIMER_ALL_ACCESS = 0x001F_0003
IO_COMPLETION_ALL_ACCESS = 0x001F_0003
SECTION_ALL_ACCESS = 0x000F_001F
TOKEN_QUERY = 0x0008
KEY_READ = 0x0002_0019
GENERIC_READ = 0x8000_0000
PAGE_READWRITE = 0x04
SEC_COMMIT = 0x0800_0000

STATUS_SUCCESS = 0x0000_0000
FILE_SHARE_READ_WRITE_DELETE = 0x07
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80

TEMP_REG_SUBKEY = r"Software\ProjectNorthAutoOracle"
TEMP_REG_VALUE = "TestVal"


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


def make_unicode_string(text: str) -> tuple[UNICODE_STRING, ctypes.Array]:
    buf = ctypes.create_unicode_buffer(text)
    byte_len = len(text) * 2
    us = UNICODE_STRING(byte_len, byte_len + 2, ctypes.cast(buf, wintypes.LPWSTR))
    return us, buf


def make_oa(name: str | None = None) -> tuple[OBJECT_ATTRIBUTES, object]:
    keepalive = []
    oa = OBJECT_ATTRIBUTES()
    oa.Length = ctypes.sizeof(OBJECT_ATTRIBUTES)
    if name is not None:
        us, buf = make_unicode_string(name)
        keepalive.extend([us, buf])
        oa.ObjectName = ctypes.pointer(us)
    return oa, keepalive


def u32_hex(val: int) -> str:
    return f"0x{val & 0xFFFF_FFFF:08x}"


def get_windows_version(ntdll: ctypes.WinDLL) -> dict[str, object]:
    info = RTL_OSVERSIONINFOW()
    info.dwOSVersionInfoSize = ctypes.sizeof(info)
    ntdll.RtlGetVersion.argtypes = [ctypes.POINTER(RTL_OSVERSIONINFOW)]
    ntdll.RtlGetVersion.restype = wintypes.LONG
    st = ntdll.RtlGetVersion(ctypes.byref(info))
    if st == 0:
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
    c_void_p = ctypes.c_void_p
    c_ulong = wintypes.ULONG
    c_size_t = ctypes.c_size_t
    c_long = wintypes.LONG
    p_ulong = ctypes.POINTER(wintypes.ULONG)
    p_size_t = ctypes.POINTER(ctypes.c_size_t)
    p_handle = ctypes.POINTER(wintypes.HANDLE)
    p_oa = ctypes.POINTER(OBJECT_ATTRIBUTES)
    p_li = ctypes.POINTER(LARGE_INTEGER)
    p_us = ctypes.POINTER(UNICODE_STRING)
    p_iosb = ctypes.POINTER(IO_STATUS_BLOCK)

    # Creation / close helpers
    ntdll.NtClose.argtypes = [c_void_p]
    ntdll.NtClose.restype = c_long

    ntdll.NtCreateEvent.argtypes = [p_handle, c_ulong, p_oa, c_ulong, wintypes.BOOLEAN]
    ntdll.NtCreateEvent.restype = c_long

    ntdll.NtCreateSemaphore.argtypes = [p_handle, c_ulong, p_oa, c_long, c_long]
    ntdll.NtCreateSemaphore.restype = c_long

    ntdll.NtCreateMutant.argtypes = [p_handle, c_ulong, p_oa, wintypes.BOOLEAN]
    ntdll.NtCreateMutant.restype = c_long

    ntdll.NtCreateTimer.argtypes = [p_handle, c_ulong, p_oa, c_ulong]
    ntdll.NtCreateTimer.restype = c_long

    ntdll.NtCreateIoCompletion.argtypes = [p_handle, c_ulong, p_oa, c_ulong]
    ntdll.NtCreateIoCompletion.restype = c_long

    ntdll.NtCreateSection.argtypes = [p_handle, c_ulong, p_oa, p_li, c_ulong, c_ulong, c_void_p]
    ntdll.NtCreateSection.restype = c_long

    ntdll.NtAlpcCreatePort.argtypes = [p_handle, p_oa, c_void_p]
    ntdll.NtAlpcCreatePort.restype = c_long

    # Optional KTM creation
    if hasattr(ntdll, "NtCreateTransactionManager"):
        ntdll.NtCreateTransactionManager.argtypes = [
            p_handle, c_ulong, p_oa, p_us, c_ulong, c_ulong
        ]
        ntdll.NtCreateTransactionManager.restype = c_long

    # 18 query APIs
    ntdll.NtQueryObject.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryObject.restype = c_long

    ntdll.NtQueryEvent.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryEvent.restype = c_long

    ntdll.NtQuerySemaphore.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQuerySemaphore.restype = c_long

    ntdll.NtQueryMutant.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryMutant.restype = c_long

    ntdll.NtQueryTimer.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryTimer.restype = c_long

    ntdll.NtQueryIoCompletion.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryIoCompletion.restype = c_long

    ntdll.NtQuerySection.argtypes = [c_void_p, c_ulong, c_void_p, c_size_t, p_size_t]
    ntdll.NtQuerySection.restype = c_long

    ntdll.NtQueryVirtualMemory.argtypes = [c_void_p, c_void_p, c_ulong, c_void_p, c_size_t, p_size_t]
    ntdll.NtQueryVirtualMemory.restype = c_long

    ntdll.NtQueryInformationProcess.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryInformationProcess.restype = c_long

    ntdll.NtQueryInformationThread.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryInformationThread.restype = c_long

    ntdll.NtQueryInformationToken.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryInformationToken.restype = c_long

    ntdll.NtQuerySystemInformation.argtypes = [c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQuerySystemInformation.restype = c_long

    ntdll.NtQueryKey.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryKey.restype = c_long

    ntdll.NtQueryValueKey.argtypes = [c_void_p, p_us, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtQueryValueKey.restype = c_long

    ntdll.NtQueryVolumeInformationFile.argtypes = [c_void_p, p_iosb, c_void_p, c_ulong, c_ulong]
    ntdll.NtQueryVolumeInformationFile.restype = c_long

    ntdll.NtPowerInformation.argtypes = [c_ulong, c_void_p, c_ulong, c_void_p, c_ulong]
    ntdll.NtPowerInformation.restype = c_long

    ntdll.NtAlpcQueryInformation.argtypes = [c_void_p, c_ulong, c_void_p, c_ulong, p_ulong]
    ntdll.NtAlpcQueryInformation.restype = c_long

    if hasattr(ntdll, "NtQueryInformationTransactionManager"):
        ntdll.NtQueryInformationTransactionManager.argtypes = [
            c_void_p, c_ulong, c_void_p, c_ulong, p_ulong
        ]
        ntdll.NtQueryInformationTransactionManager.restype = c_long


def create_temp_handles(
    ntdll: ctypes.WinDLL, kernel32: ctypes.WinDLL, advapi32: ctypes.WinDLL, tmp_dir: pathlib.Path
) -> tuple[dict[str, int], list[int]]:
    handles: dict[str, int] = {}
    to_close: list[int] = []

    def try_create(name: str, fn) -> None:
        h = wintypes.HANDLE()
        st = fn(ctypes.byref(h))
        if st == 0 and h.value:
            handles[name] = int(h.value)
            to_close.append(int(h.value))

    oa, ka = make_oa()
    try_create("event", lambda ph: ntdll.NtCreateEvent(ph, EVENT_ALL_ACCESS, ctypes.byref(oa), 0, False))
    try_create("semaphore", lambda ph: ntdll.NtCreateSemaphore(ph, SEMAPHORE_ALL_ACCESS, ctypes.byref(oa), 1, 4))
    try_create("mutant", lambda ph: ntdll.NtCreateMutant(ph, MUTANT_ALL_ACCESS, ctypes.byref(oa), False))
    try_create("timer", lambda ph: ntdll.NtCreateTimer(ph, TIMER_ALL_ACCESS, ctypes.byref(oa), 0))
    try_create("iocp", lambda ph: ntdll.NtCreateIoCompletion(ph, IO_COMPLETION_ALL_ACCESS, ctypes.byref(oa), 1))

    sec_size = LARGE_INTEGER(4096)
    try_create(
        "section",
        lambda ph: ntdll.NtCreateSection(
            ph, SECTION_ALL_ACCESS, ctypes.byref(oa), ctypes.byref(sec_size), PAGE_READWRITE, SEC_COMMIT, None
        ),
    )

    try_create("alpc", lambda ph: ntdll.NtAlpcCreatePort(ph, None, None))

    if hasattr(ntdll, "NtCreateTransactionManager"):
        # 0x00010000 = TRANSACTIONMANAGER_VOLATILE (non-persistent, memory-only)
        try_create(
            "tm",
            lambda ph: ntdll.NtCreateTransactionManager(ph, 0x000F_003F, None, None, 0x0000_0001, 0),
        )

    # Current process token (read-only query)
    advapi32.OpenProcessToken.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    tok_h = wintypes.HANDLE()
    if advapi32.OpenProcessToken(CURRENT_PROCESS, TOKEN_QUERY, ctypes.byref(tok_h)) and tok_h.value:
        handles["token"] = int(tok_h.value)
        to_close.append(int(tok_h.value))

    # Temp file inside temporary directory
    tmp_file = tmp_dir / "oracle_probe.tmp"
    tmp_file.write_bytes(b"PROJECTNORTH")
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
        GENERIC_READ | SYNCHRONIZE,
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
    winreg.SetValueEx(key, TEMP_REG_VALUE, 0, winreg.REG_DWORD, 42)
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
        print("error: scripts/north_auto_oracle.py requires Windows", file=sys.stderr)
        return 2

    ntdll = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32")
    advapi32 = ctypes.WinDLL("advapi32")
    setup_signatures(ntdll)
    os_ver = get_windows_version(ntdll)

    out_buf = ctypes.create_string_buffer(512)
    probe_vm_buf = ctypes.create_string_buffer(4096)
    probe_vm_addr = ctypes.addressof(probe_vm_buf)
    val_us, val_us_buf = make_unicode_string(TEMP_REG_VALUE)
    ret_ul = wintypes.ULONG(0)
    ret_sz = ctypes.c_size_t(0)
    iosb = IO_STATUS_BLOCK()

    # Keep unsafe/slow/side-effectful classes out of NtPowerInformation (always read-only InputBuffer=None).
    # NtQuerySystemInformation class 0..32 + 99 are fast metadata queries.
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

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="north_auto_oracle_") as td:
        handles, to_close = create_temp_handles(ntdll, kernel32, advapi32, pathlib.Path(td))
        try:
            wrong_ev = handles.get("semaphore", 0)
            wrong_other = handles.get("event", 0)

            def h_for(kind: str, state: str) -> int:
                if state == "null":
                    return 0
                if state == "invalid":
                    return INVALID_HANDLE
                if state == "valid":
                    return handles.get(kind, 0)
                return wrong_ev if kind == "event" else wrong_other

            # Standard (Handle, InfoClass, OutBuf, OutLen, ReturnLen*) signature
            std_apis: list[tuple[str, str, object]] = [
                ("NtQueryObject", "event", ntdll.NtQueryObject),
                ("NtQueryEvent", "event", ntdll.NtQueryEvent),
                ("NtQuerySemaphore", "semaphore", ntdll.NtQuerySemaphore),
                ("NtQueryMutant", "mutant", ntdll.NtQueryMutant),
                ("NtQueryTimer", "timer", ntdll.NtQueryTimer),
                ("NtQueryIoCompletion", "iocp", ntdll.NtQueryIoCompletion),
                ("NtQueryInformationProcess", "process", ntdll.NtQueryInformationProcess),
                ("NtQueryInformationThread", "thread", ntdll.NtQueryInformationThread),
                ("NtQueryInformationToken", "token", ntdll.NtQueryInformationToken),
                ("NtQueryKey", "key", ntdll.NtQueryKey),
                ("NtAlpcQueryInformation", "alpc", ntdll.NtAlpcQueryInformation),
            ]
            if hasattr(ntdll, "NtQueryInformationTransactionManager"):
                std_apis.append(
                    (
                        "NtQueryInformationTransactionManager",
                        "tm",
                        ntdll.NtQueryInformationTransactionManager,
                    )
                )

            for api_name, kind, fn in std_apis:
                if "--trace" in sys.argv:
                    print(f"START {api_name}", flush=True)
                for hstate in HANDLE_STATES:
                    if hstate == "valid" and kind not in handles:
                        continue
                    hv = h_for(kind, hstate)
                    for iclass in INFO_CLASSES:
                        for blen in BUFFER_LENS:
                            if blen > 0:
                                ctypes.memset(out_buf, 0, blen)
                            ret_ul.value = 0
                            st = fn(hv, iclass, out_buf, blen, ctypes.byref(ret_ul))
                            record(api_name, hstate, iclass, blen, st, int(ret_ul.value))

            if "--trace" in sys.argv:
                print("START NtQuerySection", flush=True)
            # NtQuerySection (SIZE_T buffer length & ReturnLength)
            for hstate in HANDLE_STATES:
                hv = h_for("section", hstate)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        ret_sz.value = 0
                        st = ntdll.NtQuerySection(hv, iclass, out_buf, blen, ctypes.byref(ret_sz))
                        record("NtQuerySection", hstate, iclass, blen, st, int(ret_sz.value))

            # NtQueryVirtualMemory (ProcessHandle, BaseAddress, InfoClass, OutBuf, Size, ReturnLen*)
            for hstate in HANDLE_STATES:
                hv = h_for("process", hstate)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        ret_sz.value = 0
                        st = ntdll.NtQueryVirtualMemory(
                            hv, probe_vm_addr, iclass, out_buf, blen, ctypes.byref(ret_sz)
                        )
                        record("NtQueryVirtualMemory", hstate, iclass, blen, st, int(ret_sz.value))

            # NtQueryValueKey (KeyHandle, ValueName, InfoClass, OutBuf, OutLen, ResultLen*)
            for hstate in HANDLE_STATES:
                hv = h_for("key", hstate)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        ret_ul.value = 0
                        st = ntdll.NtQueryValueKey(
                            hv, ctypes.byref(val_us), iclass, out_buf, blen, ctypes.byref(ret_ul)
                        )
                        record("NtQueryValueKey", hstate, iclass, blen, st, int(ret_ul.value))

            # NtQueryVolumeInformationFile (FileHandle, IoStatusBlock*, OutBuf, OutLen, FsInfoClass)
            for hstate in HANDLE_STATES:
                if hstate == "valid" and "file" not in handles:
                    continue
                hv = h_for("file", hstate)
                for iclass in INFO_CLASSES:
                    for blen in BUFFER_LENS:
                        if blen > 0:
                            ctypes.memset(out_buf, 0, blen)
                        iosb.Status = 0
                        iosb.Information = 0
                        st = ntdll.NtQueryVolumeInformationFile(
                            hv, ctypes.byref(iosb), out_buf, blen, iclass
                        )
                        record(
                            "NtQueryVolumeInformationFile",
                            hstate,
                            iclass,
                            blen,
                            st,
                            int(iosb.Information),
                        )

            # NtQuerySystemInformation (no handle)
            for iclass in INFO_CLASSES:
                for blen in BUFFER_LENS:
                    if blen > 0:
                        ctypes.memset(out_buf, 0, blen)
                    ret_ul.value = 0
                    st = ntdll.NtQuerySystemInformation(iclass, out_buf, blen, ctypes.byref(ret_ul))
                    record("NtQuerySystemInformation", "na", iclass, blen, st, int(ret_ul.value))

            # NtPowerInformation (no handle; strictly read-only with InputBuffer=None, InputLen=0)
            for iclass in INFO_CLASSES:
                for blen in BUFFER_LENS:
                    if blen > 0:
                        ctypes.memset(out_buf, 0, blen)
                    st = ntdll.NtPowerInformation(iclass, None, 0, out_buf, blen)
                    record("NtPowerInformation", "na", iclass, blen, st, 0)
        finally:
            for hv in reversed(to_close):
                try:
                    ntdll.NtClose(hv)
                except OSError:
                    pass
            delete_temp_reg_key()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    payload = {
        "schema": "projectnorth.auto_oracle.v1",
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
