#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Auto-Oracle v3: safe, non-destructive live Windows ntdll.dll probe matrix
for 15 Create/Open NT syscalls.

Covers:
  NtCreateEvent, NtCreateSemaphore, NtCreateMutant, NtCreateTimer,
  NtCreateSection, NtCreateIoCompletion, NtCreateKeyedEvent, NtCreateJobObject,
  NtCreatePort, NtOpenEvent, NtOpenSemaphore, NtOpenMutant, NtOpenTimer,
  NtOpenSection, NtOpenKey.

Writes compact black-box oracle JSON to gitignored:
  analysis/evidence/local/win26300_auto_oracle_v3.json
"""

from __future__ import annotations

import collections
import ctypes
from ctypes import wintypes
import json
import os
import pathlib
import sys
import time
import winreg

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_PATH = REPO_ROOT / "analysis" / "evidence" / "local" / "win26300_auto_oracle_v3.json"

INVALID_HANDLE = ctypes.c_void_p(0xDEAD_BEE0).value
EVENT_ALL_ACCESS = 0x001F_0003
SEMAPHORE_ALL_ACCESS = 0x001F_0003
MUTANT_ALL_ACCESS = 0x001F_0001
TIMER_ALL_ACCESS = 0x001F_0003
SECTION_ALL_ACCESS = 0x000F_001F
IO_COMPLETION_ALL_ACCESS = 0x001F_0003
KEYEDEVENT_ALL_ACCESS = 0x000F_0003
JOB_OBJECT_ALL_ACCESS = 0x001F_001F
KEY_ALL_ACCESS = 0x000F_003F
OBJ_CASE_INSENSITIVE = 0x0000_0040
PAGE_READWRITE = 0x04
SEC_COMMIT = 0x0800_0000
TEMP_REG_SUBKEY = r"Software\ProjectNorthAutoOracleV3"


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


def make_us(text: str) -> tuple[UNICODE_STRING, ctypes.Array]:
    buf = ctypes.create_unicode_buffer(text)
    us = UNICODE_STRING()
    byte_len = len(text) * 2
    us.Length = byte_len
    us.MaximumLength = byte_len + 2
    us.Buffer = ctypes.cast(buf, wintypes.LPWSTR)
    return us, buf


def make_oa(us: UNICODE_STRING | None = None, root: int | None = None, attrs: int = 0) -> OBJECT_ATTRIBUTES:
    oa = OBJECT_ATTRIBUTES()
    oa.Length = ctypes.sizeof(OBJECT_ATTRIBUTES)
    oa.RootDirectory = root
    oa.ObjectName = ctypes.pointer(us) if us is not None else None
    oa.Attributes = attrs
    return oa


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
    return {"major": v.major, "minor": v.minor, "build": v.build, "string": f"{v.major}.{v.minor}.{v.build}"}


def setup_signatures(ntdll: ctypes.WinDLL) -> None:
    vp = ctypes.c_void_p
    ul = wintypes.ULONG
    lg = wintypes.LONG
    bl = wintypes.BOOLEAN
    ph = ctypes.POINTER(wintypes.HANDLE)
    poa = ctypes.POINTER(OBJECT_ATTRIBUTES)
    pli = ctypes.POINTER(LARGE_INTEGER)

    ntdll.NtClose.argtypes = [vp]
    ntdll.NtClose.restype = lg
    ntdll.NtCreateEvent.argtypes = [ph, ul, poa, ul, bl]
    ntdll.NtCreateEvent.restype = lg
    ntdll.NtOpenEvent.argtypes = [ph, ul, poa]
    ntdll.NtOpenEvent.restype = lg
    ntdll.NtCreateSemaphore.argtypes = [ph, ul, poa, lg, lg]
    ntdll.NtCreateSemaphore.restype = lg
    ntdll.NtOpenSemaphore.argtypes = [ph, ul, poa]
    ntdll.NtOpenSemaphore.restype = lg
    ntdll.NtCreateMutant.argtypes = [ph, ul, poa, bl]
    ntdll.NtCreateMutant.restype = lg
    ntdll.NtOpenMutant.argtypes = [ph, ul, poa]
    ntdll.NtOpenMutant.restype = lg
    ntdll.NtCreateTimer.argtypes = [ph, ul, poa, ul]
    ntdll.NtCreateTimer.restype = lg
    ntdll.NtOpenTimer.argtypes = [ph, ul, poa]
    ntdll.NtOpenTimer.restype = lg
    ntdll.NtCreateSection.argtypes = [ph, ul, poa, pli, ul, ul, vp]
    ntdll.NtCreateSection.restype = lg
    ntdll.NtOpenSection.argtypes = [ph, ul, poa]
    ntdll.NtOpenSection.restype = lg
    ntdll.NtCreateIoCompletion.argtypes = [ph, ul, poa, ul]
    ntdll.NtCreateIoCompletion.restype = lg
    ntdll.NtCreateKeyedEvent.argtypes = [ph, ul, poa, ul]
    ntdll.NtCreateKeyedEvent.restype = lg
    ntdll.NtCreateJobObject.argtypes = [ph, ul, poa]
    ntdll.NtCreateJobObject.restype = lg
    ntdll.NtCreatePort.argtypes = [ph, poa, ul, ul, ul]
    ntdll.NtCreatePort.restype = lg
    ntdll.NtOpenKey.argtypes = [ph, ul, poa]
    ntdll.NtOpenKey.restype = lg
    ntdll.NtOpenKeyEx.argtypes = [ph, ul, poa, ul]
    ntdll.NtOpenKeyEx.restype = lg


def main() -> int:
    t0 = time.perf_counter()
    ntdll = ctypes.WinDLL("ntdll")
    setup_signatures(ntdll)
    os_ver = get_windows_version(ntdll)

    pid = os.getpid()
    records: list[list[object]] = []
    live_handles: list[int] = []
    reg_key_created = False

    def rec(api: str, case: str, param_a: int, param_b: int, st: int) -> None:
        records.append([api, case, int(param_a), int(param_b), u32_hex(st)])

    def close_if_valid(h: wintypes.HANDLE) -> None:
        if h.value:
            ntdll.NtClose(h.value)

    try:
        # Anonymous & named OA helpers
        oa_null = make_oa()
        bad_oa = OBJECT_ATTRIBUTES()
        bad_oa.Length = 4  # invalid OA length

        us_miss, _b_miss = make_us(f"\\BaseNamedObjects\\ProjectNorthV3_{pid}_MISSING")
        oa_miss = make_oa(us_miss, attrs=OBJ_CASE_INSENSITIVE)

        us_ev, _b_ev = make_us(f"\\BaseNamedObjects\\ProjectNorthV3_{pid}_EV")
        oa_ev = make_oa(us_ev, attrs=OBJ_CASE_INSENSITIVE)
        us_sem, _b_sem = make_us(f"\\BaseNamedObjects\\ProjectNorthV3_{pid}_SEM")
        oa_sem = make_oa(us_sem, attrs=OBJ_CASE_INSENSITIVE)
        us_mut, _b_mut = make_us(f"\\BaseNamedObjects\\ProjectNorthV3_{pid}_MUT")
        oa_mut = make_oa(us_mut, attrs=OBJ_CASE_INSENSITIVE)
        us_tim, _b_tim = make_us(f"\\BaseNamedObjects\\ProjectNorthV3_{pid}_TIM")
        oa_tim = make_oa(us_tim, attrs=OBJ_CASE_INSENSITIVE)
        us_sec, _b_sec = make_us(f"\\BaseNamedObjects\\ProjectNorthV3_{pid}_SEC")
        oa_sec = make_oa(us_sec, attrs=OBJ_CASE_INSENSITIVE)

        # Create live temporary named objects so Open* APIs can test valid + wrong_type + missing!
        ev_keep = wintypes.HANDLE()
        if ntdll.NtCreateEvent(ctypes.byref(ev_keep), EVENT_ALL_ACCESS, ctypes.byref(oa_ev), 0, False) == 0 and ev_keep.value:
            live_handles.append(int(ev_keep.value))
        sem_keep = wintypes.HANDLE()
        if ntdll.NtCreateSemaphore(ctypes.byref(sem_keep), SEMAPHORE_ALL_ACCESS, ctypes.byref(oa_sem), 1, 4) == 0 and sem_keep.value:
            live_handles.append(int(sem_keep.value))
        mut_keep = wintypes.HANDLE()
        if ntdll.NtCreateMutant(ctypes.byref(mut_keep), MUTANT_ALL_ACCESS, ctypes.byref(oa_mut), False) == 0 and mut_keep.value:
            live_handles.append(int(mut_keep.value))
        tim_keep = wintypes.HANDLE()
        if ntdll.NtCreateTimer(ctypes.byref(tim_keep), TIMER_ALL_ACCESS, ctypes.byref(oa_tim), 0) == 0 and tim_keep.value:
            live_handles.append(int(tim_keep.value))
        sec_sz = LARGE_INTEGER(4096)
        sec_keep = wintypes.HANDLE()
        if ntdll.NtCreateSection(ctypes.byref(sec_keep), SECTION_ALL_ACCESS, ctypes.byref(oa_sec), ctypes.byref(sec_sz), PAGE_READWRITE, SEC_COMMIT, None) == 0 and sec_keep.value:
            live_handles.append(int(sec_keep.value))

        # Temp HKCU registry key for NtOpenKey
        hk = winreg.CreateKey(winreg.HKEY_CURRENT_USER, TEMP_REG_SUBKEY)
        reg_key_created = True
        hk_val = int(hk.Detach())
        live_handles.append(hk_val)
        us_sub_ok, _b_sk1 = make_us("")
        oa_reg_ok = make_oa(us_sub_ok, root=hk_val, attrs=OBJ_CASE_INSENSITIVE)
        us_sub_miss, _b_sk2 = make_us("DoesNotExistV3")
        oa_reg_miss = make_oa(us_sub_miss, root=hk_val, attrs=OBJ_CASE_INSENSITIVE)
        oa_reg_badroot = make_oa(us_sub_ok, root=INVALID_HANDLE, attrs=OBJ_CASE_INSENSITIVE)
        oa_reg_wrongtype = make_oa(us_sub_ok, root=int(ev_keep.value or 0), attrs=OBJ_CASE_INSENSITIVE)

        # 1. NtCreateEvent
        for ev_type in (0, 1, 2, 3, 99):
            for init_state in (0, 1):
                for cname, oa_ptr in [("null_oa", None), ("ok_oa", ctypes.byref(oa_null)), ("bad_oa_len", ctypes.byref(bad_oa))]:
                    h = wintypes.HANDLE()
                    st = ntdll.NtCreateEvent(ctypes.byref(h), EVENT_ALL_ACCESS, oa_ptr, ev_type, bool(init_state))
                    rec("NtCreateEvent", cname, ev_type, init_state, st)
                    close_if_valid(h)
        st = ntdll.NtCreateEvent(None, EVENT_ALL_ACCESS, ctypes.byref(oa_null), 0, False)
        rec("NtCreateEvent", "null_out_handle", 0, 0, st)
        for bad_acc in (0, 0x1000_0000):
            h = wintypes.HANDLE()
            st = ntdll.NtCreateEvent(ctypes.byref(h), bad_acc, ctypes.byref(oa_null), 0, False)
            rec("NtCreateEvent", f"access_{bad_acc:x}", 0, 0, st)
            close_if_valid(h)

        # 2. NtCreateSemaphore
        for init_c in (-1, 0, 1, 5):
            for max_c in (-1, 0, 1, 4):
                h = wintypes.HANDLE()
                st = ntdll.NtCreateSemaphore(ctypes.byref(h), SEMAPHORE_ALL_ACCESS, ctypes.byref(oa_null), init_c, max_c)
                rec("NtCreateSemaphore", "counts", init_c, max_c, st)
                close_if_valid(h)
        for cname, oa_ptr in [("null_oa", None), ("bad_oa_len", ctypes.byref(bad_oa))]:
            h = wintypes.HANDLE()
            st = ntdll.NtCreateSemaphore(ctypes.byref(h), SEMAPHORE_ALL_ACCESS, oa_ptr, 1, 4)
            rec("NtCreateSemaphore", cname, 1, 4, st)
            close_if_valid(h)
        st = ntdll.NtCreateSemaphore(None, SEMAPHORE_ALL_ACCESS, ctypes.byref(oa_null), 0, 0)
        rec("NtCreateSemaphore", "null_out_handle_bad_counts", 0, 0, st)

        # 3. NtCreateMutant
        for init_own in (0, 1):
            for cname, oa_ptr in [("null_oa", None), ("ok_oa", ctypes.byref(oa_null)), ("bad_oa_len", ctypes.byref(bad_oa))]:
                h = wintypes.HANDLE()
                st = ntdll.NtCreateMutant(ctypes.byref(h), MUTANT_ALL_ACCESS, oa_ptr, bool(init_own))
                rec("NtCreateMutant", cname, init_own, 0, st)
                close_if_valid(h)
        st = ntdll.NtCreateMutant(None, MUTANT_ALL_ACCESS, ctypes.byref(oa_null), False)
        rec("NtCreateMutant", "null_out_handle", 0, 0, st)

        # 4. NtCreateTimer
        for ttype in (0, 1, 2, 3, 99):
            for cname, oa_ptr in [("null_oa", None), ("ok_oa", ctypes.byref(oa_null)), ("bad_oa_len", ctypes.byref(bad_oa))]:
                h = wintypes.HANDLE()
                st = ntdll.NtCreateTimer(ctypes.byref(h), TIMER_ALL_ACCESS, oa_ptr, ttype)
                rec("NtCreateTimer", cname, ttype, 0, st)
                close_if_valid(h)
        st = ntdll.NtCreateTimer(None, TIMER_ALL_ACCESS, ctypes.byref(oa_null), 0)
        rec("NtCreateTimer", "null_out_handle", 0, 0, st)

        # 5. NtCreateSection
        for prot in (0, 0x02, 0x04, 0x20, 0x40, 0xFF):
            for attrs in (0, 0x0800_0000, 0x0400_0000, 0x0100_0000, 0x0000_0001):
                sz = LARGE_INTEGER(4096)
                h = wintypes.HANDLE()
                st = ntdll.NtCreateSection(ctypes.byref(h), SECTION_ALL_ACCESS, ctypes.byref(oa_null), ctypes.byref(sz), prot, attrs, None)
                rec("NtCreateSection", "prot_attrs", prot, attrs, st)
                close_if_valid(h)
        for sz_val in (0, -4096, 4096):
            sz = LARGE_INTEGER(sz_val)
            h = wintypes.HANDLE()
            st = ntdll.NtCreateSection(ctypes.byref(h), SECTION_ALL_ACCESS, ctypes.byref(oa_null), ctypes.byref(sz), PAGE_READWRITE, SEC_COMMIT, None)
            rec("NtCreateSection", "size", sz_val, PAGE_READWRITE, st)
            close_if_valid(h)
        h = wintypes.HANDLE()
        st = ntdll.NtCreateSection(ctypes.byref(h), SECTION_ALL_ACCESS, ctypes.byref(oa_null), None, PAGE_READWRITE, SEC_COMMIT, None)
        rec("NtCreateSection", "null_size_null_file", 0, PAGE_READWRITE, st)
        close_if_valid(h)
        for cname, fh in [("invalid_fh", INVALID_HANDLE), ("wrong_type_fh", int(ev_keep.value or 0))]:
            sz = LARGE_INTEGER(4096)
            h = wintypes.HANDLE()
            st = ntdll.NtCreateSection(ctypes.byref(h), SECTION_ALL_ACCESS, ctypes.byref(oa_null), ctypes.byref(sz), PAGE_READWRITE, SEC_COMMIT, fh)
            rec("NtCreateSection", cname, PAGE_READWRITE, SEC_COMMIT, st)
            close_if_valid(h)

        # 6. NtCreateIoCompletion
        for conc in (-1, 0, 1, 4, 64):
            for cname, oa_ptr in [("null_oa", None), ("ok_oa", ctypes.byref(oa_null)), ("bad_oa_len", ctypes.byref(bad_oa))]:
                h = wintypes.HANDLE()
                st = ntdll.NtCreateIoCompletion(ctypes.byref(h), IO_COMPLETION_ALL_ACCESS, oa_ptr, conc & 0xFFFF_FFFF)
                rec("NtCreateIoCompletion", cname, conc, 0, st)
                close_if_valid(h)
        st = ntdll.NtCreateIoCompletion(None, IO_COMPLETION_ALL_ACCESS, ctypes.byref(oa_null), 1)
        rec("NtCreateIoCompletion", "null_out_handle", 1, 0, st)

        # 7. NtCreateKeyedEvent
        for flags in (0, 1, 2, 0xFFFF):
            for cname, oa_ptr in [("null_oa", None), ("ok_oa", ctypes.byref(oa_null)), ("bad_oa_len", ctypes.byref(bad_oa))]:
                h = wintypes.HANDLE()
                st = ntdll.NtCreateKeyedEvent(ctypes.byref(h), KEYEDEVENT_ALL_ACCESS, oa_ptr, flags)
                rec("NtCreateKeyedEvent", cname, flags, 0, st)
                close_if_valid(h)
        st = ntdll.NtCreateKeyedEvent(None, KEYEDEVENT_ALL_ACCESS, ctypes.byref(oa_null), 0)
        rec("NtCreateKeyedEvent", "null_out_handle", 0, 0, st)

        # 8. NtCreateJobObject
        for cname, oa_ptr in [("null_oa", None), ("ok_oa", ctypes.byref(oa_null)), ("bad_oa_len", ctypes.byref(bad_oa))]:
            h = wintypes.HANDLE()
            st = ntdll.NtCreateJobObject(ctypes.byref(h), JOB_OBJECT_ALL_ACCESS, oa_ptr)
            rec("NtCreateJobObject", cname, JOB_OBJECT_ALL_ACCESS, 0, st)
            close_if_valid(h)
        st = ntdll.NtCreateJobObject(None, JOB_OBJECT_ALL_ACCESS, ctypes.byref(oa_null))
        rec("NtCreateJobObject", "null_out_handle", 0, 0, st)

        # 9. NtCreatePort
        for max_conn in (0, 64, 256, 65535):
            for max_msg in (0, 64, 656, 65535):
                h = wintypes.HANDLE()
                st = ntdll.NtCreatePort(ctypes.byref(h), ctypes.byref(oa_null), max_conn, max_msg, 0)
                rec("NtCreatePort", "sizes", max_conn, max_msg, st)
                close_if_valid(h)
        for cname, oa_ptr in [("null_oa", None), ("bad_oa_len", ctypes.byref(bad_oa))]:
            h = wintypes.HANDLE()
            st = ntdll.NtCreatePort(ctypes.byref(h), oa_ptr, 64, 64, 0)
            rec("NtCreatePort", cname, 64, 64, st)
            close_if_valid(h)
        st = ntdll.NtCreatePort(None, ctypes.byref(oa_null), 64, 64, 0)
        rec("NtCreatePort", "null_out_handle", 64, 64, st)

        # 10..14. NtOpenEvent / Semaphore / Mutant / Timer / Section
        open_specs = [
            ("NtOpenEvent", ntdll.NtOpenEvent, EVENT_ALL_ACCESS, oa_ev, oa_sem),
            ("NtOpenSemaphore", ntdll.NtOpenSemaphore, SEMAPHORE_ALL_ACCESS, oa_sem, oa_ev),
            ("NtOpenMutant", ntdll.NtOpenMutant, MUTANT_ALL_ACCESS, oa_mut, oa_ev),
            ("NtOpenTimer", ntdll.NtOpenTimer, TIMER_ALL_ACCESS, oa_tim, oa_ev),
            ("NtOpenSection", ntdll.NtOpenSection, SECTION_ALL_ACCESS, oa_sec, oa_ev),
        ]
        for name, fn, acc, oa_valid, oa_wrong in open_specs:
            cases = [
                ("null_oa", None),
                ("empty_oa", ctypes.byref(oa_null)),
                ("bad_oa_len", ctypes.byref(bad_oa)),
                ("missing", ctypes.byref(oa_miss)),
                ("valid", ctypes.byref(oa_valid)),
                ("wrong_type", ctypes.byref(oa_wrong)),
            ]
            for cname, oa_ptr in cases:
                for test_acc in (0, acc):
                    h = wintypes.HANDLE()
                    st = fn(ctypes.byref(h), test_acc, oa_ptr)
                    rec(name, cname, test_acc, 0, st)
                    close_if_valid(h)
            st = fn(None, acc, ctypes.byref(oa_valid))
            rec(name, "null_out_handle", acc, 0, st)

        # 15. NtOpenKey
        reg_cases = [
            ("null_oa", None),
            ("empty_oa", ctypes.byref(oa_null)),
            ("bad_oa_len", ctypes.byref(bad_oa)),
            ("missing", ctypes.byref(oa_reg_miss)),
            ("valid", ctypes.byref(oa_reg_ok)),
            ("invalid_root", ctypes.byref(oa_reg_badroot)),
            ("wrong_type_root", ctypes.byref(oa_reg_wrongtype)),
        ]
        for cname, oa_ptr in reg_cases:
            for test_acc in (0, KEY_ALL_ACCESS):
                h = wintypes.HANDLE()
                st = ntdll.NtOpenKey(ctypes.byref(h), test_acc, oa_ptr)
                rec("NtOpenKey", cname, test_acc, 0, st)
                close_if_valid(h)
        st = ntdll.NtOpenKey(None, KEY_ALL_ACCESS, ctypes.byref(oa_reg_ok))
        rec("NtOpenKey", "null_out_handle", KEY_ALL_ACCESS, 0, st)

    finally:
        for hv in live_handles:
            try:
                ntdll.NtClose(hv)
            except Exception:
                pass
        if reg_key_created:
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, TEMP_REG_SUBKEY)
            except OSError:
                pass

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    per_api = collections.Counter(r[0] for r in records)
    st_counts = collections.Counter(r[4] for r in records)

    payload = {
        "schema": "projectnorth-auto-oracle-v3-create-open-v1",
        "evidence_class": "black-box",
        "os_version": os_ver,
        "total_probes": len(records),
        "elapsed_ms": elapsed_ms,
        "unique_ntstatus_count": len(st_counts),
        "top_ntstatuses": st_counts.most_common(12),
        "per_api_counts": dict(sorted(per_api.items())),
        "record_format": ["api", "case", "param_a", "param_b", "ntstatus"],
        "records": records,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH}: {len(records)} live Windows {os_ver['string']} probes across {len(per_api)} Create/Open APIs in {elapsed_ms} ms")
    for k, v in sorted(per_api.items()):
        print(f"  {k:26s} {v:3d}")
    print("Top NTSTATUS:", st_counts.most_common(8))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
