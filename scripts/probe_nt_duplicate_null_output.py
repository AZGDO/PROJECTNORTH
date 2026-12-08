"""Black-box probe for NtDuplicateObject null target-output behavior."""

import ctypes
import json
import os
import time
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
k32 = ctypes.windll.kernel32
HANDLE = wt.HANDLE
ULONG = wt.ULONG
PVOID = wt.LPVOID

nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = wt.ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = wt.ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = wt.ULONG
k32.CreateEventW.argtypes = [PVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR]
k32.CreateEventW.restype = HANDLE
k32.OpenEventW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
k32.OpenEventW.restype = HANDLE
k32.CloseHandle.argtypes = [HANDLE]


def hx(v):
    return hex(v & 0xFFFFFFFF)


def query_handle_count(handle):
    buf = (ctypes.c_ubyte * 56)()
    status = nt.NtQueryObject(handle, 0, buf, 56, None)
    raw = bytes(buf)
    return {
        "status": hx(status),
        "handle_count": int.from_bytes(raw[8:12], "little"),
        "pointer_count": int.from_bytes(raw[12:16], "little"),
    }


def close_kernel(handle):
    if handle:
        k32.CloseHandle(handle)


def main():
    out = {}
    event = k32.CreateEventW(None, True, False, None)
    if not event:
        raise SystemExit("CreateEventW failed")
    before = query_handle_count(event)
    statuses = []
    counts = []
    for _ in range(3):
        statuses.append(hx(nt.NtDuplicateObject(HANDLE(-1), event, HANDLE(-1), None, 0, 0, 4)))
        counts.append(query_handle_count(event))
    out["null_output_repeated"] = {
        "before": before,
        "statuses": statuses,
        "after_each": counts,
    }
    out["bogus_source_null_output"] = hx(nt.NtDuplicateObject(HANDLE(-1), HANDLE(0x12345678), HANDLE(-1), None, 0, 0, 4))
    close_kernel(event)

    name = "ProjectNorthNullOutput" + str(int(time.time() * 1000))
    named = k32.CreateEventW(None, True, False, name)
    if not named:
        raise SystemExit("named CreateEventW failed")
    close_source_status = hx(nt.NtDuplicateObject(HANDLE(-1), named, HANDLE(-1), None, 0, 0, 1 | 4))
    close_again = hx(nt.NtClose(named))
    reopened = k32.OpenEventW(0x1F0003, False, name)
    out["null_output_close_source"] = {
        "duplicate_status": close_source_status,
        "source_close_afterwards": close_again,
        "named_reopen_handle_nonzero": bool(reopened),
    }
    close_kernel(reopened)
    close_kernel(named)

    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0038-blackbox-duplicate-null-output.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
