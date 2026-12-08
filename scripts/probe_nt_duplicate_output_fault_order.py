"""Black-box probe for NtDuplicateObject output-fault atomicity and validation order."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
k32 = ctypes.windll.kernel32
HANDLE = wt.HANDLE
ULONG = wt.ULONG
PVOID = wt.LPVOID

nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, PVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = wt.ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = wt.ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = wt.ULONG
k32.CreateEventW.argtypes = [PVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR]
k32.CreateEventW.restype = HANDLE
k32.VirtualAlloc.argtypes = [PVOID, ctypes.c_size_t, wt.DWORD, wt.DWORD]
k32.VirtualAlloc.restype = PVOID
k32.VirtualProtect.argtypes = [PVOID, ctypes.c_size_t, wt.DWORD, ctypes.POINTER(wt.DWORD)]
k32.VirtualProtect.restype = wt.BOOL
k32.VirtualFree.argtypes = [PVOID, ctypes.c_size_t, wt.DWORD]
k32.VirtualFree.restype = wt.BOOL


def hx(v):
    return hex(v & 0xFFFFFFFF)


def count(handle):
    buf = (ctypes.c_ubyte * 56)()
    status = nt.NtQueryObject(HANDLE(handle), 0, buf, 56, None)
    raw = bytes(buf)
    return {"status": hx(status), "handle_count": int.from_bytes(raw[8:12], "little")}


def new_event():
    h = k32.CreateEventW(None, True, False, None)
    if not h:
        raise SystemExit("CreateEventW failed")
    return h


def main():
    out = {"validation_order": {}}
    source = new_event()
    cases = {
        "valid_source_bad_output": (HANDLE(-1), HANDLE(source), HANDLE(-1), PVOID(1), 0, 0, 0),
        "bogus_source_bad_output": (HANDLE(-1), HANDLE(0x12345678), HANDLE(-1), PVOID(1), 0, 0, 0),
        "wide_bogus_source_bad_output": (HANDLE(-1), HANDLE(0x100000000), HANDLE(-1), PVOID(1), 0, 0, 0),
        "bogus_source_process_bad_output": (HANDLE(0x12345678), HANDLE(source), HANDLE(-1), PVOID(1), 0, 0, 0),
        "bogus_target_process_bad_output": (HANDLE(-1), HANDLE(source), HANDLE(0x12345678), PVOID(1), 0, 0, 0),
        "bogus_source_null_output": (HANDLE(-1), HANDLE(0x12345678), HANDLE(-1), None, 0, 0, 0),
        "wide_bogus_source_null_output": (HANDLE(-1), HANDLE(0x100000000), HANDLE(-1), None, 0, 0, 0),
    }
    for name, args in cases.items():
        out["validation_order"][name] = hx(nt.NtDuplicateObject(*args))

    before = count(source)
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(source), HANDLE(-1), PVOID(1), 0, 0, 0)
    out["unmapped_output_atomicity"] = {
        "before": before,
        "status": hx(status),
        "after": count(source),
    }
    nt.NtClose(HANDLE(source))

    base = k32.VirtualAlloc(None, 0x2000, 0x3000, 0x04)
    if not base:
        raise SystemExit("VirtualAlloc failed")
    old = wt.DWORD()
    if not k32.VirtualProtect(PVOID(base + 0x1000), 0x1000, 0x01, ctypes.byref(old)):
        raise SystemExit("VirtualProtect failed")
    partial = PVOID(base + 0xFFC)
    source = new_event()
    before = count(source)
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(source), HANDLE(-1), partial, 0, 0, 0)
    out["straddling_output_atomicity"] = {
        "before": before,
        "status": hx(status),
        "after": count(source),
        "writable_low_bytes_after": ctypes.string_at(base + 0xFFC, 4).hex(),
    }
    nt.NtClose(HANDLE(source))
    k32.VirtualFree(PVOID(base), 0, 0x8000)

    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0041-blackbox-duplicate-output-fault-order.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
