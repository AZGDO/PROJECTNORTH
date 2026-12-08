"""Black-box probe for explicit-access normalization in event duplication."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
k32 = ctypes.windll.kernel32
HANDLE = wt.HANDLE
ULONG = wt.ULONG
PVOID = wt.LPVOID

nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = wt.ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = wt.ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = wt.ULONG
k32.CreateEventW.argtypes = [PVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR]
k32.CreateEventW.restype = HANDLE


def hx(v):
    return hex(v & 0xFFFFFFFF)


def basic_access(handle):
    buf = (ctypes.c_ubyte * 56)()
    status = nt.NtQueryObject(HANDLE(handle), 0, buf, 56, None)
    if status:
        return {"query_status": hx(status)}
    return {"granted_access": hex(int.from_bytes(bytes(buf)[4:8], "little"))}


def main():
    source = k32.CreateEventW(None, True, False, None)
    if not source:
        raise SystemExit("CreateEventW failed")
    out = {}
    for desired in [
        0,
        1,
        2,
        3,
        0xFFFF,
        0x1F0000,
        0x1F0003,
        0x01000000,
        0x02000000,
        0x03000000,
        0x04000000,
        0x08000000,
        0x00FFFFFF,
        0x10000000,
        0x20000000,
        0x40000000,
        0x80000000,
        0xF0000000,
        0xFFFFFFFF,
    ]:
        output = HANDLE()
        status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(source), HANDLE(-1), ctypes.byref(output), desired, 0, 0)
        result = {"status": hx(status), "output_nonzero": bool(output.value)}
        if output.value:
            result.update(basic_access(output.value))
            result["close"] = hx(nt.NtClose(HANDLE(output.value)))
        out[f"desired_{desired:x}"] = result
    nt.NtClose(HANDLE(source))
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0044-blackbox-duplicate-event-access.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
