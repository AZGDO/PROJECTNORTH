"""Black-box probe for DUPLICATE_CLOSE_SOURCE with protect-close sources."""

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
nt.NtSetInformationObject.argtypes = [HANDLE, ULONG, PVOID, ULONG]
nt.NtSetInformationObject.restype = wt.ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = wt.ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = wt.ULONG
k32.CreateEventW.argtypes = [PVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR]
k32.CreateEventW.restype = HANDLE


def hx(v):
    return hex(v & 0xFFFFFFFF)


def basic(handle):
    buf = (ctypes.c_ubyte * 56)()
    status = nt.NtQueryObject(HANDLE(handle), 0, buf, 56, None)
    raw = bytes(buf)
    return {"status": hx(status), "handle_count": int.from_bytes(raw[8:12], "little")}


def close_status(handle):
    return hx(nt.NtClose(HANDLE(handle))) if handle else None


def run(protect):
    source = k32.CreateEventW(None, True, False, None)
    flags = (ctypes.c_ubyte * 2)(0, protect)
    set_status = nt.NtSetInformationObject(HANDLE(source), 4, flags, 2)
    output = HANDLE()
    dup_status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(source), HANDLE(-1), ctypes.byref(output), 0, 0, 1)
    result = {
        "set_flags_status": hx(set_status),
        "duplicate_status": hx(dup_status),
        "output_nonzero": bool(output.value),
        "output_equals_source": output.value == source,
        "source_basic_after": basic(source),
    }
    if output.value:
        result["output_basic_after"] = basic(output.value)
    result["source_close_after"] = close_status(source)
    if output.value and output.value != source:
        result["output_close_after"] = close_status(output.value)
    return result


def main():
    out = {"unprotected_source": run(0), "protected_source": run(1)}
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0040-blackbox-duplicate-close-protected.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
