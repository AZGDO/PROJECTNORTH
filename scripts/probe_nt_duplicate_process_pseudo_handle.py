"""Black-box probe for duplicating the current-process pseudo-handle."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
PVOID = wt.LPVOID

nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = wt.ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = wt.ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = wt.ULONG

PROCESS_ALL_ACCESS = 0x1FFFFF


def hx(v):
    return hex(v & 0xFFFFFFFF)


def basic(handle):
    buf = (ctypes.c_ubyte * 56)()
    status = nt.NtQueryObject(HANDLE(handle), 0, buf, 56, None)
    raw = bytes(buf)
    return {
        "status": hx(status),
        "granted_access": hex(int.from_bytes(raw[4:8], "little")),
        "handle_count": int.from_bytes(raw[8:12], "little"),
        "type_info_size": int.from_bytes(raw[40:44], "little"),
    }


def duplicate(desired=0, options=0, attrs=0, null_output=False):
    output = HANDLE()
    status = nt.NtDuplicateObject(
        HANDLE(-1),
        HANDLE(-1),
        HANDLE(-1),
        None if null_output else ctypes.byref(output),
        desired,
        attrs,
        options,
    )
    result = {"status": hx(status), "output_nonzero": bool(output.value)}
    if output.value:
        result["basic"] = basic(output.value)
        result["close"] = hx(nt.NtClose(HANDLE(output.value)))
    return result


def main():
    out = {"pseudo_basic": basic(-1), "close_pseudo_handle": hx(nt.NtClose(HANDLE(-1)))}
    out["null_output"] = duplicate(null_output=True)
    out["close_source"] = {f"options_{opts:x}": duplicate(options=opts) for opts in [1, 3, 5, 7]}
    out["same_access"] = duplicate(desired=1, options=2)
    out["access_matrix"] = {}
    for desired in [
        0,
        1,
        0x1000,
        0xFFFF,
        PROCESS_ALL_ACCESS,
        0x02000000,
        0x02000001,
        0x10000000,
        0x20000000,
        0x40000000,
        0x80000000,
        0xF0000000,
    ]:
        out["access_matrix"][f"desired_{desired:x}"] = duplicate(desired=desired)
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0042-blackbox-duplicate-process-pseudo.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
