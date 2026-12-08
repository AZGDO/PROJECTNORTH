"""Black-box probe for NtDuplicateObject option-bit and attribute semantics."""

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

EVENT_ALL_ACCESS = 0x1F0003


def hx(v):
    return hex(v & 0xFFFFFFFF)


def close(handle):
    if handle:
        nt.NtClose(HANDLE(handle))


def basic(handle):
    buf = (ctypes.c_ubyte * 56)()
    status = nt.NtQueryObject(HANDLE(handle), 0, buf, 56, None)
    raw = bytes(buf)
    return {
        "status": hx(status),
        "granted_access": hex(int.from_bytes(raw[4:8], "little")),
        "handle_count": int.from_bytes(raw[8:12], "little"),
    }


def flags(handle):
    buf = (ctypes.c_ubyte * 2)()
    needed = ULONG(0)
    status = nt.NtQueryObject(HANDLE(handle), 4, buf, 2, ctypes.byref(needed))
    return {"status": hx(status), "bytes": bytes(buf).hex()}


def set_flags(handle, inherit, protect):
    buf = (ctypes.c_ubyte * 2)(inherit, protect)
    return nt.NtSetInformationObject(HANDLE(handle), 4, buf, 2)


def duplicate_once(source_flags=(0, 0), desired=0, handle_attributes=0, options=0):
    source = k32.CreateEventW(None, True, False, None)
    if not source:
        raise SystemExit("CreateEventW failed")
    set_status = hx(set_flags(source, *source_flags))
    output = HANDLE()
    status = nt.NtDuplicateObject(
        HANDLE(-1), HANDLE(source), HANDLE(-1), ctypes.byref(output), desired, handle_attributes, options
    )
    result = {
        "set_flags_status": set_status,
        "status": hx(status),
        "output_nonzero": bool(output.value),
    }
    if output.value:
        result["basic"] = basic(output.value)
        result["flags"] = flags(output.value)
    close(source)
    close(output.value)
    return result


def main():
    out = {"access_matrix": {}, "attribute_matrix": {}, "close_source": {}}
    for options in [0, 2, 4, 6, 0x80000000]:
        for desired in [0, 1, EVENT_ALL_ACCESS]:
            key = f"options_{options:x}_desired_{desired:x}"
            r = duplicate_once(desired=desired, options=options)
            out["access_matrix"][key] = {
                "status": r["status"],
                "granted_access": r.get("basic", {}).get("granted_access"),
                "handle_count": r.get("basic", {}).get("handle_count"),
            }
    for source_flags in [(0, 0), (1, 0), (0, 1), (1, 1)]:
        for options in [0, 2, 4, 6]:
            for attrs in [0, 3]:
                key = f"source_{source_flags[0]}{source_flags[1]}_options_{options:x}_attrs_{attrs:x}"
                r = duplicate_once(source_flags=source_flags, desired=EVENT_ALL_ACCESS, handle_attributes=attrs, options=options)
                out["attribute_matrix"][key] = {
                    "status": r["status"],
                    "flags": r.get("flags", {}).get("bytes"),
                }
    for attrs in [0, 1, 2, 3, 4, 0x80000000]:
        r = duplicate_once(desired=EVENT_ALL_ACCESS, handle_attributes=attrs, options=0)
        out["attribute_matrix"][f"explicit_attrs_{attrs:x}"] = {
            "status": r["status"],
            "flags": r.get("flags", {}).get("bytes"),
        }
    for desired in [0, EVENT_ALL_ACCESS]:
        r = duplicate_once(desired=desired, options=1)
        out["close_source"][f"desired_{desired:x}"] = {
            "status": r["status"],
            "granted_access": r.get("basic", {}).get("granted_access"),
            "handle_count": r.get("basic", {}).get("handle_count"),
        }
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0039-blackbox-duplicate-options-attributes.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
