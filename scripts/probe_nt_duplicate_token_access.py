"""Black-box probe for NtDuplicateObject token access normalization."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtOpenProcessTokenEx.argtypes = [HANDLE, ULONG, ULONG, wt.LPVOID]
nt.NtOpenProcessTokenEx.restype = ULONG
nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def close_handle(value):
    if value:
        nt.NtClose(HANDLE(value))


def granted_access(handle):
    buf = (ctypes.c_ubyte * 56)()
    query = nt.NtQueryObject(HANDLE(handle), 0, buf, 56, None)
    return hx(query), hex(int.from_bytes(bytes(buf)[4:8], "little"))


def duplicate(source, desired):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(source), HANDLE(-1), ctypes.byref(output), desired, 0, 0)
    row = {"status": hx(status), "output_nonzero": bool(output.value)}
    if status == 0 and output.value:
        row["query"], row["granted_access"] = granted_access(output.value)
        row["close"] = hx(nt.NtClose(HANDLE(output.value)))
    return row


def open_token(desired):
    handle = HANDLE()
    status = nt.NtOpenProcessTokenEx(HANDLE(-1), desired, 0, ctypes.byref(handle))
    row = {"status": hx(status)}
    if status == 0 and handle.value:
        row["query"], row["granted_access"] = granted_access(handle.value)
    return row, handle.value


def main():
    source_row, source = open_token(0xF01FF)
    out = {"source_open": source_row}
    try:
        out["desired_matrix"] = {}
        for desired in [
            0,
            1,
            0xFFFF,
            0x1FF00,
            0x200,
            0xF0000,
            0x01000000,
            0x02000000,
            0x04000000,
            0x08000000,
            0x80000000,
            0x40000000,
            0x20000000,
            0x10000000,
            0xF0000000,
            0xFFFFFFFF,
        ]:
            out["desired_matrix"][f"desired_{desired:x}"] = duplicate(source, desired)
    finally:
        close_handle(source)
    out["open_generic_matrix"] = {}
    for desired in [0x80000000, 0x40000000, 0x20000000, 0x10000000]:
        row, handle = open_token(desired)
        row["close"] = hx(nt.NtClose(HANDLE(handle))) if handle else None
        out["open_generic_matrix"][f"desired_{desired:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-SE-0023-blackbox-duplicate-token-access.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
