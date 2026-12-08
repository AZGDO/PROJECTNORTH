"""Black-box probe for NtOpenProcessTokenEx handle attributes."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
NTSTATUS = ctypes.c_ulong
HANDLE = ctypes.c_void_p
ULONG = wt.ULONG

nt.NtOpenProcessTokenEx.argtypes = [HANDLE, ULONG, ULONG, ctypes.POINTER(HANDLE)]
nt.NtOpenProcessTokenEx.restype = NTSTATUS
nt.NtQueryObject.argtypes = [HANDLE, ULONG, ctypes.c_void_p, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryObject.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def hx(v):
    return hex(v & 0xFFFFFFFF)


def query_flags(h):
    buf = ctypes.create_string_buffer(2)
    needed = ULONG()
    st = nt.NtQueryObject(h, 4, buf, 2, ctypes.byref(needed))
    return {"status": hx(st), "bytes": buf.raw.hex(), "needed": hex(needed.value)}


def open_case(attrs):
    token = HANDLE()
    st = nt.NtOpenProcessTokenEx(HANDLE(-1), 8, attrs, ctypes.byref(token))
    out = {"status": hx(st)}
    if token.value:
        out["flags"] = query_flags(token)
        out["close"] = hx(nt.NtClose(token))
    return out


def main():
    out = {}
    for name, attrs in [
        ("zero", 0),
        ("bit0", 1),
        ("inherit", 2),
        ("protect_close_shaped", 0x200),
        ("inherit_plus_protect_shaped", 0x202),
        ("high", 0x80000000),
    ]:
        out[name] = open_case(attrs)
    bad = HANDLE()
    out["pseudo_thread_source"] = hx(nt.NtOpenProcessTokenEx(HANDLE(-2), 8, 0, ctypes.byref(bad)))
    if bad.value:
        nt.NtClose(bad)
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-SE-0022-blackbox-process-token-ex-attributes.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
