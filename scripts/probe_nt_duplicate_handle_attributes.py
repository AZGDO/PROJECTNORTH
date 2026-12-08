"""Black-box probe for NtDuplicateObject handle attribute bits."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
NTSTATUS = ctypes.c_ulong
HANDLE = ctypes.c_void_p
PVOID = ctypes.c_void_p
ULONG = wt.ULONG

nt.NtCreateEvent.argtypes = [ctypes.POINTER(HANDLE), ULONG, PVOID, ULONG, ULONG]
nt.NtCreateEvent.restype = NTSTATUS
nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE), ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = NTSTATUS
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryObject.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def hx(v):
    return hex(v & 0xFFFFFFFF)


def closeh(h):
    if getattr(h, "value", 0):
        nt.NtClose(h)


def query_flags(h):
    buf = ctypes.create_string_buffer(2)
    needed = ULONG()
    st = nt.NtQueryObject(h, 4, buf, 2, ctypes.byref(needed))
    return {"status": hx(st), "bytes": buf.raw.hex(), "needed": hex(needed.value)}


def dup_case(source, attrs, options=4, access=0):
    target = HANDLE(0x1234)
    st = nt.NtDuplicateObject(HANDLE(-1), source, HANDLE(-1), ctypes.byref(target), access, attrs, options)
    out = {"status": hx(st)}
    if target.value not in (0, 0x1234):
        out["flags"] = query_flags(target)
        out["close"] = hx(nt.NtClose(target))
    elif target.value != 0x1234:
        out["target_value"] = hex(target.value)
    return out


def main():
    source = HANDLE()
    st = nt.NtCreateEvent(ctypes.byref(source), 0x1F0003, None, 0, 0)
    if st:
        raise RuntimeError(hx(st))
    out = {}
    for name, attrs in [
        ("zero", 0),
        ("bit0", 1),
        ("inherit", 2),
        ("protect_close_shaped", 0x200),
        ("inherit_plus_protect_shaped", 0x202),
        ("high", 0x80000000),
    ]:
        out[name] = dup_case(source, attrs)
    bogus_out = HANDLE()
    out["bogus_source"] = hx(nt.NtDuplicateObject(HANDLE(-1), HANDLE(0xDEAD), HANDLE(-1), ctypes.byref(bogus_out), 0, 2, 4))
    out["null_output"] = hx(nt.NtDuplicateObject(HANDLE(-1), source, HANDLE(-1), None, 0, 2, 4))
    out["source_close"] = hx(nt.NtClose(source))
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0036-blackbox-duplicate-handle-attributes.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
