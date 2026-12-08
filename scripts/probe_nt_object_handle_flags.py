"""Black-box probe for ObjectHandleFlagInformation set/query semantics."""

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
nt.NtSetInformationObject.argtypes = [HANDLE, ULONG, PVOID, ULONG]
nt.NtSetInformationObject.restype = NTSTATUS
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryObject.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def hx(v):
    return hex(v & 0xFFFFFFFF)


def closeh(h):
    if getattr(h, "value", 0):
        nt.NtClose(h)


def create_event():
    h = HANDLE()
    st = nt.NtCreateEvent(ctypes.byref(h), 0x1F0003, None, 0, 0)
    if st:
        raise RuntimeError(hx(st))
    return h


def query(h, length=2, null_buffer=False, null_retlen=False):
    buf = ctypes.create_string_buffer(b"\xaa" * max(length, 4), max(length, 4))
    needed = ULONG(0xBBBBBBBB)
    st = nt.NtQueryObject(h, 4, None if null_buffer else buf, length, None if null_retlen else ctypes.byref(needed))
    return {
        "status": hx(st),
        "bytes": buf.raw[: max(length, 4)].hex(),
        "needed": hex(needed.value),
    }


def setflags(h, inherit, protect, length=2, null_buffer=False):
    data = ctypes.create_string_buffer(bytes([inherit, protect, 0xCC, 0xCC]), 4)
    st = nt.NtSetInformationObject(h, 4, None if null_buffer else data, length)
    return {"status": hx(st)}


def main():
    out = {"validation": {}, "cases": {}}
    h = create_event()
    bogus = HANDLE(0xDEAD)
    buf = ctypes.create_string_buffer(2)
    needed = ULONG()
    out["validation"]["bogus_query"] = hx(nt.NtQueryObject(bogus, 4, buf, 2, ctypes.byref(needed)))
    out["validation"]["bogus_set"] = hx(nt.NtSetInformationObject(bogus, 4, buf, 2))
    out["validation"]["bad_class_query"] = hx(nt.NtQueryObject(h, 0xFFFF, buf, 2, ctypes.byref(needed)))
    out["validation"]["bad_class_set"] = hx(nt.NtSetInformationObject(h, 0xFFFF, buf, 2))
    for length in [0, 1, 2, 3]:
        out["validation"]["set_len%d" % length] = setflags(h, 1, 1, length)
    out["validation"]["set_null"] = setflags(h, 1, 1, 2, True)
    # Reset after validation writes that may have succeeded.
    out["validation"]["reset"] = setflags(h, 0, 0)
    for length in [0, 1, 2, 3]:
        out["validation"]["query_len%d" % length] = query(h, length)
    out["validation"]["query_null_buffer"] = query(h, 2, True)
    out["validation"]["query_null_retlen"] = query(h, 2, False, True)

    for name, inherit, protect in [
        ("inherit_only", 1, 0),
        ("protect_only", 0, 1),
        ("both", 1, 1),
        ("nonzero_two", 2, 3),
        ("neither", 0, 0),
    ]:
        case = {}
        case["set"] = setflags(h, inherit, protect)
        case["query"] = query(h)
        if protect:
            case["close_protected"] = hx(nt.NtClose(h))
            case["query_after_failed_close"] = query(h)
        # Unprotect before final close.
        setflags(h, 0, 0)
        out["cases"][name] = case
    out["final_close"] = hx(nt.NtClose(h))

    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0019-blackbox-object-handle-flags.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
