"""Black-box probe for NtOpenThread access-mask validation and generic mapping."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtOpenThread.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = ULONG


class ClientId(ctypes.Structure):
    _fields_ = [("UniqueProcess", wt.LPVOID), ("UniqueThread", wt.LPVOID)]


class UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("MaximumLength", ctypes.c_ushort),
        ("Buffer", ctypes.c_wchar_p),
    ]


class ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("RootDirectory", wt.LPVOID),
        ("ObjectName", ctypes.POINTER(UnicodeString)),
        ("Attributes", ULONG),
        ("SecurityDescriptor", wt.LPVOID),
        ("SecurityQualityOfService", wt.LPVOID),
    ]


def hx(value):
    return hex(value & 0xFFFFFFFF)


def object_attributes():
    return ObjectAttributes(ctypes.sizeof(ObjectAttributes), None, None, 0, None, None)


def open_thread(tid, access):
    handle = HANDLE()
    client = ClientId(None, wt.LPVOID(tid) if tid else None)
    attrs = object_attributes()
    status = nt.NtOpenThread(ctypes.byref(handle), access, ctypes.byref(attrs), ctypes.byref(client))
    row = {"status": hx(status), "handle": handle.value or 0}
    if status == 0 and handle.value:
        buf = (ctypes.c_ubyte * 56)()
        query = nt.NtQueryObject(HANDLE(handle.value), 0, buf, 56, None)
        row["query"] = hx(query)
        row["granted_access"] = hex(int.from_bytes(bytes(buf)[4:8], "little"))
        row["close"] = hx(nt.NtClose(HANDLE(handle.value)))
    return row


def main():
    tid = kernel32.GetCurrentThreadId()
    out = {"thread_id": tid}
    for access in [
        0,
        1,
        0x0800,
        0xFFFF,
        0x1FFFFF,
        0x02000000,
        0x02000001,
        0x10000000,
        0x20000000,
        0x40000000,
        0x80000000,
        0xF0000000,
    ]:
        out[f"desired_{access:x}"] = open_thread(tid, access)
    out["zero_bogus_tid"] = open_thread(0x7FFFFFF0, 0)
    out["valid_bogus_tid"] = open_thread(0x7FFFFFF0, 0x1000)
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0082-blackbox-thread-open-access.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
