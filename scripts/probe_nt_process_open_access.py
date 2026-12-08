"""Black-box probe for NtOpenProcess access-mask validation and generic mapping."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtOpenProcess.restype = ULONG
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


def open_process(pid, access, thread=0):
    handle = HANDLE()
    client = ClientId(wt.LPVOID(pid) if pid else None, wt.LPVOID(thread) if thread else None)
    attrs = object_attributes()
    status = nt.NtOpenProcess(ctypes.byref(handle), access, ctypes.byref(attrs), ctypes.byref(client))
    row = {"status": hx(status), "handle": handle.value or 0}
    if status == 0 and handle.value:
        buf = (ctypes.c_ubyte * 56)()
        query = nt.NtQueryObject(HANDLE(handle.value), 0, buf, 56, None)
        row["query"] = hx(query)
        row["granted_access"] = hex(int.from_bytes(bytes(buf)[4:8], "little"))
        row["close"] = hx(nt.NtClose(HANDLE(handle.value)))
    return row


def main():
    pid = os.getpid()
    out = {}
    for access in [
        0,
        1,
        0x1000,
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
        out[f"desired_{access:x}"] = open_process(pid, access)
    out["zero_bogus_pid"] = open_process(0x7FFFFFF0, 0)
    out["zero_null_pid"] = open_process(0, 0)
    out["valid_bogus_pid"] = open_process(0x7FFFFFF0, 0x1000)
    out["valid_thread_id"] = open_process(pid, 0x1000, thread=1)
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0081-blackbox-process-open-access.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
