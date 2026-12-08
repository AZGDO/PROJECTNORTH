"""Black-box probe for process suspend/resume handle access validation."""

import ctypes
import json
import os
import subprocess
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG

nt.NtOpenProcess.restype = ULONG
nt.NtSuspendProcess.argtypes = [HANDLE]
nt.NtSuspendProcess.restype = ULONG
nt.NtResumeProcess.argtypes = [HANDLE]
nt.NtResumeProcess.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG
nt.NtCreateEvent.restype = ULONG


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


def open_process(pid, access):
    handle = HANDLE()
    client = ClientId(wt.LPVOID(pid), None)
    attrs = object_attributes()
    status = nt.NtOpenProcess(ctypes.byref(handle), access, ctypes.byref(attrs), ctypes.byref(client))
    return hx(status), handle.value


def main():
    child = subprocess.Popen(["cmd.exe", "/c", "timeout /t 30 /nobreak >nul"])
    out = {"child_pid": child.pid}
    try:
        for access in [
            0x1000,
            0x0800,
            0x1800,
            0x1FFFFF,
            0x80000000,
            0x40000000,
            0x20000000,
            0x10000000,
        ]:
            status, handle = open_process(child.pid, access)
            row = {"open": status}
            if int(status, 16) == 0 and handle:
                row["suspend"] = hx(nt.NtSuspendProcess(HANDLE(handle)))
                row["resume"] = hx(nt.NtResumeProcess(HANDLE(handle)))
                row["close"] = hx(nt.NtClose(HANDLE(handle)))
            out[f"access_{access:x}"] = row
        event = HANDLE()
        attrs = object_attributes()
        create = nt.NtCreateEvent(ctypes.byref(event), 0x1F0003, ctypes.byref(attrs), 0, 0)
        out["wrong_type_create"] = hx(create)
        if int(hx(create), 16) == 0 and event.value:
            out["wrong_type_suspend"] = hx(nt.NtSuspendProcess(HANDLE(event.value)))
            out["wrong_type_close"] = hx(nt.NtClose(HANDLE(event.value)))
        out["bogus_suspend"] = hx(nt.NtSuspendProcess(HANDLE(0xFFFFC)))
    finally:
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0080-blackbox-process-suspend-access.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
