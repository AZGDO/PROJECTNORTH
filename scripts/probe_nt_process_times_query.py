"""Black-box probe for NtQueryInformationProcess ProcessTimes."""

import ctypes
import json
import os
import subprocess
import sys
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG


class CLIENT_ID(ctypes.Structure):
    _fields_ = [("UniqueProcess", wt.LPVOID), ("UniqueThread", wt.LPVOID)]


class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("RootDirectory", HANDLE),
        ("ObjectName", wt.LPVOID),
        ("Attributes", ULONG),
        ("SecurityDescriptor", wt.LPVOID),
        ("SecurityQualityOfService", wt.LPVOID),
    ]


nt.NtOpenProcess.argtypes = [wt.LPVOID, ULONG, wt.LPVOID, wt.LPVOID]
nt.NtOpenProcess.restype = ULONG
nt.NtQueryInformationProcess.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationProcess.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def open_process(pid, access):
    handle = HANDLE()
    attributes = OBJECT_ATTRIBUTES(0x30, None, None, 0, None, None)
    client_id = CLIENT_ID(ctypes.c_void_p(pid), None)
    status = nt.NtOpenProcess(ctypes.byref(handle), access, ctypes.byref(attributes), ctypes.byref(client_id))
    return hx(status), handle.value


def query_times(handle, length):
    output = (ctypes.c_ubyte * max(length, 1))()
    for index in range(length):
        output[index] = 0xA5
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), 4, output, length, ctypes.byref(return_length))
    row = {"status": hx(status), "return_length": hex(return_length.value)}
    if status == 0:
        data = bytes(output[:length])
        row["bytes"] = data.hex()
        row["creation_time_nonzero"] = int.from_bytes(data[0:8], "little") != 0
    return row


def main():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    out = {}
    try:
        access_matrix = {}
        for access in [0, 0x400, 0x1000, 0x1400, 0x1FFFFF]:
            status, handle = open_process(child.pid, access)
            row = {"open_status": status}
            if status == "0x0":
                row["times"] = query_times(handle, 32)
                row["close"] = hx(nt.NtClose(HANDLE(handle)))
            access_matrix[f"access_{access:x}"] = row
        out["access_matrix"] = access_matrix
        status, handle = open_process(child.pid, 0x1FFFFF)
        out["full_open_status"] = status
        out["length_matrix"] = {f"length_{length}": query_times(handle, length) for length in [0, 31, 32, 33, 64]}
        nt.NtClose(HANDLE(handle))
    finally:
        child.kill()
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0087-blackbox-process-times-query.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
