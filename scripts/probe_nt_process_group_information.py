"""Black-box probe for ProcessGroupInformation zero-group variable form."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = ULONG
nt.NtQueryInformationProcess.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationProcess.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle=-1, length=8):
    output = (ctypes.c_ubyte * max(length, 1))(*([0xA5] * max(length, 1)))
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), 47, output, length, ctypes.byref(return_length))
    return {"status": hx(status), "return_length": hex(return_length.value), "bytes_hex": bytes(output[:length]).hex()}


def main():
    out = {"length_matrix": {}, "access_matrix": {}}
    for length in [0, 1, 2, 3, 4, 5, 6, 7, 8, 64]:
        out["length_matrix"][f"length_{length}"] = query(length=length)
    for access in [0, 0x400, 0x1000]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["query"] = query(handle, 8)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0103-blackbox-process-group-information.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
