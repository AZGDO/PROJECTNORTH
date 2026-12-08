"""Black-box probe for ProcessDeviceMap query input validation and output layout."""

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


def query(handle=-1, length=48, mutate=None):
    output = (ctypes.c_ubyte * max(length, 1))()
    if mutate:
        for offset, value in mutate.items():
            if offset < length:
                output[offset] = value
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), 23, output, length, ctypes.byref(return_length))
    data = bytes(output[:length])
    return {
        "status": hx(status),
        "return_length": hex(return_length.value),
        "bytes_hex": data.hex(),
    }


def main():
    out = {"length_matrix": {}, "input_validation": {}, "access_matrix": {}}
    for length in [0, 40, 47, 48, 49, 64]:
        out["length_matrix"][f"length_{length}"] = query(length=length)
    for name, mutate in {
        "zero": {},
        "first40_ff": {i: 0xFF for i in range(40)},
        "tail40_ff": {40: 0xFF},
        "tail47_ff": {47: 0xFF},
        "all_ff": {i: 0xFF for i in range(48)},
    }.items():
        out["input_validation"][name] = query(mutate=mutate)
    for access in [0, 0x400, 0x1000]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["query"] = query(handle)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0102-blackbox-process-device-map.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
