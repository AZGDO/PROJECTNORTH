"""Black-box probe for scalar NtQueryInformationProcess classes."""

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

CLASSES = {
    2: 48,
    12: 4,
    19: 4,
    22: 4,
    26: 8,
    28: 4,
    29: 4,
    33: 4,
    34: 4,
    39: 4,
}


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle, information_class, length):
    output = (ctypes.c_ubyte * max(length, 1))()
    for index in range(length):
        output[index] = 0xA5
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), information_class, output, length, ctypes.byref(return_length))
    return {
        "status": hx(status),
        "return_length": hex(return_length.value),
        "output_hex": bytes(output[:length]).hex(),
    }


def main():
    out = {"length_matrix": {}, "access_matrix": {}}
    for information_class, accepted in CLASSES.items():
        lengths = sorted({accepted - 1, accepted, accepted + 1, 4, 8, 48})
        out["length_matrix"][f"class_{information_class}"] = {
            f"length_{length}": query(-1, information_class, length) for length in lengths if length >= 0
        }
    for access in [0, 0x400, 0x1000]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            for information_class, length in CLASSES.items():
                row[f"class_{information_class}"] = query(handle, information_class, length)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0092-blackbox-process-scalar-query.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
