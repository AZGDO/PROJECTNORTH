"""Black-box probe for ProcessHandleTable truncation and handle ordering."""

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


def query(length, handle=-1):
    output = (ctypes.c_ubyte * max(length, 1))(*([0xA5] * max(length, 1)))
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), 58, output, length, ctypes.byref(return_length))
    data = bytes(output[:length])
    values = [int.from_bytes(data[i:i + 4], "little") for i in range(0, length - length % 4, 4)]
    return {
        "status": hx(status),
        "return_length": hex(return_length.value),
        "values": values[:24],
        "tail_hex": data[min(length, int(return_length.value) if return_length.value < 0x10000 else 0):min(length, 32)].hex(),
    }


def main():
    out = {"length_matrix": {}, "lifecycle": {}, "access_matrix": {}}
    for length in [0, 1, 3, 4, 5, 7, 8, 9, 256, 512]:
        out["length_matrix"][f"length_{length}"] = query(length)
    before = query(2048)
    duplicated = HANDLE()
    dup_status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(duplicated), 0x400, 0, 0)
    after_open = query(2048)
    close_status = nt.NtClose(duplicated) if dup_status == 0 else 1
    after_close = query(2048)
    out["lifecycle"] = {
        "duplicate_status": hx(dup_status),
        "duplicated_handle": hex(duplicated.value),
        "before_values": before["values"],
        "after_open_values": after_open["values"],
        "after_close_values": after_close["values"],
        "close_status": hx(close_status),
    }
    for access in [0, 0x400, 0x1000]:
        handle = HANDLE()
        status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(handle), access, 0, 0)
        row = {"duplicate_status": hx(status)}
        if status == 0:
            row["query"] = query(512, handle.value)
            row["close"] = hx(nt.NtClose(handle))
        out["access_matrix"][f"access_{access:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0101-blackbox-process-handle-table.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
