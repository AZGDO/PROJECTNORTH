"""Black-box probe for ProcessHandleCount and ProcessAffinityMask marshalling."""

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


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def main():
    out = {"length_matrix": {}, "access_matrix": {}, "count_lifecycle": []}
    for information_class, lengths in [(20, [3, 4, 5, 7, 8, 9]), (21, [7, 8, 9, 15, 16, 17])]:
        out["length_matrix"][f"class_{information_class}"] = {
            f"length_{length}": query(-1, information_class, length) for length in lengths
        }
    for access in [0, 0x400, 0x1000]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["handle_count_4"] = query(handle, 20, 4)
            row["handle_count_8"] = query(handle, 20, 8)
            row["affinity_8"] = query(handle, 21, 8)
            row["affinity_16"] = query(handle, 21, 16)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    out["count_lifecycle"].append({"action": "initial", "query": query(-1, 20, 4)})
    duplicated = []
    for index in range(2):
        status, handle = duplicate(0)
        duplicated.append(handle)
        out["count_lifecycle"].append({"action": f"duplicate_{index}", "duplicate_status": status, "query": query(-1, 20, 4)})
    for index, handle in enumerate(duplicated):
        close = nt.NtClose(HANDLE(handle))
        out["count_lifecycle"].append({"action": f"close_{index}", "close": hx(close), "query": query(-1, 20, 4)})
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0090-blackbox-handle-count-affinity.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
