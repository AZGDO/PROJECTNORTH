"""Black-box probe for ProcessVmCounters size forms and layout."""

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


def query(handle, length):
    output = (ctypes.c_ubyte * max(length, 1))(*([0xA5] * max(length, 1)))
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), 3, output, length, ctypes.byref(return_length))
    data = bytes(output[:length])
    row = {"status": hx(status), "return_length": hex(return_length.value)}
    if status == 0:
        row["peak_virtual_size"] = hex(int.from_bytes(data[0:8], "little"))
        row["virtual_size"] = hex(int.from_bytes(data[8:16], "little"))
        row["page_fault_count"] = int.from_bytes(data[16:20], "little")
        row["working_set_offsets_hex"] = data[24:88].hex()
        if length >= 96:
            row["private_usage"] = hex(int.from_bytes(data[88:96], "little"))
        if length >= 112:
            row["extended_tail_hex"] = data[96:112].hex()
    else:
        row["unchanged_prefix_hex"] = data[:min(length, 16)].hex()
    return row


def main():
    out = {"length_matrix": {}, "access_matrix": {}}
    for length in [0, 80, 87, 88, 89, 95, 96, 97, 111, 112, 113, 120]:
        out["length_matrix"][f"length_{length}"] = query(-1, length)
    for access in [0, 0x400, 0x1000]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["query"] = query(handle, 112)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0097-blackbox-process-vm-counters.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
