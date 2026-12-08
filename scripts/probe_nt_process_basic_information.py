"""Black-box probe for ProcessBasicInformation short/extended forms."""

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
    output = (ctypes.c_ubyte * max(length, 1))()
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), 0, output, length, ctypes.byref(return_length))
    data = bytes(output[:length])
    row = {"status": hx(status), "return_length": hex(return_length.value), "prefix_hex": data[:min(length, 80)].hex()}
    if status == 0 and length == 48:
        row["short"] = {
            "exit_status": hex(int.from_bytes(data[0:4], "little")),
            "peb": hex(int.from_bytes(data[8:16], "little")),
            "affinity": hex(int.from_bytes(data[16:24], "little")),
            "base_priority": int.from_bytes(data[24:28], "little", signed=True),
            "unique_process_id": int.from_bytes(data[32:40], "little"),
            "inherited_from_unique_process_id": int.from_bytes(data[40:48], "little"),
        }
    if status == 0 and length >= 64:
        row["extended"] = {
            "size": int.from_bytes(data[0:8], "little"),
            "exit_status": hex(int.from_bytes(data[8:12], "little")),
            "peb": hex(int.from_bytes(data[16:24], "little")),
            "affinity": hex(int.from_bytes(data[24:32], "little")),
            "base_priority": int.from_bytes(data[32:36], "little", signed=True),
            "unique_process_id": int.from_bytes(data[40:48], "little"),
            "inherited_from_unique_process_id": int.from_bytes(data[48:56], "little"),
        }
    return row


def main():
    out = {"length_matrix": {}, "access_matrix": {}}
    for length in [0, 8, 47, 48, 49, 56, 63, 64, 65, 80, 128]:
        out["length_matrix"][f"length_{length}"] = query(-1, length)
    for access in [0, 0x400, 0x1000]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["query48"] = query(handle, 48)
            row["query64"] = query(handle, 64)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0095-blackbox-process-basic-information.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
