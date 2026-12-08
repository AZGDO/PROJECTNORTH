"""Black-box probe for NtQueryInformationProcess ProcessImageInformation."""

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
    for index in range(length):
        output[index] = 0xA5
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), 37, output, length, ctypes.byref(return_length))
    row = {"status": hx(status), "return_length": hex(return_length.value), "output_hex": bytes(output[:length]).hex()}
    if status == 0 and length == 64:
        data = bytes(output)
        row["fields"] = {
            "transfer_address": hex(int.from_bytes(data[0:8], "little")),
            "zero_bits": hex(int.from_bytes(data[8:12], "little")),
            "maximum_stack_size": hex(int.from_bytes(data[16:24], "little")),
            "committed_stack_size": hex(int.from_bytes(data[24:32], "little")),
            "subsystem_type": hex(int.from_bytes(data[32:36], "little")),
            "subsystem_version": hex(int.from_bytes(data[36:40], "little")),
            "operating_system_version": hex(int.from_bytes(data[40:44], "little")),
            "image_characteristics": hex(int.from_bytes(data[44:46], "little")),
            "dll_characteristics": hex(int.from_bytes(data[46:48], "little")),
            "machine": hex(int.from_bytes(data[48:50], "little")),
            "image_contains_code": data[50],
            "image_flags": data[51],
            "loader_flags": hex(int.from_bytes(data[52:56], "little")),
            "image_file_size": hex(int.from_bytes(data[56:60], "little")),
            "checksum": hex(int.from_bytes(data[60:64], "little")),
        }
    return row


def main():
    out = {"length_matrix": {}, "access_matrix": {}}
    for length in [0, 32, 63, 64, 65, 128]:
        out["length_matrix"][f"length_{length}"] = query(-1, length)
    for access in [0, 0x400, 0x1000]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["query"] = query(handle, 64)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0093-blackbox-process-image-information.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
