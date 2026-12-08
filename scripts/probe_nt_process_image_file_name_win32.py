"""Black-box probe for ProcessImageFileNameWin32 marshalling."""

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
    status = nt.NtQueryInformationProcess(HANDLE(handle), 43, output, length, ctypes.byref(return_length))
    row = {"status": hx(status), "return_length": hex(return_length.value)}
    if status == 0:
        data = bytes(output[:length])
        row["unicode_length"] = int.from_bytes(data[0:2], "little")
        row["unicode_maximum"] = int.from_bytes(data[2:4], "little")
        row["inline_prefix_hex"] = data[16:32].hex()
    return row


def main():
    out = {"length_matrix": {}, "access_matrix": {}}
    for length in [0, 16, 91, 92, 93, 128]:
        out["length_matrix"][f"length_{length}"] = query(-1, length)
    for access in [0, 0x400, 0x1000]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["query"] = query(handle, 128)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0094-blackbox-process-image-file-name-win32.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
