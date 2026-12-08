"""Black-box probe for process window information and command-line marshalling."""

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


def query(handle, information_class, length):
    output = (ctypes.c_ubyte * max(length, 1))(*([0xA5] * max(length, 1)))
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), information_class, output, length, ctypes.byref(return_length))
    data = bytes(output[:length])
    row = {"status": hx(status), "return_length": hex(return_length.value), "prefix_hex": data[:min(length, 32)].hex()}
    if status == 0 and information_class == 50:
        row["window_prefix"] = int.from_bytes(data[0:4], "little")
        row["title_byte_length"] = int.from_bytes(data[4:6], "little")
        row["title"] = data[6:6 + row["title_byte_length"]].decode("utf-16le")
    if status == 0 and information_class == 60:
        row["unicode_length"] = int.from_bytes(data[0:2], "little")
        row["unicode_maximum"] = int.from_bytes(data[2:4], "little")
        row["pointer"] = hex(int.from_bytes(data[8:16], "little"))
        row["command_line"] = data[16:16 + row["unicode_length"]].decode("utf-16le")
    return row


def main():
    out = {}
    for name, information_class, minimum in [("window_information_50", 50, 80), ("command_line_60", 60, 100)]:
        row = {"length_matrix": {}, "access_matrix": {}}
        for length in [0, minimum - 1, minimum, minimum + 1, 128, 256]:
            row["length_matrix"][f"length_{length}"] = query(-1, information_class, length)
        for access in [0, 0x400, 0x1000]:
            status, handle = duplicate(access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["query"] = query(handle, information_class, minimum)
                access_row["close"] = hx(nt.NtClose(HANDLE(handle)))
            row["access_matrix"][f"access_{access:x}"] = access_row
        out[name] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0099-blackbox-process-window-command-line.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
