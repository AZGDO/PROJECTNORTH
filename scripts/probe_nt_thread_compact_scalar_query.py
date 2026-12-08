"""Black-box probe for compact scalar NtQueryInformationThread classes."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = ULONG
nt.NtQueryInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationThread.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG

CLASSES = [24, 25, 32, 33, 34, 35, 36, 39, 42, 43, 45]
CANONICAL_LENGTH = {
    24: 4,
    25: 4,
    32: 1,
    33: 4,
    34: 1,
    35: 4,
    36: 4,
    39: 8,
    42: 4,
    43: 4,
    45: 4,
}
LENGTHS = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 24, 32, 256, 1024]


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-2), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle, information_class, length, misalignment=0, null_output=False, null_return_length=False, invalid_return_length=False):
    backing = (ctypes.c_ubyte * (length + 16))()
    for index in range(length + 16):
        backing[index] = 0xA5
    pointer = None if null_output else ctypes.addressof(backing) + misalignment
    return_length = ULONG(0xDEAD)
    try:
        status = nt.NtQueryInformationThread(
            HANDLE(handle),
            information_class,
            pointer,
            length,
            1 if invalid_return_length else (None if null_return_length else ctypes.byref(return_length)),
        )
    except OSError as error:
        status = error.winerror or 0
    prefix = bytes(backing[:min(length + 16, 40)]).hex()
    return {"status": hx(status), "bytes_prefix": prefix, "return_length": hex(return_length.value)}


def main():
    out = {}
    for information_class in CLASSES:
        row = {"length_matrix": {}, "alignment": {}, "validation_order": {}, "access_matrix": {}}
        lengths = LENGTHS + ([248, 264, 512, 520] if information_class == 39 else [])
        for length in lengths:
            row["length_matrix"][f"length_{length}"] = query(-2, information_class, length)
        canonical = CANONICAL_LENGTH[information_class]
        for misalignment in [0, 1, 2, 3, 4, 7, 8]:
            row["alignment"][f"offset_{misalignment}"] = query(-2, information_class, canonical, misalignment)
        row["validation_order"]["null_output_exact"] = query(-2, information_class, canonical, 0, True)
        row["validation_order"]["null_return_length"] = query(-2, information_class, canonical, 0, False, True)
        row["validation_order"]["invalid_return_length"] = query(-2, information_class, canonical, 0, False, False, True)
        row["validation_order"]["bogus_handle"] = query(0x1234, information_class, canonical)
        row["validation_order"]["bogus_handle_null_output"] = query(0x1234, information_class, canonical, 0, True)
        row["validation_order"]["bogus_handle_misaligned"] = query(0x1234, information_class, canonical, 1)
        for access in [0, 0x40, 0x800, 0x840, 0x1FFFFF]:
            status, handle = duplicate(access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["query"] = query(handle, information_class, canonical)
                access_row["close"] = hx(nt.NtClose(HANDLE(handle)))
            row["access_matrix"][f"access_{access:x}"] = access_row
        out[f"class_{information_class}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0110-blackbox-thread-compact-scalar-query.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
