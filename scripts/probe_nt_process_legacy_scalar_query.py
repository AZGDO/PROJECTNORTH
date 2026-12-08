"""Black-box probe for legacy scalar/protection process query classes."""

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
    "debug_flags_31": (31, 4),
    "handle_checking_mode_54": (54, 4),
    "keep_alive_count_55": (55, 8),
    "check_stack_extents_mode_59": (59, 4),
    "protection_information_61": (61, 8),
}


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle, information_class, length):
    size = max(length, 1)
    output = (ctypes.c_ubyte * size)(*([0xA5] * size))
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), information_class, output, length, ctypes.byref(return_length))
    return {
        "status": hx(status),
        "return_length": hex(return_length.value),
        "bytes_hex": bytes(output[:length]).hex(),
    }


def main():
    out = {}
    for name, (information_class, exact) in CLASSES.items():
        row = {"length_matrix": {}, "access_matrix": {}}
        for length in [0, 1, exact - 1, exact, exact + 1, 16]:
            row["length_matrix"][f"length_{length}"] = query(-1, information_class, length)
        for access in [0, 0x400, 0x1000]:
            status, handle = duplicate(access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["query"] = query(handle, information_class, exact)
                access_row["close"] = hx(nt.NtClose(HANDLE(handle)))
            row["access_matrix"][f"access_{access:x}"] = access_row
        out[name] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0100-blackbox-process-legacy-scalar-query.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
