"""Black-box probe for process/thread query handle validation ordering."""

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
nt.NtQueryInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationThread.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(source, access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(source), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def main():
    out = {"process": {}, "thread": {}}
    buffer = (ctypes.c_ubyte * 512)()
    base = ctypes.addressof(buffer)

    def query_process(handle, cls, length, offset=0):
        retlen = ULONG(0xDEAD)
        status = nt.NtQueryInformationProcess(HANDLE(handle), cls, ctypes.c_void_p(base + offset), length, ctypes.byref(retlen))
        return {"status": hx(status), "return_length": hex(retlen.value)}

    def query_thread(handle, cls, length, offset=0):
        retlen = ULONG(0xDEAD)
        status = nt.NtQueryInformationThread(HANDLE(handle), cls, ctypes.c_void_p(base + offset), length, ctypes.byref(retlen))
        return {"status": hx(status), "return_length": hex(retlen.value)}

    for bits in [1, 2, 3]:
        out["process"][f"unaligned_{bits}"] = query_process(-1, 999, 32, bits)
        out["thread"][f"unaligned_{bits}"] = query_thread(-2, 999, 32, bits)
    out["process"]["invalid_handle_valid_output"] = query_process(0xDEAD, 4, 32)
    out["process"]["thread_pseudo_type_mismatch"] = query_process(-2, 4, 32)
    out["thread"]["invalid_handle_valid_output"] = query_thread(0xDEAD, 1, 32)
    out["thread"]["process_pseudo_type_mismatch"] = query_thread(-1, 1, 32)

    process_matrix = {}
    for access in [0, 0x400, 0x1000, 0x1FFFFF]:
        status, handle = duplicate(-1, access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["basic"] = query_process(handle, 0, 48)
            row["times"] = query_process(handle, 4, 32)
            row["image_name"] = query_process(handle, 27, 134)
            row["invalid_class"] = query_process(handle, 999, 48)
            row["bad_length"] = query_process(handle, 4, 31)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        process_matrix[f"access_{access:x}"] = row
    out["process"]["access_matrix"] = process_matrix

    thread_matrix = {}
    for access in [0, 0x40, 0x800, 0x1FFFFF]:
        status, handle = duplicate(-2, access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["basic"] = query_thread(handle, 0, 48)
            row["times"] = query_thread(handle, 1, 32)
            row["invalid_class"] = query_thread(handle, 999, 48)
            row["bad_length"] = query_thread(handle, 1, 31)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        thread_matrix[f"access_{access:x}"] = row
    out["thread"]["access_matrix"] = thread_matrix

    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0088-blackbox-query-handle-validation.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
