"""Black-box inventory probe for NtQueryInformationThread information classes."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32
HANDLE = wt.HANDLE
ULONG = wt.ULONG
THREADFUNC = ctypes.WINFUNCTYPE(wt.DWORD, wt.LPVOID)
kernel32.CreateThread.argtypes = [wt.LPVOID, ctypes.c_size_t, THREADFUNC, wt.LPVOID, wt.DWORD, wt.LPVOID]
kernel32.CreateThread.restype = HANDLE
kernel32.ResumeThread.argtypes = [HANDLE]
kernel32.ResumeThread.restype = wt.DWORD
kernel32.WaitForSingleObject.argtypes = [HANDLE, wt.DWORD]
kernel32.WaitForSingleObject.restype = wt.DWORD
nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = ULONG
nt.NtQueryInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationThread.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG
LENGTHS = [0, 1, 2, 4, 8, 12, 16, 20, 24, 28, 32, 40, 48, 64, 80, 128, 256, 512]
ACCESSES = [0, 0x40, 0x800, 0x840, 0x1FFFFF]


def hx(value):
    return hex(value & 0xFFFFFFFF)


def create_suspended_thread(thread_main):
    thread = kernel32.CreateThread(None, 0, thread_main, None, 4, None)
    if not thread:
        raise RuntimeError("CreateThread failed")
    return thread if isinstance(thread, int) else thread.value


def finish_thread(thread_handle):
    kernel32.ResumeThread(HANDLE(thread_handle))
    kernel32.WaitForSingleObject(HANDLE(thread_handle), 5000)
    nt.NtClose(HANDLE(thread_handle))


def duplicate(thread_handle, access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(thread_handle), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query_raw(handle, information_class, pointer, length, use_return_length=True):
    return_length = ULONG(0)
    try:
        status = nt.NtQueryInformationThread(
            HANDLE(handle),
            information_class,
            pointer,
            length,
            ctypes.byref(return_length) if use_return_length else None,
        )
    except OSError as error:
        status = error.winerror or 0
    return hx(status), return_length.value


def query_output(handle, information_class, length):
    output = (ctypes.c_ubyte * max(length, 1))(*([0xA5] * max(length, 1)))
    status, return_length = query_raw(handle, information_class, output, length)
    data = bytes(output)
    return {
        "status": status,
        "return_length": hex(return_length),
        "prefix_hex": data[:64].hex(),
        "nonzero_bytes": sum(byte != 0 for byte in data),
        "unmodified_prefix": data[: min(len(data), 64)] == bytes([0xA5]) * min(len(data), 64),
    }


def main():
    thread_main = THREADFUNC(lambda parameter: 0)
    out = {}
    for information_class in range(81):
        thread_handle = create_suspended_thread(thread_main)
        row = {"lengths": {}, "canonical": {}, "access_matrix": {}}
        successes = []
        for length in LENGTHS:
            result = query_output(thread_handle, information_class, length)
            row["lengths"][f"length_{length}"] = result
            if result["status"] == "0x0":
                successes.append(length)
        canonical_length = successes[0] if successes else None
        if canonical_length is not None:
            scratch = (ctypes.c_ubyte * (max(canonical_length, 16) + 16))()
            row["canonical"]["length"] = canonical_length
            row["canonical"]["null_output"] = dict(zip(["status", "return_length"], query_raw(thread_handle, information_class, None, canonical_length)))
            row["canonical"]["null_return_length"] = dict(zip(["status", "return_length"], query_raw(thread_handle, information_class, ctypes.addressof(scratch), canonical_length, False)))
            row["canonical"]["alignment"] = {
                f"offset_{offset}": dict(zip(["status", "return_length"], query_raw(thread_handle, information_class, ctypes.addressof(scratch) + offset, canonical_length)))
                for offset in range(9)
            }
        for access in ACCESSES:
            status, duplicated = duplicate(thread_handle, access)
            access_row = {"duplicate_status": status}
            if status == "0x0" and canonical_length is not None:
                access_row["query"] = query_output(duplicated, information_class, canonical_length)
                nt.NtClose(HANDLE(duplicated))
            elif status == "0x0":
                nt.NtClose(HANDLE(duplicated))
            row["access_matrix"][f"access_{access:x}"] = access_row
        finish_thread(thread_handle)
        out[f"class_{information_class}"] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0113-blackbox-thread-query-inventory.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print("wrote", path)


if __name__ == "__main__":
    main()
