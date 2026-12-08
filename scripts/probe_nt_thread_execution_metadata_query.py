"""Black-box probe for thread start-address and system-thread information queries."""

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
nt.NtSetInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG]
nt.NtSetInformationThread.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG
CLASSES = {"win32_start_address_9": 9, "system_thread_information_40": 40}
CANONICAL = {9: 8, 40: 80}


def hx(value):
    return hex(value & 0xFFFFFFFF)


def create_thread(thread_main):
    thread = kernel32.CreateThread(None, 0, thread_main, None, 4, None)
    if not thread:
        raise RuntimeError("CreateThread failed")
    return thread if isinstance(thread, int) else thread.value


def finish_thread(thread_handle):
    kernel32.ResumeThread(HANDLE(thread_handle))
    kernel32.WaitForSingleObject(HANDLE(thread_handle), 5000)


def close_thread(thread_handle):
    nt.NtClose(HANDLE(thread_handle))


def duplicate(thread_handle, access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(thread_handle), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def aligned_buffer(size, alignment=8):
    backing = (ctypes.c_ubyte * (size + alignment))()
    base = ctypes.addressof(backing)
    aligned = (base + alignment - 1) & ~(alignment - 1)
    return backing, aligned


def query_raw(handle, information_class, pointer, length, use_return_length=True):
    return_length = ULONG(0)
    status = nt.NtQueryInformationThread(
        HANDLE(handle), information_class, pointer, length, ctypes.byref(return_length) if use_return_length else None
    )
    return hx(status), return_length.value


def query_output(handle, information_class, length):
    backing, pointer = aligned_buffer(max(length, 1))
    ctypes.memset(pointer, 0xA5, length)
    status, return_length = query_raw(handle, information_class, pointer, length)
    data = ctypes.string_at(pointer, length) if length else b""
    return {"status": status, "return_length": hex(return_length), "hex": data.hex()}


def set_scalar(handle, information_class, value):
    backing, pointer = aligned_buffer(8, 4)
    ctypes.memmove(pointer, value.to_bytes(4, "little", signed=False), 4)
    return hx(nt.NtSetInformationThread(HANDLE(handle), information_class, pointer, 4))


def main():
    thread_main = THREADFUNC(lambda parameter: 0)
    out = {}
    for name, information_class in CLASSES.items():
        thread_handle = create_thread(thread_main)
        canonical = CANONICAL[information_class]
        row = {"lengths": {}, "alignment": {}, "validation_order": {}, "access_matrix": {}}
        for length in [0, 1, 4, 7, 8, 15, 16, 24, 32, 40, 48, 64, 79, 80, 81, 96]:
            row["lengths"][f"length_{length}"] = query_output(thread_handle, information_class, length)
        scratch, scratch_pointer = aligned_buffer(canonical + 16)
        for offset in range(9):
            status, return_length = query_raw(thread_handle, information_class, scratch_pointer + offset, canonical)
            row["alignment"][f"offset_{offset}"] = {"status": status, "return_length": hex(return_length)}
        row["validation_order"]["null_output"] = dict(zip(["status", "return_length"], query_raw(thread_handle, information_class, None, canonical)))
        row["validation_order"]["null_return_length"] = dict(zip(["status", "return_length"], query_raw(thread_handle, information_class, scratch_pointer, canonical, False)))
        row["validation_order"]["bogus_valid_output"] = dict(zip(["status", "return_length"], query_raw(0x1234, information_class, scratch_pointer, canonical)))
        row["validation_order"]["bogus_misaligned"] = dict(zip(["status", "return_length"], query_raw(0x1234, information_class, scratch_pointer + 1, canonical)))
        row["validation_order"]["process_pseudo_type_mismatch"] = dict(zip(["status", "return_length"], query_raw(-1, information_class, scratch_pointer, canonical)))
        for access in [0, 0x40, 0x800, 0x840, 0x1FFFFF]:
            status, duplicated = duplicate(thread_handle, access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["query"] = query_output(duplicated, information_class, canonical)
                nt.NtClose(HANDLE(duplicated))
            row["access_matrix"][f"access_{access:x}"] = access_row
        row["initial"] = query_output(thread_handle, information_class, canonical)
        if information_class == 40:
            row["after_priority_15"] = {"set": set_scalar(thread_handle, 2, 15), "query": query_output(thread_handle, information_class, canonical)}
            row["after_base_priority_2"] = {"set": set_scalar(thread_handle, 3, 2), "query": query_output(thread_handle, information_class, canonical)}
        finish_thread(thread_handle)
        kernel32.WaitForSingleObject(HANDLE(thread_handle), 5000)
        row["after_exit"] = query_output(thread_handle, information_class, canonical)
        close_thread(thread_handle)
        out[name] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0115-blackbox-thread-execution-metadata-query.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print("wrote", path)


if __name__ == "__main__":
    main()
