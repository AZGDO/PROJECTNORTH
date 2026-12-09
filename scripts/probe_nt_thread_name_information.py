"""Black-box probe for NtSetInformationThread/NtQueryInformationThread ThreadNameInformation."""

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
nt.NtSetInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG]
nt.NtSetInformationThread.restype = ULONG
nt.NtQueryInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationThread.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG
CLASS = 38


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


def encode_unicode_structure(length, maximum_length, buffer_pointer):
    backing, pointer = aligned_buffer(16)
    ctypes.memset(pointer, 0, 16)
    ctypes.memmove(pointer, length.to_bytes(2, "little") + maximum_length.to_bytes(2, "little") + b"\0" * 4 + (buffer_pointer or 0).to_bytes(8, "little"), 16)
    return backing, pointer


def set_raw(handle, pointer, length):
    try:
        return hx(nt.NtSetInformationThread(HANDLE(handle), CLASS, pointer, length))
    except OSError as error:
        return hx(error.winerror or 0)


def set_name(handle, data, length=None, maximum_length=None, buffer_offset=0, null_buffer=False):
    if length is None:
        length = len(data)
    if maximum_length is None:
        maximum_length = len(data)
    string_backing, string_pointer = aligned_buffer(max(len(data) + buffer_offset, 1), 2)
    if data:
        ctypes.memmove(string_pointer + buffer_offset, data, len(data))
    structure_backing, structure_pointer = encode_unicode_structure(length, maximum_length, 0 if null_buffer else string_pointer + buffer_offset)
    status = set_raw(handle, structure_pointer, 16)
    return status, (string_backing, structure_backing)


def query_raw(handle, pointer, length, use_return_length=True):
    return_length = ULONG(0)
    try:
        status = nt.NtQueryInformationThread(
            HANDLE(handle), CLASS, pointer, length, ctypes.byref(return_length) if use_return_length else None
        )
    except OSError as error:
        status = error.winerror or 0
    return hx(status), return_length.value


def query_output(handle, length):
    backing, pointer = aligned_buffer(max(length, 1))
    ctypes.memset(pointer, 0xA5, length)
    status, return_length = query_raw(handle, pointer, length)
    data = ctypes.string_at(pointer, length) if length else b""
    return {
        "status": status,
        "return_length": hex(return_length),
        "prefix_hex": data[:80].hex(),
        "buffer_address": hex(pointer),
    }


def valid_name_case(thread_handle):
    data = "abc".encode("utf-16le")
    status, keepalive = set_name(thread_handle, data)
    return status, keepalive


def main():
    thread_main = THREADFUNC(lambda parameter: 0)
    out = {"set_cases": {}, "query_after_abc": {}, "empty_query": {}, "validation_order": {}, "access_matrix": {}, "input_alignment": {}, "length_matrix": {}}
    keepalive = []

    thread_handle = create_thread(thread_main)
    empty = query_output(thread_handle, 64)
    empty["pointer_minus_output"] = "unavailable-address-depends-on-run"
    out["empty_query"]["capacity_64"] = empty
    finish_thread(thread_handle)

    cases = {
        "abc": ("abc".encode("utf-16le"), {}),
        "empty": (b"", {}),
        "one_char_length2_max6": ("abc".encode("utf-16le"), {"length": 2, "maximum_length": 6}),
        "length6_max2": ("abc".encode("utf-16le"), {"length": 6, "maximum_length": 2}),
        "length6_max0": ("abc".encode("utf-16le"), {"length": 6, "maximum_length": 0}),
        "odd_length5": ("abcde".encode("utf-16le")[:5], {"length": 5, "maximum_length": 5}),
        "buffer_offset1": ("abc".encode("utf-16le"), {"buffer_offset": 1}),
        "null_buffer_length6": ("abc".encode("utf-16le"), {"null_buffer": True}),
        "embedded_nul": ("a\0b".encode("utf-16le"), {}),
        "len32": ("x" * 16).encode("utf-16le") and (("x" * 16).encode("utf-16le"), {}),
        "len512": (("y" * 256).encode("utf-16le"), {}),
        "len1024": (("q" * 512).encode("utf-16le"), {}),
        "len4096": (("z" * 2048).encode("utf-16le"), {}),
        "len16384": (("w" * 8192).encode("utf-16le"), {}),
        "len65534": (("v" * 32767).encode("utf-16le"), {}),
        "empty_null_buffer": (b"", {"null_buffer": True}),
        "empty_length0_max6": (b"abcdef", {"length": 0, "maximum_length": 6}),
        "length6_max7": ("abc".encode("utf-16le"), {"length": 6, "maximum_length": 7}),
        "length0_max1": (b"abcdef", {"length": 0, "maximum_length": 1}),
    }
    for name, (data, options) in cases.items():
        thread_handle = create_thread(thread_main)
        status, case_keepalive = set_name(thread_handle, data, **options)
        keepalive.append(case_keepalive)
        stored_length = options.get("length", len(data))
        query_capacity = 16 + stored_length
        row = {"set": status, "query_exact": query_output(thread_handle, query_capacity)}
        out["set_cases"][name] = row
        finish_thread(thread_handle)

    thread_handle = create_thread(thread_main)
    status, case_keepalive = valid_name_case(thread_handle)
    keepalive.append(case_keepalive)
    out["validation_order"]["setup_set"] = status
    for length in [0, 1, 8, 15, 16, 17, 20, 21, 22, 23, 24, 32, 64, 512]:
        out["query_after_abc"][f"length_{length}"] = query_output(thread_handle, length)
    scratch, scratch_pointer = aligned_buffer(64)
    for offset in range(9):
        out["input_alignment"][f"offset_{offset}"] = set_raw(thread_handle, scratch_pointer + offset, 16)
    for length in [0, 1, 2, 4, 8, 15, 16, 17, 24, 32]:
        out["length_matrix"][f"length_{length}"] = set_raw(thread_handle, scratch_pointer, length)
    scratch_query, scratch_query_pointer = aligned_buffer(64)
    out["validation_order"]["query_bogus_length0"] = query_raw(0x1234, scratch_query_pointer, 0)
    out["validation_order"]["query_bogus_misaligned"] = query_raw(0x1234, scratch_query_pointer + 1, 16)
    out["validation_order"]["query_process_pseudo_type_mismatch"] = query_raw(-1, scratch_query_pointer, 16)
    out["validation_order"]["query_null_output_length0"] = query_raw(thread_handle, None, 0)
    out["validation_order"]["query_null_output_length16"] = query_raw(thread_handle, None, 16)
    out["validation_order"]["query_null_output_exact"] = query_raw(thread_handle, None, 22)
    out["validation_order"]["null_input"] = set_raw(thread_handle, None, 16)
    out["validation_order"]["bogus_valid_input"] = set_raw(0x1234, scratch_pointer, 16)
    out["validation_order"]["bogus_null_input"] = set_raw(0x1234, None, 16)
    out["validation_order"]["bogus_misaligned"] = set_raw(0x1234, scratch_pointer + 1, 16)
    out["validation_order"]["process_pseudo_type_mismatch"] = set_raw(-1, scratch_pointer, 16)
    for access in [0, 0x20, 0x400, 0x420, 0x1FFFFF]:
        status, duplicated = duplicate(thread_handle, access)
        access_row = {"duplicate_status": status}
        if status == "0x0":
            access_row["set"] = valid_name_case(duplicated)[0]
            access_row["query"] = query_output(duplicated, 64)
            nt.NtClose(HANDLE(duplicated))
        out["access_matrix"][f"access_{access:x}"] = access_row
    finish_thread(thread_handle)

    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0114-blackbox-thread-name-information.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print("wrote", path)


if __name__ == "__main__":
    main()
