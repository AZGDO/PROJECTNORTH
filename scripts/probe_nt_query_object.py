"""Black-box probe for narrow NtQueryObject ObjectBasicInformation behavior.

Run on Windows. Records statuses, lengths, and scalar layout fields that do not
contain machine-specific object addresses or names.
"""

import ctypes
import json
import sys
from ctypes import wintypes

ntdll = ctypes.WinDLL("ntdll")
kernel32 = ctypes.WinDLL("kernel32")
kernel32.CreateEventW.restype = wintypes.HANDLE
kernel32.CreateEventW.argtypes = [
    wintypes.LPVOID,
    wintypes.BOOL,
    wintypes.BOOL,
    wintypes.LPCWSTR,
]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
ntdll.NtQueryObject.restype = ctypes.c_long
ntdll.NtQueryObject.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    wintypes.LPVOID,
    wintypes.ULONG,
    wintypes.LPVOID,
]


def status_hex(status):
    return f"0x{ctypes.c_ulong(status).value:08x}"


def query(handle, information_class, length, use_buffer=True, return_mode="valid"):
    output = (ctypes.c_ubyte * max(length, 1))()
    return_length = wintypes.DWORD(0xAAAAAAAA)
    status = ntdll.NtQueryObject(
        handle,
        information_class,
        output if use_buffer else None,
        length,
        ctypes.byref(return_length)
        if return_mode == "valid"
        else (wintypes.LPVOID(1) if return_mode == "bad" else None),
    )
    result = {"status": status_hex(status)}
    if return_mode == "valid":
        result["return_length"] = return_length.value
    if use_buffer and length >= 56:
        raw = bytes(output[:56])
        result["fields"] = {
            "attributes": int.from_bytes(raw[0:4], "little"),
            "granted_access": f"0x{int.from_bytes(raw[4:8], 'little'):08x}",
            "handle_count": int.from_bytes(raw[8:12], "little"),
            "paged_pool_charge": int.from_bytes(raw[16:20], "little"),
            "nonpaged_pool_charge": int.from_bytes(raw[20:24], "little"),
            "name_info_size": int.from_bytes(raw[36:40], "little"),
            "type_info_size": int.from_bytes(raw[40:44], "little"),
            "security_descriptor_size": int.from_bytes(raw[44:48], "little"),
            "creation_time_nonzero": int.from_bytes(raw[48:56], "little") != 0,
        }
    return result


def main():
    handle = kernel32.CreateEventW(None, True, False, None)
    if not handle:
        raise SystemExit("CreateEventW failed")
    try:
        results = {
            "windows_version": str(sys.getwindowsversion()),
            "basic_len56": query(handle, 0, 56),
            "basic_len55": query(handle, 0, 55),
            "basic_len0": query(handle, 0, 0),
            "invalid_class": query(handle, 42, 56),
            "invalid_handle": query(wintypes.HANDLE(0xFFFFFFFF), 0, 56),
            "null_buffer_len56": query(handle, 0, 56, use_buffer=False),
            "null_buffer_len0": query(handle, 0, 0, use_buffer=False),
            "bad_return_pointer": query(handle, 0, 56, return_mode="bad"),
            "null_return_pointer": query(handle, 0, 56, return_mode="null"),
        }
    finally:
        kernel32.CloseHandle(handle)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
