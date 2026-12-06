"""Black-box probe for externally visible NtSetSecurityObject behavior.

Run on Windows. The probe records statuses and descriptor layout metadata only;
it does not record machine-specific SID or ACE bytes.
"""

import ctypes
import json
import sys
from ctypes import wintypes

OWNER_GROUP_DACL = 0x7
DACL_SECURITY_INFORMATION = 0x4

advapi32 = ctypes.WinDLL("advapi32")
kernel32 = ctypes.WinDLL("kernel32")
ntdll = ctypes.WinDLL("ntdll")


class SecurityAttributes(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.LPVOID),
    ctypes.POINTER(wintypes.ULONG),
]
advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
kernel32.LocalFree.argtypes = [wintypes.LPVOID]
kernel32.CreateEventW.restype = wintypes.HANDLE
kernel32.CreateEventW.argtypes = [
    wintypes.LPVOID,
    wintypes.BOOL,
    wintypes.BOOL,
    wintypes.LPCWSTR,
]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
ntdll.NtQuerySecurityObject.restype = ctypes.c_long
ntdll.NtQuerySecurityObject.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
ntdll.NtSetSecurityObject.restype = ctypes.c_long
ntdll.NtSetSecurityObject.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID]


def descriptor_from_sddl(text):
    pointer = wintypes.LPVOID()
    length = wintypes.ULONG()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text, 1, ctypes.byref(pointer), ctypes.byref(length)
    ):
        raise OSError(ctypes.get_last_error())
    return pointer, ctypes.string_at(pointer, length.value)


def query_layout(handle):
    output = (ctypes.c_ubyte * 512)()
    needed = wintypes.DWORD()
    status = ntdll.NtQuerySecurityObject(
        handle, OWNER_GROUP_DACL, output, len(output), ctypes.byref(needed)
    )
    result = {
        "status": f"0x{ctypes.c_ulong(status).value:08x}",
        "length": needed.value,
    }
    if needed.value >= 20:
        raw = bytes(output[:20])
        result.update(
            {
                "control": f"0x{int.from_bytes(raw[2:4], 'little'):04x}",
                "owner_offset": int.from_bytes(raw[4:8], "little"),
                "group_offset": int.from_bytes(raw[8:12], "little"),
                "sacl_offset": int.from_bytes(raw[12:16], "little"),
                "dacl_offset": int.from_bytes(raw[16:20], "little"),
            }
        )
    return result


def set_security(handle, information, descriptor_pointer):
    status = ntdll.NtSetSecurityObject(handle, information, descriptor_pointer)
    return f"0x{ctypes.c_ulong(status).value:08x}"


def fresh_event(initial_pointer):
    attributes = SecurityAttributes(
        ctypes.sizeof(SecurityAttributes), initial_pointer, False
    )
    return kernel32.CreateEventW(ctypes.byref(attributes), True, False, None)


def main():
    initial_pointer, _ = descriptor_from_sddl("O:BAG:BAD:(A;;0x1f0003;;;WD)")
    replacement_pointer, _ = descriptor_from_sddl("O:SYG:SYD:(A;;0x1;;;WD)")
    empty_pointer, _ = descriptor_from_sddl("")
    malformed = (ctypes.c_ubyte * 20).from_buffer_copy(b"\x02" + b"\0" * 19)
    results = {"windows_version": str(sys.getwindowsversion())}

    handle = fresh_event(initial_pointer)
    if not handle:
        raise SystemExit("CreateEventW with security attributes failed")
    try:
        results["initial_layout"] = query_layout(handle)
        results["set_owner_group_dacl"] = set_security(
            handle, OWNER_GROUP_DACL, replacement_pointer
        )
        results["after_owner_group_dacl"] = query_layout(handle)
        before_zero = query_layout(handle)
        results["set_zero_information"] = set_security(handle, 0, replacement_pointer)
        results["zero_information_unchanged"] = query_layout(handle) == before_zero
        results["null_descriptor"] = set_security(handle, OWNER_GROUP_DACL, None)
        results["malformed_revision"] = set_security(handle, OWNER_GROUP_DACL, malformed)
        results["invalid_handle"] = set_security(
            wintypes.HANDLE(0xFFFFFFFF), OWNER_GROUP_DACL, replacement_pointer
        )
    finally:
        kernel32.CloseHandle(handle)

    handle = fresh_event(initial_pointer)
    if not handle:
        raise SystemExit("second CreateEventW failed")
    try:
        results["missing_owner_update"] = set_security(handle, 1, empty_pointer)
        results["missing_group_update"] = set_security(handle, 2, empty_pointer)
        results["empty_dacl_update"] = set_security(
            handle, DACL_SECURITY_INFORMATION, empty_pointer
        )
        results["after_empty_dacl"] = query_layout(handle)
    finally:
        kernel32.CloseHandle(handle)

    for pointer in (initial_pointer, replacement_pointer, empty_pointer):
        kernel32.LocalFree(pointer)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
