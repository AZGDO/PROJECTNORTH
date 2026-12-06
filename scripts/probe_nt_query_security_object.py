"""Black-box probe for externally visible NtQuerySecurityObject behavior.

Run on Windows. The probe intentionally reports only statuses, lengths, and
fixed header bytes; it does not record machine-specific SID bytes.
"""

import ctypes
import json
import sys
from ctypes import wintypes

READ_CONTROL = 0x00020000
OWNER_GROUP_DACL = 0x7

ntdll = ctypes.WinDLL("ntdll")
kernel32 = ctypes.WinDLL("kernel32")
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.GetCurrentProcessId.restype = wintypes.DWORD
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
ntdll.NtQuerySecurityObject.restype = ctypes.c_long
ntdll.NtQuerySecurityObject.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]


def query(handle, information, length, use_buffer=True):
    buffer = (ctypes.c_ubyte * max(length, 1))()
    needed = wintypes.DWORD(0xAAAAAAAA)
    status = ntdll.NtQuerySecurityObject(
        handle,
        information,
        buffer if use_buffer else None,
        length,
        ctypes.byref(needed),
    )
    return {
        "status": f"0x{ctypes.c_ulong(status).value:08x}",
        "length_needed": needed.value,
        "length_needed_hex": f"0x{needed.value:08x}",
        "header20": bytes(buffer[:20]).hex() if use_buffer else "",
    }


def main():
    process = kernel32.OpenProcess(
        READ_CONTROL, False, kernel32.GetCurrentProcessId()
    )
    if not process:
        raise SystemExit("OpenProcess(READ_CONTROL) failed")

    try:
        results = {
            "windows_version": str(sys.getwindowsversion()),
            "valid_zero_info": query(process, 0, 512),
            "valid_owner_group_dacl": query(process, OWNER_GROUP_DACL, 512),
            "short_buffer": query(process, OWNER_GROUP_DACL, 0),
            "invalid_handle": query(wintypes.HANDLE(0xFFFFFFFF), OWNER_GROUP_DACL, 512),
            "null_buffer_with_nonzero_length": query(
                process, OWNER_GROUP_DACL, 20, use_buffer=False
            ),
        }
    finally:
        kernel32.CloseHandle(process)

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
