"""Black-box probe for ProcessImageFileName UNICODE_STRING marshalling."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtQueryInformationProcess.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryInformationProcess.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def query(length):
    buf = (ctypes.c_ubyte * 256)(*([0xAA] * 256))
    needed = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(-1), 27, buf, length, ctypes.byref(needed))
    row = {
        "status": hx(status),
        "return_length": hex(needed.value),
        "first16": bytes(buf)[:16].hex(),
    }
    if status == 0:
        raw = bytes(buf)
        chars_len = int.from_bytes(raw[0:2], "little")
        max_len = int.from_bytes(raw[2:4], "little")
        pointer = int.from_bytes(raw[8:16], "little")
        row.update(
            {
                "unicode_length": chars_len,
                "unicode_maximum_length": max_len,
                "pointer_minus_output": pointer - ctypes.addressof(buf),
                "inline_text": raw[16 : 16 + chars_len].decode("utf-16-le"),
                "nul_terminator": raw[16 + chars_len : 18 + chars_len].hex(),
            }
        )
    return row


def main():
    out = {f"length_{length}": query(length) for length in [0, 8, 16, 64, 133, 134, 135, 256]}
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0086-blackbox-process-image-file-name.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
