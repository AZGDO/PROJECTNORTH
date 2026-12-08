"""Black-box probe for ThreadTimes exact-length query validation."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtQueryInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryInformationThread.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def main():
    out = {}
    for length in [0, 1, 31, 32, 33, 48, 64]:
        buf = (ctypes.c_ubyte * 64)(*([0xAA] * 64))
        needed = ULONG(0xDEAD)
        status = nt.NtQueryInformationThread(HANDLE(-2), 1, buf, length, ctypes.byref(needed))
        out[f"length_{length}"] = {
            "status": hx(status),
            "return_length": hex(needed.value),
            "first32": bytes(buf)[:32].hex(),
        }
    for information_class, length in [(0, 32), (0, 47), (0, 48), (0, 49), (99, 48)]:
        buf = (ctypes.c_ubyte * 64)()
        needed = ULONG(0xDEAD)
        status = nt.NtQueryInformationThread(
            HANDLE(-2), information_class, buf, length, ctypes.byref(needed)
        )
        out[f"class_{information_class}_length_{length}"] = {
            "status": hx(status),
            "return_length": hex(needed.value),
        }
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0085-blackbox-thread-times-query.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
