"""Black-box probe for dispatcher-object duplication access normalization."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
k32 = ctypes.windll.kernel32
HANDLE = wt.HANDLE
ULONG = wt.ULONG
PVOID = wt.LPVOID

nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = wt.ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = wt.ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = wt.ULONG
nt.NtCreateTimer.argtypes = [ctypes.POINTER(HANDLE), ULONG, PVOID, ULONG]
nt.NtCreateTimer.restype = wt.ULONG
k32.CreateSemaphoreW.argtypes = [PVOID, ctypes.c_long, ctypes.c_long, wt.LPCWSTR]
k32.CreateSemaphoreW.restype = HANDLE
k32.CreateMutexW.argtypes = [PVOID, wt.BOOL, wt.LPCWSTR]
k32.CreateMutexW.restype = HANDLE


def hx(v):
    return hex(v & 0xFFFFFFFF)


def basic_access(handle):
    buf = (ctypes.c_ubyte * 56)()
    status = nt.NtQueryObject(HANDLE(handle), 0, buf, 56, None)
    if status:
        return {"query_status": hx(status)}
    return {"granted_access": hex(int.from_bytes(bytes(buf)[4:8], "little"))}


def probe_handle(source):
    out = {"source": basic_access(source)}
    for desired in [0xFFFF, 0x1F0003, 0x10000000, 0x20000000, 0x40000000, 0x80000000, 0x04000000]:
        output = HANDLE()
        status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(source), HANDLE(-1), ctypes.byref(output), desired, 0, 0)
        result = {"status": hx(status), "output_nonzero": bool(output.value)}
        if output.value:
            result.update(basic_access(output.value))
            result["close"] = hx(nt.NtClose(HANDLE(output.value)))
        out[f"desired_{desired:x}"] = result
    nt.NtClose(HANDLE(source))
    return out


def main():
    semaphore = k32.CreateSemaphoreW(None, 0, 1, None)
    mutant = k32.CreateMutexW(None, False, None)
    timer = HANDLE()
    timer_status = nt.NtCreateTimer(ctypes.byref(timer), 0x1F0003, None, 0)
    if not semaphore or not mutant or timer_status or not timer.value:
        raise SystemExit("object creation failed")
    out = {
        "semaphore": probe_handle(semaphore),
        "mutant": probe_handle(mutant),
        "timer": probe_handle(timer.value),
    }
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0045-blackbox-duplicate-dispatcher-access.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
