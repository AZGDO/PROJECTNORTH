"""Black-box probe for ProcessPriorityBoost set/query state semantics."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = ULONG
nt.NtSetInformationProcess.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG]
nt.NtSetInformationProcess.restype = ULONG
nt.NtQueryInformationProcess.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationProcess.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle=-1):
    output = ULONG(0xAA)
    return_length = ULONG(0)
    status = nt.NtQueryInformationProcess(HANDLE(handle), 22, ctypes.byref(output), 4, ctypes.byref(return_length))
    return {"status": hx(status), "value": hex(output.value), "return_length": hex(return_length.value)}


def set_value(handle, value, length=4, pointer=True):
    input_value = ULONG(value)
    status = nt.NtSetInformationProcess(
        HANDLE(handle), 22, ctypes.byref(input_value) if pointer else None, length
    )
    return hx(status)


def main():
    out = {"set_values": {}, "length_matrix": {}, "access_matrix": {}, "validation_order": {}}
    out["initial"] = query()
    for value in [0, 1, 2, 0xFFFFFFFF]:
        out["set_values"][f"value_{value:x}"] = {"set": set_value(-1, value), "query": query()}
    for length in [0, 1, 3, 4, 5, 8]:
        out["length_matrix"][f"length_{length}"] = {"set": set_value(-1, 1, length)}
    out["validation_order"]["null_exact"] = set_value(-1, 1, 4, False)
    out["validation_order"]["null_short"] = set_value(-1, 1, 3, False)
    out["validation_order"]["bogus_null"] = set_value(0x1234, 1, 4, False)
    scratch = (ctypes.c_ubyte * 8)()
    misaligned = ctypes.addressof(scratch) + 1
    out["validation_order"]["bogus_misaligned"] = hx(nt.NtSetInformationProcess(HANDLE(0x1234), 22, misaligned, 4))
    for access in [0, 0x200, 0x400, 0x600, 0x1FFFFF]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["set"] = set_value(handle, 1)
            row["query"] = query(handle)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        out["access_matrix"][f"access_{access:x}"] = row
    set_value(-1, 0)
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0104-blackbox-process-priority-boost-set.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
