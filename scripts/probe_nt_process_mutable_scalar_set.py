"""Black-box probe for mutable scalar NtSetInformationProcess classes."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32
HANDLE = wt.HANDLE
ULONG = wt.ULONG
kernel32.VirtualAlloc.argtypes = [wt.LPVOID, ctypes.c_size_t, ULONG, ULONG]
kernel32.VirtualAlloc.restype = wt.LPVOID
kernel32.VirtualFree.argtypes = [wt.LPVOID, ctypes.c_size_t, ULONG]
kernel32.VirtualFree.restype = wt.BOOL
nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, wt.LPVOID, ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = ULONG
nt.NtSetInformationProcess.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG]
nt.NtSetInformationProcess.restype = ULONG
nt.NtQueryInformationProcess.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationProcess.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG

CLASSES = {
    "default_hard_error_mode_12": (12, 2, [0, 1, 2, 3, 5, 0xFFFFFFFF]),
    "break_on_termination_29": (29, 0, [0, 1, 2, 5, 0xFFFFFFFF]),
    "io_priority_33": (33, 1, [0, 1, 2, 3, 4, 5, 0xFFFFFFFF]),
    "page_priority_39": (39, 2, [0, 1, 2, 3, 4, 5, 6, 0xFFFFFFFF]),
}


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle, information_class):
    output = ULONG(0xAA)
    return_length = ULONG(0)
    status = nt.NtQueryInformationProcess(HANDLE(handle), information_class, ctypes.byref(output), 4, ctypes.byref(return_length))
    return {"status": hx(status), "value": hex(output.value), "return_length": hex(return_length.value)}


def set_value(handle, information_class, value, length=4, pointer=True):
    input_value = ULONG(value)
    status = nt.NtSetInformationProcess(
        HANDLE(handle), information_class, ctypes.byref(input_value) if pointer else None, length
    )
    return hx(status)


def main():
    out = {}
    scratch = (ctypes.c_ubyte * 8)()
    misaligned = ctypes.addressof(scratch) + 1
    for name, (information_class, initial_value, values) in CLASSES.items():
        row = {"initial": query(-1, information_class), "set_values": {}, "length_matrix": {}, "access_matrix": {}, "validation_order": {}}
        for value in values:
            row["set_values"][f"value_{value:x}"] = {
                "set": set_value(-1, information_class, value),
                "query": query(-1, information_class),
            }
        for length in [0, 1, 3, 4, 5, 6, 7, 8, 9, 12]:
            row["length_matrix"][f"length_{length}"] = {"set": set_value(-1, information_class, initial_value, length)}
        row["validation_order"]["null_exact"] = set_value(-1, information_class, initial_value, 4, False)
        row["validation_order"]["null_short"] = set_value(-1, information_class, initial_value, 3, False)
        row["validation_order"]["bogus_null"] = set_value(0x1234, information_class, initial_value, 4, False)
        row["validation_order"]["bogus_misaligned"] = hx(
            nt.NtSetInformationProcess(HANDLE(0x1234), information_class, misaligned, 4)
        )
        invalid_value = 4 if information_class == 33 else 0 if information_class == 39 else None
        if invalid_value is not None:
            input_value = ULONG(invalid_value)
            row["validation_order"]["invalid_value_bogus_handle"] = hx(
                nt.NtSetInformationProcess(HANDLE(0x1234), information_class, ctypes.byref(input_value), 4)
            )
        if information_class == 33:
            input_value = ULONG(3)
            row["validation_order"]["privileged_value_bogus_handle"] = hx(
                nt.NtSetInformationProcess(HANDLE(0x1234), information_class, ctypes.byref(input_value), 4)
            )
            eight = (ctypes.c_ubyte * 8)()
            eight[:4] = (2).to_bytes(4, "little")
            eight[4:] = (0xFFFFFFFF).to_bytes(4, "little")
            row["io_priority_length8_trailing_nonzero"] = {
                "set": hx(nt.NtSetInformationProcess(HANDLE(-1), information_class, eight, 8)),
                "query": query(-1, information_class),
            }
            base = kernel32.VirtualAlloc(None, 8192, 0x2000, 4)
            if base:
                committed = kernel32.VirtualAlloc(base, 4096, 0x1000, 4)
                crossing = base + 4092
                ctypes.memmove(crossing, (1).to_bytes(4, "little"), 4)
                row["validation_order"]["length8_crosses_committed_page"] = hx(
                    nt.NtSetInformationProcess(HANDLE(-1), information_class, crossing, 8)
                ) if committed else "commit_failed"
                kernel32.VirtualFree(base, 0, 0x8000)
        for access in [0, 0x200, 0x400, 0x600, 0x1FFFFF]:
            status, handle = duplicate(access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["set"] = set_value(handle, information_class, initial_value)
                access_row["query"] = query(handle, information_class)
                access_row["close"] = hx(nt.NtClose(HANDLE(handle)))
            row["access_matrix"][f"access_{access:x}"] = access_row
        set_value(-1, information_class, initial_value)
        out[name] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0105-blackbox-process-mutable-scalar-set.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
