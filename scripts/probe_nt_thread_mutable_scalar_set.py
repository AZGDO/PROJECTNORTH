"""Black-box probe for mutable scalar NtSetInformationThread classes."""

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
kernel32.VirtualAlloc.argtypes = [wt.LPVOID, ctypes.c_size_t, ULONG, ULONG]
kernel32.VirtualAlloc.restype = wt.LPVOID
kernel32.VirtualFree.argtypes = [wt.LPVOID, ctypes.c_size_t, ULONG]
kernel32.VirtualFree.restype = wt.BOOL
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

CLASSES = {
    "priority_boost_14": (14, 0, [0, 1, 2, 5, 0xFFFFFFFF]),
    "break_on_termination_18": (18, 0, [0, 1, 2, 5, 0xFFFFFFFF]),
    "io_priority_22": (22, 1, [0, 1, 2, 3, 4, 5, 0xFFFFFFFF]),
    "page_priority_24": (24, 2, [0, 1, 2, 3, 4, 5, 6, 0xFFFFFFFF]),
}


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(thread_handle, access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(thread_handle), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle, information_class):
    output = ULONG(0xAA)
    return_length = ULONG(0)
    try:
        status = nt.NtQueryInformationThread(HANDLE(handle), information_class, ctypes.byref(output), 4, ctypes.byref(return_length))
    except OSError as error:
        status = error.winerror or 0
    return {"status": hx(status), "value": hex(output.value), "return_length": hex(return_length.value)}


def set_value(handle, information_class, value, length=4, pointer=True):
    input_value = ULONG(value)
    try:
        status = nt.NtSetInformationThread(
            HANDLE(handle), information_class, ctypes.byref(input_value) if pointer else None, length
        )
    except OSError as error:
        status = error.winerror or 0
    return hx(status)


def main():
    thread_main = THREADFUNC(lambda parameter: 0)
    thread = kernel32.CreateThread(None, 0, thread_main, None, 4, None)
    if not thread:
        raise RuntimeError("CreateThread failed")
    thread_handle = thread if isinstance(thread, int) else thread.value
    out = {"thread_handle_valid": thread_handle is not None}
    scratch = (ctypes.c_ubyte * 8)()
    misaligned = ctypes.addressof(scratch) + 1
    for name, (information_class, initial_value, values) in CLASSES.items():
        row = {"initial": query(thread_handle, information_class), "set_values": {}, "length_matrix": {}, "access_matrix": {}, "validation_order": {}}
        for value in values:
            row["set_values"][f"value_{value:x}"] = {
                "set": set_value(thread_handle, information_class, value),
                "query": query(thread_handle, information_class),
            }
        for length in [0, 1, 3, 4, 5, 6, 7, 8, 9, 12]:
            row["length_matrix"][f"length_{length}"] = {"set": set_value(thread_handle, information_class, initial_value, length)}
        row["validation_order"]["null_exact"] = set_value(thread_handle, information_class, initial_value, 4, False)
        row["validation_order"]["null_short"] = set_value(thread_handle, information_class, initial_value, 3, False)
        row["validation_order"]["bogus_null"] = set_value(0x1234, information_class, initial_value, 4, False)
        row["validation_order"]["bogus_misaligned"] = hx(
            nt.NtSetInformationThread(HANDLE(0x1234), information_class, misaligned, 4)
        )
        invalid_value = 4 if information_class == 22 else 0 if information_class == 24 else None
        if invalid_value is not None:
            input_value = ULONG(invalid_value)
            row["validation_order"]["invalid_value_bogus_handle"] = hx(
                nt.NtSetInformationThread(HANDLE(0x1234), information_class, ctypes.byref(input_value), 4)
            )
        if information_class == 22:
            input_value = ULONG(3)
            row["validation_order"]["privileged_value_bogus_handle"] = hx(
                nt.NtSetInformationThread(HANDLE(0x1234), information_class, ctypes.byref(input_value), 4)
            )
        pseudo_test = 1 if information_class in (14, 18) else 0 if information_class == 22 else 3
        row["pseudo_mutation"] = {
            "set": set_value(-2, information_class, pseudo_test),
            "query": query(-2, information_class),
            "restore": set_value(-2, information_class, initial_value),
        }
        row["validation_order"]["pseudo_misaligned"] = hx(
            nt.NtSetInformationThread(HANDLE(-2), information_class, misaligned, 4)
        )
        process_input = ULONG(initial_value)
        row["validation_order"]["process_pseudo_type_mismatch"] = hx(
            nt.NtSetInformationThread(HANDLE(-1), information_class, ctypes.byref(process_input), 4)
        )
        if information_class == 22:
            eight = (ctypes.c_ubyte * 8)()
            eight[:4] = (0).to_bytes(4, "little")
            eight[4:] = (0xFFFFFFFF).to_bytes(4, "little")
            row["io_priority_length8_trailing_nonzero"] = {
                "set": hx(nt.NtSetInformationThread(HANDLE(-2), information_class, eight, 8)),
                "query": query(-2, information_class),
                "restore": set_value(-2, information_class, initial_value),
            }
            base = kernel32.VirtualAlloc(None, 8192, 0x2000, 4)
            if base:
                committed = kernel32.VirtualAlloc(base, 4096, 0x1000, 4)
                crossing = base + 4092
                ctypes.memmove(crossing, (1).to_bytes(4, "little"), 4)
                row["validation_order"]["length8_crosses_committed_page"] = hx(
                    nt.NtSetInformationThread(HANDLE(-2), information_class, crossing, 8)
                ) if committed else "commit_failed"
                row["validation_order"]["length4_crossing_committed_page"] = hx(
                    nt.NtSetInformationThread(HANDLE(-2), information_class, crossing, 4)
                ) if committed else "commit_failed"
                set_value(-2, information_class, initial_value)
                kernel32.VirtualFree(base, 0, 0x8000)
        for access in [0, 0x20, 0x400, 0x420, 0x1FFFFF]:
            status, handle = duplicate(thread_handle, access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["set"] = set_value(handle, information_class, initial_value)
                access_row["query"] = query(handle, information_class)
                access_row["close"] = hx(nt.NtClose(HANDLE(handle)))
            row["access_matrix"][f"access_{access:x}"] = access_row
        set_value(thread_handle, information_class, initial_value)
        out[name] = row
    kernel32.ResumeThread(HANDLE(thread_handle))
    kernel32.WaitForSingleObject(HANDLE(thread_handle), 5000)
    nt.NtClose(HANDLE(thread_handle))
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0111-blackbox-thread-mutable-scalar-set.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
