"""Black-box probe for set-only thread priority, affinity, processor, and hide classes."""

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

CLASSES = {
    "priority_2": {"class": 2, "length": 4, "valid": 1, "values": [0xFFFFFFF1, 0xFFFFFFF0, 0xFFFFFFFF, 0, 1, 15, 16, 31, 0x7FFFFFFF]},
    "base_priority_3": {"class": 3, "length": 4, "valid": 0, "values": [0xFFFFFFE1, 0xFFFFFFFE, 0xFFFFFFFF, 0, 1, 2, 3, 31, 0x7FFFFFFF]},
    "affinity_mask_4": {"class": 4, "length": 8, "valid": 1, "values": [0, 1, 2, 3, 0xFF, 0xFFFFFFFFFFFFFFFF]},
    "ideal_processor_13": {"class": 13, "length": 4, "valid": 1, "values": [0, 1, 2, 63, 64, 999, 0xFFFFFFFF]},
    "hide_from_debugger_17": {"class": 17, "length": 0, "valid": 0, "values": [0]},
}


def hx(value):
    return hex(value & 0xFFFFFFFF)


def create_suspended_thread(thread_main):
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


def query_basic(handle):
    output = (ctypes.c_ubyte * 48)()
    return_length = ULONG(0)
    status = nt.NtQueryInformationThread(HANDLE(handle), 0, output, 48, ctypes.byref(return_length))
    return {"status": hx(status), "bytes": bytes(output).hex(), "return_length": hex(return_length.value)}


def query_scalar(handle, information_class, length):
    output = (ctypes.c_ubyte * max(length, 16))()
    for index in range(length):
        output[index] = 0xA5
    return_length = ULONG(0)
    status = nt.NtQueryInformationThread(HANDLE(handle), information_class, output, length, ctypes.byref(return_length))
    return {"status": hx(status), "bytes": bytes(output[:max(length, 16)]).hex(), "return_length": hex(return_length.value)}


def query_raw(handle, information_class, pointer, length, use_return_length=True):
    return_length = ULONG(0)
    status = nt.NtQueryInformationThread(
        HANDLE(handle),
        information_class,
        pointer,
        length,
        ctypes.byref(return_length) if use_return_length else None,
    )
    return {"status": hx(status), "return_length": hex(return_length.value)}


def observed_state(handle):
    return {
        "basic": query_basic(handle),
        "hide": query_scalar(handle, 17, 1),
        "actual_base_25": query_scalar(handle, 25, 4),
        "group_30": query_scalar(handle, 30, 16),
        "ideal_ex_33": query_scalar(handle, 33, 4),
        "actual_group_41": query_scalar(handle, 41, 16),
    }


def make_input(information_class, value):
    if information_class == 4:
        buffer = (ctypes.c_ubyte * 8)()
        ctypes.memmove(buffer, value.to_bytes(8, "little"), 8)
    else:
        buffer = (ctypes.c_ubyte * 4)()
        ctypes.memmove(buffer, value.to_bytes(4, "little"), 4)
    return buffer


def set_raw(handle, information_class, pointer, length):
    try:
        status = nt.NtSetInformationThread(HANDLE(handle), information_class, pointer, length)
    except OSError as error:
        status = error.winerror or 0
    return hx(status)


def set_value(handle, information_class, value, length, pointer=True):
    buffer = make_input(information_class, value)
    return set_raw(handle, information_class, buffer if pointer else None, length)


def main():
    thread_main = THREADFUNC(lambda parameter: 0)
    out = {}
    for name, config in CLASSES.items():
        information_class = config["class"]
        canonical_length = config["length"]
        valid_value = config["valid"]
        thread_handle = create_suspended_thread(thread_main)
        row = {"initial": observed_state(thread_handle), "set_values": {}, "length_matrix": {}, "alignment": {}, "access_matrix": {}, "validation_order": {}}
        for value in config["values"]:
            row["set_values"][f"value_{value:x}"] = {
                "set": set_value(thread_handle, information_class, value, canonical_length),
                "observed": observed_state(thread_handle),
            }
        for length in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 16]:
            row["length_matrix"][f"length_{length}"] = {"set": set_value(thread_handle, information_class, valid_value, length)}
        scratch = (ctypes.c_ubyte * 24)()
        encoded = bytes(make_input(information_class, valid_value))
        for misalignment in [0, 1, 2, 3, 4, 7, 8]:
            ctypes.memmove(ctypes.addressof(scratch) + misalignment, encoded, min(len(encoded), 24 - misalignment))
            row["alignment"][f"offset_{misalignment}"] = set_raw(thread_handle, information_class, ctypes.addressof(scratch) + misalignment, canonical_length)
        row["validation_order"]["null_canonical"] = set_value(thread_handle, information_class, valid_value, canonical_length, False)
        row["validation_order"]["null_short"] = set_value(thread_handle, information_class, valid_value, max(0, canonical_length - 1), False)
        row["validation_order"]["nonnull_zero_length"] = set_value(thread_handle, information_class, valid_value, 0, True)
        row["validation_order"]["bogus_null"] = set_value(0x1234, information_class, valid_value, canonical_length, False)
        row["validation_order"]["bogus_valid_input"] = set_value(0x1234, information_class, valid_value, canonical_length, True)
        invalid_value = {
            2: 0,
            3: 3,
            4: 0,
            13: 999,
            17: 0,
        }[information_class]
        row["validation_order"]["bogus_invalid_input"] = set_value(0x1234, information_class, invalid_value, canonical_length, True)
        row["validation_order"]["bogus_misaligned"] = set_raw(0x1234, information_class, ctypes.addressof(scratch) + 1, canonical_length)
        input_buffer = make_input(information_class, valid_value)
        row["validation_order"]["process_pseudo_type_mismatch"] = set_raw(-1, information_class, input_buffer, canonical_length)
        if information_class == 4:
            group_scratch = (ctypes.c_ubyte * 32)()
            group_validation = {}
            for query_class in [30, 41]:
                query_row = {
                    "lengths": {
                        f"length_{length}": query_raw(thread_handle, query_class, ctypes.addressof(group_scratch), length)
                        for length in [0, 1, 4, 8, 15, 16, 17, 24]
                    },
                    "alignment": {
                        f"offset_{offset}": query_raw(thread_handle, query_class, ctypes.addressof(group_scratch) + offset, 16)
                        for offset in [0, 1, 2, 3, 4, 7, 8]
                    },
                }
                query_row["null_output"] = query_raw(thread_handle, query_class, None, 16)
                query_row["null_return_length"] = query_raw(thread_handle, query_class, ctypes.addressof(group_scratch), 16, False)
                group_validation[f"class_{query_class}"] = query_row
            row["group_query_validation"] = group_validation
        for access in [0, 0x20, 0x400, 0x420, 0x1FFFFF]:
            status, handle = duplicate(thread_handle, access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["set"] = set_value(handle, information_class, valid_value, canonical_length)
                access_row["query_group_30"] = query_scalar(handle, 30, 16)
                access_row["query_actual_group_41"] = query_scalar(handle, 41, 16)
                access_row["close"] = hx(nt.NtClose(HANDLE(handle)))
            row["access_matrix"][f"access_{access:x}"] = access_row
        finish_thread(thread_handle)
        out[name] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0112-blackbox-thread-priority-affinity-set.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
