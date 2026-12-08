"""Black-box probe for mutable process mode-flag information classes."""

import ctypes
import json
import os
import subprocess
import sys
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

CLASSES = {
    "debug_flags_31": (31, 1),
    "affinity_update_mode_45": (45, 0),
    "memory_allocation_mode_46": (46, 0),
    "handle_checking_mode_54": (54, 0),
}


def hx(value):
    return hex(value & 0xFFFFFFFF)


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle, information_class):
    output = (ctypes.c_ubyte * 4)(0xA5, 0xA5, 0xA5, 0xA5)
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), information_class, output, 4, ctypes.byref(return_length))
    return {"status": hx(status), "bytes": bytes(output).hex(), "return_length": hex(return_length.value)}


def set_value(handle, information_class, value, length=4, pointer=True):
    input_value = ULONG(value)
    try:
        status = nt.NtSetInformationProcess(
            HANDLE(handle), information_class, ctypes.byref(input_value) if pointer else None, length
        )
    except OSError as error:
        return hx(error.winerror or 0)
    return hx(status)


def run_affinity_child(values):
    completed = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "--child45"] + [str(value) for value in values],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(completed.stdout)


def affinity_child(values):
    row = {"initial": query(-1, 45), "steps": []}
    for value in values:
        row["steps"].append({"value": hex(value), "set": set_value(-1, 45, value), "query": query(-1, 45)})
    print(json.dumps(row, sort_keys=True))


def main():
    out = {}
    scratch = (ctypes.c_ubyte * 16)()
    ctypes.memmove(ctypes.addressof(scratch) + 4, (1).to_bytes(4, "little"), 4)
    for name, (information_class, initial_value) in CLASSES.items():
        row = {"initial": query(-1, information_class), "set_values": {}, "length_matrix": {}, "alignment": {}, "validation_order": {}, "access_matrix": {}}
        if information_class == 45:
            for value in list(range(0, 9)) + [0xFFFFFFFF]:
                child = run_affinity_child([value])
                row["set_values"][f"value_{value:x}"] = {"set": child["steps"][0]["set"], "query": child["steps"][0]["query"], "initial": child["initial"]}
            row["transitions"] = {}
            for sequence in [[1, 0], [1, 2], [1, 3], [2, 0], [2, 1], [2, 2], [2, 3], [3, 0], [3, 2], [3, 3]]:
                child = run_affinity_child(sequence)
                row["transitions"]["_".join(str(value) for value in sequence)] = child["steps"]
        else:
            for value in list(range(0, 9)) + [0xFFFFFFFF]:
                row["set_values"][f"value_{value:x}"] = {
                    "set": set_value(-1, information_class, value),
                    "query": query(-1, information_class),
                }
        for length in [0, 1, 3, 4, 5, 8]:
            row["length_matrix"][f"length_{length}"] = {"set": set_value(-1, information_class, initial_value, length)}
        for offset in range(1, 5):
            row["alignment"][f"offset_{offset}"] = hx(
                nt.NtSetInformationProcess(HANDLE(-1), information_class, ctypes.addressof(scratch) + offset, 4)
            )
        invalid_value = 3 if information_class == 45 else 2
        row["validation_order"]["null_exact"] = set_value(-1, information_class, initial_value, 4, False)
        row["validation_order"]["null_short"] = set_value(-1, information_class, initial_value, 3, False)
        row["validation_order"]["bogus_null"] = set_value(0x1234, information_class, initial_value, 4, False)
        row["validation_order"]["bogus_misaligned"] = hx(
            nt.NtSetInformationProcess(HANDLE(0x1234), information_class, ctypes.addressof(scratch) + 1, 4)
        )
        row["validation_order"]["invalid_value_bogus_handle"] = set_value(0x1234, information_class, invalid_value)
        row["validation_order"]["valid_value_bogus_handle"] = set_value(0x1234, information_class, initial_value)
        for access in [0, 0x200, 0x400, 0x600, 0x1FFFFF]:
            status, handle = duplicate(access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["set"] = set_value(handle, information_class, initial_value)
                access_row["invalid_value_set"] = set_value(handle, information_class, invalid_value)
                access_row["close"] = hx(nt.NtClose(HANDLE(handle)))
            row["access_matrix"][f"access_{access:x}"] = access_row
        set_value(-1, information_class, initial_value)
        out[name] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0107-blackbox-process-mode-flags-set.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child45":
        affinity_child([int(value, 0) for value in sys.argv[2:]])
    else:
        main()
