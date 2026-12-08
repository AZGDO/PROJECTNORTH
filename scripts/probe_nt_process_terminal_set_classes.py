"""Black-box probe for remaining scalar/set-only process information classes."""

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
    "wx86_information_19": (19, 4, 4),
    "session_information_24": (24, 4, 4),
    "execute_flags_34": (34, 4, 4),
    "console_host_process_49": (49, 8, 8),
    "check_stack_extents_mode_59": (59, 4, 4),
}


def hx(value):
    return hex(value & 0xFFFFFFFF)


def call_set(handle, information_class, buffer, length):
    try:
        return hx(nt.NtSetInformationProcess(HANDLE(handle), information_class, buffer, length))
    except OSError as error:
        return hx(error.winerror or 0)


def duplicate(access):
    output = HANDLE()
    status = nt.NtDuplicateObject(HANDLE(-1), HANDLE(-1), HANDLE(-1), ctypes.byref(output), access, 0, 0)
    return hx(status), output.value


def query(handle, information_class, length):
    output = (ctypes.c_ubyte * length)()
    for index in range(length):
        output[index] = 0xA5
    return_length = ULONG(0xDEAD)
    status = nt.NtQueryInformationProcess(HANDLE(handle), information_class, output, length, ctypes.byref(return_length))
    return {"status": hx(status), "bytes": bytes(output).hex(), "return_length": hex(return_length.value)}


def raw_buffer(data, length):
    raw = bytes(data[:length]).ljust(length, b"\0")
    return ctypes.create_string_buffer(raw, max(1, length))


def set_bytes(handle, information_class, data, length):
    return call_set(handle, information_class, raw_buffer(data, length), length)


def set_scalar(handle, information_class, value, length=4, null=False):
    input_value = ULONG(value)
    return call_set(handle, information_class, None if null else ctypes.byref(input_value), length)


def run_console_child(value):
    completed = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "--child49", str(value)],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(completed.stdout)


def console_child(value):
    initial = query(-1, 49, 8)
    result = {
        "initial": initial,
        "set": set_bytes(-1, 49, value.to_bytes(8, "little"), 8),
        "query": query(-1, 49, 8),
    }
    print(json.dumps(result, sort_keys=True))


def main():
    out = {}
    scratch = (ctypes.c_ubyte * 32)()
    ctypes.memmove(ctypes.addressof(scratch) + 8, (1).to_bytes(8, "little"), 8)
    for name, (information_class, exact_length, alignment) in CLASSES.items():
        row = {"initial": query(-1, information_class, exact_length), "length_matrix": {}, "alignment": {}, "validation_order": {}, "access_matrix": {}}
        for length in [0, 1, exact_length - 1, exact_length, exact_length + 1, 16]:
            if length >= 0:
                data = bytearray(max(length, 1))
                data[0] = 1
                row["length_matrix"][f"length_{length}"] = {"set": set_bytes(-1, information_class, bytes(data), length)}
        for offset in range(1, alignment + 1):
            row["alignment"][f"offset_{offset}"] = call_set(
                -1, information_class, ctypes.addressof(scratch) + offset, exact_length
            )
        row["validation_order"]["null_exact"] = call_set(-1, information_class, None, exact_length)
        row["validation_order"]["null_short"] = call_set(-1, information_class, None, exact_length - 1)
        row["validation_order"]["bogus_null"] = call_set(0x1234, information_class, None, exact_length)
        row["validation_order"]["bogus_misaligned"] = call_set(
            0x1234, information_class, ctypes.addressof(scratch) + 1, exact_length
        )
        row["validation_order"]["valid_input_bogus_handle"] = set_bytes(
            0x1234, information_class, (1).to_bytes(exact_length, "little"), exact_length
        )
        if information_class == 49:
            initial_console = int.from_bytes(bytes.fromhex(row["initial"]["bytes"])[:8], "little")
            row["console_values"] = {}
            for value in [0, 1, 2, 3, 4, 5, 7, 9, 12345, 0xFFFFFFFF, 0x100000000, 0x100000001, 0x100000005, 0xFFFFFFFFFFFFFFFF]:
                row["console_values"][f"value_{value:x}"] = run_console_child(value)
            set_bytes(-1, information_class, initial_console.to_bytes(8, "little"), 8)
        valid_input = (1).to_bytes(exact_length, "little")
        for access in [0, 0x200, 0x400, 0x600, 0x1FFFFF]:
            status, handle = duplicate(access)
            access_row = {"duplicate_status": status}
            if status == "0x0":
                access_row["set"] = set_bytes(handle, information_class, valid_input, exact_length)
                access_row["close"] = hx(nt.NtClose(HANDLE(handle)))
            row["access_matrix"][f"access_{access:x}"] = access_row
        out[name] = row
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0108-blackbox-process-terminal-set-classes.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child49":
        console_child(int(sys.argv[2], 0))
    else:
        main()
