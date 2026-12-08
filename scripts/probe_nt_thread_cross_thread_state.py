"""Black-box probe for independent mutable state on distinct thread objects."""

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
nt.NtSetInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG]
nt.NtSetInformationThread.restype = ULONG
nt.NtQueryInformationThread.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryInformationThread.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def create_suspended(callback):
    handle = kernel32.CreateThread(None, 0, callback, None, 4, None)
    if not handle:
        raise RuntimeError("CreateThread failed")
    return handle if isinstance(handle, int) else handle.value


def finish(handle):
    kernel32.ResumeThread(HANDLE(handle))
    kernel32.WaitForSingleObject(HANDLE(handle), 5000)
    nt.NtClose(HANDLE(handle))

NAME_BACKING = []


def set_name(handle, text):
    encoded = text.encode("utf-16-le")
    backing = ctypes.create_string_buffer(encoded, max(len(encoded), 2))
    NAME_BACKING.append(backing)
    header = (ctypes.c_ubyte * 16)()
    header[0:2] = len(encoded).to_bytes(2, "little")
    header[2:4] = len(encoded).to_bytes(2, "little")
    header[8:16] = ctypes.addressof(backing).to_bytes(8, "little")
    return hx(nt.NtSetInformationThread(HANDLE(handle), 38, header, 16))


def query_name(handle):
    output = (ctypes.c_ubyte * 512)()
    for index in range(512):
        output[index] = 0xA5
    return_length = ULONG(0)
    status = nt.NtQueryInformationThread(HANDLE(handle), 38, output, 512, ctypes.byref(return_length))
    raw = bytes(output)
    length = int.from_bytes(raw[0:2], "little")
    pointer = int.from_bytes(raw[8:16], "little")
    encoded = raw[16:16 + length]
    return {
        "status": hx(status),
        "return_length": hex(return_length.value),
        "length": hex(length),
        "pointer_minus_output": hex(pointer - ctypes.addressof(output)) if pointer else None,
        "text": encoded.decode("utf-16-le", errors="replace") if status == 0 else None,
    }


def input_buffer(value, length):
    data = (ctypes.c_ubyte * length)()
    ctypes.memmove(data, (value & ((1 << (length * 8)) - 1)).to_bytes(length, "little"), length)
    return data


def set_value(handle, information_class, value, length=4):
    data = input_buffer(value, length)
    return hx(nt.NtSetInformationThread(HANDLE(handle), information_class, data, length))


def query_bytes(handle, information_class, length):
    output = (ctypes.c_ubyte * length)()
    return_length = ULONG(0)
    status = nt.NtQueryInformationThread(HANDLE(handle), information_class, output, length, ctypes.byref(return_length))
    return {"status": hx(status), "bytes": bytes(output).hex(), "return_length": hex(return_length.value)}


def scalar(handle, information_class):
    row = query_bytes(handle, information_class, 4)
    row["value"] = hex(int.from_bytes(bytes.fromhex(row["bytes"]), "little"))
    return row


def basic_summary(handle):
    row = query_bytes(handle, 0, 48)
    data = bytes.fromhex(row["bytes"])
    row["affinity"] = hex(int.from_bytes(data[32:40], "little"))
    row["priority"] = hex(int.from_bytes(data[40:44], "little"))
    row["base_priority"] = hex(int.from_bytes(data[44:48], "little", signed=True) & 0xFFFFFFFF)
    return row


def observed(handle):
    return {
        "basic": basic_summary(handle),
        "priority_boost_14": scalar(handle, 14),
        "hide_17": query_bytes(handle, 17, 1),
        "io_priority_22": scalar(handle, 22),
        "page_priority_24": scalar(handle, 24),
        "actual_base_25": scalar(handle, 25),
        "group_30": query_bytes(handle, 30, 16),
        "ideal_ex_33": scalar(handle, 33),
        "actual_group_41": query_bytes(handle, 41, 16),
        "name_38": query_name(handle),
    }


def apply(handle, values):
    return {
        "priority_15": set_value(handle, 2, 15),
        "base_priority_plus1": set_value(handle, 3, 1),
        "affinity_1": set_value(handle, 4, 1, 8),
        "ideal_0": set_value(handle, 13, 0),
        "priority_boost_1": set_value(handle, 14, 1),
        "hide": hx(nt.NtSetInformationThread(HANDLE(handle), 17, None, 0)),
        "name_alpha": set_name(handle, "alpha"),
        "io_priority_2": set_value(handle, 22, 2),
        "page_priority_5": set_value(handle, 24, 5),
    } if values == "first" else {
        "priority_1": set_value(handle, 2, 1),
        "base_priority_minus1": set_value(handle, 3, 0xFFFFFFFF),
        "affinity_2": set_value(handle, 4, 2, 8),
        "ideal_1": set_value(handle, 13, 1),
        "priority_boost_0": set_value(handle, 14, 0),
        "name_beta": set_name(handle, "beta"),
        "io_priority_0": set_value(handle, 22, 0),
        "page_priority_1": set_value(handle, 24, 1),
    }


def main():
    callbacks = [THREADFUNC(lambda parameter: 0), THREADFUNC(lambda parameter: 0)]
    first = create_suspended(callbacks[0])
    second = create_suspended(callbacks[1])
    out = {
        "initial": {"first": observed(first), "second": observed(second)},
    }
    out["set_first"] = apply(first, "first")
    out["after_first_mutation"] = {"first": observed(first), "second": observed(second)}
    out["set_second"] = apply(second, "second")
    out["after_second_mutation"] = {"first": observed(first), "second": observed(second)}
    finish(first)
    finish(second)
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0120-blackbox-thread-cross-thread-state.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
