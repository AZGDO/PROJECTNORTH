"""Black-box probe for NtGetNextThread enumeration and handle semantics."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtGetNextThread.argtypes = [HANDLE, HANDLE, ULONG, ULONG, ULONG, wt.LPVOID]
nt.NtGetNextThread.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = ULONG
nt.NtCreateEvent.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def close_handle(value):
    if value and value < 0x100000000:
        return hx(nt.NtClose(HANDLE(value)))
    return None


def query_handle(value):
    row = {}
    basic = (ctypes.c_ubyte * 56)()
    row["basic_query"] = hx(nt.NtQueryObject(HANDLE(value), 0, basic, 56, None))
    row["granted_access"] = hex(int.from_bytes(bytes(basic)[4:8], "little"))
    flags = (ctypes.c_ubyte * 4)()
    row["flags_query"] = hx(nt.NtQueryObject(HANDLE(value), 4, flags, 4, None))
    row["inherit"] = bytes(flags)[0]
    row["protect_close"] = bytes(flags)[1]
    return row


def get_next(process, thread, access=0x1000, attrs=0, flags=0, null_output=False):
    output = HANDLE(0x1122334455667788)
    status = nt.NtGetNextThread(
        HANDLE(process) if process is not None else None,
        HANDLE(thread) if thread is not None else None,
        access,
        attrs,
        flags,
        None if null_output else ctypes.byref(output),
    )
    row = {"status": hx(status), "output_hex": hex(output.value or 0)}
    if status == 0 and output.value:
        row["handle_info"] = query_handle(output.value)
    return row, output.value or 0


def main():
    out = {}
    first, first_handle = get_next(-1, None)
    out["pseudo_null_thread"] = first
    if first_handle:
        out["close_first"] = close_handle(first_handle)
    pseudo_cursor, _ = get_next(-1, -2)
    out["pseudo_thread_cursor"] = pseudo_cursor
    bogus_process, _ = get_next(0xFFFFC, None)
    out["bogus_process"] = bogus_process
    bogus_thread, _ = get_next(-1, 0xFFFFC)
    out["bogus_thread"] = bogus_thread
    null_process, _ = get_next(None, None)
    out["null_process"] = null_process

    event = HANDLE()
    create = nt.NtCreateEvent(ctypes.byref(event), 0x1F0003, None, 0, 0)
    out["event_create"] = hx(create)
    if create == 0 and event.value:
        wrong_process, _ = get_next(event.value, None)
        out["wrong_type_process"] = wrong_process
        wrong_thread, _ = get_next(-1, event.value)
        out["wrong_type_thread"] = wrong_thread
        out["event_close"] = close_handle(event.value)

    out["access_matrix"] = {}
    for access in [0, 1, 0xFFFF, 0x1FFFFF, 0x02000000, 0x80000000, 0x40000000, 0x20000000, 0x10000000, 0xF0000000]:
        row, handle = get_next(-1, None, access=access)
        row["close_after_probe"] = close_handle(handle)
        out["access_matrix"][f"desired_{access:x}"] = row
    out["attribute_matrix"] = {}
    for attrs in [0, 1, 2, 3, 4, 0x10, 0x40, 0x100, 0xFFFFFFFF]:
        row, handle = get_next(-1, None, attrs=attrs)
        row["close_after_probe"] = close_handle(handle)
        out["attribute_matrix"][f"attrs_{attrs:x}"] = row
    out["flag_matrix"] = {}
    for flags in [0, 1, 2, 0xFFFFFFFF]:
        row, handle = get_next(-1, None, flags=flags)
        row["close_after_probe"] = close_handle(handle)
        out["flag_matrix"][f"flags_{flags:x}"] = row
    null_output, _ = get_next(-1, None, null_output=True)
    out["null_output"] = null_output
    zero_bad_process, _ = get_next(0xFFFFC, None, access=0)
    out["zero_access_bad_process"] = zero_bad_process
    zero_bad_thread, _ = get_next(-1, 0xFFFFC, access=0)
    out["zero_access_bad_thread"] = zero_bad_thread

    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0084-blackbox-get-next-thread.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
