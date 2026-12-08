"""Black-box probe for NtGetNextProcess enumeration and handle semantics."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32
HANDLE = wt.HANDLE
ULONG = wt.ULONG
nt.NtGetNextProcess.argtypes = [HANDLE, ULONG, ULONG, ULONG, wt.LPVOID]
nt.NtGetNextProcess.restype = ULONG
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = ULONG
nt.NtQueryObject.argtypes = [HANDLE, ULONG, wt.LPVOID, ULONG, wt.LPVOID]
nt.NtQueryObject.restype = ULONG
nt.NtCreateEvent.restype = ULONG


def hx(value):
    return hex(value & 0xFFFFFFFF)


def close_handle(value):
    if value:
        return hx(nt.NtClose(HANDLE(value)))
    return None


def query_handle(value):
    row = {}
    basic = (ctypes.c_ubyte * 56)()
    row["basic_query"] = hx(nt.NtQueryObject(HANDLE(value), 0, basic, 56, None))
    row["granted_access"] = hex(int.from_bytes(bytes(basic)[4:8], "little"))
    flags = (ctypes.c_ubyte * 4)()
    row["flags_query"] = hx(nt.NtQueryObject(HANDLE(value), 4, flags, 4, None))
    raw = bytes(flags)
    row["inherit"] = raw[0]
    row["protect_close"] = raw[1]
    return row


def get_next(source, access=0x1000, attrs=0, flags=0, null_output=False, seed=0x1122334455667788):
    output = HANDLE(seed)
    status = nt.NtGetNextProcess(
        HANDLE(source) if source is not None else None,
        access,
        attrs,
        flags,
        None if null_output else ctypes.byref(output),
    )
    row = {
        "status": hx(status),
        "output": output.value or 0,
        "output_hex": hex(output.value or 0),
    }
    if status == 0 and output.value and output.value != seed:
        row["handle_info"] = query_handle(output.value)
    return row, output.value or 0


def main():
    out = {}
    first, first_handle = get_next(None)
    out["null_first"] = first
    if first_handle:
        second, _ = get_next(first_handle)
        out["after_first"] = second
        out["close_first"] = close_handle(first_handle)
    pseudo, _ = get_next(-1)
    out["pseudo_source"] = pseudo
    bogus, _ = get_next(0xFFFFC)
    out["bogus_source"] = bogus

    event = HANDLE()
    create = nt.NtCreateEvent(ctypes.byref(event), 0x1F0003, None, 0, 0)
    out["event_create"] = hx(create)
    if create == 0 and event.value:
        wrong, _ = get_next(event.value)
        out["wrong_type_source"] = wrong
        out["event_close"] = close_handle(event.value)

    out["access_matrix"] = {}
    for access in [0, 1, 0xFFFF, 0x1FFFFF, 0x02000000, 0x80000000, 0x40000000, 0x20000000, 0x10000000, 0xF0000000]:
        row, handle = get_next(None, access=access)
        row["close_after_probe"] = close_handle(handle)
        out["access_matrix"][f"desired_{access:x}"] = row
    out["attribute_matrix"] = {}
    for attrs in [0, 1, 2, 3, 4, 0xFFFFFFFF]:
        row, handle = get_next(None, attrs=attrs)
        row["close_after_probe"] = close_handle(handle)
        out["attribute_matrix"][f"attrs_{attrs:x}"] = row
    out["flag_matrix"] = {}
    for flags in [0, 1, 2, 0xFFFFFFFF]:
        row, handle = get_next(None, flags=flags)
        row["close_after_probe"] = close_handle(handle)
        out["flag_matrix"][f"flags_{flags:x}"] = row
    null_output, _ = get_next(None, null_output=True)
    out["null_output"] = null_output

    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0083-blackbox-get-next-process.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
