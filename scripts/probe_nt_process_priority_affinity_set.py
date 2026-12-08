"""Black-box probe for ProcessPriorityClass and ProcessAffinityMask mutation."""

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


def query(information_class, length, handle=-1):
    output = (ctypes.c_ubyte * length)()
    return_length = ULONG(0)
    status = nt.NtQueryInformationProcess(HANDLE(handle), information_class, output, length, ctypes.byref(return_length))
    return {"status": hx(status), "bytes": bytes(output).hex(), "return_length": hex(return_length.value)}


def set_raw(handle, information_class, data, length=None):
    if length is None:
        length = len(data)
    if data is None:
        return hx(nt.NtSetInformationProcess(HANDLE(handle), information_class, None, length))
    raw = bytes(data[:length]).ljust(length, b"\0")
    buffer = ctypes.create_string_buffer(raw, max(1, length))
    return hx(nt.NtSetInformationProcess(HANDLE(handle), information_class, buffer, length))


def access_matrix(information_class, data):
    rows = {}
    for access in [0, 0x200, 0x400, 0x600, 0x1FFFFF]:
        status, handle = duplicate(access)
        row = {"duplicate_status": status}
        if status == "0x0":
            row["set"] = set_raw(handle, information_class, data)
            row["close"] = hx(nt.NtClose(HANDLE(handle)))
        rows[f"access_{access:x}"] = row
    return rows


def probe_priority():
    row = {"initial": query(18, 2), "values": {}, "first_byte": {}, "length_matrix": {}, "alignment": {}, "validation_order": {}}
    for value in list(range(0, 8)) + [0xFF]:
        row["values"][f"value_{value:x}"] = {"set": set_raw(-1, 18, bytes([0xAA, value])), "query": query(18, 2)}
    for first in [0, 1, 2, 0xAA, 0xFF]:
        row["first_byte"][f"byte_{first:x}"] = {"set": set_raw(-1, 18, bytes([first, 2])), "query": query(18, 2)}
    for length in [0, 1, 2, 3, 4, 8]:
        row["length_matrix"][f"length_{length}"] = {"set": set_raw(-1, 18, bytes([0, 5, 0, 0, 0, 0, 0, 0]), length)}
    scratch = (ctypes.c_ubyte * 16)()
    scratch[4:6] = bytes([0, 5])
    for offset in range(1, 6):
        row["alignment"][f"offset_{offset}"] = hx(nt.NtSetInformationProcess(HANDLE(-1), 18, ctypes.addressof(scratch) + offset, 2))
    row["validation_order"]["null_exact"] = set_raw(-1, 18, None, 2)
    row["validation_order"]["null_short"] = set_raw(-1, 18, None, 1)
    row["validation_order"]["bogus_null"] = set_raw(0x1234, 18, None, 2)
    row["validation_order"]["invalid_value_bogus_handle"] = set_raw(0x1234, 18, bytes([0, 7]))
    row["validation_order"]["privileged_value_bogus_handle"] = set_raw(0x1234, 18, bytes([0, 4]))
    row["validation_order"]["valid_value_bogus_handle"] = set_raw(0x1234, 18, bytes([0, 5]))
    row["access_matrix"] = access_matrix(18, bytes([0, 5]))
    status, query_only = duplicate(0x400)
    if status == "0x0":
        row["validation_order"]["invalid_value_query_only_handle"] = set_raw(query_only, 18, bytes([0, 7]))
        nt.NtClose(HANDLE(query_only))
    set_raw(-1, 18, bytes([0, 5]))
    return row


def probe_affinity():
    initial8 = query(21, 8)
    initial16 = query(21, 16)
    system_mask = int.from_bytes(bytes.fromhex(initial8["bytes"]), "little")
    row = {"initial8": initial8, "initial16": initial16, "masks": {}, "group_forms": {}, "length_matrix": {}, "alignment": {}, "validation_order": {}}
    for mask in [0, 1, 2, 3, system_mask, system_mask + 1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF]:
        row["masks"][f"mask_{mask:x}"] = {"set": set_raw(-1, 21, mask.to_bytes(8, "little")), "query8": query(21, 8), "query16": query(21, 16)}
    def group_form(mask, group, reserved=(0, 0, 0)):
        data = bytearray(16)
        data[:8] = mask.to_bytes(8, "little")
        data[8:10] = group.to_bytes(2, "little")
        data[10], data[11], data[12] = reserved
        return {"set": set_raw(-1, 21, bytes(data)), "query8": query(21, 8), "query16": query(21, 16)}
    forms = {
        "valid_mask1": (1, 0, (0, 0, 0)),
        "zero_mask": (0, 0, (0, 0, 0)),
        "outside_system_mask": (system_mask + 1, 0, (0, 0, 0)),
        "group1": (1, 1, (0, 0, 0)),
        "groupffff": (1, 0xFFFF, (0, 0, 0)),
        "reserved10": (1, 0, (1, 0, 0)),
        "reserved11": (1, 0, (0, 1, 0)),
        "reserved12": (1, 0, (0, 0, 1)),
        "reserved13": (1, 0, (0, 0, 0)),
        "reserved14": (1, 0, (0, 0, 0)),
        "reserved15": (1, 0, (0, 0, 0)),
    }
    for name, args in forms.items():
        row["group_forms"][name] = group_form(*args)
    for offset in [13, 14, 15]:
        data = bytearray(16)
        data[:8] = (1).to_bytes(8, "little")
        data[offset] = 1
        row["group_forms"][f"reserved{offset}"] = {"set": set_raw(-1, 21, bytes(data)), "query8": query(21, 8), "query16": query(21, 16)}
    length_input = bytearray(32)
    length_input[0] = 1
    for length in [0, 1, 4, 7, 8, 9, 15, 16, 17, 24, 32]:
        row["length_matrix"][f"length_{length}"] = {"set": set_raw(-1, 21, bytes(length_input), length)}
    scratch = (ctypes.c_ubyte * 32)()
    ctypes.memmove(ctypes.addressof(scratch) + 8, (1).to_bytes(8, "little"), 8)
    for offset in range(1, 9):
        row["alignment"][f"offset_{offset}"] = hx(nt.NtSetInformationProcess(HANDLE(-1), 21, ctypes.addressof(scratch) + offset, 8))
    row["validation_order"]["null_exact"] = set_raw(-1, 21, None, 8)
    row["validation_order"]["null_short"] = set_raw(-1, 21, None, 7)
    row["validation_order"]["bogus_null"] = set_raw(0x1234, 21, None, 8)
    row["validation_order"]["zero_mask_bogus_handle"] = set_raw(0x1234, 21, bytes(8))
    row["validation_order"]["valid_mask_bogus_handle"] = set_raw(0x1234, 21, (1).to_bytes(8, "little"))
    row["access_matrix"] = access_matrix(21, system_mask.to_bytes(8, "little"))
    set_raw(-1, 21, system_mask.to_bytes(8, "little"))
    return row


def main():
    out = {"priority_class_18": probe_priority(), "affinity_mask_21": probe_affinity()}
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-PS-0106-blackbox-process-priority-affinity-set.json"
    with open(path, "w") as file:
        json.dump(out, file, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
