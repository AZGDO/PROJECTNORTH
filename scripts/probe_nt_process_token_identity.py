"""Black-box probe for process-token object identity and lifetime."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
NTSTATUS = ctypes.c_ulong
HANDLE = ctypes.c_void_p
ULONG = wt.ULONG

nt.NtOpenProcessToken.argtypes = [HANDLE, ULONG, ctypes.POINTER(HANDLE)]
nt.NtOpenProcessToken.restype = NTSTATUS
nt.NtOpenProcessTokenEx.argtypes = [HANDLE, ULONG, ULONG, ctypes.POINTER(HANDLE)]
nt.NtOpenProcessTokenEx.restype = NTSTATUS
nt.NtQueryInformationToken.argtypes = [HANDLE, ULONG, ctypes.c_void_p, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryInformationToken.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def open_token(access, ex=False, attributes=0):
    token = HANDLE()
    if ex:
        status = nt.NtOpenProcessTokenEx(HANDLE(-1), access, attributes, ctypes.byref(token))
    else:
        status = nt.NtOpenProcessToken(HANDLE(-1), access, ctypes.byref(token))
    return status, token


def query_statistics(token, length=0x100):
    output = ctypes.create_string_buffer(length)
    needed = ULONG()
    status = nt.NtQueryInformationToken(token, 10, output, length, ctypes.byref(needed))
    raw = output.raw[: min(needed.value, length)]
    fields = {}
    if len(raw) >= 0x38:
        fields = {
            "token_id": hex(int.from_bytes(raw[0:8], "little")),
            "authentication_id": hex(int.from_bytes(raw[8:16], "little")),
            "expiration": hex(int.from_bytes(raw[16:24], "little")),
            "type": hex(int.from_bytes(raw[24:28], "little")),
            "impersonation_level": hex(int.from_bytes(raw[28:32], "little")),
            "dynamic_charged": hex(int.from_bytes(raw[32:36], "little")),
            "dynamic_available": hex(int.from_bytes(raw[36:40], "little")),
            "group_count": hex(int.from_bytes(raw[40:44], "little")),
            "privilege_count": hex(int.from_bytes(raw[44:48], "little")),
            "modified_id": hex(int.from_bytes(raw[48:56], "little")),
        }
    return {"status": status_hex(status), "needed": hex(needed.value), "fields": fields}


def query_dword(token, information_class):
    output = ULONG(0xEEEEEEEE)
    needed = ULONG()
    status = nt.NtQueryInformationToken(token, information_class, ctypes.byref(output), 4, ctypes.byref(needed))
    return {"status": status_hex(status), "value": hex(output.value), "needed": hex(needed.value)}


result = {"probe": "process token identity", "pid": os.getpid()}

access_matrix = {}
for access in [0, 1, 2, 4, 8, 0xF, 0x2000000, 0x200001F, 0xF01FF, 0x80000000, 0x40000000, 0x10000000, 0x02000000, 0xFFFF0000]:
    status, token = open_token(access)
    entry = {"open": status_hex(status)}
    if token.value:
        entry["query_type"] = query_dword(token, 8)
        entry["query_statistics"] = query_statistics(token)
        entry["close"] = status_hex(nt.NtClose(token))
    access_matrix[hex(access)] = entry
result["access_matrix"] = access_matrix

status_a, token_a = open_token(0x8)
status_b, token_b = open_token(0x8)
identity = {
    "open_a": status_hex(status_a),
    "open_b": status_hex(status_b),
    "handle_a": hex(token_a.value or 0),
    "handle_b": hex(token_b.value or 0),
    "statistics_a": query_statistics(token_a),
    "statistics_b": query_statistics(token_b),
}
if token_a.value:
    identity["close_a"] = status_hex(nt.NtClose(token_a))
    identity["statistics_b_after_close_a"] = query_statistics(token_b)
    status_c, token_c = open_token(0x8)
    identity["open_c_after_close_a"] = status_hex(status_c)
    identity["statistics_c"] = query_statistics(token_c)
    if token_c.value:
        nt.NtClose(token_c)
if token_b.value:
    nt.NtClose(token_b)
result["repeated_open_identity"] = identity

ex = {}
for attrs in [0, 1, 2, 3, 0x80000000]:
    status, token = open_token(0x8, ex=True, attributes=attrs)
    entry = {"open_ex": status_hex(status)}
    if token.value:
        entry["statistics"] = query_statistics(token)
        nt.NtClose(token)
    ex[hex(attrs)] = entry
result["open_ex_attributes"] = ex

out = "analysis/evidence/NT-SE-0019-blackbox-process-token-identity.json"
with open(out, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, sort_keys=True)
print(json.dumps(result, indent=2, sort_keys=True))
print("wrote", out)
