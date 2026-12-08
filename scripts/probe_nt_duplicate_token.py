"""Black-box probe for NtDuplicateToken identity/type/validation semantics."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
NTSTATUS = ctypes.c_ulong
HANDLE = wt.HANDLE
PVOID = wt.LPVOID
ULONG = wt.ULONG
USHORT = wt.USHORT
BOOLEAN = ctypes.c_ubyte

class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("RootDirectory", HANDLE),
        ("ObjectName", PVOID),
        ("Attributes", ULONG),
        ("SecurityDescriptor", PVOID),
        ("SecurityQualityOfService", PVOID),
    ]

class SECURITY_QUALITY_OF_SERVICE(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("ImpersonationLevel", ULONG),
        ("ContextTrackingMode", ctypes.c_ubyte),
        ("EffectiveOnly", ctypes.c_ubyte),
    ]

nt.NtOpenProcessToken.argtypes = [HANDLE, ULONG, ctypes.POINTER(HANDLE)]
nt.NtOpenProcessToken.restype = NTSTATUS
nt.NtDuplicateToken.argtypes = [HANDLE, ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), BOOLEAN, ULONG, ctypes.POINTER(HANDLE)]
nt.NtDuplicateToken.restype = NTSTATUS
nt.NtQueryInformationToken.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryInformationToken.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def close(token):
    if getattr(token, "value", 0):
        nt.NtClose(token)


def open_process(access):
    token = HANDLE()
    status = nt.NtOpenProcessToken(HANDLE(-1), access, ctypes.byref(token))
    return status, token


def query_dword(token, information_class):
    output = ULONG(0xEEEEEEEE)
    needed = ULONG()
    status = nt.NtQueryInformationToken(token, information_class, ctypes.byref(output), 4, ctypes.byref(needed))
    return {"status": status_hex(status), "value": hex(output.value), "needed": hex(needed.value)}


def stats(token):
    output = ctypes.create_string_buffer(0x38)
    needed = ULONG()
    status = nt.NtQueryInformationToken(token, 10, output, 0x38, ctypes.byref(needed))
    raw = output.raw
    return {
        "status": status_hex(status),
        "needed": hex(needed.value),
        "token_id": hex(int.from_bytes(raw[0:8], "little")),
        "authentication_id": hex(int.from_bytes(raw[8:16], "little")),
        "type": hex(int.from_bytes(raw[24:28], "little")),
        "impersonation_level": hex(int.from_bytes(raw[28:32], "little")),
    }


def duplicate(source, desired, token_type, object_attributes=None, effective=0, seed=0x1337):
    output = HANDLE(seed)
    status = nt.NtDuplicateToken(source, desired, object_attributes, effective, token_type, ctypes.byref(output))
    return status, output


def case(index, source_access, desired, token_type, qos=None, attrs_length=None, effective=0, source=None):
    own_source = None
    if source is None:
        open_status, own_source = open_process(source_access)
        source = own_source
    else:
        open_status = 0
    result = {"source_open": status_hex(open_status)}
    if source and source.value:
        oa = None
        qos_keep = None
        if qos is not None or attrs_length is not None:
            qos_keep = qos if qos is not None else SECURITY_QUALITY_OF_SERVICE(12, 2, 1, 0)
            oa = OBJECT_ATTRIBUTES(attrs_length if attrs_length is not None else ctypes.sizeof(OBJECT_ATTRIBUTES), None, None, 0, None, ctypes.cast(ctypes.byref(qos_keep), PVOID))
        status, out = duplicate(source, desired, token_type, ctypes.byref(oa) if oa is not None else None, effective)
        result.update({"duplicate": status_hex(status), "output": hex(out.value or 0)})
        if out.value and out.value != 0x1337:
            result["type"] = query_dword(out, 8)
            result["level"] = query_dword(out, 9)
            result["statistics"] = stats(out)
            close(out)
        close(source)
    return result


result = {"probe": "NtDuplicateToken", "pid": os.getpid()}
open_status, reference = open_process(0xA)
result["reference"] = {"open": status_hex(open_status), "statistics": stats(reference), "type": query_dword(reference, 8)}

result["types"] = {}
for index, token_type in enumerate([0, 1, 2, 3, 0xFFFFFFFF]):
    result["types"][str(token_type)] = case(index, 0xA, 0x8, token_type)

result["source_access"] = {}
for index, access in enumerate([0, 1, 2, 4, 8, 0xF, 0x2000000, 0x80000000, 0x40000000, 0x10000000]):
    result["source_access"][hex(access)] = case(10 + index, access, 0x8, 1)

result["desired_access"] = {}
for index, access in enumerate([0, 1, 2, 4, 8, 0xF, 0x2000000, 0x80000000, 0x40000000, 0x20000000, 0x10000000, 0xFFFF0000]):
    result["desired_access"][hex(access)] = case(30 + index, 0xA, access, 1)

result["impersonation_qos"] = {}
for index, level in enumerate([0, 1, 2, 3, 4, 0xFFFFFFFF]):
    qos = SECURITY_QUALITY_OF_SERVICE(12, level, 1, 0)
    result["impersonation_qos"][str(level)] = case(50 + index, 0xA, 0x8, 2, qos=qos)
result["impersonation_qos"]["null_object_attributes"] = case(60, 0xA, 0x8, 2, qos=None)
result["impersonation_qos"]["zero_length_attrs"] = case(61, 0xA, 0x8, 2, attrs_length=0)
result["impersonation_qos"]["bad_length_attrs"] = case(62, 0xA, 0x8, 2, attrs_length=1)

# Validation-order cases.
invalid = HANDLE(0x1234)
out = HANDLE()
result["validation_order"] = {
    "invalid_source_type0": status_hex(nt.NtDuplicateToken(invalid, 0x8, None, 0, 0, ctypes.byref(out))),
    "invalid_source_null_output": status_hex(nt.NtDuplicateToken(invalid, 0x8, None, 0, 1, None)),
    "null_source": status_hex(nt.NtDuplicateToken(HANDLE(), 0x8, None, 0, 1, ctypes.byref(out))),
    "pseudo_process_source": status_hex(nt.NtDuplicateToken(HANDLE(-1), 0x8, None, 0, 1, ctypes.byref(out))),
}

close(reference)
out_path = "analysis/evidence/NT-SE-0020-blackbox-duplicate-token.json"
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, sort_keys=True)
print(json.dumps(result, indent=2, sort_keys=True))
print("wrote", out_path)
