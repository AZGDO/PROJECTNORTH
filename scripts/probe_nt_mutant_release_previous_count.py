"""Black-box probe for x64 Windows NtReleaseMutant PreviousCount behavior.

The probe uses fresh initially owned mutants for recursive-release cases and
fresh objects for output-validation cases so failed writes cannot contaminate
neighboring measurements.
"""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
NTSTATUS = ctypes.c_ulong
HANDLE = ctypes.c_void_p
PVOID = ctypes.c_void_p
ULONG = wt.ULONG
USHORT = wt.USHORT
BOOLEAN = ctypes.c_ubyte


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", USHORT), ("MaximumLength", USHORT), ("Buffer", wt.LPWSTR)]


class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("RootDirectory", HANDLE),
        ("ObjectName", ctypes.POINTER(UNICODE_STRING)),
        ("Attributes", ULONG),
        ("SecurityDescriptor", PVOID),
        ("SecurityQualityOfService", PVOID),
    ]


nt.NtCreateMutant.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), BOOLEAN]
nt.NtCreateMutant.restype = NTSTATUS
nt.NtReleaseMutant.argtypes = [HANDLE, ctypes.POINTER(ctypes.c_long)]
nt.NtReleaseMutant.restype = NTSTATUS
nt.NtQueryMutant.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryMutant.restype = NTSTATUS
nt.NtWaitForSingleObject.argtypes = [HANDLE, BOOLEAN, PVOID]
nt.NtWaitForSingleObject.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def unicode_string(text):
    buf = ctypes.create_unicode_buffer(text)
    return UNICODE_STRING(len(text) * 2, (len(text) + 1) * 2, ctypes.cast(buf, wt.LPWSTR)), buf


def object_attributes(us):
    return OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def close_handle(handle):
    if handle.value:
        nt.NtClose(handle)


def query_count(handle):
    output = ctypes.create_string_buffer(8)
    returned = ULONG()
    status = nt.NtQueryMutant(handle, 0, output, 8, ctypes.byref(returned))
    if status != 0:
        return {"status": status_hex(status), "current_count": None}
    return {"status": status_hex(status), "current_count": int.from_bytes(output.raw[:4], "little", signed=True)}


def release_with_output(handle):
    previous = ctypes.c_long(-999)
    status = nt.NtReleaseMutant(handle, ctypes.byref(previous))
    return {"status": status_hex(status), "previous_count": previous.value}


def create_mutant(name, initial_owner):
    us, _ubuf = unicode_string(name)
    oa = object_attributes(us)
    handle = HANDLE()
    status = nt.NtCreateMutant(ctypes.byref(handle), 0x001F0001, ctypes.byref(oa), initial_owner)
    return handle, status_hex(status)


def recursion_case(initial_owner, recursive_waits):
    name = chr(92) + "NorthMutPrevR%d_%d_%d" % (os.getpid(), initial_owner, recursive_waits)
    handle, create_status = create_mutant(name, initial_owner)
    result = {
        "initial_owner": bool(initial_owner),
        "recursive_waits": recursive_waits,
        "create": create_status,
        "waits": [],
    }
    zero = ctypes.c_longlong(0)
    for _ in range(recursive_waits):
        wait_status = nt.NtWaitForSingleObject(handle, 0, ctypes.byref(zero))
        result["waits"].append({"status": status_hex(wait_status), "query": query_count(handle)})
    result["before_release"] = query_count(handle)
    result["release"] = release_with_output(handle)
    result["after_release"] = query_count(handle)
    close_handle(handle)
    return result


def invalid_output_case(label, address):
    name = chr(92) + "NorthMutPrevI%s_%d" % (label, os.getpid())
    handle, create_status = create_mutant(name, 1)
    pointer = ctypes.cast(ctypes.c_void_p(address), ctypes.POINTER(ctypes.c_long))
    first_status = nt.NtReleaseMutant(handle, pointer)
    first_query = query_count(handle)
    second = release_with_output(handle)
    close_handle(handle)
    return {
        "label": label,
        "address": hex(address),
        "create": create_status,
        "invalid_release": status_hex(first_status),
        "query_after_invalid_release": first_query,
        "subsequent_valid_release": second,
    }


def valid_unaligned_case(delta):
    name = chr(92) + "NorthMutPrevU%d_%d" % (delta, os.getpid())
    handle, create_status = create_mutant(name, 1)
    zero = ctypes.c_longlong(0)
    wait_status = nt.NtWaitForSingleObject(handle, 0, ctypes.byref(zero))
    backing = ctypes.create_string_buffer(b"\xaa" * 64)
    base = ctypes.addressof(backing)
    pointer = ctypes.cast(ctypes.c_void_p(base + delta), ctypes.POINTER(ctypes.c_long))
    release_status = nt.NtReleaseMutant(handle, pointer)
    result = {
        "delta": delta,
        "base_alignment": base % 4,
        "create": create_status,
        "recursive_wait": status_hex(wait_status),
        "release": status_hex(release_status),
        "bytes_0_10": backing.raw[:10].hex(),
    }
    close_handle(handle)
    return result


result = {"probe": "NtReleaseMutant PreviousCount", "pid": os.getpid()}
result["recursion_cases"] = [
    recursion_case(initial_owner, waits)
    for initial_owner in (0, 1)
    for waits in (0, 1, 2, 3)
]
result["invalid_output_cases"] = [
    invalid_output_case("low1", 1),
    invalid_output_case("low2", 2),
    invalid_output_case("low3", 3),
    invalid_output_case("badhigh", 0x7FFFFFFF0000),
    invalid_output_case("kernel", 0xFFFFF80000000000),
]
result["valid_unaligned_cases"] = [valid_unaligned_case(delta) for delta in (1, 2, 3)]

# A non-owned release failure must leave the output cell untouched.
name = chr(92) + "NorthMutPrevNotOwned%d" % os.getpid()
handle, create_status = create_mutant(name, 0)
failure = release_with_output(handle)
result["not_owned_failure"] = {"create": create_status, "release": failure}
close_handle(handle)

# Output probing precedes both handle validation and ownership failure.
bad_pointer = ctypes.cast(ctypes.c_void_p(1), ctypes.POINTER(ctypes.c_long))
result["validation_order"] = {
    "invalid_handle_bad_output": status_hex(nt.NtReleaseMutant(HANDLE(0xDEAD), bad_pointer)),
}
name = chr(92) + "NorthMutPrevOrder%d" % os.getpid()
handle, create_status = create_mutant(name, 0)
result["validation_order"]["create_unowned"] = create_status
result["validation_order"]["unowned_bad_output"] = status_hex(nt.NtReleaseMutant(handle, bad_pointer))
close_handle(handle)

# A null output pointer is valid and still performs the release.
name = chr(92) + "NorthMutPrevNull%d" % os.getpid()
handle, create_status = create_mutant(name, 1)
null_status = nt.NtReleaseMutant(handle, None)
result["null_output"] = {
    "create": create_status,
    "release": status_hex(null_status),
    "after_release": query_count(handle),
}
close_handle(handle)

print(json.dumps(result, indent=2))
