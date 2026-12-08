"""Black-box probe for x64 Windows mutant access-mask and release behavior.

Uses only observable ntdll syscalls. Each case uses a fresh named mutant so
ownership and access state do not contaminate neighboring cases.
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
nt.NtOpenMutant.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenMutant.restype = NTSTATUS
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


def query_mutant(handle):
    output = ctypes.create_string_buffer(8)
    returned = ULONG()
    status = nt.NtQueryMutant(handle, 0, output, 8, ctypes.byref(returned))
    return {
        "status": status_hex(status),
        "returned": returned.value,
        "bytes": output.raw.hex() if status == 0 else None,
    }


def release_mutant(handle):
    # The optional previous-count output is outside this access-mask slice; a
    # null pointer is part of the documented native calling shape.
    status = nt.NtReleaseMutant(handle, None)
    return {"status": status_hex(status)}


def wait_zero(handle):
    zero = ctypes.c_longlong(0)
    return status_hex(nt.NtWaitForSingleObject(handle, 0, ctypes.byref(zero)))


def create_case(index, access):
    name = chr(92) + "NorthMutantAccessC%d_%x_%d" % (os.getpid(), access, index)
    us, _ubuf = unicode_string(name)
    oa = object_attributes(us)
    handle = HANDLE()
    create_status = nt.NtCreateMutant(ctypes.byref(handle), access, ctypes.byref(oa), 1)
    result = {"access": hex(access), "create": status_hex(create_status), "handle": bool(handle.value)}
    if handle.value:
        result["query"] = query_mutant(handle)
        result["wait_zero"] = wait_zero(handle)
        result["release"] = release_mutant(handle)
        close_handle(handle)
    return result


def open_case(index, access):
    name = chr(92) + "NorthMutantAccessO%d_%x_%d" % (os.getpid(), access, index)
    us, _ubuf = unicode_string(name)
    oa = object_attributes(us)
    creator = HANDLE()
    create_status = nt.NtCreateMutant(ctypes.byref(creator), 0x001F0001, ctypes.byref(oa), 1)
    handle = HANDLE()
    open_status = nt.NtOpenMutant(ctypes.byref(handle), access, ctypes.byref(oa))
    result = {
        "access": hex(access),
        "create_owner": status_hex(create_status),
        "open": status_hex(open_status),
        "handle": bool(handle.value),
    }
    if handle.value:
        result["query"] = query_mutant(handle)
        result["release"] = release_mutant(handle)
        close_handle(handle)
    close_handle(creator)
    return result


def open_if_case(index, access):
    name = chr(92) + "NorthMutantAccessOI%d_%x_%d" % (os.getpid(), access, index)
    us, _ubuf = unicode_string(name)
    creator_oa = object_attributes(us)
    creator = HANDLE()
    create_status = nt.NtCreateMutant(ctypes.byref(creator), 0x001F0001, ctypes.byref(creator_oa), 1)
    open_oa = OBJECT_ATTRIBUTES(
        ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40 | 0x80, None, None
    )
    handle = HANDLE()
    open_status = nt.NtCreateMutant(ctypes.byref(handle), access, ctypes.byref(open_oa), 0)
    result = {
        "access": hex(access),
        "create_owner": status_hex(create_status),
        "open_if_create": status_hex(open_status),
        "handle": bool(handle.value),
    }
    close_handle(handle)
    close_handle(creator)
    return result


def missing_name_case(access):
    name = chr(92) + "NorthMutantAccessMissing%d_%x" % (os.getpid(), access)
    us, _ubuf = unicode_string(name)
    oa = object_attributes(us)
    handle = HANDLE()
    status = nt.NtOpenMutant(ctypes.byref(handle), access, ctypes.byref(oa))
    close_handle(handle)
    return {"access": hex(access), "open_missing": status_hex(status), "handle": bool(handle.value)}

masks = [0, 1, 2, 3, 0x00100000, 0x00110000, 0x001F0000, 0x001F0001, 0x001F0002, 0x001F0003]
result = {"probe": "mutant access masks and release", "pid": os.getpid()}
result["create_cases"] = [create_case(index, mask) for index, mask in enumerate(masks)]
result["open_cases"] = [open_case(index, mask) for index, mask in enumerate(masks)]
result["open_if_cases"] = [open_if_case(index, mask) for index, mask in enumerate(masks)]
result["missing_name_cases"] = [missing_name_case(mask) for mask in (0, 2, 0x001F0003)]
print(json.dumps(result, indent=2))
