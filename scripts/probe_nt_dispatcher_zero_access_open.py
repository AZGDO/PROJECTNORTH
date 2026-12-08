"""Black-box probe for zero desired access in dispatcher-object opens."""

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


nt.NtCreateEvent.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, BOOLEAN]
nt.NtCreateEvent.restype = NTSTATUS
nt.NtOpenEvent.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenEvent.restype = NTSTATUS
nt.NtCreateSemaphore.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.c_long, ctypes.c_long]
nt.NtCreateSemaphore.restype = NTSTATUS
nt.NtOpenSemaphore.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenSemaphore.restype = NTSTATUS
nt.NtCreateTimer.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG]
nt.NtCreateTimer.restype = NTSTATUS
nt.NtOpenTimer.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenTimer.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def unicode_string(text):
    buf = ctypes.create_unicode_buffer(text)
    return UNICODE_STRING(len(text) * 2, (len(text) + 1) * 2, ctypes.cast(buf, wt.LPWSTR)), buf


def object_attributes(us, attributes=0x40):
    return OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), attributes, None, None)


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def close_handle(handle):
    if handle.value:
        nt.NtClose(handle)


def create_typed(kind, name, access=0x001F0003, attributes=0x40):
    us, _ubuf = unicode_string(name)
    oa = object_attributes(us, attributes)
    handle = HANDLE()
    if kind == "event":
        status = nt.NtCreateEvent(ctypes.byref(handle), access, ctypes.byref(oa), 0, 0)
    elif kind == "semaphore":
        status = nt.NtCreateSemaphore(ctypes.byref(handle), access, ctypes.byref(oa), 1, 2)
    elif kind == "timer":
        status = nt.NtCreateTimer(ctypes.byref(handle), access, ctypes.byref(oa), 0)
    else:
        raise ValueError(kind)
    return handle, status_hex(status), us


def open_typed(kind, name, access):
    us, _ubuf = unicode_string(name)
    oa = object_attributes(us)
    handle = HANDLE()
    if kind == "event":
        status = nt.NtOpenEvent(ctypes.byref(handle), access, ctypes.byref(oa))
    elif kind == "semaphore":
        status = nt.NtOpenSemaphore(ctypes.byref(handle), access, ctypes.byref(oa))
    elif kind == "timer":
        status = nt.NtOpenTimer(ctypes.byref(handle), access, ctypes.byref(oa))
    else:
        raise ValueError(kind)
    return handle, status_hex(status)


def open_case(kind, index, access):
    name = chr(92) + "NorthZeroOpen%s%d_%x" % (kind, os.getpid(), access) + str(index)
    creator, create_status, _us = create_typed(kind, name)
    opened, open_status = open_typed(kind, name, access)
    result = {
        "kind": kind,
        "access": hex(access),
        "create": create_status,
        "open": open_status,
        "handle": bool(opened.value),
    }
    close_handle(opened)
    close_handle(creator)
    return result


def open_if_case(kind, access):
    name = chr(92) + "NorthZeroOpenIf%s%d_%x" % (kind, os.getpid(), access)
    creator, create_status, _us = create_typed(kind, name)
    handle, status, _us2 = create_typed(kind, name, access, 0x40 | 0x80)
    result = {
        "kind": kind,
        "access": hex(access),
        "create": create_status,
        "open_if_create": status,
        "handle": bool(handle.value),
    }
    close_handle(handle)
    close_handle(creator)
    return result


def create_zero_case(kind):
    name = chr(92) + "NorthZeroCreate%s%d" % (kind, os.getpid())
    handle, status, _us = create_typed(kind, name, 0)
    result = {"kind": kind, "create_zero": status, "handle": bool(handle.value)}
    close_handle(handle)
    return result


def missing_zero_case(kind):
    name = chr(92) + "NorthZeroMissing%s%d" % (kind, os.getpid())
    handle, status = open_typed(kind, name, 0)
    result = {"kind": kind, "open_missing_zero": status, "handle": bool(handle.value)}
    close_handle(handle)
    return result


kinds = ("event", "semaphore", "timer")
masks = (0, 1, 2, 3, 0x00100000, 0x001F0003)
result = {"probe": "dispatcher zero-access opens", "pid": os.getpid()}
result["open_cases"] = [
    open_case(kind, index, access)
    for kind in kinds
    for index, access in enumerate(masks)
]
result["open_if_cases"] = [open_if_case(kind, access) for kind in kinds for access in (0, 1)]
result["create_zero_cases"] = [create_zero_case(kind) for kind in kinds]
result["missing_zero_cases"] = [missing_zero_case(kind) for kind in kinds]
print(json.dumps(result, indent=2))
