"""Black-box probe for dispatcher-object GENERIC_* access mapping.

For each object type and generic mask, the probe measures observable query,
modify, and synchronization operations separately for handles obtained through
creation and through NtOpen*. Fresh objects isolate state mutations.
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


nt.NtCreateEvent.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, BOOLEAN]
nt.NtCreateEvent.restype = NTSTATUS
nt.NtOpenEvent.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenEvent.restype = NTSTATUS
nt.NtSetEvent.argtypes = [HANDLE, ctypes.POINTER(ctypes.c_long)]
nt.NtSetEvent.restype = NTSTATUS
nt.NtQueryEvent.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryEvent.restype = NTSTATUS
nt.NtCreateSemaphore.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ctypes.c_long, ctypes.c_long]
nt.NtCreateSemaphore.restype = NTSTATUS
nt.NtOpenSemaphore.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenSemaphore.restype = NTSTATUS
nt.NtReleaseSemaphore.argtypes = [HANDLE, ctypes.c_long, ctypes.POINTER(ctypes.c_long)]
nt.NtReleaseSemaphore.restype = NTSTATUS
nt.NtQuerySemaphore.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQuerySemaphore.restype = NTSTATUS
nt.NtCreateTimer.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG]
nt.NtCreateTimer.restype = NTSTATUS
nt.NtOpenTimer.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenTimer.restype = NTSTATUS
nt.NtCancelTimer.argtypes = [HANDLE, ctypes.POINTER(BOOLEAN)]
nt.NtCancelTimer.restype = NTSTATUS
nt.NtQueryTimer.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryTimer.restype = NTSTATUS
nt.NtCreateMutant.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), BOOLEAN]
nt.NtCreateMutant.restype = NTSTATUS
nt.NtOpenMutant.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenMutant.restype = NTSTATUS
nt.NtQueryMutant.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryMutant.restype = NTSTATUS
nt.NtWaitForSingleObject.argtypes = [HANDLE, BOOLEAN, PVOID]
nt.NtWaitForSingleObject.restype = NTSTATUS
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


def create_typed(kind, name, access):
    us, _ubuf = unicode_string(name)
    oa = object_attributes(us)
    handle = HANDLE()
    if kind == "event":
        status = nt.NtCreateEvent(ctypes.byref(handle), access, ctypes.byref(oa), 0, 0)
    elif kind == "semaphore":
        status = nt.NtCreateSemaphore(ctypes.byref(handle), access, ctypes.byref(oa), 0, 2)
    elif kind == "timer":
        status = nt.NtCreateTimer(ctypes.byref(handle), access, ctypes.byref(oa), 0)
    elif kind == "mutant":
        status = nt.NtCreateMutant(ctypes.byref(handle), access, ctypes.byref(oa), 1)
    else:
        raise ValueError(kind)
    return handle, status_hex(status)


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
    elif kind == "mutant":
        status = nt.NtOpenMutant(ctypes.byref(handle), access, ctypes.byref(oa))
    else:
        raise ValueError(kind)
    return handle, status_hex(status)


def wait_zero(handle):
    zero = ctypes.c_longlong(0)
    return status_hex(nt.NtWaitForSingleObject(handle, 0, ctypes.byref(zero)))


def query_typed(kind, handle):
    length = 16 if kind == "timer" else 8
    output = ctypes.create_string_buffer(length)
    returned = ULONG()
    if kind == "event":
        status = nt.NtQueryEvent(handle, 0, output, length, ctypes.byref(returned))
    elif kind == "semaphore":
        status = nt.NtQuerySemaphore(handle, 0, output, length, ctypes.byref(returned))
    elif kind == "timer":
        status = nt.NtQueryTimer(handle, 0, output, length, ctypes.byref(returned))
    elif kind == "mutant":
        status = nt.NtQueryMutant(handle, 0, output, length, ctypes.byref(returned))
    else:
        raise ValueError(kind)
    return {"status": status_hex(status), "returned": returned.value}


def modify_typed(kind, handle):
    if kind == "event":
        return status_hex(nt.NtSetEvent(handle, None))
    if kind == "semaphore":
        previous = ctypes.c_long(-999)
        return status_hex(nt.NtReleaseSemaphore(handle, 1, ctypes.byref(previous)))
    if kind == "timer":
        previous = BOOLEAN(9)
        return status_hex(nt.NtCancelTimer(handle, ctypes.byref(previous)))
    if kind == "mutant":
        return "not-applicable"
    raise ValueError(kind)


def operation_case(kind, source, access):
    tag = "%s%s%x_%d" % (kind, source, access, os.getpid())
    name = chr(92) + "NorthGeneric" + tag
    creator_access = access if source == "create" else 0x001F0003
    creator, create_status = create_typed(kind, name, creator_access)
    if source == "create":
        handle = creator
        obtain_status = create_status
    else:
        handle, obtain_status = open_typed(kind, name, access)
    result = {
        "kind": kind,
        "source": source,
        "access": hex(access),
        "create": create_status,
        "obtain": obtain_status,
        "handle": bool(handle.value),
    }
    if handle.value:
        result["query"] = query_typed(kind, handle)
        result["wait_zero_before_modify"] = wait_zero(handle)
        result["modify"] = modify_typed(kind, handle)
    if source != "create":
        close_handle(handle)
    close_handle(creator)
    return result


def low_bit_open_case(kind, access):
    name = chr(92) + "NorthGenericLow%s%x_%d" % (kind, access, os.getpid())
    creator, create_status = create_typed(kind, name, 0x001F0003)
    handle, open_status = open_typed(kind, name, access)
    result = {"kind": kind, "access": hex(access), "create": create_status, "open": open_status, "handle": bool(handle.value)}
    close_handle(handle)
    close_handle(creator)
    return result


def low_bit_create_case(kind, access):
    name = chr(92) + "NorthGenericCreateLow%s%x_%d" % (kind, access, os.getpid())
    handle, create_status = create_typed(kind, name, access)
    result = {"kind": kind, "access": hex(access), "create": create_status, "handle": bool(handle.value)}
    close_handle(handle)
    return result


generic_masks = (0x80000000, 0x40000000, 0x20000000, 0x10000000, 0xF0000000)
kinds = ("event", "semaphore", "timer", "mutant")
result = {"probe": "dispatcher generic access mapping", "pid": os.getpid()}
result["operation_cases"] = [
    operation_case(kind, source, access)
    for kind in kinds
    for source in ("open", "create")
    for access in generic_masks
]
result["low_bit_open_cases"] = [
    low_bit_open_case(kind, access)
    for kind in kinds
    for access in (4, 7, 0x1F0007, 0x10000004)
]
result["low_bit_create_cases"] = [
    low_bit_create_case(kind, access)
    for kind in kinds
    for access in (4, 7, 0x1F0007, 0x10000004)
]
print(json.dumps(result, indent=2))
