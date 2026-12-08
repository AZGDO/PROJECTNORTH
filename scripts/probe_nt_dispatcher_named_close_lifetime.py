"""Black-box probe for named dispatcher-object close lifetime on x64 Windows.

Covers externally visible namespace lifetime for semaphores, mutants, and
timers using only ntdll behavior. No implementation internals are inspected.
"""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
NTSTATUS = ctypes.c_ulong
HANDLE = ctypes.c_void_p
PVOID = ctypes.c_void_p
ULONG = wt.ULONG
USHORT = wt.USHORT
BOOLEAN = ctypes.c_ubyte
LONG = ctypes.c_long
DISPATCHER_ALL_ACCESS = 0x001F0003
DUPLICATE_SAME_ACCESS = 2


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


nt.NtCreateSemaphore.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), LONG, LONG]
nt.NtCreateSemaphore.restype = NTSTATUS
nt.NtOpenSemaphore.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenSemaphore.restype = NTSTATUS
nt.NtCreateMutant.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), BOOLEAN]
nt.NtCreateMutant.restype = NTSTATUS
nt.NtOpenMutant.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenMutant.restype = NTSTATUS
nt.NtCreateTimer.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG]
nt.NtCreateTimer.restype = NTSTATUS
nt.NtOpenTimer.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenTimer.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS
kernel32.GetCurrentProcess.restype = HANDLE
kernel32.DuplicateHandle.argtypes = [HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE), wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.DuplicateHandle.restype = wt.BOOL


def unicode_string(text):
    buf = ctypes.create_unicode_buffer(text)
    return UNICODE_STRING(len(text) * 2, (len(text) + 1) * 2, ctypes.cast(buf, wt.LPWSTR)), buf


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def object_attributes(us):
    return OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)


def close_value(handle_value):
    if handle_value:
        return status_hex(nt.NtClose(HANDLE(handle_value)))
    return "no-handle"


def create_object(kind, us):
    oa = object_attributes(us)
    handle = HANDLE()
    if kind == "semaphore":
        status = nt.NtCreateSemaphore(ctypes.byref(handle), DISPATCHER_ALL_ACCESS, ctypes.byref(oa), 0, 2)
    elif kind == "mutant":
        status = nt.NtCreateMutant(ctypes.byref(handle), DISPATCHER_ALL_ACCESS, ctypes.byref(oa), 0)
    elif kind == "timer":
        status = nt.NtCreateTimer(ctypes.byref(handle), DISPATCHER_ALL_ACCESS, ctypes.byref(oa), 0)
    else:
        raise ValueError(kind)
    return {"status": status_hex(status), "handle": handle.value}


def open_object(kind, us):
    oa = object_attributes(us)
    handle = HANDLE()
    if kind == "semaphore":
        status = nt.NtOpenSemaphore(ctypes.byref(handle), DISPATCHER_ALL_ACCESS, ctypes.byref(oa))
    elif kind == "mutant":
        # Windows denies MUTANT_MODIFY_STATE through this open path for the
        # probe object even though the create handle holds it. Query access is
        # sufficient to test externally visible namespace lifetime.
        status = nt.NtOpenMutant(ctypes.byref(handle), 1, ctypes.byref(oa))
    elif kind == "timer":
        status = nt.NtOpenTimer(ctypes.byref(handle), DISPATCHER_ALL_ACCESS, ctypes.byref(oa))
    else:
        raise ValueError(kind)
    return {"status": status_hex(status), "handle": handle.value}


def probe_kind(kind, index):
    name = chr(92) + "North%sClose%d_%d" % (kind.title(), os.getpid(), index)
    us, _ubuf = unicode_string(name)
    created = create_object(kind, us)
    opened_before = open_object(kind, us)
    close_opened = close_value(opened_before["handle"])
    close_original = close_value(created["handle"])
    open_after_close = open_object(kind, us)
    recreated = create_object(kind, us)
    close_recreated = close_value(recreated["handle"])

    duplicate_us, _duplicate_ubuf = unicode_string(name + "d")
    duplicate_created = create_object(kind, duplicate_us)
    duplicate = HANDLE()
    current = kernel32.GetCurrentProcess()
    duplicated = bool(kernel32.DuplicateHandle(
        current,
        HANDLE(duplicate_created["handle"]),
        current,
        ctypes.byref(duplicate),
        0,
        False,
        DUPLICATE_SAME_ACCESS,
    ))
    first_close = close_value(duplicate_created["handle"]) if duplicated else "duplicate-failed"
    open_after_first = open_object(kind, duplicate_us)
    close_opened_after_first = close_value(open_after_first["handle"])
    second_close = close_value(duplicate.value) if duplicated else "duplicate-failed"
    open_after_second = open_object(kind, duplicate_us)
    recreate_after_second = create_object(kind, duplicate_us)
    close_recreated_after_second = close_value(recreate_after_second["handle"])
    return {
        "create": {"status": created["status"]},
        "open_before_close": {"status": opened_before["status"], "opened": bool(opened_before["handle"])},
        "close_opened": close_opened,
        "close_original": close_original,
        "open_after_close": open_after_close,
        "recreate_same_name": recreated,
        "close_recreated": close_recreated,
        "duplicate_close": {
            "create": {"status": duplicate_created["status"]},
            "duplicated": duplicated,
            "first_close": first_close,
            "open_after_first_close": {"status": open_after_first["status"], "opened": bool(open_after_first["handle"])},
            "close_opened_after_first": close_opened_after_first,
            "second_close": second_close,
            "open_after_second_close": open_after_second,
            "recreate_after_second_close": recreate_after_second,
            "close_recreated": close_recreated_after_second,
        },
    }


result = {"probe": "named dispatcher-object close lifetime", "pid": os.getpid()}
for index, kind in enumerate(("semaphore", "mutant", "timer"), 1):
    result[kind] = probe_kind(kind, index)
print(json.dumps(result, indent=2))
