"""Black-box probe for named event close lifetime on x64 Windows.

Uses only observable ntdll behavior. The probe exercises externally visible
namespace lifetime, recreation, open-after-close, and duplicate-handle close
ordering; it does not inspect implementation internals.
"""

import ctypes
import json
import os
import threading
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
NTSTATUS = ctypes.c_ulong
HANDLE = ctypes.c_void_p
PVOID = ctypes.c_void_p
ULONG = wt.ULONG
USHORT = wt.USHORT
BOOLEAN = ctypes.c_ubyte
EVENT_ALL_ACCESS = 0x001F0003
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


nt.NtCreateEvent.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, BOOLEAN]
nt.NtCreateEvent.restype = NTSTATUS
nt.NtOpenEvent.argtypes = [ctypes.POINTER(HANDLE), ULONG, ctypes.POINTER(OBJECT_ATTRIBUTES)]
nt.NtOpenEvent.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS
nt.NtWaitForSingleObject.argtypes = [HANDLE, BOOLEAN, PVOID]
nt.NtWaitForSingleObject.restype = NTSTATUS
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


def make_event(index, label):
    name = chr(92) + "NorthEventNamedClose%d_%d_%s" % (os.getpid(), index, label)
    us, ubuf = unicode_string(name)
    oa = object_attributes(us)
    event = HANDLE()
    status = nt.NtCreateEvent(ctypes.byref(event), EVENT_ALL_ACCESS, ctypes.byref(oa), 0, 0)
    return event, us, ubuf, status_hex(status)


def create_with_name(us):
    oa = object_attributes(us)
    event = HANDLE()
    status = nt.NtCreateEvent(ctypes.byref(event), EVENT_ALL_ACCESS, ctypes.byref(oa), 0, 0)
    return {"status": status_hex(status), "handle": event.value}


def open_with_name(us):
    oa = object_attributes(us)
    event = HANDLE()
    status = nt.NtOpenEvent(ctypes.byref(event), EVENT_ALL_ACCESS, ctypes.byref(oa))
    return {"status": status_hex(status), "handle": event.value}


def close_value(handle_value):
    if handle_value:
        return status_hex(nt.NtClose(HANDLE(handle_value)))
    return "no-handle"


def namespace_lifetime_probe(index):
    event, us, _ubuf, create = make_event(index, "reuse")
    open_before_close = open_with_name(us)
    close_opened = close_value(open_before_close["handle"])
    close_original = close_value(event.value)
    open_after_close = open_with_name(us)
    recreate = create_with_name(us)
    close_recreated = close_value(recreate["handle"])
    return {
        "create": create,
        "open_before_close": {"status": open_before_close["status"], "opened": bool(open_before_close["handle"])},
        "close_opened": close_opened,
        "close_original": close_original,
        "open_after_close": open_after_close,
        "recreate_same_name": recreate,
        "close_recreated": close_recreated,
    }


def duplicate_close_probe(index):
    event, us, _ubuf, create = make_event(index, "dupclose")
    duplicate = HANDLE()
    current = kernel32.GetCurrentProcess()
    duplicated = bool(kernel32.DuplicateHandle(current, event, current, ctypes.byref(duplicate), 0, False, DUPLICATE_SAME_ACCESS))
    first_close = close_value(event.value) if duplicated else "duplicate-failed"
    open_after_first = open_with_name(us)
    close_opened_after_first = close_value(open_after_first["handle"])
    second_close = close_value(duplicate.value) if duplicated else "duplicate-failed"
    open_after_second = open_with_name(us)
    recreate_after_second = create_with_name(us)
    close_recreated = close_value(recreate_after_second["handle"])
    return {
        "create": create,
        "duplicated": duplicated,
        "first_close": first_close,
        "open_after_first_close": {"status": open_after_first["status"], "opened": bool(open_after_first["handle"])},
        "close_opened_after_first": close_opened_after_first,
        "second_close": second_close,
        "open_after_second_close": open_after_second,
        "recreate_after_second_close": recreate_after_second,
        "close_recreated": close_recreated,
    }


def waiter_close_probe(index):
    event, us, _ubuf, create = make_event(index, "waiterclose")
    duplicate = HANDLE()
    current = kernel32.GetCurrentProcess()
    duplicated = bool(kernel32.DuplicateHandle(current, event, current, ctypes.byref(duplicate), 0, False, DUPLICATE_SAME_ACCESS))
    waiter_status = []

    def wait():
        waiter_status.append(status_hex(nt.NtWaitForSingleObject(event, 0, None)))

    worker = threading.Thread(target=wait, daemon=True)
    worker.start()
    import time
    time.sleep(0.15)
    first_close = close_value(event.value) if duplicated else "duplicate-failed"
    second_close = close_value(duplicate.value) if duplicated else "duplicate-failed"
    time.sleep(0.15)
    open_after_final_close_with_waiter = open_with_name(us)
    if open_after_final_close_with_waiter["handle"]:
        close_value(open_after_final_close_with_waiter["handle"])
    return {
        "create": create,
        "duplicated": duplicated,
        "first_close": first_close,
        "second_close": second_close,
        "waiter_finished_after_close": bool(waiter_status),
        "waiter_status": waiter_status[0] if waiter_status else None,
        "open_after_final_close_with_waiter": open_after_final_close_with_waiter,
    }


result = {"probe": "named event close lifetime", "pid": os.getpid()}
result["namespace_lifetime"] = namespace_lifetime_probe(1)
result["duplicate_close"] = duplicate_close_probe(2)
result["waiter_close"] = waiter_close_probe(3)
print(json.dumps(result, indent=2))
