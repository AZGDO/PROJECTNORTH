"""Black-box probe for synchronous NtConnectPort wait completion semantics.

Uses only externally visible ntdll behavior. Blocking calls run on daemon
threads and every case uses a fresh named connection port.
"""

import ctypes
import json
import os
import threading
import time
from queue import Queue, Empty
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


nt.NtCreatePort.argtypes = [ctypes.POINTER(HANDLE), ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, ULONG, ULONG]
nt.NtCreatePort.restype = NTSTATUS
nt.NtConnectPort.argtypes = [ctypes.POINTER(HANDLE), ctypes.POINTER(UNICODE_STRING), PVOID, PVOID, PVOID, ctypes.POINTER(ULONG), PVOID, ctypes.POINTER(ULONG)]
nt.NtConnectPort.restype = NTSTATUS
nt.NtListenPort.argtypes = [HANDLE, PVOID]
nt.NtListenPort.restype = NTSTATUS
nt.NtAcceptConnectPort.argtypes = [ctypes.POINTER(HANDLE), PVOID, PVOID, BOOLEAN, PVOID, PVOID]
nt.NtAcceptConnectPort.restype = NTSTATUS
nt.NtCompleteConnectPort.argtypes = [HANDLE]
nt.NtCompleteConnectPort.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def unicode_string(text):
    buf = ctypes.create_unicode_buffer(text)
    return UNICODE_STRING(len(text) * 2, (len(text) + 1) * 2, ctypes.cast(buf, wt.LPWSTR)), buf


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def close_handle(handle):
    if getattr(handle, "value", 0):
        nt.NtClose(handle)


def create_server(index):
    name = chr(92) + "RPC Control" + chr(92) + "NorthConnectWait%d_%d" % (os.getpid(), index)
    us, ubuf = unicode_string(name)
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    status = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
    if status:
        raise RuntimeError(("create", status_hex(status)))
    return server, us, ubuf


def start_connect(us, bad_output=False, bad_max_output=False, null_max_output=False):
    done = Queue()

    def connect():
        client = HANDLE(0xDEAD)
        max_size = ULONG(0xBEEF)
        handle_output = ctypes.cast(1, ctypes.POINTER(HANDLE)) if bad_output else ctypes.byref(client)
        if bad_max_output:
            max_output = ctypes.cast(1, ctypes.POINTER(ULONG))
        elif null_max_output:
            max_output = None
        else:
            max_output = ctypes.byref(max_size)
        status = nt.NtConnectPort(
            handle_output,
            ctypes.pointer(us),
            None,
            None,
            None,
            max_output,
            None,
            None,
        )
        done.put({
            "status": status_hex(status),
            "client": hex(client.value or 0),
            "max_size": hex(max_size.value),
        })

    threading.Thread(target=connect, daemon=True).start()
    return done


def finish(queue, timeout=0.4):
    try:
        result = queue.get(timeout=timeout)
        result["finished"] = True
        return result
    except Empty:
        return {"finished": False}


def listen_request(server):
    output = ctypes.create_string_buffer(0x300)
    status = nt.NtListenPort(server, output)
    return status, output


def accept_case(index, null_max_output=False):
    server, us, _ubuf = create_server(index)
    connect = start_connect(us, null_max_output=null_max_output)
    time.sleep(0.15)
    result = {"before_listen": finish(connect, 0.01)}
    listen, output = listen_request(server)
    result["listen"] = status_hex(listen)
    result["after_listen"] = finish(connect, 0.01)
    request = ctypes.create_string_buffer(output.raw, 0x300)
    server_comm = HANDLE()
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, request, 1, None, None)
    result["accept"] = status_hex(accept)
    result["after_accept"] = finish(connect, 0.35)
    complete = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
    result["complete"] = status_hex(complete)
    result["after_complete_extra_completion"] = finish(connect, 0.05)
    close_handle(server_comm)
    close_handle(server)
    if result["after_accept"].get("client"):
        close_handle(HANDLE(int(result["after_accept"]["client"], 16)))
    return result


def terminal_case(index, mode):
    server, us, _ubuf = create_server(index)
    connect = start_connect(us)
    time.sleep(0.15)
    result = {"before_terminal": finish(connect, 0.01)}
    if mode == "reject":
        listen, output = listen_request(server)
        result["listen"] = status_hex(listen)
        request = ctypes.create_string_buffer(output.raw, 0x300)
        server_comm = HANDLE(0xDEAD)
        accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, request, 0, None, None)
        result["accept"] = status_hex(accept)
        result["server_comm"] = hex(server_comm.value or 0)
    elif mode == "close":
        result["close"] = status_hex(nt.NtClose(server))
    else:
        raise ValueError(mode)
    result["completion"] = finish(connect)
    close_handle(server)
    return result


def invalid_output_case(index):
    server, us, _ubuf = create_server(index)
    connect = start_connect(us, bad_output=True)
    completion = finish(connect)
    close_handle(server)
    return {"completion": completion}


def invalid_max_output_case(index):
    server, us, _ubuf = create_server(index)
    connect = start_connect(us, bad_max_output=True)
    completion = finish(connect)
    close_handle(server)
    return {"completion": completion}


result = {
    "probe": "NtConnectPort synchronous wait completion",
    "pid": os.getpid(),
    "accept_release": accept_case(1),
    "null_max_accept": accept_case(6, null_max_output=True),
    "reject": terminal_case(2, "reject"),
    "server_close": terminal_case(3, "close"),
    "invalid_output": invalid_output_case(4),
    "invalid_max_output": invalid_max_output_case(5),
}
print(json.dumps(result, indent=2))
