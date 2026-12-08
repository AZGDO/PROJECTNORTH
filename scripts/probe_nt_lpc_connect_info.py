"""Black-box probe for NtConnectPort connection-information semantics.

Uses only externally visible ntdll behavior. Blocking connects run on daemon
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


def create_server(index, max_connection_info=0x100, max_message=0x288):
    name = chr(92) + "RPC Control" + chr(92) + "NorthConnectInfo%d_%d" % (os.getpid(), index)
    us, ubuf = unicode_string(name)
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    status = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), max_connection_info, max_message, 0)
    if status:
        raise RuntimeError(("create", status_hex(status)))
    return server, us, ubuf


def finish(queue, timeout=0.4):
    try:
        result = queue.get(timeout=timeout)
        result["finished"] = True
        return result
    except Empty:
        return {"finished": False}


def start_connect(us, payload=b"abc", input_length=None, bad_info=False, bad_length=False, null_length=False, null_info=False):
    done = Queue()
    input_length = len(payload) if input_length is None else input_length
    info = ctypes.create_string_buffer(payload, max(len(payload) + 1, 0x120))
    info_length = ULONG(input_length)
    max_size = ULONG(0xBEEF)
    client = HANDLE(0xDEAD)

    def connect():
        if bad_info:
            info_output = ctypes.cast(1, PVOID)
        elif null_info:
            info_output = None
        else:
            info_output = info
        if bad_length:
            length_output = ctypes.cast(1, ctypes.POINTER(ULONG))
        elif null_length:
            length_output = None
        else:
            length_output = ctypes.byref(info_length)
        status = nt.NtConnectPort(
            ctypes.byref(client),
            ctypes.pointer(us),
            None,
            None,
            None,
            ctypes.byref(max_size),
            info_output,
            length_output,
        )
        done.put({
            "status": status_hex(status),
            "client": hex(client.value or 0),
            "max_size": hex(max_size.value),
            "info_length": hex(info_length.value),
            "info_bytes": info.raw[:16].hex(),
        })

    threading.Thread(target=connect, daemon=True).start()
    return done


def listen_request(server):
    output = ctypes.create_string_buffer(0x300)
    status = nt.NtListenPort(server, output)
    return status, output


def accept_case(index, payload=b"abc", modify_payload=None, modify_lengths=None, accept=True, max_connection_info=0x100, max_message=0x288, **connect_kwargs):
    server, us, _ubuf = create_server(index, max_connection_info, max_message)
    connect = start_connect(us, payload, **connect_kwargs)
    time.sleep(0.15)
    result = {"before_listen": finish(connect, 0.01)}
    listen, request = listen_request(server)
    result["listen"] = status_hex(listen)
    result["request_lengths"] = hex(int.from_bytes(request.raw[:4], "little"))
    result["request_type"] = hex(int.from_bytes(request.raw[4:6], "little"))
    result["request_payload"] = request.raw[0x28:0x28 + max(len(payload), 1)].hex()
    if modify_payload is not None:
        request[0x28:0x28 + len(modify_payload)] = modify_payload
    if modify_lengths is not None:
        data_length, total_length = modify_lengths
        request[0:2] = data_length.to_bytes(2, "little")
        request[2:4] = total_length.to_bytes(2, "little")
    server_comm = HANDLE()
    accepted = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, request, 1 if accept else 0, None, None)
    result["accept"] = status_hex(accepted)
    result["server_comm"] = hex(server_comm.value or 0)
    if accept and server_comm.value:
        result["complete"] = status_hex(nt.NtCompleteConnectPort(server_comm))
    result["completion"] = finish(connect)
    close_handle(server_comm)
    close_handle(server)
    return result


def immediate_case(index, **kwargs):
    server, us, _ubuf = create_server(index)
    connect = start_connect(us, **kwargs)
    result = {"completion": finish(connect)}
    close_handle(server)
    return result


result = {
    "probe": "NtConnectPort connection information",
    "pid": os.getpid(),
    "accept_baseline": accept_case(1),
    "accept_modified_payload": accept_case(2, modify_payload=b"xyz"),
    "reject_baseline": accept_case(3, accept=False),
    "zero_length": accept_case(4, payload=b"", modify_payload=None),
    "bad_info_pointer": immediate_case(5, bad_info=True),
    "bad_length_pointer": immediate_case(6, bad_length=True),
    "null_length_pointer": accept_case(7, null_length=True),
    "null_info_length3": immediate_case(8, null_info=True),
    "null_info_zero_length": accept_case(9, payload=b"", input_length=0, null_info=True),
    "server_length8": accept_case(10, modify_payload=b"xyz12345", modify_lengths=(8, 0x30)),
    "server_length1": accept_case(11, modify_payload=b"z", modify_lengths=(1, 0x29)),
    "zero_input_server_length4": accept_case(12, payload=b"", input_length=0, modify_payload=b"abcd", modify_lengths=(4, 0x2c)),
    "input_length1": accept_case(13, payload=b"abc", input_length=1),
    "input_length_max": accept_case(14, payload=bytes(range(0x100)), input_length=0x100),
    "input_length_over_max": accept_case(15, payload=bytes(range(0x100)) + b"x", input_length=0x101),
    "input_length_message_max": accept_case(16, payload=bytes((i & 0xff) for i in range(0x260)), input_length=0x260),
    "input_length_message_over": accept_case(17, payload=bytes((i & 0xff) for i in range(0x261)), input_length=0x261),
    "input_length_large": accept_case(18, payload=bytes((i & 0xff) for i in range(0x300)), input_length=0x300),
    "max_conn_info_0x10": accept_case(19, payload=bytes((i & 0xff) for i in range(0x40)), input_length=0x40, max_connection_info=0x10),
    "max_conn_info_zero": accept_case(20, payload=bytes((i & 0xff) for i in range(0x40)), input_length=0x40, max_connection_info=0),
    "max_message_0x40": accept_case(21, payload=bytes((i & 0xff) for i in range(0x40)), input_length=0x40, max_message=0x40),
}
print(json.dumps(result, indent=2))
