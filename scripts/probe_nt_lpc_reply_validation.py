"""Black-box probe for x64 NtReplyPort header validation.

Runs on Windows and prints JSON facts only; it does not use or derive from
implementation code. Each round sends one request, attempts one mutated reply,
and completes the client wait with a correct reply when the mutation is
rejected so later rounds stay synchronized.
"""

import ctypes
import json
import os
import threading
import time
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


def unicode_string(text):
    buf = ctypes.create_unicode_buffer(text)
    value = UNICODE_STRING(len(text) * 2, (len(text) + 1) * 2, ctypes.cast(buf, wt.LPWSTR))
    return value, buf


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def message(payload, type_value, copy_header=None):
    data = ctypes.create_string_buffer(0x300)
    if copy_header is not None:
        ctypes.memmove(data, copy_header, 0x28)
    total = 0x28 + len(payload)
    data[0:2] = len(payload).to_bytes(2, "little")
    data[2:4] = total.to_bytes(2, "little")
    data[4:6] = type_value.to_bytes(2, "little")
    data[0x28:0x28 + len(payload)] = payload
    return data


def poke_dword(data, offset, value):
    data[offset:offset + 4] = value.to_bytes(4, "little")


def poke_qword(data, offset, value):
    data[offset:offset + 8] = value.to_bytes(8, "little")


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
nt.NtRequestWaitReplyPort.argtypes = [HANDLE, PVOID, PVOID]
nt.NtRequestWaitReplyPort.restype = NTSTATUS
nt.NtReplyWaitReceivePort.argtypes = [HANDLE, PVOID, PVOID, PVOID]
nt.NtReplyWaitReceivePort.restype = NTSTATUS
nt.NtReplyPort.argtypes = [HANDLE, PVOID]
nt.NtReplyPort.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS

name = chr(92) + "RPC Control" + chr(92) + "NorthReplyProbe%d" % os.getpid()
us, _ubuf = unicode_string(name)
oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
server = HANDLE()
create_status = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
if create_status:
    raise SystemExit(json.dumps({"create": status_hex(create_status)}))

connect_result = {}


def connect_thread():
    client = HANDLE()
    max_size = ULONG()
    connect_result["status"] = nt.NtConnectPort(
        ctypes.byref(client), ctypes.pointer(us), None, None, None, ctypes.byref(max_size), None, None
    )
    connect_result["client"] = client.value


thread = threading.Thread(target=connect_thread, daemon=True)
thread.start()
time.sleep(0.1)
connection_request = ctypes.create_string_buffer(0x300)
listen_status = nt.NtListenPort(server, connection_request)
server_comm = HANDLE()
accept_status = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, connection_request, 1, None, None)
complete_status = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
thread.join(2)

result = {
    "listen": status_hex(listen_status),
    "accept": status_hex(accept_status),
    "complete": status_hex(complete_status),
    "connect": status_hex(connect_result.get("status", 0xFFFFFFFF)),
    "rounds": {},
}
if connect_result.get("status") != 0 or not server_comm.value:
    print(json.dumps(result, indent=2))
    raise SystemExit(1)

client = HANDLE(connect_result["client"])


def run_round(label, mutate):
    call = {}

    def client_round():
        request = message(b"ping", 1)
        reply = ctypes.create_string_buffer(0x300)
        call["status"] = nt.NtRequestWaitReplyPort(client, request, reply)
        call["type"] = int.from_bytes(reply.raw[4:6], "little")
        call["payload"] = reply.raw[0x28:0x2C].decode("ascii", "replace")

    worker = threading.Thread(target=client_round, daemon=True)
    worker.start()
    time.sleep(0.05)
    received = ctypes.create_string_buffer(0x300)
    receive_status = nt.NtReplyWaitReceivePort(server_comm, None, None, received)
    response = message(b"pong", 2, received)
    mutate(response)
    mutated_status = nt.NtReplyPort(server_comm, response)
    corrected_status = None
    if mutated_status != 0:
        corrected = message(b"pong", 2, received)
        corrected_status = nt.NtReplyPort(server_comm, corrected)
    worker.join(2)
    result["rounds"][label] = {
        "receive": status_hex(receive_status),
        "mutated_reply": status_hex(mutated_status),
        "corrected_retry": None if corrected_status is None else status_hex(corrected_status),
        "client": status_hex(call.get("status", 0xFFFFFFFF)),
        "client_payload": call.get("payload"),
        "client_type": call.get("type"),
        "request_header": received.raw[:0x28].hex(),
    }


def no_mutation(_response):
    pass


run_round("copy_full_header", no_mutation)
run_round("zero_identity_and_opaque_except_message_id", lambda response: (
    poke_qword(response, 0x08, 0),
    poke_qword(response, 0x10, 0),
    poke_dword(response, 0x1C, 0),
    poke_qword(response, 0x20, 0),
))
run_round("corrupt_client_process_offset_0x08", lambda response: poke_qword(response, 0x08, 0x1234))
run_round("corrupt_client_thread_offset_0x10", lambda response: poke_qword(response, 0x10, 0x1234))
run_round("corrupt_message_id_offset_0x18", lambda response: poke_dword(response, 0x18, 0x1234))
run_round("corrupt_message_id_high_offset_0x1c", lambda response: poke_dword(response, 0x1C, 0x1234))
run_round("corrupt_opaque_offset_0x20", lambda response: poke_qword(response, 0x20, 0x1234))

for handle in [client.value, server_comm.value, server.value]:
    if handle:
        nt.NtClose(HANDLE(handle))
print(json.dumps(result, indent=2))
