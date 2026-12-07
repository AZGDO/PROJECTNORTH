"""Black-box probe for x64 NtRequestPort datagram behavior.

The probe uses only observable ntdll behavior on Windows. It avoids blocking
forever by receiving on daemon threads with bounded joins.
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
    return UNICODE_STRING(len(text) * 2, (len(text) + 1) * 2, ctypes.cast(buf, wt.LPWSTR)), buf


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def message(payload, type_value=0, total_override=None, data_override=None, message_id=0, opaque=0):
    data = ctypes.create_string_buffer(0x300)
    total = 0x28 + len(payload) if total_override is None else total_override
    data_length = len(payload) if data_override is None else data_override
    data[0:2] = data_length.to_bytes(2, "little")
    data[2:4] = total.to_bytes(2, "little")
    data[4:6] = type_value.to_bytes(2, "little")
    data[0x18:0x1C] = message_id.to_bytes(4, "little")
    data[0x20:0x28] = opaque.to_bytes(8, "little")
    if payload:
        data[0x28:0x28 + len(payload)] = payload
    return data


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
nt.NtRequestPort.argtypes = [HANDLE, PVOID]
nt.NtRequestPort.restype = NTSTATUS
nt.NtReplyWaitReceivePort.argtypes = [HANDLE, PVOID, PVOID, PVOID]
nt.NtReplyWaitReceivePort.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS

name = chr(92) + "RPC Control" + chr(92) + "NorthRequestProbe%d" % os.getpid()
us, _ubuf = unicode_string(name)
oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
server = HANDLE()
result = {}
create_status = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
result["create"] = status_hex(create_status)
if create_status:
    print(json.dumps(result, indent=2))
    raise SystemExit(1)

connect_result = {}


def connect_thread():
    client = HANDLE()
    max_size = ULONG()
    connect_result["status"] = nt.NtConnectPort(
        ctypes.byref(client), ctypes.pointer(us), None, None, None, ctypes.byref(max_size), None, None
    )
    connect_result["client"] = client.value
    connect_result["max_size"] = max_size.value


connector = threading.Thread(target=connect_thread, daemon=True)
connector.start()
time.sleep(0.1)
connection_request = ctypes.create_string_buffer(0x300)
result["listen"] = status_hex(nt.NtListenPort(server, connection_request))
server_comm = HANDLE()
result["accept"] = status_hex(nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, connection_request, 1, None, None))
result["complete"] = status_hex(nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1)
connector.join(2)
result["connect"] = status_hex(connect_result.get("status", 0xFFFFFFFF))
result["connect_maximum_message_size"] = hex(connect_result.get("max_size") or 0)
if connect_result.get("status") != 0 or not server_comm.value:
    print(json.dumps(result, indent=2))
    raise SystemExit(1)
client = HANDLE(connect_result["client"])


def receive_once(receiver_handle, timeout=0.25):
    out = {}

    def receive():
        received = ctypes.create_string_buffer(0x300)
        out["status"] = nt.NtReplyWaitReceivePort(receiver_handle, None, None, received)
        out["lengths"] = hex(int.from_bytes(received.raw[:4], "little"))
        out["type"] = int.from_bytes(received.raw[4:6], "little")
        out["payload"] = received.raw[0x28:0x2C].decode("ascii", "replace")
        out["header"] = received.raw[:0x28].hex()

    worker = threading.Thread(target=receive, daemon=True)
    worker.start()
    worker.join(timeout)
    out["finished"] = "status" in out
    if "status" in out:
        out["status"] = status_hex(out["status"])
    return out


def request_probe(label, handle, request):
    send_status = nt.NtRequestPort(handle, request)
    received = receive_once(server_comm if handle == client else client)
    return {"send": status_hex(send_status), "receive": received}

# Valid type-zero datagram with caller-supplied context noise. The received
# header records which fields the kernel rewrote.
noise_request = message(b"ping", 0, message_id=0x11111111, opaque=0x2222222222222222)
result["type_zero_datagram"] = request_probe("type_zero_datagram", client, noise_request)
result["type_zero_input_header"] = bytes(noise_request[:0x28]).hex()

# FIFO ordering for two queued datagrams.
first = message(b"one!", 0)
second = message(b"two!", 0)
first_status = nt.NtRequestPort(client, first)
second_status = nt.NtRequestPort(client, second)
result["fifo"] = {
    "first_send": status_hex(first_status),
    "second_send": status_hex(second_status),
    "first_receive": receive_once(server_comm),
    "second_receive": receive_once(server_comm),
}

# Type matrix. Invalid sends are followed by one valid canary; because LPC
# queues are FIFO, receiving the canary first proves the invalid attempts did
# not enqueue messages. Receives are not left outstanding behind the probes.
result["type_matrix"] = {}
for type_value in range(1, 12):
    probe = message(b"ping", type_value)
    result["type_matrix"][str(type_value)] = {"send": status_hex(nt.NtRequestPort(client, probe))}
canary = message(b"cnry", 0)
result["type_matrix_canary"] = {
    "send": status_hex(nt.NtRequestPort(client, canary)),
    "receive": receive_once(server_comm),
}

# Server-to-client datagrams use the same type-zero-to-type-three shape.
result["server_to_client_type_zero"] = {
    "send": status_hex(nt.NtRequestPort(server_comm, message(b"srvp", 0))),
    "receive": receive_once(client),
}

# Envelope validation for otherwise valid type-zero datagrams.
malformed_total = message(b"ping", 0, total_override=0x20)
malformed_data = message(b"ping", 0, data_override=9)
zero_length = message(b"", 0)
result["malformed"] = {
    "total_below_header": {"send": status_hex(nt.NtRequestPort(client, malformed_total))},
    "data_exceeds_total": {"send": status_hex(nt.NtRequestPort(client, malformed_data))},
    "zero_length": {"send": status_hex(nt.NtRequestPort(client, zero_length))},
}
if result["malformed"]["zero_length"]["send"] == "0x0":
    result["malformed"]["zero_length"]["receive"] = receive_once(server_comm)
result["malformed_canary"] = {
    "send": status_hex(nt.NtRequestPort(client, canary)),
    "receive": receive_once(server_comm),
}

for handle in [client.value, server_comm.value, server.value]:
    if handle:
        nt.NtClose(HANDLE(handle))
print(json.dumps(result, indent=2))
