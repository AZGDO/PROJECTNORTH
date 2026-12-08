"""Black-box probe for LPC SecurityQos impersonation propagation.

Uses only externally visible ntdll behavior. Each case uses a fresh port pair
and a fresh server worker thread so thread impersonation cannot leak cases.
"""

import ctypes
import json
import os
import threading
import time
from queue import Queue
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
adv = ctypes.windll.advapi32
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


class SECURITY_QUALITY_OF_SERVICE(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("ImpersonationLevel", ULONG),
        ("ContextTrackingMode", ctypes.c_ubyte),
        ("EffectiveOnly", ctypes.c_ubyte),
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
nt.NtReplyPort.argtypes = [HANDLE, PVOID]
nt.NtReplyPort.restype = NTSTATUS
nt.NtReplyWaitReceivePort.argtypes = [HANDLE, PVOID, PVOID, PVOID]
nt.NtReplyWaitReceivePort.restype = NTSTATUS
nt.NtRequestWaitReplyPort.argtypes = [HANDLE, PVOID, PVOID]
nt.NtRequestWaitReplyPort.restype = NTSTATUS
nt.NtImpersonateClientOfPort.argtypes = [HANDLE, PVOID]
nt.NtImpersonateClientOfPort.restype = NTSTATUS
nt.NtOpenThreadToken.argtypes = [HANDLE, ULONG, BOOLEAN, ctypes.POINTER(HANDLE)]
nt.NtOpenThreadToken.restype = NTSTATUS
nt.NtQueryInformationToken.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryInformationToken.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS
adv.RevertToSelf.restype = wt.BOOL


def unicode_string(text):
    buf = ctypes.create_unicode_buffer(text)
    return UNICODE_STRING(len(text) * 2, (len(text) + 1) * 2, ctypes.cast(buf, wt.LPWSTR)), buf


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def close_handle(handle):
    if getattr(handle, "value", 0):
        nt.NtClose(handle)


def message(payload, type_value=1):
    data = ctypes.create_string_buffer(0x300)
    total = 0x28 + len(payload)
    data[0:2] = len(payload).to_bytes(2, "little")
    data[2:4] = total.to_bytes(2, "little")
    data[4:6] = type_value.to_bytes(2, "little")
    if payload:
        data[0x28:0x28 + len(payload)] = payload
    return data


def make_reply(received, payload=b"pong"):
    reply = ctypes.create_string_buffer(0x300)
    ctypes.memmove(reply, received.raw[:0x28], 0x28)
    reply[4:6] = (2).to_bytes(2, "little")
    reply[0:2] = len(payload).to_bytes(2, "little")
    reply[2:4] = (0x28 + len(payload)).to_bytes(2, "little")
    reply[0x28:0x28 + len(payload)] = payload
    return reply


def connect_pair(index, qos_pointer):
    name = chr(92) + "RPC Control" + chr(92) + "NorthSqosProbe%d_%d" % (os.getpid(), index)
    us, _ubuf = unicode_string(name)
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    create = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
    if create:
        raise RuntimeError(("create", status_hex(create)))
    connect_result = {}

    def connect_thread():
        client = HANDLE()
        max_size = ULONG()
        connect_result["status"] = nt.NtConnectPort(
            ctypes.byref(client), ctypes.pointer(us), qos_pointer, None, None, ctypes.byref(max_size), None, None
        )
        connect_result["client"] = client.value

    connector = threading.Thread(target=connect_thread, daemon=True)
    connector.start()
    time.sleep(0.05)
    connection_request = ctypes.create_string_buffer(0x300)
    listen = nt.NtListenPort(server, connection_request)
    server_comm = HANDLE()
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, connection_request, 1, None, None)
    complete = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
    connector.join(1)
    if listen or accept or complete or connect_result.get("status") != 0 or not server_comm.value:
        raise RuntimeError({"listen": status_hex(listen), "accept": status_hex(accept), "complete": status_hex(complete), "connect": connect_result})
    return server, HANDLE(connect_result["client"]), server_comm


def query_dword_token(token, information_class):
    output = ULONG(0xEEEEEEEE)
    needed = ULONG()
    status = nt.NtQueryInformationToken(token, information_class, ctypes.byref(output), 4, ctypes.byref(needed))
    return {"status": status_hex(status), "value": hex(output.value), "needed": hex(needed.value)}



def validation_case(index, message_kind="valid", handle_kind="server_comm"):
    server, client, server_comm = connect_pair(index, None)
    server_out = Queue()
    client_out = Queue()

    def server_thread():
        received = ctypes.create_string_buffer(0x300)
        result = {}
        result["receive"] = status_hex(nt.NtReplyWaitReceivePort(server_comm, None, None, received))
        result["receive_type"] = int.from_bytes(received.raw[4:6], "little")
        test_message = ctypes.create_string_buffer(0x300)
        ctypes.memmove(test_message, received.raw, 0x300)
        if message_kind.startswith("type"):
            test_message[4:6] = int(message_kind[4:], 0).to_bytes(2, "little")
        elif message_kind == "zero_id":
            test_message[0x18:0x1c] = (0).to_bytes(4, "little")
        elif message_kind == "zero_context":
            test_message[0x20:0x28] = (0).to_bytes(8, "little")
        elif message_kind == "noise_id_context":
            test_message[0x18:0x1c] = (0xdeadbeef).to_bytes(4, "little")
            test_message[0x20:0x28] = (0x1122334455667788).to_bytes(8, "little")
        elif message_kind == "noise_id_only":
            test_message[0x18:0x1c] = (0xdeadbeef).to_bytes(4, "little")
        elif message_kind == "noise_context_only":
            test_message[0x20:0x28] = (0x1122334455667788).to_bytes(8, "little")
        elif message_kind == "zero_both":
            test_message[0x18:0x1c] = (0).to_bytes(4, "little")
            test_message[0x20:0x28] = (0).to_bytes(8, "little")
        elif message_kind == "zero_lengths":
            test_message[0:4] = (0).to_bytes(4, "little")
        elif message_kind == "short_total":
            test_message[2:4] = (0x20).to_bytes(2, "little")
        elif message_kind == "oversize_total":
            test_message[2:4] = (0xffff).to_bytes(2, "little")

        if message_kind == "null":
            message_pointer = None
        elif message_kind == "unmapped":
            message_pointer = ctypes.c_void_p(1)
        elif message_kind == "unmapped_aligned":
            message_pointer = ctypes.c_void_p(0x1000)
        elif message_kind == "unaligned":
            message_pointer = ctypes.c_void_p(ctypes.addressof(test_message) + 1)
        else:
            message_pointer = test_message

        handles = {
            "server_comm": server_comm,
            "connection": server,
            "client_comm": client,
            "invalid": HANDLE(0xdead),
            "pseudo_process": HANDLE(-1),
            "null": HANDLE(),
        }
        port_handle = handles[handle_kind]
        result["impersonate"] = status_hex(nt.NtImpersonateClientOfPort(port_handle, message_pointer))
        if message_kind == "repeat_valid":
            result["impersonate_second"] = status_hex(nt.NtImpersonateClientOfPort(port_handle, message_pointer))
        token = HANDLE()
        result["open_token"] = status_hex(nt.NtOpenThreadToken(HANDLE(-2), 8, 0, ctypes.byref(token)))
        if token.value:
            result["token_type"] = query_dword_token(token, 8)
            result["token_impersonation_level"] = query_dword_token(token, 9)
            close_handle(token)
        result["revert"] = bool(adv.RevertToSelf())
        reply = make_reply(received)
        result["reply"] = status_hex(nt.NtReplyPort(server_comm, reply))
        server_out.put(result)

    def client_thread():
        request = message(b"ping")
        response = ctypes.create_string_buffer(0x300)
        status = nt.NtRequestWaitReplyPort(client, request, response)
        client_out.put({"status": status_hex(status), "type": int.from_bytes(response.raw[4:6], "little")})

    server_worker = threading.Thread(target=server_thread, daemon=True)
    client_worker = threading.Thread(target=client_thread, daemon=True)
    server_worker.start()
    client_worker.start()
    server_worker.join(1)
    client_worker.join(1)
    result = {
        "server": server_out.get_nowait() if not server_out.empty() else {"finished": False},
        "client": client_out.get_nowait() if not client_out.empty() else {"finished": False},
    }
    close_handle(client)
    close_handle(server_comm)
    close_handle(server)
    return result


result = {"probe": "NtImpersonateClientOfPort validation ordering", "pid": os.getpid()}
result["message_kinds"] = {}
for index, kind in enumerate([
    "valid", "null", "unmapped", "type0", "type2", "type3", "type5", "type10",
    "zero_id", "zero_context", "noise_id_context", "noise_id_only", "noise_context_only", "zero_both",
    "zero_lengths", "short_total", "oversize_total", "unaligned", "unmapped_aligned", "repeat_valid",
], start=1):
    result["message_kinds"][kind] = validation_case(index, kind)
result["handle_kinds"] = {}
for index, kind in enumerate(["server_comm", "connection", "client_comm", "invalid", "pseudo_process", "null"], start=100):
    result["handle_kinds"][kind] = validation_case(index, "valid", kind)
result["ordering"] = {
    "invalid_handle_null_message": validation_case(200, "null", "invalid"),
    "connection_handle_null_message": validation_case(201, "null", "connection"),
}

out = "analysis/evidence/NT-LPC-0020-blackbox-impersonation-validation.json"
with open(out, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, sort_keys=True)
print(json.dumps(result, indent=2, sort_keys=True))
print("wrote", out)
