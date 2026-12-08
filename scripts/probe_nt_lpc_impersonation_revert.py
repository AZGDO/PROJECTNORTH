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



nt.NtSetInformationThread.argtypes = [HANDLE, ULONG, PVOID, ULONG]
nt.NtSetInformationThread.restype = NTSTATUS


def query_dword_token(token, information_class):
    output = ULONG(0xEEEEEEEE)
    needed = ULONG()
    status = nt.NtQueryInformationToken(token, information_class, ctypes.byref(output), 4, ctypes.byref(needed))
    return {"status": status_hex(status), "value": hex(output.value), "needed": hex(needed.value)}


def open_current_token(desired_access=8):
    token = HANDLE()
    status = nt.NtOpenThreadToken(HANDLE(-2), desired_access, 0, ctypes.byref(token))
    return status, token


def direct_validation_matrix():
    result = {}
    zero = HANDLE()
    cases = {
        "zero_len8": (HANDLE(-2), 5, ctypes.byref(zero), 8),
        "zero_len4": (HANDLE(-2), 5, ctypes.byref(zero), 4),
        "zero_len0": (HANDLE(-2), 5, ctypes.byref(zero), 0),
        "null_len8": (HANDLE(-2), 5, None, 8),
        "misaligned_len8": (HANDLE(-2), 5, ctypes.c_void_p(ctypes.addressof(zero) + 1), 8),
        "invalid_handle": (HANDLE(0x1234), 5, ctypes.byref(zero), 8),
        "pseudo_process": (HANDLE(-1), 5, ctypes.byref(zero), 8),
        "null_handle": (HANDLE(), 5, ctypes.byref(zero), 8),
        "invalid_handle_null_buffer": (HANDLE(0x1234), 5, None, 8),
    }
    for name, args in cases.items():
        result[name] = status_hex(nt.NtSetInformationThread(*args))
    return result


def impersonation_revert_case(index, mode, desired_access=8):
    qos = SECURITY_QUALITY_OF_SERVICE(12, 2, 1, 0)
    server, client, server_comm = connect_pair(index, ctypes.byref(qos))
    server_out = Queue()
    client_out = Queue()

    def server_thread():
        received = ctypes.create_string_buffer(0x300)
        result = {}
        result["receive"] = status_hex(nt.NtReplyWaitReceivePort(server_comm, None, None, received))
        result["impersonate"] = status_hex(nt.NtImpersonateClientOfPort(server_comm, received))
        before_status, before_token = open_current_token(desired_access)
        result["open_before"] = status_hex(before_status)
        zero = HANDLE()
        token_value = before_token
        if mode == "direct_null8":
            result["operation"] = status_hex(nt.NtSetInformationThread(HANDLE(-2), 5, ctypes.byref(zero), 8))
        elif mode == "direct_null4":
            result["operation"] = status_hex(nt.NtSetInformationThread(HANDLE(-2), 5, ctypes.byref(zero), 4))
        elif mode == "direct_null_twice":
            result["operation"] = status_hex(nt.NtSetInformationThread(HANDLE(-2), 5, ctypes.byref(zero), 8))
            result["operation_repeat"] = status_hex(nt.NtSetInformationThread(HANDLE(-2), 5, ctypes.byref(zero), 8))
        elif mode == "direct_same_token":
            result["operation"] = status_hex(nt.NtSetInformationThread(HANDLE(-2), 5, ctypes.byref(token_value), 8))
        elif mode == "advapi":
            result["operation"] = bool(adv.RevertToSelf())
        after_status, after_token = open_current_token()
        result["open_after"] = status_hex(after_status)
        if after_token.value:
            result["after_token_type"] = query_dword_token(after_token, 8)
            result["after_token_level"] = query_dword_token(after_token, 9)
        close_handle(before_token)
        close_handle(after_token)
        reply = make_reply(received)
        result["reply"] = status_hex(nt.NtReplyPort(server_comm, reply))
        server_out.put(result)

    def client_thread():
        request = message(b"ping")
        response = ctypes.create_string_buffer(0x300)
        status = nt.NtRequestWaitReplyPort(client, request, response)
        client_out.put({"status": status_hex(status)})

    server_worker = threading.Thread(target=server_thread, daemon=True)
    client_worker = threading.Thread(target=client_thread, daemon=True)
    server_worker.start(); client_worker.start()
    server_worker.join(1); client_worker.join(1)
    result = {"server": server_out.get_nowait() if not server_out.empty() else {"finished": False}, "client": client_out.get_nowait() if not client_out.empty() else {"finished": False}}
    close_handle(client); close_handle(server_comm); close_handle(server)
    return result


result = {"probe": "thread impersonation token clear semantics", "pid": os.getpid()}
result["direct_validation"] = direct_validation_matrix()
result["revert_cases"] = {}
for index, mode in enumerate(["direct_null8", "direct_null4", "direct_null_twice", "direct_same_token", "advapi"], start=1):
    result["revert_cases"][mode] = impersonation_revert_case(index, mode)

result["same_token_access_matrix"] = {}
for index, access in enumerate([0, 1, 2, 4, 8, 0xf, 0x2000000, 0x200001f], start=20):
    result["same_token_access_matrix"][hex(access)] = impersonation_revert_case(index, "direct_same_token", access)

out = "analysis/evidence/NT-LPC-0022-blackbox-impersonation-revert.json"
with open(out, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, sort_keys=True)
print(json.dumps(result, indent=2, sort_keys=True))
print("wrote", out)
