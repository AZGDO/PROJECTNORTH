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


nt.NtOpenThreadTokenEx.argtypes = [HANDLE, ULONG, BOOLEAN, ULONG, ctypes.POINTER(HANDLE)]
nt.NtOpenThreadTokenEx.restype = NTSTATUS
nt.NtQueryObject.argtypes = [HANDLE, ULONG, PVOID, ULONG, ctypes.POINTER(ULONG)]
nt.NtQueryObject.restype = NTSTATUS


def query_handle_flags(token):
    output = ctypes.create_string_buffer(16)
    needed = ULONG()
    status = nt.NtQueryObject(token, 4, output, 16, ctypes.byref(needed))
    return {"status": status_hex(status), "flags": hex(int.from_bytes(output.raw[:4], "little")), "needed": hex(needed.value)}


def ex_open(access, attributes, open_as_self=0, output_pointer_valid=True):
    token = HANDLE(0x1234)
    pointer = ctypes.byref(token) if output_pointer_valid else None
    status = nt.NtOpenThreadTokenEx(HANDLE(-2), access, open_as_self, attributes, pointer)
    result = {"status": status_hex(status)}
    if token.value not in (0, 0x1234):
        result["handle"] = hex(token.value)
        result["type"] = query_dword_token(token, 8)
        result["level"] = query_dword_token(token, 9)
        result["object_flags"] = query_handle_flags(token)
        close_handle(token)
    elif token.value != 0x1234:
        result["output_value"] = hex(token.value)
    return result


def impersonation_case(index):
    qos = SECURITY_QUALITY_OF_SERVICE(12, 2, 0, 0)
    server, client, server_comm = connect_pair(index, ctypes.byref(qos))
    server_out = Queue()
    client_out = Queue()

    def server_thread():
        received = ctypes.create_string_buffer(0x300)
        result = {}
        result["receive"] = status_hex(nt.NtReplyWaitReceivePort(server_comm, None, None, received))
        result["impersonate"] = status_hex(nt.NtImpersonateClientOfPort(server_comm, received))
        result["query_attr0"] = ex_open(8, 0)
        result["query_attr1"] = ex_open(8, 1)
        result["query_inherit"] = ex_open(8, 2)
        result["query_protect_close"] = ex_open(8, 0x200)
        result["query_both_valid"] = ex_open(8, 0x202)
        result["query_high"] = ex_open(8, 0x80000000)
        result["zero_access"] = ex_open(0, 0)
        result["generic_read"] = ex_open(0x80000000, 0)
        result["maximum_allowed"] = ex_open(0x02000000, 0)
        result["invalid_low"] = ex_open(0x200, 0)
        result["open_as_self"] = ex_open(8, 0, 1)
        result["open_as_self_two"] = ex_open(8, 0, 2)
        result["null_output_valid_thread"] = ex_open(8, 0, 0, False)
        result["invalid_thread_null_output"] = {"status": status_hex(nt.NtOpenThreadTokenEx(HANDLE(0xDEAD), 8, 0, 0, None))}
        badproc = HANDLE()
        result["pseudo_process"] = {"status": status_hex(nt.NtOpenThreadTokenEx(HANDLE(-1), 8, 0, 0, ctypes.byref(badproc)))}
        close_handle(badproc)
        result["revert"] = bool(adv.RevertToSelf())
        reply = make_reply(received)
        result["reply"] = status_hex(nt.NtReplyPort(server_comm, reply))
        server_out.put(result)

    def client_thread():
        request = message(b"ping")
        response = ctypes.create_string_buffer(0x300)
        client_out.put({"request": status_hex(nt.NtRequestWaitReplyPort(client, request, response))})

    st = threading.Thread(target=server_thread, daemon=True)
    ct = threading.Thread(target=client_thread, daemon=True)
    st.start(); ct.start(); st.join(2); ct.join(2)
    result = {"server": server_out.get(), "client": client_out.get()}
    close_handle(server_comm); close_handle(client); close_handle(server)
    return result


def main():
    output = {"impersonated": impersonation_case(1)}
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-SE-0021-blackbox-open-thread-token-ex.json"
    with open(path, "w") as f:
        json.dump(output, f, indent=2, sort_keys=True)
    print(json.dumps(output, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
