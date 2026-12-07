"""Black-box probe for x64 NtRequestWaitReplyPort synchronous behavior.

Uses only observable ntdll behavior. Each round-trip probe uses a fresh port
pair so a blocked daemon thread cannot contaminate later observations.
"""

import ctypes
import json
import os
import threading
import time
from queue import Queue, Empty
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
k32 = ctypes.windll.kernel32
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


def message(payload, type_value=1, total_override=None, data_override=None, message_id=0, opaque=0):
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
nt.NtReplyPort.argtypes = [HANDLE, PVOID]
nt.NtReplyPort.restype = NTSTATUS
nt.NtReplyWaitReceivePort.argtypes = [HANDLE, PVOID, PVOID, PVOID]
nt.NtReplyWaitReceivePort.restype = NTSTATUS
nt.NtRequestWaitReplyPort.argtypes = [HANDLE, PVOID, PVOID]
nt.NtRequestWaitReplyPort.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def connect_pair(index):
    name = chr(92) + "RPC Control" + chr(92) + "NorthRwrProbe%d_%d" % (os.getpid(), index)
    us, _ubuf = unicode_string(name)
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    create = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
    if create:
        raise RuntimeError(("create", hex(create)))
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
    time.sleep(0.05)
    connection_request = ctypes.create_string_buffer(0x300)
    listen = nt.NtListenPort(server, connection_request)
    server_comm = HANDLE()
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, connection_request, 1, None, None)
    complete = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
    connector.join(1)
    if listen or accept or complete or connect_result.get("status") != 0 or not server_comm.value:
        raise RuntimeError({"listen": hex(listen), "accept": hex(accept), "complete": hex(complete), "connect": connect_result})
    return server, HANDLE(connect_result["client"]), server_comm, connect_result.get("max_size")


def close_pair(server, client, server_comm):
    for handle in [client.value, server_comm.value, server.value]:
        if handle:
            nt.NtClose(HANDLE(handle))


def header_info(buf):
    return {
        "lengths": hex(int.from_bytes(buf.raw[:4], "little")),
        "type": int.from_bytes(buf.raw[4:6], "little"),
        "payload": buf.raw[0x28:0x2C].decode("ascii", "replace"),
        "header": buf.raw[:0x28].hex(),
    }


def receive_once(receiver_handle, timeout=0.2):
    completions = Queue()

    def receive():
        received = ctypes.create_string_buffer(0x300)
        status = nt.NtReplyWaitReceivePort(receiver_handle, None, None, received)
        out = {"status": status}
        out.update(header_info(received))
        completions.put(out)

    worker = threading.Thread(target=receive, daemon=True)
    worker.start()
    try:
        out = completions.get(timeout=timeout)
    except Empty:
        return {"finished": False}
    out["finished"] = True
    out["status"] = status_hex(out["status"])
    return out


def receive_request(receiver_handle, timeout=0.35):
    deadline = time.perf_counter() + timeout
    auxiliary = []
    while time.perf_counter() < deadline:
        received = receive_once(receiver_handle, max(0.05, deadline - time.perf_counter()))
        if not received.get("finished"):
            break
        if received.get("type") == 1:
            return received, auxiliary
        auxiliary.append(received)
    return {"finished": False}, auxiliary


def make_reply(received_header_hex, payload):
    reply = ctypes.create_string_buffer(0x300)
    ctypes.memmove(reply, bytes.fromhex(received_header_hex), 0x28)
    reply[4:6] = (2).to_bytes(2, "little")
    total = 0x28 + len(payload)
    reply[0:2] = len(payload).to_bytes(2, "little")
    reply[2:4] = total.to_bytes(2, "little")
    if payload:
        reply[0x28:0x28 + len(payload)] = payload
    return reply


def roundtrip_probe(index, request, payload=b"pong", server_delay=0.12, null_output=False, output_pointer=None):
    server, client, server_comm, max_size = connect_pair(index)
    reply_buffer = ctypes.create_string_buffer(b"\xcc" * 0x300, 0x300)
    initial_request = bytes(request[:0x40])
    client_out = {}
    start = time.perf_counter()

    def caller():
        output_argument = None if null_output else (output_pointer if output_pointer is not None else reply_buffer)
        client_out["status"] = nt.NtRequestWaitReplyPort(client, request, output_argument)
        client_out["elapsed"] = time.perf_counter() - start
        client_out["reply"] = header_info(reply_buffer)

    caller_thread = threading.Thread(target=caller, daemon=True)
    caller_thread.start()
    received, auxiliary_receives = receive_request(server_comm, 0.35)
    reply_status = None
    if received.get("finished") and received.get("status") == "0x0":
        time.sleep(server_delay)
        reply = make_reply(received["header"], payload)
        reply_status = status_hex(nt.NtReplyPort(server_comm, reply))
    caller_thread.join(0.5)
    client_out["finished"] = "status" in client_out
    if "status" in client_out:
        client_out["status"] = status_hex(client_out["status"])
    result = {
        "connect_maximum_message_size": hex(max_size or 0),
        "client": client_out,
        "server_receive": received,
        "auxiliary_receives": auxiliary_receives,
        "server_reply": reply_status,
        "request_buffer_changed": bytes(request[:0x40]) != initial_request,
    }
    close_pair(server, client, server_comm)
    return result


result = {"probe": "NtRequestWaitReplyPort", "pid": os.getpid()}

# Valid LPC_REQUEST round trips. The base case uses zero caller correlation;
# noise cases establish whether caller-owned correlation input is rewritten or
# rejected before waiting.
base_request = message(b"ping", 1)
result["type_one_roundtrip"] = roundtrip_probe(1, base_request, server_delay=0.12)
result["type_one_input_header"] = bytes(base_request[:0x28]).hex()
result["correlation_noise"] = {}
for index, (label, noise_id, noise_opaque) in enumerate([
    ("message_id_only", 0x11111111, 0),
    ("opaque_only", 0, 0x2222222222222222),
    ("both", 0x11111111, 0x2222222222222222),
], start=40):
    noise_request = message(b"ping", 1, message_id=noise_id, opaque=noise_opaque)
    result["correlation_noise"][label] = roundtrip_probe(index, noise_request, server_delay=0)
    result["correlation_noise"][label]["input_header"] = bytes(noise_request[:0x28]).hex()

high_dword_request = message(b"ping", 1)
high_dword_request[0x1C:0x20] = (0x11111111).to_bytes(4, "little")
result["correlation_noise"]["high_dword_only"] = roundtrip_probe(50, high_dword_request, server_delay=0)
result["correlation_noise"]["high_dword_only"]["input_header"] = bytes(high_dword_request[:0x28]).hex()

client_noise_request = message(b"ping", 1)
client_noise_request[0x08:0x18] = bytes([0xaa]) * 0x10
result["correlation_noise"]["client_identity_only"] = roundtrip_probe(51, client_noise_request, server_delay=0)
result["correlation_noise"]["client_identity_only"]["input_header"] = bytes(client_noise_request[:0x28]).hex()

# Type matrix on fresh pairs. If a type is accepted, the server answers with a
# correctly correlated type-two reply so the synchronous caller can complete.
result["type_matrix"] = {}
for index, type_value in enumerate([0, 1, 2, 3, 4, 10, 11, 0xFFFF], start=2):
    probe = message(b"ping", type_value)
    result["type_matrix"][str(type_value)] = roundtrip_probe(index, probe, server_delay=0)

# Malformed envelopes should fail before blocking. Use fresh pairs and do not
# serve a reply; completion itself distinguishes validation from blocking.
result["malformed"] = {}
for index, (label, malformed_request) in enumerate([
    ("total_below_header", message(b"ping", 1, total_override=0x20)),
    ("data_exceeds_total", message(b"ping", 1, data_override=9)),
], start=20):
    server, client, server_comm, _max_size = connect_pair(index)
    reply_buffer = ctypes.create_string_buffer(0x300)
    out = {}

    def caller():
        out["status"] = nt.NtRequestWaitReplyPort(client, malformed_request, reply_buffer)

    worker = threading.Thread(target=caller, daemon=True)
    worker.start()
    worker.join(0.15)
    out["finished"] = "status" in out
    if "status" in out:
        out["status"] = status_hex(out["status"])
    result["malformed"][label] = out
    close_pair(server, client, server_comm)

# Zero-length LPC_REQUEST round trip.
result["zero_length_roundtrip"] = roundtrip_probe(30, message(b"", 1), payload=b"", server_delay=0)

# A null output pointer probes whether output validation happens before the
# synchronous wait can consume a correctly correlated server reply.
result["null_output_roundtrip"] = roundtrip_probe(31, message(b"ping", 1), server_delay=0, null_output=True)
result["null_output_plus_message_id"] = roundtrip_probe(
    32, message(b"ping", 1, message_id=0x11111111), server_delay=0, null_output=True
)
result["null_output_plus_malformed"] = roundtrip_probe(
    33, message(b"ping", 1, total_override=0x20), server_delay=0, null_output=True
)

# Partially committed output pages distinguish entry-time full-buffer probing
# from completion-time write faults. Each output pointer leaves exactly the
# labeled number of writable bytes before the first uncommitted page.
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ULONG, ULONG]
k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ULONG]
k32.VirtualFree.restype = wt.BOOL
MEM_RESERVE = 0x2000
MEM_COMMIT = 0x1000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
result["partial_output"] = {}
for index, valid_bytes in [(34, 0x80), (35, 0x27), (36, 0x28), (37, 0x20)]:
    base = k32.VirtualAlloc(None, 0x2000, MEM_RESERVE, PAGE_READWRITE)
    committed = k32.VirtualAlloc(base, 0x100, MEM_COMMIT, PAGE_READWRITE) if base else None
    if not base or not committed:
        result["partial_output"][hex(valid_bytes)] = {"setup_error": hex(ctypes.GetLastError())}
        continue
    output_pointer = base + 0x1000 - valid_bytes
    result["partial_output"][hex(valid_bytes)] = roundtrip_probe(
        index, message(b"ping", 1), server_delay=0, output_pointer=output_pointer
    )
    k32.VirtualFree(base, 0, MEM_RELEASE)

# A four-byte-aligned but not eight-byte-aligned output pointer isolates the
# PORT_MESSAGE output alignment rule; exactly the 0x2c round-trip bytes remain
# writable before the uncommitted page.
base = k32.VirtualAlloc(None, 0x2000, MEM_RESERVE, PAGE_READWRITE)
committed = k32.VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE) if base else None
if base and committed:
    result["unaligned4_output"] = roundtrip_probe(
        38, message(b"ping", 1), server_delay=0, output_pointer=base + 0xfd4
    )
    k32.VirtualFree(base, 0, MEM_RELEASE)
else:
    result["unaligned4_output"] = {"setup_error": hex(ctypes.GetLastError())}

# Two-byte alignment is tested with 0x2e writable bytes, enough for the reply.
base = k32.VirtualAlloc(None, 0x2000, MEM_RESERVE, PAGE_READWRITE)
committed = k32.VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE) if base else None
if base and committed:
    result["unaligned2_output"] = roundtrip_probe(
        39, message(b"ping", 1), server_delay=0, output_pointer=base + 0xfd2
    )
    k32.VirtualFree(base, 0, MEM_RELEASE)
else:
    result["unaligned2_output"] = {"setup_error": hex(ctypes.GetLastError())}

print(json.dumps(result, indent=2))
