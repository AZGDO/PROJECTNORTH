"""Black-box probe for x64 NtReplyWaitReceivePort blocking/composition behavior.

Uses only observable ntdll behavior. Potentially blocked calls run on daemon
threads and each case uses a fresh port pair where state contamination matters.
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
nt.NtReplyPort.argtypes = [HANDLE, PVOID]
nt.NtReplyPort.restype = NTSTATUS
nt.NtReplyWaitReceivePort.argtypes = [HANDLE, PVOID, PVOID, PVOID]
nt.NtReplyWaitReceivePort.restype = NTSTATUS
nt.NtRequestPort.argtypes = [HANDLE, PVOID]
nt.NtRequestPort.restype = NTSTATUS
nt.NtRequestWaitReplyPort.argtypes = [HANDLE, PVOID, PVOID]
nt.NtRequestWaitReplyPort.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def connect_pair(index):
    name = chr(92) + "RPC Control" + chr(92) + "NorthRwrRxProbe%d_%d" % (os.getpid(), index)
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
    return server, HANDLE(connect_result["client"]), server_comm


def close_pair(server, client, server_comm):
    for handle in [client.value, server_comm.value, server.value]:
        if handle:
            nt.NtClose(HANDLE(handle))


def header_info(buf):
    return {
        "lengths": hex(int.from_bytes(bytes(buf)[:4], "little")),
        "type": int.from_bytes(bytes(buf)[4:6], "little"),
        "payload": bytes(buf)[0x28:0x2C].decode("ascii", "replace"),
        "header": bytes(buf)[:0x28].hex(),
    }


def start_receive(receiver_handle, output, reply=None):
    completions = Queue()

    def receive():
        status = nt.NtReplyWaitReceivePort(receiver_handle, None, reply, output)
        out = {"status": status_hex(status)}
        if output is not None and not isinstance(output, int):
            out.update(header_info(output.raw[:0x80]))
        completions.put(out)

    worker = threading.Thread(target=receive, daemon=True)
    worker.start()
    return worker, completions


def finish_receive(worker, completions, timeout=0.4):
    try:
        out = completions.get(timeout=timeout)
        out["finished"] = True
        return out
    except Empty:
        return {"finished": False}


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


def empty_then_datagram_probe(index):
    server, client, server_comm = connect_pair(index)
    output = ctypes.create_string_buffer(0x300)
    worker, completions = start_receive(server_comm, output)
    time.sleep(0.12)
    blocked_before_send = not completions.qsize()
    send_status = nt.NtRequestPort(client, message(b"ping", 0))
    finished = finish_receive(worker, completions)
    result = {
        "blocked_before_send": blocked_before_send,
        "send": status_hex(send_status),
        "completion": finished,
    }
    close_pair(server, client, server_comm)
    return result


def already_queued_probe(index):
    server, client, server_comm = connect_pair(index)
    send_status = nt.NtRequestPort(client, message(b"ping", 0))
    output = ctypes.create_string_buffer(0x300)
    worker, completions = start_receive(server_comm, output)
    finished = finish_receive(worker, completions)
    result = {"send": status_hex(send_status), "completion": finished}
    close_pair(server, client, server_comm)
    return result


def output_probe(index, output_argument, label):
    server, client, server_comm = connect_pair(index)
    worker, completions = start_receive(server_comm, output_argument)
    time.sleep(0.12)
    early = finish_receive(worker, completions, 0.02)
    result = {"before_send": early}
    if not early.get("finished"):
        send_status = nt.NtRequestPort(client, message(b"ping", 0))
        result["send"] = status_hex(send_status)
        result["after_send"] = finish_receive(worker, completions)
    close_pair(server, client, server_comm)
    return result


def reply_composition_probe(index):
    server, client, server_comm = connect_pair(index)
    sync_request = message(b"sync", 1)
    sync_output = ctypes.create_string_buffer(0x300)
    client_done = Queue()

    def synchronous_client():
        client_done.put(nt.NtRequestWaitReplyPort(client, sync_request, sync_output))

    client_thread = threading.Thread(target=synchronous_client, daemon=True)
    client_thread.start()

    first_output = ctypes.create_string_buffer(0x300)
    first_worker, first_completions = start_receive(server_comm, first_output)
    first = finish_receive(first_worker, first_completions)
    if not first.get("finished") or first.get("status") != "0x0":
        close_pair(server, client, server_comm)
        return {"setup_receive": first}

    reply = make_reply(first["header"], b"pong")
    second_output = ctypes.create_string_buffer(0x300)
    second_worker, second_completions = start_receive(server_comm, second_output, reply)
    time.sleep(0.12)
    blocked_after_reply = not second_completions.qsize()
    datagram_status = nt.NtRequestPort(client, message(b"next", 0))
    second = finish_receive(second_worker, second_completions)
    try:
        client_status = client_done.get(timeout=0.4)
        client_finished = True
    except Empty:
        client_status = 0xFFFFFFFF
        client_finished = False
    result = {
        "setup_receive": first,
        "blocked_after_valid_reply": blocked_after_reply,
        "datagram_send": status_hex(datagram_status),
        "reply_wait_receive_completion": second,
        "synchronous_client_finished": client_finished,
        "synchronous_client_status": status_hex(client_status),
        "synchronous_client_payload": sync_output.raw[0x28:0x2C].decode("ascii", "replace"),
    }
    close_pair(server, client, server_comm)
    return result


def invalid_reply_probe(index, reply_mutator, label):
    server, client, server_comm = connect_pair(index)
    sync_request = message(b"sync", 1)
    sync_output = ctypes.create_string_buffer(0x300)
    client_done = Queue()

    def synchronous_client():
        client_done.put(nt.NtRequestWaitReplyPort(client, sync_request, sync_output))

    threading.Thread(target=synchronous_client, daemon=True).start()
    first_output = ctypes.create_string_buffer(0x300)
    first_worker, first_completions = start_receive(server_comm, first_output)
    first = finish_receive(first_worker, first_completions)
    if not first.get("finished") or first.get("status") != "0x0":
        close_pair(server, client, server_comm)
        return {"setup_receive": first}
    reply = make_reply(first["header"], b"pong")
    reply_mutator(reply)
    second_output = ctypes.create_string_buffer(0x300)
    worker, completions = start_receive(server_comm, second_output, reply)
    immediate = finish_receive(worker, completions, 0.15)
    result = {"setup_receive": first, "completion": immediate}
    close_pair(server, client, server_comm)
    return result



def reply_output_order_probe(index, output_argument, reply_mode):
    server, client, server_comm = connect_pair(index)
    sync_request = message(b"sync", 1)
    sync_output = ctypes.create_string_buffer(0x300)
    client_done = Queue()

    def synchronous_client():
        client_done.put(nt.NtRequestWaitReplyPort(client, sync_request, sync_output))

    threading.Thread(target=synchronous_client, daemon=True).start()
    first_output = ctypes.create_string_buffer(0x300)
    first_worker, first_completions = start_receive(server_comm, first_output)
    first = finish_receive(first_worker, first_completions)
    if not first.get("finished") or first.get("status") != "0x0":
        close_pair(server, client, server_comm)
        return {"setup_receive": first}
    reply = make_reply(first["header"], b"pong")
    if reply_mode == "malformed":
        reply[2:4] = (0x20).to_bytes(2, "little")
    elif reply_mode == "mismatched":
        reply[0x18:0x1C] = (0).to_bytes(4, "little")
        reply[0x20:0x28] = (0).to_bytes(8, "little")
    worker, completions = start_receive(server_comm, output_argument, reply)
    initial = finish_receive(worker, completions, 0.15)
    try:
        initial_client_status = client_done.get(timeout=0.02)
        initial_client_finished = True
    except Empty:
        initial_client_status = None
        initial_client_finished = False
    result = {
        "setup_receive": first,
        "initial_completion": initial,
        "client_finished_before_datagram": initial_client_finished,
        "client_status_before_datagram": status_hex(initial_client_status) if initial_client_status is not None else None,
    }
    if not initial.get("finished"):
        datagram_status = nt.NtRequestPort(client, message(b"next", 0))
        result["datagram_send"] = status_hex(datagram_status)
        result["after_datagram_completion"] = finish_receive(worker, completions)
        try:
            later_client_status = client_done.get(timeout=0.1)
            result["client_finished_after_datagram"] = True
            result["client_status_after_datagram"] = status_hex(later_client_status)
        except Empty:
            result["client_finished_after_datagram"] = False
    close_pair(server, client, server_comm)
    return result

result = {"probe": "NtReplyWaitReceivePort", "pid": os.getpid()}
result["empty_queue_blocks_then_datagram_wakes"] = empty_then_datagram_probe(1)
result["already_queued_datagram"] = already_queued_probe(2)
result["null_output"] = output_probe(3, None, "null")

k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ULONG, ULONG]
k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ULONG]
k32.VirtualFree.restype = wt.BOOL
MEM_RESERVE = 0x2000
MEM_COMMIT = 0x1000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04

result["unaligned_output"] = {}
for index, label, offset in [(4, "four_byte", 0xfd4), (5, "two_byte", 0xfd2)]:
    base = k32.VirtualAlloc(None, 0x2000, MEM_RESERVE, PAGE_READWRITE)
    committed = k32.VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE) if base else None
    if base and committed:
        result["unaligned_output"][label] = output_probe(index, base + offset, label)
        k32.VirtualFree(base, 0, MEM_RELEASE)
    else:
        result["unaligned_output"][label] = {"setup_error": hex(ctypes.GetLastError())}

result["partial_output"] = {}
for index, valid_bytes in [(6, 0x28), (7, 0x20), (8, 0x80)]:
    base = k32.VirtualAlloc(None, 0x2000, MEM_RESERVE, PAGE_READWRITE)
    committed = k32.VirtualAlloc(base, 0x100, MEM_COMMIT, PAGE_READWRITE) if base else None
    if base and committed:
        result["partial_output"][hex(valid_bytes)] = output_probe(index, base + 0x1000 - valid_bytes, hex(valid_bytes))
        k32.VirtualFree(base, 0, MEM_RELEASE)
    else:
        result["partial_output"][hex(valid_bytes)] = {"setup_error": hex(ctypes.GetLastError())}

result["valid_reply_then_wait_receive"] = reply_composition_probe(20)
result["invalid_reply"] = {}
result["invalid_reply"]["total_below_header"] = invalid_reply_probe(
    21,
    lambda reply: reply.__setitem__(slice(2, 4), (0x20).to_bytes(2, "little")),
    "total_below_header",
)
result["invalid_reply"]["request_type"] = invalid_reply_probe(
    22,
    lambda reply: reply.__setitem__(slice(4, 6), (1).to_bytes(2, "little")),
    "request_type",
)

result["reply_output_order"] = {}
result["reply_output_order"]["valid_reply_null_output"] = reply_output_order_probe(30, None, "valid")
result["reply_output_order"]["malformed_reply_null_output"] = reply_output_order_probe(31, None, "malformed")
result["reply_output_order"]["mismatched_reply_valid_output"] = reply_output_order_probe(
    32, ctypes.create_string_buffer(0x300), "mismatched"
)
base = k32.VirtualAlloc(None, 0x2000, MEM_RESERVE, PAGE_READWRITE)
committed = k32.VirtualAlloc(base, 0x100, MEM_COMMIT, PAGE_READWRITE) if base else None
if base and committed:
    result["reply_output_order"]["valid_reply_partial_header_output"] = reply_output_order_probe(
        33, base + 0x1000 - 0x28, "valid"
    )
    k32.VirtualFree(base, 0, MEM_RELEASE)
else:
    result["reply_output_order"]["valid_reply_partial_header_output"] = {"setup_error": hex(ctypes.GetLastError())}

print(json.dumps(result, indent=2))
