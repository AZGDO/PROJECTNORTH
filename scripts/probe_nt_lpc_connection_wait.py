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
# Connection-wait probe helpers. create_port/start_connect are independent of
# the accepted-pair helper above so empty listen behavior can be observed.
def create_port(index):
    name = chr(92) + "RPC Control" + chr(92) + "NorthLpcWaitProbe%d_%d" % (os.getpid(), index)
    us, _buf = unicode_string(name)
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    status = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
    if status:
        raise RuntimeError(("create", hex(status)))
    return server, us


def start_connect(us):
    done = Queue()

    def connect():
        client = HANDLE()
        max_size = ULONG()
        status = nt.NtConnectPort(
            ctypes.byref(client), ctypes.pointer(us), None, None, None, ctypes.byref(max_size), None, None
        )
        done.put({"status": status_hex(status), "client": client.value, "max_size": max_size.value})

    worker = threading.Thread(target=connect, daemon=True)
    worker.start()
    return worker, done


def finish_queue(done, timeout=0.45):
    try:
        out = done.get(timeout=timeout)
        out["finished"] = True
        return out
    except Empty:
        return {"finished": False}


def accept_complete(server, request, connect_done):
    server_comm = HANDLE()
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, request, 1, None, None)
    complete = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
    connect_completion = finish_queue(connect_done)
    client = connect_completion.get("client")
    return {
        "accept": status_hex(accept),
        "complete": status_hex(complete),
        "connect_completion": connect_completion,
    }, HANDLE(client), server_comm


def close_handles(*handles):
    for handle in handles:
        value = handle.value if isinstance(handle, HANDLE) else handle
        if value:
            nt.NtClose(HANDLE(value))


def listen_empty_then_connect_probe(index):
    server, us = create_port(index)
    output = ctypes.create_string_buffer(0x300)
    done = Queue()

    def listen():
        done.put({"status": status_hex(nt.NtListenPort(server, output)), **header_info(output)})

    threading.Thread(target=listen, daemon=True).start()
    time.sleep(0.15)
    blocked_before_connect = done.empty()
    _connect_worker, connect_done = start_connect(us)
    completion = finish_queue(done)
    result = {"blocked_before_connect": blocked_before_connect, "completion": completion}
    if completion.get("finished") and completion.get("status") == "0x0":
        accepted, client, server_comm = accept_complete(server, output, connect_done)
        result["accepted"] = accepted
        close_handles(client, server_comm)
    close_handles(server)
    return result


def reply_wait_connection_request_probe(index):
    server, us = create_port(index)
    output = ctypes.create_string_buffer(0x300)
    done = Queue()

    def receive():
        done.put({"status": status_hex(nt.NtReplyWaitReceivePort(server, None, None, output)), **header_info(output)})

    threading.Thread(target=receive, daemon=True).start()
    time.sleep(0.15)
    blocked_before_connect = done.empty()
    _connect_worker, connect_done = start_connect(us)
    completion = finish_queue(done)
    result = {"blocked_before_connect": blocked_before_connect, "completion": completion}
    if completion.get("finished") and completion.get("status") == "0x0":
        accepted, client, server_comm = accept_complete(server, output, connect_done)
        result["accepted"] = accepted
        close_handles(client, server_comm)
    else:
        listen_output = ctypes.create_string_buffer(0x300)
        listen = nt.NtListenPort(server, listen_output)
        result["cleanup_listen"] = status_hex(listen)
        if listen == 0:
            accepted, client, server_comm = accept_complete(server, listen_output, connect_done)
            result["cleanup_accepted"] = accepted
            close_handles(client, server_comm)
    close_handles(server)
    return result


def repeated_connection_receive_probe(index):
    server, us = create_port(index)
    _connect_worker, connect_done = start_connect(us)
    time.sleep(0.12)
    first_output = ctypes.create_string_buffer(0x300)
    first_status = nt.NtReplyWaitReceivePort(server, None, None, first_output)
    first = {"status": status_hex(first_status), **header_info(first_output)}
    second_output = ctypes.create_string_buffer(0x300)
    done = Queue()

    def second_receive():
        done.put({"status": status_hex(nt.NtReplyWaitReceivePort(server, None, None, second_output)), **header_info(second_output)})

    threading.Thread(target=second_receive, daemon=True).start()
    second = finish_queue(done, 0.25)
    listen_output = ctypes.create_string_buffer(0x300)
    listen_done = Queue()

    def listen():
        listen_done.put({"status": status_hex(nt.NtListenPort(server, listen_output)), **header_info(listen_output)})

    threading.Thread(target=listen, daemon=True).start()
    listened = finish_queue(listen_done, 0.25)
    result = {
        "first": first,
        "second": second,
        "same_header": first.get("header") == second.get("header"),
        "listen_after_receives": listened,
    }
    accepted, client, server_comm = accept_complete(server, first_output, connect_done)
    result["accepted"] = accepted
    close_handles(client, server_comm, server)
    return result


def close_wakeup_probe(index, kind):
    cleanup = []
    if kind == "listen":
        server, _us = create_port(index)
        wait_handle = server
        closer = server
        output = ctypes.create_string_buffer(0x300)
        done = Queue()

        def wait():
            done.put({"status": status_hex(nt.NtListenPort(wait_handle, output))})

    else:
        server, client, server_comm = connect_pair(index + 100)
        wait_handle = server_comm
        closer = server_comm
        cleanup = [server, client]
        output = ctypes.create_string_buffer(0x300)
        done = Queue()

        def wait():
            done.put({"status": status_hex(nt.NtReplyWaitReceivePort(wait_handle, None, None, output))})

    threading.Thread(target=wait, daemon=True).start()
    time.sleep(0.15)
    blocked_before_close = done.empty()
    close_status = nt.NtClose(closer)
    completion = finish_queue(done)
    close_handles(*cleanup)
    return {
        "blocked_before_close": blocked_before_close,
        "close": status_hex(close_status),
        "completion": completion,
    }


def typed_reply(received_header_hex, payload, type_value):
    reply = make_reply(received_header_hex, payload)
    reply[4:6] = type_value.to_bytes(2, "little")
    return reply


def close_receive_then_client_activity_probe(index, close_server_first):
    server, client, server_comm = connect_pair(index + 300)
    output = ctypes.create_string_buffer(0x300)
    done = Queue()

    def receive():
        done.put({"status": status_hex(nt.NtReplyWaitReceivePort(server_comm, None, None, output)), **header_info(output)})

    threading.Thread(target=receive, daemon=True).start()
    time.sleep(0.15)
    blocked_before_close = done.empty()
    if close_server_first:
        close_status = nt.NtClose(server_comm)
        after_close = finish_queue(done, 0.2)
        send_status = nt.NtRequestPort(client, message(b"ping", 0))
        completion = finish_queue(done)
        close_handles(server, client)
        return {
            "case": "close_server_endpoint_then_client_datagram",
            "blocked_before_close": blocked_before_close,
            "close": status_hex(close_status),
            "after_close_before_send": after_close,
            "send": status_hex(send_status),
            "completion": completion,
        }
    close_status = nt.NtClose(client)
    completion = finish_queue(done)
    close_handles(server, server_comm)
    return {
        "case": "close_client_endpoint",
        "blocked_before_close": blocked_before_close,
        "close": status_hex(close_status),
        "completion": completion,
    }


def standalone_reply_no_request_probe(index, type_value):
    server, client, server_comm = connect_pair(index + 400)
    reply = message(b"free", type_value, message_id=0x1234 + type_value, opaque=0x5678)
    send_status = nt.NtReplyPort(server_comm, reply)
    output = ctypes.create_string_buffer(0x300)
    done = Queue()

    def receive():
        done.put({"status": status_hex(nt.NtReplyWaitReceivePort(client, None, None, output)), **header_info(output)})

    threading.Thread(target=receive, daemon=True).start()
    completion = finish_queue(done, 0.25)
    close_handles(server, client, server_comm)
    return {"send": status_hex(send_status), "client_receive": completion}


def optional_reply_type_probe(index, type_value):
    server, client, server_comm = connect_pair(index + 200)
    sync_request = message(b"sync", 1)
    sync_output = ctypes.create_string_buffer(0x300)
    client_done = Queue()

    def synchronous_client():
        status = nt.NtRequestWaitReplyPort(client, sync_request, sync_output)
        raw = bytes(sync_output)[:0x40]
        client_done.put({
            "status": status_hex(status),
            "output_type": int.from_bytes(raw[4:6], "little"),
            "output_payload": raw[0x28:0x2C].decode("ascii", "replace"),
            "output_header": raw[:0x28].hex(),
        })

    threading.Thread(target=synchronous_client, daemon=True).start()
    first_output = ctypes.create_string_buffer(0x300)
    first_worker, first_completions = start_receive(server_comm, first_output)
    first = finish_receive(first_worker, first_completions)
    if not first.get("finished") or first.get("status") != "0x0":
        close_pair(server, client, server_comm)
        return {"setup_receive": first}
    reply = typed_reply(first["header"], b"pong", type_value)
    second_output = ctypes.create_string_buffer(0x300)
    second_worker, second_completions = start_receive(server_comm, second_output, reply)
    time.sleep(0.15)
    receive_initial = finish_receive(second_worker, second_completions, 0.01)
    client_initial = finish_queue(client_done, 0.01)
    result = {
        "setup_receive": first,
        "receive_initial": receive_initial,
        "client_initial": client_initial,
    }
    if not receive_initial.get("finished"):
        result["datagram_send"] = status_hex(nt.NtRequestPort(client, message(b"next", 0)))
        result["receive_after_datagram"] = finish_receive(second_worker, second_completions)
    if not client_initial.get("finished"):
        result["client_later"] = finish_queue(client_done, 0.1)
    close_pair(server, client, server_comm)
    return result


result = {"probe": "NtListenPort/NtReplyWaitReceivePort connection waits", "pid": os.getpid()}
result["listen_empty_blocks_then_connect_wakes"] = listen_empty_then_connect_probe(1)
result["reply_wait_receive_on_connection_port"] = reply_wait_connection_request_probe(2)
result["connection_request_repeated_without_accept"] = repeated_connection_receive_probe(7)
result["close_wakeup"] = {
    "listen": close_wakeup_probe(3, "listen"),
    "reply_wait_receive": close_wakeup_probe(4, "reply_wait_receive"),
}
result["close_wakeup"]["reply_wait_receive_server_close_then_datagram"] = close_receive_then_client_activity_probe(5, True)
result["close_wakeup"]["reply_wait_receive_client_close"] = close_receive_then_client_activity_probe(6, False)
result["standalone_reply_no_request_type"] = {}
for index, type_value in [(30, 0), (31, 1), (32, 2), (33, 3), (34, 10)]:
    result["standalone_reply_no_request_type"][str(type_value)] = standalone_reply_no_request_probe(index, type_value)
result["optional_reply_type"] = {}
for index, type_value in [(20, 0), (21, 1), (22, 2), (23, 3), (24, 10)]:
    result["optional_reply_type"][str(type_value)] = optional_reply_type_probe(index, type_value)
print(json.dumps(result, indent=2))
