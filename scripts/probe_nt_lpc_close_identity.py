import ctypes
import json
import os
import threading
import time
from queue import Empty, Queue

# Reuse only ctypes declarations and behavior-neutral helpers from the existing probe.
prefix = open("scripts/probe_nt_lpc_connection_wait.py", encoding="utf8").read().split("\nresult = {", 1)[0]
exec(compile(prefix, "probe_nt_lpc_connection_wait.py", "exec"))

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.GetCurrentThreadId.restype = ctypes.c_ulong


def current_tid():
    return kernel32.GetCurrentThreadId()


def read_u32(raw, offset):
    return int.from_bytes(raw[offset:offset + 4], "little")


def read_u64(raw, offset):
    return int.from_bytes(raw[offset:offset + 8], "little")


def close_identity_case(index, close_in_worker):
    server, us = create_port(index)
    connect_done = Queue()

    def connect():
        client = HANDLE()
        max_size = ULONG()
        status = nt.NtConnectPort(
            ctypes.byref(client), ctypes.pointer(us), None, None, None,
            ctypes.byref(max_size), None, None,
        )
        connect_done.put({
            "tid": current_tid(),
            "status": status_hex(status),
            "client": client.value,
            "max_size": max_size.value,
        })

    connector = threading.Thread(target=connect, daemon=True)
    connector.start()
    request = ctypes.create_string_buffer(0x300)
    listen = nt.NtListenPort(server, request)
    server_comm = HANDLE()
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, request, 1, None, None)
    complete = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
    connect_completion = connect_done.get(timeout=1)
    request_raw = bytes(request)

    output = ctypes.create_string_buffer(0x300)
    receive_done = Queue()

    def receive():
        receive_done.put({
            "tid": current_tid(),
            "status": status_hex(nt.NtReplyWaitReceivePort(server_comm, None, None, output)),
        })

    receiver = threading.Thread(target=receive, daemon=True)
    receiver.start()
    time.sleep(0.15)
    blocked_before_close = receive_done.empty()
    close_done = Queue()

    def close_client():
        close_done.put({
            "tid": current_tid(),
            "status": status_hex(nt.NtClose(HANDLE(connect_completion["client"]))),
        })

    if close_in_worker:
        closer = threading.Thread(target=close_client, daemon=True)
        closer.start()
    else:
        close_client()
    close_completion = close_done.get(timeout=1)
    receive_completion = receive_done.get(timeout=1)
    raw = bytes(output)
    result = {
        "close_in_worker": close_in_worker,
        "main_tid": current_tid(),
        "connect_thread": connect_completion,
        "close_thread": close_completion,
        "receiver_tid": receive_completion["tid"],
        "blocked_before_close": blocked_before_close,
        "handshake": {"listen": status_hex(listen), "accept": status_hex(accept), "complete": status_hex(complete)},
        "request": {
            "process": read_u64(request_raw, 8),
            "thread": read_u64(request_raw, 0x10),
            "field18": read_u32(request_raw, 0x18),
            "opaque": read_u64(request_raw, 0x20),
        },
        "close_notification": {
            "status": receive_completion["status"],
            "lengths": raw[:4].hex(),
            "type": read_u32(raw, 4) & 0xFFFF,
            "process": read_u64(raw, 8),
            "thread": read_u64(raw, 0x10),
            "field18": read_u32(raw, 0x18),
            "opaque": read_u64(raw, 0x20),
            "payload": read_u64(raw, 0x28),
        },
    }
    close_handles(server_comm, server)
    return result


result = {
    "probe": "NtAlpc type-five close notification identity fields",
    "pid": os.getpid(),
    "main_tid": current_tid(),
    "cases": [],
}
for index in range(4):
    result["cases"].append(close_identity_case(index, index % 2 == 1))
print(json.dumps(result, indent=2))
