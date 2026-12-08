import ctypes
import json
import os
import threading
import time
from queue import Queue

prefix = open("scripts/probe_nt_lpc_connection_wait.py", encoding="utf8").read().split("\nresult = {", 1)[0]
exec(compile(prefix, "probe_nt_lpc_connection_wait.py", "exec"))

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.GetCurrentThreadId.restype = ctypes.c_ulong


def tid():
    return kernel32.GetCurrentThreadId()


def parse_header(raw):
    return {
        "type": int.from_bytes(raw[4:6], "little"),
        "process": int.from_bytes(raw[8:16], "little"),
        "thread": int.from_bytes(raw[16:24], "little"),
        "message_id": int.from_bytes(raw[0x18:0x1C], "little"),
        "opaque": int.from_bytes(raw[0x20:0x28], "little"),
        "header": raw[:0x28].hex(),
    }


def identity_probe(index):
    server, client, server_comm = connect_pair(index)
    result = {"pid": os.getpid(), "main_tid": tid()}

    # Client-to-server datagram: the sending thread identity is known exactly.
    datagram_output = ctypes.create_string_buffer(0x300)
    send_done = Queue()

    def send_client_datagram():
        send_done.put({"tid": tid(), "status": status_hex(nt.NtRequestPort(client, message(b"ids", 0)))})

    threading.Thread(target=send_client_datagram, daemon=True).start()
    receive_status = nt.NtReplyWaitReceivePort(server_comm, None, None, datagram_output)
    client_sender = send_done.get(timeout=1)
    result["client_to_server_datagram"] = {
        "sender": client_sender,
        "receive": status_hex(receive_status),
        "message": parse_header(bytes(datagram_output)),
    }

    # Server-to-client datagram in the opposite direction.
    reverse_output = ctypes.create_string_buffer(0x300)
    reverse_done = Queue()

    def receive_client_datagram():
        status = nt.NtReplyWaitReceivePort(client, None, None, reverse_output)
        reverse_done.put({"tid": tid(), "status": status_hex(status)})

    threading.Thread(target=receive_client_datagram, daemon=True).start()
    time.sleep(0.1)
    reverse_send = {"tid": tid(), "status": status_hex(nt.NtRequestPort(server_comm, message(b"rev", 0)))}
    reverse_receiver = reverse_done.get(timeout=1)
    result["server_to_client_datagram"] = {
        "sender": reverse_send,
        "receiver": reverse_receiver,
        "message": parse_header(bytes(reverse_output)),
    }

    # Synchronous request/reply: compare request identity with the client
    # sender and reply identity with the server reply thread.
    sync_request = message(b"sync", 1)
    sync_output = ctypes.create_string_buffer(0x300)
    sync_done = Queue()

    def synchronous_client():
        status = nt.NtRequestWaitReplyPort(client, sync_request, sync_output)
        sync_done.put({"tid": tid(), "status": status_hex(status), "reply": parse_header(bytes(sync_output))})

    threading.Thread(target=synchronous_client, daemon=True).start()
    request_output = ctypes.create_string_buffer(0x300)
    request_receive_status = nt.NtReplyWaitReceivePort(server_comm, None, None, request_output)
    request_header = bytes(request_output)
    reply_tid = tid()
    reply = make_reply(request_header.hex(), b"pong")
    reply_status = nt.NtReplyPort(server_comm, reply)
    sync_completion = sync_done.get(timeout=1)
    result["synchronous_request_reply"] = {
        "request_receive": status_hex(request_receive_status),
        "request": parse_header(request_header),
        "client_sender_tid": sync_completion["tid"],
        "reply_sender_tid": reply_tid,
        "reply_send": status_hex(reply_status),
        "client_completion": sync_completion,
    }

    close_pair(server, client, server_comm)
    return result


result = {"probe": "LPC sender client identity mapping", "pid": os.getpid(), "main_tid": tid(), "cases": [identity_probe(1), identity_probe(2)]}
print(json.dumps(result, indent=2))
