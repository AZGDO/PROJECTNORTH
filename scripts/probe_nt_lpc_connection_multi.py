"""Black-box probes for multi-client/multi-listener LPC connection behavior.

Uses only externally visible ntdll behavior. Potentially blocking calls run on
daemon threads and every case uses a fresh named connection port.
"""

import ctypes
import json
import os
import threading
import time
from queue import Queue

HELPER_PATH = os.path.join(os.path.dirname(__file__), "probe_nt_lpc_connection_wait.py")
_helper_source = open(HELPER_PATH, encoding="utf8").read().split("\nresult = {", 1)[0]
exec(compile(_helper_source, HELPER_PATH, "exec"), globals())


def create_server(index):
    name = chr(92) + "RPC Control" + chr(92) + "NorthLpcMultiProbe%d_%d" % (os.getpid(), index)
    us, ubuf = unicode_string(name)
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    create = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
    if create:
        raise RuntimeError(("create", hex(create)))
    return server, us, ubuf


def start_connect(us):
    done = Queue()

    def connect():
        client = HANDLE()
        max_size = ULONG()
        status = nt.NtConnectPort(
            ctypes.byref(client), ctypes.pointer(us), None, None, None,
            ctypes.byref(max_size), None, None,
        )
        done.put({
            "status": status_hex(status),
            "client": client.value,
            "max_size": max_size.value,
        })

    thread = threading.Thread(target=connect, daemon=True)
    thread.start()
    return done


def start_listen(server):
    done = Queue()

    def listen():
        output = ctypes.create_string_buffer(0x300)
        status = nt.NtListenPort(server, output)
        raw = bytes(output)
        done.put({
            "status": status_hex(status),
            "type": int.from_bytes(raw[4:6], "little"),
            "lengths": raw[:4].hex(),
            "header": raw[:0x28].hex(),
            "request_hex": raw.hex(),
        })

    thread = threading.Thread(target=listen, daemon=True)
    thread.start()
    return done


def finish(queue, timeout=0.75):
    try:
        result = queue.get(timeout=timeout)
        result["finished"] = True
        return result
    except Exception:
        return {"finished": False}


def accept_request(request_hex):
    request = ctypes.create_string_buffer(bytes.fromhex(request_hex), 0x300)
    server_comm = HANDLE()
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, request, 1, None, None)
    complete = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
    return {
        "accept": status_hex(accept),
        "complete": status_hex(complete),
        "server_comm": server_comm.value,
    }


def multi_pending_fifo_probe(index):
    server, us, ubuf = create_server(index)
    first_connect = start_connect(us)
    time.sleep(0.15)
    second_connect = start_connect(us)
    time.sleep(0.15)
    first_listen = start_listen(server)
    first = finish(first_listen)
    result = {"first_listen": first}
    if first.get("finished") and first.get("status") == "0x0":
        result["first_accept"] = accept_request(first["request_hex"])
        time.sleep(0.15)
        first_connect_completion = finish(first_connect, 0.01)
        second_connect_completion = finish(second_connect, 0.01)
        result["after_first_accept"] = {
            "first_connect": first_connect_completion,
            "second_connect": second_connect_completion,
        }
        result["fifo_first_client_first"] = (
            first_connect_completion.get("finished") is True
            and second_connect_completion.get("finished") is not True
        )
        second_listen = start_listen(server)
        second = finish(second_listen)
        result["second_listen"] = second
        if second.get("finished") and second.get("status") == "0x0":
            result["second_accept"] = accept_request(second["request_hex"])
            time.sleep(0.15)
            result["remaining_connect_completions"] = {
                "first_connect": finish(first_connect, 0.01),
                "second_connect": finish(second_connect, 0.01),
            }
    close_handles(server)
    return result


def simultaneous_listeners_probe(index):
    server, us, ubuf = create_server(index)
    listen_a = start_listen(server)
    listen_b = start_listen(server)
    time.sleep(0.2)
    initially_blocked = {"a": listen_a.empty(), "b": listen_b.empty()}
    first_connect = start_connect(us)
    first_a = finish(listen_a, 0.25)
    first_b = finish(listen_b, 0.01)
    first_finished = [
        label
        for label, item in (("a", first_a), ("b", first_b))
        if item.get("finished") and item.get("status") == "0x0"
    ]
    result = {
        "initially_blocked": initially_blocked,
        "after_first_connect": {"a": first_a, "b": first_b},
        "first_finished_listeners": first_finished,
    }
    result["exactly_one_first_listener"] = len(first_finished) == 1
    if first_finished:
        first_item = first_a if first_finished[0] == "a" else first_b
        result["first_accept"] = accept_request(first_item["request_hex"])
        finish(first_connect)
    second_connect = start_connect(us)
    time.sleep(0.15)
    second_a = first_a if first_a.get("finished") else finish(listen_a, 0.4)
    second_b = first_b if first_b.get("finished") else finish(listen_b, 0.4)
    second_finished = [
        label
        for label, first_item, second_item in (("a", first_a, second_a), ("b", first_b, second_b))
        if not first_item.get("finished") and second_item.get("finished") and second_item.get("status") == "0x0"
    ]
    result["after_second_connect"] = {"a": second_a, "b": second_b}
    result["second_newly_finished_listeners"] = second_finished
    if second_finished:
        second_item = second_a if second_finished[0] == "a" else second_b
        result["second_accept"] = accept_request(second_item["request_hex"])
        finish(second_connect)
    close_handles(server)
    return result


def close_multiple_listeners_probe(index):
    server, us, ubuf = create_server(index)
    listen_a = start_listen(server)
    listen_b = start_listen(server)
    time.sleep(0.2)
    blocked_before_close = {"a": listen_a.empty(), "b": listen_b.empty()}
    close_status = nt.NtClose(server)
    completion_a = finish(listen_a, 0.4)
    completion_b = finish(listen_b, 0.4)
    return {
        "blocked_before_close": blocked_before_close,
        "close": status_hex(close_status),
        "a": completion_a,
        "b": completion_b,
    }


def close_notification_payload_probe(index):
    server, client, server_comm = connect_pair(index + 500)
    output = ctypes.create_string_buffer(0x300)
    done = Queue()

    def receive():
        status = nt.NtReplyWaitReceivePort(server_comm, None, None, output)
        done.put({"status": status_hex(status), "raw_hex": bytes(output).hex()})

    threading.Thread(target=receive, daemon=True).start()
    time.sleep(0.15)
    close_status = nt.NtClose(client)
    completion = finish(done)
    if completion.get("raw_hex"):
        raw = bytes.fromhex(completion["raw_hex"])
        completion["lengths"] = raw[:4].hex()
        completion["type"] = int.from_bytes(raw[4:6], "little")
        completion["payload_hex"] = raw[0x28:0x30].hex()
        completion["message_id_hex"] = raw[0x18:0x1C].hex()
        completion["opaque_hex"] = raw[0x20:0x28].hex()
        del completion["raw_hex"]
    close_handles(server, server_comm)
    return {"close": status_hex(close_status), "completion": completion}


def overlapping_close_payload_probe(index):
    first = connect_pair(index + 600)
    second = connect_pair(index + 700)
    cases = []
    for label, (server, client, server_comm) in (("first", first), ("second", second)):
        output = ctypes.create_string_buffer(0x300)
        done = Queue()

        def receive(output=output, done=done):
            status = nt.NtReplyWaitReceivePort(server_comm, None, None, output)
            done.put({"status": status_hex(status), "raw_hex": bytes(output).hex()})

        threading.Thread(target=receive, daemon=True).start()
        cases.append({"label": label, "server": server, "client": client, "server_comm": server_comm, "done": done})
    time.sleep(0.2)
    for case in cases:
        case["close"] = status_hex(nt.NtClose(case["client"]))
    time.sleep(0.15)
    for case in cases:
        completion = finish(case["done"])
        if completion.get("raw_hex"):
            raw = bytes.fromhex(completion["raw_hex"])
            completion["type"] = int.from_bytes(raw[4:6], "little")
            completion["payload_hex"] = raw[0x28:0x30].hex()
            completion["message_id_hex"] = raw[0x18:0x1C].hex()
            completion["opaque_hex"] = raw[0x20:0x28].hex()
            del completion["raw_hex"]
        case["completion"] = completion
        del case["done"]
        close_handles(case["server"], case["server_comm"])
        case["server"] = case["server"].value
        case["client"] = case["client"].value
        case["server_comm"] = case["server_comm"].value
    return cases


def threaded_close_payload_probe(index):
    main_pair = connect_pair(index + 800)
    thread_pair = connect_pair(index + 900)
    cases = []
    for label, (server, client, server_comm) in (("main_close", main_pair), ("thread_close", thread_pair)):
        output = ctypes.create_string_buffer(0x300)
        done = Queue()

        def receive(output=output, done=done):
            status = nt.NtReplyWaitReceivePort(server_comm, None, None, output)
            done.put({"status": status_hex(status), "raw_hex": bytes(output).hex()})

        threading.Thread(target=receive, daemon=True).start()
        cases.append({"label": label, "server": server, "client": client, "server_comm": server_comm, "done": done})
    time.sleep(0.2)
    cases[0]["close"] = status_hex(nt.NtClose(cases[0]["client"]))
    closer_done = Queue()

    def close_on_thread():
        closer_done.put(status_hex(nt.NtClose(cases[1]["client"])))

    closer = threading.Thread(target=close_on_thread, daemon=True)
    closer.start()
    cases[1]["close"] = closer_done.get(timeout=1)
    closer.join(1)
    time.sleep(0.15)
    for case in cases:
        completion = finish(case["done"])
        if completion.get("raw_hex"):
            raw = bytes.fromhex(completion["raw_hex"])
            completion["type"] = int.from_bytes(raw[4:6], "little")
            completion["payload_hex"] = raw[0x28:0x30].hex()
            completion["message_id_hex"] = raw[0x18:0x1C].hex()
            completion["opaque_hex"] = raw[0x20:0x28].hex()
            del completion["raw_hex"]
        case["completion"] = completion
        close_handles(case["server"], case["server_comm"])
        del case["done"], case["server"], case["client"], case["server_comm"]
    return cases


result = {"probe": "NtListenPort multi-client/multi-listener behavior", "pid": os.getpid()}
result["multi_pending_fifo"] = multi_pending_fifo_probe(1)
result["simultaneous_listeners"] = simultaneous_listeners_probe(2)
result["close_multiple_listeners"] = close_multiple_listeners_probe(3)
result["close_notification_payloads"] = [close_notification_payload_probe(10 + x) for x in range(3)]
result["overlapping_close_payloads"] = overlapping_close_payload_probe(20)
result["threaded_close_payloads"] = threaded_close_payload_probe(30)


def strip_request_buffers(value):
    if isinstance(value, dict):
        value.pop("request_hex", None)
        for child in value.values():
            strip_request_buffers(child)
    elif isinstance(value, list):
        for child in value:
            strip_request_buffers(child)


strip_request_buffers(result)
print(json.dumps(result, indent=2))
