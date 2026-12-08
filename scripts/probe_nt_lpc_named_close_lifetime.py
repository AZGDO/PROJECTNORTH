import ctypes
import json
import os
import threading
import time
from queue import Empty, Queue

prefix = open("scripts/probe_nt_lpc_connection_wait.py", encoding="utf8").read().split("\nresult = {", 1)[0]
exec(compile(prefix, "probe_nt_lpc_connection_wait.py", "exec"))

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.GetCurrentProcess.restype = HANDLE
kernel32.DuplicateHandle.argtypes = [HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE), wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.DuplicateHandle.restype = wt.BOOL


def make_port(index, label):
    name = chr(92) + "RPC Control" + chr(92) + "NorthLpcNamedClose%d_%d_%s" % (os.getpid(), index, label)
    us, ubuf = unicode_string(name)
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    status = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
    return server, us, ubuf, status_hex(status)


def recreate_same_name(us, index, label):
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    status = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
    return {"status": status_hex(status), "handle": server.value, "case": label, "index": index}


def namespace_reuse_probe(index):
    server, us, ubuf, create = make_port(index, "reuse")
    close = status_hex(nt.NtClose(server))
    recreate = recreate_same_name(us, index, "after_final_close")
    if recreate["handle"]:
        close_handles(HANDLE(recreate["handle"]))
    return {"create": create, "close": close, "recreate_same_name": recreate}


def connect_after_close_probe(index):
    server, us, ubuf, create = make_port(index, "connectafter")
    close = status_hex(nt.NtClose(server))
    connect_worker, connect_done = start_connect(us)
    time.sleep(0.35)
    completion = finish_queue(connect_done, 0.05)
    return {"create": create, "close": close, "connect_after_close": completion}


def close_with_pending_connect_probe(index):
    server, us, ubuf, create = make_port(index, "pending")
    connect_worker, connect_done = start_connect(us)
    time.sleep(0.2)
    pending_before_close = connect_done.empty()
    close = status_hex(nt.NtClose(server))
    completion = finish_queue(connect_done, 0.6)
    return {
        "create": create,
        "pending_before_close": pending_before_close,
        "close": close,
        "connect_completion_after_close": completion,
    }


def duplicate_close_listener_probe(index):
    server, us, ubuf, create = make_port(index, "dupclose")
    output = ctypes.create_string_buffer(0x300)
    done = Queue()

    def listen():
        done.put({"status": status_hex(nt.NtListenPort(server, output)), "header": bytes(output)[:0x28].hex()})

    threading.Thread(target=listen, daemon=True).start()
    time.sleep(0.15)
    duplicate = HANDLE()
    current = kernel32.GetCurrentProcess()
    duplicated = bool(kernel32.DuplicateHandle(current, server, current, ctypes.byref(duplicate), 0, False, 2))
    first_close = status_hex(nt.NtClose(server)) if duplicated else "duplicate-failed"
    after_first = finish_queue(done, 0.15)
    second_close = status_hex(nt.NtClose(duplicate)) if duplicated else "duplicate-failed"
    after_second = finish_queue(done, 0.5)
    return {
        "create": create,
        "duplicated": duplicated,
        "first_close": first_close,
        "after_first_close": after_first,
        "second_close": second_close,
        "after_second_close": after_second,
    }


result = {"probe": "LPC named connection-port close lifetime", "pid": os.getpid()}
result["namespace_reuse"] = namespace_reuse_probe(1)
result["connect_after_close"] = connect_after_close_probe(2)
result["close_with_pending_connect"] = close_with_pending_connect_probe(3)
result["duplicate_close_listener"] = duplicate_close_listener_probe(4)
print(json.dumps(result, indent=2))
