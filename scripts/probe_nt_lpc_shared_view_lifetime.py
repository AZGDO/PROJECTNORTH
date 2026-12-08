"""Black-box probe for NtConnectPort SecurityQos and shared-view semantics.

Uses only externally visible ntdll behavior. Blocking connects run on daemon
threads and every case uses a fresh named connection port.
"""

import ctypes
import json
import os
import threading
import time
from queue import Queue, Empty
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
NTSTATUS = ctypes.c_ulong
HANDLE = ctypes.c_void_p
PVOID = ctypes.c_void_p
ULONG = wt.ULONG
USHORT = wt.USHORT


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


class PORT_VIEW(ctypes.Structure):
    _fields_ = [
        ("Length", ULONG),
        ("SectionHandle", HANDLE),
        ("SectionOffset", ULONG),
        ("ViewSize", ctypes.c_size_t),
        ("ViewBase", PVOID),
        ("ViewRemoteBase", PVOID),
    ]


class REMOTE_PORT_VIEW(ctypes.Structure):
    _fields_ = [("Length", ULONG), ("ViewSize", ctypes.c_size_t), ("ViewBase", PVOID)]


class LARGE_INTEGER(ctypes.Structure):
    _fields_ = [("QuadPart", ctypes.c_longlong)]


nt.NtCreatePort.argtypes = [ctypes.POINTER(HANDLE), ctypes.POINTER(OBJECT_ATTRIBUTES), ULONG, ULONG, ULONG]
nt.NtCreatePort.restype = NTSTATUS
nt.NtConnectPort.argtypes = [ctypes.POINTER(HANDLE), ctypes.POINTER(UNICODE_STRING), PVOID, PVOID, PVOID, ctypes.POINTER(ULONG), PVOID, ctypes.POINTER(ULONG)]
nt.NtConnectPort.restype = NTSTATUS
nt.NtListenPort.argtypes = [HANDLE, PVOID]
nt.NtListenPort.restype = NTSTATUS
nt.NtAcceptConnectPort.argtypes = [ctypes.POINTER(HANDLE), PVOID, PVOID, ctypes.c_ubyte, PVOID, PVOID]
nt.NtAcceptConnectPort.restype = NTSTATUS
nt.NtCompleteConnectPort.argtypes = [HANDLE]
nt.NtCompleteConnectPort.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS
nt.NtCreateSection.argtypes = [ctypes.POINTER(HANDLE), ULONG, PVOID, ctypes.POINTER(LARGE_INTEGER), ULONG, ULONG, HANDLE]
nt.NtCreateSection.restype = NTSTATUS


def unicode_string(text):
    buf = ctypes.create_unicode_buffer(text)
    return UNICODE_STRING(len(text) * 2, (len(text) + 1) * 2, ctypes.cast(buf, wt.LPWSTR)), buf


def status_hex(value):
    return hex(value & 0xFFFFFFFF)


def close_handle(handle):
    if getattr(handle, "value", 0):
        nt.NtClose(handle)


def create_server(index):
    name = chr(92) + "RPC Control" + chr(92) + "NorthConnectView%d_%d" % (os.getpid(), index)
    us, ubuf = unicode_string(name)
    oa = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), None, ctypes.pointer(us), 0x40, None, None)
    server = HANDLE()
    status = nt.NtCreatePort(ctypes.byref(server), ctypes.byref(oa), 0x100, 0x288, 0)
    if status:
        raise RuntimeError(("create", status_hex(status)))
    return server, us, ubuf


def create_section(size=0x2000):
    handle = HANDLE()
    maximum = LARGE_INTEGER(size)
    status = nt.NtCreateSection(ctypes.byref(handle), 0x000F001F, None, ctypes.byref(maximum), 4, 0x08000000, None)
    if status:
        raise RuntimeError(("section", status_hex(status)))
    return handle


def finish(queue, timeout=0.35):
    try:
        result = queue.get(timeout=timeout)
        result["finished"] = True
        return result
    except Empty:
        return {"finished": False}


def handle_hex(value):
    return hex(value.value or 0) if hasattr(value, "value") else hex(value or 0)


def port_view_dump(view):
    if view is None:
        return None
    return {
        "length": hex(view.Length),
        "section": handle_hex(view.SectionHandle),
        "offset": hex(view.SectionOffset),
        "size": hex(view.ViewSize),
        "base": handle_hex(view.ViewBase),
        "remote_base": handle_hex(view.ViewRemoteBase),
    }


def remote_view_dump(view):
    if view is None:
        return None
    return {"length": hex(view.Length), "size": hex(view.ViewSize), "base": handle_hex(view.ViewBase)}


def start_connect(us, qos=None, client_view=None, server_view=None):
    done = Queue()
    client = HANDLE(0xDEAD)
    max_size = ULONG(0xBEEF)
    info = ctypes.create_string_buffer(1)
    info_length = ULONG(0)

    def run():
        status = nt.NtConnectPort(
            ctypes.byref(client),
            ctypes.pointer(us),
            qos,
            client_view,
            server_view,
            ctypes.byref(max_size),
            info,
            ctypes.byref(info_length),
        )
        done.put({"status": status_hex(status), "client": hex(client.value or 0), "max_size": hex(max_size.value)})

    threading.Thread(target=run, daemon=True).start()
    return done


def close_case(index, qos=None, client_view=None, server_view=None):
    server, us, _ubuf = create_server(index)
    connect = start_connect(us, qos, client_view, server_view)
    time.sleep(0.12)
    early = finish(connect, 0.01)
    close_handle(server)
    final = finish(connect)
    return {"early": early, "after_close": final}



def write_view_byte(address, value):
    try:
        ctypes.memmove(int(address), bytes([value]), 1)
        return "ok"
    except OSError as exc:
        return "error:" + str(exc)

def read_view_byte(address):
    buf = ctypes.create_string_buffer(1)
    try:
        ctypes.memmove(buf, int(address), 1)
        return buf.raw.hex()
    except OSError as exc:
        return "error:" + str(exc)

def shared_view_memory_check(local_base, remote_base):
    if not local_base or not remote_base:
        return None
    local_write = write_view_byte(local_base, 0x61)
    first = read_view_byte(remote_base)
    remote_write = write_view_byte(remote_base + 1, 0x62)
    second = read_view_byte(local_base + 1)
    return {
        "local_write": local_write,
        "remote_reads_local_write": first,
        "remote_write": remote_write,
        "local_reads_remote_write": second,
    }

def accept_case(index, qos=None, client_view_obj=None, server_view_obj=None, accept_server_view_obj=None, accept_client_view_obj=None):
    server, us, _ubuf = create_server(index)
    client_ref = ctypes.byref(client_view_obj) if client_view_obj is not None else None
    server_ref = ctypes.byref(server_view_obj) if server_view_obj is not None else None
    connect = start_connect(us, qos, client_ref, server_ref)
    time.sleep(0.15)
    listen_buffer = ctypes.create_string_buffer(0x300)
    listen = nt.NtListenPort(server, listen_buffer)
    result = {"listen": status_hex(listen)}
    server_comm = HANDLE()
    accept_server_ref = ctypes.byref(accept_server_view_obj) if accept_server_view_obj is not None else None
    accept_client_ref = ctypes.byref(accept_client_view_obj) if accept_client_view_obj is not None else None
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, listen_buffer, 1, accept_server_ref, accept_client_ref)
    result["accept"] = status_hex(accept)
    result["server_comm"] = hex(server_comm.value or 0)
    if server_comm.value:
        result["complete"] = status_hex(nt.NtCompleteConnectPort(server_comm))
    result["completion"] = finish(connect)
    result["client_view"] = port_view_dump(client_view_obj)
    result["server_view"] = remote_view_dump(server_view_obj)
    result["accept_server_view"] = port_view_dump(accept_server_view_obj)
    result["accept_client_view"] = remote_view_dump(accept_client_view_obj)
    close_handle(server_comm)
    close_handle(server)
    return result


def qos_close_case(index, length=12, impersonation=2, tracking=1, effective=0, raw_pointer=None):
    if raw_pointer is not None:
        return close_case(index, qos=raw_pointer)
    qos = SECURITY_QUALITY_OF_SERVICE(length, impersonation, tracking, effective)
    result = close_case(index, qos=ctypes.byref(qos))
    result["qos"] = {
        "length": hex(length),
        "impersonation": hex(impersonation),
        "tracking": hex(tracking),
        "effective": hex(effective),
    }
    return result


def view_close_case(index, view=None, remote=None):
    return close_case(
        index,
        client_view=ctypes.byref(view) if view is not None else None,
        server_view=ctypes.byref(remote) if remote is not None else None,
    )



def valid_remote():
    return REMOTE_PORT_VIEW(24, 0xDEAD, ctypes.cast(0xBEEF, PVOID))

nt.NtUnmapViewOfSection.argtypes = [HANDLE, PVOID]
nt.NtUnmapViewOfSection.restype = NTSTATUS


def finish_connection(server, connect, listen_buffer):
    listen = nt.NtListenPort(server, listen_buffer)
    server_comm = HANDLE()
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, listen_buffer, 1, None, None)
    complete = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
    completion = finish(connect)
    close_handle(server_comm)
    close_handle(server)
    return {"listen": status_hex(listen), "accept": status_hex(accept), "complete": status_hex(complete), "completion": completion}


def client_view_lifetime_case(index, close_section_before_accept=False, close_section_after_accept=False, unmap_local=False):
    server, us, _ubuf = create_server(index)
    section = create_section()
    view = PORT_VIEW(48, section, 0, 0x1000, None, None)
    remote = valid_remote()
    connect = start_connect(us, client_view=ctypes.byref(view), server_view=ctypes.byref(remote))
    time.sleep(0.12)
    if close_section_before_accept:
        close_handle(section)
    result = finish_connection(server, connect, ctypes.create_string_buffer(0x300))
    if close_section_after_accept:
        close_handle(section)
    result["view"] = port_view_dump(view)
    result["unmap"] = None
    if unmap_local and view.ViewBase:
        result["unmap"] = status_hex(nt.NtUnmapViewOfSection(HANDLE(-1), view.ViewBase))
    result["memory"] = shared_view_memory_check(view.ViewBase, view.ViewRemoteBase)
    if not (close_section_before_accept or close_section_after_accept):
        close_handle(section)
    return result


def server_view_lifetime_case(index, close_section_before_accept=False, close_section_after_accept=False, unmap_local=False):
    server, us, _ubuf = create_server(index)
    remote = valid_remote()
    connect = start_connect(us, server_view=ctypes.byref(remote))
    time.sleep(0.12)
    listen_buffer = ctypes.create_string_buffer(0x300)
    listen = nt.NtListenPort(server, listen_buffer)
    section = create_section()
    accept_view = PORT_VIEW(48, section, 0, 0x1000, None, None)
    server_comm = HANDLE()
    if close_section_before_accept:
        close_handle(section)
    accept = nt.NtAcceptConnectPort(ctypes.byref(server_comm), None, listen_buffer, 1, ctypes.byref(accept_view), None)
    complete = nt.NtCompleteConnectPort(server_comm) if server_comm.value else 1
    completion = finish(connect)
    close_handle(server_comm)
    close_handle(server)
    if close_section_after_accept:
        close_handle(section)
    result = {"listen": status_hex(listen), "accept": status_hex(accept), "complete": status_hex(complete), "completion": completion, "view": port_view_dump(accept_view)}
    result["unmap"] = None
    if unmap_local and accept_view.ViewBase:
        result["unmap"] = status_hex(nt.NtUnmapViewOfSection(HANDLE(-1), accept_view.ViewBase))
    result["memory"] = shared_view_memory_check(accept_view.ViewBase, remote.ViewBase)
    if not (close_section_before_accept or close_section_after_accept):
        close_handle(section)
    return result


result = {"probe": "LPC shared-view lifetime", "pid": os.getpid()}
result["client_close_section_after_accept"] = client_view_lifetime_case(1, close_section_after_accept=True)
result["client_close_section_before_accept"] = client_view_lifetime_case(2, close_section_before_accept=True)
result["client_unmap_local"] = client_view_lifetime_case(3, unmap_local=True)
result["server_close_section_after_accept"] = server_view_lifetime_case(10, close_section_after_accept=True)
result["server_close_section_before_accept"] = server_view_lifetime_case(11, close_section_before_accept=True)
result["server_unmap_local"] = server_view_lifetime_case(12, unmap_local=True)

out = "analysis/evidence/NT-LPC-0021-blackbox-shared-view-lifetime.json"
with open(out, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, sort_keys=True)
print(json.dumps(result, indent=2, sort_keys=True))
print("wrote", out)
