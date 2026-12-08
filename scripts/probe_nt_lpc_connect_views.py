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


sections = []
def section_handle():
    handle = create_section()
    sections.append(handle)
    return handle


valid_section = section_handle()

security_results = {
    "null": close_case(1),
    "length0_valid": qos_close_case(2, length=0),
    "impersonation0_valid": qos_close_case(3, impersonation=0),
    "impersonation3_valid": qos_close_case(4, impersonation=3),
    "impersonation4": qos_close_case(5, impersonation=4),
    "impersonation_max": qos_close_case(6, impersonation=0xFFFFFFFF),
    "tracking0_valid": qos_close_case(7, tracking=0),
    "tracking2": qos_close_case(8, tracking=2),
    "effective2_valid": qos_close_case(9, effective=2),
    "bad_pointer": qos_close_case(10, raw_pointer=PVOID(1)),
}

view_results = {
    "bad_client_pointer": close_case(20, client_view=PVOID(1)),
    "bad_server_pointer": close_case(21, server_view=PVOID(1)),
    "client_length0": view_close_case(22, PORT_VIEW()),
    "client_length44": view_close_case(23, PORT_VIEW(44, valid_section, 0, 0x1000, None, None)),
    "client_length52": view_close_case(24, PORT_VIEW(52, valid_section, 0, 0x1000, None, None)),
    "client_null_section": view_close_case(25, PORT_VIEW(48, None, 0, 0x1000, None, None)),
    "server_length0": view_close_case(26, None, REMOTE_PORT_VIEW()),
    "server_length20": view_close_case(27, None, REMOTE_PORT_VIEW(20, 0, None)),
    "server_length28": view_close_case(28, None, REMOTE_PORT_VIEW(28, 0, None)),
    "server_length24_valid": view_close_case(29, None, valid_remote()),
    "client_size0_valid": view_close_case(30, PORT_VIEW(48, valid_section, 0, 0, None, None), valid_remote()),
    "client_size1000_valid": view_close_case(31, PORT_VIEW(48, valid_section, 0, 0x1000, None, None), valid_remote()),
    "client_size3000": view_close_case(32, PORT_VIEW(48, valid_section, 0, 0x3000, None, None), valid_remote()),
    "client_offset1000": view_close_case(33, PORT_VIEW(48, valid_section, 0x1000, 0x1000, None, None), valid_remote()),
    "client_offset10000": view_close_case(34, PORT_VIEW(48, valid_section, 0x10000, 0x1000, None, None), valid_remote()),
    "client_base_input_ignored": view_close_case(35, PORT_VIEW(48, valid_section, 0, 0x1000, PVOID(1), None), valid_remote()),
}

# Full valid shared-view cases. Addresses are machine-specific; structural
# lengths, sizes, nonzero bases, shared-memory bytes, and cross-view equality
# are the durable evidence.
client_section = section_handle()
client_view = PORT_VIEW(48, client_section, 0, 0x1000, None, None)
server_remote = valid_remote()
accept_remote = REMOTE_PORT_VIEW(24, 0xCCCC, ctypes.cast(0xDDDD, PVOID))
full_client = accept_case(40, client_view_obj=client_view, server_view_obj=server_remote, accept_client_view_obj=accept_remote)
full_client["remote_matches_accept_base"] = bool(client_view.ViewRemoteBase and accept_remote.ViewBase and client_view.ViewRemoteBase == accept_remote.ViewBase)
full_client["memory"] = shared_view_memory_check(client_view.ViewBase, client_view.ViewRemoteBase)
close_handle(client_section)

server_section = section_handle()
accept_server = PORT_VIEW(48, server_section, 0, 0x1000, None, None)
server_remote2 = valid_remote()
accept_remote2 = REMOTE_PORT_VIEW(24, 0, None)
full_server = accept_case(41, server_view_obj=server_remote2, accept_server_view_obj=accept_server, accept_client_view_obj=accept_remote2)
full_server["memory"] = shared_view_memory_check(accept_server.ViewBase, server_remote2.ViewBase)
close_handle(server_section)

both_client_section = section_handle()
both_server_section = section_handle()
both_client_view = PORT_VIEW(48, both_client_section, 0, 0x1000, None, None)
both_server_remote = valid_remote()
both_accept_server = PORT_VIEW(48, both_server_section, 0, 0x1000, None, None)
both_accept_client = REMOTE_PORT_VIEW(24, 0, None)
full_both = accept_case(
    42,
    client_view_obj=both_client_view,
    server_view_obj=both_server_remote,
    accept_server_view_obj=both_accept_server,
    accept_client_view_obj=both_accept_client,
)
full_both["client_memory"] = shared_view_memory_check(both_client_view.ViewBase, both_client_view.ViewRemoteBase)
full_both["server_memory"] = shared_view_memory_check(both_accept_server.ViewBase, both_server_remote.ViewBase)
close_handle(both_client_section)
close_handle(both_server_section)

# Accept-side validation uses a pending null-view connect for every case.
def accept_validation(index, server_view=None, client_view=None, raw_server=False, raw_client=False):
    server, us, _ubuf = create_server(100 + index)
    remote = valid_remote()
    connect = start_connect(us, server_view=ctypes.byref(remote))
    time.sleep(0.12)
    listen_buffer = ctypes.create_string_buffer(0x300)
    listen = nt.NtListenPort(server, listen_buffer)
    server_comm = HANDLE()
    status = nt.NtAcceptConnectPort(
        ctypes.byref(server_comm),
        None,
        listen_buffer,
        1,
        server_view if raw_server else (ctypes.byref(server_view) if server_view is not None else None),
        client_view if raw_client else (ctypes.byref(client_view) if client_view is not None else None),
    )
    result = {"listen": status_hex(listen), "accept": status_hex(status), "server_comm": hex(server_comm.value or 0)}
    close_handle(server_comm)
    close_handle(server)
    return result

accept_validation_results = {
    "bad_server_pointer": accept_validation(1, server_view=PVOID(1), raw_server=True),
    "bad_client_pointer": accept_validation(2, client_view=PVOID(1), raw_client=True),
    "server_length0": accept_validation(3, server_view=PORT_VIEW()),
    "server_null_section": accept_validation(4, server_view=PORT_VIEW(48, None, 0, 0x1000, None, None)),
    "server_length44": accept_validation(5, server_view=PORT_VIEW(44, valid_section, 0, 0x1000, None, None)),
    "server_valid": accept_validation(6, server_view=PORT_VIEW(48, valid_section, 0, 0x1000, None, None)),
    "client_length0": accept_validation(7, client_view=REMOTE_PORT_VIEW()),
    "client_length24": accept_validation(8, client_view=REMOTE_PORT_VIEW(24, 0, None)),
}

for handle in sections:
    close_handle(handle)
close_handle(valid_section)

result = {
    "probe": "NtConnectPort SecurityQos and shared views",
    "pid": os.getpid(),
    "sizes": {
        "security_quality_of_service": hex(ctypes.sizeof(SECURITY_QUALITY_OF_SERVICE)),
        "port_view": hex(ctypes.sizeof(PORT_VIEW)),
        "remote_port_view": hex(ctypes.sizeof(REMOTE_PORT_VIEW)),
    },
    "security": security_results,
    "views": view_results,
    "full_client_view": full_client,
    "full_server_view": full_server,
    "full_both_views": full_both,
    "accept_validation": accept_validation_results,
}
print(json.dumps(result, indent=2))
