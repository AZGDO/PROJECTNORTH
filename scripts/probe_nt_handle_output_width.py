"""Black-box probe for x64 handle-output write width."""

import ctypes
import json
import os
from ctypes import wintypes as wt

nt = ctypes.windll.ntdll
NTSTATUS = ctypes.c_ulong
HANDLE = ctypes.c_void_p
PVOID = ctypes.c_void_p
ULONG = wt.ULONG

nt.NtCreateEvent.argtypes = [ctypes.POINTER(HANDLE), ULONG, PVOID, ULONG, ULONG]
nt.NtCreateEvent.restype = NTSTATUS
nt.NtDuplicateObject.argtypes = [HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE), ULONG, ULONG, ULONG]
nt.NtDuplicateObject.restype = NTSTATUS
nt.NtOpenProcessTokenEx.argtypes = [HANDLE, ULONG, ULONG, ctypes.POINTER(HANDLE)]
nt.NtOpenProcessTokenEx.restype = NTSTATUS
nt.NtDuplicateToken.argtypes = [HANDLE, ULONG, PVOID, ULONG, ULONG, ctypes.POINTER(HANDLE)]
nt.NtDuplicateToken.restype = NTSTATUS
nt.NtClose.argtypes = [HANDLE]
nt.NtClose.restype = NTSTATUS


def hx(v):
    return hex(v & 0xFFFFFFFF)


def seeded_output(call):
    buf = ctypes.create_string_buffer((0x1122334455667788).to_bytes(8, "little"), 8)
    status = call(ctypes.cast(buf, ctypes.POINTER(HANDLE)))
    handle = HANDLE.from_buffer_copy(buf.raw)
    return {"status": hx(status), "bytes": buf.raw.hex(), "handle": handle}


def closeh(h):
    if getattr(h, "value", 0):
        nt.NtClose(h)


def main():
    out = {}
    event = seeded_output(lambda p: nt.NtCreateEvent(p, 0x1F0003, None, 0, 0))
    out["create_event"] = {"status": event["status"], "bytes": event["bytes"]}
    source = event["handle"]
    dup_obj = seeded_output(lambda p: nt.NtDuplicateObject(HANDLE(-1), source, HANDLE(-1), p, 0, 0, 4))
    out["duplicate_object"] = {"status": dup_obj["status"], "bytes": dup_obj["bytes"]}
    closeh(dup_obj["handle"])
    token = seeded_output(lambda p: nt.NtOpenProcessTokenEx(HANDLE(-1), 0xA, 0, p))
    out["open_process_token_ex"] = {"status": token["status"], "bytes": token["bytes"]}
    dup_token = seeded_output(lambda p: nt.NtDuplicateToken(token["handle"], 8, None, 0, 2, p))
    out["duplicate_token"] = {"status": dup_token["status"], "bytes": dup_token["bytes"]}
    closeh(dup_token["handle"])
    closeh(token["handle"])
    closeh(source)
    os.makedirs("analysis/evidence", exist_ok=True)
    path = "analysis/evidence/NT-OB-0037-blackbox-handle-output-width.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(json.dumps(out, indent=2, sort_keys=True))
    print("wrote", path)


if __name__ == "__main__":
    main()
