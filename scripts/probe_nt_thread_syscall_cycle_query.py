"""Black-box probe for NtQueryInformationThread classes 21 and 23."""
import ctypes
import json
import time
from ctypes import wintypes as wt

OUT = "analysis/evidence/NT-PS-0118-blackbox-thread-syscall-cycle-query.json"
nt = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32
H = wt.HANDLE
U = wt.ULONG

nt.NtQueryInformationThread.argtypes = [H, U, wt.LPVOID, U, wt.LPVOID]
nt.NtQueryInformationThread.restype = U
nt.NtDuplicateObject.argtypes = [H, H, H, ctypes.POINTER(H), U, U, U]
nt.NtDuplicateObject.restype = U
nt.NtCreateEvent.argtypes = [ctypes.POINTER(H), U, wt.LPVOID, U, U]
nt.NtCreateEvent.restype = U
nt.NtWaitForSingleObject.argtypes = [H, wt.BOOL, wt.LPVOID]
nt.NtWaitForSingleObject.restype = U
nt.NtClose.argtypes = [H]
nt.NtClose.restype = U
kernel32.CreateThread.argtypes = [wt.LPVOID, ctypes.c_size_t, wt.LPVOID, wt.LPVOID, U, ctypes.POINTER(U)]
kernel32.CreateThread.restype = wt.LPVOID
kernel32.TerminateThread.argtypes = [H, U]

CB = ctypes.WINFUNCTYPE(U, wt.LPVOID)
QUERY_SCRATCH_BACKING, QUERY_SCRATCH = None, None

def query_scratch():
    global QUERY_SCRATCH_BACKING, QUERY_SCRATCH
    if QUERY_SCRATCH is None:
        QUERY_SCRATCH_BACKING, QUERY_SCRATCH = aligned_buffer(64)
    return QUERY_SCRATCH

def hx(v):
    return hex(v & 0xFFFFFFFF)

def hv(v):
    return v.value if hasattr(v, "value") else v

def aligned_buffer(size, alignment=8, fill=0xA5):
    backing = (ctypes.c_ubyte * (size + alignment))(*([fill] * (size + alignment)))
    ptr = (ctypes.addressof(backing) + alignment - 1) & ~(alignment - 1)
    return backing, ptr

def query(cls, handle, ptr, length, use_return_length=True):
    ret = U(0xA5A5A5A5)
    status = nt.NtQueryInformationThread(H(handle), cls, ptr, length, ctypes.byref(ret) if use_return_length else None)
    return {"status": hx(status), "return_length": hex(ret.value)}

def query_bytes(cls, handle, length, fill=0xA5):
    backing = (ctypes.c_ubyte * length)(*([fill] * length))
    result = query(cls, handle, backing, length)
    result["bytes"] = bytes(backing).hex()
    return result

def duplicate(handle, access):
    out = H()
    status = nt.NtDuplicateObject(H(-1), H(handle), H(-1), ctypes.byref(out), access, 0, 0)
    if status != 0:
        return None, hx(status)
    return hv(out), None

# Target thread blocks in NtWaitForSingleObject so its last system call has a
# nonzero first argument and remains stable enough to inspect.
event = H()
create_status = nt.NtCreateEvent(ctypes.byref(event), 0x1FFFFF, None, 0, 0)
assert create_status == 0 and event.value

def waiter(_):
    nt.NtWaitForSingleObject(event, 0, None)
    return 0

callback = CB(waiter)
thread_id = U()
target_thread = hv(kernel32.CreateThread(None, 0, ctypes.cast(callback, wt.LPVOID), None, 0, ctypes.byref(thread_id)))
assert target_thread
time.sleep(0.05)

results = {"target_thread_handle": hex(target_thread), "event_handle": hex(event.value)}

try:
    # Length sets and exact sparse writes.
    info = {}
    for cls, lengths in [(21, [0, 8, 15, 16, 17, 20, 24, 25, 32]), (23, [0, 8, 15, 16, 17, 24])]:
        entries = {}
        for length in lengths:
            entries[str(length)] = query_bytes(cls, target_thread, length)
        info[str(cls)] = entries
    results["lengths"] = info

    # Padding bytes 10..15 are not written for class 21.
    class21 = {}
    for length in [16, 24]:
        first = query_bytes(21, target_thread, length)
        second = query_bytes(21, target_thread, length)
        raw = bytes.fromhex(first["bytes"])
        class21[f"length_{length}"] = {
            **first,
            "first_argument": hex(int.from_bytes(raw[0:8], "little")),
            "system_call_number": hex(int.from_bytes(raw[8:10], "little")),
            "padding_10_15_preserved": raw[10:16] == b"\xA5" * 6,
            "wait_time": hex(int.from_bytes(raw[16:24], "little")) if length == 24 else None,
            "repeat": second,
        }
    results["class21_sparse_layout"] = class21

    # Alignment requires four bytes and precedes handle/length validation.
    alignment = {}
    for cls in [21, 23]:
        entries = {}
        for misalign in range(8):
            backing = (ctypes.c_ubyte * 80)(*([0xA5] * 80))
            base = (ctypes.addressof(backing) + 7) & ~7
            entries[str(misalign)] = query(cls, target_thread, base + misalign, 16)
        entries["bogus_wrong_length"] = query(cls, 0x1234, base, 15)
        entries["bogus_misaligned"] = query(cls, 0x1234, base + 1, 16)
        entries["pseudo_wrong_length_misaligned"] = query(cls, -2, base + 1, 15)
        alignment[str(cls)] = entries
    results["alignment_and_ordering"] = alignment

    # Handle forms: class 21 rejects the executing thread even through a real
    # duplicated handle, while class 23 accepts the current-thread pseudo.
    forms = {}
    for cls in [21, 23]:
        entries = {
            "current_pseudo": query_bytes(cls, -2, 16),
            "process_pseudo": query_bytes(cls, -1, 16),
            "bogus": query_bytes(cls, 0x1234, 16),
            "target_valid": query_bytes(cls, target_thread, 16),
            "target_null_output": query(cls, target_thread, None, 16),
            "current_null_output": query(cls, -2, None, 16),
            "bogus_null_output": query(cls, 0x1234, None, 16),
            "target_null_return_length": query(cls, target_thread, query_scratch(), 16, False),
        }
        current_real, dup_error = duplicate(-2, 0x1FFFFF)
        if current_real is not None:
            entries["current_real_full_access"] = query_bytes(cls, current_real, 16)
            nt.NtClose(H(current_real))
        else:
            entries["current_real_full_access"] = {"duplicate_status": dup_error}
        forms[str(cls)] = entries
    results["handle_forms"] = forms

    # Exact access requirements on the target thread.
    access = {}
    masks = [0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x400, 0x800, 0x48, 0x58, 0x840, 0x1FFFFF]
    for cls in [21, 23]:
        entries = {}
        for mask in masks:
            duplicated, dup_error = duplicate(target_thread, mask)
            if duplicated is None:
                entries[hex(mask)] = {"duplicate_status": dup_error}
            else:
                entries[hex(mask)] = query_bytes(cls, duplicated, 16)
                entries[hex(mask)]["wrong_length"] = query(cls, duplicated, query_scratch(), 15)
                entries[hex(mask)]["null_output"] = query(cls, duplicated, None, 16)
                nt.NtClose(H(duplicated))
        access[str(cls)] = entries
    results["access"] = access

    # Class 23 dynamic cycle facts: accumulated and current values are nonzero,
    # current cycle count is monotonic in this uniprocessor comparison, and the
    # accumulated value does not decrease for a live thread.
    samples = []
    previous_current = 0
    previous_accumulated = 0
    for _ in range(5):
        item = query_bytes(23, target_thread, 16)
        raw = bytes.fromhex(item["bytes"])
        accumulated = int.from_bytes(raw[0:8], "little")
        current = int.from_bytes(raw[8:16], "little")
        item["accumulated"] = hex(accumulated)
        item["current"] = hex(current)
        item["accumulated_nondecreasing"] = accumulated >= previous_accumulated
        item["current_increasing"] = current > previous_current if previous_current else True
        previous_accumulated = accumulated
        previous_current = current
        samples.append(item)
        time.sleep(0.002)
    results["class23_dynamic_samples"] = samples
finally:
    kernel32.TerminateThread(H(target_thread), 0)
    nt.NtClose(H(target_thread))
    nt.NtClose(event)

with open(OUT, "w", encoding="utf-8") as f:
    json.dump({"classes": [21, 23], "results": results}, f, indent=2, sort_keys=True)
print(OUT)
print("class21", json.dumps(results["class21_sparse_layout"], sort_keys=True)[:1600])
print("access21", {k: v.get("status") for k, v in results["access"]["21"].items()})
print("access23", {k: v.get("status") for k, v in results["access"]["23"].items()})
