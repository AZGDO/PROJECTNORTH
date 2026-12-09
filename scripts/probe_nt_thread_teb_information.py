"""Black-box probe for NtQueryInformationThread class 26 ThreadTebInformation."""
import ctypes
import json
from ctypes import wintypes as wt

OUT = "analysis/evidence/NT-PS-0117-blackbox-thread-teb-information.json"
nt = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32
H = wt.HANDLE
U = wt.ULONG

nt.NtQueryInformationThread.argtypes = [H, U, wt.LPVOID, U, wt.LPVOID]
nt.NtQueryInformationThread.restype = U
nt.NtDuplicateObject.argtypes = [H, H, H, ctypes.POINTER(H), U, U, U]
nt.NtDuplicateObject.restype = U
nt.NtClose.argtypes = [H]
nt.NtClose.restype = U
kernel32.VirtualAlloc.argtypes = [wt.LPVOID, ctypes.c_size_t, U, U]
kernel32.VirtualAlloc.restype = wt.LPVOID
kernel32.VirtualProtect.argtypes = [wt.LPVOID, ctypes.c_size_t, U, ctypes.POINTER(U)]
kernel32.VirtualProtect.restype = wt.BOOL
kernel32.VirtualFree.argtypes = [wt.LPVOID, ctypes.c_size_t, U]
kernel32.VirtualFree.restype = wt.BOOL

STATUS_ACCESS_VIOLATION = 0xC0000005

def hx(v):
    return hex(v & 0xFFFFFFFF)

def aligned_buffer(size, alignment=8, fill=0):
    backing = (ctypes.c_ubyte * (size + alignment))(*([fill] * (size + alignment)))
    ptr = (ctypes.addressof(backing) + alignment - 1) & ~(alignment - 1)
    return backing, ptr

def pack_header(dest, offset, count):
    backing, ptr = aligned_buffer(16)
    ctypes.memmove(ptr, int(dest or 0).to_bytes(8, "little") + int(offset).to_bytes(4, "little") + int(count).to_bytes(4, "little"), 16)
    return backing, ptr

def query_raw(handle, ptr, length, return_length=True):
    ret = U(0xA5A5A5A5)
    status = nt.NtQueryInformationThread(H(handle), 26, ptr, length, ctypes.byref(ret) if return_length else None)
    return hx(status), ret.value

def teb_query(handle=-2, offset=0x30, count=8, dest_fill=0xA5, ret=True):
    dest = (ctypes.c_ubyte * max(count, 1))(*([dest_fill] * max(count, 1)))
    header, ptr = pack_header(ctypes.addressof(dest), offset, count)
    before = ctypes.string_at(ptr, 16).hex()
    status, return_length = query_raw(handle, ptr, 16, ret)
    after = ctypes.string_at(ptr, 16).hex()
    return {
        "status": status,
        "return_length": hex(return_length),
        "header_before": before,
        "header_after": after,
        "header_unchanged": before == after,
        "destination": bytes(dest).hex(),
    }

results = {}

# Exact input-structure length validation.
lengths = {}
for length in [0, 1, 8, 15, 16, 17, 24, 32, 4096]:
    dest = (ctypes.c_ubyte * 8)()
    header, ptr = pack_header(ctypes.addressof(dest), 0x30, 8)
    lengths[str(length)] = query_raw(-2, ptr, length)
results["lengths"] = lengths

# ThreadInformation structure alignment: x64 pointer member requires 8-byte alignment.
alignments = {}
for misalign in range(8):
    size = 16
    backing = (ctypes.c_ubyte * (size + 16))()
    base = (ctypes.addressof(backing) + 7) & ~7
    ptr = base + misalign
    dest = (ctypes.c_ubyte * 8)()
    ctypes.memmove(ptr, ctypes.addressof(dest).to_bytes(8, "little") + (0x30).to_bytes(4, "little") + (8).to_bytes(4, "little"), 16)
    alignments[str(misalign)] = query_raw(-2, ptr, 16)
results["input_alignment"] = alignments

# Destination address alignment is byte-granular.
unaligned_dest = (ctypes.c_ubyte * 16)(*([0xA5] * 16))
dest_ptr = ctypes.addressof(unaligned_dest) + 1
header, ptr = pack_header(dest_ptr, 0x30, 8)
results["unaligned_destination"] = query_raw(-2, ptr, 16)
results["unaligned_destination_bytes"] = bytes(unaligned_dest).hex()

# Access matrix for a real duplicated handle of the current thread.
access = {}
for mask in [0, 0x8, 0x10, 0x18, 0x40, 0x48, 0x50, 0x58, 0x800, 0x1FFFFF]:
    duplicated = H()
    dup_status = nt.NtDuplicateObject(H(-1), H(-2), H(-1), ctypes.byref(duplicated), mask, 0, 0)
    if dup_status == 0:
        access[hex(mask)] = teb_query(duplicated.value)
        nt.NtClose(duplicated)
    else:
        access[hex(mask)] = {"duplicate_status": hx(dup_status)}
results["access"] = access

# Handle forms and validation precedence.
results["handles"] = {
    "current_pseudo": teb_query(-2),
    "process_pseudo": teb_query(-1),
    "bogus": teb_query(0x1234),
}
for name, length, misalign in [("wrong_length_bogus", 15, 0), ("misaligned_bogus", 16, 4), ("misaligned_wrong_length", 15, 4)]:
    backing = (ctypes.c_ubyte * 32)()
    base = (ctypes.addressof(backing) + 7) & ~7
    ptr = base + misalign
    dest = (ctypes.c_ubyte * 8)()
    ctypes.memmove(ptr, ctypes.addressof(dest).to_bytes(8, "little") + (0x30).to_bytes(4, "little") + (8).to_bytes(4, "little"), 16)
    results["handles"][name] = query_raw(0x1234, ptr, length)

# Scalar offset/count boundary behavior. sizeof(x64 TEB) on this build is 0x1850.
scalars = {}
for offset, count in [
    (0, 0), (0, 1), (0, 0x184F), (0, 0x1850), (0, 0x1851),
    (0x184F, 1), (0x1850, 1), (0x184E, 2), (0x184F, 2),
    (0x1000, 1), (0x1000, 0x850), (0x1000, 0x851),
    (0xFFFFFFFF, 1), (0xFFFFFFF0, 0x20),
]:
    scalars[f"{offset:x}+{count:x}"] = teb_query(-2, offset, count)
results["scalars"] = scalars

# Null/invalid destination pointers and null input structure.
for label, dest in [("null_destination", 0), ("invalid_low_destination", 1), ("canonical_hole_destination", 0x0000800000000000)]:
    header, ptr = pack_header(dest, 0x30, 8)
    results[label] = query_raw(-2, ptr, 16)
results["null_input_structure"] = query_raw(-2, None, 16)
results["null_return_length"] = teb_query(-2, ret=False)

# Read-only destination: success must not write, invalid writable probing must fault.
page = kernel32.VirtualAlloc(None, 4096, 0x1000, 0x04)  # MEM_COMMIT, PAGE_READWRITE
if page:
    old = U()
    if kernel32.VirtualProtect(page, 4096, 0x02, ctypes.byref(old)):  # PAGE_READONLY
        header, ptr = pack_header(page, 0x30, 8)
        results["readonly_destination"] = query_raw(-2, ptr, 16)
        kernel32.VirtualProtect(page, 4096, old.value, ctypes.byref(old))
    kernel32.VirtualFree(page, 0, 0x8000)

# Copy behavior and selected target facts.
fields = {}
for offset, count in [(0, 0x40), (0x30, 8), (0x60, 8), (0x1848, 8)]:
    fields[f"{offset:x}+{count:x}"] = teb_query(-2, offset, count)
results["copied_fields"] = fields

# Validation ordering across structural probing, handle resolution, access checks,
# scalar validation, and destination probing.
def packed_query(handle, destination, offset, count, misalign=0):
    backing = (ctypes.c_ubyte * 32)()
    ptr = ((ctypes.addressof(backing) + 7) & ~7) + misalign
    ctypes.memmove(ptr, int(destination).to_bytes(8, "little") + int(offset).to_bytes(4, "little") + int(count).to_bytes(4, "little"), 16)
    return query_raw(handle, ptr, 16)

ordering = {}
valid_dest = (ctypes.c_ubyte * 8)()
valid_dest_address = ctypes.addressof(valid_dest)
backing, misaligned_one = pack_header(valid_dest_address, 0x30, 8)
misaligned_one += 1
ordering["misalignment1_bogus"] = query_raw(0x1234, misaligned_one, 16)
ordering["null_input_bogus"] = query_raw(0x1234, None, 16)
for label, handle in [("pseudo", -2), ("bogus", 0x1234), ("process", -1)]:
    for offset, count in [(0, 0), (0x1850, 1), (0xFFFFFFFF, 1)]:
        ordering[f"{label}_badscalar_{offset:x}_{count:x}"] = packed_query(handle, valid_dest_address, offset, count)
for destination_name, destination in [("null", 0), ("low", 1), ("hole", 0x0000800000000000)]:
    ordering[f"bogus_baddestination_{destination_name}"] = packed_query(0x1234, destination, 0x30, 8)
    ordering[f"process_baddestination_{destination_name}"] = packed_query(-1, destination, 0x30, 8)
    ordering[f"pseudo_baddestination_{destination_name}"] = packed_query(-2, destination, 0x30, 8)
for offset, count in [(0, 0), (0x1850, 1), (0xFFFFFFFF, 1)]:
    ordering[f"pseudo_badscalar_nulldestination_{offset:x}_{count:x}"] = packed_query(-2, 0, offset, count)
for access_mask, label in [(0, "noaccess"), (0x1FFFFF, "full")]:
    duplicated = H()
    if nt.NtDuplicateObject(H(-1), H(-2), H(-1), ctypes.byref(duplicated), access_mask, 0, 0) == 0:
        ordering[f"{label}_badscalar"] = packed_query(duplicated.value, valid_dest_address, 0, 0)
        ordering[f"{label}_baddestination"] = packed_query(duplicated.value, 1, 0x30, 8)
        nt.NtClose(duplicated)
results["validation_ordering"] = ordering

# Whether failure mutates ReturnLength or input header.
dest = (ctypes.c_ubyte * 8)()
header, ptr = pack_header(ctypes.addressof(dest), 0, 0)
before = ctypes.string_at(ptr, 16).hex()
ret = U(0x12345678)
status = nt.NtQueryInformationThread(H(-2), 26, ptr, 16, ctypes.byref(ret))
results["failure_atomicity"] = {
    "status": hx(status),
    "return_length": hex(ret.value),
    "header_unchanged": before == ctypes.string_at(ptr, 16).hex(),
}

with open(OUT, "w", encoding="utf-8") as f:
    json.dump({"class": 26, "results": results}, f, indent=2, sort_keys=True)
print(OUT)
for key in ["lengths", "input_alignment", "access", "handles", "scalars", "failure_atomicity"]:
    print(key, json.dumps(results[key], sort_keys=True)[:1800])
