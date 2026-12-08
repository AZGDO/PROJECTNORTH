"""Black-box probe for shared pagefile-backed section view semantics on Windows."""
import ctypes, json, sys, uuid
from ctypes import wintypes

n = ctypes.WinDLL('ntdll')
n.NtCreateSection.restype = ctypes.c_long
n.NtCreateSection.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
n.NtMapViewOfSection.restype = ctypes.c_long
n.NtMapViewOfSection.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
n.NtUnmapViewOfSection.restype = ctypes.c_long
n.NtUnmapViewOfSection.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
n.NtClose.restype = ctypes.c_long
n.NtClose.argtypes = [wintypes.HANDLE]

def x(v):
    return f'0x{ctypes.c_ulong(v).value:08x}'

def create_section(size):
    h = wintypes.HANDLE()
    large = ctypes.c_ulonglong(size)
    st = n.NtCreateSection(ctypes.byref(h), 0x000F001F, None, ctypes.byref(large), 0x4, 0x8000000, None)
    return st, h.value

def map_view(handle, size=0, offset=0, protect=0x4):
    base = ctypes.c_void_p(0)
    viewsize = ctypes.c_ulonglong(size)
    section_offset = ctypes.c_ulonglong(offset)
    st = n.NtMapViewOfSection(
        wintypes.HANDLE(handle), wintypes.HANDLE(-1).value, ctypes.byref(base), None,
        0, ctypes.byref(section_offset), ctypes.byref(viewsize), 2, 0, protect,
    )
    return {'status': x(st), 'base': hex(base.value or 0), 'base_value': base.value or 0, 'viewsize': hex(viewsize.value)}

def read_byte(addr):
    buf = ctypes.create_string_buffer(1)
    ctypes.memmove(buf, int(addr), 1)
    return buf.raw.hex()

def write_byte(addr, value):
    ctypes.memmove(int(addr), bytes([value]), 1)

out = {'probe': 'NtMapViewOfSection sharing', 'windows_version': str(sys.getwindowsversion()), 'run': uuid.uuid4().hex}
st, section = create_section(0x2000)
out['create'] = {'status': x(st), 'handle': hex(section or 0)}
if st == 0:
    first = map_view(section)
    second = map_view(section)
    out['first'] = {k: v for k, v in first.items() if k != 'base_value'}
    out['second'] = {k: v for k, v in second.items() if k != 'base_value'}
    if first['status'] == '0x00000000' and second['status'] == '0x00000000':
        write_byte(first['base_value'], 0x41)
        write_byte(second['base_value'] + 0x1000, 0x42)
        out['sharing'] = {
            'first_reads_first': read_byte(first['base_value']),
            'second_reads_first_write': read_byte(second['base_value']),
            'first_reads_second_write': read_byte(first['base_value'] + 0x1000),
            'distinct_bases': first['base_value'] != second['base_value'],
        }
        close_status = n.NtClose(wintypes.HANDLE(section))
        out['close_section_with_views'] = {'status': x(close_status)}
        write_byte(first['base_value'] + 1, 0x43)
        out['after_close'] = {'second_reads_new_write': read_byte(second['base_value'] + 1)}
        unmap_first = n.NtUnmapViewOfSection(wintypes.HANDLE(-1).value, ctypes.c_void_p(first['base_value']))
        out['unmap_first'] = {'status': x(unmap_first)}
        write_byte(second['base_value'] + 2, 0x44)
        out['after_unmap_first'] = {'second_still_writable': read_byte(second['base_value'] + 2)}
        unmap_second = n.NtUnmapViewOfSection(wintypes.HANDLE(-1).value, ctypes.c_void_p(second['base_value']))
        out['unmap_second'] = {'status': x(unmap_second)}

for requested in (1, 0x401, 0x1000, 0x1001, 0x2000):
    st, h = create_section(0x2000)
    if st != 0:
        out[f'size_{requested:x}'] = {'create_status': x(st)}
        continue
    mapped = map_view(h, requested)
    result = {k: v for k, v in mapped.items() if k != 'base_value'}
    if mapped['status'] == '0x00000000':
        n.NtUnmapViewOfSection(wintypes.HANDLE(-1).value, ctypes.c_void_p(mapped['base_value']))
    n.NtClose(wintypes.HANDLE(h))
    out[f'size_{requested:x}'] = result

for offset in (0, 1, 0x1000, 0x10000):
    st, h = create_section(0x2000)
    if st != 0:
        out[f'offset_{offset:x}'] = {'create_status': x(st)}
        continue
    mapped = map_view(h, 0, offset)
    result = {k: v for k, v in mapped.items() if k != 'base_value'}
    if mapped['status'] == '0x00000000':
        write_byte(mapped['base_value'], 0x51)
        result['write0'] = read_byte(mapped['base_value'])
        n.NtUnmapViewOfSection(wintypes.HANDLE(-1).value, ctypes.c_void_p(mapped['base_value']))
    n.NtClose(wintypes.HANDLE(h))
    out[f'offset_{offset:x}'] = result

print(json.dumps(out, indent=1))
