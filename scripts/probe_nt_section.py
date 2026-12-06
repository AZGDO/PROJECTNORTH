"""Black-box probe for NtCreateSection/NtMapViewOfSection on Windows."""
import ctypes, json, sys
from ctypes import wintypes
n=ctypes.WinDLL('ntdll')
n.NtCreateSection.restype=ctypes.c_long
n.NtCreateSection.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
n.NtMapViewOfSection.restype=ctypes.c_long
n.NtMapViewOfSection.argtypes=[wintypes.HANDLE,wintypes.HANDLE,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD]
n.NtUnmapViewOfSection.restype=ctypes.c_long
n.NtUnmapViewOfSection.argtypes=[wintypes.HANDLE,ctypes.c_void_p]
n.NtClose.restype=ctypes.c_long; n.NtClose.argtypes=[wintypes.HANDLE]
n.NtOpenSection.restype=ctypes.c_long
n.NtOpenSection.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p]

def x(v): return f'0x{ctypes.c_ulong(v).value:08x}'
CURRENT=wintypes.HANDLE(-1).value
out={'windows_version':str(sys.getwindowsversion())}
PAGE_READWRITE=0x4; SEC_COMMIT=0x8000000; SECTION_ALL_ACCESS=0x000F001F
# create pagefile-backed section 64k
h=wintypes.HANDLE()
size=ctypes.c_ulonglong(0x10000)
st=n.NtCreateSection(ctypes.byref(h),SECTION_ALL_ACCESS,None,ctypes.byref(size),PAGE_READWRITE,SEC_COMMIT,None)
out['create_pagefile_64k']={'status':x(st),'handle':hex(h.value or 0)}
section=h.value
# map view whole
base=ctypes.c_void_p(0)
viewsize=ctypes.c_ulonglong(0)
st2=n.NtMapViewOfSection(h,CURRENT,ctypes.byref(base),None,0,None,ctypes.byref(viewsize),2,0,PAGE_READWRITE)
out['map_whole']={'status':x(st2),'base':hex(base.value or 0),'viewsize':hex(viewsize.value)}
# write/read through mapping
if st2==0 and base.value:
    ctypes.memmove(base,b'ABCD',4)
    buf=ctypes.create_string_buffer(4)
    ctypes.memmove(buf,base,4)
    out['write_read']={'data':buf.raw.hex()}
    st3=n.NtUnmapViewOfSection(CURRENT,base)
    out['unmap']={'status':x(st3)}
# create zero-size section
h2=wintypes.HANDLE()
zsize=ctypes.c_ulonglong(0)
st4=n.NtCreateSection(ctypes.byref(h2),SECTION_ALL_ACCESS,None,ctypes.byref(zsize),PAGE_READWRITE,SEC_COMMIT,None)
out['create_zero_size']={'status':x(st4)}
# create with bad protection
h3=wintypes.HANDLE()
size2=ctypes.c_ulonglong(0x1000)
st5=n.NtCreateSection(ctypes.byref(h3),SECTION_ALL_ACCESS,None,ctypes.byref(size2),0xdead,SEC_COMMIT,None)
out['create_bad_protect']={'status':x(st5)}
# map with invalid section handle
base2=ctypes.c_void_p(0)
vs2=ctypes.c_ulonglong(0)
st6=n.NtMapViewOfSection(wintypes.HANDLE(0xdead),CURRENT,ctypes.byref(base2),None,0,None,ctypes.byref(vs2),2,0,PAGE_READWRITE)
out['map_bad_handle']={'status':x(st6)}
# unmap unmapped address
st7=n.NtUnmapViewOfSection(CURRENT,ctypes.c_void_p(0x7fff0000))
out['unmap_unmapped']={'status':x(st7)}
if section: n.NtClose(wintypes.HANDLE(section))
print(json.dumps(out,indent=1))
