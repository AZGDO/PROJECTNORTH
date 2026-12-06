"""Black-box probe for NtProtectVirtualMemory on Windows."""
import ctypes, json, sys
from ctypes import wintypes
n=ctypes.WinDLL('ntdll')
n.NtAllocateVirtualMemory.restype=ctypes.c_long
n.NtAllocateVirtualMemory.argtypes=[wintypes.HANDLE,ctypes.POINTER(ctypes.c_void_p),ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t),wintypes.ULONG,wintypes.ULONG]
n.NtProtectVirtualMemory.restype=ctypes.c_long
n.NtProtectVirtualMemory.argtypes=[wintypes.HANDLE,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_size_t),wintypes.ULONG,ctypes.POINTER(wintypes.ULONG)]
n.NtFreeVirtualMemory.restype=ctypes.c_long
n.NtFreeVirtualMemory.argtypes=[wintypes.HANDLE,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_size_t),wintypes.ULONG]
CUR=wintypes.HANDLE(-1).value
COMMIT=0x1000; RESERVE=0x2000; RELEASE=0x8000
RW=0x4; RO=0x2; NA=0x1; XRW=0x40
def x(v): return f'0x{ctypes.c_ulong(v).value:08x}'
def alloc(base,size,typ,prot):
    b=ctypes.c_void_p(base); s=ctypes.c_size_t(size)
    st=n.NtAllocateVirtualMemory(CUR,ctypes.byref(b),0,ctypes.byref(s),typ,prot)
    return st,(b.value or 0),s.value
def protect(base,size,prot):
    b=ctypes.c_void_p(base); s=ctypes.c_size_t(size); old=wintypes.ULONG(0xdead)
    st=n.NtProtectVirtualMemory(CUR,ctypes.byref(b),ctypes.byref(s),prot,ctypes.byref(old))
    return {'status':x(st),'base':hex(b.value or 0),'size':hex(s.value),'old_protect':hex(old.value)}
def free(base):
    b=ctypes.c_void_p(base); s=ctypes.c_size_t(0)
    n.NtFreeVirtualMemory(CUR,ctypes.byref(b),ctypes.byref(s),RELEASE)
out={'windows_version':str(sys.getwindowsversion())}
st,base,sz=alloc(0,0x2000,RESERVE|COMMIT,RW)
out['protect_committed_ro']=protect(base,0x1000,RO)
out['protect_back_rw']=protect(base,0x1000,RW)
out['protect_noaccess']=protect(base,0x1000,NA)
out['protect_bad']=protect(base,0x1000,0x999)
out['protect_zero_size']=protect(base,0,RO)
free(base)
st,base2,sz2=alloc(0,0x2000,RESERVE,RW)
out['protect_reserved_uncommitted']=protect(base2,0x1000,RO)
free(base2)
out['protect_unallocated']=protect(0x70000000,0x1000,RO)
print(json.dumps(out,indent=2))
