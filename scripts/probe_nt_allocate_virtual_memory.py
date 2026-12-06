"""Black-box probe for NtAllocateVirtualMemory/NtFreeVirtualMemory on Windows."""
import ctypes, json, sys
from ctypes import wintypes
n=ctypes.WinDLL('ntdll')
n.NtAllocateVirtualMemory.restype=ctypes.c_long
n.NtAllocateVirtualMemory.argtypes=[wintypes.HANDLE,ctypes.POINTER(ctypes.c_void_p),ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t),wintypes.ULONG,wintypes.ULONG]
n.NtFreeVirtualMemory.restype=ctypes.c_long
n.NtFreeVirtualMemory.argtypes=[wintypes.HANDLE,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_size_t),wintypes.ULONG]
CUR=wintypes.HANDLE(-1).value
COMMIT=0x1000; RESERVE=0x2000; RELEASE=0x8000; DECOMMIT=0x4000
RW=0x4; RO=0x2; NA=0x1; XRW=0x40
def x(v): return f'0x{ctypes.c_ulong(v).value:08x}'
def alloc(base,size,typ,prot,zerobits=0):
    b=ctypes.c_void_p(base); s=ctypes.c_size_t(size)
    st=n.NtAllocateVirtualMemory(CUR,ctypes.byref(b),zerobits,ctypes.byref(s),typ,prot)
    return {'status':x(st),'base':hex(b.value or 0),'size':hex(s.value)}
def free(base,size,typ):
    b=ctypes.c_void_p(base); s=ctypes.c_size_t(size)
    st=n.NtFreeVirtualMemory(CUR,ctypes.byref(b),ctypes.byref(s),typ)
    return {'status':x(st),'base':hex(b.value or 0),'size':hex(s.value)}
out={'windows_version':str(sys.getwindowsversion())}

r=alloc(0,0x1000,RESERVE|COMMIT,RW); out['reserve_commit_zero_base']=r
main_base=int(r['base'],16)
out['base_64k_aligned']=bool(main_base and main_base%0x10000==0)
out['base_page_aligned']=bool(main_base and main_base%0x1000==0)
out['zero_size']=alloc(0,0,RESERVE|COMMIT,RW)
out['commit_only_free_memory']=alloc(0,0x1000,COMMIT,RW)
co_base=int(out['commit_only_free_memory']['base'],16)
out['readonly_protect']=alloc(0,0x1000,RESERVE|COMMIT,RO)
ro_base=int(out['readonly_protect']['base'],16)
out['execute_readwrite_protect']=alloc(0,0x1000,RESERVE|COMMIT,XRW)
xrw_base=int(out['execute_readwrite_protect']['base'],16)
out['bad_protect']=alloc(0,0x1000,RESERVE|COMMIT,0x999)
out['release_type_on_allocate']=alloc(0,0x1000,RELEASE,RW)
out['no_type_bits']=alloc(0,0x1000,0,RW)

# reserve-only, then commit inside with unaligned base/size
r2=alloc(0,0x20000,RESERVE,RW); out['reserve_only']=r2
res_base=int(r2['base'],16)
out['commit_inside_unaligned_base']=alloc(res_base+0x1123,0x2345,COMMIT,RW)
out['commit_over_committed']=alloc(res_base,0x1000,COMMIT,RW)
out['reserve_over_reserved']=alloc(res_base,0x1000,RESERVE,RW)

# free semantics
out['free_release_exact']=free(res_base,0,RELEASE)
out['free_release_again']=free(res_base,0,RELEASE)
out['free_unaligned_base']=free(main_base+0x111,0,RELEASE)
out['free_decommit_partial']=free(main_base,0x800,DECOMMIT)
out['free_release_after_decommit']=free(main_base,0,RELEASE)
out['free_release_with_nonzero_size']=free(co_base,0x1000,RELEASE)
out['free_release_ro']=free(ro_base,0,RELEASE)
out['free_release_xrw']=free(xrw_base,0,RELEASE)
print(json.dumps(out,indent=2))
