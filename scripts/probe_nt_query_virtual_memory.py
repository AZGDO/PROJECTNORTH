"""Black-box probe for NtQueryVirtualMemory MemoryBasicInformation on Windows."""
import ctypes, json, sys
from ctypes import wintypes
n=ctypes.WinDLL('ntdll')
n.NtAllocateVirtualMemory.restype=ctypes.c_long
n.NtAllocateVirtualMemory.argtypes=[wintypes.HANDLE,ctypes.POINTER(ctypes.c_void_p),ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t),wintypes.ULONG,wintypes.ULONG]
n.NtQueryVirtualMemory.restype=ctypes.c_long
n.NtQueryVirtualMemory.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_int,wintypes.LPVOID,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
n.NtFreeVirtualMemory.restype=ctypes.c_long
n.NtFreeVirtualMemory.argtypes=[wintypes.HANDLE,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_size_t),wintypes.ULONG]
CUR=wintypes.HANDLE(-1).value
COMMIT=0x1000; RESERVE=0x2000; RELEASE=0x8000; RW=0x4
def x(v): return f'0x{ctypes.c_ulong(v).value:08x}'
out={'windows_version':str(sys.getwindowsversion())}
b=ctypes.c_void_p(0); sz=ctypes.c_size_t(0x2000)
n.NtAllocateVirtualMemory(CUR,ctypes.byref(b),0,ctypes.byref(sz),RESERVE|COMMIT,RW)
base=b.value
def query(addr,length=48,cls=0):
    buf=(ctypes.c_ubyte*64)(); rl=ctypes.c_size_t(0)
    st=n.NtQueryVirtualMemory(CUR,addr,cls,buf,length,ctypes.byref(rl))
    data=bytes(buf)
    r={'status':x(st),'return_length':hex(rl.value)}
    if st==0:
        r['base_address']=hex(int.from_bytes(data[0:8],'little'))
        r['allocation_base']=hex(int.from_bytes(data[8:16],'little'))
        r['allocation_protect']=hex(int.from_bytes(data[16:20],'little'))
        r['region_size']=hex(int.from_bytes(data[24:32],'little'))
        r['state']=hex(int.from_bytes(data[32:36],'little'))
        r['protect']=hex(int.from_bytes(data[36:40],'little'))
        r['type']=hex(int.from_bytes(data[40:44],'little'))
    return r
out['query_committed']=query(base)
out['query_mid_region_unaligned']=query(base+0x111)
out['query_short_length']=query(base,20)
out['query_zero_length']=query(base,0)
out['query_bad_class']=query(base,48,7)
out['query_unallocated']=query(0x70000000)
out['query_null_return_length_ok']='skipped-ctypes-requires-pointer'
bb=ctypes.c_void_p(base); ss=ctypes.c_size_t(0)
n.NtFreeVirtualMemory(CUR,ctypes.byref(bb),ctypes.byref(ss),RELEASE)
print(json.dumps(out,indent=2))
