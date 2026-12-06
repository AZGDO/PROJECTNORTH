"""Black-box probe for OBJ_INHERIT in OBJECT_ATTRIBUTES passed to NtCreateEvent on Windows."""
import ctypes, json, sys
from ctypes import wintypes
n=ctypes.WinDLL('ntdll')
n.NtCreateEvent.restype=ctypes.c_long
n.NtCreateEvent.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p,ctypes.c_int,wintypes.BOOL]
n.NtQueryObject.restype=ctypes.c_long
n.NtQueryObject.argtypes=[wintypes.HANDLE,ctypes.c_int,wintypes.LPVOID,wintypes.ULONG,ctypes.POINTER(wintypes.ULONG)]
n.NtClose.restype=ctypes.c_long; n.NtClose.argtypes=[wintypes.HANDLE]

class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_=[('Length',wintypes.ULONG),('RootDirectory',wintypes.HANDLE),
              ('ObjectName',ctypes.c_void_p),('Attributes',wintypes.ULONG),
              ('SecurityDescriptor',ctypes.c_void_p),('SecurityQualityOfService',ctypes.c_void_p)]
assert ctypes.sizeof(OBJECT_ATTRIBUTES)==48, ctypes.sizeof(OBJECT_ATTRIBUTES)

def x(v): return f'0x{ctypes.c_ulong(v).value:08x}'
def probe(attr):
    oa=OBJECT_ATTRIBUTES(); oa.Length=48; oa.Attributes=attr&0xffffffff
    h=wintypes.HANDLE()
    st=n.NtCreateEvent(ctypes.byref(h),0x1f0003,ctypes.byref(oa),0,False)
    r={'object_attributes':hex(attr),'create_status':x(st)}
    if st==0:
        b=(ctypes.c_ubyte*56)(); rl=wintypes.DWORD()
        qs=n.NtQueryObject(h,0,b,56,ctypes.byref(rl))
        r['query_status']=x(qs); r['basic_attributes']=int.from_bytes(bytes(b[:4]),'little')
        r['close_status']=x(n.NtClose(h))
    return r
out={'windows_version':str(sys.getwindowsversion()),
     'cases':[probe(a) for a in (0,2,8,10,0xffffffff)]}
print(json.dumps(out,indent=2))
