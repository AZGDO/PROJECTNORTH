"""Black-box probe for ObjectHandleFlagInformation on Windows."""
import ctypes, json, sys
from ctypes import wintypes
n=ctypes.WinDLL('ntdll'); k=ctypes.WinDLL('kernel32')
k.CreateEventW.restype=wintypes.HANDLE; k.CreateEventW.argtypes=[wintypes.LPVOID,wintypes.BOOL,wintypes.BOOL,wintypes.LPCWSTR]
k.CloseHandle.argtypes=[wintypes.HANDLE]
n.NtSetInformationObject.restype=ctypes.c_long; n.NtSetInformationObject.argtypes=[wintypes.HANDLE,ctypes.c_int,wintypes.LPVOID,wintypes.ULONG]
n.NtQueryObject.restype=ctypes.c_long; n.NtQueryObject.argtypes=[wintypes.HANDLE,ctypes.c_int,wintypes.LPVOID,wintypes.ULONG,ctypes.POINTER(wintypes.ULONG)]
n.NtClose.restype=ctypes.c_long; n.NtClose.argtypes=[wintypes.HANDLE]
def x(v): return f'0x{ctypes.c_ulong(v).value:08x}'
def query_attrs(h):
 b=(ctypes.c_ubyte*56)(); r=wintypes.DWORD(); st=n.NtQueryObject(h,0,b,56,ctypes.byref(r)); return {'status':x(st),'attributes':int.from_bytes(bytes(b[:4]),'little')}
def setflags(h,data):
 b=(ctypes.c_ubyte*max(len(data),1)).from_buffer_copy(data or b'\0'); return x(n.NtSetInformationObject(h,4,b,len(data)))
out={'windows_version':str(sys.getwindowsversion())}

# Individual bit mapping: byte0 = Inherit, byte1 = ProtectFromClose
h=k.CreateEventW(None,True,False,None); out['initial']=query_attrs(h)
out['set_inherit_only']=setflags(h,b'\x01\x00'); out['after_inherit_only']=query_attrs(h)
out['set_protect_only']=setflags(h,b'\x00\x01'); out['after_protect_only']=query_attrs(h)
out['close_protected']=x(n.NtClose(h))
out['set_both']=setflags(h,b'\x01\x01'); out['after_both']=query_attrs(h)
out['close_protected_both']=x(n.NtClose(h))
out['set_two_bytes']=out['set_both']
out['after_set']=out['after_both']
out['set_eight_bytes']=setflags(h,b'\x01\x01'+b'\0'*6)
out['set_one_byte']=setflags(h,b'\x01')
out['bad_class']=x(n.NtSetInformationObject(h,42,(ctypes.c_ubyte*2)(1,1),2))
out['unprotect']=setflags(h,b'\x01\x00'); out['after_unprotect']=query_attrs(h)
out['close_unprotected']=x(n.NtClose(h)); out['close_again']=x(n.NtClose(h))
print(json.dumps(out,indent=2))
