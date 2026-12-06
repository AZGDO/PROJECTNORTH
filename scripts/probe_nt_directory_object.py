"""Black-box probe for NtCreateDirectoryObject/NtOpenDirectoryObject on Windows."""
import ctypes, json, sys
from ctypes import wintypes
n=ctypes.WinDLL('ntdll')
n.NtCreateDirectoryObject.restype=ctypes.c_long
n.NtCreateDirectoryObject.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p]
n.NtOpenDirectoryObject.restype=ctypes.c_long
n.NtOpenDirectoryObject.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p]
n.NtClose.restype=ctypes.c_long; n.NtClose.argtypes=[wintypes.HANDLE]
n.NtCreateEvent.restype=ctypes.c_long
n.NtCreateEvent.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p,ctypes.c_int,wintypes.BOOL]
n.RtlInitUnicodeString.argtypes=[ctypes.c_void_p,wintypes.LPCWSTR]

class UNICODE_STRING(ctypes.Structure):
    _fields_=[('Length',ctypes.c_ushort),('MaximumLength',ctypes.c_ushort),('Buffer',ctypes.c_void_p)]
class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_=[('Length',wintypes.ULONG),('RootDirectory',wintypes.HANDLE),
              ('ObjectName',ctypes.c_void_p),('Attributes',wintypes.ULONG),
              ('SecurityDescriptor',ctypes.c_void_p),('SecurityQualityOfService',ctypes.c_void_p)]

def x(v): return f'0x{ctypes.c_ulong(v).value:08x}'
def make_oa(name,root=None,attrs=0x40):
    buf=ctypes.create_unicode_buffer(name)
    us=UNICODE_STRING(); us.Length=len(name)*2; us.MaximumLength=us.Length+2
    us.Buffer=ctypes.cast(buf,ctypes.c_void_p).value
    oa=OBJECT_ATTRIBUTES(); oa.Length=48; oa.ObjectName=ctypes.cast(ctypes.byref(us),ctypes.c_void_p)
    oa.Attributes=attrs; oa.RootDirectory=root
    return oa,us,buf
out={'windows_version':str(sys.getwindowsversion())}
h=wintypes.HANDLE()
oa,us,_bufx=make_oa(r'\DevinProbeDir')
st=n.NtCreateDirectoryObject(ctypes.byref(h),0x000f,ctypes.byref(oa))
out['create_root_dir']={'status':x(st),'handle':hex(h.value or 0)}
dir_handle=h.value
# open existing
h2=wintypes.HANDLE()
oa2,us2,_bufx=make_oa(r'\DevinProbeDir')
st2=n.NtOpenDirectoryObject(ctypes.byref(h2),0x000f,ctypes.byref(oa2))
out['open_existing']={'status':x(st2)}
if h2.value: n.NtClose(h2)
# open missing
h3=wintypes.HANDLE()
oa3,us3,_bufx=make_oa(r'\DevinProbeMissing')
st3=n.NtOpenDirectoryObject(ctypes.byref(h3),0x000f,ctypes.byref(oa3))
out['open_missing']={'status':x(st3)}
# create duplicate directory
h4=wintypes.HANDLE()
oa4,us4,_bufx=make_oa(r'\DevinProbeDir')
st4=n.NtCreateDirectoryObject(ctypes.byref(h4),0x000f,ctypes.byref(oa4))
out['create_duplicate']={'status':x(st4)}
if h4.value: n.NtClose(h4)
# create event inside directory via root handle (relative name)
he=wintypes.HANDLE()
oae,use,_bufx=make_oa('ProbeEventInDir',root=wintypes.HANDLE(dir_handle))
ste=n.NtCreateEvent(ctypes.byref(he),0x1f0003,ctypes.byref(oae),0,False)
out['create_event_in_dir']={'status':x(ste)}
if he.value: n.NtClose(he)
# create event with absolute name and nonzero root (should be invalid/object path?)
he2=wintypes.HANDLE()
oae2,use2,_bufx=make_oa(r'\AbsoluteEvent',root=wintypes.HANDLE(dir_handle))
ste2=n.NtCreateEvent(ctypes.byref(he2),0x1f0003,ctypes.byref(oae2),0,False)
out['create_absolute_with_root']={'status':x(ste2)}
if he2.value: n.NtClose(he2)
# null object attributes directory create
h5=wintypes.HANDLE()
st5=n.NtCreateDirectoryObject(ctypes.byref(h5),0x000f,None)
out['create_null_attributes']={'status':x(st5)}
if h5.value: n.NtClose(h5)
if dir_handle: n.NtClose(wintypes.HANDLE(dir_handle))
print(json.dumps(out,indent=2))
