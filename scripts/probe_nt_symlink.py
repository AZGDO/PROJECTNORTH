"""Black-box probe for symbolic link object syscalls on Windows."""
import ctypes, json, sys
from ctypes import wintypes
n=ctypes.WinDLL('ntdll')
n.NtCreateSymbolicLinkObject.restype=ctypes.c_long
n.NtCreateSymbolicLinkObject.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p,ctypes.c_void_p]
n.NtOpenSymbolicLinkObject.restype=ctypes.c_long
n.NtOpenSymbolicLinkObject.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p]
n.NtQuerySymbolicLinkObject.restype=ctypes.c_long
n.NtQuerySymbolicLinkObject.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_void_p]
n.NtCreateDirectoryObject.restype=ctypes.c_long
n.NtCreateDirectoryObject.argtypes=[ctypes.POINTER(wintypes.HANDLE),wintypes.DWORD,ctypes.c_void_p]
n.NtClose.restype=ctypes.c_long; n.NtClose.argtypes=[wintypes.HANDLE]

class UNICODE_STRING(ctypes.Structure):
    _fields_=[('Length',ctypes.c_ushort),('MaximumLength',ctypes.c_ushort),('Buffer',ctypes.c_void_p)]
class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_=[('Length',wintypes.ULONG),('RootDirectory',wintypes.HANDLE),
              ('ObjectName',ctypes.c_void_p),('Attributes',wintypes.ULONG),
              ('SecurityDescriptor',ctypes.c_void_p),('SecurityQualityOfService',ctypes.c_void_p)]
def x(v): return f'0x{ctypes.c_ulong(v).value:08x}'
def make_us(s):
    buf=ctypes.create_unicode_buffer(s)
    us=UNICODE_STRING(); us.Length=len(s)*2; us.MaximumLength=us.Length+2
    us.Buffer=ctypes.cast(buf,ctypes.c_void_p).value
    return us,buf
def make_oa(name,root=None,attrs=0x40):
    us,buf=make_us(name)
    oa=OBJECT_ATTRIBUTES(); oa.Length=48; oa.ObjectName=ctypes.cast(ctypes.byref(us),ctypes.c_void_p)
    oa.Attributes=attrs; oa.RootDirectory=root
    return oa,us,buf
out={'windows_version':str(sys.getwindowsversion())}
# need a directory first since symlink names must live somewhere; use root namespace
dh=wintypes.HANDLE()
oa0,_u0,_b0=make_oa(r'\DevinProbeSymDir')
st0=n.NtCreateDirectoryObject(ctypes.byref(dh),0x000f,ctypes.byref(oa0))
out['create_dir']={'status':x(st0)}
# create symlink \DevinProbeSymDir\lnk -> \DevinProbeDir
h=wintypes.HANDLE()
oa,_u1,_b1=make_oa('lnk',root=dh)
target,_bt=make_us(r'\DevinProbeDir')
st=n.NtCreateSymbolicLinkObject(ctypes.byref(h),0x0001,ctypes.byref(oa),ctypes.byref(target))
out['create_link']={'status':x(st),'handle':hex(h.value or 0)}
link=h.value
# duplicate create
h2=wintypes.HANDLE()
oa2,_u2,_b2=make_oa('lnk',root=dh)
target2,_bt2=make_us(r'\DevinProbeDir')
st2=n.NtCreateSymbolicLinkObject(ctypes.byref(h2),0x0001,ctypes.byref(oa2),ctypes.byref(target2))
out['create_duplicate']={'status':x(st2)}
# open existing
h3=wintypes.HANDLE()
oa3,_u3,_b3=make_oa('lnk',root=dh)
st3=n.NtOpenSymbolicLinkObject(ctypes.byref(h3),0x0001,ctypes.byref(oa3))
out['open_existing']={'status':x(st3)}
# open missing
h4=wintypes.HANDLE()
oa4,_u4,_b4=make_oa('missing',root=dh)
st4=n.NtOpenSymbolicLinkObject(ctypes.byref(h4),0x0001,ctypes.byref(oa4))
out['open_missing']={'status':x(st4)}
# query target
if link:
    qbuf=ctypes.create_unicode_buffer(128)
    qus=UNICODE_STRING(); qus.Length=0; qus.MaximumLength=256
    qus.Buffer=ctypes.cast(qbuf,ctypes.c_void_p).value
    retlen=wintypes.ULONG(0)
    st5=n.NtQuerySymbolicLinkObject(wintypes.HANDLE(link),ctypes.byref(qus),ctypes.byref(retlen))
    out['query']={'status':x(st5),'target':qbuf.value,'len':qus.Length,'retlen':retlen.value}
    n.NtClose(wintypes.HANDLE(link))
# query with bad handle
qus2=UNICODE_STRING(); qus2.Length=0; qus2.MaximumLength=4
qb2=ctypes.create_unicode_buffer(8)
qus2.Buffer=ctypes.cast(qb2,ctypes.c_void_p).value
st6=n.NtQuerySymbolicLinkObject(wintypes.HANDLE(0xdead),ctypes.byref(qus2),None)
out['query_bad_handle']={'status':x(st6)}
if dh.value: n.NtClose(dh)
print(json.dumps(out,indent=1))
