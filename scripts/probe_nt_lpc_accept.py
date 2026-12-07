import ctypes, threading, os, time
from ctypes import wintypes as wt

nt=ctypes.windll.ntdll
NTSTATUS=ctypes.c_ulong
HANDLE=ctypes.c_void_p
PVOID=ctypes.c_void_p
ULONG=wt.ULONG
USHORT=wt.USHORT
BOOLEAN=ctypes.c_ubyte

class UNICODE_STRING(ctypes.Structure):
    _fields_=[('Length',USHORT),('MaximumLength',USHORT),('Buffer',wt.LPWSTR)]

class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_=[('Length',ULONG),('RootDirectory',HANDLE),('ObjectName',ctypes.POINTER(UNICODE_STRING)),('Attributes',ULONG),('SecurityDescriptor',PVOID),('SecurityQualityOfService',PVOID)]

def ustr(s):
    buf=ctypes.create_unicode_buffer(s)
    us=UNICODE_STRING(len(s)*2,(len(s)+1)*2,ctypes.cast(buf,wt.LPWSTR))
    return us,buf

def status(x):
    x &= 0xffffffff
    return hex(x)

nt.NtCreatePort.argtypes=[ctypes.POINTER(HANDLE),ctypes.POINTER(OBJECT_ATTRIBUTES),ULONG,ULONG,ULONG]
nt.NtCreatePort.restype=NTSTATUS
nt.NtConnectPort.argtypes=[ctypes.POINTER(HANDLE),ctypes.POINTER(UNICODE_STRING),PVOID,PVOID,PVOID,ctypes.POINTER(ULONG),PVOID,ctypes.POINTER(ULONG)]
nt.NtConnectPort.restype=NTSTATUS
nt.NtListenPort.argtypes=[HANDLE,PVOID]
nt.NtListenPort.restype=NTSTATUS
nt.NtAcceptConnectPort.argtypes=[ctypes.POINTER(HANDLE),PVOID,PVOID,BOOLEAN,PVOID,PVOID]
nt.NtAcceptConnectPort.restype=NTSTATUS
nt.NtCompleteConnectPort.argtypes=[HANDLE]
nt.NtCompleteConnectPort.restype=NTSTATUS
nt.NtRequestWaitReplyPort.argtypes=[HANDLE,PVOID,PVOID]
nt.NtRequestWaitReplyPort.restype=NTSTATUS
nt.NtReplyWaitReceivePort.argtypes=[HANDLE,PVOID,PVOID,PVOID]
nt.NtReplyWaitReceivePort.restype=NTSTATUS
nt.NtReplyPort.argtypes=[HANDLE,PVOID]
nt.NtReplyPort.restype=NTSTATUS
nt.NtClose.argtypes=[HANDLE]
nt.NtClose.restype=NTSTATUS

name=chr(92)+'RPC Control'+chr(92)+'NorthProbeAccept%d'%os.getpid()
us,ubuf=ustr(name)
oa=OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES),None,ctypes.pointer(us),0x40,None,None)
server=HANDLE()
st=nt.NtCreatePort(ctypes.byref(server),ctypes.byref(oa),0x100,0x288,0)
print('create',status(st),'server',hex(server.value or 0),flush=True)
if st: raise SystemExit

result={}
def connect_thread():
    client=HANDLE()
    maxsize=ULONG()
    info=ctypes.create_string_buffer(b'abc',4)
    infolen=ULONG(3)
    result['st']=nt.NtConnectPort(ctypes.byref(client),ctypes.pointer(us),None,None,None,ctypes.byref(maxsize),info,ctypes.byref(infolen))
    result['client']=client.value
    result['maxsize']=maxsize.value
    result['infolen']=infolen.value

th=threading.Thread(target=connect_thread,daemon=True)
th.start()
time.sleep(0.2)
req=ctypes.create_string_buffer(0x300)
st=nt.NtListenPort(server,req)
print('listen',status(st),'lens',hex(int.from_bytes(req.raw[:4],'little')),'first64',req.raw[:64].hex(),flush=True)
for mode in ['nullview']:
    comm=HANDLE()
    st=nt.NtAcceptConnectPort(ctypes.byref(comm),None,req,1,None,None)
    print('accept',mode,status(st),'comm',hex(comm.value or 0),flush=True)
    if st==0 and comm.value:
        stc=nt.NtCompleteConnectPort(comm)
        print('complete',status(stc),flush=True)
th.join(3)
print('connectdone',hex(result.get('st',0xdeadbeef)),'client',hex(result.get('client') or 0),'maxsize',hex(result.get('maxsize') or 0),'inflen',hex(result.get('inflen') or 0),flush=True)

# Exercise a synchronous request/reply round trip over the accepted pair.
if result.get('client') and 'comm' in locals() and comm.value:
    call={}
    def client_request():
        reqmsg=ctypes.create_string_buffer(0x300)
        replymsg=ctypes.create_string_buffer(0x300)
        payload=b'ping'
        total=0x28+len(payload)
        reqmsg[0:2]=len(payload).to_bytes(2,'little')
        reqmsg[2:4]=total.to_bytes(2,'little')
        reqmsg[4:6]=(1).to_bytes(2,'little')
        reqmsg[16:20]=(123).to_bytes(4,'little')
        reqmsg[0x28:0x28+len(payload)]=payload
        call['st']=nt.NtRequestWaitReplyPort(HANDLE(result['client']),reqmsg,replymsg)
        call['reply']=replymsg.raw[:64].hex()
        call['lens']=int.from_bytes(replymsg.raw[:4],'little')
        call['payload']=replymsg.raw[0x28:0x2c].hex()
    ct=threading.Thread(target=client_request,daemon=True)
    ct.start()
    time.sleep(0.2)
    recv=ctypes.create_string_buffer(0x300)
    sts=nt.NtReplyWaitReceivePort(comm,None,None,recv)
    print('serverreceive',status(sts),'lens',hex(int.from_bytes(recv.raw[:4],'little')),'type',hex(int.from_bytes(recv.raw[4:6],'little')),'first64',recv.raw[:64].hex(),flush=True)
    response=ctypes.create_string_buffer(0x300)
    ctypes.memmove(response, recv, 0x28)
    payload=b'pong'
    total=0x28+len(payload)
    response[0:2]=len(payload).to_bytes(2,'little')
    response[2:4]=total.to_bytes(2,'little')
    response[4:6]=(2).to_bytes(2,'little')
    response[16:20]=recv.raw[16:20]
    response[0x28:0x28+len(payload)]=payload
    strp=nt.NtReplyPort(comm,response)
    print('serverreply',status(strp),flush=True)
    ct.join(3)
    print('clientrequest',status(call.get('st',0xdeadbeef)),'replylens',hex(call.get('lens') or 0),'payload',call.get('payload'),'first64',call.get('reply'),flush=True)

# close best effort
for h in [result.get('client'),comm.value if 'comm' in locals() else None,server.value]:
    if h: print('close',hex(h),status(nt.NtClose(HANDLE(h))),flush=True)
