/* Clean-room WDM PE32+ native driver fixture exercising 16 real ntoskrnl.exe
 * security / cancel / session / event / paging imports. No Microsoft headers.
 */

typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef short int16_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned long long uint64_t;

typedef int32_t NTSTATUS;

#define STATUS_SUCCESS ((NTSTATUS)0x00000000)
#define FILE_DEVICE_DISK_FILE_SYSTEM 0x00000008u
#define IRP_MJ_CREATE 0x00u
#define IRP_MJ_CLOSE 0x02u
#define IRP_MJ_DEVICE_CONTROL 0x0Eu
#define IO_NO_INCREMENT ((int8_t)0)
#define SECURITY_DESCRIPTOR_REVISION 1u
#define ACL_REVISION 2u
#define GENERIC_ALL 0x10000000u
#define DACL_SECURITY_INFORMATION 0x00000004u
#define PART_DRV_IO_INFO 0xCAFEULL

typedef struct _UNICODE_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Pad;
    const uint16_t *Buffer;
} UNICODE_STRING;

typedef struct _IO_STATUS_BLOCK {
    NTSTATUS Status;
    uint32_t Pad;
    uint64_t Information;
} IO_STATUS_BLOCK;

typedef struct _IRP_HEAD {
    uint8_t HeaderPad[0x30];
    IO_STATUS_BLOCK IoStatus;
} IRP_HEAD;

typedef struct _DRIVER_OBJECT_HEAD {
    int16_t Type;
    int16_t Size;
    uint32_t Pad0;
    void *DeviceObject;
    uint32_t Flags;
    uint32_t Pad1;
    void *DriverStart;
    uint32_t DriverSize;
    uint32_t Pad2;
    void *DriverSection;
    void *DriverExtension;
    UNICODE_STRING DriverName;
    UNICODE_STRING *HardwareDatabase;
    void *FastIoDispatch;
    void *DriverInit;
    void *DriverStartIo;
    void *DriverUnload;
    void *MajorFunction[28];
} DRIVER_OBJECT_HEAD;

_Static_assert(__builtin_offsetof(DRIVER_OBJECT_HEAD, DriverUnload) == 0x68, "DriverUnload offset");
_Static_assert(__builtin_offsetof(DRIVER_OBJECT_HEAD, MajorFunction) == 0x70, "MajorFunction offset");
_Static_assert(__builtin_offsetof(IRP_HEAD, IoStatus) == 0x30, "IRP.IoStatus offset");
_Static_assert(__builtin_offsetof(IRP_HEAD, IoStatus.Status) == 0x30, "IRP.IoStatus.Status offset");
_Static_assert(__builtin_offsetof(IRP_HEAD, IoStatus.Information) == 0x38, "IRP.IoStatus.Information offset");

__declspec(dllimport) void RtlInitUnicodeString(UNICODE_STRING *DestinationString, const uint16_t *SourceString);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *DriverObject,
    uint32_t DeviceExtensionSize,
    UNICODE_STRING *DeviceName,
    uint32_t DeviceType,
    uint32_t DeviceCharacteristics,
    uint8_t Exclusive,
    void **DeviceObject
);
__declspec(dllimport) void IoDeleteDevice(void *DeviceObject);
__declspec(dllimport) void IofCompleteRequest(void *Irp, int8_t PriorityBoost);

__declspec(dllimport) uint32_t RtlLengthSid(void *Sid);
__declspec(dllimport) NTSTATUS RtlCreateAcl(void *Acl, uint32_t AclLength, uint32_t AclRevision);
__declspec(dllimport) NTSTATUS RtlAddAccessAllowedAce(void *Acl, uint32_t AceRevision, uint32_t AccessMask, void *Sid);
__declspec(dllimport) NTSTATUS RtlCreateSecurityDescriptor(void *SecurityDescriptor, uint32_t Revision);
__declspec(dllimport) NTSTATUS RtlSetDaclSecurityDescriptor(
    void *SecurityDescriptor,
    uint8_t DaclPresent,
    void *Dacl,
    uint8_t DaclDefaulted
);
__declspec(dllimport) NTSTATUS ObSetSecurityObjectByPointer(
    void *Object,
    uint32_t SecurityInformation,
    void *SecurityDescriptor
);

__declspec(dllimport) void IoAcquireCancelSpinLock(uint8_t *Irql);
__declspec(dllimport) void IoReleaseCancelSpinLock(uint8_t Irql);
__declspec(dllimport) NTSTATUS IoGetRequestorSessionId(void *Irp, uint32_t *SessionId);

__declspec(dllimport) int32_t KeResetEvent(void *Event);
__declspec(dllimport) int32_t KeReadStateEvent(void *Event);

__declspec(dllimport) void MmPageEntireDriver(void *AddressWithinSection);

static const uint16_t g_part_dev_name[] = u"\\Device\\NorthPartDrv";
/* Minimal synthetic S-1-1-0 (Everyone) SID: rev=1, subauth_count=1, authority=1, rid=0 (12 bytes) */
static uint8_t g_everyone_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };

static NTSTATUS PartDispatch(void *DeviceObject, void *Irp) {
    (void)DeviceObject;
    if (Irp != (void *)0) {
        uint8_t cancel_irql = 0u;
        uint32_t session_id = 0u;
        IRP_HEAD *irp = (IRP_HEAD *)Irp;

        IoAcquireCancelSpinLock(&cancel_irql);
        IoReleaseCancelSpinLock(cancel_irql);
        (void)IoGetRequestorSessionId(Irp, &session_id);

        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = PART_DRV_IO_INFO;
        IofCompleteRequest(Irp, IO_NO_INCREMENT);
    }
    return STATUS_SUCCESS;
}

static void PartUnload(void *DriverObject) {
    if (DriverObject != (void *)0) {
        DRIVER_OBJECT_HEAD *drv = (DRIVER_OBJECT_HEAD *)DriverObject;
        if (drv->DeviceObject != (void *)0) {
            IoDeleteDevice(drv->DeviceObject);
        }
    }
}

NTSTATUS DriverEntry(void *DriverObject, void *RegistryPath) {
    (void)RegistryPath;
    UNICODE_STRING dev_name;
    void *dev_obj = (void *)0;
    uint8_t acl_buf[64];
    uint8_t sd_buf[40];
    uint8_t event_buf[32];
    uint32_t sid_len;
    NTSTATUS status;

    RtlInitUnicodeString(&dev_name, g_part_dev_name);
    status = IoCreateDevice(
        DriverObject,
        0u,
        &dev_name,
        FILE_DEVICE_DISK_FILE_SYSTEM,
        0u,
        0u,
        &dev_obj
    );
    if (status < 0) {
        return status;
    }

    sid_len = RtlLengthSid(g_everyone_sid);
    if (sid_len == 0u || sid_len > 32u) {
        if (dev_obj != (void *)0) {
            IoDeleteDevice(dev_obj);
        }
        return -1073741811; /* STATUS_INVALID_PARAMETER */
    }

    status = RtlCreateAcl(acl_buf, 64u, ACL_REVISION);
    if (status < 0) {
        if (dev_obj != (void *)0) {
            IoDeleteDevice(dev_obj);
        }
        return status;
    }

    status = RtlAddAccessAllowedAce(acl_buf, ACL_REVISION, GENERIC_ALL, g_everyone_sid);
    if (status < 0) {
        if (dev_obj != (void *)0) {
            IoDeleteDevice(dev_obj);
        }
        return status;
    }

    status = RtlCreateSecurityDescriptor(sd_buf, SECURITY_DESCRIPTOR_REVISION);
    if (status < 0) {
        if (dev_obj != (void *)0) {
            IoDeleteDevice(dev_obj);
        }
        return status;
    }

    status = RtlSetDaclSecurityDescriptor(sd_buf, 1u, acl_buf, 0u);
    if (status < 0) {
        if (dev_obj != (void *)0) {
            IoDeleteDevice(dev_obj);
        }
        return status;
    }

    if (dev_obj != (void *)0) {
        status = ObSetSecurityObjectByPointer(dev_obj, DACL_SECURITY_INFORMATION, sd_buf);
        if (status < 0) {
            IoDeleteDevice(dev_obj);
            return status;
        }
    }

    /* Event reset + state read */
    (void)KeResetEvent(event_buf);
    (void)KeReadStateEvent(event_buf);

    /* Mark driver pageable */
    MmPageEntireDriver((void *)DriverEntry);

    if (DriverObject != (void *)0) {
        DRIVER_OBJECT_HEAD *drv = (DRIVER_OBJECT_HEAD *)DriverObject;
        drv->DriverUnload = (void *)PartUnload;
        drv->MajorFunction[IRP_MJ_CREATE] = (void *)PartDispatch;
        drv->MajorFunction[IRP_MJ_CLOSE] = (void *)PartDispatch;
        drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (void *)PartDispatch;
    }

    return STATUS_SUCCESS;
}
