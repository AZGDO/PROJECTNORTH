/* Clean-room minimal WDM PE32+ native driver fixture for PROJECTNORTH.
 * Imports RtlInitUnicodeString, IoCreateDevice, and IofCompleteRequest from
 * ntoskrnl.exe strictly for IAT/PE loader & live bare-metal DriverEntry +
 * IRP_MJ_DEVICE_CONTROL verification (no Microsoft headers).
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
#define FILE_DEVICE_UNKNOWN 0x00000022u
#define IRP_MJ_CREATE 0x00u
#define IRP_MJ_CLOSE 0x02u
#define IRP_MJ_DEVICE_CONTROL 0x0Eu
#define IO_NO_INCREMENT ((int8_t)0)
#define NORTH_TEST_IO_INFO 0x1337ULL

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

__declspec(dllimport) void RtlInitUnicodeString(
    UNICODE_STRING *DestinationString,
    const uint16_t *SourceString
);

__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *DriverObject,
    uint32_t DeviceExtensionSize,
    UNICODE_STRING *DeviceName,
    uint32_t DeviceType,
    uint32_t DeviceCharacteristics,
    uint8_t Exclusive,
    void **DeviceObject
);

__declspec(dllimport) void IofCompleteRequest(
    void *Irp,
    int8_t PriorityBoost
);

static const uint16_t g_device_name[] = u"\\Device\\NorthTest";

static NTSTATUS NorthDispatch(void *DeviceObject, void *Irp) {
    (void)DeviceObject;
    if (Irp != (void *)0) {
        IRP_HEAD *irp = (IRP_HEAD *)Irp;
        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = NORTH_TEST_IO_INFO;
        IofCompleteRequest(Irp, IO_NO_INCREMENT);
    }
    return STATUS_SUCCESS;
}

static void NorthUnload(void *DriverObject) {
    (void)DriverObject;
}

NTSTATUS DriverEntry(void *DriverObject, void *RegistryPath) {
    (void)RegistryPath;
    UNICODE_STRING dev_name;
    void *dev_obj = (void *)0;
    NTSTATUS status;

    RtlInitUnicodeString(&dev_name, g_device_name);
    status = IoCreateDevice(
        DriverObject,
        0u,
        &dev_name,
        FILE_DEVICE_UNKNOWN,
        0u,
        0u,
        &dev_obj
    );
    if (status < 0) {
        return status;
    }

    if (DriverObject != (void *)0) {
        DRIVER_OBJECT_HEAD *drv = (DRIVER_OBJECT_HEAD *)DriverObject;
        drv->DriverUnload = (void *)NorthUnload;
        drv->MajorFunction[IRP_MJ_CREATE] = (void *)NorthDispatch;
        drv->MajorFunction[IRP_MJ_CLOSE] = (void *)NorthDispatch;
        drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (void *)NorthDispatch;
    }

    return STATUS_SUCCESS;
}
