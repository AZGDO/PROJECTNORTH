/* Clean-room WDM PE32+ native driver fixture exercising 16 real ntoskrnl.exe
 * imports end-to-end (beep.sys / null.sys core set). No Microsoft headers.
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
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009A)
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001)
#define FILE_DEVICE_UNKNOWN 0x00000022u
#define IRP_MJ_CREATE 0x00u
#define IRP_MJ_CLOSE 0x02u
#define IRP_MJ_DEVICE_CONTROL 0x0Eu
#define IO_NO_INCREMENT ((int8_t)0)
#define POOL_FLAG_NON_PAGED 0x0000000000000040ULL
#define POOL_TAG_NORT 0x54524F4Eu /* 'NORT' LE */
#define SECURITY_DESCRIPTOR_REVISION 1u
#define NOTIFICATION_EVENT 0
#define WDM_FULL_IO_INFO 0xBEEFULL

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
__declspec(dllimport) void IoDeleteDevice(void *DeviceObject);
__declspec(dllimport) void IofCompleteRequest(void *Irp, int8_t PriorityBoost);

__declspec(dllimport) void KeInitializeSpinLock(uint64_t *SpinLock);
__declspec(dllimport) uint8_t KeAcquireSpinLockRaiseToDpc(uint64_t *SpinLock);
__declspec(dllimport) void KeReleaseSpinLock(uint64_t *SpinLock, uint8_t NewIrql);

__declspec(dllimport) void KeInitializeEvent(void *Event, int32_t Type, uint8_t State);
__declspec(dllimport) int32_t KeSetEvent(void *Event, int32_t Increment, uint8_t Wait);

__declspec(dllimport) void ExAcquireFastMutex(void *FastMutex);
__declspec(dllimport) void ExReleaseFastMutex(void *FastMutex);

__declspec(dllimport) void *ExAllocatePool2(uint64_t Flags, uint64_t NumberOfBytes, uint32_t Tag);
__declspec(dllimport) void ExFreePoolWithTag(void *P, uint32_t Tag);

__declspec(dllimport) NTSTATUS RtlCreateSecurityDescriptor(void *SecurityDescriptor, uint32_t Revision);

__declspec(dllimport) void *MmLockPagableDataSection(void *AddressWithinSection);
__declspec(dllimport) void MmUnlockPagableImageSection(void *ImageSectionHandle);

static const uint16_t g_wdm_dev_name[] = u"\\Device\\NorthWdmFull";
static uint32_t g_pagable_marker = 0x57444D31u;

static NTSTATUS WdmFullDispatch(void *DeviceObject, void *Irp) {
    (void)DeviceObject;
    if (Irp != (void *)0) {
        IRP_HEAD *irp = (IRP_HEAD *)Irp;
        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = WDM_FULL_IO_INFO;
        IofCompleteRequest(Irp, IO_NO_INCREMENT);
    }
    return STATUS_SUCCESS;
}

static void WdmFullUnload(void *DriverObject) {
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
    uint64_t spinlock = 0ULL;
    uint8_t old_irql;
    uint8_t event_buf[32];
    uint8_t fmutex_buf[64];
    uint8_t sd_buf[40];
    void *pool_ptr;
    void *sec_handle;
    NTSTATUS status;

    RtlInitUnicodeString(&dev_name, g_wdm_dev_name);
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

    /* SpinLock round-trip */
    KeInitializeSpinLock(&spinlock);
    old_irql = KeAcquireSpinLockRaiseToDpc(&spinlock);
    KeReleaseSpinLock(&spinlock, old_irql);

    /* Event init + signal */
    KeInitializeEvent(event_buf, NOTIFICATION_EVENT, 0u);
    (void)KeSetEvent(event_buf, 0, 0u);

    /* FastMutex acquire + release */
    ExAcquireFastMutex(fmutex_buf);
    ExReleaseFastMutex(fmutex_buf);

    /* Pool2 alloc + write + verify + free with tag 'NORT' */
    pool_ptr = ExAllocatePool2(POOL_FLAG_NON_PAGED, 64ULL, POOL_TAG_NORT);
    if (pool_ptr == (void *)0) {
        if (dev_obj != (void *)0) {
            IoDeleteDevice(dev_obj);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    volatile uint32_t *words = (volatile uint32_t *)pool_ptr;
    words[0] = POOL_TAG_NORT;
    words[1] = 0xBEEFu;
    if (words[0] != POOL_TAG_NORT || words[1] != 0xBEEFu) {
        ExFreePoolWithTag(pool_ptr, POOL_TAG_NORT);
        if (dev_obj != (void *)0) {
            IoDeleteDevice(dev_obj);
        }
        return STATUS_UNSUCCESSFUL;
    }
    ExFreePoolWithTag(pool_ptr, POOL_TAG_NORT);

    /* SecurityDescriptor init */
    status = RtlCreateSecurityDescriptor(sd_buf, SECURITY_DESCRIPTOR_REVISION);
    if (status < 0) {
        if (dev_obj != (void *)0) {
            IoDeleteDevice(dev_obj);
        }
        return status;
    }

    /* Lock / unlock pagable data section */
    sec_handle = MmLockPagableDataSection(&g_pagable_marker);
    if (sec_handle != (void *)0) {
        MmUnlockPagableImageSection(sec_handle);
    }

    if (DriverObject != (void *)0) {
        DRIVER_OBJECT_HEAD *drv = (DRIVER_OBJECT_HEAD *)DriverObject;
        drv->DriverUnload = (void *)WdmFullUnload;
        drv->MajorFunction[IRP_MJ_CREATE] = (void *)WdmFullDispatch;
        drv->MajorFunction[IRP_MJ_CLOSE] = (void *)WdmFullDispatch;
        drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (void *)WdmFullDispatch;
    }

    return STATUS_SUCCESS;
}
