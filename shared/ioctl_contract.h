#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

#define ISITTRUE_DRV_DEVICE_NAME   L"\\Device\\IsItTrueDrv"
#define ISITTRUE_DRV_SYMLINK_NAME  L"\\DosDevices\\IsItTrueDrv"
#define ISITTRUE_DRV_USER_PATH     L"\\\\.\\IsItTrueDrv"

#define ISITTRUE_IOCTL_TYPE 0x8421

#define IOCTL_ISITTRUE_GET_VERSION \
    CTL_CODE(ISITTRUE_IOCTL_TYPE, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)

#define IOCTL_ISITTRUE_CHECK_IRP_HOOKS \
    CTL_CODE(ISITTRUE_IOCTL_TYPE, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)

#define IOCTL_ISITTRUE_ENUM_DRIVERS \
    CTL_CODE(ISITTRUE_IOCTL_TYPE, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS)

#define ISITTRUE_DRV_VERSION_MAJOR 1
#define ISITTRUE_DRV_VERSION_MINOR 0
#define ISITTRUE_MAX_IRP_ENTRIES   32
#define ISITTRUE_MAX_DRV_ENTRIES   128

#pragma pack(push, 1)

typedef struct _ISITTRUE_VERSION_INFO {
    ULONG Major;
    ULONG Minor;
    ULONG BuildTag;
} ISITTRUE_VERSION_INFO, *PISITTRUE_VERSION_INFO;

typedef struct _ISITTRUE_IRP_HOOK_ENTRY {
    CHAR  DriverName[32];
    ULONG MajorIndex;
    ULONG IsHooked;       /* 1 if pointer falls outside owning driver image */
    ULONG DriverFound;    /* 1 if target driver object was resolved */
    ULONG64 HandlerAddress;
    ULONG64 ImageBase;
    ULONG64 ImageEnd;
    CHAR  ResolvedModule[64];
} ISITTRUE_IRP_HOOK_ENTRY, *PISITTRUE_IRP_HOOK_ENTRY;

typedef struct _ISITTRUE_IRP_HOOK_RESPONSE {
    ULONG EntryCount;
    ISITTRUE_IRP_HOOK_ENTRY Entries[ISITTRUE_MAX_IRP_ENTRIES];
} ISITTRUE_IRP_HOOK_RESPONSE, *PISITTRUE_IRP_HOOK_RESPONSE;

typedef struct _ISITTRUE_DRIVER_OBJECT_ENTRY {
    CHAR    DriverObjectName[64];
    ULONG64 DriverStart;
    ULONG   DriverSize;
    ULONG   InPsLoadedModuleList;
    ULONG   HasBackingImage;
} ISITTRUE_DRIVER_OBJECT_ENTRY, *PISITTRUE_DRIVER_OBJECT_ENTRY;

typedef struct _ISITTRUE_ENUM_DRIVERS_RESPONSE {
    ULONG EntryCount;
    ISITTRUE_DRIVER_OBJECT_ENTRY Entries[ISITTRUE_MAX_DRV_ENTRIES];
} ISITTRUE_ENUM_DRIVERS_RESPONSE, *PISITTRUE_ENUM_DRIVERS_RESPONSE;

#pragma pack(pop)
