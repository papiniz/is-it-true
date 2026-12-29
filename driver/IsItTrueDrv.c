/*
 * IsItTrueDrv.c - Optional Read-Only Kernel Diagnostic Driver for "Is It True?"
 * Copyright (c) 2026 papiniz (MIT License)
 *
 * Strictly read-only: verifies IRP MajorFunction dispatch pointers on core
 * storage/network/TPM drivers and cross-checks \Driver objects against loaded modules.
 */

#include <ntddk.h>
#include "../shared/ioctl_contract.h"

#define ISITTRUE_POOL_TAG 'TtSI'

typedef struct _RTL_PROCESS_MODULE_INFORMATION_KM {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION_KM;

typedef struct _RTL_PROCESS_MODULES_KM {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION_KM Modules[1];
} RTL_PROCESS_MODULES_KM;

typedef struct _OBJECT_DIRECTORY_INFO_KM {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} OBJECT_DIRECTORY_INFO_KM;

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

NTSYSAPI NTSTATUS NTAPI ObReferenceObjectByName(
    PUNICODE_STRING ObjectName,
    ULONG Attributes,
    PACCESS_STATE AccessState,
    ACCESS_MASK DesiredAccess,
    POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode,
    PVOID ParseContext,
    PVOID* Object
);

NTSYSAPI NTSTATUS NTAPI ZwQueryDirectoryObject(
    HANDLE DirectoryHandle,
    PVOID Buffer,
    ULONG Length,
    BOOLEAN ReturnSingleEntry,
    BOOLEAN RestartScan,
    PULONG Context,
    PULONG ReturnLength
);

extern POBJECT_TYPE* IoDriverObjectType;

static VOID CopyAsciiTruncated(CHAR* dst, SIZE_T dstCap, PCSTR src) {
    SIZE_T i = 0;
    if (!dst || dstCap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    while (i + 1 < dstCap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static RTL_PROCESS_MODULES_KM* QueryKernelModuleList(void) {
    ULONG needed = 0;
    ZwQuerySystemInformation(11, NULL, 0, &needed);
    if (needed == 0) needed = 512 * 1024;
    needed += 32768;

    RTL_PROCESS_MODULES_KM* mods = (RTL_PROCESS_MODULES_KM*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, needed, ISITTRUE_POOL_TAG);
    if (!mods) return NULL;

    if (!NT_SUCCESS(ZwQuerySystemInformation(11, mods, needed, &needed))) {
        ExFreePoolWithTag(mods, ISITTRUE_POOL_TAG);
        return NULL;
    }
    return mods;
}

static BOOLEAN FindModuleForAddress(
    const RTL_PROCESS_MODULES_KM* mods,
    ULONG64 addr,
    CHAR* outName,
    SIZE_T outCap)
{
    if (!mods || addr == 0) return FALSE;
    for (ULONG i = 0; i < mods->NumberOfModules; ++i) {
        ULONG64 base = (ULONG64)(ULONG_PTR)mods->Modules[i].ImageBase;
        ULONG64 end  = base + mods->Modules[i].ImageSize;
        if (addr >= base && addr < end) {
            CopyAsciiTruncated(outName, outCap,
                (PCSTR)(mods->Modules[i].FullPathName + mods->Modules[i].OffsetToFileName));
            return TRUE;
        }
    }
    return FALSE;
}

static VOID CheckOneTargetIrp(
    PCWSTR objPath,
    PCSTR shortName,
    ULONG majorIdx,
    const RTL_PROCESS_MODULES_KM* mods,
    ISITTRUE_IRP_HOOK_RESPONSE* resp)
{
    if (resp->EntryCount >= ISITTRUE_MAX_IRP_ENTRIES) return;

    ISITTRUE_IRP_HOOK_ENTRY* entry = &resp->Entries[resp->EntryCount];
    RtlZeroMemory(entry, sizeof(*entry));
    CopyAsciiTruncated(entry->DriverName, sizeof(entry->DriverName), shortName);
    entry->MajorIndex = majorIdx;

    UNICODE_STRING uName;
    RtlInitUnicodeString(&uName, objPath);

    PDRIVER_OBJECT targetDrv = NULL;
    NTSTATUS st = ObReferenceObjectByName(
        &uName, OBJ_CASE_INSENSITIVE, NULL, 0,
        *IoDriverObjectType, KernelMode, NULL, (PVOID*)&targetDrv);

    if (!NT_SUCCESS(st) || !targetDrv) {
        entry->DriverFound = 0;
        resp->EntryCount++;
        return;
    }

    entry->DriverFound = 1;
    entry->ImageBase = (ULONG64)(ULONG_PTR)targetDrv->DriverStart;
    entry->ImageEnd  = entry->ImageBase + targetDrv->DriverSize;

    ULONG64 handler = (ULONG64)(ULONG_PTR)targetDrv->MajorFunction[majorIdx];
    entry->HandlerAddress = handler;

    if (entry->ImageBase != 0 && (handler < entry->ImageBase || handler >= entry->ImageEnd)) {
        entry->IsHooked = 1;
    }
    if (!FindModuleForAddress(mods, handler, entry->ResolvedModule, sizeof(entry->ResolvedModule))) {
        CopyAsciiTruncated(entry->ResolvedModule, sizeof(entry->ResolvedModule), "<UNBACKED>");
    }

    ObDereferenceObject(targetDrv);
    resp->EntryCount++;
}

static NTSTATUS HandleCheckIrpHooks(PIRP Irp, ULONG outLen, PULONG_PTR bytesWritten) {
    if (outLen < sizeof(ISITTRUE_IRP_HOOK_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    ISITTRUE_IRP_HOOK_RESPONSE* resp = (ISITTRUE_IRP_HOOK_RESPONSE*)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(resp, sizeof(*resp));

    RTL_PROCESS_MODULES_KM* mods = QueryKernelModuleList();

    CheckOneTargetIrp(L"\\Driver\\Disk",     "disk.sys",     IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\stornvme", "stornvme.sys", IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\stornvme", "stornvme.sys", IRP_MJ_INTERNAL_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\partmgr",  "partmgr.sys",  IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\mountmgr", "mountmgr.sys", IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\volmgr",   "volmgr.sys",   IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\ACPI",     "acpi.sys",     IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\ndis",     "ndis.sys",     IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\tcpip",    "tcpip.sys",    IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\nsiproxy", "nsiproxy.sys", IRP_MJ_DEVICE_CONTROL, mods, resp);
    CheckOneTargetIrp(L"\\Driver\\TPM",      "tpm.sys",      IRP_MJ_DEVICE_CONTROL, mods, resp);

    if (mods) ExFreePoolWithTag(mods, ISITTRUE_POOL_TAG);

    *bytesWritten = sizeof(ISITTRUE_IRP_HOOK_RESPONSE);
    return STATUS_SUCCESS;
}

static NTSTATUS HandleEnumDrivers(PIRP Irp, ULONG outLen, PULONG_PTR bytesWritten) {
    if (outLen < sizeof(ISITTRUE_ENUM_DRIVERS_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    ISITTRUE_ENUM_DRIVERS_RESPONSE* resp = (ISITTRUE_ENUM_DRIVERS_RESPONSE*)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(resp, sizeof(*resp));

    RTL_PROCESS_MODULES_KM* mods = QueryKernelModuleList();

    UNICODE_STRING dirName;
    RtlInitUnicodeString(&dirName, L"\\Driver");
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &dirName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hDir = NULL;
    NTSTATUS st = ZwOpenDirectoryObject(&hDir, DIRECTORY_QUERY, &oa);
    if (NT_SUCCESS(st) && hDir) {
        ULONG bufSize = 64 * 1024;
        PVOID buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, bufSize, ISITTRUE_POOL_TAG);
        if (buf) {
            ULONG ctx = 0;
            BOOLEAN restart = TRUE;
            while (resp->EntryCount < ISITTRUE_MAX_DRV_ENTRIES) {
                ULONG retLen = 0;
                st = ZwQueryDirectoryObject(hDir, buf, bufSize, FALSE, restart, &ctx, &retLen);
                restart = FALSE;
                if (!NT_SUCCESS(st)) break;

                OBJECT_DIRECTORY_INFO_KM* info = (OBJECT_DIRECTORY_INFO_KM*)buf;
                ULONG idx = 0;
                while (info[idx].Name.Buffer != NULL && resp->EntryCount < ISITTRUE_MAX_DRV_ENTRIES) {
                    WCHAR fullPathBuf[160];
                    UNICODE_STRING fullName;
                    fullName.Buffer = fullPathBuf;
                    fullName.Length = 0;
                    fullName.MaximumLength = sizeof(fullPathBuf);
                    RtlAppendUnicodeToString(&fullName, L"\\Driver\\");
                    RtlAppendUnicodeStringToString(&fullName, &info[idx].Name);

                    PDRIVER_OBJECT drvObj = NULL;
                    if (NT_SUCCESS(ObReferenceObjectByName(
                            &fullName, OBJ_CASE_INSENSITIVE, NULL, 0,
                            *IoDriverObjectType, KernelMode, NULL, (PVOID*)&drvObj)) && drvObj) {
                        ISITTRUE_DRIVER_OBJECT_ENTRY* e = &resp->Entries[resp->EntryCount];
                        ANSI_STRING ansi;
                        RtlUnicodeStringToAnsiString(&ansi, &info[idx].Name, TRUE);
                        if (ansi.Buffer) {
                            CopyAsciiTruncated(e->DriverObjectName, sizeof(e->DriverObjectName), ansi.Buffer);
                            RtlFreeAnsiString(&ansi);
                        }
                        e->DriverStart = (ULONG64)(ULONG_PTR)drvObj->DriverStart;
                        e->DriverSize = drvObj->DriverSize;
                        CHAR tmpMod[64];
                        e->InPsLoadedModuleList = (e->DriverStart == 0 ||
                            FindModuleForAddress(mods, e->DriverStart, tmpMod, sizeof(tmpMod))) ? 1 : 0;
                        e->HasBackingImage = (drvObj->DriverStart != NULL) ? 1 : 0;
                        resp->EntryCount++;
                        ObDereferenceObject(drvObj);
                    }
                    idx++;
                }
            }
            ExFreePoolWithTag(buf, ISITTRUE_POOL_TAG);
        }
        ZwClose(hDir);
    }

    if (mods) ExFreePoolWithTag(mods, ISITTRUE_POOL_TAG);
    *bytesWritten = sizeof(ISITTRUE_ENUM_DRIVERS_RESPONSE);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG_PTR written = 0;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    switch (code) {
        case IOCTL_ISITTRUE_GET_VERSION:
            if (outLen >= sizeof(ISITTRUE_VERSION_INFO)) {
                ISITTRUE_VERSION_INFO* ver = (ISITTRUE_VERSION_INFO*)Irp->AssociatedIrp.SystemBuffer;
                ver->Major = ISITTRUE_DRV_VERSION_MAJOR;
                ver->Minor = ISITTRUE_DRV_VERSION_MINOR;
                ver->BuildTag = 0x20261229;
                written = sizeof(ISITTRUE_VERSION_INFO);
                status = STATUS_SUCCESS;
            } else {
                status = STATUS_BUFFER_TOO_SMALL;
            }
            break;

        case IOCTL_ISITTRUE_CHECK_IRP_HOOKS:
            status = HandleCheckIrpHooks(Irp, outLen, &written);
            break;

        case IOCTL_ISITTRUE_ENUM_DRIVERS:
            status = HandleEnumDrivers(Irp, outLen, &written);
            break;

        default:
            break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = written;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING symLink;
    RtlInitUnicodeString(&symLink, ISITTRUE_DRV_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symLink);
    if (DriverObject->DeviceObject) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING devName, symLink;
    RtlInitUnicodeString(&devName, ISITTRUE_DRV_DEVICE_NAME);
    RtlInitUnicodeString(&symLink, ISITTRUE_DRV_SYMLINK_NAME);

    PDEVICE_OBJECT devObj = NULL;
    NTSTATUS status = IoCreateDevice(
        DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN, FALSE, &devObj);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&symLink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(devObj);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}
