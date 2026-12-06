/*
 * PCKiller.sys - kernel-mode helper driver for ProcessCleaner
 *
 * Capabilities (exposed via IOCTLs on \\.\PCKiller):
 *   IOCTL_PCK_KILL      - terminate any process with PsTerminateProcess (kernel path)
 *   IOCTL_PCK_DELETE    - delete a file with kernel handle + POSIX semantics
 *   IOCTL_PCK_INFO      - query driver version
 *
 * Target: Windows 10 x64, built with mingw-w64 gcc (native subsystem PE).
 */

#include <ntddk.h>

#ifndef FILE_DISPOSITION_INFORMATION_EX_DEFINED
#define FILE_DISPOSITION_INFORMATION_EX_DEFINED
typedef struct _FILE_DISPOSITION_INFORMATION_EX {
    ULONG Flags;
} FILE_DISPOSITION_INFORMATION_EX, *PFILE_DISPOSITION_INFORMATION_EX;
#endif

#ifndef FileDispositionInformationEx
#define FileDispositionInformationEx ((FILE_INFORMATION_CLASS)64)
#endif

#ifndef FILE_DISPOSITION_DELETE
#define FILE_DISPOSITION_DELETE                   0x00000001
#endif
#ifndef FILE_DISPOSITION_POSIX_SEMANTICS
#define FILE_DISPOSITION_POSIX_SEMANTICS          0x00000002
#endif
#ifndef FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE
#define FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE 0x00000010
#endif

#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif

#ifndef FILE_OPEN_FOR_BACKUP_INTENT
#define FILE_OPEN_FOR_BACKUP_INTENT 0x00004000
#endif
#ifndef IO_IGNORE_SHARE_ACCESS_CHECK
#define IO_IGNORE_SHARE_ACCESS_CHECK 0x00080000
#endif

#define PCK_DEVICE_NAME   L"\\Device\\PCKiller"
#define PCK_SYMLINK_NAME  L"\\DosDevices\\PCKiller"
#define PCK_VERSION       0x00010001UL   /* 1.1 */

#define IOCTL_PCK_KILL      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PCK_DELETE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PCK_INFO      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PCK_DELETE_EX CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _PCK_KILL_REQ {
    ULONG    Pid;
    ULONG    Reserved;
    NTSTATUS Status;
} PCK_KILL_REQ, *PPCK_KILL_REQ;

typedef struct _PCK_DEL_REQ {
    WCHAR    Path[520];
    NTSTATUS Status;
} PCK_DEL_REQ, *PPCK_DEL_REQ;

typedef struct _PCK_INFO_REQ {
    ULONG Version;
    ULONG Flags;
} PCK_INFO_REQ, *PPCK_INFO_REQ;

/* ---- declarations missing from mingw ddk headers ---- */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE         0x0001
#endif
#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION 0x0400
#endif

NTKERNELAPI NTSTATUS NTAPI PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process);
NTKERNELAPI NTSTATUS NTAPI ObOpenObjectByPointer(PVOID Object,
                                                 ULONG HandleAttributes,
                                                 PVOID AccessState,
                                                 ACCESS_MASK DesiredAccess,
                                                 POBJECT_TYPE ObjectType,
                                                 KPROCESSOR_MODE AccessMode,
                                                 PHANDLE Handle);
NTKERNELAPI NTSTATUS NTAPI ZwDeleteFile(POBJECT_ATTRIBUTES ObjectAttributes);

/* SE_DEBUG_PRIVILEGE == 20; use a literal LUID to avoid header differences */
static LUID PckDebugLuid(VOID)
{
    LUID luid;
    luid.LowPart  = 20;
    luid.HighPart = 0;
    return luid;
}

static NTSTATUS PckCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/* ---------------- process termination ---------------- */

static NTSTATUS PckKillProcess(ULONG pid)
{
    PEPROCESS proc = NULL;
    HANDLE    hProc = NULL;
    NTSTATUS  st;

    if (pid == 0 || pid == 4) {
        return STATUS_INVALID_PARAMETER;   /* never touch idle/system */
    }

    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    /* Full-access kernel handle: no user-mode token or ACL involved */
    st = ObOpenObjectByPointer(proc,
                               OBJ_KERNEL_HANDLE,
                               NULL,
                               PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION,
                               *PsProcessType,
                               KernelMode,
                               &hProc);
    if (NT_SUCCESS(st)) {
        st = ZwTerminateProcess(hProc, STATUS_SUCCESS);
        ZwClose(hProc);
    }

    ObDereferenceObject(proc);
    return st;
}

/* ---------------- file deletion ---------------- */

static NTSTATUS PckDeleteFileInternal(PWSTR path, BOOLEAN posixOnly)
{
    UNICODE_STRING      us;
    OBJECT_ATTRIBUTES   oa;
    IO_STATUS_BLOCK     iosb;
    HANDLE              h = NULL;
    NTSTATUS            st;
    FILE_DISPOSITION_INFORMATION_EX disp;

    if (!path || path[0] == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlInitUnicodeString(&us, path);
    InitializeObjectAttributes(&oa, &us,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);

    if (!posixOnly) {
        /* Vector 1: open with FILE_DELETE_ON_CLOSE and close -> delete */
        st = ZwCreateFile(&h,
                          DELETE | SYNCHRONIZE,
                          &oa,
                          &iosb,
                          NULL,
                          FILE_ATTRIBUTE_NORMAL,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_OPEN,
                          FILE_DELETE_ON_CLOSE | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                          NULL, 0);
        if (NT_SUCCESS(st)) {
            ZwClose(h);
            return STATUS_SUCCESS;
        }
    }

    /* Vector 2: IoCreateFileEx ignoring share-access checks (defeats
       FILE_SHARE_NONE locks). Works for most FS filter stacks on Win10. */
    st = IoCreateFileEx(&h,
                        DELETE | SYNCHRONIZE,
                        &oa,
                        &iosb,
                        NULL,
                        FILE_ATTRIBUTE_NORMAL,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_OPEN,
                        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
                        FILE_OPEN_FOR_BACKUP_INTENT | IO_IGNORE_SHARE_ACCESS_CHECK,
                        NULL, 0, 0, NULL, 0, NULL);
    if (NT_SUCCESS(st)) {
        disp.Flags = FILE_DISPOSITION_DELETE |
                     FILE_DISPOSITION_POSIX_SEMANTICS |
                     FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE;
        st = ZwSetInformationFile(h, &iosb, &disp, sizeof(disp),
                                  FileDispositionInformationEx);
        ZwClose(h);
        if (NT_SUCCESS(st)) {
            return STATUS_SUCCESS;
        }
    }

    /* Vector 3: POSIX semantics (works even with open handles) */
    st = ZwOpenFile(&h,
                    DELETE | SYNCHRONIZE,
                    &oa,
                    &iosb,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (NT_SUCCESS(st)) {
        disp.Flags = FILE_DISPOSITION_DELETE |
                     FILE_DISPOSITION_POSIX_SEMANTICS |
                     FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE;
        st = ZwSetInformationFile(h, &iosb, &disp, sizeof(disp),
                                  FileDispositionInformationEx);
        ZwClose(h);
        if (NT_SUCCESS(st)) {
            return STATUS_SUCCESS;
        }
    }

    /* Vector 4: plain kernel delete (handles read-only attribute) */
    return ZwDeleteFile(&oa);
}

/* ---------------- dispatch ---------------- */

static NTSTATUS PckDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS           status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG              outLen = 0;
    PVOID              buffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG              inLen = stk->Parameters.DeviceIoControl.InputBufferLength;
    ULONG              code  = stk->Parameters.DeviceIoControl.IoControlCode;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* Only token holders of SeDebugPrivilege may talk to this device */
    if (Irp->RequestorMode == UserMode) {
        if (!SeSinglePrivilegeCheck(PckDebugLuid(), UserMode)) {
            Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_ACCESS_DENIED;
        }
    }

    switch (code) {

    case IOCTL_PCK_KILL:
        if (buffer != NULL && inLen >= sizeof(PCK_KILL_REQ)) {
            PPCK_KILL_REQ req = (PPCK_KILL_REQ)buffer;
            req->Status = PckKillProcess(req->Pid);
            status = STATUS_SUCCESS;
            outLen = sizeof(PCK_KILL_REQ);
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_PCK_DELETE:
    case IOCTL_PCK_DELETE_EX:
        if (buffer != NULL && inLen >= sizeof(PCK_DEL_REQ)) {
            PPCK_DEL_REQ req = (PPCK_DEL_REQ)buffer;
            req->Path[(sizeof(req->Path) / sizeof(WCHAR)) - 1] = 0;
            req->Status = PckDeleteFileInternal(req->Path, (code == IOCTL_PCK_DELETE_EX));
            status = STATUS_SUCCESS;
            outLen = sizeof(PCK_DEL_REQ);
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_PCK_INFO:
        if (buffer != NULL && inLen >= sizeof(PCK_INFO_REQ)) {
            PPCK_INFO_REQ req = (PPCK_INFO_REQ)buffer;
            req->Version = PCK_VERSION;
            req->Flags = 0;
            status = STATUS_SUCCESS;
            outLen = sizeof(PCK_INFO_REQ);
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = outLen;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID PckUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symName;
    RtlInitUnicodeString(&symName, PCK_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symName);
    if (DriverObject->DeviceObject != NULL) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS        st;
    UNICODE_STRING  devName;
    UNICODE_STRING  symName;
    PDEVICE_OBJECT  dev = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlInitUnicodeString(&devName, PCK_DEVICE_NAME);
    st = IoCreateDevice(DriverObject,
                        0,
                        &devName,
                        FILE_DEVICE_UNKNOWN,
                        FILE_DEVICE_SECURE_OPEN,
                        FALSE,
                        &dev);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    RtlInitUnicodeString(&symName, PCK_SYMLINK_NAME);
    st = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(dev);
        return st;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = PckCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = PckCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = PckDeviceControl;
    DriverObject->DriverUnload                         = PckUnload;

    dev->Flags |= DO_BUFFERED_IO;
    dev->Flags &= ~DO_DEVICE_INITIALIZING;

    DbgPrint("PCKiller: driver loaded, version 0x%08X\n", PCK_VERSION);
    return STATUS_SUCCESS;
}
