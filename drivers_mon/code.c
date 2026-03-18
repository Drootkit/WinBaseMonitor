/*++

Module Name:

    code.c

Abstract:

    This file contains the driver implementation for kernel callbacks.

Environment:

    Kernel-mode Driver

--*/

#include <ntifs.h>
#include <ntddk.h>
#include <wdm.h>
#include "Public.h"

// Enable debug print
#define DRIVER_PREFIX "[DriversMon] "
#define DbgPrintEx(level, format, ...) DbgPrintEx(DPFLTR_IHVDRIVER_ID, level, DRIVER_PREFIX format, __VA_ARGS__)

// Event queue for user-mode communication
#define MAX_EVENT_QUEUE_SIZE 4096

typedef struct _EVENT_ENTRY {
    LIST_ENTRY ListEntry;
    ULONG EventSize;
    PUCHAR EventData;
} EVENT_ENTRY, *PEVENT_ENTRY;

// Global variables
static LIST_ENTRY g_EventQueueHead;
static KSPIN_LOCK g_EventQueueLock;
static KEVENT g_EventAvailable;
static ULONG g_EventCount = 0;
static ULONG g_FilterFlags = FILTER_ALL;
static BOOLEAN g_DriverUnloading = FALSE;

// Device objects
static PDEVICE_OBJECT g_DeviceObject = NULL;

// Function prototypes
DRIVER_DISPATCH DriversMonCreateClose;
DRIVER_DISPATCH DriversMonDeviceControl;
DRIVER_UNLOAD DriversMonUnload;

// Forward declarations
static NTSTATUS QueueEvent(PUCHAR EventData, ULONG EventSize);
static VOID ProcessCreateNotifyRoutine(HANDLE ParentId, HANDLE ProcessId, BOOLEAN Create);
static VOID ThreadCreateNotifyRoutine(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create);
static VOID LoadImageNotifyRoutine(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo);

//-----------------------------------------------------------------------------
// Helper functions
//-----------------------------------------------------------------------------

// Get process command line
// 使用 PsReferenceProcessFilePointer 和相关方法获取命令行
static NTSTATUS GetProcessCommandLine(PEPROCESS Process, PWSTR Buffer, ULONG BufferSize, PULONG ActualLength)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG returnLength = 0;
    
    if (Buffer == NULL || BufferSize == 0 || ActualLength == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }
    
    Buffer[0] = L'\0';
    *ActualLength = 0;
    
    // 使用 SeLocateProcessImageName 获取路径作为备选
    // 实际命令行需要通过 PEB 获取，这里简化处理
    // 在内核中获取命令行比较复杂，需要访问 PEB
    
    // 方法：通过 ZwQueryInformationProcess 获取
    // 但这需要在进程上下文中执行
    
    // 简化方案：先留空，用户态通过其他方式获取
    // 或者使用 NtQueryInformationProcess
    
    return status;
}

// Safely copy UNICODE string to fixed buffer
static VOID SafeCopyUnicodeToBuffer(PWSTR DestBuffer, ULONG BufferSize, PUNICODE_STRING Source)
{
    if (DestBuffer == NULL || BufferSize == 0)
        return;
    
    // Initialize with null terminator
    DestBuffer[0] = L'\0';
    
    if (Source == NULL || Source->Buffer == NULL || Source->Length == 0)
        return;
    
    // Calculate copy length (in bytes, leave room for null terminator)
    ULONG copyBytes = min((ULONG)Source->Length, BufferSize - sizeof(WCHAR));
    
    // Copy and null-terminate
    RtlCopyMemory(DestBuffer, Source->Buffer, copyBytes);
    DestBuffer[copyBytes / sizeof(WCHAR)] = L'\0';
}

//-----------------------------------------------------------------------------
// Event queue management
//-----------------------------------------------------------------------------

static NTSTATUS QueueEvent(PUCHAR EventData, ULONG EventSize)
{
    NTSTATUS status = STATUS_SUCCESS;
    PEVENT_ENTRY entry = NULL;
    KIRQL oldIrql;
    
    // Allocate queue entry
    entry = (PEVENT_ENTRY)ExAllocatePoolWithTag(NonPagedPool, sizeof(EVENT_ENTRY) + EventSize, 'EvnT');
    if (entry == NULL)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    
    // Initialize entry
    entry->EventSize = EventSize;
    entry->EventData = (PUCHAR)(entry + 1);
    RtlCopyMemory(entry->EventData, EventData, EventSize);
    
    // Acquire spin lock and add to queue
    KeAcquireSpinLock(&g_EventQueueLock, &oldIrql);
    
    // Check queue size limit
    if (g_EventCount >= MAX_EVENT_QUEUE_SIZE)
    {
        // Remove oldest entry
        PLIST_ENTRY head = RemoveHeadList(&g_EventQueueHead);
        if (head != &g_EventQueueHead)
        {
            PEVENT_ENTRY oldEntry = CONTAINING_RECORD(head, EVENT_ENTRY, ListEntry);
            ExFreePoolWithTag(oldEntry, 'EvnT');
            g_EventCount--;
        }
    }
    
    // Add new entry
    InsertTailList(&g_EventQueueHead, &entry->ListEntry);
    g_EventCount++;
    
    KeReleaseSpinLock(&g_EventQueueLock, oldIrql);
    
    // Signal that an event is available
    KeSetEvent(&g_EventAvailable, IO_NO_INCREMENT, FALSE);
    
    return status;
}

static PEVENT_ENTRY DequeueEvent(void)
{
    PEVENT_ENTRY entry = NULL;
    KIRQL oldIrql;
    
    KeAcquireSpinLock(&g_EventQueueLock, &oldIrql);
    
    if (!IsListEmpty(&g_EventQueueHead))
    {
        PLIST_ENTRY head = RemoveHeadList(&g_EventQueueHead);
        entry = CONTAINING_RECORD(head, EVENT_ENTRY, ListEntry);
        g_EventCount--;
    }
    
    KeReleaseSpinLock(&g_EventQueueLock, oldIrql);
    
    return entry;
}

//-----------------------------------------------------------------------------
// Kernel callbacks
//-----------------------------------------------------------------------------

// 捕获调用栈的辅助函数
static USHORT CaptureStackTrace(PULONG64 StackTrace, ULONG MaxDepth)
{
    PVOID backTrace[32];
    USHORT captured;
    
    if (MaxDepth > 32)
        MaxDepth = 32;
    
    // 跳过前2帧（本函数和调用者）
    captured = RtlCaptureStackBackTrace(2, (ULONG)MaxDepth, backTrace, NULL);
    
    // 转换为 ULONG64 数组
    for (USHORT i = 0; i < captured; i++)
    {
        StackTrace[i] = (ULONG64)(ULONG_PTR)backTrace[i];
    }
    
    return captured;
}

static VOID ProcessCreateNotifyRoutine(HANDLE ParentId, HANDLE ProcessId, BOOLEAN Create)
{
    PROCESS_EVENT_DATA eventData;
    LARGE_INTEGER timestamp;
    PEPROCESS process = NULL;
    NTSTATUS status;
    
    if (g_DriverUnloading)
        return;
    
    // Check filter
    if (Create && !(g_FilterFlags & FILTER_PROCESS_CREATE))
        return;
    if (!Create && !(g_FilterFlags & FILTER_PROCESS_EXIT))
        return;
    
    // Get timestamp
    KeQuerySystemTime(&timestamp);
    
    // Initialize event data
    RtlZeroMemory(&eventData, sizeof(eventData));
    eventData.ProcessId = (ULONG)(ULONG_PTR)ProcessId;
    eventData.ParentProcessId = (ULONG)(ULONG_PTR)ParentId;  // 父进程ID（创建者进程）
    eventData.CreateTimeLow = timestamp.LowPart;
    eventData.CreateTimeHigh = timestamp.HighPart;
    
    if (Create)
    {
        eventData.EventType = EventProcessCreate;
        
        // 捕获调用栈（这是创建者进程调用CreateProcess的调用栈）
        eventData.StackDepth = CaptureStackTrace(eventData.StackTrace, MAX_STACK_DEPTH);
        
        // 获取进程对象
        status = PsLookupProcessByProcessId(ProcessId, &process);
        if (NT_SUCCESS(status))
        {
            // 尝试获取命令行
            // 注意：PsGetProcessCommandLine 在某些 Windows 版本可能不可用
            // 使用 PEB 方式获取命令行
            
            // 简化处理：命令行留空，用户态负责获取
            // 因为内核态获取命令行需要访问用户态内存，比较复杂
            
            ObDereferenceObject(process);
        }
        
        DbgPrintEx(DPFLTR_INFO_LEVEL, "Process Create: PID=%lu ParentPID=%lu StackDepth=%u\n",
            eventData.ProcessId, eventData.ParentProcessId, eventData.StackDepth);
    }
    else
    {
        eventData.EventType = EventProcessExit;
        
        // 进程退出不需要调用栈
        eventData.StackDepth = 0;
        
        DbgPrintEx(DPFLTR_INFO_LEVEL, "Process Exit: PID=%lu\n",
            eventData.ProcessId);
    }
    
    // Queue event
    QueueEvent((PUCHAR)&eventData, sizeof(eventData));
}

static VOID ThreadCreateNotifyRoutine(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create)
{
    THREAD_EVENT_DATA eventData;
    LARGE_INTEGER timestamp;
    ULONG creatorPid;
    
    if (g_DriverUnloading)
        return;
    
    // Only monitor thread create, not exit
    if (!Create)
        return;
    
    // Check filter
    if (!(g_FilterFlags & FILTER_THREAD_CREATE))
        return;
    
    // Get creator process ID (当前进程上下文就是创建者进程)
    creatorPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    
    // Get timestamp
    KeQuerySystemTime(&timestamp);
    
    // Initialize event data
    RtlZeroMemory(&eventData, sizeof(eventData));
    eventData.ProcessId = (ULONG)(ULONG_PTR)ProcessId;          // 目标进程 (线程所属进程)
    eventData.ThreadId = (ULONG)(ULONG_PTR)ThreadId;            // 新创建的线程ID
    eventData.CreatorProcessId = creatorPid;                     // 创建者进程ID
    eventData.CreateTimeLow = timestamp.LowPart;
    eventData.CreateTimeHigh = timestamp.HighPart;
    eventData.EventType = EventThreadCreate;
    
    // 捕获调用栈 (创建者进程调用CreateThread/CreateRemoteThread的调用栈)
    eventData.StackDepth = CaptureStackTrace(eventData.StackTrace, MAX_STACK_DEPTH);
    
    // 判断是否为远程线程创建
    if (creatorPid != (ULONG)(ULONG_PTR)ProcessId) {
        DbgPrintEx(DPFLTR_INFO_LEVEL, "Remote Thread Create: CreatorPID=%lu TargetPID=%lu TID=%lu StackDepth=%u\n",
            creatorPid, eventData.ProcessId, eventData.ThreadId, eventData.StackDepth);
    } else {
        DbgPrintEx(DPFLTR_INFO_LEVEL, "Thread Create: PID=%lu TID=%lu StackDepth=%u\n",
            eventData.ProcessId, eventData.ThreadId, eventData.StackDepth);
    }
    
    // Queue event
    QueueEvent((PUCHAR)&eventData, sizeof(eventData));
}

static VOID LoadImageNotifyRoutine(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo)
{
    IMAGE_EVENT_DATA eventData;
    LARGE_INTEGER timestamp;
    
    if (g_DriverUnloading)
        return;
    
    // Check filter
    if (!(g_FilterFlags & FILTER_IMAGE_LOAD))
        return;
    
    // Get timestamp
    KeQuerySystemTime(&timestamp);
    
    // Initialize event data
    RtlZeroMemory(&eventData, sizeof(eventData));
    eventData.EventType = ImageLoad;
    eventData.ProcessId = (ULONG)(ULONG_PTR)ProcessId;
    eventData.ImageSize = (ULONG)ImageInfo->ImageSize;
    eventData.ImageBase = (ULONG64)(ULONG_PTR)ImageInfo->ImageBase;
    
    // Copy image path
    SafeCopyUnicodeToBuffer(eventData.ImagePath, sizeof(eventData.ImagePath), FullImageName);
    
    // 捕获调用栈
    eventData.StackDepth = CaptureStackTrace(eventData.StackTrace, MAX_STACK_DEPTH);
    
    DbgPrintEx(DPFLTR_INFO_LEVEL, "Image Load: PID=%lu Image=%wZ Base=0x%llx Size=0x%lx StackDepth=%u\n",
        eventData.ProcessId, FullImageName, eventData.ImageBase, eventData.ImageSize, eventData.StackDepth);
    
    // Queue event
    QueueEvent((PUCHAR)&eventData, sizeof(eventData));
}

//-----------------------------------------------------------------------------
// IRP handlers
//-----------------------------------------------------------------------------

NTSTATUS DriversMonCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    
    return STATUS_SUCCESS;
}

NTSTATUS DriversMonDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    
    NTSTATUS status = STATUS_SUCCESS;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG outputLength = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID outputBuffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG bytesReturned = 0;
    
    switch (irpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_DRIVERS_MON_GET_EVENT:
        {
            // Wait for event with timeout
            LARGE_INTEGER timeout;
            timeout.QuadPart = -1000000LL; // 100ms timeout
            
            PEVENT_ENTRY entry = DequeueEvent();
            if (entry == NULL)
            {
                // Wait for event
                KeResetEvent(&g_EventAvailable);
                status = KeWaitForSingleObject(&g_EventAvailable, Executive, KernelMode, FALSE, &timeout);
                
                if (status == STATUS_SUCCESS)
                {
                    entry = DequeueEvent();
                }
            }
            
            if (entry != NULL)
            {
                if (outputLength >= entry->EventSize)
                {
                    RtlCopyMemory(outputBuffer, entry->EventData, entry->EventSize);
                    bytesReturned = entry->EventSize;
                    status = STATUS_SUCCESS;
                }
                else
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                }
                ExFreePoolWithTag(entry, 'EvnT');
            }
            else
            {
                status = STATUS_NO_MORE_ENTRIES;
            }
        }
        break;
        
    case IOCTL_DRIVERS_MON_SET_FILTER:
        {
            if (irpSp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG))
            {
                PULONG filterFlags = (PULONG)Irp->AssociatedIrp.SystemBuffer;
                g_FilterFlags = *filterFlags;
                status = STATUS_SUCCESS;
                DbgPrintEx(DPFLTR_INFO_LEVEL, "Filter flags set to: 0x%lx\n", g_FilterFlags);
            }
            else
            {
                status = STATUS_INVALID_PARAMETER;
            }
        }
        break;
        
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = bytesReturned;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    
    return status;
}

//-----------------------------------------------------------------------------
// Driver unload
//-----------------------------------------------------------------------------

VOID DriversMonUnload(PDRIVER_OBJECT DriverObject)
{
    DbgPrintEx(DPFLTR_INFO_LEVEL, "Driver unloading...\n");
    
    g_DriverUnloading = TRUE;
    
    // Unregister callbacks
    PsSetCreateProcessNotifyRoutine(ProcessCreateNotifyRoutine, TRUE);
    PsRemoveCreateThreadNotifyRoutine(ThreadCreateNotifyRoutine);
    PsRemoveLoadImageNotifyRoutine(LoadImageNotifyRoutine);
    
    // Clean up event queue
    while (!IsListEmpty(&g_EventQueueHead))
    {
        PLIST_ENTRY head = RemoveHeadList(&g_EventQueueHead);
        PEVENT_ENTRY entry = CONTAINING_RECORD(head, EVENT_ENTRY, ListEntry);
        ExFreePoolWithTag(entry, 'EvnT');
    }
    
    // Delete symbolic link and device
    UNICODE_STRING symbolicLink = RTL_CONSTANT_STRING(DRIVERS_MON_SYMBOLIC_NAME);
    IoDeleteSymbolicLink(&symbolicLink);
    IoDeleteDevice(DriverObject->DeviceObject);
    
    DbgPrintEx(DPFLTR_INFO_LEVEL, "Driver unloaded\n");
}

//-----------------------------------------------------------------------------
// Driver entry
//-----------------------------------------------------------------------------

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    
    NTSTATUS status;
    UNICODE_STRING deviceName = RTL_CONSTANT_STRING(DRIVERS_MON_DEVICE_NAME);
    UNICODE_STRING symbolicLink = RTL_CONSTANT_STRING(DRIVERS_MON_SYMBOLIC_NAME);
    
    DbgPrintEx(DPFLTR_INFO_LEVEL, "Driver loading...\n");
    
    // Initialize event queue
    InitializeListHead(&g_EventQueueHead);
    KeInitializeSpinLock(&g_EventQueueLock);
    KeInitializeEvent(&g_EventAvailable, NotificationEvent, FALSE);
    
    // Create device
    status = IoCreateDevice(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN, 
        FILE_DEVICE_SECURE_OPEN, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(DPFLTR_ERROR_LEVEL, "IoCreateDevice failed: 0x%08lx\n", status);
        return status;
    }
    
    // Create symbolic link
    status = IoCreateSymbolicLink(&symbolicLink, &deviceName);
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(DPFLTR_ERROR_LEVEL, "IoCreateSymbolicLink failed: 0x%08lx\n", status);
        IoDeleteDevice(g_DeviceObject);
        return status;
    }
    
    // Set dispatch routines
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DriversMonCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DriversMonCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriversMonDeviceControl;
    DriverObject->DriverUnload = DriversMonUnload;
    
    // Clear initializing flag
    ClearFlag(g_DeviceObject->Flags, DO_DEVICE_INITIALIZING);
    
    // Register callbacks
    status = PsSetCreateProcessNotifyRoutine(ProcessCreateNotifyRoutine, FALSE);
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(DPFLTR_ERROR_LEVEL, "PsSetCreateProcessNotifyRoutine failed: 0x%08lx\n", status);
    }
    
    status = PsSetCreateThreadNotifyRoutine(ThreadCreateNotifyRoutine);
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(DPFLTR_ERROR_LEVEL, "PsSetCreateThreadNotifyRoutine failed: 0x%08lx\n", status);
    }
    
    status = PsSetLoadImageNotifyRoutine(LoadImageNotifyRoutine);
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(DPFLTR_ERROR_LEVEL, "PsSetLoadImageNotifyRoutine failed: 0x%08lx\n", status);
    }
    
    DbgPrintEx(DPFLTR_INFO_LEVEL, "Driver loaded successfully\n");
    
    return STATUS_SUCCESS;
}