/*++

Module Name:

    Public.h

Abstract:

    This module contains the common declarations shared by driver
    and user applications.

Environment:

    user and kernel

--*/

#ifndef _PUBLIC_H_
#define _PUBLIC_H_

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <Windows.h>
#endif

//
// Define an Interface Guid so that apps can find the device and talk to it.
//

// {A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
DEFINE_GUID(GUID_DEVINTERFACE_DRIVERS_MON,
    0xa1b2c3d4, 0xe5f6, 0x7890, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90);

// Device names
#define DRIVERS_MON_DEVICE_NAME L"\\Device\\DriversMonDevice"
#define DRIVERS_MON_SYMBOLIC_NAME L"\\??\\DriversMonDevice"

// Service name
#define DRIVERS_MON_SERVICE_NAME L"DriversMon"

// IOCTL codes
#define IOCTL_DRIVERS_MON_GET_EVENT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DRIVERS_MON_SET_FILTER CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Event types
typedef enum _DRIVERS_MON_EVENT_TYPE {
    EventProcessCreate = 1,
    EventProcessExit = 2,
    EventThreadCreate = 3,
    // EventThreadExit removed - not monitoring thread exit
    ImageLoad = 5,
} DRIVERS_MON_EVENT_TYPE;

// Event data structures
#pragma pack(push, 1)

// 最大调用栈深度
#define MAX_STACK_DEPTH 32

// Process create/exit event
// 驱动上报 PID、父进程ID 和命令行，路径由用户态富化
typedef struct _PROCESS_EVENT_DATA {
    ULONG EventType;            // DRIVERS_MON_EVENT_TYPE
    ULONG ProcessId;            // PID (被创建的进程)
    ULONG ParentProcessId;      // 父进程PID (创建者进程)
    ULONG CreateTimeLow;        // Create time (low 32 bits)
    ULONG CreateTimeHigh;       // Create time (high 32 bits)
    ULONG CommandLineLength;    // 命令行长度（字符数，不含null）
    WCHAR CommandLine[1024];    // 进程命令行
    USHORT StackDepth;          // 调用栈深度
    ULONG64 StackTrace[MAX_STACK_DEPTH];  // 调用栈地址
} PROCESS_EVENT_DATA, *PPROCESS_EVENT_DATA;

// Thread create event (only create, no exit)
typedef struct _THREAD_EVENT_DATA {
    ULONG EventType;            // DRIVERS_MON_EVENT_TYPE
    ULONG ProcessId;            // 目标进程PID (线程所属进程)
    ULONG ThreadId;             // TID
    ULONG CreatorProcessId;     // 创建者进程PID (调用CreateRemoteThread的进程)
    ULONG CreateTimeLow;        // Create time (low 32 bits)
    ULONG CreateTimeHigh;       // Create time (high 32 bits)
    USHORT StackDepth;          // 调用栈深度
    ULONG64 StackTrace[MAX_STACK_DEPTH];  // 调用栈地址
} THREAD_EVENT_DATA, *PTHREAD_EVENT_DATA;

// Image load event
typedef struct _IMAGE_EVENT_DATA {
    ULONG EventType;            // DRIVERS_MON_EVENT_TYPE
    ULONG ProcessId;            // PID
    ULONG ImageSize;            // Size of image
    ULONG64 ImageBase;          // Base address
    WCHAR ImagePath[520];       // Image full path (NT format)
    USHORT StackDepth;          // 调用栈深度
    ULONG64 StackTrace[MAX_STACK_DEPTH];  // 调用栈地址
} IMAGE_EVENT_DATA, *PIMAGE_EVENT_DATA;

#pragma pack(pop)

// Filter flags (no thread exit monitoring)
#define FILTER_PROCESS_CREATE   0x00000001
#define FILTER_PROCESS_EXIT     0x00000002
#define FILTER_THREAD_CREATE    0x00000004
// FILTER_THREAD_EXIT removed - not monitoring thread exit
#define FILTER_IMAGE_LOAD       0x00000010
#define FILTER_ALL              0x00000017  // Process create/exit + thread create + image load

#endif // _PUBLIC_H_