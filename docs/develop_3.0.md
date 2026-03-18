# EtwTi-FluctuationMonitor v3.0 开发文档

## 一、项目概述

### 1.1 版本信息
- **版本号**: 3.0
- **基于**: EtwTi-FluctuationMonitor v2.0
- **新增**: 内核驱动监控 (drivers_mon.sys)

### 1.2 主要变更

| 变更项 | v2.0 | v3.0 |
|--------|------|------|
| 监控来源 | 仅ETW-TI | ETW-TI + 内核回调 |
| 驱动管理 | 手动创建RTCore64服务 | 自动加载DriversMon驱动 |
| 事件类型 | 内存操作事件 | 内存操作 + 进程/线程/镜像加载 |
| 进程信息 | 实时查询 | 内存缓存 + 延迟删除 |
| 远程线程检测 | 无 | 支持 REMOTE_THREAD_CREATE |
| 创建者进程信息 | 无 | 进程创建显示 CREATED_BY |

### 1.3 核心功能
1. **ETW-TI 监控**: 内存操作、APC注入、线程上下文修改、进程/线程挂起恢复
2. **内核回调监控**: 进程创建/退出、线程创建、镜像加载
3. **进程信息缓存**: 进程创建时缓存，退出后延迟5秒删除
4. **远程线程检测**: 区分本地线程创建和远程线程注入
5. **调用栈追踪**: 跨进程操作自动捕获调用栈

---

## 二、系统架构

### 2.1 整体架构

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    EtwTi-FluctuationMonitor v3.0 (用户态)                    │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌───────────────────┐  ┌───────────────────┐  ┌─────────────────────────┐  │
│  │   ETW-TI 监控线程  │  │  驱动事件读取线程  │  │    PPL 启用/禁用        │  │
│  │   (krabs库)        │  │  (DeviceIoControl) │  │   (RTCore64驱动)        │  │
│  └───────────────────┘  └───────────────────┘  └─────────────────────────┘  │
│                              │                      ▲                        │
│                              │                      │                        │
│                              ▼                      │                        │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │                      进程信息缓存 (g_processCache)                     │  │
│  │  - 进程创建时缓存: PID, 路径, 名称, 命令行                              │  │
│  │  - 进程退出后延迟5秒删除 (等待TI事件)                                    │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
                              │                      ▲
                              │                      │
                              ▼                      │
┌─────────────────────────────────────────────────────────────────────────────┐
│                    drivers_mon.sys (内核态驱动)                              │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌───────────────────┐  ┌───────────────────┐  ┌─────────────────────────┐  │
│  │ 进程创建回调        │  │ 线程创建回调        │  │ 镜像加载回调            │  │
│  │ PsSetCreate...     │  │ PsSetCreate...     │  │ PsSetLoadImage...      │  │
│  └───────────────────┘  └───────────────────┘  └─────────────────────────┘  │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │                    事件队列 (共享缓冲区)                                │  │
│  │  - 链表实现，最大4096事件                                               │  │
│  │  - IOCTL_DRIVERS_MON_GET_EVENT 获取事件                                 │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 数据流

```
进程创建事件:
  内核回调 -> 驱动队列 -> 用户态读取 -> 缓存进程信息 -> 启用TI日志

TI事件 (如ALLOCVM_REMOTE):
  内核ETW -> krabs回调 -> 从缓存获取进程信息 -> 输出事件

进程退出事件:
  内核回调 -> 驱动队列 -> 用户态读取 -> 标记退出状态 -> 5秒后删除缓存
```

### 2.3 项目文件结构

```
EtwTi-FluctuationMonitor_v3.0/
├── main.cpp                    # 主程序入口
├── helpers.cpp                 # 辅助函数 (时间戳、事件类型转换)
├── driver_comm.cpp             # 驱动通信模块
├── enableppl.cpp               # PPL启用功能
├── stdafx.h                    # 公共头文件
├── EtwTi-FluctuationMonitor_v3.0.sln
├── EtwTi-FluctuationMonitor_v3.0.vcxproj
└── drivers_mon/                # 内核驱动项目
    ├── code.c                  # 驱动主代码
    ├── Public.h                # 公共头文件 (用户态/内核态共享)
    ├── drivers_mon.inf         # 驱动安装文件
    └── drivers_mon.vcxproj
```

---

## 三、技术实现详解

### 3.1 ETW-TI 事件监控

#### 3.1.1 提供者信息
- **Provider Name**: `Microsoft-Windows-Threat-Intelligence`
- **Provider GUID**: `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`

#### 3.1.2 关键字定义 (doc/etw-ti.yaml)

| 关键字 | Mask | 事件ID | 描述 |
|--------|------|--------|------|
| ALLOCVM_REMOTE | 0x4 | 1 | 跨进程虚拟内存分配 |
| PROTECTVM_REMOTE | 0x40 | 2 | 跨进程内存保护修改 |
| MAPVIEW_REMOTE | 0x400 | 3 | 跨进程映射视图 |
| QUEUEUSERAPC_REMOTE | 0x1000 | 4 | 跨进程APC队列 |
| SETTHREADCONTEXT_REMOTE | 0x4000 | 5 | 跨进程线程上下文设置 |
| ALLOCVM_LOCAL | 0x1 | 6 | 本地虚拟内存分配 |
| PROTECTVM_LOCAL | 0x10 | 7 | 本地内存保护修改 |
| MAPVIEW_LOCAL | 0x100 | 8 | 本地映射视图 |
| READVM_LOCAL | 0x10000 | 11 | 本地内存读取 |
| WRITEVM_LOCAL | 0x40000 | 12 | 本地内存写入 |
| READVM_REMOTE | 0x20000 | 13 | 跨进程内存读取 |
| WRITEVM_REMOTE | 0x80000 | 14 | 跨进程内存写入 |
| SUSPEND_THREAD | 0x100000 | 15 | 线程挂起 |
| RESUME_THREAD | 0x200000 | 16 | 线程恢复 |
| SUSPEND_PROCESS | 0x400000 | 17 | 进程挂起 |
| RESUME_PROCESS | 0x800000 | 18 | 进程恢复 |
| FREEZE_PROCESS | 0x1000000 | 19 | 进程冻结 |
| THAW_PROCESS | 0x2000000 | 20 | 进程解冻 |
| DRIVER_LOAD | 0x40000000 | 29 | 驱动加载 |
| DRIVER_UNLOAD | 0x40000000 | 30 | 驱动卸载 |

#### 3.1.3 调用栈追踪

**启用方式**:
```cpp
ti_provider.trace_flags(EVENT_ENABLE_PROPERTY_STACK_TRACE);
```

**获取调用栈**:
```cpp
krabs::schema schema(record, trace_context.schema_locator);
auto stack = schema.stack_trace();
for (size_t i = 0; i < stack.size(); i++) {
    printf("0x%p", (void*)stack[i]);
}
```

**适用事件**: 跨进程操作 (ALLOCVM_REMOTE, WRITEVM_REMOTE, SETTHREADCONTEXT_REMOTE 等)

---

### 3.2 内核驱动实现

#### 3.2.1 内核回调注册

```c
// 进程创建/退出回调
PsSetCreateProcessNotifyRoutine(ProcessCreateNotifyRoutine, FALSE);

// 线程创建回调 (不监控线程退出)
PsSetCreateThreadNotifyRoutine(ThreadCreateNotifyRoutine);

// 镜像加载回调
PsSetLoadImageNotifyRoutine(LoadImageNotifyRoutine);
```

#### 3.2.2 事件数据结构

**进程事件** ([`PROCESS_EVENT_DATA`](EtwTi-FluctuationMonitor_v3.0/drivers_mon/Public.h:63)):
```c
typedef struct _PROCESS_EVENT_DATA {
    ULONG EventType;            // EventProcessCreate/EventProcessExit
    ULONG ProcessId;            // 被创建进程的PID
    ULONG ParentProcessId;      // 创建者进程的PID (关键字段!)
    ULONG CreateTimeLow;
    ULONG CreateTimeHigh;
    ULONG CommandLineLength;
    WCHAR CommandLine[1024];
    USHORT StackDepth;          // 调用栈深度
    ULONG64 StackTrace[32];     // 调用栈地址
} PROCESS_EVENT_DATA;
```

**线程事件** ([`THREAD_EVENT_DATA`](EtwTi-FluctuationMonitor_v3.0/drivers_mon/Public.h:76)):
```c
typedef struct _THREAD_EVENT_DATA {
    ULONG EventType;
    ULONG ProcessId;            // 目标进程PID (线程所属进程)
    ULONG ThreadId;
    ULONG CreatorProcessId;     // 创建者进程PID (关键字段!)
    ULONG CreateTimeLow;
    ULONG CreateTimeHigh;
    USHORT StackDepth;
    ULONG64 StackTrace[32];
} THREAD_EVENT_DATA;
```

#### 3.2.3 远程线程检测

**核心逻辑** ([`ThreadCreateNotifyRoutine`](EtwTi-FluctuationMonitor_v3.0/drivers_mon/code.c:268)):
```c
static VOID ThreadCreateNotifyRoutine(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create)
{
    // 获取创建者进程ID (当前进程上下文)
    ULONG creatorPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    
    // ProcessId = 目标进程 (线程所属进程)
    // creatorPid = 创建者进程 (调用CreateThread/CreateRemoteThread的进程)
    
    eventData.ProcessId = (ULONG)(ULONG_PTR)ProcessId;      // 目标
    eventData.CreatorProcessId = creatorPid;                 // 创建者
    
    // 用户态判断: if (CreatorProcessId != ProcessId) => 远程线程
}
```

**用户态处理** ([`HandleDriverThreadEvent`](EtwTi-FluctuationMonitor_v3.0/main.cpp:509)):
```cpp
bool isRemoteThread = (eventData->CreatorProcessId != eventData->ProcessId);
const char* eventTypeStr = isRemoteThread ? "REMOTE_THREAD_CREATE" : "THREAD_CREATE";
```

---

### 3.3 进程信息缓存机制

#### 3.3.1 问题背景

**问题**: TI事件到达时，目标进程可能已经退出，无法通过 `OpenProcess` 获取信息。

**场景**:
```
1. 进程A创建进程B
2. 进程B很快退出 (如命令行工具)
3. TI事件到达 (如ALLOCVM_REMOTE)
4. 此时进程B已退出，无法获取进程信息
```

#### 3.3.2 解决方案

**缓存策略**:
1. 进程创建时: 立即缓存 PID、路径、名称、命令行
2. 进程退出时: 标记退出状态，延迟5秒后删除缓存
3. TI事件处理: 从缓存获取进程信息

#### 3.3.3 实现代码

**进程信息结构** ([`ProcessInfo`](EtwTi-FluctuationMonitor_v3.0/main.cpp:270)):
```cpp
struct ProcessInfo {
    DWORD processId;
    std::wstring path;
    std::wstring name;
    std::wstring commandLine;
    std::chrono::steady_clock::time_point createTime;
    std::chrono::steady_clock::time_point exitTime;  // 退出时间
    bool isValid;
    bool isExiting;  // 是否正在退出
};

constexpr int CACHE_RETENTION_SECONDS = 5;  // 缓存保留时间
```

**缓存进程信息** ([`CacheProcessInfo`](EtwTi-FluctuationMonitor_v3.0/main.cpp:357)):
```cpp
void CacheProcessInfo(DWORD processId, const std::wstring& cmdLineFromDriver = L"") {
    std::lock_guard<std::mutex> lock(g_processCacheMutex);
    
    ProcessInfo info;
    info.processId = processId;
    info.path = GetProcessPath(processId);
    info.name = ExtractFileName(info.path);
    info.commandLine = cmdLineFromDriver.empty() ? 
        GetProcessCommandLine(processId) : cmdLineFromDriver;
    info.isValid = true;
    info.isExiting = false;
    
    g_processCache[processId] = info;
}
```

**延迟删除缓存** ([`MarkProcessExiting`](EtwTi-FluctuationMonitor_v3.0/main.cpp:433)):
```cpp
void MarkProcessExiting(DWORD processId) {
    std::lock_guard<std::mutex> lock(g_processCacheMutex);
    
    auto it = g_processCache.find(processId);
    if (it != g_processCache.end()) {
        it->second.isExiting = true;
        it->second.exitTime = std::chrono::steady_clock::now();
    }
    
    // 启动延迟删除线程 (5秒后删除)
    std::thread([processId]() {
        Sleep(CACHE_RETENTION_SECONDS * 1000);
        std::lock_guard<std::mutex> lock(g_processCacheMutex);
        g_processCache.erase(processId);
    }).detach();
}
```

---

### 3.4 启用进程 ETW-TI 日志记录

#### 3.4.1 问题背景

**问题**: 默认情况下，ETW-TI 只捕获跨进程写入 (WRITEVM_REMOTE) 等少数事件。

**需求**: 捕获所有进程的读写内存事件 (READVM/WRITEVM)。

#### 3.4.2 解决方案

使用 `NtSetInformationProcess` 启用进程的 ETW-TI 日志记录。

#### 3.4.3 实现代码 ([`EnableProcessTiLogging`](EtwTi-FluctuationMonitor_v3.0/main.cpp:187))

```cpp
// 信息类定义
#define ProcessEnableLogging 0x60
#define ProcessEnableReadWriteVmLogging 0x57

// PROCESS_LOGGING_INFORMATION 结构体
typedef struct _PROCESS_LOGGING_INFORMATION {
    union {
        struct {
            ULONG EnableReadVmLogging : 1;              // 启用 ReadVM 日志
            ULONG EnableWriteVmLogging : 1;             // 启用 WriteVM 日志
            ULONG EnableProcessSuspendResumeLogging : 1;
            ULONG EnableThreadSuspendResumeLogging : 1;
            ULONG Reserved : 28;
        };
        ULONG Flags;
    };
} PROCESS_LOGGING_INFORMATION;

bool EnableProcessTiLogging(DWORD processId) {
    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, processId);
    if (!hProcess) return false;
    
    // 设置 ProcessEnableLogging (0x60)
    PROCESS_LOGGING_INFORMATION loggingInfo = { 0 };
    loggingInfo.EnableReadVmLogging = 1;
    loggingInfo.EnableWriteVmLogging = 1;
    loggingInfo.EnableProcessSuspendResumeLogging = 1;
    loggingInfo.EnableThreadSuspendResumeLogging = 1;
    
    NtSetInformationProcess(hProcess, ProcessEnableLogging, 
        &loggingInfo, sizeof(loggingInfo));
    
    // 设置 ProcessEnableReadWriteVmLogging (0x57)
    PROCESS_READWRITEVM_LOGGING_INFORMATION rwInfo = { 0 };
    rwInfo.EnableReadVmLogging = 1;
    rwInfo.EnableWriteVmLogging = 1;
    
    NtSetInformationProcess(hProcess, ProcessEnableReadWriteVmLogging,
        &rwInfo, sizeof(rwInfo));
    
    CloseHandle(hProcess);
    return true;
}
```

#### 3.4.4 调用时机

在进程创建事件中调用:
```cpp
if (eventData->EventType == EventProcessCreate) {
    CacheProcessInfo(eventData->ProcessId, cmdLine);
    EnableProcessTiLogging(eventData->ProcessId);  // 启用TI日志
}
```

---

### 3.5 驱动与用户态通信

#### 3.5.1 通信机制

- **设备名称**: `\\Device\\DriversMonDevice`
- **符号链接**: `\\??\\DriversMonDevice`
- **IOCTL**:
  - `IOCTL_DRIVERS_MON_GET_EVENT`: 获取事件
  - `IOCTL_DRIVERS_MON_SET_FILTER`: 设置过滤器

#### 3.5.2 用户态代码 ([`driver_comm.cpp`](EtwTi-FluctuationMonitor_v3.0/driver_comm.cpp))

```cpp
HANDLE OpenDriversMonDevice() {
    HANDLE hDevice = CreateFileW(
        L"\\\\.\\DriversMonDevice",
        GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);
    return hDevice;
}

bool ReadDriverEvent(HANDLE hDevice, PVOID buffer, ULONG bufferSize, PULONG bytesReturned) {
    return DeviceIoControl(hDevice, IOCTL_DRIVERS_MON_GET_EVENT,
        NULL, 0, buffer, bufferSize, bytesReturned, NULL);
}
```

---

## 四、开发过程中遇到的坑

### 4.1 事件ID映射问题

#### 问题
早期版本显示 `EVENT: UNKNOWN`，因为事件ID没有正确映射。

#### 原因
ETW-TI 事件ID 不是连续的 (1-8, 11-32)，且相同操作有 LOCAL/REMOTE/KERNEL_CALLER 变体。

#### 解决方案
参考 [`doc/etw-ti.yaml`](doc/etw-ti.yaml) 进行完整映射:
```cpp
std::string GetEventString(USHORT eventId) {
    switch (eventId) {
        case 1: return "ALLOCVM_REMOTE(1)";
        case 2: return "PROTECTVM_REMOTE(2)";
        // ... 完整映射见 main.cpp:636-679
    }
}
```

### 4.2 进程信息丢失问题

#### 问题
进程退出后，TI事件显示 `<unknown>`。

#### 原因
TI事件可能在进程退出后才到达，此时无法通过 `OpenProcess` 获取信息。

#### 解决方案
实现进程信息缓存 + 延迟删除机制 (见 3.3 节)。

### 4.3 跨进程读写事件缺失

#### 问题
默认只捕获 WRITEVM_REMOTE，无法捕获 READVM/WRITEVM_LOCAL 等事件。

#### 原因
需要显式启用进程的 ETW-TI 日志记录。

#### 解决方案
使用 `NtSetInformationProcess` 启用 (见 3.4 节)。

### 4.4 远程线程检测

#### 问题
ETW-TI 不提供线程创建事件，无法检测远程线程注入。

#### 原因
ETW-TI 只监控内存操作，不监控线程创建。

#### 解决方案
使用内核驱动 `PsSetCreateThreadNotifyRoutine` 回调:
- `PsGetCurrentProcessId()` = 创建者进程
- `ProcessId` 参数 = 目标进程
- 两者不同则为远程线程

### 4.5 调用栈追踪

#### 问题
跨进程操作需要调用栈来定位攻击来源。

#### 解决方案
- **ETW事件**: 启用 `EVENT_ENABLE_PROPERTY_STACK_TRACE`
- **驱动事件**: 使用 `RtlCaptureStackBackTrace`

### 4.6 内核态获取命令行困难

#### 问题
驱动中获取进程命令行比较复杂。

#### 原因
需要访问用户态内存 (PEB)，且不同 Windows 版本结构不同。

#### 解决方案
驱动中留空，用户态在进程创建时通过 PEB 读取:
```cpp
std::wstring GetProcessCommandLine(DWORD processId) {
    // 通过 NtQueryInformationProcess -> PEB -> ProcessParameters -> CommandLine
}
```

### 4.7 驱动签名要求

#### 问题
Windows 10+ 需要有效签名的驱动才能加载。

#### 解决方案
- 测试环境: 启用测试签名模式 (`bcdedit /set testsigning on`)
- 生产环境: 使用 EV 代码签名证书

---

## 五、编译与部署

### 5.1 编译环境

#### 用户态程序
- **IDE**: Visual Studio 2022
- **平台工具集**: v143
- **Windows SDK**: 10.0
- **C++标准**: C++17
- **架构**: x64

#### 内核驱动
- **WDK**: Windows Driver Kit 10.0
- **平台工具集**: WindowsKernelModeDriver10.0

### 5.2 编译步骤

1. 安装 Visual Studio 2022 + WDK
2. 打开 `EtwTi-FluctuationMonitor_v3.0.sln`
3. 选择 Release | x64 配置
4. 还原 NuGet 包 (krabs 库)
5. 生成解决方案
6. 将 `drivers_mon.sys` 复制到 exe 同目录

### 5.3 运行要求

1. **管理员权限**: 必须以管理员身份运行
2. **RTCore64 驱动**: 需要手动创建服务 (用于 PPL)
3. **测试签名模式**: 驱动未签名时需要启用

### 5.4 使用方法

```cmd
# 创建 RTCore64 服务 (首次运行)
sc create RTCore64 type= kernel binPath= C:\path\to\RTCore64.sys
sc start RTCore64

# 运行监控程序
EtwTi-FluctuationMonitor_v3.0.exe

# 仅 ETW-TI (不加载驱动)
EtwTi-FluctuationMonitor_v3.0.exe --no-driver
```

---

## 六、输出格式示例

### 6.1 进程创建事件
```
[2026-03-18 10:30:45.123]
PROCESS: cmd.exe | PID: 1234 | PATH: C:\Windows\System32\cmd.exe | COMMANDLINE: "C:\Windows\System32\cmd.exe" | EVENT: PROCESS_CREATE
CREATED_BY: explorer.exe | ParentPID: 567
CALLSTACK: 0x7FF12340000 | 0x7FF12340100 | 0x7FF12340200
```

### 6.2 远程线程创建事件
```
[2026-03-18 10:30:46.456]
PROCESS: malware.exe | PID: 999 | PATH: C:\temp\malware.exe | COMMANDLINE: malware.exe inject | EVENT: REMOTE_THREAD_CREATE
INFO: CreatorProcess=malware.exe(999) -> TargetProcess=notepad.exe(1234) TargetTID=5678
CALLSTACK: 0x7FF00001000 | 0x7FF00002000
```

### 6.3 跨进程内存写入事件
```
[2026-03-18 10:30:47.789]
PROCESS: malware.exe | PID: 999 | PATH: C:\temp\malware.exe | COMMANDLINE: malware.exe inject | EVENT: WRITEVM_REMOTE(14)
INFO: TargetProcess=notepad.exe(1234) BaseAddress=0x00400000 BytesCopied=0x1000 Status=0x0
CALLSTACK: 0x7FF00001000 | 0x7FF00002000 | 0x7FF00003000
```

### 6.4 线程上下文修改事件
```
[2026-03-18 10:30:48.012]
PROCESS: malware.exe | PID: 999 | PATH: C:\temp\malware.exe | COMMANDLINE: malware.exe inject | EVENT: SETTHREADCONTEXT_REMOTE(5)
INFO: TargetProcess=notepad.exe(1234) TargetThreadId=5678 ContextFlags=0x10001f PC=0x00401000 SP=0x0012ff00
CALLSTACK: 0x7FF00001000 | 0x7FF00002000
```

---

## 七、参考文档

1. **ETW-TI 事件定义**: [`doc/etw-ti.yaml`](doc/etw-ti.yaml)
2. **逆向分析参考**: [`doc/reverse_etwsandbox.md`](doc/reverse_etwsandbox.md)
3. **调用栈追踪**: [`doc/etw-stackTrace.md`](doc/etw-stackTrace.md)
4. **krabs 库文档**: https://github.com/microsoft/krabsetw

---

## 八、版本历史

| 版本 | 日期 | 变更 |
|------|------|------|
| 3.0 | 2026-03 | 内核驱动支持、进程缓存、远程线程检测 |
| 2.0 | 2026-03 | krabs库重构、所有TI事件支持 |
| 1.0 | 2026-03 | 初始版本、基础ETW-TI监控 |