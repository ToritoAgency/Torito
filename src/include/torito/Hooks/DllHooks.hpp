#ifndef DLLHOOKS_HPP
#define DLLHOOKS_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <torito/Hooks/DllHooks/Advapi32.hpp>
#include <torito/Hooks/DllHooks/Bcrypt.hpp>
#include <torito/Hooks/DllHooks/Combase.hpp>
#include <torito/Hooks/DllHooks/Crypt32.hpp>
#include <torito/Hooks/DllHooks/Cryptbase.hpp>
#include <torito/Hooks/DllHooks/Cryptnet.hpp>
#include <torito/Hooks/DllHooks/Gdi32.hpp>
#include <torito/Hooks/DllHooks/Imagehlp.hpp>
#include <torito/Hooks/DllHooks/Jscript9.hpp>
#include <torito/Hooks/DllHooks/Kernel32.hpp>
#include <torito/Hooks/DllHooks/Kernelbase.hpp>
#include <torito/Hooks/DllHooks/Mpr.hpp>
#include <torito/Hooks/DllHooks/Msvcrt.hpp>
#include <torito/Hooks/DllHooks/Msi.hpp>
#include <torito/Hooks/DllHooks/Mswsock.hpp>
#include <torito/Hooks/DllHooks/Ncrypt.hpp>
#include <torito/Hooks/DllHooks/Netapi32.hpp>
#include <torito/Hooks/DllHooks/Ntdll.hpp>
#include <torito/Hooks/DllHooks/Ole32.hpp>
#include <torito/Hooks/DllHooks/Oleaut32.hpp>
#include <torito/Hooks/DllHooks/Rasapi32.hpp>
#include <torito/Hooks/DllHooks/Rpcrt4.hpp>
#include <torito/Hooks/DllHooks/Rstrtmgr.hpp>
#include <torito/Hooks/DllHooks/Setupapi.hpp>
#include <torito/Hooks/DllHooks/Shell32.hpp>
#include <torito/Hooks/DllHooks/Shlwapi.hpp>
#include <torito/Hooks/DllHooks/Ucrtbase.hpp>
#include <torito/Hooks/DllHooks/Urlmon.hpp>
#include <torito/Hooks/DllHooks/User32.hpp>
#include <torito/Hooks/DllHooks/Vbe7.hpp>
#include <torito/Hooks/DllHooks/Vcruntime140.hpp>
#include <torito/Hooks/DllHooks/Version.hpp>
#include <torito/Hooks/DllHooks/Winhttp.hpp>
#include <torito/Hooks/DllHooks/Wininet.hpp>
#include <torito/Hooks/DllHooks/Winmm.hpp>
#include <torito/Hooks/DllHooks/Ws2_32.hpp>
#include <torito/Hooks/DllHooks/Wsock32.hpp>
#include <torito/Hooks/DllHooks/Wtsapi32.hpp>

/**
 * @namespace APIHooks::Common
 * @brief Shared API hook declarations.
 */
namespace APIHooks::Common {
    constexpr size_t kMaxGuestStringChars = 16 * 1024 * 1024;	        ///< Maximum guest-supplied string length, in characters, a hook will allocate for
    constexpr uint64_t kMaxGuestBufferBytes = 64ull * 1024 * 1024;	    ///< Maximum guest-supplied byte count a hook will copy in or out of guest memory in one call
    constexpr uint64_t kMaxVfsFileBytes = 64ull * 1024 * 1024;	        ///< Maximum in-memory VFS file size a guest write or EndOfFile resize may grow to
    constexpr uint64_t kMaxGuestAllocationBytes = 256ull * 1024 * 1024;	///< Maximum guest-requested allocation size, in bytes, a hook will map on the host
    constexpr uint64_t kAllocationGranularity = 0x10000;	            ///< System allocation granularity, in bytes, as reported by GetSystemInfo
    constexpr uint32_t kAddressRequirementProbeLimit = 4096;	        ///< Maximum alignment-sized probe steps taken looking for an address satisfying MEM_ADDRESS_REQUIREMENTS
    constexpr uint32_t kMaxGuestTableEntries = 64 * 1024;	            ///< Maximum entry count a hook will honour from a guest-built EH/unwind table
    constexpr size_t kMaxFormatFieldChars = 8 * 1024;	                ///< Maximum characters one guest-supplied printf conversion may expand to
    constexpr uint32_t kEmulatedLocaleId = 0x0409;		                ///< LCID of en-US, pinned for the NLS APIs that take an explicit LCID rather than a code page
    constexpr uint32_t kEmulatedOemCodePage = 437;		                ///< OEM/console code page of an en-US machine; substituted for CP_OEMCP

    /**
     * @struct ProcessTarget
     * @brief Result of resolving a HANDLE that's supposed to name a process.
     */
    struct ProcessTarget {
        WindowsProcess* process;    ///< The resolved process, or nullptr if not resolvable
        bool isSelf;                ///< True if the resolved process is the caller itself
    };

    /**
     * @struct RemoteThreadResult
     * @brief Result of a (possibly cross-process) thread-creation attempt.
     */
    struct RemoteThreadResult {
        uint32_t handle;      ///< The (possibly fake, intent-only) thread handle
        uint32_t threadId;    ///< The real thread ID, or 0 if no thread was actually created
        bool executed;        ///< True if a real thread was actually created
    };

    /**
     * @brief Substitutes the emulated machine's fixed code page for an ambient code-page selector.
     * @param codePage The requested code-page identifier (e.g. CP_ACP, CP_OEMCP).
     * @return The emulated machine's fixed code-page identifier.
     */
    uint32_t ResolveEmulatedCodePage(uint32_t codePage);

    /**
     * @brief Substitutes the emulated machine's fixed locale for an ambient locale-name selector.
     * @param lpLocaleName The guest pointer to the requested locale name, or a sentinel value.
     * @param localeName The requested locale name string, already read from guest memory.
     * @return The emulated machine's fixed locale name.
     */
    WString ResolveEmulatedLocaleName(uint64_t lpLocaleName, const WString& localeName);

    /**
     * @brief Computes the absolute offset a SetFilePointer/SetFilePointerEx move resolves to.
     * @param currentPosition The file pointer's current absolute offset.
     * @param contentSize The file's total content size in bytes.
     * @param distance The signed move distance to apply.
     * @param dwMoveMethod The move method (FILE_BEGIN, FILE_CURRENT, or FILE_END).
     * @return The resulting absolute offset.
     */
    int64_t ResolveSeekTarget(uint64_t currentPosition, uint64_t contentSize, int64_t distance, uint32_t dwMoveMethod);

    /**
     * @brief Formats a printf-style string, pulling each argument's raw bits via a caller-supplied source.
     * @param proc The WindowsProcess instance.
     * @param fmt The printf-style format string.
     * @param nextArg Callback returning the raw bits of the next argument, given the number of bytes to pull.
     * @return The formatted string.
     */
    std::string FormatStdioStringFrom(WindowsProcess& proc, const std::string& fmt, const std::function<uint64_t(size_t bytesToPull)>& nextArg);

    /**
     * @brief Formats a printf-style string by pulling arguments from an emulated va_list buffer.
     * @param proc The WindowsProcess instance.
     * @param fmt The printf-style format string.
     * @param vaListPtr The guest pointer to the va_list argument buffer.
     * @return The formatted string.
     */
    std::string FormatStdioString(WindowsProcess& proc, const std::string& fmt, uint64_t vaListPtr);

    /**
     * @brief Shared WriteProcessMemory/NtWriteVirtualMemory implementation.
     * @param proc The WindowsProcess instance.
     * @param lpBaseAddress The base address in the target process.
     * @param lpBuffer The guest pointer to the buffer holding the data to write.
     * @param size The number of bytes to write.
     * @return The number of bytes actually written.
     */
    uint64_t WriteProcessMemoryImpl(WindowsProcess& proc, uint64_t lpBaseAddress, uint64_t lpBuffer, uint64_t size);

    /**
     * @brief Whether a Windows page-protection value grants execute access at all.
     * @param protect The PAGE_* protection flags to test.
     * @return True if the protection grants execute access.
     */
    bool IsExecutableProtect(uint32_t protect);

    /**
     * @brief Writes a null pointer-sized value to a guest out-pointer, if non-null.
     * @param proc The WindowsProcess instance.
     * @param address The guest address of the out-pointer, or 0 to skip the write.
     */
    void WriteNullOutPointer(WindowsProcess& proc, uint64_t address);

    /**
     * @brief Writes a pointer-sized (4 or 8 byte) value to guest memory.
     * @param proc The WindowsProcess instance.
     * @param address The guest address to write to.
     * @param value The value to write.
     * @param ptrSize The pointer size in bytes (4 or 8).
     */
    void WritePtr(WindowsProcess& proc, uint64_t address, uint64_t value, uint32_t ptrSize);

    /**
     * @brief Looks up a guest environment variable (case-insensitive): configured values first, then the simulated defaults.
     * @param systemInfo The system configuration supplying overrides and the user name.
     * @param name The environment variable name.
     * @return The value, or an empty optional when the variable is not defined.
     */
    std::optional<std::string> LookupEnvironmentVariable(const SystemInfo& systemInfo, const std::string& name);

    /**
     * @brief Reads a BSTR's characters from guest memory (NULL BSTR reads as an empty string).
     * @param proc The WindowsProcess instance.
     * @param bstr The guest pointer to the BSTR (pointing at its character data, not its length prefix).
     * @return The BSTR's characters as a UTF-8 string.
     */
    std::string ReadBstr(WindowsProcess& proc, uint64_t bstr);

    /**
     * @brief Allocates a new BSTR on the given heap and writes its length prefix.
     * @param proc The WindowsProcess instance.
     * @param hHeap The guest heap handle to allocate from.
     * @param value The string content to store in the BSTR.
     * @return The guest pointer to the new BSTR's character data.
     */
    uint64_t AllocBstr(WindowsProcess& proc, uint64_t hHeap, const std::string& value);

    /**
     * @brief Shared core for RtlVirtualUnwind/RtlVirtualUnwind2: unwinds one frame's CONTEXT64 in place and resolves its language handler, writing the unwound context back to pContextRecord.
     * @param proc The WindowsProcess instance.
     * @param imageBase The base address of the module the function entry belongs to.
     * @param pFunctionEntry The guest pointer to the RUNTIME_FUNCTION entry.
     * @param pContextRecord The guest pointer to the CONTEXT64 to unwind in place.
     * @param handlerData Out parameter receiving the resolved language handler's data pointer.
     * @param establisherFrame Out parameter receiving the resolved establisher frame address.
     * @return The resolved language handler address, or 0 if none.
     */
    uint64_t VirtualUnwindCore(WindowsProcess& proc, uint64_t imageBase, uint64_t pFunctionEntry, uint64_t pContextRecord, uint64_t& handlerData, uint64_t& establisherFrame);

    /**
     * @brief RC4 key scheduling + keystream XOR, applied fresh from the raw key each call.
     * @param key The raw RC4 key bytes.
     * @param data The buffer to XOR with the RC4 keystream in place.
     * @param len The number of bytes in data to process.
     */
    void Rc4Apply(const std::vector<uint8_t>& key, uint8_t* data, size_t len);

    /**
     * @brief The registry key a service's persistent config lives under (HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name>).
     * @param serviceName The service's name.
     * @return The registry key path for the service.
     */
    std::string ServiceRegistryKeyPath(const std::string& serviceName);

    /**
     * @brief Fake computer name reported to the guest by GetComputerName-family hooks.
     * @return The fake computer name.
     */
    const std::string& FakeComputerName();

    /**
     * @brief Fake user name reported to the guest by GetUserName-family hooks.
     * @return The fake user name.
     */
    const std::string& FakeUserName();

    /**
     * @brief Writes one queued message into a guest MSG (MSG32 or MSG64, per Is64Mode).
     * @param proc The WindowsProcess instance.
     * @param lpMsg The guest address of the destination MSG structure.
     * @param qmsg The queued message to write.
     */
    void WriteMsgToGuest(WindowsProcess& proc, uint64_t lpMsg, const WindowsThread::QueuedMessage& qmsg);

    /**
     * @brief Builds a command line from argument strings.
     * @param args The command line arguments.
     * @return The resulting command line.
     */
    std::string BuildCommandLine(const std::vector<std::string>& args);

    /**
     * @brief Builds an ANSI environment block in guest memory.
     * @param proc The WindowsProcess instance.
     * @return The guest address of the environment block.
     */
    uint64_t BuildEnvironmentStringsA(WindowsProcess& proc);

    /**
     * @brief Builds a wide-character environment block in guest memory.
     * @param proc The WindowsProcess instance.
     * @return The guest address of the environment block.
     */
    uint64_t BuildEnvironmentStringsW(WindowsProcess& proc);

    /**
     * @brief Parses a guest lpEnvironment block into "KEY=VALUE" strings.
     * @param proc The WindowsProcess instance.
     * @param address The guest address of the environment block, or 0 for an empty result.
     * @param wide True to read the block as consecutive null-terminated wide strings, false for ANSI.
     * @return The parsed "KEY=VALUE" entries, in block order, stopping at the block's terminating empty string.
     */
    std::vector<std::string> ParseEnvironmentBlock(WindowsProcess& proc, uint64_t address, bool wide);

    /**
     * @brief Sets the process error code.
     * @param proc The WindowsProcess instance.
     * @param errorCode The error code to set.
     */
    void Fail(WindowsProcess& proc, uint32_t errorCode);

    /**
     * @brief Loads a DLL into the process.
     * @param proc The WindowsProcess instance.
     * @param dllPath The path of the DLL to load.
     * @return The loaded module handle.
     */
    uint64_t LoadLibraryImpl(WindowsProcess& proc, const std::string& dllPath);

    /**
     * @brief Shared implementation of CopyFileA/CopyFileW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param existingFileName The guest source path.
     * @param newFileName The guest destination path.
     * @param bFailIfExists The API's bFailIfExists argument.
     */
    void CopyFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& existingFileName, const std::string& newFileName, bool bFailIfExists);

    /**
     * @brief Shared implementation of EnumProcesses/K32EnumProcesses.
     * @param proc The WindowsProcess instance.
     * @param apiName The Win32 function name, for logging and telemetry.
     */
    void EnumProcessesImpl(WindowsProcess& proc, const char* apiName);

    /**
     * @brief Shared implementation of FindWindowA/W/ExA/ExW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param isEx True for FindWindowEx variants (extra hWndChildAfter arg before class/window args).
     */
    void FindWindowImpl(WindowsProcess& proc, const std::string& funcName, bool isEx);

    /**
     * @brief Shared implementation of GetComputerNameA/W.
     * @param proc The WindowsProcess instance.
     * @param apiName The Win32 function name, for logging and telemetry.
     * @param lpBuffer The guest output buffer address.
     * @param nSize The guest in/out size (in TCHARs) address.
     * @param wide True for the wide (W) form, false for ANSI.
     */
    void GetComputerNameImpl(WindowsProcess& proc, const char* apiName, uint64_t lpBuffer, uint64_t nSize, bool wide);

    /**
     * @brief Shared implementation of GetDiskFreeSpaceA/W.
     * @param proc The WindowsProcess instance.
     * @param apiName The Win32 function name, for logging and telemetry.
     * @param lpSectorsPerCluster The guest SectorsPerCluster out-param address.
     * @param lpBytesPerSector The guest BytesPerSector out-param address.
     * @param lpNumberOfFreeClusters The guest NumberOfFreeClusters out-param address.
     * @param lpTotalNumberOfClusters The guest TotalNumberOfClusters out-param address.
     */
    void GetDiskFreeSpaceImpl(WindowsProcess& proc, const char* apiName, uint64_t lpSectorsPerCluster, uint64_t lpBytesPerSector, uint64_t lpNumberOfFreeClusters, uint64_t lpTotalNumberOfClusters);

    /**
     * @brief Shared implementation of GetDiskFreeSpaceExA/W.
     * @param proc The WindowsProcess instance.
     * @param apiName The Win32 function name, for logging and telemetry.
     * @param lpFreeBytesAvailableToCaller The guest FreeBytesAvailableToCaller out-param address.
     * @param lpTotalNumberOfBytes The guest TotalNumberOfBytes out-param address.
     * @param lpTotalNumberOfFreeBytes The guest TotalNumberOfFreeBytes out-param address.
     */
    void GetDiskFreeSpaceExImpl(WindowsProcess& proc, const char* apiName, uint64_t lpFreeBytesAvailableToCaller, uint64_t lpTotalNumberOfBytes, uint64_t lpTotalNumberOfFreeBytes);

    /**
     * @brief Shared implementation of CreateDirectoryA/CreateDirectoryW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param pathName The guest directory path.
     */
    void CreateDirectoryImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& pathName);

    /**
     * @brief Shared core of CreateFileA/CreateFileW/CreateFile2/CreateFileTransactedA/CreateFileTransactedW: driver-device and raw-disk-device dispatch, then the ordinary VFS-backed open.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param fileName The guest file path.
     * @param dwCreationDisposition The CREATE_NEW/CREATE_ALWAYS/OPEN_EXISTING/OPEN_ALWAYS/TRUNCATE_EXISTING value.
     * @param dwFlagsAndAttributes The combined FILE_ATTRIBUTE_ and FILE_FLAG_ mask.
     */
    void CreateFileCoreImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes);

    /**
     * @brief Shared CreateEventA/CreateEventW/CreateEventExA/CreateEventExW core, registering the event in the system-wide named-object namespace when it carries a name.
     * @param proc The WindowsProcess instance.
     * @param bManualReset The API's bManualReset argument.
     * @param bInitialState The API's bInitialState argument.
     * @param name The object name, empty for an unnamed event.
     * @param alreadyExisted Receives true when an event of that name was already registered.
     * @return The emulated event handle.
     */
    uint32_t CreateEventImpl(WindowsProcess& proc, bool bManualReset, bool bInitialState, const std::string& name, bool& alreadyExisted);

    /**
     * @brief Shared Create[Mutex/Event/Semaphore] core: a second Create* call with a name already registered in namedSyncObjects returns the SAME handle instead of a new one, matching real Windows' single Object Manager namespace.
     * @param proc The WindowsProcess instance.
     * @param bInitialOwner The API's bInitialOwner argument.
     * @param name The object name, empty for an unnamed mutex.
     * @param alreadyExisted Receives true when a mutex of that name was already registered.
     * @return The emulated mutex handle.
     */
    uint32_t CreateMutexImpl(WindowsProcess& proc, bool bInitialOwner, const std::string& name, bool& alreadyExisted);

    /**
     * @brief Shared CreateRemoteThread/NtCreateThreadEx implementation.
     * @param proc The WindowsProcess instance.
     * @param target The resolved target process.
     * @param lpStartAddress The thread entry point address.
     * @param lpParameter User-defined parameter passed to the thread.
     * @return A RemoteThreadResult containing the thread handle, thread ID, and success status.
     */
    RemoteThreadResult CreateRemoteThreadImpl(WindowsProcess& proc, const ProcessTarget& target, uint64_t lpStartAddress, uint64_t lpParameter);

    /**
     * @brief Shared CreateSemaphoreA/CreateSemaphoreW/CreateSemaphoreExA/CreateSemaphoreExW core, registering the semaphore in the system-wide named-object namespace when it carries a name.
     * @param proc The WindowsProcess instance.
     * @param initialCount The API's lInitialCount argument.
     * @param maxCount The API's lMaximumCount argument.
     * @param name The object name, empty for an unnamed semaphore.
     * @param alreadyExisted Receives true when a semaphore of that name was already registered.
     * @return The emulated semaphore handle.
     */
    uint32_t CreateSemaphoreImpl(WindowsProcess& proc, int32_t initialCount, int32_t maxCount, const std::string& name, bool& alreadyExisted);

    /**
     * @brief Shared implementation of CreateServiceA/CreateServiceW.
     * @param proc The WindowsProcess instance.
     * @param serviceName The guest's lpServiceName argument.
     * @param displayName The guest's lpDisplayName argument.
     * @param serviceType The guest's dwServiceType argument.
     * @param startType The guest's dwStartType argument.
     * @param errorControl The guest's dwErrorControl argument.
     * @param binaryPathName The guest's lpBinaryPathName argument.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @return The new service handle, or 0 if a service of that name already exists.
     */
    uint32_t CreateServiceImpl(WindowsProcess& proc, const std::string& serviceName, const std::string& displayName, uint32_t serviceType, uint32_t startType, uint32_t errorControl, const std::string& binaryPathName, const std::string& funcName);

    /**
     * @brief Shared IOCTL dispatch for DeviceIoControl and NtDeviceIoControlFile: resolves hDevice, routes into a loaded kernel driver via IRP synthesis or handles the disk/storage IOCTLs recognized elsewhere, and sets proc.lastError on failure.
     * @param proc The WindowsProcess instance.
     * @param hDevice The guest's device/file handle.
     * @param dwIoControlCode The IOCTL code.
     * @param lpInBuffer The guest's input buffer address, or 0.
     * @param nInBufferSize The guest's input buffer size.
     * @param lpOutBuffer The guest's output buffer address, or 0.
     * @param nOutBufferSize The guest's output buffer size.
     * @param bytesReturned Set to the number of bytes actually written to lpOutBuffer.
     * @return True on success.
     */
    bool DeviceIoControlImpl(WindowsProcess& proc, uint64_t hDevice, uint32_t dwIoControlCode, uint64_t lpInBuffer, uint32_t nInBufferSize, uint64_t lpOutBuffer, uint32_t nOutBufferSize, uint32_t& bytesReturned);

    /**
     * @brief Builds a SERVICE_STATUS reflecting a service's current tracked state, shared by ControlService/QueryServiceStatus/QueryServiceStatusEx.
     * @param proc The WindowsProcess instance.
     * @param serviceName The service to report on.
     * @return The populated SERVICE_STATUS (dwServiceType read back from the registry, dwCurrentState from WindowsSystem::serviceRunningState).
     */
    SERVICE_STATUS BuildServiceStatus(WindowsProcess& proc, const std::string& serviceName);

    /**
     * @brief Shared implementation of DeleteFileA/DeleteFileW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param fileName The guest file path.
     */
    void DeleteFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName);

    /**
     * @brief Shared RtlVerifyVersionInfo/VerifyVersionInfoW core.
     * @param proc The WindowsProcess instance.
     * @param versionInfo The caller's OSVERSIONINFOEXW, already read from guest memory.
     * @param typeMask The caller's dwTypeMask — which VER_* fields take part in the comparison.
     * @param conditionMask The packed ConditionMask (VerSetConditionMask's own bit layout).
     * @return True if every condition the caller set is satisfied.
     */
    bool EvaluateVersionConditions(WindowsProcess& proc, const OSVERSIONINFOEXW& versionInfo, uint32_t typeMask, uint64_t conditionMask);

    /**
     * @brief Finds a free base address satisfying a MEM_ADDRESS_REQUIREMENTS window, as VirtualAlloc2/MapViewOfFile3's MemExtendedParameterAddressRequirements describes it.
     * @param proc The WindowsProcess instance.
     * @param size The size of the allocation, in bytes.
     * @param lowestStartingAddress The lowest address the allocation may start at, 0 for no bound.
     * @param highestEndingAddress The highest address the allocation's last byte may occupy, 0 for no bound.
     * @param alignment The required base-address alignment, in bytes (already defaulted by the caller).
     * @return A free base address satisfying every constraint, or 0 if none was found.
     */
    uint64_t FindAddressForRequirements(WindowsProcess& proc, uint64_t size, uint64_t lowestStartingAddress, uint64_t highestEndingAddress, uint64_t alignment);

    /**
     * @brief Shared implementation of EnumResourceTypesA/EnumResourceTypesExA/EnumResourceTypesExW.
     * @param proc The WindowsProcess instance.
     * @param hModule The module handle whose resource directory is enumerated.
     * @param lpEnumFunc The guest callback invoked once per resource type.
     * @param lParam The application-defined value passed through to the callback.
     * @param wide True for the wide (ExW) callback calling convention.
     * @return True if every type was enumerated, false if the module has no resources or the callback stopped enumeration early.
     */
    bool EnumResourceTypesImpl(WindowsProcess& proc, uint64_t hModule, uint64_t lpEnumFunc, uint64_t lParam, bool wide);

    /**
     * @brief Shared implementation of FindFirstFileA/FindFirstFileW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param fileName The guest search path, wildcards included.
     * @param lpFindFileData The guest address of the WIN32_FIND_DATA structure to fill.
     * @param wide True for the wide variant.
     */
    void FindFirstFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName, uint64_t lpFindFileData, bool wide);

    /**
     * @brief Looks up a cached named-object handle and confirms it still resolves — CloseHandle erases the handle table entry but doesn't know about namedSyncObjects, so a real Windows sequence like CreateMutexA("X") -> CloseHandle -> CreateMutexA("X") would otherwise hand back a handle value GetHandle can no longer find, silently falling through WaitForSingleObject's always-succeed unknown-handle path.
     * @param proc The WindowsProcess instance.
     * @param name The object name to look up.
     * @return The still-live handle registered under that name, or 0 if there is none.
     */
    uint32_t FindLiveNamedHandle(WindowsProcess& proc, const std::string& name);

    /**
     * @brief Shared implementation of FindNextFileA/FindNextFileW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param hFindFile The search handle returned by FindFirstFile.
     * @param lpFindFileData The guest address of the WIN32_FIND_DATA structure to fill.
     * @param wide True for the wide variant.
     */
    void FindNextFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, uint64_t hFindFile, uint64_t lpFindFileData, bool wide);

    /**
     * @brief Shared implementation of FindResourceA/FindResourceExA/FindResourceExW.
     * @param proc The WindowsProcess instance.
     * @param hModule The module handle to search, or 0 for the main image.
     * @param lpType The resource type: an integer ID (IS_INTRESOURCE) or a guest pointer to its name.
     * @param lpName The resource name: an integer ID (IS_INTRESOURCE) or a guest pointer to its name.
     * @param wLanguage The requested language ID, or 0 (LANG_NEUTRAL) to accept the first available.
     * @param wide True for the wide (ExW) name/type encoding.
     * @return The HRSRC handle on success, or 0 with proc.lastError set to the MSDN-faithful failure code.
     */
    uint64_t FindResourceExImpl(WindowsProcess& proc, uint64_t hModule, uint64_t lpType, uint64_t lpName, uint16_t wLanguage, bool wide);

    /**
     * @brief Shared implementation of GetEnvironmentVariableA/GetEnvironmentVariableW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name ("GetEnvironmentVariableA" or "...W"), for logging.
     * @param lpName The guest address of the variable name string.
     * @param lpBuffer The guest address of the buffer to receive the value (may be 0 if nSize is 0).
     * @param nSize The buffer size, in characters (bytes for the A form, WCHARs for the W form).
     * @param wide True for the wide variant.
     * @return The number of characters copied (not including the null terminator) on success; if the buffer is too small, the size required to hold the value INCLUDING the null terminator (per MSDN — the buffer's contents are left untouched in that case); 0 if the variable isn't found (ERROR_ENVVAR_NOT_FOUND is set on proc.lastError).
     */
    uint32_t GetEnvironmentVariableImpl(WindowsProcess& proc, const std::string& funcName, uint64_t lpName, uint64_t lpBuffer, uint32_t nSize, bool wide);

    /**
     * @brief Shared implementation of GetFileAttributesExA/GetFileAttributesExW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param fileName The guest file or directory path.
     * @param fInfoLevelId The requested information level.
     * @param lpFileInformation The guest address of the WIN32_FILE_ATTRIBUTE_DATA structure to fill.
     */
    void GetFileAttributesExImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName, uint32_t fInfoLevelId, uint64_t lpFileInformation);

    /**
     * @brief Shared implementation of GetFileAttributesA/GetFileAttributesW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param fileName The guest file or directory path.
     */
    void GetFileAttributesImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName);

    /**
     * @brief Shared implementation for GetModuleHandleExA/W, resolving a module handle and writing it out.
     * @param proc The WindowsProcess instance.
     * @param dwFlags The GetModuleHandleEx flags.
     * @param lpModuleName The module name pointer, or a target address when GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS is set.
     * @param phModule The address to receive the resolved module handle.
     * @param nameStr The resolved module name string.
     * @param funcName The name of the calling API hook, used for logging.
     */
    void GetModuleHandleExImpl(WindowsProcess& proc, uint32_t dwFlags, uint64_t lpModuleName, uint64_t phModule, const std::string& nameStr, const std::string& funcName);

    /**
     * @brief Resolves the base address of a loaded module by name.
     * @param proc The WindowsProcess instance.
     * @param ptr The module name pointer passed to the caller (0 means the main executable).
     * @param moduleNameStr The resolved module name string.
     * @return The module base address, or 0 if not found.
     */
    uint64_t GetModuleHandleImpl(WindowsProcess& proc, uint64_t ptr, const std::string& moduleNameStr);

    /**
     * @brief Resolves the fully qualified path of a loaded module (in `proc`) from its base address.
     * @param proc The WindowsProcess instance.
     * @param hModule The module base address, or 0 for the main executable.
     * @return The fully qualified path, or empty string if not found.
     */
    std::string ResolveModulePathFromBase(WindowsProcess& proc, uint64_t hModule);

    /**
     * @brief Resolves a well-known privilege constant name (e.g. "SeDebugPrivilege") to its LUID low part.
     * @param name The privilege constant name, as passed to LookupPrivilegeValueA/W.
     * @param luidLowPart Receives the LUID low part on success.
     * @return True if the name is a recognized privilege constant.
     */
    bool LookupPrivilegeValueImpl(const std::string& name, uint32_t& luidLowPart);

    /**
     * @brief The caller-width INVALID_HANDLE_VALUE for the guest.
     * @param proc The WindowsProcess instance.
     * @return The correctly sized INVALID_HANDLE_VALUE.
     */
    uint64_t InvalidHandleValue(WindowsProcess& proc);

    /**
     * @brief Shared MapViewOfFile/MapViewOfFileEx/MapViewOfFile3 core.
     * @param proc The WindowsProcess instance.
     * @param hFileMappingObject The section handle returned by CreateFileMappingA/W.
     * @param offset The byte offset into the section the view starts at (dwFileOffsetHigh/Low).
     * @param numberOfBytesToMap The number of bytes to map, 0 to map the whole section.
     * @param lpBaseAddress The caller's required base address, 0 to let the allocator pick one.
     * @param replacePlaceholder True for a MapViewOfFile3 call whose AllocationType contains MEM_REPLACE_PLACEHOLDER, where MSDN drops the 64 KiB alignment requirement on the base address and requires it to name an existing placeholder exactly.
     * @return The base address of the new view, or 0 on failure (proc.lastError is set).
     */
    uint64_t MapViewOfFileImpl(WindowsProcess& proc, uint64_t hFileMappingObject, uint64_t offset, uint64_t numberOfBytesToMap, uint64_t lpBaseAddress, bool replacePlaceholder = false);

    /**
     * @brief Shared implementation of MoveFileA/MoveFileW/MoveFileExA/MoveFileExW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param existingFileName The guest source path.
     * @param newFileName The guest destination path, empty for the MoveFileEx delete-on-reboot form.
     * @param dwFlags The MoveFileEx flags, 0 for the plain MoveFile form.
     */
    void MoveFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& existingFileName, const std::string& newFileName, uint32_t dwFlags);

    /**
     * @brief Shared body for Module32First/Module32FirstW/Module32Next/Module32NextW.
     * @param proc The WindowsProcess instance.
     * @param apiName Name used in log messages ("Module32First", "Module32FirstW", etc).
     * @param advance True for Module32Next(W) - continues from the cursor instead of validating dwSize and resetting it.
     * @param expectedSize Real MODULEENTRY32(W) size for the guest's bitness, from ModuleEntry32Size/ModuleEntry32WSize.
     * @param writeEntry Marshaling function - WriteModuleEntry32 for ANSI, WriteModuleEntry32W for Wide.
     */
    void Module32EnumImpl(WindowsProcess& proc, const char* apiName, bool advance, uint32_t expectedSize, void (*writeEntry)(WindowsProcess&, uint64_t, const Toolhelp32ModuleEntry&));

    /**
     * @brief Shared implementation of NtSetTimer and NtSetTimerEx.
     * @param proc The WindowsProcess instance.
     * @param funcName The NT function name, for logging and telemetry.
     */
    void NtSetTimerImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Allocates a Handle::Type::Device for an already-resolved disk index/base offset (see ResolveDevicePath), with its own independent file pointer.
     * @param proc The WindowsProcess instance.
     * @param diskIndex Index into SystemInfo::disks this device resolves to.
     * @param baseOffset Byte offset into that disk's address space this device's position 0 maps to.
     * @return The new device handle value.
     */
    uint32_t OpenDeviceImpl(WindowsProcess& proc, size_t diskIndex, uint64_t baseOffset);

    /**
     * @brief Opens a VFS file with the requested disposition and attributes.
     * @param proc The WindowsProcess instance.
     * @param vsfFile The VFS file to open.
     * @param dwCreationDisposition The requested creation disposition.
     * @param dwFlagsAndAttributes The requested file flags and attributes.
     * @return The file handle, or an invalid handle on failure.
     */
    uint64_t OpenFileImpl(WindowsProcess& proc, VFSFile& vsfFile, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes);

    /**
     * @brief Shared OpenMutex/OpenEvent/OpenSemaphore core: resolves an existing named object only, never creating one.
     * @param proc The WindowsProcess instance.
     * @param name The object name to open.
     * @return The handle registered under that name, or 0 if there is none.
     */
    uint32_t OpenNamedSyncObjectImpl(WindowsProcess& proc, const std::string& name);

    /**
     * @brief Shared implementation of OpenServiceA/OpenServiceW.
     * @param proc The WindowsProcess instance.
     * @param serviceName The guest's lpServiceName argument.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @return The new service handle, or 0 if no service of that name is registered.
     */
    uint32_t OpenServiceImpl(WindowsProcess& proc, const std::string& serviceName, const std::string& funcName);

    /**
     * @brief Shared implementation of RegCreateKeyExA/RegCreateKeyExW.
     * @param proc The WindowsProcess instance.
     * @param hKeyArg The guest's hKey argument.
     * @param subKey The guest's lpSubKey argument.
     * @param phkResultAddr The guest address to receive the resulting key handle, 0 to skip the write.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegCreateKeyExImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& subKey, uint64_t phkResultAddr, const std::string& funcName);

    /**
     * @brief Shared implementation of RegDeleteKeyA/RegDeleteKeyW.
     * @param proc The WindowsProcess instance.
     * @param hKeyArg The guest's hKey argument.
     * @param subKey The guest's lpSubKey argument.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegDeleteKeyImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& subKey, const std::string& funcName);

    /**
     * @brief Shared implementation of RegDeleteValueA/RegDeleteValueW.
     * @param proc The WindowsProcess instance.
     * @param hKeyArg The guest's hKey argument.
     * @param valueName The guest's lpValueName argument.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegDeleteValueImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& valueName, const std::string& funcName);

    /**
     * @brief Shared implementation of RegEnumKeyExA/RegEnumKeyExW/RegEnumKeyA/RegEnumKeyW.
     * @param proc The WindowsProcess instance.
     * @param hKeyArg The guest's hKey argument.
     * @param index The guest's dwIndex argument.
     * @param lpNameAddr The guest address of the subkey name output buffer.
     * @param lpcchNameAddr The guest address of the in/out name buffer size, 0 for the plain (non-Ex) variants which take a fixed capacity instead.
     * @param fixedCapacity The buffer capacity in characters, used only when lpcchNameAddr is 0.
     * @param wide True to encode lpNameAddr as UTF-16 (the W variants), false for ANSI.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegEnumKeyImpl(WindowsProcess& proc, uint64_t hKeyArg, uint32_t index, uint64_t lpNameAddr, uint64_t lpcchNameAddr, uint32_t fixedCapacity, bool wide, const std::string& funcName);

    /**
     * @brief Shared implementation of RegEnumValueA/RegEnumValueW.
     * @param proc The WindowsProcess instance.
     * @param hKeyArg The guest's hKey argument.
     * @param index The guest's dwIndex argument.
     * @param lpValueNameAddr The guest address of the value name output buffer.
     * @param lpcchValueNameAddr The guest address of the in/out name buffer size.
     * @param lpTypeAddr The guest address to receive the value type, 0 to skip the write.
     * @param lpDataAddr The guest address to receive the value data, 0 for a size query.
     * @param lpcbDataAddr The guest address of the in/out data size, 0 to skip the write.
     * @param wide True to encode lpValueNameAddr as UTF-16 (the W variant), false for ANSI.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegEnumValueImpl(WindowsProcess& proc, uint64_t hKeyArg, uint32_t index, uint64_t lpValueNameAddr, uint64_t lpcchValueNameAddr, uint64_t lpTypeAddr, uint64_t lpDataAddr, uint64_t lpcbDataAddr, bool wide, const std::string& funcName);

    /**
     * @brief Shared implementation of RegOpenKeyExA/RegOpenKeyExW.
     * @param proc The WindowsProcess instance.
     * @param hKeyArg The guest's hKey argument.
     * @param subKey The guest's lpSubKey argument.
     * @param phkResultAddr The guest address to receive the resulting key handle, 0 to skip the write.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegOpenKeyExImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& subKey, uint64_t phkResultAddr, const std::string& funcName);

    /**
     * @brief Shared implementation of RegQueryInfoKeyA/RegQueryInfoKeyW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegQueryInfoKeyImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared implementation of RegQueryValueExA/RegQueryValueExW.
     * @param proc The WindowsProcess instance.
     * @param hKeyArg The guest's hKey argument.
     * @param valueName The guest's lpValueName argument.
     * @param lpTypeAddr The guest address to receive the value type, 0 to skip the write.
     * @param lpDataAddr The guest address to receive the value data, 0 for a size query.
     * @param lpcbDataAddr The guest address of the in/out data size, 0 to skip the write.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegQueryValueExImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& valueName, uint64_t lpTypeAddr, uint64_t lpDataAddr, uint64_t lpcbDataAddr, const std::string& funcName);

    /**
     * @brief Shared implementation of RegSetValueExA/RegSetValueExW.
     * @param proc The WindowsProcess instance.
     * @param hKeyArg The guest's hKey argument.
     * @param valueName The guest's lpValueName argument.
     * @param dwType The guest's dwType argument.
     * @param lpData The guest address of the value data.
     * @param cbData The guest's cbData argument, in bytes.
     * @param funcName The Win32 function name, for logging and telemetry.
     */
    void RegSetValueExImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& valueName, uint32_t dwType, uint64_t lpData, uint32_t cbData, const std::string& funcName);

    /**
     * @brief Shared implementation of RemoveDirectoryA/RemoveDirectoryW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param pathName The guest directory path.
     */
    void RemoveDirectoryImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& pathName);

    /**
     * @brief Resolves a raw physical-drive or volume device path.
     * @param proc The WindowsProcess instance.
     * @param guestPath The raw guest path string, not yet passed through GetRealPath.
     * @param diskIndex Set to the matched disk's index into SystemInfo::disks on success.
     * @param baseOffset Set to 0 for a PhysicalDriveN match, or that disk's DiskInfo::partitionOffsetBytes for a volume-letter match.
     * @return True if guestPath names a recognized device; false means it's an ordinary VFS path.
     */
    bool ResolveDevicePath(WindowsProcess& proc, const std::string& guestPath, size_t& diskIndex, uint64_t& baseOffset);

    /**
     * @brief Resolves an ntdll OBJECT_ATTRIBUTES (RootDirectory + ObjectName UNICODE_STRING) into a normalized registry key path.
     * @param proc The WindowsProcess instance.
     * @param objectAttributesAddr The guest address of the OBJECT_ATTRIBUTES structure.
     * @return The key path, empty if objectAttributesAddr is 0 or ObjectName cannot be read.
     */
    std::string ResolveObjectAttributesKeyPath(WindowsProcess& proc, uint64_t objectAttributesAddr);

    /**
     * @brief Resolves an ntdll OBJECT_ATTRIBUTES (RootDirectory + ObjectName UNICODE_STRING) into a Win32-form guest file path, ready for VirtualFileSystem::GetRealPath.
     * @param proc The WindowsProcess instance.
     * @param objectAttributesAddr The guest address of the OBJECT_ATTRIBUTES structure.
     * @return The Win32-form path, empty if objectAttributesAddr is 0 or ObjectName cannot be read.
     */
    std::string ResolveObjectAttributesFilePath(WindowsProcess& proc, uint64_t objectAttributesAddr);

    /**
     * @brief Resolves an HKEY value (a predefined root pseudo-handle, or a handle previously returned by RegCreateKeyEx/RegOpenKeyEx) to its normalized key path.
     * @param proc The WindowsProcess instance.
     * @param hKeyValue The HKEY value to resolve.
     * @return The key path, or an empty string if hKeyValue is not a valid registry handle.
     */
    std::string ResolveHKeyPath(WindowsProcess& proc, uint64_t hKeyValue);

    /**
     * @brief Resolves an SC_HANDLE value (previously returned by OpenServiceA/W or CreateServiceA/W) to the service name it names.
     * @param proc The WindowsProcess instance.
     * @param hServiceValue The SC_HANDLE value to resolve.
     * @return The service name, or an empty string if hServiceValue is not a valid ServiceHandle.
     */
    std::string ResolveServiceName(WindowsProcess& proc, uint64_t hServiceValue);

    /**
     * @brief Resolves the in-memory buffer backing a guest file handle's VFS entry.
     * @param proc The WindowsProcess instance.
     * @param vfsFile The VFS entry whose backing buffer is wanted, may be nullptr.
     * @return The backing MemoryFile, or nullptr if the entry has no in-memory record.
     */
    MemoryFile* ResolveMemoryFile(WindowsProcess& proc, const VFSFile* vfsFile);

    /**
     * @brief Reads length bytes at offset from a physical disk's address space, resolving each byte from (in priority order) WindowsSystem::diskContents' guestWrittenChunks, then a synthesized MBR/VBR/filler pattern (see SynthesizeDiskBytes) — never both, and never stored for the synthesized case.
     * @param proc The WindowsProcess instance.
     * @param diskIndex Index into SystemInfo::disks.
     * @param offset Absolute byte offset from the start of the disk.
     * @param length Number of bytes to read.
     * @return The resolved bytes, always exactly length bytes long.
     */
    std::vector<uint8_t> ReadDiskBytes(WindowsProcess& proc, size_t diskIndex, uint64_t offset, uint64_t length);

    /**
     * @brief Decodes the MEM_EXTENDED_PARAMETER array VirtualAlloc2/MapViewOfFile3 take, describing every entry for the trace and extracting the MemExtendedParameterAddressRequirements window when one is present.
     * @param proc The WindowsProcess instance.
     * @param extendedParameters The guest address of the MEM_EXTENDED_PARAMETER array, may be 0.
     * @param parameterCount The number of entries in that array.
     * @param lowestStartingAddress Receives MEM_ADDRESS_REQUIREMENTS::LowestStartingAddress, 0 if unconstrained.
     * @param highestEndingAddress Receives MEM_ADDRESS_REQUIREMENTS::HighestEndingAddress, 0 if unconstrained.
     * @param alignment Receives MEM_ADDRESS_REQUIREMENTS::Alignment, 0 if unconstrained.
     * @param description Receives a human-readable rendering of every entry, for the log line.
     * @return True if every entry was understood, false if one of them cannot be honoured.
     */
    bool ReadExtendedMemoryParameters(WindowsProcess& proc, uint64_t extendedParameters, uint32_t parameterCount, uint64_t& lowestStartingAddress, uint64_t& highestEndingAddress, uint64_t& alignment, std::string& description);

    /**
     * @brief Generates the plausible-but-synthetic bytes a disk offset reads as when nothing has been written there: an MBR (partition table entry + 0x55AA signature) at offset 0, an NTFS VBR at that disk's DiskInfo::partitionOffsetBytes, and deterministic filler elsewhere — stable across repeated reads of the same offset (seeded by (diskIndex, offset), not regenerated randomly each call), so two reads or a checksum across the same cold region agree.
     * @param disk The disk whose synthetic identity to draw from.
     * @param diskIndex That disk's own index, folded into the filler seed so two disks don't read as identical noise.
     * @param offset Absolute byte offset from PhysicalDriveN's own byte 0.
     * @param length Number of bytes to generate.
     * @return Exactly length synthesized bytes.
     */
    std::vector<uint8_t> SynthesizeDiskBytes(const DiskInfo& disk, size_t diskIndex, uint64_t offset, uint64_t length);

    /**
     * @brief Writes bytes into a physical disk's guestWrittenChunks at offset, coalescing with any adjacent or overlapping existing chunk so a run of small sequential writes (the common sector-by-sector case) doesn't accumulate one map entry per write.
     * @param proc The WindowsProcess instance.
     * @param diskIndex Index into SystemInfo::disks.
     * @param offset Absolute byte offset from that disk's own byte 0.
     * @param data The bytes to write.
     */
    void WriteDiskBytes(WindowsProcess& proc, size_t diskIndex, uint64_t offset, const std::vector<uint8_t>& data);

    /**
     * @brief Resolves a HANDLE that's supposed to name a process.
     * @param proc The WindowsProcess instance.
     * @param hProcessValue The process handle to resolve.
     * @return A ProcessTarget struct with the target process and whether it's the current process.
     */
    ProcessTarget ResolveProcessHandle(WindowsProcess& proc, uint64_t hProcessValue);

    /**
     * @brief Resolves a guest SOCKET value to the simulated socket it names.
     * @param proc The WindowsProcess instance.
     * @param hSocket The socket handle to resolve.
     * @return The SocketState behind the handle, or nullptr if it is not a socket handle.
     */
    SocketState* ResolveSocket(WindowsProcess& proc, uint32_t hSocket);

    /**
     * @brief Resolves a HANDLE that's supposed to name a thread, honouring the GetCurrentThread() pseudo-handle (-2) the same way GetThreadContext already does.
     * @param proc The WindowsProcess instance.
     * @param hThread The thread handle to resolve.
     * @return The WindowsThread the handle names, or nullptr if it names no live thread.
     */
    WindowsThread* ResolveThreadHandle(WindowsProcess& proc, uint64_t hThread);

    /**
     * @brief Checks whether [addr, addr+size) overlaps a security-relevant module's mapped image (amsi, ntdll).
     * @param proc The WindowsProcess instance.
     * @param addr The address of the write.
     * @param size The size of the write.
     * @return The lowercase module name if the write overlaps a watched module, else empty.
     */
    std::string ResolveTamperedModule(WindowsProcess& proc, uint64_t addr, uint64_t size);

    /**
     * @brief Shared implementation of SetFileAttributesA/SetFileAttributesW.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param argsText The formatted MSDN parameter list, for logging.
     * @param fileName The guest file or directory path.
     * @param dwFileAttributes The attribute mask the guest asked for.
     */
    void SetFileAttributesImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName, uint32_t dwFileAttributes);

    /**
     * @brief Shared implementation of StartServiceA/StartServiceW.
     * @param proc The WindowsProcess instance.
     * @param serviceName The service to start — already resolved from a handle (StartServiceA/W) or read out of an NT registry path (NtLoadDriver).
     * @param funcName The Win32/native function name, for logging and telemetry.
     * @return True on success (including the Win32-service best-effort case), false on any failure (unknown service, already running, or the driver file/load itself failing).
     */
    bool StartServiceImpl(WindowsProcess& proc, const std::string& serviceName, const std::string& funcName);

    /**
     * @brief Drains up to maxBytes queued by torito::Engine::FeedStdin() into outBytes.
     * @param proc The WindowsProcess instance.
     * @param maxBytes Maximum number of bytes to drain (the guest's requested read size).
     * @param outBytes Receives the drained bytes; untouched if this returns false.
     * @return True if bytes were drained (a real read happened); false if the caller should return without touching the guest's output parameters — the process is now paused and the hook will be re-entered on resume.
     */
    bool TryReadStdin(WindowsProcess& proc, uint32_t maxBytes, std::string& outBytes);

    /**
     * @brief Shared VirtualAlloc/VirtualAllocEx/NtAllocateVirtualMemory core, mapping the region in the guest address space and recording it for the write-then-execute heuristic.
     * @param proc The WindowsProcess instance.
     * @param lpAddress The requested base address, 0 to let the allocator pick one.
     * @param dwSize The requested size, in bytes.
     * @param flAllocationType The requested allocation type flags (e.g. MEM_COMMIT, MEM_RESERVE).
     * @param flProtect The requested page protection mask.
     * @return The base address of the new region, or 0 if the request could not be satisfied.
     */
    uint64_t VirtualAllocImpl(WindowsProcess& proc, uint64_t lpAddress, uint64_t dwSize, uint32_t flAllocationType, uint32_t flProtect);

    /**
     * @brief VirtualFree core.
     * @param proc The WindowsProcess instance.
     * @param lpAddress The base address of the region to free.
     * @param dwSize The size of the region to free, in bytes.
     * @param dwFreeType MEM_DECOMMIT, MEM_RELEASE, or MEM_RELEASE with a placeholder bit.
     * @return True if the call succeeded, false otherwise.
     */
    bool VirtualFreeImpl(WindowsProcess& proc, uint64_t lpAddress, uint64_t dwSize, uint32_t dwFreeType);

    /**
     * @brief Shared VirtualQuery/VirtualQueryEx core.
     * @param proc The WindowsProcess instance.
     * @param lpAddress The address to query.
     * @param lpBuffer Guest address of the caller's MEMORY_BASIC_INFORMATION buffer.
     * @param dwLength Size of that buffer, in bytes.
     * @return The number of bytes written to lpBuffer, or 0 on failure.
     */
    uint64_t VirtualQueryImpl(WindowsProcess& proc, uint64_t lpAddress, uint64_t lpBuffer, uint64_t dwLength);

    /**
     * @brief Shared WaitForMultipleObjects/WaitForMultipleObjectsEx/NtWaitForMultipleObjects/MsgWaitForMultipleObjectsEx core.
     * @param proc The WindowsProcess instance.
     * @param apiName The calling Win32/Nt function name, for logging and telemetry.
     * @param nCount Number of handles in the array at lpHandles.
     * @param lpHandles Guest address of the HANDLE array.
     * @param bWaitAll True to wait for every handle, false to wait for any one of them.
     * @param dwMilliseconds Timeout in milliseconds, or INFINITE.
     * @param bAlertable True to deliver pending APCs (returning WAIT_IO_COMPLETION) in preference to the wait itself.
     */
    void WaitForMultipleObjectsImpl(WindowsProcess& proc, const char* apiName, uint32_t nCount, uint64_t lpHandles, bool bWaitAll, uint32_t dwMilliseconds, bool bAlertable);

    /**
     * @brief Shared WaitForSingleObject/WaitForSingleObjectEx/NtWaitForSingleObject core.
     * @param proc The WindowsProcess instance.
     * @param apiName The calling Win32/Nt function name, for logging.
     * @param hValue The handle being waited on.
     * @param dwMilliseconds Timeout in milliseconds, or INFINITE.
     * @param bAlertable True to deliver pending APCs (returning WAIT_IO_COMPLETION) in preference to the wait itself.
     */
    void WaitForSingleObjectImpl(WindowsProcess& proc, const char* apiName, uint32_t hValue, uint32_t dwMilliseconds, bool bAlertable);

    /**
     * @brief Converts an NT relative timeout (a negative 100ns-unit LARGE_INTEGER) to Win32 milliseconds.
     * @param proc The WindowsProcess instance.
     * @param timeoutAddr Guest address of the PLARGE_INTEGER Timeout parameter, 0 for infinite.
     * @return Milliseconds to wait, or INFINITE.
     */
    uint32_t ParseNtRelativeTimeoutMs(WindowsProcess& proc, uint64_t timeoutAddr);

    /**
     * @brief Resolves an ntdll OBJECT_ATTRIBUTES ObjectName into a bare kernel object name.
     * @param proc The WindowsProcess instance.
     * @param objectAttributesAddr The guest address of the OBJECT_ATTRIBUTES structure.
     * @return The object name with any leading "\BaseNamedObjects\" or backslash stripped, empty if unnamed.
     */
    std::string ResolveObjectAttributesObjectName(WindowsProcess& proc, uint64_t objectAttributesAddr);

    /**
     * @brief Shared CloseHandle/NtClose core.
     * @param proc The WindowsProcess instance.
     * @param hObjectRaw The raw handle value, un-truncated (sections/cryptKeys are keyed by the full 64-bit value).
     * @return True if a live handle, section, or crypt key was found and released.
     */
    bool CloseHandleImpl(WindowsProcess& proc, uint64_t hObjectRaw);

    /**
     * @brief Shared CreateWindowA/CreateWindowW/CreateWindowExA/CreateWindowExW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging and telemetry.
     * @param dwExStyle Extended window style (0 for the non-Ex CreateWindowA/W entry points).
     * @param lpClassName Guest pointer to the class name (ANSI or wide per isWide).
     * @param lpWindowName Guest pointer to the window name (ANSI or wide per isWide), for logging only.
     * @param dwStyle Window style.
     * @param isWide True for the W entry point, false for A.
     * @return The new window's HWND (its Handle value), or 0 if lpClassName names no registered class.
     */
    uint32_t CreateWindowExImpl(WindowsProcess& proc, const std::string& funcName, uint32_t dwExStyle, uint64_t lpClassName, uint64_t lpWindowName, uint32_t dwStyle, bool isWide);

    /**
     * @brief Shared DefWindowProcA/DefWindowProcW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     */
    void DefWindowProcImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared DispatchMessageA/DispatchMessageW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     */
    void DispatchMessageImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared GetMessageA/GetMessageW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     */
    void GetMessageImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared EnumDisplayDevicesA/EnumDisplayDevicesW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     * @param isWide True for EnumDisplayDevicesW, false for EnumDisplayDevicesA.
     */
    void EnumDisplayDevicesImpl(WindowsProcess& proc, const std::string& funcName, bool isWide);

    /**
     * @brief Shared MapVirtualKeyA/MapVirtualKeyExA core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     * @param uCode The virtual key code or scan code to translate.
     * @param uMapType MAPVK_* translation direction.
     */
    void MapVirtualKeyImpl(WindowsProcess& proc, const std::string& funcName, uint32_t uCode, uint32_t uMapType);

    /**
     * @brief Shared PeekMessageA/PeekMessageW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     */
    void PeekMessageImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared PostMessageA/PostMessageW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     */
    void PostMessageImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared PostThreadMessageA/PostThreadMessageW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     */
    void PostThreadMessageImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared RegisterClassExA/RegisterClassExW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     * @param isWide True for RegisterClassExW, false for RegisterClassExA — only affects how lpszClassName is decoded, since WNDCLASSEXA and WNDCLASSEXW share one layout.
     */
    void RegisterClassExImpl(WindowsProcess& proc, const std::string& funcName, bool isWide);

    /**
     * @brief Shared SendMessageA/SendMessageW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     */
    void SendMessageImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared SetWindowLongA/SetWindowLongPtrA/SetWindowLongPtrW/SetWindowLongW core.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     */
    void SetWindowLongImpl(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Writes content to a handle, routing stdout/stderr handles to the output event queue.
     * @param proc The WindowsProcess instance.
     * @param handle The handle to write to.
     * @param content The content to write.
     * @param funcName The name of the calling API hook, used for logging.
     */
    void WriteToHandle(WindowsProcess& proc, uint64_t handle, const std::string& content, const std::string& funcName);

    /**
     * @brief Shared NtLoadKey/NtLoadKey2/NtLoadKeyEx/NtSaveKey/NtSaveKeyEx/NtRenameKey/NtReplaceKey stub: hive-file-backed registry operations this in-memory VirtualRegistry does not persist to disk.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     * @return STATUS_ACCESS_DENIED.
     */
    uint32_t NtRegistryHiveStub(WindowsProcess& proc, const std::string& funcName);

    /**
     * @brief Shared ETW trace-control stub: every ETW control API (Start/Stop/Enable/Control/Query/Open/Close/UpdateTrace and friends) fails with ERROR_ACCESS_DENIED in this sandbox, matching a process without SeSystemProfilePrivilege.
     * @param proc The WindowsProcess instance.
     * @param funcName The Win32 function name, for logging.
     * @return ERROR_ACCESS_DENIED.
     */
    uint32_t TraceControlStub(WindowsProcess& proc, const std::string& funcName);
}


#endif
