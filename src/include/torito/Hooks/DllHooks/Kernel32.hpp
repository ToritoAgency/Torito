#ifndef APIHOOKS_KERNEL32_HPP
#define APIHOOKS_KERNEL32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Kernel32
 * @brief Hooks for Kernel32 APIs.
 */
namespace APIHooks::Kernel32 {
    /**
     * @brief Hook for AddVectoredContinueHandler.
     * @param proc The WindowsProcess instance.
     */
    void AddVectoredContinueHandler(WindowsProcess& proc);

    /**
     * @brief Hook for AddVectoredExceptionHandler.
     * @param proc The WindowsProcess instance.
     */
    void AddVectoredExceptionHandler(WindowsProcess& proc);

    /**
     * @brief Hook for AppPolicyGetProcessTerminationMethod.
     * @param proc The WindowsProcess instance.
     */
    void AppPolicyGetProcessTerminationMethod(WindowsProcess& proc);

    /**
     * @brief Hook for AppPolicyGetShowDeveloperDiagnostic.
     * @param proc The WindowsProcess instance.
     */
    void AppPolicyGetShowDeveloperDiagnostic(WindowsProcess& proc);

    /**
     * @brief Hook for AppPolicyGetThreadInitializationType.
     * @param proc The WindowsProcess instance.
     */
    void AppPolicyGetThreadInitializationType(WindowsProcess& proc);

    /**
     * @brief Hook for AppPolicyGetWindowingModel.
     * @param proc The WindowsProcess instance.
     */
    void AppPolicyGetWindowingModel(WindowsProcess& proc);


    /**
     * @brief Hook for CloseHandle.
     * @param proc The WindowsProcess instance.
     */
    void CloseHandle(WindowsProcess& proc);

    /**
     * @brief Hook for ConnectNamedPipe.
     * @param proc The WindowsProcess instance.
     */
    void ConnectNamedPipe(WindowsProcess& proc);

    /**
     * @brief Hook for CopyFileA.
     * @param proc The WindowsProcess instance.
     */
    void CopyFileA(WindowsProcess& proc);

    /**
     * @brief Hook for CopyFileW.
     * @param proc The WindowsProcess instance.
     */
    void CopyFileW(WindowsProcess& proc);

    /**
     * @brief Hook for CopyFile2.
     * @param proc The WindowsProcess instance.
     */
    void CopyFile2(WindowsProcess& proc);

    /**
     * @brief Hook for CopyFileExA.
     * @param proc The WindowsProcess instance.
     */
    void CopyFileExA(WindowsProcess& proc);

    /**
     * @brief Hook for CopyFileExW.
     * @param proc The WindowsProcess instance.
     */
    void CopyFileExW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateDirectoryA.
     * @param proc The WindowsProcess instance.
     */
    void CreateDirectoryA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateDirectoryW.
     * @param proc The WindowsProcess instance.
     */
    void CreateDirectoryW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateDirectoryExW.
     * @param proc The WindowsProcess instance.
     */
    void CreateDirectoryExW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateEventA.
     * @param proc The WindowsProcess instance.
     */
    void CreateEventA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateEventW.
     * @param proc The WindowsProcess instance.
     */
    void CreateEventW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateFileA.
     * @param proc The WindowsProcess instance.
     */
    void CreateFileA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateFileMappingA.
     * @param proc The WindowsProcess instance.
     */
    void CreateFileMappingA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateFileMappingW.
     * @param proc The WindowsProcess instance.
     */
    void CreateFileMappingW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateFile2.
     * @param proc The WindowsProcess instance.
     */
    void CreateFile2(WindowsProcess& proc);

    /**
     * @brief Hook for CreateFileTransactedA.
     * @param proc The WindowsProcess instance.
     */
    void CreateFileTransactedA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateFileTransactedW.
     * @param proc The WindowsProcess instance.
     */
    void CreateFileTransactedW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateFileW.
     * @param proc The WindowsProcess instance.
     */
    void CreateFileW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateMemoryResourceNotification.
     * @param proc The WindowsProcess instance.
     */
    void CreateMemoryResourceNotification(WindowsProcess& proc);

    /**
     * @brief Hook for CreateMutexA.
     * @param proc The WindowsProcess instance.
     */
    void CreateMutexA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateMutexExA.
     * @param proc The WindowsProcess instance.
     */
    void CreateMutexExA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateMutexW.
     * @param proc The WindowsProcess instance.
     */
    void CreateMutexW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateNamedPipeA.
     * @param proc The WindowsProcess instance.
     */
    void CreateNamedPipeA(WindowsProcess& proc);

    /**
     * @brief Hook for CreatePipe.
     * @param proc The WindowsProcess instance.
     */
    void CreatePipe(WindowsProcess& proc);

    /**
     * @brief Hook for CreateTimerQueueTimer.
     * @param proc The WindowsProcess instance.
     */
    void CreateTimerQueueTimer(WindowsProcess& proc);

    /**
     * @brief Hook for CreateWaitableTimer.
     * @param proc The WindowsProcess instance.
     */
    void CreateWaitableTimer(WindowsProcess& proc);

    /**
     * @brief Hook for CreateProcessA.
     * @param proc The WindowsProcess instance.
     */
    void CreateProcessA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateProcessAsUserA.
     * @param proc The WindowsProcess instance.
     */
    void CreateProcessAsUserA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateProcessInternalW (undocumented, extra hNewToken out-param).
     * @param proc The WindowsProcess instance.
     */
    void CreateProcessInternalW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateProcessW.
     * @param proc The WindowsProcess instance.
     */
    void CreateProcessW(WindowsProcess& proc);

    /**
     * @brief Hook for DebugActiveProcessStop.
     * @param proc The WindowsProcess instance.
     */
    void DebugActiveProcessStop(WindowsProcess& proc);

    /**
     * @brief Hook for EnumResourceTypesA.
     * @param proc The WindowsProcess instance.
     */
    void EnumResourceTypesA(WindowsProcess& proc);

    /**
     * @brief Hook for EnumResourceTypesExA.
     * @param proc The WindowsProcess instance.
     */
    void EnumResourceTypesExA(WindowsProcess& proc);

    /**
     * @brief Hook for EnumResourceTypesExW.
     * @param proc The WindowsProcess instance.
     */
    void EnumResourceTypesExW(WindowsProcess& proc);



    /**
     * @brief Hook for GetNativeSystemInfo.
     * @param proc The WindowsProcess instance.
     */
    void GetNativeSystemInfo(WindowsProcess& proc);

    /**
     * @brief Hook for GetPhysicallyInstalledSystemMemory.
     * @param proc The WindowsProcess instance.
     */
    void GetPhysicallyInstalledSystemMemory(WindowsProcess& proc);

    /**
     * @brief Hook for GetProcessId.
     * @param proc The WindowsProcess instance.
     */
    void GetProcessId(WindowsProcess& proc);

    /**
     * @brief Hook for GetProcessIdOfThread.
     * @param proc The WindowsProcess instance.
     */
    void GetProcessIdOfThread(WindowsProcess& proc);

    /**
     * @brief Hook for GetSystemDefaultLangID.
     * @param proc The WindowsProcess instance.
     */
    void GetSystemDefaultLangID(WindowsProcess& proc);

    /**
     * @brief Hook for GetSystemFirmwareTable.
     * @param proc The WindowsProcess instance.
     */
    void GetSystemFirmwareTable(WindowsProcess& proc);

    /**
     * @brief Hook for GetSystemTime.
     * @param proc The WindowsProcess instance.
     */
    void GetSystemTime(WindowsProcess& proc);

    /**
     * @brief Hook for GetThreadId.
     * @param proc The WindowsProcess instance.
     */
    void GetThreadId(WindowsProcess& proc);

    /**
     * @brief Hook for OpenThread.
     * @param proc The WindowsProcess instance.
     */
    void OpenThread(WindowsProcess& proc);

    /**
     * @brief Hook for SystemTimeToTzSpecificLocalTime.
     * @param proc The WindowsProcess instance.
     */
    void SystemTimeToTzSpecificLocalTime(WindowsProcess& proc);

    /**
     * @brief Hook for TerminateThread.
     * @param proc The WindowsProcess instance.
     */
    void TerminateThread(WindowsProcess& proc);

    /**
     * @brief Hook for WinExec.
     * @param proc The WindowsProcess instance.
     */
    void WinExec(WindowsProcess& proc);

    /**
     * @brief Hook for CreateRemoteThread.
     * @param proc The WindowsProcess instance.
     */
    void CreateRemoteThread(WindowsProcess& proc);

    /**
     * @brief Hook for CreateRemoteThreadEx.
     * @param proc The WindowsProcess instance.
     */
    void CreateRemoteThreadEx(WindowsProcess& proc);

    /**
     * @brief Hook for CreateSemaphoreA.
     * @param proc The WindowsProcess instance.
     */
    void CreateSemaphoreA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateSemaphoreW.
     * @param proc The WindowsProcess instance.
     */
    void CreateSemaphoreW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateThread.
     * @param proc The WindowsProcess instance.
     */
    void CreateThread(WindowsProcess& proc);


    /**
     * @brief Hook for DeleteFileA.
     * @param proc The WindowsProcess instance.
     */
    void DeleteFileA(WindowsProcess& proc);

    /**
     * @brief Hook for DeleteFileW.
     * @param proc The WindowsProcess instance.
     */
    void DeleteFileW(WindowsProcess& proc);

    /**
     * @brief Hook for DeviceIoControl.
     * @param proc The WindowsProcess instance.
     */
    void DeviceIoControl(WindowsProcess& proc);

    /**
     * @brief Hook for DisconnectNamedPipe.
     * @param proc The WindowsProcess instance.
     */
    void DisconnectNamedPipe(WindowsProcess& proc);

    /**
     * @brief Hook for DuplicateHandle.
     * @param proc The WindowsProcess instance.
     */
    void DuplicateHandle(WindowsProcess& proc);






    /**
     * @brief Exit the emulation with a specific code.
     * @param funcName The exit function name.
     * @return A CodeHookCallback for exiting the process.
     */
    CodeHookCallback ExitProcess(std::string funcName);

    /**
     * @brief Hook for ExitThread.
     * @param proc The WindowsProcess instance.
     */
    void ExitThread(WindowsProcess& proc);

    /**
     * @brief Hook for FreeLibraryAndExitThread.
     * @param proc The WindowsProcess instance.
     */
    void FreeLibraryAndExitThread(WindowsProcess& proc);

    /**
     * @brief Hook for FindClose.
     * @param proc The WindowsProcess instance.
     */
    void FindClose(WindowsProcess& proc);

    /**
     * @brief Hook for FindFirstChangeNotificationW.
     * @param proc The WindowsProcess instance.
     */
    void FindFirstChangeNotificationW(WindowsProcess& proc);

    /**
     * @brief Hook for FindFirstFileA.
     * @param proc The WindowsProcess instance.
     */
    void FindFirstFileA(WindowsProcess& proc);

    /**
     * @brief Hook for FindFirstFileW.
     * @param proc The WindowsProcess instance.
     */
    void FindFirstFileW(WindowsProcess& proc);

    /**
     * @brief Hook for FindFirstFileExA.
     * @param proc The WindowsProcess instance.
     */
    void FindFirstFileExA(WindowsProcess& proc);

    /**
     * @brief Hook for FindFirstFileExW.
     * @param proc The WindowsProcess instance.
     */
    void FindFirstFileExW(WindowsProcess& proc);

    /**
     * @brief Hook for FindNextFileA.
     * @param proc The WindowsProcess instance.
     */
    void FindNextFileA(WindowsProcess& proc);

    /**
     * @brief Hook for FindNextFileW.
     * @param proc The WindowsProcess instance.
     */
    void FindNextFileW(WindowsProcess& proc);

    /**
     * @brief Hook for FindResourceA.
     * @param proc The WindowsProcess instance.
     */
    void FindResourceA(WindowsProcess& proc);

    /**
     * @brief Hook for FindResourceExA.
     * @param proc The WindowsProcess instance.
     */
    void FindResourceExA(WindowsProcess& proc);

    /**
     * @brief Hook for FindResourceExW.
     * @param proc The WindowsProcess instance.
     */
    void FindResourceExW(WindowsProcess& proc);

    /**
     * @brief Hook for FlsAlloc.
     * @param proc The WindowsProcess instance.
     */
    void FlsAlloc(WindowsProcess& proc);


    /**
     * @brief Hook for FlsGetValue.
     * @param proc The WindowsProcess instance.
     */
    void FlsGetValue(WindowsProcess& proc);

    /**
     * @brief Hook for FlsSetValue.
     * @param proc The WindowsProcess instance.
     */
    void FlsSetValue(WindowsProcess& proc);

    /**
     * @brief Hook for FlushInstructionCache.
     * @param proc The WindowsProcess instance.
     */
    void FlushInstructionCache(WindowsProcess& proc);

    /**
     * @brief Hook for FormatMessageW.
     * @param proc The WindowsProcess instance.
     */
    void FormatMessageW(WindowsProcess& proc);

    /**
     * @brief Hook for FreeEnvironmentStringsW.
     * @param proc The WindowsProcess instance.
     */
    void FreeEnvironmentStringsW(WindowsProcess& proc);

    /**
     * @brief Hook for DisableThreadLibraryCalls.
     * @param proc The WindowsProcess instance.
     */
    void DisableThreadLibraryCalls(WindowsProcess& proc);

    /**
     * @brief Hook for EnumProcessModules.
     * @param proc The WindowsProcess instance.
     */
    void EnumProcessModules(WindowsProcess& proc);

    /**
     * @brief Hook for EnumProcessModulesEx.
     * @param proc The WindowsProcess instance.
     */
    void EnumProcessModulesEx(WindowsProcess& proc);

    /**
     * @brief Hook for FreeLibrary.
     * @param proc The WindowsProcess instance.
     */
    void FreeLibrary(WindowsProcess& proc);


    /**
     * @brief Hook for GetCommandLineA.
     * @param proc The WindowsProcess instance.
     */
    void GetCommandLineA(WindowsProcess& proc);

    /**
     * @brief Hook for GetCommandLineW.
     * @param proc The WindowsProcess instance.
     */
    void GetCommandLineW(WindowsProcess& proc);

    /**
     * @brief Hook for GetCPInfo.
     * @param proc The WindowsProcess instance.
     */
    void GetCPInfo(WindowsProcess& proc);

    /**
     * @brief Hook for GetConsoleMode.
     * @param proc The WindowsProcess instance.
     */
    void GetConsoleMode(WindowsProcess& proc);



    /**
     * @brief Hook for GetCurrentProcessId.
     * @param proc The WindowsProcess instance.
     */
    void GetCurrentProcessId(WindowsProcess& proc);


    /**
     * @brief Hook for GetCurrentThreadId.
     * @param proc The WindowsProcess instance.
     */
    void GetCurrentThreadId(WindowsProcess& proc);

    /**
     * @brief Hook for GetEnabledXStateFeatures.
     * @param proc The WindowsProcess instance.
     */
    void GetEnabledXStateFeatures(WindowsProcess& proc);

    /**
     * @brief Hook for GetEnvironmentStringsA.
     * @param proc The WindowsProcess instance.
     */
    void GetEnvironmentStringsA(WindowsProcess& proc);

    /**
     * @brief Hook for GetEnvironmentStringsW.
     * @param proc The WindowsProcess instance.
     */
    void GetEnvironmentStringsW(WindowsProcess& proc);

    /**
     * @brief Hook for GetEnvironmentVariableA.
     * @param proc The WindowsProcess instance.
     */
    void GetEnvironmentVariableA(WindowsProcess& proc);

    /**
     * @brief Hook for GetEnvironmentVariableW.
     * @param proc The WindowsProcess instance.
     */
    void GetEnvironmentVariableW(WindowsProcess& proc);

    /**
     * @brief Hook for GetExitCodeProcess.
     * @param proc The WindowsProcess instance.
     */
    void GetExitCodeProcess(WindowsProcess& proc);

    /**
     * @brief Hook for GetExitCodeThread.
     * @param proc The WindowsProcess instance.
     */
    void GetExitCodeThread(WindowsProcess& proc);

    /**
     * @brief Hook for GetFileAttributesA.
     * @param proc The WindowsProcess instance.
     */
    void GetFileAttributesA(WindowsProcess& proc);

    /**
     * @brief Hook for GetFileAttributesExA.
     * @param proc The WindowsProcess instance.
     */
    void GetFileAttributesExA(WindowsProcess& proc);

    /**
     * @brief Hook for GetFileAttributesExW.
     * @param proc The WindowsProcess instance.
     */
    void GetFileAttributesExW(WindowsProcess& proc);

    /**
     * @brief Hook for GetFileAttributesW.
     * @param proc The WindowsProcess instance.
     */
    void GetFileAttributesW(WindowsProcess& proc);

    /**
     * @brief Hook for GetFileSizeEx.
     * @param proc The WindowsProcess instance.
     */
    void GetFileSizeEx(WindowsProcess& proc);

    /**
     * @brief Hook for GetFileTime.
     * @param proc The WindowsProcess instance.
     */
    void GetFileTime(WindowsProcess& proc);

    /**
     * @brief Hook for GetFileType.
     * @param proc The WindowsProcess instance.
     */
    void GetFileType(WindowsProcess& proc);

    /**
     * @brief Hook for GetFullPathNameW.
     * @param proc The WindowsProcess instance.
     */
    void GetFullPathNameW(WindowsProcess& proc);

    /**
     * @brief Hook for GetLastError.
     * @param proc The WindowsProcess instance.
     */
    void GetLastError(WindowsProcess& proc);

    /**
     * @brief Hook for GetLogicalProcessorInformation.
     * @param proc The WindowsProcess instance.
     */
    void GetLogicalProcessorInformation(WindowsProcess& proc);

    /**
     * @brief Hook for GetModuleBaseNameA.
     * @param proc The WindowsProcess instance.
     */
    void GetModuleBaseNameA(WindowsProcess& proc);

    /**
     * @brief Hook for GetModuleFileNameA.
     * @param proc The WindowsProcess instance.
     */
    void GetModuleFileNameA(WindowsProcess& proc);

    /**
     * @brief Hook for GetModuleFileNameExA.
     * @param proc The WindowsProcess instance.
     */
    void GetModuleFileNameExA(WindowsProcess& proc);

    /**
     * @brief Hook for GetModuleFileNameW.
     * @param proc The WindowsProcess instance.
     */
    void GetModuleFileNameW(WindowsProcess& proc);

    /**
     * @brief Hook for GetModuleHandleA.
     * @param proc The WindowsProcess instance.
     */
    void GetModuleHandleA(WindowsProcess& proc);

    /**
     * @brief Hook for GetModuleHandleExA.
     * @param proc The WindowsProcess instance.
     */
    void GetModuleHandleExA(WindowsProcess& proc);

    /**
     * @brief Hook for GetModuleHandleExW.
     * @param proc The WindowsProcess instance.
     */
    void GetModuleHandleExW(WindowsProcess& proc);

    /**
     * @brief Hook for GetModuleHandleW.
     * @param proc The WindowsProcess instance.
     */
    void GetModuleHandleW(WindowsProcess& proc);

    /**
     * @brief Hook for GetNumaHighestNodeNumber.
     * @param proc The WindowsProcess instance.
     */
    void GetNumaHighestNodeNumber(WindowsProcess& proc);

    /**
     * @brief Hook for GetProcAddress.
     * @param proc The WindowsProcess instance.
     */
    void GetProcAddress(WindowsProcess& proc);

    /**
     * @brief Hook for GetProcessAffinityMask.
     * @param proc The WindowsProcess instance.
     */
    void GetProcessAffinityMask(WindowsProcess& proc);

    /**
     * @brief Hook for GetProcessGroupAffinity.
     * @param proc The WindowsProcess instance.
     */
    void GetProcessGroupAffinity(WindowsProcess& proc);

    /**
     * @brief Hook for GetProcessHeap.
     * @param proc The WindowsProcess instance.
     */
    void GetProcessHeap(WindowsProcess& proc);

    /**
     * @brief Hook for GetStartupInfoW.
     * @param proc The WindowsProcess instance.
     */
    void GetStartupInfoW(WindowsProcess& proc);

    /**
     * @brief Hook for GetStdHandle.
     * @param proc The WindowsProcess instance.
     */
    void GetStdHandle(WindowsProcess& proc);

    /**
     * @brief Hook for GetStringTypeW.
     * @param proc The WindowsProcess instance.
     */
    void GetStringTypeW(WindowsProcess& proc);

    /**
     * @brief Hook for GetSystemDirectoryA.
     * @param proc The WindowsProcess instance.
     */
    void GetSystemDirectoryA(WindowsProcess& proc);

    /**
     * @brief Hook for GetSystemDirectoryW.
     * @param proc The WindowsProcess instance.
     */
    void GetSystemDirectoryW(WindowsProcess& proc);

    /**
     * @brief Hook for GetSystemInfo.
     * @param proc The WindowsProcess instance.
     */
    void GetSystemInfo(WindowsProcess& proc);

    /**
     * @brief Hook for GetSystemTimeAsFileTime.
     * @param proc The WindowsProcess instance.
     */
    void GetSystemTimeAsFileTime(WindowsProcess& proc);

    /**
     * @brief Hook for GetTempFileNameA.
     * @param proc The WindowsProcess instance.
     */
    void GetTempFileNameA(WindowsProcess& proc);

    /**
     * @brief Hook for GetTempPath2W.
     * @param proc The WindowsProcess instance.
     */
    void GetTempPath2W(WindowsProcess& proc);

    /**
     * @brief Hook for GetTempPathA.
     * @param proc The WindowsProcess instance.
     */
    void GetTempPathA(WindowsProcess& proc);

    /**
     * @brief Hook for GetTempPathW.
     * @param proc The WindowsProcess instance.
     */
    void GetTempPathW(WindowsProcess& proc);

    /**
     * @brief Hook for GetThreadContext.
     * @param proc The WindowsProcess instance.
     */
    void GetThreadContext(WindowsProcess& proc);

    /**
     * @brief Hook for GetThreadPriority.
     * @param proc The WindowsProcess instance.
     */
    void GetThreadPriority(WindowsProcess& proc);

    /**
     * @brief Hook for GetUserDefaultLocaleName.
     * @param proc The WindowsProcess instance.
     */
    void GetUserDefaultLocaleName(WindowsProcess& proc);

    /**
     * @brief Hook for GetLocaleInfoEx.
     * @param proc The WindowsProcess instance.
     */
    void GetLocaleInfoEx(WindowsProcess& proc);

    /**
     * @brief Hook for GetVolumeInformationA.
     * @param proc The WindowsProcess instance.
     */
    void GetVolumeInformationA(WindowsProcess& proc);

    /**
     * @brief Hook for GetVolumeInformationW.
     * @param proc The WindowsProcess instance.
     */
    void GetVolumeInformationW(WindowsProcess& proc);

    /**
     * @brief Hook for GetWindowsDirectoryA.
     * @param proc The WindowsProcess instance.
     */
    void GetWindowsDirectoryA(WindowsProcess& proc);

    /**
     * @brief Hook for GetWindowsDirectoryW.
     * @param proc The WindowsProcess instance.
     */
    void GetWindowsDirectoryW(WindowsProcess& proc);

    /**
     * @brief Hook for GlobalMemoryStatusEx.
     * @param proc The WindowsProcess instance.
     */
    void GlobalMemoryStatusEx(WindowsProcess& proc);

    /**
     * @brief Hook for GlobalAlloc.
     * @param proc The WindowsProcess instance.
     */
    void GlobalAlloc(WindowsProcess& proc);

    /**
     * @brief Hook for HeapAlloc.
     * @param proc The WindowsProcess instance.
     */
    void HeapAlloc(WindowsProcess& proc);

    /**
     * @brief Hook for HeapCreate.
     * @param proc The WindowsProcess instance.
     */
    void HeapCreate(WindowsProcess& proc);

    /**
     * @brief Hook for HeapDestroy.
     * @param proc The WindowsProcess instance.
     */
    void HeapDestroy(WindowsProcess& proc);

    /**
     * @brief Hook for HeapFree.
     * @param proc The WindowsProcess instance.
     */
    void HeapFree(WindowsProcess& proc);

    /**
     * @brief Hook for HeapReAlloc.
     * @param proc The WindowsProcess instance.
     */
    void HeapReAlloc(WindowsProcess& proc);

    /**
     * @brief Hook for HeapSetInformation.
     * @param proc The WindowsProcess instance.
     */
    void HeapSetInformation(WindowsProcess& proc);

    /**
     * @brief Hook for HeapValidate.
     * @param proc The WindowsProcess instance.
     */
    void HeapValidate(WindowsProcess& proc);

    /**
     * @brief Hook for InitializeCriticalSectionEx.
     * @param proc The WindowsProcess instance.
     */
    void InitializeCriticalSectionEx(WindowsProcess& proc);

    /**
     * @brief Hook for IsDebuggerPresent.
     * @param proc The WindowsProcess instance.
     */
    void IsDebuggerPresent(WindowsProcess& proc);

    /**
     * @brief Hook for process membership checks.
     * @param proc The WindowsProcess instance.
     */
    void IsProcessInJob(WindowsProcess& proc);

    /**
     * @brief Hook for IsProcessorFeaturePresent.
     * @param proc The WindowsProcess instance.
     */
    void IsProcessorFeaturePresent(WindowsProcess& proc);

    /**
     * @brief Hook for IsThreadAFiber.
     * @param proc The WindowsProcess instance.
     */
    void IsThreadAFiber(WindowsProcess& proc);

    /**
     * @brief Hook for IsValidLocaleName.
     * @param proc The WindowsProcess instance.
     */
    void IsValidLocaleName(WindowsProcess& proc);

    /**
     * @brief Hook for CheckRemoteDebuggerPresent.
     * @param proc The WindowsProcess instance.
     */
    void CheckRemoteDebuggerPresent(WindowsProcess& proc);

    /**
     * @brief Hook for GetTickCount.
     * @param proc The WindowsProcess instance.
     */
    void GetTickCount(WindowsProcess& proc);

    /**
     * @brief Hook for GetTickCount64.
     * @param proc The WindowsProcess instance.
     */
    void GetTickCount64(WindowsProcess& proc);

    /**
     * @brief Hook for NtQueryInformationProcess.
     * @param proc The WindowsProcess instance.
     */
    void NtQueryInformationProcess(WindowsProcess& proc);

    /**
     * @brief Hook for NtQueueApcThread.
     * @param proc The WindowsProcess instance.
     */
    void NtQueueApcThread(WindowsProcess& proc);

    /**
     * @brief Hook for CreateToolhelp32Snapshot.
     * @param proc The WindowsProcess instance.
     */
    void CreateToolhelp32Snapshot(WindowsProcess& proc);

    /**
     * @brief Hook for Process32FirstW.
     * @param proc The WindowsProcess instance.
     */
    void Process32FirstW(WindowsProcess& proc);

    /**
     * @brief Hook for Process32NextW.
     * @param proc The WindowsProcess instance.
     */
    void Process32NextW(WindowsProcess& proc);

    /**
     * @brief Hook for Module32First.
     * @param proc The WindowsProcess instance.
     */
    void Module32First(WindowsProcess& proc);

    /**
     * @brief Hook for Module32FirstW.
     * @param proc The WindowsProcess instance.
     */
    void Module32FirstW(WindowsProcess& proc);

    /**
     * @brief Hook for Module32Next.
     * @param proc The WindowsProcess instance.
     */
    void Module32Next(WindowsProcess& proc);

    /**
     * @brief Hook for Module32NextW.
     * @param proc The WindowsProcess instance.
     */
    void Module32NextW(WindowsProcess& proc);

    /**
     * @brief Hook for IsValidCodePage.
     * @param proc The WindowsProcess instance.
     */
    void IsValidCodePage(WindowsProcess& proc);

    /**
     * @brief Hook for LdrLoadDll (ntdll export).
     * @param proc The WindowsProcess instance.
     */
    void LdrLoadDll(WindowsProcess& proc);

    /**
     * @brief Hook for LoadLibraryA.
     * @param proc The WindowsProcess instance.
     */
    void LoadLibraryA(WindowsProcess& proc);

    /**
     * @brief Hook for LoadLibraryExA.
     * @param proc The WindowsProcess instance.
     */
    void LoadLibraryExA(WindowsProcess& proc);

    /**
     * @brief Hook for LoadLibraryExW.
     * @param proc The WindowsProcess instance.
     */
    void LoadLibraryExW(WindowsProcess& proc);

    /**
     * @brief Hook for LoadLibraryW.
     * @param proc The WindowsProcess instance.
     */
    void LoadLibraryW(WindowsProcess& proc);

    /**
     * @brief Hook for LoadResource.
     * @param proc The WindowsProcess instance.
     */
    void LoadResource(WindowsProcess& proc);

    /**
     * @brief Hook for LockResource.
     * @param proc The WindowsProcess instance.
     */
    void LockResource(WindowsProcess& proc);

    /**
     * @brief Hook for LocalAlloc.
     * @param proc The WindowsProcess instance.
     */
    void LocalAlloc(WindowsProcess& proc);

    /**
     * @brief Hook for LocalFree.
     * @param proc The WindowsProcess instance.
     */
    void LocalFree(WindowsProcess& proc);

    /**
     * @brief Hook for LocateXStateFeature.
     * @param proc The WindowsProcess instance.
     */
    void LocateXStateFeature(WindowsProcess& proc);

    /**
     * @brief Hook for lstrlenA.
     * @param proc The WindowsProcess instance.
     */
    void LstrlenA(WindowsProcess& proc);

    /**
     * @brief Hook for MapViewOfFile3.
     * @param proc The WindowsProcess instance.
     */
    void MapViewOfFile3(WindowsProcess& proc);

    /**
     * @brief Hook for MapViewOfFileEx.
     * @param proc The WindowsProcess instance.
     */
    void MapViewOfFileEx(WindowsProcess& proc);

    /**
     * @brief Hook for MapViewOfFile.
     * @param proc The WindowsProcess instance.
     */
    void MapViewOfFile(WindowsProcess& proc);

    /**
     * @brief Hook for MoveFileA.
     * @param proc The WindowsProcess instance.
     */
    void MoveFileA(WindowsProcess& proc);

    /**
     * @brief Hook for MoveFileExA.
     * @param proc The WindowsProcess instance.
     */
    void MoveFileExA(WindowsProcess& proc);

    /**
     * @brief Hook for MoveFileExW.
     * @param proc The WindowsProcess instance.
     */
    void MoveFileExW(WindowsProcess& proc);

    /**
     * @brief Hook for MoveFileW.
     * @param proc The WindowsProcess instance.
     */
    void MoveFileW(WindowsProcess& proc);

    /**
     * @brief Hook for MoveFileWithProgressW.
     * @param proc The WindowsProcess instance.
     */
    void MoveFileWithProgressW(WindowsProcess& proc);

    /**
     * @brief Hook for MoveFileWithProgressTransactedW (kernel32 and kernelbase both export it).
     * @param proc The WindowsProcess instance.
     */
    void MoveFileWithProgressTransactedW(WindowsProcess& proc);

    /**
     * @brief Hook for MultiByteToWideChar.
     * @param proc The WindowsProcess instance.
     */
    void MultiByteToWideChar(WindowsProcess& proc);

    /**
     * @brief Hook for OpenEventA.
     * @param proc The WindowsProcess instance.
     */
    void OpenEventA(WindowsProcess& proc);

    /**
     * @brief Hook for OpenEventW.
     * @param proc The WindowsProcess instance.
     */
    void OpenEventW(WindowsProcess& proc);

    /**
     * @brief Hook for OpenMutexA.
     * @param proc The WindowsProcess instance.
     */
    void OpenMutexA(WindowsProcess& proc);

    /**
     * @brief Hook for OpenMutexW.
     * @param proc The WindowsProcess instance.
     */
    void OpenMutexW(WindowsProcess& proc);

    /**
     * @brief Hook for OpenFileMappingA.
     * @param proc The WindowsProcess instance.
     */
    void OpenFileMappingA(WindowsProcess& proc);

    /**
     * @brief Hook for OpenProcess.
     * @param proc The WindowsProcess instance.
     */
    void OpenProcess(WindowsProcess& proc);

    /**
     * @brief Hook for OpenSemaphoreA.
     * @param proc The WindowsProcess instance.
     */
    void OpenSemaphoreA(WindowsProcess& proc);

    /**
     * @brief Hook for OpenSemaphoreW.
     * @param proc The WindowsProcess instance.
     */
    void OpenSemaphoreW(WindowsProcess& proc);

    /**
     * @brief Hook for OutputDebugStringA.
     * @param proc The WindowsProcess instance.
     */
    void OutputDebugStringA(WindowsProcess& proc);

    /**
     * @brief Hook for OutputDebugStringW.
     * @param proc The WindowsProcess instance.
     */
    void OutputDebugStringW(WindowsProcess& proc);

    /**
     * @brief Hook for PeekNamedPipe.
     * @param proc The WindowsProcess instance.
     */
    void PeekNamedPipe(WindowsProcess& proc);

    /**
     * @brief Hook for PulseEvent.
     * @param proc The WindowsProcess instance.
     */
    void PulseEvent(WindowsProcess& proc);

    /**
     * @brief Hooks queries for information about a process group.
     * @param proc The WindowsProcess instance.
     */
    void QueryInformationJobObject(WindowsProcess& proc);

    /**
     * @brief Hook for QueryPerformanceCounter.
     * @param proc The WindowsProcess instance.
     */
    void QueryPerformanceCounter(WindowsProcess& proc);

    /**
     * @brief Hook for QueryPerformanceFrequency.
     * @param proc The WindowsProcess instance.
     */
    void QueryPerformanceFrequency(WindowsProcess& proc);

    /**
     * @brief Hook for QueueUserAPC.
     * @param proc The WindowsProcess instance.
     */
    void QueueUserApc(WindowsProcess& proc);

    /**
     * @brief Hook for RaiseException.
     * @param proc The WindowsProcess instance.
     */
    void RaiseException(WindowsProcess& proc);

    /**
     * @brief Hook for ReadFile.
     * @param proc The WindowsProcess instance.
     */
    void ReadFile(WindowsProcess& proc);

    /**
     * @brief Hook for ReadConsoleA.
     * @param proc The WindowsProcess instance.
     */
    void ReadConsoleA(WindowsProcess& proc);

    /**
     * @brief Hook for ReadConsoleW.
     * @param proc The WindowsProcess instance.
     */
    void ReadConsoleW(WindowsProcess& proc);

    /**
     * @brief Hook for ReadProcessMemory.
     * @param proc The WindowsProcess instance.
     */
    void ReadProcessMemory(WindowsProcess& proc);

    /**
     * @brief Hook for ReleaseMutex.
     * @param proc The WindowsProcess instance.
     */
    void ReleaseMutex(WindowsProcess& proc);

    /**
     * @brief Hook for ReleaseSemaphore.
     * @param proc The WindowsProcess instance.
     */
    void ReleaseSemaphore(WindowsProcess& proc);

    /**
     * @brief Hook for RemoveDirectoryA.
     * @param proc The WindowsProcess instance.
     */
    void RemoveDirectoryA(WindowsProcess& proc);

    /**
     * @brief Hook for RemoveDirectoryW.
     * @param proc The WindowsProcess instance.
     */
    void RemoveDirectoryW(WindowsProcess& proc);

    /**
     * @brief Hook for RemoveVectoredContinueHandler.
     * @param proc The WindowsProcess instance.
     */
    void RemoveVectoredContinueHandler(WindowsProcess& proc);

    /**
     * @brief Hook for RemoveVectoredExceptionHandler.
     * @param proc The WindowsProcess instance.
     */
    void RemoveVectoredExceptionHandler(WindowsProcess& proc);

    /**
     * @brief Hook for ResetEvent.
     * @param proc The WindowsProcess instance.
     */
    void ResetEvent(WindowsProcess& proc);

    /**
     * @brief Hook for ResumeThread.
     * @param proc The WindowsProcess instance.
     */
    void ResumeThread(WindowsProcess& proc);

    /**
     * @brief Hook for SetConsoleCtrlHandler.
     * @param proc The WindowsProcess instance.
     */
    void SetConsoleCtrlHandler(WindowsProcess& proc);

    /**
     * @brief Hook for SetEvent.
     * @param proc The WindowsProcess instance.
     */
    void SetEvent(WindowsProcess& proc);

    /**
     * @brief Hook for SetFileAttributesA.
     * @param proc The WindowsProcess instance.
     */
    void SetFileAttributesA(WindowsProcess& proc);

    /**
     * @brief Hook for SetFileAttributesW.
     * @param proc The WindowsProcess instance.
     */
    void SetFileAttributesW(WindowsProcess& proc);

    /**
     * @brief Hook for SetFileInformationByHandle.
     * @param proc The WindowsProcess instance.
     */
    void SetFileInformationByHandle(WindowsProcess& proc);

    /**
     * @brief Hook for SetFileTime.
     * @param proc The WindowsProcess instance.
     */
    void SetFileTime(WindowsProcess& proc);

    /**
     * @brief Hook for SetFilePointer.
     * @param proc The WindowsProcess instance.
     */
    void SetFilePointer(WindowsProcess& proc);

    /**
     * @brief Hook for SetFilePointerEx.
     * @param proc The WindowsProcess instance.
     */
    void SetFilePointerEx(WindowsProcess& proc);

    /**
     * @brief Hook for SetLastError.
     * @param proc The WindowsProcess instance.
     */
    void SetLastError(WindowsProcess& proc);

    /**
     * @brief Hook for SetProcessDEPPolicy.
     * @param proc The WindowsProcess instance.
     */
    void SetProcessDEPPolicy(WindowsProcess& proc);

    /**
     * @brief Hook for SetStdHandle.
     * @param proc The WindowsProcess instance.
     */
    void SetStdHandle(WindowsProcess& proc);

    /**
     * @brief Hook for SetThreadContext.
     * @param proc The WindowsProcess instance.
     */
    void SetThreadContext(WindowsProcess& proc);

    /**
     * @brief Hook for SetThreadErrorMode.
     * @param proc The WindowsProcess instance.
     */
    void SetThreadErrorMode(WindowsProcess& proc);

    /**
     * @brief Hook for SetThreadPriority.
     * @param proc The WindowsProcess instance.
     */
    void SetThreadPriority(WindowsProcess& proc);

    /**
     * @brief Hook for SetUnhandledExceptionFilter.
     * @param proc The WindowsProcess instance.
     */
    void SetUnhandledExceptionFilter(WindowsProcess& proc);

    /**
     * @brief Hook for SetWinEventHook.
     * @param proc The WindowsProcess instance.
     */
    void SetWinEventHook(WindowsProcess& proc);

    /**
     * @brief Hook for SetWaitableTimer.
     * @param proc The WindowsProcess instance.
     */
    void SetWaitableTimer(WindowsProcess& proc);

    /**
     * @brief Hook for SetThreadStackGuarantee.
     * @param proc The WindowsProcess instance.
     */
    void SetThreadStackGuarantee(WindowsProcess& proc);

    /**
     * @brief Hook for SetTimer.
     * @param proc The WindowsProcess instance.
     */
    void SetTimer(WindowsProcess& proc);

    /**
     * @brief Hook for SizeofResource.
     * @param proc The WindowsProcess instance.
     */
    void SizeofResource(WindowsProcess& proc);

    /**
     * @brief Hook for Sleep.
     * @param proc The WindowsProcess instance.
     */
    void Sleep(WindowsProcess& proc);

    /**
     * @brief Hook for SleepEx.
     * @param proc The WindowsProcess instance.
     */
    void SleepEx(WindowsProcess& proc);

    /**
     * @brief Hook for SuspendThread.
     * @param proc The WindowsProcess instance.
     */
    void SuspendThread(WindowsProcess& proc);

    /**
     * @brief Hook for TerminateProcess.
     * @param proc The WindowsProcess instance.
     */
    void TerminateProcess(WindowsProcess& proc);

    /**
     * @brief Hook for TlsAlloc.
     * @param proc The WindowsProcess instance.
     */
    void TlsAlloc(WindowsProcess& proc);

    /**
     * @brief Hook for TlsFree.
     * @param proc The WindowsProcess instance.
     */
    void TlsFree(WindowsProcess& proc);

    /**
     * @brief Hook for TlsGetValue.
     * @param proc The WindowsProcess instance.
     */
    void TlsGetValue(WindowsProcess& proc);

    /**
     * @brief Hook for TlsSetValue.
     * @param proc The WindowsProcess instance.
     */
    void TlsSetValue(WindowsProcess& proc);

    /**
     * @brief Hook for Toolhelp32ReadProcessMemory.
     * @param proc The WindowsProcess instance.
     */
    void Toolhelp32ReadProcessMemory(WindowsProcess& proc);

    /**
     * @brief Hook for UnhandledExceptionFilter.
     * @param proc The WindowsProcess instance.
     */
    void UnhandledExceptionFilter(WindowsProcess& proc);

    /**
     * @brief Hook for UnmapViewOfFile.
     * @param proc The WindowsProcess instance.
     */
    void UnmapViewOfFile(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualAlloc2.
     * @param proc The WindowsProcess instance.
     */
    void VirtualAlloc2(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualAllocEx.
     * @param proc The WindowsProcess instance.
     */
    void VirtualAllocEx(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualAllocExNuma.
     * @param proc The WindowsProcess instance.
     */
    void VirtualAllocExNuma(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualAlloc.
     * @param proc The WindowsProcess instance.
     */
    void VirtualAlloc(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualFreeEx.
     * @param proc The WindowsProcess instance.
     */
    void VirtualFreeEx(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualFree.
     * @param proc The WindowsProcess instance.
     */
    void VirtualFree(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualProtectEx.
     * @param proc The WindowsProcess instance.
     */
    void VirtualProtectEx(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualProtect.
     * @param proc The WindowsProcess instance.
     */
    void VirtualProtect(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualQuery.
     * @param proc The WindowsProcess instance.
     */
    void VirtualQuery(WindowsProcess& proc);

    /**
     * @brief Hook for VirtualQueryEx.
     * @param proc The WindowsProcess instance.
     */
    void VirtualQueryEx(WindowsProcess& proc);

    /**
     * @brief Hook for WaitForDebugEvent.
     * @param proc The WindowsProcess instance.
     */
    void WaitForDebugEvent(WindowsProcess& proc);

    /**
     * @brief Hook for WaitForMultipleObjects.
     * @param proc The WindowsProcess instance.
     */
    void WaitForMultipleObjects(WindowsProcess& proc);

    /**
     * @brief Hook for WaitForMultipleObjectsEx.
     * @param proc The WindowsProcess instance.
     */
    void WaitForMultipleObjectsEx(WindowsProcess& proc);

    /**
     * @brief Hook for WaitForSingleObject.
     * @param proc The WindowsProcess instance.
     */
    void WaitForSingleObject(WindowsProcess& proc);

    /**
     * @brief Hook for WaitForSingleObjectEx.
     * @param proc The WindowsProcess instance.
     */
    void WaitForSingleObjectEx(WindowsProcess& proc);

    /**
     * @brief Hook for WerRegisterRuntimeExceptionModule.
     * @param proc The WindowsProcess instance.
     */
    void WerRegisterRuntimeExceptionModule(WindowsProcess& proc);

    /**
     * @brief Hook for WideCharToMultiByte.
     * @param proc The WindowsProcess instance.
     */
    void WideCharToMultiByte(WindowsProcess& proc);

    /**
     * @brief Hook for WriteConsoleW.
     * @param proc The WindowsProcess instance.
     */
    void WriteConsoleW(WindowsProcess& proc);

    /**
     * @brief Hook for WriteFile.
     * @param proc The WindowsProcess instance.
     */
    void WriteFile(WindowsProcess& proc);

    /**
     * @brief Hook for WriteProcessMemory.
     * @param proc The WindowsProcess instance.
     */
    void WriteProcessMemory(WindowsProcess& proc);

    /**
     * @brief Hook for Wow64SetThreadContext.
     * @param proc The WindowsProcess instance.
     */
    void Wow64SetThreadContext(WindowsProcess& proc);

    /**
     * @brief Hook for wsprintfA.
     * @param proc The WindowsProcess instance.
     */
    void WsprintfA(WindowsProcess& proc);

    /**
     * @brief Hook for EnumDeviceDrivers.
     * @param proc The WindowsProcess instance.
     */
    void EnumDeviceDrivers(WindowsProcess& proc);

    /**
     * @brief Hook for EnumProcesses.
     * @param proc The WindowsProcess instance.
     */
    void EnumProcesses(WindowsProcess& proc);

    /**
     * @brief Hook for GetComputerNameA.
     * @param proc The WindowsProcess instance.
     */
    void GetComputerNameA(WindowsProcess& proc);

    /**
     * @brief Hook for GetComputerNameW.
     * @param proc The WindowsProcess instance.
     */
    void GetComputerNameW(WindowsProcess& proc);

    /**
     * @brief Hook for GetComputerNameExW.
     * @param proc The WindowsProcess instance.
     */
    void GetComputerNameExW(WindowsProcess& proc);


    /**
     * @brief Hook for GetDiskFreeSpaceW.
     * @param proc The WindowsProcess instance.
     */
    void GetDiskFreeSpaceW(WindowsProcess& proc);

    /**
     * @brief Hook for GetDiskFreeSpaceExA.
     * @param proc The WindowsProcess instance.
     */
    void GetDiskFreeSpaceExA(WindowsProcess& proc);

    /**
     * @brief Hook for GetDiskFreeSpaceExW.
     * @param proc The WindowsProcess instance.
     */
    void GetDiskFreeSpaceExW(WindowsProcess& proc);

    /**
     * @brief Hook for GetDriveTypeA.
     * @param proc The WindowsProcess instance.
     */
    void GetDriveTypeA(WindowsProcess& proc);

    /**
     * @brief Hook for GetLocalTime.
     * @param proc The WindowsProcess instance.
     */
    void GetLocalTime(WindowsProcess& proc);

    /**
     * @brief Hook for GetLogicalDrives.
     * @param proc The WindowsProcess instance.
     */
    void GetLogicalDrives(WindowsProcess& proc);

    /**
     * @brief Hook for GetLogicalProcessorInformationEx.
     * @param proc The WindowsProcess instance.
     */
    void GetLogicalProcessorInformationEx(WindowsProcess& proc);

    /**
     * @brief Hook for GetVersion, packing the version found in the emulated shared user data.
     * @param proc The WindowsProcess instance.
     */
    void GetVersion(WindowsProcess& proc);

    /**
     * @brief Hook for GetVersionExA.
     * @param proc The WindowsProcess instance.
     */
    void GetVersionExA(WindowsProcess& proc);

    /**
     * @brief Hook for IsWoW64Process.
     * @param proc The WindowsProcess instance.
     */
    void IsWoW64Process(WindowsProcess& proc);

    /**
     * @brief Hook for Process32First.
     * @param proc The WindowsProcess instance.
     */
    void Process32First(WindowsProcess& proc);

    /**
     * @brief Hook for Process32Next.
     * @param proc The WindowsProcess instance.
     */
    void Process32Next(WindowsProcess& proc);

    /**
     * @brief Hook for Thread32First.
     * @param proc The WindowsProcess instance.
     */
    void Thread32First(WindowsProcess& proc);

    /**
     * @brief Hook for Thread32Next.
     * @param proc The WindowsProcess instance.
     */
    void Thread32Next(WindowsProcess& proc);






    /**
     * @brief Hook for GetProcessHeaps.
     * @param proc The WindowsProcess instance.
     */
    void GetProcessHeaps(WindowsProcess& proc);

    /**
     * @brief Hook for GetThreadInformation.
     * @param proc The WindowsProcess instance.
     */
    void GetThreadInformation(WindowsProcess& proc);

    /**
     * @brief Hook for GetThreadLocale.
     * @param proc The WindowsProcess instance.
     */
    void GetThreadLocale(WindowsProcess& proc);

    /**
     * @brief Hook for GetUserDefaultLCID.
     * @param proc The WindowsProcess instance.
     */
    void GetUserDefaultLCID(WindowsProcess& proc);

    /**
     * @brief Hook for GetVolumeInformationByHandleW.
     * @param proc The WindowsProcess instance.
     */
    void GetVolumeInformationByHandleW(WindowsProcess& proc);

    /**
     * @brief Hook for GetVolumeNameForVolumeMountPointW.
     * @param proc The WindowsProcess instance.
     */
    void GetVolumeNameForVolumeMountPointW(WindowsProcess& proc);

    /**
     * @brief Hook for GetWriteWatch.
     * @param proc The WindowsProcess instance.
     */
    void GetWriteWatch(WindowsProcess& proc);

    /**
     * @brief Hook for GlobalMemoryStatus.
     * @param proc The WindowsProcess instance.
     */
    void GlobalMemoryStatus(WindowsProcess& proc);

    /**
     * @brief Hook for lstrcatA.
     * @param proc The WindowsProcess instance.
     */
    void LstrcatA(WindowsProcess& proc);

    /**
     * @brief Hook for lstrcmpiA.
     * @param proc The WindowsProcess instance.
     */
    void LstrcmpiA(WindowsProcess& proc);

    /**
     * @brief Hook for lstrcpynA.
     * @param proc The WindowsProcess instance.
     */
    void LstrcpynA(WindowsProcess& proc);

    /**
     * @brief Hook for SearchPathA.
     * @param proc The WindowsProcess instance.
     */
    void SearchPathA(WindowsProcess& proc);

    /**
     * @brief Hook for SetEnvironmentVariableA.
     * @param proc The WindowsProcess instance.
     */
    void SetEnvironmentVariableA(WindowsProcess& proc);

    /**
     * @brief Hook for SetErrorMode.
     * @param proc The WindowsProcess instance.
     */
    void SetErrorMode(WindowsProcess& proc);

    /**
     * @brief Hook for SetPropA.
     * @param proc The WindowsProcess instance.
     */
    void SetPropA(WindowsProcess& proc);

    /**
     * @brief Hook for SwitchToThread.
     * @param proc The WindowsProcess instance.
     */
    void SwitchToThread(WindowsProcess& proc);

    /**
     * @brief Hook for UpdateProcThreadAttribute.
     * @param proc The WindowsProcess instance.
     */
    void UpdateProcThreadAttribute(WindowsProcess& proc);

    /**
     * @brief Hook for WriteConsoleA.
     * @param proc The WindowsProcess instance.
     */
    void WriteConsoleA(WindowsProcess& proc);
}

#endif
