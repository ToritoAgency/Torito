#ifndef APIHOOKS_NTDLL_HPP
#define APIHOOKS_NTDLL_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Ntdll
 * @brief Hooks for Ntdll APIs.
 */
namespace Ntdll {

/**
 * @brief Hook for NtAlertResumeThread.
 * @param proc The WindowsProcess instance.
 */
void NtAlertResumeThread(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateProcess/NtCreateProcessEx/NtCreateUserProcess/RtlCreateUserProcess.
 * @param proc The WindowsProcess instance.
 */
void NtCreateProcess(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateThread.
 * @param proc The WindowsProcess instance.
 */
void NtCreateThread(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateKey.
 * @param proc The WindowsProcess instance.
 */
void NtCreateKey(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateFile.
 * @param proc The WindowsProcess instance.
 */
void NtCreateFile(WindowsProcess& proc);

/**
 * @brief Hook for NtDelayExecution.
 * @param proc The WindowsProcess instance.
 */
void NtDelayExecution(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenFile.
 * @param proc The WindowsProcess instance.
 */
void NtOpenFile(WindowsProcess& proc);

/**
 * @brief Hook for NtReadFile.
 * @param proc The WindowsProcess instance.
 */
void NtReadFile(WindowsProcess& proc);

/**
 * @brief Hook for NtWriteFile.
 * @param proc The WindowsProcess instance.
 */
void NtWriteFile(WindowsProcess& proc);

/**
 * @brief Hook for NtDeleteFile.
 * @param proc The WindowsProcess instance.
 */
void NtDeleteFile(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryAttributesFile.
 * @param proc The WindowsProcess instance.
 */
void NtQueryAttributesFile(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryFullAttributesFile.
 * @param proc The WindowsProcess instance.
 */
void NtQueryFullAttributesFile(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryInformationFile.
 * @param proc The WindowsProcess instance.
 */
void NtQueryInformationFile(WindowsProcess& proc);

/**
 * @brief Hook for NtSetInformationFile.
 * @param proc The WindowsProcess instance.
 */
void NtSetInformationFile(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryDirectoryFile.
 * @param proc The WindowsProcess instance.
 */
void NtQueryDirectoryFile(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryVolumeInformationFile.
 * @param proc The WindowsProcess instance.
 */
void NtQueryVolumeInformationFile(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateNamedPipeFile.
 * @param proc The WindowsProcess instance.
 */
void NtCreateNamedPipeFile(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateDirectoryObject.
 * @param proc The WindowsProcess instance.
 */
void NtCreateDirectoryObject(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenDirectoryObject.
 * @param proc The WindowsProcess instance.
 */
void NtOpenDirectoryObject(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryDirectoryObject.
 * @param proc The WindowsProcess instance.
 */
void NtQueryDirectoryObject(WindowsProcess& proc);

/**
 * @brief Hook for NtDeleteKey.
 * @param proc The WindowsProcess instance.
 */
void NtDeleteKey(WindowsProcess& proc);

/**
 * @brief Hook for NtDeleteValueKey.
 * @param proc The WindowsProcess instance.
 */
void NtDeleteValueKey(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenKey/NtOpenKeyEx.
 * @param proc The WindowsProcess instance.
 */
void NtOpenKey(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryKey.
 * @param proc The WindowsProcess instance.
 */
void NtQueryKey(WindowsProcess& proc);

/**
 * @brief Hook for NtSetValueKey.
 * @param proc The WindowsProcess instance.
 */
void NtSetValueKey(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenProcess.
 * @param proc The WindowsProcess instance.
 */
void NtOpenProcess(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenProcessToken.
 * @param proc The WindowsProcess instance.
 */
void NtOpenProcessToken(WindowsProcess& proc);

/**
 * @brief Hook for NtAdjustPrivilegesToken/ZwAdjustPrivilegesToken.
 * @param proc The WindowsProcess instance.
 */
void NtAdjustPrivilegesToken(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryInformationToken/ZwQueryInformationToken.
 * @param proc The WindowsProcess instance.
 */
void NtQueryInformationToken(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenThread.
 * @param proc The WindowsProcess instance.
 */
void NtOpenThread(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryPerformanceCounter.
 * @param proc The WindowsProcess instance.
 */
void NtQueryPerformanceCounter(WindowsProcess& proc);

/**
 * @brief Hook for NtQuerySystemEnvironmentValueEx.
 * @param proc The WindowsProcess instance.
 */
void NtQuerySystemEnvironmentValueEx(WindowsProcess& proc);

/**
 * @brief Hook for NtQuerySystemInformation.
 * @param proc The WindowsProcess instance.
 */
void NtQuerySystemInformation(WindowsProcess& proc);

/**
 * @brief Hook for NtQuerySystemTime.
 * @param proc The WindowsProcess instance.
 */
void NtQuerySystemTime(WindowsProcess& proc);

/**
 * @brief Hook for NtResumeProcess.
 * @param proc The WindowsProcess instance.
 */
void NtResumeProcess(WindowsProcess& proc);

/**
 * @brief Hook for NtResumeThread.
 * @param proc The WindowsProcess instance.
 */
void NtResumeThread(WindowsProcess& proc);

/**
 * @brief Hook for NtSetSystemEnvironmentValueEx.
 * @param proc The WindowsProcess instance.
 */
void NtSetSystemEnvironmentValueEx(WindowsProcess& proc);

/**
 * @brief Hook for NtSetSystemPowerState.
 * @param proc The WindowsProcess instance.
 */
void NtSetSystemPowerState(WindowsProcess& proc);

/**
 * @brief Hook for NtSetTimer.
 * @param proc The WindowsProcess instance.
 */
void NtSetTimer(WindowsProcess& proc);

/**
 * @brief Hook for NtSetTimerEx.
 * @param proc The WindowsProcess instance.
 */
void NtSetTimerEx(WindowsProcess& proc);

/**
 * @brief Hook for NtShutdownSystem.
 * @param proc The WindowsProcess instance.
 */
void NtShutdownSystem(WindowsProcess& proc);

/**
 * @brief Hook for NtSuspendProcess.
 * @param proc The WindowsProcess instance.
 */
void NtSuspendProcess(WindowsProcess& proc);

/**
 * @brief Hook for NtSuspendThread.
 * @param proc The WindowsProcess instance.
 */
void NtSuspendThread(WindowsProcess& proc);

/**
 * @brief Hook for NtTerminateProcess.
 * @param proc The WindowsProcess instance.
 */
void NtTerminateProcess(WindowsProcess& proc);

/**
 * @brief Hook for NtTerminateThread.
 * @param proc The WindowsProcess instance.
 */
void NtTerminateThread(WindowsProcess& proc);

/**
 * @brief Hook for NtClose.
 * @param proc The WindowsProcess instance.
 */
void NtClose(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateEvent.
 * @param proc The WindowsProcess instance.
 */
void NtCreateEvent(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenEvent.
 * @param proc The WindowsProcess instance.
 */
void NtOpenEvent(WindowsProcess& proc);

/**
 * @brief Hook for NtDuplicateObject.
 * @param proc The WindowsProcess instance.
 */
void NtDuplicateObject(WindowsProcess& proc);

/**
 * @brief Hook for NtMakePermanentObject.
 * @param proc The WindowsProcess instance.
 */
void NtMakePermanentObject(WindowsProcess& proc);

/**
 * @brief Hook for NtMakeTemporaryObject.
 * @param proc The WindowsProcess instance.
 */
void NtMakeTemporaryObject(WindowsProcess& proc);

/**
 * @brief Hook for NtWaitForSingleObject.
 * @param proc The WindowsProcess instance.
 */
void NtWaitForSingleObject(WindowsProcess& proc);

/**
 * @brief Hook for NtWaitForMultipleObjects.
 * @param proc The WindowsProcess instance.
 */
void NtWaitForMultipleObjects(WindowsProcess& proc);

/**
 * @brief Hook for EtwEventRegister.
 * @param proc The WindowsProcess instance.
 */
void EtwEventRegister(WindowsProcess& proc);

/**
 * @brief Hook for EtwEventSetInformation.
 * @param proc The WindowsProcess instance.
 */
void EtwEventSetInformation(WindowsProcess& proc);

/**
 * @brief Hook for EtwEventUnregister.
 * @param proc The WindowsProcess instance.
 */
void EtwEventUnregister(WindowsProcess& proc);

/**
 * @brief Hook for CveEventWrite.
 * @param proc The WindowsProcess instance.
 */
void CveEventWrite(WindowsProcess& proc);

/**
 * @brief Hook for EventAccessQuery.
 * @param proc The WindowsProcess instance.
 */
void EventAccessQuery(WindowsProcess& proc);

/**
 * @brief Hook for EventAccessControl.
 * @param proc The WindowsProcess instance.
 */
void EventAccessControl(WindowsProcess& proc);

/**
 * @brief Hook for EventAccessRemove.
 * @param proc The WindowsProcess instance.
 */
void EventAccessRemove(WindowsProcess& proc);

/**
 * @brief Hook for NtAllocateVirtualMemory.
 * @param proc The WindowsProcess instance.
 */
void NtAllocateVirtualMemory(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateThreadEx.
 * @param proc The WindowsProcess instance.
 */
void NtCreateThreadEx(WindowsProcess& proc);

/**
 * @brief Hook for NtLoadDriver/ZwLoadDriver — the lowest-level real driver-loading entry point, callable directly by a user-mode process holding SeLoadDriverPrivilege without ever going through the Service Control Manager.
 * @param proc The WindowsProcess instance.
 */
void NtLoadDriver(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateSection.
 * @param proc The WindowsProcess instance.
 */
void NtCreateSection(WindowsProcess& proc);

/**
 * @brief Hook for NtMapViewOfSection.
 * @param proc The WindowsProcess instance.
 */
void NtMapViewOfSection(WindowsProcess& proc);

/**
 * @brief Hook for NtProtectVirtualMemory.
 * @param proc The WindowsProcess instance.
 */
void NtProtectVirtualMemory(WindowsProcess& proc);

/**
 * @brief Hook for NtUnmapViewOfSection.
 * @param proc The WindowsProcess instance.
 */
void NtUnmapViewOfSection(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenSection.
 * @param proc The WindowsProcess instance.
 */
void NtOpenSection(WindowsProcess& proc);

/**
 * @brief Hook for NtQueueApcThreadEx.
 * @param proc The WindowsProcess instance.
 */
void NtQueueApcThreadEx(WindowsProcess& proc);

/**
 * @brief Hook for NtReadVirtualMemory.
 * @param proc The WindowsProcess instance.
 */
void NtReadVirtualMemory(WindowsProcess& proc);

/**
 * @brief Hook for NtWow64ReadVirtualMemory64.
 * @param proc The WindowsProcess instance.
 */
void NtWow64ReadVirtualMemory64(WindowsProcess& proc);

/**
 * @brief Hook for NtWow64WriteVirtualMemory64.
 * @param proc The WindowsProcess instance.
 */
void NtWow64WriteVirtualMemory64(WindowsProcess& proc);

/**
 * @brief Hook for NtWriteVirtualMemory.
 * @param proc The WindowsProcess instance.
 */
void NtWriteVirtualMemory(WindowsProcess& proc);

/**
 * @brief Hook for RtlAcquireSRWLockExclusive.
 * @param proc The WindowsProcess instance.
 */
void RtlAcquireSRWLockExclusive(WindowsProcess& proc);

/**
 * @brief Hook for RtlAddFunctionTable.
 * @param proc The WindowsProcess instance.
 */
void RtlAddFunctionTable(WindowsProcess& proc);

/**
 * @brief Hook for RtlAddGrowableFunctionTable.
 * @param proc The WindowsProcess instance.
 */
void RtlAddGrowableFunctionTable(WindowsProcess& proc);

/**
 * @brief Hook for RtlAllocateHeap.
 * @param proc The WindowsProcess instance.
 */
void RtlAllocateHeap(WindowsProcess& proc);

/**
 * @brief Hook for RtlReAllocateHeap.
 * @param proc The WindowsProcess instance.
 */
void RtlReAllocateHeap(WindowsProcess& proc);

/**
 * @brief Hook for RtlCaptureContext.
 * @param proc The WindowsProcess instance.
 */
void RtlCaptureContext(WindowsProcess& proc);

/**
 * @brief Hook for RtlCreateHeap.
 * @param proc The WindowsProcess instance.
 */
void RtlCreateHeap(WindowsProcess& proc);

/**
 * @brief Hook for RtlCompareMemory.
 * @param proc The WindowsProcess instance.
 */
void RtlCompareMemory(WindowsProcess& proc);

/**
 * @brief Hook for RtlDecodePointer.
 * @param proc The WindowsProcess instance.
 */
void RtlDecodePointer(WindowsProcess& proc);

/**
 * @brief Hook for RtlDecompressBuffer.
 * @param proc The WindowsProcess instance.
 */
void RtlDecompressBuffer(WindowsProcess& proc);

/**
 * @brief Hook for RtlDeleteCriticalSection.
 * @param proc The WindowsProcess instance.
 */
void RtlDeleteCriticalSection(WindowsProcess& proc);

/**
 * @brief Hook for RtlDeleteFunctionTable.
 * @param proc The WindowsProcess instance.
 */
void RtlDeleteFunctionTable(WindowsProcess& proc);

/**
 * @brief Hook for RtlDeleteGrowableFunctionTable.
 * @param proc The WindowsProcess instance.
 */
void RtlDeleteGrowableFunctionTable(WindowsProcess& proc);

/**
 * @brief Hook for RtlDllShutdownInProgress.
 * @param proc The WindowsProcess instance.
 */
void RtlDllShutdownInProgress(WindowsProcess& proc);

/**
 * @brief Hook for RtlEncodePointer.
 * @param proc The WindowsProcess instance.
 */
void RtlEncodePointer(WindowsProcess& proc);

/**
 * @brief Hook for RtlEnterCriticalSection.
 * @param proc The WindowsProcess instance.
 */
void RtlEnterCriticalSection(WindowsProcess& proc);

/**
 * @brief Hook for RtlFlsGetValue2.
 * @param proc The WindowsProcess instance.
 */
void RtlFlsGetValue2(WindowsProcess& proc);

/**
 * @brief Hook for RtlDestroyHeap.
 * @param proc The WindowsProcess instance.
 */
void RtlDestroyHeap(WindowsProcess& proc);

/**
 * @brief Hook for RtlSizeHeap.
 * @param proc The WindowsProcess instance.
 */
void RtlSizeHeap(WindowsProcess& proc);

/**
 * @brief Hook for RtlFreeHeap.
 * @param proc The WindowsProcess instance.
 */
void RtlFreeHeap(WindowsProcess& proc);

/**
 * @brief Hook for RtlGrowFunctionTable.
 * @param proc The WindowsProcess instance.
 */
void RtlGrowFunctionTable(WindowsProcess& proc);

/**
 * @brief Hook for RtlInitializeCriticalSection.
 * @param proc The WindowsProcess instance.
 */
void RtlInitializeCriticalSection(WindowsProcess& proc);

/**
 * @brief Hook for RtlInitializeSListHead.
 * @param proc The WindowsProcess instance.
 */
void RtlInitializeSListHead(WindowsProcess& proc);

/**
 * @brief Hook for RtlInitUnicodeString (kernel-mode ntoskrnl export).
 * @param proc The WindowsProcess instance (the engine DriverEntry is running on).
 */
void RtlInitUnicodeString(WindowsProcess& proc);

/**
 * @brief Hook for RtlInstallFunctionTableCallback.
 * @param proc The WindowsProcess instance.
 */
void RtlInstallFunctionTableCallback(WindowsProcess& proc);

/**
 * @brief Hook for RtlLeaveCriticalSection.
 * @param proc The WindowsProcess instance.
 */
void RtlLeaveCriticalSection(WindowsProcess& proc);

/**
 * @brief Hook for RtlLookupFunctionEntry.
 * @param proc The WindowsProcess instance.
 */
void RtlLookupFunctionEntry(WindowsProcess& proc);

/**
 * @brief Hook for RtlPcToFileHeader.
 * @param proc The WindowsProcess instance.
 */
void RtlPcToFileHeader(WindowsProcess& proc);

/**
 * @brief Hook for RtlQueryPerformanceFrequency.
 * @param proc The WindowsProcess instance.
 */
void RtlQueryPerformanceFrequency(WindowsProcess& proc);

/**
 * @brief Hook for RtlRaiseException.
 * @param proc The WindowsProcess instance.
 */
void RtlRaiseException(WindowsProcess& proc);

/**
 * @brief Hook for RtlReleaseSRWLockExclusive.
 * @param proc The WindowsProcess instance.
 */
void RtlReleaseSRWLockExclusive(WindowsProcess& proc);

/**
 * @brief Hook for RtlRestoreContext.
 * @param proc The WindowsProcess instance.
 */
void RtlRestoreContext(WindowsProcess& proc);

/**
 * @brief Hook for RtlRunOnceInitialize.
 * @param proc The WindowsProcess instance.
 */
void RtlRunOnceInitialize(WindowsProcess& proc);

/**
 * @brief Hook for RtlUnwindEx.
 * @param proc The WindowsProcess instance.
 */
void RtlUnwindEx(WindowsProcess& proc);

/**
 * @brief Hook for RtlUnwind.
 * @param proc The WindowsProcess instance.
 */
void RtlUnwind(WindowsProcess& proc);

/**
 * @brief Hook for RtlVerifyVersionInfo.
 * @param proc The WindowsProcess instance.
 */
void RtlVerifyVersionInfo(WindowsProcess& proc);

/**
 * @brief Hook for RtlVirtualUnwind2.
 * @param proc The WindowsProcess instance.
 */
void RtlVirtualUnwind2(WindowsProcess& proc);

/**
 * @brief Hook for RtlVirtualUnwind.
 * @param proc The WindowsProcess instance.
 */
void RtlVirtualUnwind(WindowsProcess& proc);

/**
 * @brief Hook for RtlWakeAllConditionVariable.
 * @param proc The WindowsProcess instance.
 */
void RtlWakeAllConditionVariable(WindowsProcess& proc);

/**
 * @brief Hook for RtlWow64GetThreadContext.
 * @param proc The WindowsProcess instance.
 */
void RtlWow64GetThreadContext(WindowsProcess& proc);

/**
 * @brief Hook for RtlWow64SetThreadContext.
 * @param proc The WindowsProcess instance.
 */
void RtlWow64SetThreadContext(WindowsProcess& proc);

/**
 * @brief Hook for VerSetConditionMask.
 * @param proc The WindowsProcess instance.
 */
void VerSetConditionMask(WindowsProcess& proc);

/**
 * @brief Hook for VerifyVersionInfoW.
 * @param proc The WindowsProcess instance.
 */
void VerifyVersionInfoW(WindowsProcess& proc);

/**
 * @brief Hook for ZwGetCurrentProcessorNumber.
 * @param proc The WindowsProcess instance.
 */
void ZwGetCurrentProcessorNumber(WindowsProcess& proc);

/**
 * @brief Hook for NtDeviceIoControlFile.
 * @param proc The WindowsProcess instance.
 */
void NtDeviceIoControlFile(WindowsProcess& proc);

/**
 * @brief Hook for RtlGetVersion.
 * @param proc The WindowsProcess instance.
 */
void RtlGetVersion(WindowsProcess& proc);

/**
 * @brief Hook for NtAddAtom.
 * @param proc The WindowsProcess instance.
 */
void NtAddAtom(WindowsProcess& proc);

/**
 * @brief Hook for NtAddAtomEx.
 * @param proc The WindowsProcess instance.
 */
void NtAddAtomEx(WindowsProcess& proc);

/**
 * @brief Hook for NtAllocateVirtualMemoryEx.
 * @param proc The WindowsProcess instance.
 */
void NtAllocateVirtualMemoryEx(WindowsProcess& proc);

/**
 * @brief Hook for NtCommitTransaction.
 * @param proc The WindowsProcess instance.
 */
void NtCommitTransaction(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateMutant.
 * @param proc The WindowsProcess instance.
 */
void NtCreateMutant(WindowsProcess& proc);

/**
 * @brief Hook for NtCreateTransaction.
 * @param proc The WindowsProcess instance.
 */
void NtCreateTransaction(WindowsProcess& proc);

/**
 * @brief Hook for NtDeleteAtom.
 * @param proc The WindowsProcess instance.
 */
void NtDeleteAtom(WindowsProcess& proc);

/**
 * @brief Hook for NtEnumerateKey.
 * @param proc The WindowsProcess instance.
 */
void NtEnumerateKey(WindowsProcess& proc);

/**
 * @brief Hook for NtEnumerateValueKey.
 * @param proc The WindowsProcess instance.
 */
void NtEnumerateValueKey(WindowsProcess& proc);

/**
 * @brief Hook for NtFindAtom.
 * @param proc The WindowsProcess instance.
 */
void NtFindAtom(WindowsProcess& proc);

/**
 * @brief Hook for NtFreeVirtualMemory.
 * @param proc The WindowsProcess instance.
 */
void NtFreeVirtualMemory(WindowsProcess& proc);

/**
 * @brief Hook for NtGetContextThread.
 * @param proc The WindowsProcess instance.
 */
void NtGetContextThread(WindowsProcess& proc);

/**
 * @brief Hook for NtOpenMutant.
 * @param proc The WindowsProcess instance.
 */
void NtOpenMutant(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryInformationAtom.
 * @param proc The WindowsProcess instance.
 */
void NtQueryInformationAtom(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryMultipleValueKey.
 * @param proc The WindowsProcess instance.
 */
void NtQueryMultipleValueKey(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryTimer.
 * @param proc The WindowsProcess instance.
 */
void NtQueryTimer(WindowsProcess& proc);

/**
 * @brief Hook for NtQueryValueKey.
 * @param proc The WindowsProcess instance.
 */
void NtQueryValueKey(WindowsProcess& proc);

/**
 * @brief Hook for NtRaiseException.
 * @param proc The WindowsProcess instance.
 */
void NtRaiseException(WindowsProcess& proc);

/**
 * @brief Hook for NtRaiseHardError.
 * @param proc The WindowsProcess instance.
 */
void NtRaiseHardError(WindowsProcess& proc);

/**
 * @brief Hook for NtReleaseMutant.
 * @param proc The WindowsProcess instance.
 */
void NtReleaseMutant(WindowsProcess& proc);

/**
 * @brief Hook for NtRenameKey.
 * @param proc The WindowsProcess instance.
 */
void NtRenameKey(WindowsProcess& proc);

/**
 * @brief Hook for NtReplaceKey.
 * @param proc The WindowsProcess instance.
 */
void NtReplaceKey(WindowsProcess& proc);

/**
 * @brief Hook for NtRollbackTransaction.
 * @param proc The WindowsProcess instance.
 */
void NtRollbackTransaction(WindowsProcess& proc);

/**
 * @brief Hook for NtSaveKey.
 * @param proc The WindowsProcess instance.
 */
void NtSaveKey(WindowsProcess& proc);

/**
 * @brief Hook for NtSaveKeyEx.
 * @param proc The WindowsProcess instance.
 */
void NtSaveKeyEx(WindowsProcess& proc);

/**
 * @brief Hook for NtSetContextThread.
 * @param proc The WindowsProcess instance.
 */
void NtSetContextThread(WindowsProcess& proc);

/**
 * @brief Hook for NtSetInformationProcess.
 * @param proc The WindowsProcess instance.
 */
void NtSetInformationProcess(WindowsProcess& proc);

/**
 * @brief Hook for NtSetInformationThread.
 * @param proc The WindowsProcess instance.
 */
void NtSetInformationThread(WindowsProcess& proc);

/**
 * @brief Hook for NtTestAlert.
 * @param proc The WindowsProcess instance.
 */
void NtTestAlert(WindowsProcess& proc);

/**
 * @brief Hook for NtYieldExecution.
 * @param proc The WindowsProcess instance.
 */
void NtYieldExecution(WindowsProcess& proc);

/**
 * @brief Hook for RtlAddVectoredExceptionHandler.
 * @param proc The WindowsProcess instance.
 */
void RtlAddVectoredExceptionHandler(WindowsProcess& proc);

/**
 * @brief Hook for RtlCompressBuffer.
 * @param proc The WindowsProcess instance.
 */
void RtlCompressBuffer(WindowsProcess& proc);

/**
 * @brief Hook for RtlCopyMemory.
 * @param proc The WindowsProcess instance.
 */
void RtlCopyMemory(WindowsProcess& proc);

/**
 * @brief Hook for RtlCreateUserThread.
 * @param proc The WindowsProcess instance.
 */
void RtlCreateUserThread(WindowsProcess& proc);

/**
 * @brief Hook for RtlDispatchException.
 * @param proc The WindowsProcess instance.
 */
void RtlDispatchException(WindowsProcess& proc);

/**
 * @brief Hook for RtlDosPathNameToNtPathName_U.
 * @param proc The WindowsProcess instance.
 */
void RtlDosPathNameToNtPathName_U(WindowsProcess& proc);

/**
 * @brief Hook for RtlMoveMemory.
 * @param proc The WindowsProcess instance.
 */
void RtlMoveMemory(WindowsProcess& proc);

/**
 * @brief Hook for RtlRemoveVectoredExceptionHandler.
 * @param proc The WindowsProcess instance.
 */
void RtlRemoveVectoredExceptionHandler(WindowsProcess& proc);

/**
 * @brief Hook for RtlReportSilentProcessExit.
 * @param proc The WindowsProcess instance.
 */
void RtlReportSilentProcessExit(WindowsProcess& proc);

/**
 * @brief Hook for RtlSetCurrentTransaction.
 * @param proc The WindowsProcess instance.
 */
void RtlSetCurrentTransaction(WindowsProcess& proc);

/**
 * @brief Hook for RtlSetProcessIsCritical.
 * @param proc The WindowsProcess instance.
 */
void RtlSetProcessIsCritical(WindowsProcess& proc);

/**
 * @brief Hook for RtlUserThreadStart.
 * @param proc The WindowsProcess instance.
 */
void RtlUserThreadStart(WindowsProcess& proc);

/**
 * @brief Hook for vDbgPrintExWithPrefixInternal.
 * @param proc The WindowsProcess instance.
 */
void VDbgPrintExWithPrefixInternal(WindowsProcess& proc);

/**
 * @brief Hook for memcmp, comparing the two buffers as unsigned bytes.
 * @param proc The WindowsProcess instance.
 */
void Memcmp(WindowsProcess& proc);

/**
 * @brief Hook for ResolveDelayLoadedAPI, loading the module and patching the delay import slot.
 * @param proc The WindowsProcess instance.
 */
void ResolveDelayLoadedAPI(WindowsProcess& proc);

}
}

#endif
