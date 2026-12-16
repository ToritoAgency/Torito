#ifndef APIHOOKS_ADVAPI32_HPP
#define APIHOOKS_ADVAPI32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>

/**
 * @namespace APIHooks::Advapi32
 * @brief Hooks for Advapi32 APIs.
 */
namespace APIHooks::Advapi32 {

    /**
     * @brief Hook for ControlService.
     * @param proc The WindowsProcess instance.
     */
    void ControlService(WindowsProcess& proc);

    /**
     * @brief Hook for CreateProcessWithLogonW.
     * @param proc The WindowsProcess instance.
     */
    void CreateProcessWithLogonW(WindowsProcess& proc);

    /**
     * @brief Hook for CreateProcessWithTokenW.
     * @param proc The WindowsProcess instance.
     */
    void CreateProcessWithTokenW(WindowsProcess& proc);

    /**
     * @brief Hook for GetCurrentHwProfileA.
     * @param proc The WindowsProcess instance.
     */
    void GetCurrentHwProfileA(WindowsProcess& proc);

    /**
     * @brief Hook for GetCurrentHwProfileW.
     * @param proc The WindowsProcess instance.
     */
    void GetCurrentHwProfileW(WindowsProcess& proc);

    /**
     * @brief Hook for InitiateSystemShutdownExW.
     * @param proc The WindowsProcess instance.
     */
    void InitiateSystemShutdownExW(WindowsProcess& proc);

    /**
     * @brief Hook for InitiateSystemShutdownW.
     * @param proc The WindowsProcess instance.
     */
    void InitiateSystemShutdownW(WindowsProcess& proc);

    /**
     * @brief Hook for OpenProcessToken.
     * @param proc The WindowsProcess instance.
     */
    void OpenProcessToken(WindowsProcess& proc);

    /**
     * @brief Hook for SetThreadToken.
     * @param proc The WindowsProcess instance.
     */
    void SetThreadToken(WindowsProcess& proc);

    /**
     * @brief Hook for AdjustTokenPrivileges.
     * @param proc The WindowsProcess instance.
     */
    void AdjustTokenPrivileges(WindowsProcess& proc);

    /**
     * @brief Hook for DuplicateToken.
     * @param proc The WindowsProcess instance.
     */
    void DuplicateToken(WindowsProcess& proc);

    /**
     * @brief Hook for ImpersonateLoggedOnUser.
     * @param proc The WindowsProcess instance.
     */
    void ImpersonateLoggedOnUser(WindowsProcess& proc);

    /**
     * @brief Hook for LookupAccountNameA.
     * @param proc The WindowsProcess instance.
     */
    void LookupAccountNameA(WindowsProcess& proc);

    /**
     * @brief Hook for LookupPrivilegeValueA.
     * @param proc The WindowsProcess instance.
     */
    void LookupPrivilegeValueA(WindowsProcess& proc);

    /**
     * @brief Hook for LookupPrivilegeValueW.
     * @param proc The WindowsProcess instance.
     */
    void LookupPrivilegeValueW(WindowsProcess& proc);

    /**
     * @brief Hook for LsaOpenPolicy.
     * @param proc The WindowsProcess instance.
     */
    void LsaOpenPolicy(WindowsProcess& proc);

    /**
     * @brief Hook for CreateServiceA.
     * @param proc The WindowsProcess instance.
     */
    void CreateServiceA(WindowsProcess& proc);

    /**
     * @brief Hook for CreateServiceW.
     * @param proc The WindowsProcess instance.
     */
    void CreateServiceW(WindowsProcess& proc);

    /**
     * @brief Hook for CryptAcquireContextA.
     * @param proc The WindowsProcess instance.
     */
    void CryptAcquireContextA(WindowsProcess& proc);

    /**
     * @brief Hook for CryptAcquireContextW.
     * @param proc The WindowsProcess instance.
     */
    void CryptAcquireContextW(WindowsProcess& proc);

    /**
     * @brief Hook for CryptDecrypt.
     * @param proc The WindowsProcess instance.
     */
    void CryptDecrypt(WindowsProcess& proc);

    /**
     * @brief Hook for CryptImportKey.
     * @param proc The WindowsProcess instance.
     */
    void CryptImportKey(WindowsProcess& proc);

    /**
     * @brief Hook for CryptCreateHash.
     * @param proc The WindowsProcess instance.
     */
    void CryptCreateHash(WindowsProcess& proc);

    /**
     * @brief Hook for CryptDeriveKey.
     * @param proc The WindowsProcess instance.
     */
    void CryptDeriveKey(WindowsProcess& proc);

    /**
     * @brief Hook for CryptDestroyKey.
     * @param proc The WindowsProcess instance.
     */
    void CryptDestroyKey(WindowsProcess& proc);

    /**
     * @brief Hook for CryptDuplicateKey.
     * @param proc The WindowsProcess instance.
     */
    void CryptDuplicateKey(WindowsProcess& proc);

    /**
     * @brief Hook for CryptEnumProvidersA.
     * @param proc The WindowsProcess instance.
     */
    void CryptEnumProvidersA(WindowsProcess& proc);

    /**
     * @brief Hook for CryptEnumProvidersW.
     * @param proc The WindowsProcess instance.
     */
    void CryptEnumProvidersW(WindowsProcess& proc);

    /**
     * @brief Hook for CryptExportKey.
     * @param proc The WindowsProcess instance.
     */
    void CryptExportKey(WindowsProcess& proc);

    /**
     * @brief Hook for CryptGenKey.
     * @param proc The WindowsProcess instance.
     */
    void CryptGenKey(WindowsProcess& proc);

    /**
     * @brief Hook for CryptProtectMemory.
     * @param proc The WindowsProcess instance.
     */
    void CryptProtectMemory(WindowsProcess& proc);

    /**
     * @brief Hook for CryptSetKeyParam.
     * @param proc The WindowsProcess instance.
     */
    void CryptSetKeyParam(WindowsProcess& proc);

    /**
     * @brief Hook for CryptUnprotectMemory.
     * @param proc The WindowsProcess instance.
     */
    void CryptUnprotectMemory(WindowsProcess& proc);

    /**
     * @brief Hook for QueryUsersOnEncryptedFile.
     * @param proc The WindowsProcess instance.
     */
    void QueryUsersOnEncryptedFile(WindowsProcess& proc);

    /**
     * @brief Hook for DeleteService.
     * @param proc The WindowsProcess instance.
     */
    void DeleteService(WindowsProcess& proc);

    /**
     * @brief Hook for OpenThreadToken.
     * @param proc The WindowsProcess instance.
     */
    void OpenThreadToken(WindowsProcess& proc);

    /**
     * @brief Hook for OpenSCManagerA.
     * @param proc The WindowsProcess instance.
     */
    void OpenSCManagerA(WindowsProcess& proc);

    /**
     * @brief Hook for OpenSCManagerW.
     * @param proc The WindowsProcess instance.
     */
    void OpenSCManagerW(WindowsProcess& proc);

    /**
     * @brief Hook for OpenServiceA.
     * @param proc The WindowsProcess instance.
     */
    void OpenServiceA(WindowsProcess& proc);

    /**
     * @brief Hook for OpenServiceW.
     * @param proc The WindowsProcess instance.
     */
    void OpenServiceW(WindowsProcess& proc);

    /**
     * @brief Hook for QueryServiceStatus.
     * @param proc The WindowsProcess instance.
     */
    void QueryServiceStatus(WindowsProcess& proc);

    /**
     * @brief Hook for QueryServiceStatusEx.
     * @param proc The WindowsProcess instance.
     */
    void QueryServiceStatusEx(WindowsProcess& proc);

    /**
     * @brief Hook for RegCreateKeyExA.
     * @param proc The WindowsProcess instance.
     */
    void RegCreateKeyExA(WindowsProcess& proc);

    /**
     * @brief Hook for RegCreateKeyExW.
     * @param proc The WindowsProcess instance.
     */
    void RegCreateKeyExW(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteKeyW.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteKeyW(WindowsProcess& proc);

    /**
     * @brief Hook for RegOpenKeyExA.
     * @param proc The WindowsProcess instance.
     */
    void RegOpenKeyExA(WindowsProcess& proc);

    /**
     * @brief Hook for RegOpenKeyExW.
     * @param proc The WindowsProcess instance.
     */
    void RegOpenKeyExW(WindowsProcess& proc);

    /**
     * @brief Hook for RegQueryValueExA.
     * @param proc The WindowsProcess instance.
     */
    void RegQueryValueExA(WindowsProcess& proc);

    /**
     * @brief Hook for RegQueryValueExW.
     * @param proc The WindowsProcess instance.
     */
    void RegQueryValueExW(WindowsProcess& proc);

    /**
     * @brief Hook for RegSetValueExA.
     * @param proc The WindowsProcess instance.
     */
    void RegSetValueExA(WindowsProcess& proc);

    /**
     * @brief Hook for RegSetValueExW.
     * @param proc The WindowsProcess instance.
     */
    void RegSetValueExW(WindowsProcess& proc);

    /**
     * @brief Hook for RegCloseKey.
     * @param proc The WindowsProcess instance.
     */
    void RegCloseKey(WindowsProcess& proc);

    /**
     * @brief Hook for RegConnectRegistryA.
     * @param proc The WindowsProcess instance.
     */
    void RegConnectRegistryA(WindowsProcess& proc);

    /**
     * @brief Hook for RegCopyTreeA.
     * @param proc The WindowsProcess instance.
     */
    void RegCopyTreeA(WindowsProcess& proc);

    /**
     * @brief Hook for RegCreateKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegCreateKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegCreateKeyTransactedA.
     * @param proc The WindowsProcess instance.
     */
    void RegCreateKeyTransactedA(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteKeyExA.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteKeyExA(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteKeyExW.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteKeyExW(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteKeyTransactedA.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteKeyTransactedA(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteKeyValueA.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteKeyValueA(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteTreeA.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteTreeA(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteValueA.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteValueA(WindowsProcess& proc);

    /**
     * @brief Hook for RegDeleteValueW.
     * @param proc The WindowsProcess instance.
     */
    void RegDeleteValueW(WindowsProcess& proc);

    /**
     * @brief Hook for RegEnumKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegEnumKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegEnumKeyW.
     * @param proc The WindowsProcess instance.
     */
    void RegEnumKeyW(WindowsProcess& proc);

    /**
     * @brief Hook for RegEnumKeyExA.
     * @param proc The WindowsProcess instance.
     */
    void RegEnumKeyExA(WindowsProcess& proc);

    /**
     * @brief Hook for RegEnumKeyExW.
     * @param proc The WindowsProcess instance.
     */
    void RegEnumKeyExW(WindowsProcess& proc);

    /**
     * @brief Hook for RegEnumValueA.
     * @param proc The WindowsProcess instance.
     */
    void RegEnumValueA(WindowsProcess& proc);

    /**
     * @brief Hook for RegEnumValueW.
     * @param proc The WindowsProcess instance.
     */
    void RegEnumValueW(WindowsProcess& proc);

    /**
     * @brief Hook for RegFlushKey.
     * @param proc The WindowsProcess instance.
     */
    void RegFlushKey(WindowsProcess& proc);

    /**
     * @brief Hook for RegGetKeySecurity.
     * @param proc The WindowsProcess instance.
     */
    void RegGetKeySecurity(WindowsProcess& proc);

    /**
     * @brief Hook for RegGetValueA.
     * @param proc The WindowsProcess instance.
     */
    void RegGetValueA(WindowsProcess& proc);

    /**
     * @brief Hook for RegLoadKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegLoadKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegLoadMUIStringA.
     * @param proc The WindowsProcess instance.
     */
    void RegLoadMUIStringA(WindowsProcess& proc);

    /**
     * @brief Hook for RegNotifyChangeKeyValue.
     * @param proc The WindowsProcess instance.
     */
    void RegNotifyChangeKeyValue(WindowsProcess& proc);

    /**
     * @brief Hook for RegOpenCurrentUser.
     * @param proc The WindowsProcess instance.
     */
    void RegOpenCurrentUser(WindowsProcess& proc);

    /**
     * @brief Hook for RegOpenKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegOpenKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegOpenKeyTransactedA.
     * @param proc The WindowsProcess instance.
     */
    void RegOpenKeyTransactedA(WindowsProcess& proc);

    /**
     * @brief Hook for RegOpenUserClassesRoot.
     * @param proc The WindowsProcess instance.
     */
    void RegOpenUserClassesRoot(WindowsProcess& proc);

    /**
     * @brief Hook for RegOverridePredefKey.
     * @param proc The WindowsProcess instance.
     */
    void RegOverridePredefKey(WindowsProcess& proc);

    /**
     * @brief Hook for RegQueryInfoKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegQueryInfoKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegQueryInfoKeyW.
     * @param proc The WindowsProcess instance.
     */
    void RegQueryInfoKeyW(WindowsProcess& proc);

    /**
     * @brief Hook for RegQueryMultipleValuesA.
     * @param proc The WindowsProcess instance.
     */
    void RegQueryMultipleValuesA(WindowsProcess& proc);

    /**
     * @brief Hook for RegReplaceKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegReplaceKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegRestoreKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegRestoreKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegSaveKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegSaveKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegSaveKeyExA.
     * @param proc The WindowsProcess instance.
     */
    void RegSaveKeyExA(WindowsProcess& proc);

    /**
     * @brief Hook for RegSetKeySecurity.
     * @param proc The WindowsProcess instance.
     */
    void RegSetKeySecurity(WindowsProcess& proc);

    /**
     * @brief Hook for RegSetKeyValueA.
     * @param proc The WindowsProcess instance.
     */
    void RegSetKeyValueA(WindowsProcess& proc);

    /**
     * @brief Hook for RegUnLoadKeyA.
     * @param proc The WindowsProcess instance.
     */
    void RegUnLoadKeyA(WindowsProcess& proc);

    /**
     * @brief Hook for RegisterHotKey.
     * @param proc The WindowsProcess instance.
     */
    void RegisterHotKey(WindowsProcess& proc);

    /**
     * @brief Hook for RegisterRawInputDevices.
     * @param proc The WindowsProcess instance.
     */
    void RegisterRawInputDevices(WindowsProcess& proc);

    /**
     * @brief Hook for RegisterEventSourceW.
     * @param proc The WindowsProcess instance.
     */
    void RegisterEventSourceW(WindowsProcess& proc);

    /**
     * @brief Hook for ReportEventW.
     * @param proc The WindowsProcess instance.
     */
    void ReportEventW(WindowsProcess& proc);

    /**
     * @brief Hook for DeregisterEventSource.
     * @param proc The WindowsProcess instance.
     */
    void DeregisterEventSource(WindowsProcess& proc);

    /**
     * @brief Hook for StartServiceA.
     * @param proc The WindowsProcess instance.
     */
    void StartServiceA(WindowsProcess& proc);

    /**
     * @brief Hook for StartServiceW.
     * @param proc The WindowsProcess instance.
     */
    void StartServiceW(WindowsProcess& proc);

    /**
     * @brief Hook for ControlServiceExA.
     * @param proc The WindowsProcess instance.
     */
    void ControlServiceExA(WindowsProcess& proc);

    /**
     * @brief Hook for InitiateShutdownW.
     * @param proc The WindowsProcess instance.
     */
    void InitiateShutdownW(WindowsProcess& proc);

    /**
     * @brief Hook for StartServiceCtrlDispatcherA.
     * @param proc The WindowsProcess instance.
     */
    void StartServiceCtrlDispatcherA(WindowsProcess& proc);

    /**
     * @brief Hook for GetUserNameA.
     * @param proc The WindowsProcess instance.
     */
    void GetUserNameA(WindowsProcess& proc);

    /**
     * @brief Hook for GetUserNameW.
     * @param proc The WindowsProcess instance.
     */
    void GetUserNameW(WindowsProcess& proc);

    /**
     * @brief Hook for EnableTrace.
     * @param proc The WindowsProcess instance.
     */
    void EnableTrace(WindowsProcess& proc);

    /**
     * @brief Hook for EnableTraceEx.
     * @param proc The WindowsProcess instance.
     */
    void EnableTraceEx(WindowsProcess& proc);

    /**
     * @brief Hook for QueryTraceA.
     * @param proc The WindowsProcess instance.
     */
    void QueryTraceA(WindowsProcess& proc);

    /**
     * @brief Hook for QueryTraceW.
     * @param proc The WindowsProcess instance.
     */
    void QueryTraceW(WindowsProcess& proc);

    /**
     * @brief Hook for SaferIdentifyLevel.
     * @param proc The WindowsProcess instance.
     */
    void SaferIdentifyLevel(WindowsProcess& proc);

    /**
     * @brief Hook for UpdateTraceA.
     * @param proc The WindowsProcess instance.
     */
    void UpdateTraceA(WindowsProcess& proc);

    /**
     * @brief Hook for UpdateTraceW.
     * @param proc The WindowsProcess instance.
     */
    void UpdateTraceW(WindowsProcess& proc);
}

#endif
