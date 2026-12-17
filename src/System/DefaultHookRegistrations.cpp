#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Kernel/WindowsKernel.hpp>
#include <torito/Hooks/KernelHooks.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Hooks/InstructionHooks.hpp>
#include <torito/Hooks/InterruptHooks.hpp>

/**
 * @namespace
 * @brief Contains helpers that register default system and kernel hooks.
 */
namespace {

	/**
	 * @brief Registers the default instruction and interrupt hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultInstructionHooks(WindowsSystem& sys) {
		sys.RegisterSystemInsnHook(UC_X86_INS_CPUID, InstructionHooks::Cpuid);
		sys.RegisterSystemInsnHook(UC_X86_INS_RDTSC, InstructionHooks::Rdtsc);
		sys.RegisterSystemInsnHook(UC_X86_INS_RDTSCP, InstructionHooks::Rdtscp);
		sys.RegisterSystemInsnHook(UC_X86_INS_SYSCALL, InstructionHooks::Syscall);

		sys.RegisterSystemIntrHook(0x03, InterruptHooks::Int3);
		sys.RegisterSystemIntrHook(0x2e, InterruptHooks::Int2E);
	}

	/**
	 * @brief Registers the default Advapi32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultAdvapi32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("advapi32!AdjustTokenPrivileges", APIHooks::Advapi32::AdjustTokenPrivileges);
		sys.RegisterSystemCodeHook("advapi32!CloseServiceHandle", APIHooks::Kernel32::CloseHandle);
		sys.RegisterSystemCodeHook("advapi32!ControlService", APIHooks::Advapi32::ControlService);
		sys.RegisterSystemCodeHook("advapi32!ControlServiceExA", APIHooks::Advapi32::ControlServiceExA);
		sys.RegisterSystemCodeHook("advapi32!CreateProcessWithLogonW", APIHooks::Advapi32::CreateProcessWithLogonW);
		sys.RegisterSystemCodeHook("advapi32!CreateProcessWithTokenW", APIHooks::Advapi32::CreateProcessWithTokenW);
		sys.RegisterSystemCodeHook("advapi32!CreateServiceA", APIHooks::Advapi32::CreateServiceA);
		sys.RegisterSystemCodeHook("advapi32!CreateServiceW", APIHooks::Advapi32::CreateServiceW);
		sys.RegisterSystemCodeHook("advapi32!CryptAcquireContextA", APIHooks::Advapi32::CryptAcquireContextA);
		sys.RegisterSystemCodeHook("advapi32!CryptAcquireContextW", APIHooks::Advapi32::CryptAcquireContextW);
		sys.RegisterSystemCodeHook("advapi32!CryptCreateHash", APIHooks::Advapi32::CryptCreateHash);
		sys.RegisterSystemCodeHook("advapi32!CryptDecrypt", APIHooks::Advapi32::CryptDecrypt);
		sys.RegisterSystemCodeHook("advapi32!CryptDeriveKey", APIHooks::Advapi32::CryptDeriveKey);
		sys.RegisterSystemCodeHook("advapi32!CryptDestroyKey", APIHooks::Advapi32::CryptDestroyKey);
		sys.RegisterSystemCodeHook("advapi32!CryptDuplicateKey", APIHooks::Advapi32::CryptDuplicateKey);
		sys.RegisterSystemCodeHook("advapi32!CryptEnumProvidersA", APIHooks::Advapi32::CryptEnumProvidersA);
		sys.RegisterSystemCodeHook("advapi32!CryptEnumProvidersW", APIHooks::Advapi32::CryptEnumProvidersW);
		sys.RegisterSystemCodeHook("advapi32!CryptExportKey", APIHooks::Advapi32::CryptExportKey);
		sys.RegisterSystemCodeHook("advapi32!CryptGenKey", APIHooks::Advapi32::CryptGenKey);
		sys.RegisterSystemCodeHook("advapi32!CryptImportKey", APIHooks::Advapi32::CryptImportKey);
		sys.RegisterSystemCodeHook("advapi32!CryptProtectMemory", APIHooks::Advapi32::CryptProtectMemory);
		sys.RegisterSystemCodeHook("advapi32!CryptSetKeyParam", APIHooks::Advapi32::CryptSetKeyParam);
		sys.RegisterSystemCodeHook("advapi32!CryptUnprotectMemory", APIHooks::Advapi32::CryptUnprotectMemory);
		sys.RegisterSystemCodeHook("advapi32!CveEventWrite", APIHooks::Ntdll::CveEventWrite);
		sys.RegisterSystemCodeHook("advapi32!DeleteService", APIHooks::Advapi32::DeleteService);
		sys.RegisterSystemCodeHook("advapi32!DeregisterEventSource", APIHooks::Advapi32::DeregisterEventSource);
		sys.RegisterSystemCodeHook("advapi32!DuplicateToken", APIHooks::Advapi32::DuplicateToken);
		sys.RegisterSystemCodeHook("advapi32!EnableTrace", APIHooks::Advapi32::EnableTrace);
		sys.RegisterSystemCodeHook("advapi32!EnableTraceEx", APIHooks::Advapi32::EnableTraceEx);
		sys.RegisterSystemCodeHook("advapi32!EtwEventRegister", APIHooks::Ntdll::EtwEventRegister);
		sys.RegisterSystemCodeHook("advapi32!EtwEventSetInformation", APIHooks::Ntdll::EtwEventSetInformation);
		sys.RegisterSystemCodeHook("advapi32!EtwEventUnregister", APIHooks::Ntdll::EtwEventUnregister);
		sys.RegisterSystemCodeHook("advapi32!EventAccessQuery", APIHooks::Ntdll::EventAccessQuery);
		sys.RegisterSystemCodeHook("advapi32!EventRegister", APIHooks::Ntdll::EtwEventRegister);
		sys.RegisterSystemCodeHook("advapi32!EventSetInformation", APIHooks::Ntdll::EtwEventSetInformation);
		sys.RegisterSystemCodeHook("advapi32!EventUnregister", APIHooks::Ntdll::EtwEventUnregister);
		sys.RegisterSystemCodeHook("advapi32!GetCurrentHwProfileA", APIHooks::Advapi32::GetCurrentHwProfileA);
		sys.RegisterSystemCodeHook("advapi32!GetCurrentHwProfileW", APIHooks::Advapi32::GetCurrentHwProfileW);
		sys.RegisterSystemCodeHook("advapi32!GetUserNameA", APIHooks::Advapi32::GetUserNameA);
		sys.RegisterSystemCodeHook("advapi32!GetUserNameW", APIHooks::Advapi32::GetUserNameW);
		sys.RegisterSystemCodeHook("advapi32!ImpersonateLoggedOnUser", APIHooks::Advapi32::ImpersonateLoggedOnUser);
		sys.RegisterSystemCodeHook("advapi32!InitiateShutdownW", APIHooks::Advapi32::InitiateShutdownW);
		sys.RegisterSystemCodeHook("advapi32!InitiateSystemShutdownExW", APIHooks::Advapi32::InitiateSystemShutdownExW);
		sys.RegisterSystemCodeHook("advapi32!InitiateSystemShutdownW", APIHooks::Advapi32::InitiateSystemShutdownW);
		sys.RegisterSystemCodeHook("advapi32!LookupAccountNameA", APIHooks::Advapi32::LookupAccountNameA);
		sys.RegisterSystemCodeHook("advapi32!LookupPrivilegeValueA", APIHooks::Advapi32::LookupPrivilegeValueA);
		sys.RegisterSystemCodeHook("advapi32!LookupPrivilegeValueW", APIHooks::Advapi32::LookupPrivilegeValueW);
		sys.RegisterSystemCodeHook("advapi32!LsaOpenPolicy", APIHooks::Advapi32::LsaOpenPolicy);
		sys.RegisterSystemCodeHook("advapi32!OpenProcessToken", APIHooks::Advapi32::OpenProcessToken);
		sys.RegisterSystemCodeHook("advapi32!OpenSCManagerA", APIHooks::Advapi32::OpenSCManagerA);
		sys.RegisterSystemCodeHook("advapi32!OpenSCManagerW", APIHooks::Advapi32::OpenSCManagerW);
		sys.RegisterSystemCodeHook("advapi32!OpenServiceA", APIHooks::Advapi32::OpenServiceA);
		sys.RegisterSystemCodeHook("advapi32!OpenServiceW", APIHooks::Advapi32::OpenServiceW);
		sys.RegisterSystemCodeHook("advapi32!OpenThreadToken", APIHooks::Advapi32::OpenThreadToken);
		sys.RegisterSystemCodeHook("advapi32!QueryServiceStatus", APIHooks::Advapi32::QueryServiceStatus);
		sys.RegisterSystemCodeHook("advapi32!QueryServiceStatusEx", APIHooks::Advapi32::QueryServiceStatusEx);
		sys.RegisterSystemCodeHook("advapi32!QueryTraceA", APIHooks::Advapi32::QueryTraceA);
		sys.RegisterSystemCodeHook("advapi32!QueryTraceW", APIHooks::Advapi32::QueryTraceW);
		sys.RegisterSystemCodeHook("advapi32!QueryUsersOnEncryptedFile", APIHooks::Advapi32::QueryUsersOnEncryptedFile);
		sys.RegisterSystemCodeHook("advapi32!RegCloseKey", APIHooks::Advapi32::RegCloseKey);
		sys.RegisterSystemCodeHook("advapi32!RegConnectRegistryA", APIHooks::Advapi32::RegConnectRegistryA);
		sys.RegisterSystemCodeHook("advapi32!RegCopyTreeA", APIHooks::Advapi32::RegCopyTreeA);
		sys.RegisterSystemCodeHook("advapi32!RegCreateKeyA", APIHooks::Advapi32::RegCreateKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegCreateKeyExA", APIHooks::Advapi32::RegCreateKeyExA);
		sys.RegisterSystemCodeHook("advapi32!RegCreateKeyExW", APIHooks::Advapi32::RegCreateKeyExW);
		sys.RegisterSystemCodeHook("advapi32!RegCreateKeyTransactedA", APIHooks::Advapi32::RegCreateKeyTransactedA);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteKeyA", APIHooks::Advapi32::RegDeleteKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteKeyExA", APIHooks::Advapi32::RegDeleteKeyExA);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteKeyExW", APIHooks::Advapi32::RegDeleteKeyExW);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteKeyTransactedA", APIHooks::Advapi32::RegDeleteKeyTransactedA);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteKeyValueA", APIHooks::Advapi32::RegDeleteKeyValueA);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteKeyW", APIHooks::Advapi32::RegDeleteKeyW);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteTreeA", APIHooks::Advapi32::RegDeleteTreeA);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteValueA", APIHooks::Advapi32::RegDeleteValueA);
		sys.RegisterSystemCodeHook("advapi32!RegDeleteValueW", APIHooks::Advapi32::RegDeleteValueW);
		sys.RegisterSystemCodeHook("advapi32!RegEnumKeyA", APIHooks::Advapi32::RegEnumKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegEnumKeyExA", APIHooks::Advapi32::RegEnumKeyExA);
		sys.RegisterSystemCodeHook("advapi32!RegEnumKeyExW", APIHooks::Advapi32::RegEnumKeyExW);
		sys.RegisterSystemCodeHook("advapi32!RegEnumKeyW", APIHooks::Advapi32::RegEnumKeyW);
		sys.RegisterSystemCodeHook("advapi32!RegEnumValueA", APIHooks::Advapi32::RegEnumValueA);
		sys.RegisterSystemCodeHook("advapi32!RegEnumValueW", APIHooks::Advapi32::RegEnumValueW);
		sys.RegisterSystemCodeHook("advapi32!RegFlushKey", APIHooks::Advapi32::RegFlushKey);
		sys.RegisterSystemCodeHook("advapi32!RegGetKeySecurity", APIHooks::Advapi32::RegGetKeySecurity);
		sys.RegisterSystemCodeHook("advapi32!RegGetValueA", APIHooks::Advapi32::RegGetValueA);
		sys.RegisterSystemCodeHook("advapi32!RegisterEventSourceW", APIHooks::Advapi32::RegisterEventSourceW);
		sys.RegisterSystemCodeHook("advapi32!RegisterHotKey", APIHooks::Advapi32::RegisterHotKey);
		sys.RegisterSystemCodeHook("advapi32!RegisterRawInputDevices", APIHooks::Advapi32::RegisterRawInputDevices);
		sys.RegisterSystemCodeHook("advapi32!RegLoadKeyA", APIHooks::Advapi32::RegLoadKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegLoadMUIStringA", APIHooks::Advapi32::RegLoadMUIStringA);
		sys.RegisterSystemCodeHook("advapi32!RegNotifyChangeKeyValue", APIHooks::Advapi32::RegNotifyChangeKeyValue);
		sys.RegisterSystemCodeHook("advapi32!RegOpenCurrentUser", APIHooks::Advapi32::RegOpenCurrentUser);
		sys.RegisterSystemCodeHook("advapi32!RegOpenKeyA", APIHooks::Advapi32::RegOpenKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegOpenKeyExA", APIHooks::Advapi32::RegOpenKeyExA);
		sys.RegisterSystemCodeHook("advapi32!RegOpenKeyExW", APIHooks::Advapi32::RegOpenKeyExW);
		sys.RegisterSystemCodeHook("advapi32!RegOpenKeyTransactedA", APIHooks::Advapi32::RegOpenKeyTransactedA);
		sys.RegisterSystemCodeHook("advapi32!RegOpenUserClassesRoot", APIHooks::Advapi32::RegOpenUserClassesRoot);
		sys.RegisterSystemCodeHook("advapi32!RegOverridePredefKey", APIHooks::Advapi32::RegOverridePredefKey);
		sys.RegisterSystemCodeHook("advapi32!RegQueryInfoKeyA", APIHooks::Advapi32::RegQueryInfoKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegQueryInfoKeyW", APIHooks::Advapi32::RegQueryInfoKeyW);
		sys.RegisterSystemCodeHook("advapi32!RegQueryMultipleValuesA", APIHooks::Advapi32::RegQueryMultipleValuesA);
		sys.RegisterSystemCodeHook("advapi32!RegQueryValueExA", APIHooks::Advapi32::RegQueryValueExA);
		sys.RegisterSystemCodeHook("advapi32!RegQueryValueExW", APIHooks::Advapi32::RegQueryValueExW);
		sys.RegisterSystemCodeHook("advapi32!RegReplaceKeyA", APIHooks::Advapi32::RegReplaceKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegRestoreKeyA", APIHooks::Advapi32::RegRestoreKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegSaveKeyA", APIHooks::Advapi32::RegSaveKeyA);
		sys.RegisterSystemCodeHook("advapi32!RegSaveKeyExA", APIHooks::Advapi32::RegSaveKeyExA);
		sys.RegisterSystemCodeHook("advapi32!RegSetKeySecurity", APIHooks::Advapi32::RegSetKeySecurity);
		sys.RegisterSystemCodeHook("advapi32!RegSetKeyValueA", APIHooks::Advapi32::RegSetKeyValueA);
		sys.RegisterSystemCodeHook("advapi32!RegSetValueExA", APIHooks::Advapi32::RegSetValueExA);
		sys.RegisterSystemCodeHook("advapi32!RegSetValueExW", APIHooks::Advapi32::RegSetValueExW);
		sys.RegisterSystemCodeHook("advapi32!RegUnLoadKeyA", APIHooks::Advapi32::RegUnLoadKeyA);
		sys.RegisterSystemCodeHook("advapi32!ReportEventW", APIHooks::Advapi32::ReportEventW);
		sys.RegisterSystemCodeHook("advapi32!SaferIdentifyLevel", APIHooks::Advapi32::SaferIdentifyLevel);
		sys.RegisterSystemCodeHook("advapi32!SetThreadToken", APIHooks::Advapi32::SetThreadToken);
		sys.RegisterSystemCodeHook("advapi32!StartServiceA", APIHooks::Advapi32::StartServiceA);
		sys.RegisterSystemCodeHook("advapi32!StartServiceCtrlDispatcherA", APIHooks::Advapi32::StartServiceCtrlDispatcherA);
		sys.RegisterSystemCodeHook("advapi32!StartServiceW", APIHooks::Advapi32::StartServiceW);
		sys.RegisterSystemCodeHook("advapi32!UpdateTraceA", APIHooks::Advapi32::UpdateTraceA);
		sys.RegisterSystemCodeHook("advapi32!UpdateTraceW", APIHooks::Advapi32::UpdateTraceW);
	}

	/**
	 * @brief Leaves the default Amsi hook set empty.
	 * @param sys The WindowsSystem instance, currently unused.
	 */
	void RegisterDefaultAmsiHooks(WindowsSystem& sys) {
	}

	/**
	 * @brief Registers the default BCrypt hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultBcryptHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("bcrypt!BCryptCreateHash", APIHooks::Bcrypt::BCryptCreateHash);
		sys.RegisterSystemCodeHook("bcrypt!BCryptImportKey", APIHooks::Bcrypt::BCryptImportKey);
		sys.RegisterSystemCodeHook("bcrypt!BCryptImportKeyPair", APIHooks::Bcrypt::BCryptImportKeyPair);
		sys.RegisterSystemCodeHook("bcrypt!BCryptOpenAlgorithmProvider", APIHooks::Bcrypt::BCryptOpenAlgorithmProvider);
	}

	/**
	 * @brief Registers the default Combase hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultCombaseHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("combase!CLSIDFromProgID", APIHooks::Ole32::ClsidFromProgID);
		sys.RegisterSystemCodeHook("combase!CLSIDFromProgIDEx", APIHooks::Ole32::ClsidFromProgIDEx);
		sys.RegisterSystemCodeHook("combase!CoCreateInstance", APIHooks::Combase::CoCreateInstance);
		sys.RegisterSystemCodeHook("combase!CoCreateInstanceEx", APIHooks::Combase::CoCreateInstanceEx);
		sys.RegisterSystemCodeHook("combase!CoGetClassObject", APIHooks::Combase::CoGetClassObject);
		sys.RegisterSystemCodeHook("combase!CoGetObject", APIHooks::Combase::CoGetObject);
		sys.RegisterSystemCodeHook("combase!RoInitialize", APIHooks::Combase::RoInitialize);
		sys.RegisterSystemCodeHook("combase!RoUninitialize", APIHooks::Combase::RoUninitialize);
	}

	/**
	 * @brief Registers the default Crypt32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultCrypt32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("crypt32!CryptImportPublicKeyInfo", APIHooks::Crypt32::CryptImportPublicKeyInfo);
	}

	/**
	 * @brief Registers the default Cryptbase hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultCryptbaseHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("cryptbase!SystemFunction036", APIHooks::Cryptbase::SystemFunction036);
	}

	/**
	 * @brief Registers the default Cryptnet hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultCryptnetHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("cryptnet!CryptRetrieveObjectByUrlW", APIHooks::Cryptnet::CryptRetrieveObjectByUrlW);
	}

	/**
	 * @brief Registers the default Gdi32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultGdi32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("gdi32!BitBlt", APIHooks::Gdi32::BitBlt);
		sys.RegisterSystemCodeHook("gdi32!StretchBlt", APIHooks::Gdi32::StretchBlt);
	}

	/**
	 * @brief Registers the default Imagehlp hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultImagehlpHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("imagehlp!MapFileAndCheckSumA", APIHooks::Imagehlp::MapFileAndCheckSumA);
	}

	/**
	 * @brief Registers the default Jscript9 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultJscript9Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("jscript9!JsParseScript", APIHooks::Jscript9::JsParseScript);
		sys.RegisterSystemCodeHook("jscript9!JsRunScript", APIHooks::Jscript9::JsRunScript);
	}

	/**
	 * @brief Registers the default Kernel32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultKernel32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("kernel32!AddVectoredContinueHandler", APIHooks::Kernel32::AddVectoredContinueHandler);
		sys.RegisterSystemCodeHook("kernel32!AddVectoredExceptionHandler", APIHooks::Kernel32::AddVectoredExceptionHandler);
		sys.RegisterSystemCodeHook("kernel32!AppPolicyGetProcessTerminationMethod", APIHooks::Kernel32::AppPolicyGetProcessTerminationMethod);
		sys.RegisterSystemCodeHook("kernel32!AppPolicyGetShowDeveloperDiagnostic", APIHooks::Kernel32::AppPolicyGetShowDeveloperDiagnostic);
		sys.RegisterSystemCodeHook("kernel32!AppPolicyGetThreadInitializationType", APIHooks::Kernel32::AppPolicyGetThreadInitializationType);
		sys.RegisterSystemCodeHook("kernel32!AppPolicyGetWindowingModel", APIHooks::Kernel32::AppPolicyGetWindowingModel);
		sys.RegisterSystemCodeHook("kernel32!CheckRemoteDebuggerPresent", APIHooks::Kernel32::CheckRemoteDebuggerPresent);
		sys.RegisterSystemCodeHook("kernel32!CloseHandle", APIHooks::Kernel32::CloseHandle);
		sys.RegisterSystemCodeHook("kernel32!ConnectNamedPipe", APIHooks::Kernel32::ConnectNamedPipe);
		sys.RegisterSystemCodeHook("kernel32!CopyFile2", APIHooks::Kernel32::CopyFile2);
		sys.RegisterSystemCodeHook("kernel32!CopyFileA", APIHooks::Kernel32::CopyFileA);
		sys.RegisterSystemCodeHook("kernel32!CopyFileExA", APIHooks::Kernel32::CopyFileExA);
		sys.RegisterSystemCodeHook("kernel32!CopyFileExW", APIHooks::Kernel32::CopyFileExW);
		sys.RegisterSystemCodeHook("kernel32!CopyFileW", APIHooks::Kernel32::CopyFileW);
		sys.RegisterSystemCodeHook("kernel32!CreateDirectoryA", APIHooks::Kernel32::CreateDirectoryA);
		sys.RegisterSystemCodeHook("kernel32!CreateDirectoryExW", APIHooks::Kernel32::CreateDirectoryExW);
		sys.RegisterSystemCodeHook("kernel32!CreateDirectoryW", APIHooks::Kernel32::CreateDirectoryW);
		sys.RegisterSystemCodeHook("kernel32!CreateEventA", APIHooks::Kernel32::CreateEventA);
		sys.RegisterSystemCodeHook("kernel32!CreateEventW", APIHooks::Kernel32::CreateEventW);
		sys.RegisterSystemCodeHook("kernel32!CreateFile2", APIHooks::Kernel32::CreateFile2);
		sys.RegisterSystemCodeHook("kernel32!CreateFileA", APIHooks::Kernel32::CreateFileA);
		sys.RegisterSystemCodeHook("kernel32!CreateFileMappingA", APIHooks::Kernel32::CreateFileMappingA);
		sys.RegisterSystemCodeHook("kernel32!CreateFileMappingW", APIHooks::Kernel32::CreateFileMappingW);
		sys.RegisterSystemCodeHook("kernel32!CreateFileTransactedA", APIHooks::Kernel32::CreateFileTransactedA);
		sys.RegisterSystemCodeHook("kernel32!CreateFileTransactedW", APIHooks::Kernel32::CreateFileTransactedW);
		sys.RegisterSystemCodeHook("kernel32!CreateFileW", APIHooks::Kernel32::CreateFileW);
		sys.RegisterSystemCodeHook("kernel32!CreateMemoryResourceNotification", APIHooks::Kernel32::CreateMemoryResourceNotification);
		sys.RegisterSystemCodeHook("kernel32!CreateMutexA", APIHooks::Kernel32::CreateMutexA);
		sys.RegisterSystemCodeHook("kernel32!CreateMutexExA", APIHooks::Kernel32::CreateMutexExA);
		sys.RegisterSystemCodeHook("kernel32!CreateMutexW", APIHooks::Kernel32::CreateMutexW);
		sys.RegisterSystemCodeHook("kernel32!CreateNamedPipeA", APIHooks::Kernel32::CreateNamedPipeA);
		sys.RegisterSystemCodeHook("kernel32!CreatePipe", APIHooks::Kernel32::CreatePipe);
		sys.RegisterSystemCodeHook("kernel32!CreateProcessA", APIHooks::Kernel32::CreateProcessA);
		sys.RegisterSystemCodeHook("kernel32!CreateProcessAsUserA", APIHooks::Kernel32::CreateProcessAsUserA);
		sys.RegisterSystemCodeHook("kernel32!CreateProcessInternal", APIHooks::Kernel32::CreateProcessInternalW);
		sys.RegisterSystemCodeHook("kernel32!CreateProcessInternalW", APIHooks::Kernel32::CreateProcessInternalW);
		sys.RegisterSystemCodeHook("kernel32!CreateProcessW", APIHooks::Kernel32::CreateProcessW);
		sys.RegisterSystemCodeHook("kernel32!CreateProcessWithTokenW", APIHooks::Advapi32::CreateProcessWithTokenW);
		sys.RegisterSystemCodeHook("kernel32!CreateRemoteThread", APIHooks::Kernel32::CreateRemoteThread);
		sys.RegisterSystemCodeHook("kernel32!CreateRemoteThreadEx", APIHooks::Kernel32::CreateRemoteThreadEx);
		sys.RegisterSystemCodeHook("kernel32!CreateSemaphoreA", APIHooks::Kernel32::CreateSemaphoreA);
		sys.RegisterSystemCodeHook("kernel32!CreateSemaphoreW", APIHooks::Kernel32::CreateSemaphoreW);
		sys.RegisterSystemCodeHook("kernel32!CreateThread", APIHooks::Kernel32::CreateThread);
		sys.RegisterSystemCodeHook("kernel32!CreateTimerQueueTimer", APIHooks::Kernel32::CreateTimerQueueTimer);
		sys.RegisterSystemCodeHook("kernel32!CreateToolhelp32Snapshot", APIHooks::Kernel32::CreateToolhelp32Snapshot);
		sys.RegisterSystemCodeHook("kernel32!CreateWaitableTimerA", APIHooks::Kernel32::CreateWaitableTimer);
		sys.RegisterSystemCodeHook("kernel32!CreateWaitableTimerExA", APIHooks::Kernel32::CreateWaitableTimer);
		sys.RegisterSystemCodeHook("kernel32!CreateWaitableTimerExW", APIHooks::Kernel32::CreateWaitableTimer);
		sys.RegisterSystemCodeHook("kernel32!CreateWaitableTimerW", APIHooks::Kernel32::CreateWaitableTimer);
		sys.RegisterSystemCodeHook("kernel32!DebugActiveProcessStop", APIHooks::Kernel32::DebugActiveProcessStop);
		sys.RegisterSystemCodeHook("kernel32!DeleteFileA", APIHooks::Kernel32::DeleteFileA);
		sys.RegisterSystemCodeHook("kernel32!DeleteFileW", APIHooks::Kernel32::DeleteFileW);
		sys.RegisterSystemCodeHook("kernel32!DeviceIoControl", APIHooks::Kernel32::DeviceIoControl);
		sys.RegisterSystemCodeHook("kernel32!DisableThreadLibraryCalls", APIHooks::Kernel32::DisableThreadLibraryCalls);
		sys.RegisterSystemCodeHook("kernel32!DisconnectNamedPipe", APIHooks::Kernel32::DisconnectNamedPipe);
		sys.RegisterSystemCodeHook("kernel32!DuplicateHandle", APIHooks::Kernel32::DuplicateHandle);
		sys.RegisterSystemCodeHook("kernel32!EnumDeviceDrivers", APIHooks::Kernel32::EnumDeviceDrivers);
		sys.RegisterSystemCodeHook("kernel32!EnumProcesses", APIHooks::Kernel32::EnumProcesses);
		sys.RegisterSystemCodeHook("kernel32!EnumProcessModules", APIHooks::Kernel32::EnumProcessModules);
		sys.RegisterSystemCodeHook("kernel32!EnumProcessModulesEx", APIHooks::Kernel32::EnumProcessModulesEx);
		sys.RegisterSystemCodeHook("kernel32!EnumResourceTypesA", APIHooks::Kernel32::EnumResourceTypesA);
		sys.RegisterSystemCodeHook("kernel32!EnumResourceTypesExA", APIHooks::Kernel32::EnumResourceTypesExA);
		sys.RegisterSystemCodeHook("kernel32!EnumResourceTypesExW", APIHooks::Kernel32::EnumResourceTypesExW);
		sys.RegisterSystemCodeHook("kernel32!ExitProcess", APIHooks::Kernel32::ExitProcess("ExitProcess"));
		sys.RegisterSystemCodeHook("kernel32!ExitThread", APIHooks::Kernel32::ExitThread);
		sys.RegisterSystemCodeHook("kernel32!FindClose", APIHooks::Kernel32::FindClose);
		sys.RegisterSystemCodeHook("kernel32!FindFirstChangeNotificationW", APIHooks::Kernel32::FindFirstChangeNotificationW);
		sys.RegisterSystemCodeHook("kernel32!FindFirstFileA", APIHooks::Kernel32::FindFirstFileA);
		sys.RegisterSystemCodeHook("kernel32!FindFirstFileExA", APIHooks::Kernel32::FindFirstFileExA);
		sys.RegisterSystemCodeHook("kernel32!FindFirstFileExW", APIHooks::Kernel32::FindFirstFileExW);
		sys.RegisterSystemCodeHook("kernel32!FindFirstFileW", APIHooks::Kernel32::FindFirstFileW);
		sys.RegisterSystemCodeHook("kernel32!FindNextFileA", APIHooks::Kernel32::FindNextFileA);
		sys.RegisterSystemCodeHook("kernel32!FindNextFileW", APIHooks::Kernel32::FindNextFileW);
		sys.RegisterSystemCodeHook("kernel32!FindResourceA", APIHooks::Kernel32::FindResourceA);
		sys.RegisterSystemCodeHook("kernel32!FindResourceExA", APIHooks::Kernel32::FindResourceExA);
		sys.RegisterSystemCodeHook("kernel32!FindResourceExW", APIHooks::Kernel32::FindResourceExW);
		sys.RegisterSystemCodeHook("kernel32!FlsAlloc", APIHooks::Kernel32::FlsAlloc);
		sys.RegisterSystemCodeHook("kernel32!FlsGetValue", APIHooks::Kernel32::FlsGetValue);
		sys.RegisterSystemCodeHook("kernel32!FlsSetValue", APIHooks::Kernel32::FlsSetValue);
		sys.RegisterSystemCodeHook("kernel32!FlushInstructionCache", APIHooks::Kernel32::FlushInstructionCache);
		sys.RegisterSystemCodeHook("kernel32!FormatMessageW", APIHooks::Kernel32::FormatMessageW);
		sys.RegisterSystemCodeHook("kernel32!FreeEnvironmentStringsW", APIHooks::Kernel32::FreeEnvironmentStringsW);
		sys.RegisterSystemCodeHook("kernel32!FreeLibrary", APIHooks::Kernel32::FreeLibrary);
		sys.RegisterSystemCodeHook("kernel32!FreeLibraryAndExitThread", APIHooks::Kernel32::FreeLibraryAndExitThread);
		sys.RegisterSystemCodeHook("kernel32!GetCommandLineA", APIHooks::Kernel32::GetCommandLineA);
		sys.RegisterSystemCodeHook("kernel32!GetCommandLineW", APIHooks::Kernel32::GetCommandLineW);
		sys.RegisterSystemCodeHook("kernel32!GetVersion", APIHooks::Kernel32::GetVersion);
		sys.RegisterSystemCodeHook("kernel32!GetComputerNameA", APIHooks::Kernel32::GetComputerNameA);
		sys.RegisterSystemCodeHook("kernel32!GetComputerNameExW", APIHooks::Kernel32::GetComputerNameExW);
		sys.RegisterSystemCodeHook("kernel32!GetComputerNameW", APIHooks::Kernel32::GetComputerNameW);
		sys.RegisterSystemCodeHook("kernel32!GetConsoleMode", APIHooks::Kernel32::GetConsoleMode);
		sys.RegisterSystemCodeHook("kernel32!GetCPInfo", APIHooks::Kernel32::GetCPInfo);
		sys.RegisterSystemCodeHook("kernel32!GetCurrentProcessId", APIHooks::Kernel32::GetCurrentProcessId);
		sys.RegisterSystemCodeHook("kernel32!GetCurrentThreadId", APIHooks::Kernel32::GetCurrentThreadId);
		sys.RegisterSystemCodeHook("kernel32!GetDiskFreeSpaceExA", APIHooks::Kernel32::GetDiskFreeSpaceExA);
		sys.RegisterSystemCodeHook("kernel32!GetDiskFreeSpaceExW", APIHooks::Kernel32::GetDiskFreeSpaceExW);
		sys.RegisterSystemCodeHook("kernel32!GetDiskFreeSpaceW", APIHooks::Kernel32::GetDiskFreeSpaceW);
		sys.RegisterSystemCodeHook("kernel32!GetDriveTypeA", APIHooks::Kernel32::GetDriveTypeA);
		sys.RegisterSystemCodeHook("kernel32!GetEnabledXStateFeatures", APIHooks::Kernel32::GetEnabledXStateFeatures);
		sys.RegisterSystemCodeHook("kernel32!GetEnvironmentStrings", APIHooks::Kernel32::GetEnvironmentStringsA);
		sys.RegisterSystemCodeHook("kernel32!GetEnvironmentStringsA", APIHooks::Kernel32::GetEnvironmentStringsA);
		sys.RegisterSystemCodeHook("kernel32!GetEnvironmentStringsW", APIHooks::Kernel32::GetEnvironmentStringsW);
		sys.RegisterSystemCodeHook("kernel32!GetEnvironmentVariableA", APIHooks::Kernel32::GetEnvironmentVariableA);
		sys.RegisterSystemCodeHook("kernel32!GetEnvironmentVariableW", APIHooks::Kernel32::GetEnvironmentVariableW);
		sys.RegisterSystemCodeHook("kernel32!GetExitCodeProcess", APIHooks::Kernel32::GetExitCodeProcess);
		sys.RegisterSystemCodeHook("kernel32!GetExitCodeThread", APIHooks::Kernel32::GetExitCodeThread);
		sys.RegisterSystemCodeHook("kernel32!GetFileAttributesA", APIHooks::Kernel32::GetFileAttributesA);
		sys.RegisterSystemCodeHook("kernel32!GetFileAttributesExA", APIHooks::Kernel32::GetFileAttributesExA);
		sys.RegisterSystemCodeHook("kernel32!GetFileAttributesExW", APIHooks::Kernel32::GetFileAttributesExW);
		sys.RegisterSystemCodeHook("kernel32!GetFileAttributesW", APIHooks::Kernel32::GetFileAttributesW);
		sys.RegisterSystemCodeHook("kernel32!GetFileSizeEx", APIHooks::Kernel32::GetFileSizeEx);
		sys.RegisterSystemCodeHook("kernel32!GetFileTime", APIHooks::Kernel32::GetFileTime);
		sys.RegisterSystemCodeHook("kernel32!GetFileType", APIHooks::Kernel32::GetFileType);
		sys.RegisterSystemCodeHook("kernel32!GetFullPathNameW", APIHooks::Kernel32::GetFullPathNameW);
		sys.RegisterSystemCodeHook("kernel32!GetLastError", APIHooks::Kernel32::GetLastError);
		sys.RegisterSystemCodeHook("kernel32!GetLocalTime", APIHooks::Kernel32::GetLocalTime);
		sys.RegisterSystemCodeHook("kernel32!GetLogicalDrives", APIHooks::Kernel32::GetLogicalDrives);
		sys.RegisterSystemCodeHook("kernel32!GetLogicalProcessorInformation", APIHooks::Kernel32::GetLogicalProcessorInformation);
		sys.RegisterSystemCodeHook("kernel32!GetLogicalProcessorInformationEx", APIHooks::Kernel32::GetLogicalProcessorInformationEx);
		sys.RegisterSystemCodeHook("kernel32!GetModuleBaseNameA", APIHooks::Kernel32::GetModuleBaseNameA);
		sys.RegisterSystemCodeHook("kernel32!GetModuleFileNameA", APIHooks::Kernel32::GetModuleFileNameA);
		sys.RegisterSystemCodeHook("kernel32!GetModuleFileNameExA", APIHooks::Kernel32::GetModuleFileNameExA);
		sys.RegisterSystemCodeHook("kernel32!GetModuleFileNameW", APIHooks::Kernel32::GetModuleFileNameW);
		sys.RegisterSystemCodeHook("kernel32!GetModuleHandleA", APIHooks::Kernel32::GetModuleHandleA);
		sys.RegisterSystemCodeHook("kernel32!GetModuleHandleExA", APIHooks::Kernel32::GetModuleHandleExA);
		sys.RegisterSystemCodeHook("kernel32!GetModuleHandleExW", APIHooks::Kernel32::GetModuleHandleExW);
		sys.RegisterSystemCodeHook("kernel32!GetModuleHandleW", APIHooks::Kernel32::GetModuleHandleW);
		sys.RegisterSystemCodeHook("kernel32!GetNativeSystemInfo", APIHooks::Kernel32::GetNativeSystemInfo);
		sys.RegisterSystemCodeHook("kernel32!GetNumaHighestNodeNumber", APIHooks::Kernel32::GetNumaHighestNodeNumber);
		sys.RegisterSystemCodeHook("kernel32!GetPhysicallyInstalledSystemMemory", APIHooks::Kernel32::GetPhysicallyInstalledSystemMemory);
		sys.RegisterSystemCodeHook("kernel32!GetProcAddress", APIHooks::Kernel32::GetProcAddress);
		sys.RegisterSystemCodeHook("kernel32!GetProcessAffinityMask", APIHooks::Kernel32::GetProcessAffinityMask);
		sys.RegisterSystemCodeHook("kernel32!GetProcessGroupAffinity", APIHooks::Kernel32::GetProcessGroupAffinity);
		sys.RegisterSystemCodeHook("kernel32!GetProcessHeap", APIHooks::Kernel32::GetProcessHeap);
		sys.RegisterSystemCodeHook("kernel32!GetProcessHeaps", APIHooks::Kernel32::GetProcessHeaps);
		sys.RegisterSystemCodeHook("kernel32!GetProcessId", APIHooks::Kernel32::GetProcessId);
		sys.RegisterSystemCodeHook("kernel32!GetProcessIdOfThread", APIHooks::Kernel32::GetProcessIdOfThread);
		sys.RegisterSystemCodeHook("kernel32!GetStartupInfoW", APIHooks::Kernel32::GetStartupInfoW);
		sys.RegisterSystemCodeHook("kernel32!GetStdHandle", APIHooks::Kernel32::GetStdHandle);
		sys.RegisterSystemCodeHook("kernel32!GetStringTypeW", APIHooks::Kernel32::GetStringTypeW);
		sys.RegisterSystemCodeHook("kernel32!GetSystemDefaultLangID", APIHooks::Kernel32::GetSystemDefaultLangID);
		sys.RegisterSystemCodeHook("kernel32!GetSystemDefaultLangId", APIHooks::Kernel32::GetSystemDefaultLangID);
		sys.RegisterSystemCodeHook("kernel32!GetSystemDirectoryA", APIHooks::Kernel32::GetSystemDirectoryA);
		sys.RegisterSystemCodeHook("kernel32!GetSystemDirectoryW", APIHooks::Kernel32::GetSystemDirectoryW);
		sys.RegisterSystemCodeHook("kernel32!GetSystemFirmwareTable", APIHooks::Kernel32::GetSystemFirmwareTable);
		sys.RegisterSystemCodeHook("kernel32!GetSystemInfo", APIHooks::Kernel32::GetSystemInfo);
		sys.RegisterSystemCodeHook("kernel32!GetSystemTime", APIHooks::Kernel32::GetSystemTime);
		sys.RegisterSystemCodeHook("kernel32!GetSystemTimeAsFileTime", APIHooks::Kernel32::GetSystemTimeAsFileTime);
		sys.RegisterSystemCodeHook("kernel32!GetTempFileNameA", APIHooks::Kernel32::GetTempFileNameA);
		sys.RegisterSystemCodeHook("kernel32!GetTempPath2W", APIHooks::Kernel32::GetTempPath2W);
		sys.RegisterSystemCodeHook("kernel32!GetTempPathA", APIHooks::Kernel32::GetTempPathA);
		sys.RegisterSystemCodeHook("kernel32!GetTempPathW", APIHooks::Kernel32::GetTempPathW);
		sys.RegisterSystemCodeHook("kernel32!GetThreadContext", APIHooks::Kernel32::GetThreadContext);
		sys.RegisterSystemCodeHook("kernel32!GetThreadId", APIHooks::Kernel32::GetThreadId);
		sys.RegisterSystemCodeHook("kernel32!GetThreadInformation", APIHooks::Kernel32::GetThreadInformation);
		sys.RegisterSystemCodeHook("kernel32!GetThreadLocale", APIHooks::Kernel32::GetThreadLocale);
		sys.RegisterSystemCodeHook("kernel32!GetThreadPriority", APIHooks::Kernel32::GetThreadPriority);
		sys.RegisterSystemCodeHook("kernel32!GetTickCount", APIHooks::Kernel32::GetTickCount);
		sys.RegisterSystemCodeHook("kernel32!GetTickCount64", APIHooks::Kernel32::GetTickCount64);
		sys.RegisterSystemCodeHook("kernel32!GetUserDefaultLCID", APIHooks::Kernel32::GetUserDefaultLCID);
		sys.RegisterSystemCodeHook("kernel32!GetVersionExA", APIHooks::Kernel32::GetVersionExA);
		sys.RegisterSystemCodeHook("kernel32!GetVolumeInformationA", APIHooks::Kernel32::GetVolumeInformationA);
		sys.RegisterSystemCodeHook("kernel32!GetVolumeInformationByHandleW", APIHooks::Kernel32::GetVolumeInformationByHandleW);
		sys.RegisterSystemCodeHook("kernel32!GetVolumeInformationW", APIHooks::Kernel32::GetVolumeInformationW);
		sys.RegisterSystemCodeHook("kernel32!GetVolumeNameForVolumeMountPointW", APIHooks::Kernel32::GetVolumeNameForVolumeMountPointW);
		sys.RegisterSystemCodeHook("kernel32!GetWindowsDirectoryA", APIHooks::Kernel32::GetWindowsDirectoryA);
		sys.RegisterSystemCodeHook("kernel32!GetWindowsDirectoryW", APIHooks::Kernel32::GetWindowsDirectoryW);
		sys.RegisterSystemCodeHook("kernel32!GetWriteWatch", APIHooks::Kernel32::GetWriteWatch);
		sys.RegisterSystemCodeHook("kernel32!GlobalAlloc", APIHooks::Kernel32::GlobalAlloc);
		sys.RegisterSystemCodeHook("kernel32!GlobalMemoryStatus", APIHooks::Kernel32::GlobalMemoryStatus);
		sys.RegisterSystemCodeHook("kernel32!GlobalMemoryStatusEx", APIHooks::Kernel32::GlobalMemoryStatusEx);
		sys.RegisterSystemCodeHook("kernel32!HeapAlloc", APIHooks::Kernel32::HeapAlloc);
		sys.RegisterSystemCodeHook("kernel32!HeapCreate", APIHooks::Kernel32::HeapCreate);
		sys.RegisterSystemCodeHook("kernel32!HeapSetInformation", APIHooks::Kernel32::HeapSetInformation);
		sys.RegisterSystemCodeHook("kernel32!HeapDestroy", APIHooks::Kernel32::HeapDestroy);
		sys.RegisterSystemCodeHook("kernel32!HeapFree", APIHooks::Kernel32::HeapFree);
		sys.RegisterSystemCodeHook("kernel32!HeapReAlloc", APIHooks::Kernel32::HeapReAlloc);
		sys.RegisterSystemCodeHook("kernel32!HeapValidate", APIHooks::Kernel32::HeapValidate);
		sys.RegisterSystemCodeHook("kernel32!InitializeCriticalSectionEx", APIHooks::Kernel32::InitializeCriticalSectionEx);
		sys.RegisterSystemCodeHook("kernel32!IsDebuggerPresent", APIHooks::Kernel32::IsDebuggerPresent);
		sys.RegisterSystemCodeHook("kernel32!IsProcessInJob", APIHooks::Kernel32::IsProcessInJob);
		sys.RegisterSystemCodeHook("kernel32!IsProcessorFeaturePresent", APIHooks::Kernel32::IsProcessorFeaturePresent);
		sys.RegisterSystemCodeHook("kernel32!IsThreadAFiber", APIHooks::Kernel32::IsThreadAFiber);
		sys.RegisterSystemCodeHook("kernel32!IsValidCodePage", APIHooks::Kernel32::IsValidCodePage);
		sys.RegisterSystemCodeHook("kernel32!IsWoW64Process", APIHooks::Kernel32::IsWoW64Process);
		sys.RegisterSystemCodeHook("kernel32!LoadLibraryA", APIHooks::Kernel32::LoadLibraryA);
		sys.RegisterSystemCodeHook("kernel32!LoadLibraryExA", APIHooks::Kernel32::LoadLibraryExA);
		sys.RegisterSystemCodeHook("kernel32!LoadLibraryExW", APIHooks::Kernel32::LoadLibraryExW);
		sys.RegisterSystemCodeHook("kernel32!LoadLibraryW", APIHooks::Kernel32::LoadLibraryW);
		sys.RegisterSystemCodeHook("kernel32!LoadResource", APIHooks::Kernel32::LoadResource);
		sys.RegisterSystemCodeHook("kernel32!LocalAlloc", APIHooks::Kernel32::LocalAlloc);
		sys.RegisterSystemCodeHook("kernel32!LocalFree", APIHooks::Kernel32::LocalFree);
		sys.RegisterSystemCodeHook("kernel32!LocateXStateFeature", APIHooks::Kernel32::LocateXStateFeature);
		sys.RegisterSystemCodeHook("kernel32!LockResource", APIHooks::Kernel32::LockResource);
		sys.RegisterSystemCodeHook("kernel32!lstrcatA", APIHooks::Kernel32::LstrcatA);
		sys.RegisterSystemCodeHook("kernel32!lstrcmpiA", APIHooks::Kernel32::LstrcmpiA);
		sys.RegisterSystemCodeHook("kernel32!lstrcpynA", APIHooks::Kernel32::LstrcpynA);
		sys.RegisterSystemCodeHook("kernel32!lstrlenA", APIHooks::Kernel32::LstrlenA);
		sys.RegisterSystemCodeHook("kernel32!MapViewOfFile", APIHooks::Kernel32::MapViewOfFile);
		sys.RegisterSystemCodeHook("kernel32!MapViewOfFile2", APIHooks::Kernel32::MapViewOfFileEx);
		sys.RegisterSystemCodeHook("kernel32!MapViewOfFile3", APIHooks::Kernel32::MapViewOfFile3);
		sys.RegisterSystemCodeHook("kernel32!MapViewOfFileEx", APIHooks::Kernel32::MapViewOfFileEx);
		sys.RegisterSystemCodeHook("kernel32!Module32First", APIHooks::Kernel32::Module32First);
		sys.RegisterSystemCodeHook("kernel32!Module32FirstW", APIHooks::Kernel32::Module32FirstW);
		sys.RegisterSystemCodeHook("kernel32!Module32Next", APIHooks::Kernel32::Module32Next);
		sys.RegisterSystemCodeHook("kernel32!Module32NextW", APIHooks::Kernel32::Module32NextW);
		sys.RegisterSystemCodeHook("kernel32!MoveFileA", APIHooks::Kernel32::MoveFileA);
		sys.RegisterSystemCodeHook("kernel32!MoveFileExA", APIHooks::Kernel32::MoveFileExA);
		sys.RegisterSystemCodeHook("kernel32!MoveFileExW", APIHooks::Kernel32::MoveFileExW);
		sys.RegisterSystemCodeHook("kernel32!MoveFileW", APIHooks::Kernel32::MoveFileW);
		sys.RegisterSystemCodeHook("kernel32!MoveFileWithProgressTransactedW", APIHooks::Kernel32::MoveFileWithProgressTransactedW);
		sys.RegisterSystemCodeHook("kernel32!MoveFileWithProgressW", APIHooks::Kernel32::MoveFileWithProgressW);
		sys.RegisterSystemCodeHook("kernel32!MultiByteToWideChar", APIHooks::Kernel32::MultiByteToWideChar);
		sys.RegisterSystemCodeHook("kernel32!OpenEventA", APIHooks::Kernel32::OpenEventA);
		sys.RegisterSystemCodeHook("kernel32!OpenEventW", APIHooks::Kernel32::OpenEventW);
		sys.RegisterSystemCodeHook("kernel32!OpenFileMappingA", APIHooks::Kernel32::OpenFileMappingA);
		sys.RegisterSystemCodeHook("kernel32!OpenMutexA", APIHooks::Kernel32::OpenMutexA);
		sys.RegisterSystemCodeHook("kernel32!OpenMutexW", APIHooks::Kernel32::OpenMutexW);
		sys.RegisterSystemCodeHook("kernel32!OpenProcess", APIHooks::Kernel32::OpenProcess);
		sys.RegisterSystemCodeHook("kernel32!OpenSemaphoreA", APIHooks::Kernel32::OpenSemaphoreA);
		sys.RegisterSystemCodeHook("kernel32!OpenSemaphoreW", APIHooks::Kernel32::OpenSemaphoreW);
		sys.RegisterSystemCodeHook("kernel32!OpenThread", APIHooks::Kernel32::OpenThread);
		sys.RegisterSystemCodeHook("kernel32!OpenThreadToken", APIHooks::Advapi32::OpenThreadToken);
		sys.RegisterSystemCodeHook("kernel32!OutputDebugStringA", APIHooks::Kernel32::OutputDebugStringA);
		sys.RegisterSystemCodeHook("kernel32!OutputDebugStringW", APIHooks::Kernel32::OutputDebugStringW);
		sys.RegisterSystemCodeHook("kernel32!PeekNamedPipe", APIHooks::Kernel32::PeekNamedPipe);
		sys.RegisterSystemCodeHook("kernel32!Process32First", APIHooks::Kernel32::Process32First);
		sys.RegisterSystemCodeHook("kernel32!Process32FirstW", APIHooks::Kernel32::Process32FirstW);
		sys.RegisterSystemCodeHook("kernel32!Process32Next", APIHooks::Kernel32::Process32Next);
		sys.RegisterSystemCodeHook("kernel32!Process32NextW", APIHooks::Kernel32::Process32NextW);
		sys.RegisterSystemCodeHook("kernel32!PulseEvent", APIHooks::Kernel32::PulseEvent);
		sys.RegisterSystemCodeHook("kernel32!QueryInformationJobObject", APIHooks::Kernel32::QueryInformationJobObject);
		sys.RegisterSystemCodeHook("kernel32!QueryPerformanceCounter", APIHooks::Kernel32::QueryPerformanceCounter);
		sys.RegisterSystemCodeHook("kernel32!QueryPerformanceFrequency", APIHooks::Kernel32::QueryPerformanceFrequency);
		sys.RegisterSystemCodeHook("kernel32!QueueUserAPC", APIHooks::Kernel32::QueueUserApc);
		sys.RegisterSystemCodeHook("kernel32!RaiseException", APIHooks::Kernel32::RaiseException);
		sys.RegisterSystemCodeHook("kernel32!ReadConsoleA", APIHooks::Kernel32::ReadConsoleA);
		sys.RegisterSystemCodeHook("kernel32!ReadConsoleW", APIHooks::Kernel32::ReadConsoleW);
		sys.RegisterSystemCodeHook("kernel32!ReadFile", APIHooks::Kernel32::ReadFile);
		sys.RegisterSystemCodeHook("kernel32!ReadProcessMemory", APIHooks::Kernel32::ReadProcessMemory);
		sys.RegisterSystemCodeHook("kernel32!ReleaseMutex", APIHooks::Kernel32::ReleaseMutex);
		sys.RegisterSystemCodeHook("kernel32!ReleaseSemaphore", APIHooks::Kernel32::ReleaseSemaphore);
		sys.RegisterSystemCodeHook("kernel32!RemoveDirectoryA", APIHooks::Kernel32::RemoveDirectoryA);
		sys.RegisterSystemCodeHook("kernel32!RemoveDirectoryW", APIHooks::Kernel32::RemoveDirectoryW);
		sys.RegisterSystemCodeHook("kernel32!RemoveVectoredContinueHandler", APIHooks::Kernel32::RemoveVectoredContinueHandler);
		sys.RegisterSystemCodeHook("kernel32!RemoveVectoredExceptionHandler", APIHooks::Kernel32::RemoveVectoredExceptionHandler);
		sys.RegisterSystemCodeHook("kernel32!ResetEvent", APIHooks::Kernel32::ResetEvent);
		sys.RegisterSystemCodeHook("kernel32!ResumeThread", APIHooks::Kernel32::ResumeThread);
		sys.RegisterSystemCodeHook("kernel32!SearchPathA", APIHooks::Kernel32::SearchPathA);
		sys.RegisterSystemCodeHook("kernel32!SetConsoleCtrlHandler", APIHooks::Kernel32::SetConsoleCtrlHandler);
		sys.RegisterSystemCodeHook("kernel32!SetEnvironmentVariableA", APIHooks::Kernel32::SetEnvironmentVariableA);
		sys.RegisterSystemCodeHook("kernel32!SetErrorMode", APIHooks::Kernel32::SetErrorMode);
		sys.RegisterSystemCodeHook("kernel32!SetEvent", APIHooks::Kernel32::SetEvent);
		sys.RegisterSystemCodeHook("kernel32!SetFileAttributesA", APIHooks::Kernel32::SetFileAttributesA);
		sys.RegisterSystemCodeHook("kernel32!SetFileAttributesW", APIHooks::Kernel32::SetFileAttributesW);
		sys.RegisterSystemCodeHook("kernel32!SetFileInformationByHandle", APIHooks::Kernel32::SetFileInformationByHandle);
		sys.RegisterSystemCodeHook("kernel32!SetFilePointer", APIHooks::Kernel32::SetFilePointer);
		sys.RegisterSystemCodeHook("kernel32!SetFilePointerEx", APIHooks::Kernel32::SetFilePointerEx);
		sys.RegisterSystemCodeHook("kernel32!SetFileTime", APIHooks::Kernel32::SetFileTime);
		sys.RegisterSystemCodeHook("kernel32!SetLastError", APIHooks::Kernel32::SetLastError);
		sys.RegisterSystemCodeHook("kernel32!SetProcessDEPPolicy", APIHooks::Kernel32::SetProcessDEPPolicy);
		sys.RegisterSystemCodeHook("kernel32!SetPropA", APIHooks::Kernel32::SetPropA);
		sys.RegisterSystemCodeHook("kernel32!SetStdHandle", APIHooks::Kernel32::SetStdHandle);
		sys.RegisterSystemCodeHook("kernel32!SetThreadContext", APIHooks::Kernel32::SetThreadContext);
		sys.RegisterSystemCodeHook("kernel32!SetThreadErrorMode", APIHooks::Kernel32::SetThreadErrorMode);
		sys.RegisterSystemCodeHook("kernel32!SetThreadPriority", APIHooks::Kernel32::SetThreadPriority);
		sys.RegisterSystemCodeHook("kernel32!SetThreadStackGuarantee", APIHooks::Kernel32::SetThreadStackGuarantee);
		sys.RegisterSystemCodeHook("kernel32!SetTimer", APIHooks::Kernel32::SetTimer);
		sys.RegisterSystemCodeHook("kernel32!SetUnhandledExceptionFilter", APIHooks::Kernel32::SetUnhandledExceptionFilter);
		sys.RegisterSystemCodeHook("kernel32!SetWaitableTimer", APIHooks::Kernel32::SetWaitableTimer);
		sys.RegisterSystemCodeHook("kernel32!SetWinEventHook", APIHooks::Kernel32::SetWinEventHook);
		sys.RegisterSystemCodeHook("kernel32!SizeOfResource", APIHooks::Kernel32::SizeofResource); // Alternate casing of SizeofResource below.
		sys.RegisterSystemCodeHook("kernel32!SizeofResource", APIHooks::Kernel32::SizeofResource);
		sys.RegisterSystemCodeHook("kernel32!Sleep", APIHooks::Kernel32::Sleep);
		sys.RegisterSystemCodeHook("kernel32!SleepEx", APIHooks::Kernel32::SleepEx);
		sys.RegisterSystemCodeHook("kernel32!SuspendThread", APIHooks::Kernel32::SuspendThread);
		sys.RegisterSystemCodeHook("kernel32!SwitchToThread", APIHooks::Kernel32::SwitchToThread);
		sys.RegisterSystemCodeHook("kernel32!SystemTimeToTzSpecificLocalTime", APIHooks::Kernel32::SystemTimeToTzSpecificLocalTime);
		sys.RegisterSystemCodeHook("kernel32!TerminateProcess", APIHooks::Kernel32::TerminateProcess);
		sys.RegisterSystemCodeHook("kernel32!TerminateThread", APIHooks::Kernel32::TerminateThread);
		sys.RegisterSystemCodeHook("kernel32!Thread32First", APIHooks::Kernel32::Thread32First);
		sys.RegisterSystemCodeHook("kernel32!Thread32Next", APIHooks::Kernel32::Thread32Next);
		sys.RegisterSystemCodeHook("kernel32!TlsAlloc", APIHooks::Kernel32::TlsAlloc);
		sys.RegisterSystemCodeHook("kernel32!TlsFree", APIHooks::Kernel32::TlsFree);
		sys.RegisterSystemCodeHook("kernel32!TlsGetValue", APIHooks::Kernel32::TlsGetValue);
		sys.RegisterSystemCodeHook("kernel32!TlsSetValue", APIHooks::Kernel32::TlsSetValue);
		sys.RegisterSystemCodeHook("kernel32!Toolhelp32ReadProcessMemory", APIHooks::Kernel32::Toolhelp32ReadProcessMemory);
		sys.RegisterSystemCodeHook("kernel32!UnhandledExceptionFilter", APIHooks::Kernel32::UnhandledExceptionFilter);
		sys.RegisterSystemCodeHook("kernel32!UnmapViewOfFile", APIHooks::Kernel32::UnmapViewOfFile);
		sys.RegisterSystemCodeHook("kernel32!UpdateProcThreadAttribute", APIHooks::Kernel32::UpdateProcThreadAttribute);
		sys.RegisterSystemCodeHook("kernel32!VerifyVersionInfoW", APIHooks::Ntdll::VerifyVersionInfoW);
		sys.RegisterSystemCodeHook("kernel32!VirtualAlloc", APIHooks::Kernel32::VirtualAlloc);
		sys.RegisterSystemCodeHook("kernel32!VirtualAlloc2", APIHooks::Kernel32::VirtualAlloc2);
		sys.RegisterSystemCodeHook("kernel32!VirtualAlloc2FromApp", APIHooks::Kernel32::VirtualAlloc2);
		sys.RegisterSystemCodeHook("kernel32!VirtualAllocEx", APIHooks::Kernel32::VirtualAllocEx);
		sys.RegisterSystemCodeHook("kernel32!VirtualAllocExNuma", APIHooks::Kernel32::VirtualAllocExNuma);
		sys.RegisterSystemCodeHook("kernel32!VirtualAllocFromApp", APIHooks::Kernel32::VirtualAlloc);
		sys.RegisterSystemCodeHook("kernel32!VirtualFree", APIHooks::Kernel32::VirtualFree);
		sys.RegisterSystemCodeHook("kernel32!VirtualFreeEx", APIHooks::Kernel32::VirtualFreeEx);
		sys.RegisterSystemCodeHook("kernel32!VirtualProtect", APIHooks::Kernel32::VirtualProtect);
		sys.RegisterSystemCodeHook("kernel32!VirtualProtectEx", APIHooks::Kernel32::VirtualProtectEx);
		sys.RegisterSystemCodeHook("kernel32!VirtualProtectFromApp", APIHooks::Kernel32::VirtualProtect);
		sys.RegisterSystemCodeHook("kernel32!VirtualQuery", APIHooks::Kernel32::VirtualQuery);
		sys.RegisterSystemCodeHook("kernel32!VirtualQueryEx", APIHooks::Kernel32::VirtualQueryEx);
		sys.RegisterSystemCodeHook("kernel32!WaitForDebugEvent", APIHooks::Kernel32::WaitForDebugEvent);
		sys.RegisterSystemCodeHook("kernel32!WaitForMultipleObjects", APIHooks::Kernel32::WaitForMultipleObjects);
		sys.RegisterSystemCodeHook("kernel32!WaitForMultipleObjectsEx", APIHooks::Kernel32::WaitForMultipleObjectsEx);
		sys.RegisterSystemCodeHook("kernel32!WaitForSingleObject", APIHooks::Kernel32::WaitForSingleObject);
		sys.RegisterSystemCodeHook("kernel32!WaitForSingleObjectEx", APIHooks::Kernel32::WaitForSingleObjectEx);
		sys.RegisterSystemCodeHook("kernel32!WerRegisterRuntimeExceptionModule", APIHooks::Kernel32::WerRegisterRuntimeExceptionModule);
		sys.RegisterSystemCodeHook("kernel32!WideCharToMultiByte", APIHooks::Kernel32::WideCharToMultiByte);
		sys.RegisterSystemCodeHook("kernel32!WinExec", APIHooks::Kernel32::WinExec);
		sys.RegisterSystemCodeHook("kernel32!Wow64SetThreadContext", APIHooks::Kernel32::Wow64SetThreadContext);
		sys.RegisterSystemCodeHook("kernel32!WriteConsoleA", APIHooks::Kernel32::WriteConsoleA);
		sys.RegisterSystemCodeHook("kernel32!WriteConsoleW", APIHooks::Kernel32::WriteConsoleW);
		sys.RegisterSystemCodeHook("kernel32!WriteFile", APIHooks::Kernel32::WriteFile);
		sys.RegisterSystemCodeHook("kernel32!WriteProcessMemory", APIHooks::Kernel32::WriteProcessMemory);
	}

	/**
	 * @brief Registers the default Kernelbase hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultKernelbaseHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("kernelbase!AddVectoredContinueHandler", APIHooks::Kernel32::AddVectoredContinueHandler);
		sys.RegisterSystemCodeHook("kernelbase!AddVectoredExceptionHandler", APIHooks::Kernel32::AddVectoredExceptionHandler);
		sys.RegisterSystemCodeHook("kernelbase!AppPolicyGetProcessTerminationMethod", APIHooks::Kernel32::AppPolicyGetProcessTerminationMethod);
		sys.RegisterSystemCodeHook("kernelbase!AppPolicyGetShowDeveloperDiagnostic", APIHooks::Kernel32::AppPolicyGetShowDeveloperDiagnostic);
		sys.RegisterSystemCodeHook("kernelbase!AppPolicyGetThreadInitializationType", APIHooks::Kernel32::AppPolicyGetThreadInitializationType);
		sys.RegisterSystemCodeHook("kernelbase!AppPolicyGetWindowingModel", APIHooks::Kernel32::AppPolicyGetWindowingModel);
		sys.RegisterSystemCodeHook("kernelbase!CheckRemoteDebuggerPresent", APIHooks::Kernel32::CheckRemoteDebuggerPresent);
		sys.RegisterSystemCodeHook("kernelbase!ConnectNamedPipe", APIHooks::Kernel32::ConnectNamedPipe);
		sys.RegisterSystemCodeHook("kernelbase!CopyFile2", APIHooks::Kernel32::CopyFile2);
		sys.RegisterSystemCodeHook("kernelbase!CopyFileA", APIHooks::Kernel32::CopyFileA);
		sys.RegisterSystemCodeHook("kernelbase!CopyFileExA", APIHooks::Kernel32::CopyFileExA);
		sys.RegisterSystemCodeHook("kernelbase!CopyFileExW", APIHooks::Kernel32::CopyFileExW);
		sys.RegisterSystemCodeHook("kernelbase!CopyFileW", APIHooks::Kernel32::CopyFileW);
		sys.RegisterSystemCodeHook("kernelbase!CreateDirectoryA", APIHooks::Kernel32::CreateDirectoryA);
		sys.RegisterSystemCodeHook("kernelbase!CreateDirectoryExW", APIHooks::Kernel32::CreateDirectoryExW);
		sys.RegisterSystemCodeHook("kernelbase!CreateDirectoryW", APIHooks::Kernel32::CreateDirectoryW);
		sys.RegisterSystemCodeHook("kernelbase!CreateFile2", APIHooks::Kernel32::CreateFile2);
		sys.RegisterSystemCodeHook("kernelbase!CreateMemoryResourceNotification", APIHooks::Kernel32::CreateMemoryResourceNotification);
		sys.RegisterSystemCodeHook("kernelbase!CreateProcessAsUserA", APIHooks::Kernel32::CreateProcessAsUserA);
		sys.RegisterSystemCodeHook("kernelbase!CreateProcessInternalW", APIHooks::Kernel32::CreateProcessInternalW);
		sys.RegisterSystemCodeHook("kernelbase!CreateProcessW", APIHooks::Kernel32::CreateProcessW);
		sys.RegisterSystemCodeHook("kernelbase!CreateToolhelp32Snapshot", APIHooks::Kernel32::CreateToolhelp32Snapshot);
		sys.RegisterSystemCodeHook("kernelbase!DeleteFileA", APIHooks::Kernel32::DeleteFileA);
		sys.RegisterSystemCodeHook("kernelbase!DeleteFileW", APIHooks::Kernel32::DeleteFileW);
		sys.RegisterSystemCodeHook("kernelbase!DisableThreadLibraryCalls", APIHooks::Kernel32::DisableThreadLibraryCalls);
		sys.RegisterSystemCodeHook("kernelbase!DisconnectNamedPipe", APIHooks::Kernel32::DisconnectNamedPipe);
		sys.RegisterSystemCodeHook("kernelbase!DuplicateHandle", APIHooks::Kernel32::DuplicateHandle);
		sys.RegisterSystemCodeHook("kernelbase!EtwEventRegister", APIHooks::Ntdll::EtwEventRegister);
		sys.RegisterSystemCodeHook("kernelbase!EtwEventSetInformation", APIHooks::Ntdll::EtwEventSetInformation);
		sys.RegisterSystemCodeHook("kernelbase!EtwEventUnregister", APIHooks::Ntdll::EtwEventUnregister);
		sys.RegisterSystemCodeHook("kernelbase!FindClose", APIHooks::Kernel32::FindClose);
		sys.RegisterSystemCodeHook("kernelbase!FindFirstFileA", APIHooks::Kernel32::FindFirstFileA);
		sys.RegisterSystemCodeHook("kernelbase!FindFirstFileExA", APIHooks::Kernel32::FindFirstFileExA);
		sys.RegisterSystemCodeHook("kernelbase!FindFirstFileExW", APIHooks::Kernel32::FindFirstFileExW);
		sys.RegisterSystemCodeHook("kernelbase!FindFirstFileW", APIHooks::Kernel32::FindFirstFileW);
		sys.RegisterSystemCodeHook("kernelbase!FindNextFileA", APIHooks::Kernel32::FindNextFileA);
		sys.RegisterSystemCodeHook("kernelbase!FindNextFileW", APIHooks::Kernel32::FindNextFileW);
		sys.RegisterSystemCodeHook("kernelbase!FlsAlloc", APIHooks::Kernel32::FlsAlloc);
		sys.RegisterSystemCodeHook("kernelbase!FlsGetValue", APIHooks::Kernel32::FlsGetValue);
		sys.RegisterSystemCodeHook("kernelbase!FlsSetValue", APIHooks::Kernel32::FlsSetValue);
		sys.RegisterSystemCodeHook("kernelbase!FlushInstructionCache", APIHooks::Kernel32::FlushInstructionCache);
		sys.RegisterSystemCodeHook("kernelbase!FormatMessageW", APIHooks::Kernel32::FormatMessageW);
		sys.RegisterSystemCodeHook("kernelbase!FreeLibraryAndExitThread", APIHooks::Kernel32::FreeLibraryAndExitThread);
		sys.RegisterSystemCodeHook("kernelbase!GetEnabledXStateFeatures", APIHooks::Kernel32::GetEnabledXStateFeatures);
		sys.RegisterSystemCodeHook("kernelbase!GetFileAttributesA", APIHooks::Kernel32::GetFileAttributesA);
		sys.RegisterSystemCodeHook("kernelbase!GetFileAttributesExA", APIHooks::Kernel32::GetFileAttributesExA);
		sys.RegisterSystemCodeHook("kernelbase!GetFileAttributesExW", APIHooks::Kernel32::GetFileAttributesExW);
		sys.RegisterSystemCodeHook("kernelbase!GetFileAttributesW", APIHooks::Kernel32::GetFileAttributesW);
		sys.RegisterSystemCodeHook("kernelbase!GetFileSizeEx", APIHooks::Kernel32::GetFileSizeEx);
		sys.RegisterSystemCodeHook("kernelbase!GetFileTime", APIHooks::Kernel32::GetFileTime);
		sys.RegisterSystemCodeHook("kernelbase!GetLastError", APIHooks::Kernel32::GetLastError);
		sys.RegisterSystemCodeHook("kernelbase!GetLocaleInfoEx", APIHooks::Kernel32::GetLocaleInfoEx);
		sys.RegisterSystemCodeHook("kernelbase!GetLogicalProcessorInformation", APIHooks::Kernel32::GetLogicalProcessorInformation);
		sys.RegisterSystemCodeHook("kernelbase!GetLogicalProcessorInformationEx", APIHooks::Kernel32::GetLogicalProcessorInformationEx);
		sys.RegisterSystemCodeHook("kernelbase!GetModuleHandleA", APIHooks::Kernel32::GetModuleHandleA);
		sys.RegisterSystemCodeHook("kernelbase!GetModuleHandleExA", APIHooks::Kernel32::GetModuleHandleExA);
		sys.RegisterSystemCodeHook("kernelbase!GetModuleHandleExW", APIHooks::Kernel32::GetModuleHandleExW);
		sys.RegisterSystemCodeHook("kernelbase!GetModuleHandleW", APIHooks::Kernel32::GetModuleHandleW);
		sys.RegisterSystemCodeHook("kernelbase!GetNumaHighestNodeNumber", APIHooks::Kernel32::GetNumaHighestNodeNumber);
		sys.RegisterSystemCodeHook("kernelbase!GetProcessAffinityMask", APIHooks::Kernel32::GetProcessAffinityMask);
		sys.RegisterSystemCodeHook("kernelbase!GetProcessGroupAffinity", APIHooks::Kernel32::GetProcessGroupAffinity);
		sys.RegisterSystemCodeHook("kernelbase!GetProcessHeap", APIHooks::Kernel32::GetProcessHeap);
		sys.RegisterSystemCodeHook("kernelbase!GetProcessId", APIHooks::Kernel32::GetProcessId);
		sys.RegisterSystemCodeHook("kernelbase!GetProcessIdOfThread", APIHooks::Kernel32::GetProcessIdOfThread);
		sys.RegisterSystemCodeHook("kernelbase!GetSystemInfo", APIHooks::Kernel32::GetSystemInfo);
		sys.RegisterSystemCodeHook("kernelbase!GetTempFileNameA", APIHooks::Kernel32::GetTempFileNameA);
		sys.RegisterSystemCodeHook("kernelbase!GetThreadId", APIHooks::Kernel32::GetThreadId);
		sys.RegisterSystemCodeHook("kernelbase!GetThreadPriority", APIHooks::Kernel32::GetThreadPriority);
		sys.RegisterSystemCodeHook("kernelbase!GetTickCount", APIHooks::Kernel32::GetTickCount);
		sys.RegisterSystemCodeHook("kernelbase!GetTickCount64", APIHooks::Kernel32::GetTickCount64);
		sys.RegisterSystemCodeHook("kernelbase!GetUserDefaultLocaleName", APIHooks::Kernel32::GetUserDefaultLocaleName);
		sys.RegisterSystemCodeHook("kernelbase!GlobalMemoryStatusEx", APIHooks::Kernel32::GlobalMemoryStatusEx);
		sys.RegisterSystemCodeHook("kernelbase!HeapCreate", APIHooks::Kernel32::HeapCreate);
		sys.RegisterSystemCodeHook("kernelbase!HeapSetInformation", APIHooks::Kernel32::HeapSetInformation);
		sys.RegisterSystemCodeHook("kernelbase!HeapDestroy", APIHooks::Kernel32::HeapDestroy);
		sys.RegisterSystemCodeHook("kernelbase!IsDebuggerPresent", APIHooks::Kernel32::IsDebuggerPresent);
		sys.RegisterSystemCodeHook("kernelbase!IsProcessInJob", APIHooks::Kernel32::IsProcessInJob);
		sys.RegisterSystemCodeHook("kernelbase!IsProcessorFeaturePresent", APIHooks::Kernel32::IsProcessorFeaturePresent);
		sys.RegisterSystemCodeHook("kernelbase!IsThreadAFiber", APIHooks::Kernel32::IsThreadAFiber);
		sys.RegisterSystemCodeHook("kernelbase!GetVersion", APIHooks::Kernel32::GetVersion);
		sys.RegisterSystemCodeHook("kernelbase!ResolveDelayLoadedAPI", APIHooks::Ntdll::ResolveDelayLoadedAPI);
		sys.RegisterSystemCodeHook("kernelbase!IsValidLocaleName", APIHooks::Kernel32::IsValidLocaleName);
		sys.RegisterSystemCodeHook("kernelbase!K32EnumProcesses", APIHooks::Kernelbase::K32EnumProcesses);
		sys.RegisterSystemCodeHook("kernelbase!LCMapStringEx", APIHooks::Kernelbase::LCMapStringEx);
		sys.RegisterSystemCodeHook("kernelbase!LocalFree", APIHooks::Kernel32::LocalFree);
		sys.RegisterSystemCodeHook("kernelbase!LocateXStateFeature", APIHooks::Kernel32::LocateXStateFeature);
		sys.RegisterSystemCodeHook("kernelbase!MapViewOfFile3", APIHooks::Kernel32::MapViewOfFile3);
		sys.RegisterSystemCodeHook("kernelbase!MapViewOfFileEx", APIHooks::Kernel32::MapViewOfFileEx);
		sys.RegisterSystemCodeHook("kernelbase!Module32First", APIHooks::Kernel32::Module32First);
		sys.RegisterSystemCodeHook("kernelbase!Module32FirstW", APIHooks::Kernel32::Module32FirstW);
		sys.RegisterSystemCodeHook("kernelbase!Module32Next", APIHooks::Kernel32::Module32Next);
		sys.RegisterSystemCodeHook("kernelbase!Module32NextW", APIHooks::Kernel32::Module32NextW);
		sys.RegisterSystemCodeHook("kernelbase!MoveFileA", APIHooks::Kernel32::MoveFileA);
		sys.RegisterSystemCodeHook("kernelbase!MoveFileExA", APIHooks::Kernel32::MoveFileExA);
		sys.RegisterSystemCodeHook("kernelbase!MoveFileExW", APIHooks::Kernel32::MoveFileExW);
		sys.RegisterSystemCodeHook("kernelbase!MoveFileW", APIHooks::Kernel32::MoveFileW);
		sys.RegisterSystemCodeHook("kernelbase!MoveFileWithProgressTransactedW", APIHooks::Kernel32::MoveFileWithProgressTransactedW);
		sys.RegisterSystemCodeHook("kernelbase!MoveFileWithProgressW", APIHooks::Kernel32::MoveFileWithProgressW);
		sys.RegisterSystemCodeHook("kernelbase!OpenFileMappingA", APIHooks::Kernel32::OpenFileMappingA);
		sys.RegisterSystemCodeHook("kernelbase!OpenThread", APIHooks::Kernel32::OpenThread);
		sys.RegisterSystemCodeHook("kernelbase!OpenThreadToken", APIHooks::Advapi32::OpenThreadToken);
		sys.RegisterSystemCodeHook("kernelbase!Process32FirstW", APIHooks::Kernel32::Process32FirstW);
		sys.RegisterSystemCodeHook("kernelbase!Process32NextW", APIHooks::Kernel32::Process32NextW);
		sys.RegisterSystemCodeHook("kernelbase!QueryInformationJobObject", APIHooks::Kernel32::QueryInformationJobObject);
		sys.RegisterSystemCodeHook("kernelbase!ReadConsoleA", APIHooks::Kernel32::ReadConsoleA);
		sys.RegisterSystemCodeHook("kernelbase!ReadConsoleW", APIHooks::Kernel32::ReadConsoleW);
		sys.RegisterSystemCodeHook("kernelbase!ReadFile", APIHooks::Kernel32::ReadFile);
		sys.RegisterSystemCodeHook("kernelbase!RemoveDirectoryA", APIHooks::Kernel32::RemoveDirectoryA);
		sys.RegisterSystemCodeHook("kernelbase!RemoveDirectoryW", APIHooks::Kernel32::RemoveDirectoryW);
		sys.RegisterSystemCodeHook("kernelbase!RemoveVectoredContinueHandler", APIHooks::Kernel32::RemoveVectoredContinueHandler);
		sys.RegisterSystemCodeHook("kernelbase!RemoveVectoredExceptionHandler", APIHooks::Kernel32::RemoveVectoredExceptionHandler);
		sys.RegisterSystemCodeHook("kernelbase!SetConsoleCtrlHandler", APIHooks::Kernel32::SetConsoleCtrlHandler);
		sys.RegisterSystemCodeHook("kernelbase!SetFileAttributesA", APIHooks::Kernel32::SetFileAttributesA);
		sys.RegisterSystemCodeHook("kernelbase!SetFileAttributesW", APIHooks::Kernel32::SetFileAttributesW);
		sys.RegisterSystemCodeHook("kernelbase!SetFileInformationByHandle", APIHooks::Kernel32::SetFileInformationByHandle);
		sys.RegisterSystemCodeHook("kernelbase!SetFilePointer", APIHooks::Kernel32::SetFilePointer);
		sys.RegisterSystemCodeHook("kernelbase!SetFilePointerEx", APIHooks::Kernel32::SetFilePointerEx);
		sys.RegisterSystemCodeHook("kernelbase!SetFileTime", APIHooks::Kernel32::SetFileTime);
		sys.RegisterSystemCodeHook("kernelbase!SetLastError", APIHooks::Kernel32::SetLastError);
		sys.RegisterSystemCodeHook("kernelbase!SetThreadDescription", APIHooks::Kernelbase::SetThreadDescription);
		sys.RegisterSystemCodeHook("kernelbase!SetThreadErrorMode", APIHooks::Kernel32::SetThreadErrorMode);
		sys.RegisterSystemCodeHook("kernelbase!SetThreadPriority", APIHooks::Kernel32::SetThreadPriority);
		sys.RegisterSystemCodeHook("kernelbase!SetThreadStackGuarantee", APIHooks::Kernel32::SetThreadStackGuarantee);
		sys.RegisterSystemCodeHook("kernelbase!TerminateProcess", APIHooks::Kernel32::TerminateProcess);
		sys.RegisterSystemCodeHook("kernelbase!TerminateThread", APIHooks::Kernel32::TerminateThread);
		sys.RegisterSystemCodeHook("kernelbase!TlsAlloc", APIHooks::Kernel32::TlsAlloc);
		sys.RegisterSystemCodeHook("kernelbase!TlsFree", APIHooks::Kernel32::TlsFree);
		sys.RegisterSystemCodeHook("kernelbase!TlsGetValue", APIHooks::Kernel32::TlsGetValue);
		sys.RegisterSystemCodeHook("kernelbase!TlsSetValue", APIHooks::Kernel32::TlsSetValue);
		sys.RegisterSystemCodeHook("kernelbase!UnhandledExceptionFilter", APIHooks::Kernel32::UnhandledExceptionFilter);
		sys.RegisterSystemCodeHook("kernelbase!VerifyVersionInfoW", APIHooks::Ntdll::VerifyVersionInfoW);
		sys.RegisterSystemCodeHook("kernelbase!VirtualAlloc2", APIHooks::Kernel32::VirtualAlloc2);
		sys.RegisterSystemCodeHook("kernelbase!VirtualFree", APIHooks::Kernel32::VirtualFree);
		sys.RegisterSystemCodeHook("kernelbase!VirtualQuery", APIHooks::Kernel32::VirtualQuery);
		sys.RegisterSystemCodeHook("kernelbase!VirtualQueryEx", APIHooks::Kernel32::VirtualQueryEx);
		sys.RegisterSystemCodeHook("kernelbase!WerRegisterRuntimeExceptionModule", APIHooks::Kernel32::WerRegisterRuntimeExceptionModule);
		sys.RegisterSystemCodeHook("kernelbase!WriteConsoleA", APIHooks::Kernel32::WriteFile);
		sys.RegisterSystemCodeHook("kernelbase!WriteConsoleW", APIHooks::Kernel32::WriteConsoleW);
		sys.RegisterSystemCodeHook("kernelbase!WriteFile", APIHooks::Kernel32::WriteFile);
		sys.RegisterSystemCodeHook("kernelbase!WriteProcessMemory", APIHooks::Kernel32::WriteProcessMemory);
	}

	/**
	 * @brief Registers the default Mpr hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultMprHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("mpr!WNetAddConnection2A", APIHooks::Mpr::WNetAddConnection);
		sys.RegisterSystemCodeHook("mpr!WNetAddConnectionA", APIHooks::Mpr::WNetAddConnection);
		sys.RegisterSystemCodeHook("mpr!WNetCloseEnum", APIHooks::Mpr::WNetCloseEnum);
		sys.RegisterSystemCodeHook("mpr!WNetEnumResourceA", APIHooks::Mpr::WNetEnumResourceA);
		sys.RegisterSystemCodeHook("mpr!WNetGetProviderNameW", APIHooks::Mpr::WNetGetProviderNameW);
		sys.RegisterSystemCodeHook("mpr!WNetOpenEnumA", APIHooks::Mpr::WNetOpenEnumA);
		sys.RegisterSystemCodeHook("mpr!WNetUseConnectionW", APIHooks::Mpr::WNetUseConnectionW);
	}

	/**
	 * @brief Registers the default Msi hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultMsiHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("msi!MsiInstallProductA", APIHooks::Msi::MsiInstallProductA);
		sys.RegisterSystemCodeHook("msi!MsiInstallProductW", APIHooks::Msi::MsiInstallProductW);
	}

	/**
	 * @brief Registers the default Msvcrt hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultMsvcrtHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("msvcrt!srand", APIHooks::Msvcrt::Srand);
		sys.RegisterSystemCodeHook("msvcrt!system", APIHooks::Msvcrt::System);
	}

	/**
	 * @brief Registers the default Mswsock hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultMswsockHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("mswsock!ConnectEx", APIHooks::Mswsock::ConnectEx);
		sys.RegisterSystemCodeHook("mswsock!NSPStartup", APIHooks::Mswsock::NSPStartup);
		sys.RegisterSystemCodeHook("mswsock!TransmitFile", APIHooks::Mswsock::TransmitFile);
	}

	/**
	 * @brief Registers the default NCrypt hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultNcryptHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("ncrypt!NCryptCreatePersistedKey", APIHooks::Ncrypt::NCryptCreatePersistedKey);
		sys.RegisterSystemCodeHook("ncrypt!NCryptImportKey", APIHooks::Ncrypt::NCryptImportKey);
		sys.RegisterSystemCodeHook("ncrypt!NCryptOpenKey", APIHooks::Ncrypt::NCryptOpenKey);
		sys.RegisterSystemCodeHook("ncrypt!SslGenerateMasterKey", APIHooks::Ncrypt::SslGenerateMasterKey);
		sys.RegisterSystemCodeHook("ncrypt!SslImportMasterKey", APIHooks::Ncrypt::SslImportMasterKey);
	}

	/**
	 * @brief Registers the default Netapi32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultNetapi32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("netapi32!NetShareEnum", APIHooks::Netapi32::NetShareEnum);
		sys.RegisterSystemCodeHook("netapi32!NetShareGetInfo", APIHooks::Netapi32::NetShareGetInfo);
		sys.RegisterSystemCodeHook("netapi32!NetGetJoinInformation", APIHooks::Netapi32::NetGetJoinInformation);
	}

	/**
	 * @brief Registers the default Ntdll hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultNtdllHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("ntdll!EtwEventRegister", APIHooks::Ntdll::EtwEventRegister);
		sys.RegisterSystemCodeHook("ntdll!LdrLoadDll", APIHooks::Kernel32::LdrLoadDll);
		sys.RegisterSystemCodeHook("ntdll!NtAddAtom", APIHooks::Ntdll::NtAddAtom);
		sys.RegisterSystemCodeHook("ntdll!NtAddAtomEx", APIHooks::Ntdll::NtAddAtomEx);
		sys.RegisterSystemCodeHook("ntdll!NtAdjustPrivilegesToken", APIHooks::Ntdll::NtAdjustPrivilegesToken);
		sys.RegisterSystemCodeHook("ntdll!NtAlertResumeThread", APIHooks::Ntdll::NtAlertResumeThread);
		sys.RegisterSystemCodeHook("ntdll!NtAllocateVirtualMemory", APIHooks::Ntdll::NtAllocateVirtualMemory);
		sys.RegisterSystemCodeHook("ntdll!NtAllocateVirtualMemoryEx", APIHooks::Ntdll::NtAllocateVirtualMemoryEx);
		sys.RegisterSystemCodeHook("ntdll!NtClose", APIHooks::Ntdll::NtClose);
		sys.RegisterSystemCodeHook("ntdll!NtCommitTransaction", APIHooks::Ntdll::NtCommitTransaction);
		sys.RegisterSystemCodeHook("ntdll!NtCreateDirectoryObject", APIHooks::Ntdll::NtCreateDirectoryObject);
		sys.RegisterSystemCodeHook("ntdll!NtCreateEvent", APIHooks::Ntdll::NtCreateEvent);
		sys.RegisterSystemCodeHook("ntdll!NtCreateFile", APIHooks::Ntdll::NtCreateFile);
		sys.RegisterSystemCodeHook("ntdll!NtCreateKey", APIHooks::Ntdll::NtCreateKey);
		sys.RegisterSystemCodeHook("ntdll!NtCreateMutant", APIHooks::Ntdll::NtCreateMutant);
		sys.RegisterSystemCodeHook("ntdll!NtCreateNamedPipeFile", APIHooks::Ntdll::NtCreateNamedPipeFile);
		sys.RegisterSystemCodeHook("ntdll!NtCreateSection", APIHooks::Ntdll::NtCreateSection);
		sys.RegisterSystemCodeHook("ntdll!NtCreateThreadEx", APIHooks::Ntdll::NtCreateThreadEx);
		sys.RegisterSystemCodeHook("ntdll!NtCreateTransaction", APIHooks::Ntdll::NtCreateTransaction);
		sys.RegisterSystemCodeHook("ntdll!NtDeleteAtom", APIHooks::Ntdll::NtDeleteAtom);
		sys.RegisterSystemCodeHook("ntdll!NtDeleteFile", APIHooks::Ntdll::NtDeleteFile);
		sys.RegisterSystemCodeHook("ntdll!NtDeleteKey", APIHooks::Ntdll::NtDeleteKey);
		sys.RegisterSystemCodeHook("ntdll!NtDeleteValueKey", APIHooks::Ntdll::NtDeleteValueKey);
		sys.RegisterSystemCodeHook("ntdll!NtDeviceIoControlFile", APIHooks::Ntdll::NtDeviceIoControlFile);
		sys.RegisterSystemCodeHook("ntdll!NtDuplicateObject", APIHooks::Ntdll::NtDuplicateObject);
		sys.RegisterSystemCodeHook("ntdll!NtEnumerateKey", APIHooks::Ntdll::NtEnumerateKey);
		sys.RegisterSystemCodeHook("ntdll!NtEnumerateValueKey", APIHooks::Ntdll::NtEnumerateValueKey);
		sys.RegisterSystemCodeHook("ntdll!NtFindAtom", APIHooks::Ntdll::NtFindAtom);
		sys.RegisterSystemCodeHook("ntdll!NtFreeVirtualMemory", APIHooks::Ntdll::NtFreeVirtualMemory);
		sys.RegisterSystemCodeHook("ntdll!NtGetContextThread", APIHooks::Ntdll::NtGetContextThread);
		sys.RegisterSystemCodeHook("ntdll!NtLoadDriver", APIHooks::Ntdll::NtLoadDriver);
		sys.RegisterSystemCodeHook("ntdll!NtMakePermanentObject", APIHooks::Ntdll::NtMakePermanentObject);
		sys.RegisterSystemCodeHook("ntdll!NtMakeTemporaryObject", APIHooks::Ntdll::NtMakeTemporaryObject);
		sys.RegisterSystemCodeHook("ntdll!NtMapViewOfSection", APIHooks::Ntdll::NtMapViewOfSection);
		sys.RegisterSystemCodeHook("ntdll!NtMapViewOfSectionEx", APIHooks::Ntdll::NtMapViewOfSection);
		sys.RegisterSystemCodeHook("ntdll!NtOpenDirectoryObject", APIHooks::Ntdll::NtOpenDirectoryObject);
		sys.RegisterSystemCodeHook("ntdll!NtOpenEvent", APIHooks::Ntdll::NtOpenEvent);
		sys.RegisterSystemCodeHook("ntdll!NtOpenFile", APIHooks::Ntdll::NtOpenFile);
		sys.RegisterSystemCodeHook("ntdll!NtOpenKey", APIHooks::Ntdll::NtOpenKey);
		sys.RegisterSystemCodeHook("ntdll!NtOpenKeyEx", APIHooks::Ntdll::NtOpenKey);
		sys.RegisterSystemCodeHook("ntdll!NtOpenMutant", APIHooks::Ntdll::NtOpenMutant);
		sys.RegisterSystemCodeHook("ntdll!NtOpenProcess", APIHooks::Ntdll::NtOpenProcess);
		sys.RegisterSystemCodeHook("ntdll!NtOpenProcessToken", APIHooks::Ntdll::NtOpenProcessToken);
		sys.RegisterSystemCodeHook("ntdll!NtOpenSection", APIHooks::Ntdll::NtOpenSection);
		sys.RegisterSystemCodeHook("ntdll!NtOpenThread", APIHooks::Ntdll::NtOpenThread);
		sys.RegisterSystemCodeHook("ntdll!NtProtectVirtualMemory", APIHooks::Ntdll::NtProtectVirtualMemory);
		sys.RegisterSystemCodeHook("ntdll!NtQueryAttributesFile", APIHooks::Ntdll::NtQueryAttributesFile);
		sys.RegisterSystemCodeHook("ntdll!NtQueryDirectoryFile", APIHooks::Ntdll::NtQueryDirectoryFile);
		sys.RegisterSystemCodeHook("ntdll!NtQueryFullAttributesFile", APIHooks::Ntdll::NtQueryFullAttributesFile);
		sys.RegisterSystemCodeHook("ntdll!NtQueryInformationAtom", APIHooks::Ntdll::NtQueryInformationAtom);
		sys.RegisterSystemCodeHook("ntdll!NtQueryInformationFile", APIHooks::Ntdll::NtQueryInformationFile);
		sys.RegisterSystemCodeHook("ntdll!NtQueryInformationProcess", APIHooks::Kernel32::NtQueryInformationProcess);
		sys.RegisterSystemCodeHook("ntdll!NtQueryInformationToken", APIHooks::Ntdll::NtQueryInformationToken);
		sys.RegisterSystemCodeHook("ntdll!NtQueryKey", APIHooks::Ntdll::NtQueryKey);
		sys.RegisterSystemCodeHook("ntdll!NtQueryMultipleValueKey", APIHooks::Ntdll::NtQueryMultipleValueKey);
		sys.RegisterSystemCodeHook("ntdll!NtQueryPerformanceCounter", APIHooks::Ntdll::NtQueryPerformanceCounter);
		sys.RegisterSystemCodeHook("ntdll!NtQuerySystemEnvironmentValueEx", APIHooks::Ntdll::NtQuerySystemEnvironmentValueEx);
		sys.RegisterSystemCodeHook("ntdll!NtQuerySystemInformation", APIHooks::Ntdll::NtQuerySystemInformation);
		sys.RegisterSystemCodeHook("ntdll!NtQuerySystemTime", APIHooks::Ntdll::NtQuerySystemTime);
		sys.RegisterSystemCodeHook("ntdll!NtQueryTimer", APIHooks::Ntdll::NtQueryTimer);
		sys.RegisterSystemCodeHook("ntdll!NtQueryValueKey", APIHooks::Ntdll::NtQueryValueKey);
		sys.RegisterSystemCodeHook("ntdll!NtQueryVolumeInformationFile", APIHooks::Ntdll::NtQueryVolumeInformationFile);
		sys.RegisterSystemCodeHook("ntdll!NtQueueApcThread", APIHooks::Kernel32::NtQueueApcThread);
		sys.RegisterSystemCodeHook("ntdll!NtQueueApcThreadEx", APIHooks::Ntdll::NtQueueApcThreadEx);
		sys.RegisterSystemCodeHook("ntdll!NtQueueApcThreadEx2", APIHooks::Ntdll::NtQueueApcThreadEx);
		sys.RegisterSystemCodeHook("ntdll!NtRaiseException", APIHooks::Ntdll::NtRaiseException);
		sys.RegisterSystemCodeHook("ntdll!NtRaiseHardError", APIHooks::Ntdll::NtRaiseHardError);
		sys.RegisterSystemCodeHook("ntdll!NtReadFile", APIHooks::Ntdll::NtReadFile);
		sys.RegisterSystemCodeHook("ntdll!NtReadVirtualMemory", APIHooks::Ntdll::NtReadVirtualMemory);
		sys.RegisterSystemCodeHook("ntdll!NtReadVirtualMemoryEx", APIHooks::Ntdll::NtReadVirtualMemory);
		sys.RegisterSystemCodeHook("ntdll!NtReleaseMutant", APIHooks::Ntdll::NtReleaseMutant);
		sys.RegisterSystemCodeHook("ntdll!NtRenameKey", APIHooks::Ntdll::NtRenameKey);
		sys.RegisterSystemCodeHook("ntdll!NtReplaceKey", APIHooks::Ntdll::NtReplaceKey);
		sys.RegisterSystemCodeHook("ntdll!NtResumeProcess", APIHooks::Ntdll::NtResumeProcess);
		sys.RegisterSystemCodeHook("ntdll!NtResumeThread", APIHooks::Ntdll::NtResumeThread);
		sys.RegisterSystemCodeHook("ntdll!NtRollbackTransaction", APIHooks::Ntdll::NtRollbackTransaction);
		sys.RegisterSystemCodeHook("ntdll!NtSaveKey", APIHooks::Ntdll::NtSaveKey);
		sys.RegisterSystemCodeHook("ntdll!NtSaveKeyEx", APIHooks::Ntdll::NtSaveKeyEx);
		sys.RegisterSystemCodeHook("ntdll!NtSetContextThread", APIHooks::Ntdll::NtSetContextThread);
		sys.RegisterSystemCodeHook("ntdll!NtSetInformationFile", APIHooks::Ntdll::NtSetInformationFile);
		sys.RegisterSystemCodeHook("ntdll!NtSetInformationProcess", APIHooks::Ntdll::NtSetInformationProcess);
		sys.RegisterSystemCodeHook("ntdll!NtSetInformationThread", APIHooks::Ntdll::NtSetInformationThread);
		sys.RegisterSystemCodeHook("ntdll!NtSetSystemEnvironmentValueEx", APIHooks::Ntdll::NtSetSystemEnvironmentValueEx);
		sys.RegisterSystemCodeHook("ntdll!NtSetSystemPowerState", APIHooks::Ntdll::NtSetSystemPowerState);
		sys.RegisterSystemCodeHook("ntdll!NtSetTimer", APIHooks::Ntdll::NtSetTimer);
		sys.RegisterSystemCodeHook("ntdll!NtSetTimerEx", APIHooks::Ntdll::NtSetTimerEx);
		sys.RegisterSystemCodeHook("ntdll!NtSetValueKey", APIHooks::Ntdll::NtSetValueKey);
		sys.RegisterSystemCodeHook("ntdll!NtShutdownSystem", APIHooks::Ntdll::NtShutdownSystem);
		sys.RegisterSystemCodeHook("ntdll!NtSuspendProcess", APIHooks::Ntdll::NtSuspendProcess);
		sys.RegisterSystemCodeHook("ntdll!NtSuspendThread", APIHooks::Ntdll::NtSuspendThread);
		sys.RegisterSystemCodeHook("ntdll!NtTerminateProcess", APIHooks::Ntdll::NtTerminateProcess);
		sys.RegisterSystemCodeHook("ntdll!NtTerminateThread", APIHooks::Ntdll::NtTerminateThread);
		sys.RegisterSystemCodeHook("ntdll!NtTestAlert", APIHooks::Ntdll::NtTestAlert);
		sys.RegisterSystemCodeHook("ntdll!NtUnmapViewOfSection", APIHooks::Ntdll::NtUnmapViewOfSection);
		sys.RegisterSystemCodeHook("ntdll!NtUnmapViewOfSectionEx", APIHooks::Ntdll::NtUnmapViewOfSection);
		sys.RegisterSystemCodeHook("ntdll!NtWaitForMultipleObjects", APIHooks::Ntdll::NtWaitForMultipleObjects);
		sys.RegisterSystemCodeHook("ntdll!NtWaitForSingleObject", APIHooks::Ntdll::NtWaitForSingleObject);
		sys.RegisterSystemCodeHook("ntdll!NtWow64ReadVirtualMemory64", APIHooks::Ntdll::NtWow64ReadVirtualMemory64);
		sys.RegisterSystemCodeHook("ntdll!NtWow64WriteVirtualMemory64", APIHooks::Ntdll::NtWow64WriteVirtualMemory64);
		sys.RegisterSystemCodeHook("ntdll!NtWriteFile", APIHooks::Ntdll::NtWriteFile);
		sys.RegisterSystemCodeHook("ntdll!NtWriteVirtualMemory", APIHooks::Ntdll::NtWriteVirtualMemory);
		sys.RegisterSystemCodeHook("ntdll!NtYieldExecution", APIHooks::Ntdll::NtYieldExecution);
		sys.RegisterSystemCodeHook("ntdll!RtlAcquireSRWLockExclusive", APIHooks::Ntdll::RtlAcquireSRWLockExclusive);
		sys.RegisterSystemCodeHook("ntdll!RtlAddFunctionTable", APIHooks::Ntdll::RtlAddFunctionTable);
		sys.RegisterSystemCodeHook("ntdll!RtlAddGrowableFunctionTable", APIHooks::Ntdll::RtlAddGrowableFunctionTable);
		sys.RegisterSystemCodeHook("ntdll!RtlAddVectoredExceptionHandler", APIHooks::Ntdll::RtlAddVectoredExceptionHandler);
		sys.RegisterSystemCodeHook("ntdll!RtlAllocateHeap", APIHooks::Ntdll::RtlAllocateHeap);
		sys.RegisterSystemCodeHook("ntdll!RtlCaptureContext", APIHooks::Ntdll::RtlCaptureContext);
		sys.RegisterSystemCodeHook("ntdll!RtlCompareMemory", APIHooks::Ntdll::RtlCompareMemory);
		sys.RegisterSystemCodeHook("ntdll!memcmp", APIHooks::Ntdll::Memcmp);
		sys.RegisterSystemCodeHook("ntdll!RtlCompressBuffer", APIHooks::Ntdll::RtlCompressBuffer);
		sys.RegisterSystemCodeHook("ntdll!RtlCopyMemory", APIHooks::Ntdll::RtlCopyMemory);
		sys.RegisterSystemCodeHook("ntdll!RtlCreateHeap", APIHooks::Ntdll::RtlCreateHeap);
		sys.RegisterSystemCodeHook("ntdll!RtlDestroyHeap", APIHooks::Ntdll::RtlDestroyHeap);
		sys.RegisterSystemCodeHook("ntdll!RtlCreateUserProcess", APIHooks::Ntdll::NtCreateProcess);
		sys.RegisterSystemCodeHook("ntdll!RtlCreateUserThread", APIHooks::Ntdll::RtlCreateUserThread);
		sys.RegisterSystemCodeHook("ntdll!RtlDecodePointer", APIHooks::Ntdll::RtlDecodePointer);
		sys.RegisterSystemCodeHook("ntdll!RtlDecompressBuffer", APIHooks::Ntdll::RtlDecompressBuffer);
		sys.RegisterSystemCodeHook("ntdll!RtlDeleteCriticalSection", APIHooks::Ntdll::RtlDeleteCriticalSection);
		sys.RegisterSystemCodeHook("ntdll!RtlDeleteFunctionTable", APIHooks::Ntdll::RtlDeleteFunctionTable);
		sys.RegisterSystemCodeHook("ntdll!RtlDeleteGrowableFunctionTable", APIHooks::Ntdll::RtlDeleteGrowableFunctionTable);
		sys.RegisterSystemCodeHook("ntdll!RtlDispatchException", APIHooks::Ntdll::RtlDispatchException);
		sys.RegisterSystemCodeHook("ntdll!RtlDllShutdownInProgress", APIHooks::Ntdll::RtlDllShutdownInProgress);
		sys.RegisterSystemCodeHook("ntdll!RtlDosPathNameToNtPathName_U", APIHooks::Ntdll::RtlDosPathNameToNtPathName_U);
		sys.RegisterSystemCodeHook("ntdll!RtlEncodePointer", APIHooks::Ntdll::RtlEncodePointer);
		sys.RegisterSystemCodeHook("ntdll!RtlEnterCriticalSection", APIHooks::Ntdll::RtlEnterCriticalSection);
		sys.RegisterSystemCodeHook("ntdll!RtlFlsGetValue2", APIHooks::Ntdll::RtlFlsGetValue2);
		sys.RegisterSystemCodeHook("ntdll!RtlFreeHeap", APIHooks::Ntdll::RtlFreeHeap);
		sys.RegisterSystemCodeHook("ntdll!RtlGetVersion", APIHooks::Ntdll::RtlGetVersion);
		sys.RegisterSystemCodeHook("ntdll!RtlGrowFunctionTable", APIHooks::Ntdll::RtlGrowFunctionTable);
		sys.RegisterSystemCodeHook("ntdll!RtlInitializeCriticalSection", APIHooks::Ntdll::RtlInitializeCriticalSection);
		sys.RegisterSystemCodeHook("ntdll!RtlInitializeSListHead", APIHooks::Ntdll::RtlInitializeSListHead);
		sys.RegisterSystemCodeHook("ntdll!RtlInitUnicodeString", APIHooks::Ntdll::RtlInitUnicodeString);
		sys.RegisterSystemCodeHook("ntdll!RtlInstallFunctionTableCallback", APIHooks::Ntdll::RtlInstallFunctionTableCallback);
		sys.RegisterSystemCodeHook("ntdll!RtlLeaveCriticalSection", APIHooks::Ntdll::RtlLeaveCriticalSection);
		sys.RegisterSystemCodeHook("ntdll!RtlLookupFunctionEntry", APIHooks::Ntdll::RtlLookupFunctionEntry);
		sys.RegisterSystemCodeHook("ntdll!RtlMoveMemory", APIHooks::Ntdll::RtlMoveMemory);
		sys.RegisterSystemCodeHook("ntdll!RtlPcToFileHeader", APIHooks::Ntdll::RtlPcToFileHeader);
		sys.RegisterSystemCodeHook("ntdll!RtlQueryPerformanceFrequency", APIHooks::Ntdll::RtlQueryPerformanceFrequency);
		sys.RegisterSystemCodeHook("ntdll!RtlRaiseException", APIHooks::Ntdll::RtlRaiseException);
		sys.RegisterSystemCodeHook("ntdll!RtlReAllocateHeap", APIHooks::Ntdll::RtlReAllocateHeap);
		sys.RegisterSystemCodeHook("ntdll!RtlSizeHeap", APIHooks::Ntdll::RtlSizeHeap);
		sys.RegisterSystemCodeHook("ntdll!RtlReleaseSRWLockExclusive", APIHooks::Ntdll::RtlReleaseSRWLockExclusive);
		sys.RegisterSystemCodeHook("ntdll!RtlRemoveVectoredExceptionHandler", APIHooks::Ntdll::RtlRemoveVectoredExceptionHandler);
		sys.RegisterSystemCodeHook("ntdll!RtlReportSilentProcessExit", APIHooks::Ntdll::RtlReportSilentProcessExit);
		sys.RegisterSystemCodeHook("ntdll!RtlRestoreContext", APIHooks::Ntdll::RtlRestoreContext);
		sys.RegisterSystemCodeHook("ntdll!RtlRunOnceInitialize", APIHooks::Ntdll::RtlRunOnceInitialize);
		sys.RegisterSystemCodeHook("ntdll!RtlSetCurrentTransaction", APIHooks::Ntdll::RtlSetCurrentTransaction);
		sys.RegisterSystemCodeHook("ntdll!RtlSetLastWin32Error", APIHooks::Kernel32::SetLastError);
		sys.RegisterSystemCodeHook("ntdll!RtlSetProcessIsCritical", APIHooks::Ntdll::RtlSetProcessIsCritical);
		sys.RegisterSystemCodeHook("ntdll!RtlUnwind", APIHooks::Ntdll::RtlUnwind);
		sys.RegisterSystemCodeHook("ntdll!RtlUnwindEx", APIHooks::Ntdll::RtlUnwindEx);
		sys.RegisterSystemCodeHook("ntdll!RtlUserThreadStart", APIHooks::Ntdll::RtlUserThreadStart);
		sys.RegisterSystemCodeHook("ntdll!RtlVerifyVersionInfo", APIHooks::Ntdll::RtlVerifyVersionInfo);
		sys.RegisterSystemCodeHook("ntdll!RtlVirtualUnwind", APIHooks::Ntdll::RtlVirtualUnwind);
		sys.RegisterSystemCodeHook("ntdll!RtlVirtualUnwind2", APIHooks::Ntdll::RtlVirtualUnwind2);
		sys.RegisterSystemCodeHook("ntdll!RtlWakeAllConditionVariable", APIHooks::Ntdll::RtlWakeAllConditionVariable);
		sys.RegisterSystemCodeHook("ntdll!RtlWow64GetThreadContext", APIHooks::Ntdll::RtlWow64GetThreadContext);
		sys.RegisterSystemCodeHook("ntdll!RtlWow64SetThreadContext", APIHooks::Ntdll::RtlWow64SetThreadContext);
		sys.RegisterSystemCodeHook("ntdll!vDbgPrintExWithPrefixInternal", APIHooks::Ntdll::VDbgPrintExWithPrefixInternal);
		sys.RegisterSystemCodeHook("ntdll!VerSetConditionMask", APIHooks::Ntdll::VerSetConditionMask);
		sys.RegisterSystemCodeHook("ntdll!ZwAdjustPrivilegesToken", APIHooks::Ntdll::NtAdjustPrivilegesToken);
		sys.RegisterSystemCodeHook("ntdll!ZwAlertResumeThread", APIHooks::Ntdll::NtAlertResumeThread);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateDirectoryObject", APIHooks::Ntdll::NtCreateDirectoryObject);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateFile", APIHooks::Ntdll::NtCreateFile);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateKey", APIHooks::Ntdll::NtCreateKey);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateNamedPipeFile", APIHooks::Ntdll::NtCreateNamedPipeFile);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateProcess", APIHooks::Ntdll::NtCreateProcess);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateProcessEx", APIHooks::Ntdll::NtCreateProcess);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateSection", APIHooks::Ntdll::NtCreateSection);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateThread", APIHooks::Ntdll::NtCreateThread);
		sys.RegisterSystemCodeHook("ntdll!ZwCreateUserProcess", APIHooks::Ntdll::NtCreateProcess);
		sys.RegisterSystemCodeHook("ntdll!ZwDelayExecution", APIHooks::Ntdll::NtDelayExecution);
		sys.RegisterSystemCodeHook("ntdll!ZwDeleteFile", APIHooks::Ntdll::NtDeleteFile);
		sys.RegisterSystemCodeHook("ntdll!ZwDeleteKey", APIHooks::Ntdll::NtDeleteKey);
		sys.RegisterSystemCodeHook("ntdll!ZwDeleteValueKey", APIHooks::Ntdll::NtDeleteValueKey);
		sys.RegisterSystemCodeHook("ntdll!ZwGetCurrentProcessorNumber", APIHooks::Ntdll::ZwGetCurrentProcessorNumber);
		sys.RegisterSystemCodeHook("ntdll!ZwLoadDriver", APIHooks::Ntdll::NtLoadDriver);
		sys.RegisterSystemCodeHook("ntdll!ZwOpenDirectoryObject", APIHooks::Ntdll::NtOpenDirectoryObject);
		sys.RegisterSystemCodeHook("ntdll!ZwOpenFile", APIHooks::Ntdll::NtOpenFile);
		sys.RegisterSystemCodeHook("ntdll!ZwOpenKey", APIHooks::Ntdll::NtOpenKey);
		sys.RegisterSystemCodeHook("ntdll!ZwOpenKeyEx", APIHooks::Ntdll::NtOpenKey);
		sys.RegisterSystemCodeHook("ntdll!ZwOpenProcess", APIHooks::Ntdll::NtOpenProcess);
		sys.RegisterSystemCodeHook("ntdll!ZwOpenProcessToken", APIHooks::Ntdll::NtOpenProcessToken);
		sys.RegisterSystemCodeHook("ntdll!ZwOpenSection", APIHooks::Ntdll::NtOpenSection);
		sys.RegisterSystemCodeHook("ntdll!ZwOpenThread", APIHooks::Ntdll::NtOpenThread);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryAttributesFile", APIHooks::Ntdll::NtQueryAttributesFile);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryDirectoryFile", APIHooks::Ntdll::NtQueryDirectoryFile);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryDirectoryObject", APIHooks::Ntdll::NtQueryDirectoryObject);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryFullAttributesFile", APIHooks::Ntdll::NtQueryFullAttributesFile);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryInformationFile", APIHooks::Ntdll::NtQueryInformationFile);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryInformationToken", APIHooks::Ntdll::NtQueryInformationToken);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryKey", APIHooks::Ntdll::NtQueryKey);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryPerformanceCounter", APIHooks::Ntdll::NtQueryPerformanceCounter);
		sys.RegisterSystemCodeHook("ntdll!ZwQuerySystemEnvironmentValueEx", APIHooks::Ntdll::NtQuerySystemEnvironmentValueEx);
		sys.RegisterSystemCodeHook("ntdll!ZwQuerySystemInformation", APIHooks::Ntdll::NtQuerySystemInformation);
		sys.RegisterSystemCodeHook("ntdll!ZwQuerySystemTime", APIHooks::Ntdll::NtQuerySystemTime);
		sys.RegisterSystemCodeHook("ntdll!ZwQueryVolumeInformationFile", APIHooks::Ntdll::NtQueryVolumeInformationFile);
		sys.RegisterSystemCodeHook("ntdll!ZwReadFile", APIHooks::Ntdll::NtReadFile);
		sys.RegisterSystemCodeHook("ntdll!ZwReadVirtualMemory", APIHooks::Ntdll::NtReadVirtualMemory);
		sys.RegisterSystemCodeHook("ntdll!ZwResumeProcess", APIHooks::Ntdll::NtResumeProcess);
		sys.RegisterSystemCodeHook("ntdll!ZwResumeThread", APIHooks::Ntdll::NtResumeThread);
		sys.RegisterSystemCodeHook("ntdll!ZwSetInformationFile", APIHooks::Ntdll::NtSetInformationFile);
		sys.RegisterSystemCodeHook("ntdll!ZwSetSystemEnvironmentValueEx", APIHooks::Ntdll::NtSetSystemEnvironmentValueEx);
		sys.RegisterSystemCodeHook("ntdll!ZwSetSystemPowerState", APIHooks::Ntdll::NtSetSystemPowerState);
		sys.RegisterSystemCodeHook("ntdll!ZwSetTimer", APIHooks::Ntdll::NtSetTimer);
		sys.RegisterSystemCodeHook("ntdll!ZwSetTimerEx", APIHooks::Ntdll::NtSetTimerEx);
		sys.RegisterSystemCodeHook("ntdll!ZwSetValueKey", APIHooks::Ntdll::NtSetValueKey);
		sys.RegisterSystemCodeHook("ntdll!ZwShutdownSystem", APIHooks::Ntdll::NtShutdownSystem);
		sys.RegisterSystemCodeHook("ntdll!ZwSuspendProcess", APIHooks::Ntdll::NtSuspendProcess);
		sys.RegisterSystemCodeHook("ntdll!ZwSuspendThread", APIHooks::Ntdll::NtSuspendThread);
		sys.RegisterSystemCodeHook("ntdll!ZwTerminateProcess", APIHooks::Ntdll::NtTerminateProcess);
		sys.RegisterSystemCodeHook("ntdll!ZwTerminateThread", APIHooks::Ntdll::NtTerminateThread);
		sys.RegisterSystemCodeHook("ntdll!ZwWriteFile", APIHooks::Ntdll::NtWriteFile);
	}

	/**
	 * @brief Registers the default ntoskrnl kernel-mode export hooks.
	 * @param kernel The WindowsKernel instance.
	 */
	void RegisterDefaultNtoskrnlHooks(WindowsKernel& kernel) {
		kernel.RegisterKernelHook("ntoskrnl!IoCreateDevice", KernelHooks::IoCreateDevice);
		kernel.RegisterKernelHook("ntoskrnl!IoCreateSymbolicLink", KernelHooks::IoCreateSymbolicLink);
		kernel.RegisterKernelHook("ntoskrnl!ObRegisterCallbacks", KernelHooks::ObRegisterCallbacks);
		kernel.RegisterKernelHook("ntoskrnl!ObUnRegisterCallbacks", KernelHooks::ObUnRegisterCallbacks);
		kernel.RegisterKernelHook("ntoskrnl!PsSetCreateProcessNotifyRoutine", KernelHooks::PsSetCreateProcessNotifyRoutine);
		kernel.RegisterKernelHook("ntoskrnl!PsSetCreateProcessNotifyRoutineEx", KernelHooks::PsSetCreateProcessNotifyRoutineEx);
		kernel.RegisterKernelHook("ntoskrnl!RtlInitUnicodeString", APIHooks::Ntdll::RtlInitUnicodeString);
	}

	/**
	 * @brief Registers the default Ole32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultOle32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("ole32!CLSIDFromProgID", APIHooks::Ole32::ClsidFromProgID);
		sys.RegisterSystemCodeHook("ole32!CLSIDFromProgIDEx", APIHooks::Ole32::ClsidFromProgIDEx);
		sys.RegisterSystemCodeHook("ole32!CoCreateInstance", APIHooks::Combase::CoCreateInstance);
		sys.RegisterSystemCodeHook("ole32!CoCreateInstanceEx", APIHooks::Combase::CoCreateInstanceEx);
		sys.RegisterSystemCodeHook("ole32!CoGetClassObject", APIHooks::Combase::CoGetClassObject);
		sys.RegisterSystemCodeHook("ole32!CoGetObject", APIHooks::Combase::CoGetObject);
		sys.RegisterSystemCodeHook("ole32!MkParseDisplayName", APIHooks::Ole32::MkParseDisplayName);
		sys.RegisterSystemCodeHook("ole32!OleConvertOLESTREAMToIStorage", APIHooks::Ole32::OleConvertOLESTREAMToIStorage);
	}

	/**
	 * @brief Registers the default Oleaut32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultOleaut32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("oleaut32!SysAllocString", APIHooks::Oleaut32::SysAllocString);
		sys.RegisterSystemCodeHook("oleaut32!SysFreeString", APIHooks::Oleaut32::SysFreeString);
		sys.RegisterSystemCodeHook("oleaut32!VarBstrCat", APIHooks::Oleaut32::VarBstrCat);
	}

	/**
	 * @brief Registers the default Psapi hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultPsapiHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("psapi!EnumProcessModules", APIHooks::Kernel32::EnumProcessModules);
		sys.RegisterSystemCodeHook("psapi!EnumProcessModulesEx", APIHooks::Kernel32::EnumProcessModulesEx);
		sys.RegisterSystemCodeHook("psapi!GetModuleBaseNameA", APIHooks::Kernel32::GetModuleBaseNameA);
		sys.RegisterSystemCodeHook("psapi!GetModuleFileNameExA", APIHooks::Kernel32::GetModuleFileNameExA);
	}

	/**
	 * @brief Registers the default Rasapi32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultRasapi32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("rasapi32!RasConnectionNotificationW", APIHooks::Rasapi32::RasConnectionNotificationW);
		sys.RegisterSystemCodeHook("rasapi32!RasValidateEntryNameW", APIHooks::Rasapi32::RasValidateEntryNameW);
	}

	/**
	 * @brief Registers the default Rpcrt4 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultRpcrt4Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("rpcrt4!UuidFromStringA", APIHooks::Rpcrt4::UuidFromStringA);
	}

	/**
	 * @brief Registers the default Rstrtmgr hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultRstrtmgrHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("rstrtmgr!RmStartSession", APIHooks::Rstrtmgr::RmStartSession);
	}

	/**
	 * @brief Registers the default Sechost hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultSechostHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("sechost!ControlService", APIHooks::Advapi32::ControlService);
		sys.RegisterSystemCodeHook("sechost!CreateServiceA", APIHooks::Advapi32::CreateServiceA);
		sys.RegisterSystemCodeHook("sechost!CreateServiceW", APIHooks::Advapi32::CreateServiceW);
		sys.RegisterSystemCodeHook("sechost!DeleteService", APIHooks::Advapi32::DeleteService);
		sys.RegisterSystemCodeHook("sechost!OpenSCManagerA", APIHooks::Advapi32::OpenSCManagerA);
		sys.RegisterSystemCodeHook("sechost!OpenSCManagerW", APIHooks::Advapi32::OpenSCManagerW);
		sys.RegisterSystemCodeHook("sechost!OpenServiceA", APIHooks::Advapi32::OpenServiceA);
		sys.RegisterSystemCodeHook("sechost!OpenServiceW", APIHooks::Advapi32::OpenServiceW);
		sys.RegisterSystemCodeHook("sechost!StartServiceA", APIHooks::Advapi32::StartServiceA);
		sys.RegisterSystemCodeHook("sechost!StartServiceW", APIHooks::Advapi32::StartServiceW);
	}

	/**
	 * @brief Registers the default Setupapi hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultSetupapiHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("setupapi!IsUserAdmin", APIHooks::Setupapi::IsUserAdmin);
		sys.RegisterSystemCodeHook("setupapi!SetupDiBuildDriverInfoList", APIHooks::Setupapi::SetupDiBuildDriverInfoList);
		sys.RegisterSystemCodeHook("setupapi!SetupDiGetClassDevsA", APIHooks::Setupapi::SetupDiGetClassDevsA);
		sys.RegisterSystemCodeHook("setupapi!SetupDiGetClassDevsW", APIHooks::Setupapi::SetupDiGetClassDevsW);
		sys.RegisterSystemCodeHook("setupapi!SetupDiGetDeviceRegistryPropertyA", APIHooks::Setupapi::SetupDiGetDeviceRegistryPropertyA);
		sys.RegisterSystemCodeHook("setupapi!SetupDiGetDeviceRegistryPropertyW", APIHooks::Setupapi::SetupDiGetDeviceRegistryPropertyW);
	}

	/**
	 * @brief Registers the default Shcore hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultShcoreHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("shcore!CommandLineToArgvW", APIHooks::Shell32::CommandLineToArgvW);
	}

	/**
	 * @brief Registers the default Shell32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultShell32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("shell32!CommandLineToArgvW", APIHooks::Shell32::CommandLineToArgvW);
		sys.RegisterSystemCodeHook("shell32!ShellExecuteA", APIHooks::Shell32::ShellExecuteA);
		sys.RegisterSystemCodeHook("shell32!ShellExecuteExA", APIHooks::Shell32::ShellExecuteExA);
		sys.RegisterSystemCodeHook("shell32!ShellExecuteExW", APIHooks::Shell32::ShellExecuteExW);
		sys.RegisterSystemCodeHook("shell32!SHGetFileInfoW", APIHooks::Shell32::ShGetFileInfoW);
		sys.RegisterSystemCodeHook("shell32!SHGetFolderPathW", APIHooks::Shell32::ShGetFolderPathW);
		sys.RegisterSystemCodeHook("shell32!SHGetKnownFolderPath", APIHooks::Shell32::ShGetKnownFolderPath);
	}

	/**
	 * @brief Registers the default Shlwapi hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultShlwapiHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("shlwapi!PathFileExistsA", APIHooks::Shlwapi::PathFileExistsA);
		sys.RegisterSystemCodeHook("shlwapi!StrCmpNICW", APIHooks::Shlwapi::StrCmpNICW);
		sys.RegisterSystemCodeHook("shlwapi!UrlCanonicalizeW", APIHooks::Shlwapi::UrlCanonicalizeW);
	}

	/**
	 * @brief Registers the default Ucrtbase hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultUcrtbaseHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("ucrtbase!__acrt_iob_func", APIHooks::Ucrtbase::Acrt_iob_func);
		sys.RegisterSystemCodeHook("ucrtbase!__p___argc", APIHooks::Ucrtbase::P_argc);
		sys.RegisterSystemCodeHook("ucrtbase!__p___argv", APIHooks::Ucrtbase::P_argv);
		sys.RegisterSystemCodeHook("ucrtbase!__p__commode", APIHooks::Ucrtbase::P_commode);
		sys.RegisterSystemCodeHook("ucrtbase!__p__fmode", APIHooks::Ucrtbase::P_fmode);
		sys.RegisterSystemCodeHook("ucrtbase!__stdio_common_vfprintf", APIHooks::Ucrtbase::Stdio_common_vfprintf);
		sys.RegisterSystemCodeHook("ucrtbase!__stdio_common_vsprintf", APIHooks::Ucrtbase::Stdio_common_vsprintf);
		sys.RegisterSystemCodeHook("ucrtbase!_exit", APIHooks::Kernel32::ExitProcess("_exit"));
		sys.RegisterSystemCodeHook("ucrtbase!_initterm", APIHooks::Ucrtbase::Intiterm);
		sys.RegisterSystemCodeHook("ucrtbase!_initterm_e", APIHooks::Ucrtbase::Initterm_e);
		sys.RegisterSystemCodeHook("ucrtbase!_seh_filter_exe", APIHooks::Ucrtbase::Seh_filter_exe);
		sys.RegisterSystemCodeHook("ucrtbase!_write", APIHooks::Ucrtbase::Write);
		sys.RegisterSystemCodeHook("ucrtbase!abort", APIHooks::Kernel32::ExitProcess("abort"));
		sys.RegisterSystemCodeHook("ucrtbase!exit", APIHooks::Kernel32::ExitProcess("exit"));
		sys.RegisterSystemCodeHook("ucrtbase!free", APIHooks::Ucrtbase::Free);
		sys.RegisterSystemCodeHook("ucrtbase!malloc", APIHooks::Ucrtbase::Malloc);
		sys.RegisterSystemCodeHook("ucrtbase!srand", APIHooks::Msvcrt::Srand);
		sys.RegisterSystemCodeHook("ucrtbase!strcpy_s", APIHooks::Ucrtbase::Strcpy_s);
		sys.RegisterSystemCodeHook("ucrtbase!strlen", APIHooks::Ucrtbase::Strlen);
		sys.RegisterSystemCodeHook("ucrtbase!system", APIHooks::Msvcrt::System);
	}

	/**
	 * @brief Registers the default Urlmon hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultUrlmonHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("urlmon!FindFirstUrlCacheEntryA", APIHooks::Urlmon::FindFirstUrlCacheEntryA);
		sys.RegisterSystemCodeHook("urlmon!FindNextUrlCacheEntryA", APIHooks::Urlmon::FindNextUrlCacheEntryA);
	}

	/**
	 * @brief Registers the default User32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultUser32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("user32!BringWindowToTop", APIHooks::User32::BringWindowToTop);
		sys.RegisterSystemCodeHook("user32!CallNextHookEx", APIHooks::User32::CallNextHookEx);
		sys.RegisterSystemCodeHook("user32!CallWindowProcA", APIHooks::User32::CallWindowProcA);
		sys.RegisterSystemCodeHook("user32!ChangeWindowMessageFilter", APIHooks::User32::ChangeWindowMessageFilter);
		sys.RegisterSystemCodeHook("user32!CreateWindowA", APIHooks::User32::CreateWindowA);
		sys.RegisterSystemCodeHook("user32!CreateWindowExA", APIHooks::User32::CreateWindowExA);
		sys.RegisterSystemCodeHook("user32!CreateWindowExW", APIHooks::User32::CreateWindowExW);
		sys.RegisterSystemCodeHook("user32!CreateWindowW", APIHooks::User32::CreateWindowW);
		sys.RegisterSystemCodeHook("user32!DestroyWindow", APIHooks::User32::DestroyWindow);
		sys.RegisterSystemCodeHook("user32!DispatchMessageA", APIHooks::User32::DispatchMessageA);
		sys.RegisterSystemCodeHook("user32!DispatchMessageW", APIHooks::User32::DispatchMessageW);
		sys.RegisterSystemCodeHook("user32!EnumDesktopWindows", APIHooks::User32::EnumDesktopWindows);
		sys.RegisterSystemCodeHook("user32!EnumWindows", APIHooks::User32::EnumWindows);
		sys.RegisterSystemCodeHook("user32!ExitWindowsEx", APIHooks::User32::ExitWindowsEx);
		sys.RegisterSystemCodeHook("user32!GetCursorPos", APIHooks::User32::GetCursorPos);
		sys.RegisterSystemCodeHook("user32!GetDC", APIHooks::User32::GetDC);
		sys.RegisterSystemCodeHook("user32!GetDCEx", APIHooks::User32::GetDCEx);
		sys.RegisterSystemCodeHook("user32!GetDesktopWindow", APIHooks::User32::GetDesktopWindow);
		sys.RegisterSystemCodeHook("user32!GetForegroundWindow", APIHooks::User32::GetForegroundWindow);
		sys.RegisterSystemCodeHook("user32!GetLastInputInfo", APIHooks::User32::GetLastInputInfo);
		sys.RegisterSystemCodeHook("user32!GetMessageA", APIHooks::User32::GetMessageA);
		sys.RegisterSystemCodeHook("user32!GetMessageW", APIHooks::User32::GetMessageW);
		sys.RegisterSystemCodeHook("user32!GetProcessWindowStation", APIHooks::User32::GetProcessWindowStation);
		sys.RegisterSystemCodeHook("user32!GetWindowDC", APIHooks::User32::GetWindowDC);
		sys.RegisterSystemCodeHook("user32!MsgWaitForMultipleObjectsEx", APIHooks::User32::MsgWaitForMultipleObjectsEx);
		sys.RegisterSystemCodeHook("user32!PeekMessageA", APIHooks::User32::PeekMessageA);
		sys.RegisterSystemCodeHook("user32!PeekMessageW", APIHooks::User32::PeekMessageW);
		sys.RegisterSystemCodeHook("user32!PostMessageA", APIHooks::User32::PostMessageA);
		sys.RegisterSystemCodeHook("user32!PostMessageW", APIHooks::User32::PostMessageW);
		sys.RegisterSystemCodeHook("user32!PostQuitMessage", APIHooks::User32::PostQuitMessage);
		sys.RegisterSystemCodeHook("user32!PostThreadMessageA", APIHooks::User32::PostThreadMessageA);
		sys.RegisterSystemCodeHook("user32!PostThreadMessageW", APIHooks::User32::PostThreadMessageW);
		sys.RegisterSystemCodeHook("user32!RegisterClassExA", APIHooks::User32::RegisterClassExA);
		sys.RegisterSystemCodeHook("user32!RegisterClassExW", APIHooks::User32::RegisterClassExW);
		sys.RegisterSystemCodeHook("user32!SendMessageA", APIHooks::User32::SendMessageA);
		sys.RegisterSystemCodeHook("user32!SendMessageCallbackA", APIHooks::User32::SendMessageCallbackA);
		sys.RegisterSystemCodeHook("user32!SendMessageTimeoutA", APIHooks::User32::SendMessageTimeoutA);
		sys.RegisterSystemCodeHook("user32!SendMessageW", APIHooks::User32::SendMessageW);
		sys.RegisterSystemCodeHook("user32!SendNotifyMessageA", APIHooks::User32::SendNotifyMessage);
		sys.RegisterSystemCodeHook("user32!SendNotifyMessageW", APIHooks::User32::SendNotifyMessage);
		sys.RegisterSystemCodeHook("user32!SetClipboardData", APIHooks::User32::SetClipboardData);
		sys.RegisterSystemCodeHook("user32!SetCursorPos", APIHooks::User32::SetCursorPos);
		sys.RegisterSystemCodeHook("user32!SetFocus", APIHooks::User32::SetFocus);
		sys.RegisterSystemCodeHook("user32!SetForegroundWindow", APIHooks::User32::SetForegroundWindow);
		sys.RegisterSystemCodeHook("user32!SetPhysicalCursorPos", APIHooks::User32::SetCursorPos);
		sys.RegisterSystemCodeHook("user32!SetWindowLongA", APIHooks::User32::SetWindowLongA);
		sys.RegisterSystemCodeHook("user32!SetWindowLongPtrA", APIHooks::User32::SetWindowLongPtrA);
		sys.RegisterSystemCodeHook("user32!SetWindowLongPtrW", APIHooks::User32::SetWindowLongPtrW);
		sys.RegisterSystemCodeHook("user32!SetWindowLongW", APIHooks::User32::SetWindowLongW);
		sys.RegisterSystemCodeHook("user32!SetWindowsHookExA", APIHooks::User32::SetWindowsHookEx);
		sys.RegisterSystemCodeHook("user32!SetWindowsHookExW", APIHooks::User32::SetWindowsHookEx);
		sys.RegisterSystemCodeHook("user32!ShowWindow", APIHooks::User32::ShowWindow);
		sys.RegisterSystemCodeHook("user32!SystemParametersInfoA", APIHooks::User32::SystemParametersInfoA);
		sys.RegisterSystemCodeHook("user32!SystemParametersInfoW", APIHooks::User32::SystemParametersInfoW);
		sys.RegisterSystemCodeHook("user32!TranslateMessage", APIHooks::User32::TranslateMessage);
		sys.RegisterSystemCodeHook("user32!UnhookWindowsHookEx", APIHooks::User32::UnhookWindowsHookEx);
		sys.RegisterSystemCodeHook("user32!wsprintfA", APIHooks::Kernel32::WsprintfA);
	}

	/**
	 * @brief Registers the default Vbe7 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultVbe7Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("vbe7!rtcCreateObject2", APIHooks::Vbe7::RtcCreateObject2);
		sys.RegisterSystemCodeHook("vbe7!rtcEnvironBstr", APIHooks::Vbe7::RtcEnvironBstr);
	}

	/**
	 * @brief Registers the default vcruntime140 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultVcruntimeHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("vcruntime140!__C_specific_handler", APIHooks::Vcruntime140::CSpecificHandler);
		sys.RegisterSystemCodeHook("vcruntime140!__CxxFrameHandler3", APIHooks::Vcruntime140::CxxFrameHandler3);
		sys.RegisterSystemCodeHook("vcruntime140!__CxxFrameHandler4", APIHooks::Vcruntime140::CxxFrameHandler4);
		sys.RegisterSystemCodeHook("vcruntime140!_CxxThrowException", APIHooks::Vcruntime140::CxxThrowException);
	}

	/**
	 * @brief Registers the default vcruntime140_1 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultVcruntime1Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("vcruntime140_1!__C_specific_handler", APIHooks::Vcruntime140::CSpecificHandler);
		sys.RegisterSystemCodeHook("vcruntime140_1!__CxxFrameHandler4", APIHooks::Vcruntime140::CxxFrameHandler4);
		sys.RegisterSystemCodeHook("vcruntime140_1!_CxxThrowException", APIHooks::Vcruntime140::CxxThrowException);
	}

	/**
	 * @brief Registers the default Version hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultVersionHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("version!GetFileVersionInfoSizeW", APIHooks::Version::GetFileVersionInfoSizeW);
		sys.RegisterSystemCodeHook("version!GetFileVersionInfoW", APIHooks::Version::GetFileVersionInfoW);
	}

	/**
	 * @brief Registers the default WinHttp hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultWinHttpHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("winhttp!WinHttpConnect", APIHooks::Winhttp::WinHttpConnect);
		sys.RegisterSystemCodeHook("winhttp!WinHttpOpen", APIHooks::Winhttp::WinHttpOpen);
		sys.RegisterSystemCodeHook("winhttp!WinHttpOpenRequest", APIHooks::Winhttp::WinHttpOpenRequest);
		sys.RegisterSystemCodeHook("winhttp!WinHttpQueryHeaders", APIHooks::Winhttp::WinHttpQueryHeaders);
	}

	/**
	 * @brief Registers the default WinInet hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultWinInetHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("wininet!HttpOpenRequestA", APIHooks::Wininet::HttpOpenRequestA);
		sys.RegisterSystemCodeHook("wininet!HttpOpenRequestW", APIHooks::Wininet::HttpOpenRequestW);
		sys.RegisterSystemCodeHook("wininet!HttpQueryInfoA", APIHooks::Wininet::HttpQueryInfo);
		sys.RegisterSystemCodeHook("wininet!HttpQueryInfoW", APIHooks::Wininet::HttpQueryInfo);
		sys.RegisterSystemCodeHook("wininet!InternetConnectA", APIHooks::Wininet::InternetConnectA);
		sys.RegisterSystemCodeHook("wininet!InternetConnectW", APIHooks::Wininet::InternetConnectW);
		sys.RegisterSystemCodeHook("wininet!InternetOpenA", APIHooks::Wininet::InternetOpenA);
		sys.RegisterSystemCodeHook("wininet!InternetOpenUrlA", APIHooks::Wininet::InternetOpenUrlA);
		sys.RegisterSystemCodeHook("wininet!InternetOpenUrlW", APIHooks::Wininet::InternetOpenUrlW);
		sys.RegisterSystemCodeHook("wininet!InternetOpenW", APIHooks::Wininet::InternetOpenW);
	}

	/**
	 * @brief Registers the default Winmm hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultWinmmHooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("winmm!timeGetTime", APIHooks::Winmm::TimeGetTime);
		sys.RegisterSystemCodeHook("winmm!timeSetEvent", APIHooks::Winmm::TimeSetEvent);
	}

	/**
	 * @brief Registers the default Ws2_32 (Winsock) hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultWs2_32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("ws2_32!Accept", APIHooks::Ws2_32::Accept);
		sys.RegisterSystemCodeHook("ws2_32!accept", APIHooks::Ws2_32::Accept);
		sys.RegisterSystemCodeHook("ws2_32!closesocket", APIHooks::Ws2_32::Closesocket);
		sys.RegisterSystemCodeHook("ws2_32!connect", APIHooks::Ws2_32::Connect);
		sys.RegisterSystemCodeHook("ws2_32!freeaddrinfo", APIHooks::Ws2_32::Freeaddrinfo);
		sys.RegisterSystemCodeHook("ws2_32!getaddrinfo", APIHooks::Ws2_32::Getaddrinfo);
		sys.RegisterSystemCodeHook("ws2_32!GetAddrInfoExW", APIHooks::Ws2_32::GetAddrInfoExW);
		sys.RegisterSystemCodeHook("ws2_32!GetAddrInfoW", APIHooks::Ws2_32::GetAddrInfoW);
		sys.RegisterSystemCodeHook("ws2_32!gethostbyname", APIHooks::Ws2_32::Gethostbyname);
		sys.RegisterSystemCodeHook("ws2_32!Gethostname", APIHooks::Ws2_32::Gethostname);
		sys.RegisterSystemCodeHook("ws2_32!gethostname", APIHooks::Ws2_32::Gethostname);
		sys.RegisterSystemCodeHook("ws2_32!recv", APIHooks::Ws2_32::Recv);
		sys.RegisterSystemCodeHook("ws2_32!recvfrom", APIHooks::Ws2_32::Recvfrom);
		sys.RegisterSystemCodeHook("ws2_32!send", APIHooks::Ws2_32::Send);
		sys.RegisterSystemCodeHook("ws2_32!sendto", APIHooks::Ws2_32::Sendto);
		sys.RegisterSystemCodeHook("ws2_32!shutdown", APIHooks::Ws2_32::Shutdown);
		sys.RegisterSystemCodeHook("ws2_32!socket", APIHooks::Ws2_32::Socket);
		sys.RegisterSystemCodeHook("ws2_32!WSAAccept", APIHooks::Ws2_32::Accept);
		sys.RegisterSystemCodeHook("ws2_32!WSAConnect", APIHooks::Ws2_32::WSAConnect);
		sys.RegisterSystemCodeHook("ws2_32!WSAConnectByList", APIHooks::Ws2_32::WSAConnectByNameW);
		sys.RegisterSystemCodeHook("ws2_32!WSAConnectByNameW", APIHooks::Ws2_32::WSAConnectByNameW);
		sys.RegisterSystemCodeHook("ws2_32!WSAGetLastError", APIHooks::Ws2_32::WsaGetLastError);
		sys.RegisterSystemCodeHook("ws2_32!WSARecv", APIHooks::Ws2_32::WSARecv);
		sys.RegisterSystemCodeHook("ws2_32!WSARecvFrom", APIHooks::Ws2_32::WSARecv);
		sys.RegisterSystemCodeHook("ws2_32!WSASocketA", APIHooks::Ws2_32::WSASocket);
		sys.RegisterSystemCodeHook("ws2_32!WSASocketW", APIHooks::Ws2_32::WSASocket);
	}

	/**
	 * @brief Registers the default Wsock32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultWsock32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("wsock32!connect", APIHooks::Wsock32::Wsock32Connect);
		sys.RegisterSystemCodeHook("wsock32!recv", APIHooks::Wsock32::Wsock32Recv);
		sys.RegisterSystemCodeHook("wsock32!send", APIHooks::Wsock32::Wsock32Send);
	}

	/**
	 * @brief Registers the default Wtsapi32 hooks for the WindowsSystem.
	 * @param sys The WindowsSystem instance.
	 */
	void RegisterDefaultWtsapi32Hooks(WindowsSystem& sys) {
		sys.RegisterSystemCodeHook("wtsapi32!WTSEnumerateProcessesExW", APIHooks::Wtsapi32::WTSEnumerateProcessesExW);
		sys.RegisterSystemCodeHook("wtsapi32!WTSEnumerateProcessesW", APIHooks::Wtsapi32::WTSEnumerateProcessesW);
	}
}

/**
 * @brief Registers the default instruction, interrupt, and API hooks.
 */
void WindowsSystem::RegisterDefaultHooks() {
	RegisterDefaultInstructionHooks(*this);
	RegisterDefaultAdvapi32Hooks(*this);
	RegisterDefaultAmsiHooks(*this);
	RegisterDefaultBcryptHooks(*this);
	RegisterDefaultCombaseHooks(*this);
	RegisterDefaultCrypt32Hooks(*this);
	RegisterDefaultCryptbaseHooks(*this);
	RegisterDefaultCryptnetHooks(*this);
	RegisterDefaultGdi32Hooks(*this);
	RegisterDefaultImagehlpHooks(*this);
	RegisterDefaultJscript9Hooks(*this);
	RegisterDefaultKernel32Hooks(*this);
	RegisterDefaultKernelbaseHooks(*this);
	RegisterDefaultMprHooks(*this);
	RegisterDefaultMsiHooks(*this);
	RegisterDefaultMsvcrtHooks(*this);
	RegisterDefaultMswsockHooks(*this);
	RegisterDefaultNcryptHooks(*this);
	RegisterDefaultNetapi32Hooks(*this);
	RegisterDefaultNtdllHooks(*this);
	RegisterDefaultNtoskrnlHooks(windowsKernel);
	RegisterDefaultOle32Hooks(*this);
	RegisterDefaultOleaut32Hooks(*this);
	RegisterDefaultPsapiHooks(*this);
	RegisterDefaultRasapi32Hooks(*this);
	RegisterDefaultRpcrt4Hooks(*this);
	RegisterDefaultRstrtmgrHooks(*this);
	RegisterDefaultSechostHooks(*this);
	RegisterDefaultSetupapiHooks(*this);
	RegisterDefaultShcoreHooks(*this);
	RegisterDefaultShell32Hooks(*this);
	RegisterDefaultShlwapiHooks(*this);
	RegisterDefaultUcrtbaseHooks(*this);
	RegisterDefaultUrlmonHooks(*this);
	RegisterDefaultUser32Hooks(*this);
	RegisterDefaultVbe7Hooks(*this);
	RegisterDefaultVcruntimeHooks(*this);
	RegisterDefaultVcruntime1Hooks(*this);
	RegisterDefaultVersionHooks(*this);
	RegisterDefaultWinHttpHooks(*this);
	RegisterDefaultWinInetHooks(*this);
	RegisterDefaultWinmmHooks(*this);
	RegisterDefaultWs2_32Hooks(*this);
	RegisterDefaultWsock32Hooks(*this);
	RegisterDefaultWtsapi32Hooks(*this);
}
