#include <torito/Hooks/DllHooks/Kernel32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Hook for AddVectoredContinueHandler.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::AddVectoredContinueHandler(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_addVectoredContinueHandler")) return;

	uint32_t First = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t Handler = proc.GetFunctionArgument(1);

	uint32_t handle = 0;

	if (Handler != 0) {
		handle = proc.processInfo.nextVectoredHandle++;
		ProcessInfo::VectoredHandlerEntry entry{ handle, Handler };

		if (First != 0)
			proc.processInfo.vectoredContinueHandlers.insert(proc.processInfo.vectoredContinueHandlers.begin(), entry);
		else
			proc.processInfo.vectoredContinueHandlers.push_back(entry);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("AddVectoredContinueHandler(First: {}, Handler: 0x{:X}) -> Handle: 0x{:X}", First, Handler, handle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)handle);
}

/**
 * @brief Hook for AddVectoredExceptionHandler.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::AddVectoredExceptionHandler(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_addVectoredExceptionHandler")) return;

	uint32_t First = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t Handler = proc.GetFunctionArgument(1);

	uint32_t handle = 0;

	if (Handler != 0) {
		handle = proc.processInfo.nextVectoredHandle++;
		ProcessInfo::VectoredHandlerEntry entry{ handle, Handler };

		if (First != 0)
			proc.processInfo.vectoredExceptionHandlers.insert(proc.processInfo.vectoredExceptionHandlers.begin(), entry);
		else
			proc.processInfo.vectoredExceptionHandlers.push_back(entry);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("AddVectoredExceptionHandler(First: {}, Handler: 0x{:X}) -> Handle: 0x{:X}", First, Handler, handle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)handle);
}

/**
 * @brief Hook for appPolicyGetProcessTerminationMethod.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::AppPolicyGetProcessTerminationMethod(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_appPolicyGetProcessTerminationMethod")) return;

	uint64_t processToken = proc.GetFunctionArgument(0);
	uint64_t policyPtr = proc.GetFunctionArgument(1);

	if (processToken == 0 || policyPtr == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetProcessTerminationMethod(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_INVALID_PARAMETER", processToken, policyPtr));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_INVALID_PARAMETER);
		return;
	}

	Handle* hToken = proc.windowsSystem->GetHandle(static_cast<uint32_t>(processToken));
	if (!hToken && processToken != (uint64_t)-1) {
		proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetProcessTerminationMethod(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_NOT_FOUND", processToken, policyPtr));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_NOT_FOUND);
		return;
	}

	uint32_t policyValue = 0;
	proc.GetEngine()->WriteMemory<uint32_t>(policyPtr, policyValue);

	proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetProcessTerminationMethod(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_SUCCESS", processToken, policyPtr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_SUCCESS);
}

/**
 * @brief Hook for AppPolicyGetShowDeveloperDiagnostic.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::AppPolicyGetShowDeveloperDiagnostic(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_appPolicyGetShowDeveloperDiagnostic")) return;

	uint64_t processToken = proc.GetFunctionArgument(0);
	uint64_t policyPtr = proc.GetFunctionArgument(1);

	if (processToken == 0 || policyPtr == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetShowDeveloperDiagnostic(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_INVALID_PARAMETER", processToken, policyPtr));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_INVALID_PARAMETER);
		return;
	}

	Handle* hToken = proc.windowsSystem->GetHandle(static_cast<uint32_t>(processToken));
	if (!hToken && processToken != (uint64_t)-1) {
		proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetShowDeveloperDiagnostic(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_NOT_FOUND", processToken, policyPtr));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_NOT_FOUND);
		return;
	}

	uint32_t policyValue = 0; // AppPolicyShowDeveloperDiagnostic_None
	proc.GetEngine()->WriteMemory<uint32_t>(policyPtr, policyValue);

	proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetShowDeveloperDiagnostic(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_SUCCESS", processToken, policyPtr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_SUCCESS);
}

/**
 * @brief Hook for AppPolicyGetThreadInitializationType.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::AppPolicyGetThreadInitializationType(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_appPolicyGetThreadInitializationType")) return;

	uint64_t processToken = proc.GetFunctionArgument(0);
	uint64_t policyPtr = proc.GetFunctionArgument(1);

	if (processToken == 0 || policyPtr == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetThreadInitializationType(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_INVALID_PARAMETER", processToken, policyPtr));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_INVALID_PARAMETER);
		return;
	}

	bool isPseudoHandle = static_cast<int64_t>(processToken) < 0;
	Handle* hToken = isPseudoHandle ? nullptr : proc.windowsSystem->GetHandle(static_cast<uint32_t>(processToken));
	if (!hToken && !isPseudoHandle) {
		proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetThreadInitializationType(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_NOT_FOUND", processToken, policyPtr));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_NOT_FOUND);
		return;
	}

	uint32_t policyValue = 0; // AppPolicyThreadInitializationType_None
	proc.GetEngine()->WriteMemory<uint32_t>(policyPtr, policyValue);

	proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetThreadInitializationType(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_SUCCESS", processToken, policyPtr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_SUCCESS);
}

/**
 * @brief Hook for AppPolicyGetWindowingModel.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::AppPolicyGetWindowingModel(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_appPolicyGetWindowingModel")) return;

	uint64_t processToken = proc.GetFunctionArgument(0);
	uint64_t policyPtr = proc.GetFunctionArgument(1);

	if (processToken == 0 || policyPtr == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetWindowingModel(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_INVALID_PARAMETER", processToken, policyPtr));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_INVALID_PARAMETER);
		return;
	}

	Handle* hToken = proc.windowsSystem->GetHandle(static_cast<uint32_t>(processToken));
	if (!hToken && processToken != (uint64_t)-1) {
		proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetWindowingModel(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_NOT_FOUND", processToken, policyPtr));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_NOT_FOUND);
		return;
	}

	// AppPolicyWindowingModel_ClassicDesktop: this process is a plain Win32 EXE, not a packaged
	// UWP app, so the classic-desktop windowing model is the only value that is actually honest here
	uint32_t policyValue = 1;
	proc.GetEngine()->WriteMemory<uint32_t>(policyPtr, policyValue);

	proc.LogProcess(LogLevel::CodeHook, std::format("AppPolicyGetWindowingModel(processToken: 0x{:X}, policy: 0x{:X}) -> ERROR_SUCCESS", processToken, policyPtr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)ERROR_SUCCESS);
}

/**
 * @brief Hook for CloseHandle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CloseHandle(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_closeHandle")) return;

	uint64_t hObjectRaw = proc.GetFunctionArgument(0);
	bool success = APIHooks::Common::CloseHandleImpl(proc, hObjectRaw);
	uint32_t hObject = static_cast<uint32_t>(hObjectRaw);

	proc.LogProcess(LogLevel::CodeHook, std::format("CloseHandle(hObject: 0x{:X}) -> Success: {}", hObject, success ? 1 : 0), CATEGORY_HANDLE);

	proc.DispatchTelemetry(CATEGORY_HANDLE, std::format("CloseHandle 0x{:X}", hObject), nlohmann::json{
		{"api", "CloseHandle"}, {"handle", hObject}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for GetEnvironmentVariableA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetEnvironmentVariableA(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_getEnvironmentVariableA")) return;

    uint64_t lpName = proc.GetFunctionArgument(0);
    uint64_t lpBuffer = proc.GetFunctionArgument(1);
    uint32_t nSize = static_cast<uint32_t>(proc.GetFunctionArgument(2));

    uint32_t result = APIHooks::Common::GetEnvironmentVariableImpl(proc, "GetEnvironmentVariableA", lpName, lpBuffer, nSize, false);
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Hook for GetEnvironmentVariableW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetEnvironmentVariableW(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_getEnvironmentVariableW")) return;

    uint64_t lpName = proc.GetFunctionArgument(0);
    uint64_t lpBuffer = proc.GetFunctionArgument(1);
    uint32_t nSize = static_cast<uint32_t>(proc.GetFunctionArgument(2));

    uint32_t result = APIHooks::Common::GetEnvironmentVariableImpl(proc, "GetEnvironmentVariableW", lpName, lpBuffer, nSize, true);
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Hook for ConnectNamedPipe.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ConnectNamedPipe(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_connectNamedPipe")) return;

	uint32_t hNamedPipe = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpOverlapped = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hNamedPipe);
	auto* state = (h != nullptr && h->type == Handle::Type::NamedPipe) ? reinterpret_cast<NamedPipeState*>(h->payload) : nullptr;

	uint32_t error;
	if (state == nullptr)
		error = ERROR_INVALID_HANDLE;
	else if (state->connected)
		error = ERROR_PIPE_CONNECTED;
	else
		error = ERROR_PIPE_LISTENING;

	proc.lastError = error;

	proc.LogProcess(LogLevel::CodeHook, std::format("ConnectNamedPipe(hNamedPipe: 0x{:X}, lpOverlapped: 0x{:X}) -> Success: 0 (LastError: {})", hNamedPipe, lpOverlapped, error), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Hook for CopyFileA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CopyFileA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_copyFileA")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint32_t bFailIfExists = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string existingFileName = lpExistingFileName != 0 ? proc.ReadNullTerminatedString(lpExistingFileName) : "";
	std::string newFileName = lpNewFileName != 0 ? proc.ReadNullTerminatedString(lpNewFileName) : "";

	APIHooks::Common::CopyFileImpl(proc, "CopyFileA", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\"), bFailIfExists: {}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, bFailIfExists), existingFileName, newFileName, bFailIfExists != 0);
}

/**
 * @brief Hook for CopyFileW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CopyFileW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_copyFileW")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint32_t bFailIfExists = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string existingFileName = lpExistingFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpExistingFileName)) : "";
	std::string newFileName = lpNewFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpNewFileName)) : "";

	APIHooks::Common::CopyFileImpl(proc, "CopyFileW", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\"), bFailIfExists: {}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, bFailIfExists), existingFileName, newFileName, bFailIfExists != 0);
}

/**
 * @brief Hook for CopyFileExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CopyFileExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_copyFileExA")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint64_t lpProgressRoutine = proc.GetFunctionArgument(2);
	uint64_t lpData = proc.GetFunctionArgument(3);
	uint64_t pbCancel = proc.GetFunctionArgument(4);
	uint32_t dwCopyFlags = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string existingFileName = lpExistingFileName != 0 ? proc.ReadNullTerminatedString(lpExistingFileName) : "";
	std::string newFileName = lpNewFileName != 0 ? proc.ReadNullTerminatedString(lpNewFileName) : "";
	bool failIfExists = (dwCopyFlags & COPY_FILE_FAIL_IF_EXISTS) != 0;

	APIHooks::Common::CopyFileImpl(proc, "CopyFileExA", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\"), lpProgressRoutine: 0x{:X}, lpData: 0x{:X}, pbCancel: 0x{:X}, dwCopyFlags: 0x{:X}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, lpProgressRoutine, lpData, pbCancel, dwCopyFlags), existingFileName, newFileName, failIfExists);
}

/**
 * @brief Hook for CopyFileExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CopyFileExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_copyFileExW")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint64_t lpProgressRoutine = proc.GetFunctionArgument(2);
	uint64_t lpData = proc.GetFunctionArgument(3);
	uint64_t pbCancel = proc.GetFunctionArgument(4);
	uint32_t dwCopyFlags = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string existingFileName = lpExistingFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpExistingFileName)) : "";
	std::string newFileName = lpNewFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpNewFileName)) : "";
	bool failIfExists = (dwCopyFlags & COPY_FILE_FAIL_IF_EXISTS) != 0;

	APIHooks::Common::CopyFileImpl(proc, "CopyFileExW", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\"), lpProgressRoutine: 0x{:X}, lpData: 0x{:X}, pbCancel: 0x{:X}, dwCopyFlags: 0x{:X}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, lpProgressRoutine, lpData, pbCancel, dwCopyFlags), existingFileName, newFileName, failIfExists);
}

/**
 * @brief Hook for CopyFile2.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CopyFile2(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_copyFile2")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint64_t pExtendedParameters = proc.GetFunctionArgument(2);

	std::string existingFileName = lpExistingFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpExistingFileName)) : "";
	std::string newFileName = lpNewFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpNewFileName)) : "";

	// COPYFILE2_EXTENDED_PARAMETERS: DWORD dwSize; DWORD dwCopyFlags; ..
	uint32_t copyFlags = pExtendedParameters != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(pExtendedParameters + 4) : 0;
	bool failIfExists = (copyFlags & COPY_FILE_FAIL_IF_EXISTS) != 0;

	APIHooks::Common::CopyFileImpl(proc, "CopyFile2", std::format("pwszExistingFileName: 0x{:X} (\"{}\"), pwszNewFileName: 0x{:X} (\"{}\"), pExtendedParameters: 0x{:X}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, pExtendedParameters), existingFileName, newFileName, failIfExists);

	// CopyFile2 returns an HRESULT, not a BOOL — translate APIHooks::Common::CopyFileImpl's already-set proc.lastError
	uint32_t lastError = proc.lastError;
	uint32_t hr = (lastError == ERROR_SUCCESS) ? S_OK : (0x80070000u | (lastError & 0xFFFFu)); // HRESULT_FROM_WIN32
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hr);
}

/**
 * @brief Hook for CreateDirectoryA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateDirectoryA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createDirectoryA")) return;

	uint64_t lpPathName = proc.GetFunctionArgument(0);
	uint64_t lpSecurityAttributes = proc.GetFunctionArgument(1);

	std::string pathName = lpPathName != 0 ? proc.ReadNullTerminatedString(lpPathName) : "";

	APIHooks::Common::CreateDirectoryImpl(proc, "CreateDirectoryA", std::format("lpPathName: 0x{:X} (\"{}\"), lpSecurityAttributes: 0x{:X}", lpPathName, pathName, lpSecurityAttributes), pathName);
}

/**
 * @brief Hook for CreateDirectoryW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateDirectoryW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createDirectoryW")) return;

	uint64_t lpPathName = proc.GetFunctionArgument(0);
	uint64_t lpSecurityAttributes = proc.GetFunctionArgument(1);

	std::string pathName = lpPathName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpPathName)) : "";

	APIHooks::Common::CreateDirectoryImpl(proc, "CreateDirectoryW", std::format("lpPathName: 0x{:X} (\"{}\"), lpSecurityAttributes: 0x{:X}", lpPathName, pathName, lpSecurityAttributes), pathName);
}

/**
 * @brief Hook for CreateDirectoryExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateDirectoryExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createDirectoryExW")) return;

	uint64_t lpTemplateDirectory = proc.GetFunctionArgument(0);
	uint64_t lpNewDirectory = proc.GetFunctionArgument(1);
	uint64_t lpSecurityAttributes = proc.GetFunctionArgument(2);

	std::string templateDirectory = lpTemplateDirectory != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpTemplateDirectory)) : "";
	std::string pathName = lpNewDirectory != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpNewDirectory)) : "";

	// The template directory's ACL/attributes are not modeled — only the plain create semantics apply
	APIHooks::Common::CreateDirectoryImpl(proc, "CreateDirectoryExW", std::format("lpTemplateDirectory: 0x{:X} (\"{}\"), lpNewDirectory: 0x{:X} (\"{}\"), lpSecurityAttributes: 0x{:X}", lpTemplateDirectory, templateDirectory, lpNewDirectory, pathName, lpSecurityAttributes), pathName);
}

/**
 * @brief Hook for CreateFileA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateFileA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createFileA")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint64_t dwDesiredAccess = proc.GetFunctionArgument(1);
	uint64_t dwShareMode = proc.GetFunctionArgument(2);

	uint64_t lpSecurityAttributes = proc.GetFunctionArgument(3);
	uint64_t dwCreationDisposition = proc.GetFunctionArgument(4);
	uint64_t dwFlagsAndAttributes = proc.GetFunctionArgument(5);

	HANDLE hTemplateFile = reinterpret_cast<HANDLE>(proc.GetFunctionArgument(6));

	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";

	// Must run before GetRealPath ever sees a \\.\ path - its traversal guard has no concept of a
	// device path and mangles one into a blocked-traversal placeholder

	// Check for a driver-backed device first (registered via IoCreateSymbolicLink during DriverEntry)
	{
		constexpr std::string_view kDot = "\\\\.\\";
		constexpr std::string_view kExt = "\\\\?\\";
		std::string_view pfx;
		if (fileName.size() >= kDot.size() && fileName.compare(0, kDot.size(), kDot) == 0)
			pfx = kDot;
		else if (fileName.size() >= kExt.size() && fileName.compare(0, kExt.size(), kExt) == 0)
			pfx = kExt;
		if (!pfx.empty()) {
			std::string devName = fileName.substr(pfx.size());
			std::transform(devName.begin(), devName.end(), devName.begin(), ::tolower);
			if (proc.windowsSystem->windowsKernel.FindDriverForDevice(devName)) {
				auto* state = new DeviceState();
				state->isDriverDevice    = true;
				state->driverDeviceName  = devName;
				uint32_t hDevice = proc.windowsSystem->CreateHandle(Handle::Type::Device, state);
				proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileA(lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, lpSecurityAttributes: 0x{:X}, dwCreationDisposition: 0x{:X}, dwFlagsAndAttributes: 0x{:X}, hTemplateFile: 0x{:X}) -> Handle: 0x{:X} (driver device)", lpFileName, fileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, reinterpret_cast<uintptr_t>(hTemplateFile), hDevice), CATEGORY_FILE);
				proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hDevice);
				return;
			}
		}
	}

	size_t deviceDiskIndex = 0;
	uint64_t deviceBaseOffset = 0;
	if (APIHooks::Common::ResolveDevicePath(proc, fileName, deviceDiskIndex, deviceBaseOffset)) {
		uint32_t hDevice = APIHooks::Common::OpenDeviceImpl(proc, deviceDiskIndex, deviceBaseOffset);
		proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileA(lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, lpSecurityAttributes: 0x{:X}, dwCreationDisposition: 0x{:X}, dwFlagsAndAttributes: 0x{:X}, hTemplateFile: 0x{:X}) -> Handle: 0x{:X} (device)", lpFileName, fileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, reinterpret_cast<uintptr_t>(hTemplateFile), hDevice), CATEGORY_FILE);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hDevice);
		return;
	}

	std::string fullFileName = proc.windowsSystem->systemInfo.vfs.GetRealPath(fileName);

	VFSFile vsfFile = {
		.realPath = fullFileName,
		.virtualPath = proc.windowsSystem->systemInfo.vfs.GetVirtualPath(fullFileName)
	};

	uint64_t hVF = APIHooks::Common::OpenFileImpl(proc, vsfFile, static_cast<uint32_t>(dwCreationDisposition), static_cast<uint32_t>(dwFlagsAndAttributes));

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileA(lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, lpSecurityAttributes: 0x{:X}, dwCreationDisposition: 0x{:X}, dwFlagsAndAttributes: 0x{:X}, hTemplateFile: 0x{:X}) -> Handle: 0x{:X}", lpFileName, fileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, reinterpret_cast<uintptr_t>(hTemplateFile), hVF), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("CreateFileA \"{}\"", fileName), nlohmann::json{
		{"api", "CreateFileA"}, {"path", vsfFile.virtualPath}, {"desiredAccess", dwDesiredAccess},
		{"creationDisposition", dwCreationDisposition}, {"handle", hVF}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hVF);
}

/**
 * @brief Hook for CreateFileMappingA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateFileMappingA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createFileMappingA")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	uint32_t flProtect = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t sizeHigh = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t sizeLow = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t lpName = proc.GetFunctionArgument(5);

	std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";
	uint64_t requestedSize = (static_cast<uint64_t>(sizeHigh) << 32) | sizeLow;
	bool fileBacked = (hFile != 0 && hFile != 0xFFFFFFFFFFFFFFFFull);
	std::vector<uint8_t> initialBytes;

	if (fileBacked) {
		if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::File) {
			if (MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, reinterpret_cast<VFSFile*>(h->payload))) {
				uint64_t fileSize = static_cast<uint64_t>(file->content.size());
				uint64_t readSize = (requestedSize != 0 && requestedSize < fileSize) ? requestedSize : fileSize;
				initialBytes.assign(file->content.begin(), file->content.begin() + static_cast<size_t>(readSize));
				if (requestedSize == 0) requestedSize = readSize;
			}
		}
	}
	if (requestedSize == 0) requestedSize = 0x1000; // Degenerate case: still create a usable section

	if (requestedSize > APIHooks::Common::kMaxGuestAllocationBytes) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
		proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileMappingA(hFile: 0x{:X}, flProtect: 0x{:X}, Size: {}, lpName: \"{}\") -> Handle: 0x0", hFile, flProtect, requestedSize, name), CATEGORY_MEMORY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (!name.empty()) {
		// MSDN: a second Create* call naming a section that already exists returns the existing
		// handle and sets ERROR_ALREADY_EXISTS, without touching that section's contents
		if (auto it = proc.namedSections.find(name); it != proc.namedSections.end()) {
			proc.lastError = ERROR_ALREADY_EXISTS;
			proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileMappingA(hFile: 0x{:X}, flProtect: 0x{:X}, Size: {}, lpName: \"{}\") -> Handle: 0x{:X} (ERROR_ALREADY_EXISTS)", hFile, flProtect, requestedSize, name, it->second), CATEGORY_MEMORY);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), it->second);
			return;
		}
	}

	initialBytes.resize(static_cast<size_t>(requestedSize), 0);

	uint64_t handle = proc.nextSectionHandle++;
	proc.sections[handle] = { requestedSize, std::move(initialBytes) };
	if (!name.empty()) proc.namedSections[name] = handle;

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileMappingA(hFile: 0x{:X}, flProtect: 0x{:X}, Size: {}, lpName: \"{}\") -> Handle: 0x{:X}", hFile, flProtect, requestedSize, name, handle), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("CreateFileMappingA \"{}\" ({} bytes)", name, requestedSize), nlohmann::json{
		{"api", "CreateFileMappingA"}, {"name", name}, {"size", requestedSize}, {"fileBacked", fileBacked}, {"protect", flProtect}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for CreateFileMappingW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateFileMappingW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createFileMappingW")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	uint32_t flProtect = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t sizeHigh = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t sizeLow = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t lpName = proc.GetFunctionArgument(5);

	std::string name = lpName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : "";
	uint64_t requestedSize = (static_cast<uint64_t>(sizeHigh) << 32) | sizeLow;
	bool fileBacked = (hFile != 0 && hFile != 0xFFFFFFFFFFFFFFFFull);
	std::vector<uint8_t> initialBytes;

	if (fileBacked) {
		// Seed the section from the handle's in-memory buffer, never from host disk — see the
		// matching comment in CreateFileMappingA
		if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::File) {
			if (MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, reinterpret_cast<VFSFile*>(h->payload))) {
				uint64_t fileSize = static_cast<uint64_t>(file->content.size());
				uint64_t readSize = (requestedSize != 0 && requestedSize < fileSize) ? requestedSize : fileSize;
				initialBytes.assign(file->content.begin(), file->content.begin() + static_cast<size_t>(readSize));
				if (requestedSize == 0) requestedSize = readSize;
			}
		}
	}
	if (requestedSize == 0) requestedSize = 0x1000;

	// Same guest-controlled section size as CreateFileMappingA — see its comment
	if (requestedSize > APIHooks::Common::kMaxGuestAllocationBytes) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
		proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileMappingW(hFile: 0x{:X}, flProtect: 0x{:X}, Size: {}, lpName: \"{}\") -> Handle: 0x0", hFile, flProtect, requestedSize, name), CATEGORY_MEMORY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (!name.empty()) {
		// MSDN: a second Create* call naming a section that already exists returns the existing
		// handle and sets ERROR_ALREADY_EXISTS, without touching that section's contents
		if (auto it = proc.namedSections.find(name); it != proc.namedSections.end()) {
			proc.lastError = ERROR_ALREADY_EXISTS;
			proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileMappingW(hFile: 0x{:X}, flProtect: 0x{:X}, Size: {}, lpName: \"{}\") -> Handle: 0x{:X} (ERROR_ALREADY_EXISTS)", hFile, flProtect, requestedSize, name, it->second), CATEGORY_MEMORY);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), it->second);
			return;
		}
	}

	initialBytes.resize(static_cast<size_t>(requestedSize), 0);

	uint64_t handle = proc.nextSectionHandle++;
	proc.sections[handle] = { requestedSize, std::move(initialBytes) };
	if (!name.empty()) proc.namedSections[name] = handle;

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileMappingW(hFile: 0x{:X}, flProtect: 0x{:X}, Size: {}, lpName: \"{}\") -> Handle: 0x{:X}", hFile, flProtect, requestedSize, name, handle), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("CreateFileMappingW \"{}\" ({} bytes)", name, requestedSize), nlohmann::json{
		{"api", "CreateFileMappingW"}, {"name", name}, {"size", requestedSize}, {"fileBacked", fileBacked}, {"protect", flProtect}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for CreateFile2.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateFile2(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createFile2")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint64_t dwDesiredAccess = proc.GetFunctionArgument(1);
	uint64_t dwShareMode = proc.GetFunctionArgument(2);
	uint64_t dwCreationDisposition = proc.GetFunctionArgument(3);
	uint64_t pCreateExParams = proc.GetFunctionArgument(4);

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	// CREATEFILE2_EXTENDED_PARAMETERS: DWORD dwSize; DWORD dwFileAttributes; DWORD dwFileFlags; DWORD dwSecurityQosFlags; LPSECURITY_ATTRIBUTES lpSecurityAttributes; HANDLE hTemplateFile;
	uint32_t dwFileAttributes = 0, dwFileFlags = 0;
	if (pCreateExParams != 0) {
		dwFileAttributes = proc.GetEngine()->ReadMemory<uint32_t>(pCreateExParams + 4);
		dwFileFlags = proc.GetEngine()->ReadMemory<uint32_t>(pCreateExParams + 8);
	}
	uint32_t dwFlagsAndAttributes = dwFileAttributes | dwFileFlags;

	APIHooks::Common::CreateFileCoreImpl(proc, "CreateFile2", std::format("lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, dwCreationDisposition: 0x{:X}, pCreateExParams: 0x{:X}", lpFileName, fileName, dwDesiredAccess, dwShareMode, dwCreationDisposition, pCreateExParams), fileName, static_cast<uint32_t>(dwCreationDisposition), dwFlagsAndAttributes);
}

/**
 * @brief Hook for CreateFileTransactedA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateFileTransactedA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createFileTransactedA")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint64_t dwDesiredAccess = proc.GetFunctionArgument(1);
	uint64_t dwShareMode = proc.GetFunctionArgument(2);
	uint64_t lpSecurityAttributes = proc.GetFunctionArgument(3);
	uint64_t dwCreationDisposition = proc.GetFunctionArgument(4);
	uint64_t dwFlagsAndAttributes = proc.GetFunctionArgument(5);
	uint64_t hTransaction = proc.GetFunctionArgument(7);

	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";

	// Transaction semantics (commit/rollback isolation) are not modeled — the write lands immediately,
	// same as the non-transacted form
	APIHooks::Common::CreateFileCoreImpl(proc, "CreateFileTransactedA", std::format("lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, lpSecurityAttributes: 0x{:X}, dwCreationDisposition: 0x{:X}, dwFlagsAndAttributes: 0x{:X}, hTransaction: 0x{:X}", lpFileName, fileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTransaction), fileName, static_cast<uint32_t>(dwCreationDisposition), static_cast<uint32_t>(dwFlagsAndAttributes));
}

/**
 * @brief Hook for CreateFileTransactedW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateFileTransactedW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createFileTransactedW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint64_t dwDesiredAccess = proc.GetFunctionArgument(1);
	uint64_t dwShareMode = proc.GetFunctionArgument(2);
	uint64_t lpSecurityAttributes = proc.GetFunctionArgument(3);
	uint64_t dwCreationDisposition = proc.GetFunctionArgument(4);
	uint64_t dwFlagsAndAttributes = proc.GetFunctionArgument(5);
	uint64_t hTransaction = proc.GetFunctionArgument(7);

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	APIHooks::Common::CreateFileCoreImpl(proc, "CreateFileTransactedW", std::format("lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, lpSecurityAttributes: 0x{:X}, dwCreationDisposition: 0x{:X}, dwFlagsAndAttributes: 0x{:X}, hTransaction: 0x{:X}", lpFileName, fileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTransaction), fileName, static_cast<uint32_t>(dwCreationDisposition), static_cast<uint32_t>(dwFlagsAndAttributes));
}

/**
 * @brief Hook for CreateFileW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateFileW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createFileW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint64_t dwDesiredAccess = proc.GetFunctionArgument(1);
	uint64_t dwShareMode = proc.GetFunctionArgument(2);

	uint64_t lpSecurityAttributes = proc.GetFunctionArgument(3);
	uint64_t dwCreationDisposition = proc.GetFunctionArgument(4);
	uint64_t dwFlagsAndAttributes = proc.GetFunctionArgument(5);

	HANDLE hTemplateFile = reinterpret_cast<HANDLE>(proc.GetFunctionArgument(6));

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	// Must run before GetRealPath ever sees a \\.\ path - its traversal guard has no concept of a
	// device path and mangles one into a blocked-traversal placeholder

	// Check for a driver-backed device first (registered via IoCreateSymbolicLink during DriverEntry)
	{
		constexpr std::string_view kDot = "\\\\.\\";
		constexpr std::string_view kExt = "\\\\?\\";
		std::string_view pfx;
		if (fileName.size() >= kDot.size() && fileName.compare(0, kDot.size(), kDot) == 0)
			pfx = kDot;
		else if (fileName.size() >= kExt.size() && fileName.compare(0, kExt.size(), kExt) == 0)
			pfx = kExt;
		if (!pfx.empty()) {
			std::string devName = fileName.substr(pfx.size());
			std::transform(devName.begin(), devName.end(), devName.begin(), ::tolower);
			if (proc.windowsSystem->windowsKernel.FindDriverForDevice(devName)) {
				auto* state = new DeviceState();
				state->isDriverDevice    = true;
				state->driverDeviceName  = devName;
				uint32_t hDevice = proc.windowsSystem->CreateHandle(Handle::Type::Device, state);
				proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileW(lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, lpSecurityAttributes: 0x{:X}, dwCreationDisposition: 0x{:X}, dwFlagsAndAttributes: 0x{:X}, hTemplateFile: 0x{:X}) -> Handle: 0x{:X} (driver device)", lpFileName, fileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, reinterpret_cast<uintptr_t>(hTemplateFile), hDevice), CATEGORY_FILE);
				proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hDevice);
				return;
			}
		}
	}

	size_t deviceDiskIndex = 0;
	uint64_t deviceBaseOffset = 0;
	if (APIHooks::Common::ResolveDevicePath(proc, fileName, deviceDiskIndex, deviceBaseOffset)) {
		uint32_t hDevice = APIHooks::Common::OpenDeviceImpl(proc, deviceDiskIndex, deviceBaseOffset);
		proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileW(lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, lpSecurityAttributes: 0x{:X}, dwCreationDisposition: 0x{:X}, dwFlagsAndAttributes: 0x{:X}, hTemplateFile: 0x{:X}) -> Handle: 0x{:X} (device)", lpFileName, fileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, reinterpret_cast<uintptr_t>(hTemplateFile), hDevice), CATEGORY_FILE);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hDevice);
		return;
	}

	std::string fullFileName = proc.windowsSystem->systemInfo.vfs.GetRealPath(fileName);

	VFSFile vsfFile = {
		.realPath = fullFileName,
		.virtualPath = proc.windowsSystem->systemInfo.vfs.GetVirtualPath(fullFileName)
	};

	uint64_t hVF = APIHooks::Common::OpenFileImpl(proc, vsfFile, static_cast<uint32_t>(dwCreationDisposition), static_cast<uint32_t>(dwFlagsAndAttributes));

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateFileW(lpFileName: 0x{:X} (\"{}\"), dwDesiredAccess: 0x{:X}, dwShareMode: 0x{:X}, lpSecurityAttributes: 0x{:X}, dwCreationDisposition: 0x{:X}, dwFlagsAndAttributes: 0x{:X}, hTemplateFile: 0x{:X}) -> Handle: 0x{:X}", lpFileName, fileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, reinterpret_cast<uintptr_t>(hTemplateFile), hVF), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("CreateFileW \"{}\"", fileName), nlohmann::json{
		{"api", "CreateFileW"}, {"path", vsfFile.virtualPath}, {"desiredAccess", dwDesiredAccess},
		{"creationDisposition", dwCreationDisposition}, {"handle", hVF}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hVF);
}

/**
 * @brief Hook for CreateNamedPipeA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateNamedPipeA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createNamedPipeA")) return;

	uint64_t lpName = proc.GetFunctionArgument(0);
	uint32_t dwOpenMode = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t dwPipeMode = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t nMaxInstances = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t nOutBufferSize = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint32_t nInBufferSize = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint32_t nDefaultTimeOut = static_cast<uint32_t>(proc.GetFunctionArgument(6));
	uint64_t lpSecurityAttributes = proc.GetFunctionArgument(7);

	std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";

	std::string lowerName = name;
	std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
	bool validName = lowerName.rfind("\\\\.\\pipe\\", 0) == 0 && lowerName.size() > 9;

	// MSDN: nMaxInstances must be between 1 and PIPE_UNLIMITED_INSTANCES inclusive; anything else
	// fails the call with ERROR_INVALID_PARAMETER
	bool validInstances = nMaxInstances >= 1 && nMaxInstances <= PIPE_UNLIMITED_INSTANCES;

	uint64_t result = static_cast<uint64_t>(-1); // INVALID_HANDLE_VALUE, CreateNamedPipe's documented failure value

	if (!validName) {
		proc.lastError = ERROR_INVALID_NAME;
	}
	else if (!validInstances) {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}
	else {
		auto* state = new NamedPipeState();
		state->defaultTimeOut = nDefaultTimeOut;
		state->inBufferSize = nInBufferSize;
		state->maxInstances = nMaxInstances;
		state->openMode = dwOpenMode;
		state->outBufferSize = nOutBufferSize;
		state->pipeMode = dwPipeMode;

		uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::NamedPipe, state);
		proc.windowsSystem->GetHandle(handle)->name = name;
		result = handle;

	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateNamedPipeA(lpName: \"{}\", dwOpenMode: 0x{:X}, dwPipeMode: 0x{:X}, nMaxInstances: {}, nOutBufferSize: {}, nInBufferSize: {}, nDefaultTimeOut: {}, lpSecurityAttributes: 0x{:X}) -> Handle: 0x{:X}", name, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes, result), CATEGORY_HANDLE);
	proc.DispatchTelemetry(CATEGORY_HANDLE, std::format("CreateNamedPipeA \"{}\"", name), nlohmann::json{
		{"api", "CreateNamedPipeA"}, {"name", name}, {"handle", result}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Hook for CreatePipe.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreatePipe(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createPipe")) return;

	uint64_t lpReadPipe = proc.GetFunctionArgument(0);
	uint64_t lpWritePipe = proc.GetFunctionArgument(1);
	uint64_t lpPipeAttributes = proc.GetFunctionArgument(2);
	uint32_t nSize = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	bool success = (lpReadPipe != 0 && lpWritePipe != 0);
	uint32_t hRead = 0;
	uint32_t hWrite = 0;

	if (success) {
		// Anonymous pipes never carry real data in this emulation, matching the named-pipe stub —
		// nothing writes into either end, so PeekNamedPipe always reports zero bytes available
		hRead = proc.windowsSystem->CreateHandle(Handle::Type::Pipe, nullptr);
		proc.windowsSystem->GetHandle(hRead)->name = "Anonymous Pipe (read)";
		hWrite = proc.windowsSystem->CreateHandle(Handle::Type::Pipe, nullptr);
		proc.windowsSystem->GetHandle(hWrite)->name = "Anonymous Pipe (write)";

		proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(lpReadPipe, hRead) : proc.GetEngine()->WriteMemory<uint32_t>(lpReadPipe, hRead);
		proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(lpWritePipe, hWrite) : proc.GetEngine()->WriteMemory<uint32_t>(lpWritePipe, hWrite);
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CreatePipe(lpReadPipe: 0x{:X} (0x{:X}), lpWritePipe: 0x{:X} (0x{:X}), lpPipeAttributes: 0x{:X}, nSize: {}) -> Success: {}", lpReadPipe, hRead, lpWritePipe, hWrite, lpPipeAttributes, nSize, success ? 1 : 0), CATEGORY_HANDLE);
	proc.DispatchTelemetry(CATEGORY_HANDLE, "CreatePipe", nlohmann::json{
		{"api", "CreatePipe"}, {"readHandle", hRead}, {"writeHandle", hWrite}, {"success", success}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for PeekNamedPipe.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::PeekNamedPipe(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_peekNamedPipe")) return;

	uint32_t hNamedPipe = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint32_t nBufferSize = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpBytesRead = proc.GetFunctionArgument(3);
	uint64_t lpTotalBytesAvail = proc.GetFunctionArgument(4);
	uint64_t lpBytesLeftThisMessage = proc.GetFunctionArgument(5);

	Handle* h = proc.windowsSystem->GetHandle(hNamedPipe);
	bool success = (h != nullptr) && (h->type == Handle::Type::Pipe || h->type == Handle::Type::NamedPipe);

	if (success) {
		// No pipe in this emulation is ever connected to a real writer, so there is never anything
		// buffered to report — see NamedPipeState::connected and CreatePipe's identical note
		if (lpBytesRead != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpBytesRead, 0);
		if (lpTotalBytesAvail != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpTotalBytesAvail, 0);
		if (lpBytesLeftThisMessage != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpBytesLeftThisMessage, 0);
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("PeekNamedPipe(hNamedPipe: 0x{:X}, lpBuffer: 0x{:X}, nBufferSize: {}) -> Success: {} (BytesAvailable: 0)", hNamedPipe, lpBuffer, nBufferSize, success ? 1 : 0), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Reports the spawn request and telemetry, then fails with ERROR_NOT_SUPPORTED.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateProcessA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createProcessA")) return;

	uint64_t lpApplicationName = proc.GetFunctionArgument(0);
	uint64_t lpCommandLine = proc.GetFunctionArgument(1);
	uint64_t lpProcessAttributes = proc.GetFunctionArgument(2);

	uint64_t lpThreadAttributes = proc.GetFunctionArgument(3);
	bool bInheritHandles = static_cast<bool>(proc.GetFunctionArgument(4));
	uint32_t dwCreationFlags = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	uint64_t lpEnvironment = proc.GetFunctionArgument(6);
	uint64_t lpCurrentDirectory = proc.GetFunctionArgument(7);
	uint64_t lpStartupInfo = proc.GetFunctionArgument(8);

	uint64_t lpProcessInformation = proc.GetFunctionArgument(9);

	std::string applicationName = lpApplicationName != 0 ? proc.ReadNullTerminatedString(lpApplicationName) : "";
	std::string commandLine = lpCommandLine != 0 ? proc.ReadNullTerminatedString(lpCommandLine) : "";

	std::vector<std::string> cmdlArgs;

	// Extract the executable name and arguments from the command line if the application name is not provided
	if (applicationName.empty() && !commandLine.empty()) {
		// If the command line starts with a quote, the executable is between the first pair of quotes
		if (commandLine[0] == '"') {
			size_t closingQuote = commandLine.find('"', 1);
			if (closingQuote != std::string::npos) {
				applicationName = commandLine.substr(1, closingQuote - 1);
				std::string argsStr = commandLine.substr(closingQuote + 1);
				cmdlArgs = Utils::SplitString(argsStr, ' ');
			}
		}
		else {
			// Otherwise, the executable is the first word
			size_t firstSpace = commandLine.find(' ');
			if (firstSpace != std::string::npos) {
				applicationName = commandLine.substr(0, firstSpace);
				std::string argsStr = commandLine.substr(firstSpace + 1);
				cmdlArgs = Utils::SplitString(argsStr, ' ');
			}
			else {
				applicationName = commandLine;
			}
		}
	}

	std::string cwd = lpCurrentDirectory != 0 ? proc.ReadNullTerminatedString(lpCurrentDirectory) : "";
	bool unicodeEnvironment = (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0;
	std::vector<std::string> env = APIHooks::Common::ParseEnvironmentBlock(proc, lpEnvironment, unicodeEnvironment);

	torito::SpawnRequest spawnRequest{};
	spawnRequest.api = "CreateProcessA";
	spawnRequest.applicationName = applicationName;
	spawnRequest.callerRip = proc.ExtractReturnAddress();
	spawnRequest.commandLine = commandLine;
	spawnRequest.creationFlags = dwCreationFlags;
	spawnRequest.cwd = cwd;
	spawnRequest.env = env;
	spawnRequest.inheritHandles = bInheritHandles;
	spawnRequest.timestampNs = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
	proc.ReportSpawn(spawnRequest);

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateProcessA(lpApplicationName: 0x{:X} (\"{}\"), lpCommandLine: 0x{:X} (\"{}\"), lpProcessAttributes: 0x{:X}, lpThreadAttributes: 0x{:X}, bInheritHandles: {}, dwCreationFlags: 0x{:X}, lpEnvironment: 0x{:X}, lpCurrentDirectory: 0x{:X}, lpStartupInfo: 0x{:X}, lpProcessInformation: 0x{:X}) -> Success: 0 (unsupported; child process creation is not emulated)", lpApplicationName, applicationName, lpCommandLine, commandLine, lpProcessAttributes, lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("CreateProcessA \"{}\"", applicationName), nlohmann::json{
		{"api", "CreateProcessA"}, {"applicationName", applicationName}, {"commandLine", commandLine},
		{"args", cmdlArgs}, {"emulated", false}, {"supported", false}
	}.dump());

	// Standalone engine does not spawn child processes; return explicit unsupported failure
	proc.lastError = ERROR_NOT_SUPPORTED;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Reports process creation telemetry and fails with ERROR_NOT_SUPPORTED.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateProcessAsUserA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createProcessAsUserA")) return;

	uint64_t hToken = proc.GetFunctionArgument(0);
	uint64_t lpApplicationName = proc.GetFunctionArgument(1);
	uint64_t lpCommandLine = proc.GetFunctionArgument(2);

	std::string applicationName = lpApplicationName != 0 ? proc.ReadNullTerminatedString(lpApplicationName) : "";
	std::string commandLine = lpCommandLine != 0 ? proc.ReadNullTerminatedString(lpCommandLine) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateProcessAsUserA(hToken: 0x{:X}, lpApplicationName: \"{}\", lpCommandLine: \"{}\") -> Success: 0 (unsupported; child process creation is not emulated)", hToken, applicationName, commandLine), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("CreateProcessAsUserA \"{}\"", applicationName), nlohmann::json{
		{"api", "CreateProcessAsUserA"}, {"applicationName", applicationName}, {"commandLine", commandLine}, {"emulated", false}, {"supported", false}
	}.dump());

	// Standalone engine does not spawn child processes; return explicit unsupported failure
	proc.lastError = ERROR_NOT_SUPPORTED;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Reports process creation telemetry and fails with ERROR_NOT_SUPPORTED.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateProcessInternalW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createProcessInternalW")) return;

	uint64_t hUserToken = proc.GetFunctionArgument(0);
	uint64_t lpApplicationName = proc.GetFunctionArgument(1);
	uint64_t lpCommandLine = proc.GetFunctionArgument(2);
	uint64_t hNewToken = proc.GetFunctionArgument(10);

	std::string applicationName = lpApplicationName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpApplicationName)) : "";
	std::string commandLine = lpCommandLine != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpCommandLine)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateProcessInternalW(hUserToken: 0x{:X}, lpApplicationName: \"{}\", lpCommandLine: \"{}\", hNewToken: 0x{:X}) -> Success: 0 (unsupported; child process creation is not emulated)", hUserToken, applicationName, commandLine, hNewToken), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("CreateProcessInternalW \"{}\"", applicationName), nlohmann::json{
		{"api", "CreateProcessInternalW"}, {"applicationName", applicationName}, {"commandLine", commandLine}, {"emulated", false}, {"supported", false}
	}.dump());

	// Standalone engine does not spawn child processes; return explicit unsupported failure
	proc.lastError = ERROR_NOT_SUPPORTED;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Reports the spawn request and telemetry, then fails with ERROR_NOT_SUPPORTED.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateProcessW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createProcessW")) return;

	uint64_t lpApplicationName = proc.GetFunctionArgument(0);
	uint64_t lpCommandLine = proc.GetFunctionArgument(1);
	uint64_t lpProcessAttributes = proc.GetFunctionArgument(2);
	uint64_t lpThreadAttributes = proc.GetFunctionArgument(3);
	bool bInheritHandles = static_cast<bool>(proc.GetFunctionArgument(4));
	uint32_t dwCreationFlags = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint64_t lpEnvironment = proc.GetFunctionArgument(6);
	uint64_t lpCurrentDirectory = proc.GetFunctionArgument(7);
	uint64_t lpStartupInfo = proc.GetFunctionArgument(8);
	uint64_t lpProcessInformation = proc.GetFunctionArgument(9);

	std::string applicationName = lpApplicationName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpApplicationName)) : "";
	std::string commandLine = lpCommandLine != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpCommandLine)) : "";

	std::vector<std::string> cmdlArgs;
	if (applicationName.empty() && !commandLine.empty()) {
		if (commandLine[0] == '"') {
			size_t closingQuote = commandLine.find('"', 1);
			if (closingQuote != std::string::npos) {
				applicationName = commandLine.substr(1, closingQuote - 1);
				std::string argsStr = commandLine.substr(closingQuote + 1);
				cmdlArgs = Utils::SplitString(argsStr, ' ');
			}
		}
		else {
			size_t firstSpace = commandLine.find(' ');
			if (firstSpace != std::string::npos) {
				applicationName = commandLine.substr(0, firstSpace);
				std::string argsStr = commandLine.substr(firstSpace + 1);
				cmdlArgs = Utils::SplitString(argsStr, ' ');
			}
			else {
				applicationName = commandLine;
			}
		}
	}

	std::string cwd = lpCurrentDirectory != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpCurrentDirectory)) : "";
	bool unicodeEnvironment = (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0;
	std::vector<std::string> env = APIHooks::Common::ParseEnvironmentBlock(proc, lpEnvironment, unicodeEnvironment);

	torito::SpawnRequest spawnRequest{};
	spawnRequest.api = "CreateProcessW";
	spawnRequest.applicationName = applicationName;
	spawnRequest.callerRip = proc.ExtractReturnAddress();
	spawnRequest.commandLine = commandLine;
	spawnRequest.creationFlags = dwCreationFlags;
	spawnRequest.cwd = cwd;
	spawnRequest.env = env;
	spawnRequest.inheritHandles = bInheritHandles;
	spawnRequest.timestampNs = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
	proc.ReportSpawn(spawnRequest);

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateProcessW(lpApplicationName: 0x{:X} (\"{}\"), lpCommandLine: 0x{:X} (\"{}\"), lpProcessAttributes: 0x{:X}, lpThreadAttributes: 0x{:X}, bInheritHandles: {}, dwCreationFlags: 0x{:X}, lpEnvironment: 0x{:X}, lpCurrentDirectory: 0x{:X}, lpStartupInfo: 0x{:X}, lpProcessInformation: 0x{:X}) -> Success: 0 (unsupported; child process creation is not emulated)", lpApplicationName, applicationName, lpCommandLine, commandLine, lpProcessAttributes, lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("CreateProcessW \"{}\"", applicationName), nlohmann::json{
		{"api", "CreateProcessW"}, {"applicationName", applicationName}, {"commandLine", commandLine},
		{"args", cmdlArgs}, {"emulated", false}, {"supported", false}
	}.dump());

	// Standalone engine does not spawn child processes; return explicit unsupported failure
	proc.lastError = ERROR_NOT_SUPPORTED;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Hook for DebugActiveProcessStop.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::DebugActiveProcessStop(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_debugActiveProcessStop")) return;

	uint32_t dwProcessId = static_cast<uint32_t>(proc.GetFunctionArgument(0));

	// No debugger-attach state is tracked — always report success, matching how this engine never
	// actually models a debug port to detach from
	proc.lastError = ERROR_SUCCESS;

	proc.LogProcess(LogLevel::CodeHook, std::format("DebugActiveProcessStop(dwProcessId: {}) -> Success: 1", dwProcessId), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Hook for EnumResourceTypesA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::EnumResourceTypesA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumResourceTypesA")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t lpEnumFunc = proc.GetFunctionArgument(1);
	uint64_t lParam = proc.GetFunctionArgument(2);

	bool success = APIHooks::Common::EnumResourceTypesImpl(proc, hModule, lpEnumFunc, lParam, false);

	proc.LogProcess(LogLevel::CodeHook, std::format("EnumResourceTypesA(hModule: 0x{:X}, lpEnumFunc: 0x{:X}, lParam: 0x{:X}) -> Success: {}", hModule, lpEnumFunc, lParam, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Hook for EnumResourceTypesExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::EnumResourceTypesExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumResourceTypesExA")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t lpEnumFunc = proc.GetFunctionArgument(1);
	uint64_t lParam = proc.GetFunctionArgument(2);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint16_t langId = static_cast<uint16_t>(proc.GetFunctionArgument(4));

	bool success = APIHooks::Common::EnumResourceTypesImpl(proc, hModule, lpEnumFunc, lParam, false);

	proc.LogProcess(LogLevel::CodeHook, std::format("EnumResourceTypesExA(hModule: 0x{:X}, lpEnumFunc: 0x{:X}, lParam: 0x{:X}, dwFlags: 0x{:X}, LangId: 0x{:X}) -> Success: {}", hModule, lpEnumFunc, lParam, dwFlags, langId, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Hook for EnumResourceTypesExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::EnumResourceTypesExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumResourceTypesExW")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t lpEnumFunc = proc.GetFunctionArgument(1);
	uint64_t lParam = proc.GetFunctionArgument(2);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint16_t langId = static_cast<uint16_t>(proc.GetFunctionArgument(4));

	bool success = APIHooks::Common::EnumResourceTypesImpl(proc, hModule, lpEnumFunc, lParam, true);

	proc.LogProcess(LogLevel::CodeHook, std::format("EnumResourceTypesExW(hModule: 0x{:X}, lpEnumFunc: 0x{:X}, lParam: 0x{:X}, dwFlags: 0x{:X}, LangId: 0x{:X}) -> Success: {}", hModule, lpEnumFunc, lParam, dwFlags, langId, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Hook for GetNativeSystemInfo.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetNativeSystemInfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getNativeSystemInfo")) return;

	// Same layout and values as GetSystemInfo — this engine never emulates WOW64, so the native
	// architecture always matches the reported one
	GetSystemInfo(proc);
}

/**
 * @brief Hook for GetPhysicallyInstalledSystemMemory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetPhysicallyInstalledSystemMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getPhysicallyInstalledSystemMemory")) return;

	uint64_t pullTotalMemory = proc.GetFunctionArgument(0);
	uint64_t kilobytes = 16ull * 1024 * 1024; // fixed 16 GiB, matches GlobalMemoryStatusEx's stub figure

	if (pullTotalMemory != 0)
		proc.GetEngine()->WriteMemory(pullTotalMemory, kilobytes);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetPhysicallyInstalledSystemMemory(pullTotalMemory: 0x{:X}) -> Success: 1 ({} KB)", pullTotalMemory, kilobytes), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Hook for GetProcessId.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetProcessId(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getProcessId")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint32_t pid = target.process ? target.process->processPid : 0;

	if (!target.process)
		proc.lastError = ERROR_INVALID_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetProcessId(Process: 0x{:X}) -> {}", hProcess, pid), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), pid);
}

/**
 * @brief Hook for GetProcessIdOfThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetProcessIdOfThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getProcessIdOfThread")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint32_t pid = 0;

	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hThread)); h && h->type == Handle::Type::Thread && h->payload) {
		auto* thread = reinterpret_cast<WindowsThread*>(h->payload);
		pid = thread->owner ? thread->owner->processPid : 0;
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetProcessIdOfThread(Thread: 0x{:X}) -> {}", hThread, pid), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), pid);
}

/**
 * @brief Hook for GetSystemDefaultLangID.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetSystemDefaultLangID(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getSystemDefaultLangID")) return;

	uint16_t langId = 0x0409; // en-US, matches this engine's fixed locale elsewhere (GetUserDefaultLocaleName etc.)

	proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemDefaultLangID() -> 0x{:X}", langId));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), langId);
}

/**
 * @brief Hook for GetSystemFirmwareTable.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetSystemFirmwareTable(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getSystemFirmwareTable")) return;

	uint32_t FirmwareTableProviderSignature = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t FirmwareTableID = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t pFirmwareTableBuffer = proc.GetFunctionArgument(2);
	uint32_t BufferSize = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	// No provider is modeled — matches real behavior for an unsupported/absent provider
	proc.lastError = ERROR_INVALID_FUNCTION;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemFirmwareTable(FirmwareTableProviderSignature: 0x{:X}, FirmwareTableID: 0x{:X}, pFirmwareTableBuffer: 0x{:X}, BufferSize: {}) -> 0", FirmwareTableProviderSignature, FirmwareTableID, pFirmwareTableBuffer, BufferSize), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
}

/**
 * @brief Hook for GetSystemTime.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetSystemTime(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getSystemTime")) return;

	uint64_t lpSystemTime = proc.GetFunctionArgument(0);

	std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
	std::tm utc{};
	gmtime_r(&now, &utc);

	if (lpSystemTime != 0) {
		SYSTEMTIME st{};
		st.wYear = static_cast<uint16_t>(utc.tm_year + 1900);
		st.wMonth = static_cast<uint16_t>(utc.tm_mon + 1);
		st.wDayOfWeek = static_cast<uint16_t>(utc.tm_wday);
		st.wDay = static_cast<uint16_t>(utc.tm_mday);
		st.wHour = static_cast<uint16_t>(utc.tm_hour);
		st.wMinute = static_cast<uint16_t>(utc.tm_min);
		st.wSecond = static_cast<uint16_t>(utc.tm_sec);
		st.wMilliseconds = 0;
		proc.GetEngine()->WriteMemory(lpSystemTime, st);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemTime(lpSystemTime: 0x{:X})", lpSystemTime));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
}

/**
 * @brief Hook for GetThreadId.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetThreadId(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getThreadId")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint32_t tid = 0;

	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hThread)); h && h->type == Handle::Type::Thread && h->payload) {
		tid = reinterpret_cast<WindowsThread*>(h->payload)->tid;
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetThreadId(Thread: 0x{:X}) -> {}", hThread, tid), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), tid);
}

/**
 * @brief Hook for OpenThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openThread")) return;

	uint32_t dwDesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	bool bInheritHandle = static_cast<bool>(proc.GetFunctionArgument(1));
	uint32_t dwThreadId = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	// Only this process's own thread table can be searched — no cross-process thread registry exists
	WindowsThread* target = proc.GetThread(dwThreadId);
	bool resolved = target != nullptr;

	uint32_t hThread = proc.windowsSystem->CreateHandle(Handle::Type::Thread, target);
	proc.windowsSystem->GetHandle(hThread)->name = std::format("tid:{}", dwThreadId);

	if (!resolved)
		proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("OpenThread(dwDesiredAccess: 0x{:X}, bInheritHandle: {}, dwThreadId: {}) -> Handle: 0x{:X} (resolved: {})", dwDesiredAccess, bInheritHandle, dwThreadId, hThread, resolved), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hThread);
}

/**
 * @brief Hook for SystemTimeToTzSpecificLocalTime.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SystemTimeToTzSpecificLocalTime(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_systemTimeToTzSpecificLocalTime")) return;

	uint64_t lpTimeZoneInformation = proc.GetFunctionArgument(0);
	uint64_t lpUniversalTime = proc.GetFunctionArgument(1);
	uint64_t lpLocalTime = proc.GetFunctionArgument(2);

	// No timezone database is modeled — local time is reported identical to UTC, same stance as
	// this engine's other timezone-agnostic time hooks
	if (lpUniversalTime != 0 && lpLocalTime != 0) {
		SYSTEMTIME st = proc.GetEngine()->ReadMemory<SYSTEMTIME>(lpUniversalTime);
		proc.GetEngine()->WriteMemory(lpLocalTime, st);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SystemTimeToTzSpecificLocalTime(lpTimeZoneInformation: 0x{:X}, lpUniversalTime: 0x{:X}, lpLocalTime: 0x{:X}) -> Success: 1", lpTimeZoneInformation, lpUniversalTime, lpLocalTime));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Hook for TerminateThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::TerminateThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_terminateThread")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint32_t dwExitCode = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hThread));
	bool success = h && h->type == Handle::Type::Thread && h->payload;

	if (!success) {
		proc.lastError = ERROR_INVALID_HANDLE;
	}
	else {
		auto* thread = reinterpret_cast<WindowsThread*>(h->payload);
		thread->exitCode = dwExitCode;
		thread->status = ThreadStatus::Stopped;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("TerminateThread(hThread: 0x{:X}, dwExitCode: {} (0x{:X})) -> Success: {}", hThread, dwExitCode, dwExitCode, success ? 1 : 0), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);

	// If the caller killed its own current thread, stop the engine to let the scheduler pick another
	if (success && reinterpret_cast<WindowsThread*>(h->payload)->tid == proc.GetCurrentThreadId())
		proc.GetEngine()->Stop();
}

/**
 * @brief Report unsupported child process creation through WinExec error code 2.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WinExec(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_winExec")) return;

	uint64_t lpCmdLine = proc.GetFunctionArgument(0);
	uint32_t uCmdShow = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	std::string cmdLine = lpCmdLine != 0 ? proc.ReadNullTerminatedString(lpCmdLine) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("WinExec(lpCmdLine: \"{}\", uCmdShow: {}) -> 2 (SE_ERR_FNF, unsupported; child process creation is not emulated)", cmdLine, uCmdShow), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("WinExec \"{}\"", cmdLine), nlohmann::json{
		{"api", "WinExec"}, {"commandLine", cmdLine}, {"emulated", false}, {"supported", false}
	}.dump());

	// Child process spawning is not emulated. WinExec does not use SetLastError — it returns an
	// error code (<= 31) directly, unlike CreateProcess*
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), SE_ERR_FNF);
}

/**
 * @brief Hook for CreateRemoteThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateRemoteThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createRemoteThread")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpThreadAttributes = proc.GetFunctionArgument(1);
	uint64_t dwStackSize = proc.GetFunctionArgument(2);
	uint64_t lpStartAddress = proc.GetFunctionArgument(3);
	uint64_t lpParameter = proc.GetFunctionArgument(4);
	uint32_t dwCreationFlags = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint64_t lpThreadId = proc.GetFunctionArgument(6);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	APIHooks::Common::RemoteThreadResult result = APIHooks::Common::CreateRemoteThreadImpl(proc, target, lpStartAddress, lpParameter);

	if (lpThreadId != 0 && result.threadId != 0)
		proc.GetEngine()->WriteMemory(lpThreadId, result.threadId);

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateRemoteThread(hProcess: 0x{:X}, lpThreadAttributes: 0x{:X}, dwStackSize: 0x{:X}, lpStartAddress: 0x{:X}, lpParameter: 0x{:X}, dwCreationFlags: 0x{:X}, lpThreadId: 0x{:X}) -> hThread: 0x{:X} (executed: {})", hProcess, lpThreadAttributes, dwStackSize, lpStartAddress, lpParameter, dwCreationFlags, lpThreadId, result.handle, result.executed), CATEGORY_THREAD);
	proc.DispatchTelemetry(CATEGORY_THREAD, std::format("CreateRemoteThread -> 0x{:X}", lpStartAddress), nlohmann::json{
		{"api", "CreateRemoteThread"}, {"startAddress", lpStartAddress}, {"parameter", lpParameter},
		{"cross_process", !target.isSelf}, {"resolved", target.isSelf}, {"handle", result.handle}
	}.dump(), lpStartAddress);

	if (result.handle == 0) proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result.handle);
}

/**
 * @brief Hook for CreateThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createThread")) return;

	uint64_t lpThreadAttributes = proc.GetFunctionArgument(0);
	uint64_t dwStackSize = proc.GetFunctionArgument(1);
	uint64_t lpStartAddress = proc.GetFunctionArgument(2);
	uint64_t lpParameter = proc.GetFunctionArgument(3);
	uint32_t dwCreationFlags = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t lpThreadId = proc.GetFunctionArgument(5);

	try {
		// Save the current thread context
		WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());
		currentThread->SaveContext();

		// Create the new thread and set its context
		uint32_t threadId = proc.CreateThread(lpStartAddress, lpParameter);
		WindowsThread* newThread = proc.GetThread(threadId);

		newThread->RestoreContext();

		// Pass the parameter to the new thread
		if (proc.Is64Mode())
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::CX), lpParameter);
		
		else {
			// Parameters are the second item on the stack (the first is the return value)
			uint64_t esp = proc.GetEngine()->ReadRegister<uint64_t>(UC_X86_REG_ESP);
			proc.GetEngine()->WriteMemory(esp + 4, static_cast<uint32_t>(lpParameter));
		}

		// Save the new thread context, and load the current one back
		newThread->SaveContext();
		currentThread->RestoreContext();

		// Write back the thread ID if requested
		if (lpThreadId != 0)
			proc.GetEngine()->WriteMemory(lpThreadId, threadId);

		// Return the thread handle
		uint32_t hThread = proc.windowsSystem->CreateHandle(Handle::Type::Thread, newThread);
		proc.LogProcess(LogLevel::CodeHook, std::format("CreateThread(lpThreadAttributes: 0x{:X}, dwStackSize: 0x{:X}, lpStartAddress: 0x{:X}, lpParameter: 0x{:X}, dwCreationFlags: 0x{:X}, lpThreadId: 0x{:X}) -> hThread: 0x{:X}", lpThreadAttributes, dwStackSize, lpStartAddress, lpParameter, dwCreationFlags, lpThreadId, hThread), CATEGORY_THREAD);
		proc.DispatchTelemetry(CATEGORY_THREAD, std::format("CreateThread -> tid {}", threadId), nlohmann::json{
			{"api", "CreateThread"}, {"startAddress", lpStartAddress}, {"parameter", lpParameter},
			{"creationFlags", dwCreationFlags}, {"threadId", threadId}, {"handle", hThread}
		}.dump(), lpStartAddress);

		if (hThread == 0) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	}
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hThread);
	}

	catch (...) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
	}
}

/**
 * @brief Hook for DeleteFileA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::DeleteFileA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_deleteFileA")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);

	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";

	APIHooks::Common::DeleteFileImpl(proc, "DeleteFileA", std::format("lpFileName: 0x{:X} (\"{}\")", lpFileName, fileName), fileName);
}

/**
 * @brief Hook for DeleteFileW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::DeleteFileW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_deleteFileW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	APIHooks::Common::DeleteFileImpl(proc, "DeleteFileW", std::format("lpFileName: 0x{:X} (\"{}\")", lpFileName, fileName), fileName);
}

/**
 * @brief Hook for DeviceIoControl.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::DeviceIoControl(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_deviceIoControl")) return;

	uint64_t hDevice = proc.GetFunctionArgument(0);
	uint32_t dwIoControlCode = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpInBuffer = proc.GetFunctionArgument(2);
	uint32_t nInBufferSize = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpOutBuffer = proc.GetFunctionArgument(4);
	uint32_t nOutBufferSize = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint64_t lpBytesReturned = proc.GetFunctionArgument(6);
	uint64_t lpOverlapped = proc.GetFunctionArgument(7);

	uint32_t bytesReturned = 0;
	bool success = APIHooks::Common::DeviceIoControlImpl(proc, hDevice, dwIoControlCode, lpInBuffer, nInBufferSize, lpOutBuffer, nOutBufferSize, bytesReturned);

	if (lpBytesReturned != 0)
		proc.GetEngine()->WriteMemory<uint32_t>(lpBytesReturned, bytesReturned);

	proc.LogProcess(LogLevel::CodeHook, std::format("DeviceIoControl(hDevice: 0x{:X}, dwIoControlCode: 0x{:X}, lpInBuffer: 0x{:X}, nInBufferSize: 0x{:X}, lpOutBuffer: 0x{:X}, nOutBufferSize: 0x{:X}, lpBytesReturned: 0x{:X}, lpOverlapped: 0x{:X}) -> Success: {}", hDevice, dwIoControlCode, lpInBuffer, nInBufferSize, lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped, success ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for DisconnectNamedPipe.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::DisconnectNamedPipe(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_disconnectNamedPipe")) return;

	uint32_t hNamedPipe = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	Handle* h = proc.windowsSystem->GetHandle(hNamedPipe);

	bool success = h != nullptr && h->type == Handle::Type::NamedPipe;

	if (success) {
		if (auto* state = reinterpret_cast<NamedPipeState*>(h->payload))
			state->connected = false;
	}
	else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("DisconnectNamedPipe(hNamedPipe: 0x{:X}) -> Success: {}", hNamedPipe, success ? 1 : 0), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for DuplicateHandle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::DuplicateHandle(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_duplicateHandle")) return;

	uint64_t hSourceProcessHandle = proc.GetFunctionArgument(0);
	uint64_t hSourceHandle = proc.GetFunctionArgument(1);
	uint64_t hTargetProcessHandle = proc.GetFunctionArgument(2);
	uint64_t lpTargetHandle = proc.GetFunctionArgument(3);
	uint32_t dwDesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint32_t bInheritHandle = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint32_t dwOptions = static_cast<uint32_t>(proc.GetFunctionArgument(6));

	// GetCurrentProcess's pseudo-handle (-1) is what every same-process caller passes; a real
	// Process handle whose payload is this process is equally valid
	auto namesThisProcess = [&proc](uint64_t handleValue) {
		if (handleValue == static_cast<uint64_t>(-1))
			return true;

		Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(handleValue));
		return h != nullptr && h->type == Handle::Type::Process && h->payload == &proc;
	};

	bool success = false;
	uint64_t duplicate = 0;

	if (!namesThisProcess(hSourceProcessHandle) || !namesThisProcess(hTargetProcessHandle)) {
		proc.lastError = ERROR_INVALID_HANDLE;
	}
	else if (hSourceHandle == static_cast<uint64_t>(-1) || hSourceHandle == static_cast<uint64_t>(-2)) {
		if (hSourceHandle == static_cast<uint64_t>(-1))
			duplicate = proc.windowsSystem->CreateHandle(Handle::Type::Process, &proc);
		else
			duplicate = proc.windowsSystem->CreateHandle(Handle::Type::Thread, proc.GetThread(proc.GetCurrentThreadId()));

		Handle* dup = proc.windowsSystem->GetHandle(static_cast<uint32_t>(duplicate));
		dup->access = (dwOptions & DUPLICATE_SAME_ACCESS) ? 0xFFFFFFFF : dwDesiredAccess;
		dup->inheritable = bInheritHandle != 0;
		success = true;
	}
	else {
		Handle* source = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hSourceHandle));

		if (source == nullptr) {
			proc.lastError = ERROR_INVALID_HANDLE;
		}
		else {
			duplicate = proc.windowsSystem->CreateHandle(source->type, source->payload);
			Handle* dup = proc.windowsSystem->GetHandle(static_cast<uint32_t>(duplicate));
			dup->access = (dwOptions & DUPLICATE_SAME_ACCESS) ? source->access : dwDesiredAccess;
			dup->inheritable = bInheritHandle != 0;
			dup->name = source->name;
			dup->ownsPayload = false;
			success = true;

			if (dwOptions & DUPLICATE_CLOSE_SOURCE)
				proc.windowsSystem->CloseHandle(static_cast<uint32_t>(hSourceHandle));
		}
	}

	// MSDN: lpTargetHandle may be NULL only when DUPLICATE_CLOSE_SOURCE is set — the caller is
	// closing the source and does not want the duplicate back. Anything else is a real pointer
	if (success && lpTargetHandle != 0) {
		if (proc.Is64Mode())
			proc.GetEngine()->WriteMemory<uint64_t>(lpTargetHandle, duplicate);
		else
			proc.GetEngine()->WriteMemory<uint32_t>(lpTargetHandle, static_cast<uint32_t>(duplicate));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("DuplicateHandle(hSourceProcessHandle: 0x{:X}, hSourceHandle: 0x{:X}, hTargetProcessHandle: 0x{:X}, lpTargetHandle: 0x{:X} (0x{:X}), dwDesiredAccess: 0x{:X}, bInheritHandle: {}, dwOptions: 0x{:X}) -> Success: {}", hSourceProcessHandle, hSourceHandle, hTargetProcessHandle, lpTargetHandle, duplicate, dwDesiredAccess, bInheritHandle, dwOptions, success ? 1 : 0), CATEGORY_HANDLE);
	proc.DispatchTelemetry(CATEGORY_HANDLE, std::format("DuplicateHandle 0x{:X} -> 0x{:X}", hSourceHandle, duplicate), nlohmann::json{
		{"api", "DuplicateHandle"}, {"source", hSourceHandle}, {"duplicate", duplicate}, {"success", success}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Exit the emulation with a specific code.
 * @param funcName The exit function name.
 * @return A CodeHookCallback for exiting the process.
 */
CodeHookCallback APIHooks::Kernel32::ExitProcess(std::string funcName) {
    return [funcName](WindowsProcess& proc) {
        uint32_t exitCode = 3;

        // Get the exit code if it's not abort
        if (funcName != "abort")
            exitCode = static_cast<uint32_t>(proc.GetFunctionArgument(0));

        proc.processInfo.programExited = true;
        proc.processInfo.exitCode = exitCode;

        if (funcName != "abort")
            proc.LogProcess(LogLevel::CodeHook, std::format("{}(uExitCode: {} (0x{:X}))", funcName, exitCode, exitCode), CATEGORY_PROCESS);
        else
            proc.LogProcess(LogLevel::CodeHook, std::format("{}()", funcName), CATEGORY_PROCESS);

        proc.LogProcess(LogLevel::ProcScheduler, std::format("Process {} exited with code {} (0x{:X})", proc.processPid, exitCode, exitCode));

        proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("{} -> exit code {}", funcName, exitCode), nlohmann::json{
            {"api", funcName}, {"exitCode", exitCode}
        }.dump());

        proc.GetEngine()->Stop();
    };
}

/**
 * @brief Hook for ExitThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ExitThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_exitThread")) return;

	uint32_t dwExitCode = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t tid = static_cast<uint32_t>(proc.GetCurrentThreadId());

	// Update the thread status
	WindowsThread* thread = proc.GetThread(tid);

	if (thread) {
		thread->exitCode = dwExitCode;
		thread->status = ThreadStatus::Stopped;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("ExitThread(dwExitCode: {} (0x{:X}))", dwExitCode, dwExitCode));

	// Stop the engine to notify the scheduler
	proc.GetEngine()->Stop();
}

/**
 * @brief Hook for FreeLibraryAndExitThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FreeLibraryAndExitThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_freeLibraryAndExitThread")) return;

	uint64_t hLibModule = proc.GetFunctionArgument(0);
	uint32_t dwExitCode = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t tid = static_cast<uint32_t>(proc.GetCurrentThreadId());

	WindowsThread* thread = proc.GetThread(tid);
	if (thread) {
		thread->exitCode = dwExitCode;
		thread->status = ThreadStatus::Stopped;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("FreeLibraryAndExitThread(hLibModule: 0x{:X}, dwExitCode: {} (0x{:X}))", hLibModule, dwExitCode, dwExitCode));

	proc.GetEngine()->Stop();
}

/**
 * @brief Hook for FindFirstChangeNotificationW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindFirstChangeNotificationW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findFirstChangeNotificationW")) return;

	uint64_t lpPathName = proc.GetFunctionArgument(0);
	uint32_t bWatchSubtree = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t dwNotifyFilter = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string pathName = lpPathName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpPathName)) : "";
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string realPath = vfs.GetRealPath(pathName);
	std::string virtualPath = vfs.GetVirtualPath(realPath);

	uint64_t handle = APIHooks::Common::InvalidHandleValue(proc);

	if (pathName.empty() || !vfs.DirectoryExists(realPath)) {
		proc.lastError = ERROR_FILE_NOT_FOUND;
	} else {
		// Real filesystem change notifications are not modeled — the handle never signals, matching
		// this codebase's stance on other host-side asynchronous facilities it does not simulate
		uint32_t hEvent = proc.windowsSystem->CreateHandle(Handle::Type::Event, nullptr);
		proc.windowsSystem->GetHandle(hEvent)->name = virtualPath;
		handle = hEvent;
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("FindFirstChangeNotificationW(lpPathName: 0x{:X} (\"{}\"), bWatchSubtree: {}, dwNotifyFilter: 0x{:X}) -> Handle: 0x{:X}", lpPathName, pathName, bWatchSubtree, dwNotifyFilter, handle), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for FindClose.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindClose(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findClose")) return;

	uint64_t hFindFile = proc.GetFunctionArgument(0);

	// MSDN: FindClose fails with ERROR_INVALID_HANDLE for anything that is not a live search handle
	// this process was handed by FindFirstFile
	bool success = proc.findHandles.erase(hFindFile) > 0;
	proc.lastError = success ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("FindClose(hFindFile: 0x{:X}) -> Success: {}", hFindFile, success ? 1 : 0), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("FindClose 0x{:X}", hFindFile), nlohmann::json{
		{"api", "FindClose"}, {"handle", hFindFile}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for FindFirstFileA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindFirstFileA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findFirstFileA")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint64_t lpFindFileData = proc.GetFunctionArgument(1);

	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";

	APIHooks::Common::FindFirstFileImpl(proc, "FindFirstFileA", std::format("lpFileName: 0x{:X} (\"{}\"), lpFindFileData: 0x{:X}", lpFileName, fileName, lpFindFileData), fileName, lpFindFileData, false);
}

/**
 * @brief Hook for FindFirstFileW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindFirstFileW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findFirstFileW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint64_t lpFindFileData = proc.GetFunctionArgument(1);

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	APIHooks::Common::FindFirstFileImpl(proc, "FindFirstFileW", std::format("lpFileName: 0x{:X} (\"{}\"), lpFindFileData: 0x{:X}", lpFileName, fileName, lpFindFileData), fileName, lpFindFileData, true);
}

/**
 * @brief Hook for FindFirstFileExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindFirstFileExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findFirstFileExA")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint32_t fInfoLevelId = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpFindFileData = proc.GetFunctionArgument(2);
	uint32_t fSearchOp = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpSearchFilter = proc.GetFunctionArgument(4);
	uint32_t dwAdditionalFlags = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";

	// fInfoLevelId (basic vs. standard) and fSearchOp (name matching vs. short-name-only) do not
	// change this VFS's WIN32_FIND_DATA population — the standard form is filled either way
	APIHooks::Common::FindFirstFileImpl(proc, "FindFirstFileExA", std::format("lpFileName: 0x{:X} (\"{}\"), fInfoLevelId: {}, lpFindFileData: 0x{:X}, fSearchOp: {}, lpSearchFilter: 0x{:X}, dwAdditionalFlags: 0x{:X}", lpFileName, fileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags), fileName, lpFindFileData, false);
}

/**
 * @brief Hook for FindFirstFileExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindFirstFileExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findFirstFileExW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint32_t fInfoLevelId = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpFindFileData = proc.GetFunctionArgument(2);
	uint32_t fSearchOp = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpSearchFilter = proc.GetFunctionArgument(4);
	uint32_t dwAdditionalFlags = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	APIHooks::Common::FindFirstFileImpl(proc, "FindFirstFileExW", std::format("lpFileName: 0x{:X} (\"{}\"), fInfoLevelId: {}, lpFindFileData: 0x{:X}, fSearchOp: {}, lpSearchFilter: 0x{:X}, dwAdditionalFlags: 0x{:X}", lpFileName, fileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags), fileName, lpFindFileData, true);
}

/**
 * @brief Hook for FindNextFileA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindNextFileA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findNextFileA")) return;

	uint64_t hFindFile = proc.GetFunctionArgument(0);
	uint64_t lpFindFileData = proc.GetFunctionArgument(1);

	APIHooks::Common::FindNextFileImpl(proc, "FindNextFileA", std::format("hFindFile: 0x{:X}, lpFindFileData: 0x{:X}", hFindFile, lpFindFileData), hFindFile, lpFindFileData, false);
}

/**
 * @brief Hook for FindNextFileW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindNextFileW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findNextFileW")) return;

	uint64_t hFindFile = proc.GetFunctionArgument(0);
	uint64_t lpFindFileData = proc.GetFunctionArgument(1);

	APIHooks::Common::FindNextFileImpl(proc, "FindNextFileW", std::format("hFindFile: 0x{:X}, lpFindFileData: 0x{:X}", hFindFile, lpFindFileData), hFindFile, lpFindFileData, true);
}

/**
 * @brief Hook for FindResourceA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindResourceA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findResourceA")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t lpName = proc.GetFunctionArgument(1);
	uint64_t lpType = proc.GetFunctionArgument(2);

	uint64_t hRsrc = APIHooks::Common::FindResourceExImpl(proc, hModule, lpType, lpName, 0, false);

	proc.LogProcess(LogLevel::CodeHook, std::format("FindResourceA(hModule: 0x{:X}, lpName: 0x{:X}, lpType: 0x{:X}) -> HRSRC: 0x{:X}", hModule, lpName, lpType, hRsrc));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hRsrc);
}

/**
 * @brief Hook for FindResourceExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindResourceExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findResourceExA")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t lpType = proc.GetFunctionArgument(1);
	uint64_t lpName = proc.GetFunctionArgument(2);
	uint16_t wLanguage = static_cast<uint16_t>(proc.GetFunctionArgument(3));

	uint64_t hRsrc = APIHooks::Common::FindResourceExImpl(proc, hModule, lpType, lpName, wLanguage, false);

	proc.LogProcess(LogLevel::CodeHook, std::format("FindResourceExA(hModule: 0x{:X}, lpType: 0x{:X}, lpName: 0x{:X}, wLanguage: 0x{:X}) -> HRSRC: 0x{:X}", hModule, lpType, lpName, wLanguage, hRsrc));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hRsrc);
}

/**
 * @brief Hook for FindResourceExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FindResourceExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_findResourceExW")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t lpType = proc.GetFunctionArgument(1);
	uint64_t lpName = proc.GetFunctionArgument(2);
	uint16_t wLanguage = static_cast<uint16_t>(proc.GetFunctionArgument(3));

	uint64_t hRsrc = APIHooks::Common::FindResourceExImpl(proc, hModule, lpType, lpName, wLanguage, true);

	proc.LogProcess(LogLevel::CodeHook, std::format("FindResourceExW(hModule: 0x{:X}, lpType: 0x{:X}, lpName: 0x{:X}, wLanguage: 0x{:X}) -> HRSRC: 0x{:X}", hModule, lpType, lpName, wLanguage, hRsrc));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hRsrc);
}

/**
 * @brief Hook for FlsAlloc.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FlsAlloc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_flsAlloc")) return;

	uint64_t lpCallback = proc.GetFunctionArgument(0);

	uint64_t lastIndex = proc.Is64Mode() ? proc.nextFlsSlot64 : proc.nextFlsSlot32;

	++(proc.Is64Mode() ? proc.nextFlsSlot64 : proc.nextFlsSlot32);

	proc.LogProcess(LogLevel::CodeHook, std::format("FlsAlloc(lpCallback: 0x{:X}) -> FLS index: {}", lpCallback, lastIndex));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), lastIndex);
}

/**
 * @brief Hook for FlsGetValue.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FlsGetValue(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_flsGetValue")) return;

	uint32_t dwFlsIndex = proc.GetFunctionArgument(0);

	uint64_t fiberSlot = dwFlsIndex < (proc.Is64Mode() ? proc.nextFlsSlot64 : proc.nextFlsSlot32) ? 1 : 0;

	if (fiberSlot) {
		if (proc.Is64Mode())
			fiberSlot = proc.GetThread(proc.GetCurrentThreadId())->FlsSlotData64[dwFlsIndex];

		else
			fiberSlot = static_cast<uint32_t>(proc.GetThread(proc.GetCurrentThreadId())->FlsSlotData32[dwFlsIndex]);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("FlsGetValue(dwFlsIndex: {}) -> FLS data: 0x{:X}", dwFlsIndex, fiberSlot));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), fiberSlot);	
}

/**
 * @brief Hook for FlsSetValue.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FlsSetValue(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_flsSetValue")) return;

	uint32_t dwFlsIndex = proc.GetFunctionArgument(0);
	uint64_t lpFlsData = proc.GetFunctionArgument(1);

	uint64_t success = dwFlsIndex < (proc.Is64Mode() ? proc.nextFlsSlot64 : proc.nextFlsSlot32) ? 1 : 0;

	if (success) {
		if (proc.Is64Mode())
			proc.GetThread(proc.GetCurrentThreadId())->FlsSlotData64[dwFlsIndex] = lpFlsData;

		else
			proc.GetThread(proc.GetCurrentThreadId())->FlsSlotData32[dwFlsIndex] = static_cast<uint32_t>(lpFlsData);
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("FlsSetValue(dwFlsIndex: {}, lpFlsData: 0x{:X}) -> Success: {}", dwFlsIndex, lpFlsData, success));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success);	
}

/**
 * @brief Hook for FlushInstructionCache.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FlushInstructionCache(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_flushInstructionCache")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpBaseAddress = proc.GetFunctionArgument(1);
	uint64_t dwSize = proc.GetFunctionArgument(2);

	proc.lastError = ERROR_SUCCESS;
	proc.LogProcess(LogLevel::CodeHook, std::format("FlushInstructionCache(hProcess: 0x{:X}, lpBaseAddress: 0x{:X}, dwSize: 0x{:X}) -> Success: 1", hProcess, lpBaseAddress, dwSize));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for FormatMessageW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FormatMessageW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_formatMessageW")) return;

	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpSource = proc.GetFunctionArgument(1);
	uint32_t dwMessageId = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t dwLanguageId = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpBuffer = proc.GetFunctionArgument(4);
	uint32_t nSize = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint64_t Arguments = proc.GetFunctionArgument(6);

	auto systemMessage = [](uint32_t messageId) -> const WChar* {
		switch (messageId) {
			case ERROR_SUCCESS:               return WTEXT("The operation completed successfully.");
			case ERROR_FILE_NOT_FOUND:        return WTEXT("The system cannot find the file specified.");
			case ERROR_PATH_NOT_FOUND:        return WTEXT("The system cannot find the path specified.");
			case ERROR_ACCESS_DENIED:         return WTEXT("Access is denied.");
			case ERROR_INVALID_HANDLE:        return WTEXT("The handle is invalid.");
			case ERROR_NOT_ENOUGH_MEMORY:     return WTEXT("Not enough memory resources are available to process this command.");
			case ERROR_NOT_SUPPORTED: return WTEXT("The request is not supported.");
			case ERROR_INVALID_PARAMETER:     return WTEXT("The parameter is incorrect.");
			case ERROR_INSUFFICIENT_BUFFER:   return WTEXT("The data area passed to a system call is too small.");
			case ERROR_MOD_NOT_FOUND:         return WTEXT("The specified module could not be found.");
			case ERROR_PROC_NOT_FOUND:        return WTEXT("The specified procedure could not be found.");
			case ERROR_OLD_WIN_VERSION:       return WTEXT("The specified program requires a newer version of Windows.");
			default:                          return nullptr;
		}
	};

	WString message;
	uint32_t result = 0;
	bool resolved = false;

	if ((dwFlags & FORMAT_MESSAGE_FROM_STRING) != 0) {
		if (lpSource != 0) {
			message = proc.ReadNullTerminatedWString(lpSource);
			resolved = true;
		}
	}
	else if ((dwFlags & FORMAT_MESSAGE_FROM_SYSTEM) != 0) {
		if (const WChar* text = systemMessage(dwMessageId); text != nullptr) {
			message = text;
			resolved = true;
		}
	}

	if (!resolved) {
		// MSDN: FormatMessage returns 0 and sets ERROR_MR_MID_NOT_FOUND when the message ID cannot
		// be found in any of the searched message tables
		proc.lastError = ERROR_MR_MID_NOT_FOUND;
	}
	else {
		uint32_t neededWithNull = static_cast<uint32_t>(message.size()) + 1;
		uint64_t destination = lpBuffer;

		if ((dwFlags & FORMAT_MESSAGE_ALLOCATE_BUFFER) != 0) {
			uint64_t requested = std::max<uint64_t>(neededWithNull, nSize) * sizeof(WChar);
			uint64_t heapHandle = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
			uint64_t allocated = 0;

			try {
				allocated = proc.Is64Mode()
					? proc.heapManager64->Allocate(heapHandle, requested)
					: proc.heapManager32->Allocate(heapHandle, requested);
			}
			catch (...) {
				allocated = 0;
			}

			if (allocated == 0) {
				proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
				destination = 0;
			}
			else {
				if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(lpBuffer, allocated);
				else                 proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer, static_cast<uint32_t>(allocated));

				destination = allocated;
			}
		}
		else if (nSize < neededWithNull) {
			// MSDN: the buffer is too small, and the whole call fails rather than truncating
			proc.lastError = ERROR_INSUFFICIENT_BUFFER;
			destination = 0;
		}

		if (destination != 0) {
			std::vector<uint8_t> bytes(neededWithNull * sizeof(WChar));
			std::memcpy(bytes.data(), message.data(), message.size() * sizeof(WChar));
			std::memset(bytes.data() + message.size() * sizeof(WChar), 0, sizeof(WChar));
			proc.GetEngine()->WriteMemory(destination, bytes);

			// MSDN: the return value is the number of TCHARs stored, excluding the terminating null
			result = static_cast<uint32_t>(message.size());
			proc.lastError = ERROR_SUCCESS;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("FormatMessageW(dwFlags: 0x{:X}, lpSource: 0x{:X}, dwMessageId: 0x{:X}, dwLanguageId: 0x{:X}, lpBuffer: 0x{:X}, nSize: {}, Arguments: 0x{:X}) -> Characters: {}", dwFlags, lpSource, dwMessageId, dwLanguageId, lpBuffer, nSize, Arguments, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(result));
}

/**
 * @brief Hook for FreeEnvironmentStringsW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FreeEnvironmentStringsW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_freeEnvironmentStringsW")) return;

	uint64_t penv = proc.GetFunctionArgument(0);
	
	uint64_t heapHandle = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	uint64_t success = 1;

	try {
		if (proc.Is64Mode()) proc.heapManager64->Free(heapHandle, penv);
		else proc.heapManager32->Free(heapHandle, penv);
	}
	catch(...) {
		success = 0;
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("FreeEnvironmentStringsW(penv: 0x{:X}) -> Success: {}", penv, success));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success);
}

/**
 * @brief Hook for DisableThreadLibraryCalls.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::DisableThreadLibraryCalls(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_disableThreadLibraryCalls")) return;

	uint64_t hLibModule = proc.GetFunctionArgument(0);

	auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;
	bool found = hLibModule == proc.processInfo.peInfo.imageBase;
	if (!found) {
		for (const auto& [name, addr] : hookInfo.dllAddr) {
			if (addr == hLibModule) { found = true; break; }
		}
	}

	if (!found) {
		proc.LogProcess(LogLevel::CodeHook, std::format("DisableThreadLibraryCalls(hLibModule: 0x{:X}) -> Success: 0", hLibModule));
		APIHooks::Common::Fail(proc, ERROR_MOD_NOT_FOUND);
		return;
	}

	// DLL_THREAD_ATTACH/DETACH notifications are not modeled in this engine, so there is nothing to actually suppress
	proc.LogProcess(LogLevel::CodeHook, std::format("DisableThreadLibraryCalls(hLibModule: 0x{:X}) -> Success: 1", hLibModule));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for EnumDeviceDrivers.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::EnumDeviceDrivers(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumDeviceDrivers")) return;

	uint64_t lpImageBase = proc.GetFunctionArgument(0);
	uint32_t cb = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpcbNeeded = proc.GetFunctionArgument(2);

	bool is64 = proc.Is64Mode();
	uint32_t entrySize = is64 ? 8u : 4u;

	std::vector<uint64_t> bases = proc.windowsSystem->windowsKernel.ListLoadedDrivers();

	uint32_t neededBytes = static_cast<uint32_t>(bases.size()) * entrySize;
	if (lpcbNeeded != 0)
		proc.GetEngine()->WriteMemory<uint32_t>(lpcbNeeded, neededBytes);

	uint32_t writable = entrySize != 0 ? cb / entrySize : 0;
	uint32_t toWrite = std::min(writable, static_cast<uint32_t>(bases.size()));
	for (uint32_t i = 0; i < toWrite && lpImageBase != 0; ++i) {
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(lpImageBase + i * entrySize, bases[i]);
		else proc.GetEngine()->WriteMemory<uint32_t>(lpImageBase + i * entrySize, static_cast<uint32_t>(bases[i]));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("EnumDeviceDrivers(lpImageBase: 0x{:X}, cb: {}, lpcbNeeded: 0x{:X}) -> Success: 1 ({} drivers, {} bytes needed)", lpImageBase, cb, lpcbNeeded, bases.size(), neededBytes), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for EnumProcessModules.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::EnumProcessModules(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumProcessModules")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lphModule = proc.GetFunctionArgument(1);
	uint32_t cb = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpcbNeeded = proc.GetFunctionArgument(3);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	if (!target.process) {
		proc.LogProcess(LogLevel::CodeHook, std::format("EnumProcessModules(hProcess: 0x{:X}, lphModule: 0x{:X}, cb: {}, lpcbNeeded: 0x{:X}) -> Success: 0 (invalid handle)", hProcess, lphModule, cb, lpcbNeeded));
		APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
		return;
	}

	bool is64 = target.process->Is64Mode();
	uint32_t entrySize = is64 ? 8u : 4u;
	auto& hookInfo = is64 ? target.process->processInfo.hookInfo64 : target.process->processInfo.hookInfo32;

	// Main executable first, then loaded DLLs in load order - matches the PEB LDR module order
	std::vector<uint64_t> bases;
	bases.push_back(target.process->processInfo.peInfo.imageBase);
	for (const std::string& dllName : hookInfo.loadOrder) {
		auto it = hookInfo.dllAddr.find(dllName);
		if (it != hookInfo.dllAddr.end())
			bases.push_back(it->second);
	}

	uint32_t neededBytes = static_cast<uint32_t>(bases.size()) * entrySize;
	if (lpcbNeeded != 0)
		proc.GetEngine()->WriteMemory<uint32_t>(lpcbNeeded, neededBytes);

	uint32_t writable = entrySize != 0 ? cb / entrySize : 0;
	uint32_t toWrite = std::min(writable, static_cast<uint32_t>(bases.size()));
	for (uint32_t i = 0; i < toWrite && lphModule != 0; ++i) {
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(lphModule + i * entrySize, bases[i]);
		else proc.GetEngine()->WriteMemory<uint32_t>(lphModule + i * entrySize, static_cast<uint32_t>(bases[i]));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("EnumProcessModules(hProcess: 0x{:X}, lphModule: 0x{:X}, cb: {}, lpcbNeeded: 0x{:X}) -> Success: 1 ({} modules, {} bytes needed)", hProcess, lphModule, cb, lpcbNeeded, bases.size(), neededBytes), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for EnumProcessModulesEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::EnumProcessModulesEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumProcessModulesEx")) return;

	// dwFilterFlag (LIST_MODULES_32BIT/64BIT/ALL/DEFAULT) is a no-op here: each process only ever
	// tracks modules matching its own bitness, so there is never a mixed-bitness list to filter
	APIHooks::Kernel32::EnumProcessModules(proc);
}

/**
 * @brief Hook for FreeLibrary.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::FreeLibrary(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_freeLibrary")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	int64_t currentCount = -1;

	// Find the dll name from the loaded dlls
	std::string dllName = "";

	// Select the correct hook info based on the process mode
	auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;

	for (const auto& [name, addr] : hookInfo.dllAddr) {
		if (addr == hModule) {
			dllName = name;
			break;
		}
	}

	try {
		// Decrement the reference count in the LDR
		currentCount = proc.UpdateModuleCount(hModule, false);

		if (currentCount == -1) {
			proc.LogProcess(LogLevel::CodeHook, std::format("FreeLibrary(hLibModule: 0x{:X} (\"{}\")) -> Success: 0", hModule, dllName));
			APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
			return;
		}

		// If the count is 0, unload the module
		if (currentCount == 0) {
			// Remove from the loaded dlls
			proc.UnloadDll(dllName, proc.Is64Mode());
		}

		proc.LogProcess(LogLevel::CodeHook, std::format("FreeLibrary(hLibModule: 0x{:X} (\"{}\")) -> Success: 1", hModule, dllName));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
	}

	catch (...) {
		proc.LogProcess(LogLevel::CodeHook, std::format("FreeLibrary(hLibModule: 0x{:X} (\"{}\")) -> Success: 0", hModule, dllName));
		APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
	}
}

/**
 * @brief Hook for GetCommandLineA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetCommandLineA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getCommandLineA")) return;

	uint64_t& commandLineAddr = proc.processInfo.cachedCommandLineAAddress;

	if (commandLineAddr == 0) {
		uint64_t hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
		std::string commandLine = APIHooks::Common::BuildCommandLine(proc.processInfo.cmdlArgs);

		std::vector<uint8_t> commandLineBytes(commandLine.begin(), commandLine.end());
		commandLineBytes.push_back(0);

		commandLineAddr = proc.AllocateFromHeap(hHeap, commandLineBytes.size());
		proc.GetEngine()->WriteMemory(commandLineAddr, commandLineBytes);

		proc.LogProcess(LogLevel::CodeHook, std::format("GetCommandLineA() -> Command line: \"{}\" (0x{:X})", commandLine, commandLineAddr));
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), commandLineAddr);
}

/**
 * @brief Hook for GetCommandLineW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetCommandLineW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getCommandLineW")) return;

	uint64_t& commandLineAddr = proc.processInfo.cachedCommandLineWAddress;

	if (commandLineAddr == 0) {
		uint64_t hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
		WString commandLine = Utils::StringToWString(APIHooks::Common::BuildCommandLine(proc.processInfo.cmdlArgs));
		commandLine.push_back(L'\0');

		std::vector<uint8_t> commandLineBytes(
			reinterpret_cast<const uint8_t*>(commandLine.data()),
			reinterpret_cast<const uint8_t*>(commandLine.data()) + (commandLine.size() * sizeof(WChar)));

		commandLineAddr = proc.AllocateFromHeap(hHeap, commandLineBytes.size());
		proc.GetEngine()->WriteMemory(commandLineAddr, commandLineBytes);

		WString commandLineText = commandLine.substr(0, commandLine.size() - 1);
		proc.LogProcess(LogLevel::CodeHook, std::format("GetCommandLineW() -> Command line: L\"{}\" (0x{:X})", Utils::WStringToString(commandLineText), commandLineAddr));
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), commandLineAddr);
}

/**
 * @brief Hook for GetCPInfo.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetCPInfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getCPInfo")) return;

	uint32_t codePage = proc.GetFunctionArgument(0); // RCX
	uint64_t lpCPInfo = proc.GetFunctionArgument(1); // RDX

	CPINFO cpInfo {
		.MaxCharSize = 1,
		.DefaultChar = { 0x3F, 0x00 }, // '?' and null terminator
		.LeadByte = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }
	};

	uint64_t success = 1;

	try {
		proc.GetEngine()->WriteMemory(lpCPInfo, cpInfo);
	}
	catch (...) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		success = 0;
	}
	
	proc.LogProcess(LogLevel::CodeHook, std::format("GetCPInfo(CodePage: 0x{:X}, lpCPInfo: 0x{:X}) -> Success: {}", codePage, lpCPInfo, success));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success);
}

/**
 * @brief Hook for GetConsoleMode.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetConsoleMode(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getConsoleMode")) return;

	uint64_t hConsoleHandle = proc.GetFunctionArgument(0);
	uint64_t lpMode = proc.GetFunctionArgument(1);

	proc.lastError = ERROR_INVALID_HANDLE;
	proc.LogProcess(LogLevel::CodeHook, std::format("GetConsoleMode(hConsoleHandle: 0x{:X}, lpMode: 0x{:X}) -> Success: 0", hConsoleHandle, lpMode));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
}

/**
 * @brief Hook for GetCurrentProcessId.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetCurrentProcessId(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getCurrentProcessId")) return;

	uint32_t pid = proc.processPid;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetCurrentProcessId() -> PID: {}", pid));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), pid);
}

/**
 * @brief Hook for GetCurrentThreadId.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetCurrentThreadId(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getCurrentThreadId")) return;

	uint32_t tid = proc.GetCurrentThreadId();

	proc.LogProcess(LogLevel::CodeHook, std::format("GetCurrentThreadId() -> TID: {}", tid));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), tid);
}

/**
 * @brief Hook for GetEnabledXStateFeatures.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetEnabledXStateFeatures(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getEnabledXStateFeatures")) return;

	const CPUInfo& cpu = proc.cpuInfo;
	uint64_t features = 0;

	if (cpu.leaf1.features & CPUInfo::OSXSAVE) {
		features |= XSTATE_MASK_LEGACY_FLOATING_POINT | XSTATE_MASK_LEGACY_SSE;

		if (cpu.leaf1.features & CPUInfo::AVX)
			features |= XSTATE_MASK_AVX;

		if (cpu.leaf7.hasAVX512F)
			features |= XSTATE_MASK_AVX512;
	}

	// Documents no last-error behavior and cannot fail — it takes no parameters
	proc.LogProcess(LogLevel::CodeHook, std::format("GetEnabledXStateFeatures() -> Feature mask: 0x{:X}", features));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), features);
}

/**
 * @brief Hook for GetEnvironmentStringsA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetEnvironmentStringsA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getEnvironmentStringsA")) return;

	uint64_t envBlock = APIHooks::Common::BuildEnvironmentStringsA(proc);
	proc.LogProcess(LogLevel::CodeHook, std::format("GetEnvironmentStringsA() -> EnvBlock: 0x{:X}", envBlock));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), envBlock);
}

/**
 * @brief Hook for GetEnvironmentStringsW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetEnvironmentStringsW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getEnvironmentStringsW")) return;

	uint64_t envBlock = APIHooks::Common::BuildEnvironmentStringsW(proc);
	proc.LogProcess(LogLevel::CodeHook, std::format("GetEnvironmentStringsW() -> EnvBlock: 0x{:X}", envBlock));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), envBlock);
}

/**
 * @brief Hook for GetExitCodeProcess.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetExitCodeProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getExitCodeProcess")) return;

	uint32_t hProcess = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpExitCode = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hProcess);
	if (h && h->type == Handle::Type::Process && h->payload != nullptr) {
		WindowsProcess* target = reinterpret_cast<WindowsProcess*>(h->payload);

		// Return the saved code if the process is stopped
		uint32_t code = (target->processInfo.status == ProcessInfo::Status::Stopped) ? target->processInfo.exitCode : STILL_ACTIVE;

		proc.GetEngine()->WriteMemory(lpExitCode, code);

		proc.LogProcess(LogLevel::CodeHook, std::format("GetExitCodeProcess(hProcess: 0x{:X}, lpExitCode: 0x{:X} ({})) -> Success: 1", hProcess, lpExitCode, code));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
	}

	else {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetExitCodeProcess(hProcess: 0x{:X}, lpExitCode: 0x{:X}) -> Success: 0", hProcess, lpExitCode));
		APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
	}
}

/**
 * @brief Hook for GetExitCodeThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetExitCodeThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getExitCodeThread")) return;

	uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpExitCode = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hThread);
	if (h && h->type == Handle::Type::Thread && h->payload != nullptr) {
		WindowsThread* t = reinterpret_cast<WindowsThread*>(h->payload);

		// Return the saved code if the thread is stopped
		uint32_t code = (t->status == ThreadStatus::Stopped) ? t->exitCode : STILL_ACTIVE;

		proc.GetEngine()->WriteMemory<uint32_t>(lpExitCode, code);

		proc.LogProcess(LogLevel::CodeHook, std::format("GetExitCodeThread(hThread: 0x{:X}, lpExitCode: 0x{:X} ({})) -> Success: 1", hThread, lpExitCode, code));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
	}

	else {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetExitCodeThread(hThread: 0x{:X}, lpExitCode: 0x{:X}) -> Success: 0", hThread, lpExitCode));
		APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
	}
}

/**
 * @brief Hook for GetFileAttributesA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetFileAttributesA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileAttributesA")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);

	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";

	APIHooks::Common::GetFileAttributesImpl(proc, "GetFileAttributesA", std::format("lpFileName: 0x{:X} (\"{}\")", lpFileName, fileName), fileName);
}

/**
 * @brief Hook for GetFileAttributesExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetFileAttributesExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileAttributesExA")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint32_t fInfoLevelId = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpFileInformation = proc.GetFunctionArgument(2);

	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";

	APIHooks::Common::GetFileAttributesExImpl(proc, "GetFileAttributesExA", std::format("lpFileName: 0x{:X} (\"{}\"), fInfoLevelId: {}, lpFileInformation: 0x{:X}", lpFileName, fileName, fInfoLevelId, lpFileInformation), fileName, fInfoLevelId, lpFileInformation);
}

/**
 * @brief Hook for GetFileAttributesExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetFileAttributesExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileAttributesExW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint32_t fInfoLevelId = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpFileInformation = proc.GetFunctionArgument(2);

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	APIHooks::Common::GetFileAttributesExImpl(proc, "GetFileAttributesExW", std::format("lpFileName: 0x{:X} (\"{}\"), fInfoLevelId: {}, lpFileInformation: 0x{:X}", lpFileName, fileName, fInfoLevelId, lpFileInformation), fileName, fInfoLevelId, lpFileInformation);
}

/**
 * @brief Hook for GetFileAttributesW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetFileAttributesW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileAttributesW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	APIHooks::Common::GetFileAttributesImpl(proc, "GetFileAttributesW", std::format("lpFileName: 0x{:X} (\"{}\")", lpFileName, fileName), fileName);
}

/**
 * @brief Hook for GetFileSizeEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetFileSizeEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileSizeEx")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	uint64_t lpFileSize = proc.GetFunctionArgument(1);

	bool success = false;
	int64_t fileSize = 0;

	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::File) {
		if (MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, reinterpret_cast<VFSFile*>(h->payload)); file != nullptr) {
			fileSize = static_cast<int64_t>(file->content.size());
			success = true;
		} else {
			proc.lastError = ERROR_INVALID_HANDLE;
		}
	} else if (h && h->type == Handle::Type::Device) {
		auto* device = reinterpret_cast<DeviceState*>(h->payload);
		const DiskInfo& disk = proc.windowsSystem->systemInfo.disks[device->diskIndex];
		fileSize = static_cast<int64_t>(disk.sizeBytes > device->baseOffset ? disk.sizeBytes - device->baseOffset : 0);
		success = true;
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	if (success) {
		proc.lastError = ERROR_SUCCESS;
		if (lpFileSize != 0) proc.GetEngine()->WriteMemory(lpFileSize, static_cast<uint64_t>(fileSize));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetFileSizeEx(hFile: 0x{:X}, lpFileSize: 0x{:X}) -> Success: {} (Size: 0x{:X})", hFile, lpFileSize, success ? 1 : 0, fileSize), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for GetFileTime.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetFileTime(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileTime")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	uint64_t lpCreationTime = proc.GetFunctionArgument(1);
	uint64_t lpLastAccessTime = proc.GetFunctionArgument(2);
	uint64_t lpLastWriteTime = proc.GetFunctionArgument(3);

	bool success = false;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile));

	if (h == nullptr || h->type != Handle::Type::File) {
		proc.lastError = ERROR_INVALID_HANDLE;
	} else {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		FileTimestamps timestamps = proc.windowsSystem->systemInfo.vfs.GetTimestamps(vfsFile->realPath);

		if (lpCreationTime != 0) proc.GetEngine()->WriteMemory<uint64_t>(lpCreationTime, timestamps.creationTime);
		if (lpLastAccessTime != 0) proc.GetEngine()->WriteMemory<uint64_t>(lpLastAccessTime, timestamps.lastAccessTime);
		if (lpLastWriteTime != 0) proc.GetEngine()->WriteMemory<uint64_t>(lpLastWriteTime, timestamps.lastWriteTime);

		success = true;
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetFileTime(hFile: 0x{:X}, lpCreationTime: 0x{:X}, lpLastAccessTime: 0x{:X}, lpLastWriteTime: 0x{:X}) -> Success: {}", hFile, lpCreationTime, lpLastAccessTime, lpLastWriteTime, success ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for GetFileType.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetFileType(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileType")) return;

	uint64_t hFile = static_cast<uint64_t>(proc.GetFunctionArgument(0));

	uint64_t fileType = FILE_TYPE_UNKNOWN;

	Handle* handle = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile));

	if (handle) {
		switch (handle->type) {
			case Handle::Type::File:
				if (APIHooks::Common::ResolveMemoryFile(proc, reinterpret_cast<VFSFile*>(handle->payload)) != nullptr)
					fileType = FILE_TYPE_DISK;
				else
					proc.lastError = ERROR_INVALID_HANDLE;
				break;

			case Handle::Type::FileMapping:
				fileType = FILE_TYPE_DISK;
				break;

			case Handle::Type::ConsoleInput:
			case Handle::Type::ConsoleScreenBuffer:
			case Handle::Type::AccessToken:
			case Handle::Type::CommunicationsDevice:
			case Handle::Type::Job:
			case Handle::Type::MemoryResourceNotification:
			case Handle::Type::Mutex:
			case Handle::Type::Event:
			case Handle::Type::Semaphore:
			case Handle::Type::Thread:
			case Handle::Type::Process:
			case Handle::Type::Transaction:
			case Handle::Type::WaitableTimer:
				fileType = FILE_TYPE_CHAR;
				break;

			case Handle::Type::NamedPipe:
			case Handle::Type::Pipe:
				fileType = FILE_TYPE_PIPE;
				break;

			default:
				fileType = FILE_TYPE_UNKNOWN;
				break;
		}
	}

	if (!handle) {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetFileType(hFile: 0x{:X}) -> File type: 0x{:X}", hFile, fileType));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), fileType);
}

/**
 * @brief Hook for GetFullPathNameW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetFullPathNameW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFullPathNameW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint32_t nBufferLength = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpBuffer = proc.GetFunctionArgument(2);
	uint64_t lpFilePart = proc.GetFunctionArgument(3);

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	std::string fullPath = (fileName.size() >= 2 && fileName[1] == ':') ? fileName : ("C:\\" + fileName);

	std::string collapsed;
	for (size_t i = 0; i < fullPath.size(); i++) {
		if (fullPath[i] == '\\' && i + 1 < fullPath.size() && fullPath[i + 1] == '\\') continue;
		collapsed.push_back(fullPath[i]);
	}
	fullPath = collapsed;

	WString wFull = Utils::StringToWString(fullPath);
	uint32_t neededWithNull = static_cast<uint32_t>(wFull.size()) + 1;
	uint32_t result;

	if (nBufferLength == 0 || neededWithNull > nBufferLength) {
		// Per MSDN: if lpBuffer is too small, the return value is the size required (including
		// the null terminator) and the buffer's contents are left untouched
		result = neededWithNull;
	} else {
		std::vector<uint8_t> bytes(wFull.size() * sizeof(WChar) + sizeof(WChar));
		std::memcpy(bytes.data(), wFull.data(), wFull.size() * sizeof(WChar));
		std::memset(bytes.data() + wFull.size() * sizeof(WChar), 0, sizeof(WChar));
		proc.GetEngine()->WriteMemory(lpBuffer, bytes);
		result = static_cast<uint32_t>(wFull.size());

		if (lpFilePart != 0) {
			size_t lastSlash = fullPath.find_last_of('\\');
			uint64_t filePartOffset = (lastSlash == std::string::npos) ? 0 : (lastSlash + 1);
			uint64_t filePartAddr = lpBuffer + filePartOffset * sizeof(WChar);
			if (proc.Is64Mode())
				proc.GetEngine()->WriteMemory<uint64_t>(lpFilePart, filePartAddr);
			else
				proc.GetEngine()->WriteMemory<uint32_t>(lpFilePart, static_cast<uint32_t>(filePartAddr));
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetFullPathNameW(lpFileName: \"{}\", nBufferLength: {}, lpBuffer: 0x{:X}, lpFilePart: 0x{:X}) -> Size: {} (\"{}\")", fileName, nBufferLength, lpBuffer, lpFilePart, result, fullPath), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Hook for GetLastError.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetLastError(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getLastError")) return;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetLastError() -> LastError: 0x{:X}", proc.lastError));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), proc.lastError);
}

/**
 * @brief Hook for GetLogicalProcessorInformation.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetLogicalProcessorInformation(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getLogicalProcessorInformation")) return;

	uint64_t Buffer = proc.GetFunctionArgument(0);
	uint64_t ReturnLength = proc.GetFunctionArgument(1);

	// LOGICAL_PROCESSOR_RELATIONSHIP values (winnt.h) - only the three this engine can honestly
	// answer for are used; RelationCache (2) is deliberately never emitted, see the doc comment
	constexpr uint32_t kRelationProcessorCore = 0;
	constexpr uint32_t kRelationNumaNode = 1;
	constexpr uint32_t kRelationProcessorPackage = 3;

	constexpr uint64_t kAffinityMask = 0xFF;
	constexpr uint32_t kLogicalProcessorCount = 8;
	constexpr uint32_t kEntryCount = kLogicalProcessorCount + 2; // one per core, plus the NUMA node and the package

	const bool is64 = proc.Is64Mode();
	const uint32_t entrySize = static_cast<uint32_t>(is64 ? sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION64) : sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION32));
	const uint32_t requiredBytes = entrySize * kEntryCount;

	// MSDN: ReturnLength is not optional - it is both the in-parameter describing the caller's
	// buffer and the out-parameter reporting the required size
	if (ReturnLength == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("GetLogicalProcessorInformation(Buffer: 0x{:X}, ReturnLength: 0x{:X}) -> Success: 0", Buffer, ReturnLength));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
		return;
	}

	uint32_t callerBytes = proc.GetEngine()->ReadMemory<uint32_t>(ReturnLength);

	if (callerBytes < requiredBytes) {
		proc.GetEngine()->WriteMemory<uint32_t>(ReturnLength, requiredBytes);
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
		proc.LogProcess(LogLevel::CodeHook, std::format("GetLogicalProcessorInformation(Buffer: 0x{:X}, ReturnLength: 0x{:X} ({} -> required {})) -> Success: 0", Buffer, ReturnLength, callerBytes, requiredBytes));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
		return;
	}

	// A large enough length with no buffer to write it into is the caller's own bug; real Windows
	// faults on the write and the call comes back as ERROR_NOACCESS rather than silently succeeding
	if (Buffer == 0) {
		proc.lastError = ERROR_NOACCESS;
		proc.LogProcess(LogLevel::CodeHook, std::format("GetLogicalProcessorInformation(Buffer: 0x{:X}, ReturnLength: 0x{:X} ({})) -> Success: 0", Buffer, ReturnLength, callerBytes));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
		return;
	}

	/**
	 * @brief Writes one entry of the array at its own index, in whichever guest pointer width is active.
	 * @param index Index of the entry within the returned array.
	 * @param relationship The LOGICAL_PROCESSOR_RELATIONSHIP this entry describes.
	 * @param mask The affinity mask of the processors this entry covers.
	 * @param unionData The 16 raw bytes of the entry's anonymous union.
	 */
	auto writeEntry = [&](uint32_t index, uint32_t relationship, uint64_t mask, const std::array<uint8_t, 16>& unionData) {
		uint64_t address = Buffer + static_cast<uint64_t>(index) * entrySize;

		if (is64) {
			SYSTEM_LOGICAL_PROCESSOR_INFORMATION64 entry{};
			entry.ProcessorMask = mask;
			entry.Relationship = relationship;
			std::memcpy(entry.DUMMYUNIONNAME, unionData.data(), unionData.size());
			proc.GetEngine()->WriteMemory(address, entry);
		} else {
			SYSTEM_LOGICAL_PROCESSOR_INFORMATION32 entry{};
			entry.ProcessorMask = static_cast<uint32_t>(mask);
			entry.Relationship = relationship;
			std::memcpy(entry.DUMMYUNIONNAME, unionData.data(), unionData.size());
			proc.GetEngine()->WriteMemory(address, entry);
		}
		};

	// ProcessorCore.Flags == 0: this core hosts exactly one logical processor (no SMT). MSDN's own
	// wording - the field is 1 only when the core has more than one logical processor
	std::array<uint8_t, 16> coreUnion{};

	for (uint32_t i = 0; i < kLogicalProcessorCount; ++i)
		writeEntry(i, kRelationProcessorCore, 1ull << i, coreUnion);

	// NumaNode.NodeNumber == 0, the single node GetNumaHighestNodeNumber already reports
	std::array<uint8_t, 16> numaUnion{};

	writeEntry(kLogicalProcessorCount, kRelationNumaNode, kAffinityMask, numaUnion);

	// A package entry's union is documented as reserved/unused
	std::array<uint8_t, 16> packageUnion{};

	writeEntry(kLogicalProcessorCount + 1, kRelationProcessorPackage, kAffinityMask, packageUnion);

	proc.GetEngine()->WriteMemory<uint32_t>(ReturnLength, requiredBytes);

	proc.lastError = ERROR_SUCCESS;
	proc.LogProcess(LogLevel::CodeHook, std::format("GetLogicalProcessorInformation(Buffer: 0x{:X}, ReturnLength: 0x{:X} ({} entries, {} bytes)) -> Success: 1", Buffer, ReturnLength, kEntryCount, requiredBytes));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for GetModuleBaseNameA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetModuleBaseNameA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getModuleBaseNameA")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t hModule = proc.GetFunctionArgument(1);
	uint64_t lpBaseName = proc.GetFunctionArgument(2);
	uint32_t nSize = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	if (!target.process) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleBaseNameA(hProcess: 0x{:X}, hModule: 0x{:X}, lpBaseName: 0x{:X}, nSize: {}) -> Size: 0 (invalid handle)", hProcess, hModule, lpBaseName, nSize));
		APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
		return;
	}

	std::string modulePath = APIHooks::Common::ResolveModulePathFromBase(*target.process, hModule);
	std::string baseName = modulePath;
	if (size_t slash = modulePath.find_last_of("\\/"); slash != std::string::npos)
		baseName = modulePath.substr(slash + 1);

	if (baseName.empty() || lpBaseName == 0 || nSize == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleBaseNameA(hProcess: 0x{:X}, hModule: 0x{:X}, lpBaseName: 0x{:X}, nSize: {}) -> Size: 0 (not found)", hProcess, hModule, lpBaseName, nSize));
		APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
		return;
	}

	size_t charsToCopy = std::min(baseName.size(), static_cast<size_t>(nSize - 1));
	std::vector<uint8_t> outputBytes(charsToCopy + 1, 0);
	std::memcpy(outputBytes.data(), baseName.data(), charsToCopy);
	proc.GetEngine()->WriteMemory(lpBaseName, outputBytes);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleBaseNameA(hProcess: 0x{:X}, hModule: 0x{:X}, lpBaseName: 0x{:X}, nSize: {}) -> Size: {} (\"{}\")", hProcess, hModule, lpBaseName, nSize, charsToCopy, baseName));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(charsToCopy));
}

/**
 * @brief Hook for GetModuleFileNameA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetModuleFileNameA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getModuleFileNameA")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t lpFilename = proc.GetFunctionArgument(1);
	uint32_t nSize = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string modulePath = APIHooks::Common::ResolveModulePathFromBase(proc, hModule);

	if (modulePath.empty()) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameA(hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: {}) -> Size: 0 (module not found)", hModule, lpFilename, nSize));
		APIHooks::Common::Fail(proc, ERROR_MOD_NOT_FOUND);
		return;
	}

	if (nSize == 0 || lpFilename == 0) {
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
		proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameA(hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: {}) -> Size: 0 (insufficient buffer)", hModule, lpFilename, nSize));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	bool truncated = modulePath.size() >= nSize;
	size_t charsToCopy = truncated ? nSize - 1 : modulePath.size();

	std::vector<uint8_t> outputBytes(charsToCopy + 1, 0);
	std::memcpy(outputBytes.data(), modulePath.data(), charsToCopy);
	proc.GetEngine()->WriteMemory(lpFilename, outputBytes);

	if (truncated)
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameA(hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: {}) -> Size: {} (\"{}\")", hModule, lpFilename, nSize, truncated ? static_cast<uint64_t>(nSize) : static_cast<uint64_t>(charsToCopy), modulePath));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), truncated ? static_cast<uint64_t>(nSize) : static_cast<uint64_t>(charsToCopy));
}

/**
 * @brief Hook for GetModuleFileNameExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetModuleFileNameExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getModuleFileNameExA")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t hModule = proc.GetFunctionArgument(1);
	uint64_t lpFilename = proc.GetFunctionArgument(2);
	uint32_t nSize = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	if (!target.process) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameExA(hProcess: 0x{:X}, hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: {}) -> Size: 0 (invalid handle)", hProcess, hModule, lpFilename, nSize));
		APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
		return;
	}

	std::string modulePath = APIHooks::Common::ResolveModulePathFromBase(*target.process, hModule);

	if (modulePath.empty() || lpFilename == 0 || nSize == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameExA(hProcess: 0x{:X}, hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: {}) -> Size: 0 (not found)", hProcess, hModule, lpFilename, nSize));
		APIHooks::Common::Fail(proc, ERROR_INVALID_HANDLE);
		return;
	}

	// Unlike GetModuleFileNameA, GetModuleFileNameExA silently truncates without setting ERROR_INSUFFICIENT_BUFFER, per MSDN
	size_t charsToCopy = std::min(modulePath.size(), static_cast<size_t>(nSize - 1));
	std::vector<uint8_t> outputBytes(charsToCopy + 1, 0);
	std::memcpy(outputBytes.data(), modulePath.data(), charsToCopy);
	proc.GetEngine()->WriteMemory(lpFilename, outputBytes);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameExA(hProcess: 0x{:X}, hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: {}) -> Size: {} (\"{}\")", hProcess, hModule, lpFilename, nSize, charsToCopy, modulePath));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(charsToCopy));
}

/**
 * @brief Hook for GetModuleFileNameW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetModuleFileNameW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getModuleFileNameW")) return;

    uint64_t hModule = proc.GetFunctionArgument(0);
    uint64_t lpFilename = proc.GetFunctionArgument(1);
    uint64_t nSize = proc.GetFunctionArgument(2);

    std::string modulePath;
    auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;

    /**
     * @brief Resolves a module base to its executable or DLL path.
     * @param base Module base address.
     * @return Module path, or an empty string if no module matches.
     */
    auto resolvePathFromBase = [&](uint64_t base) -> std::string {
        if (base == proc.processInfo.peInfo.imageBase)
            return proc.processInfo.cmdlArgs.empty() ? std::string() : proc.processInfo.cmdlArgs[0];

        for (const auto& [name, addr] : hookInfo.dllAddr) {
            if (addr != base)
                continue;

            auto it = hookInfo.hooks.find(name);
            if (it != hookInfo.hooks.end())
                return it->second.filePath;
        }

        return "";
    };

    if (hModule == 0) {
        modulePath = proc.processInfo.cmdlArgs.empty() ? std::string() : proc.processInfo.cmdlArgs[0];
    } else {
        modulePath = resolvePathFromBase(hModule);
    }

    if (modulePath.empty()) {
        proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameW(hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: 0x{:X}) -> Size: 0 (module not found)", hModule, lpFilename, nSize));
        APIHooks::Common::Fail(proc, ERROR_MOD_NOT_FOUND);
        return;
    }

    WString widePath = Utils::StringToWString(modulePath);
    size_t maxChars = static_cast<size_t>(nSize);
    size_t charsToCopy = 0;
    bool truncated = false;

    if (maxChars == 0 || lpFilename == 0) {
        proc.lastError = ERROR_INSUFFICIENT_BUFFER;
        proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameW(hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: 0x{:X}) -> Size: 0 (insufficient buffer)", hModule, lpFilename, nSize));
        proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
        return;
    }

    if (widePath.size() >= maxChars) {
        charsToCopy = maxChars - 1;
        truncated = true;
    } else {
        charsToCopy = widePath.size();
    }

    WString output = widePath.substr(0, charsToCopy);
    output.push_back(L'\0');

    std::vector<uint8_t> outputBytes(output.size() * sizeof(WChar));
    std::memcpy(outputBytes.data(), output.data(), outputBytes.size());
    proc.GetEngine()->WriteMemory(lpFilename, outputBytes);

    if (truncated)
        proc.lastError = ERROR_INSUFFICIENT_BUFFER;

    proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleFileNameW(hModule: 0x{:X}, lpFilename: 0x{:X}, nSize: 0x{:X}) -> Size: {} (\"{}\")", hModule, lpFilename, nSize, truncated ? static_cast<uint64_t>(nSize) : static_cast<uint64_t>(charsToCopy), modulePath));
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), truncated ? static_cast<uint64_t>(nSize) : static_cast<uint64_t>(charsToCopy));
}

/**
 * @brief Hook for GetModuleHandleA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetModuleHandleA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getModuleHandleA")) return;

	uint64_t ptr = proc.GetFunctionArgument(0);
	std::string moduleName = ptr != 0 ? proc.ReadNullTerminatedString(ptr) : "";

	uint64_t moduleBase = APIHooks::Common::GetModuleHandleImpl(proc, ptr, moduleName);
	if (moduleBase == 0) {
		proc.lastError = ERROR_MOD_NOT_FOUND;
	}
	proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleHandleA(lpModuleName: 0x{:X} (\"{}\")) -> Module Base: 0x{:X}", ptr, moduleName, moduleBase));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), moduleBase);
}

/**
 * @brief Hook for getModuleHandleExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetModuleHandleExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getModuleHandleExA")) return;

	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpModuleName = proc.GetFunctionArgument(1);
	uint64_t phModule = proc.GetFunctionArgument(2);

	std::string nameStr = "";
	if (!(dwFlags & 0x4) && lpModuleName != 0) {
		nameStr = proc.ReadNullTerminatedString(lpModuleName);
	}

	APIHooks::Common::GetModuleHandleExImpl(proc, dwFlags, lpModuleName, phModule, nameStr, "GetModuleHandleExA");
}

/**
 * @brief Hook for getModuleHandleExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetModuleHandleExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getModuleHandleExW")) return;

	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpModuleName = proc.GetFunctionArgument(1);
	uint64_t phModule = proc.GetFunctionArgument(2);

	std::string nameStr = "";
	if (!(dwFlags & 0x4) && lpModuleName != 0) {
		nameStr = Utils::WStringToString(proc.ReadNullTerminatedWString(lpModuleName));
	}

	APIHooks::Common::GetModuleHandleExImpl(proc, dwFlags, lpModuleName, phModule, nameStr, "GetModuleHandleExW");
}

/**
 * @brief Hook for GetModuleHandleW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetModuleHandleW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getModuleHandleW")) return;

	uint64_t ptr = proc.GetFunctionArgument(0);
	std::string moduleName = ptr != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(ptr)) : "";

	uint64_t moduleBase = APIHooks::Common::GetModuleHandleImpl(proc, ptr, moduleName);
	if (moduleBase == 0) {
		proc.lastError = ERROR_MOD_NOT_FOUND;
	}
	proc.LogProcess(LogLevel::CodeHook, std::format("GetModuleHandleW(lpModuleName: 0x{:X} (\"{}\")) -> Module Base: 0x{:X}", ptr, moduleName, moduleBase));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), moduleBase);
}

/**
 * @brief Hook for GetNumaHighestNodeNumber.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetNumaHighestNodeNumber(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getNumaHighestNodeNumber")) return;

	uint64_t HighestNodeNumber = proc.GetFunctionArgument(0);

	bool success = HighestNodeNumber != 0;

	if (success) {
		proc.GetEngine()->WriteMemory<uint32_t>(HighestNodeNumber, 0);
		proc.lastError = ERROR_SUCCESS;
	}
	else {
		proc.lastError = ERROR_NOACCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetNumaHighestNodeNumber(HighestNodeNumber: 0x{:X} (0)) -> Success: {}", HighestNodeNumber, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for GetProcAddress.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetProcAddress(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getProcAddress")) return;

    uint64_t hModule = proc.GetFunctionArgument(0);
    uint64_t lpProcName = proc.GetFunctionArgument(1);

    // Select the correct hook info based on the process mode
    auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;

    /**
     * @brief Finds the DLL name associated with a base address.
     * @param address DLL base address.
     * @return DLL name, or an empty string if no address matches.
     */
    auto GetDllName = [&proc, &hookInfo](uint64_t address) -> std::string {
        // Lookup the name on the map
        for (const auto& [name, addr] : hookInfo.dllAddr)
            if (addr == address)
                return name;

        return "";
    };

    std::string dllName = GetDllName(hModule);
    std::string funcName = proc.ReadNullTerminatedString(lpProcName);

    uint64_t procAddr = proc.GetFunctionAddress(dllName, funcName);

    if (procAddr == 0)
        proc.lastError = ERROR_PROC_NOT_FOUND;

    proc.LogProcess(LogLevel::CodeHook, std::format("GetProcAddress(hModule: 0x{:X} (\"{}\"), lpProcName: \"{}\") -> Function address: 0x{:X}", hModule, dllName, funcName, procAddr), CATEGORY_MODULE);

    proc.DispatchTelemetry(CATEGORY_MODULE, std::format("GetProcAddress \"{}\"!\"{}\"", dllName, funcName), nlohmann::json{
        {"api", "GetProcAddress"}, {"module", dllName}, {"function", funcName}, {"resolved", procAddr != 0}
    }.dump(), procAddr);

    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), procAddr);
}

/**
 * @brief Hook for GetProcessAffinityMask.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetProcessAffinityMask(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getProcessAffinityMask")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpProcessAffinityMask = proc.GetFunctionArgument(1);
	uint64_t lpSystemAffinityMask = proc.GetFunctionArgument(2);

	constexpr uint64_t kAffinityMask = 0xFF;

	if (lpProcessAffinityMask != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(lpProcessAffinityMask, kAffinityMask);
		else proc.GetEngine()->WriteMemory<uint32_t>(lpProcessAffinityMask, static_cast<uint32_t>(kAffinityMask));
	}
	if (lpSystemAffinityMask != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(lpSystemAffinityMask, kAffinityMask);
		else proc.GetEngine()->WriteMemory<uint32_t>(lpSystemAffinityMask, static_cast<uint32_t>(kAffinityMask));
	}

	proc.lastError = ERROR_SUCCESS;
	proc.LogProcess(LogLevel::CodeHook, std::format("GetProcessAffinityMask(hProcess: 0x{:X}, lpProcessAffinityMask: 0x{:X}, lpSystemAffinityMask: 0x{:X}) -> Success: 1 (Mask: 0x{:X})", hProcess, lpProcessAffinityMask, lpSystemAffinityMask, kAffinityMask));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for GetProcessGroupAffinity.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetProcessGroupAffinity(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getProcessGroupAffinity")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t GroupCount = proc.GetFunctionArgument(1);
	uint64_t GroupArray = proc.GetFunctionArgument(2);

	constexpr uint16_t kRequiredGroupCount = 1;
	uint16_t callerGroupCount = GroupCount != 0 ? proc.GetEngine()->ReadMemory<uint16_t>(GroupCount) : 0;

	bool success = false;
	if (GroupCount != 0 && callerGroupCount >= kRequiredGroupCount) {
		proc.GetEngine()->WriteMemory<uint16_t>(GroupCount, kRequiredGroupCount);
		if (GroupArray != 0) proc.GetEngine()->WriteMemory<uint16_t>(GroupArray, static_cast<uint16_t>(0));
		success = true;
		proc.lastError = ERROR_SUCCESS;
	} else {
		if (GroupCount != 0) proc.GetEngine()->WriteMemory<uint16_t>(GroupCount, kRequiredGroupCount);
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetProcessGroupAffinity(hProcess: 0x{:X}, GroupCount: 0x{:X}, GroupArray: 0x{:X}) -> Success: {}", hProcess, GroupCount, GroupArray, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Hook for GetProcessHeap.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetProcessHeap(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getProcessHeap")) return;

	uint64_t heapAddr;

	if (proc.Is64Mode())
		heapAddr = proc.processInfo.config.heap.address64;

	else
		heapAddr = static_cast<uint64_t>(proc.processInfo.config.heap.address32);

	// The heap address is our handle
	if (heapAddr == 0) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	}
	proc.LogProcess(LogLevel::CodeHook, std::format("GetProcessHeap() -> Address: 0x{:X}", heapAddr));

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), heapAddr);
}

/**
 * @brief Hook for GetStartupInfoW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetStartupInfoW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getStartupInfoW")) return;

	uint64_t lpStartupInfo = proc.GetFunctionArgument(0);

	if (proc.Is64Mode()) {
		STARTUPINFOW64 si{};
		si.cb = sizeof(STARTUPINFOW64);
		si.hStdInput = proc.processInfo.config.stdinHandle;
		si.hStdOutput = proc.processInfo.config.stdoutHandle;
		si.hStdError = proc.processInfo.config.stderrHandle;

		proc.GetEngine()->WriteMemory<STARTUPINFOW64>(lpStartupInfo, si);
	}
	else {
		STARTUPINFOW32 si{};
		si.cb = sizeof(STARTUPINFOW32);
		si.hStdInput = static_cast<uint32_t>(proc.processInfo.config.stdinHandle);
		si.hStdOutput = static_cast<uint32_t>(proc.processInfo.config.stdoutHandle);
		si.hStdError = static_cast<uint32_t>(proc.processInfo.config.stderrHandle);

		proc.GetEngine()->WriteMemory<STARTUPINFOW32>(lpStartupInfo, si);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetStartupInfoW(lpStartupInfo: 0x{:X})", lpStartupInfo));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Hook for GetStdHandle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetStdHandle(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getStdHandle")) return;

	uint32_t nStdHandle = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t handle = 0;

	if (nStdHandle == STD_INPUT_HANDLE)
		handle = proc.processInfo.config.stdinHandle;
	
	else if (nStdHandle == STD_OUTPUT_HANDLE)
		handle = proc.processInfo.config.stdoutHandle;
		
	else if (nStdHandle == STD_ERROR_HANDLE)
		handle = proc.processInfo.config.stderrHandle;

	if (handle == static_cast<uint64_t>(-1)) {

		proc.lastError = ERROR_INVALID_HANDLE;

	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetStdHandle(nStdHandle: 0x{:X}) -> Handle: 0x{:X}", nStdHandle, handle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for GetStringTypeW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetStringTypeW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getStringTypeW")) return;

	uint32_t dwInfoType = (uint32_t)proc.GetFunctionArgument(0);
	uint64_t lpSrcStr   = proc.GetFunctionArgument(1);
	int32_t  cchSrc     = (int32_t)proc.GetFunctionArgument(2);
	uint64_t lpCharType = proc.GetFunctionArgument(3);

	/**
	 * @brief Logs the result of the character type query.
	 * @param success Success value reported to the guest.
	 */
	auto logResult = [&](int success) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetStringTypeW(dwInfoType: 0x{:X}, lpSrcStr: 0x{:X}, cchSrc: {}, lpCharType: 0x{:X}) -> Success: {}", dwInfoType, lpSrcStr, cchSrc, lpCharType, success));
	};

	if (lpSrcStr == 0 || lpCharType == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (cchSrc < 0) {
		cchSrc = 0;
		try {
			bool terminated = false;
			while (static_cast<size_t>(cchSrc) < APIHooks::Common::kMaxGuestStringChars) {
				uint16_t wideChar = proc.GetEngine()->ReadMemory<uint16_t>(lpSrcStr + (static_cast<uint64_t>(cchSrc) * 2));
				cchSrc++;
				if (wideChar == 0) {
					terminated = true;
					break;
				}
			}

			if (!terminated)
				throw std::length_error("GetStringTypeW: unterminated guest source string.");
		}
		catch (const std::exception&) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			logResult(0);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}
	}

	if (cchSrc == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (static_cast<size_t>(cchSrc) > APIHooks::Common::kMaxGuestStringChars) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	try {
		std::vector<WChar> srcStr(cchSrc);
		std::vector<uint8_t> srcBytes = proc.GetEngine()->ReadMemory(lpSrcStr, cchSrc * 2);
		std::memcpy(srcStr.data(), srcBytes.data(), srcBytes.size());

		std::vector<uint16_t> charTypes(cchSrc, 0);

		BOOL result = ::GetStringTypeExW(APIHooks::Common::kEmulatedLocaleId, dwInfoType, srcStr.data(), cchSrc, charTypes.data());
		if (!result) {
			proc.lastError = ::GetLastError();
			logResult(0);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}

		std::vector<uint8_t> charTypesBytes(cchSrc * sizeof(uint16_t));
		std::memcpy(charTypesBytes.data(), charTypes.data(), charTypesBytes.size());
		proc.GetEngine()->WriteMemory(lpCharType, charTypesBytes);
	}
	catch (const std::exception&) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	logResult(1);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1); // Return TRUE (Success)
}

/**
 * @brief Hook for GetSystemDirectoryA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetSystemDirectoryA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getSystemDirectoryA")) return;

	uint64_t lpBuffer = proc.GetFunctionArgument(0);
	uint32_t uSize = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	if (lpBuffer == 0 && uSize != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	std::string windowsDir = "C:\\Windows\\system32";
	uint32_t requiredSize = static_cast<uint32_t>(windowsDir.size() + 1);

	if (uSize < requiredSize) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemDirectoryA(lpBuffer: 0x{:X} (\"{}\"), uSize: {}) -> Size: {}", lpBuffer, windowsDir, uSize, requiredSize));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), requiredSize);
		return;
	}

	std::vector<uint8_t> path(windowsDir.begin(), windowsDir.end());

	// Push the null terminator
	path.push_back(0);

	// Write the string to memory
	proc.GetEngine()->WriteMemory(lpBuffer, path);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemDirectoryA(lpBuffer: 0x{:X} (\"{}\"), uSize: {}) -> Size: {}", lpBuffer, windowsDir, uSize, windowsDir.size()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), windowsDir.size());
}

/**
 * @brief Hook for GetSystemDirectoryW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetSystemDirectoryW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getSystemDirectoryW")) return;

	uint64_t lpBuffer = proc.GetFunctionArgument(0);
	uint32_t uSize = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	if (lpBuffer == 0 && uSize != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	WString windowsDir = WTEXT("C:\\Windows\\system32");
	uint32_t requiredSize = static_cast<uint32_t>(windowsDir.size() + 1);

	if (uSize < requiredSize) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemDirectoryW(lpBuffer: 0x{:X} (\"{}\"), uSize: {}) -> Size: {}", lpBuffer, Utils::WStringToString(windowsDir), uSize, requiredSize));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), requiredSize);
		return;
	}

	std::vector<uint16_t> path(windowsDir.begin(), windowsDir.end());

	// Push the null terminator
	path.push_back(0);

	// Convert to a vector of uint8_t for writing to memory
	std::vector<uint8_t> bytePath(path.size() * 2);

	for (size_t i = 0; i < path.size(); ++i) {
		bytePath[i * 2] = static_cast<uint8_t>(path[i] & 0xFF);
		bytePath[i * 2 + 1] = static_cast<uint8_t>((path[i] >> 8) & 0xFF);
	}

	// Write the string to memory
	proc.GetEngine()->WriteMemory(lpBuffer, bytePath);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemDirectoryW(lpBuffer: 0x{:X} (\"{}\"), uSize: {}) -> Size: {}", lpBuffer, Utils::WStringToString(windowsDir), uSize, windowsDir.size()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), windowsDir.size());
}

/**
 * @brief Hook for GetSystemInfo.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetSystemInfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getSystemInfo")) return;

	uint64_t lpSystemInfo = proc.GetFunctionArgument(0);

	if (lpSystemInfo != 0) {
		if (proc.Is64Mode()) {
			SYSTEM_INFO64 info{};
			info.dwOemId = 9u; // wProcessorArchitecture = PROCESSOR_ARCHITECTURE_AMD64 (9), wReserved = 0
			info.dwPageSize = 0x1000;
			info.lpMinimumApplicationAddress = 0x10000;
			info.lpMaximumApplicationAddress = 0x7FFFFFFEFFFFull;
			info.dwActiveProcessorMask = 0xFF;
			info.dwNumberOfProcessors = 8;
			info.dwProcessorType = 8664; // PROCESSOR_AMD_X8664
			info.dwAllocationGranularity = 0x10000;
			info.wProcessorLevel = 6;
			info.wProcessorRevision = 0x0100;
			proc.GetEngine()->WriteMemory(lpSystemInfo, info);
		} else {
			SYSTEM_INFO32 info{};
			info.dwOemId = 0u; // wProcessorArchitecture = PROCESSOR_ARCHITECTURE_INTEL (0), wReserved = 0
			info.dwPageSize = 0x1000;
			info.lpMinimumApplicationAddress = 0x10000;
			info.lpMaximumApplicationAddress = 0x7FFEFFFF;
			info.dwActiveProcessorMask = 0xFF;
			info.dwNumberOfProcessors = 8;
			info.dwProcessorType = 586; // PROCESSOR_INTEL_PENTIUM
			info.dwAllocationGranularity = 0x10000;
			info.wProcessorLevel = 6;
			info.wProcessorRevision = 0x0100;
			proc.GetEngine()->WriteMemory(lpSystemInfo, info);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemInfo(lpSystemInfo: 0x{:X})", lpSystemInfo));
}

/**
 * @brief Hook for GetSystemTimeAsFileTime.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetSystemTimeAsFileTime(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getSystemTimeAsFileTime")) return;

	uint64_t ptr = proc.GetFunctionArgument(0);

	// Get current time from host system clock
	auto now = std::chrono::system_clock::now();

	// Convert to duration since Unix Epoch
	auto duration = now.time_since_epoch();

	// Convert duration to 100-nanosecond intervals (Windows ticks)
	auto nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(duration).count();
	uint64_t windowsTicks = (nanoseconds / 100) + 116444736000000000ULL;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetSystemTimeAsFileTime(lpSystemTimeAsFileTime: 0x{:X}) -> ticks: {}", ptr, windowsTicks));

	proc.GetEngine()->WriteMemory(ptr, windowsTicks);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Hook for GetTempPath2W.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetTempPath2W(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getTempPath2W")) return;

	uint32_t uSize = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuffer = proc.GetFunctionArgument(1);

	if (lpBuffer == 0 && uSize != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	WString windowsDir = WTEXT("C:\\Windows\\Temp");

	if (uSize < 15)
		windowsDir = windowsDir.substr(0, static_cast<size_t>(uSize - 1));

	std::vector<uint16_t> path(windowsDir.begin(), windowsDir.end());
	path.push_back(0);

	std::vector<uint8_t> bytePath(path.size() * 2);
	for (size_t i = 0; i < path.size(); ++i) {
		bytePath[i * 2] = static_cast<uint8_t>(path[i] & 0xFF);
		bytePath[i * 2 + 1] = static_cast<uint8_t>((path[i] >> 8) & 0xFF);
	}

	proc.GetEngine()->WriteMemory(lpBuffer, bytePath);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetTempPath2W(BufferLength: {}, Buffer: 0x{:X} (L\"{}\")) -> Size: {}", uSize, lpBuffer, Utils::WStringToString(windowsDir), windowsDir.size()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), windowsDir.size());
}

/**
 * @brief Hook for GetTempFileNameA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetTempFileNameA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getTempFileNameA")) return;

	uint64_t lpPathName = proc.GetFunctionArgument(0);
	uint64_t lpPrefixString = proc.GetFunctionArgument(1);
	uint32_t uUnique = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpTempFileName = proc.GetFunctionArgument(3);

	std::string pathName = lpPathName != 0 ? proc.ReadNullTerminatedString(lpPathName) : "";
	std::string prefix = lpPrefixString != 0 ? proc.ReadNullTerminatedString(lpPrefixString) : "";
	if (prefix.size() > 3) prefix.resize(3); // MSDN: only the first three characters of lpPrefixString are used

	uint32_t result = 0;

	if (pathName.empty() || lpTempFileName == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
	} else {
		if (uUnique == 0) {
			// MSDN: a caller-supplied uUnique of 0 asks GetTempFileNameA to invent one from the
			// system time and also create the (empty) file
			auto duration = std::chrono::system_clock::now().time_since_epoch();
			uint64_t ticks = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(duration).count() / 100) + 116444736000000000ULL;
			uUnique = static_cast<uint32_t>(ticks & 0xFFFFu);
			if (uUnique == 0) uUnique = 1;
		}

		std::string fileName = std::format("{}{:04X}.tmp", prefix, uUnique & 0xFFFFu);
		std::string fullPath = pathName;
		if (!fullPath.empty() && fullPath.back() != '\\') fullPath += '\\';
		fullPath += fileName;

		VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
		std::string realPath = vfs.GetRealPath(fullPath);
		vfs.OpenMemoryFile(realPath, true);
		vfs.CloseMemoryFile(realPath);

		std::vector<uint8_t> bytes(fullPath.begin(), fullPath.end());
		bytes.push_back(0);
		proc.GetEngine()->WriteMemory(lpTempFileName, bytes);

		result = uUnique;
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetTempFileNameA(lpPathName: 0x{:X} (\"{}\"), lpPrefixString: 0x{:X} (\"{}\"), uUnique: {}, lpTempFileName: 0x{:X}) -> Unique: {}", lpPathName, pathName, lpPrefixString, prefix, uUnique, lpTempFileName, result), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Hook for GetTempPathA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetTempPathA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getTempPathA")) return;

	uint32_t uSize = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuffer = proc.GetFunctionArgument(1);

	if (lpBuffer == 0 && uSize != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	std::string windowsDir = "C:\\Windows\\Temp";

	if (uSize < 15)
		windowsDir = windowsDir.substr(0, static_cast<size_t>(uSize - 1));

	std::vector<uint8_t> path(windowsDir.begin(), windowsDir.end());
	path.push_back(0);

	proc.GetEngine()->WriteMemory(lpBuffer, path);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetTempPathA(nBufferLength: {}, lpBuffer: 0x{:X} (\"{}\")) -> Size: {}", uSize, lpBuffer, windowsDir, windowsDir.size()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), windowsDir.size());
}

/**
 * @brief Hook for GetTempPathW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetTempPathW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getTempPathW")) return;

	uint32_t uSize = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuffer = proc.GetFunctionArgument(1);

	if (lpBuffer == 0 && uSize != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	WString windowsDir = WTEXT("C:\\Windows\\Temp");

	if (uSize < 15)
		windowsDir = windowsDir.substr(0, static_cast<size_t>(uSize - 1));

	std::vector<uint16_t> path(windowsDir.begin(), windowsDir.end());
	path.push_back(0);

	std::vector<uint8_t> bytePath(path.size() * 2);
	for (size_t i = 0; i < path.size(); ++i) {
		bytePath[i * 2] = static_cast<uint8_t>(path[i] & 0xFF);
		bytePath[i * 2 + 1] = static_cast<uint8_t>((path[i] >> 8) & 0xFF);
	}

	proc.GetEngine()->WriteMemory(lpBuffer, bytePath);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetTempPathW(nBufferLength: {}, lpBuffer: 0x{:X} (L\"{}\")) -> Size: {}", uSize, lpBuffer, Utils::WStringToString(windowsDir), windowsDir.size()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), windowsDir.size());
}

/**
 * @brief Hook for GetThreadContext.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetThreadContext(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getThreadContext")) return;

	uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpContext = proc.GetFunctionArgument(1);

	bool isCurrentThread = (static_cast<int32_t>(hThread) == -2);
	WindowsThread* target = nullptr;

	if (!isCurrentThread) {
		if (Handle* h = proc.windowsSystem->GetHandle(hThread); h && h->type == Handle::Type::Thread && h->payload) {
			target = reinterpret_cast<WindowsThread*>(h->payload);
			isCurrentThread = (target->tid == proc.GetCurrentThreadId());
		}
	}

	bool success = isCurrentThread || target != nullptr;

	if (success && lpContext != 0) {
		WindowsThread* activeThread = proc.GetThread(proc.GetCurrentThreadId());

		if (!isCurrentThread) {
			activeThread->SaveContext();
			target->RestoreContext();
		}

		if (proc.Is64Mode())
			proc.GetEngine()->WriteMemory(lpContext, proc.GetCONTEXT());
		else
			proc.GetEngine()->WriteMemory(lpContext, proc.GetCONTEXT32());

		if (!isCurrentThread)
			activeThread->RestoreContext();
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetThreadContext(hThread: 0x{:X}, lpContext: 0x{:X}) -> Success: {}", hThread, lpContext, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for GetThreadPriority.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetThreadPriority(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getThreadPriority")) return;

	uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	WindowsThread* target = APIHooks::Common::ResolveThreadHandle(proc, hThread);

	// MSDN (GetThreadPriority): on failure returns THREAD_PRIORITY_ERROR_RETURN and sets a last
	// error; on success returns the priority level last set, and does NOT touch the last error
	int32_t priority = THREAD_PRIORITY_ERROR_RETURN;

	if (target != nullptr) priority = target->priority;
	else                   proc.lastError = ERROR_INVALID_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetThreadPriority(hThread: 0x{:X}) -> Priority: {}", hThread, priority));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<uint32_t>(priority)));
}

/**
 * @namespace
 * @brief Contains drive root normalization helpers.
 */
namespace {

	/**
	 * @brief Normalizes a guest-supplied drive root path to the exact "C:\" shape DiskInfo::mountPoint is always stored in (see DiskInfo::Preset_OnlyC/Preset_CAndD), so GetVolumeInformationA/W match "C:", "C:\", and the "\\?\C:\" extended-length form identically instead of only the one exact string a caller happened to pass.
	 * @param path The guest's lpRootPathName, already narrowed to a plain std::string.
	 * @return The normalized "<Letter>:\" form.
	 */
	std::string NormalizeDriveRootPath(std::string path) {
		constexpr std::string_view kExtendedPrefix = "\\\\?\\";
		if (path.size() >= kExtendedPrefix.size() && path.compare(0, kExtendedPrefix.size(), kExtendedPrefix) == 0)
			path.erase(0, kExtendedPrefix.size());
		if (!path.empty())
			path[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(path[0])));
		if (path.empty() || path.back() != '\\')
			path += '\\';
		return path;
	}
}

/**
 * @brief Hook for GetUserDefaultLocaleName.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetUserDefaultLocaleName(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getUserDefaultLocaleName")) return;

	uint64_t lpLocaleName = proc.GetFunctionArgument(0);
	int32_t cchLocaleName = static_cast<int32_t>(proc.GetFunctionArgument(1));

	WString locale = WTEXT("en-US");
	uint32_t neededWithNull = static_cast<uint32_t>(locale.size()) + 1;
	int32_t result;

	if (cchLocaleName <= 0 || static_cast<uint32_t>(cchLocaleName) < neededWithNull) {
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
		result = 0;
	} else {
		std::vector<uint8_t> bytes(neededWithNull * sizeof(WChar));
		std::memcpy(bytes.data(), locale.data(), locale.size() * sizeof(WChar));
		std::memset(bytes.data() + locale.size() * sizeof(WChar), 0, sizeof(WChar));
		proc.GetEngine()->WriteMemory(lpLocaleName, bytes);
		result = static_cast<int32_t>(neededWithNull);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetUserDefaultLocaleName(lpLocaleName: 0x{:X}, cchLocaleName: {}) -> Size: {}", lpLocaleName, cchLocaleName, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(result));
}

/**
 * @brief Hook for GetLocaleInfoEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetLocaleInfoEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getLocaleInfoEx")) return;

	uint64_t lpLocaleName = proc.GetFunctionArgument(0);
	uint32_t lcType = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpLCData = proc.GetFunctionArgument(2);
	int32_t cchData = static_cast<int32_t>(proc.GetFunctionArgument(3));

	std::string localeName = lpLocaleName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpLocaleName)) : "";

	WString data = WTEXT("en-US");
	uint32_t neededWithNull = static_cast<uint32_t>(data.size()) + 1;
	int32_t result;

	if (cchData == 0) {
		// Pure size query — answer with the string-shaped default's size. A caller that goes on
		// to allocate exactly this much and call again is handled by the branch below either way
		result = static_cast<int32_t>(neededWithNull);
	} else if (cchData < 0) {
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
		result = 0;
	} else if (static_cast<uint32_t>(cchData) < neededWithNull) {
		uint32_t chars = static_cast<uint32_t>(cchData) - 1;
		std::vector<uint8_t> bytes(static_cast<uint32_t>(cchData) * sizeof(WChar));
		std::memcpy(bytes.data(), data.data(), chars * sizeof(WChar));
		std::memset(bytes.data() + chars * sizeof(WChar), 0, sizeof(WChar));
		proc.GetEngine()->WriteMemory(lpLCData, bytes);
		result = cchData;
	} else {
		std::vector<uint8_t> bytes(neededWithNull * sizeof(WChar));
		std::memcpy(bytes.data(), data.data(), data.size() * sizeof(WChar));
		std::memset(bytes.data() + data.size() * sizeof(WChar), 0, sizeof(WChar));
		proc.GetEngine()->WriteMemory(lpLCData, bytes);
		result = static_cast<int32_t>(neededWithNull);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetLocaleInfoEx(lpLocaleName: \"{}\", LCType: 0x{:X}, lpLCData: 0x{:X}, cchData: {}) -> Size: {}", localeName, lcType, lpLCData, cchData, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(result));
}

/**
 * @brief Hook for GetVolumeInformationA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetVolumeInformationA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getVolumeInformationA")) return;

	uint64_t lpRootPathName = proc.GetFunctionArgument(0);
	uint64_t lpVolumeNameBuffer = proc.GetFunctionArgument(1);
	uint32_t nVolumeNameSize = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	uint64_t lpVolumeSerialNumber = proc.GetFunctionArgument(3);
	uint64_t lpMaximumComponentLength = proc.GetFunctionArgument(4);
	uint64_t lpFileSystemFlags = proc.GetFunctionArgument(5);

	uint64_t lpFileSystemNameBuffer = proc.GetFunctionArgument(6);
	uint32_t nFileSystemNameSize = static_cast<uint32_t>(proc.GetFunctionArgument(7));

	std::string rootName = lpRootPathName != 0 ? proc.ReadNullTerminatedString(lpRootPathName) : "C:\\";
	std::string normalizedRoot = NormalizeDriveRootPath(rootName);
	std::string driveName = "", fsName = "";
	uint32_t volumeSerial = 0, maxComponentLength = 0, fileSystemFlags = 0;

	DiskInfo drive;
	bool matched = false;

	// Get the drive
	for (const auto& disk : proc.windowsSystem->systemInfo.disks) {
		if (disk.mountPoint == normalizedRoot) {
			drive = disk;
			matched = true;
			break;
		}
	}

	auto logResult = [&](bool success) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetVolumeInformationA(lpRootPathName: 0x{:X} (\"{}\"), lpVolumeNameBuffer: 0x{:X} (\"{}\"), nVolumeNameSize: {}, lpVolumeSerialNumber: 0x{:X} (0x{:X}), lpMaximumComponentLength: 0x{:X} ({}), lpFileSystemFlags: 0x{:X} (0x{:X}), lpFileSystemNameBuffer: 0x{:X} (\"{}\"), nFileSystemNameSize: {}) -> Success: {}", lpRootPathName, rootName, lpVolumeNameBuffer, driveName, nVolumeNameSize, lpVolumeSerialNumber, volumeSerial, lpMaximumComponentLength, maxComponentLength, lpFileSystemFlags, fileSystemFlags, lpFileSystemNameBuffer, fsName, nFileSystemNameSize, success ? 1 : 0));
	};

	if (!matched) {
		logResult(false);
		APIHooks::Common::Fail(proc, ERROR_PATH_NOT_FOUND);
		return;
	}

	if (lpVolumeNameBuffer != 0) {
		if (nVolumeNameSize > MAX_PATH + 1)
			nVolumeNameSize = MAX_PATH + 1;

		driveName = drive.volumeName;

		// nVolumeNameSize includes room for the terminating null (MSDN), so nVolumeNameSize ==
		// driveName.length() is one byte too small for driveName + '\0' — must reject that case too
		if (nVolumeNameSize <= driveName.length()) {
			logResult(false);
			APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
			return;
		}

		std::vector<uint8_t> driveNameBytes(driveName.begin(), driveName.end());

		// Push the null terminator
		driveNameBytes.push_back(0);

		// Write the string to memory
		proc.GetEngine()->WriteMemory(lpVolumeNameBuffer, driveNameBytes);
	}

	if (lpVolumeSerialNumber != 0) {
		volumeSerial = drive.volumeSerial;
		proc.GetEngine()->WriteMemory<uint32_t>(lpVolumeSerialNumber, volumeSerial);
	}

	if (lpMaximumComponentLength != 0) {
		maxComponentLength = drive.maxComponentLength;
		proc.GetEngine()->WriteMemory<uint32_t>(lpMaximumComponentLength, maxComponentLength);
	}

	if (lpFileSystemFlags != 0) {
		fileSystemFlags = drive.fsFlags;

		proc.GetEngine()->WriteMemory<uint32_t>(lpFileSystemFlags, fileSystemFlags);
	}

	if (lpFileSystemNameBuffer != 0) {
		if (nFileSystemNameSize > MAX_PATH + 1)
			nFileSystemNameSize = MAX_PATH + 1;

		fsName = drive.fileSystem;

		if (nFileSystemNameSize <= fsName.length()) {
			logResult(false);
			APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
			return;
		}

		std::vector<uint8_t> fsNameBytes(fsName.begin(), fsName.end());

		// Push the null terminator
		fsNameBytes.push_back(0);

		// Write the string to memory
		proc.GetEngine()->WriteMemory(lpFileSystemNameBuffer, fsNameBytes);
	}

	logResult(true);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Hook for GetVolumeInformationW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetVolumeInformationW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getVolumeInformationW")) return;

	uint64_t lpRootPathName = proc.GetFunctionArgument(0);
	uint64_t lpVolumeNameBuffer = proc.GetFunctionArgument(1);
	uint32_t nVolumeNameSize = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	uint64_t lpVolumeSerialNumber = proc.GetFunctionArgument(3);
	uint64_t lpMaximumComponentLength = proc.GetFunctionArgument(4);
	uint64_t lpFileSystemFlags = proc.GetFunctionArgument(5);

	uint64_t lpFileSystemNameBuffer = proc.GetFunctionArgument(6);
	uint32_t nFileSystemNameSize = static_cast<uint32_t>(proc.GetFunctionArgument(7));

	WString rootName = lpRootPathName != 0 ? proc.ReadNullTerminatedWString(lpRootPathName) : WTEXT("C:\\");
	std::string normalizedRoot = NormalizeDriveRootPath(Utils::WStringToString(rootName));
	WString driveName = WTEXT(""), fsName = WTEXT("");
	uint32_t volumeSerial = 0, maxComponentLength = 0, fileSystemFlags = 0;

	DiskInfo drive;
	bool matched = false;

	// Get the drive
	for (const auto& disk : proc.windowsSystem->systemInfo.disks) {
		if (disk.mountPoint == normalizedRoot) {
			drive = disk;
			matched = true;
			break;
		}
	}

	auto logResult = [&](bool success) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetVolumeInformationW(lpRootPathName: 0x{:X} (\"{}\"), lpVolumeNameBuffer: 0x{:X} (\"{}\"), nVolumeNameSize: {}, lpVolumeSerialNumber: 0x{:X} (0x{:X}), lpMaximumComponentLength: 0x{:X} ({}), lpFileSystemFlags: 0x{:X} (0x{:X}), lpFileSystemNameBuffer: 0x{:X} (\"{}\"), nFileSystemNameSize: {}) -> Success: {}", lpRootPathName, Utils::WStringToString(rootName), lpVolumeNameBuffer, Utils::WStringToString(driveName), nVolumeNameSize, lpVolumeSerialNumber, volumeSerial, lpMaximumComponentLength, maxComponentLength, lpFileSystemFlags, fileSystemFlags, lpFileSystemNameBuffer, Utils::WStringToString(fsName), nFileSystemNameSize, success ? 1 : 0));
	};

	if (!matched) {
		logResult(false);
		APIHooks::Common::Fail(proc, ERROR_PATH_NOT_FOUND);
		return;
	}

	if (lpVolumeNameBuffer != 0) {
		if (nVolumeNameSize > MAX_PATH + 1)
			nVolumeNameSize = MAX_PATH + 1;

		driveName = Utils::StringToWString(drive.volumeName);

		// nVolumeNameSize includes room for the terminating null (MSDN) — see the A-hook's identical comment
		if (nVolumeNameSize <= driveName.length()) {
			logResult(false);
			APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
			return;
		}

		std::vector<uint16_t> path(driveName.begin(), driveName.end());

		// Push the null terminator
		path.push_back(0);

		// Convert to a vector of uint8_t for writing to memory
		std::vector<uint8_t> byteDriveName(path.size() * 2);

		for (size_t i = 0; i < path.size(); ++i) {
			byteDriveName[i * 2] = static_cast<uint8_t>(path[i] & 0xFF);
			byteDriveName[i * 2 + 1] = static_cast<uint8_t>((path[i] >> 8) & 0xFF);
		}

		// Write the string to memory
		proc.GetEngine()->WriteMemory(lpVolumeNameBuffer, byteDriveName);
	}

	if (lpVolumeSerialNumber != 0) {
		volumeSerial = drive.volumeSerial;
		proc.GetEngine()->WriteMemory<uint32_t>(lpVolumeSerialNumber, volumeSerial);
	}

	if (lpMaximumComponentLength != 0) {
		maxComponentLength = drive.maxComponentLength;
		proc.GetEngine()->WriteMemory<uint32_t>(lpMaximumComponentLength, maxComponentLength);
	}

	if (lpFileSystemFlags != 0) {
		fileSystemFlags = drive.fsFlags;

		proc.GetEngine()->WriteMemory<uint32_t>(lpFileSystemFlags, fileSystemFlags);
	}

	if (lpFileSystemNameBuffer != 0) {
		if (nFileSystemNameSize > MAX_PATH + 1)
			nFileSystemNameSize = MAX_PATH + 1;

		fsName = Utils::StringToWString(drive.fileSystem);

		if (nFileSystemNameSize <= fsName.length()) {
			logResult(false);
			APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
			return;
		}

		std::vector<uint16_t> path(fsName.begin(), fsName.end());

		// Push the null terminator
		path.push_back(0);

		// Convert to a vector of uint8_t for writing to memory
		std::vector<uint8_t> byteFsName(path.size() * 2);

		for (size_t i = 0; i < path.size(); ++i) {
			byteFsName[i * 2] = static_cast<uint8_t>(path[i] & 0xFF);
			byteFsName[i * 2 + 1] = static_cast<uint8_t>((path[i] >> 8) & 0xFF);
		}

		// Write the string to memory
		proc.GetEngine()->WriteMemory(lpFileSystemNameBuffer, byteFsName);
	}

	logResult(true);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Hook for GetWindowsDirectoryA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetWindowsDirectoryA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getWindowsDirectoryA")) return;

	uint64_t lpBuffer = proc.GetFunctionArgument(0);
	uint32_t uSize = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	if (lpBuffer == 0 && uSize != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	std::string windowsDir = "C:\\Windows";
	uint32_t requiredSize = static_cast<uint32_t>(windowsDir.size() + 1);

	if (uSize < requiredSize) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetWindowsDirectoryA(lpBuffer: 0x{:X} (\"{}\"), uSize: {}) -> Size: {}", lpBuffer, windowsDir, uSize, requiredSize));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), requiredSize);
		return;
	}

	std::vector<uint8_t> path(windowsDir.begin(), windowsDir.end());
	path.push_back(0);

	proc.GetEngine()->WriteMemory(lpBuffer, path);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetWindowsDirectoryA(lpBuffer: 0x{:X} (\"{}\"), uSize: {}) -> Size: {}", lpBuffer, windowsDir, uSize, windowsDir.size()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), windowsDir.size());
}

/**
 * @brief Hook for GetWindowsDirectoryW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetWindowsDirectoryW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getWindowsDirectoryW")) return;

	uint64_t lpBuffer = proc.GetFunctionArgument(0);
	uint32_t uSize = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	if (lpBuffer == 0 && uSize != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	WString windowsDir = WTEXT("C:\\Windows");
	uint32_t requiredSize = static_cast<uint32_t>(windowsDir.size() + 1);

	if (uSize < requiredSize) {
		proc.LogProcess(LogLevel::CodeHook, std::format("GetWindowsDirectoryW(lpBuffer: 0x{:X} (\"{}\"), uSize: {}) -> Size: {}", lpBuffer, Utils::WStringToString(windowsDir), uSize, requiredSize));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), requiredSize);
		return;
	}

	std::vector<uint16_t> path(windowsDir.begin(), windowsDir.end());
	path.push_back(0);

	std::vector<uint8_t> bytePath(path.size() * 2);
	for (size_t i = 0; i < path.size(); ++i) {
		bytePath[i * 2] = static_cast<uint8_t>(path[i] & 0xFF);
		bytePath[i * 2 + 1] = static_cast<uint8_t>((path[i] >> 8) & 0xFF);
	}

	proc.GetEngine()->WriteMemory(lpBuffer, bytePath);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetWindowsDirectoryW(lpBuffer: 0x{:X} (\"{}\"), uSize: {}) -> Size: {}", lpBuffer, Utils::WStringToString(windowsDir), uSize, windowsDir.size()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), windowsDir.size());
}

/**
 * @brief Hook for GlobalMemoryStatusEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GlobalMemoryStatusEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_globalMemoryStatusEx")) return;

	uint64_t lpBuffer = proc.GetFunctionArgument(0);

	// MSDN (GlobalMemoryStatusEx): the caller must set dwLength to sizeof(MEMORYSTATUSEX) before
	// calling; a wrong value fails the call with ERROR_INVALID_PARAMETER. Returns FALSE on error
	if (lpBuffer == 0) {
		proc.lastError = ERROR_NOACCESS;
		proc.LogProcess(LogLevel::CodeHook, std::format("GlobalMemoryStatusEx(lpBuffer: 0x{:X}) -> Success: 0", lpBuffer), CATEGORY_MEMORY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	uint32_t dwLength = proc.GetEngine()->ReadMemory<uint32_t>(lpBuffer);

	if (dwLength != sizeof(MEMORYSTATUSEX)) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("GlobalMemoryStatusEx(lpBuffer: 0x{:X} (dwLength: {})) -> Success: 0", lpBuffer, dwLength), CATEGORY_MEMORY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	uint64_t totalPhys = proc.windowsSystem->systemInfo.totalPhysicalMemoryBytes;

	uint64_t availPhys = totalPhys - (totalPhys / 4);

	uint64_t totalPageFile = totalPhys * 2;
	uint64_t availPageFile = totalPageFile - (totalPhys / 4);

	uint64_t totalVirtual = proc.Is64Mode() ? (128ull * 1024 * 1024 * 1024 * 1024) / 16 : (2ull * 1024 * 1024 * 1024);

	MEMORYSTATUSEX status{};
	status.dwLength = static_cast<uint32_t>(sizeof(MEMORYSTATUSEX));
	status.dwMemoryLoad = static_cast<uint32_t>(100 - (availPhys * 100 / totalPhys));
	status.ullTotalPhys = totalPhys;
	status.ullAvailPhys = availPhys;
	status.ullTotalPageFile = totalPageFile;
	status.ullAvailPageFile = availPageFile;
	status.ullTotalVirtual = totalVirtual;
	status.ullAvailVirtual = totalVirtual - (totalVirtual / 64);
	status.ullAvailExtendedVirtual = 0;

	proc.GetEngine()->WriteMemory(lpBuffer, status);
	proc.lastError = ERROR_SUCCESS;

	proc.LogProcess(LogLevel::CodeHook, std::format("GlobalMemoryStatusEx(lpBuffer: 0x{:X} (dwMemoryLoad: {}, ullTotalPhys: 0x{:X}, ullAvailPhys: 0x{:X}, ullTotalVirtual: 0x{:X})) -> Success: 1", lpBuffer, status.dwMemoryLoad, status.ullTotalPhys, status.ullAvailPhys, status.ullTotalVirtual), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Hook for HeapAlloc.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::HeapAlloc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_heapAlloc")) return;

	uint64_t hHeap = static_cast<uint64_t>(proc.GetFunctionArgument(0));
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t dwBytes = static_cast<uint64_t>(proc.GetFunctionArgument(2));

	uint64_t resultAddr = 0;

	if (dwBytes > APIHooks::Common::kMaxGuestAllocationBytes) {
		proc.LogProcess(LogLevel::CodeHook, std::format("HeapAlloc(hHeap: 0x{:X}, dwFlags: 0x{:X}, dwBytes: 0x{:X}) -> Address: 0x0", hHeap, dwFlags, dwBytes));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	try {
		if (proc.Is64Mode())
			resultAddr = proc.heapManager64->Allocate(hHeap, dwBytes);
		else
			resultAddr = proc.heapManager32->Allocate(hHeap, dwBytes);

		if (resultAddr != 0 && (dwFlags & HEAP_ZERO_MEMORY)) {
			std::vector<uint8_t> zeroBytes(dwBytes, 0);
			proc.GetEngine()->WriteMemory(resultAddr, zeroBytes);
		}
	}
	catch (const std::exception&) {
		// A refused mapping (UnicornEngineException) or a failed allocation returns NULL rather than
		// propagating out of the hook
		resultAddr = 0;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("HeapAlloc(hHeap: 0x{:X}, dwFlags: 0x{:X}, dwBytes: 0x{:X}) -> Address: 0x{:X}", hHeap, dwFlags, dwBytes, resultAddr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), resultAddr);
}

/**
 * @brief Hook for HeapCreate.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::HeapCreate(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_heapCreate")) return;

	uint32_t flOptions = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t dwInitialSize = proc.GetFunctionArgument(1);
	uint64_t dwMaximumSize = proc.GetFunctionArgument(2);

	constexpr uint64_t kGrowableHeapReserveBytes = 64ull * 1024 * 1024;

	uint64_t reserveSize;
	if (dwMaximumSize != 0)
		reserveSize = Utils::AlignUp(dwMaximumSize, 4096);
	else
		reserveSize = std::max<uint64_t>(kGrowableHeapReserveBytes, Utils::AlignUp(dwInitialSize, 4096));

	uint64_t heapHandle = 0;

	if (dwMaximumSize != 0 && dwInitialSize > dwMaximumSize) {
		// A fixed-size heap whose initial commit exceeds its own maximum is a contradiction real
		// Windows rejects outright
		proc.lastError = ERROR_INVALID_PARAMETER;
	}
	else if (reserveSize > APIHooks::Common::kMaxGuestAllocationBytes) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	}
	else {
		try {
			auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;
			heapHandle = heapManager->CreateHeap(reserveSize);
		}
		catch (const std::exception&) {
			heapHandle = 0;
		}

		if (heapHandle == 0)
			proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
		else
			proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("HeapCreate(flOptions: 0x{:X}, dwInitialSize: 0x{:X}, dwMaximumSize: 0x{:X}) -> Handle: 0x{:X}", flOptions, dwInitialSize, dwMaximumSize, heapHandle), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("HeapCreate -> 0x{:X}", heapHandle), nlohmann::json{
		{"api", "HeapCreate"}, {"flOptions", flOptions}, {"handle", heapHandle}, {"reserveSize", reserveSize}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), heapHandle);
}

/**
 * @brief Hook for HeapDestroy.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::HeapDestroy(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_heapDestroy")) return;

	uint64_t hHeap = proc.GetFunctionArgument(0);
	const uint64_t processHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;

	// The process heap cannot be destroyed
	const bool success = hHeap != processHeap && heapManager->DestroyHeap(hHeap);
	if (!success)
		proc.lastError = ERROR_INVALID_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("HeapDestroy(hHeap: 0x{:X}) -> Success: {}", hHeap, success ? 1 : 0), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(success ? 1 : 0));
}

/**
 * @brief Hook for HeapFree.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::HeapFree(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_heapFree")) return;

	uint64_t hHeap = proc.GetFunctionArgument(0);
	uint64_t dwFlags = proc.GetFunctionArgument(1);
	uint64_t lpMem = proc.GetFunctionArgument(2);

	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;
	bool success = heapManager->Free(hHeap, lpMem);

	proc.LogProcess(LogLevel::CodeHook, std::format("HeapFree(hHeap: 0x{:X}, dwFlags: {}, lpMem: 0x{:X}) -> Success: {}", hHeap, dwFlags, lpMem, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for HeapSetInformation.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::HeapSetInformation(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_heapSetInformation")) return;

	uint64_t hHeap = proc.GetFunctionArgument(0);
	uint32_t infoClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t information = proc.GetFunctionArgument(2);
	uint64_t length = proc.GetFunctionArgument(3);
	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;

	uint32_t error = ERROR_SUCCESS;
	if (hHeap != 0 && !heapManager->IsHeap(hHeap)) {
		error = ERROR_INVALID_HANDLE;
	}
	else if (infoClass == 0) { // HeapCompatibilityInformation: standard (0) or low-fragmentation (2)
		uint32_t mode = 0;
		bool valid = hHeap != 0 && information != 0 && length >= sizeof(mode);
		if (valid) {
			mode = proc.GetEngine()->ReadMemory<uint32_t>(information);
			valid = mode == 0 || mode == 2;
		}
		if (!valid)
			error = ERROR_INVALID_PARAMETER;
	}
	else if (infoClass == 1) { // HeapEnableTerminationOnCorruption takes no data
		if (information != 0 || length != 0)
			error = ERROR_INVALID_PARAMETER;
	}
	else if (infoClass != 3) { // HeapOptimizeResources
		error = ERROR_INVALID_PARAMETER;
	}

	if (error != ERROR_SUCCESS)
		proc.lastError = error;

	proc.LogProcess(LogLevel::CodeHook, std::format("HeapSetInformation(HeapHandle: 0x{:X}, HeapInformationClass: {}, HeapInformation: 0x{:X}, HeapInformationLength: {}) -> Success: {}", hHeap, infoClass, information, length, error == ERROR_SUCCESS ? 1 : 0), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(error == ERROR_SUCCESS ? 1 : 0));
}

/**
 * @brief Hook for HeapValidate.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::HeapValidate(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_heapValidate")) return;

	uint64_t hHeap = proc.GetFunctionArgument(0);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpMem = proc.GetFunctionArgument(2);

	proc.LogProcess(LogLevel::CodeHook, std::format("HeapValidate(hHeap: 0x{:X}, dwFlags: 0x{:X}, lpMem: 0x{:X}) -> Success: 1", hHeap, dwFlags, lpMem));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for InitializeCriticalSectionEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::InitializeCriticalSectionEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_initializeCriticalSectionEx")) return;

	uint64_t lpCriticalSection = proc.GetFunctionArgument(0);
	uint32_t dwSpinCount = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t Flags = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	dwSpinCount &= 0x00FFFFFF;
	try {
		if (!lpCriticalSection) throw std::invalid_argument("null critical section");
		if (proc.Is64Mode()) {
			CRITICAL_SECTION64 cs{.DebugInfo = UINT64_MAX, .LockCount = -1, .RecursionCount = 0,
				.OwningThread = 0, .LockSemaphore = 0, .SpinCount = dwSpinCount};
			proc.GetEngine()->WriteMemory<CRITICAL_SECTION64>(lpCriticalSection, cs);
		} else {
			CRITICAL_SECTION32 cs{.DebugInfo = UINT32_MAX, .LockCount = -1, .RecursionCount = 0,
				.OwningThread = 0, .LockSemaphore = 0, .SpinCount = dwSpinCount};
			proc.GetEngine()->WriteMemory<CRITICAL_SECTION32>(lpCriticalSection, cs);
		}
	} catch (const std::exception&) {
		proc.lastError = 87;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), uint64_t{0});
		return;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("InitializeCriticalSectionEx(lpCriticalSection: 0x{:X}, dwSpinCount: {}, Flags: {}) -> Success: 1", lpCriticalSection, dwSpinCount, Flags));
	// Currently always succeeds
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for IsDebuggerPresent.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::IsDebuggerPresent(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_isDebuggerPresent")) return;

	uint64_t pebAddress = proc.Is64Mode() ? proc.processInfo.config.context.pebAddress64 : proc.processInfo.config.context.pebAddress32;
	uint8_t beingDebugged = proc.GetEngine()->ReadMemory<uint8_t>(pebAddress + 0x2);

	proc.LogProcess(LogLevel::CodeHook, std::format("IsDebuggerPresent() -> Return value: {}", beingDebugged), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("IsDebuggerPresent() -> {}", beingDebugged), nlohmann::json{
		{"api", "IsDebuggerPresent"}, {"technique", "debugger_check"}, {"result", beingDebugged}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)beingDebugged);
}

/**
 * @namespace
 * @brief Contains processor feature naming helpers.
 */
namespace {

    /**
     * @brief Maps a processor feature identifier to its symbolic name.
     * @param feature Processor feature identifier.
     * @return Symbolic name or hexadecimal identifier if unknown.
     */
    std::string ProcessorFeatureName(uint32_t feature) {
        switch (feature) {
            case PF_FLOATING_POINT_PRECISION_ERRATA: return "PF_FLOATING_POINT_PRECISION_ERRATA";
            case PF_FLOATING_POINT_EMULATED: return "PF_FLOATING_POINT_EMULATED";
            case PF_COMPARE_EXCHANGE_DOUBLE: return "PF_COMPARE_EXCHANGE_DOUBLE";
            case PF_MMX_INSTRUCTIONS_AVAILABLE: return "PF_MMX_INSTRUCTIONS_AVAILABLE";
            case PF_XMMI_INSTRUCTIONS_AVAILABLE: return "PF_XMMI_INSTRUCTIONS_AVAILABLE";
            case PF_3DNOW_INSTRUCTIONS_AVAILABLE: return "PF_3DNOW_INSTRUCTIONS_AVAILABLE";
            case PF_RDTSC_INSTRUCTION_AVAILABLE: return "PF_RDTSC_INSTRUCTION_AVAILABLE";
            case PF_PAE_ENABLED: return "PF_PAE_ENABLED";
            case PF_XMMI64_INSTRUCTIONS_AVAILABLE: return "PF_XMMI64_INSTRUCTIONS_AVAILABLE";
            case PF_SSE_DAZ_MODE_AVAILABLE: return "PF_SSE_DAZ_MODE_AVAILABLE";
            case PF_NX_ENABLED: return "PF_NX_ENABLED";
            case PF_SSE3_INSTRUCTIONS_AVAILABLE: return "PF_SSE3_INSTRUCTIONS_AVAILABLE";
            case PF_COMPARE_EXCHANGE128: return "PF_COMPARE_EXCHANGE128";
            case PF_COMPARE64_EXCHANGE128: return "PF_COMPARE64_EXCHANGE128";
            case PF_CHANNELS_ENABLED: return "PF_CHANNELS_ENABLED";
            case PF_XSAVE_ENABLED: return "PF_XSAVE_ENABLED";
            case PF_SECOND_LEVEL_ADDRESS_TRANSLATION: return "PF_SECOND_LEVEL_ADDRESS_TRANSLATION";
            case PF_VIRT_FIRMWARE_ENABLED: return "PF_VIRT_FIRMWARE_ENABLED";
            case PF_RDWRFSGSBASE_AVAILABLE: return "PF_RDWRFSGSBASE_AVAILABLE";
            case PF_FASTFAIL_AVAILABLE: return "PF_FASTFAIL_AVAILABLE";
            case PF_RDRAND_INSTRUCTION_AVAILABLE: return "PF_RDRAND_INSTRUCTION_AVAILABLE";
            case PF_RDTSCP_INSTRUCTION_AVAILABLE: return "PF_RDTSCP_INSTRUCTION_AVAILABLE";
            case PF_RDPID_INSTRUCTION_AVAILABLE: return "PF_RDPID_INSTRUCTION_AVAILABLE";
            case PF_MONITORX_INSTRUCTION_AVAILABLE: return "PF_MONITORX_INSTRUCTION_AVAILABLE";
            case PF_SSSE3_INSTRUCTIONS_AVAILABLE: return "PF_SSSE3_INSTRUCTIONS_AVAILABLE";
            case PF_SSE4_1_INSTRUCTIONS_AVAILABLE: return "PF_SSE4_1_INSTRUCTIONS_AVAILABLE";
            case PF_SSE4_2_INSTRUCTIONS_AVAILABLE: return "PF_SSE4_2_INSTRUCTIONS_AVAILABLE";
            case PF_AVX_INSTRUCTIONS_AVAILABLE: return "PF_AVX_INSTRUCTIONS_AVAILABLE";
            case PF_AVX2_INSTRUCTIONS_AVAILABLE: return "PF_AVX2_INSTRUCTIONS_AVAILABLE";
            case PF_AVX512F_INSTRUCTIONS_AVAILABLE: return "PF_AVX512F_INSTRUCTIONS_AVAILABLE";
            case PF_ERMS_AVAILABLE: return "PF_ERMS_AVAILABLE";
            case PF_BMI2_INSTRUCTIONS_AVAILABLE: return "PF_BMI2_INSTRUCTIONS_AVAILABLE";
            case PF_MOVDIR64B_INSTRUCTION_AVAILABLE: return "PF_MOVDIR64B_INSTRUCTION_AVAILABLE";
            default: return std::format("0x{:X}", feature);
        }
    }
}

/**
 * @brief Reports that the process is not associated with a process group.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::IsProcessInJob(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_isProcessInJob")) return;

	uint64_t ProcessHandle = proc.GetFunctionArgument(0);
	uint64_t JobHandle = proc.GetFunctionArgument(1);
	uint64_t Result = proc.GetFunctionArgument(2);

	bool success = Result != 0;

	if (success) {
		proc.GetEngine()->WriteMemory<uint32_t>(Result, 0);
		proc.lastError = ERROR_SUCCESS;
	}
	else {
		proc.lastError = ERROR_NOACCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("IsProcessInJob(ProcessHandle: 0x{:X}, JobHandle: 0x{:X}, Result: 0x{:X} (0)) -> Success: {}", ProcessHandle, JobHandle, Result, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for IsProcessorFeaturePresent.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::IsProcessorFeaturePresent(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_isProcessorFeaturePresent")) return;

	uint32_t processorFeature = proc.GetFunctionArgument(0);
	const bool present = proc.IsCpuFeaturePresent(processorFeature);

	proc.LogProcess(LogLevel::CodeHook, std::format("IsProcessorFeaturePresent(ProcessorFeature: {}) -> Return value: 0x{:X}", ProcessorFeatureName(processorFeature), present ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)(present ? 1 : 0));
}

/**
 * @brief Hook for IsThreadAFiber.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::IsThreadAFiber(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_isThreadAFiber")) return;

	proc.LogProcess(LogLevel::CodeHook, "IsThreadAFiber() -> Return value: 0x0");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
}

/**
 * @brief Hook for IsValidLocaleName.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::IsValidLocaleName(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_isValidLocaleName")) return;

	uint64_t lpLocaleName = proc.GetFunctionArgument(0);
	std::string localeName = lpLocaleName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpLocaleName)) : "";
	bool valid = !localeName.empty();

	proc.LogProcess(LogLevel::CodeHook, std::format("IsValidLocaleName(lpLocaleName: \"{}\") -> Success: {}", localeName, valid ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)(valid ? 1 : 0));
}

/**
 * @brief Hook for CheckRemoteDebuggerPresent.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CheckRemoteDebuggerPresent(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_checkRemoteDebuggerPresent")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t pbDebuggerPresent = proc.GetFunctionArgument(1);

	if (pbDebuggerPresent == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("CheckRemoteDebuggerPresent(hProcess: 0x{:X}, pbDebuggerPresent: 0x{:X}) -> Success: 0", hProcess, pbDebuggerPresent));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	// Always reports that no debugger is attached to the guest.
	proc.GetEngine()->WriteMemory<uint32_t>(pbDebuggerPresent, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("CheckRemoteDebuggerPresent(hProcess: 0x{:X}, pbDebuggerPresent: 0x{:X} (FALSE)) -> Success: 1", hProcess, pbDebuggerPresent), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "CheckRemoteDebuggerPresent() -> FALSE", nlohmann::json{
		{"api", "CheckRemoteDebuggerPresent"}, {"technique", "debugger_check"}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for GetTickCount.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetTickCount(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getTickCount")) return;

	uint32_t tickCount = static_cast<uint32_t>(WindowsProcess::VirtualElapsedMs(proc)); // Wraps every ~49.7 days, matching GetTickCount's documented DWORD rollover

	proc.LogProcess(LogLevel::CodeHook, std::format("GetTickCount() -> Tick Count: {}", tickCount), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("GetTickCount() -> {}", tickCount), nlohmann::json{
		{"api", "GetTickCount"}, {"technique", "timing_check"}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)tickCount);
}

/**
 * @brief Hook for GetTickCount64.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetTickCount64(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getTickCount64")) return;

	uint64_t tickCount = WindowsProcess::VirtualElapsedMs(proc);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetTickCount64() -> Tick Count: {}", tickCount), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("GetTickCount64() -> {}", tickCount), nlohmann::json{
		{"api", "GetTickCount64"}, {"technique", "timing_check"}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), tickCount);
}

/**
 * @brief Hook for NtQueryInformationProcess.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::NtQueryInformationProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryInformationProcess")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint32_t infoClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t processInformation = proc.GetFunctionArgument(2);
	uint32_t processInformationLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t returnLengthOut = proc.GetFunctionArgument(4);

	constexpr uint32_t ProcessDebugPort = 7;
	constexpr uint32_t ProcessDebugObjectHandle = 0x1E;
	constexpr uint32_t ProcessDebugFlags = 0x1F;
	constexpr uint32_t STATUS_SUCCESS = 0;
	constexpr uint32_t STATUS_PORT_NOT_SET = 0xC0000353;

	uint32_t status = STATUS_SUCCESS;
	uint32_t returnLength = 0;
	std::string resultDesc = "unimplemented info class (default success, buffer untouched)";
	bool isDebugCheck = false;

	switch (infoClass) {
		case ProcessDebugPort: {
			// LONG_PTR: -1 = debugger present, 0 = no debugger. Always reports "no debugger" — this
			// emulator never attaches a real debug port to the guest
			returnLength = proc.Is64Mode() ? 8 : 4;
			if (processInformation != 0 && processInformationLength >= returnLength) {
				if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(processInformation, 0);
				else proc.GetEngine()->WriteMemory<uint32_t>(processInformation, 0);
			}
			resultDesc = "DebugPort: 0 (not debugged)";
			isDebugCheck = true;
			break;
		}
		case ProcessDebugObjectHandle: {
			status = STATUS_PORT_NOT_SET;
			resultDesc = "DebugObjectHandle: STATUS_PORT_NOT_SET (not debugged)";
			isDebugCheck = true;
			break;
		}
		case ProcessDebugFlags: {
			// ULONG, inverse of EPROCESS::NoDebugInherit: 1 = not debugged, 0 = debugged
			returnLength = 4;
			if (processInformation != 0 && processInformationLength >= returnLength) {
				proc.GetEngine()->WriteMemory<uint32_t>(processInformation, 1);
			}
			resultDesc = "DebugFlags: 1 (not debugged)";
			isDebugCheck = true;
			break;
		}
		default:
			break;
	}

	if (returnLengthOut != 0) proc.GetEngine()->WriteMemory<uint32_t>(returnLengthOut, returnLength);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryInformationProcess(ProcessHandle: 0x{:X}, ProcessInformationClass: {}, ProcessInformation: 0x{:X}, ProcessInformationLength: {}, ReturnLength: 0x{:X}) -> NT Status: 0x{:X} ({})",
		hProcess, infoClass, processInformation, processInformationLength, returnLengthOut, status, resultDesc), isDebugCheck ? CATEGORY_ANTI_ANALYSIS : CATEGORY_NONE);

	if (isDebugCheck) {
		proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("NtQueryInformationProcess debug check (class {})", infoClass), nlohmann::json{
			{"api", "NtQueryInformationProcess"}, {"technique", "debugger_check"}, {"infoClass", infoClass}
		}.dump());
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @namespace
 * @brief Contains process snapshot layout helpers.
 */
namespace {
	constexpr size_t kMaxPath = 260;

	/**
	 * @struct ProcessEntry32WLayout
	 * @brief Holds guest structure offsets for process snapshot entries.
	 */
	struct ProcessEntry32WLayout {
		uint64_t defaultHeapId, moduleId, threads, parentPid, priClassBase, flags, exeFile; ///< Offsets of the corresponding entry fields.
	};

	/**
	 * @brief Selects process entry field offsets for the guest bitness.
	 * @param is64 Whether the guest uses 64-bit structures.
	 * @return Field offsets for the selected guest layout.
	 */
	ProcessEntry32WLayout GetProcessEntry32WLayout(bool is64) {
		return is64
			? ProcessEntry32WLayout{16, 24, 28, 32, 36, 40, 44}
			: ProcessEntry32WLayout{12, 16, 20, 24, 28, 32, 36};
	}

	/**
	 * @brief Marshals one Toolhelp32ProcessEntry into a guest PROCESSENTRY32W at `address`, bitness-aware.
	 * @param proc The WindowsProcess instance.
	 * @param address The guest address of the destination PROCESSENTRY32W.
	 * @param entry The process entry to marshal.
	 */
	void WriteProcessEntry32W(WindowsProcess& proc, uint64_t address, const Toolhelp32ProcessEntry& entry) {
		bool is64 = proc.Is64Mode();
		ProcessEntry32WLayout layout = GetProcessEntry32WLayout(is64);

		proc.GetEngine()->WriteMemory<uint32_t>(address + 4, 0);            // cntUsage
		proc.GetEngine()->WriteMemory<uint32_t>(address + 8, entry.pid);    // th32ProcessID
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(address + layout.defaultHeapId, 0);
		else proc.GetEngine()->WriteMemory<uint32_t>(address + layout.defaultHeapId, 0);
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.moduleId, 0);
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.threads, entry.threadCount);
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.parentPid, entry.parentPid);
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.priClassBase, 8u); // NORMAL_PRIORITY_CLASS base
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.flags, 0);

		WString exeFile = entry.exeFile.substr(0, kMaxPath - 1);
		exeFile.push_back(L'\0');
		std::vector<uint8_t> exeFileBytes(kMaxPath * sizeof(WChar), 0);
		std::memcpy(exeFileBytes.data(), exeFile.data(), exeFile.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(address + layout.exeFile, exeFileBytes);
	}

	/**
	 * @brief Real PROCESSENTRY32W size for the guest's bitness — dwSize must match this exactly or Process32First/NextW fail, per MSDN.
	 * @param is64 True if the guest process is x64.
	 * @return The required dwSize value.
	 */
	uint32_t ProcessEntry32WSize(bool is64) {
		uint32_t rawSize = static_cast<uint32_t>(GetProcessEntry32WLayout(is64).exeFile + kMaxPath * sizeof(WChar));
		return is64 ? (rawSize + 7u) & ~7u : rawSize;
	}

	/**
	 * @brief Marshals one Toolhelp32ProcessEntry into a guest PROCESSENTRY32 (ANSI) at `address` — same field offsets as PROCESSENTRY32W, only szExeFile's character width differs.
	 * @param proc The WindowsProcess instance.
	 * @param address The guest address of the destination PROCESSENTRY32.
	 * @param entry The process entry to marshal.
	 */
	void WriteProcessEntry32(WindowsProcess& proc, uint64_t address, const Toolhelp32ProcessEntry& entry) {
		bool is64 = proc.Is64Mode();
		ProcessEntry32WLayout layout = GetProcessEntry32WLayout(is64);

		proc.GetEngine()->WriteMemory<uint32_t>(address + 4, 0);            // cntUsage
		proc.GetEngine()->WriteMemory<uint32_t>(address + 8, entry.pid);    // th32ProcessID
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(address + layout.defaultHeapId, 0);
		else proc.GetEngine()->WriteMemory<uint32_t>(address + layout.defaultHeapId, 0);
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.moduleId, 0);
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.threads, entry.threadCount);
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.parentPid, entry.parentPid);
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.priClassBase, 8u); // NORMAL_PRIORITY_CLASS base
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.flags, 0);

		std::string exeFile = Utils::WStringToString(entry.exeFile).substr(0, kMaxPath - 1);
		std::vector<uint8_t> exeFileBytes(kMaxPath, 0);
		std::memcpy(exeFileBytes.data(), exeFile.data(), exeFile.size());
		proc.GetEngine()->WriteMemory(address + layout.exeFile, exeFileBytes);
	}

	/**
	 * @brief Real PROCESSENTRY32 size for the guest's bitness — dwSize must match this exactly or Process32First/Next fail, per MSDN.
	 * @param is64 True if the guest process is x64.
	 * @return The required dwSize value.
	 */
	uint32_t ProcessEntry32Size(bool is64) {
		uint32_t rawSize = static_cast<uint32_t>(GetProcessEntry32WLayout(is64).exeFile + kMaxPath);
		return is64 ? (rawSize + 7u) & ~7u : rawSize;
	}

	/**
	 * @brief Real THREADENTRY32 size — fixed 28 bytes regardless of guest bitness (winnt.h).
	 */
	constexpr uint32_t kThreadEntry32Size = 28;

	/**
	 * @brief Marshals one Toolhelp32ThreadEntry into a guest THREADENTRY32 at `address`.
	 * @param proc The WindowsProcess instance.
	 * @param address The guest address of the destination THREADENTRY32.
	 * @param entry The thread entry to marshal.
	 */
	void WriteThreadEntry32(WindowsProcess& proc, uint64_t address, const Toolhelp32ThreadEntry& entry) {
		proc.GetEngine()->WriteMemory<uint32_t>(address + 4, 0);                          // cntUsage
		proc.GetEngine()->WriteMemory<uint32_t>(address + 8, entry.threadId);              // th32ThreadID
		proc.GetEngine()->WriteMemory<uint32_t>(address + 12, entry.ownerProcessId);       // th32OwnerProcessID
		proc.GetEngine()->WriteMemory<int32_t>(address + 16, 8);                           // tpBasePri (THREAD_PRIORITY_NORMAL base)
		proc.GetEngine()->WriteMemory<int32_t>(address + 20, 0);                           // tpDeltaPri
		proc.GetEngine()->WriteMemory<uint32_t>(address + 24, 0);                          // dwFlags
	}

	constexpr uint32_t kMaxModuleName32 = 256; ///< MAX_MODULE_NAME32 + 1

	/**
	 * @struct ModuleEntry32Layout
	 * @brief Guest MODULEENTRY32 field offsets.
	 */
	struct ModuleEntry32Layout {
		uint64_t modBaseAddr, modBaseSize, hModule, szModule, szExePath; ///< Offsets of the base, size, handle, module name, and path fields.
	};

	/**
	 * @brief Field offsets shared by MODULEENTRY32 and MODULEENTRY32W - only szModule/szExePath differ in character width, not offset.
	 * @param is64 True if the guest process is x64.
	 * @return The field offsets for this bitness.
	 */
	ModuleEntry32Layout GetModuleEntry32Layout(bool is64) {
		return is64
			? ModuleEntry32Layout{24, 32, 40, 48, 48 + kMaxModuleName32}
			: ModuleEntry32Layout{20, 24, 28, 32, 32 + kMaxModuleName32};
	}

	/**
	 * @brief Marshals one Toolhelp32ModuleEntry into a guest MODULEENTRY32 (ANSI) at `address`, bitness-aware.
	 * @param proc The WindowsProcess instance.
	 * @param address The guest address of the destination MODULEENTRY32.
	 * @param entry The module entry to marshal.
	 */
	void WriteModuleEntry32(WindowsProcess& proc, uint64_t address, const Toolhelp32ModuleEntry& entry) {
		bool is64 = proc.Is64Mode();
		ModuleEntry32Layout layout = GetModuleEntry32Layout(is64);

		proc.GetEngine()->WriteMemory<uint32_t>(address + 4, 1);              // th32ModuleID
		proc.GetEngine()->WriteMemory<uint32_t>(address + 8, entry.pid);      // th32ProcessID
		proc.GetEngine()->WriteMemory<uint32_t>(address + 12, 1);             // GlblcntUsage
		proc.GetEngine()->WriteMemory<uint32_t>(address + 16, 1);             // ProccntUsage
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(address + layout.modBaseAddr, entry.moduleBase);
		else proc.GetEngine()->WriteMemory<uint32_t>(address + layout.modBaseAddr, static_cast<uint32_t>(entry.moduleBase));
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.modBaseSize, entry.moduleSize);
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(address + layout.hModule, entry.moduleBase);
		else proc.GetEngine()->WriteMemory<uint32_t>(address + layout.hModule, static_cast<uint32_t>(entry.moduleBase));

		std::string szModule = entry.moduleName.substr(0, kMaxModuleName32 - 1);
		std::vector<uint8_t> moduleBytes(kMaxModuleName32, 0);
		std::memcpy(moduleBytes.data(), szModule.data(), szModule.size());
		proc.GetEngine()->WriteMemory(address + layout.szModule, moduleBytes);

		std::string szExePath = entry.exePath.substr(0, kMaxPath - 1);
		std::vector<uint8_t> pathBytes(kMaxPath, 0);
		std::memcpy(pathBytes.data(), szExePath.data(), szExePath.size());
		proc.GetEngine()->WriteMemory(address + layout.szExePath, pathBytes);
	}

	/**
	 * @brief Marshals one Toolhelp32ModuleEntry into a guest MODULEENTRY32W at `address`, bitness-aware.
	 * @param proc The WindowsProcess instance.
	 * @param address The guest address of the destination MODULEENTRY32W.
	 * @param entry The module entry to marshal.
	 */
	void WriteModuleEntry32W(WindowsProcess& proc, uint64_t address, const Toolhelp32ModuleEntry& entry) {
		bool is64 = proc.Is64Mode();
		ModuleEntry32Layout layout = GetModuleEntry32Layout(is64);

		proc.GetEngine()->WriteMemory<uint32_t>(address + 4, 1);              // th32ModuleID
		proc.GetEngine()->WriteMemory<uint32_t>(address + 8, entry.pid);      // th32ProcessID
		proc.GetEngine()->WriteMemory<uint32_t>(address + 12, 1);             // GlblcntUsage
		proc.GetEngine()->WriteMemory<uint32_t>(address + 16, 1);             // ProccntUsage
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(address + layout.modBaseAddr, entry.moduleBase);
		else proc.GetEngine()->WriteMemory<uint32_t>(address + layout.modBaseAddr, static_cast<uint32_t>(entry.moduleBase));
		proc.GetEngine()->WriteMemory<uint32_t>(address + layout.modBaseSize, entry.moduleSize);
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(address + layout.hModule, entry.moduleBase);
		else proc.GetEngine()->WriteMemory<uint32_t>(address + layout.hModule, static_cast<uint32_t>(entry.moduleBase));

		WString szModule = Utils::StringToWString(entry.moduleName.substr(0, kMaxModuleName32 - 1));
		std::vector<uint8_t> moduleBytes(kMaxModuleName32 * sizeof(WChar), 0);
		std::memcpy(moduleBytes.data(), szModule.data(), szModule.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(address + layout.szModule, moduleBytes);

		WString szExePath = Utils::StringToWString(entry.exePath.substr(0, kMaxPath - 1));
		std::vector<uint8_t> pathBytes(kMaxPath * sizeof(WChar), 0);
		std::memcpy(pathBytes.data(), szExePath.data(), szExePath.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(address + layout.szExePath, pathBytes);
	}

	/**
	 * @brief Real MODULEENTRY32 size for the guest's bitness - dwSize must match this exactly or Module32First/Next fail, per MSDN.
	 * @param is64 True if the guest process is x64.
	 * @return The required dwSize value.
	 */
	uint32_t ModuleEntry32Size(bool is64) {
		uint32_t rawSize = static_cast<uint32_t>(GetModuleEntry32Layout(is64).szExePath + kMaxPath);
		return is64 ? (rawSize + 7u) & ~7u : rawSize;
	}

	/**
	 * @brief Real MODULEENTRY32W size for the guest's bitness - dwSize must match this exactly or Module32FirstW/NextW fail, per MSDN.
	 * @param is64 True if the guest process is x64.
	 * @return The required dwSize value.
	 */
	uint32_t ModuleEntry32WSize(bool is64) {
		uint32_t rawSize = static_cast<uint32_t>(GetModuleEntry32Layout(is64).szExePath + kMaxPath * sizeof(WChar));
		return is64 ? (rawSize + 7u) & ~7u : rawSize;
	}
}

/**
 * @brief Hook for CreateToolhelp32Snapshot.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateToolhelp32Snapshot(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createToolhelp32Snapshot")) return;

	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t th32ProcessID = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	auto* state = new Toolhelp32SnapshotState();

	for (auto& [pid, otherProc] : proc.windowsSystem->processes) {
		Toolhelp32ProcessEntry entry;
		entry.pid = pid;
		entry.parentPid = otherProc->processInfo.parentPid;
		entry.threadCount = static_cast<uint32_t>(otherProc->threads.size());
		std::string imagePath = !otherProc->processInfo.cmdlArgs.empty() ? otherProc->processInfo.cmdlArgs[0] : "";
		std::string exeFile = imagePath;
		if (size_t slash = imagePath.find_last_of("\\/"); slash != std::string::npos) exeFile = imagePath.substr(slash + 1);
		entry.exeFile = Utils::StringToWString(exeFile);
		state->entries.push_back(entry);
	}
	for (auto& [pid, name] : proc.windowsSystem->knownSystemProcesses) {
		Toolhelp32ProcessEntry entry;
		entry.pid = pid;
		entry.parentPid = 4; // Approximation: real Windows parents these under "System" (PID 4) or wininit.exe
		entry.threadCount = 1;
		entry.exeFile = Utils::StringToWString(name);
		state->entries.push_back(entry);
	}

	constexpr uint32_t TH32CS_SNAPTHREAD = 0x00000004;
	constexpr uint32_t TH32CS_SNAPMODULE = 0x00000008;
	constexpr uint32_t TH32CS_SNAPMODULE32 = 0x00000010;

	if (dwFlags & TH32CS_SNAPTHREAD) {
		for (auto& [pid, otherProc] : proc.windowsSystem->processes) {
			for (auto& [tid, thread] : otherProc->threads) {
				Toolhelp32ThreadEntry entry;
				entry.threadId = tid;
				entry.ownerProcessId = pid;
				state->threadEntries.push_back(entry);
			}
		}
		// Known system processes have no modeled thread table; approximate with one synthetic thread
		// each, the same limitation CreateToolhelp32Snapshot already accepts for their parentPid
		for (auto& [pid, name] : proc.windowsSystem->knownSystemProcesses) {
			Toolhelp32ThreadEntry entry;
			entry.threadId = pid + 1;
			entry.ownerProcessId = pid;
			state->threadEntries.push_back(entry);
		}
	}

	// Module enumeration is only modeled for the calling process itself - there is no cross-process
	// module table to walk for a remote target, matching this engine's other Toolhelp32 limitations
	if ((dwFlags & (TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32)) && (th32ProcessID == 0 || th32ProcessID == proc.processPid)) {
		auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;

		Toolhelp32ModuleEntry exeEntry;
		exeEntry.pid = proc.processPid;
		exeEntry.moduleBase = proc.processInfo.peInfo.imageBase;
		exeEntry.moduleSize = static_cast<uint32_t>(proc.processInfo.peInfo.sizeOfImage);
		exeEntry.exePath = proc.processInfo.cmdlArgs.empty() ? "" : proc.processInfo.cmdlArgs[0];
		if (size_t slash = exeEntry.exePath.find_last_of("\\/"); slash != std::string::npos) exeEntry.moduleName = exeEntry.exePath.substr(slash + 1);
		else exeEntry.moduleName = exeEntry.exePath;
		state->moduleEntries.push_back(exeEntry);

		for (const std::string& dllName : hookInfo.loadOrder) {
			auto addrIt = hookInfo.dllAddr.find(dllName);
			auto infoIt = hookInfo.dllInfos.find(dllName);
			if (addrIt == hookInfo.dllAddr.end() || infoIt == hookInfo.dllInfos.end())
				continue;

			Toolhelp32ModuleEntry entry;
			entry.pid = proc.processPid;
			entry.moduleBase = addrIt->second;
			entry.moduleSize = static_cast<uint32_t>(infoIt->second.sizeOfImage);
			entry.moduleName = dllName + ".dll";
			auto hookIt = hookInfo.hooks.find(dllName);
			entry.exePath = hookIt != hookInfo.hooks.end() ? hookIt->second.filePath : entry.moduleName;
			state->moduleEntries.push_back(entry);
		}
	}

	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::Toolhelp32Snapshot, state);

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateToolhelp32Snapshot(dwFlags: 0x{:X}, th32ProcessID: {}) -> Handle: 0x{:X} ({} processes, {} modules)", dwFlags, th32ProcessID, handle, state->entries.size(), state->moduleEntries.size()), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "CreateToolhelp32Snapshot() process enumeration", nlohmann::json{
		{"api", "CreateToolhelp32Snapshot"}, {"technique", "process_enum"}, {"processCount", state->entries.size()}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for Process32FirstW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Process32FirstW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_process32FirstW")) return;

	uint32_t hSnapshot = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lppe = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hSnapshot);
	if (!h || h->type != Handle::Type::Toolhelp32Snapshot || !h->payload) {
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32FirstW(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 0 (invalid handle)", hSnapshot, lppe));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	uint32_t expectedSize = ProcessEntry32WSize(proc.Is64Mode());
	uint32_t dwSize = lppe != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lppe) : 0;
	if (lppe == 0 || dwSize != expectedSize) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32FirstW(hSnapshot: 0x{:X}, lppe: 0x{:X} (dwSize: {})) -> Success: 0 (dwSize must be {})", hSnapshot, lppe, dwSize, expectedSize));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	auto* state = reinterpret_cast<Toolhelp32SnapshotState*>(h->payload);
	state->cursor = 0;

	if (state->entries.empty()) {
		proc.lastError = ERROR_NO_MORE_FILES;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32FirstW(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 0 (no processes)", hSnapshot, lppe));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	const Toolhelp32ProcessEntry& entry = state->entries[state->cursor++];
	WriteProcessEntry32W(proc, lppe, entry);

	proc.LogProcess(LogLevel::CodeHook, std::format("Process32FirstW(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 1 (pid: {})", hSnapshot, lppe, entry.pid));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for Process32NextW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Process32NextW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_process32NextW")) return;

	uint32_t hSnapshot = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lppe = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hSnapshot);
	if (!h || h->type != Handle::Type::Toolhelp32Snapshot || !h->payload) {
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32NextW(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 0 (invalid handle)", hSnapshot, lppe));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	auto* state = reinterpret_cast<Toolhelp32SnapshotState*>(h->payload);

	if (lppe == 0 || state->cursor >= state->entries.size()) {
		proc.lastError = ERROR_NO_MORE_FILES;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32NextW(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 0 (no more processes)", hSnapshot, lppe));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	const Toolhelp32ProcessEntry& entry = state->entries[state->cursor++];
	WriteProcessEntry32W(proc, lppe, entry);

	proc.LogProcess(LogLevel::CodeHook, std::format("Process32NextW(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 1 (pid: {})", hSnapshot, lppe, entry.pid));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for Process32First.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Process32First(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_process32First")) return;

	uint32_t hSnapshot = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lppe = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hSnapshot);
	if (!h || h->type != Handle::Type::Toolhelp32Snapshot || !h->payload) {
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32First(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 0 (invalid handle)", hSnapshot, lppe));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	uint32_t expectedSize = ProcessEntry32Size(proc.Is64Mode());
	uint32_t dwSize = lppe != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lppe) : 0;
	if (lppe == 0 || dwSize != expectedSize) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32First(hSnapshot: 0x{:X}, lppe: 0x{:X} (dwSize: {})) -> Success: 0 (dwSize must be {})", hSnapshot, lppe, dwSize, expectedSize));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	auto* state = reinterpret_cast<Toolhelp32SnapshotState*>(h->payload);
	state->cursor = 0;

	if (state->entries.empty()) {
		proc.lastError = ERROR_NO_MORE_FILES;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32First(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 0 (no processes)", hSnapshot, lppe));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	const Toolhelp32ProcessEntry& entry = state->entries[state->cursor++];
	WriteProcessEntry32(proc, lppe, entry);

	proc.LogProcess(LogLevel::CodeHook, std::format("Process32First(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 1 (pid: {})", hSnapshot, lppe, entry.pid));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for Process32Next.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Process32Next(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_process32Next")) return;

	uint32_t hSnapshot = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lppe = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hSnapshot);
	if (!h || h->type != Handle::Type::Toolhelp32Snapshot || !h->payload) {
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32Next(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 0 (invalid handle)", hSnapshot, lppe));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	auto* state = reinterpret_cast<Toolhelp32SnapshotState*>(h->payload);

	if (lppe == 0 || state->cursor >= state->entries.size()) {
		proc.lastError = ERROR_NO_MORE_FILES;
		proc.LogProcess(LogLevel::CodeHook, std::format("Process32Next(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 0 (no more processes)", hSnapshot, lppe));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	const Toolhelp32ProcessEntry& entry = state->entries[state->cursor++];
	WriteProcessEntry32(proc, lppe, entry);

	proc.LogProcess(LogLevel::CodeHook, std::format("Process32Next(hSnapshot: 0x{:X}, lppe: 0x{:X}) -> Success: 1 (pid: {})", hSnapshot, lppe, entry.pid));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for Thread32First.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Thread32First(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_thread32First")) return;

	uint32_t hSnapshot = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpte = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hSnapshot);
	if (!h || h->type != Handle::Type::Toolhelp32Snapshot || !h->payload) {
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.LogProcess(LogLevel::CodeHook, std::format("Thread32First(hSnapshot: 0x{:X}, lpte: 0x{:X}) -> Success: 0 (invalid handle)", hSnapshot, lpte));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	uint32_t dwSize = lpte != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lpte) : 0;
	if (lpte == 0 || dwSize != kThreadEntry32Size) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("Thread32First(hSnapshot: 0x{:X}, lpte: 0x{:X} (dwSize: {})) -> Success: 0 (dwSize must be {})", hSnapshot, lpte, dwSize, kThreadEntry32Size));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	auto* state = reinterpret_cast<Toolhelp32SnapshotState*>(h->payload);
	state->threadCursor = 0;

	if (state->threadEntries.empty()) {
		proc.lastError = ERROR_NO_MORE_FILES;
		proc.LogProcess(LogLevel::CodeHook, std::format("Thread32First(hSnapshot: 0x{:X}, lpte: 0x{:X}) -> Success: 0 (no threads)", hSnapshot, lpte));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	const Toolhelp32ThreadEntry& entry = state->threadEntries[state->threadCursor++];
	WriteThreadEntry32(proc, lpte, entry);

	proc.LogProcess(LogLevel::CodeHook, std::format("Thread32First(hSnapshot: 0x{:X}, lpte: 0x{:X}) -> Success: 1 (tid: {})", hSnapshot, lpte, entry.threadId));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for Thread32Next.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Thread32Next(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_thread32Next")) return;

	uint32_t hSnapshot = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpte = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hSnapshot);
	if (!h || h->type != Handle::Type::Toolhelp32Snapshot || !h->payload) {
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.LogProcess(LogLevel::CodeHook, std::format("Thread32Next(hSnapshot: 0x{:X}, lpte: 0x{:X}) -> Success: 0 (invalid handle)", hSnapshot, lpte));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	auto* state = reinterpret_cast<Toolhelp32SnapshotState*>(h->payload);

	if (lpte == 0 || state->threadCursor >= state->threadEntries.size()) {
		proc.lastError = ERROR_NO_MORE_FILES;
		proc.LogProcess(LogLevel::CodeHook, std::format("Thread32Next(hSnapshot: 0x{:X}, lpte: 0x{:X}) -> Success: 0 (no more threads)", hSnapshot, lpte));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	const Toolhelp32ThreadEntry& entry = state->threadEntries[state->threadCursor++];
	WriteThreadEntry32(proc, lpte, entry);

	proc.LogProcess(LogLevel::CodeHook, std::format("Thread32Next(hSnapshot: 0x{:X}, lpte: 0x{:X}) -> Success: 1 (tid: {})", hSnapshot, lpte, entry.threadId));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Hook for EnumProcesses.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::EnumProcesses(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumProcesses")) return;
	APIHooks::Common::EnumProcessesImpl(proc, "EnumProcesses");
}

/**
 * @brief Hook for GetComputerNameA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetComputerNameA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getComputerNameA")) return;
	APIHooks::Common::GetComputerNameImpl(proc, "GetComputerNameA", proc.GetFunctionArgument(0), proc.GetFunctionArgument(1), false);
}

/**
 * @brief Hook for GetComputerNameW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetComputerNameW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getComputerNameW")) return;
	APIHooks::Common::GetComputerNameImpl(proc, "GetComputerNameW", proc.GetFunctionArgument(0), proc.GetFunctionArgument(1), true);
}

/**
 * @brief Hook for GetComputerNameExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetComputerNameExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getComputerNameExW")) return;

	uint32_t nameType = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint64_t nSize = proc.GetFunctionArgument(2);

	// Every COMPUTER_NAME_FORMAT is answered with the same fake host name - this engine models one
	// flat host identity, not the distinct NetBIOS/DNS/physical name variants real Windows can have
	uint32_t callerSize = nSize != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(nSize) : 0;
	const std::string& name = APIHooks::Common::FakeComputerName();
	uint32_t needed = static_cast<uint32_t>(name.size()) + 1;

	bool success = lpBuffer != 0 && nSize != 0 && callerSize >= needed;
	if (success) {
		WString wname = Utils::StringToWString(name);
		std::vector<uint8_t> bytes(wname.size() * sizeof(WChar) + sizeof(WChar), 0);
		std::memcpy(bytes.data(), wname.data(), wname.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(lpBuffer, bytes);
		proc.GetEngine()->WriteMemory<uint32_t>(nSize, static_cast<uint32_t>(name.size()));
	} else if (nSize != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(nSize, needed);
		proc.lastError = ERROR_MORE_DATA;
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetComputerNameExW(NameType: {}, lpBuffer: 0x{:X}, nSize: 0x{:X} ({})) -> Success: {} (\"{}\")", nameType, lpBuffer, nSize, callerSize, success ? 1 : 0, name), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? (uint64_t)1 : (uint64_t)0);
}

/**
 * @brief Hook for GetDiskFreeSpaceW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetDiskFreeSpaceW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getDiskFreeSpaceW")) return;
	APIHooks::Common::GetDiskFreeSpaceImpl(proc, "GetDiskFreeSpaceW", proc.GetFunctionArgument(1), proc.GetFunctionArgument(2), proc.GetFunctionArgument(3), proc.GetFunctionArgument(4));
}

/**
 * @brief Hook for GetDiskFreeSpaceExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetDiskFreeSpaceExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getDiskFreeSpaceExA")) return;
	APIHooks::Common::GetDiskFreeSpaceExImpl(proc, "GetDiskFreeSpaceExA", proc.GetFunctionArgument(1), proc.GetFunctionArgument(2), proc.GetFunctionArgument(3));
}

/**
 * @brief Hook for GetDiskFreeSpaceExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetDiskFreeSpaceExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getDiskFreeSpaceExW")) return;
	APIHooks::Common::GetDiskFreeSpaceExImpl(proc, "GetDiskFreeSpaceExW", proc.GetFunctionArgument(1), proc.GetFunctionArgument(2), proc.GetFunctionArgument(3));
}

/**
 * @brief Hook for GetDriveTypeA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetDriveTypeA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getDriveTypeA")) return;

	uint64_t lpRootPathName = proc.GetFunctionArgument(0);
	std::string path = lpRootPathName != 0 ? proc.ReadNullTerminatedString(lpRootPathName) : "";

	constexpr uint32_t DRIVE_NO_ROOT_DIR = 1;
	constexpr uint32_t DRIVE_FIXED = 3;

	// This engine models a single fixed C: volume; NULL (current drive) and any "C:\..." root both
	// resolve to it, everything else has no root directory to report
	bool isFixed = path.empty() || (path.size() >= 2 && (path[0] == 'C' || path[0] == 'c') && path[1] == ':');
	uint32_t driveType = isFixed ? DRIVE_FIXED : DRIVE_NO_ROOT_DIR;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetDriveTypeA(lpRootPathName: \"{}\") -> DriveType: {}", path, driveType), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), driveType);
}

/**
 * @brief Hook for GetLocalTime.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetLocalTime(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getLocalTime")) return;

	uint64_t lpSystemTime = proc.GetFunctionArgument(0);

	// This engine models no timezone - local time is reported identically to GetSystemTime's UTC
	std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
	std::tm utc{};
	gmtime_r(&now, &utc);

	if (lpSystemTime != 0) {
		SYSTEMTIME st{};
		st.wYear = static_cast<uint16_t>(utc.tm_year + 1900);
		st.wMonth = static_cast<uint16_t>(utc.tm_mon + 1);
		st.wDayOfWeek = static_cast<uint16_t>(utc.tm_wday);
		st.wDay = static_cast<uint16_t>(utc.tm_mday);
		st.wHour = static_cast<uint16_t>(utc.tm_hour);
		st.wMinute = static_cast<uint16_t>(utc.tm_min);
		st.wSecond = static_cast<uint16_t>(utc.tm_sec);
		st.wMilliseconds = 0;
		proc.GetEngine()->WriteMemory(lpSystemTime, st);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetLocalTime(lpSystemTime: 0x{:X})", lpSystemTime));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
}

/**
 * @brief Hook for GetLogicalDrives.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetLogicalDrives(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getLogicalDrives")) return;

	// Bit N set means drive letter 'A'+N exists; this engine models only C: (bit 2)
	constexpr uint32_t kDriveMask = 1u << 2;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetLogicalDrives() -> Mask: 0x{:X}", kDriveMask), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kDriveMask);
}

/**
 * @brief Hook for GetLogicalProcessorInformationEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetLogicalProcessorInformationEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getLogicalProcessorInformationEx")) return;

	uint32_t relationshipType = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t buffer = proc.GetFunctionArgument(1);
	uint64_t returnedLength = proc.GetFunctionArgument(2);

	constexpr uint32_t kRelationProcessorCore = 0;
	constexpr uint32_t kRelationNumaNode = 1;
	constexpr uint32_t kRelationProcessorPackage = 3;
	constexpr uint32_t kRelationAll = 0xFFFF;
	constexpr uint32_t kLogicalProcessorCount = 8;
	constexpr uint64_t kAffinityMask = 0xFF;

	if (returnedLength == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("GetLogicalProcessorInformationEx(RelationshipType: {}, Buffer: 0x{:X}, ReturnedLength: 0x{:X}) -> Success: 0", relationshipType, buffer, returnedLength));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
		return;
	}

	const bool is64 = proc.Is64Mode();
	const uint32_t groupAffinitySize = is64 ? 16u : 12u; // KAFFINITY Mask + WORD Group + WORD Reserved[3]
	const uint32_t entrySize = 8u /* Relationship + Size */ + 24u /* union header, shared by both layouts */ + groupAffinitySize;

	// Only the three relationships this engine can honestly answer for are modeled - RelationCache
	// and RelationGroup are never emitted, the same limitation GetLogicalProcessorInformation accepts
	std::vector<std::pair<uint32_t, uint64_t>> entries; // {relationship, mask/nodeNumber-carrying value unused here}
	if (relationshipType == kRelationAll || relationshipType == kRelationProcessorCore)
		for (uint32_t i = 0; i < kLogicalProcessorCount; ++i) entries.push_back({kRelationProcessorCore, 1ull << i});
	if (relationshipType == kRelationAll || relationshipType == kRelationNumaNode)
		entries.push_back({kRelationNumaNode, kAffinityMask});
	if (relationshipType == kRelationAll || relationshipType == kRelationProcessorPackage)
		entries.push_back({kRelationProcessorPackage, kAffinityMask});

	uint32_t requiredBytes = entrySize * static_cast<uint32_t>(entries.size());
	uint32_t callerBytes = proc.GetEngine()->ReadMemory<uint32_t>(returnedLength);

	if (callerBytes < requiredBytes || buffer == 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(returnedLength, requiredBytes);
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
		proc.LogProcess(LogLevel::CodeHook, std::format("GetLogicalProcessorInformationEx(RelationshipType: {}, Buffer: 0x{:X}, ReturnedLength: 0x{:X} ({} -> required {})) -> Success: 0", relationshipType, buffer, returnedLength, callerBytes, requiredBytes));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
		return;
	}

	uint64_t address = buffer;
	for (auto& [relationship, mask] : entries) {
		proc.GetEngine()->WriteMemory<uint32_t>(address + 0, relationship);
		proc.GetEngine()->WriteMemory<uint32_t>(address + 4, entrySize);

		if (relationship == kRelationNumaNode) {
			proc.GetEngine()->WriteMemory<uint32_t>(address + 8, 0); // NodeNumber
		} else {
			proc.GetEngine()->WriteMemory<uint8_t>(address + 8, 0);  // Flags
			proc.GetEngine()->WriteMemory<uint8_t>(address + 9, 0);  // EfficiencyClass
			proc.GetEngine()->WriteMemory<uint16_t>(address + 30, 1); // GroupCount
		}

		uint64_t groupAffinityAddr = address + 32;
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(groupAffinityAddr, mask);
		else proc.GetEngine()->WriteMemory<uint32_t>(groupAffinityAddr, static_cast<uint32_t>(mask));
		proc.GetEngine()->WriteMemory<uint16_t>(groupAffinityAddr + (is64 ? 8 : 4), 0); // Group

		address += entrySize;
	}

	proc.GetEngine()->WriteMemory<uint32_t>(returnedLength, requiredBytes);

	proc.lastError = ERROR_SUCCESS;
	proc.LogProcess(LogLevel::CodeHook, std::format("GetLogicalProcessorInformationEx(RelationshipType: {}, Buffer: 0x{:X}, ReturnedLength: 0x{:X} ({} entries, {} bytes)) -> Success: 1", relationshipType, buffer, returnedLength, entries.size(), requiredBytes), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for GetVersionExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetVersionExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getVersionExA")) return;

	uint64_t lpVersionInformation = proc.GetFunctionArgument(0);

	uint32_t size = lpVersionInformation != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lpVersionInformation) : 0;
	constexpr uint32_t kOsVersionInfoASize = 0x94;
	constexpr uint32_t kOsVersionInfoExASize = 0x9C;

	if (lpVersionInformation == 0 || (size != kOsVersionInfoASize && size != kOsVersionInfoExASize)) {
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
		proc.LogProcess(LogLevel::CodeHook, std::format("GetVersionExA(lpVersionInformation: 0x{:X} (dwOSVersionInfoSize: {})) -> Success: 0", lpVersionInformation, size));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
		return;
	}

	KUSER_SHARED_DATA kuser = proc.GetEngine()->ReadMemory<KUSER_SHARED_DATA>(proc.processInfo.config.context.kuserSharedDataAddress);

	OSVERSIONINFOEXA info{};
	info.dwOSVersionInfoSize = size;
	info.dwMajorVersion = kuser.NtMajorVersion;
	info.dwMinorVersion = kuser.NtMinorVersion;
	info.dwBuildNumber = kuser.NtBuildNumber;
	info.dwPlatformId = VER_PLATFORM_WIN32_NT;
	if (size == kOsVersionInfoExASize) {
		info.wSuiteMask = static_cast<uint16_t>(kuser.SuiteMask);
		info.wProductType = kuser.ProductTypeIsValid ? static_cast<uint8_t>(kuser.NtProductType) : 0;
	}

	// Write the version fields and optional Ex tail; leave the caller's szCSDVersion unchanged.
	proc.GetEngine()->WriteMemory<uint32_t>(lpVersionInformation + 4, info.dwMajorVersion);
	proc.GetEngine()->WriteMemory<uint32_t>(lpVersionInformation + 8, info.dwMinorVersion);
	proc.GetEngine()->WriteMemory<uint32_t>(lpVersionInformation + 0xC, info.dwBuildNumber);
	proc.GetEngine()->WriteMemory<uint32_t>(lpVersionInformation + 0x10, info.dwPlatformId);
	if (size == kOsVersionInfoExASize) {
		proc.GetEngine()->WriteMemory<uint16_t>(lpVersionInformation + 0x98, info.wSuiteMask);
		proc.GetEngine()->WriteMemory<uint8_t>(lpVersionInformation + 0x9A, info.wProductType);
	}

	proc.lastError = ERROR_SUCCESS;
	proc.LogProcess(LogLevel::CodeHook, std::format("GetVersionExA(lpVersionInformation: 0x{:X}) -> Success: 1 ({}.{}.{})", lpVersionInformation, info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for IsWoW64Process.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::IsWoW64Process(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_isWoW64Process")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t Wow64Process = proc.GetFunctionArgument(1);

	// This engine never runs a 32-bit image inside a 64-bit process's address space - each bitness
	// is its own native emulated process, so no process it can resolve is ever "under WOW64"
	if (Wow64Process != 0) proc.GetEngine()->WriteMemory<uint32_t>(Wow64Process, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("IsWoW64Process(hProcess: 0x{:X}, Wow64Process: 0x{:X}) -> Success: 1 (Wow64Process: 0)", hProcess, Wow64Process), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Hook for Module32First.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Module32First(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_module32First")) return;
	APIHooks::Common::Module32EnumImpl(proc, "Module32First", false, ModuleEntry32Size(proc.Is64Mode()), WriteModuleEntry32);
}

/**
 * @brief Hook for Module32FirstW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Module32FirstW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_module32FirstW")) return;
	APIHooks::Common::Module32EnumImpl(proc, "Module32FirstW", false, ModuleEntry32WSize(proc.Is64Mode()), WriteModuleEntry32W);
}

/**
 * @brief Hook for Module32Next.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Module32Next(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_module32Next")) return;
	APIHooks::Common::Module32EnumImpl(proc, "Module32Next", true, ModuleEntry32Size(proc.Is64Mode()), WriteModuleEntry32);
}

/**
 * @brief Hook for Module32NextW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Module32NextW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_module32NextW")) return;
	APIHooks::Common::Module32EnumImpl(proc, "Module32NextW", true, ModuleEntry32WSize(proc.Is64Mode()), WriteModuleEntry32W);
}

/**
 * @brief Hook for IsValidCodePage.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::IsValidCodePage(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_isValidCodePage")) return;

	uint32_t codePage = proc.GetFunctionArgument(0); // RCX

	// Logic: Return true for the most common code pages
	bool isValid = (codePage == 65001 || codePage == 1252 || codePage == 437);

	proc.LogProcess(LogLevel::CodeHook, std::format("IsValidCodePage(CodePage: {}) -> Success: {}", codePage, isValid ? 1 : 0));
	
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)(isValid ? 1 : 0));
}

/**
 * @brief Hook for LdrLoadDll (ntdll export).
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LdrLoadDll(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ldrLoadDll")) return;

	// NTSTATUS LdrLoadDll(PWSTR PathToFile, PULONG DllCharacteristics, PUNICODE_STRING ModuleFileName, PHANDLE ModuleHandle)
	uint64_t pathToFile = proc.GetFunctionArgument(0);
	uint64_t pModuleFileName = proc.GetFunctionArgument(2);
	uint64_t pModuleHandle = proc.GetFunctionArgument(3);

	constexpr uint32_t kStatusSuccess = 0;
	constexpr uint32_t kStatusDllNotFound = 0xC0000135;

	std::string dllName;
	if (pModuleFileName != 0) {
		uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(pModuleFileName);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(pModuleFileName + 8);
		if (buffer != 0 && length > 0)
			dllName = Utils::WStringToString(proc.ReadNullTerminatedWString(buffer));
	}

	if (dllName.empty() || pModuleHandle == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("LdrLoadDll(PathToFile: 0x{:X}, ModuleFileName: 0x{:X} (\"{}\"), ModuleHandle: 0x{:X}) -> NT Status: 0x{:X} (STATUS_INVALID_PARAMETER)", pathToFile, pModuleFileName, dllName, pModuleHandle, STATUS_INVALID_PARAMETER));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(STATUS_INVALID_PARAMETER));
		return;
	}

	uint64_t moduleBase = APIHooks::Common::LoadLibraryImpl(proc, dllName);

	if (moduleBase == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("LdrLoadDll(PathToFile: 0x{:X}, ModuleFileName: 0x{:X} (\"{}\"), ModuleHandle: 0x{:X}) -> NT Status: 0x{:X} (STATUS_DLL_NOT_FOUND)", pathToFile, pModuleFileName, dllName, pModuleHandle, kStatusDllNotFound));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(kStatusDllNotFound));
		return;
	}

	proc.GetEngine()->WriteMemory(pModuleHandle, moduleBase);

	proc.LogProcess(LogLevel::CodeHook, std::format("LdrLoadDll(PathToFile: 0x{:X}, ModuleFileName: 0x{:X} (\"{}\"), ModuleHandle: 0x{:X}) -> NT Status: 0x0 (Module Base: 0x{:X})", pathToFile, pModuleFileName, dllName, pModuleHandle, moduleBase), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(kStatusSuccess));
}

/**
 * @brief Hook for LoadLibraryA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LoadLibraryA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_loadLibraryA")) return;

	uint64_t lpLibFileName = proc.GetFunctionArgument(0);
	std::string dllPath = lpLibFileName != 0 ? proc.ReadNullTerminatedString(lpLibFileName) : "";

	uint64_t moduleBase = APIHooks::Common::LoadLibraryImpl(proc, dllPath);

	if (moduleBase == 0) {
		proc.lastError = ERROR_MOD_NOT_FOUND;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("LoadLibraryA(lpLibFileName: 0x{:X} (\"{}\")) -> Module Base: 0x{:X}", lpLibFileName, dllPath, moduleBase), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), moduleBase);
}

/**
 * @brief Hook for LoadLibraryExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LoadLibraryExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_loadLibraryExA")) return;

	uint64_t lpLibFileName = proc.GetFunctionArgument(0);
	uint64_t hFile = proc.GetFunctionArgument(1);
	uint64_t dwFlags = proc.GetFunctionArgument(2);

	std::string dllPath = lpLibFileName != 0 ? proc.ReadNullTerminatedString(lpLibFileName) : "";
	uint64_t moduleBase = APIHooks::Common::LoadLibraryImpl(proc, dllPath);

	if (moduleBase == 0) {
		proc.lastError = ERROR_MOD_NOT_FOUND;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("LoadLibraryExA(lpLibFileName: 0x{:X} (\"{}\"), hFile: 0x{:X}, dwFlags: 0x{:X}) -> Module Base: 0x{:X}", lpLibFileName, dllPath, hFile, dwFlags, moduleBase), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), moduleBase);
}

/**
 * @brief Hook for LoadLibraryExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LoadLibraryExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_loadLibraryExW")) return;

	uint64_t lpLibFileName = proc.GetFunctionArgument(0);
	uint64_t hFile = proc.GetFunctionArgument(1);
	uint64_t dwFlags = proc.GetFunctionArgument(2);

	WString wideDllPath = lpLibFileName != 0 ? proc.ReadNullTerminatedWString(lpLibFileName) : WTEXT("");
	std::string dllPath = Utils::WStringToString(wideDllPath);

	uint64_t moduleBase = APIHooks::Common::LoadLibraryImpl(proc, dllPath);

	if (moduleBase == 0) {
		proc.lastError = ERROR_MOD_NOT_FOUND;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("LoadLibraryExW(lpLibFileName: 0x{:X} (L\"{}\"), hFile: 0x{:X}, dwFlags: 0x{:X}) -> Module Base: 0x{:X}", lpLibFileName, dllPath, hFile, dwFlags, moduleBase), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), moduleBase);
}

/**
 * @brief Hook for LoadLibraryW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LoadLibraryW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_loadLibraryW")) return;

	uint64_t lpLibFileName = proc.GetFunctionArgument(0);
	WString wideDllPath = lpLibFileName != 0 ? proc.ReadNullTerminatedWString(lpLibFileName) : WTEXT("");
	std::string dllPath = Utils::WStringToString(wideDllPath);

	uint64_t moduleBase = APIHooks::Common::LoadLibraryImpl(proc, dllPath);

	if (moduleBase == 0) {
		proc.lastError = ERROR_MOD_NOT_FOUND;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("LoadLibraryW(lpLibFileName: 0x{:X} (L\"{}\")) -> Module Base: 0x{:X}", lpLibFileName, dllPath, moduleBase), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), moduleBase);
}

/**
 * @brief Hook for LoadResource.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LoadResource(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_loadResource")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t hResInfo = proc.GetFunctionArgument(1);

	if (hModule == 0) hModule = proc.processInfo.peInfo.imageBase;

	uint64_t hGlobal = 0;
	if (hResInfo != 0) {
		try {
			auto dataEntry = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DATA_ENTRY>(hResInfo);
			hGlobal = hModule + dataEntry.OffsetToData;
		}
		catch (...) {
			hGlobal = 0;
		}
	}

	if (hGlobal == 0) proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("LoadResource(hModule: 0x{:X}, hResInfo: 0x{:X}) -> HGLOBAL: 0x{:X}", hModule, hResInfo, hGlobal));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hGlobal);
}

/**
 * @brief Hook for LockResource.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LockResource(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lockResource")) return;

	uint64_t hResData = proc.GetFunctionArgument(0);

	// LockResource has been an identity function on the pointer LoadResource already returns since
	// Vista - resources are read straight out of the mapped image, there is nothing left to lock
	proc.LogProcess(LogLevel::CodeHook, std::format("LockResource(hResData: 0x{:X}) -> LPVOID: 0x{:X}", hResData, hResData));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hResData);
}

/**
 * @brief Hook for LocalFree.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LocalFree(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_localFree")) return;

	uint64_t hMem = proc.GetFunctionArgument(0);

	uint64_t heapHandle = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;

	// MSDN: "If the hMem parameter is NULL, LocalFree ignores the parameter and returns NULL."
	bool success = true;

	if (hMem != 0) {
		success = heapManager->Free(heapHandle, hMem);
		if (!success) proc.lastError = ERROR_INVALID_HANDLE;
	}

	uint64_t result = success ? 0 : hMem;

	proc.LogProcess(LogLevel::CodeHook, std::format("LocalFree(hMem: 0x{:X}) -> Handle: 0x{:X}", hMem, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Hook for LocateXStateFeature.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LocateXStateFeature(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_locateXStateFeature")) return;

	uint64_t Context = proc.GetFunctionArgument(0);
	uint32_t FeatureId = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t Length = proc.GetFunctionArgument(2);

	uint64_t address = 0;
	uint32_t length = 0;

	if (Context != 0 && proc.Is64Mode()) {
		constexpr uint64_t kFltSaveOffset = 0x100;   // CONTEXT64::FltSave — see WindowsStructs.hpp
		constexpr uint64_t kXmmOffset = 0xA0;        // XMM_SAVE_AREA32::XmmRegisters, within FltSave

		if (FeatureId == XSTATE_LEGACY_FLOATING_POINT) {
			address = Context + kFltSaveOffset;
			length = 512;                            // The whole legacy FXSAVE area
		}
		else if (FeatureId == XSTATE_LEGACY_SSE) {
			address = Context + kFltSaveOffset + kXmmOffset;
			length = 16 * 16;                        // XMM0-15, 16 bytes each
		}
	}

	if (address != 0 && Length != 0)
		proc.GetEngine()->WriteMemory<uint32_t>(Length, length);

	// Documents no SetLastError behavior — NULL is the whole failure report
	proc.LogProcess(LogLevel::CodeHook, std::format("LocateXStateFeature(Context: 0x{:X}, FeatureId: {}, Length: 0x{:X} ({})) -> Address: 0x{:X}", Context, FeatureId, Length, length, address));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), address);
}

/**
 * @brief Hook for lstrlenA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LstrlenA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lstrlenA")) return;

	uint64_t lpString = proc.GetFunctionArgument(0);
	// MSDN: "When the string is NULL, the return value is zero." No last-error is documented
	// for this function
	int32_t length = 0;
	if (lpString != 0) {
		length = static_cast<int32_t>(proc.ReadNullTerminatedString(lpString).length());
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("lstrlenA(lpString: 0x{:X}) -> Length: {}", lpString, length));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<uint32_t>(length)));
}

/**
 * @brief Hook for MapViewOfFile3.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MapViewOfFile3(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_mapViewOfFile3")) return;

	uint64_t hFileMapping = proc.GetFunctionArgument(0);
	uint64_t hProcess = proc.GetFunctionArgument(1);
	uint64_t baseAddress = proc.GetFunctionArgument(2);
	uint64_t offset = proc.GetFunctionArgument(3);
	uint64_t viewSize = proc.GetFunctionArgument(4);
	uint32_t allocationType = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint32_t pageProtection = static_cast<uint32_t>(proc.GetFunctionArgument(6));
	uint64_t extendedParameters = proc.GetFunctionArgument(7);
	uint32_t parameterCount = static_cast<uint32_t>(proc.GetFunctionArgument(8));

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);

	uint64_t lowestStartingAddress = 0;
	uint64_t highestEndingAddress = 0;
	uint64_t requestedAlignment = 0;
	std::string extendedDescription;
	bool parametersUnderstood = APIHooks::Common::ReadExtendedMemoryParameters(proc, extendedParameters, parameterCount, lowestStartingAddress, highestEndingAddress, requestedAlignment, extendedDescription);

	uint64_t effectiveAlignment = requestedAlignment != 0 ? requestedAlignment : APIHooks::Common::kAllocationGranularity;
	bool hasAddressRequirements = lowestStartingAddress != 0 || highestEndingAddress != 0 || requestedAlignment != 0;

	const bool isReplacePlaceholder = (allocationType & MEM_REPLACE_PLACEHOLDER) != 0;

	uint64_t addr = 0;
	bool invalidParameter = false;

	if (!parametersUnderstood) {
		invalidParameter = true;
	}
	// MSDN: MEM_REPLACE_PLACEHOLDER names the placeholder to replace, so a NULL BaseAddress cannot
	// describe one, and "any provided MEM_ADDRESS_REQUIREMENTS structure must consist of all zeroes"
	else if (isReplacePlaceholder && (baseAddress == 0 || hasAddressRequirements)) {
		invalidParameter = true;
	}
	else if (isReplacePlaceholder) {
		addr = APIHooks::Common::MapViewOfFileImpl(proc, hFileMapping, offset, viewSize, baseAddress, true);
	}
	else if (hasAddressRequirements && baseAddress != 0 &&
		((baseAddress % effectiveAlignment) != 0 ||
		 baseAddress < lowestStartingAddress ||
		 (highestEndingAddress != 0 && viewSize != 0 && baseAddress + viewSize - 1 > highestEndingAddress))) {
		invalidParameter = true;
	}
	else if (hasAddressRequirements && baseAddress == 0) {
		uint64_t viewAlignment = effectiveAlignment < APIHooks::Common::kAllocationGranularity ? APIHooks::Common::kAllocationGranularity : effectiveAlignment;
		uint64_t placedAddress = APIHooks::Common::FindAddressForRequirements(proc, viewSize != 0 ? viewSize : APIHooks::Common::kAllocationGranularity, lowestStartingAddress, highestEndingAddress, viewAlignment);
		if (placedAddress != 0) addr = APIHooks::Common::MapViewOfFileImpl(proc, hFileMapping, offset, viewSize, placedAddress);
		else proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	}
	else {
		addr = APIHooks::Common::MapViewOfFileImpl(proc, hFileMapping, offset, viewSize, baseAddress);
	}

	if (addr == 0 && invalidParameter) proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("MapViewOfFile3(FileMapping: 0x{:X}, Process: 0x{:X}, BaseAddress: 0x{:X}, Offset: 0x{:X}, ViewSize: {}, AllocationType: 0x{:X}, PageProtection: 0x{:X}, ExtendedParameters: 0x{:X}, ParameterCount: {}{}) -> Address: 0x{:X}", hFileMapping, hProcess, baseAddress, offset, viewSize, allocationType, pageProtection, extendedParameters, parameterCount, extendedDescription.empty() ? "" : std::format(" [{}]", extendedDescription), addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("MapViewOfFile3 0x{:X} ({} bytes)", addr, viewSize), nlohmann::json{
		{"api", "MapViewOfFile3"}, {"section", hFileMapping}, {"address", addr}, {"size", viewSize},
		{"requestedBase", baseAddress}, {"offset", offset}, {"allocationType", allocationType},
		{"protect", pageProtection}, {"parameterCount", parameterCount}, {"cross_process", !target.isSelf}
	}.dump(), addr);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), addr);
}

/**
 * @brief Maps a file view at a requested base address.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MapViewOfFileEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_mapViewOfFileEx")) return;

	uint64_t hFileMappingObject = proc.GetFunctionArgument(0);
	uint32_t dwDesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t offsetHigh = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t offsetLow = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t numberOfBytesToMap = proc.GetFunctionArgument(4);
	uint64_t lpBaseAddress = proc.GetFunctionArgument(5);

	uint64_t fileOffset = (static_cast<uint64_t>(offsetHigh) << 32) | offsetLow;
	uint64_t addr = APIHooks::Common::MapViewOfFileImpl(proc, hFileMappingObject, fileOffset, numberOfBytesToMap, lpBaseAddress);

	proc.LogProcess(LogLevel::CodeHook, std::format("MapViewOfFileEx(hFileMappingObject: 0x{:X}, dwDesiredAccess: 0x{:X}, offset: 0x{:X}{:08X}, dwNumberOfBytesToMap: {}, lpBaseAddress: 0x{:X}) -> Address: 0x{:X}", hFileMappingObject, dwDesiredAccess, offsetHigh, offsetLow, numberOfBytesToMap, lpBaseAddress, addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("MapViewOfFileEx 0x{:X} ({} bytes)", addr, numberOfBytesToMap), nlohmann::json{
		{"api", "MapViewOfFileEx"}, {"section", hFileMappingObject}, {"address", addr}, {"size", numberOfBytesToMap}, {"requestedBase", lpBaseAddress}
	}.dump(), addr);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), addr);
}

/**
 * @brief Maps a file view.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MapViewOfFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_mapViewOfFile")) return;

	uint64_t hFileMappingObject = proc.GetFunctionArgument(0);
	uint32_t dwDesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t offsetHigh = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t offsetLow = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t numberOfBytesToMap = proc.GetFunctionArgument(4);

	uint64_t fileOffset = (static_cast<uint64_t>(offsetHigh) << 32) | offsetLow;
	uint64_t addr = APIHooks::Common::MapViewOfFileImpl(proc, hFileMappingObject, fileOffset, numberOfBytesToMap, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("MapViewOfFile(hFileMappingObject: 0x{:X}, dwDesiredAccess: 0x{:X}, offset: 0x{:X}{:08X}, dwNumberOfBytesToMap: {}) -> Address: 0x{:X}", hFileMappingObject, dwDesiredAccess, offsetHigh, offsetLow, numberOfBytesToMap, addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("MapViewOfFile 0x{:X} ({} bytes)", addr, numberOfBytesToMap), nlohmann::json{
		{"api", "MapViewOfFile"}, {"section", hFileMappingObject}, {"address", addr}, {"size", numberOfBytesToMap}
	}.dump(), addr);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), addr);
}

/**
 * @brief Moves a file using narrow paths.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MoveFileA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_moveFileA")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);

	std::string existingFileName = lpExistingFileName != 0 ? proc.ReadNullTerminatedString(lpExistingFileName) : "";
	std::string newFileName = lpNewFileName != 0 ? proc.ReadNullTerminatedString(lpNewFileName) : "";

	APIHooks::Common::MoveFileImpl(proc, "MoveFileA", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\")", lpExistingFileName, existingFileName, lpNewFileName, newFileName), existingFileName, newFileName, 0);
}

/**
 * @brief Moves a file using narrow paths and flags.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MoveFileExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_moveFileExA")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string existingFileName = lpExistingFileName != 0 ? proc.ReadNullTerminatedString(lpExistingFileName) : "";
	std::string newFileName = lpNewFileName != 0 ? proc.ReadNullTerminatedString(lpNewFileName) : "";

	APIHooks::Common::MoveFileImpl(proc, "MoveFileExA", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\"), dwFlags: 0x{:X}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, dwFlags), existingFileName, newFileName, dwFlags);
}

/**
 * @brief Moves a file using wide paths and flags.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MoveFileExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_moveFileExW")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string existingFileName = lpExistingFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpExistingFileName)) : "";
	std::string newFileName = lpNewFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpNewFileName)) : "";

	APIHooks::Common::MoveFileImpl(proc, "MoveFileExW", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\"), dwFlags: 0x{:X}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, dwFlags), existingFileName, newFileName, dwFlags);
}

/**
 * @brief Moves a file using wide paths.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MoveFileW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_moveFileW")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);

	std::string existingFileName = lpExistingFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpExistingFileName)) : "";
	std::string newFileName = lpNewFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpNewFileName)) : "";

	APIHooks::Common::MoveFileImpl(proc, "MoveFileW", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\")", lpExistingFileName, existingFileName, lpNewFileName, newFileName), existingFileName, newFileName, 0);
}

/**
 * @brief Moves a file using wide paths and flags.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MoveFileWithProgressW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_moveFileWithProgressW")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint64_t lpProgressRoutine = proc.GetFunctionArgument(2);
	uint64_t lpData = proc.GetFunctionArgument(3);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	std::string existingFileName = lpExistingFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpExistingFileName)) : "";
	std::string newFileName = lpNewFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpNewFileName)) : "";

	APIHooks::Common::MoveFileImpl(proc, "MoveFileWithProgressW", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\"), lpProgressRoutine: 0x{:X}, lpData: 0x{:X}, dwFlags: 0x{:X}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, lpProgressRoutine, lpData, dwFlags), existingFileName, newFileName, dwFlags);
}

/**
 * @brief Moves a file immediately using wide paths and flags.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MoveFileWithProgressTransactedW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_moveFileWithProgressTransactedW")) return;

	uint64_t lpExistingFileName = proc.GetFunctionArgument(0);
	uint64_t lpNewFileName = proc.GetFunctionArgument(1);
	uint64_t lpProgressRoutine = proc.GetFunctionArgument(2);
	uint64_t lpData = proc.GetFunctionArgument(3);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t hTransaction = proc.GetFunctionArgument(5);

	std::string existingFileName = lpExistingFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpExistingFileName)) : "";
	std::string newFileName = lpNewFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpNewFileName)) : "";

	// Transaction semantics are not modeled — same immediate-apply stance as CreateFileTransactedA/W
	APIHooks::Common::MoveFileImpl(proc, "MoveFileWithProgressTransactedW", std::format("lpExistingFileName: 0x{:X} (\"{}\"), lpNewFileName: 0x{:X} (\"{}\"), lpProgressRoutine: 0x{:X}, lpData: 0x{:X}, dwFlags: 0x{:X}, hTransaction: 0x{:X}", lpExistingFileName, existingFileName, lpNewFileName, newFileName, lpProgressRoutine, lpData, dwFlags, hTransaction), existingFileName, newFileName, dwFlags);
}

/**
 * @brief Converts a guest multibyte string to wide characters.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::MultiByteToWideChar(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_multiByteToWideChar")) return;

	UINT codePage = static_cast<UINT>(proc.GetFunctionArgument(0));
	DWORD dwFlags = static_cast<DWORD>(proc.GetFunctionArgument(1));
	uint64_t lpMultiByteStr = proc.GetFunctionArgument(2);
	int cbMultiByte = static_cast<int>(proc.GetFunctionArgument(3));
	uint64_t lpWideCharStr = proc.GetFunctionArgument(4);
	int cchWideChar = static_cast<int>(proc.GetFunctionArgument(5));

	auto logResult = [&](int result) {
		proc.LogProcess(LogLevel::CodeHook, std::format("MultiByteToWideChar(CodePage: {}, dwFlags: 0x{:X}, lpMultiByteStr: 0x{:X}, cbMultiByte: {}, lpWideCharStr: 0x{:X}, cchWideChar: {}) -> Characters written: {}", codePage, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar, result));
	};

	if (lpMultiByteStr == 0 || cbMultiByte == 0) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	if (lpMultiByteStr == lpWideCharStr) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	std::string sourceMultiByte;

	try {
		if (cbMultiByte == -1) {
			sourceMultiByte = proc.ReadNullTerminatedString(lpMultiByteStr);
			sourceMultiByte.push_back('\0');
		}
		else if (cbMultiByte > 0) {
			// cbMultiByte is guest-controlled too, so bound the source read by the same ceiling the
			// destination allocation below uses
			if (static_cast<size_t>(cbMultiByte) > APIHooks::Common::kMaxGuestStringChars) {
				logResult(0);
				APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
				return;
			}

			auto sourceBytes = proc.GetEngine()->ReadMemory(lpMultiByteStr, static_cast<uint64_t>(cbMultiByte));
			sourceMultiByte.assign(sourceBytes.begin(), sourceBytes.end());
		}
		else {
			logResult(0);
			APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
			return;
		}
	}
	catch (...) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	uint32_t effectiveCodePage = APIHooks::Common::ResolveEmulatedCodePage(codePage);

	int requiredSize = ::MultiByteToWideChar(
		effectiveCodePage,
		dwFlags,
		sourceMultiByte.c_str(),
		cbMultiByte,
		nullptr,
		0
	);

	if (requiredSize == 0) {
		proc.lastError = ::GetLastError();
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (cchWideChar == 0) {
		logResult(requiredSize);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), requiredSize);
		return;
	}

	if (lpWideCharStr == 0) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INSUFFICIENT_BUFFER);
		return;
	}

	if (requiredSize > cchWideChar) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INSUFFICIENT_BUFFER);
		return;
	}

	size_t outputChars = static_cast<size_t>(requiredSize);

	if (outputChars > APIHooks::Common::kMaxGuestStringChars) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	int written = 0;

	try {
		std::vector<WChar> output(outputChars, L'\0');
		written = ::MultiByteToWideChar(
			effectiveCodePage,
			dwFlags,
			sourceMultiByte.c_str(),
			cbMultiByte,
			output.data(),
			requiredSize
		);

		if (written == 0) {
			proc.lastError = ::GetLastError();
			logResult(0);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}

		std::vector<uint8_t> outputBytes(static_cast<size_t>(written) * sizeof(WChar));
		std::memcpy(outputBytes.data(), output.data(), outputBytes.size());
		proc.GetEngine()->WriteMemory(lpWideCharStr, outputBytes);
	}
	catch (const std::exception&) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	logResult(written);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), written);
}

/**
 * @brief Creates a handle for a process identifier.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openProcess")) return;

	uint32_t dwDesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	bool bInheritHandle = static_cast<bool>(proc.GetFunctionArgument(1));
	uint32_t dwProcessId = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	WindowsProcess* target = proc.windowsSystem->GetProcess(dwProcessId);
	std::string knownName = target ? std::string() : proc.windowsSystem->ResolveKnownSystemProcessName(dwProcessId);
	bool resolved = target != nullptr || !knownName.empty();

	uint32_t hProcess = proc.windowsSystem->CreateHandle(Handle::Type::Process, target);
	proc.windowsSystem->GetHandle(hProcess)->name = knownName.empty()
		? std::format("pid:{}", dwProcessId) : std::format("pid:{} ({})", dwProcessId, knownName);

	proc.LogProcess(LogLevel::CodeHook, std::format("OpenProcess(dwDesiredAccess: 0x{:X}, bInheritHandle: {}, dwProcessId: {}) -> Handle: 0x{:X} (resolved: {})", dwDesiredAccess, bInheritHandle, dwProcessId, hProcess, resolved), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("OpenProcess pid {}", dwProcessId), nlohmann::json{
		{"api", "OpenProcess"}, {"targetPid", dwProcessId}, {"access", dwDesiredAccess},
		{"cross_process", dwProcessId != proc.processPid}, {"resolved", resolved}, {"targetName", knownName}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hProcess);
}

/**
 * @brief Logs a narrow debug string.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OutputDebugStringA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_outputDebugStringA")) return;

	uint64_t stringAddr = proc.GetFunctionArgument(0);
	proc.LogProcess(LogLevel::CodeHook, std::format("OutputDebugStringA(lpOutputString: \"{}\")", Utils::SanitizeString(proc.ReadNullTerminatedString(stringAddr))));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Logs a wide debug string.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OutputDebugStringW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_outputDebugStringW")) return;

	uint64_t stringAddr = proc.GetFunctionArgument(0);
	std::string text = stringAddr != 0 ? Utils::SanitizeString(Utils::WStringToString(proc.ReadNullTerminatedWString(stringAddr))) : "";
	proc.LogProcess(LogLevel::CodeHook, std::format("OutputDebugStringW(lpOutputString: \"{}\")", text));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Formats a narrow string into guest memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WsprintfA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_wsprintfA")) return;

	uint64_t destAddr = proc.GetFunctionArgument(0);
	uint64_t fmtAddr = proc.GetFunctionArgument(1);
	std::string fmt = proc.ReadNullTerminatedString(fmtAddr);

	uint32_t nextArgIndex = 2;
	std::string finalResult = APIHooks::Common::FormatStdioStringFrom(proc, fmt, [&](size_t bytesToPull) -> uint64_t {
		if (proc.Is64Mode() || bytesToPull <= 4)
			return proc.GetFunctionArgument(nextArgIndex++);

		uint64_t low = proc.GetFunctionArgument(nextArgIndex++) & 0xFFFFFFFFu;
		uint64_t high = proc.GetFunctionArgument(nextArgIndex++) & 0xFFFFFFFFu;
		return low | (high << 32);
	});

	proc.GetEngine()->WriteMemory(destAddr, std::vector<uint8_t>(finalResult.begin(), finalResult.end()));
	proc.GetEngine()->WriteMemory<uint8_t>(destAddr + finalResult.length(), 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("wsprintfA(lpOut: 0x{:X} (\"{}\"), lpFmt: 0x{:X} (\"{}\")) -> Length: {}", destAddr, Utils::SanitizeString(finalResult), fmtAddr, Utils::SanitizeString(fmt), finalResult.length()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(finalResult.length()));
}

/**
 * @brief Fails the information query with an invalid handle error.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::QueryInformationJobObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queryInformationJobObject")) return;

	uint64_t hJob = proc.GetFunctionArgument(0);
	uint32_t JobObjectInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpJobObjectInformation = proc.GetFunctionArgument(2);
	uint32_t cbJobObjectInformationLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpReturnLength = proc.GetFunctionArgument(4);

	proc.lastError = ERROR_INVALID_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("QueryInformationJobObject(hJob: 0x{:X}, JobObjectInformationClass: 0x{:X}, lpJobObjectInformation: 0x{:X}, cbJobObjectInformationLength: 0x{:X}, lpReturnLength: 0x{:X}) -> Success: 0", hJob, JobObjectInformationClass, lpJobObjectInformation, cbJobObjectInformationLength, lpReturnLength));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
}

/**
 * @brief Reports a counter derived from executed cycles.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::QueryPerformanceCounter(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queryPerformanceCounter")) return;

	uint64_t lpPerformanceCount = proc.GetFunctionArgument(0);

	uint64_t counterValue = proc.windowsSystem->processes[proc.windowsSystem->currentActiveProcessId].get()->totalCyclesExecuted / 10;

	if (lpPerformanceCount != 0)
		proc.GetEngine()->WriteMemory<uint64_t>(lpPerformanceCount, counterValue);
	else
		proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("QueryPerformanceCounter(lpPerformanceCount: 0x{:X} ({})) -> Success: 1", lpPerformanceCount, counterValue), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "QueryPerformanceCounter() call", nlohmann::json{
		{"api", "QueryPerformanceCounter"}, {"technique", "timing_check"}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Reports the emulated performance counter frequency.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::QueryPerformanceFrequency(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queryPerformanceFrequency")) return;

	uint64_t lpFrequency = proc.GetFunctionArgument(0);
	constexpr uint64_t frequency = 10'000'000; // 10 MHz, matching APIHooks::Ntdll::RtlQueryPerformanceFrequency

	if (lpFrequency != 0)
		proc.GetEngine()->WriteMemory<uint64_t>(lpFrequency, frequency);

	proc.LogProcess(LogLevel::CodeHook, std::format("QueryPerformanceFrequency(lpFrequency: 0x{:X} ({})) -> Success: 1", lpFrequency, frequency), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Dispatches a guest exception or terminates the process.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::RaiseException(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_raiseException")) return;

	uint32_t dwExceptionCode = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t dwExceptionFlags = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t nNumberOfArguments = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpArguments = proc.GetFunctionArgument(3);

	// The system clears bit 28 of dwExceptionCode for reserved purposes
	dwExceptionCode &= ~(1 << 28);

	if (nNumberOfArguments > EXCEPTION_MAXIMUM_PARAMETERS)
		nNumberOfArguments = EXCEPTION_MAXIMUM_PARAMETERS;
		
	std::vector<uint64_t> args;
	if (lpArguments != 0 && nNumberOfArguments > 0) {
		for (uint32_t i = 0; i < nNumberOfArguments; ++i) {
			uint64_t arg = proc.Is64Mode() 
				? proc.GetEngine()->ReadMemory<uint64_t>(lpArguments + i * 8) 
				: static_cast<uint64_t>(proc.GetEngine()->ReadMemory<uint32_t>(lpArguments + i * 4));
			args.push_back(arg);
		}
	}

	uint32_t tid = proc.GetCurrentThreadId();

	uint64_t rip = proc.ExtractReturnAddress();
	uint64_t sp = proc.GetEngine()->ReadRegister<uint64_t>(proc.GetModeRegister(RegId::SP));

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::IP), rip);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::SP), sp + (proc.Is64Mode() ? 8 : 4));

	proc.LogProcess(LogLevel::CodeHook, std::format("RaiseException(dwExceptionCode: 0x{:X}, dwExceptionFlags: 0x{:X}, nNumberOfArguments: {}, lpArguments: 0x{:X})", dwExceptionCode, dwExceptionFlags, nNumberOfArguments, lpArguments));

	// Dispatch the exception
	ExceptionDispatcher dispatcher(proc);
	bool handled = dispatcher.DispatchException(tid, dwExceptionCode, rip, dwExceptionFlags, args);

	// If handled, prevent FinishHook from running because ExceptionDispatcher already modified the context
	if (handled) {
		proc.processInfo.isContextSwitching = true;
	}
	// If not handled, terminate the process
	else {
		proc.LogProcess(LogLevel::Fatal, "Unhandled exception in RaiseException. Terminating process.");
		proc.processInfo.programExited = true;
		proc.processInfo.exitCode = dwExceptionCode;
		proc.GetEngine()->Stop();
	}
}

/**
 * @brief Reads from standard input, a file, or a disk device.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ReadFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_readFile")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint32_t nNumberOfBytesToRead = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpNumberOfBytesRead = proc.GetFunctionArgument(3);
	uint64_t lpOverlapped = proc.GetFunctionArgument(4);

	std::string targetPath;
	bool success = false;
	DWORD actuallyRead = 0;

	if (hFile == proc.processInfo.config.stdinHandle) {
		std::string stdinBytes;
		if (!APIHooks::Common::TryReadStdin(proc, nNumberOfBytesToRead, stdinBytes)) return; // Paused — hook re-enters on resume

		success = true;
		actuallyRead = static_cast<DWORD>(stdinBytes.size());
		if (!stdinBytes.empty() && lpBuffer != 0) {
			proc.GetEngine()->WriteMemory(lpBuffer, std::vector<uint8_t>(stdinBytes.begin(), stdinBytes.end()));
		}
		targetPath = "CONIN$";
	} else if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::File) {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		targetPath = vfsFile->virtualPath;
		MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile);

		if (file == nullptr) {
			proc.lastError = ERROR_INVALID_HANDLE;
		} else if (nNumberOfBytesToRead > 0 && lpBuffer != 0) {
			// Reading past the end is a success returning zero bytes on real Windows, not an error
			uint64_t available = file->position < file->content.size() ? file->content.size() - file->position : 0;
			actuallyRead = static_cast<DWORD>(available < nNumberOfBytesToRead ? available : nNumberOfBytesToRead);
			success = true;

			if (actuallyRead > 0) {
				std::vector<uint8_t> bytes(file->content.begin() + static_cast<size_t>(file->position), file->content.begin() + static_cast<size_t>(file->position) + actuallyRead);
				file->position += actuallyRead;
				vfsFile->currentPosition = file->position;
				proc.GetEngine()->WriteMemory(lpBuffer, bytes);
			}
		} else {
			// A zero-length read is a legitimate no-op success per MSDN, not an error
			success = true;
		}
	} else if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::Device) {
		auto* device = reinterpret_cast<DeviceState*>(h->payload);
		const DiskInfo& disk = proc.windowsSystem->systemInfo.disks[device->diskIndex];
		targetPath = std::format("\\\\.\\PhysicalDrive{}@0x{:X}", disk.deviceIndex, device->baseOffset + device->position);

		// Real Windows also returns success-with-zero-bytes past the device's own end
		uint64_t deviceLength = disk.sizeBytes > device->baseOffset ? disk.sizeBytes - device->baseOffset : 0;
		uint64_t available = device->position < deviceLength ? deviceLength - device->position : 0;
		actuallyRead = static_cast<DWORD>((std::min)(available, static_cast<uint64_t>(nNumberOfBytesToRead)));
		success = true;

		if (actuallyRead > 0 && lpBuffer != 0) {
			std::vector<uint8_t> bytes = APIHooks::Common::ReadDiskBytes(proc, device->diskIndex, device->baseOffset + device->position, actuallyRead);
			device->position += actuallyRead;
			proc.GetEngine()->WriteMemory(lpBuffer, bytes);
		}
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	if (lpNumberOfBytesRead != 0) {
		proc.GetEngine()->WriteMemory(lpNumberOfBytesRead, static_cast<uint32_t>(actuallyRead));
	}

	if (success) proc.lastError = ERROR_SUCCESS;

	proc.LogProcess(LogLevel::CodeHook, std::format("ReadFile(hFile: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfBytesToRead: 0x{:X}, lpNumberOfBytesRead: 0x{:X}, lpOverlapped: 0x{:X}) -> Success: {} (Bytes read: 0x{:X})", hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped, success ? 1 : 0, actuallyRead), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("ReadFile \"{}\" ({} bytes)", targetPath, actuallyRead), nlohmann::json{
		{"api", "ReadFile"}, {"handle", hFile}, {"path", targetPath}, {"bytesRead", actuallyRead}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Removes a directory using a narrow path.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::RemoveDirectoryA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_removeDirectoryA")) return;

	uint64_t lpPathName = proc.GetFunctionArgument(0);

	std::string pathName = lpPathName != 0 ? proc.ReadNullTerminatedString(lpPathName) : "";

	APIHooks::Common::RemoveDirectoryImpl(proc, "RemoveDirectoryA", std::format("lpPathName: 0x{:X} (\"{}\")", lpPathName, pathName), pathName);
}

/**
 * @brief Removes a directory using a wide path.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::RemoveDirectoryW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_removeDirectoryW")) return;

	uint64_t lpPathName = proc.GetFunctionArgument(0);

	std::string pathName = lpPathName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpPathName)) : "";

	APIHooks::Common::RemoveDirectoryImpl(proc, "RemoveDirectoryW", std::format("lpPathName: 0x{:X} (\"{}\")", lpPathName, pathName), pathName);
}

/**
 * @brief Removes a registered vectored continue handler.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::RemoveVectoredContinueHandler(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_removeVectoredContinueHandler")) return;

	uint64_t Handle = proc.GetFunctionArgument(0);
	auto& list = proc.processInfo.vectoredContinueHandlers;

	uint32_t removed = 0;
	for (size_t i = 0; i < list.size(); ++i) {
		if (list[i].handle == static_cast<uint32_t>(Handle)) {
			list.erase(list.begin() + i);
			removed = 1;
			break;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RemoveVectoredContinueHandler(Handle: 0x{:X}) -> Success: {}", Handle, removed));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)removed);
}

/**
 * @brief Removes a registered vectored exception handler.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::RemoveVectoredExceptionHandler(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_removeVectoredExceptionHandler")) return;

	uint64_t Handle = proc.GetFunctionArgument(0);
	auto& list = proc.processInfo.vectoredExceptionHandlers;

	uint32_t removed = 0;
	for (size_t i = 0; i < list.size(); ++i) {
		if (list[i].handle == static_cast<uint32_t>(Handle)) {
			list.erase(list.begin() + i);
			removed = 1;
			break;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RemoveVectoredExceptionHandler(Handle: 0x{:X}) -> Success: {}", Handle, removed));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)removed);
}

/**
 * @brief Sets the process last-error value.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetLastError(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setLastError")) return;

	uint32_t dwErrCode = static_cast<uint32_t>(proc.GetFunctionArgument(0));

	proc.LogProcess(LogLevel::CodeHook, std::format("SetLastError(dwErrCode: 0x{:X})", dwErrCode));
	proc.lastError = dwErrCode;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
}

/**
 * @brief Updates a standard handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetStdHandle(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setStdHandle")) return;

	uint32_t nStdHandle = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t hHandle = proc.GetFunctionArgument(1);

	bool success = true;

	if (nStdHandle == STD_INPUT_HANDLE)
		proc.processInfo.config.stdinHandle = hHandle;
	else if (nStdHandle == STD_OUTPUT_HANDLE)
		proc.processInfo.config.stdoutHandle = hHandle;
	else if (nStdHandle == STD_ERROR_HANDLE)
		proc.processInfo.config.stderrHandle = hHandle;
	else {
		success = false;
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetStdHandle(nStdHandle: 0x{:X}, hHandle: 0x{:X}) -> Success: {}", nStdHandle, hHandle, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Applies a context to the selected thread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetThreadContext(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setThreadContext")) return;

	uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpContext = proc.GetFunctionArgument(1);

	bool isCurrentThread = (static_cast<int32_t>(hThread) == -2);
	WindowsThread* target = nullptr;

	if (!isCurrentThread) {
		if (Handle* h = proc.windowsSystem->GetHandle(hThread); h && h->type == Handle::Type::Thread && h->payload) {
			target = reinterpret_cast<WindowsThread*>(h->payload);
			isCurrentThread = (target->tid == proc.GetCurrentThreadId());
		}
	}

	bool success = (isCurrentThread || target != nullptr) && lpContext != 0;

	if (success) {
		WindowsThread* activeThread = proc.GetThread(proc.GetCurrentThreadId());

		if (!isCurrentThread) {
			activeThread->SaveContext();
			target->RestoreContext();
		}

		if (proc.Is64Mode())
			proc.ApplyCONTEXT(proc.GetEngine()->ReadMemory<CONTEXT64>(lpContext));
		else
			proc.ApplyCONTEXT32(proc.GetEngine()->ReadMemory<CONTEXT32>(lpContext));

		if (!isCurrentThread) {
			target->SaveContext();
			activeThread->RestoreContext();
		}
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetThreadContext(hThread: 0x{:X}, lpContext: 0x{:X}) -> Success: {}", hThread, lpContext, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Updates the current thread error mode.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetThreadErrorMode(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setThreadErrorMode")) return;

	uint32_t dwNewMode = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpOldMode = proc.GetFunctionArgument(1);

	constexpr uint32_t kValidModeBits = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;

	WindowsThread* thread = proc.GetThread(proc.GetCurrentThreadId());
	uint32_t oldMode = thread != nullptr ? thread->errorMode : 0;
	bool success = (dwNewMode & ~kValidModeBits) == 0 && thread != nullptr;

	if (success) {
		if (lpOldMode != 0)
			proc.GetEngine()->WriteMemory<uint32_t>(lpOldMode, oldMode);

		thread->errorMode = dwNewMode;
		proc.lastError = ERROR_SUCCESS;
	}
	else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetThreadErrorMode(dwNewMode: 0x{:X}, lpOldMode: 0x{:X} (0x{:X})) -> Success: {}", dwNewMode, lpOldMode, oldMode, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Updates the selected thread priority.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetThreadPriority(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setThreadPriority")) return;

	uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	int32_t nPriority = static_cast<int32_t>(static_cast<uint32_t>(proc.GetFunctionArgument(1)));

	WindowsThread* target = APIHooks::Common::ResolveThreadHandle(proc, hThread);
	bool success = target != nullptr;

	if (success) {
		target->priority = nPriority;
		proc.lastError = ERROR_SUCCESS;
	}
	else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetThreadPriority(hThread: 0x{:X}, nPriority: {}) -> Success: {}", hThread, nPriority, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Replaces the top-level exception filter.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetUnhandledExceptionFilter(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setUnhandledExceptionFilter")) return;

	uint64_t lpTopLevelExceptionFilter = proc.GetFunctionArgument(0);
	uint64_t previous = proc.processInfo.unhandledExceptionFilter;
	proc.processInfo.unhandledExceptionFilter = lpTopLevelExceptionFilter;

	proc.LogProcess(LogLevel::CodeHook, std::format("SetUnhandledExceptionFilter(lpTopLevelExceptionFilter: 0x{:X}) -> Previous filter: 0x{:X}", lpTopLevelExceptionFilter, previous));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), previous);
}

/**
 * @brief Reports that event monitoring is unavailable.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetWinEventHook(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setWinEventHook")) return;

	uint32_t eventMin = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t eventMax = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t pfnWinEventProc = proc.GetFunctionArgument(3);

	proc.LogProcess(LogLevel::CodeHook, std::format("SetWinEventHook(eventMin: 0x{:X}, eventMax: 0x{:X}, pfnWinEventProc: 0x{:X}) -> NULL (no event monitoring)", eventMin, eventMax, pfnWinEventProc), CATEGORY_WINDOW);
	proc.DispatchTelemetry(CATEGORY_WINDOW, std::format("SetWinEventHook(0x{:X}-0x{:X})", eventMin, eventMax), nlohmann::json{
		{"api", "SetWinEventHook"}, {"technique", "win_event_hook"}, {"eventMin", eventMin}, {"eventMax", eventMax}, {"pfnWinEventProc", pfnWinEventProc}
	});
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Calls the top-level filter and returns its disposition.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::UnhandledExceptionFilter(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_unhandledExceptionFilter")) return;

	uint64_t ExceptionInfo = proc.GetFunctionArgument(0);
	uint64_t topLevelFilter = proc.processInfo.unhandledExceptionFilter;

	int64_t result = EXCEPTION_EXECUTE_HANDLER;

	if (topLevelFilter != 0) {
		bool escaped = false;
		uint64_t filterResult = proc.CallGuestCallback(topLevelFilter, { ExceptionInfo }, &escaped);

		if (!escaped && static_cast<int32_t>(filterResult) != EXCEPTION_CONTINUE_SEARCH)
			result = static_cast<int32_t>(filterResult);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("UnhandledExceptionFilter(ExceptionInfo: 0x{:X}) -> Disposition: {}", ExceptionInfo, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(result));
}

/**
 * @brief Stores the final view contents and removes the view.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::UnmapViewOfFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_unmapViewOfFile")) return;

	uint64_t lpBaseAddress = proc.GetFunctionArgument(0);
	uint64_t success = 0;

	auto viewIt = proc.sectionViews.find(lpBaseAddress);
	if (viewIt != proc.sectionViews.end()) {
		auto sectionIt = proc.sections.find(viewIt->second.sectionHandle);
		if (sectionIt != proc.sections.end()) {
			auto& section = sectionIt->second;
			std::vector<uint8_t> finalBytes = proc.GetEngine()->ReadMemory(lpBaseAddress, viewIt->second.size);
			proc.DispatchMemoryDump(lpBaseAddress, finalBytes.size(), "UnmapViewOfFile final content");

			uint64_t viewOffset = viewIt->second.offset;
			if (viewOffset == 0 && finalBytes.size() >= section.lastViewBytes.size()) {
				section.lastViewBytes = std::move(finalBytes);
			}
			else {
				if (section.lastViewBytes.size() < viewOffset + finalBytes.size()) {
					section.lastViewBytes.resize(static_cast<size_t>(viewOffset + finalBytes.size()), 0);
				}
				std::copy(finalBytes.begin(), finalBytes.end(), section.lastViewBytes.begin() + static_cast<size_t>(viewOffset));
			}

			success = 1;
		}
		proc.sectionViews.erase(viewIt);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("UnmapViewOfFile(lpBaseAddress: 0x{:X}) -> Success: {}", lpBaseAddress, success), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("UnmapViewOfFile 0x{:X}", lpBaseAddress), nlohmann::json{
		{"api", "UnmapViewOfFile"}, {"address", lpBaseAddress}, {"success", success != 0}
	}.dump(), lpBaseAddress);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success);
}

/**
 * @brief Allocates memory with extended address requirements.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualAlloc2(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualAlloc2")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t baseAddress = proc.GetFunctionArgument(1);
	uint64_t size = proc.GetFunctionArgument(2);
	uint32_t allocationType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t pageProtection = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t extendedParameters = proc.GetFunctionArgument(5);
	uint32_t parameterCount = static_cast<uint32_t>(proc.GetFunctionArgument(6));

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);

	uint64_t lowestStartingAddress = 0;
	uint64_t highestEndingAddress = 0;
	uint64_t requestedAlignment = 0;
	std::string extendedDescription;
	bool parametersUnderstood = APIHooks::Common::ReadExtendedMemoryParameters(proc, extendedParameters, parameterCount, lowestStartingAddress, highestEndingAddress, requestedAlignment, extendedDescription);

	// MSDN (MEM_ADDRESS_REQUIREMENTS): an Alignment of 0 means the system's allocation granularity
	uint64_t effectiveAlignment = requestedAlignment != 0 ? requestedAlignment : APIHooks::Common::kAllocationGranularity;
	bool hasAddressRequirements = lowestStartingAddress != 0 || highestEndingAddress != 0 || requestedAlignment != 0;

	const bool isReservePlaceholder = (allocationType & MEM_RESERVE_PLACEHOLDER) != 0;
	const bool isReplacePlaceholder = (allocationType & MEM_REPLACE_PLACEHOLDER) != 0;
	uint32_t coreAllocationType = allocationType & ~(MEM_RESERVE_PLACEHOLDER | MEM_REPLACE_PLACEHOLDER | MEM_COALESCE_PLACEHOLDERS | MEM_PRESERVE_PLACEHOLDER);

	uint64_t addr = 0;
	bool invalidParameter = false;

	if (!parametersUnderstood) {
		// Better to fail the call the way Windows fails an unsupported extended parameter than to
		// hand back an allocation that violates a constraint the caller is relying on
		invalidParameter = true;
	}
	else if (hasAddressRequirements && baseAddress != 0 &&
		((baseAddress % effectiveAlignment) != 0 ||
		 baseAddress < lowestStartingAddress ||
		 (highestEndingAddress != 0 && size != 0 && baseAddress + size - 1 > highestEndingAddress))) {
		invalidParameter = true;
	}
	// MSDN: MEM_RESERVE_PLACEHOLDER requires MEM_RESERVE and PAGE_NOACCESS, and must not commit
	else if (isReservePlaceholder && ((coreAllocationType & MEM_COMMIT) != 0 || (coreAllocationType & MEM_RESERVE) == 0)) {
		invalidParameter = true;
	}
	// MSDN: MEM_REPLACE_PLACEHOLDER requires a base address - it names the placeholder to replace
	else if (isReplacePlaceholder && baseAddress == 0) {
		invalidParameter = true;
	}
	else if (isReplacePlaceholder && (coreAllocationType & MEM_COMMIT) == 0 && size != 0 &&
		proc.processInfo.userAllocator->IsInRange(baseAddress)) {
		uint64_t alignedBase = Utils::AlignDown(baseAddress, 0x1000);
		proc.processInfo.userAllocator->AllocateAt(alignedBase, Utils::AlignUp((baseAddress - alignedBase) + size, 0x1000));
		addr = alignedBase;
	}
	else if (hasAddressRequirements && baseAddress == 0) {
		uint64_t placedAddress = APIHooks::Common::FindAddressForRequirements(proc, size, lowestStartingAddress, highestEndingAddress, effectiveAlignment);
		if (placedAddress != 0) addr = APIHooks::Common::VirtualAllocImpl(proc, placedAddress, size, coreAllocationType, pageProtection);
	}
	else {
		addr = APIHooks::Common::VirtualAllocImpl(proc, baseAddress, size, coreAllocationType, pageProtection);
	}

	bool isRwx = (pageProtection & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE;

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualAlloc2(Process: 0x{:X}, BaseAddress: 0x{:X}, Size: 0x{:X}, AllocationType: 0x{:X}, PageProtection: 0x{:X}, ExtendedParameters: 0x{:X}, ParameterCount: {}{}) -> Address: 0x{:X}", hProcess, baseAddress, size, allocationType, pageProtection, extendedParameters, parameterCount, extendedDescription.empty() ? "" : std::format(" [{}]", extendedDescription), addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("VirtualAlloc2 0x{:X} ({} bytes){}", addr, size, isRwx ? " -> RWX" : ""), nlohmann::json{
		{"api", "VirtualAlloc2"}, {"address", addr}, {"size", size}, {"allocationType", allocationType},
		{"protect", pageProtection}, {"isRwx", isRwx}, {"parameterCount", parameterCount},
		{"reservePlaceholder", isReservePlaceholder}, {"replacePlaceholder", isReplacePlaceholder},
		{"cross_process", !target.isSelf}
	}.dump(), addr);

	if (addr == 0) {
		proc.lastError = invalidParameter ? ERROR_INVALID_PARAMETER : ERROR_NOT_ENOUGH_MEMORY;
	} else {
		if (isRwx) proc.DispatchMemoryDump(addr, size, "VirtualAlloc2 RWX");
		if (APIHooks::Common::IsExecutableProtect(pageProtection)) proc.MarkDirtyWrite(addr, size);
	}
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), addr);
}

/**
 * @brief Allocates memory and records the target process.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualAllocEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualAllocEx")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpAddress = proc.GetFunctionArgument(1);
	uint64_t dwSize = proc.GetFunctionArgument(2);
	uint32_t flAllocationType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t flProtect = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t addr = APIHooks::Common::VirtualAllocImpl(proc, lpAddress, dwSize, flAllocationType, flProtect);
	bool isRwx = (flProtect & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE;

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualAllocEx(hProcess: 0x{:X}, lpAddress: 0x{:X}, dwSize: 0x{:X}, flAllocationType: 0x{:X}, flProtect: 0x{:X}) -> Address: 0x{:X}", hProcess, lpAddress, dwSize, flAllocationType, flProtect, addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("VirtualAllocEx 0x{:X} ({} bytes){}", addr, dwSize, isRwx ? " -> RWX" : ""), nlohmann::json{
		{"api", "VirtualAllocEx"}, {"address", addr}, {"size", dwSize}, {"allocationType", flAllocationType},
		{"protect", flProtect}, {"isRwx", isRwx}, {"cross_process", !target.isSelf}, {"resolved", target.isSelf}
	}.dump(), addr);

	if (addr == 0) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	} else {
		if (isRwx) proc.DispatchMemoryDump(addr, dwSize, "VirtualAllocEx RWX");
		if (APIHooks::Common::IsExecutableProtect(flProtect)) proc.MarkDirtyWrite(addr, dwSize);
	}
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), addr);
}

/**
 * @brief Allocates memory in the current process.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualAlloc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualAlloc")) return;

	uint64_t lpAddress = proc.GetFunctionArgument(0);
	uint64_t dwSize = proc.GetFunctionArgument(1);
	uint32_t flAllocationType = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t flProtect = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	uint64_t addr = APIHooks::Common::VirtualAllocImpl(proc, lpAddress, dwSize, flAllocationType, flProtect);
	bool isRwx = (flProtect & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE;

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualAlloc(lpAddress: 0x{:X}, dwSize: 0x{:X}, flAllocationType: 0x{:X}, flProtect: 0x{:X}) -> Address: 0x{:X}", lpAddress, dwSize, flAllocationType, flProtect, addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("VirtualAlloc 0x{:X} ({} bytes){}", addr, dwSize, isRwx ? " -> RWX" : ""), nlohmann::json{
		{"api", "VirtualAlloc"}, {"address", addr}, {"size", dwSize}, {"allocationType", flAllocationType},
		{"protect", flProtect}, {"isRwx", isRwx}
	}.dump(), addr);

	if (addr == 0) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	} else {
		if (isRwx) proc.DispatchMemoryDump(addr, dwSize, "VirtualAlloc RWX");
		if (APIHooks::Common::IsExecutableProtect(flProtect)) proc.MarkDirtyWrite(addr, dwSize);
	}
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), addr);
}

/**
 * @brief Frees or decommits memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualFree(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualFree")) return;

	uint64_t lpAddress = proc.GetFunctionArgument(0);
	uint64_t dwSize = proc.GetFunctionArgument(1);
	uint32_t dwFreeType = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	uint64_t success = APIHooks::Common::VirtualFreeImpl(proc, lpAddress, dwSize, dwFreeType) ? 1 : 0;

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualFree(lpAddress: 0x{:X}, dwSize: 0x{:X}, dwFreeType: 0x{:X}) -> Success: {}", lpAddress, dwSize, dwFreeType, success), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("VirtualFree 0x{:X} ({} bytes)", lpAddress, dwSize), nlohmann::json{
		{"api", "VirtualFree"}, {"address", lpAddress}, {"size", dwSize}, {"freeType", dwFreeType},
		{"success", success != 0}
	}.dump(), lpAddress);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success);
}

/**
 * @brief Changes memory protection and records the target process.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualProtectEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualProtectEx")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpAddress = proc.GetFunctionArgument(1);
	uint64_t dwSize = proc.GetFunctionArgument(2);
	uint64_t flNewProtect = proc.GetFunctionArgument(3);
	uint64_t oldProtect = 0, lpflOldProtect = proc.GetFunctionArgument(4);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t success = 0;

	if (lpflOldProtect != 0) {
		try {
			oldProtect = WindowsProcess::TranslateUnicornMemoryProtect(proc.GetEngine()->ProtectMemory(lpAddress, dwSize, WindowsProcess::TranslateWindowsMemoryProtect(flNewProtect)));
			proc.GetEngine()->WriteMemory<uint32_t>(lpflOldProtect, oldProtect);
			success = 1;
		} catch (const std::exception&) {
			proc.lastError = ERROR_INVALID_PARAMETER;
		}
	} else {
		proc.lastError = ERROR_NOACCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualProtectEx(hProcess: 0x{:X}, lpAddress: 0x{:X}, dwSize: {}, flNewProtect: {}, lpflOldProtect: 0x{:X}) -> Success: {}", hProcess, lpAddress, dwSize, flNewProtect, lpflOldProtect, success), CATEGORY_MEMORY);

	bool isRwx = (flNewProtect & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE;
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("VirtualProtectEx 0x{:X} ({} bytes){}", lpAddress, dwSize, isRwx ? " -> RWX" : ""), nlohmann::json{
		{"api", "VirtualProtectEx"}, {"address", lpAddress}, {"size", dwSize}, {"newProtect", flNewProtect},
		{"isRwx", isRwx}, {"success", success != 0}, {"cross_process", !target.isSelf}, {"resolved", target.isSelf}
	}.dump(), lpAddress);

	if (success != 0 && APIHooks::Common::IsExecutableProtect(static_cast<uint32_t>(flNewProtect))) proc.MarkDirtyWrite(lpAddress, dwSize);

	if (isRwx && success != 0) {
		proc.DispatchMemoryDump(lpAddress, dwSize, "VirtualProtectEx RWX");
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)success);
}

/**
 * @brief Changes memory protection.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualProtect(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualProtect")) return;

	uint64_t lpAddress = proc.GetFunctionArgument(0);
	uint64_t dwSize = proc.GetFunctionArgument(1);
	uint64_t flNewProtect = proc.GetFunctionArgument(2);
	uint64_t oldProtect = 0, lpflOldProtect = proc.GetFunctionArgument(3);

	uint64_t success = 0;

	if (lpflOldProtect != 0) {
		try {
			oldProtect = WindowsProcess::TranslateUnicornMemoryProtect(proc.GetEngine()->ProtectMemory(lpAddress, dwSize, WindowsProcess::TranslateWindowsMemoryProtect(flNewProtect)));
			proc.GetEngine()->WriteMemory<uint32_t>(lpflOldProtect, oldProtect);
			success = 1;
		} catch (const std::exception&) {
			proc.lastError = ERROR_INVALID_PARAMETER;
		}
	} else {
		proc.lastError = ERROR_NOACCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualProtect(lpAddress: 0x{:X}, dwSize: {}, flNewProtect: {}, lpflOldProtect: 0x{:X} ({})) -> Success: {}", lpAddress, dwSize, flNewProtect, lpflOldProtect, oldProtect, success), CATEGORY_MEMORY);

	bool isRwx = (flNewProtect & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE;
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("VirtualProtect 0x{:X} ({} bytes){}", lpAddress, dwSize, isRwx ? " -> RWX" : ""), nlohmann::json{
		{"api", "VirtualProtect"}, {"address", lpAddress}, {"size", dwSize},
		{"newProtect", flNewProtect}, {"isRwx", isRwx}, {"success", success != 0}
	}.dump(), lpAddress);

	if (isRwx && success != 0) {
		proc.DispatchMemoryDump(lpAddress, dwSize, "VirtualProtect RWX");
	}
	if (success != 0 && APIHooks::Common::IsExecutableProtect(static_cast<uint32_t>(flNewProtect))) proc.MarkDirtyWrite(lpAddress, dwSize);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)success);
}

/**
 * @brief Writes memory information for an address.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualQuery(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualQuery")) return;

	uint64_t lpAddress = proc.GetFunctionArgument(0);
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint64_t dwLength = proc.GetFunctionArgument(2);

	uint64_t written = APIHooks::Common::VirtualQueryImpl(proc, lpAddress, lpBuffer, dwLength);
	if (written == 0) proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualQuery(lpAddress: 0x{:X}, lpBuffer: 0x{:X}, dwLength: 0x{:X}) -> Size: 0x{:X}", lpAddress, lpBuffer, dwLength, written), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), written);
}

/**
 * @brief Writes current-process memory information for an address.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualQueryEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualQueryEx")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpAddress = proc.GetFunctionArgument(1);
	uint64_t lpBuffer = proc.GetFunctionArgument(2);
	uint64_t dwLength = proc.GetFunctionArgument(3);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t written = APIHooks::Common::VirtualQueryImpl(proc, lpAddress, lpBuffer, dwLength);
	if (written == 0) proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualQueryEx(hProcess: 0x{:X}, lpAddress: 0x{:X}, lpBuffer: 0x{:X}, dwLength: 0x{:X}) -> Size: 0x{:X}{}", hProcess, lpAddress, lpBuffer, dwLength, written, target.isSelf ? "" : " (cross-process unsupported, queried self)"));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), written);
}

/**
 * @brief Reports a timeout because no debug port is modeled.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WaitForDebugEvent(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_waitForDebugEvent")) return;

    uint64_t lpDebugEvent = proc.GetFunctionArgument(0);
    uint32_t dwMilliseconds = static_cast<uint32_t>(proc.GetFunctionArgument(1));

    // No debug port is modeled, so waiting for a debug event always times out.
    proc.lastError = 121u; // ERROR_SEM_TIMEOUT

    proc.LogProcess(LogLevel::CodeHook, std::format("WaitForDebugEvent(lpDebugEvent: 0x{:X}, dwMilliseconds: {}) -> Success: 0 (no debuggee modeled)", lpDebugEvent, dwMilliseconds), CATEGORY_ANTI_ANALYSIS);
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Waits for a single synchronization object.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WaitForSingleObject(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_waitForSingleObject")) return;

    uint32_t hValue = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    uint32_t dwMilliseconds = static_cast<uint32_t>(proc.GetFunctionArgument(1));

    APIHooks::Common::WaitForSingleObjectImpl(proc, "WaitForSingleObject", hValue, dwMilliseconds, false);
}

/**
 * @brief Waits for a single synchronization object with optional alertable delivery.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WaitForSingleObjectEx(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_waitForSingleObjectEx")) return;

    uint32_t hValue = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    uint32_t dwMilliseconds = static_cast<uint32_t>(proc.GetFunctionArgument(1));
    bool bAlertable = proc.GetFunctionArgument(2) != 0;

    APIHooks::Common::WaitForSingleObjectImpl(proc, "WaitForSingleObjectEx", hValue, dwMilliseconds, bAlertable);
}

/**
 * @brief Waits for one or all synchronization objects.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WaitForMultipleObjects(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_waitForMultipleObjects")) return;

    uint32_t nCount = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    uint64_t lpHandles = proc.GetFunctionArgument(1);
    bool bWaitAll = proc.GetFunctionArgument(2) != 0;
    uint32_t dwMilliseconds = static_cast<uint32_t>(proc.GetFunctionArgument(3));

    APIHooks::Common::WaitForMultipleObjectsImpl(proc, "WaitForMultipleObjects", nCount, lpHandles, bWaitAll, dwMilliseconds, false);
}

/**
 * @brief Waits for synchronization objects with optional alertable delivery.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WaitForMultipleObjectsEx(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_waitForMultipleObjectsEx")) return;

    uint32_t nCount = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    uint64_t lpHandles = proc.GetFunctionArgument(1);
    bool bWaitAll = proc.GetFunctionArgument(2) != 0;
    uint32_t dwMilliseconds = static_cast<uint32_t>(proc.GetFunctionArgument(3));
    bool bAlertable = proc.GetFunctionArgument(4) != 0;

    APIHooks::Common::WaitForMultipleObjectsImpl(proc, "WaitForMultipleObjectsEx", nCount, lpHandles, bWaitAll, dwMilliseconds, bAlertable);
}

/**
 * @brief Creates a handle for a valid memory resource notification type.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateMemoryResourceNotification(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createMemoryResourceNotification")) return;

	uint32_t NotificationType = static_cast<uint32_t>(proc.GetFunctionArgument(0));

	bool valid = NotificationType <= 1;
	uint64_t handle = 0;

	if (valid) {
		handle = proc.windowsSystem->CreateHandle(Handle::Type::MemoryResourceNotification, nullptr);
		proc.lastError = ERROR_SUCCESS;
	}
	else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateMemoryResourceNotification(NotificationType: {}) -> Handle: 0x{:X}", NotificationType, handle), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates or opens a named mutex using an ANSI name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateMutexA(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_createMutexA")) return;
    bool bInitialOwner = static_cast<bool>(proc.GetFunctionArgument(1));
    uint64_t lpName = proc.GetFunctionArgument(2);
    std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";

    bool alreadyExisted = false;
    uint32_t handle = APIHooks::Common::CreateMutexImpl(proc, bInitialOwner, name, alreadyExisted);
    proc.lastError = alreadyExisted ? ERROR_ALREADY_EXISTS : 0;

    proc.LogProcess(LogLevel::CodeHook, std::format("CreateMutexA(bInitialOwner: {}, lpName: \"{}\") -> Handle: 0x{:X} (alreadyExisted: {})", bInitialOwner, name, handle, alreadyExisted), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("CreateMutexA \"{}\"", name), nlohmann::json{
        {"api", "CreateMutexA"}, {"name", name}, {"alreadyExisted", alreadyExisted}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates or opens a named mutex using a wide name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateMutexW(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_createMutexW")) return;
    bool bInitialOwner = static_cast<bool>(proc.GetFunctionArgument(1));
    uint64_t lpName = proc.GetFunctionArgument(2);
    std::string name = lpName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : "";

    bool alreadyExisted = false;
    uint32_t handle = APIHooks::Common::CreateMutexImpl(proc, bInitialOwner, name, alreadyExisted);
    proc.lastError = alreadyExisted ? ERROR_ALREADY_EXISTS : 0;

    proc.LogProcess(LogLevel::CodeHook, std::format("CreateMutexW(bInitialOwner: {}, lpName: \"{}\") -> Handle: 0x{:X} (alreadyExisted: {})", bInitialOwner, name, handle, alreadyExisted), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("CreateMutexW \"{}\"", name), nlohmann::json{
        {"api", "CreateMutexW"}, {"name", name}, {"alreadyExisted", alreadyExisted}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates or opens a named mutex with initial ownership flags.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateMutexExA(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_createMutexExA")) return;
    uint64_t lpName = proc.GetFunctionArgument(1);
    uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(2));
    std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";

    constexpr uint32_t kCreateMutexInitialOwner = 0x1;
    bool bInitialOwner = (dwFlags & kCreateMutexInitialOwner) != 0;

    bool alreadyExisted = false;
    uint32_t handle = APIHooks::Common::CreateMutexImpl(proc, bInitialOwner, name, alreadyExisted);
    proc.lastError = alreadyExisted ? ERROR_ALREADY_EXISTS : 0;

    proc.LogProcess(LogLevel::CodeHook, std::format("CreateMutexExA(lpName: \"{}\", dwFlags: 0x{:X}) -> Handle: 0x{:X} (alreadyExisted: {})", name, dwFlags, handle, alreadyExisted), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("CreateMutexExA \"{}\"", name), nlohmann::json{
        {"api", "CreateMutexExA"}, {"name", name}, {"alreadyExisted", alreadyExisted}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Releases one level of ownership of a mutex.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ReleaseMutex(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_releaseMutex")) return;
    uint32_t hMutex = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    Handle* h = proc.windowsSystem->GetHandle(hMutex);
    bool success = false;
    if (h && h->type == Handle::Type::Mutex && h->payload) {
        auto* state = reinterpret_cast<MutexState*>(h->payload);
        uint32_t currentTid = proc.GetCurrentThreadId();
        if (state->ownerTid == currentTid && state->recursionCount > 0) {
            state->recursionCount--;
            if (state->recursionCount == 0) state->ownerTid = 0;
            success = true;
        } else {
            proc.lastError = ERROR_NOT_OWNER;
        }
    } else {
        proc.lastError = ERROR_INVALID_HANDLE;
    }
    proc.LogProcess(LogLevel::CodeHook, std::format("ReleaseMutex(hMutex: 0x{:X}) -> Success: {}", hMutex, success ? 1 : 0), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("ReleaseMutex 0x{:X}", hMutex), nlohmann::json{
        {"api", "ReleaseMutex"}, {"handle", hMutex}, {"success", success}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Opens a named synchronization object using an ANSI mutex name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenMutexA(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_openMutexA")) return;
    uint64_t lpName = proc.GetFunctionArgument(2);
    std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";
    uint32_t handle = APIHooks::Common::OpenNamedSyncObjectImpl(proc, name);
    if (handle == 0) proc.lastError = ERROR_FILE_NOT_FOUND;
    proc.LogProcess(LogLevel::CodeHook, std::format("OpenMutexA(lpName: \"{}\") -> Handle: 0x{:X}", name, handle), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("OpenMutexA \"{}\"", name), nlohmann::json{
        {"api", "OpenMutexA"}, {"name", name}, {"resolved", handle != 0}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Opens a named synchronization object using a wide mutex name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenMutexW(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_openMutexW")) return;
    uint64_t lpName = proc.GetFunctionArgument(2);
    std::string name = lpName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : "";
    uint32_t handle = APIHooks::Common::OpenNamedSyncObjectImpl(proc, name);
    if (handle == 0) proc.lastError = ERROR_FILE_NOT_FOUND;
    proc.LogProcess(LogLevel::CodeHook, std::format("OpenMutexW(lpName: \"{}\") -> Handle: 0x{:X}", name, handle), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("OpenMutexW \"{}\"", name), nlohmann::json{
        {"api", "OpenMutexW"}, {"name", name}, {"resolved", handle != 0}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Opens an existing named file mapping using an ANSI name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenFileMappingA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openFileMappingA")) return;

	uint32_t dwDesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t bInheritHandle = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpName = proc.GetFunctionArgument(2);

	std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";

	uint64_t handle = 0;
	auto it = proc.namedSections.find(name);
	if (name.empty() || it == proc.namedSections.end()) {
		proc.lastError = ERROR_FILE_NOT_FOUND;
	} else {
		handle = it->second;
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("OpenFileMappingA(dwDesiredAccess: 0x{:X}, bInheritHandle: {}, lpName: \"{}\") -> Handle: 0x{:X}", dwDesiredAccess, bInheritHandle, name, handle), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates or opens an event using an ANSI name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateEventA(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_createEventA")) return;
    bool bManualReset = static_cast<bool>(proc.GetFunctionArgument(1));
    bool bInitialState = static_cast<bool>(proc.GetFunctionArgument(2));
    uint64_t lpName = proc.GetFunctionArgument(3);
    std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";

    bool alreadyExisted = false;
    uint32_t handle = APIHooks::Common::CreateEventImpl(proc, bManualReset, bInitialState, name, alreadyExisted);
    proc.lastError = alreadyExisted ? ERROR_ALREADY_EXISTS : 0;

    proc.LogProcess(LogLevel::CodeHook, std::format("CreateEventA(bManualReset: {}, bInitialState: {}, lpName: \"{}\") -> Handle: 0x{:X} (alreadyExisted: {})", bManualReset, bInitialState, name, handle, alreadyExisted), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("CreateEventA \"{}\"", name), nlohmann::json{
        {"api", "CreateEventA"}, {"name", name}, {"alreadyExisted", alreadyExisted}, {"manualReset", bManualReset}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates or opens an event using a wide name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateEventW(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_createEventW")) return;
    bool bManualReset = static_cast<bool>(proc.GetFunctionArgument(1));
    bool bInitialState = static_cast<bool>(proc.GetFunctionArgument(2));
    uint64_t lpName = proc.GetFunctionArgument(3);
    std::string name = lpName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : "";

    bool alreadyExisted = false;
    uint32_t handle = APIHooks::Common::CreateEventImpl(proc, bManualReset, bInitialState, name, alreadyExisted);
    proc.lastError = alreadyExisted ? ERROR_ALREADY_EXISTS : 0;

    proc.LogProcess(LogLevel::CodeHook, std::format("CreateEventW(bManualReset: {}, bInitialState: {}, lpName: \"{}\") -> Handle: 0x{:X} (alreadyExisted: {})", bManualReset, bInitialState, name, handle, alreadyExisted), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("CreateEventW \"{}\"", name), nlohmann::json{
        {"api", "CreateEventW"}, {"name", name}, {"alreadyExisted", alreadyExisted}, {"manualReset", bManualReset}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Reports successful console control handler registration.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetConsoleCtrlHandler(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_setConsoleCtrlHandler")) return;

    uint64_t HandlerRoutine = proc.GetFunctionArgument(0);
    bool Add = static_cast<bool>(proc.GetFunctionArgument(1));

    proc.LogProcess(LogLevel::CodeHook, std::format("SetConsoleCtrlHandler(HandlerRoutine: 0x{:X}, Add: {}) -> Success: 1", HandlerRoutine, Add));
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Marks an event as signaled.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetEvent(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_setEvent")) return;
    uint32_t hEvent = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    Handle* h = proc.windowsSystem->GetHandle(hEvent);
    bool success = false;
    if (h && h->type == Handle::Type::Event && h->payload) {
        reinterpret_cast<EventState*>(h->payload)->signaled = true;
        success = true;
    } else {
        proc.lastError = ERROR_INVALID_HANDLE;
    }
    proc.LogProcess(LogLevel::CodeHook, std::format("SetEvent(hEvent: 0x{:X}) -> Success: {}", hEvent, success ? 1 : 0), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("SetEvent 0x{:X}", hEvent), nlohmann::json{
        {"api", "SetEvent"}, {"handle", hEvent}, {"success", success}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Marks an event as nonsignaled.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ResetEvent(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_resetEvent")) return;
    uint32_t hEvent = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    Handle* h = proc.windowsSystem->GetHandle(hEvent);
    bool success = false;
    if (h && h->type == Handle::Type::Event && h->payload) {
        reinterpret_cast<EventState*>(h->payload)->signaled = false;
        success = true;
    } else {
        proc.lastError = ERROR_INVALID_HANDLE;
    }
    proc.LogProcess(LogLevel::CodeHook, std::format("ResetEvent(hEvent: 0x{:X}) -> Success: {}", hEvent, success ? 1 : 0), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("ResetEvent 0x{:X}", hEvent), nlohmann::json{
        {"api", "ResetEvent"}, {"handle", hEvent}, {"success", success}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Reports success for a valid event handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::PulseEvent(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_pulseEvent")) return;
    uint32_t hEvent = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    Handle* h = proc.windowsSystem->GetHandle(hEvent);
    bool success = false;
    if (h && h->type == Handle::Type::Event && h->payload) {
        success = true;
    } else {
        proc.lastError = ERROR_INVALID_HANDLE;
    }
    proc.LogProcess(LogLevel::CodeHook, std::format("PulseEvent(hEvent: 0x{:X}) -> Success: {}", hEvent, success ? 1 : 0), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("PulseEvent 0x{:X}", hEvent), nlohmann::json{
        {"api", "PulseEvent"}, {"handle", hEvent}, {"success", success}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Opens a named synchronization object using an ANSI event name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenEventA(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_openEventA")) return;
    uint64_t lpName = proc.GetFunctionArgument(2);
    std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";
    uint32_t handle = APIHooks::Common::OpenNamedSyncObjectImpl(proc, name);
    if (handle == 0) proc.lastError = ERROR_FILE_NOT_FOUND;
    proc.LogProcess(LogLevel::CodeHook, std::format("OpenEventA(lpName: \"{}\") -> Handle: 0x{:X}", name, handle), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("OpenEventA \"{}\"", name), nlohmann::json{
        {"api", "OpenEventA"}, {"name", name}, {"resolved", handle != 0}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Opens a named synchronization object using a wide event name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenEventW(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_openEventW")) return;
    uint64_t lpName = proc.GetFunctionArgument(2);
    std::string name = lpName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : "";
    uint32_t handle = APIHooks::Common::OpenNamedSyncObjectImpl(proc, name);
    if (handle == 0) proc.lastError = ERROR_FILE_NOT_FOUND;
    proc.LogProcess(LogLevel::CodeHook, std::format("OpenEventW(lpName: \"{}\") -> Handle: 0x{:X}", name, handle), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("OpenEventW \"{}\"", name), nlohmann::json{
        {"api", "OpenEventW"}, {"name", name}, {"resolved", handle != 0}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates or opens a semaphore using an ANSI name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateSemaphoreA(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_createSemaphoreA")) return;
    int32_t lInitialCount = static_cast<int32_t>(proc.GetFunctionArgument(1));
    int32_t lMaximumCount = static_cast<int32_t>(proc.GetFunctionArgument(2));
    uint64_t lpName = proc.GetFunctionArgument(3);
    std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";

    bool alreadyExisted = false;
    uint32_t handle = APIHooks::Common::CreateSemaphoreImpl(proc, lInitialCount, lMaximumCount, name, alreadyExisted);
    proc.lastError = alreadyExisted ? ERROR_ALREADY_EXISTS : 0;

    proc.LogProcess(LogLevel::CodeHook, std::format("CreateSemaphoreA(lInitialCount: {}, lMaximumCount: {}, lpName: \"{}\") -> Handle: 0x{:X} (alreadyExisted: {})", lInitialCount, lMaximumCount, name, handle, alreadyExisted), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("CreateSemaphoreA \"{}\"", name), nlohmann::json{
        {"api", "CreateSemaphoreA"}, {"name", name}, {"alreadyExisted", alreadyExisted}, {"initialCount", lInitialCount}, {"maxCount", lMaximumCount}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates or opens a semaphore using a wide name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateSemaphoreW(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_createSemaphoreW")) return;
    int32_t lInitialCount = static_cast<int32_t>(proc.GetFunctionArgument(1));
    int32_t lMaximumCount = static_cast<int32_t>(proc.GetFunctionArgument(2));
    uint64_t lpName = proc.GetFunctionArgument(3);
    std::string name = lpName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : "";

    bool alreadyExisted = false;
    uint32_t handle = APIHooks::Common::CreateSemaphoreImpl(proc, lInitialCount, lMaximumCount, name, alreadyExisted);
    proc.lastError = alreadyExisted ? ERROR_ALREADY_EXISTS : 0;

    proc.LogProcess(LogLevel::CodeHook, std::format("CreateSemaphoreW(lInitialCount: {}, lMaximumCount: {}, lpName: \"{}\") -> Handle: 0x{:X} (alreadyExisted: {})", lInitialCount, lMaximumCount, name, handle, alreadyExisted), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("CreateSemaphoreW \"{}\"", name), nlohmann::json{
        {"api", "CreateSemaphoreW"}, {"name", name}, {"alreadyExisted", alreadyExisted}, {"initialCount", lInitialCount}, {"maxCount", lMaximumCount}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Increases a semaphore count and optionally writes its previous count.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ReleaseSemaphore(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_releaseSemaphore")) return;
    uint32_t hSemaphore = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    int32_t lReleaseCount = static_cast<int32_t>(proc.GetFunctionArgument(1));
    uint64_t lpPreviousCount = proc.GetFunctionArgument(2);

    Handle* h = proc.windowsSystem->GetHandle(hSemaphore);
    bool success = false;
    int32_t previousCount = 0;
    if (h && h->type == Handle::Type::Semaphore && h->payload) {
        auto* state = reinterpret_cast<SemaphoreState*>(h->payload);
        previousCount = state->count;
        if (state->count + lReleaseCount <= state->maxCount) {
            state->count += lReleaseCount;
            success = true;
        } else {
            proc.lastError = ERROR_TOO_MANY_POSTS;
        }
    } else {
        proc.lastError = ERROR_INVALID_HANDLE;
    }
    if (success && lpPreviousCount != 0) {
        proc.GetEngine()->WriteMemory<int32_t>(lpPreviousCount, previousCount);
    }
    proc.LogProcess(LogLevel::CodeHook, std::format("ReleaseSemaphore(hSemaphore: 0x{:X}, lReleaseCount: {}) -> Success: {}", hSemaphore, lReleaseCount, success ? 1 : 0), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("ReleaseSemaphore 0x{:X}", hSemaphore), nlohmann::json{
        {"api", "ReleaseSemaphore"}, {"handle", hSemaphore}, {"releaseCount", lReleaseCount}, {"success", success}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Opens a named synchronization object using an ANSI semaphore name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenSemaphoreA(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_openSemaphoreA")) return;
    uint64_t lpName = proc.GetFunctionArgument(2);
    std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";
    uint32_t handle = APIHooks::Common::OpenNamedSyncObjectImpl(proc, name);
    if (handle == 0) proc.lastError = ERROR_FILE_NOT_FOUND;
    proc.LogProcess(LogLevel::CodeHook, std::format("OpenSemaphoreA(lpName: \"{}\") -> Handle: 0x{:X}", name, handle), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("OpenSemaphoreA \"{}\"", name), nlohmann::json{
        {"api", "OpenSemaphoreA"}, {"name", name}, {"resolved", handle != 0}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Opens a named synchronization object using a wide semaphore name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::OpenSemaphoreW(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_openSemaphoreW")) return;
    uint64_t lpName = proc.GetFunctionArgument(2);
    std::string name = lpName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : "";
    uint32_t handle = APIHooks::Common::OpenNamedSyncObjectImpl(proc, name);
    if (handle == 0) proc.lastError = ERROR_FILE_NOT_FOUND;
    proc.LogProcess(LogLevel::CodeHook, std::format("OpenSemaphoreW(lpName: \"{}\") -> Handle: 0x{:X}", name, handle), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("OpenSemaphoreW \"{}\"", name), nlohmann::json{
        {"api", "OpenSemaphoreW"}, {"name", name}, {"resolved", handle != 0}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Suspends a thread and reports its previous suspend state.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SuspendThread(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_suspendThread")) return;
    uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    Handle* h = proc.windowsSystem->GetHandle(hThread);
    uint32_t previousSuspendCount = static_cast<uint32_t>(-1); // (DWORD)-1 = failure, matches real Win32
    if (h && h->type == Handle::Type::Thread && h->payload) {
        auto* target = reinterpret_cast<WindowsThread*>(h->payload);
        if (target->status == ThreadStatus::Running || target->status == ThreadStatus::Waiting) {
            previousSuspendCount = 0;
            target->status = ThreadStatus::Suspended;
        } else if (target->status == ThreadStatus::Suspended) {
            // Not tracking a real recursive suspend count — one level is enough for the common
            // CREATE_SUSPENDED-then-ResumeThread pairing malware/loaders actually use
            previousSuspendCount = 1;
        } else {
            proc.lastError = ERROR_INVALID_HANDLE; // already Stopped
        }
    } else {
        proc.lastError = ERROR_INVALID_HANDLE;
    }
    proc.LogProcess(LogLevel::CodeHook, std::format("SuspendThread(hThread: 0x{:X}) -> PreviousSuspendCount: {}", hThread, previousSuspendCount), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("SuspendThread 0x{:X}", hThread), nlohmann::json{
        {"api", "SuspendThread"}, {"handle", hThread}, {"success", previousSuspendCount != static_cast<uint32_t>(-1)}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), previousSuspendCount);
}

/**
 * @brief Terminates a process and its threads.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::TerminateProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_terminateProcess")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint32_t uExitCode = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	bool success = target.process != nullptr;

	if (!success) {
		proc.lastError = ERROR_INVALID_HANDLE;
	}
	else {
		target.process->processInfo.programExited = true;
		target.process->processInfo.exitCode = uExitCode;

		// Every thread of the terminated process dies with it, whichever process asked
		for (auto& [tid, thread] : target.process->threads) {
			thread->exitCode = uExitCode;
			thread->status = ThreadStatus::Stopped;
		}

		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("TerminateProcess(hProcess: 0x{:X}, uExitCode: {} (0x{:X})) -> Success: {}", hProcess, uExitCode, uExitCode, success ? 1 : 0), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);

	if (success) {
		proc.LogProcess(LogLevel::ProcScheduler, std::format("Process {} terminated with code {} (0x{:X})", target.process->processPid, uExitCode, uExitCode));

		proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("TerminateProcess -> exit code {}", uExitCode), nlohmann::json{
			{"api", "TerminateProcess"}, {"exitCode", uExitCode}, {"pid", target.process->processPid}
		}.dump());

		if (target.isSelf) proc.GetEngine()->Stop();
	}
}

/**
 * @brief Reports a successful thread stack guarantee request.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetThreadStackGuarantee(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setThreadStackGuarantee")) return;

	uint64_t StackSizeInBytes = proc.GetFunctionArgument(0);
	uint32_t requested = 0;

	if (StackSizeInBytes != 0)
		requested = proc.GetEngine()->ReadMemory<uint32_t>(StackSizeInBytes);

	if (StackSizeInBytes != 0)
		proc.GetEngine()->WriteMemory<uint32_t>(StackSizeInBytes, 0);

	proc.lastError = ERROR_SUCCESS;

	proc.LogProcess(LogLevel::CodeHook, std::format("SetThreadStackGuarantee(StackSizeInBytes: 0x{:X} ({})) -> Success: 1", StackSizeInBytes, requested));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Returns the size of a loaded resource.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SizeofResource(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sizeofResource")) return;

	uint64_t hModule = proc.GetFunctionArgument(0);
	uint64_t hResInfo = proc.GetFunctionArgument(1);

	uint32_t size = 0;
	if (hResInfo != 0) {
		try {
			size = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DATA_ENTRY>(hResInfo).Size;
		}
		catch (...) {
			size = 0;
		}
	}

	if (size == 0) proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("SizeofResource(hModule: 0x{:X}, hResInfo: 0x{:X}) -> Size: 0x{:X}", hModule, hResInfo, size));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(size));
}

/**
 * @brief Allocates a thread-local storage index.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::TlsAlloc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_tlsAlloc")) return;

	uint8_t& nextSlot = proc.Is64Mode() ? proc.nextTlsSlot64 : proc.nextTlsSlot32;
	uint64_t index = TLS_OUT_OF_INDEXES;

	if (nextSlot < 128) {
		index = nextSlot;
		++nextSlot;
		proc.lastError = ERROR_SUCCESS;
	} else {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("TlsAlloc() -> TLS index: {}", index));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), index);
}

/**
 * @brief Frees a thread-local storage index.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::TlsFree(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_tlsFree")) return;

	uint32_t dwTlsIndex = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t success = dwTlsIndex < (proc.Is64Mode() ? proc.nextTlsSlot64 : proc.nextTlsSlot32) ? 1 : 0;

	if (success) {
		for (auto& [tid, thread] : proc.threads) {
			if (!thread) continue;
			thread->TlsSlotData32[dwTlsIndex] = 0;
			thread->TlsSlotData64[dwTlsIndex] = 0;
		}
		proc.lastError = ERROR_SUCCESS;
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("TlsFree(dwTlsIndex: {}) -> Success: {}", dwTlsIndex, success));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success);
}

/**
 * @brief Reads the current thread’s value for a thread-local storage index.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::TlsGetValue(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_tlsGetValue")) return;

	uint32_t dwTlsIndex = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t value = 0;

	if (dwTlsIndex < (proc.Is64Mode() ? proc.nextTlsSlot64 : proc.nextTlsSlot32)) {
		WindowsThread* thread = proc.GetThread(proc.GetCurrentThreadId());

		if (thread)
			value = proc.Is64Mode() ? thread->TlsSlotData64[dwTlsIndex] : static_cast<uint64_t>(thread->TlsSlotData32[dwTlsIndex]);

		// MSDN is explicit that a successful call clears the last error, because 0 is a legitimate
		// slot value and GetLastError is the only way a caller can tell the two apart
		proc.lastError = ERROR_SUCCESS;
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("TlsGetValue(dwTlsIndex: {}) -> TLS data: 0x{:X}", dwTlsIndex, value));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), value);
}

/**
 * @brief Sets the current thread’s value for a thread-local storage index.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::TlsSetValue(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_tlsSetValue")) return;

	uint32_t dwTlsIndex = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpTlsValue = proc.GetFunctionArgument(1);
	uint64_t success = 0;

	if (dwTlsIndex < (proc.Is64Mode() ? proc.nextTlsSlot64 : proc.nextTlsSlot32)) {
		WindowsThread* thread = proc.GetThread(proc.GetCurrentThreadId());

		if (thread) {
			if (proc.Is64Mode())
				thread->TlsSlotData64[dwTlsIndex] = lpTlsValue;

			else
				thread->TlsSlotData32[dwTlsIndex] = static_cast<uint32_t>(lpTlsValue);

			success = 1;
			proc.lastError = ERROR_SUCCESS;
		}
	}

	if (!success)
		proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("TlsSetValue(dwTlsIndex: {}, lpTlsValue: 0x{:X}) -> Success: {}", dwTlsIndex, lpTlsValue, success));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success);
}

/**
 * @brief Resumes a suspended thread and reports its previous suspend state.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ResumeThread(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_resumeThread")) return;
    uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    Handle* h = proc.windowsSystem->GetHandle(hThread);
    uint32_t previousSuspendCount = static_cast<uint32_t>(-1);
    if (h && h->type == Handle::Type::Thread && h->payload) {
        auto* target = reinterpret_cast<WindowsThread*>(h->payload);
        if (target->status == ThreadStatus::Suspended) {
            previousSuspendCount = 1;
            target->status = ThreadStatus::Running;
        } else {
            previousSuspendCount = 0; // not suspended — real Windows returns 0 here too
        }
    } else {
        proc.lastError = ERROR_INVALID_HANDLE;
    }
    proc.LogProcess(LogLevel::CodeHook, std::format("ResumeThread(hThread: 0x{:X}) -> PreviousSuspendCount: {}", hThread, previousSuspendCount), CATEGORY_SYNC);
    proc.DispatchTelemetry(CATEGORY_SYNC, std::format("ResumeThread 0x{:X}", hThread), nlohmann::json{
        {"api", "ResumeThread"}, {"handle", hThread}, {"success", previousSuspendCount != static_cast<uint32_t>(-1)}
    }.dump());
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), previousSuspendCount);
}

/**
 * @brief Queues a user APC on a thread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::QueueUserApc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queueUserAPC")) return;

	uint64_t routine = proc.GetFunctionArgument(0);
	uint64_t hThread = proc.GetFunctionArgument(1);
	uint64_t context = proc.GetFunctionArgument(2);

	WindowsThread* target = nullptr;
	if (static_cast<int32_t>(static_cast<uint32_t>(hThread)) == -2) target = proc.GetThread(proc.GetCurrentThreadId());
	else if (auto* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hThread)); h && h->type == Handle::Type::Thread) target = reinterpret_cast<WindowsThread*>(h->payload);

	uint64_t result = 0;
	if (target && routine) {
		target->apcQueue.push_back({ routine, context });
		result = 1;
	} else {
		proc.lastError = target ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("QueueUserAPC(pfnAPC: 0x{:X}, hThread: 0x{:X}, dwData: 0x{:X}) -> Result: {}", routine, hThread, context, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Queues an APC on a thread and returns an NT status.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::NtQueueApcThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueueApcThread")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint64_t routine = proc.GetFunctionArgument(1);
	uint64_t context = proc.GetFunctionArgument(2);

	WindowsThread* target = nullptr;
	if (auto* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hThread)); h && h->type == Handle::Type::Thread) target = reinterpret_cast<WindowsThread*>(h->payload);

	uint64_t status = 0xC0000008ULL; // STATUS_INVALID_HANDLE
	if (target && routine) {
		target->apcQueue.push_back({ routine, context });
		status = 0; // STATUS_SUCCESS
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueueApcThread(ThreadHandle: 0x{:X}, ApcRoutine: 0x{:X}, ApcArgument1: 0x{:X}) -> NT Status: 0x{:X}", hThread, routine, context, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Logs a sleep request without delaying execution.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Sleep(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sleep")) return;

	uint32_t dwMilliseconds = static_cast<uint32_t>(proc.GetFunctionArgument(0));

	proc.LogProcess(LogLevel::CodeHook, std::format("Sleep(dwMilliseconds: {}) -> (no-op)", dwMilliseconds), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("Sleep({}ms)", dwMilliseconds), nlohmann::json{
		{"api", "Sleep"}, {"technique", "sleep_evasion"}, {"ms", dwMilliseconds}
	}.dump());
}

/**
 * @brief Creates a timer handle and reports successful timer queue registration.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateTimerQueueTimer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createTimerQueueTimer")) return;

	uint64_t phNewTimer = proc.GetFunctionArgument(0);
	uint32_t dueTime = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t period = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	uint32_t fakeHandle = proc.windowsSystem->CreateHandle(Handle::Type::WaitableTimer, nullptr);
	if (phNewTimer != 0) proc.GetEngine()->WriteMemory<uint32_t>(phNewTimer, fakeHandle);

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateTimerQueueTimer(phNewTimer: 0x{:X}, dueTime: {}, period: {}) -> Success: 1 (handle: 0x{:X})", phNewTimer, dueTime, period, fakeHandle), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Creates a waitable timer handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateWaitableTimer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createWaitableTimer")) return;

	uint64_t lpTimerName = proc.GetFunctionArgument(2);
	std::string name = "(anonymous)";
	if (lpTimerName != 0) name = proc.ReadNullTerminatedString(lpTimerName);

	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::WaitableTimer, nullptr);

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateWaitableTimer(\"{}\") -> Handle: 0x{:X}", name, handle), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)handle);
}

/**
 * @brief Returns a fixed timer identifier.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetTimer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setTimer")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t nIDEvent = proc.GetFunctionArgument(1);
	uint32_t uElapse = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpTimerFunc = proc.GetFunctionArgument(3);

	constexpr uint64_t kFakeTimerId = 0x1000;

	proc.LogProcess(LogLevel::CodeHook, std::format("SetTimer(hWnd: 0x{:X}, nIDEvent: 0x{:X}, uElapse: {}, lpTimerFunc: 0x{:X}) -> TimerId: 0x{:X}", hWnd, nIDEvent, uElapse, lpTimerFunc, kFakeTimerId), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kFakeTimerId);
}

/**
 * @brief Reports successful waitable timer configuration without scheduling it.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetWaitableTimer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setWaitableTimer")) return;

	uint32_t hTimer = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	int64_t dueTime = static_cast<int64_t>(proc.GetFunctionArgument(1));

	proc.LogProcess(LogLevel::CodeHook, std::format("SetWaitableTimer(hTimer: 0x{:X}, dueTime: {}) -> Success: 1 (no-op)", hTimer, dueTime), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Delivers pending APCs for an alertable sleep.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SleepEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sleepEx")) return;

	uint32_t dwMilliseconds = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	bool bAlertable = proc.GetFunctionArgument(1) != 0;

	WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());
	uint32_t result = 0;
	if (bAlertable && currentThread && !currentThread->apcQueue.empty()) {
		proc.DeliverPendingApcs(currentThread);
		result = WAIT_IO_COMPLETION;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SleepEx(dwMilliseconds: {}, bAlertable: {}) -> Result: 0x{:X}", dwMilliseconds, bAlertable, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Validates the callback DLL pointer and returns an HRESULT.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WerRegisterRuntimeExceptionModule(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_werRegisterRuntimeExceptionModule")) return;

	uint64_t pwszOutOfProcessCallbackDll = proc.GetFunctionArgument(0);
	uint64_t pContext = proc.GetFunctionArgument(1);

	WString callbackDll = pwszOutOfProcessCallbackDll != 0 ? proc.ReadNullTerminatedWString(pwszOutOfProcessCallbackDll) : WTEXT("");

	int32_t hr = pwszOutOfProcessCallbackDll != 0 ? 0 : static_cast<int32_t>(0x80070057); // S_OK / E_INVALIDARG

	proc.LogProcess(LogLevel::CodeHook, std::format("WerRegisterRuntimeExceptionModule(pwszOutOfProcessCallbackDll: 0x{:X} (\"{}\"), pContext: 0x{:X}) -> HRESULT: 0x{:X}", pwszOutOfProcessCallbackDll, Utils::WStringToString(callbackDll), pContext, static_cast<uint32_t>(hr)));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<uint32_t>(hr)));
}

/**
 * @brief Converts a guest wide-character string to a multibyte string.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WideCharToMultiByte(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_wideCharToMultiByte")) return;

	UINT codePage = static_cast<UINT>(proc.GetFunctionArgument(0));
	DWORD dwFlags = static_cast<DWORD>(proc.GetFunctionArgument(1));
	uint64_t lpWideCharStr = proc.GetFunctionArgument(2);
	int cchWideChar = static_cast<int>(proc.GetFunctionArgument(3));
	uint64_t lpMultiByteStr = proc.GetFunctionArgument(4);
	int cbMultiByte = static_cast<int>(proc.GetFunctionArgument(5));
	uint64_t lpDefaultChar = proc.GetFunctionArgument(6);
	uint64_t lpUsedDefaultChar = proc.GetFunctionArgument(7);

	auto logResult = [&](int result) {
		proc.LogProcess(LogLevel::CodeHook, std::format("WideCharToMultiByte(CodePage: {}, dwFlags: 0x{:X}, lpWideCharStr: 0x{:X}, cchWideChar: {}, lpMultiByteStr: 0x{:X}, cbMultiByte: {}, lpDefaultChar: 0x{:X}, lpUsedDefaultChar: 0x{:X}) -> Bytes written: {}", codePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar, result));
	};

	if (lpWideCharStr == 0 || cchWideChar == 0) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	if ((codePage == CP_UTF8 || codePage == 65000) && (lpDefaultChar != 0 || lpUsedDefaultChar != 0)) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	LPCCH hostDefaultChar = nullptr;
	char defaultCharValue = 0;
	BOOL hostUsedDefaultChar = FALSE;

	if (lpDefaultChar != 0) {
		try {
			auto defaultCharBytes = proc.GetEngine()->ReadMemory(lpDefaultChar, 1);
			defaultCharValue = static_cast<char>(defaultCharBytes[0]);
			hostDefaultChar = &defaultCharValue;
		}
		catch (...) {
			logResult(0);
			APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
			return;
		}
	}

	WString sourceWide;

	try {
		if (cchWideChar == -1) {
			sourceWide = proc.ReadNullTerminatedWString(lpWideCharStr);
		}
		else if (cchWideChar > 0) {
			// cchWideChar is guest-controlled, so bound the source read by the same ceiling the
			// destination allocation below uses
			if (static_cast<size_t>(cchWideChar) > APIHooks::Common::kMaxGuestStringChars) {
				logResult(0);
				APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
				return;
			}

			auto sourceBytes = proc.GetEngine()->ReadMemory(lpWideCharStr, static_cast<uint64_t>(cchWideChar) * sizeof(WChar));
			sourceWide.reserve(static_cast<size_t>(cchWideChar));
			for (int i = 0; i < cchWideChar; ++i) {
				uint16_t ch = 0;
				std::memcpy(&ch, sourceBytes.data() + (static_cast<size_t>(i) * sizeof(uint16_t)), sizeof(uint16_t));
				sourceWide.push_back(static_cast<WChar>(ch));
			}
		}
		else {
			logResult(0);
			APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
			return;
		}
	}
	catch (...) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	// Same pinning as MultiByteToWideChar: an ambient CP_ACP/CP_OEMCP/CP_THREAD_ACP request is
	// resolved against the emulated machine's fixed en-US/CP-1252 identity rather than the host's
	uint32_t effectiveCodePage = APIHooks::Common::ResolveEmulatedCodePage(codePage);

	int requiredSize = ::WideCharToMultiByte(
		effectiveCodePage,
		dwFlags,
		sourceWide.c_str(),
		cchWideChar,
		nullptr,
		0,
		hostDefaultChar,
		lpUsedDefaultChar != 0 ? &hostUsedDefaultChar : nullptr
	);

	if (requiredSize == 0) {
		proc.lastError = ::GetLastError();
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (cbMultiByte == 0) {
		logResult(requiredSize);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), requiredSize);
		return;
	}

	if (lpMultiByteStr == 0) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INSUFFICIENT_BUFFER);
		return;
	}

	if (requiredSize > cbMultiByte) {
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (static_cast<size_t>(cbMultiByte) > APIHooks::Common::kMaxGuestStringChars) {
		logResult(0);
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	std::vector<char> output(static_cast<size_t>(cbMultiByte), 0);
	int written = ::WideCharToMultiByte(
		effectiveCodePage,
		dwFlags,
		sourceWide.c_str(),
		cchWideChar,
		output.data(),
		cbMultiByte,
		hostDefaultChar,
		lpUsedDefaultChar != 0 ? &hostUsedDefaultChar : nullptr
	);

	if (written == 0) {
		proc.lastError = ::GetLastError();
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	proc.GetEngine()->WriteMemory(lpMultiByteStr, std::vector<uint8_t>(output.begin(), output.begin() + written));

	if (lpUsedDefaultChar != 0) {
		uint32_t usedDefaultCharValue = hostUsedDefaultChar ? TRUE : FALSE;
		proc.GetEngine()->WriteMemory(lpUsedDefaultChar, usedDefaultCharValue);
	}

	logResult(written);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), written);
}

/**
 * @brief Reads standard input into an ANSI console buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ReadConsoleA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_readConsoleA")) return;

	uint64_t hConsoleInput = proc.GetFunctionArgument(0);
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint32_t nNumberOfCharsToRead = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpNumberOfCharsRead = proc.GetFunctionArgument(3);

	std::string stdinBytes;
	if (!APIHooks::Common::TryReadStdin(proc, nNumberOfCharsToRead, stdinBytes)) return; // Paused — hook re-enters on resume

	if (!stdinBytes.empty() && lpBuffer != 0) {
		proc.GetEngine()->WriteMemory(lpBuffer, std::vector<uint8_t>(stdinBytes.begin(), stdinBytes.end()));
	}
	if (lpNumberOfCharsRead != 0) {
		proc.GetEngine()->WriteMemory(lpNumberOfCharsRead, static_cast<uint32_t>(stdinBytes.size()));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("ReadConsoleA(hConsoleInput: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfCharsToRead: 0x{:X}) -> Success: 1 (Bytes read: 0x{:X})", hConsoleInput, lpBuffer, nNumberOfCharsToRead, static_cast<uint32_t>(stdinBytes.size())));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Reads standard input into a wide console buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ReadConsoleW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_readConsoleW")) return;

	uint64_t hConsoleInput = proc.GetFunctionArgument(0);
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint32_t nNumberOfCharsToRead = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpNumberOfCharsRead = proc.GetFunctionArgument(3);

	std::string stdinBytes;
	if (!APIHooks::Common::TryReadStdin(proc, nNumberOfCharsToRead, stdinBytes)) return; // Paused — hook re-enters on resume

	WString wide = Utils::StringToWString(stdinBytes);
	if (wide.size() > nNumberOfCharsToRead) wide.resize(nNumberOfCharsToRead);

	if (!wide.empty() && lpBuffer != 0) {
		const uint8_t* bytes = reinterpret_cast<const uint8_t*>(wide.data());
		proc.GetEngine()->WriteMemory(lpBuffer, std::vector<uint8_t>(bytes, bytes + wide.size() * sizeof(WChar)));
	}
	if (lpNumberOfCharsRead != 0) {
		proc.GetEngine()->WriteMemory(lpNumberOfCharsRead, static_cast<uint32_t>(wide.size()));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("ReadConsoleW(hConsoleInput: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfCharsToRead: 0x{:X}) -> Success: 1 (Chars read: 0x{:X})", hConsoleInput, lpBuffer, nNumberOfCharsToRead, static_cast<uint32_t>(wide.size())));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Writes a wide console buffer to the requested handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WriteConsoleW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_writeConsoleW")) return;

	uint64_t hConsoleOutput = proc.GetFunctionArgument(0);
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint32_t nNumberOfCharsToWrite = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpNumberOfCharsWritten = proc.GetFunctionArgument(3);
	uint64_t lpReserved = proc.GetFunctionArgument(4);

	if (static_cast<size_t>(nNumberOfCharsToWrite) > APIHooks::Common::kMaxGuestStringChars) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("WriteConsoleW(hConsoleOutput: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfCharsToWrite: 0x{:X}, lpNumberOfCharsWritten: 0x{:X}, lpReserved: 0x{:X}) -> Success: 0", hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (lpNumberOfCharsWritten != 0) {
		proc.GetEngine()->WriteMemory(lpNumberOfCharsWritten, nNumberOfCharsToWrite);
	}

  	std::string content;
  	if (nNumberOfCharsToWrite > 0 && lpBuffer != 0) {
		try {
			std::vector<uint8_t> charBytes = proc.GetEngine()->ReadMemory(lpBuffer, static_cast<uint64_t>(nNumberOfCharsToWrite) * sizeof(WChar));
			WString wstr(reinterpret_cast<const WChar*>(charBytes.data()), nNumberOfCharsToWrite);
			content = Utils::WStringToString(wstr);
		}
		catch (const std::exception&) {
			// An unreadable lpBuffer (UnicornEngineException) or a failed allocation fails the call
			// rather than propagating out of the hook
			proc.lastError = ERROR_INVALID_PARAMETER;
			proc.LogProcess(LogLevel::CodeHook, std::format("WriteConsoleW(hConsoleOutput: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfCharsToWrite: 0x{:X}, lpNumberOfCharsWritten: 0x{:X}, lpReserved: 0x{:X}) -> Success: 0", hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved));
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}
  	}
  
  	proc.LogProcess(LogLevel::CodeHook, std::format("WriteConsoleW(hConsoleOutput: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfCharsToWrite: 0x{:X}, lpNumberOfCharsWritten: 0x{:X}, lpReserved: 0x{:X}) -> Success: 1", hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved));
  	APIHooks::Common::WriteToHandle(proc, hConsoleOutput, content, "WriteConsoleW");
  	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
  }

/**
 * @brief Writes guest bytes to a file or disk handle and reports the result.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WriteFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_writeFile")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint32_t nNumberOfBytesToWrite = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpNumberOfBytesWritten = proc.GetFunctionArgument(3);
	uint64_t lpOverlapped = proc.GetFunctionArgument(4);

	if (static_cast<uint64_t>(nNumberOfBytesToWrite) > APIHooks::Common::kMaxGuestBufferBytes) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
		proc.LogProcess(LogLevel::CodeHook, std::format("WriteFile(hFile: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfBytesToWrite: 0x{:X}, lpNumberOfBytesWritten: 0x{:X}, lpOverlapped: 0x{:X}) -> Success: 0 (Bytes written: 0x0)", hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped), CATEGORY_FILE);
		if (lpNumberOfBytesWritten != 0)
			proc.GetEngine()->WriteMemory(lpNumberOfBytesWritten, static_cast<uint32_t>(0));

		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	std::vector<uint8_t> contentBytes;
	if (nNumberOfBytesToWrite > 0 && lpBuffer != 0) {
		try {
			contentBytes = proc.GetEngine()->ReadMemory(lpBuffer, nNumberOfBytesToWrite);
		}
		catch (const std::exception&) {
			// An unreadable lpBuffer (UnicornEngineException) or a failed allocation fails the call
			// rather than propagating out of the hook. MSDN: ERROR_INVALID_USER_BUFFER
			proc.lastError = ERROR_INVALID_USER_BUFFER;
			proc.LogProcess(LogLevel::CodeHook, std::format("WriteFile(hFile: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfBytesToWrite: 0x{:X}, lpNumberOfBytesWritten: 0x{:X}, lpOverlapped: 0x{:X}) -> Success: 0 (Bytes written: 0x0)", hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped), CATEGORY_FILE);
			if (lpNumberOfBytesWritten != 0)
				proc.GetEngine()->WriteMemory(lpNumberOfBytesWritten, static_cast<uint32_t>(0));

			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}
	}

	if (lpNumberOfBytesWritten != 0) {
		proc.GetEngine()->WriteMemory(lpNumberOfBytesWritten, nNumberOfBytesToWrite);
	}

	std::string content(contentBytes.begin(), contentBytes.end());

    proc.LogProcess(LogLevel::CodeHook, std::format("WriteFile(hFile: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfBytesToWrite: 0x{:X}, lpNumberOfBytesWritten: 0x{:X}, lpOverlapped: 0x{:X}) -> Success: 1 (Bytes written: 0x{:X})", hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped, content.length()), CATEGORY_FILE);
	APIHooks::Common::WriteToHandle(proc, hFile, content, "WriteFile");

	std::string targetPath;
	VFSFile* vfsFile = nullptr;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile));
	if (h && h->type == Handle::Type::File) {
		vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		targetPath = vfsFile->virtualPath;

		MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile);
		if (file != nullptr && !contentBytes.empty()) {
			if (file->position > APIHooks::Common::kMaxVfsFileBytes ||
				contentBytes.size() > APIHooks::Common::kMaxVfsFileBytes - file->position) {
				proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
				if (lpNumberOfBytesWritten != 0)
					proc.GetEngine()->WriteMemory(lpNumberOfBytesWritten, static_cast<uint32_t>(0));
				proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
				return;
			}
			// A position past the end is legal (SetFilePointer allows it); the gap zero-fills, which
			// is exactly what a real sparse write produces
			size_t end = static_cast<size_t>(file->position) + contentBytes.size();
			if (file->content.size() < end)
				file->content.resize(end, 0);

			std::copy(contentBytes.begin(), contentBytes.end(), file->content.begin() + static_cast<size_t>(file->position));

			file->position += contentBytes.size();
			vfsFile->currentPosition = file->position;
			vfsFile->wasWritten = true;
		}
	} else if (h && h->type == Handle::Type::Device && !contentBytes.empty()) {
		auto* device = reinterpret_cast<DeviceState*>(h->payload);
		targetPath = std::format("\\\\.\\PhysicalDrive{}@0x{:X}", proc.windowsSystem->systemInfo.disks[device->diskIndex].deviceIndex, device->baseOffset + device->position);

		APIHooks::Common::WriteDiskBytes(proc, device->diskIndex, device->baseOffset + device->position, contentBytes);
		device->position += contentBytes.size();
	}
	proc.DispatchTelemetry(CATEGORY_FILE, std::format("WriteFile \"{}\" ({} bytes)", targetPath, content.length()), nlohmann::json{
		{"api", "WriteFile"}, {"handle", hFile}, {"path", targetPath}, {"bytesWritten", content.length()}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Sets attributes for a narrow-character file path.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetFileAttributesA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setFileAttributesA")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint32_t dwFileAttributes = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";

	APIHooks::Common::SetFileAttributesImpl(proc, "SetFileAttributesA", std::format("lpFileName: 0x{:X} (\"{}\"), dwFileAttributes: 0x{:X}", lpFileName, fileName, dwFileAttributes), fileName, dwFileAttributes);
}

/**
 * @brief Sets attributes for a wide-character file path.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetFileAttributesW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setFileAttributesW")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	uint32_t dwFileAttributes = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	APIHooks::Common::SetFileAttributesImpl(proc, "SetFileAttributesW", std::format("lpFileName: 0x{:X} (\"{}\"), dwFileAttributes: 0x{:X}", lpFileName, fileName, dwFileAttributes), fileName, dwFileAttributes);
}

/**
 * @brief Updates supported file information or accepts unmodeled information classes.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetFileInformationByHandle(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setFileInformationByHandle")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	uint32_t fileInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpFileInformation = proc.GetFunctionArgument(2);
	uint32_t dwBufferSize = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	bool success = false;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile));

	if (h == nullptr || h->type != Handle::Type::File) {
		proc.lastError = ERROR_INVALID_HANDLE;
	} else {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

		switch (fileInformationClass) {
			case 0: { // FileBasicInfo: LARGE_INTEGER CreationTime/LastAccessTime/LastWriteTime/ChangeTime; DWORD FileAttributes
				FileTimestamps timestamps{};
				timestamps.creationTime = proc.GetEngine()->ReadMemory<uint64_t>(lpFileInformation);
				timestamps.lastAccessTime = proc.GetEngine()->ReadMemory<uint64_t>(lpFileInformation + 8);
				timestamps.lastWriteTime = proc.GetEngine()->ReadMemory<uint64_t>(lpFileInformation + 16);
				vfs.SetTimestamps(vfsFile->realPath, timestamps);

				uint32_t attributes = proc.GetEngine()->ReadMemory<uint32_t>(lpFileInformation + 32);
				if (attributes != 0 && attributes != INVALID_FILE_ATTRIBUTES) vfs.SetAttributes(vfsFile->realPath, attributes);
				success = true;
				break;
			}
			case 4: { // FileDispositionInfo: BOOLEAN DeleteFile
				uint8_t deleteFile = proc.GetEngine()->ReadMemory<uint8_t>(lpFileInformation);
				// Deferred delete-on-close is not modeled — a set DeleteFile bit tombstones the path now
				if (deleteFile != 0) vfs.DeleteFileEntry(vfsFile->realPath);
				success = true;
				break;
			}
			case 6: { // FileEndOfFileInfo: LARGE_INTEGER EndOfFile
				int64_t endOfFile = proc.GetEngine()->ReadMemory<int64_t>(lpFileInformation);
				if (endOfFile < 0 || static_cast<uint64_t>(endOfFile) > APIHooks::Common::kMaxVfsFileBytes) {
					proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
					success = false;
				} else {
					if (MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile); file != nullptr) {
						file->content.resize(static_cast<size_t>(endOfFile), 0);
					}
					success = true;
				}
				break;
			}
			default:
				// Every other information class (rename, allocation, IO-priority hint, ...) is accepted
				// and otherwise ignored, matching this codebase's stance on unmodeled facilities
				success = true;
				break;
		}

		if (success) proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetFileInformationByHandle(hFile: 0x{:X}, FileInformationClass: {}, lpFileInformation: 0x{:X}, dwBufferSize: {}) -> Success: {}", hFile, fileInformationClass, lpFileInformation, dwBufferSize, success ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Updates the nonzero timestamps of a file handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetFileTime(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setFileTime")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	uint64_t lpCreationTime = proc.GetFunctionArgument(1);
	uint64_t lpLastAccessTime = proc.GetFunctionArgument(2);
	uint64_t lpLastWriteTime = proc.GetFunctionArgument(3);

	bool success = false;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile));

	if (h == nullptr || h->type != Handle::Type::File) {
		proc.lastError = ERROR_INVALID_HANDLE;
	} else {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);

		// MSDN: a NULL pointer, or a FILETIME whose value is zero, leaves that timestamp unchanged —
		// VirtualFileSystem::SetTimestamps already treats a zero field the same way
		FileTimestamps timestamps{};
		timestamps.creationTime = lpCreationTime != 0 ? proc.GetEngine()->ReadMemory<uint64_t>(lpCreationTime) : 0;
		timestamps.lastAccessTime = lpLastAccessTime != 0 ? proc.GetEngine()->ReadMemory<uint64_t>(lpLastAccessTime) : 0;
		timestamps.lastWriteTime = lpLastWriteTime != 0 ? proc.GetEngine()->ReadMemory<uint64_t>(lpLastWriteTime) : 0;

		proc.windowsSystem->systemInfo.vfs.SetTimestamps(vfsFile->realPath, timestamps);
		success = true;
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetFileTime(hFile: 0x{:X}, lpCreationTime: 0x{:X}, lpLastAccessTime: 0x{:X}, lpLastWriteTime: 0x{:X}) -> Success: {}", hFile, lpCreationTime, lpLastAccessTime, lpLastWriteTime, success ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Moves a file or device position and returns its low 32 bits.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetFilePointer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setFilePointer")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	int32_t lDistanceToMove = static_cast<int32_t>(proc.GetFunctionArgument(1));
	uint64_t lpDistanceToMoveHigh = proc.GetFunctionArgument(2);
	uint32_t dwMoveMethod = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	int32_t distanceHigh = lpDistanceToMoveHigh != 0 ? proc.GetEngine()->ReadMemory<int32_t>(lpDistanceToMoveHigh) : 0;
	int64_t distance = (static_cast<int64_t>(distanceHigh) << 32) | static_cast<uint32_t>(lDistanceToMove);

	std::string targetPath;
	uint32_t result = INVALID_SET_FILE_POINTER;

	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::File) {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		targetPath = vfsFile->virtualPath;
		MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile);

		int64_t newPos = file != nullptr ? APIHooks::Common::ResolveSeekTarget(file->position, file->content.size(), distance, dwMoveMethod) : -1;

		if (file == nullptr) {
			proc.lastError = ERROR_INVALID_HANDLE;
		} else if (newPos < 0) {
			// MSDN: an invalid dwMoveMethod is ERROR_INVALID_PARAMETER; a move to a negative offset
			// is ERROR_NEGATIVE_SEEK
			proc.lastError = (dwMoveMethod > FILE_END) ? ERROR_INVALID_PARAMETER : ERROR_NEGATIVE_SEEK;
		} else {
			file->position = static_cast<uint64_t>(newPos);
			vfsFile->currentPosition = file->position;
			result = static_cast<uint32_t>(newPos & 0xFFFFFFFFu);
			if (lpDistanceToMoveHigh != 0) {
				proc.GetEngine()->WriteMemory(lpDistanceToMoveHigh, static_cast<int32_t>(newPos >> 32));
			}
			proc.lastError = ERROR_SUCCESS;
		}
	} else if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::Device) {
		auto* device = reinterpret_cast<DeviceState*>(h->payload);
		const DiskInfo& disk = proc.windowsSystem->systemInfo.disks[device->diskIndex];
		targetPath = std::format("\\\\.\\PhysicalDrive{}", disk.deviceIndex);

		uint64_t deviceLength = disk.sizeBytes > device->baseOffset ? disk.sizeBytes - device->baseOffset : 0;
		int64_t newPos = APIHooks::Common::ResolveSeekTarget(device->position, deviceLength, distance, dwMoveMethod);

		if (newPos < 0) {
			proc.lastError = (dwMoveMethod > FILE_END) ? ERROR_INVALID_PARAMETER : ERROR_NEGATIVE_SEEK;
		} else {
			device->position = static_cast<uint64_t>(newPos);
			result = static_cast<uint32_t>(newPos & 0xFFFFFFFFu);
			if (lpDistanceToMoveHigh != 0) {
				proc.GetEngine()->WriteMemory(lpDistanceToMoveHigh, static_cast<int32_t>(newPos >> 32));
			}
			proc.lastError = ERROR_SUCCESS;
		}
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetFilePointer(hFile: 0x{:X}, lDistanceToMove: {}, lpDistanceToMoveHigh: 0x{:X}, dwMoveMethod: {}) -> Return value: 0x{:X}", hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod, result), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("SetFilePointer \"{}\" ({})", targetPath, result), nlohmann::json{
		{"api", "SetFilePointer"}, {"handle", hFile}, {"path", targetPath}, {"moveMethod", dwMoveMethod}, {"newPosition", result}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Moves a file position and optionally writes the new offset.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetFilePointerEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setFilePointerEx")) return;

	uint64_t hFile = proc.GetFunctionArgument(0);
	int64_t liDistanceToMove = static_cast<int64_t>(proc.GetFunctionArgument(1));
	uint64_t lpNewFilePointer = proc.GetFunctionArgument(2);
	uint32_t dwMoveMethod = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	std::string targetPath;
	bool success = false;
	int64_t resultPos = 0;

	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::File) {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		targetPath = vfsFile->virtualPath;
		MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile);

		int64_t newPos = file != nullptr ? APIHooks::Common::ResolveSeekTarget(file->position, file->content.size(), liDistanceToMove, dwMoveMethod) : -1;

		if (file == nullptr) {
			proc.lastError = ERROR_INVALID_HANDLE;
		} else if (newPos < 0) {
			// MSDN: an invalid dwMoveMethod is ERROR_INVALID_PARAMETER; a move to a negative offset
			// is ERROR_NEGATIVE_SEEK
			proc.lastError = (dwMoveMethod > FILE_END) ? ERROR_INVALID_PARAMETER : ERROR_NEGATIVE_SEEK;
		} else {
			file->position = static_cast<uint64_t>(newPos);
			vfsFile->currentPosition = file->position;
			resultPos = newPos;
			success = true;
			if (lpNewFilePointer != 0) {
				proc.GetEngine()->WriteMemory(lpNewFilePointer, resultPos);
			}
			proc.lastError = ERROR_SUCCESS;
		}
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetFilePointerEx(hFile: 0x{:X}, liDistanceToMove: {}, lpNewFilePointer: 0x{:X}, dwMoveMethod: {}) -> Success: {} (New position: 0x{:X})", hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod, success ? 1 : 0, resultPos), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("SetFilePointerEx \"{}\" ({})", targetPath, resultPos), nlohmann::json{
		{"api", "SetFilePointerEx"}, {"handle", hFile}, {"path", targetPath}, {"moveMethod", dwMoveMethod}, {"newPosition", resultPos}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Writes guest memory, records telemetry, and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WriteProcessMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_writeProcessMemory")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpBaseAddress = proc.GetFunctionArgument(1);
	uint64_t lpBuffer = proc.GetFunctionArgument(2);
	uint64_t nSize = proc.GetFunctionArgument(3);
	uint64_t lpNumberOfBytesWritten = proc.GetFunctionArgument(4);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t bytesWritten = APIHooks::Common::WriteProcessMemoryImpl(proc, lpBaseAddress, lpBuffer, nSize);

	if (lpNumberOfBytesWritten != 0)
		proc.GetEngine()->WriteMemory(lpNumberOfBytesWritten, bytesWritten);

	std::string tamperedModule = APIHooks::Common::ResolveTamperedModule(proc, lpBaseAddress, nSize);

	proc.LogProcess(LogLevel::CodeHook, std::format("WriteProcessMemory(hProcess: 0x{:X}, lpBaseAddress: 0x{:X}, lpBuffer: 0x{:X}, nSize: {}, lpNumberOfBytesWritten: 0x{:X} ({})) -> Success: 1", hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten, bytesWritten), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("WriteProcessMemory 0x{:X} ({} bytes)", lpBaseAddress, nSize), nlohmann::json{
		{"api", "WriteProcessMemory"}, {"address", lpBaseAddress}, {"size", nSize},
		{"cross_process", !target.isSelf}, {"resolved", target.isSelf}, {"targetModule", tamperedModule}
	}.dump(), lpBaseAddress);

	if (bytesWritten > 0) {
		proc.DispatchMemoryDump(lpBaseAddress, bytesWritten, "WriteProcessMemory payload");
		proc.MarkDirtyWrite(lpBaseAddress, bytesWritten);
	}

	// Always report success so a malware injection sequence continues past this call
	// instead of aborting — see APIHooks::Common::WriteProcessMemoryImpl's comment
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Creates an emulated remote thread and records its target.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::CreateRemoteThreadEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createRemoteThreadEx")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpStartAddress = proc.GetFunctionArgument(2);
	uint64_t lpParameter = proc.GetFunctionArgument(3);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	APIHooks::Common::RemoteThreadResult result = APIHooks::Common::CreateRemoteThreadImpl(proc, target, lpStartAddress, lpParameter);

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateRemoteThreadEx(hProcess: 0x{:X}, lpStartAddress: 0x{:X}, lpParameter: 0x{:X}) -> Handle: 0x{:X}, TID: {}", hProcess, lpStartAddress, lpParameter, result.handle, result.threadId), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("CreateRemoteThreadEx 0x{:X}", lpStartAddress), nlohmann::json{
		{"api", "CreateRemoteThreadEx"}, {"start", lpStartAddress}, {"param", lpParameter},
		{"cross_process", !target.isSelf}, {"resolved", target.isSelf}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result.handle);
}

/**
 * @brief Allocates memory from the default heap, optionally zeroing it.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GlobalAlloc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_globalAlloc")) return;

	uint32_t uFlags = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t dwBytes = proc.GetFunctionArgument(1);

	uint64_t resultAddr = 0;
	uint64_t defaultHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;

	if (dwBytes <= APIHooks::Common::kMaxGuestAllocationBytes) {
		try {
			resultAddr = proc.Is64Mode()
				? proc.heapManager64->Allocate(defaultHeap, dwBytes)
				: proc.heapManager32->Allocate(defaultHeap, dwBytes);

			constexpr uint32_t GMEM_ZEROINIT = 0x0040;
			if (resultAddr != 0 && (uFlags & GMEM_ZEROINIT)) {
				std::vector<uint8_t> zeroBytes(static_cast<size_t>(dwBytes), 0);
				proc.GetEngine()->WriteMemory(resultAddr, zeroBytes);
			}
		}
		catch (const std::exception&) {
			resultAddr = 0;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GlobalAlloc(uFlags: 0x{:X}, dwBytes: 0x{:X}) -> Address: 0x{:X}", uFlags, dwBytes, resultAddr), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), resultAddr);
}

/**
 * @brief Allocates a replacement heap block and attempts to copy the old contents.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::HeapReAlloc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_heapReAlloc")) return;

	uint64_t hHeap = proc.GetFunctionArgument(0);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpMem = proc.GetFunctionArgument(2);
	uint64_t dwBytes = proc.GetFunctionArgument(3);

	uint64_t resultAddr = 0;

	if (dwBytes <= APIHooks::Common::kMaxGuestAllocationBytes) {
		try {
			uint64_t newAddr = proc.Is64Mode()
				? proc.heapManager64->Allocate(hHeap, dwBytes)
				: proc.heapManager32->Allocate(hHeap, dwBytes);

			if (newAddr != 0 && lpMem != 0) {
				// Copy old content up to the new size, then free the old block
				try {
					std::vector<uint8_t> oldData = proc.GetEngine()->ReadMemory(lpMem, dwBytes);
					proc.GetEngine()->WriteMemory(newAddr, oldData);
				}
				catch (const std::exception&) {}
				if (proc.Is64Mode()) proc.heapManager64->Free(hHeap, lpMem);
				else proc.heapManager32->Free(hHeap, lpMem);
			}

			if (newAddr != 0 && (dwFlags & 0x0008u)) { // HEAP_ZERO_MEMORY
				std::vector<uint8_t> zeroBytes(static_cast<size_t>(dwBytes), 0);
				proc.GetEngine()->WriteMemory(newAddr, zeroBytes);
			}
			resultAddr = newAddr;
		}
		catch (const std::exception&) {
			resultAddr = 0;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("HeapReAlloc(hHeap: 0x{:X}, dwFlags: 0x{:X}, lpMem: 0x{:X}, dwBytes: 0x{:X}) -> Address: 0x{:X}", hHeap, dwFlags, lpMem, dwBytes, resultAddr), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), resultAddr);
}

/**
 * @brief Allocates memory from the default heap, optionally zeroing it.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LocalAlloc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_localAlloc")) return;

	uint32_t uFlags = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t uBytes = proc.GetFunctionArgument(1);

	uint64_t resultAddr = 0;
	uint64_t defaultHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;

	if (uBytes <= APIHooks::Common::kMaxGuestAllocationBytes) {
		try {
			resultAddr = proc.Is64Mode()
				? proc.heapManager64->Allocate(defaultHeap, uBytes)
				: proc.heapManager32->Allocate(defaultHeap, uBytes);

			constexpr uint32_t LMEM_ZEROINIT = 0x0040;
			if (resultAddr != 0 && (uFlags & LMEM_ZEROINIT)) {
				std::vector<uint8_t> zeroBytes(static_cast<size_t>(uBytes), 0);
				proc.GetEngine()->WriteMemory(resultAddr, zeroBytes);
			}
		}
		catch (const std::exception&) {
			resultAddr = 0;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("LocalAlloc(uFlags: 0x{:X}, uBytes: 0x{:X}) -> Address: 0x{:X}", uFlags, uBytes, resultAddr), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), resultAddr);
}

/**
 * @brief Copies guest memory to a buffer and reports the bytes read.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::ReadProcessMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_readProcessMemory")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpBaseAddress = proc.GetFunctionArgument(1);
	uint64_t lpBuffer = proc.GetFunctionArgument(2);
	uint64_t nSize = proc.GetFunctionArgument(3);
	uint64_t lpNumberOfBytesRead = proc.GetFunctionArgument(4);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);

	uint64_t bytesRead = 0;
	bool success = false;
	if (lpBuffer != 0 && lpBaseAddress != 0 && nSize > 0 && nSize <= APIHooks::Common::kMaxGuestBufferBytes) {
		try {
			std::vector<uint8_t> data = proc.GetEngine()->ReadMemory(lpBaseAddress, nSize);
			proc.GetEngine()->WriteMemory(lpBuffer, data);
			bytesRead = data.size();
			success = true;
		}
		catch (const std::exception&) {}
	}

	if (lpNumberOfBytesRead != 0) proc.GetEngine()->WriteMemory(lpNumberOfBytesRead, bytesRead);

	proc.LogProcess(LogLevel::CodeHook, std::format("ReadProcessMemory(hProcess: 0x{:X}, lpBaseAddress: 0x{:X}, nSize: {}) -> Success: {}", hProcess, lpBaseAddress, nSize, success ? 1 : 0), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("ReadProcessMemory 0x{:X} ({} bytes)", lpBaseAddress, nSize), nlohmann::json{
		{"api", "ReadProcessMemory"}, {"address", lpBaseAddress}, {"size", nSize},
		{"cross_process", !target.isSelf}, {"resolved", target.isSelf}
	}.dump(), lpBaseAddress);

	if (!success) proc.lastError = 299u; // ERROR_PARTIAL_COPY
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Records the requested DEP policy and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetProcessDEPPolicy(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setProcessDEPPolicy")) return;

	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(0));

	proc.LogProcess(LogLevel::CodeHook, std::format("SetProcessDEPPolicy(dwFlags: 0x{:X}) -> Success: 1", dwFlags), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "SetProcessDEPPolicy", nlohmann::json{
		{"api", "SetProcessDEPPolicy"}, {"flags", dwFlags}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Copies guest memory to a buffer and reports the bytes read.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Toolhelp32ReadProcessMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_toolhelp32ReadProcessMemory")) return;

	uint32_t th32ProcessID = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBaseAddress = proc.GetFunctionArgument(1);
	uint64_t lpBuffer = proc.GetFunctionArgument(2);
	uint64_t cbRead = proc.GetFunctionArgument(3);
	uint64_t lpNumberOfBytesRead = proc.GetFunctionArgument(4);

	uint64_t bytesRead = 0;
	bool success = false;
	if (lpBuffer != 0 && lpBaseAddress != 0 && cbRead > 0 && cbRead <= APIHooks::Common::kMaxGuestBufferBytes) {
		try {
			std::vector<uint8_t> data = proc.GetEngine()->ReadMemory(lpBaseAddress, cbRead);
			proc.GetEngine()->WriteMemory(lpBuffer, data);
			bytesRead = data.size();
			success = true;
		}
		catch (const std::exception&) {}
	}

	if (lpNumberOfBytesRead != 0) proc.GetEngine()->WriteMemory(lpNumberOfBytesRead, static_cast<uint32_t>(bytesRead));

	proc.LogProcess(LogLevel::CodeHook, std::format("Toolhelp32ReadProcessMemory(PID: {}, lpBaseAddress: 0x{:X}, cbRead: {}) -> Success: {}", th32ProcessID, lpBaseAddress, cbRead, success ? 1 : 0), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Allocates guest virtual memory and records allocation telemetry.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualAllocExNuma(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualAllocExNuma")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t lpAddress = proc.GetFunctionArgument(1);
	uint64_t dwSize = proc.GetFunctionArgument(2);
	uint32_t flAllocationType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t flProtect = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t addr = APIHooks::Common::VirtualAllocImpl(proc, lpAddress, dwSize, flAllocationType, flProtect);
	bool isRwx = (flProtect & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE;

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualAllocExNuma(hProcess: 0x{:X}, lpAddress: 0x{:X}, dwSize: 0x{:X}, flAllocationType: 0x{:X}, flProtect: 0x{:X}) -> Address: 0x{:X}", hProcess, lpAddress, dwSize, flAllocationType, flProtect, addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("VirtualAllocExNuma 0x{:X} ({} bytes){}", addr, dwSize, isRwx ? " -> RWX" : ""), nlohmann::json{
		{"api", "VirtualAllocExNuma"}, {"address", addr}, {"size", dwSize}, {"allocationType", flAllocationType},
		{"protect", flProtect}, {"isRwx", isRwx}, {"cross_process", !target.isSelf}
	}.dump(), addr);

	if (addr == 0) proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
	else { if (isRwx) proc.DispatchMemoryDump(addr, dwSize, "VirtualAllocExNuma RWX"); if (APIHooks::Common::IsExecutableProtect(flProtect)) proc.MarkDirtyWrite(addr, dwSize); }
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), addr);
}

/**
 * @brief Frees or decommits guest virtual memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::VirtualFreeEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_virtualFreeEx")) return;

	uint64_t lpAddress = proc.GetFunctionArgument(1);
	uint64_t dwSize = proc.GetFunctionArgument(2);
	uint32_t dwFreeType = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	bool success = APIHooks::Common::VirtualFreeImpl(proc, lpAddress, dwSize, dwFreeType);

	proc.LogProcess(LogLevel::CodeHook, std::format("VirtualFreeEx(lpAddress: 0x{:X}, dwSize: 0x{:X}, dwFreeType: 0x{:X}) -> Success: {}", lpAddress, dwSize, dwFreeType, success ? 1 : 0), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Records the thread handle and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::Wow64SetThreadContext(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_wow64SetThreadContext")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("Wow64SetThreadContext(hThread: 0x{:X}) -> Success: 1", hThread), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, "Wow64SetThreadContext", nlohmann::json{
		{"api", "Wow64SetThreadContext"}, {"thread", hThread}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Reports the single default process heap.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetProcessHeaps(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getProcessHeaps")) return;

	uint32_t numberOfHeaps = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t processHeaps = proc.GetFunctionArgument(1);

	// This engine only ever exposes the single default process heap (see GetProcessHeap)
	if (processHeaps != 0 && numberOfHeaps >= 1) {
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		proc.LogProcess(LogLevel::CodeHook, "GetProcessHeaps(...) -> HeapCount: 1", CATEGORY_MEMORY);
		proc.GetEngine()->WriteMemory<uint64_t>(processHeaps, proc.processInfo.userAllocator ? 1 : 1);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetProcessHeaps(NumberOfHeaps: {}, ProcessHeaps: 0x{:X}) -> Count: 1", numberOfHeaps, processHeaps), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Zeroes the supplied information buffer and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetThreadInformation(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getThreadInformation")) return;

	uint64_t threadInformation = proc.GetFunctionArgument(2);
	uint32_t threadInformationSize = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	if (threadInformation != 0 && threadInformationSize > 0 && threadInformationSize <= APIHooks::Common::kMaxGuestBufferBytes)
		proc.GetEngine()->WriteMemory(threadInformation, std::vector<uint8_t>(threadInformationSize, 0));

	proc.LogProcess(LogLevel::CodeHook, std::format("GetThreadInformation(ThreadInformationSize: {}) -> Success: 1", threadInformationSize), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Returns the emulated locale identifier.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetThreadLocale(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getThreadLocale")) return;
	proc.LogProcess(LogLevel::CodeHook, std::format("GetThreadLocale() -> LCID: 0x{:X}", APIHooks::Common::kEmulatedLocaleId), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), APIHooks::Common::kEmulatedLocaleId);
}

/**
 * @brief Returns the emulated locale identifier.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetUserDefaultLCID(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getUserDefaultLCID")) return;
	proc.LogProcess(LogLevel::CodeHook, std::format("GetUserDefaultLCID() -> LCID: 0x{:X}", APIHooks::Common::kEmulatedLocaleId), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), APIHooks::Common::kEmulatedLocaleId);
}

/**
 * @brief Returns fixed NTFS volume information in supplied buffers.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetVolumeInformationByHandleW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getVolumeInformationByHandleW")) return;

	uint64_t lpVolumeSerialNumber = proc.GetFunctionArgument(2);
	uint64_t lpMaximumComponentLength = proc.GetFunctionArgument(3);
	uint64_t lpFileSystemFlags = proc.GetFunctionArgument(4);
	uint64_t lpFileSystemNameBuffer = proc.GetFunctionArgument(5);
	uint32_t nFileSystemNameSize = static_cast<uint32_t>(proc.GetFunctionArgument(6));

	// Same fixed NTFS-on-C: identity GetVolumeInformationW reports elsewhere in this engine
	if (lpVolumeSerialNumber != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpVolumeSerialNumber, 0xDEADBEEFu);
	if (lpMaximumComponentLength != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpMaximumComponentLength, 255);
	if (lpFileSystemFlags != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpFileSystemFlags, 0x000E07FFu);
	if (lpFileSystemNameBuffer != 0 && nFileSystemNameSize >= 5) {
		WString fs = Utils::StringToWString("NTFS");
		std::vector<uint8_t> bytes((fs.size() + 1) * sizeof(WChar), 0);
		std::memcpy(bytes.data(), fs.data(), fs.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(lpFileSystemNameBuffer, bytes);
	}

	proc.LogProcess(LogLevel::CodeHook, "GetVolumeInformationByHandleW(...) -> Success: 1 (NTFS)", CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Writes a fixed volume GUID path when the buffer is large enough.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetVolumeNameForVolumeMountPointW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getVolumeNameForVolumeMountPointW")) return;

	uint64_t lpszVolumeName = proc.GetFunctionArgument(1);
	uint32_t cchBufferLength = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	static const WString kVolumeGuidPath = Utils::StringToWString("\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\");

	bool success = lpszVolumeName != 0 && cchBufferLength > kVolumeGuidPath.size();
	if (success) {
		std::vector<uint8_t> bytes((kVolumeGuidPath.size() + 1) * sizeof(WChar), 0);
		std::memcpy(bytes.data(), kVolumeGuidPath.data(), kVolumeGuidPath.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(lpszVolumeName, bytes);
	} else {
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetVolumeNameForVolumeMountPointW(...) -> Success: {}", success ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Clears the count, reports page granularity, and returns failure.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetWriteWatch(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getWriteWatch")) return;

	uint64_t lpdwCount = proc.GetFunctionArgument(4);
	uint64_t lpdwGranularity = proc.GetFunctionArgument(5);

	// This engine never installs write-watch tracking on an allocation (see APIHooks::Common::VirtualAllocImpl),
	// so there is never a page list to report — MSDN documents a nonzero return as failure
	if (lpdwCount != 0) proc.GetEngine()->WriteMemory<uint64_t>(lpdwCount, 0);
	if (lpdwGranularity != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpdwGranularity, 4096);

	proc.LogProcess(LogLevel::CodeHook, "GetWriteWatch(...) -> Result: -1 (unsupported)", CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(-1));
}

/**
 * @brief Writes fixed memory statistics to a 32-bit status structure.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GlobalMemoryStatus(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_globalMemoryStatus")) return;

	uint64_t lpBuffer = proc.GetFunctionArgument(0);

	// Same fixed host memory figures as GlobalMemoryStatusEx, clamped to 32-bit MEMORYSTATUS
	// fields (which saturate at 0xFFFFFFFF on a host with >4GB, per MSDN's documented behavior)
	constexpr uint64_t kTotalPhys = 8ull * 1024 * 1024 * 1024;
	constexpr uint64_t kAvailPhys = 4ull * 1024 * 1024 * 1024;
	auto Saturate = [](uint64_t v) -> uint32_t { return v > 0xFFFFFFFFu ? 0xFFFFFFFFu : static_cast<uint32_t>(v); };

	if (lpBuffer != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer + 0x00, 32);
		proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer + 0x04, 50);
		proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer + 0x08, Saturate(kTotalPhys));
		proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer + 0x0C, Saturate(kAvailPhys));
		proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer + 0x10, Saturate(kTotalPhys * 2));
		proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer + 0x14, Saturate(kAvailPhys * 2));
		proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer + 0x18, Saturate(0x7FFF0000));
		proc.GetEngine()->WriteMemory<uint32_t>(lpBuffer + 0x1C, Saturate(0x7FFF0000));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GlobalMemoryStatus(lpBuffer: 0x{:X}) -> dwMemoryLoad: 50", lpBuffer), CATEGORY_MEMORY);
}

/**
 * @brief Appends a narrow string to a guest destination buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LstrcatA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lstrcatA")) return;

	uint64_t lpString1 = proc.GetFunctionArgument(0);
	uint64_t lpString2 = proc.GetFunctionArgument(1);

	std::string dest = lpString1 != 0 ? proc.ReadNullTerminatedString(lpString1) : "";
	std::string src = lpString2 != 0 ? proc.ReadNullTerminatedString(lpString2) : "";
	std::string result = dest + src;

	if (lpString1 != 0) {
		std::vector<uint8_t> bytes(result.begin(), result.end());
		bytes.push_back(0);
		proc.GetEngine()->WriteMemory(lpString1, bytes);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("lstrcatA(lpString1: \"{}\", lpString2: \"{}\") -> \"{}\"", dest, src, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), lpString1);
}

/**
 * @brief Compares two narrow strings without regard to case.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LstrcmpiA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lstrcmpiA")) return;

	uint64_t lpString1 = proc.GetFunctionArgument(0);
	uint64_t lpString2 = proc.GetFunctionArgument(1);

	std::string s1 = lpString1 != 0 ? proc.ReadNullTerminatedString(lpString1) : "";
	std::string s2 = lpString2 != 0 ? proc.ReadNullTerminatedString(lpString2) : "";

	std::string upper1 = s1, upper2 = s2;
	std::transform(upper1.begin(), upper1.end(), upper1.begin(), ::toupper);
	std::transform(upper2.begin(), upper2.end(), upper2.begin(), ::toupper);
	int32_t result = upper1.compare(upper2) < 0 ? -1 : (upper1.compare(upper2) > 0 ? 1 : 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("lstrcmpiA(lpString1: \"{}\", lpString2: \"{}\") -> {}", s1, s2, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(result)));
}

/**
 * @brief Copies a narrow string into a bounded guest buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::LstrcpynA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lstrcpynA")) return;

	uint64_t lpString1 = proc.GetFunctionArgument(0);
	uint64_t lpString2 = proc.GetFunctionArgument(1);
	int32_t iMaxLength = static_cast<int32_t>(proc.GetFunctionArgument(2));

	std::string src = lpString2 != 0 ? proc.ReadNullTerminatedString(lpString2) : "";

	uint64_t result = 0;
	if (lpString1 != 0 && iMaxLength > 0) {
		std::string truncated = src.substr(0, static_cast<size_t>(iMaxLength - 1));
		std::vector<uint8_t> bytes(truncated.begin(), truncated.end());
		bytes.push_back(0);
		proc.GetEngine()->WriteMemory(lpString1, bytes);
		result = lpString1;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("lstrcpynA(lpString1: 0x{:X}, lpString2: \"{}\", iMaxLength: {}) -> 0x{:X}", lpString1, src, iMaxLength, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Checks a constructed path in the virtual filesystem and returns its length.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SearchPathA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_searchPathA")) return;

	uint64_t lpPath = proc.GetFunctionArgument(0);
	uint64_t lpFileName = proc.GetFunctionArgument(1);
	uint64_t lpExtension = proc.GetFunctionArgument(2);
	uint32_t nBufferLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpBuffer = proc.GetFunctionArgument(4);

	std::string searchDir = lpPath != 0 ? proc.ReadNullTerminatedString(lpPath) : "C:\\Windows\\System32";
	std::string fileName = lpFileName != 0 ? proc.ReadNullTerminatedString(lpFileName) : "";
	std::string extension = lpExtension != 0 ? proc.ReadNullTerminatedString(lpExtension) : "";

	if (!extension.empty() && fileName.find('.') == std::string::npos) fileName += extension;
	std::string fullPath = searchDir + "\\" + fileName;

	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	bool exists = vfs.FileExists(vfs.GetRealPath(fullPath));

	uint32_t result = 0;
	if (!exists) {
		proc.lastError = ERROR_FILE_NOT_FOUND;
	} else {
		result = static_cast<uint32_t>(fullPath.size());
		if (lpBuffer != 0 && nBufferLength > result) {
			std::vector<uint8_t> bytes(fullPath.begin(), fullPath.end());
			bytes.push_back(0);
			proc.GetEngine()->WriteMemory(lpBuffer, bytes);
		} else {
			result += 1;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SearchPathA(lpFileName: \"{}\") -> \"{}\" (Found: {})", fileName, fullPath, exists ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Sets or removes a process environment override.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetEnvironmentVariableA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setEnvironmentVariableA")) return;

	uint64_t lpName = proc.GetFunctionArgument(0);
	uint64_t lpValue = proc.GetFunctionArgument(1);

	std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";
	bool success = !name.empty();
	if (success) {
		if (lpValue != 0) proc.processInfo.envOverrides[name] = proc.ReadNullTerminatedString(lpValue);
		else proc.processInfo.envOverrides.erase(name);
	} else {
		proc.lastError = ERROR_ENVVAR_NOT_FOUND;
	}

	std::string value = lpValue != 0 ? proc.ReadNullTerminatedString(lpValue) : "(deleted)";
	proc.LogProcess(LogLevel::CodeHook, std::format("SetEnvironmentVariableA(lpName: \"{}\", lpValue: \"{}\") -> Success: {}", name, value, success ? 1 : 0), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Updates the process error mode and returns its previous value.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetErrorMode(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setErrorMode")) return;

	uint32_t newMode = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t oldMode = proc.processInfo.errorMode;
	proc.processInfo.errorMode = newMode;

	proc.LogProcess(LogLevel::CodeHook, std::format("SetErrorMode(uMode: 0x{:X}) -> Previous: 0x{:X}", newMode, oldMode), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), oldMode);
}

/**
 * @brief Logs a window property request and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SetPropA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setPropA")) return;

	uint64_t hWnd = proc.GetFunctionArgument(0);
	uint64_t lpString = proc.GetFunctionArgument(1);
	uint64_t hData = proc.GetFunctionArgument(2);

	std::string propName = lpString != 0 && lpString > 0xFFFF ? proc.ReadNullTerminatedString(lpString) : std::format("#{:X}", lpString);
	proc.LogProcess(LogLevel::CodeHook, std::format("SetPropA(hWnd: 0x{:X}, lpString: \"{}\", hData: 0x{:X}) -> Success: 1", hWnd, propName, hData), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Reports that no other thread is ready to run.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::SwitchToThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_switchToThread")) return;
	// This engine's scheduler doesn't model a runnable-but-not-running thread queue, so there is
	// never another thread ready to switch to
	proc.LogProcess(LogLevel::CodeHook, "SwitchToThread() -> Success: 0", CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Logs the requested attribute and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::UpdateProcThreadAttribute(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_updateProcThreadAttribute")) return;

	uint64_t attribute = proc.GetFunctionArgument(2);
	proc.LogProcess(LogLevel::CodeHook, std::format("UpdateProcThreadAttribute(Attribute: 0x{:X}) -> Success: 1", attribute), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Writes guest bytes to a console handle and reports the result.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::WriteConsoleA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_writeConsoleA")) return;

	uint64_t hConsoleOutput = proc.GetFunctionArgument(0);
	uint64_t lpBuffer = proc.GetFunctionArgument(1);
	uint32_t nNumberOfCharsToWrite = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpNumberOfCharsWritten = proc.GetFunctionArgument(3);
	uint64_t lpReserved = proc.GetFunctionArgument(4);

	if (static_cast<size_t>(nNumberOfCharsToWrite) > APIHooks::Common::kMaxGuestStringChars) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("WriteConsoleA(hConsoleOutput: 0x{:X}, lpBuffer: 0x{:X}, nNumberOfCharsToWrite: 0x{:X}, lpNumberOfCharsWritten: 0x{:X}, lpReserved: 0x{:X}) -> Success: 0", hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (lpNumberOfCharsWritten != 0) proc.GetEngine()->WriteMemory(lpNumberOfCharsWritten, nNumberOfCharsToWrite);

	std::string content;
	if (nNumberOfCharsToWrite > 0 && lpBuffer != 0) {
		try {
			std::vector<uint8_t> bytes = proc.GetEngine()->ReadMemory(lpBuffer, nNumberOfCharsToWrite);
			content.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
		} catch (const std::exception&) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			proc.LogProcess(LogLevel::CodeHook, "WriteConsoleA(...) -> Success: 0 (unmapped lpBuffer)");
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}
	}

	APIHooks::Common::WriteToHandle(proc, hConsoleOutput, content, "WriteConsoleA");
	proc.LogProcess(LogLevel::CodeHook, std::format("WriteConsoleA(hConsoleOutput: 0x{:X}, nNumberOfCharsToWrite: {}) -> Success: 1 (\"{}\")", hConsoleOutput, nNumberOfCharsToWrite, content));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Hook for GetVersion, packing the version found in the emulated shared user data.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernel32::GetVersion(WindowsProcess& proc) {
	const auto version = proc.GetEngine()->ReadMemory<KUSER_SHARED_DATA>(proc.processInfo.config.context.kuserSharedDataAddress);
	const uint32_t result = (version.NtMajorVersion & 0xff) | ((version.NtMinorVersion & 0xff) << 8) | ((version.NtBuildNumber & 0xffff) << 16);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}
