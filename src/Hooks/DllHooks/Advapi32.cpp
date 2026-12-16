#include <torito/Hooks/DllHooks/Advapi32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Creates a cryptographic provider handle and logs the supplied names.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptAcquireContextA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptAcquireContextA")) return;

	uint64_t phProv = proc.GetFunctionArgument(0);
	uint64_t pszContainer = proc.GetFunctionArgument(1);
	uint64_t pszProvider = proc.GetFunctionArgument(2);
	uint32_t dwProvType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	std::string container = pszContainer != 0 ? proc.ReadNullTerminatedString(pszContainer) : "";
	std::string provider = pszProvider != 0 ? proc.ReadNullTerminatedString(pszProvider) : "";

	uint64_t handle = proc.nextCryptHandle++;
	if (phProv != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phProv, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phProv, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptAcquireContextA(phProv: 0x{:X}, pszContainer: \"{}\", pszProvider: \"{}\", dwProvType: {}, dwFlags: 0x{:X}) -> Handle: 0x{:X}, Success: 1", phProv, container, provider, dwProvType, dwFlags, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("CryptAcquireContextA \"{}\"", provider), nlohmann::json{
		{"api", "CryptAcquireContextA"}, {"container", container}, {"provider", provider}, {"provType", dwProvType}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Creates a cryptographic provider handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptAcquireContextW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptAcquireContextW")) return;

	uint64_t phProv = proc.GetFunctionArgument(0);
	uint32_t dwProvType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	uint64_t handle = proc.nextCryptHandle++;
	if (phProv != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phProv, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phProv, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptAcquireContextW(phProv: 0x{:X}, dwProvType: {}, dwFlags: 0x{:X}) -> Handle: 0x{:X}, Success: 1", phProv, dwProvType, dwFlags, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, "CryptAcquireContextW", nlohmann::json{
		{"api", "CryptAcquireContextW"}, {"provType", dwProvType}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Decrypts supported RC4 data and reports the outcome.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptDecrypt(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptDecrypt")) return;

	constexpr uint32_t kCalgRc4 = 0x00006801;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t hHash = proc.GetFunctionArgument(1);
	uint32_t final = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t pbData = proc.GetFunctionArgument(4);
	uint64_t pdwDataLen = proc.GetFunctionArgument(5);

	uint32_t dataLen = pdwDataLen != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(pdwDataLen) : 0;
	bool decrypted = false;

	if (dataLen > APIHooks::Common::kMaxGuestBufferBytes) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("CryptDecrypt(hKey: 0x{:X}, hHash: 0x{:X}, Final: {}, dwFlags: 0x{:X}, pbData: 0x{:X}, dwDataLen: {}) -> Success: 0", hKey, hHash, final, dwFlags, pbData, dataLen), CATEGORY_MEMORY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	auto it = proc.cryptKeys.find(hKey);
	if (it != proc.cryptKeys.end() && pbData != 0 && dataLen > 0) {
		if (it->second.algId == kCalgRc4 && !it->second.keyBytes.empty()) {
			try {
				std::vector<uint8_t> data = proc.GetEngine()->ReadMemory(pbData, dataLen);
				APIHooks::Common::Rc4Apply(it->second.keyBytes, data.data(), data.size());
				proc.GetEngine()->WriteMemory(pbData, data);
				proc.DispatchMemoryDump(pbData, dataLen, "CryptDecrypt output (RC4)");
				decrypted = true;
			}
			catch (const std::exception&) {
				// An unmapped pbData (UnicornEngineException) or a failed allocation leaves the
				// buffer untouched rather than propagating out of the hook
				decrypted = false;
			}
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptDecrypt(hKey: 0x{:X}, hHash: 0x{:X}, Final: {}, dwFlags: 0x{:X}, pbData: 0x{:X}, dwDataLen: {}) -> Success: 1{}", hKey, hHash, final, dwFlags, pbData, dataLen, decrypted ? "" : " (algorithm unsupported, buffer unmodified)"), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("CryptDecrypt {} bytes{}", dataLen, decrypted ? "" : " (unsupported algorithm)"), nlohmann::json{
		{"api", "CryptDecrypt"}, {"size", dataLen}, {"decrypted", decrypted}
	}.dump(), pbData);

	// Always report success so the sample continues past this call rather than aborting —
	// same reasoning as WriteProcessMemory always reporting success
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Stores a cryptographic key handle and recognized plaintext key bytes.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptImportKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptImportKey")) return;

	uint64_t hProv = proc.GetFunctionArgument(0);
	uint64_t pbData = proc.GetFunctionArgument(1);
	uint32_t dwDataLen = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t hPubKey = proc.GetFunctionArgument(3);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t phKey = proc.GetFunctionArgument(5);

	uint32_t algId = 0;
	std::vector<uint8_t> keyBytes;
	bool recognized = false;

	if (dwDataLen > APIHooks::Common::kMaxGuestBufferBytes) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("CryptImportKey(hProv: 0x{:X}, pbData: 0x{:X}, dwDataLen: {}, hPubKey: 0x{:X}, dwFlags: 0x{:X}, phKey: 0x{:X}) -> Success: 0", hProv, pbData, dwDataLen, hPubKey, dwFlags, phKey), CATEGORY_MODULE);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (dwDataLen >= 12) {
		std::vector<uint8_t> blob = proc.GetEngine()->ReadMemory(pbData, dwDataLen);
		uint8_t bType = blob[0];
		algId = static_cast<uint32_t>(blob[4]) | (static_cast<uint32_t>(blob[5]) << 8) | (static_cast<uint32_t>(blob[6]) << 16) | (static_cast<uint32_t>(blob[7]) << 24);
		uint32_t keySize = static_cast<uint32_t>(blob[8]) | (static_cast<uint32_t>(blob[9]) << 8) | (static_cast<uint32_t>(blob[10]) << 16) | (static_cast<uint32_t>(blob[11]) << 24);
		constexpr uint8_t kPlaintextKeyBlob = 0x8;
		if (bType == kPlaintextKeyBlob && 12ull + keySize <= dwDataLen) {
			keyBytes.assign(blob.begin() + 12, blob.begin() + 12 + keySize);
			recognized = true;
		}
	}

	uint64_t handle = proc.nextCryptHandle++;
	proc.cryptKeys[handle] = {algId, keyBytes};

	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptImportKey(hProv: 0x{:X}, pbData: 0x{:X}, dwDataLen: {}, hPubKey: 0x{:X}, dwFlags: 0x{:X}) -> Handle: 0x{:X}, AlgId: 0x{:X}, KeySize: {}, Success: 1", hProv, pbData, dwDataLen, hPubKey, dwFlags, handle, algId, keyBytes.size()), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("CryptImportKey AlgId=0x{:X} ({} byte key)", algId, keyBytes.size()), nlohmann::json{
		{"api", "CryptImportKey"}, {"algId", algId}, {"keySize", keyBytes.size()}, {"recognizedFormat", recognized}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Stops or interrogates a service and writes its status.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::ControlService(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_controlService")) return;

	uint64_t hService = proc.GetFunctionArgument(0);
	uint32_t dwControl = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpServiceStatus = proc.GetFunctionArgument(2);

	std::string serviceName = APIHooks::Common::ResolveServiceName(proc, hService);
	bool success = false;
	uint32_t errorCode = ERROR_SUCCESS;

	if (serviceName.empty()) {
		errorCode = ERROR_INVALID_HANDLE;
	} else if (dwControl == SERVICE_CONTROL_STOP) {
		auto& runningState = proc.windowsSystem->serviceRunningState;
		auto it = runningState.find(serviceName);
		uint32_t currentState = it != runningState.end() ? it->second : SERVICE_STOPPED;
		if (currentState != SERVICE_RUNNING) {
			errorCode = ERROR_SERVICE_NOT_ACTIVE;
		} else {
			runningState[serviceName] = SERVICE_STOPPED;
			success = true;
		}
	} else if (dwControl == SERVICE_CONTROL_INTERROGATE) {
		success = true;
	} else {
		errorCode = ERROR_INVALID_SERVICE_CONTROL;
	}

	if (success && lpServiceStatus != 0) {
		SERVICE_STATUS status = APIHooks::Common::BuildServiceStatus(proc, serviceName);
		proc.GetEngine()->WriteMemory(lpServiceStatus, std::vector<uint8_t>(reinterpret_cast<uint8_t*>(&status), reinterpret_cast<uint8_t*>(&status) + sizeof(status)));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("ControlService(hService: 0x{:X} (\"{}\"), dwControl: {}) -> Success: {}", hService, serviceName, dwControl, success ? 1 : 0), CATEGORY_SERVICE);
	proc.lastError = errorCode;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Creates a service from narrow-string arguments.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CreateServiceA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createServiceA")) return;

	uint64_t lpServiceName = proc.GetFunctionArgument(1);
	uint64_t lpDisplayName = proc.GetFunctionArgument(2);
	uint32_t dwServiceType = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint32_t dwStartType = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint32_t dwErrorControl = static_cast<uint32_t>(proc.GetFunctionArgument(6));
	uint64_t lpBinaryPathName = proc.GetFunctionArgument(7);
	uint64_t lpdwTagId = proc.GetFunctionArgument(9);

	std::string serviceName = lpServiceName != 0 ? proc.ReadNullTerminatedString(lpServiceName) : "";
	std::string displayName = lpDisplayName != 0 ? proc.ReadNullTerminatedString(lpDisplayName) : "";
	std::string binaryPathName = lpBinaryPathName != 0 ? proc.ReadNullTerminatedString(lpBinaryPathName) : "";

	uint32_t handle = APIHooks::Common::CreateServiceImpl(proc, serviceName, displayName, dwServiceType, dwStartType, dwErrorControl, binaryPathName, "CreateServiceA");
	if (handle != 0 && lpdwTagId != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpdwTagId, 1);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates a service from wide-string arguments.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CreateServiceW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createServiceW")) return;

	uint64_t lpServiceName = proc.GetFunctionArgument(1);
	uint64_t lpDisplayName = proc.GetFunctionArgument(2);
	uint32_t dwServiceType = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint32_t dwStartType = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint32_t dwErrorControl = static_cast<uint32_t>(proc.GetFunctionArgument(6));
	uint64_t lpBinaryPathName = proc.GetFunctionArgument(7);
	uint64_t lpdwTagId = proc.GetFunctionArgument(9);

	std::string serviceName = lpServiceName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpServiceName)) : "";
	std::string displayName = lpDisplayName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpDisplayName)) : "";
	std::string binaryPathName = lpBinaryPathName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpBinaryPathName)) : "";

	uint32_t handle = APIHooks::Common::CreateServiceImpl(proc, serviceName, displayName, dwServiceType, dwStartType, dwErrorControl, binaryPathName, "CreateServiceW");
	if (handle != 0 && lpdwTagId != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpdwTagId, 1);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Deletes a service registry key and clears its running state.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::DeleteService(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_deleteService")) return;

	uint64_t hService = proc.GetFunctionArgument(0);
	std::string serviceName = APIHooks::Common::ResolveServiceName(proc, hService);

	bool success = false;
	uint32_t errorCode = ERROR_INVALID_HANDLE;

	if (!serviceName.empty()) {
		success = proc.windowsSystem->systemInfo.registry.DeleteKey(APIHooks::Common::ServiceRegistryKeyPath(serviceName));
		proc.windowsSystem->serviceRunningState.erase(serviceName);
		errorCode = success ? ERROR_SUCCESS : ERROR_SERVICE_DOES_NOT_EXIST;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("DeleteService(hService: 0x{:X} (\"{}\")) -> Success: {}", hService, serviceName, success ? 1 : 0), CATEGORY_SERVICE);
	proc.lastError = errorCode;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Reports that the thread has no token.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::OpenThreadToken(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openThreadToken")) return;

	uint64_t ThreadHandle = proc.GetFunctionArgument(0);
	uint32_t DesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t OpenAsSelf = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t TokenHandle = proc.GetFunctionArgument(3);

	proc.lastError = ERROR_NO_TOKEN;

	proc.LogProcess(LogLevel::CodeHook, std::format("OpenThreadToken(ThreadHandle: 0x{:X}, DesiredAccess: 0x{:X}, OpenAsSelf: {}, TokenHandle: 0x{:X}) -> Success: 0", ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Creates a service control manager handle for the narrow API.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::OpenSCManagerA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openSCManagerA")) return;

	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::ServiceControlManager, nullptr);

	proc.LogProcess(LogLevel::CodeHook, std::format("OpenSCManagerA() -> Handle: 0x{:X}", handle), CATEGORY_SERVICE);
	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates a service control manager handle for the wide API.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::OpenSCManagerW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openSCManagerW")) return;

	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::ServiceControlManager, nullptr);

	proc.LogProcess(LogLevel::CodeHook, std::format("OpenSCManagerW() -> Handle: 0x{:X}", handle), CATEGORY_SERVICE);
	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Opens a service using a narrow name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::OpenServiceA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openServiceA")) return;

	uint64_t lpServiceName = proc.GetFunctionArgument(1);
	std::string serviceName = lpServiceName != 0 ? proc.ReadNullTerminatedString(lpServiceName) : "";

	uint32_t handle = APIHooks::Common::OpenServiceImpl(proc, serviceName, "OpenServiceA");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Opens a service using a wide name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::OpenServiceW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openServiceW")) return;

	uint64_t lpServiceName = proc.GetFunctionArgument(1);
	std::string serviceName = lpServiceName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpServiceName)) : "";

	uint32_t handle = APIHooks::Common::OpenServiceImpl(proc, serviceName, "OpenServiceW");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Writes the status of a service identified by its handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::QueryServiceStatus(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queryServiceStatus")) return;

	uint64_t hService = proc.GetFunctionArgument(0);
	uint64_t lpServiceStatus = proc.GetFunctionArgument(1);

	std::string serviceName = APIHooks::Common::ResolveServiceName(proc, hService);
	bool success = !serviceName.empty();

	if (success && lpServiceStatus != 0) {
		SERVICE_STATUS status = APIHooks::Common::BuildServiceStatus(proc, serviceName);
		proc.GetEngine()->WriteMemory(lpServiceStatus, std::vector<uint8_t>(reinterpret_cast<uint8_t*>(&status), reinterpret_cast<uint8_t*>(&status) + sizeof(status)));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("QueryServiceStatus(hService: 0x{:X} (\"{}\")) -> Success: {}", hService, serviceName, success ? 1 : 0), CATEGORY_SERVICE);
	proc.lastError = success ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Writes process status for a service when the buffer is large enough.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::QueryServiceStatusEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queryServiceStatusEx")) return;

	uint64_t hService = proc.GetFunctionArgument(0);
	uint32_t infoLevel = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpBuffer = proc.GetFunctionArgument(2);
	uint32_t cbBufSize = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t pcbBytesNeeded = proc.GetFunctionArgument(4);

	std::string serviceName = APIHooks::Common::ResolveServiceName(proc, hService);
	bool success = !serviceName.empty() && infoLevel == SC_STATUS_PROCESS_INFO;
	uint32_t errorCode = serviceName.empty() ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER;

	if (pcbBytesNeeded != 0) proc.GetEngine()->WriteMemory<uint32_t>(pcbBytesNeeded, sizeof(SERVICE_STATUS_PROCESS));

	if (success && cbBufSize < sizeof(SERVICE_STATUS_PROCESS)) {
		success = false;
		errorCode = ERROR_INSUFFICIENT_BUFFER;
	}

	if (success && lpBuffer != 0) {
		SERVICE_STATUS base = APIHooks::Common::BuildServiceStatus(proc, serviceName);
		SERVICE_STATUS_PROCESS status{};
		status.dwServiceType = base.dwServiceType;
		status.dwCurrentState = base.dwCurrentState;
		status.dwControlsAccepted = base.dwControlsAccepted;
		status.dwWin32ExitCode = base.dwWin32ExitCode;
		status.dwServiceSpecificExitCode = base.dwServiceSpecificExitCode;
		status.dwCheckPoint = base.dwCheckPoint;
		status.dwWaitHint = base.dwWaitHint;
		status.dwProcessId = 0;
		status.dwServiceFlags = 0;
		proc.GetEngine()->WriteMemory(lpBuffer, std::vector<uint8_t>(reinterpret_cast<uint8_t*>(&status), reinterpret_cast<uint8_t*>(&status) + sizeof(status)));
		errorCode = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("QueryServiceStatusEx(hService: 0x{:X} (\"{}\"), InfoLevel: {}) -> Success: {}", hService, serviceName, infoLevel, success ? 1 : 0), CATEGORY_SERVICE);
	proc.lastError = errorCode;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Creates a registry key using a narrow subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegCreateKeyExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regCreateKeyExA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	// arg 2: Reserved, arg 3: lpClass, arg 4: dwOptions, arg 5: samDesired, arg 6: lpSecurityAttributes — unused in this in-memory model
	uint64_t phkResult = proc.GetFunctionArgument(7);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegCreateKeyExImpl(proc, hKey, subKey, phkResult, "RegCreateKeyExA");
}

/**
 * @brief Creates a registry key using a wide subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegCreateKeyExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regCreateKeyExW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t phkResult = proc.GetFunctionArgument(7);

	std::string subKey = lpSubKey != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpSubKey)) : "";
	APIHooks::Common::RegCreateKeyExImpl(proc, hKey, subKey, phkResult, "RegCreateKeyExW");
}

/**
 * @brief Deletes a registry key using a narrow subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegDeleteKeyImpl(proc, hKey, subKey, "RegDeleteKeyA");
}

/**
 * @brief Deletes a registry key using a wide subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteKeyW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteKeyW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);

	std::string subKey = lpSubKey != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpSubKey)) : "";
	APIHooks::Common::RegDeleteKeyImpl(proc, hKey, subKey, "RegDeleteKeyW");
}

/**
 * @brief Opens a registry key using a narrow subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegOpenKeyExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regOpenKeyExA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	// arg 2: ulOptions, arg 3: samDesired — unused in this in-memory model
	uint64_t phkResult = proc.GetFunctionArgument(4);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegOpenKeyExImpl(proc, hKey, subKey, phkResult, "RegOpenKeyExA");
}

/**
 * @brief Opens a registry key using a wide subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegOpenKeyExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regOpenKeyExW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t phkResult = proc.GetFunctionArgument(4);

	std::string subKey = lpSubKey != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpSubKey)) : "";
	APIHooks::Common::RegOpenKeyExImpl(proc, hKey, subKey, phkResult, "RegOpenKeyExW");
}

/**
 * @brief Queries a registry value using a narrow name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegQueryValueExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regQueryValueExA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpValueName = proc.GetFunctionArgument(1);
	// arg 2: lpReserved — unused
	uint64_t lpType = proc.GetFunctionArgument(3);
	uint64_t lpData = proc.GetFunctionArgument(4);
	uint64_t lpcbData = proc.GetFunctionArgument(5);

	std::string valueName = lpValueName != 0 ? proc.ReadNullTerminatedString(lpValueName) : "";
	APIHooks::Common::RegQueryValueExImpl(proc, hKey, valueName, lpType, lpData, lpcbData, "RegQueryValueExA");
}

/**
 * @brief Queries a registry value using a wide name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegQueryValueExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regQueryValueExW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpValueName = proc.GetFunctionArgument(1);
	uint64_t lpType = proc.GetFunctionArgument(3);
	uint64_t lpData = proc.GetFunctionArgument(4);
	uint64_t lpcbData = proc.GetFunctionArgument(5);

	std::string valueName = lpValueName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpValueName)) : "";
	APIHooks::Common::RegQueryValueExImpl(proc, hKey, valueName, lpType, lpData, lpcbData, "RegQueryValueExW");
}

/**
 * @brief Sets a registry value using a narrow name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegSetValueExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regSetValueExA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpValueName = proc.GetFunctionArgument(1);
	// arg 2: Reserved — unused
	uint32_t dwType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpData = proc.GetFunctionArgument(4);
	uint32_t cbData = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string valueName = lpValueName != 0 ? proc.ReadNullTerminatedString(lpValueName) : "";
	APIHooks::Common::RegSetValueExImpl(proc, hKey, valueName, dwType, lpData, cbData, "RegSetValueExA");
}

/**
 * @brief Sets a registry value using a wide name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegSetValueExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regSetValueExW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpValueName = proc.GetFunctionArgument(1);
	uint32_t dwType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpData = proc.GetFunctionArgument(4);
	uint32_t cbData = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string valueName = lpValueName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpValueName)) : "";
	APIHooks::Common::RegSetValueExImpl(proc, hKey, valueName, dwType, lpData, cbData, "RegSetValueExW");
}

/**
 * @brief Closes a registry key handle and reports whether it resolves.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegCloseKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regCloseKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);

	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hKey)); h && h->type == Handle::Type::RegistryKey)
		proc.windowsSystem->CloseHandle(static_cast<uint32_t>(hKey));

	proc.LogProcess(LogLevel::CodeHook, std::format("RegCloseKey(hKey: 0x{:X} (\"{}\")) -> {}", hKey, keyPath, keyPath.empty() ? "ERROR_INVALID_HANDLE" : "ERROR_SUCCESS"), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), keyPath.empty() ? static_cast<uint64_t>(ERROR_INVALID_HANDLE) : 0u);
}

/**
 * @brief Opens a local registry root and rejects remote machine names.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegConnectRegistryA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regConnectRegistryA")) return;

	uint64_t lpMachineName = proc.GetFunctionArgument(0);
	uint64_t hKey = proc.GetFunctionArgument(1);
	uint64_t phkResult = proc.GetFunctionArgument(2);

	std::string machineName = lpMachineName != 0 ? proc.ReadNullTerminatedString(lpMachineName) : "";

	// No remote-registry service exists on the host — only a null/local machine name (connecting
	// to the local computer) can succeed
	if (!machineName.empty()) {
		proc.LogProcess(LogLevel::CodeHook, std::format("RegConnectRegistryA(lpMachineName: \"{}\", hKey: 0x{:X}) -> ERROR_BAD_NETPATH", machineName, hKey), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_BAD_NETPATH));
		return;
	}

	APIHooks::Common::RegOpenKeyExImpl(proc, hKey, "", phkResult, "RegConnectRegistryA");
}

/**
 * @brief Copies a registry subtree to a destination key.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegCopyTreeA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regCopyTreeA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t hKeyDest = proc.GetFunctionArgument(2);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	std::string parentPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	std::string srcPath = subKey.empty() ? parentPath : (parentPath.empty() ? subKey : parentPath + "\\" + subKey);
	std::string destPath = APIHooks::Common::ResolveHKeyPath(proc, hKeyDest);

	bool success = !destPath.empty() && proc.windowsSystem->systemInfo.registry.CopyTree(srcPath, destPath);

	proc.LogProcess(LogLevel::CodeHook, std::format("RegCopyTreeA(hKey: 0x{:X}, lpSubKey: \"{}\", hKeyDest: 0x{:X}) -> \"{}\" -> \"{}\" ({})", hKey, subKey, hKeyDest, srcPath, destPath, success ? "ERROR_SUCCESS" : "ERROR_FILE_NOT_FOUND"), CATEGORY_REGISTRY);
	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("RegCopyTreeA \"{}\" -> \"{}\"", srcPath, destPath), nlohmann::json{
		{"api", "RegCopyTreeA"}, {"srcPath", srcPath}, {"destPath", destPath}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 0u : static_cast<uint32_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Creates a registry key using a narrow subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegCreateKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regCreateKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t phkResult = proc.GetFunctionArgument(2);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegCreateKeyExImpl(proc, hKey, subKey, phkResult, "RegCreateKeyA");
}

/**
 * @brief Creates a registry key without applying transaction arguments.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegCreateKeyTransactedA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regCreateKeyTransactedA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	// arg 2: Reserved, arg 3: lpClass, arg 4: dwOptions, arg 5: samDesired, arg 6: lpSecurityAttributes,
	// arg 8: lpdwDisposition, arg 9: hTransaction, arg 10: pExtendedParameter — unused in this in-memory model
	uint64_t phkResult = proc.GetFunctionArgument(7);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegCreateKeyExImpl(proc, hKey, subKey, phkResult, "RegCreateKeyTransactedA");
}

/**
 * @brief Deletes a registry key using a narrow subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteKeyExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteKeyExA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	// arg 2: samDesired, arg 3: Reserved — unused in this in-memory model

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegDeleteKeyImpl(proc, hKey, subKey, "RegDeleteKeyExA");
}

/**
 * @brief Deletes a registry key using a wide subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteKeyExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteKeyExW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);

	std::string subKey = lpSubKey != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpSubKey)) : "";
	APIHooks::Common::RegDeleteKeyImpl(proc, hKey, subKey, "RegDeleteKeyExW");
}

/**
 * @brief Deletes a registry key without applying transaction arguments.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteKeyTransactedA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteKeyTransactedA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	// arg 2: samDesired, arg 3: Reserved, arg 4: hTransaction, arg 5: pExtendedParameter — unused

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegDeleteKeyImpl(proc, hKey, subKey, "RegDeleteKeyTransactedA");
}

/**
 * @brief Deletes a named value from a registry subkey.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteKeyValueA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteKeyValueA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t lpValueName = proc.GetFunctionArgument(2);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	std::string valueName = lpValueName != 0 ? proc.ReadNullTerminatedString(lpValueName) : "";
	std::string parentPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	std::string keyPath = subKey.empty() ? parentPath : (parentPath.empty() ? subKey : parentPath + "\\" + subKey);

	bool removed = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.DeleteValue(keyPath, valueName);

	proc.LogProcess(LogLevel::CodeHook, std::format("RegDeleteKeyValueA(hKey: 0x{:X}, lpSubKey: \"{}\", lpValueName: \"{}\") -> {}", hKey, subKey, valueName, removed ? "ERROR_SUCCESS" : "ERROR_FILE_NOT_FOUND"), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), removed ? 0u : static_cast<uint32_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Deletes a registry subtree or clears the specified root key.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteTreeA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteTreeA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	std::string parentPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	std::string keyPath = subKey.empty() ? parentPath : (parentPath.empty() ? subKey : parentPath + "\\" + subKey);

	VirtualRegistry& registry = proc.windowsSystem->systemInfo.registry;
	bool exists = !keyPath.empty() && registry.KeyExists(keyPath);

	if (exists) {
		if (lpSubKey == 0) {
			// RegDeleteTree(hKey, NULL) clears hKey's subkeys and values but leaves hKey itself
			for (const std::string& childName : registry.GetSubKeyNames(keyPath))
				registry.DeleteTree(keyPath + "\\" + childName);
			for (const std::string& valueName : registry.GetValueNames(keyPath))
				registry.DeleteValue(keyPath, valueName);
		} else {
			registry.DeleteTree(keyPath);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RegDeleteTreeA(hKey: 0x{:X}, lpSubKey: \"{}\") -> \"{}\" ({})", hKey, subKey, keyPath, exists ? "ERROR_SUCCESS" : "ERROR_FILE_NOT_FOUND"), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), exists ? 0u : static_cast<uint32_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Deletes a registry value using a narrow name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteValueA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteValueA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpValueName = proc.GetFunctionArgument(1);

	std::string valueName = lpValueName != 0 ? proc.ReadNullTerminatedString(lpValueName) : "";
	APIHooks::Common::RegDeleteValueImpl(proc, hKey, valueName, "RegDeleteValueA");
}

/**
 * @brief Deletes a registry value using a wide name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegDeleteValueW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regDeleteValueW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpValueName = proc.GetFunctionArgument(1);

	std::string valueName = lpValueName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpValueName)) : "";
	APIHooks::Common::RegDeleteValueImpl(proc, hKey, valueName, "RegDeleteValueW");
}

/**
 * @brief Enumerates a registry subkey using a narrow output buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegEnumKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regEnumKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpName = proc.GetFunctionArgument(2);
	uint32_t cchName = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	APIHooks::Common::RegEnumKeyImpl(proc, hKey, index, lpName, 0, cchName, false, "RegEnumKeyA");
}

/**
 * @brief Enumerates a registry subkey using a wide output buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegEnumKeyW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regEnumKeyW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpName = proc.GetFunctionArgument(2);
	uint32_t cchName = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	APIHooks::Common::RegEnumKeyImpl(proc, hKey, index, lpName, 0, cchName, true, "RegEnumKeyW");
}

/**
 * @brief Enumerates a registry subkey using a narrow output buffer and length pointer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegEnumKeyExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regEnumKeyExA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpName = proc.GetFunctionArgument(2);
	uint64_t lpcchName = proc.GetFunctionArgument(3);
	// arg 4: Reserved, arg 5: lpClass, arg 6: lpcchClass, arg 7: lpftLastWriteTime — unused

	APIHooks::Common::RegEnumKeyImpl(proc, hKey, index, lpName, lpcchName, 0, false, "RegEnumKeyExA");
}

/**
 * @brief Enumerates a registry subkey using a wide output buffer and length pointer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegEnumKeyExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regEnumKeyExW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpName = proc.GetFunctionArgument(2);
	uint64_t lpcchName = proc.GetFunctionArgument(3);

	APIHooks::Common::RegEnumKeyImpl(proc, hKey, index, lpName, lpcchName, 0, true, "RegEnumKeyExW");
}

/**
 * @brief Enumerates a registry value using a narrow name buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegEnumValueA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regEnumValueA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpValueName = proc.GetFunctionArgument(2);
	uint64_t lpcchValueName = proc.GetFunctionArgument(3);
	// arg 4: Reserved — unused
	uint64_t lpType = proc.GetFunctionArgument(5);
	uint64_t lpData = proc.GetFunctionArgument(6);
	uint64_t lpcbData = proc.GetFunctionArgument(7);

	APIHooks::Common::RegEnumValueImpl(proc, hKey, index, lpValueName, lpcchValueName, lpType, lpData, lpcbData, false, "RegEnumValueA");
}

/**
 * @brief Enumerates a registry value using a wide name buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegEnumValueW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regEnumValueW")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpValueName = proc.GetFunctionArgument(2);
	uint64_t lpcchValueName = proc.GetFunctionArgument(3);
	uint64_t lpType = proc.GetFunctionArgument(5);
	uint64_t lpData = proc.GetFunctionArgument(6);
	uint64_t lpcbData = proc.GetFunctionArgument(7);

	APIHooks::Common::RegEnumValueImpl(proc, hKey, index, lpValueName, lpcchValueName, lpType, lpData, lpcbData, true, "RegEnumValueW");
}

/**
 * @brief Checks the registry handle without flushing the in-memory hive.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegFlushKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regFlushKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);

	// In-memory hive writes are already durable within the process, so flushing is a no-op once
	// the handle resolves
	proc.LogProcess(LogLevel::CodeHook, std::format("RegFlushKey(hKey: 0x{:X} (\"{}\")) -> {}", hKey, keyPath, keyPath.empty() ? "ERROR_INVALID_HANDLE" : "ERROR_SUCCESS"), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), keyPath.empty() ? static_cast<uint64_t>(ERROR_INVALID_HANDLE) : 0u);
}

/**
 * @brief Returns a minimal self-relative security descriptor for a registry key.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegGetKeySecurity(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regGetKeySecurity")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t securityInformation = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t pSecurityDescriptor = proc.GetFunctionArgument(2);
	uint64_t lpcbSecurityDescriptor = proc.GetFunctionArgument(3);

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	if (keyPath.empty()) {
		proc.LogProcess(LogLevel::CodeHook, std::format("RegGetKeySecurity(hKey: 0x{:X}) -> ERROR_INVALID_HANDLE", hKey), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_INVALID_HANDLE));
		return;
	}

	// No per-key ACL model: hand back a minimal, valid, empty self-relative SECURITY_DESCRIPTOR
	// (revision 1, SE_SELF_RELATIVE control bit, no owner/group/DACL/SACL)
	std::vector<uint8_t> sd(20, 0);
	sd[0] = 1;
	sd[2] = 0x04; sd[3] = 0x80; // Control: SE_SELF_RELATIVE (0x8000), little-endian at offset 2

	uint32_t capacity = lpcbSecurityDescriptor != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lpcbSecurityDescriptor) : 0;
	bool tooSmall = capacity < sd.size();

	if (lpcbSecurityDescriptor != 0) proc.GetEngine()->WriteMemory(lpcbSecurityDescriptor, static_cast<uint32_t>(sd.size()));
	if (!tooSmall && pSecurityDescriptor != 0) proc.GetEngine()->WriteMemory(pSecurityDescriptor, sd);

	proc.LogProcess(LogLevel::CodeHook, std::format("RegGetKeySecurity(hKey: 0x{:X} (\"{}\"), SecurityInformation: 0x{:X}) -> {}", hKey, keyPath, securityInformation, tooSmall ? "ERROR_INSUFFICIENT_BUFFER" : "ERROR_SUCCESS"), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), tooSmall ? static_cast<uint64_t>(ERROR_INSUFFICIENT_BUFFER) : 0u);
}

/**
 * @brief Reads a registry value and reports its type and required buffer size.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegGetValueA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regGetValueA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t lpValue = proc.GetFunctionArgument(2);
	// arg 3: dwFlags (RRF_RT_* type filtering) — not enforced in this in-memory model
	uint64_t pdwType = proc.GetFunctionArgument(4);
	uint64_t pvData = proc.GetFunctionArgument(5);
	uint64_t pcbData = proc.GetFunctionArgument(6);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	std::string valueName = lpValue != 0 ? proc.ReadNullTerminatedString(lpValue) : "";
	std::string parentPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	std::string keyPath = subKey.empty() ? parentPath : (parentPath.empty() ? subKey : parentPath + "\\" + subKey);

	uint32_t type = 0;
	std::vector<uint8_t> data;
	bool found = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.QueryValue(keyPath, valueName, type, data);

	if (!found) {
		proc.LogProcess(LogLevel::CodeHook, std::format("RegGetValueA(hKey: 0x{:X}, lpSubKey: \"{}\", lpValue: \"{}\") -> ERROR_FILE_NOT_FOUND", hKey, subKey, valueName), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
		return;
	}

	uint32_t availableSize = static_cast<uint32_t>(data.size());
	uint32_t requestedSize = pcbData != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(pcbData) : 0;

	if (pdwType != 0) proc.GetEngine()->WriteMemory(pdwType, type);
	if (pvData != 0 && requestedSize >= availableSize) proc.GetEngine()->WriteMemory(pvData, data);
	if (pcbData != 0) proc.GetEngine()->WriteMemory(pcbData, availableSize);

	bool bufferTooSmall = pvData != 0 && requestedSize < availableSize;

	proc.LogProcess(LogLevel::CodeHook, std::format("RegGetValueA(hKey: 0x{:X} (\"{}\"), lpSubKey: \"{}\", lpValue: \"{}\") -> {} ({} bytes, type {})", hKey, parentPath, subKey, valueName, bufferTooSmall ? "ERROR_MORE_DATA" : "ERROR_SUCCESS", availableSize, type), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), bufferTooSmall ? static_cast<uint64_t>(ERROR_MORE_DATA) : 0u);
}

/**
 * @brief Reports an error for an unsupported registry hive load.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegLoadKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regLoadKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t lpFile = proc.GetFunctionArgument(2);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	std::string filePath = lpFile != 0 ? proc.ReadNullTerminatedString(lpFile) : "";

	// No host hive-file parser: a missing source file fails exactly as on real Windows; an
	// existing one still can't be loaded, since there is no binary hive format support here
	std::string realPath = proc.windowsSystem->systemInfo.vfs.GetRealPath(filePath);
	bool fileExists = proc.windowsSystem->systemInfo.vfs.FileExists(realPath);
	uint32_t errorCode = fileExists ? ERROR_INVALID_PARAMETER : ERROR_FILE_NOT_FOUND;

	proc.LogProcess(LogLevel::CodeHook, std::format("RegLoadKeyA(hKey: 0x{:X}, lpSubKey: \"{}\", lpFile: \"{}\") -> {}", hKey, subKey, filePath, fileExists ? "ERROR_INVALID_PARAMETER" : "ERROR_FILE_NOT_FOUND"), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(errorCode));
}

/**
 * @brief Reports that the requested resource string cannot be resolved.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegLoadMUIStringA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regLoadMUIStringA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpValue = proc.GetFunctionArgument(1);

	std::string valueName = lpValue != 0 ? proc.ReadNullTerminatedString(lpValue) : "";

	// Resource-indirect string loading (@module.dll,-id) needs a PE resource loader this model
	// does not have, so this call always reports the value as unresolvable
	proc.LogProcess(LogLevel::CodeHook, std::format("RegLoadMUIStringA(hKey: 0x{:X}, lpValue: \"{}\") -> ERROR_FILE_NOT_FOUND", hKey, valueName), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Accepts registry notifications for a valid key without delivering changes.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegNotifyChangeKeyValue(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regNotifyChangeKeyValue")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t watchSubtree = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t notifyFilter = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);

	// No change-notification model: the call is accepted (matching a key that simply never
	// changes again) rather than blocking forever or firing a notification that never comes
	proc.LogProcess(LogLevel::CodeHook, std::format("RegNotifyChangeKeyValue(hKey: 0x{:X} (\"{}\"), bWatchSubtree: {}, dwNotifyFilter: 0x{:X}) -> {}", hKey, keyPath, watchSubtree, notifyFilter, keyPath.empty() ? "ERROR_INVALID_HANDLE" : "ERROR_SUCCESS"), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), keyPath.empty() ? static_cast<uint64_t>(ERROR_INVALID_HANDLE) : 0u);
}

/**
 * @brief Creates a handle for the current-user registry root.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegOpenCurrentUser(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regOpenCurrentUser")) return;

	uint64_t phkResult = proc.GetFunctionArgument(1);

	uint32_t hKeyHandle = proc.windowsSystem->CreateHandle(Handle::Type::RegistryKey, nullptr);
	proc.windowsSystem->GetHandle(hKeyHandle)->name = "HKEY_CURRENT_USER";

	if (phkResult != 0) proc.GetEngine()->WriteMemory(phkResult, static_cast<uint64_t>(hKeyHandle));

	proc.LogProcess(LogLevel::CodeHook, std::format("RegOpenCurrentUser() -> Handle: 0x{:X}", hKeyHandle), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Opens a registry key using a narrow subkey name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegOpenKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regOpenKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t phkResult = proc.GetFunctionArgument(2);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegOpenKeyExImpl(proc, hKey, subKey, phkResult, "RegOpenKeyA");
}

/**
 * @brief Opens a registry key without applying transaction arguments.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegOpenKeyTransactedA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regOpenKeyTransactedA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	// arg 2: ulOptions, arg 3: samDesired, arg 5: hTransaction, arg 6: pExtendedParameter — unused
	uint64_t phkResult = proc.GetFunctionArgument(4);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	APIHooks::Common::RegOpenKeyExImpl(proc, hKey, subKey, phkResult, "RegOpenKeyTransactedA");
}

/**
 * @brief Creates a handle for the classes registry root.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegOpenUserClassesRoot(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regOpenUserClassesRoot")) return;

	uint64_t phkResult = proc.GetFunctionArgument(3);

	uint32_t hKeyHandle = proc.windowsSystem->CreateHandle(Handle::Type::RegistryKey, nullptr);
	proc.windowsSystem->GetHandle(hKeyHandle)->name = "HKEY_CLASSES_ROOT";

	if (phkResult != 0) proc.GetEngine()->WriteMemory(phkResult, static_cast<uint64_t>(hKeyHandle));

	proc.LogProcess(LogLevel::CodeHook, std::format("RegOpenUserClassesRoot() -> Handle: 0x{:X}", hKeyHandle), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Accepts predefined-key redirection without changing the mapping.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegOverridePredefKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regOverridePredefKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t hNewHKey = proc.GetFunctionArgument(1);

	// Per-process predefined-key redirection is not modeled: accepted and ignored, so
	// subsequent access to the predefined root still resolves to its real target
	proc.LogProcess(LogLevel::CodeHook, std::format("RegOverridePredefKey(hKey: 0x{:X}, hNewHKey: 0x{:X}) -> ERROR_SUCCESS (no-op)", hKey, hNewHKey), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Queries registry key information for the narrow API.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegQueryInfoKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regQueryInfoKeyA")) return;
	APIHooks::Common::RegQueryInfoKeyImpl(proc, "RegQueryInfoKeyA");
}

/**
 * @brief Queries registry key information for the wide API.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegQueryInfoKeyW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regQueryInfoKeyW")) return;
	APIHooks::Common::RegQueryInfoKeyImpl(proc, "RegQueryInfoKeyW");
}

/**
 * @brief Queries multiple named registry values into a shared buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegQueryMultipleValuesA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regQueryMultipleValuesA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t valList = proc.GetFunctionArgument(1);
	uint32_t numVals = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpValueBuf = proc.GetFunctionArgument(3);
	uint64_t ldwTotsize = proc.GetFunctionArgument(4);

	constexpr uint64_t kValentSize = 24; // { PVOID/LPSTR ve_valuename; DWORD ve_valuelen, ve_valueoff, ve_type; } padded to 8-byte alignment on x64
	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	VirtualRegistry& registry = proc.windowsSystem->systemInfo.registry;

	std::vector<std::string> names(numVals);
	std::vector<std::vector<uint8_t>> datas(numVals);
	std::vector<uint32_t> types(numVals);
	uint64_t required = 0;
	bool missing = false;

	for (uint32_t i = 0; i < numVals && !missing; i++) {
		uint64_t entryAddr = valList + i * kValentSize;
		uint64_t namePtr = proc.GetEngine()->ReadMemory<uint64_t>(entryAddr);
		names[i] = namePtr != 0 ? proc.ReadNullTerminatedString(namePtr) : "";

		if (!keyPath.empty() && registry.QueryValue(keyPath, names[i], types[i], datas[i])) {
			required += datas[i].size();
		} else {
			missing = true;
		}
	}

	if (missing) {
		proc.LogProcess(LogLevel::CodeHook, std::format("RegQueryMultipleValuesA(hKey: 0x{:X} (\"{}\"), num_vals: {}) -> ERROR_FILE_NOT_FOUND", hKey, keyPath, numVals), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
		return;
	}

	uint32_t capacity = ldwTotsize != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(ldwTotsize) : 0;
	bool fits = required <= capacity;

	if (fits) {
		uint64_t offset = 0;
		for (uint32_t i = 0; i < numVals; i++) {
			uint64_t entryAddr = valList + i * kValentSize;
			if (!datas[i].empty() && lpValueBuf != 0) proc.GetEngine()->WriteMemory(lpValueBuf + offset, datas[i]);
			proc.GetEngine()->WriteMemory<uint32_t>(entryAddr + 8, static_cast<uint32_t>(datas[i].size()));
			proc.GetEngine()->WriteMemory<uint32_t>(entryAddr + 12, static_cast<uint32_t>(offset));
			proc.GetEngine()->WriteMemory<uint32_t>(entryAddr + 16, types[i]);
			offset += datas[i].size();
		}
	}

	if (ldwTotsize != 0) proc.GetEngine()->WriteMemory<uint32_t>(ldwTotsize, static_cast<uint32_t>(required));

	proc.LogProcess(LogLevel::CodeHook, std::format("RegQueryMultipleValuesA(hKey: 0x{:X} (\"{}\"), num_vals: {}) -> {} ({} bytes required)", hKey, keyPath, numVals, fits ? "ERROR_SUCCESS" : "ERROR_MORE_DATA", required), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), fits ? 0u : static_cast<uint32_t>(ERROR_MORE_DATA));
}

/**
 * @brief Reports that the replacement hive file was not found.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegReplaceKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regReplaceKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";

	// No host hive-file serialization: the new/old hive files this call swaps in can never be
	// parsed, so it always reports the same failure a genuinely missing source file would
	proc.LogProcess(LogLevel::CodeHook, std::format("RegReplaceKeyA(hKey: 0x{:X}, lpSubKey: \"{}\") -> ERROR_FILE_NOT_FOUND", hKey, subKey), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Reports that the hive file was not found.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegRestoreKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regRestoreKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpFile = proc.GetFunctionArgument(1);

	std::string filePath = lpFile != 0 ? proc.ReadNullTerminatedString(lpFile) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("RegRestoreKeyA(hKey: 0x{:X}, lpFile: \"{}\") -> ERROR_FILE_NOT_FOUND", hKey, filePath), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Reports that the backup privilege is unavailable.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegSaveKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regSaveKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpFile = proc.GetFunctionArgument(1);

	std::string filePath = lpFile != 0 ? proc.ReadNullTerminatedString(lpFile) : "";

	// Saving a hive to disk requires SE_BACKUP_NAME, which this model never grants — matches the
	// most common real-world failure for an unprivileged caller
	proc.LogProcess(LogLevel::CodeHook, std::format("RegSaveKeyA(hKey: 0x{:X}, lpFile: \"{}\") -> ERROR_PRIVILEGE_NOT_HELD", hKey, filePath), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_PRIVILEGE_NOT_HELD));
}

/**
 * @brief Reports that the backup privilege is unavailable.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegSaveKeyExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regSaveKeyExA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpFile = proc.GetFunctionArgument(1);

	std::string filePath = lpFile != 0 ? proc.ReadNullTerminatedString(lpFile) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("RegSaveKeyExA(hKey: 0x{:X}, lpFile: \"{}\") -> ERROR_PRIVILEGE_NOT_HELD", hKey, filePath), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_PRIVILEGE_NOT_HELD));
}

/**
 * @brief Checks the registry key handle and reports the result.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegSetKeySecurity(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regSetKeySecurity")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t securityInformation = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);

	proc.LogProcess(LogLevel::CodeHook, std::format("RegSetKeySecurity(hKey: 0x{:X} (\"{}\"), SecurityInformation: 0x{:X}) -> {}", hKey, keyPath, securityInformation, keyPath.empty() ? "ERROR_INVALID_HANDLE" : "ERROR_SUCCESS"), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), keyPath.empty() ? static_cast<uint64_t>(ERROR_INVALID_HANDLE) : 0u);
}

/**
 * @brief Writes a named value to an existing registry key.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegSetKeyValueA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regSetKeyValueA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);
	uint64_t lpValueName = proc.GetFunctionArgument(2);
	uint32_t dwType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t lpData = proc.GetFunctionArgument(4);
	uint32_t cbData = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";
	std::string valueName = lpValueName != 0 ? proc.ReadNullTerminatedString(lpValueName) : "";
	std::string parentPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	std::string keyPath = subKey.empty() ? parentPath : (parentPath.empty() ? subKey : parentPath + "\\" + subKey);

	if (keyPath.empty() || !proc.windowsSystem->systemInfo.registry.KeyExists(keyPath)) {
		proc.LogProcess(LogLevel::CodeHook, std::format("RegSetKeyValueA(hKey: 0x{:X}, lpSubKey: \"{}\", lpValueName: \"{}\") -> ERROR_FILE_NOT_FOUND", hKey, subKey, valueName), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
		return;
	}

	if (cbData > APIHooks::Common::kMaxGuestBufferBytes) {
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_INVALID_PARAMETER));
		return;
	}

	std::vector<uint8_t> data;
	if (cbData > 0 && lpData != 0) {
		try {
			data = proc.GetEngine()->ReadMemory(lpData, cbData);
		} catch (const std::exception&) {
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_INVALID_PARAMETER));
			return;
		}
	}

	proc.windowsSystem->systemInfo.registry.SetValue(keyPath, valueName, dwType, data);

	proc.LogProcess(LogLevel::CodeHook, std::format("RegSetKeyValueA(hKey: 0x{:X} (\"{}\"), lpSubKey: \"{}\", lpValueName: \"{}\", dwType: {}, cbData: {}) -> ERROR_SUCCESS", hKey, parentPath, subKey, valueName, dwType, cbData), CATEGORY_REGISTRY);
	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("RegSetKeyValueA \"{}\\{}\"", keyPath, valueName), nlohmann::json{
		{"api", "RegSetKeyValueA"}, {"path", keyPath}, {"valueName", valueName}, {"type", dwType}, {"size", cbData}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Reports that the requested hive was not found.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegUnLoadKeyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_regUnLoadKeyA")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t lpSubKey = proc.GetFunctionArgument(1);

	std::string subKey = lpSubKey != 0 ? proc.ReadNullTerminatedString(lpSubKey) : "";

	// No loaded-hive table is tracked (RegLoadKey never actually loads one here), so there is
	// never a matching hive to unload
	proc.LogProcess(LogLevel::CodeHook, std::format("RegUnLoadKeyA(hKey: 0x{:X}, lpSubKey: \"{}\") -> ERROR_FILE_NOT_FOUND", hKey, subKey), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Reports successful hotkey registration.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegisterHotKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_registerHotKey")) return;

	uint64_t hWnd = proc.GetFunctionArgument(0);
	uint32_t id = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t fsModifiers = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t vk = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	proc.LogProcess(LogLevel::CodeHook, std::format("RegisterHotKey(hWnd: 0x{:X}, id: {}, fsModifiers: 0x{:X}, vk: 0x{:X}) -> Success: 1", hWnd, id, fsModifiers, vk));
	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Reports successful raw input registration.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegisterRawInputDevices(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_registerRawInputDevices")) return;

	uint32_t numDevices = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	proc.LogProcess(LogLevel::CodeHook, std::format("RegisterRawInputDevices(uiNumDevices: {}) -> Success: 1", numDevices), CATEGORY_PROCESS);
	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Allocates an event log handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::RegisterEventSourceW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_registerEventSourceW")) return;

	uint64_t lpUNCServerName = proc.GetFunctionArgument(0);
	uint64_t lpSourceName = proc.GetFunctionArgument(1);

	std::string sourceName = lpSourceName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpSourceName)) : "";

	uint64_t handle = proc.nextEventLogHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("RegisterEventSourceW(lpUNCServerName: 0x{:X}, lpSourceName: 0x{:X} (L\"{}\")) -> Handle: 0x{:X}", lpUNCServerName, lpSourceName, sourceName, handle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Logs event details and dispatches telemetry.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::ReportEventW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_reportEventW")) return;

	uint64_t hEventLog = proc.GetFunctionArgument(0);
	uint16_t wType = static_cast<uint16_t>(proc.GetFunctionArgument(1));
	uint16_t wCategory = static_cast<uint16_t>(proc.GetFunctionArgument(2));
	uint32_t dwEventID = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint16_t wNumStrings = static_cast<uint16_t>(proc.GetFunctionArgument(5));
	uint32_t dwDataSize = static_cast<uint32_t>(proc.GetFunctionArgument(6));
	uint64_t lpStrings = proc.GetFunctionArgument(7);

	std::vector<std::string> strings;
	if (lpStrings != 0 && wNumStrings > 0) {
		uint64_t pointerSize = proc.Is64Mode() ? 8 : 4;
		// wNumStrings comes straight out of a guest register — bounded the same way every other
		// guest-controlled count that sizes a read loop is bounded elsewhere in this file
		uint16_t count = static_cast<uint16_t>(std::min<uint32_t>(wNumStrings, 256));
		for (uint16_t i = 0; i < count; i++) {
			uint64_t entryAddr = lpStrings + i * pointerSize;
			uint64_t strPtr = proc.Is64Mode() ? proc.GetEngine()->ReadMemory<uint64_t>(entryAddr) : proc.GetEngine()->ReadMemory<uint32_t>(entryAddr);
			if (strPtr != 0) strings.push_back(Utils::SanitizeString(Utils::WStringToString(proc.ReadNullTerminatedWString(strPtr))));
		}
	}

	std::string joined;
	for (size_t i = 0; i < strings.size(); i++) {
		if (i > 0) joined += "; ";
		joined += strings[i];
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("ReportEventW(hEventLog: 0x{:X}, wType: 0x{:X}, wCategory: 0x{:X}, dwEventID: 0x{:X}, wNumStrings: {}, dwDataSize: {}) -> Success: 1 (\"{}\")", hEventLog, wType, wCategory, dwEventID, wNumStrings, dwDataSize, joined));

	nlohmann::json stringsJson = nlohmann::json::array();
	for (const auto& s : strings) stringsJson.push_back(s);
	proc.DispatchTelemetry(CATEGORY_NONE, std::format("ReportEventW event 0x{:X}: \"{}\"", dwEventID, joined), nlohmann::json{
		{"api", "ReportEventW"}, {"eventId", dwEventID}, {"type", wType}, {"strings", stringsJson}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Reports successful event source deregistration.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::DeregisterEventSource(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_deregisterEventSource")) return;

	uint64_t hEventLog = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("DeregisterEventSource(hEventLog: 0x{:X}) -> Success: 1", hEventLog));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Starts the service identified by the handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::StartServiceA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_startServiceA")) return;

	uint64_t hService = proc.GetFunctionArgument(0);
	std::string serviceName = APIHooks::Common::ResolveServiceName(proc, hService);
	if (serviceName.empty()) {
		proc.LogProcess(LogLevel::CodeHook, std::format("StartServiceA(hService: 0x{:X}) -> Success: 0 (ERROR_INVALID_HANDLE)", hService), CATEGORY_SERVICE);
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	bool success = APIHooks::Common::StartServiceImpl(proc, serviceName, "StartServiceA");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Starts the service identified by the handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::StartServiceW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_startServiceW")) return;

	uint64_t hService = proc.GetFunctionArgument(0);
	std::string serviceName = APIHooks::Common::ResolveServiceName(proc, hService);
	if (serviceName.empty()) {
		proc.LogProcess(LogLevel::CodeHook, std::format("StartServiceW(hService: 0x{:X}) -> Success: 0 (ERROR_INVALID_HANDLE)", hService), CATEGORY_SERVICE);
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	bool success = APIHooks::Common::StartServiceImpl(proc, serviceName, "StartServiceW");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Stops or interrogates a service after validating its handle and control.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::ControlServiceExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_controlServiceExA")) return;

	uint64_t hService = proc.GetFunctionArgument(0);
	uint32_t dwControl = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t dwInfoLevel = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string serviceName = APIHooks::Common::ResolveServiceName(proc, hService);
	bool success = false;
	uint32_t errorCode = ERROR_SUCCESS;

	if (serviceName.empty()) {
		errorCode = ERROR_INVALID_HANDLE;
	} else if (dwInfoLevel != SERVICE_CONTROL_STATUS_REASON_INFO) {
		errorCode = ERROR_INVALID_PARAMETER;
	} else if (dwControl == SERVICE_CONTROL_STOP) {
		auto& runningState = proc.windowsSystem->serviceRunningState;
		auto it = runningState.find(serviceName);
		uint32_t currentState = it != runningState.end() ? it->second : SERVICE_STOPPED;
		if (currentState != SERVICE_RUNNING) {
			errorCode = ERROR_SERVICE_NOT_ACTIVE;
		} else {
			runningState[serviceName] = SERVICE_STOPPED;
			success = true;
		}
	} else if (dwControl == SERVICE_CONTROL_INTERROGATE) {
		success = true;
	} else {
		errorCode = ERROR_INVALID_SERVICE_CONTROL;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("ControlServiceExA(hService: 0x{:X} (\"{}\"), dwControl: {}, dwInfoLevel: {}) -> Success: {}", hService, serviceName, dwControl, dwInfoLevel, success ? 1 : 0), CATEGORY_SERVICE);
	proc.lastError = errorCode;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Logs the shutdown request and stops execution.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::InitiateShutdownW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_initiateShutdownW")) return;

	uint64_t lpMessage = proc.GetFunctionArgument(1);
	uint32_t dwGracePeriod = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t dwShutdownFlags = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t dwReason = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	std::string message = lpMessage != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpMessage)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("InitiateShutdownW(lpMessage: \"{}\", dwGracePeriod: {}, dwShutdownFlags: 0x{:X}, dwReason: 0x{:X}) -> Success: 1", message, dwGracePeriod, dwShutdownFlags, dwReason), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, "InitiateShutdownW", nlohmann::json{
		{"api", "InitiateShutdownW"}, {"message", message}, {"gracePeriod", dwGracePeriod}, {"shutdownFlags", dwShutdownFlags}, {"reason", dwReason}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ERROR_SUCCESS);
	proc.GetEngine()->Stop();
}

/**
 * @brief Reports failure to connect to the service controller.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::StartServiceCtrlDispatcherA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_startServiceCtrlDispatcherA")) return;

	uint64_t lpServiceStartTable = proc.GetFunctionArgument(0);

	// Processes lack the service controller connection required by this call.
	proc.LogProcess(LogLevel::CodeHook, std::format("StartServiceCtrlDispatcherA(lpServiceStartTable: 0x{:X}) -> Success: 0 (ERROR_FAILED_SERVICE_CONTROLLER_CONNECT)", lpServiceStartTable), CATEGORY_SERVICE);
	proc.lastError = ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Reports that child process creation is unsupported.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CreateProcessWithLogonW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createProcessWithLogonW")) return;

	uint64_t lpApplicationName = proc.GetFunctionArgument(1);
	uint64_t lpCommandLine = proc.GetFunctionArgument(2);

	std::string applicationName = lpApplicationName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpApplicationName)) : "";
	std::string commandLine = lpCommandLine != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpCommandLine)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateProcessWithLogonW(lpApplicationName: \"{}\", lpCommandLine: \"{}\") -> Success: 0 (unsupported; child process creation is not emulated)", applicationName, commandLine), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("CreateProcessWithLogonW \"{}\"", applicationName), nlohmann::json{
		{"api", "CreateProcessWithLogonW"}, {"applicationName", applicationName}, {"commandLine", commandLine}, {"emulated", false}, {"supported", false}
	}.dump());

	// Standalone engine does not spawn child processes; return explicit unsupported failure
	proc.lastError = ERROR_NOT_SUPPORTED;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Reports that child process creation is unsupported.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CreateProcessWithTokenW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createProcessWithTokenW")) return;

	uint64_t lpApplicationName = proc.GetFunctionArgument(2);
	uint64_t lpCommandLine = proc.GetFunctionArgument(3);

	std::string applicationName = lpApplicationName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpApplicationName)) : "";
	std::string commandLine = lpCommandLine != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpCommandLine)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("CreateProcessWithTokenW(lpApplicationName: \"{}\", lpCommandLine: \"{}\") -> Success: 0 (unsupported; child process creation is not emulated)", applicationName, commandLine), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("CreateProcessWithTokenW \"{}\"", applicationName), nlohmann::json{
		{"api", "CreateProcessWithTokenW"}, {"applicationName", applicationName}, {"commandLine", commandLine}, {"emulated", false}, {"supported", false}
	}.dump());

	// Standalone engine does not spawn child processes; return explicit unsupported failure
	proc.lastError = ERROR_NOT_SUPPORTED;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Writes a synthetic ANSI hardware profile.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::GetCurrentHwProfileA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getCurrentHwProfileA")) return;

	uint64_t lpHwProfileInfo = proc.GetFunctionArgument(0);

	// HW_PROFILE_INFOA: DWORD dwDockInfo; CHAR szHwProfileGuid[HW_PROFILE_GUIDLEN=39]; CHAR szHwProfileName[MAX_PROFILE_LEN=80]
	constexpr uint32_t kDockInfoUndocked = 0x1; // DOCKINFO_UNDOCKED
	constexpr const char* kGuid = "{12345678-1234-1234-1234-123456789ABC}";
	constexpr const char* kName = "Desktop";

	if (lpHwProfileInfo != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(lpHwProfileInfo, kDockInfoUndocked);

		std::vector<uint8_t> guidBytes(kGuid, kGuid + strlen(kGuid) + 1);
		guidBytes.resize(39, 0);
		proc.GetEngine()->WriteMemory(lpHwProfileInfo + 4, guidBytes);

		std::vector<uint8_t> nameBytes(kName, kName + strlen(kName) + 1);
		nameBytes.resize(80, 0);
		proc.GetEngine()->WriteMemory(lpHwProfileInfo + 4 + 39, nameBytes);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetCurrentHwProfileA(lpHwProfileInfo: 0x{:X}) -> Success: 1", lpHwProfileInfo));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Writes a synthetic wide-character hardware profile.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::GetCurrentHwProfileW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getCurrentHwProfileW")) return;

	uint64_t lpHwProfileInfo = proc.GetFunctionArgument(0);

	// HW_PROFILE_INFOW: DWORD dwDockInfo; WCHAR szHwProfileGuid[39]; WCHAR szHwProfileName[80]
	constexpr uint32_t kDockInfoUndocked = 0x1; // DOCKINFO_UNDOCKED
	WString guid = Utils::StringToWString("{12345678-1234-1234-1234-123456789ABC}");
	WString name = Utils::StringToWString("Desktop");

	if (lpHwProfileInfo != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(lpHwProfileInfo, kDockInfoUndocked);

		std::vector<uint8_t> guidBytes(reinterpret_cast<const uint8_t*>(guid.c_str()), reinterpret_cast<const uint8_t*>(guid.c_str()) + (guid.size() + 1) * sizeof(WChar));
		guidBytes.resize(39 * sizeof(WChar), 0);
		proc.GetEngine()->WriteMemory(lpHwProfileInfo + 4, guidBytes);

		std::vector<uint8_t> nameBytes(reinterpret_cast<const uint8_t*>(name.c_str()), reinterpret_cast<const uint8_t*>(name.c_str()) + (name.size() + 1) * sizeof(WChar));
		nameBytes.resize(80 * sizeof(WChar), 0);
		proc.GetEngine()->WriteMemory(lpHwProfileInfo + 4 + 39 * sizeof(WChar), nameBytes);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetCurrentHwProfileW(lpHwProfileInfo: 0x{:X}) -> Success: 1", lpHwProfileInfo));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Logs the shutdown request and stops execution.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::InitiateSystemShutdownExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_initiateSystemShutdownExW")) return;

	uint64_t lpMessage = proc.GetFunctionArgument(1);
	uint32_t dwTimeout = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	bool bRebootAfterShutdown = static_cast<bool>(proc.GetFunctionArgument(4));

	std::string message = lpMessage != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpMessage)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("InitiateSystemShutdownExW(lpMessage: \"{}\", dwTimeout: {}, bRebootAfterShutdown: {}) -> Success: 1", message, dwTimeout, bRebootAfterShutdown), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, "InitiateSystemShutdownExW", nlohmann::json{
		{"api", "InitiateSystemShutdownExW"}, {"message", message}, {"timeout", dwTimeout}, {"reboot", bRebootAfterShutdown}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
	proc.GetEngine()->Stop();
}

/**
 * @brief Logs the shutdown request and stops execution.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::InitiateSystemShutdownW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_initiateSystemShutdownW")) return;

	uint64_t lpMessage = proc.GetFunctionArgument(1);
	uint32_t dwTimeout = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	bool bRebootAfterShutdown = static_cast<bool>(proc.GetFunctionArgument(4));

	std::string message = lpMessage != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpMessage)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("InitiateSystemShutdownW(lpMessage: \"{}\", dwTimeout: {}, bRebootAfterShutdown: {}) -> Success: 1", message, dwTimeout, bRebootAfterShutdown), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, "InitiateSystemShutdownW", nlohmann::json{
		{"api", "InitiateSystemShutdownW"}, {"message", message}, {"timeout", dwTimeout}, {"reboot", bRebootAfterShutdown}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
	proc.GetEngine()->Stop();
}

/**
 * @brief Reports that no process token is available.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::OpenProcessToken(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_openProcessToken")) return;

	uint64_t ProcessHandle = proc.GetFunctionArgument(0);
	uint32_t DesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t TokenHandle = proc.GetFunctionArgument(2);

	// No token/security-descriptor model exists in this engine yet — same stance as OpenThreadToken
	proc.lastError = ERROR_NO_TOKEN;

	proc.LogProcess(LogLevel::CodeHook, std::format("OpenProcessToken(ProcessHandle: 0x{:X}, DesiredAccess: 0x{:X}, TokenHandle: 0x{:X}) -> Success: 0", ProcessHandle, DesiredAccess, TokenHandle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Reports that no thread token is available.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::SetThreadToken(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setThreadToken")) return;

	uint64_t Thread = proc.GetFunctionArgument(0);
	uint64_t Token = proc.GetFunctionArgument(1);

	// No token model exists in this engine yet — mirrors OpenProcessToken/OpenThreadToken's ERROR_NO_TOKEN stance
	proc.lastError = ERROR_NO_TOKEN;

	proc.LogProcess(LogLevel::CodeHook, std::format("SetThreadToken(Thread: 0x{:X}, Token: 0x{:X}) -> Success: 0", Thread, Token));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Reports privilege adjustment results for the supplied token.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::AdjustTokenPrivileges(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_adjustTokenPrivileges")) return;

	uint64_t TokenHandle = proc.GetFunctionArgument(0);
	uint32_t DisableAllPrivileges = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t NewState = proc.GetFunctionArgument(2);
	uint32_t BufferLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t PreviousState = proc.GetFunctionArgument(4);
	uint64_t ReturnLength = proc.GetFunctionArgument(5);

	Handle* handle = proc.windowsSystem->GetHandle(static_cast<uint32_t>(TokenHandle));
	bool success = handle != nullptr && handle->type == Handle::Type::AccessToken;
	uint32_t result = 0;

	if (success) {
		// No privilege set is modeled on the token, so requesting a specific NewState never holds it — matches
		// real Windows' ERROR_NOT_ALL_ASSIGNED for a token missing the requested privileges
		proc.lastError = (DisableAllPrivileges != 0 || NewState == 0) ? ERROR_SUCCESS : ERROR_NOT_ALL_ASSIGNED;
		result = 1;
		if (PreviousState != 0 && ReturnLength != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(ReturnLength, 0) : proc.GetEngine()->WriteMemory<uint32_t>(ReturnLength, 0);
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("AdjustTokenPrivileges(TokenHandle: 0x{:X}, DisableAllPrivileges: {}, NewState: 0x{:X}, BufferLength: 0x{:X}, PreviousState: 0x{:X}) -> Success: {}", TokenHandle, DisableAllPrivileges, NewState, BufferLength, PreviousState, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Creates a token handle for a valid source token.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::DuplicateToken(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_duplicateToken")) return;

	uint64_t ExistingTokenHandle = proc.GetFunctionArgument(0);
	uint32_t ImpersonationLevel = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t DuplicateTokenHandle = proc.GetFunctionArgument(2);

	Handle* handle = proc.windowsSystem->GetHandle(static_cast<uint32_t>(ExistingTokenHandle));
	bool success = handle != nullptr && handle->type == Handle::Type::AccessToken;
	uint32_t newHandle = 0;

	if (success) {
		newHandle = proc.windowsSystem->CreateHandle(Handle::Type::AccessToken, nullptr);
		proc.lastError = ERROR_SUCCESS;
		if (DuplicateTokenHandle != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(DuplicateTokenHandle, newHandle) : proc.GetEngine()->WriteMemory<uint32_t>(DuplicateTokenHandle, newHandle);
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("DuplicateToken(ExistingTokenHandle: 0x{:X}, ImpersonationLevel: {}, DuplicateTokenHandle: 0x{:X}) -> Success: {} (NewToken: 0x{:X})", ExistingTokenHandle, ImpersonationLevel, DuplicateTokenHandle, success ? 1 : 0, newHandle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Reports impersonation success for a valid token.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::ImpersonateLoggedOnUser(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_impersonateLoggedOnUser")) return;

	uint64_t hToken = proc.GetFunctionArgument(0);

	Handle* handle = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hToken));
	bool success = handle != nullptr && handle->type == Handle::Type::AccessToken;
	proc.lastError = success ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("ImpersonateLoggedOnUser(hToken: 0x{:X}) -> Success: {}", hToken, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Reports that the account name cannot be mapped.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::LookupAccountNameA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lookupAccountNameA")) return;

	uint64_t lpSystemName = proc.GetFunctionArgument(0);
	uint64_t lpAccountName = proc.GetFunctionArgument(1);
	uint64_t Sid = proc.GetFunctionArgument(2);
	uint64_t cbSid = proc.GetFunctionArgument(3);
	uint64_t ReferencedDomainName = proc.GetFunctionArgument(4);
	uint64_t cchReferencedDomainName = proc.GetFunctionArgument(5);
	uint64_t peUse = proc.GetFunctionArgument(6);

	std::string accountName = lpAccountName != 0 ? proc.ReadNullTerminatedString(lpAccountName) : "";

	// No local/domain account database is modeled, so any name lookup comes back unresolved
	proc.lastError = ERROR_NONE_MAPPED;
	if (cbSid != 0) proc.GetEngine()->WriteMemory<uint32_t>(cbSid, 0);
	if (cchReferencedDomainName != 0) proc.GetEngine()->WriteMemory<uint32_t>(cchReferencedDomainName, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("LookupAccountNameA(lpSystemName: 0x{:X}, lpAccountName: \"{}\", Sid: 0x{:X}, ReferencedDomainName: 0x{:X}, peUse: 0x{:X}) -> Success: 0", lpSystemName, accountName, Sid, ReferencedDomainName, peUse));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Looks up the LUID for an ANSI privilege name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::LookupPrivilegeValueA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lookupPrivilegeValueA")) return;

	uint64_t lpSystemName = proc.GetFunctionArgument(0);
	uint64_t lpName = proc.GetFunctionArgument(1);
	uint64_t lpLuid = proc.GetFunctionArgument(2);

	std::string name = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";
	uint32_t luidLowPart = 0;
	bool success = APIHooks::Common::LookupPrivilegeValueImpl(name, luidLowPart);

	if (success) {
		proc.lastError = ERROR_SUCCESS;
		if (lpLuid != 0) {
			proc.GetEngine()->WriteMemory<uint32_t>(lpLuid, luidLowPart);
			proc.GetEngine()->WriteMemory<uint32_t>(lpLuid + 4, 0);
		}
	} else {
		proc.lastError = ERROR_NO_SUCH_PRIVILEGE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("LookupPrivilegeValueA(lpSystemName: 0x{:X}, lpName: \"{}\", lpLuid: 0x{:X}) -> Success: {} (LUID: 0x{:X})", lpSystemName, name, lpLuid, success ? 1 : 0, luidLowPart));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Looks up the LUID for a wide-character privilege name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::LookupPrivilegeValueW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lookupPrivilegeValueW")) return;

	uint64_t lpSystemName = proc.GetFunctionArgument(0);
	uint64_t lpName = proc.GetFunctionArgument(1);
	uint64_t lpLuid = proc.GetFunctionArgument(2);

	std::string name = lpName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : "";
	uint32_t luidLowPart = 0;
	bool success = APIHooks::Common::LookupPrivilegeValueImpl(name, luidLowPart);

	if (success) {
		proc.lastError = ERROR_SUCCESS;
		if (lpLuid != 0) {
			proc.GetEngine()->WriteMemory<uint32_t>(lpLuid, luidLowPart);
			proc.GetEngine()->WriteMemory<uint32_t>(lpLuid + 4, 0);
		}
	} else {
		proc.lastError = ERROR_NO_SUCH_PRIVILEGE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("LookupPrivilegeValueW(lpSystemName: 0x{:X}, lpName: \"{}\", lpLuid: 0x{:X}) -> Success: {} (LUID: 0x{:X})", lpSystemName, name, lpLuid, success ? 1 : 0, luidLowPart));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Creates an LSA policy handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::LsaOpenPolicy(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lsaOpenPolicy")) return;

	uint64_t SystemName = proc.GetFunctionArgument(0);
	uint64_t ObjectAttributes = proc.GetFunctionArgument(1);
	uint32_t DesiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t PolicyHandle = proc.GetFunctionArgument(3);

	uint32_t hPolicy = proc.windowsSystem->CreateHandle(Handle::Type::LsaPolicy, nullptr);
	if (PolicyHandle != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(PolicyHandle, hPolicy) : proc.GetEngine()->WriteMemory<uint32_t>(PolicyHandle, hPolicy);

	proc.LogProcess(LogLevel::CodeHook, std::format("LsaOpenPolicy(SystemName: 0x{:X}, ObjectAttributes: 0x{:X}, DesiredAccess: 0x{:X}) -> NT Status: 0x0 (PolicyHandle: 0x{:X})", SystemName, ObjectAttributes, DesiredAccess, hPolicy));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Allocates a synthetic hash handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptCreateHash(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptCreateHash")) return;

	uint64_t hProv = proc.GetFunctionArgument(0);
	uint32_t algId = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t hKey = proc.GetFunctionArgument(2);
	uint64_t phHash = proc.GetFunctionArgument(4);

	uint64_t handle = proc.nextCryptHandle++;
	if (phHash != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phHash, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phHash, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptCreateHash(hProv: 0x{:X}, Algid: 0x{:X}, hKey: 0x{:X}) -> Handle: 0x{:X}, Success: 1", hProv, algId, hKey, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("CryptCreateHash AlgId=0x{:X}", algId), nlohmann::json{
		{"api", "CryptCreateHash"}, {"algId", algId}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Creates a synthetic key associated with the requested algorithm.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptDeriveKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptDeriveKey")) return;

	uint64_t hProv = proc.GetFunctionArgument(0);
	uint32_t algId = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t hBaseData = proc.GetFunctionArgument(2);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t phKey = proc.GetFunctionArgument(4);

	uint64_t handle = proc.nextCryptHandle++;
	proc.cryptKeys[handle] = { algId, {} };
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptDeriveKey(hProv: 0x{:X}, Algid: 0x{:X}, hBaseData: 0x{:X}, dwFlags: 0x{:X}) -> Handle: 0x{:X}, Success: 1", hProv, algId, hBaseData, dwFlags, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("CryptDeriveKey AlgId=0x{:X}", algId), nlohmann::json{
		{"api", "CryptDeriveKey"}, {"algId", algId}, {"flags", dwFlags}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Removes the stored key and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptDestroyKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptDestroyKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	proc.cryptKeys.erase(hKey);

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptDestroyKey(hKey: 0x{:X}) -> Success: 1", hKey));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Copies stored key state to a new handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptDuplicateKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptDuplicateKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t phKey = proc.GetFunctionArgument(3);

	uint64_t newHandle = proc.nextCryptHandle++;
	auto it = proc.cryptKeys.find(hKey);
	proc.cryptKeys[newHandle] = it != proc.cryptKeys.end() ? it->second : WindowsProcess::CryptKeyState{};
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, newHandle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(newHandle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptDuplicateKey(hKey: 0x{:X}) -> NewHandle: 0x{:X}, Success: 1", hKey, newHandle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Reports that no more cryptographic providers are available.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptEnumProvidersA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptEnumProvidersA")) return;

	uint32_t dwIndex = static_cast<uint32_t>(proc.GetFunctionArgument(0));

	// Return FALSE (no more providers) so the enumeration terminates cleanly
	proc.lastError = 259u; // ERROR_NO_MORE_ITEMS
	proc.LogProcess(LogLevel::CodeHook, std::format("CryptEnumProvidersA(dwIndex: {}) -> Success: 0 (no more providers)", dwIndex));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Reports that no more cryptographic providers are available.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptEnumProvidersW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptEnumProvidersW")) return;

	uint32_t dwIndex = static_cast<uint32_t>(proc.GetFunctionArgument(0));

	proc.lastError = 259u; // ERROR_NO_MORE_ITEMS
	proc.LogProcess(LogLevel::CodeHook, std::format("CryptEnumProvidersW(dwIndex: {}) -> Success: 0 (no more providers)", dwIndex));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Writes a plaintext key blob from stored key bytes.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptExportKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptExportKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t hExpKey = proc.GetFunctionArgument(1);
	uint32_t dwBlobType = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t pbData = proc.GetFunctionArgument(4);
	uint64_t pdwDataLen = proc.GetFunctionArgument(5);

	auto it = proc.cryptKeys.find(hKey);
	uint32_t keySize = (it != proc.cryptKeys.end()) ? static_cast<uint32_t>(it->second.keyBytes.size()) : 0;
	uint32_t blobSize = 12 + keySize;

	if (pdwDataLen != 0) proc.GetEngine()->WriteMemory<uint32_t>(pdwDataLen, blobSize);
	if (pbData != 0 && it != proc.cryptKeys.end() && !it->second.keyBytes.empty()) {
		std::vector<uint8_t> blob(blobSize, 0);
		blob[0] = 0x08; // PLAINTEXTKEYBLOB
		blob[4] = static_cast<uint8_t>(it->second.algId & 0xFF);
		blob[5] = static_cast<uint8_t>((it->second.algId >> 8) & 0xFF);
		blob[8] = static_cast<uint8_t>(keySize & 0xFF);
		blob[9] = static_cast<uint8_t>((keySize >> 8) & 0xFF);
		std::copy(it->second.keyBytes.begin(), it->second.keyBytes.end(), blob.begin() + 12);
		proc.GetEngine()->WriteMemory(pbData, blob);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptExportKey(hKey: 0x{:X}, hExpKey: 0x{:X}, dwBlobType: {}, dwFlags: 0x{:X}) -> Success: 1", hKey, hExpKey, dwBlobType, dwFlags), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("CryptExportKey hKey=0x{:X}", hKey), nlohmann::json{
		{"api", "CryptExportKey"}, {"key", hKey}, {"blobType", dwBlobType}, {"keySize", keySize}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Creates a synthetic key filled with fixed bytes.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptGenKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptGenKey")) return;

	uint64_t hProv = proc.GetFunctionArgument(0);
	uint32_t algId = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t phKey = proc.GetFunctionArgument(3);

	uint32_t keyBits = (dwFlags >> 16) & 0xFFFF;
	if (keyBits == 0) keyBits = 128;
	std::vector<uint8_t> fakeKeyBytes(keyBits / 8, 0xAA);

	uint64_t handle = proc.nextCryptHandle++;
	proc.cryptKeys[handle] = { algId, fakeKeyBytes };
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptGenKey(hProv: 0x{:X}, Algid: 0x{:X}, dwFlags: 0x{:X}) -> Handle: 0x{:X}, Success: 1", hProv, algId, dwFlags, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("CryptGenKey AlgId=0x{:X} ({} bits)", algId, keyBits), nlohmann::json{
		{"api", "CryptGenKey"}, {"algId", algId}, {"keyBits", keyBits}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Reports success without modifying memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptProtectMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptProtectMemory")) return;

	uint64_t pData = proc.GetFunctionArgument(0);
	uint32_t cbData = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptProtectMemory(pData: 0x{:X}, cbData: {}) -> Success: 1 (data unmodified)", pData, cbData), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Appends initialization vector bytes to stored key state.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptSetKeyParam(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptSetKeyParam")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t dwParam = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t pbData = proc.GetFunctionArgument(2);

	// KP_IV = 1 — store IV bytes on the key state if available
	constexpr uint32_t KP_IV = 1;
	if (dwParam == KP_IV && pbData != 0) {
		auto it = proc.cryptKeys.find(hKey);
		if (it != proc.cryptKeys.end()) {
			try {
				std::vector<uint8_t> iv = proc.GetEngine()->ReadMemory(pbData, 16);
				it->second.keyBytes.insert(it->second.keyBytes.end(), iv.begin(), iv.end());
			}
			catch (const std::exception&) {}
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptSetKeyParam(hKey: 0x{:X}, dwParam: {}) -> Success: 1", hKey, dwParam));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Reports success without modifying memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::CryptUnprotectMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptUnprotectMemory")) return;

	uint64_t pData = proc.GetFunctionArgument(0);
	uint32_t cbData = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptUnprotectMemory(pData: 0x{:X}, cbData: {}) -> Success: 1 (data unmodified)", pData, cbData), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Reports that the encrypted file was not found.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::QueryUsersOnEncryptedFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queryUsersOnEncryptedFile")) return;

	uint64_t lpFileName = proc.GetFunctionArgument(0);
	std::string fileName = lpFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpFileName)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("QueryUsersOnEncryptedFile(lpFileName: \"{}\") -> 0 (ERROR_FILE_NOT_FOUND)", fileName));
	proc.lastError = 2u; // ERROR_FILE_NOT_FOUND
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 2u); // ERROR_FILE_NOT_FOUND
}

/**
 * @brief Writes the synthetic user name as an ANSI string.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::GetUserNameA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getUserNameA")) return;

	uint64_t lpBuffer = proc.GetFunctionArgument(0);
	uint64_t pcbBuffer = proc.GetFunctionArgument(1);

	uint32_t callerSize = pcbBuffer != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(pcbBuffer) : 0;
	const std::string& name = APIHooks::Common::FakeUserName();
	uint32_t needed = static_cast<uint32_t>(name.size()) + 1;

	bool success = lpBuffer != 0 && pcbBuffer != 0 && callerSize >= needed;
	if (success) {
		std::vector<uint8_t> bytes(name.begin(), name.end());
		bytes.push_back(0);
		proc.GetEngine()->WriteMemory(lpBuffer, bytes);
		proc.GetEngine()->WriteMemory<uint32_t>(pcbBuffer, needed);
	} else if (pcbBuffer != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(pcbBuffer, needed);
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetUserNameA(lpBuffer: 0x{:X}, pcbBuffer: 0x{:X} ({})) -> Success: {} (\"{}\")", lpBuffer, pcbBuffer, callerSize, success ? 1 : 0, name), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "GetUserNameA() -> username", nlohmann::json{
		{"api", "GetUserNameA"}, {"technique", "host_enum"}, {"userName", name}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? (uint64_t)1 : (uint64_t)0);
}

/**
 * @brief Writes the synthetic user name as a wide string.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::GetUserNameW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getUserNameW")) return;

	uint64_t lpBuffer = proc.GetFunctionArgument(0);
	uint64_t pcbBuffer = proc.GetFunctionArgument(1);

	uint32_t callerSize = pcbBuffer != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(pcbBuffer) : 0;
	const std::string& name = APIHooks::Common::FakeUserName();
	uint32_t needed = static_cast<uint32_t>(name.size()) + 1;

	bool success = lpBuffer != 0 && pcbBuffer != 0 && callerSize >= needed;
	if (success) {
		WString wname = Utils::StringToWString(name);
		std::vector<uint8_t> bytes(wname.size() * sizeof(WChar) + sizeof(WChar), 0);
		std::memcpy(bytes.data(), wname.data(), wname.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(lpBuffer, bytes);
		proc.GetEngine()->WriteMemory<uint32_t>(pcbBuffer, needed);
	} else if (pcbBuffer != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(pcbBuffer, needed);
		proc.lastError = ERROR_INSUFFICIENT_BUFFER;
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetUserNameW(lpBuffer: 0x{:X}, pcbBuffer: 0x{:X} ({})) -> Success: {} (\"{}\")", lpBuffer, pcbBuffer, callerSize, success ? 1 : 0, name), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "GetUserNameW() -> username", nlohmann::json{
		{"api", "GetUserNameW"}, {"technique", "host_enum"}, {"userName", name}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? (uint64_t)1 : (uint64_t)0);
}

/**
 * @brief Delegates trace control to the common stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::EnableTrace(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enableTrace")) return;
	APIHooks::Common::TraceControlStub(proc, "EnableTrace");
}

/**
 * @brief Delegates trace control to the common stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::EnableTraceEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enableTraceEx")) return;
	APIHooks::Common::TraceControlStub(proc, "EnableTraceEx");
}

/**
 * @brief Delegates trace control to the common stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::QueryTraceA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queryTraceA")) return;
	APIHooks::Common::TraceControlStub(proc, "QueryTraceA");
}

/**
 * @brief Delegates trace control to the common stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::QueryTraceW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_queryTraceW")) return;
	APIHooks::Common::TraceControlStub(proc, "QueryTraceW");
}

/**
 * @brief Reports the fully trusted security level.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::SaferIdentifyLevel(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_saferIdentifyLevel")) return;

	uint64_t levelHandlePtr = proc.GetFunctionArgument(2);
	// Always identify guest code as fully trusted (SAFER_LEVELID_FULLYTRUSTED = 0x40000)
	if (levelHandlePtr != 0) proc.GetEngine()->WriteMemory<uint64_t>(levelHandlePtr, 0x40000u);

	proc.LogProcess(LogLevel::CodeHook, "SaferIdentifyLevel(...) -> Success: 1 (SAFER_LEVELID_FULLYTRUSTED)", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Delegates trace control to the common stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::UpdateTraceA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_updateTraceA")) return;
	APIHooks::Common::TraceControlStub(proc, "UpdateTraceA");
}

/**
 * @brief Delegates trace control to the common stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Advapi32::UpdateTraceW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_updateTraceW")) return;
	APIHooks::Common::TraceControlStub(proc, "UpdateTraceW");
}
