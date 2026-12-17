#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

constexpr uint32_t kSettableFileAttributes =
	FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NORMAL |
	FILE_ATTRIBUTE_NOT_CONTENT_INDEXED | FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_READONLY |
	FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_TEMPORARY;

constexpr uint32_t kEmulatedAnsiCodePage = 1252;	///< ANSI code page the emulated machine reports; substituted for CP_ACP and CP_THREAD_ACP
constexpr uint32_t kEmulatedMacCodePage = 10000;	///< Macintosh code page of an en-US machine; substituted for CP_MACCP

/**
 * @brief Substitutes the emulated machine's fixed code page for an ambient code-page selector.
 * @param codePage The CodePage argument as the guest passed it.
 * @return The code page to hand the real conversion, with CP_ACP/CP_OEMCP/CP_MACCP/CP_THREAD_ACP resolved against the pinned en-US identity and every explicit code page unchanged.
 */
uint32_t APIHooks::Common::ResolveEmulatedCodePage(uint32_t codePage) {
	switch (codePage) {
		case CP_ACP:
		case CP_THREAD_ACP:
			return kEmulatedAnsiCodePage;
		case CP_MACCP:
			return kEmulatedMacCodePage;
		case CP_OEMCP:
			return kEmulatedOemCodePage;
		default:
			return codePage;
	}
}

/**
 * @brief Substitutes the emulated machine's fixed locale for an ambient locale-name selector.
 * @param lpLocaleName The guest's lpLocaleName pointer, zero for LOCALE_NAME_USER_DEFAULT.
 * @param localeName The locale name already read out of guest memory, empty when the pointer was null.
 * @return The locale name to hand the real call: L"en-US" for the user-default (null pointer) and system-default sentinels, and the guest's own name otherwise.
 */
WString APIHooks::Common::ResolveEmulatedLocaleName(uint64_t lpLocaleName, const WString& localeName) {
	// LOCALE_NAME_SYSTEM_DEFAULT is the literal L"!x-sys-default-locale"; LOCALE_NAME_USER_DEFAULT
	// is a null pointer. Both resolve against host configuration, so both become en-US here
	if (lpLocaleName == 0 || localeName == WTEXT("!x-sys-default-locale"))
		return WTEXT("en-US");

	return localeName;
}

/**
 * @brief Writes a null pointer-sized value to a guest out-pointer, if non-null.
 * @param proc The WindowsProcess instance.
 * @param address The guest address of the out-pointer slot.
 */
void APIHooks::Common::WriteNullOutPointer(WindowsProcess& proc, uint64_t address) {
	if (address == 0) return;
	proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(address, 0) : proc.GetEngine()->WriteMemory<uint32_t>(address, 0);
}

/**
 * @brief Writes a pointer-sized value to guest memory.
 * @param proc The guest process.
 * @param address The guest destination address.
 * @param value The pointer value to write.
 * @param ptrSize The pointer size in bytes.
 */
void APIHooks::Common::WritePtr(WindowsProcess& proc, uint64_t address, uint64_t value, uint32_t ptrSize) {
	if (ptrSize == 8) proc.GetEngine()->WriteMemory<uint64_t>(address, value);
	else proc.GetEngine()->WriteMemory<uint32_t>(address, static_cast<uint32_t>(value));
}

/**
 * @brief Builds the registry path for a service configuration.
 * @param serviceName The service name.
 * @return The service registry path.
 */
std::string APIHooks::Common::ServiceRegistryKeyPath(const std::string& serviceName) {
	return "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\" + serviceName;
}

/**
 * @namespace
 * @brief Private registry value encoding helpers.
 */
namespace {

	/**
	 * @brief Encodes a narrow string as REG_SZ/REG_EXPAND_SZ bytes (null-terminated UTF-16), matching how VirtualRegistry's own values are decoded elsewhere (see APIHooks::Common::RegSetValueExImpl/RegQueryValueExImpl).
	 * @param str The narrow string to encode.
	 * @return The null-terminated UTF-16 bytes.
	 */
	std::vector<uint8_t> RegSzBytes(const std::string& str) {
		WString wide = Utils::StringToWString(str);
		const uint8_t* begin = reinterpret_cast<const uint8_t*>(wide.c_str());
		return std::vector<uint8_t>(begin, begin + (wide.size() + 1) * sizeof(WChar));
	}

	/**
	 * @brief Encodes a uint32_t as REG_DWORD bytes (native/little-endian, matching the guest).
	 * @param value The value to encode.
	 * @return The encoded REG_DWORD bytes.
	 */
	std::vector<uint8_t> RegDwordBytes(uint32_t value) {
		std::vector<uint8_t> bytes(sizeof(uint32_t));
		std::memcpy(bytes.data(), &value, sizeof(uint32_t));
		return bytes;
	}

	/**
	 * @brief Decodes REG_SZ/REG_EXPAND_SZ bytes back to a narrow string, empty if malformed/absent.
	 * @param data The raw REG_SZ/REG_EXPAND_SZ bytes.
	 * @return The decoded narrow string.
	 */
	std::string DecodeRegString(const std::vector<uint8_t>& data) {
		if (data.size() < sizeof(WChar)) return "";
		WString wide(reinterpret_cast<const WChar*>(data.data()), data.size() / sizeof(WChar));
		size_t nul = wide.find(L'\0');
		if (nul != WString::npos) wide.resize(nul);
		return Utils::WStringToString(wide);
	}

	/**
	 * @brief Decodes a REG_DWORD value back to a uint32_t, 0 if malformed/absent.
	 * @param data The raw REG_DWORD bytes.
	 * @return The decoded value.
	 */
	uint32_t DecodeRegDword(const std::vector<uint8_t>& data) {
		if (data.size() < sizeof(uint32_t)) return 0;
		uint32_t value;
		std::memcpy(&value, data.data(), sizeof(uint32_t));
		return value;
	}
}

/**
 * @brief Resolves a predefined or open registry key handle to its path.
 * @param proc The guest process.
 * @param hKeyValue The registry key handle.
 * @return The key path, or an empty string for an invalid handle.
 */
std::string APIHooks::Common::ResolveHKeyPath(WindowsProcess& proc, uint64_t hKeyValue) {
	// Predefined HKEY values are sign-extended when passed as handles on x64.
	if ((hKeyValue >> 32) == 0xFFFFFFFFu) hKeyValue = static_cast<uint32_t>(hKeyValue);
	if (hKeyValue == reinterpret_cast<uint64_t>(HKEY_CLASSES_ROOT))   return "HKEY_CLASSES_ROOT";
	if (hKeyValue == reinterpret_cast<uint64_t>(HKEY_CURRENT_USER))   return "HKEY_CURRENT_USER";
	if (hKeyValue == reinterpret_cast<uint64_t>(HKEY_LOCAL_MACHINE))  return "HKEY_LOCAL_MACHINE";
	if (hKeyValue == reinterpret_cast<uint64_t>(HKEY_USERS))          return "HKEY_USERS";
	if (hKeyValue == reinterpret_cast<uint64_t>(HKEY_CURRENT_CONFIG)) return "HKEY_CURRENT_CONFIG";

	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hKeyValue)); h && h->type == Handle::Type::RegistryKey)
		return h->name;

	return "";
}

/**
 * @brief Resolves a service handle to its name.
 * @param proc The guest process.
 * @param hServiceValue The service handle.
 * @return The service name, or an empty string for an invalid handle.
 */
std::string APIHooks::Common::ResolveServiceName(WindowsProcess& proc, uint64_t hServiceValue) {
	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hServiceValue)); h && h->type == Handle::Type::ServiceHandle)
		return h->name;

	return "";
}

/**
 * @brief Creates a service configuration and handle.
 * @param proc The guest process.
 * @param serviceName The service name.
 * @param displayName The service display name.
 * @param serviceType The service type.
 * @param startType The service start type.
 * @param errorControl The service error control setting.
 * @param binaryPathName The service executable or driver path.
 * @param funcName The API name used for logging.
 * @return The service handle, or zero on failure.
 */
uint32_t APIHooks::Common::CreateServiceImpl(WindowsProcess& proc, const std::string& serviceName, const std::string& displayName, uint32_t serviceType, uint32_t startType, uint32_t errorControl, const std::string& binaryPathName, const std::string& funcName) {
	std::string keyPath = ServiceRegistryKeyPath(serviceName);
	VirtualRegistry& registry = proc.windowsSystem->systemInfo.registry;

	if (registry.KeyExists(keyPath)) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpServiceName: \"{}\", lpBinaryPathName: \"{}\") -> NULL (ERROR_SERVICE_EXISTS)", funcName, serviceName, binaryPathName), CATEGORY_SERVICE);
		proc.lastError = ERROR_SERVICE_EXISTS;
		return 0;
	}

	registry.CreateKey(keyPath);
	registry.SetValue(keyPath, "Type", REG_DWORD, RegDwordBytes(serviceType));
	registry.SetValue(keyPath, "Start", REG_DWORD, RegDwordBytes(startType));
	registry.SetValue(keyPath, "ErrorControl", REG_DWORD, RegDwordBytes(errorControl));
	registry.SetValue(keyPath, "ImagePath", REG_EXPAND_SZ, RegSzBytes(binaryPathName));
	registry.SetValue(keyPath, "DisplayName", REG_SZ, RegSzBytes(displayName.empty() ? serviceName : displayName));

	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::ServiceHandle, nullptr);
	proc.windowsSystem->GetHandle(handle)->name = serviceName;

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpServiceName: \"{}\", lpDisplayName: \"{}\", dwServiceType: 0x{:X}, dwStartType: {}, lpBinaryPathName: \"{}\") -> Handle: 0x{:X}", funcName, serviceName, displayName, serviceType, startType, binaryPathName, handle), CATEGORY_SERVICE);
	proc.DispatchTelemetry(CATEGORY_SERVICE, std::format("{} \"{}\"", funcName, serviceName), nlohmann::json{
		{"api", funcName}, {"serviceName", serviceName}, {"displayName", displayName},
		{"serviceType", serviceType}, {"startType", startType}, {"binaryPathName", binaryPathName}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	return handle;
}

/**
 * @brief Opens an existing service configuration.
 * @param proc The guest process.
 * @param serviceName The service name.
 * @param funcName The API name used for logging.
 * @return The service handle, or zero if the service does not exist.
 */
uint32_t APIHooks::Common::OpenServiceImpl(WindowsProcess& proc, const std::string& serviceName, const std::string& funcName) {
	std::string keyPath = ServiceRegistryKeyPath(serviceName);

	if (!proc.windowsSystem->systemInfo.registry.KeyExists(keyPath)) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpServiceName: \"{}\") -> NULL (ERROR_SERVICE_DOES_NOT_EXIST)", funcName, serviceName), CATEGORY_SERVICE);
		proc.lastError = ERROR_SERVICE_DOES_NOT_EXIST;
		return 0;
	}

	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::ServiceHandle, nullptr);
	proc.windowsSystem->GetHandle(handle)->name = serviceName;

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpServiceName: \"{}\") -> Handle: 0x{:X}", funcName, serviceName, handle), CATEGORY_SERVICE);
	proc.DispatchTelemetry(CATEGORY_SERVICE, std::format("{} \"{}\"", funcName, serviceName), nlohmann::json{
		{"api", funcName}, {"serviceName", serviceName}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	return handle;
}

/**
 * @brief Starts a service or loads its driver.
 * @param proc The guest process.
 * @param serviceName The service name.
 * @param funcName The API name used for logging.
 * @return True if the service starts successfully.
 */
bool APIHooks::Common::StartServiceImpl(WindowsProcess& proc, const std::string& serviceName, const std::string& funcName) {
	std::string keyPath = ServiceRegistryKeyPath(serviceName);
	VirtualRegistry& registry = proc.windowsSystem->systemInfo.registry;

	if (serviceName.empty() || !registry.KeyExists(keyPath)) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(\"{}\") -> Success: 0 (ERROR_SERVICE_DOES_NOT_EXIST)", funcName, serviceName), CATEGORY_SERVICE);
		proc.lastError = ERROR_SERVICE_DOES_NOT_EXIST;
		return false;
	}

	auto& runningState = proc.windowsSystem->serviceRunningState;
	if (auto it = runningState.find(serviceName); it != runningState.end() && it->second == SERVICE_RUNNING) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(\"{}\") -> Success: 0 (ERROR_SERVICE_ALREADY_RUNNING)", funcName, serviceName), CATEGORY_SERVICE);
		proc.lastError = ERROR_SERVICE_ALREADY_RUNNING;
		return false;
	}

	uint32_t type = 0;
	std::vector<uint8_t> typeData;
	uint32_t dummyType;
	if (registry.QueryValue(keyPath, "Type", dummyType, typeData)) type = DecodeRegDword(typeData);

	bool isDriver = (type == SERVICE_KERNEL_DRIVER || type == SERVICE_FILE_SYSTEM_DRIVER);

	if (!isDriver) {
		runningState[serviceName] = SERVICE_RUNNING;
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(\"{}\") -> Success: 1 (Win32 service, state-only — no process spawned)", funcName, serviceName), CATEGORY_SERVICE);
		proc.DispatchTelemetry(CATEGORY_SERVICE, std::format("{} \"{}\"", funcName, serviceName), nlohmann::json{
			{"api", funcName}, {"serviceName", serviceName}, {"serviceType", type}, {"driverLoaded", false}
		}.dump());
		proc.lastError = ERROR_SUCCESS;
		return true;
	}

	uint32_t dummyImageType;
	std::vector<uint8_t> imagePathData;
	std::string imagePath;
	if (registry.QueryValue(keyPath, "ImagePath", dummyImageType, imagePathData)) imagePath = DecodeRegString(imagePathData);

	// Real service ImagePath values are frequently NT paths ("\??\C:\Windows\...") rather than a
	// plain Win32 path — VirtualFileSystem::GetRealPath only understands the latter
	const std::string kNtPathPrefix = "\\??\\";
	if (imagePath.rfind(kNtPathPrefix, 0) == 0) imagePath = imagePath.substr(kNtPathPrefix.size());

	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string realPath = vfs.GetRealPath(imagePath);

	if (imagePath.empty() || !vfs.FileExists(realPath)) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(\"{}\") -> Success: 0 (ERROR_FILE_NOT_FOUND, ImagePath \"{}\")", funcName, serviceName, imagePath), CATEGORY_SERVICE);
		proc.lastError = ERROR_FILE_NOT_FOUND;
		return false;
	}

	std::string driverObjectName = "\\Driver\\" + serviceName;

	try {
		proc.windowsSystem->windowsKernel.LoadDriver(*proc.windowsSystem, proc, realPath, driverObjectName);
	} catch (const std::exception& e) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(\"{}\") -> Success: 0 (driver load failed: {})", funcName, serviceName, e.what()), CATEGORY_SERVICE);
		proc.lastError = ERROR_INVALID_FUNCTION;
		return false;
	}

	runningState[serviceName] = SERVICE_RUNNING;

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(\"{}\") -> Success: 1 (driver loaded from \"{}\")", funcName, serviceName, imagePath), CATEGORY_SERVICE);
	proc.DispatchTelemetry(CATEGORY_SERVICE, std::format("{} \"{}\"", funcName, serviceName), nlohmann::json{
		{"api", funcName}, {"serviceName", serviceName}, {"serviceType", type}, {"driverLoaded", true}, {"imagePath", imagePath}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	return true;
}

/**
 * @brief Builds the current status of a service.
 * @param proc The guest process.
 * @param serviceName The service name.
 * @return The service status.
 */
SERVICE_STATUS APIHooks::Common::BuildServiceStatus(WindowsProcess& proc, const std::string& serviceName) {
	SERVICE_STATUS status{};

	uint32_t dummyType;
	std::vector<uint8_t> typeData;
	if (proc.windowsSystem->systemInfo.registry.QueryValue(ServiceRegistryKeyPath(serviceName), "Type", dummyType, typeData))
		status.dwServiceType = DecodeRegDword(typeData);

	auto& runningState = proc.windowsSystem->serviceRunningState;
	auto it = runningState.find(serviceName);
	status.dwCurrentState = it != runningState.end() ? it->second : SERVICE_STOPPED;
	status.dwControlsAccepted = status.dwCurrentState == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0;

	return status;
}

/**
 * @brief Creates a registry key and returns its handle to the guest.
 * @param proc The guest process.
 * @param hKeyArg The parent or open registry key handle.
 * @param subKey The registry subkey name.
 * @param phkResultAddr The guest address receiving the key handle.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegCreateKeyExImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& subKey, uint64_t phkResultAddr, const std::string& funcName) {
	std::string parentPath = ResolveHKeyPath(proc, hKeyArg);
	std::string keyPath = subKey.empty() ? parentPath : (parentPath.empty() ? subKey : parentPath + "\\" + subKey);

	proc.windowsSystem->systemInfo.registry.CreateKey(keyPath);

	uint32_t hKeyHandle = proc.windowsSystem->CreateHandle(Handle::Type::RegistryKey, nullptr);
	proc.windowsSystem->GetHandle(hKeyHandle)->name = keyPath;

	if (phkResultAddr != 0) {
		proc.GetEngine()->WriteMemory(phkResultAddr, static_cast<uint64_t>(hKeyHandle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X}, lpSubKey: \"{}\") -> \"{}\" (hKeyResult: 0x{:X})", funcName, hKeyArg, subKey, keyPath, hKeyHandle), CATEGORY_REGISTRY);
	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("{} \"{}\"", funcName, keyPath), nlohmann::json{
		{"api", funcName}, {"path", keyPath}, {"handle", hKeyHandle}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ERROR_SUCCESS);
}

/**
 * @brief Opens a registry key and returns its handle to the guest.
 * @param proc The guest process.
 * @param hKeyArg The parent or open registry key handle.
 * @param subKey The registry subkey name.
 * @param phkResultAddr The guest address receiving the key handle.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegOpenKeyExImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& subKey, uint64_t phkResultAddr, const std::string& funcName) {
	std::string parentPath = ResolveHKeyPath(proc, hKeyArg);
	std::string keyPath = subKey.empty() ? parentPath : (parentPath.empty() ? subKey : parentPath + "\\" + subKey);

	bool exists = proc.windowsSystem->systemInfo.registry.KeyExists(keyPath);

	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("{} \"{}\"", funcName, keyPath), nlohmann::json{
		{"api", funcName}, {"path", keyPath}, {"found", exists}
	}.dump());

	if (!exists) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X}, lpSubKey: \"{}\") -> ERROR_FILE_NOT_FOUND", funcName, hKeyArg, subKey), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
		return;
	}

	uint32_t hKeyHandle = proc.windowsSystem->CreateHandle(Handle::Type::RegistryKey, nullptr);
	proc.windowsSystem->GetHandle(hKeyHandle)->name = keyPath;

	if (phkResultAddr != 0) {
		proc.GetEngine()->WriteMemory(phkResultAddr, static_cast<uint64_t>(hKeyHandle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X}, lpSubKey: \"{}\") -> \"{}\" (hKeyResult: 0x{:X})", funcName, hKeyArg, subKey, keyPath, hKeyHandle), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ERROR_SUCCESS);
}

/**
 * @brief Stores a registry value from guest memory.
 * @param proc The guest process.
 * @param hKeyArg The parent or open registry key handle.
 * @param valueName The registry value name.
 * @param dwType The registry value type.
 * @param lpData The guest address of the value data.
 * @param cbData The value data size in bytes.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegSetValueExImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& valueName, uint32_t dwType, uint64_t lpData, uint32_t cbData, const std::string& funcName) {
	std::string keyPath = ResolveHKeyPath(proc, hKeyArg);

	if (cbData > kMaxGuestBufferBytes) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), lpValueName: \"{}\", dwType: {}, lpData: 0x{:X}, cbData: {}) -> ERROR_INVALID_PARAMETER", funcName, hKeyArg, keyPath, valueName, dwType, lpData, cbData), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_INVALID_PARAMETER));
		return;
	}

	std::vector<uint8_t> data;
	if (cbData > 0 && lpData != 0) {
		try {
			data = proc.GetEngine()->ReadMemory(lpData, cbData);
		}
		catch (const std::exception&) {
			// An unmapped lpData (UnicornEngineException) or a failed allocation must fail the
			// call, never propagate out of the hook and kill the worker
			proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), lpValueName: \"{}\", dwType: {}, lpData: 0x{:X}, cbData: {}) -> ERROR_INVALID_PARAMETER", funcName, hKeyArg, keyPath, valueName, dwType, lpData, cbData), CATEGORY_REGISTRY);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_INVALID_PARAMETER));
			return;
		}
	}

	bool success = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.SetValue(keyPath, valueName, dwType, data);

	// REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ decode as text (Sigma's Details|contains rules match
	// against this); REG_DWORD/REG_QWORD as their numeric value; everything else as hex bytes
	nlohmann::json dataJson;
	std::string details = "Binary Data";
	if ((dwType == REG_SZ || dwType == REG_EXPAND_SZ || dwType == REG_MULTI_SZ) && data.size() >= sizeof(WChar)) {
		WString wide(reinterpret_cast<const WChar*>(data.data()), data.size() / sizeof(WChar));
		size_t nul = wide.find(L'\0');
		if (nul != WString::npos) wide.resize(nul);
		dataJson = Utils::WStringToString(wide);
		details = dataJson.get<std::string>();
	} else if (dwType == REG_DWORD && data.size() >= sizeof(uint32_t)) {
		uint32_t value;
		std::memcpy(&value, data.data(), sizeof(value));
		dataJson = value;
		details = std::format("DWORD (0x{:08X})", value);
	} else if (dwType == REG_QWORD && data.size() >= sizeof(uint64_t)) {
		uint64_t value;
		std::memcpy(&value, data.data(), sizeof(value));
		dataJson = value;
		details = std::format("QWORD (0x{:016X})", value);
	} else if (!data.empty()) {
		std::string hex;
		hex.reserve(data.size() * 2);
		static const char* kHexDigits = "0123456789abcdef";
		for (uint8_t b : data) { hex.push_back(kHexDigits[b >> 4]); hex.push_back(kHexDigits[b & 0xF]); }
		dataJson = hex;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), lpValueName: \"{}\", dwType: {}, lpData: 0x{:X}, cbData: {}) -> {}", funcName, hKeyArg, keyPath, valueName, dwType, lpData, cbData, success ? "ERROR_SUCCESS" : "ERROR_FILE_NOT_FOUND"), CATEGORY_REGISTRY);
	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("{} \"{}\\{}\"", funcName, keyPath, valueName), nlohmann::json{
		{"api", funcName}, {"path", keyPath}, {"valueName", valueName}, {"type", dwType}, {"size", cbData}, {"data", dataJson},
		{"targetObject", keyPath + "\\" + valueName}, {"details", details}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 0u : static_cast<uint32_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Returns a registry value and its size to the guest.
 * @param proc The guest process.
 * @param hKeyArg The parent or open registry key handle.
 * @param valueName The registry value name.
 * @param lpTypeAddr The guest address receiving the value type.
 * @param lpDataAddr The guest address of the output data buffer.
 * @param lpcbDataAddr The guest address of the data buffer size.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegQueryValueExImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& valueName, uint64_t lpTypeAddr, uint64_t lpDataAddr, uint64_t lpcbDataAddr, const std::string& funcName) {
	std::string keyPath = ResolveHKeyPath(proc, hKeyArg);

	uint32_t type = 0;
	std::vector<uint8_t> data;
	bool found = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.QueryValue(keyPath, valueName, type, data);

	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("{} \"{}\\{}\"", funcName, keyPath, valueName), nlohmann::json{
		{"api", funcName}, {"path", keyPath}, {"valueName", valueName}, {"found", found}
	}.dump());

	if (!found) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), lpValueName: \"{}\", lpType: 0x{:X}, lpData: 0x{:X}, lpcbData: 0x{:X}) -> ERROR_FILE_NOT_FOUND", funcName, hKeyArg, keyPath, valueName, lpTypeAddr, lpDataAddr, lpcbDataAddr), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_FILE_NOT_FOUND));
		return;
	}

	uint32_t availableSize = static_cast<uint32_t>(data.size());
	uint32_t requestedSize = lpcbDataAddr != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lpcbDataAddr) : 0;

	if (lpTypeAddr != 0) proc.GetEngine()->WriteMemory(lpTypeAddr, type);

	if (lpDataAddr != 0 && requestedSize >= availableSize) {
		proc.GetEngine()->WriteMemory(lpDataAddr, data);
	}
	if (lpcbDataAddr != 0) proc.GetEngine()->WriteMemory(lpcbDataAddr, availableSize);

	bool bufferTooSmall = lpDataAddr != 0 && requestedSize < availableSize;

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), lpValueName: \"{}\", lpType: 0x{:X}, lpData: 0x{:X}, lpcbData: 0x{:X}) -> {} ({} bytes, type {})", funcName, hKeyArg, keyPath, valueName, lpTypeAddr, lpDataAddr, lpcbDataAddr, bufferTooSmall ? "ERROR_MORE_DATA" : "ERROR_SUCCESS", availableSize, type), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), bufferTooSmall ? static_cast<uint64_t>(ERROR_MORE_DATA) : 0u);
}

/**
 * @brief Deletes a registry key.
 * @param proc The guest process.
 * @param hKeyArg The parent or open registry key handle.
 * @param subKey The registry subkey name.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegDeleteKeyImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& subKey, const std::string& funcName) {
	std::string parentPath = ResolveHKeyPath(proc, hKeyArg);
	std::string keyPath = subKey.empty() ? parentPath : (parentPath.empty() ? subKey : parentPath + "\\" + subKey);

	bool removed = proc.windowsSystem->systemInfo.registry.DeleteKey(keyPath);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X}, lpSubKey: \"{}\") -> {} (\"{}\")", funcName, hKeyArg, subKey, removed ? "ERROR_SUCCESS" : "ERROR_FILE_NOT_FOUND", keyPath), CATEGORY_REGISTRY);
	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("{} \"{}\"", funcName, keyPath), nlohmann::json{
		{"api", funcName}, {"path", keyPath}, {"removed", removed}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), removed ? 0u : static_cast<uint32_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Deletes a registry value.
 * @param proc The guest process.
 * @param hKeyArg The parent or open registry key handle.
 * @param valueName The registry value name.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegDeleteValueImpl(WindowsProcess& proc, uint64_t hKeyArg, const std::string& valueName, const std::string& funcName) {
	std::string keyPath = ResolveHKeyPath(proc, hKeyArg);

	bool removed = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.DeleteValue(keyPath, valueName);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), lpValueName: \"{}\") -> {}", funcName, hKeyArg, keyPath, valueName, removed ? "ERROR_SUCCESS" : "ERROR_FILE_NOT_FOUND"), CATEGORY_REGISTRY);
	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("{} \"{}\\{}\"", funcName, keyPath, valueName), nlohmann::json{
		{"api", funcName}, {"path", keyPath}, {"valueName", valueName}, {"removed", removed}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), removed ? 0u : static_cast<uint32_t>(ERROR_FILE_NOT_FOUND));
}

/**
 * @brief Returns an indexed registry subkey name.
 * @param proc The guest process.
 * @param hKeyArg The parent or open registry key handle.
 * @param index The zero-based enumeration index.
 * @param lpNameAddr The guest address of the subkey name buffer.
 * @param lpcchNameAddr The guest address of the subkey name capacity.
 * @param fixedCapacity The fixed name buffer capacity.
 * @param wide Whether to write a UTF-16 name.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegEnumKeyImpl(WindowsProcess& proc, uint64_t hKeyArg, uint32_t index, uint64_t lpNameAddr, uint64_t lpcchNameAddr, uint32_t fixedCapacity, bool wide, const std::string& funcName) {
	std::string keyPath = ResolveHKeyPath(proc, hKeyArg);

	std::string subKeyName;
	bool found = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.EnumKey(keyPath, index, subKeyName);

	if (!found) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), dwIndex: {}) -> ERROR_NO_MORE_ITEMS", funcName, hKeyArg, keyPath, index), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_NO_MORE_ITEMS));
		return;
	}

	uint32_t capacity = fixedCapacity;
	if (lpcchNameAddr != 0) capacity = proc.GetEngine()->ReadMemory<uint32_t>(lpcchNameAddr);

	// capacity for the non-Ex variants is a fixed buffer size the caller pre-sized; the Ex
	// variants pass it in/out via lpcchNameAddr instead — both fail the same way when too small
	if (subKeyName.size() + 1 > capacity) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), dwIndex: {}) -> ERROR_MORE_DATA", funcName, hKeyArg, keyPath, index), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_MORE_DATA));
		return;
	}

	if (lpNameAddr != 0) proc.GetEngine()->WriteMemory(lpNameAddr, wide ? RegSzBytes(subKeyName) : [&]{ std::vector<uint8_t> b(subKeyName.begin(), subKeyName.end()); b.push_back(0); return b; }());
	if (lpcchNameAddr != 0) proc.GetEngine()->WriteMemory(lpcchNameAddr, static_cast<uint32_t>(subKeyName.size()));

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), dwIndex: {}) -> \"{}\" (ERROR_SUCCESS)", funcName, hKeyArg, keyPath, index, subKeyName), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Returns an indexed registry value.
 * @param proc The guest process.
 * @param hKeyArg The parent or open registry key handle.
 * @param index The zero-based enumeration index.
 * @param lpValueNameAddr The guest address of the value name buffer.
 * @param lpcchValueNameAddr The guest address of the value name capacity.
 * @param lpTypeAddr The guest address receiving the value type.
 * @param lpDataAddr The guest address of the output data buffer.
 * @param lpcbDataAddr The guest address of the data buffer size.
 * @param wide Whether to write a UTF-16 name.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegEnumValueImpl(WindowsProcess& proc, uint64_t hKeyArg, uint32_t index, uint64_t lpValueNameAddr, uint64_t lpcchValueNameAddr, uint64_t lpTypeAddr, uint64_t lpDataAddr, uint64_t lpcbDataAddr, bool wide, const std::string& funcName) {
	std::string keyPath = ResolveHKeyPath(proc, hKeyArg);

	std::string valueName;
	uint32_t type = 0;
	std::vector<uint8_t> data;
	bool found = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.EnumValue(keyPath, index, valueName, type, data);

	if (!found) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), dwIndex: {}) -> ERROR_NO_MORE_ITEMS", funcName, hKeyArg, keyPath, index), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_NO_MORE_ITEMS));
		return;
	}

	uint32_t nameCapacity = lpcchValueNameAddr != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lpcchValueNameAddr) : 0;
	uint32_t dataCapacity = lpcbDataAddr != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lpcbDataAddr) : 0;
	uint32_t availableSize = static_cast<uint32_t>(data.size());

	bool nameTooSmall = lpValueNameAddr != 0 && valueName.size() + 1 > nameCapacity;
	bool dataTooSmall = lpDataAddr != 0 && availableSize > dataCapacity;

	if (nameTooSmall || dataTooSmall) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), dwIndex: {}) -> ERROR_MORE_DATA", funcName, hKeyArg, keyPath, index), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_MORE_DATA));
		return;
	}

	if (lpValueNameAddr != 0) proc.GetEngine()->WriteMemory(lpValueNameAddr, wide ? RegSzBytes(valueName) : [&]{ std::vector<uint8_t> b(valueName.begin(), valueName.end()); b.push_back(0); return b; }());
	if (lpcchValueNameAddr != 0) proc.GetEngine()->WriteMemory(lpcchValueNameAddr, static_cast<uint32_t>(valueName.size()));
	if (lpTypeAddr != 0) proc.GetEngine()->WriteMemory(lpTypeAddr, type);
	if (lpDataAddr != 0 && !data.empty()) proc.GetEngine()->WriteMemory(lpDataAddr, data);
	if (lpcbDataAddr != 0) proc.GetEngine()->WriteMemory(lpcbDataAddr, availableSize);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\"), dwIndex: {}) -> \"{}\" (ERROR_SUCCESS, type {})", funcName, hKeyArg, keyPath, index, valueName, type), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Resolves guest object attributes to a registry path.
 * @param proc The guest process.
 * @param objectAttributesAddr The guest address of the object attributes.
 * @return The resolved registry path.
 */
std::string APIHooks::Common::ResolveObjectAttributesKeyPath(WindowsProcess& proc, uint64_t objectAttributesAddr) {
	if (objectAttributesAddr == 0) return "";

	uint64_t rootDirectory = proc.GetEngine()->ReadMemory<uint64_t>(objectAttributesAddr + 8);
	uint64_t objectNameAddr = proc.GetEngine()->ReadMemory<uint64_t>(objectAttributesAddr + 16);

	std::string objectName;
	if (objectNameAddr != 0) {
		uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(objectNameAddr);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(objectNameAddr + 8);
		if (buffer != 0 && length > 0) {
			WString wide(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, length).data()), length / sizeof(WChar));
			objectName = Utils::WStringToString(wide);
		}
	}

	if (!objectName.empty() && objectName.front() == '\\') objectName.erase(0, 1);

	if (rootDirectory != 0) {
		std::string rootPath = ResolveHKeyPath(proc, rootDirectory);
		return objectName.empty() ? rootPath : (rootPath.empty() ? objectName : rootPath + "\\" + objectName);
	}

	// Absolute NT registry path (no RootDirectory handle): map the well-known native hive roots
	// onto the predefined Win32 roots this VirtualRegistry keys everything else under
	static const std::pair<const char*, const char*> kNtHiveRoots[] = {
		{"REGISTRY\\MACHINE", "HKEY_LOCAL_MACHINE"},
		{"REGISTRY\\USER", "HKEY_USERS"},
	};
	std::string upper = objectName;
	std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);
	for (const auto& [ntPrefix, win32Root] : kNtHiveRoots) {
		std::string prefix = ntPrefix;
		if (upper == prefix) return win32Root;
		if (upper.rfind(prefix + "\\", 0) == 0) return std::string(win32Root) + objectName.substr(prefix.size());
	}
	return objectName;
}

/**
 * @brief Resolves an ntdll OBJECT_ATTRIBUTES (RootDirectory + ObjectName UNICODE_STRING) into a Win32-form guest file path, ready for VirtualFileSystem::GetRealPath.
 * @param proc The WindowsProcess instance.
 * @param objectAttributesAddr The guest address of the OBJECT_ATTRIBUTES structure.
 * @return The Win32-form path, empty if objectAttributesAddr is 0 or ObjectName cannot be read.
 */
std::string APIHooks::Common::ResolveObjectAttributesFilePath(WindowsProcess& proc, uint64_t objectAttributesAddr) {
	if (objectAttributesAddr == 0) return "";

	uint64_t rootDirectory = proc.GetEngine()->ReadMemory<uint64_t>(objectAttributesAddr + 8);
	uint64_t objectNameAddr = proc.GetEngine()->ReadMemory<uint64_t>(objectAttributesAddr + 16);

	std::string objectName;
	if (objectNameAddr != 0) {
		uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(objectNameAddr);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(objectNameAddr + 8);
		if (buffer != 0 && length > 0) {
			WString wide(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, length).data()), length / sizeof(WChar));
			objectName = Utils::WStringToString(wide);
		}
	}

	if (rootDirectory != 0) {
		std::string basePath;
		if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(rootDirectory)); h && h->type == Handle::Type::File) {
			basePath = reinterpret_cast<VFSFile*>(h->payload)->virtualPath;
		}
		if (!objectName.empty() && objectName.front() == '\\') objectName.erase(0, 1);
		return objectName.empty() ? basePath : (basePath.empty() ? objectName : basePath + "\\" + objectName);
	}

	// Absolute NT path: strip the device-map prefix down to the plain Win32 form
	static const char* kNtPrefixes[] = { "\\??\\", "\\DosDevices\\", "\\Device\\" };
	for (const char* prefix : kNtPrefixes) {
		size_t len = strlen(prefix);
		if (objectName.compare(0, len, prefix) == 0) { objectName.erase(0, len); break; }
	}

	return objectName;
}

/**
 * @brief Returns registry key counts and maximum lengths to the guest.
 * @param proc The guest process.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::RegQueryInfoKeyImpl(WindowsProcess& proc, const std::string& funcName) {
	uint64_t hKey = proc.GetFunctionArgument(0);
	// arg 1: lpClass, arg 2: lpcchClass, arg 3: Reserved, arg 6: lpcbMaxClassLen, arg 10: lpcbSecurityDescriptor,
	// arg 11: lpftLastWriteTime — unused in this in-memory model
	uint64_t lpcSubKeys = proc.GetFunctionArgument(4);
	uint64_t lpcbMaxSubKeyLen = proc.GetFunctionArgument(5);
	uint64_t lpcValues = proc.GetFunctionArgument(7);
	uint64_t lpcbMaxValueNameLen = proc.GetFunctionArgument(8);
	uint64_t lpcbMaxValueLen = proc.GetFunctionArgument(9);

	std::string keyPath = ResolveHKeyPath(proc, hKey);
	if (keyPath.empty()) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X}) -> ERROR_INVALID_HANDLE", funcName, hKey), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_INVALID_HANDLE));
		return;
	}

	VirtualRegistry& registry = proc.windowsSystem->systemInfo.registry;
	std::vector<std::string> subKeys = registry.GetSubKeyNames(keyPath);
	std::vector<std::string> values = registry.GetValueNames(keyPath);

	uint32_t maxSubKeyLen = 0;
	for (const std::string& name : subKeys) maxSubKeyLen = std::max(maxSubKeyLen, static_cast<uint32_t>(name.size()));

	uint32_t maxValueNameLen = 0, maxValueLen = 0;
	for (const std::string& name : values) {
		maxValueNameLen = std::max(maxValueNameLen, static_cast<uint32_t>(name.size()));
		uint32_t type;
		std::vector<uint8_t> data;
		if (registry.QueryValue(keyPath, name, type, data)) maxValueLen = std::max(maxValueLen, static_cast<uint32_t>(data.size()));
	}

	if (lpcSubKeys != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpcSubKeys, static_cast<uint32_t>(subKeys.size()));
	if (lpcbMaxSubKeyLen != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpcbMaxSubKeyLen, maxSubKeyLen);
	if (lpcValues != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpcValues, static_cast<uint32_t>(values.size()));
	if (lpcbMaxValueNameLen != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpcbMaxValueNameLen, maxValueNameLen);
	if (lpcbMaxValueLen != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpcbMaxValueLen, maxValueLen);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hKey: 0x{:X} (\"{}\")) -> SubKeys: {}, Values: {} (ERROR_SUCCESS)", funcName, hKey, keyPath, subKeys.size(), values.size()), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Resolves a process handle and identifies the current process.
 * @param proc The guest process.
 * @param hProcessValue The process handle.
 * @return The target process and whether it is the current process.
 */
APIHooks::Common::ProcessTarget APIHooks::Common::ResolveProcessHandle(WindowsProcess& proc, uint64_t hProcessValue) {
	// GetCurrentProcess() pseudo-handle. In practice this hook is rarely hit for it: the
	// real kernel32/kernelbase export just returns -1 without ever trapping into a hook
	if (hProcessValue == static_cast<uint64_t>(-1) || hProcessValue == 0xFFFFFFFFu)
		return { &proc, true };

	if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hProcessValue)); h && h->type == Handle::Type::Process) {
		WindowsProcess* target = reinterpret_cast<WindowsProcess*>(h->payload);
		return { target, target == &proc };
	}

	return { nullptr, false };
}

/**
 * @brief Tests whether Windows page protection grants execute access.
 * @param protect The PAGE_* protection flags to test.
 * @return True if the protection grants execute access.
 */
bool APIHooks::Common::IsExecutableProtect(uint32_t protect) {
	return (protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

/**
 * @brief Reserves or commits guest virtual memory.
 * @param proc The guest process.
 * @param lpAddress The requested guest address.
 * @param dwSize The region size in bytes.
 * @param flAllocationType The allocation flags.
 * @param flProtect The requested page protection.
 * @return The allocated address, or zero on failure.
 */
uint64_t APIHooks::Common::VirtualAllocImpl(WindowsProcess& proc, uint64_t lpAddress, uint64_t dwSize, uint32_t flAllocationType, uint32_t flProtect) {
	if (dwSize == 0) return 0;

	const bool isReserveOnly = (flAllocationType & MEM_RESERVE) != 0 && (flAllocationType & MEM_COMMIT) == 0;

	if (!isReserveOnly && dwSize > kMaxGuestAllocationBytes) return 0;

	uint64_t alignedBase = lpAddress != 0 ? Utils::AlignDown(lpAddress, 0x1000) : 0;
	uint64_t size = lpAddress != 0
		? Utils::AlignUp((lpAddress - alignedBase) + dwSize, 0x1000)
		: Utils::AlignUp(dwSize, 0x1000);

	const uint64_t memLimit = proc.windowsSystem ? proc.windowsSystem->systemInfo.maxGuestMemoryBytes : 0;
	if (memLimit > 0 && size > memLimit) return 0;

	uint32_t unicornProtect = WindowsProcess::TranslateWindowsMemoryProtect(flProtect);
	uint64_t addr = 0;

	if (lpAddress != 0) {
		addr = proc.processInfo.userAllocator->AllocateAt(alignedBase, size);

		if (addr == 0 && (flAllocationType & MEM_COMMIT) != 0 && proc.processInfo.userAllocator->IsInRange(alignedBase)) {
			try {
				proc.GetEngine()->AllocateMemory(alignedBase, size, unicornProtect);
				proc.GetEngine()->ProtectMemory(alignedBase, size, unicornProtect);

				return alignedBase;
			}
			catch (const std::exception&) {
				return 0;
			}
		}

		if (addr == 0 && isReserveOnly) return 0;
	}
	if (addr == 0) {
		addr = proc.processInfo.userAllocator->Allocate(size, kAllocationGranularity);
	}
	if (addr == 0) return 0;

	if (isReserveOnly) return addr;

	try {
		proc.GetEngine()->AllocateMemory(addr, size, unicornProtect);
	}
	catch (const std::exception&) {
		// Unicorn or maxGuestMemoryBytes refusing the mapping reads as an out-of-memory
		// failure to the caller instead of propagating out of the hook; release reserved VA range
		proc.processInfo.userAllocator->Free(addr);
		return 0;
	}

	return addr;
}

/**
 * @brief Decommits or releases guest virtual memory.
 * @param proc The guest process.
 * @param lpAddress The requested guest address.
 * @param dwSize The region size in bytes.
 * @param dwFreeType The release or decommit flags.
 * @return True if the operation succeeds.
 */
bool APIHooks::Common::VirtualFreeImpl(WindowsProcess& proc, uint64_t lpAddress, uint64_t dwSize, uint32_t dwFreeType) {
	// MSDN (VirtualFree): dwFreeType must be MEM_DECOMMIT or MEM_RELEASE, and the two cannot be
	// combined - a call passing both, or neither, fails with ERROR_INVALID_PARAMETER
	const bool decommit = (dwFreeType & MEM_DECOMMIT) != 0;
	const bool release = (dwFreeType & MEM_RELEASE) != 0;
	const bool coalescePlaceholders = (dwFreeType & MEM_COALESCE_PLACEHOLDERS) != 0;
	const bool preservePlaceholder = (dwFreeType & MEM_PRESERVE_PLACEHOLDER) != 0;

	if (decommit == release) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		return false;
	}

	// The two placeholder modifiers are only defined alongside MEM_RELEASE, and they are mutually
	// exclusive with each other (one splits a placeholder, the other merges two)
	if ((coalescePlaceholders || preservePlaceholder) && (!release || (coalescePlaceholders && preservePlaceholder))) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		return false;
	}

	// Every remaining bit of dwFreeType is undefined for this API
	if ((dwFreeType & ~(MEM_DECOMMIT | MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS | MEM_PRESERVE_PLACEHOLDER)) != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		return false;
	}

	MemoryAllocator* allocator = proc.processInfo.userAllocator.get();
	if (lpAddress == 0 || !allocator->IsInRange(lpAddress)) {
		proc.lastError = ERROR_INVALID_ADDRESS;
		return false;
	}

	uint64_t regionBase = 0;
	uint64_t regionSize = 0;
	if (!allocator->GetAllocationInfo(lpAddress, regionBase, regionSize)) {
		// MSDN: freeing an address that is not part of a region this process allocated fails with
		// ERROR_INVALID_ADDRESS, not ERROR_INVALID_PARAMETER
		proc.lastError = ERROR_INVALID_ADDRESS;
		return false;
	}

	uint64_t alignedBase = Utils::AlignDown(lpAddress, 0x1000);

	if (decommit) {
		uint64_t decommitBase = alignedBase;
		uint64_t decommitSize = 0;

		if (dwSize == 0) {
			if (lpAddress != regionBase) {
				proc.lastError = ERROR_INVALID_ADDRESS;
				return false;
			}
			decommitBase = regionBase;
			decommitSize = regionSize;
		}
		else {
			decommitSize = Utils::AlignUp((lpAddress - alignedBase) + dwSize, 0x1000);
			if (decommitBase + decommitSize > regionBase + regionSize) {
				proc.lastError = ERROR_INVALID_PARAMETER;
				return false;
			}
		}

		try {
			proc.GetEngine()->FreeMemory(decommitBase, decommitSize);
		}
		catch (const std::exception&) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			return false;
		}

		proc.lastError = ERROR_SUCCESS;
		return true;
	}

	if (preservePlaceholder) {
		if (dwSize == 0) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			return false;
		}

		uint64_t splitSize = Utils::AlignUp((lpAddress - alignedBase) + dwSize, 0x1000);
		if (alignedBase + splitSize > regionBase + regionSize) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			return false;
		}

		if (!allocator->FreeRange(alignedBase, splitSize)) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			return false;
		}

		try {
			proc.GetEngine()->FreeMemory(alignedBase, splitSize);
		}
		catch (const std::exception&) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			return false;
		}

		proc.lastError = ERROR_SUCCESS;
		return true;
	}

	if (coalescePlaceholders) {
		// MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS merges two adjacent placeholders back into one
		// lpAddress must be the base of the first and dwSize must span both of them exactly
		if (dwSize == 0 || lpAddress != regionBase) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			return false;
		}

		uint64_t spanSize = Utils::AlignUp(dwSize, 0x1000);
		uint64_t spanEnd = regionBase + spanSize;

		// Every block in the span has to be an existing reservation, back to back, with no gap and
		// nothing hanging over the end - anything else is not a coalesce of adjacent placeholders
		uint64_t cursor = regionBase;
		while (cursor < spanEnd) {
			uint64_t blockBase = 0, blockSize = 0;
			if (!allocator->GetAllocationInfo(cursor, blockBase, blockSize) || blockBase != cursor || blockBase + blockSize > spanEnd) {
				proc.lastError = ERROR_INVALID_PARAMETER;
				return false;
			}
			cursor = blockBase + blockSize;
		}

		cursor = regionBase;
		while (cursor < spanEnd) {
			uint64_t blockBase = 0, blockSize = 0;
			if (!allocator->GetAllocationInfo(cursor, blockBase, blockSize)) break;
			allocator->Free(blockBase);
			cursor = blockBase + blockSize;
		}

		if (allocator->AllocateAt(regionBase, spanSize) == 0) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			return false;
		}

		proc.lastError = ERROR_SUCCESS;
		return true;
	}

	if (dwSize != 0 || lpAddress != regionBase) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		return false;
	}

	try {
		proc.GetEngine()->FreeMemory(regionBase, regionSize);
	}
	catch (const std::exception&) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		return false;
	}

	if (!allocator->Free(regionBase)) {
		proc.lastError = ERROR_INVALID_ADDRESS;
		return false;
	}

	proc.lastError = ERROR_SUCCESS;
	return true;
}

/**
 * @brief Writes information about a guest memory region.
 * @param proc The guest process.
 * @param lpAddress The requested guest address.
 * @param lpBuffer The guest address receiving region information.
 * @param dwLength The output buffer size in bytes.
 * @return The number of bytes written, or zero if the buffer is invalid.
 */
uint64_t APIHooks::Common::VirtualQueryImpl(WindowsProcess& proc, uint64_t lpAddress, uint64_t lpBuffer, uint64_t dwLength) {
	auto regions = proc.GetEngine()->GetMappedRegions();

	const UnicornEngine::MappedRegionInfo* containing = nullptr;
	uint64_t nextRegionStart = 0; // 0 = "no mapped region follows lpAddress"

	for (const auto& region : regions) {
		if (lpAddress >= region.begin && lpAddress < region.begin + region.size) {
			containing = &region;
			break;
		}
		if (region.begin > lpAddress && (nextRegionStart == 0 || region.begin < nextRegionStart)) {
			nextRegionStart = region.begin;
		}
	}

	uint64_t baseAddress, allocationBase, regionSize;
	uint32_t allocationProtect, state, protect, type;

	if (containing != nullptr) {
		baseAddress = containing->begin;
		allocationBase = containing->begin; // No separate "original VirtualAlloc reservation" tracking - the committed region's own base stands in, same simplification AllocationProtect below makes
		regionSize = containing->size;
		allocationProtect = WindowsProcess::TranslateUnicornMemoryProtect(containing->perms);
		state = MEM_COMMIT;
		protect = allocationProtect;
		type = MEM_PRIVATE; // This engine doesn't distinguish a loaded module's image mapping from a plain VirtualAlloc; MEM_PRIVATE covers the overwhelmingly common caller (heap/JIT/GC probing), not a loader-internal query
	} else {
		baseAddress = lpAddress;
		allocationBase = 0;
		regionSize = nextRegionStart != 0 ? nextRegionStart - lpAddress : (0x7FFFFFFF0000ULL > lpAddress ? 0x7FFFFFFF0000ULL - lpAddress : 0);
		allocationProtect = 0;
		state = MEM_FREE;
		protect = 0; // MSDN: Protect is undefined for MEM_FREE
		type = 0; // MSDN: Type is undefined for MEM_FREE
	}

	uint64_t requiredSize = proc.Is64Mode() ? sizeof(MEMORY_BASIC_INFORMATION64) : sizeof(MEMORY_BASIC_INFORMATION32);
	if (dwLength < requiredSize || lpBuffer == 0) return 0;

	if (proc.Is64Mode()) {
		MEMORY_BASIC_INFORMATION64 mbi{};
		mbi.BaseAddress = baseAddress;
		mbi.AllocationBase = allocationBase;
		mbi.AllocationProtect = allocationProtect;
		mbi.RegionSize = regionSize;
		mbi.State = state;
		mbi.Protect = protect;
		mbi.Type = type;
		proc.GetEngine()->WriteMemory(lpBuffer, mbi);
	} else {
		MEMORY_BASIC_INFORMATION32 mbi{};
		mbi.BaseAddress = static_cast<uint32_t>(baseAddress);
		mbi.AllocationBase = static_cast<uint32_t>(allocationBase);
		mbi.AllocationProtect = allocationProtect;
		mbi.RegionSize = static_cast<uint32_t>(regionSize);
		mbi.State = state;
		mbi.Protect = protect;
		mbi.Type = type;
		proc.GetEngine()->WriteMemory(lpBuffer, mbi);
	}

	return requiredSize;
}

/**
 * @brief RC4 key scheduling + keystream XOR, applied fresh from the raw key each call — matches the overwhelmingly common malware pattern of a single CryptDecrypt(..., Final=TRUE)
 * @param key The raw RC4 key bytes.
 * @param data The buffer to XOR with the RC4 keystream in place.
 * @param len The number of bytes in data to process.
 */
void APIHooks::Common::Rc4Apply(const std::vector<uint8_t>& key, uint8_t* data, size_t len) {
	if (key.empty() || len == 0) return;
	uint8_t s[256];
	for (int i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
	uint8_t j = 0;
	for (int i = 0; i < 256; ++i) {
		j = static_cast<uint8_t>(j + s[i] + key[i % key.size()]);
		uint8_t tmp = s[i]; s[i] = s[j]; s[j] = tmp;
	}
	uint8_t i = 0; j = 0;
	for (size_t n = 0; n < len; ++n) {
		i = static_cast<uint8_t>(i + 1);
		j = static_cast<uint8_t>(j + s[i]);
		uint8_t tmp = s[i]; s[i] = s[j]; s[j] = tmp;
		data[n] ^= s[static_cast<uint8_t>(s[i] + s[j])];
	}
}

/**
 * @brief Finds a watched module overlapping a memory range.
 * @param proc The guest process.
 * @param addr The start of the memory range.
 * @param size The memory range size in bytes.
 * @return The overlapping watched module name, or an empty string.
 */
std::string APIHooks::Common::ResolveTamperedModule(WindowsProcess& proc, uint64_t addr, uint64_t size) {
	static const std::vector<std::string> kWatchedModules = {"amsi", "ntdll"};

	auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;
	for (const auto& name : kWatchedModules) {
		auto baseIt = hookInfo.dllAddr.find(name);
		auto infoIt = hookInfo.dllInfos.find(name);
		if (baseIt == hookInfo.dllAddr.end() || infoIt == hookInfo.dllInfos.end()) continue;

		uint64_t base = baseIt->second;
		uint64_t moduleSize = infoIt->second.sizeOfImage;
		if (base == 0 || moduleSize == 0) continue;

		if (addr < base + moduleSize && addr + size > base)
			return name;
	}
	return "";
}

/**
 * @brief Shared WriteProcessMemory/NtWriteVirtualMemory implementation.
 * @param proc The WindowsProcess instance.
 * @param lpBaseAddress The base address to write to.
 * @param lpBuffer The source buffer address to read from.
 * @param size The number of bytes to write.
 * @return The number of bytes actually read from the source buffer (and written).
 */
uint64_t APIHooks::Common::WriteProcessMemoryImpl(WindowsProcess& proc, uint64_t lpBaseAddress, uint64_t lpBuffer, uint64_t size) {
	if (size == 0 || lpBaseAddress == 0 || lpBuffer == 0) return 0;

	if (size > kMaxGuestBufferBytes) return 0;

	try {
		std::vector<uint8_t> bytes = proc.GetEngine()->ReadMemory(lpBuffer, size);
		proc.GetEngine()->WriteMemory(lpBaseAddress, bytes);
		return bytes.size();
	}
	catch (const std::exception&) {
		return 0;
	}
}

/**
 * @brief Creates a guest thread or a placeholder remote thread handle.
 * @param proc The guest process.
 * @param target The resolved target process.
 * @param lpStartAddress The guest thread entry address.
 * @param lpParameter The guest thread argument.
 * @return The thread handle, ID, and creation status.
 */
APIHooks::Common::RemoteThreadResult APIHooks::Common::CreateRemoteThreadImpl(WindowsProcess& proc, const ProcessTarget& target, uint64_t lpStartAddress, uint64_t lpParameter) {
	if (!target.isSelf) {
		uint32_t hThread = proc.windowsSystem->CreateHandle(Handle::Type::Thread, nullptr);
		return { hThread, 0, false };
	}

	try {
		WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());
		currentThread->SaveContext();

		uint32_t threadId = proc.CreateThread(lpStartAddress, lpParameter);
		WindowsThread* newThread = proc.GetThread(threadId);
		newThread->RestoreContext();

		if (proc.Is64Mode())
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::CX), lpParameter);
		else {
			uint64_t esp = proc.GetEngine()->ReadRegister<uint64_t>(UC_X86_REG_ESP);
			proc.GetEngine()->WriteMemory(esp + 4, static_cast<uint32_t>(lpParameter));
		}

		newThread->SaveContext();
		currentThread->RestoreContext();

		uint32_t hThread = proc.windowsSystem->CreateHandle(Handle::Type::Thread, newThread);
		return { hThread, threadId, true };
	} catch (...) {
		return { 0, 0, false };
	}
}

/**
 * @brief Shared core for RtlVirtualUnwind/RtlVirtualUnwind2: unwinds one frame's CONTEXT64 in place and resolves its language handler, writing the unwound context back to pContextRecord.
 * @param proc The WindowsProcess instance.
 * @param imageBase The base address of the module the function entry belongs to.
 * @param pFunctionEntry The guest pointer to the RUNTIME_FUNCTION entry.
 * @param pContextRecord The guest pointer to the CONTEXT64 to unwind in place.
 * @param handlerData Out parameter receiving the resolved language handler's data pointer.
 * @param establisherFrame Out parameter receiving the resolved establisher frame address.
 * @return The language handler address (0 if none).
 */
uint64_t APIHooks::Common::VirtualUnwindCore(WindowsProcess& proc, uint64_t imageBase, uint64_t pFunctionEntry,
                            uint64_t pContextRecord, uint64_t& handlerData, uint64_t& establisherFrame) {
	RUNTIME_FUNCTION func = proc.GetEngine()->ReadMemory<RUNTIME_FUNCTION>(pFunctionEntry);
	uint32_t unwindInfoRva = func.UnwindInfoAddress;

	CONTEXT64 ctx = proc.GetEngine()->ReadMemory<CONTEXT64>(pContextRecord);
	UNWIND_INFO info = ExceptionDispatcher::ReadUnwindInfo(proc, imageBase, unwindInfoRva);

	establisherFrame = proc.GetEstablisherFrame(info, imageBase + unwindInfoRva, ctx);

	uint64_t handlerFunc = 0;
	handlerData = 0;
	ExceptionDispatcher::ResolveLanguageHandler(proc, imageBase, unwindInfoRva, handlerFunc, handlerData);

	ExceptionDispatcher(proc).VirtualUnwind(imageBase, info, imageBase + unwindInfoRva, ctx);
	proc.GetEngine()->WriteMemory(pContextRecord, ctx);

	return handlerFunc;
}

/**
 * @brief Formats a printf-style string, pulling each argument's raw bits via a caller-supplied source instead of assuming they live in a contiguous va_list buffer.
 * @param proc The WindowsProcess instance.
 * @param fmt The printf-style format string.
 * @param nextArg Called once per specifier with the number of bytes needed (4 or 8); returns the next argument's raw value.
 * @return The formatted string.
 */
std::string APIHooks::Common::FormatStdioStringFrom(WindowsProcess& proc, const std::string& fmt, const std::function<uint64_t(size_t bytesToPull)>& nextArg) {
	std::string finalResult;
	size_t nativePtrSize = proc.Is64Mode() ? 8 : 4;

	for (size_t i = 0; i < fmt.length(); ++i) {
		if (fmt[i] == '%' && i + 1 < fmt.length() && fmt[i + 1] != '%') {
			size_t start = i++;
			int lengthModifier = 0;
			size_t fieldChars = 0;

			while (i < fmt.length() && (isdigit(fmt[i]) || fmt[i] == '.' || fmt[i] == '-' || fmt[i] == '+')) {
				if (isdigit(static_cast<unsigned char>(fmt[i]))) {
					size_t run = 0;
					while (i < fmt.length() && isdigit(static_cast<unsigned char>(fmt[i])) && run < kMaxFormatFieldChars) {
						run = run * 10 + static_cast<size_t>(fmt[i] - '0');
						i++;
					}

					// Skip any remaining digits of an absurdly long run without accumulating them
					while (i < fmt.length() && isdigit(static_cast<unsigned char>(fmt[i]))) i++;

					if (run > fieldChars) fieldChars = run;
				}
				else {
					i++;
				}
			}

			if (i < fmt.length()) {
				if (fmt[i] == 'l') {
					lengthModifier = 1;
					i++;
					if (i < fmt.length() && fmt[i] == 'l') {
						lengthModifier = 2;
						i++;
					}
				} else if (fmt[i] == 'z' || fmt[i] == 'I') {
					lengthModifier = 1;
					i++;
					if (i + 1 < fmt.length() && fmt[i] == '6' && fmt[i + 1] == '4') {
						lengthModifier = 2;
						i += 2;
					}
				}
			}

			size_t bytesToPull = nativePtrSize;
			if (!proc.Is64Mode() && lengthModifier == 2)
				bytesToPull = 8;

			uint64_t value = nextArg(bytesToPull);

			char specifier = fmt[i];
			std::string subFmt = fmt.substr(start, i - start + 1);

			if (specifier == 's') {
				std::string s = proc.ReadNullTerminatedString(value);
				finalResult += s;
			} else if (fieldChars > kMaxFormatFieldChars) {
				finalResult += subFmt;
			} else {
				std::vector<char> temp(fieldChars + 512, '\0');

				if (lengthModifier == 2 || (proc.Is64Mode() && lengthModifier == 1))
					sprintf_s(temp.data(), temp.size(), subFmt.c_str(), static_cast<uint64_t>(value));
				else
					sprintf_s(temp.data(), temp.size(), subFmt.c_str(), static_cast<uint32_t>(value));

				finalResult += temp.data();
			}
		} else if (fmt[i] == '%' && i + 1 < fmt.length() && fmt[i + 1] == '%') {
			finalResult += '%';
			i++;
		} else {
			finalResult += fmt[i];
		}
	}
	return finalResult;
}

/**
 * @brief Formats a printf-style string by pulling arguments from an emulated va_list buffer the guest itself built (CRT's __stdio_common_vsprintf/vfprintf).
 * @param proc The WindowsProcess instance.
 * @param fmt The printf-style format string.
 * @param vaListPtr The address of the va_list argument buffer.
 * @return The formatted string.
 */
std::string APIHooks::Common::FormatStdioString(WindowsProcess& proc, const std::string& fmt, uint64_t vaListPtr) {
	size_t currentVaOffset = 0;
	return APIHooks::Common::FormatStdioStringFrom(proc, fmt, [&](size_t bytesToPull) -> uint64_t {
		uint64_t value = bytesToPull == 4
			? static_cast<uint64_t>(proc.GetEngine()->ReadMemory<uint32_t>(vaListPtr + currentVaOffset))
			: proc.GetEngine()->ReadMemory<uint64_t>(vaListPtr + currentVaOffset);
		currentVaOffset += bytesToPull;
		return value;
	});
}

/**
 * @brief Creates a device handle for a disk and base offset.
 * @param proc The process handling the guest operation.
 * @param diskIndex The index of the disk.
 * @param baseOffset The disk offset at which the device begins.
 * @return The new device handle.
 */
uint32_t APIHooks::Common::OpenDeviceImpl(WindowsProcess& proc, size_t diskIndex, uint64_t baseOffset) {
	auto* state = new DeviceState();
	state->diskIndex = diskIndex;
	state->baseOffset = baseOffset;
	return proc.windowsSystem->CreateHandle(Handle::Type::Device, state);
}

/**
 * @brief Resolves a guest device path to a disk and offset.
 * @param proc The process handling the guest operation.
 * @param guestPath The guest device path.
 * @param diskIndex The index of the disk.
 * @param baseOffset The disk offset at which the device begins.
 * @return True if the path identifies a configured disk.
 */
bool APIHooks::Common::ResolveDevicePath(WindowsProcess& proc, const std::string& guestPath, size_t& diskIndex, uint64_t& baseOffset) {
	constexpr std::string_view kDotPrefix = "\\\\.\\";
	constexpr std::string_view kExtPrefix = "\\\\?\\";

	std::string path = guestPath;
	if (path.size() >= kDotPrefix.size() && path.compare(0, kDotPrefix.size(), kDotPrefix) == 0)
		path.erase(0, kDotPrefix.size());
	else if (path.size() >= kExtPrefix.size() && path.compare(0, kExtPrefix.size(), kExtPrefix) == 0)
		path.erase(0, kExtPrefix.size());
	else
		return false; // No device prefix at all - an ordinary VFS path, not our concern

	std::string lower = path;
	std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

	auto& disks = proc.windowsSystem->systemInfo.disks;

	constexpr std::string_view kPhysicalDrivePrefix = "physicaldrive";
	if (lower.size() > kPhysicalDrivePrefix.size() && lower.compare(0, kPhysicalDrivePrefix.size(), kPhysicalDrivePrefix) == 0) {
		std::string numPart = lower.substr(kPhysicalDrivePrefix.size());
		if (numPart.empty() || !std::all_of(numPart.begin(), numPart.end(), [](unsigned char c) { return std::isdigit(c) != 0; }))
			return false;

		uint32_t n = static_cast<uint32_t>(std::stoul(numPart));
		for (size_t i = 0; i < disks.size(); ++i) {
			if (disks[i].deviceIndex == n) { diskIndex = i; baseOffset = 0; return true; }
		}
		return false;
	}

	// \\.\<Letter>: - the volume device for whichever disk claims that mount point
	if (lower.size() == 2 && lower[1] == ':') {
		std::string mount = std::string(1, static_cast<char>(std::toupper(static_cast<unsigned char>(lower[0])))) + ":\\";
		for (size_t i = 0; i < disks.size(); ++i) {
			if (disks[i].mountPoint == mount) { diskIndex = i; baseOffset = disks[i].partitionOffsetBytes; return true; }
		}
	}

	return false;
}

/**
 * @namespace
 * @brief Contains local helpers for disk, file, or environment operations.
 */
namespace {

	/**
	 * @brief Deterministic per-byte filler for a disk offset nothing has written to yet - a splitmix64 finalizer over (diskIndex, offset), so the same cold offset always reads the same byte (a sample re-reading or checksumming a never-written region sees consistent bytes) without storing anything.
	 * @param diskIndex The index of the disk being read.
	 * @param offset The byte offset within the disk.
	 * @return The deterministic filler byte for this (diskIndex, offset).
	 */
	uint8_t DiskFillerByte(size_t diskIndex, uint64_t offset) {
		uint64_t x = offset ^ (static_cast<uint64_t>(diskIndex) * 0x9E3779B97F4A7C15ULL);
		x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;
		x ^= x >> 27; x *= 0x94D049BB133111EBULL;
		x ^= x >> 31;
		return static_cast<uint8_t>(x);
	}
}

/**
 * @brief Synthesizes disk bytes with partition and boot records.
 * @param disk The disk configuration.
 * @param diskIndex The index of the disk.
 * @param offset The byte offset on the disk.
 * @param length The number of bytes to read.
 * @return The synthesized bytes.
 */
std::vector<uint8_t> APIHooks::Common::SynthesizeDiskBytes(const DiskInfo& disk, size_t diskIndex, uint64_t offset, uint64_t length) {
	std::vector<uint8_t> result(length);
	for (uint64_t i = 0; i < length; ++i)
		result[i] = DiskFillerByte(diskIndex, offset + i);

	// Overlays a fixed-size synthesized region (a sector-sized struct starting at regionStart) onto
	// whatever slice of it [offset, offset+length) actually intersects
	auto overlay = [&](uint64_t regionStart, const std::vector<uint8_t>& bytes) {
		uint64_t regionEnd = regionStart + bytes.size();
		uint64_t rangeStart = (std::max)(regionStart, offset);
		uint64_t rangeEnd = (std::min)(regionEnd, offset + length);
		if (rangeStart >= rangeEnd) return;
		std::copy(bytes.begin() + (rangeStart - regionStart), bytes.begin() + (rangeEnd - regionStart), result.begin() + (rangeStart - offset));
	};

	// MBR at sector 0: one partition table entry (offset 0x1BE, 16 bytes: status/CHS ignored,
	// type at +4, starting LBA at +8, size in sectors at +12) plus the 0x55AA signature at 510-511
	if (offset < 512) {
		std::vector<uint8_t> mbr(512, 0);
		mbr[0x1BE + 4] = disk.partitionType;
		uint32_t startLba = static_cast<uint32_t>(disk.partitionOffsetBytes / disk.bytesPerSector);
		uint64_t partitionSizeBytes = disk.sizeBytes > disk.partitionOffsetBytes ? disk.sizeBytes - disk.partitionOffsetBytes : 0;
		uint32_t sizeLba = static_cast<uint32_t>(partitionSizeBytes / disk.bytesPerSector);
		std::memcpy(&mbr[0x1BE + 8], &startLba, sizeof(startLba));
		std::memcpy(&mbr[0x1BE + 12], &sizeLba, sizeof(sizeLba));
		mbr[510] = 0x55;
		mbr[511] = 0xAA;
		overlay(0, mbr);
	}

	// NTFS VBR at the partition start: OEM ID + the two BPB fields a validity check actually looks
	// at (bytes/sector, sectors/cluster) + the 0xAA55 boot signature
	if (offset < disk.partitionOffsetBytes + 512 && offset + length > disk.partitionOffsetBytes) {
		std::vector<uint8_t> vbr(512, 0);
		const char oemId[8] = { 'N', 'T', 'F', 'S', ' ', ' ', ' ', ' ' };
		std::memcpy(&vbr[3], oemId, sizeof(oemId));
		uint16_t bytesPerSector = static_cast<uint16_t>(disk.bytesPerSector);
		std::memcpy(&vbr[11], &bytesPerSector, sizeof(bytesPerSector));
		vbr[13] = 8; // Sectors per cluster
		vbr[510] = 0x55;
		vbr[511] = 0xAA;
		overlay(disk.partitionOffsetBytes, vbr);
	}

	return result;
}

/**
 * @brief Reads synthesized disk bytes overlaid with guest writes.
 * @param proc The process handling the guest operation.
 * @param diskIndex The index of the disk.
 * @param offset The byte offset on the disk.
 * @param length The number of bytes to read.
 * @return The requested disk bytes.
 */
std::vector<uint8_t> APIHooks::Common::ReadDiskBytes(WindowsProcess& proc, size_t diskIndex, uint64_t offset, uint64_t length) {
	auto& disks = proc.windowsSystem->systemInfo.disks;
	if (diskIndex >= disks.size()) return std::vector<uint8_t>(length, 0);

	std::vector<uint8_t> result = SynthesizeDiskBytes(disks[diskIndex], diskIndex, offset, length);

	auto it = proc.windowsSystem->diskContents.find(diskIndex);
	if (it != proc.windowsSystem->diskContents.end()) {
		for (const auto& [chunkStart, bytes] : it->second.guestWrittenChunks) {
			uint64_t chunkEnd = chunkStart + bytes.size();
			uint64_t rangeStart = (std::max)(chunkStart, offset);
			uint64_t rangeEnd = (std::min)(chunkEnd, offset + length);
			if (rangeStart >= rangeEnd) continue;
			std::copy(bytes.begin() + (rangeStart - chunkStart), bytes.begin() + (rangeEnd - chunkStart), result.begin() + (rangeStart - offset));
		}
	}

	return result;
}

/**
 * @brief Reads and validates guest extended memory parameters.
 * @param proc The process handling the guest operation.
 * @param extendedParameters The guest address of the parameter array.
 * @param parameterCount The number of extended parameters.
 * @param lowestStartingAddress Receives the lowest allowed address.
 * @param highestEndingAddress Receives the highest allowed address.
 * @param alignment The requested alignment.
 * @param description Receives a description of the parameters.
 * @return True if the parameters are readable and understood.
 */
bool APIHooks::Common::ReadExtendedMemoryParameters(WindowsProcess& proc, uint64_t extendedParameters, uint32_t parameterCount, uint64_t& lowestStartingAddress, uint64_t& highestEndingAddress, uint64_t& alignment, std::string& description) {
	lowestStartingAddress = 0;
	highestEndingAddress = 0;
	alignment = 0;
	description.clear();

	if (extendedParameters == 0 || parameterCount == 0) return true;

	bool understood = true;

	for (uint32_t i = 0; i < parameterCount; ++i) {
		MEM_EXTENDED_PARAMETER_ parameter{};
		try {
			parameter = proc.GetEngine()->ReadMemory<MEM_EXTENDED_PARAMETER_>(extendedParameters + static_cast<uint64_t>(i) * sizeof(MEM_EXTENDED_PARAMETER_));
		}
		catch (const std::exception&) {
			// The array itself is not readable, which is exactly what Windows reports as an invalid
			// parameter rather than an out-of-memory condition
			if (!description.empty()) description += ", ";
			description += std::format("Type ?: unreadable at 0x{:X}", extendedParameters + static_cast<uint64_t>(i) * sizeof(MEM_EXTENDED_PARAMETER_));
			return false;
		}

		uint32_t type = static_cast<uint32_t>(parameter.TypeAndReserved & 0xFF);
		if (!description.empty()) description += ", ";

		if (type == 1) {
			if (parameter.Value == 0) {
				description += "AddressRequirements(NULL)";
				understood = false;
				continue;
			}

			try {
				if (proc.Is64Mode()) {
					MEM_ADDRESS_REQUIREMENTS64 requirements = proc.GetEngine()->ReadMemory<MEM_ADDRESS_REQUIREMENTS64>(parameter.Value);
					lowestStartingAddress = requirements.LowestStartingAddress;
					highestEndingAddress = requirements.HighestEndingAddress;
					alignment = requirements.Alignment;
				}
				else {
					MEM_ADDRESS_REQUIREMENTS32 requirements = proc.GetEngine()->ReadMemory<MEM_ADDRESS_REQUIREMENTS32>(parameter.Value);
					lowestStartingAddress = requirements.LowestStartingAddress;
					highestEndingAddress = requirements.HighestEndingAddress;
					alignment = requirements.Alignment;
				}
			}
			catch (const std::exception&) {
				description += std::format("AddressRequirements(unreadable at 0x{:X})", parameter.Value);
				return false;
			}

			description += std::format("AddressRequirements(LowestStartingAddress: 0x{:X}, HighestEndingAddress: 0x{:X}, Alignment: 0x{:X})", lowestStartingAddress, highestEndingAddress, alignment);

			// MSDN: Alignment must be a power of two, and the window must be self-consistent
			// Anything else is a caller error, not something to quietly round away
			if (alignment != 0 && (alignment & (alignment - 1)) != 0) understood = false;
			if (highestEndingAddress != 0 && lowestStartingAddress > highestEndingAddress) understood = false;
			continue;
		}

		description += std::format("Type {}: 0x{:X}", type, parameter.Value);

		if (type != 0 && type != 2 && type != 5) understood = false;
	}

	return understood;
}

/**
 * @brief Stores a guest disk write, merging overlapping chunks.
 * @param proc The process handling the guest operation.
 * @param diskIndex The index of the disk.
 * @param offset The byte offset on the disk.
 * @param data The bytes to write.
 */
void APIHooks::Common::WriteDiskBytes(WindowsProcess& proc, size_t diskIndex, uint64_t offset, const std::vector<uint8_t>& data) {
	if (data.empty()) return;
	if (offset > kMaxVfsFileBytes || data.size() > kMaxVfsFileBytes - offset) return;

	auto& content = proc.windowsSystem->diskContents[diskIndex];
	uint64_t newStart = offset, newEnd = offset + data.size();

	std::vector<std::pair<uint64_t, std::vector<uint8_t>>> overlapping;
	for (auto it = content.guestWrittenChunks.begin(); it != content.guestWrittenChunks.end();) {
		uint64_t chunkStart = it->first, chunkEnd = it->first + it->second.size();
		if (chunkEnd < newStart || chunkStart > newEnd) { ++it; continue; }
		newStart = (std::min)(newStart, chunkStart);
		newEnd = (std::max)(newEnd, chunkEnd);
		overlapping.emplace_back(it->first, std::move(it->second));
		it = content.guestWrittenChunks.erase(it);
	}

	std::vector<uint8_t> merged(newEnd - newStart);
	for (auto& [start, bytes] : overlapping)
		std::copy(bytes.begin(), bytes.end(), merged.begin() + (start - newStart));
	std::copy(data.begin(), data.end(), merged.begin() + (offset - newStart)); // The new write always wins in the overlap

	content.guestWrittenChunks[newStart] = std::move(merged);
	content.wasWritten = true;
}

/**
 * @brief Opens a virtual file according to its creation disposition.
 * @param proc The process handling the guest operation.
 * @param vsfFile The virtual file to open.
 * @param dwCreationDisposition The requested creation disposition.
 * @param dwFlagsAndAttributes The requested file flags and attributes.
 * @return The file handle, or the invalid handle value on failure.
 */
uint64_t APIHooks::Common::OpenFileImpl(WindowsProcess& proc, VFSFile& vsfFile, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	uint64_t invalidHandle = proc.processInfo.is64 ? 0xFFFFFFFFFFFFFFFFull : 0xFFFFFFFFull;
	if (vfs.IsBlockedPath(vsfFile.realPath)) {
		proc.lastError = ERROR_ACCESS_DENIED;
		return invalidHandle;
	}
	bool exists = vfs.FileExists(vsfFile.realPath);
	bool created = false;
	bool truncate = false;

	switch (dwCreationDisposition) {
		case CREATE_NEW:
			// MSDN: fails if the file already exists, with ERROR_FILE_EXISTS
			if (exists) {
				proc.lastError = ERROR_FILE_EXISTS;
				return invalidHandle;
			}
			created = true;
			proc.lastError = ERROR_SUCCESS;
			break;

		case CREATE_ALWAYS:
			// MSDN: always succeeds and truncates, but reports ERROR_ALREADY_EXISTS on success
			// when the file was already there
			created = !exists;
			truncate = true;
			proc.lastError = exists ? ERROR_ALREADY_EXISTS : ERROR_SUCCESS;
			break;

		case OPEN_EXISTING:
			// MSDN: fails if the file does not exist, with ERROR_FILE_NOT_FOUND
			if (!exists) {
				proc.lastError = ERROR_FILE_NOT_FOUND;
				return invalidHandle;
			}
			proc.lastError = ERROR_SUCCESS;
			break;

		case OPEN_ALWAYS:
			// MSDN: succeeds either way, reporting ERROR_ALREADY_EXISTS on success when the file
			// was already there
			created = !exists;
			proc.lastError = exists ? ERROR_ALREADY_EXISTS : ERROR_SUCCESS;
			break;

		case TRUNCATE_EXISTING:
			// MSDN: fails if the file does not exist, with ERROR_FILE_NOT_FOUND
			if (!exists) {
				proc.lastError = ERROR_FILE_NOT_FOUND;
				return invalidHandle;
			}
			truncate = true;
			proc.lastError = ERROR_SUCCESS;
			break;

		default:
			// MSDN: any other value is rejected with ERROR_INVALID_PARAMETER
			proc.lastError = ERROR_INVALID_PARAMETER;
			return invalidHandle;
	}

	MemoryFile& file = vfs.OpenMemoryFile(vsfFile.realPath, truncate);
	vsfFile.currentPosition = file.position;

	if (created) {
		uint32_t attributes = dwFlagsAndAttributes & kSettableFileAttributes & ~static_cast<uint32_t>(FILE_ATTRIBUTE_NORMAL);
		vfs.SetAttributes(vsfFile.realPath, attributes != 0 ? attributes : static_cast<uint32_t>(FILE_ATTRIBUTE_NORMAL));
	}

	std::lock_guard<std::recursive_mutex> lock(proc.windowsSystem->executionMutex);

	VFSFile& entry = proc.windowsSystem->mappedFiles[vsfFile.realPath];
	bool wasWritten = entry.wasWritten;
	entry = vsfFile;
	entry.wasWritten = wasWritten || (truncate && exists);

	return proc.windowsSystem->CreateHandle(Handle::Type::File, &entry);
}

/**
 * @brief Finds the in-memory file associated with a virtual file.
 * @param proc The process handling the guest operation.
 * @param vfsFile The virtual file whose backing storage is sought.
 * @return The backing file, or null if unavailable.
 */
MemoryFile* APIHooks::Common::ResolveMemoryFile(WindowsProcess& proc, const VFSFile* vfsFile) {
	if (vfsFile == nullptr)
		return nullptr;

	return proc.windowsSystem->systemInfo.vfs.GetMemoryFile(vfsFile->realPath);
}

/**
 * @brief Computes the absolute offset a SetFilePointer/SetFilePointerEx move resolves to.
 * @param currentPosition The handle's current offset, used by FILE_CURRENT.
 * @param contentSize The size of the in-memory buffer, used by FILE_END.
 * @param distance The signed distance to move.
 * @param dwMoveMethod FILE_BEGIN, FILE_CURRENT or FILE_END.
 * @return The resulting absolute offset, or -1 if the move method is invalid or the result would be negative (MSDN: both are failures).
 */
int64_t APIHooks::Common::ResolveSeekTarget(uint64_t currentPosition, uint64_t contentSize, int64_t distance, uint32_t dwMoveMethod) {
	int64_t base = 0;

	switch (dwMoveMethod) {
		case FILE_BEGIN:	base = 0; break;
		case FILE_CURRENT:	base = static_cast<int64_t>(currentPosition); break;
		case FILE_END:		base = static_cast<int64_t>(contentSize); break;
		default:			return -1;
	}

	int64_t target = base + distance;
	return target < 0 ? -1 : target;
}

/**
 * @brief Queues standard output or error and reports the byte count.
 * @param proc The process handling the guest operation.
 * @param handle The output handle.
 * @param content The bytes to write.
 * @param funcName The API name supplied by the caller.
 */
void APIHooks::Common::WriteToHandle(WindowsProcess& proc, uint64_t handle, const std::string& content, const std::string& funcName) {
	LogLevel level = LogLevel::CodeHook;
	if (handle == proc.processInfo.config.stdoutHandle) level = LogLevel::Stdout;
	else if (handle == proc.processInfo.config.stderrHandle) level = LogLevel::Stderr;

	if (level == LogLevel::Stdout || level == LogLevel::Stderr) {
		proc.windowsSystem->EnqueueOutputEvent(proc.processPid, proc.currentThreadId, level == LogLevel::Stdout ? 0 : 1, content);
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(content.length()));
}

/**
 * @brief Consumes available standard input or pauses the process.
 * @param proc The process handling the guest operation.
 * @param maxBytes The maximum number of input bytes to consume.
 * @param outBytes Receives the consumed input bytes.
 * @return True if input was consumed; false if the process was paused.
 */
bool APIHooks::Common::TryReadStdin(WindowsProcess& proc, uint32_t maxBytes, std::string& outBytes) {
	std::string& buffer = proc.processInfo.stdinBuffer;
	if (buffer.empty()) {
		uint64_t addr = proc.GetEngine()->ReadRegister<uint64_t>(proc.GetModeRegister(RegId::IP));
		proc.processInfo.waitingForStdin = true;
		proc.processInfo.isContextSwitching = true;
		proc.processInfo.breakpointStopPending = true;
		proc.windowsSystem->isPaused = true;
		proc.DispatchEvent(EVENT_BREAKPOINT_HIT, addr, "Waiting for stdin input");
		proc.GetEngine()->Stop();
		return false;
	}

	proc.processInfo.waitingForStdin = false;
	size_t take = std::min<size_t>(maxBytes, buffer.size());
	outBytes = buffer.substr(0, take);
	buffer.erase(0, take);
	return true;
}

/**
 * @brief Finds a loaded module base by name.
 * @param proc The process handling the guest operation.
 * @param ptr The guest module-name pointer, or zero for the executable.
 * @param moduleNameStr The module name read from guest memory.
 * @return The module base, or zero if not found.
 */
uint64_t APIHooks::Common::GetModuleHandleImpl(WindowsProcess& proc, uint64_t ptr, const std::string& moduleNameStr) {
	if (ptr == 0) return proc.processInfo.peInfo.imageBase;

	std::string moduleName = moduleNameStr;
	std::transform(moduleName.begin(), moduleName.end(), moduleName.begin(), ::tolower);
	moduleName = (moduleName.size() >= 4 && moduleName.substr(moduleName.size() - 4) == ".dll") ? moduleName.substr(0, moduleName.size() - 4) : moduleName;

	auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;
	if (hookInfo.dllAddr.find(moduleName) != hookInfo.dllAddr.end())
		return hookInfo.dllAddr[moduleName];

	return 0;
}

/**
 * @brief Resolves a module by name or address and writes its handle.
 * @param proc The process handling the guest operation.
 * @param dwFlags The operation flags.
 * @param lpModuleName The guest module-name pointer or address.
 * @param phModule The guest address receiving the module handle.
 * @param nameStr The module name read from guest memory.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::GetModuleHandleExImpl(WindowsProcess& proc, uint32_t dwFlags, uint64_t lpModuleName, uint64_t phModule, const std::string& nameStr, const std::string& funcName) {
	if (phModule == 0) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(dwFlags: 0x{:X}, lpModuleName: 0x{:X}, phModule: 0x{:X}) -> Success: 0", funcName, dwFlags, lpModuleName, phModule));
		APIHooks::Common::Fail(proc, ERROR_INVALID_PARAMETER);
		return;
	}

	uint64_t moduleBase = 0;
	if (dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
		uint64_t targetAddr = lpModuleName;
		if (targetAddr >= proc.processInfo.peInfo.imageBase && targetAddr < proc.processInfo.peInfo.imageBase + proc.processInfo.peInfo.sizeOfImage) {
			moduleBase = proc.processInfo.peInfo.imageBase;
		} else {
			auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;
			for (const auto& [name, addr] : hookInfo.dllAddr) {
				if (targetAddr >= addr && targetAddr < addr + 0x100000) {
					moduleBase = addr;
					break;
				}
			}
		}
	} else {
		moduleBase = GetModuleHandleImpl(proc, lpModuleName, nameStr);
	}

	if (moduleBase != 0) {
		if (!(dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT))
			(void)proc.UpdateModuleCount(moduleBase, true);

		proc.GetEngine()->WriteMemory(phModule, moduleBase);
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(dwFlags: 0x{:X}, lpModuleName: 0x{:X}, phModule: 0x{:X}) -> Success: 1 (Module Base: 0x{:X})", funcName, dwFlags, lpModuleName, phModule, moduleBase));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
	} else {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(dwFlags: 0x{:X}, lpModuleName: 0x{:X}, phModule: 0x{:X}) -> Success: 0", funcName, dwFlags, lpModuleName, phModule));
		APIHooks::Common::Fail(proc, ERROR_MOD_NOT_FOUND);
	}
}

/**
 * @brief Finds the path associated with a module base.
 * @param proc The process handling the guest operation.
 * @param hModule The module base.
 * @return The module path, or an empty string if not found.
 */
std::string APIHooks::Common::ResolveModulePathFromBase(WindowsProcess& proc, uint64_t hModule) {
	if (hModule == 0 || hModule == proc.processInfo.peInfo.imageBase)
		return proc.processInfo.cmdlArgs.empty() ? std::string() : proc.processInfo.cmdlArgs[0];

	auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;
	for (const auto& [name, addr] : hookInfo.dllAddr) {
		if (addr != hModule)
			continue;

		auto it = hookInfo.hooks.find(name);
		return it != hookInfo.hooks.end() ? it->second.filePath : "";
	}

	return "";
}

/**
 * @brief Finds the socket state for a handle.
 * @param proc The process handling the guest operation.
 * @param hSocket The socket handle.
 * @return The socket state, or null for an invalid handle.
 */
SocketState* APIHooks::Common::ResolveSocket(WindowsProcess& proc, uint32_t hSocket) {
	Handle* h = proc.windowsSystem->GetHandle(hSocket);
	if (!h || h->type != Handle::Type::Socket) return nullptr;
	return reinterpret_cast<SocketState*>(h->payload);
}

/**
 * @brief Finds a thread from a handle or the current-thread pseudo-handle.
 * @param proc The process handling the guest operation.
 * @param hThread The thread handle or pseudo-handle.
 * @return The thread, or null for an invalid handle.
 */
WindowsThread* APIHooks::Common::ResolveThreadHandle(WindowsProcess& proc, uint64_t hThread) {
	if (static_cast<int32_t>(static_cast<uint32_t>(hThread)) == -2)
		return proc.GetThread(proc.GetCurrentThreadId());

	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hThread));
	if (!h || h->type != Handle::Type::Thread || h->payload == nullptr) return nullptr;

	return reinterpret_cast<WindowsThread*>(h->payload);
}

/**
 * @brief Looks up the low LUID part for a known privilege.
 * @param name The name to look up.
 * @param luidLowPart Receives the privilege LUID low part.
 * @return True if the privilege is known.
 */
bool APIHooks::Common::LookupPrivilegeValueImpl(const std::string& name, uint32_t& luidLowPart) {
	static const std::unordered_map<std::string, uint32_t> knownPrivileges = {
		{"SeCreateTokenPrivilege", 2}, {"SeAssignPrimaryTokenPrivilege", 3}, {"SeLockMemoryPrivilege", 4},
		{"SeIncreaseQuotaPrivilege", 5}, {"SeMachineAccountPrivilege", 6}, {"SeTcbPrivilege", 7},
		{"SeSecurityPrivilege", 8}, {"SeTakeOwnershipPrivilege", 9}, {"SeLoadDriverPrivilege", 10},
		{"SeSystemProfilePrivilege", 11}, {"SeSystemtimePrivilege", 12}, {"SeProfileSingleProcessPrivilege", 13},
		{"SeIncreaseBasePriorityPrivilege", 14}, {"SeCreatePagefilePrivilege", 15}, {"SeCreatePermanentPrivilege", 16},
		{"SeBackupPrivilege", 17}, {"SeRestorePrivilege", 18}, {"SeShutdownPrivilege", 19},
		{"SeDebugPrivilege", 20}, {"SeAuditPrivilege", 21}, {"SeSystemEnvironmentPrivilege", 22},
		{"SeChangeNotifyPrivilege", 23}, {"SeRemoteShutdownPrivilege", 24}, {"SeUndockPrivilege", 25},
		{"SeSyncAgentPrivilege", 26}, {"SeEnableDelegationPrivilege", 27}, {"SeManageVolumePrivilege", 28},
		{"SeImpersonatePrivilege", 29}, {"SeCreateGlobalPrivilege", 30}, {"SeTrustedCredManAccessPrivilege", 31},
		{"SeRelabelPrivilege", 32}, {"SeIncreaseWorkingSetPrivilege", 33}, {"SeTimeZonePrivilege", 34},
		{"SeCreateSymbolicLinkPrivilege", 35}, {"SeDelegateSessionUserImpersonatePrivilege", 36},
	};

	auto it = knownPrivileges.find(name);
	if (it == knownPrivileges.end()) return false;

	luidLowPart = it->second;
	return true;
}

/**
 * @brief Shared CloseHandle/NtClose core.
 * @param proc The WindowsProcess instance.
 * @param hObjectRaw The raw handle value, un-truncated (sections/cryptKeys are keyed by the full 64-bit value).
 * @return True if a live handle, section, or crypt key was found and released.
 */
bool APIHooks::Common::CloseHandleImpl(WindowsProcess& proc, uint64_t hObjectRaw) {
	if (proc.sections.erase(hObjectRaw) || proc.cryptKeys.erase(hObjectRaw))
		return true;

	uint32_t hObject = static_cast<uint32_t>(hObjectRaw);
	Handle* h = proc.windowsSystem->GetHandle(hObject);
	if (h == nullptr) {
		proc.lastError = ERROR_INVALID_HANDLE;
		return false;
	}

	// Capture the file whole, once, at natural completion — not per WriteFile call — so a
	// dropped file with many incremental writes produces one artifact, not N
	bool captureFile = false;
	std::string captureVirtualPath;
	std::vector<uint8_t> captureBytes;
	if (h->type == Handle::Type::File) {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		if (vfsFile && vfsFile->wasWritten) {
			captureFile = true;
			captureVirtualPath = vfsFile->virtualPath;

			if (MemoryFile* file = ResolveMemoryFile(proc, vfsFile))
				captureBytes = file->content;
		}
	}

	std::vector<std::pair<std::string, std::vector<uint8_t>>> deviceCaptures;
	if (h->type == Handle::Type::Device) {
		auto* device = reinterpret_cast<DeviceState*>(h->payload);
		if (auto it = proc.windowsSystem->diskContents.find(device->diskIndex); it != proc.windowsSystem->diskContents.end() && it->second.wasWritten) {
			const DiskInfo& disk = proc.windowsSystem->systemInfo.disks[device->diskIndex];
			for (const auto& [chunkStart, bytes] : it->second.guestWrittenChunks)
				deviceCaptures.emplace_back(std::format("\\\\.\\PhysicalDrive{}@0x{:X}", disk.deviceIndex, chunkStart), bytes);
		}
	}

	// Releases the in-memory record for File handles; there is no host handle to close
	proc.windowsSystem->CloseHandle(hObject);

	if (captureFile)
		proc.DispatchFileArtifact(captureVirtualPath, captureBytes);
	for (const auto& [path, bytes] : deviceCaptures)
		proc.DispatchFileArtifact(path, bytes);

	return true;
}

/**
 * @namespace
 * @brief Contains local helpers for disk, file, or environment operations.
 */
namespace {
	// File-management helpers operate on the virtual filesystem.

	constexpr uint64_t kFindDataAttributesOffset = 0;		///< WIN32_FIND_DATA::dwFileAttributes
	constexpr uint64_t kFindDataCreationTimeOffset = 4;		///< WIN32_FIND_DATA::ftCreationTime
	constexpr uint64_t kFindDataLastAccessTimeOffset = 12;	///< WIN32_FIND_DATA::ftLastAccessTime
	constexpr uint64_t kFindDataLastWriteTimeOffset = 20;	///< WIN32_FIND_DATA::ftLastWriteTime
	constexpr uint64_t kFindDataFileSizeHighOffset = 28;	///< WIN32_FIND_DATA::nFileSizeHigh
	constexpr uint64_t kFindDataFileSizeLowOffset = 32;		///< WIN32_FIND_DATA::nFileSizeLow
	constexpr uint64_t kFindDataFileNameOffset = 44;		///< WIN32_FIND_DATA::cFileName, after the two dwReserved fields
	constexpr size_t kFindDataAlternateNameCount = 14;		///< WIN32_FIND_DATA::cAlternateFileName element count
	constexpr size_t kFindDataMaxPath = static_cast<size_t>(MAX_PATH);	///< WIN32_FIND_DATA::cFileName element count

	constexpr size_t kFindDataSizeA = kFindDataFileNameOffset + kFindDataMaxPath + kFindDataAlternateNameCount;
	constexpr size_t kFindDataSizeW = kFindDataFileNameOffset + kFindDataMaxPath * sizeof(WChar) + kFindDataAlternateNameCount * sizeof(WChar);
	constexpr size_t kFileAttributeDataSize = 36;

	/**
	 * @brief The current host wall clock as a Windows FILETIME tick count.
	 * @return The current time in 100-nanosecond intervals since 1601-01-01 UTC.
	 */
	uint64_t CurrentFileTime() {
		auto nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
		return static_cast<uint64_t>(nanoseconds / 100) + 116444736000000000ULL;
	}
}

/**
 * @brief Returns the invalid handle value for the guest bitness.
 * @param proc The process handling the guest operation.
 * @return The invalid handle value for the guest.
 */
uint64_t APIHooks::Common::InvalidHandleValue(WindowsProcess& proc) {
	return proc.processInfo.is64 ? 0xFFFFFFFFFFFFFFFFull : 0xFFFFFFFFull;
}

/**
 * @namespace
 * @brief Contains local helpers for disk, file, or environment operations.
 */
namespace {

	/**
	 * @brief Matches a file name against a Win32 search pattern without regard to case.
	 * @param pattern The search pattern.
	 * @param name The file name to test.
	 * @return True if the name matches the pattern.
	 */
	bool MatchesWildcard(const std::string& pattern, const std::string& name) {
		// "*.*" is Windows shorthand for "every entry", including names with no dot in them at all —
		// a literal glob match would wrongly exclude extensionless files here
		if (pattern.empty() || pattern == "*" || pattern == "*.*")
			return true;

		auto lower = [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); };

		size_t patternIndex = 0, nameIndex = 0;
		size_t starIndex = std::string::npos, starNameIndex = 0;

		while (nameIndex < name.size()) {
			if (patternIndex < pattern.size() && (pattern[patternIndex] == '?' || lower(pattern[patternIndex]) == lower(name[nameIndex]))) {
				++patternIndex;
				++nameIndex;
			} else if (patternIndex < pattern.size() && pattern[patternIndex] == '*') {
				starIndex = patternIndex++;
				starNameIndex = nameIndex;
			} else if (starIndex != std::string::npos) {
				// Backtrack: let the last '*' swallow one more character
				patternIndex = starIndex + 1;
				nameIndex = ++starNameIndex;
			} else {
				return false;
			}
		}

		while (patternIndex < pattern.size() && pattern[patternIndex] == '*')
			++patternIndex;

		return patternIndex == pattern.size();
	}

	/**
	 * @brief Splits a FindFirstFile search path into the directory it searches and the pattern the entries in it are matched against.
	 * @param searchPath The guest search path.
	 * @param directory Receives the directory part ("C:\Windows\System32").
	 * @param pattern Receives the pattern part ("*.dll"), or "*" when the path names a bare directory.
	 */
	void SplitSearchPath(const std::string& searchPath, std::string& directory, std::string& pattern) {
		size_t separator = searchPath.find_last_of("\\/");

		if (separator == std::string::npos) {
			directory = "";
			pattern = searchPath;
		} else {
			directory = searchPath.substr(0, separator);
			pattern = searchPath.substr(separator + 1);
		}

		// "C:\*.dll" splits to a bare "C:", which the VFS reads as a relative path and would join
		// onto the current directory. Put the root separator back so it resolves to the drive root
		if (directory.size() == 2 && directory[1] == ':')
			directory += '\\';

		if (pattern.empty())
			pattern = "*";
	}

	/**
	 * @brief Marshals one directory entry into a guest WIN32_FIND_DATAA/WIN32_FIND_DATAW at `address`.
	 * @param proc The WindowsProcess instance.
	 * @param address The guest address of the WIN32_FIND_DATA structure.
	 * @param entry The entry to marshal.
	 * @param wide True for the WIN32_FIND_DATAW (UTF-16) form, false for WIN32_FIND_DATAA.
	 */
	void WriteFindData(WindowsProcess& proc, uint64_t address, const VirtualDirectoryEntry& entry, bool wide) {
		if (address == 0)
			return;

		std::vector<uint8_t> buffer(wide ? kFindDataSizeW : kFindDataSizeA, 0);

		auto put32 = [&](uint64_t offset, uint32_t value) { std::memcpy(buffer.data() + offset, &value, sizeof(value)); };
		auto put64 = [&](uint64_t offset, uint64_t value) { std::memcpy(buffer.data() + offset, &value, sizeof(value)); };

		uint64_t fileTime = CurrentFileTime();

		put32(kFindDataAttributesOffset, entry.attributes);
		put64(kFindDataCreationTimeOffset, fileTime);
		put64(kFindDataLastAccessTimeOffset, fileTime);
		put64(kFindDataLastWriteTimeOffset, fileTime);
		put32(kFindDataFileSizeHighOffset, static_cast<uint32_t>(entry.size >> 32));
		put32(kFindDataFileSizeLowOffset, static_cast<uint32_t>(entry.size & 0xFFFFFFFFull));

		std::string name = entry.name.substr(0, kFindDataMaxPath - 1);
		if (wide) {
			WString wideName = Utils::StringToWString(name);
			std::memcpy(buffer.data() + kFindDataFileNameOffset, wideName.data(), wideName.size() * sizeof(WChar));
		} else {
			std::memcpy(buffer.data() + kFindDataFileNameOffset, name.data(), name.size());
		}

		proc.GetEngine()->WriteMemory(address, buffer);
	}
}

/**
 * @brief Copies a virtual file and reports the result to the guest.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param argsText The formatted arguments used for logging.
 * @param existingFileName The source path.
 * @param newFileName The destination path.
 * @param bFailIfExists Whether an existing destination causes failure.
 */
void APIHooks::Common::CopyFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& existingFileName, const std::string& newFileName, bool bFailIfExists) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string sourceReal = vfs.GetRealPath(existingFileName);
	std::string destinationReal = vfs.GetRealPath(newFileName);
	std::string sourceVirtual = vfs.GetVirtualPath(sourceReal);
	std::string destinationVirtual = vfs.GetVirtualPath(destinationReal);

	bool success = false;

	if (existingFileName.empty() || newFileName.empty()) {
		// A null path is rejected outright rather than resolved against the current directory
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else if (!vfs.FileExists(sourceReal)) {
		// MSDN: CopyFile fails with ERROR_FILE_NOT_FOUND if the source does not exist. A
		// directory source is equally invalid — CopyFile copies files only
		proc.lastError = ERROR_FILE_NOT_FOUND;
	} else if (bFailIfExists && (vfs.FileExists(destinationReal) || vfs.DirectoryExists(destinationReal))) {
		// MSDN: with bFailIfExists TRUE and the destination present, the call fails with
		// ERROR_FILE_EXISTS
		proc.lastError = ERROR_FILE_EXISTS;
	} else if (vfs.DirectoryExists(destinationReal) && !vfs.FileExists(destinationReal)) {
		// MSDN: a destination naming an existing directory cannot be overwritten
		proc.lastError = ERROR_ACCESS_DENIED;
	} else if ((vfs.GetAttributes(destinationReal) & FILE_ATTRIBUTE_READONLY) != 0) {
		// MSDN: CopyFile fails with ERROR_ACCESS_DENIED when the destination is read-only
		proc.lastError = ERROR_ACCESS_DENIED;
	} else {
		success = vfs.CopyFileEntry(sourceReal, destinationReal);
		proc.lastError = success ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Success: {}", funcName, argsText, success ? 1 : 0), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\" -> \"{}\"", funcName, sourceVirtual, destinationVirtual), nlohmann::json{
		{"api", funcName}, {"path", sourceVirtual}, {"destination", destinationVirtual},
		{"failIfExists", bFailIfExists}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Creates a virtual directory and reports the result.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param argsText The formatted arguments used for logging.
 * @param pathName The directory path.
 */
void APIHooks::Common::CreateDirectoryImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& pathName) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string realPath = vfs.GetRealPath(pathName);
	std::string virtualPath = vfs.GetVirtualPath(realPath);
	std::string parentReal = std::filesystem::path(realPath).parent_path().string();
	std::string parentVirtual = vfs.GetVirtualPath(parentReal);

	bool parentExists = parentVirtual.size() <= 3 || vfs.DirectoryExists(parentReal);
	bool success = false;

	if (pathName.empty()) {
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else if (vfs.DirectoryExists(realPath) || vfs.FileExists(realPath)) {
		// MSDN: ERROR_ALREADY_EXISTS if the specified directory (or a file by that name) exists
		proc.lastError = ERROR_ALREADY_EXISTS;
	} else if (!parentExists) {
		// MSDN: ERROR_PATH_NOT_FOUND if one or more intermediate directories do not exist
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else {
		success = vfs.CreateDirectoryEntry(realPath);
		proc.lastError = success ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Success: {}", funcName, argsText, success ? 1 : 0), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\"", funcName, virtualPath), nlohmann::json{
		{"api", funcName}, {"path", virtualPath}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Deletes a virtual file and reports the result.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param argsText The formatted arguments used for logging.
 * @param fileName The guest file path.
 */
void APIHooks::Common::DeleteFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string realPath = vfs.GetRealPath(fileName);
	std::string virtualPath = vfs.GetVirtualPath(realPath);
	bool success = false;

	if (fileName.empty()) {
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else if (vfs.DirectoryExists(realPath) && !vfs.FileExists(realPath)) {
		// MSDN: DeleteFile refuses to delete a directory, with ERROR_ACCESS_DENIED
		proc.lastError = ERROR_ACCESS_DENIED;
	} else if (!vfs.FileExists(realPath)) {
		proc.lastError = ERROR_FILE_NOT_FOUND;
	} else if ((vfs.GetAttributes(realPath) & FILE_ATTRIBUTE_READONLY) != 0) {
		// MSDN: DeleteFile fails with ERROR_ACCESS_DENIED on a read-only file. Real ransomware
		// clears the attribute first, so keeping this distinction faithful is worth it
		proc.lastError = ERROR_ACCESS_DENIED;
	} else {
		success = vfs.DeleteFileEntry(realPath);
		proc.lastError = success ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Success: {}", funcName, argsText, success ? 1 : 0), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\"", funcName, virtualPath), nlohmann::json{
		{"api", funcName}, {"path", virtualPath}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Evaluates requested version conditions against guest system data.
 * @param proc The process handling the guest operation.
 * @param versionInfo The requested version fields.
 * @param typeMask The version fields to compare.
 * @param conditionMask The comparison operators for the version fields.
 * @return True if all requested conditions are satisfied.
 */
bool APIHooks::Common::EvaluateVersionConditions(WindowsProcess& proc, const OSVERSIONINFOEXW& versionInfo, uint32_t typeMask, uint64_t conditionMask) {
	KUSER_SHARED_DATA kuser = proc.GetEngine()->ReadMemory<KUSER_SHARED_DATA>(proc.processInfo.config.context.kuserSharedDataAddress);

	auto conditionAt = [&](int index) -> uint8_t { return static_cast<uint8_t>((conditionMask >> (index * 3)) & 0x7); };

	auto satisfies = [](uint64_t actual, uint64_t reference, uint8_t op) -> bool {
		switch (op) {
			case VER_EQUAL: return actual == reference;
			case VER_GREATER: return actual > reference;
			case VER_GREATER_EQUAL: return actual >= reference;
			case VER_LESS: return actual < reference;
			case VER_LESS_EQUAL: return actual <= reference;
			case VER_AND: return (actual & reference) == reference;
			case VER_OR: return (actual & reference) != 0;
			default: return true; // op == 0: this VER_* type was never actually set in ConditionMask
		}
	};

	if (uint8_t op = conditionAt(2); op != 0 && !satisfies(kuser.NtBuildNumber, versionInfo.dwBuildNumber, op)) return false;
	if (uint8_t op = conditionAt(3); op != 0 && !satisfies(VER_PLATFORM_WIN32_NT, versionInfo.dwPlatformId, op)) return false;
	if (uint8_t op = conditionAt(6); op != 0 && !satisfies(kuser.SuiteMask, versionInfo.wSuiteMask, op)) return false;
	if (uint8_t op = conditionAt(7); op != 0 && kuser.ProductTypeIsValid && !satisfies(static_cast<uint64_t>(kuser.NtProductType), versionInfo.wProductType, op)) return false;

	uint32_t hierarchicalTypes = typeMask & (VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR | VER_SERVICEPACKMINOR);

	if (hierarchicalTypes != 0) {
		uint8_t op = 0;
		if (hierarchicalTypes & VER_MAJORVERSION)             op = conditionAt(1);
		else if (hierarchicalTypes & VER_MINORVERSION)        op = conditionAt(0);
		else if (hierarchicalTypes & VER_SERVICEPACKMAJOR)    op = conditionAt(5);
		else                                                  op = conditionAt(4);

		// {type bit, this machine's value, the caller's reference value}, most significant first

		/**
		 * @struct
		 * @brief Holds a version field and its comparison values.
		 */
		const struct {
			uint32_t type; ///< Version field mask.
			uint64_t actual; ///< Guest system value.
			uint64_t reference; ///< Requested value.
		} fields[] = {
			{ VER_MAJORVERSION,      kuser.NtMajorVersion, versionInfo.dwMajorVersion },
			{ VER_MINORVERSION,      kuser.NtMinorVersion, versionInfo.dwMinorVersion },
			{ VER_SERVICEPACKMAJOR,  0,                    versionInfo.wServicePackMajor },
			{ VER_SERVICEPACKMINOR,  0,                    versionInfo.wServicePackMinor },
		};

		if (op != 0) {
			bool decided = false;

			for (const auto& field : fields) {
				if ((hierarchicalTypes & field.type) == 0) continue;
				if (field.actual == field.reference) continue;

				if (op == VER_AND || op == VER_OR) {
					if (!satisfies(field.actual, field.reference, op)) return false;
					continue;
				}

				if (!satisfies(field.actual, field.reference, op)) return false;
				decided = true;
				break;
			}

			// Every tested field compared equal - the operator itself has to admit equality
			if (!decided && (op == VER_GREATER || op == VER_LESS)) return false;
		}
	}

	return true;
}

/**
 * @brief Finds an available address satisfying allocation requirements.
 * @param proc The process handling the guest operation.
 * @param size The requested allocation size.
 * @param lowestStartingAddress The lowest allowed address.
 * @param highestEndingAddress The highest allowed address.
 * @param alignment The requested alignment.
 * @return An available address, or zero if none was found.
 */
uint64_t APIHooks::Common::FindAddressForRequirements(WindowsProcess& proc, uint64_t size, uint64_t lowestStartingAddress, uint64_t highestEndingAddress, uint64_t alignment) {
	if (size == 0) return 0;

	uint64_t alignedSize = Utils::AlignUp(size, 0x1000);

	if (lowestStartingAddress == 0 && highestEndingAddress == 0) {
		uint64_t candidate = proc.processInfo.userAllocator->Allocate(alignedSize, alignment);
		if (candidate == 0) return 0;
		proc.processInfo.userAllocator->Free(candidate);
		return candidate;
	}

	uint64_t candidate = Utils::AlignUp(lowestStartingAddress != 0 ? lowestStartingAddress : alignment, alignment);

	for (uint32_t attempt = 0; attempt < kAddressRequirementProbeLimit; ++attempt) {
		if (candidate == 0 || candidate + alignedSize < candidate) return 0;
		if (highestEndingAddress != 0 && candidate + alignedSize - 1 > highestEndingAddress) return 0;
		if (!proc.processInfo.userAllocator->IsInRange(candidate)) return 0;

		if (proc.processInfo.userAllocator->AllocateAt(candidate, alignedSize) != 0) {
			proc.processInfo.userAllocator->Free(candidate);
			return candidate;
		}

		candidate += alignment;
	}

	return 0;
}

/**
 * @brief Starts a virtual directory search and writes the first match.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param argsText The formatted arguments used for logging.
 * @param fileName The guest file path.
 * @param lpFindFileData The guest address receiving find data.
 * @param wide Whether guest strings and structures use wide characters.
 */
void APIHooks::Common::FindFirstFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName, uint64_t lpFindFileData, bool wide) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string directory, pattern;
	SplitSearchPath(fileName, directory, pattern);

	std::string realDirectory = vfs.GetRealPath(directory);
	std::string virtualDirectory = vfs.GetVirtualPath(realDirectory);

	uint64_t handle = InvalidHandleValue(proc);
	size_t matchCount = 0;

	if (fileName.empty()) {
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else if (!vfs.DirectoryExists(realDirectory)) {
		// MSDN: ERROR_PATH_NOT_FOUND when the directory being searched does not exist
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else {
		FindFileState state;
		state.virtualDirectory = virtualDirectory;

		for (const char* pseudoEntry : {".", ".."}) {
			if (MatchesWildcard(pattern, pseudoEntry)) {
				VirtualDirectoryEntry entry;
				entry.attributes = FILE_ATTRIBUTE_DIRECTORY;
				entry.name = pseudoEntry;
				state.entries.push_back(std::move(entry));
			}
		}

		for (VirtualDirectoryEntry& entry : vfs.ListDirectory(realDirectory)) {
			if (MatchesWildcard(pattern, entry.name))
				state.entries.push_back(std::move(entry));
		}

		if (state.entries.empty()) {
			// MSDN: ERROR_FILE_NOT_FOUND when the search finds nothing
			proc.lastError = ERROR_FILE_NOT_FOUND;
		} else {
			matchCount = state.entries.size();
			WriteFindData(proc, lpFindFileData, state.entries[state.cursor++], wide);

			handle = proc.nextFindHandle;
			proc.nextFindHandle += 4;
			proc.findHandles[handle] = std::move(state);
			proc.lastError = ERROR_SUCCESS;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Handle: 0x{:X} ({} matches)", funcName, argsText, handle, matchCount), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\" ({} matches)", funcName, fileName, matchCount), nlohmann::json{
		{"api", funcName}, {"path", virtualDirectory}, {"pattern", pattern},
		{"matches", matchCount}, {"handle", handle}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Writes the next entry from a virtual directory search.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param argsText The formatted arguments used for logging.
 * @param hFindFile The directory search handle.
 * @param lpFindFileData The guest address receiving find data.
 * @param wide Whether guest strings and structures use wide characters.
 */
void APIHooks::Common::FindNextFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, uint64_t hFindFile, uint64_t lpFindFileData, bool wide) {
	auto it = proc.findHandles.find(hFindFile);
	bool success = false;
	std::string name;

	if (it == proc.findHandles.end()) {
		proc.lastError = ERROR_INVALID_HANDLE;
	} else if (it->second.cursor >= it->second.entries.size()) {
		// MSDN: the documented way an enumeration ends — FALSE with ERROR_NO_MORE_FILES
		proc.lastError = ERROR_NO_MORE_FILES;
	} else {
		const VirtualDirectoryEntry& entry = it->second.entries[it->second.cursor++];
		name = entry.name;
		WriteFindData(proc, lpFindFileData, entry, wide);
		success = true;
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Success: {} (\"{}\")", funcName, argsText, success ? 1 : 0, name), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} 0x{:X} -> \"{}\"", funcName, hFindFile, name), nlohmann::json{
		{"api", funcName}, {"handle", hFindFile}, {"name", name}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @namespace
 * @brief Contains local helpers for disk, file, or environment operations.
 */
namespace {

/**
 * @brief Returns the default environment entries.
 * @param userName The simulated user name that names the profile folder.
 * @return The default name and value pairs.
 */
std::vector<std::pair<std::string, std::string>> DefaultEnvironmentEntries(const std::string& userName) {
    const std::string profile = "C:\\Users\\" + userName;
    return {
        {"SystemRoot", "C:\\Windows"},
        {"windir", "C:\\Windows"},
        {"TEMP", "C:\\Windows\\Temp"},
        {"TMP", "C:\\Windows\\Temp"},
        {"PATH", "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0"},
        {"USERPROFILE", profile},
        {"APPDATA", profile + "\\AppData\\Roaming"},
        {"LOCALAPPDATA", profile + "\\AppData\\Local"},
        {"PROGRAMDATA", "C:\\ProgramData"},
    };
}
}

/**
 * @brief Looks up a configured or default environment variable case-insensitively.
 * @param systemInfo The system configuration supplying overrides and the user name.
 * @param name The name to look up.
 * @return The value if found, otherwise an empty optional.
 */
std::optional<std::string> APIHooks::Common::LookupEnvironmentVariable(const SystemInfo& systemInfo, const std::string& name) {
    auto toUpper = [](const std::string& s) {
        std::string out = s;
        std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return std::toupper(c); });
        return out;
    };
    const std::string upperName = toUpper(name);
    for (const auto& [key, value] : systemInfo.environmentVariables) {
        if (toUpper(key) == upperName) return value;
    }
    for (const auto& [key, value] : DefaultEnvironmentEntries(systemInfo.userName)) {
        if (toUpper(key) == upperName) return value;
    }
    return std::nullopt;
}

/**
 * @brief Reads a guest environment variable into the supplied buffer.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param lpName The guest address of the variable name.
 * @param lpBuffer The guest address of the output buffer.
 * @param nSize The output buffer capacity in characters.
 * @param wide Whether guest strings and structures use wide characters.
 * @return The copied length or required buffer size.
 */
uint32_t APIHooks::Common::GetEnvironmentVariableImpl(WindowsProcess& proc, const std::string& funcName, uint64_t lpName, uint64_t lpBuffer, uint32_t nSize, bool wide) {
    std::string name = wide ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpName)) : proc.ReadNullTerminatedString(lpName);

    auto toUpper = [](const std::string& s) {
        std::string out = s;
        std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return std::toupper(c); });
        return out;
    };

    std::optional<std::string> value;
    const std::string upperName = toUpper(name);
    for (const auto& [k, v] : proc.processInfo.envOverrides) {
        if (toUpper(k) == upperName) {
            value = v;
            break;
        }
    }
    if (!value && proc.windowsSystem)
        value = APIHooks::Common::LookupEnvironmentVariable(proc.windowsSystem->systemInfo, name);
    uint32_t result = 0;
    if (!value) {
        proc.lastError = ERROR_ENVVAR_NOT_FOUND;
    } else {
        // "Characters" means WCHARs for the wide form, bytes for the narrow one — sizes below
        // are computed in the caller's own unit, never converted between the two
        uint32_t neededWithNull = static_cast<uint32_t>(value->size()) + 1;
        if (nSize == 0 || neededWithNull > nSize) {
            // Per MSDN: if lpBuffer is too small, the return value is the required size
            // (including the null terminator) and the buffer's contents are left untouched
            result = neededWithNull;
        } else if (wide) {
            WString wvalue = Utils::StringToWString(*value);
            std::vector<uint8_t> bytes(wvalue.size() * sizeof(WChar) + sizeof(WChar));
            std::memcpy(bytes.data(), wvalue.data(), wvalue.size() * sizeof(WChar));
            std::memset(bytes.data() + wvalue.size() * sizeof(WChar), 0, sizeof(WChar));
            proc.GetEngine()->WriteMemory(lpBuffer, bytes);
            result = static_cast<uint32_t>(value->size());
        } else {
            std::vector<uint8_t> bytes(value->begin(), value->end());
            bytes.push_back(0);
            proc.GetEngine()->WriteMemory(lpBuffer, bytes);
            result = static_cast<uint32_t>(value->size());
        }
    }

    proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpName: \"{}\", lpBuffer: 0x{:X}, nSize: {}) -> Size: {}", funcName, name, lpBuffer, nSize, result), CATEGORY_MODULE);
    return result;
}

/**
 * @brief Writes extended virtual file attributes to guest memory.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param argsText The formatted arguments used for logging.
 * @param fileName The guest file path.
 * @param fInfoLevelId The requested information level.
 * @param lpFileInformation The guest address receiving attribute data.
 */
void APIHooks::Common::GetFileAttributesExImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName, uint32_t fInfoLevelId, uint64_t lpFileInformation) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string realPath = vfs.GetRealPath(fileName);
	std::string virtualPath = vfs.GetVirtualPath(realPath);
	uint32_t attributes = fileName.empty() ? INVALID_FILE_ATTRIBUTES : vfs.GetAttributes(realPath);
	bool success = false;

	if (fileName.empty()) {
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else if (fInfoLevelId != GetFileExInfoStandard || lpFileInformation == 0) {
		// MSDN: GetFileExInfoStandard is the only defined level; any other value, and a null
		// output buffer, is ERROR_INVALID_PARAMETER
		proc.lastError = ERROR_INVALID_PARAMETER;
	} else if (attributes == INVALID_FILE_ATTRIBUTES) {
		proc.lastError = ERROR_FILE_NOT_FOUND;
	} else {
		uint64_t size = 0;
		if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
			if (MemoryFile* file = vfs.GetMemoryFile(realPath))
				size = static_cast<uint64_t>(file->content.size());
		}

		// WIN32_FILE_ATTRIBUTE_DATA is WIN32_FIND_DATA's first six fields, in the same order at
		// the same offsets, minus the reserved fields and the two name arrays
		std::vector<uint8_t> buffer(kFileAttributeDataSize, 0);
		uint64_t fileTime = CurrentFileTime();
		uint32_t sizeHigh = static_cast<uint32_t>(size >> 32);
		uint32_t sizeLow = static_cast<uint32_t>(size & 0xFFFFFFFFull);

		std::memcpy(buffer.data() + kFindDataAttributesOffset, &attributes, sizeof(attributes));
		std::memcpy(buffer.data() + kFindDataCreationTimeOffset, &fileTime, sizeof(fileTime));
		std::memcpy(buffer.data() + kFindDataLastAccessTimeOffset, &fileTime, sizeof(fileTime));
		std::memcpy(buffer.data() + kFindDataLastWriteTimeOffset, &fileTime, sizeof(fileTime));
		std::memcpy(buffer.data() + kFindDataFileSizeHighOffset, &sizeHigh, sizeof(sizeHigh));
		std::memcpy(buffer.data() + kFindDataFileSizeLowOffset, &sizeLow, sizeof(sizeLow));

		proc.GetEngine()->WriteMemory(lpFileInformation, buffer);
		success = true;
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Success: {}", funcName, argsText, success ? 1 : 0), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\"", funcName, virtualPath), nlohmann::json{
		{"api", funcName}, {"path", virtualPath}, {"attributes", attributes}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Returns virtual file attributes to the guest.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param argsText The formatted arguments used for logging.
 * @param fileName The guest file path.
 */
void APIHooks::Common::GetFileAttributesImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string realPath = vfs.GetRealPath(fileName);
	std::string virtualPath = vfs.GetVirtualPath(realPath);
	uint32_t attributes = fileName.empty() ? INVALID_FILE_ATTRIBUTES : vfs.GetAttributes(realPath);

	if (attributes == INVALID_FILE_ATTRIBUTES) {
		std::string parentReal = std::filesystem::path(realPath).parent_path().string();
		std::string parentVirtual = vfs.GetVirtualPath(parentReal);
		bool parentExists = parentVirtual.size() <= 3 || vfs.DirectoryExists(parentReal);
		proc.lastError = parentExists ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND;
	} else {
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Attributes: 0x{:X}", funcName, argsText, attributes), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\"", funcName, virtualPath), nlohmann::json{
		{"api", funcName}, {"path", virtualPath}, {"attributes", attributes},
		{"success", attributes != INVALID_FILE_ATTRIBUTES}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), attributes);
}

/**
 * @brief Moves a virtual file or directory and reports the result.
 * @param proc The process handling the guest operation.
 * @param funcName The API name used for logging.
 * @param argsText The formatted arguments used for logging.
 * @param existingFileName The source path.
 * @param newFileName The destination path.
 * @param dwFlags The operation flags.
 */
void APIHooks::Common::MoveFileImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& existingFileName, const std::string& newFileName, uint32_t dwFlags) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string sourceReal = vfs.GetRealPath(existingFileName);
	std::string destinationReal = newFileName.empty() ? "" : vfs.GetRealPath(newFileName);
	std::string sourceVirtual = vfs.GetVirtualPath(sourceReal);
	std::string destinationVirtual = destinationReal.empty() ? "" : vfs.GetVirtualPath(destinationReal);

	bool replaceExisting = (dwFlags & MOVEFILE_REPLACE_EXISTING) != 0;
	bool delayUntilReboot = (dwFlags & MOVEFILE_DELAY_UNTIL_REBOOT) != 0;
	bool sourceExists = vfs.FileExists(sourceReal) || vfs.DirectoryExists(sourceReal);
	bool destinationExists = !destinationReal.empty() && (vfs.FileExists(destinationReal) || vfs.DirectoryExists(destinationReal));
	bool success = false;

	if (existingFileName.empty()) {
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else if (!sourceExists) {
		// MSDN: ERROR_FILE_NOT_FOUND when the source does not exist
		proc.lastError = ERROR_FILE_NOT_FOUND;
	} else if (delayUntilReboot) {
		success = true;
		proc.lastError = ERROR_SUCCESS;
	} else if (destinationReal.empty()) {
		// A null destination is only meaningful together with MOVEFILE_DELAY_UNTIL_REBOOT
		proc.lastError = ERROR_INVALID_PARAMETER;
	} else if (destinationExists && !replaceExisting) {
		// MSDN: plain MoveFile (and MoveFileEx without MOVEFILE_REPLACE_EXISTING) fails when the
		// destination already exists, with ERROR_ALREADY_EXISTS
		proc.lastError = ERROR_ALREADY_EXISTS;
	} else if (destinationExists && vfs.DirectoryExists(destinationReal) && !vfs.FileExists(destinationReal)) {
		// MSDN: MOVEFILE_REPLACE_EXISTING replaces an existing file, never an existing directory
		proc.lastError = ERROR_ACCESS_DENIED;
	} else {
		if (destinationExists)
			vfs.DeleteFileEntry(destinationReal);

		success = vfs.MoveFileEntry(sourceReal, destinationReal);
		proc.lastError = success ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Success: {}{}", funcName, argsText, success ? 1 : 0, delayUntilReboot && success ? " (queued until reboot, not applied)" : ""), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\" -> \"{}\"", funcName, sourceVirtual, destinationVirtual), nlohmann::json{
		{"api", funcName}, {"path", sourceVirtual}, {"destination", destinationVirtual},
		{"flags", dwFlags}, {"delayUntilReboot", delayUntilReboot}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}


/**
 * @brief Enumerates a module from a Toolhelp snapshot.
 * @param proc Process handling the guest call.
 * @param apiName API name used for logging.
 * @param advance Whether to continue enumeration.
 * @param expectedSize Required entry size.
 * @param writeEntry Callback that writes the entry to guest memory.
 */
void APIHooks::Common::Module32EnumImpl(WindowsProcess& proc, const char* apiName, bool advance, uint32_t expectedSize, void (*writeEntry)(WindowsProcess&, uint64_t, const Toolhelp32ModuleEntry&)) {
	uint32_t hSnapshot = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpme = proc.GetFunctionArgument(1);

	Handle* h = proc.windowsSystem->GetHandle(hSnapshot);
	if (!h || h->type != Handle::Type::Toolhelp32Snapshot || !h->payload) {
		proc.lastError = ERROR_INVALID_HANDLE;
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hSnapshot: 0x{:X}, lpme: 0x{:X}) -> Success: 0 (invalid handle)", apiName, hSnapshot, lpme));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	auto* state = reinterpret_cast<Toolhelp32SnapshotState*>(h->payload);

	uint32_t dwSize = lpme != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(lpme) : 0;
	if (lpme == 0 || (!advance && dwSize != expectedSize)) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hSnapshot: 0x{:X}, lpme: 0x{:X} (dwSize: {})) -> Success: 0 (dwSize must be {})", apiName, hSnapshot, lpme, dwSize, expectedSize));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	if (!advance)
		state->moduleCursor = 0;

	if (state->moduleCursor >= state->moduleEntries.size()) {
		proc.lastError = ERROR_NO_MORE_FILES;
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(hSnapshot: 0x{:X}, lpme: 0x{:X}) -> Success: 0 (no more modules)", apiName, hSnapshot, lpme));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0);
		return;
	}

	const Toolhelp32ModuleEntry& entry = state->moduleEntries[state->moduleCursor++];
	writeEntry(proc, lpme, entry);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hSnapshot: 0x{:X}, lpme: 0x{:X}) -> Success: 1 (\"{}\", base: 0x{:X})", apiName, hSnapshot, lpme, entry.moduleName, entry.moduleBase), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}


/**
 * @brief Removes an empty virtual directory.
 * @param proc Process handling the guest call.
 * @param funcName API name used for logging.
 * @param argsText Formatted arguments used for logging.
 * @param pathName Guest directory path.
 */
void APIHooks::Common::RemoveDirectoryImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& pathName) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string realPath = vfs.GetRealPath(pathName);
	std::string virtualPath = vfs.GetVirtualPath(realPath);
	bool success = false;

	if (pathName.empty()) {
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else if (vfs.FileExists(realPath) && !vfs.DirectoryExists(realPath)) {
		// MSDN: RemoveDirectory on something that is not a directory fails with ERROR_DIRECTORY
		proc.lastError = ERROR_DIRECTORY;
	} else if (!vfs.DirectoryExists(realPath)) {
		// A missing leaf is ERROR_FILE_NOT_FOUND; a missing directory above it is
		// ERROR_PATH_NOT_FOUND — the same split GetFileAttributes reports
		std::string parentReal = std::filesystem::path(realPath).parent_path().string();
		std::string parentVirtual = vfs.GetVirtualPath(parentReal);
		bool parentExists = parentVirtual.size() <= 3 || vfs.DirectoryExists(parentReal);
		proc.lastError = parentExists ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND;
	} else if (!vfs.ListDirectory(realPath).empty()) {
		// MSDN: RemoveDirectory removes an empty directory only — ERROR_DIR_NOT_EMPTY otherwise
		proc.lastError = ERROR_DIR_NOT_EMPTY;
	} else {
		success = vfs.RemoveDirectoryEntry(realPath);
		proc.lastError = success ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Success: {}", funcName, argsText, success ? 1 : 0), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\"", funcName, virtualPath), nlohmann::json{
		{"api", funcName}, {"path", virtualPath}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}


/**
 * @brief Sets supported attributes on a virtual file.
 * @param proc Process handling the guest call.
 * @param funcName API name used for logging.
 * @param argsText Formatted arguments used for logging.
 * @param fileName Guest file path.
 * @param dwFileAttributes Requested attribute mask.
 */
void APIHooks::Common::SetFileAttributesImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName, uint32_t dwFileAttributes) {
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

	std::string realPath = vfs.GetRealPath(fileName);
	std::string virtualPath = vfs.GetVirtualPath(realPath);
	uint32_t current = fileName.empty() ? INVALID_FILE_ATTRIBUTES : vfs.GetAttributes(realPath);
	uint32_t applied = 0;
	bool success = false;

	if (fileName.empty()) {
		proc.lastError = ERROR_PATH_NOT_FOUND;
	} else if (current == INVALID_FILE_ATTRIBUTES) {
		proc.lastError = ERROR_FILE_NOT_FOUND;
	} else if (dwFileAttributes == 0) {
		// MSDN: the attribute mask must name at least one attribute
		proc.lastError = ERROR_INVALID_PARAMETER;
	} else {
		applied = (dwFileAttributes & kSettableFileAttributes) | (current & FILE_ATTRIBUTE_DIRECTORY);
		vfs.SetAttributes(realPath, applied);
		success = true;
		proc.lastError = ERROR_SUCCESS;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Success: {}", funcName, argsText, success ? 1 : 0), CATEGORY_FILE);

	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\" (0x{:X})", funcName, virtualPath, dwFileAttributes), nlohmann::json{
		{"api", funcName}, {"path", virtualPath}, {"requestedAttributes", dwFileAttributes},
		{"attributes", applied}, {"success", success}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Shared core of CreateFileA/CreateFileW/CreateFile2/CreateFileTransactedA/CreateFileTransactedW.
 * @param proc The WindowsProcess instance.
 * @param funcName The Win32 function name, for logging and telemetry.
 * @param argsText The formatted MSDN parameter list, for logging.
 * @param fileName The guest file path.
 * @param dwCreationDisposition The CREATE_NEW/CREATE_ALWAYS/OPEN_EXISTING/OPEN_ALWAYS/TRUNCATE_EXISTING value.
 * @param dwFlagsAndAttributes The combined FILE_ATTRIBUTE_ and FILE_FLAG_ mask.
 */
void APIHooks::Common::CreateFileCoreImpl(WindowsProcess& proc, const std::string& funcName, const std::string& argsText, const std::string& fileName, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes) {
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
				proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Handle: 0x{:X} (driver device)", funcName, argsText, hDevice), CATEGORY_FILE);
				proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hDevice);
				return;
			}
		}
	}

	size_t deviceDiskIndex = 0;
	uint64_t deviceBaseOffset = 0;
	if (ResolveDevicePath(proc, fileName, deviceDiskIndex, deviceBaseOffset)) {
		uint32_t hDevice = OpenDeviceImpl(proc, deviceDiskIndex, deviceBaseOffset);
		proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Handle: 0x{:X} (device)", funcName, argsText, hDevice), CATEGORY_FILE);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hDevice);
		return;
	}

	std::string fullFileName = proc.windowsSystem->systemInfo.vfs.GetRealPath(fileName);

	VFSFile vsfFile = {
		.realPath = fullFileName,
		.virtualPath = proc.windowsSystem->systemInfo.vfs.GetVirtualPath(fullFileName)
	};

	uint64_t hVF = OpenFileImpl(proc, vsfFile, dwCreationDisposition, dwFlagsAndAttributes);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}({}) -> Handle: 0x{:X}", funcName, argsText, hVF), CATEGORY_FILE);
	proc.DispatchTelemetry(CATEGORY_FILE, std::format("{} \"{}\"", funcName, fileName), nlohmann::json{
		{"api", funcName}, {"path", vsfFile.virtualPath}, {"creationDisposition", dwCreationDisposition}, {"handle", hVF}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hVF);
}

/**
 * @namespace
 * @brief Contains resource directory helpers.
 */
namespace {

	/**
	 * @brief Uppercases the ASCII range of a UTF-16 resource type/name for case-insensitive matching.
	 * @param str The UTF-16 string to uppercase.
	 * @return The uppercased string.
	 */
	WString upperResourceName(WString str) {
		for (auto& ch : str)
			if (ch >= u'a' && ch <= u'z') ch = static_cast<WChar>(ch - u'a' + u'A');
		return str;
	}

	/**
	 * @brief Reads a module's resource-directory RVA and size out of its mapped PE headers.
	 * @param proc The WindowsProcess instance.
	 * @param hModule The mapped base address of the module to inspect.
	 * @param outSize Receives the resource directory's size in bytes.
	 * @return The resource directory's RVA, or 0 if the module has no resources or is malformed.
	 */
	uint32_t readResourceDirectoryRva(WindowsProcess& proc, uint64_t hModule, uint32_t& outSize) {
		outSize = 0;
		try {
			auto dos = proc.GetEngine()->ReadMemory<IMAGE_DOS_HEADER>(hModule);
			if (dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;

			uint64_t ntBase = hModule + static_cast<uint64_t>(dos.e_lfanew);
			IMAGE_DATA_DIRECTORY resourceDir{};

			if (proc.Is64Mode()) {
				auto nt = proc.GetEngine()->ReadMemory<IMAGE_NT_HEADERS64>(ntBase);
				if (nt.Signature != IMAGE_NT_SIGNATURE) return 0;
				resourceDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
			} else {
				auto nt = proc.GetEngine()->ReadMemory<IMAGE_NT_HEADERS32>(ntBase);
				if (nt.Signature != IMAGE_NT_SIGNATURE) return 0;
				resourceDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
			}

			outSize = resourceDir.Size;
			return resourceDir.VirtualAddress;
		}
		catch (...) {
			return 0;
		}
	}

	/**
	 * @brief Searches one level of a module's resource directory tree for a matching ID or name entry.
	 * @param proc The WindowsProcess instance.
	 * @param resourceBase The mapped address of the resource directory root (hModule + root RVA).
	 * @param dirOffset The offset from resourceBase of the directory level to search.
	 * @param isId True to match by integer ID, false to match by name.
	 * @param id The integer ID to match when isId is true.
	 * @param nameUpper The uppercased UTF-16 name to match when isId is false.
	 * @return The matching entry's OffsetToData (subdirectory bit preserved), or 0 if no match is found.
	 */
	uint32_t findResourceDirectoryEntry(WindowsProcess& proc, uint64_t resourceBase, uint32_t dirOffset, bool isId, uint32_t id, const WString& nameUpper) {
		try {
			auto dir = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DIRECTORY>(resourceBase + dirOffset);
			uint32_t total = static_cast<uint32_t>(dir.NumberOfNamedEntries) + dir.NumberOfIdEntries;
			uint64_t entriesAddr = resourceBase + dirOffset + sizeof(IMAGE_RESOURCE_DIRECTORY);

			for (uint32_t i = 0; i < total; i++) {
				auto entry = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DIRECTORY_ENTRY>(entriesAddr + static_cast<uint64_t>(i) * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY));
				bool entryIsString = (entry.Name & IMAGE_RESOURCE_NAME_IS_STRING) != 0;

				if (isId) {
					if (!entryIsString && entry.Name == id) return entry.OffsetToData;
				}
				else if (entryIsString) {
					uint64_t strAddr = resourceBase + (entry.Name & ~IMAGE_RESOURCE_NAME_IS_STRING);
					uint16_t len = proc.GetEngine()->ReadMemory<uint16_t>(strAddr);
					WString entryName(len, WChar{0});
					for (uint16_t c = 0; c < len; c++)
						entryName[c] = proc.GetEngine()->ReadMemory<WChar>(strAddr + sizeof(uint16_t) + static_cast<uint64_t>(c) * sizeof(WChar));

					if (upperResourceName(entryName) == nameUpper) return entry.OffsetToData;
				}
			}
		}
		catch (...) {}

		return 0;
	}

	/**
	 * @brief Walks a module's resource directory (Type/Name/Language) to locate one resource.
	 * @param proc The WindowsProcess instance.
	 * @param hModule The mapped base address of the module to search.
	 * @param typeIsId True if the type selector is an integer resource ID rather than a name.
	 * @param typeId The integer type ID when typeIsId is true.
	 * @param typeName The uppercased UTF-16 type name when typeIsId is false.
	 * @param nameIsId True if the name selector is an integer resource ID rather than a name.
	 * @param nameId The integer name ID when nameIsId is true.
	 * @param resourceName The uppercased UTF-16 resource name when nameIsId is false.
	 * @param wLanguage The requested language ID, or 0 (LANG_NEUTRAL) to accept the first available.
	 * @param outError Receives the MSDN-faithful error code on failure.
	 * @return The HRSRC (mapped address of the IMAGE_RESOURCE_DATA_ENTRY), or 0 if not found.
	 */
	uint64_t walkResourceDirectory(WindowsProcess& proc, uint64_t hModule, bool typeIsId, uint32_t typeId, const WString& typeName, bool nameIsId, uint32_t nameId, const WString& resourceName, uint16_t wLanguage, uint32_t& outError) {
		outError = ERROR_RESOURCE_DATA_NOT_FOUND;

		uint32_t resourceSize = 0;
		uint32_t resourceRva = readResourceDirectoryRva(proc, hModule, resourceSize);
		if (resourceRva == 0) { outError = ERROR_RESOURCE_TYPE_NOT_FOUND; return 0; }

		uint64_t resourceBase = hModule + resourceRva;

		uint32_t typeOffset = findResourceDirectoryEntry(proc, resourceBase, 0, typeIsId, typeId, typeName);
		if (typeOffset == 0 || !(typeOffset & IMAGE_RESOURCE_DATA_IS_DIRECTORY)) { outError = ERROR_RESOURCE_TYPE_NOT_FOUND; return 0; }

		uint32_t nameOffset = findResourceDirectoryEntry(proc, resourceBase, typeOffset & ~IMAGE_RESOURCE_DATA_IS_DIRECTORY, nameIsId, nameId, resourceName);
		if (nameOffset == 0 || !(nameOffset & IMAGE_RESOURCE_DATA_IS_DIRECTORY)) { outError = ERROR_RESOURCE_NAME_NOT_FOUND; return 0; }

		uint32_t langDirOffset = nameOffset & ~IMAGE_RESOURCE_DATA_IS_DIRECTORY;

		// Try the exact requested language first, then fall back to the first available entry (LANG_NEUTRAL semantics)
		uint32_t langOffset = wLanguage != 0 ? findResourceDirectoryEntry(proc, resourceBase, langDirOffset, true, wLanguage, WString{}) : 0;

		if (langOffset == 0) {
			try {
				auto dir = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DIRECTORY>(resourceBase + langDirOffset);
				uint32_t total = static_cast<uint32_t>(dir.NumberOfNamedEntries) + dir.NumberOfIdEntries;
				if (total > 0) {
					auto entry = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DIRECTORY_ENTRY>(resourceBase + langDirOffset + sizeof(IMAGE_RESOURCE_DIRECTORY));
					langOffset = entry.OffsetToData;
				}
			}
			catch (...) {}
		}

		if (langOffset == 0 || (langOffset & IMAGE_RESOURCE_DATA_IS_DIRECTORY)) { outError = ERROR_RESOURCE_LANG_NOT_FOUND; return 0; }

		return resourceBase + langOffset;
	}
}


/**
 * @brief Calls a guest callback for each resource type in a module.
 * @param proc Process handling the guest call.
 * @param hModule Module base or zero for the main image.
 * @param lpEnumFunc Guest callback address.
 * @param lParam Callback context.
 * @param wide Whether resource names use wide characters.
 * @return True if enumeration completed.
 */
bool APIHooks::Common::EnumResourceTypesImpl(WindowsProcess& proc, uint64_t hModule, uint64_t lpEnumFunc, uint64_t lParam, bool wide) {
	if (hModule == 0) hModule = proc.processInfo.peInfo.imageBase;
	if (lpEnumFunc == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		return false;
	}

	uint32_t resourceSize = 0;
	uint32_t resourceRva = readResourceDirectoryRva(proc, hModule, resourceSize);
	if (resourceRva == 0) {
		proc.lastError = ERROR_RESOURCE_DATA_NOT_FOUND;
		return false;
	}

	uint64_t resourceBase = hModule + resourceRva;
	uint64_t heapHandle = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;

	bool ok = true;
	try {
		auto dir = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DIRECTORY>(resourceBase);
		uint32_t total = static_cast<uint32_t>(dir.NumberOfNamedEntries) + dir.NumberOfIdEntries;

		for (uint32_t i = 0; i < total && ok; i++) {
			auto entry = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DIRECTORY_ENTRY>(resourceBase + sizeof(IMAGE_RESOURCE_DIRECTORY) + static_cast<uint64_t>(i) * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY));

			uint64_t typeArg = entry.Name;
			if (entry.Name & IMAGE_RESOURCE_NAME_IS_STRING) {
				uint64_t strAddr = resourceBase + (entry.Name & ~IMAGE_RESOURCE_NAME_IS_STRING);
				uint16_t len = proc.GetEngine()->ReadMemory<uint16_t>(strAddr);
				WString name(len, WChar{0});
				for (uint16_t c = 0; c < len; c++)
					name[c] = proc.GetEngine()->ReadMemory<WChar>(strAddr + sizeof(uint16_t) + static_cast<uint64_t>(c) * sizeof(WChar));

				std::vector<uint8_t> buffer;
				if (wide) {
					buffer.resize((name.size() + 1) * sizeof(WChar), 0);
					std::memcpy(buffer.data(), name.data(), name.size() * sizeof(WChar));
				}
				else {
					std::string ansi = Utils::WStringToString(name);
					buffer.assign(ansi.begin(), ansi.end());
					buffer.push_back(0);
				}

				typeArg = proc.AllocateFromHeap(heapHandle, buffer.size());
				if (typeArg == 0) continue;
				proc.GetEngine()->WriteMemory(typeArg, buffer);
			}

			bool escaped = false;
			uint64_t result = proc.CallGuestCallback(lpEnumFunc, { hModule, typeArg, lParam }, &escaped);
			if (escaped || result == 0) ok = false;
		}
	}
	catch (...) {
		ok = false;
		proc.lastError = ERROR_RESOURCE_DATA_NOT_FOUND;
	}

	return ok;
}


/**
 * @brief Finds a resource by type, name and language.
 * @param proc Process handling the guest call.
 * @param hModule Module base or zero for the main image.
 * @param lpType Resource type ID or guest string address.
 * @param lpName Resource name ID or guest string address.
 * @param wLanguage Requested language ID.
 * @param wide Whether names use wide characters.
 * @return Resource data entry address or zero.
 */
uint64_t APIHooks::Common::FindResourceExImpl(WindowsProcess& proc, uint64_t hModule, uint64_t lpType, uint64_t lpName, uint16_t wLanguage, bool wide) {
	if (hModule == 0) hModule = proc.processInfo.peInfo.imageBase;

	auto isIntResource = [](uint64_t v) { return (v >> 16) == 0; };

	bool typeIsId = isIntResource(lpType);
	uint32_t typeId = typeIsId ? static_cast<uint32_t>(lpType & 0xFFFF) : 0;
	WString typeName = typeIsId ? WString{} : upperResourceName(wide ? proc.ReadNullTerminatedWString(lpType) : Utils::StringToWString(proc.ReadNullTerminatedString(lpType)));

	bool nameIsId = isIntResource(lpName);
	uint32_t nameId = nameIsId ? static_cast<uint32_t>(lpName & 0xFFFF) : 0;
	WString resourceName = nameIsId ? WString{} : upperResourceName(wide ? proc.ReadNullTerminatedWString(lpName) : Utils::StringToWString(proc.ReadNullTerminatedString(lpName)));

	uint32_t error = ERROR_RESOURCE_DATA_NOT_FOUND;
	uint64_t hRsrc = walkResourceDirectory(proc, hModule, typeIsId, typeId, typeName, nameIsId, nameId, resourceName, wLanguage, error);

	if (hRsrc == 0) proc.lastError = error;

	return hRsrc;
}


/**
 * @brief Dispatches a device control request to a driver or virtual disk.
 * @param proc Process handling the guest call.
 * @param hDevice Device handle.
 * @param dwIoControlCode Control code.
 * @param lpInBuffer Guest input buffer address.
 * @param nInBufferSize Input buffer size in bytes.
 * @param lpOutBuffer Guest output buffer address.
 * @param nOutBufferSize Output buffer size in bytes.
 * @param bytesReturned Receives the number of output bytes.
 * @return True if the request succeeded.
 */
bool APIHooks::Common::DeviceIoControlImpl(WindowsProcess& proc, uint64_t hDevice, uint32_t dwIoControlCode, uint64_t lpInBuffer, uint32_t nInBufferSize, uint64_t lpOutBuffer, uint32_t nOutBufferSize, uint32_t& bytesReturned) {
	bool success = false;
	bytesReturned = 0;

	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hDevice));
	if (!h || h->type != Handle::Type::Device) {
		proc.lastError = ERROR_INVALID_HANDLE;
	} else {
		auto* device = reinterpret_cast<DeviceState*>(h->payload);
		if (device->isDriverDevice) {
			// Route IOCTL into the loaded kernel driver via IRP synthesis
			std::vector<uint8_t> inputBytes;
			if (lpInBuffer != 0 && nInBufferSize > 0)
				inputBytes = proc.GetEngine()->ReadMemory(lpInBuffer, nInBufferSize);
			std::vector<uint8_t> outputBytes(nOutBufferSize);
			int32_t ntStatus = proc.windowsSystem->windowsKernel.DispatchDeviceIoControl(
				*proc.windowsSystem, proc, device->driverDeviceName, dwIoControlCode, inputBytes, outputBytes);
			if (lpOutBuffer != 0 && !outputBytes.empty())
				proc.GetEngine()->WriteMemory(lpOutBuffer, outputBytes);
			bytesReturned = static_cast<uint32_t>(outputBytes.size());
			success = (ntStatus == STATUS_SUCCESS);
			if (!success) proc.lastError = 31; // ERROR_GEN_FAILURE
		} else {
			const DiskInfo& disk = proc.windowsSystem->systemInfo.disks[device->diskIndex];
			uint64_t deviceLength = disk.sizeBytes > device->baseOffset ? disk.sizeBytes - device->baseOffset : 0;

			switch (dwIoControlCode) {
				case IOCTL_DISK_GET_DRIVE_GEOMETRY: {
					if (nOutBufferSize < sizeof(DISK_GEOMETRY) || lpOutBuffer == 0) { proc.lastError = ERROR_INSUFFICIENT_BUFFER; break; }
					DISK_GEOMETRY geometry{};
					geometry.BytesPerSector = disk.bytesPerSector;
					geometry.MediaType = MEDIA_TYPE_FIXED;
					geometry.SectorsPerTrack = 63;
					geometry.TracksPerCylinder = 255;
					uint64_t bytesPerCylinder = static_cast<uint64_t>(geometry.SectorsPerTrack) * geometry.TracksPerCylinder * geometry.BytesPerSector;
					geometry.Cylinders = bytesPerCylinder != 0 ? static_cast<int64_t>(deviceLength / bytesPerCylinder) : 0;
					proc.GetEngine()->WriteMemory(lpOutBuffer, geometry);
					bytesReturned = sizeof(DISK_GEOMETRY);
					success = true;
					break;
				}
				case IOCTL_DISK_GET_LENGTH_INFO: {
					if (nOutBufferSize < sizeof(GET_LENGTH_INFORMATION) || lpOutBuffer == 0) { proc.lastError = ERROR_INSUFFICIENT_BUFFER; break; }
					GET_LENGTH_INFORMATION lengthInfo{ static_cast<int64_t>(deviceLength) };
					proc.GetEngine()->WriteMemory(lpOutBuffer, lengthInfo);
					bytesReturned = sizeof(GET_LENGTH_INFORMATION);
					success = true;
					break;
				}
				case IOCTL_STORAGE_GET_DEVICE_NUMBER: {
					if (nOutBufferSize < sizeof(STORAGE_DEVICE_NUMBER) || lpOutBuffer == 0) { proc.lastError = ERROR_INSUFFICIENT_BUFFER; break; }
					STORAGE_DEVICE_NUMBER deviceNumber{};
					deviceNumber.DeviceType = FILE_DEVICE_DISK;
					deviceNumber.DeviceNumber = disk.deviceIndex;
					deviceNumber.PartitionNumber = device->baseOffset != 0 ? 1u : 0xFFFFFFFFu;
					proc.GetEngine()->WriteMemory(lpOutBuffer, deviceNumber);
					bytesReturned = sizeof(STORAGE_DEVICE_NUMBER);
					success = true;
					break;
				}
				default:
					proc.lastError = ERROR_INVALID_FUNCTION;
					break;
			}
		}
	}

	return success;
}

/**
 * @brief Returns the fallback computer name.
 * @return Fallback computer name.
 */
const std::string& APIHooks::Common::FakeComputerName() {
	static const std::string name = "TORITO-HOST";
	return name;
}

/**
 * @brief Returns the fallback user name.
 * @return Fallback user name.
 */
const std::string& APIHooks::Common::FakeUserName() {
	static const std::string name = "User";
	return name;
}

/**
 * @brief Writes the computer name and reports the buffer size in characters.
 * @param proc The WindowsProcess instance.
 * @param apiName The Win32 function name, for logging and telemetry.
 * @param lpBuffer The guest pointer to the destination name buffer.
 * @param nSize The guest pointer to the in/out size, in TCHARs.
 * @param wide True for the wide (W) variant, false for the narrow (A) variant.
 */
void APIHooks::Common::GetComputerNameImpl(WindowsProcess& proc, const char* apiName, uint64_t lpBuffer, uint64_t nSize, bool wide) {
	uint32_t callerSize = nSize != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(nSize) : 0;
	const std::string& name = proc.windowsSystem ? proc.windowsSystem->systemInfo.computerName : FakeComputerName();
	uint32_t needed = static_cast<uint32_t>(name.size()) + 1;

	bool success = lpBuffer != 0 && nSize != 0 && callerSize >= needed;
	if (success) {
		if (wide) {
			WString wname = Utils::StringToWString(name);
			std::vector<uint8_t> bytes(wname.size() * sizeof(WChar) + sizeof(WChar), 0);
			std::memcpy(bytes.data(), wname.data(), wname.size() * sizeof(WChar));
			proc.GetEngine()->WriteMemory(lpBuffer, bytes);
		} else {
			std::vector<uint8_t> bytes(name.begin(), name.end());
			bytes.push_back(0);
			proc.GetEngine()->WriteMemory(lpBuffer, bytes);
		}
		proc.GetEngine()->WriteMemory<uint32_t>(nSize, static_cast<uint32_t>(name.size()));
	} else if (nSize != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(nSize, needed);
		proc.lastError = ERROR_BUFFER_OVERFLOW;
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpBuffer: 0x{:X}, nSize: 0x{:X} ({})) -> Success: {} (\"{}\")", apiName, lpBuffer, nSize, callerSize, success ? 1 : 0, name), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("{}() -> \"{}\"", apiName, name), nlohmann::json{
		{"api", apiName}, {"technique", "host_enum"}, {"computerName", name}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? (uint64_t)1 : (uint64_t)0);
}

/**
 * @brief Shared body for EnumProcesses/K32EnumProcesses - writes the live pid list, bitness-aware DWORD array.
 * @param proc The WindowsProcess instance.
 * @param apiName The Win32 function name, for logging and telemetry.
 */
void APIHooks::Common::EnumProcessesImpl(WindowsProcess& proc, const char* apiName) {
	uint64_t lpidProcess = proc.GetFunctionArgument(0);
	uint32_t cb = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpcbNeeded = proc.GetFunctionArgument(2);

	std::vector<uint32_t> pids;
	for (auto& [pid, otherProc] : proc.windowsSystem->processes) pids.push_back(pid);
	for (auto& [pid, name] : proc.windowsSystem->knownSystemProcesses) pids.push_back(pid);

	uint32_t maxCount = cb / sizeof(uint32_t);
	uint32_t writeCount = std::min<uint32_t>(maxCount, static_cast<uint32_t>(pids.size()));

	if (lpidProcess != 0 && writeCount > 0) {
		std::vector<uint8_t> bytes(writeCount * sizeof(uint32_t));
		std::memcpy(bytes.data(), pids.data(), bytes.size());
		proc.GetEngine()->WriteMemory(lpidProcess, bytes);
	}

	uint32_t cbNeeded = static_cast<uint32_t>(pids.size()) * sizeof(uint32_t);
	if (lpcbNeeded != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpcbNeeded, cbNeeded);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpidProcess: 0x{:X}, cb: {}, lpcbNeeded: 0x{:X}) -> Success: 1 ({} processes)", apiName, lpidProcess, cb, lpcbNeeded, pids.size()), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("{}() process enumeration", apiName), nlohmann::json{
		{"api", apiName}, {"technique", "process_enum"}, {"processCount", pids.size()}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Shared body for GetDiskFreeSpaceA/W - fixed fake C: geometry, bitness-agnostic (all DWORD out-params).
 * @param proc The WindowsProcess instance.
 * @param apiName The Win32 function name, for logging and telemetry.
 * @param lpSectorsPerCluster The guest pointer to receive sectors per cluster.
 * @param lpBytesPerSector The guest pointer to receive bytes per sector.
 * @param lpNumberOfFreeClusters The guest pointer to receive the number of free clusters.
 * @param lpTotalNumberOfClusters The guest pointer to receive the total number of clusters.
 */
void APIHooks::Common::GetDiskFreeSpaceImpl(WindowsProcess& proc, const char* apiName, uint64_t lpSectorsPerCluster, uint64_t lpBytesPerSector, uint64_t lpNumberOfFreeClusters, uint64_t lpTotalNumberOfClusters) {
	constexpr uint32_t kSectorsPerCluster = 8;
	constexpr uint32_t kBytesPerSector = 512;
	constexpr uint32_t kTotalClusters = 0x4000000;  // 256 GiB / 4 KiB clusters
	constexpr uint32_t kFreeClusters = 0x2000000;   // 128 GiB free

	if (lpSectorsPerCluster != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpSectorsPerCluster, kSectorsPerCluster);
	if (lpBytesPerSector != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpBytesPerSector, kBytesPerSector);
	if (lpNumberOfFreeClusters != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpNumberOfFreeClusters, kFreeClusters);
	if (lpTotalNumberOfClusters != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpTotalNumberOfClusters, kTotalClusters);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}() -> Success: 1 ({} total clusters, {} free)", apiName, kTotalClusters, kFreeClusters), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Shared body for GetDiskFreeSpaceExA/W - fixed fake C: capacity, ULARGE_INTEGER out-params written as raw 64-bit little-endian.
 * @param proc The WindowsProcess instance.
 * @param apiName The Win32 function name, for logging and telemetry.
 * @param lpFreeBytesAvailableToCaller The guest pointer to receive free bytes available to the caller.
 * @param lpTotalNumberOfBytes The guest pointer to receive the total number of bytes.
 * @param lpTotalNumberOfFreeBytes The guest pointer to receive the total number of free bytes.
 */
void APIHooks::Common::GetDiskFreeSpaceExImpl(WindowsProcess& proc, const char* apiName, uint64_t lpFreeBytesAvailableToCaller, uint64_t lpTotalNumberOfBytes, uint64_t lpTotalNumberOfFreeBytes) {
	constexpr uint64_t kTotalBytes = 0x4000000000ull; // 256 GiB
	constexpr uint64_t kFreeBytes = 0x2000000000ull;  // 128 GiB

	if (lpFreeBytesAvailableToCaller != 0) proc.GetEngine()->WriteMemory<uint64_t>(lpFreeBytesAvailableToCaller, kFreeBytes);
	if (lpTotalNumberOfBytes != 0) proc.GetEngine()->WriteMemory<uint64_t>(lpTotalNumberOfBytes, kTotalBytes);
	if (lpTotalNumberOfFreeBytes != 0) proc.GetEngine()->WriteMemory<uint64_t>(lpTotalNumberOfFreeBytes, kFreeBytes);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}() -> Success: 1 ({} total, {} free)", apiName, kTotalBytes, kFreeBytes), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}


/**
 * @brief Maps a section view into guest memory.
 * @param proc Process handling the guest call.
 * @param hFileMappingObject Section handle.
 * @param offset Offset into the section.
 * @param numberOfBytesToMap View size or zero for the remainder.
 * @param lpBaseAddress Requested guest address or zero.
 * @param replacePlaceholder Whether to replace a placeholder.
 * @return Guest view address or zero on failure.
 */
uint64_t APIHooks::Common::MapViewOfFileImpl(WindowsProcess& proc, uint64_t hFileMappingObject, uint64_t offset, uint64_t numberOfBytesToMap, uint64_t lpBaseAddress, bool replacePlaceholder) {
	auto it = proc.sections.find(hFileMappingObject);
	if (it == proc.sections.end()) {
		proc.lastError = ERROR_INVALID_HANDLE;
		return 0;
	}

	auto& section = it->second;

	// MSDN: an offset beyond the end of the section is invalid, and a zero dwNumberOfBytesToMap
	// maps from the offset to the *end* of the section, not the section's whole size
	if (offset >= section.size) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		return 0;
	}
	uint64_t viewSize = numberOfBytesToMap != 0 ? numberOfBytesToMap : (section.size - offset);

	if (viewSize > kMaxGuestAllocationBytes) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
		return 0;
	}

	uint64_t alignedSize = Utils::AlignUp(viewSize, 0x1000);
	const uint64_t memLimit = proc.windowsSystem ? proc.windowsSystem->systemInfo.maxGuestMemoryBytes : 0;
	if (memLimit > 0 && alignedSize > memLimit) {
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
		return 0;
	}
	uint64_t addr = 0;

	if (lpBaseAddress != 0) {
		if (replacePlaceholder) {
			if ((lpBaseAddress % 0x1000) != 0) {
				proc.lastError = ERROR_MAPPED_ALIGNMENT;
				return 0;
			}

			if (!proc.processInfo.userAllocator->IsInRange(lpBaseAddress)) {
				proc.lastError = ERROR_INVALID_ADDRESS;
				return 0;
			}

			// MSDN requires ViewSize to match the placeholder exactly, so the "map the rest of the
			// section" form (ViewSize 0) cannot describe a placeholder replacement at all
			if (numberOfBytesToMap == 0) {
				proc.lastError = ERROR_INVALID_PARAMETER;
				return 0;
			}

			uint64_t placeholderBase = 0;
			uint64_t placeholderSize = 0;
			if (proc.processInfo.userAllocator->GetAllocationInfo(lpBaseAddress, placeholderBase, placeholderSize)) {
				if (lpBaseAddress + alignedSize > placeholderBase + placeholderSize ||
					!proc.processInfo.userAllocator->FreeRange(lpBaseAddress, alignedSize)) {
					proc.lastError = ERROR_INVALID_ADDRESS;
					return 0;
				}
			}
		}
		else {
			if ((lpBaseAddress % kAllocationGranularity) != 0) {
				proc.lastError = ERROR_MAPPED_ALIGNMENT;
				return 0;
			}
		}

		addr = proc.processInfo.userAllocator->AllocateAt(lpBaseAddress, alignedSize);
		if (addr == 0) {
			proc.lastError = ERROR_INVALID_ADDRESS;
			return 0;
		}
	}
	else {
		addr = proc.processInfo.userAllocator->Allocate(alignedSize, kAllocationGranularity);
		if (addr == 0) {
			proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
			return 0;
		}
	}

	try {
		proc.GetEngine()->AllocateMemory(addr, alignedSize, WindowsProcess::TranslateWindowsMemoryProtect(PAGE_EXECUTE_READWRITE));
		if (!section.lastViewBytes.empty() && offset < static_cast<uint64_t>(section.lastViewBytes.size())) {
			auto first = section.lastViewBytes.begin() + static_cast<size_t>(offset);
			uint64_t available = static_cast<uint64_t>(section.lastViewBytes.size()) - offset;
			uint64_t copySize = available < alignedSize ? available : alignedSize;
			std::vector<uint8_t> seed(first, first + static_cast<size_t>(copySize));
			seed.resize(static_cast<size_t>(alignedSize), 0);
			proc.GetEngine()->WriteMemory(addr, seed);
		}
		proc.sectionViews[addr] = { hFileMappingObject, alignedSize, offset };
	}
	catch (const std::exception&) {
		// A refused mapping (UnicornEngineException / maxGuestMemoryBytes) or a failed allocation reports a failed view
		proc.processInfo.userAllocator->Free(addr);
		proc.lastError = ERROR_NOT_ENOUGH_MEMORY;
		return 0;
	}

	return addr;
}

/**
 * @brief Shared WaitForSingleObject/WaitForSingleObjectEx/NtWaitForSingleObject core.
 * @param proc The WindowsProcess instance.
 * @param apiName The calling Win32/Nt function name, for logging.
 * @param hValue The handle being waited on.
 * @param dwMilliseconds Timeout in milliseconds, or INFINITE.
 * @param bAlertable True to deliver pending APCs (returning WAIT_IO_COMPLETION) in preference to the wait itself.
 */
void APIHooks::Common::WaitForSingleObjectImpl(WindowsProcess& proc, const char* apiName, uint32_t hValue, uint32_t dwMilliseconds, bool bAlertable) {
    WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());

    auto Complete = [&](uint32_t status, const char* label) {
        proc.LogProcess(LogLevel::CodeHook, std::format("{}(hHandle: 0x{:X}, dwMilliseconds: {}, bAlertable: {}) -> Status: 0x{:X} (\"{}\")", apiName, hValue, dwMilliseconds, bAlertable, status, label), CATEGORY_SYNC);
        proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
    };

    if (bAlertable && currentThread && !currentThread->apcQueue.empty()) {
        proc.DeliverPendingApcs(currentThread);
        currentThread->alertable = false;
        Complete(WAIT_IO_COMPLETION, "WAIT_IO_COMPLETION");
        return;
    }

    if (currentThread && currentThread->waitTimedOut) {
        currentThread->waitTimedOut = false;
        Complete(WAIT_TIMEOUT, "WAIT_TIMEOUT");
        return;
    }

    // The wake side already acquired the object on this thread's behalf, so this re-entry must
    // report success rather than re-checking an object it just consumed
    if (currentThread && currentThread->waitSatisfied) {
        currentThread->waitSatisfied = false;
        Complete(WAIT_OBJECT_0, "WAIT_OBJECT_0");
        return;
    }

    auto PerformWait = [&](uint32_t targetId, const char* targetKind) {
        proc.LogProcess(LogLevel::CodeHook, std::format("{}(hHandle: 0x{:X}, dwMilliseconds: {}, bAlertable: {}) -> Status: WAITING...", apiName, hValue, dwMilliseconds, bAlertable));
        proc.LogProcess(LogLevel::ProcScheduler, std::format("Thread {} yielding for {} {}", currentThread->tid, targetKind, targetId));

        currentThread->status = ThreadStatus::Waiting;
        currentThread->waitTargetId = targetId;
        currentThread->alertable = bAlertable;
        currentThread->waitDeadlineMs = (dwMilliseconds == INFINITE) ? 0 : WindowsProcess::NowMs() + dwMilliseconds;

        proc.GetEngine()->Stop();
    };

    Handle* h = proc.windowsSystem->GetHandle(hValue);
    if (!h) {
        proc.lastError = ERROR_INVALID_HANDLE;
        Complete(WAIT_FAILED, "WAIT_FAILED");
        return;
    }

    if (h->type == Handle::Type::Process && h->payload != nullptr) {
        WindowsProcess* target = reinterpret_cast<WindowsProcess*>(h->payload);
        if (target->processInfo.status == ProcessInfo::Status::Stopped)
            Complete(WAIT_OBJECT_0, "WAIT_OBJECT_0");
        else
            PerformWait(target->processPid, "Process");
    }
    else if (h->type == Handle::Type::Thread && h->payload != nullptr) {
        WindowsThread* target = reinterpret_cast<WindowsThread*>(h->payload);
        if (target->status == ThreadStatus::Stopped)
            Complete(WAIT_OBJECT_0, "WAIT_OBJECT_0");
        else
            PerformWait(target->tid, "Thread");
    }
    else if ((h->type == Handle::Type::Event || h->type == Handle::Type::Mutex || h->type == Handle::Type::Semaphore) && h->payload != nullptr) {
        bool satisfied = false;
        uint32_t currentTid = proc.GetCurrentThreadId();

        if (h->type == Handle::Type::Event) {
            auto* es = reinterpret_cast<EventState*>(h->payload);
            if (es->signaled) {
                satisfied = true;
                if (!es->manualReset) es->signaled = false; // auto-reset consumes the signal on the thread that wakes
            }
        } else if (h->type == Handle::Type::Mutex) {
            auto* ms = reinterpret_cast<MutexState*>(h->payload);
            if (ms->ownerTid == 0) {
                ms->ownerTid = currentTid;
                ms->recursionCount = 1;
                satisfied = true;
            } else if (ms->ownerTid == currentTid) {
                ms->recursionCount++;
                satisfied = true;
            }
        } else { // Semaphore
            auto* ss = reinterpret_cast<SemaphoreState*>(h->payload);
            if (ss->count > 0) {
                ss->count--;
                satisfied = true;
            }
        }

        if (satisfied)
            Complete(WAIT_OBJECT_0, "WAIT_OBJECT_0");
        else
            PerformWait(hValue, "Sync Object");
    }
    else {
        Complete(WAIT_OBJECT_0, "WAIT_OBJECT_0");
    }
}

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
void APIHooks::Common::WaitForMultipleObjectsImpl(WindowsProcess& proc, const char* apiName, uint32_t nCount, uint64_t lpHandles, bool bWaitAll, uint32_t dwMilliseconds, bool bAlertable) {
    // MSDN: MAXIMUM_WAIT_OBJECTS. A caller asking for more than this (or for none at all) fails
    // the call outright rather than waiting on a truncated set
    constexpr uint32_t kMaximumWaitObjects = 64;

    WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());

    std::vector<uint32_t> handleValues;
    if (lpHandles != 0 && nCount > 0 && nCount <= kMaximumWaitObjects) {
        for (uint32_t i = 0; i < nCount; ++i) {
            uint64_t raw = proc.Is64Mode()
                ? proc.GetEngine()->ReadMemory<uint64_t>(lpHandles + i * sizeof(uint64_t))
                : static_cast<uint64_t>(proc.GetEngine()->ReadMemory<uint32_t>(lpHandles + i * sizeof(uint32_t)));
            handleValues.push_back(static_cast<uint32_t>(raw));
        }
    }

    std::string handlesText;
    for (size_t i = 0; i < handleValues.size(); ++i)
        handlesText += std::format("{}0x{:X}", i == 0 ? "" : ", ", handleValues[i]);

    auto LogResult = [&](uint32_t status, const char* label) {
        proc.LogProcess(LogLevel::CodeHook, std::format("{}(nCount: {}, lpHandles: 0x{:X} ([{}]), bWaitAll: {}, dwMilliseconds: {}, bAlertable: {}) -> Status: 0x{:X} (\"{}\")", apiName, nCount, lpHandles, handlesText, bWaitAll, dwMilliseconds, bAlertable, status, label), CATEGORY_SYNC);
    };

    auto Complete = [&](uint32_t status, const char* label) {
        LogResult(status, label);
        proc.DispatchTelemetry(CATEGORY_SYNC, std::format("{} ({} handles)", apiName, nCount), nlohmann::json{
            {"api", apiName}, {"count", nCount}, {"waitAll", bWaitAll}, {"handles", handleValues}, {"status", status}, {"reallyWaited", true}
        }.dump());
        proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
    };

    // A pending APC on an alertable wait wins over the wait itself, exactly as it does in
    // WaitForSingleObjectEx and in WindowsProcess::Schedule()'s own wake order
    if (bAlertable && currentThread && !currentThread->apcQueue.empty()) {
        proc.DeliverPendingApcs(currentThread);
        currentThread->alertable = false;
        Complete(WAIT_IO_COMPLETION, "WAIT_IO_COMPLETION");
        return;
    }

    if (currentThread && currentThread->waitTimedOut) {
        currentThread->waitTimedOut = false;
        Complete(WAIT_TIMEOUT, "WAIT_TIMEOUT");
        return;
    }

    if (currentThread && currentThread->waitSatisfied) {
        currentThread->waitSatisfied = false;
        uint32_t status = WAIT_OBJECT_0 + (bWaitAll ? 0 : currentThread->waitSatisfiedIndex);
        Complete(status, "WAIT_OBJECT_0");
        return;
    }

    if (nCount == 0 || nCount > kMaximumWaitObjects || lpHandles == 0) {
        proc.lastError = ERROR_INVALID_PARAMETER;
        Complete(WAIT_FAILED, "WAIT_FAILED");
        return;
    }

    std::vector<uint32_t> targetIds;
    for (uint32_t handleValue : handleValues) {
        Handle* h = proc.windowsSystem->GetHandle(handleValue);

        if (h == nullptr) {
            proc.lastError = ERROR_INVALID_HANDLE;
            Complete(WAIT_FAILED, "WAIT_FAILED");
            return;
        }

        if (h->type == Handle::Type::Process && h->payload != nullptr)
            targetIds.push_back(reinterpret_cast<WindowsProcess*>(h->payload)->processPid);
        else if (h->type == Handle::Type::Thread && h->payload != nullptr)
            targetIds.push_back(reinterpret_cast<WindowsThread*>(h->payload)->tid);
        else
            targetIds.push_back(handleValue);
    }

    // MSDN: the handle array must not contain duplicates when bWaitAll is TRUE (the wait could
    // never be satisfied twice over by one object), and the call fails outright if it does
    if (bWaitAll) {
        for (size_t i = 0; i < targetIds.size(); ++i) {
            for (size_t j = i + 1; j < targetIds.size(); ++j) {
                if (targetIds[i] == targetIds[j]) {
                    proc.lastError = ERROR_INVALID_PARAMETER;
                    Complete(WAIT_FAILED, "WAIT_FAILED");
                    return;
                }
            }
        }
    }

    uint32_t satisfiedIndex = 0;
    if (proc.TryAcquireWaitTargets(targetIds, proc.GetCurrentThreadId(), bWaitAll, satisfiedIndex)) {
        proc.lastError = ERROR_SUCCESS;
        Complete(WAIT_OBJECT_0 + (bWaitAll ? 0 : satisfiedIndex), "WAIT_OBJECT_0");
        return;
    }

    if (currentThread != nullptr) {
        LogResult(0, "WAITING...");
        proc.LogProcess(LogLevel::ProcScheduler, std::format("Thread {} yielding for {} Sync Objects ({})", currentThread->tid, targetIds.size(), bWaitAll ? "all" : "any"));

        currentThread->status = ThreadStatus::Waiting;
        currentThread->waitTargetId = 0;
        currentThread->waitTargetIds = targetIds;
        currentThread->waitAll = bWaitAll;
        currentThread->alertable = bAlertable;
        currentThread->waitDeadlineMs = (dwMilliseconds == INFINITE) ? 0 : WindowsProcess::NowMs() + dwMilliseconds;

        proc.GetEngine()->Stop();
        return;
    }

    // No live thread to park (should not be reachable from real guest code, which is always
    // running on one) - report failure rather than silently claiming the wait succeeded
    proc.lastError = ERROR_INVALID_PARAMETER;
    Complete(WAIT_FAILED, "WAIT_FAILED");
}


/**
 * @brief Converts an NT relative timeout to milliseconds.
 * @param proc Process handling the guest call.
 * @param timeoutAddr Guest timeout address or zero.
 * @return Timeout in milliseconds or INFINITE.
 */
uint32_t APIHooks::Common::ParseNtRelativeTimeoutMs(WindowsProcess& proc, uint64_t timeoutAddr) {
    if (timeoutAddr == 0) return INFINITE;

    int64_t hundredNs = static_cast<int64_t>(proc.GetEngine()->ReadMemory<uint64_t>(timeoutAddr));
    if (hundredNs >= 0) return INFINITE; // Absolute deadlines are not modeled; treat as no discrete timeout

    uint64_t ms = static_cast<uint64_t>(-hundredNs) / 10000ull;
    return ms >= INFINITE ? (INFINITE - 1) : static_cast<uint32_t>(ms);
}


/**
 * @brief Reads and normalizes an object name from guest attributes.
 * @param proc Process handling the guest call.
 * @param objectAttributesAddr Guest object attributes address.
 * @return Normalized name or an empty string.
 */
std::string APIHooks::Common::ResolveObjectAttributesObjectName(WindowsProcess& proc, uint64_t objectAttributesAddr) {
    if (objectAttributesAddr == 0) return "";

    uint64_t objectNameAddr = proc.GetEngine()->ReadMemory<uint64_t>(objectAttributesAddr + 16);
    if (objectNameAddr == 0) return "";

    uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(objectNameAddr);
    uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(objectNameAddr + 8);
    if (buffer == 0 || length == 0) return "";

    WString wide(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, length).data()), length / sizeof(WChar));
    std::string name = Utils::WStringToString(wide);

    constexpr std::string_view kBaseNamedObjects = "\\BaseNamedObjects\\";
    if (name.rfind(kBaseNamedObjects, 0) == 0) name.erase(0, kBaseNamedObjects.size());
    else if (!name.empty() && name.front() == '\\') name.erase(0, 1);

    return name;
}


/**
 * @brief Finds a named synchronization handle and removes stale entries.
 * @param proc Process handling the guest call.
 * @param name Object name.
 * @return Live handle or zero.
 */
uint32_t APIHooks::Common::FindLiveNamedHandle(WindowsProcess& proc, const std::string& name) {
    auto& named = proc.windowsSystem->namedSyncObjects;
    auto it = named.find(name);
    if (it == named.end()) return 0;
    if (proc.windowsSystem->GetHandle(it->second) == nullptr) { named.erase(it); return 0; }
    return it->second;
}


/**
 * @brief Creates or opens a named mutex.
 * @param proc Process handling the guest call.
 * @param bInitialOwner Whether the current thread initially owns a new mutex.
 * @param name Object name or empty for an unnamed mutex.
 * @param alreadyExisted Receives whether the name already existed.
 * @return Mutex handle.
 */
uint32_t APIHooks::Common::CreateMutexImpl(WindowsProcess& proc, bool bInitialOwner, const std::string& name, bool& alreadyExisted) {
    auto& named = proc.windowsSystem->namedSyncObjects;
    if (!name.empty()) {
        if (uint32_t existing = FindLiveNamedHandle(proc, name); existing != 0) { alreadyExisted = true; return existing; }
    }
    alreadyExisted = false;
    auto* state = new MutexState();
    if (bInitialOwner) { state->ownerTid = proc.GetCurrentThreadId(); state->recursionCount = 1; }
    uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::Mutex, state);
    if (!name.empty()) { proc.windowsSystem->GetHandle(handle)->name = name; named[name] = handle; }
    return handle;
}


/**
 * @brief Creates or opens a named event.
 * @param proc Process handling the guest call.
 * @param bManualReset Whether a new event resets manually.
 * @param bInitialState Initial signal state.
 * @param name Object name or empty for an unnamed event.
 * @param alreadyExisted Receives whether the name already existed.
 * @return Event handle.
 */
uint32_t APIHooks::Common::CreateEventImpl(WindowsProcess& proc, bool bManualReset, bool bInitialState, const std::string& name, bool& alreadyExisted) {
    auto& named = proc.windowsSystem->namedSyncObjects;
    if (!name.empty()) {
        if (uint32_t existing = FindLiveNamedHandle(proc, name); existing != 0) { alreadyExisted = true; return existing; }
    }
    alreadyExisted = false;
    auto* state = new EventState();
    state->manualReset = bManualReset;
    state->signaled = bInitialState;
    uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::Event, state);
    if (!name.empty()) { proc.windowsSystem->GetHandle(handle)->name = name; named[name] = handle; }
    return handle;
}


/**
 * @brief Creates or opens a named semaphore.
 * @param proc Process handling the guest call.
 * @param initialCount Initial semaphore count.
 * @param maxCount Maximum count or a nonpositive value for the default.
 * @param name Object name or empty for an unnamed semaphore.
 * @param alreadyExisted Receives whether the name already existed.
 * @return Semaphore handle.
 */
uint32_t APIHooks::Common::CreateSemaphoreImpl(WindowsProcess& proc, int32_t initialCount, int32_t maxCount, const std::string& name, bool& alreadyExisted) {
    auto& named = proc.windowsSystem->namedSyncObjects;
    if (!name.empty()) {
        if (uint32_t existing = FindLiveNamedHandle(proc, name); existing != 0) { alreadyExisted = true; return existing; }
    }
    alreadyExisted = false;
    auto* state = new SemaphoreState();
    state->count = initialCount;
    state->maxCount = maxCount > 0 ? maxCount : INT32_MAX;
    uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::Semaphore, state);
    if (!name.empty()) { proc.windowsSystem->GetHandle(handle)->name = name; named[name] = handle; }
    return handle;
}


/**
 * @brief Opens an existing named synchronization object.
 * @param proc Process handling the guest call.
 * @param name Object name.
 * @return Live handle or zero.
 */
uint32_t APIHooks::Common::OpenNamedSyncObjectImpl(WindowsProcess& proc, const std::string& name) {
    return FindLiveNamedHandle(proc, name);
}

/**
 * @brief Hook for NtSetTimer/ZwSetTimer — shared implementation.
 * @param proc The WindowsProcess instance.
 * @param funcName Name for logging.
 */
void APIHooks::Common::NtSetTimerImpl(WindowsProcess& proc, const std::string& funcName) {
	uint32_t timerHandle = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	int64_t dueTime = static_cast<int64_t>(proc.GetFunctionArgument(1));

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(TimerHandle: 0x{:X}, DueTime: {}) -> 0x0 (no-op)", funcName, timerHandle, dueTime));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}


/**
 * @brief Creates a window for a registered class.
 * @param proc Process handling the guest call.
 * @param funcName API name used for logging.
 * @param dwExStyle Extended window style.
 * @param lpClassName Guest class name address.
 * @param lpWindowName Guest window name address.
 * @param dwStyle Window style.
 * @param isWide Whether names use wide characters.
 * @return Window handle or zero on failure.
 */
uint32_t APIHooks::Common::CreateWindowExImpl(WindowsProcess& proc, const std::string& funcName, uint32_t dwExStyle, uint64_t lpClassName, uint64_t lpWindowName, uint32_t dwStyle, bool isWide) {
	std::string className = lpClassName != 0 ? (isWide ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpClassName)) : proc.ReadNullTerminatedString(lpClassName)) : "";
	std::string windowName = lpWindowName != 0 ? (isWide ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpWindowName)) : proc.ReadNullTerminatedString(lpWindowName)) : "";

	auto it = proc.windowClasses.find(className);
	if (it == proc.windowClasses.end()) {
		proc.lastError = ERROR_CLASS_DOES_NOT_EXIST;
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpClassName: \"{}\", lpWindowName: \"{}\", dwStyle: 0x{:X}, dwExStyle: 0x{:X}) -> Handle: 0x0 (class not registered)", funcName, className, windowName, dwStyle, dwExStyle), CATEGORY_WINDOW);
		return 0;
	}

	auto* window = new WindowState();
	window->className = className;
	window->ownerTid = proc.GetCurrentThreadId();
	window->wndProc = it->second.wndProc;

	uint32_t hwnd = proc.windowsSystem->CreateHandle(Handle::Type::Window, window);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpClassName: \"{}\", lpWindowName: \"{}\", dwStyle: 0x{:X}, dwExStyle: 0x{:X}) -> Handle: 0x{:X}", funcName, className, windowName, dwStyle, dwExStyle, hwnd), CATEGORY_WINDOW);
	return hwnd;
}


/**
 * @brief Logs a default window procedure call and returns zero.
 * @param proc Process handling the guest call.
 * @param funcName API name used for logging.
 */
void APIHooks::Common::DefWindowProcImpl(WindowsProcess& proc, const std::string& funcName) {
	uint64_t hWnd = proc.GetFunctionArgument(0);
	uint32_t msg = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t wParam = proc.GetFunctionArgument(2);
	uint64_t lParam = proc.GetFunctionArgument(3);

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hWnd: 0x{:X}, Msg: 0x{:X}, wParam: 0x{:X}, lParam: 0x{:X}) -> Result: 0", funcName, hWnd, msg, wParam, lParam), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}


/**
 * @brief Dispatches a guest message to its window procedure.
 * @param proc Process handling the guest call.
 * @param funcName API name used for logging.
 */
void APIHooks::Common::DispatchMessageImpl(WindowsProcess& proc, const std::string& funcName) {
	uint64_t lpMsg = proc.GetFunctionArgument(0);

	uint32_t hwnd = 0, message = 0;
	uint64_t wParam = 0, lParam = 0;
	if (lpMsg != 0) {
		if (proc.Is64Mode()) {
			MSG64 msg = proc.GetEngine()->ReadMemory<MSG64>(lpMsg);
			hwnd = static_cast<uint32_t>(msg.hwnd); message = msg.message; wParam = msg.wParam; lParam = msg.lParam;
		} else {
			MSG32 msg = proc.GetEngine()->ReadMemory<MSG32>(lpMsg);
			hwnd = msg.hwnd; message = msg.message; wParam = msg.wParam; lParam = msg.lParam;
		}
	}

	uint64_t result = 0;
	Handle* h = hwnd != 0 ? proc.windowsSystem->GetHandle(hwnd) : nullptr;
	if (message != WM_QUIT && h && h->type == Handle::Type::Window && h->payload) {
		auto* window = reinterpret_cast<WindowState*>(h->payload);
		if (window->wndProc != 0)
			result = proc.CallGuestCallback(window->wndProc, { hwnd, message, wParam, lParam });
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpMsg: 0x{:X} (hwnd: 0x{:X}, message: 0x{:X}, wParam: 0x{:X}, lParam: 0x{:X})) -> Result: 0x{:X}", funcName, lpMsg, hwnd, message, wParam, lParam, result), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}


/**
 * @brief Writes one queued message into a guest MSG (MSG32 or MSG64, per Is64Mode).
 * @param proc The WindowsProcess instance.
 * @param lpMsg The guest address of the destination MSG structure.
 * @param qmsg The queued message to write.
 */
void APIHooks::Common::WriteMsgToGuest(WindowsProcess& proc, uint64_t lpMsg, const WindowsThread::QueuedMessage& qmsg) {
	if (proc.Is64Mode()) {
		MSG64 msg{};
		msg.hwnd = qmsg.hwnd;
		msg.message = qmsg.message;
		msg.wParam = qmsg.wParam;
		msg.lParam = qmsg.lParam;
		proc.GetEngine()->WriteMemory<MSG64>(lpMsg, msg);
	} else {
		MSG32 msg{};
		msg.hwnd = qmsg.hwnd;
		msg.message = qmsg.message;
		msg.wParam = static_cast<uint32_t>(qmsg.wParam);
		msg.lParam = static_cast<uint32_t>(qmsg.lParam);
		proc.GetEngine()->WriteMemory<MSG32>(lpMsg, msg);
	}
}

/**
 * @brief Retrieves a queued message or waits for one.
 * @param proc Process handling the guest call.
 * @param funcName API name used for logging.
 */
void APIHooks::Common::GetMessageImpl(WindowsProcess& proc, const std::string& funcName) {
	uint64_t lpMsg = proc.GetFunctionArgument(0);
	uint64_t hWnd = proc.GetFunctionArgument(1);
	uint32_t wMsgFilterMin = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t wMsgFilterMax = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());
	if (!currentThread) return;

	if (currentThread->msgQueue.empty()) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpMsg: 0x{:X}, hWnd: 0x{:X}, wMsgFilterMin: 0x{:X}, wMsgFilterMax: 0x{:X}) -> Status: WAITING...", funcName, lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax), CATEGORY_WINDOW);
		currentThread->waitingForMessage = true;
		proc.GetEngine()->Stop();
		return;
	}

	WindowsThread::QueuedMessage qmsg = currentThread->msgQueue.front();
	currentThread->msgQueue.pop_front();

	if (lpMsg != 0) {
		WriteMsgToGuest(proc, lpMsg, qmsg);
		proc.InvokeHookChain(WH_GETMESSAGE, proc.GetCurrentThreadId(), { HC_ACTION, PM_REMOVE, lpMsg });
	}

	uint64_t result = qmsg.message == WM_QUIT ? 0 : 1;
	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpMsg: 0x{:X}, hWnd: 0x{:X}, wMsgFilterMin: 0x{:X}, wMsgFilterMax: 0x{:X}) -> hwnd: 0x{:X}, message: 0x{:X}, Result: {}", funcName, lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax, qmsg.hwnd, qmsg.message, result), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}


/**
 * @brief Inspects or removes a queued message without waiting.
 * @param proc Process handling the guest call.
 * @param funcName API name used for logging.
 */
void APIHooks::Common::PeekMessageImpl(WindowsProcess& proc, const std::string& funcName) {
	uint64_t lpMsg = proc.GetFunctionArgument(0);
	uint64_t hWnd = proc.GetFunctionArgument(1);
	uint32_t wMsgFilterMin = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t wMsgFilterMax = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t wRemoveMsg = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());
	if (!currentThread || currentThread->msgQueue.empty()) {
		proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpMsg: 0x{:X}, hWnd: 0x{:X}, wMsgFilterMin: 0x{:X}, wMsgFilterMax: 0x{:X}, wRemoveMsg: 0x{:X}) -> Result: 0 (empty queue)", funcName, lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax, wRemoveMsg), CATEGORY_WINDOW);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	WindowsThread::QueuedMessage qmsg = currentThread->msgQueue.front();
	bool remove = (wRemoveMsg & PM_REMOVE) != 0;
	if (remove) currentThread->msgQueue.pop_front();

	if (lpMsg != 0) {
		WriteMsgToGuest(proc, lpMsg, qmsg);
		proc.InvokeHookChain(WH_GETMESSAGE, proc.GetCurrentThreadId(), { HC_ACTION, static_cast<uint64_t>(remove ? PM_REMOVE : PM_NOREMOVE), lpMsg });
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpMsg: 0x{:X}, hWnd: 0x{:X}, wMsgFilterMin: 0x{:X}, wMsgFilterMax: 0x{:X}, wRemoveMsg: 0x{:X}) -> hwnd: 0x{:X}, message: 0x{:X}, Result: 1", funcName, lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax, wRemoveMsg, qmsg.hwnd, qmsg.message), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}


/**
 * @brief Queues a message for the owner of a window.
 * @param proc Process handling the guest call.
 * @param funcName API name used for logging.
 */
void APIHooks::Common::PostMessageImpl(WindowsProcess& proc, const std::string& funcName) {
	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t msg = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t wParam = proc.GetFunctionArgument(2);
	uint64_t lParam = proc.GetFunctionArgument(3);

	WindowsThread* target = nullptr;
	if (hWnd != 0) {
		Handle* h = proc.windowsSystem->GetHandle(hWnd);
		if (h && h->type == Handle::Type::Window && h->payload) {
			auto* window = reinterpret_cast<WindowState*>(h->payload);
			target = proc.GetThread(window->ownerTid);
		}
	}

	bool success = target != nullptr;
	if (success) target->msgQueue.push_back({ hWnd, msg, wParam, lParam });
	else proc.lastError = ERROR_INVALID_WINDOW_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hWnd: 0x{:X}, Msg: 0x{:X}, wParam: 0x{:X}, lParam: 0x{:X}) -> Success: {}", funcName, hWnd, msg, wParam, lParam, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Queues a message for the specified thread.
 * @param proc The process handling the guest call.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::PostThreadMessageImpl(WindowsProcess& proc, const std::string& funcName) {
	uint32_t idThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t msg = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t wParam = proc.GetFunctionArgument(2);
	uint64_t lParam = proc.GetFunctionArgument(3);

	WindowsThread* target = proc.GetThread(idThread);
	bool success = target != nullptr;
	if (success) target->msgQueue.push_back({ 0, msg, wParam, lParam });
	else proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(idThread: {}, Msg: 0x{:X}, wParam: 0x{:X}, lParam: 0x{:X}) -> Success: {}", funcName, idThread, msg, wParam, lParam, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Registers a guest window class and returns its atom.
 * @param proc The process handling the guest call.
 * @param funcName The API name used for logging.
 * @param isWide Whether the class name uses wide characters.
 */
void APIHooks::Common::RegisterClassExImpl(WindowsProcess& proc, const std::string& funcName, bool isWide) {
	uint64_t lpwcx = proc.GetFunctionArgument(0);

	uint64_t wndProc = 0, hInstance = 0, lpszClassNamePtr = 0;
	uint32_t style = 0;
	if (lpwcx != 0) {
		if (proc.Is64Mode()) {
			WNDCLASSEXA64 wc = proc.GetEngine()->ReadMemory<WNDCLASSEXA64>(lpwcx);
			wndProc = wc.lpfnWndProc; hInstance = wc.hInstance; style = wc.style; lpszClassNamePtr = wc.lpszClassName;
		} else {
			WNDCLASSEXA32 wc = proc.GetEngine()->ReadMemory<WNDCLASSEXA32>(lpwcx);
			wndProc = wc.lpfnWndProc; hInstance = wc.hInstance; style = wc.style; lpszClassNamePtr = wc.lpszClassName;
		}
	}

	std::string className = lpszClassNamePtr != 0 ? (isWide ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszClassNamePtr)) : proc.ReadNullTerminatedString(lpszClassNamePtr)) : "";

	uint32_t atom = 0;
	if (!className.empty()) {
		WindowClassState state;
		state.hInstance = hInstance;
		state.style = style;
		state.wndProc = wndProc;
		proc.windowClasses[className] = state;

		atom = static_cast<uint32_t>(std::hash<std::string>{}(className) & 0x3FFF) + 0xC000;
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpwcx: 0x{:X} (lpszClassName: \"{}\", lpfnWndProc: 0x{:X}, style: 0x{:X})) -> Atom: 0x{:X}", funcName, lpwcx, className, wndProc, style, atom), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), atom);
}

/**
 * @brief Calls the target window procedure with a message.
 * @param proc The process handling the guest call.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::SendMessageImpl(WindowsProcess& proc, const std::string& funcName) {
	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t msg = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t wParam = proc.GetFunctionArgument(2);
	uint64_t lParam = proc.GetFunctionArgument(3);

	uint64_t result = 0;
	Handle* h = hWnd != 0 ? proc.windowsSystem->GetHandle(hWnd) : nullptr;
	if (h && h->type == Handle::Type::Window && h->payload) {
		auto* window = reinterpret_cast<WindowState*>(h->payload);
		if (window->wndProc != 0)
			result = proc.CallGuestCallback(window->wndProc, { hWnd, msg, wParam, lParam });
	} else {
		proc.lastError = ERROR_INVALID_WINDOW_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hWnd: 0x{:X}, Msg: 0x{:X}, wParam: 0x{:X}, lParam: 0x{:X}) -> Result: 0x{:X}", funcName, hWnd, msg, wParam, lParam, result), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Reports the virtual display adapter to the guest.
 * @param proc The process handling the guest call.
 * @param funcName The API name used for logging.
 * @param isWide Whether to write a wide-character structure.
 */
void APIHooks::Common::EnumDisplayDevicesImpl(WindowsProcess& proc, const std::string& funcName, bool isWide) {
	uint64_t lpDevice = proc.GetFunctionArgument(0);
	uint32_t iDevNum = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpDisplayDevice = proc.GetFunctionArgument(2);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	// Single virtual adapter, no monitors — only iDevNum 0 against the root (lpDevice == NULL) exists
	bool success = lpDevice == 0 && iDevNum == 0 && lpDisplayDevice != 0;
	if (success) {
		if (isWide) {
			DISPLAY_DEVICEW dd{};
			dd.cb = sizeof(DISPLAY_DEVICEW);
			WString name = Utils::StringToWString("\\\\.\\DISPLAY1");
			WString str = Utils::StringToWString("Virtual Display Adapter");
			std::copy_n(name.c_str(), std::min(name.size() + 1, std::size(dd.DeviceName)), dd.DeviceName);
			std::copy_n(str.c_str(), std::min(str.size() + 1, std::size(dd.DeviceString)), dd.DeviceString);
			dd.StateFlags = DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE;
			proc.GetEngine()->WriteMemory<DISPLAY_DEVICEW>(lpDisplayDevice, dd);
		} else {
			DISPLAY_DEVICEA dd{};
			dd.cb = sizeof(DISPLAY_DEVICEA);
			std::string name = "\\\\.\\DISPLAY1";
			std::string str = "Virtual Display Adapter";
			std::copy_n(name.c_str(), std::min(name.size() + 1, std::size(dd.DeviceName)), dd.DeviceName);
			std::copy_n(str.c_str(), std::min(str.size() + 1, std::size(dd.DeviceString)), dd.DeviceString);
			dd.StateFlags = DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE;
			proc.GetEngine()->WriteMemory<DISPLAY_DEVICEA>(lpDisplayDevice, dd);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpDevice: 0x{:X}, iDevNum: {}, lpDisplayDevice: 0x{:X}, dwFlags: 0x{:X}) -> Success: {}", funcName, lpDevice, iDevNum, lpDisplayDevice, dwFlags, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Maps supported virtual key requests using the input code.
 * @param proc The process handling the guest call.
 * @param funcName The API name used for logging.
 * @param uCode The virtual key or scan code to map.
 * @param uMapType The requested mapping direction.
 */
void APIHooks::Common::MapVirtualKeyImpl(WindowsProcess& proc, const std::string& funcName, uint32_t uCode, uint32_t uMapType) {
	// Real VK_A-VK_Z/VK_0-VK_9 already equal their ASCII values, and this engine tracks no
	// per-key scan-code table, so identity is a faithful stand-in across every MAPVK_* direction
	uint32_t result;
	switch (uMapType) {
		case MAPVK_VK_TO_VSC:
		case MAPVK_VSC_TO_VK:
		case MAPVK_VK_TO_CHAR:
		case MAPVK_VSC_TO_VK_EX:
		case MAPVK_VK_TO_VSC_EX:
			result = uCode;
			break;
		default:
			result = 0;
			break;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(uCode: 0x{:X}, uMapType: {}) -> Result: 0x{:X}", funcName, uCode, uMapType, result), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Updates window procedure or indexed window data.
 * @param proc The process handling the guest call.
 * @param funcName The API name used for logging.
 */
void APIHooks::Common::SetWindowLongImpl(WindowsProcess& proc, const std::string& funcName) {
	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	int32_t nIndex = static_cast<int32_t>(proc.GetFunctionArgument(1));
	bool isPtr = funcName.find("Ptr") != std::string::npos;
	uint64_t dwNewLong = proc.GetFunctionArgument(2);
	if (!isPtr) dwNewLong = static_cast<uint32_t>(dwNewLong); // Non-Ptr A/W entry points only ever carry a 32-bit LONG

	Handle* h = proc.windowsSystem->GetHandle(hWnd);
	bool success = h && h->type == Handle::Type::Window && h->payload;

	uint64_t oldValue = 0;
	if (success) {
		auto* window = reinterpret_cast<WindowState*>(h->payload);
		if (nIndex == GWLP_WNDPROC) {
			oldValue = window->wndProc;
			window->wndProc = dwNewLong;
		} else {
			auto it = window->extraData.find(nIndex);
			oldValue = it != window->extraData.end() ? static_cast<uint64_t>(it->second) : 0;
			window->extraData[nIndex] = static_cast<int64_t>(dwNewLong);
		}
	} else {
		proc.lastError = ERROR_INVALID_WINDOW_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(hWnd: 0x{:X}, nIndex: {}, dwNewLong: 0x{:X}) -> Previous: 0x{:X}, Success: {}", funcName, hWnd, nIndex, dwNewLong, oldValue, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? oldValue : 0);
}

/**
 * @brief Hook for FindWindowA/W/ExA/ExW — shared implementation.
 * @param proc The WindowsProcess instance.
 * @param funcName The name of the function for logging.
 * @param isEx True when the Ex variant is called (4 parameters).
 */
void APIHooks::Common::FindWindowImpl(WindowsProcess& proc, const std::string& funcName, bool isEx) {
	uint64_t lpClassNameArg = proc.GetFunctionArgument(isEx ? 2 : 0);
	uint64_t lpWindowNameArg = proc.GetFunctionArgument(isEx ? 3 : 1);
	bool isWide = funcName.back() == 'W';

	std::string className = lpClassNameArg ? (isWide ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpClassNameArg)) : proc.ReadNullTerminatedString(lpClassNameArg)) : "";
	std::string windowName = lpWindowNameArg ? (isWide ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpWindowNameArg)) : proc.ReadNullTerminatedString(lpWindowNameArg)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(class: \"{}\", window: \"{}\") -> NULL", funcName, className, windowName), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("{}(\"{}\")", funcName, windowName.empty() ? className : windowName), nlohmann::json{
		{"api", funcName}, {"technique", "window_detection"}, {"class", className}, {"window", windowName}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Joins command-line arguments with spaces.
 * @param args The command-line arguments to join.
 * @return The joined command line.
 */
std::string APIHooks::Common::BuildCommandLine(const std::vector<std::string>& args) {
	std::string commandLine;

	for (size_t i = 0; i < args.size(); ++i) {
		if (i != 0)
			commandLine += ' ';

		commandLine += args[i];
	}

	return commandLine;
}

/**
 * @namespace
 * @brief Contains helpers for building environment blocks.
 */
namespace {

/**
 * @brief Merges default, system and process environment entries case-insensitively.
 * @param proc The process supplying system variables and overrides.
 * @return The merged environment entries.
 */
std::vector<std::pair<std::string, std::string>> BuildMergedEnvironmentEntries(const WindowsProcess& proc) {
	std::vector<std::pair<std::string, std::string>> entries = DefaultEnvironmentEntries(
		proc.windowsSystem ? proc.windowsSystem->systemInfo.userName : APIHooks::Common::FakeUserName());
	auto toUpper = [](const std::string& s) {
		std::string out = s;
		std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return std::toupper(c); });
		return out;
	};
	auto upsert = [&](const std::string& key, const std::string& value) {
		const std::string upperKey = toUpper(key);
		for (auto& entry : entries) {
			if (toUpper(entry.first) == upperKey) {
				entry.second = value;
				return;
			}
		}
		entries.emplace_back(key, value);
	};

	if (proc.windowsSystem) {
		for (const auto& [k, v] : proc.windowsSystem->systemInfo.environmentVariables)
			upsert(k, v);
	}
	for (const auto& [k, v] : proc.processInfo.envOverrides)
		upsert(k, v);

	return entries;
}
}

/**
 * @brief Allocates an ANSI environment block in guest memory.
 * @param proc The WindowsProcess instance.
 * @return The guest address of the allocated block.
 */
uint64_t APIHooks::Common::BuildEnvironmentStringsA(WindowsProcess& proc) {
	std::string block;
	for (const auto& [k, v] : BuildMergedEnvironmentEntries(proc)) {
		block += k + "=" + v;
		block.push_back('\0');
	}
	block.push_back('\0');

	uint64_t heapHandle = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	uint64_t address = proc.Is64Mode()
		? proc.heapManager64->Allocate(heapHandle, block.size())
		: proc.heapManager32->Allocate(heapHandle, block.size());

	proc.GetEngine()->WriteMemory(address, std::vector<uint8_t>(block.begin(), block.end()));
	return address;
}

/**
 * @brief Allocates a wide-character environment block in guest memory.
 * @param proc The WindowsProcess instance.
 * @return The guest address of the allocated block.
 */
uint64_t APIHooks::Common::BuildEnvironmentStringsW(WindowsProcess& proc) {
	WString block;
	for (const auto& [k, v] : BuildMergedEnvironmentEntries(proc)) {
		block += Utils::StringToWString(k + "=" + v);
		block.push_back(L'\0');
	}
	block.push_back(L'\0');

	uint64_t heapHandle = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	uint64_t address = proc.Is64Mode()
		? proc.heapManager64->Allocate(heapHandle, block.size() * sizeof(WChar))
		: proc.heapManager32->Allocate(heapHandle, block.size() * sizeof(WChar));

	std::vector<uint8_t> bytes(block.size() * sizeof(WChar));
	std::memcpy(bytes.data(), block.data(), bytes.size());
	proc.GetEngine()->WriteMemory(address, bytes);
	return address;
}

/**
 * @brief Parses a guest lpEnvironment block into "KEY=VALUE" strings.
 * @param proc The WindowsProcess instance.
 * @param address The guest address of the environment block, or 0 for an empty result.
 * @param wide True to read the block as consecutive null-terminated wide strings, false for ANSI.
 * @return The parsed "KEY=VALUE" entries, in block order, stopping at the block's terminating empty string.
 */
std::vector<std::string> APIHooks::Common::ParseEnvironmentBlock(WindowsProcess& proc, uint64_t address, bool wide) {
	std::vector<std::string> entries;
	if (address == 0) return entries;

	uint64_t cursor = address;
	size_t totalBytes = 0;
	for (size_t guard = 0; guard < kMaxGuestTableEntries; guard++) {
		std::string entry = wide
			? Utils::WStringToString(proc.ReadNullTerminatedWString(cursor))
			: proc.ReadNullTerminatedString(cursor);
		if (entry.empty()) break;
		if (entry.size() > kMaxGuestStringChars - totalBytes) break;

		totalBytes += entry.size();
		entries.push_back(entry);
		cursor += wide ? (entry.size() + 1) * sizeof(WChar) : entry.size() + 1;
	}

	return entries;
}

/**
 * @brief Sets the process error and returns zero to the guest.
 * @param proc The WindowsProcess instance.
 * @param errorCode The error code to set.
 */
void APIHooks::Common::Fail(WindowsProcess& proc, uint32_t errorCode) {
    proc.lastError = errorCode;
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Loads a DLL and records its module base in telemetry.
 * @param proc The WindowsProcess instance.
 * @param dllPath The path of the DLL to load.
 * @return The loaded module base, or zero if unresolved.
 */
uint64_t APIHooks::Common::LoadLibraryImpl(WindowsProcess& proc, const std::string& dllPath) {
	if (dllPath.empty())
		return 0;

	std::string normalizedName = dllPath;
	std::transform(normalizedName.begin(), normalizedName.end(), normalizedName.begin(), ::tolower);

	size_t slashPos = normalizedName.find_last_of("\\/");
	if (slashPos != std::string::npos)
		normalizedName = normalizedName.substr(slashPos + 1);

	if (normalizedName.size() >= 4 && normalizedName.substr(normalizedName.size() - 4) == ".dll")
		normalizedName = normalizedName.substr(0, normalizedName.size() - 4);

	proc.LoadDll(dllPath, proc.Is64Mode());

	auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;
	auto it = hookInfo.dllAddr.find(normalizedName);

	uint64_t moduleBase = it != hookInfo.dllAddr.end() ? it->second
		: (normalizedName.rfind("api-ms-win-", 0) == 0 || normalizedName.rfind("ext-ms-win-", 0) == 0
			? hookInfo.dllAddr[proc.ResolveApiSetTarget(normalizedName)] : 0);

	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("LoadLibrary \"{}\"", dllPath), nlohmann::json{
		{"api", "LoadLibrary"}, {"path", dllPath}, {"moduleBase", moduleBase}
	}.dump(), moduleBase);

	return moduleBase;
}

/**
 * @brief Rejects an unsupported registry hive operation.
 * @param proc The process handling the guest call.
 * @param funcName The API name used for logging.
 * @return STATUS_ACCESS_DENIED.
 */
uint32_t APIHooks::Common::NtRegistryHiveStub(WindowsProcess& proc, const std::string& funcName) {
	proc.LogProcess(LogLevel::CodeHook, std::format("{}(...) -> STATUS_ACCESS_DENIED (hive persistence unsupported)", funcName), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_ACCESS_DENIED);
	return 0xC0000022u;
}

/**
 * @brief Rejects a trace control operation.
 * @param proc The process handling the guest call.
 * @param funcName The API name used for logging.
 * @return ERROR_ACCESS_DENIED.
 */
uint32_t APIHooks::Common::TraceControlStub(WindowsProcess& proc, const std::string& funcName) {
	proc.LogProcess(LogLevel::CodeHook, std::format("{}(...) -> ERROR_ACCESS_DENIED", funcName), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(ERROR_ACCESS_DENIED));
	return ERROR_ACCESS_DENIED;
}
