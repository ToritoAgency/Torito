#include <torito/Hooks/DllHooks/Ncrypt.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>

/**
 * @brief Allocates a synthetic key handle and records the requested algorithm.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ncrypt::NCryptCreatePersistedKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_nCryptCreatePersistedKey")) return;

	uint64_t hProvider = proc.GetFunctionArgument(0);
	uint64_t phKey = proc.GetFunctionArgument(1);
	uint64_t pszAlgId = proc.GetFunctionArgument(2);

	std::string algId = pszAlgId != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszAlgId)) : "";
	uint64_t handle = proc.nextCryptHandle++;
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NCryptCreatePersistedKey(hProvider: 0x{:X}, pszAlgId: \"{}\") -> Handle: 0x{:X}, Status: 0x0", hProvider, algId, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("NCryptCreatePersistedKey alg={}", algId), nlohmann::json{
		{"api", "NCryptCreatePersistedKey"}, {"algId", algId}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Allocates a synthetic key handle and records import telemetry.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ncrypt::NCryptImportKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_nCryptImportKey")) return;

	uint64_t hProvider = proc.GetFunctionArgument(0);
	uint64_t pszBlobType = proc.GetFunctionArgument(2);
	uint64_t pbData = proc.GetFunctionArgument(4);
	uint32_t cbData = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint64_t phKey = proc.GetFunctionArgument(6);

	std::string blobType = pszBlobType != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszBlobType)) : "";
	uint64_t handle = proc.nextCryptHandle++;
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NCryptImportKey(hProvider: 0x{:X}, blobType: \"{}\", cbData: {}) -> Handle: 0x{:X}, Status: 0x0", hProvider, blobType, cbData, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("NCryptImportKey type={}", blobType), nlohmann::json{
		{"api", "NCryptImportKey"}, {"blobType", blobType}, {"size", cbData}
	}.dump(), pbData);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Allocates a synthetic key handle and records the requested key name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ncrypt::NCryptOpenKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_nCryptOpenKey")) return;

	uint64_t hProvider = proc.GetFunctionArgument(0);
	uint64_t phKey = proc.GetFunctionArgument(1);
	uint64_t pszKeyName = proc.GetFunctionArgument(2);

	std::string keyName = pszKeyName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszKeyName)) : "";
	uint64_t handle = proc.nextCryptHandle++;
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NCryptOpenKey(hProvider: 0x{:X}, pszKeyName: \"{}\") -> Handle: 0x{:X}, Status: 0x0", hProvider, keyName, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("NCryptOpenKey name={}", keyName), nlohmann::json{
		{"api", "NCryptOpenKey"}, {"keyName", keyName}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Allocates a synthetic master-key handle and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ncrypt::SslGenerateMasterKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sslGenerateMasterKey")) return;

	uint64_t hSslProvider = proc.GetFunctionArgument(0);
	uint64_t phMasterKey = proc.GetFunctionArgument(3);
	uint64_t handle = proc.nextCryptHandle++;
	if (phMasterKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phMasterKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phMasterKey, static_cast<uint32_t>(handle));
	}
	proc.LogProcess(LogLevel::CodeHook, std::format("SslGenerateMasterKey(hSslProvider: 0x{:X}) -> Handle: 0x{:X}, Status: 0x0", hSslProvider, handle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Allocates a synthetic master-key handle and records import telemetry.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ncrypt::SslImportMasterKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sslImportMasterKey")) return;

	uint64_t hSslProvider = proc.GetFunctionArgument(0);
	uint64_t phMasterKey = proc.GetFunctionArgument(3);
	uint64_t handle = proc.nextCryptHandle++;
	if (phMasterKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phMasterKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phMasterKey, static_cast<uint32_t>(handle));
	}
	proc.LogProcess(LogLevel::CodeHook, std::format("SslImportMasterKey(hSslProvider: 0x{:X}) -> Handle: 0x{:X}, Status: 0x0", hSslProvider, handle));
	proc.DispatchTelemetry(CATEGORY_MODULE, "SslImportMasterKey", nlohmann::json{
		{"api", "SslImportMasterKey"}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
