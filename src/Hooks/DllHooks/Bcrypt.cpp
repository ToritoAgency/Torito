#include <torito/Hooks/DllHooks/Bcrypt.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>

/**
 * @brief Allocates a synthetic hash handle and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Bcrypt::BCryptCreateHash(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_bCryptCreateHash")) return;

	uint64_t hAlgorithm = proc.GetFunctionArgument(0);
	uint64_t phHash = proc.GetFunctionArgument(1);

	uint64_t handle = proc.nextCryptHandle++;
	if (phHash != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phHash, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phHash, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("BCryptCreateHash(hAlgorithm: 0x{:X}) -> Handle: 0x{:X}, Status: 0x0", hAlgorithm, handle), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Allocates a synthetic key handle and records import telemetry.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Bcrypt::BCryptImportKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_bCryptImportKey")) return;

	uint64_t hAlgorithm = proc.GetFunctionArgument(0);
	uint64_t pszBlobType = proc.GetFunctionArgument(2);
	uint64_t phKey = proc.GetFunctionArgument(3);
	uint64_t pbInput = proc.GetFunctionArgument(5);
	uint32_t cbInput = static_cast<uint32_t>(proc.GetFunctionArgument(6));

	std::string blobType = pszBlobType != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszBlobType)) : "";
	uint64_t handle = proc.nextCryptHandle++;
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("BCryptImportKey(hAlgorithm: 0x{:X}, blobType: \"{}\", cbInput: {}) -> Handle: 0x{:X}, Status: 0x0", hAlgorithm, blobType, cbInput, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("BCryptImportKey type={}", blobType), nlohmann::json{
		{"api", "BCryptImportKey"}, {"blobType", blobType}, {"size", cbInput}
	}.dump(), pbInput);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Allocates a synthetic key-pair handle and records import telemetry.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Bcrypt::BCryptImportKeyPair(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_bCryptImportKeyPair")) return;

	uint64_t hAlgorithm = proc.GetFunctionArgument(0);
	uint64_t pszBlobType = proc.GetFunctionArgument(2);
	uint64_t phKey = proc.GetFunctionArgument(3);
	uint64_t pbInput = proc.GetFunctionArgument(4);
	uint32_t cbInput = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string blobType = pszBlobType != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszBlobType)) : "";
	uint64_t handle = proc.nextCryptHandle++;
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("BCryptImportKeyPair(hAlgorithm: 0x{:X}, blobType: \"{}\", cbInput: {}) -> Handle: 0x{:X}, Status: 0x0", hAlgorithm, blobType, cbInput, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("BCryptImportKeyPair type={}", blobType), nlohmann::json{
		{"api", "BCryptImportKeyPair"}, {"blobType", blobType}, {"size", cbInput}
	}.dump(), pbInput);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Allocates a synthetic algorithm handle and records the requested algorithm.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Bcrypt::BCryptOpenAlgorithmProvider(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_bCryptOpenAlgorithmProvider")) return;

	uint64_t phAlgorithm = proc.GetFunctionArgument(0);
	uint64_t pszAlgId = proc.GetFunctionArgument(1);
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	std::string algId = pszAlgId != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszAlgId)) : "";
	uint64_t handle = proc.nextCryptHandle++;
	if (phAlgorithm != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phAlgorithm, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phAlgorithm, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("BCryptOpenAlgorithmProvider(pszAlgId: \"{}\", dwFlags: 0x{:X}) -> Handle: 0x{:X}, Status: 0x0", algId, dwFlags, handle), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("BCryptOpenAlgorithmProvider alg={}", algId), nlohmann::json{
		{"api", "BCryptOpenAlgorithmProvider"}, {"algId", algId}, {"flags", dwFlags}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
