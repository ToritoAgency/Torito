#include <torito/Hooks/DllHooks/Crypt32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Allocates a synthetic public-key handle and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Crypt32::CryptImportPublicKeyInfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptImportPublicKeyInfo")) return;

	uint64_t hCryptProv = proc.GetFunctionArgument(0);
	uint32_t dwCertEncodingType = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t pInfo = proc.GetFunctionArgument(2);
	uint64_t phKey = proc.GetFunctionArgument(3);

	uint64_t handle = proc.nextCryptHandle++;
	if (phKey != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(phKey, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(phKey, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptImportPublicKeyInfo(hCryptProv: 0x{:X}, dwEncoding: 0x{:X}, pInfo: 0x{:X}) -> Handle: 0x{:X}, Success: 1", hCryptProv, dwCertEncodingType, pInfo, handle), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}
