#include <torito/Hooks/DllHooks/Cryptnet.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Records the requested URL and reports success without retrieving an object.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Cryptnet::CryptRetrieveObjectByUrlW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cryptRetrieveObjectByUrlW")) return;

	uint64_t pszUrl = proc.GetFunctionArgument(0);
	uint32_t dwRetrievalFlags = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string url = pszUrl != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszUrl)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("CryptRetrieveObjectByUrlW(url: \"{}\", dwFlags: 0x{:X}) -> Success: 1 (stub)", url, dwRetrievalFlags), CATEGORY_MODULE);
	proc.DispatchTelemetry(CATEGORY_MODULE, std::format("CryptRetrieveObjectByUrlW url={}", url), nlohmann::json{
		{"api", "CryptRetrieveObjectByUrlW"}, {"url", url}, {"flags", dwRetrievalFlags}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}
