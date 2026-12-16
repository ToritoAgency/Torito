#include <torito/Hooks/DllHooks/Mpr.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Records the requested connection and reports a bad network name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mpr::WNetAddConnection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WNetAddConnection")) return;

	uint64_t lpLocalName = proc.GetFunctionArgument(2);
	std::string localName = lpLocalName != 0 ? proc.ReadNullTerminatedString(lpLocalName) : "";
	proc.LogProcess(LogLevel::CodeHook, std::format("WNetAddConnection(LocalName: \"{}\") -> ERROR_BAD_NET_NAME", localName), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("WNetAddConnection \"{}\"", localName), nlohmann::json{
		{"api", "WNetAddConnection"}, {"local", localName}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 67u); // ERROR_BAD_NET_NAME
}

/**
 * @brief Logs the enumeration handle and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mpr::WNetCloseEnum(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WNetCloseEnum")) return;

	uint64_t hEnum = proc.GetFunctionArgument(0);
	proc.LogProcess(LogLevel::CodeHook, std::format("WNetCloseEnum(hEnum: 0x{:X}) -> NO_ERROR", hEnum));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Reports that no network resources remain.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mpr::WNetEnumResourceA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WNetEnumResourceA")) return;

	uint64_t hEnum = proc.GetFunctionArgument(0);
	proc.LogProcess(LogLevel::CodeHook, std::format("WNetEnumResourceA(hEnum: 0x{:X}) -> ERROR_NO_MORE_ITEMS", hEnum));
	proc.lastError = 259u;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 259u); // ERROR_NO_MORE_ITEMS
}

/**
 * @brief Reports that no network is available.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mpr::WNetGetProviderNameW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WNetGetProviderNameW")) return;

	uint32_t dwNetType = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	proc.LogProcess(LogLevel::CodeHook, std::format("WNetGetProviderNameW(dwNetType: 0x{:X}) -> ERROR_NO_NETWORK", dwNetType));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1222u); // ERROR_NO_NETWORK
}

/**
 * @brief Reports that no network is available for enumeration.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mpr::WNetOpenEnumA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WNetOpenEnumA")) return;

	uint32_t dwScope = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	proc.LogProcess(LogLevel::CodeHook, std::format("WNetOpenEnumA(dwScope: {}) -> ERROR_NO_NETWORK", dwScope));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1222u);
}

/**
 * @brief Reports that no network is available for the connection.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mpr::WNetUseConnectionW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WNetUseConnectionW")) return;

	proc.LogProcess(LogLevel::CodeHook, "WNetUseConnectionW() -> ERROR_NO_NETWORK", CATEGORY_NETWORK);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1222u);
}
