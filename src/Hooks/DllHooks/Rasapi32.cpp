#include <torito/Hooks/DllHooks/Rasapi32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Reports an invalid connection handle.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Rasapi32::RasConnectionNotificationW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_RasConnectionNotificationW")) return;

	uint64_t hrasconn = proc.GetFunctionArgument(0);
	proc.LogProcess(LogLevel::CodeHook, std::format("RasConnectionNotificationW(hrasconn: 0x{:X}) -> ERROR_INVALID_HANDLE", hrasconn));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 6u); // ERROR_INVALID_HANDLE
}

/**
 * @brief Reports that the entry name is valid.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Rasapi32::RasValidateEntryNameW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_RasValidateEntryNameW")) return;

	uint64_t lpszEntry = proc.GetFunctionArgument(1);
	std::string entry = lpszEntry != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszEntry)) : "";
	proc.LogProcess(LogLevel::CodeHook, std::format("RasValidateEntryNameW(lpszEntry: \"{}\") -> 0 (valid)", entry));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
