#include <torito/Hooks/DllHooks/Urlmon.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <format>

/**
 * @brief Reports that no URL cache entries match the search.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Urlmon::FindFirstUrlCacheEntryA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_FindFirstUrlCacheEntryA")) return;

	uint64_t lpszUrlSearchPattern = proc.GetFunctionArgument(0);
	std::string pattern = lpszUrlSearchPattern != 0 ? proc.ReadNullTerminatedString(lpszUrlSearchPattern) : "";
	proc.lastError = 259u; // ERROR_NO_MORE_ITEMS
	proc.LogProcess(LogLevel::CodeHook, std::format("FindFirstUrlCacheEntryA(pattern: \"{}\") -> NULL (ERROR_NO_MORE_ITEMS)", pattern));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u); // NULL
}

/**
 * @brief Reports that no further URL cache entries are available.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Urlmon::FindNextUrlCacheEntryA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_FindNextUrlCacheEntryA")) return;

	uint64_t hEnumHandle = proc.GetFunctionArgument(0);
	proc.lastError = 259u;
	proc.LogProcess(LogLevel::CodeHook, std::format("FindNextUrlCacheEntryA(hEnumHandle: 0x{:X}) -> FALSE (ERROR_NO_MORE_ITEMS)", hEnumHandle));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
