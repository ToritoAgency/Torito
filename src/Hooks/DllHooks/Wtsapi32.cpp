#include <torito/Hooks/DllHooks/Wtsapi32.hpp>
#include <torito/Hooks/DllHooks.hpp>

/**
 * @brief Hook for WTSEnumerateProcessesExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wtsapi32::WTSEnumerateProcessesExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_wTSEnumerateProcessesExW")) return;

	uint64_t ppProcessInfo = proc.GetFunctionArgument(3);
	uint64_t pCount = proc.GetFunctionArgument(4);

	if (ppProcessInfo != 0) proc.GetEngine()->WriteMemory<uint64_t>(ppProcessInfo, 0);
	if (pCount != 0) proc.GetEngine()->WriteMemory<uint32_t>(pCount, 0);

	proc.LogProcess(LogLevel::CodeHook, "WTSEnumerateProcessesExW(...) -> Success: 1 (0 processes)", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Hook for WTSEnumerateProcessesW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wtsapi32::WTSEnumerateProcessesW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_wTSEnumerateProcessesW")) return;

	uint64_t ppProcessInfo = proc.GetFunctionArgument(3);
	uint64_t pCount = proc.GetFunctionArgument(4);

	if (ppProcessInfo != 0) proc.GetEngine()->WriteMemory<uint64_t>(ppProcessInfo, 0);
	if (pCount != 0) proc.GetEngine()->WriteMemory<uint32_t>(pCount, 0);

	proc.LogProcess(LogLevel::CodeHook, "WTSEnumerateProcessesW(...) -> Success: 1 (0 processes)", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}
