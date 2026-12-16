#include <torito/Hooks/DllHooks/Winmm.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Hook for timeGetTime (winmm) / TimeGetTime (kernel32).
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Winmm::TimeGetTime(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_timeGetTime")) return;

	uint32_t ms = static_cast<uint32_t>(WindowsProcess::VirtualElapsedMs(proc));

	proc.LogProcess(LogLevel::CodeHook, std::format("timeGetTime() -> {}", ms), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ms);
}

/**
 * @brief Hook for timeSetEvent (winmm).
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Winmm::TimeSetEvent(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_timeSetEvent")) return;

	uint32_t uDelay = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t uResolution = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t lpTimeProc = proc.GetFunctionArgument(2);

	proc.LogProcess(LogLevel::CodeHook, std::format("timeSetEvent(uDelay: {}, uResolution: {}, lpTimeProc: 0x{:X}) -> 1 (fake timer ID)", uDelay, uResolution, lpTimeProc), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}
