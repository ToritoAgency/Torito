#include <torito/Hooks/DllHooks/Msvcrt.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Records the command and reports that the command interpreter could not be started.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Msvcrt::System(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_system")) return;

	uint64_t command = proc.GetFunctionArgument(0);
	std::string commandStr = command != 0 ? proc.ReadNullTerminatedString(command) : "";

	// Child process spawning is not emulated. The CRT's system() returns -1 when the command
	// interpreter can't be found/started, which is the closest faithful match here
	constexpr int32_t kSystemFailure = -1;

	proc.LogProcess(LogLevel::CodeHook, std::format("system(command: \"{}\") -> Result: {} (not emulated)", commandStr, kSystemFailure), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("system \"{}\"", commandStr), nlohmann::json{
		{"api", "system"}, {"command", commandStr}, {"emulated", false}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<uint32_t>(kSystemFailure)));
}

/**
 * @brief Logs the requested random seed without changing a generator.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Msvcrt::Srand(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_srand")) return;

	uint32_t seed = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	proc.LogProcess(LogLevel::CodeHook, std::format("srand(seed: {})", seed));
}
