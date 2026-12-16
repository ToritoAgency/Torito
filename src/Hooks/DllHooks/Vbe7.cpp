#include <torito/Hooks/DllHooks/Vbe7.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Hook for rtcCreateObject2.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Vbe7::RtcCreateObject2(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtcCreateObject2")) return;

	uint64_t progIdBstr = proc.GetFunctionArgument(0);
	uint64_t serverNameBstr = proc.GetFunctionArgument(1);
	uint64_t ppvObj = proc.GetFunctionArgument(2);

	std::string progId = APIHooks::Common::ReadBstr(proc, progIdBstr);
	std::string serverName = APIHooks::Common::ReadBstr(proc, serverNameBstr);
	APIHooks::Common::WriteNullOutPointer(proc, ppvObj);

	// VBA's CreateObject() wraps CoCreateInstance internally; same unregistered-class outcome
	int32_t hr = static_cast<int32_t>(0x80040154u); // REGDB_E_CLASSNOTREG

	proc.LogProcess(LogLevel::CodeHook, std::format("rtcCreateObject2(ProgId: \"{}\", ServerName: \"{}\") -> REGDB_E_CLASSNOTREG",
		progId, serverName), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}

/**
 * @brief Hook for rtcEnvironBstr.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Vbe7::RtcEnvironBstr(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtcEnvironBstr")) return;

	uint64_t nameBstr = proc.GetFunctionArgument(0);
	std::string name = APIHooks::Common::ReadBstr(proc, nameBstr);

	std::optional<std::string> value;
	if (auto it = proc.processInfo.envOverrides.find(name); it != proc.processInfo.envOverrides.end())
		value = it->second;
	else
		value = APIHooks::Common::LookupEnvironmentVariable(proc.windowsSystem->systemInfo, name);

	uint64_t hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	uint64_t resultBstr = APIHooks::Common::AllocBstr(proc, hHeap, value.value_or(""));

	proc.LogProcess(LogLevel::CodeHook, std::format("rtcEnvironBstr(Name: \"{}\") -> \"{}\"", name, value.value_or("")), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), resultBstr);
}
