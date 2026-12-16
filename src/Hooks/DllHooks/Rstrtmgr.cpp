#include <torito/Hooks/DllHooks/Rstrtmgr.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <format>

/**
 * @brief Creates an opaque session handle and writes a fixed session key.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Rstrtmgr::RmStartSession(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rmStartSession")) return;

	uint64_t sessionHandlePtr = proc.GetFunctionArgument(0);
	uint64_t strSessionKeyPtr = proc.GetFunctionArgument(2);

	// Restart Manager sessions are tracked purely as opaque handles here
	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::Job, nullptr);
	if (sessionHandlePtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(sessionHandlePtr, handle);
	if (strSessionKeyPtr != 0) {
		WString key = Utils::StringToWString("00000000-0000-0000-0000-000000000000");
		std::vector<uint8_t> bytes((key.size() + 1) * sizeof(WChar), 0);
		std::memcpy(bytes.data(), key.data(), key.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(strSessionKeyPtr, bytes);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RmStartSession(...) -> Session: 0x{:X} (ERROR_SUCCESS)", handle), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
