#include <torito/Hooks/DllHooks/Rpcrt4.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <cstdio>
#include <format>

/**
 * @brief Parses a UUID string into guest memory.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Rpcrt4::UuidFromStringA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_uuidFromStringA")) return;

	uint64_t stringUuid = proc.GetFunctionArgument(0);
	uint64_t uuidAddr = proc.GetFunctionArgument(1);

	std::string uuidStr = stringUuid != 0 ? proc.ReadNullTerminatedString(stringUuid) : "";

	uint32_t d1 = 0; uint16_t d2 = 0, d3 = 0; uint8_t d4[8] = {};
	int parsed = std::sscanf(uuidStr.c_str(), "%8x-%4hx-%4hx-%2hhx%2hhx-%2hhx%2hhx%2hhx%2hhx%2hhx%2hhx",
		&d1, &d2, &d3, &d4[0], &d4[1], &d4[2], &d4[3], &d4[4], &d4[5], &d4[6], &d4[7]);
	bool success = parsed == 11;

	if (success && uuidAddr != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(uuidAddr + 0, d1);
		proc.GetEngine()->WriteMemory<uint16_t>(uuidAddr + 4, d2);
		proc.GetEngine()->WriteMemory<uint16_t>(uuidAddr + 6, d3);
		proc.GetEngine()->WriteMemory(uuidAddr + 8, std::vector<uint8_t>(d4, d4 + 8));
	}

	uint32_t status = success ? RPC_S_OK : RPC_S_INVALID_STRING_UUID;
	proc.LogProcess(LogLevel::CodeHook, std::format("UuidFromStringA(StringUuid: \"{}\") -> RPC Status: 0x{:X}", uuidStr, status), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}
