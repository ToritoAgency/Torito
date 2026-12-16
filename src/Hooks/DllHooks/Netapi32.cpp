#include <torito/Hooks/DllHooks/Netapi32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Reports an empty share enumeration.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Netapi32::NetShareEnum(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_netShareEnum")) return;

	uint64_t servername = proc.GetFunctionArgument(0);
	uint32_t level = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t bufptr = proc.GetFunctionArgument(2);
	uint64_t prefmaxlen = proc.GetFunctionArgument(3);
	uint64_t entriesread = proc.GetFunctionArgument(4);
	uint64_t totalentries = proc.GetFunctionArgument(5);
	uint64_t resume_handle = proc.GetFunctionArgument(6);

	// The host model has no shares, so return success with zero entries.
	constexpr uint32_t kNerrSuccess = 0;
	bool is64 = proc.Is64Mode();
	if (bufptr != 0) {
		if (is64) proc.GetEngine()->WriteMemory<uint64_t>(bufptr, 0);
		else proc.GetEngine()->WriteMemory<uint32_t>(bufptr, 0);
	}
	if (entriesread != 0) proc.GetEngine()->WriteMemory<uint32_t>(entriesread, 0);
	if (totalentries != 0) proc.GetEngine()->WriteMemory<uint32_t>(totalentries, 0);
	if (resume_handle != 0) proc.GetEngine()->WriteMemory<uint32_t>(resume_handle, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("NetShareEnum(servername: 0x{:X}, level: {}, bufptr: 0x{:X}, prefmaxlen: 0x{:X}) -> NET_API_STATUS: {} (0 shares)", servername, level, bufptr, prefmaxlen, kNerrSuccess), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "NetShareEnum() share enumeration", nlohmann::json{
		{"api", "NetShareEnum"}, {"technique", "share_enum"}, {"shareCount", 0}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(kNerrSuccess));
}

/**
 * @brief Reports that the requested share was not found.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Netapi32::NetShareGetInfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_netShareGetInfo")) return;

	uint64_t servername = proc.GetFunctionArgument(0);
	uint64_t netname = proc.GetFunctionArgument(1);
	uint32_t level = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t bufptr = proc.GetFunctionArgument(3);

	constexpr uint32_t kNerrNetNameNotFound = 2310;
	std::string shareName = netname != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(netname)) : "";
	if (bufptr != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(bufptr, 0);
		else proc.GetEngine()->WriteMemory<uint32_t>(bufptr, 0);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NetShareGetInfo(servername: 0x{:X}, netname: \"{}\", level: {}) -> NET_API_STATUS: {} (not found)", servername, shareName, level, kNerrNetNameNotFound), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(kNerrNetNameNotFound));
}

/**
 * @brief Reports membership in the WORKGROUP workgroup.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Netapi32::NetGetJoinInformation(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_netGetJoinInformation")) return;

	uint64_t lpNameBuffer = proc.GetFunctionArgument(1);
	uint64_t bufferType = proc.GetFunctionArgument(2);

	// This engine never joins a guest process to a domain — always report a workgroup
	static const WString kWorkgroup = Utils::StringToWString("WORKGROUP");
	size_t strBytes = (kWorkgroup.size() + 1) * sizeof(WChar);
	uint64_t nameAddr = APIHooks::Common::VirtualAllocImpl(proc, 0, Utils::AlignUp(strBytes, 0x1000), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (nameAddr != 0) {
		std::vector<uint8_t> bytes(strBytes, 0);
		std::memcpy(bytes.data(), kWorkgroup.data(), strBytes);
		proc.GetEngine()->WriteMemory(nameAddr, bytes);
	}

	if (lpNameBuffer != 0) proc.GetEngine()->WriteMemory<uint64_t>(lpNameBuffer, nameAddr);
	if (bufferType != 0) proc.GetEngine()->WriteMemory<uint32_t>(bufferType, 2u);

	proc.LogProcess(LogLevel::CodeHook, "NetGetJoinInformation(...) -> NERR_Success (WORKGROUP)", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
