#include <torito/Hooks/DllHooks/Winhttp.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Allocates a session handle and records connection settings.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Winhttp::WinHttpOpen(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WinHttpOpen")) return;

	uint64_t pszAgentW = proc.GetFunctionArgument(0);
	uint32_t dwAccessType = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	std::string agent = pszAgentW != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszAgentW)) : "";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("WinHttpOpen(pszAgentW: \"{}\", dwAccessType: {}) -> Handle: 0x{:X}", agent, dwAccessType, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("WinHttpOpen agent=\"{}\"", agent), nlohmann::json{
		{"api", "WinHttpOpen"}, {"agent", agent}, {"accessType", dwAccessType}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Allocates a connection handle and records the server.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Winhttp::WinHttpConnect(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WinHttpConnect")) return;

	uint64_t hSession = proc.GetFunctionArgument(0);
	uint64_t pszServerName = proc.GetFunctionArgument(1);
	uint32_t nServerPort = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	std::string server = pszServerName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszServerName)) : "";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("WinHttpConnect(hSession: 0x{:X}, server: \"{}:{}\") -> Handle: 0x{:X}", hSession, server, nServerPort, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("WinHttpConnect \"{}:{}\"", server, nServerPort), nlohmann::json{
		{"api", "WinHttpConnect"}, {"server", server}, {"port", nServerPort}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Allocates a request handle and records its method and path.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Winhttp::WinHttpOpenRequest(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WinHttpOpenRequest")) return;

	uint64_t hConnect = proc.GetFunctionArgument(0);
	uint64_t pszVerb = proc.GetFunctionArgument(1);
	uint64_t pszObjectName = proc.GetFunctionArgument(2);
	std::string verb = pszVerb != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszVerb)) : "GET";
	std::string path = pszObjectName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszObjectName)) : "/";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("WinHttpOpenRequest(hConnect: 0x{:X}, verb: \"{}\", path: \"{}\") -> Handle: 0x{:X}", hConnect, verb, path, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("WinHttpOpenRequest {} {}", verb, path), nlohmann::json{
		{"api", "WinHttpOpenRequest"}, {"verb", verb}, {"path", path}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Reports that the requested response header was not found.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Winhttp::WinHttpQueryHeaders(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WinHttpQueryHeaders")) return;

	uint64_t hRequest = proc.GetFunctionArgument(0);
	uint32_t dwInfoLevel = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	proc.LogProcess(LogLevel::CodeHook, std::format("WinHttpQueryHeaders(hRequest: 0x{:X}, dwInfoLevel: 0x{:X}) -> FALSE (stub)", hRequest, dwInfoLevel));
	proc.lastError = 12150u; // ERROR_WINHTTP_HEADER_NOT_FOUND
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
