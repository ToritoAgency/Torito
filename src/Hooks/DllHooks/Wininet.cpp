#include <torito/Hooks/DllHooks/Wininet.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Hook for InternetOpenA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::InternetOpenA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_InternetOpenA")) return;

	uint64_t lpszAgent = proc.GetFunctionArgument(0);
	uint32_t dwAccessType = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	std::string agent = lpszAgent != 0 ? proc.ReadNullTerminatedString(lpszAgent) : "";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("InternetOpenA(lpszAgent: \"{}\", dwAccessType: {}) -> Handle: 0x{:X}", agent, dwAccessType, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("InternetOpenA agent=\"{}\"", agent), nlohmann::json{
		{"api", "InternetOpenA"}, {"agent", agent}, {"accessType", dwAccessType}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for InternetOpenW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::InternetOpenW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_InternetOpenW")) return;

	uint64_t lpszAgent = proc.GetFunctionArgument(0);
	uint32_t dwAccessType = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	std::string agent = lpszAgent != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszAgent)) : "";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("InternetOpenW(lpszAgent: \"{}\", dwAccessType: {}) -> Handle: 0x{:X}", agent, dwAccessType, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("InternetOpenW agent=\"{}\"", agent), nlohmann::json{
		{"api", "InternetOpenW"}, {"agent", agent}, {"accessType", dwAccessType}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for InternetConnectA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::InternetConnectA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_InternetConnectA")) return;

	uint64_t hInternet = proc.GetFunctionArgument(0);
	uint64_t lpszServerName = proc.GetFunctionArgument(1);
	uint16_t nServerPort = static_cast<uint16_t>(proc.GetFunctionArgument(2));
	uint32_t dwService = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	std::string server = lpszServerName != 0 ? proc.ReadNullTerminatedString(lpszServerName) : "";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("InternetConnectA(hInternet: 0x{:X}, server: \"{}:{}\", service: {}) -> Handle: 0x{:X}", hInternet, server, nServerPort, dwService, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("InternetConnectA \"{}:{}\"", server, nServerPort), nlohmann::json{
		{"api", "InternetConnectA"}, {"server", server}, {"port", nServerPort}, {"service", dwService}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for InternetConnectW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::InternetConnectW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_InternetConnectW")) return;

	uint64_t hInternet = proc.GetFunctionArgument(0);
	uint64_t lpszServerName = proc.GetFunctionArgument(1);
	uint16_t nServerPort = static_cast<uint16_t>(proc.GetFunctionArgument(2));
	uint32_t dwService = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	std::string server = lpszServerName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszServerName)) : "";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("InternetConnectW(hInternet: 0x{:X}, server: \"{}:{}\", service: {}) -> Handle: 0x{:X}", hInternet, server, nServerPort, dwService, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("InternetConnectW \"{}:{}\"", server, nServerPort), nlohmann::json{
		{"api", "InternetConnectW"}, {"server", server}, {"port", nServerPort}, {"service", dwService}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for HttpOpenRequestA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::HttpOpenRequestA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_HttpOpenRequestA")) return;

	uint64_t hConnect = proc.GetFunctionArgument(0);
	uint64_t lpszVerb = proc.GetFunctionArgument(1);
	uint64_t lpszObjectName = proc.GetFunctionArgument(2);
	std::string verb = lpszVerb != 0 ? proc.ReadNullTerminatedString(lpszVerb) : "GET";
	std::string path = lpszObjectName != 0 ? proc.ReadNullTerminatedString(lpszObjectName) : "/";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("HttpOpenRequestA(hConnect: 0x{:X}, verb: \"{}\", path: \"{}\") -> Handle: 0x{:X}", hConnect, verb, path, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("HttpOpenRequestA {} {}", verb, path), nlohmann::json{
		{"api", "HttpOpenRequestA"}, {"verb", verb}, {"path", path}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for HttpOpenRequestW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::HttpOpenRequestW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_HttpOpenRequestW")) return;

	uint64_t hConnect = proc.GetFunctionArgument(0);
	uint64_t lpszVerb = proc.GetFunctionArgument(1);
	uint64_t lpszObjectName = proc.GetFunctionArgument(2);
	std::string verb = lpszVerb != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszVerb)) : "GET";
	std::string path = lpszObjectName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszObjectName)) : "/";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("HttpOpenRequestW(hConnect: 0x{:X}, verb: \"{}\", path: \"{}\") -> Handle: 0x{:X}", hConnect, verb, path, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("HttpOpenRequestW {} {}", verb, path), nlohmann::json{
		{"api", "HttpOpenRequestW"}, {"verb", verb}, {"path", path}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for HttpQueryInfoA / HttpQueryInfoW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::HttpQueryInfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_HttpQueryInfo")) return;

	uint64_t hRequest = proc.GetFunctionArgument(0);
	uint32_t dwInfoLevel = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	proc.LogProcess(LogLevel::CodeHook, std::format("HttpQueryInfo(hRequest: 0x{:X}, dwInfoLevel: 0x{:X}) -> FALSE (stub)", hRequest, dwInfoLevel));
	proc.lastError = 12150u; // ERROR_HTTP_HEADER_NOT_FOUND
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Hook for InternetOpenUrlA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::InternetOpenUrlA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_InternetOpenUrlA")) return;

	uint64_t lpszUrl = proc.GetFunctionArgument(1);
	std::string url = lpszUrl != 0 ? proc.ReadNullTerminatedString(lpszUrl) : "";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("InternetOpenUrlA(url: \"{}\") -> Handle: 0x{:X}", url, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("InternetOpenUrlA \"{}\"", url), nlohmann::json{
		{"api", "InternetOpenUrlA"}, {"url", url}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for InternetOpenUrlW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wininet::InternetOpenUrlW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_InternetOpenUrlW")) return;

	uint64_t lpszUrl = proc.GetFunctionArgument(1);
	std::string url = lpszUrl != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszUrl)) : "";
	uint64_t handle = proc.nextCryptHandle++;

	proc.LogProcess(LogLevel::CodeHook, std::format("InternetOpenUrlW(url: \"{}\") -> Handle: 0x{:X}", url, handle), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("InternetOpenUrlW \"{}\"", url), nlohmann::json{
		{"api", "InternetOpenUrlW"}, {"url", url}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}
