#include <torito/Hooks/DllHooks/Mswsock.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Records the socket and reports a refused connection.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mswsock::ConnectEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ConnectEx")) return;

	uint64_t s = proc.GetFunctionArgument(0);
	uint64_t pSockAddr = proc.GetFunctionArgument(1);
	proc.LogProcess(LogLevel::CodeHook, std::format("ConnectEx(s: 0x{:X}, name: 0x{:X}) -> FALSE (WSAECONNREFUSED)", s, pSockAddr), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("ConnectEx socket 0x{:X}", s), nlohmann::json{
		{"api", "ConnectEx"}, {"socket", s}
	}.dump());
	proc.lastError = 10061u;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u); // FALSE
}

/**
 * @brief Reports successful namespace provider startup without initializing a provider.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mswsock::NSPStartup(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_NSPStartup")) return;

	proc.LogProcess(LogLevel::CodeHook, "NSPStartup() -> 0 (success, stub)");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Records the requested transfer and reports success without sending data.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Mswsock::TransmitFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_TransmitFile")) return;

	uint64_t hSocket = proc.GetFunctionArgument(0);
	uint64_t hFile = proc.GetFunctionArgument(1);
	uint32_t nNumberOfBytesToWrite = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	proc.LogProcess(LogLevel::CodeHook, std::format("TransmitFile(hSocket: 0x{:X}, hFile: 0x{:X}, nBytes: {}) -> TRUE (stub)", hSocket, hFile, nNumberOfBytesToWrite), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("TransmitFile {} bytes via socket 0x{:X}", nNumberOfBytesToWrite, hSocket), nlohmann::json{
		{"api", "TransmitFile"}, {"socket", hSocket}, {"file", hFile}, {"size", nNumberOfBytesToWrite}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}
