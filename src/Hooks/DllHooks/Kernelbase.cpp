#include <torito/Hooks/DllHooks/Kernelbase.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Delegates process enumeration to the shared implementation.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernelbase::K32EnumProcesses(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_k32EnumProcesses")) return;
	APIHooks::Common::EnumProcessesImpl(proc, "K32EnumProcesses");
}

/**
 * @brief Maps guest text using the host locale API and writes the result to guest memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernelbase::LCMapStringEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_lCMapStringEx")) return;

	uint64_t lpLocaleName = proc.GetFunctionArgument(0);
	uint32_t dwMapFlags   = (uint32_t)proc.GetFunctionArgument(1);
	uint64_t lpSrcStr     = proc.GetFunctionArgument(2);
	int32_t  cchSrc       = (int32_t)proc.GetFunctionArgument(3);
	uint64_t lpDestStr    = proc.GetFunctionArgument(4);
	int32_t  cchDest      = (int32_t)proc.GetFunctionArgument(5);

	uint64_t lpVersionInformation = proc.GetFunctionArgument(6);
	uint64_t lpReserved   = proc.GetFunctionArgument(7);
	uint64_t sortHandle   = proc.GetFunctionArgument(8);

	WString localeName;
	if (lpLocaleName != 0) {
		localeName = proc.ReadNullTerminatedWString(lpLocaleName);
	}

	WString effectiveLocaleName = APIHooks::Common::ResolveEmulatedLocaleName(lpLocaleName, localeName);

	auto logResult = [&](int result) {
		proc.LogProcess(LogLevel::CodeHook, std::format("LCMapStringEx(lpLocaleName: 0x{:X} (L\"{}\"), dwMapFlags: 0x{:X}, lpSrcStr: 0x{:X}, cchSrc: {}, lpDestStr: 0x{:X}, cchDest: {}, lpVersionInformation: 0x{:X}, lpReserved: 0x{:X}, sortHandle: 0x{:X}) -> Characters written: {}", lpLocaleName, Utils::WStringToString(localeName), dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest, lpVersionInformation, lpReserved, sortHandle, result));
	};

	if (cchSrc < 0) {
		cchSrc = 0;
		try {
			bool terminated = false;
			while (static_cast<size_t>(cchSrc) < APIHooks::Common::kMaxGuestStringChars) {
				uint16_t wideChar = proc.GetEngine()->ReadMemory<uint16_t>(lpSrcStr + (static_cast<uint64_t>(cchSrc) * 2));
				cchSrc++;
				if (wideChar == 0) {
					terminated = true;
					break;
				}
			}

			if (!terminated)
				throw std::length_error("LCMapStringEx: unterminated guest source string.");
		}
		catch (const std::exception&) {
			proc.lastError = ERROR_INVALID_PARAMETER;
			logResult(0);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}
	}

	if (cchSrc == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (static_cast<size_t>(cchSrc) > APIHooks::Common::kMaxGuestStringChars || static_cast<size_t>(cchDest) > APIHooks::Common::kMaxGuestStringChars) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	std::vector<WChar> srcStr;

	try {
		srcStr.assign(static_cast<size_t>(cchSrc), L'\0');
		std::vector<uint8_t> srcBytes = proc.GetEngine()->ReadMemory(lpSrcStr, cchSrc * 2);
		std::memcpy(srcStr.data(), srcBytes.data(), srcBytes.size());
	}
	catch (const std::exception&) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	if (cchDest == 0 || lpDestStr == 0) {
		int hostResult = ::LCMapStringEx(
			effectiveLocaleName.c_str(),
			dwMapFlags,
			srcStr.data(),
			cchSrc,
			NULL,
			0,
			NULL,
			NULL,
			0
		);

		if (hostResult == 0) {
			proc.lastError = ::GetLastError();
			logResult(0);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}

		logResult(hostResult);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(hostResult));
		return;
	}

	int hostResult = 0;

	try {
		std::vector<WChar> destStr(static_cast<size_t>(cchDest));
		hostResult = ::LCMapStringEx(
			effectiveLocaleName.c_str(),
			dwMapFlags,
			srcStr.data(),
			cchSrc,
			destStr.data(),
			cchDest,
			NULL,
			NULL,
			0
		);

		if (hostResult == 0) {
			proc.lastError = ::GetLastError();
			logResult(0);
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
			return;
		}

		std::vector<uint8_t> destBytes(hostResult * sizeof(WChar));
		std::memcpy(destBytes.data(), destStr.data(), destBytes.size());
		proc.GetEngine()->WriteMemory(lpDestStr, destBytes);
	}
	catch (const std::exception&) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		logResult(0);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	logResult(hostResult);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(hostResult));
}

/**
 * @brief Logs the requested thread description and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Kernelbase::SetThreadDescription(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setThreadDescription")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint64_t lpThreadDescription = proc.GetFunctionArgument(1);
	std::string description = lpThreadDescription != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpThreadDescription)) : "";

	proc.LogProcess(LogLevel::CodeHook, std::format("SetThreadDescription(hThread: 0x{:X}, lpThreadDescription: \"{}\") -> S_OK", hThread, description), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), S_OK);
}
