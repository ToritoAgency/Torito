#include <torito/Hooks/DllHooks/Shlwapi.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Checks whether a file or directory exists in the virtual filesystem.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shlwapi::PathFileExistsA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_pathFileExistsA")) return;

	uint64_t pszPath = proc.GetFunctionArgument(0);
	std::string path = pszPath != 0 ? proc.ReadNullTerminatedString(pszPath) : "";

	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string realPath = vfs.GetRealPath(path);
	bool exists = !path.empty() && (vfs.FileExists(realPath) || vfs.DirectoryExists(realPath));

	proc.LogProcess(LogLevel::CodeHook, std::format("PathFileExistsA(pszPath: 0x{:X} (\"{}\")) -> Exists: {}", pszPath, path, exists ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), exists ? 1 : 0);
}

/**
 * @brief Compares prefixes of two strings without regard to case.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shlwapi::StrCmpNICW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_strCmpNICW")) return;

	uint64_t str1Addr = proc.GetFunctionArgument(0);
	uint64_t str2Addr = proc.GetFunctionArgument(1);
	int32_t cchCount = static_cast<int32_t>(proc.GetFunctionArgument(2));

	std::string str1 = str1Addr != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(str1Addr)) : "";
	std::string str2 = str2Addr != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(str2Addr)) : "";

	if (cchCount >= 0) { str1 = str1.substr(0, static_cast<size_t>(cchCount)); str2 = str2.substr(0, static_cast<size_t>(cchCount)); }
	std::string upper1 = str1, upper2 = str2;
	std::transform(upper1.begin(), upper1.end(), upper1.begin(), ::toupper);
	std::transform(upper2.begin(), upper2.end(), upper2.begin(), ::toupper);
	int32_t result = upper1.compare(upper2) < 0 ? -1 : (upper1.compare(upper2) > 0 ? 1 : 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("StrCmpNICW(str1: \"{}\", str2: \"{}\", cchCount: {}) -> {}", str1, str2, cchCount, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(result)));
}

/**
 * @brief Copies the URL unchanged or reports insufficient buffer space.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shlwapi::UrlCanonicalizeW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_urlCanonicalizeW")) return;

	uint64_t pszUrl = proc.GetFunctionArgument(0);
	uint64_t pszCanonicalized = proc.GetFunctionArgument(1);
	uint64_t pcchCanonicalized = proc.GetFunctionArgument(2);

	std::string url = pszUrl != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszUrl)) : "";
	// No real normalization (percent-decoding, dot-segment removal, scheme lowering) is performed
	// — the URL is passed through unchanged, which is sufficient for this engine's telemetry use
	uint32_t capacity = pcchCanonicalized != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(pcchCanonicalized) : 0;
	uint32_t needed = static_cast<uint32_t>(url.size()) + 1;

	uint32_t hresult;
	if (pszCanonicalized != 0 && capacity >= needed) {
		WString wide = Utils::StringToWString(url);
		std::vector<uint8_t> bytes((wide.size() + 1) * sizeof(WChar), 0);
		std::memcpy(bytes.data(), wide.data(), wide.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(pszCanonicalized, bytes);
		if (pcchCanonicalized != 0) proc.GetEngine()->WriteMemory<uint32_t>(pcchCanonicalized, static_cast<uint32_t>(url.size()));
		hresult = 0; // S_OK
	} else {
		if (pcchCanonicalized != 0) proc.GetEngine()->WriteMemory<uint32_t>(pcchCanonicalized, needed);
		hresult = 0x8007007Au; // E_NOT_SUFFICIENT_BUFFER (ERROR_INSUFFICIENT_BUFFER)
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("UrlCanonicalizeW(pszUrl: \"{}\") -> \"{}\" (HRESULT: 0x{:X})", url, url, hresult), CATEGORY_NETWORK);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(hresult));
}
