#include <torito/Hooks/DllHooks/Ole32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Reports that the program identifier has no class mapping.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Ole32::ClsidFromProgID(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_clsidFromProgID")) return;

	uint64_t lpszProgID = proc.GetFunctionArgument(0);
	uint64_t lpclsid = proc.GetFunctionArgument(1);

	std::string progId = lpszProgID != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszProgID)) : "";
	if (lpclsid != 0) proc.GetEngine()->WriteMemory<GUID>(lpclsid, GUID{});

	// No ProgID -> CLSID registry mapping is populated in this sandbox's HKEY_CLASSES_ROOT
	int32_t hr = static_cast<int32_t>(0x800401F3u); // CO_E_CLASSSTRING

	proc.LogProcess(LogLevel::CodeHook, std::format("CLSIDFromProgID(lpszProgID: \"{}\") -> CO_E_CLASSSTRING", progId), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}

/**
 * @brief Reports that the program identifier has no class mapping.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Ole32::ClsidFromProgIDEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_clsidFromProgIDEx")) return;

	uint64_t lpszProgID = proc.GetFunctionArgument(0);
	uint64_t lpclsid = proc.GetFunctionArgument(1);

	std::string progId = lpszProgID != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpszProgID)) : "";
	if (lpclsid != 0) proc.GetEngine()->WriteMemory<GUID>(lpclsid, GUID{});

	int32_t hr = static_cast<int32_t>(0x800401F3u); // CO_E_CLASSSTRING

	proc.LogProcess(LogLevel::CodeHook, std::format("CLSIDFromProgIDEx(lpszProgID: \"{}\") -> CO_E_CLASSSTRING", progId), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}

/**
 * @brief Reports a syntax error for the requested moniker.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Ole32::MkParseDisplayName(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_mkParseDisplayName")) return;

	uint64_t pszUserName = proc.GetFunctionArgument(1);
	uint64_t pchEaten = proc.GetFunctionArgument(2);
	uint64_t ppmk = proc.GetFunctionArgument(3);

	std::string userName = pszUserName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszUserName)) : "";
	if (pchEaten != 0) proc.GetEngine()->WriteMemory<uint32_t>(pchEaten, 0);
	APIHooks::Common::WriteNullOutPointer(proc, ppmk);

	// No moniker parser (file/item/class/composite) is implemented in this sandbox
	int32_t hr = static_cast<int32_t>(0x800401E4u); // MK_E_SYNTAX

	proc.LogProcess(LogLevel::CodeHook, std::format("MkParseDisplayName(pszUserName: \"{}\") -> MK_E_SYNTAX", userName), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}

/**
 * @brief Reports an OLE stream read failure.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Ole32::OleConvertOLESTREAMToIStorage(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_oleConvertOLESTREAMToIStorage")) return;

	uint64_t lpolestream = proc.GetFunctionArgument(0);
	uint64_t pstg = proc.GetFunctionArgument(1);

	// Legacy OLE1 -> OLE2 stream conversion is not implemented; fails as if the OLE1 stream's
	// Get callback returned an error reading the stream header
	int32_t hr = static_cast<int32_t>(0x800401C0u); // CONVERT10_E_OLESTREAM_GET

	proc.LogProcess(LogLevel::CodeHook, std::format("OleConvertOLESTREAMToIStorage(lpolestream: 0x{:X}, pstg: 0x{:X}) -> CONVERT10_E_OLESTREAM_GET",
		lpolestream, pstg), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}
