#include <torito/Hooks/DllHooks/Setupapi.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Reports an invalid device information set handle.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Setupapi::SetupDiBuildDriverInfoList(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setupDiBuildDriverInfoList")) return;

	uint64_t deviceInfoSet = proc.GetFunctionArgument(0);
	uint64_t deviceInfoData = proc.GetFunctionArgument(1);
	uint32_t driverType = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	// No SetupAPI device-information-set model exists in this engine (no SetupDiCreateDeviceInfoList/
	// SetupDiGetClassDevs backing state), so any HDEVINFO the guest passes is unrecognized
	proc.LogProcess(LogLevel::CodeHook, std::format("SetupDiBuildDriverInfoList(DeviceInfoSet: 0x{:X}, DeviceInfoData: 0x{:X}, DriverType: 0x{:X}) -> Success: 0 (ERROR_INVALID_HANDLE)", deviceInfoSet, deviceInfoData, driverType), CATEGORY_SERVICE);
	proc.lastError = ERROR_INVALID_HANDLE;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Reports a non-administrator identity.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Setupapi::IsUserAdmin(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_isUserAdmin")) return;
	// Matches this engine's fixed non-elevated identity elsewhere (getTokenInformationHook etc.)
	proc.LogProcess(LogLevel::CodeHook, "IsUserAdmin() -> Success: 0", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Creates a handle for an empty device information set.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Setupapi::SetupDiGetClassDevsA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setupDiGetClassDevsA")) return;
	// No PnP device tree is modeled — return an empty (but valid) device information set handle
	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::Device, nullptr);
	proc.LogProcess(LogLevel::CodeHook, std::format("SetupDiGetClassDevsA(...) -> Handle: 0x{:X} (empty set)", handle), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Creates a handle for an empty device information set.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Setupapi::SetupDiGetClassDevsW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setupDiGetClassDevsW")) return;
	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::Device, nullptr);
	proc.LogProcess(LogLevel::CodeHook, std::format("SetupDiGetClassDevsW(...) -> Handle: 0x{:X} (empty set)", handle), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Reports that the device property was not found.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Setupapi::SetupDiGetDeviceRegistryPropertyA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setupDiGetDeviceRegistryPropertyA")) return;
	// No enumerated device matches an empty device information set, so every property lookup fails
	proc.lastError = ERROR_NOT_FOUND;
	proc.LogProcess(LogLevel::CodeHook, "SetupDiGetDeviceRegistryPropertyA(...) -> Success: 0 (ERROR_INVALID_DATA)", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Reports that the device property was not found.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Setupapi::SetupDiGetDeviceRegistryPropertyW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setupDiGetDeviceRegistryPropertyW")) return;
	proc.lastError = ERROR_NOT_FOUND;
	proc.LogProcess(LogLevel::CodeHook, "SetupDiGetDeviceRegistryPropertyW(...) -> Success: 0 (ERROR_INVALID_DATA)", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
