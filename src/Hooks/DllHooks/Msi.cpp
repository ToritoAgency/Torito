#include <torito/Hooks/DllHooks/Msi.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <format>

/**
 * @brief Reports success when the requested package exists in the virtual filesystem.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Msi::MsiInstallProductA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_msiInstallProductA")) return;

	uint64_t szPackagePath = proc.GetFunctionArgument(0);
	std::string packagePath = szPackagePath != 0 ? proc.ReadNullTerminatedString(szPackagePath) : "";

	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	bool exists = !packagePath.empty() && vfs.FileExists(vfs.GetRealPath(packagePath));
	uint32_t result = exists ? ERROR_SUCCESS : ERROR_INSTALL_PACKAGE_OPEN_FAILED;

	proc.LogProcess(LogLevel::CodeHook, std::format("MsiInstallProductA(szPackagePath: \"{}\") -> Result: 0x{:X}", packagePath, result), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("MsiInstallProductA \"{}\"", packagePath), nlohmann::json{
		{"api", "MsiInstallProductA"}, {"path", packagePath}, {"success", exists}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Reports success when the requested package exists in the virtual filesystem.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Msi::MsiInstallProductW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_msiInstallProductW")) return;

	uint64_t szPackagePath = proc.GetFunctionArgument(0);
	std::string packagePath = szPackagePath != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(szPackagePath)) : "";

	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	bool exists = !packagePath.empty() && vfs.FileExists(vfs.GetRealPath(packagePath));
	uint32_t result = exists ? ERROR_SUCCESS : ERROR_INSTALL_PACKAGE_OPEN_FAILED;

	proc.LogProcess(LogLevel::CodeHook, std::format("MsiInstallProductW(szPackagePath: \"{}\") -> Result: 0x{:X}", packagePath, result), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("MsiInstallProductW \"{}\"", packagePath), nlohmann::json{
		{"api", "MsiInstallProductW"}, {"path", packagePath}, {"success", exists}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}
