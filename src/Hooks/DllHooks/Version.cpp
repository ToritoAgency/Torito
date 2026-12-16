#include <torito/Hooks/DllHooks/Version.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @namespace anonymous
 * @brief Helpers for version resource lookup.
 */
namespace {

	/**
	 * @brief Resolves a guest file path to a loaded module base sharing its basename, for the version-resource hooks (real GetFileVersionInfo parses the target PE's resources directly; this engine reuses the resource walker already built for loaded modules).
	 * @param proc The WindowsProcess instance.
	 * @param fileName The guest file path, as passed to GetFileVersionInfoSizeW/GetFileVersionInfoW.
	 * @return The matching module's base address, or 0 if fileName does not name a currently loaded module.
	 */
	uint64_t ResolveVersionModuleBase(WindowsProcess& proc, const std::string& fileName) {
		std::filesystem::path p(fileName);
		std::string baseName = p.filename().string();
		std::transform(baseName.begin(), baseName.end(), baseName.begin(), ::tolower);

		for (const WindowsProcess::ModuleRange& module : proc.GetLoadedModuleRanges()) {
			std::string moduleName = module.name;
			std::transform(moduleName.begin(), moduleName.end(), moduleName.begin(), ::tolower);
			if (moduleName == baseName) return module.base;
		}
		return 0;
	}
}

/**
 * @brief Returns the loaded module version resource size.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Version::GetFileVersionInfoSizeW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileVersionInfoSizeW")) return;

	uint64_t lptstrFilename = proc.GetFunctionArgument(0);
	uint64_t lpdwHandle = proc.GetFunctionArgument(1);

	std::string fileName = lptstrFilename != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lptstrFilename)) : "";

	uint32_t size = 0;
	uint64_t moduleBase = ResolveVersionModuleBase(proc, fileName);
	if (moduleBase != 0) {
		uint64_t hRsrc = APIHooks::Common::FindResourceExImpl(proc, moduleBase, RT_VERSION, 1 /* MAKEINTRESOURCE(1) */, 0, false);
		if (hRsrc != 0) {
			try {
				auto dataEntry = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DATA_ENTRY>(hRsrc);
				size = dataEntry.Size;
			} catch (...) {
				size = 0;
			}
		}
	}

	if (lpdwHandle != 0) proc.GetEngine()->WriteMemory<uint32_t>(lpdwHandle, 0);
	if (size == 0) proc.lastError = ERROR_RESOURCE_DATA_NOT_FOUND;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetFileVersionInfoSizeW(lptstrFilename: 0x{:X} (\"{}\")) -> Size: {}", lptstrFilename, fileName, size), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), size);
}

/**
 * @brief Copies a loaded module version resource into guest memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Version::GetFileVersionInfoW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getFileVersionInfoW")) return;

	uint64_t lptstrFilename = proc.GetFunctionArgument(0);
	uint32_t dwHandle = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t dwLen = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t lpData = proc.GetFunctionArgument(3);

	std::string fileName = lptstrFilename != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lptstrFilename)) : "";

	bool success = false;
	uint64_t moduleBase = ResolveVersionModuleBase(proc, fileName);
	if (moduleBase != 0) {
		uint64_t hRsrc = APIHooks::Common::FindResourceExImpl(proc, moduleBase, RT_VERSION, 1 /* MAKEINTRESOURCE(1) */, 0, false);
		if (hRsrc != 0) {
			try {
				auto dataEntry = proc.GetEngine()->ReadMemory<IMAGE_RESOURCE_DATA_ENTRY>(hRsrc);
				uint32_t copySize = (std::min)(dataEntry.Size, dwLen);
				if (copySize > 0 && lpData != 0) {
					std::vector<uint8_t> bytes = proc.GetEngine()->ReadMemory(moduleBase + dataEntry.OffsetToData, copySize);
					proc.GetEngine()->WriteMemory(lpData, bytes);
				}
				success = true;
			} catch (...) {
				success = false;
			}
		}
	}

	if (!success) proc.lastError = ERROR_RESOURCE_DATA_NOT_FOUND;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetFileVersionInfoW(lptstrFilename: 0x{:X} (\"{}\"), dwHandle: {}, dwLen: {}, lpData: 0x{:X}) -> Success: {}", lptstrFilename, fileName, dwHandle, dwLen, lpData, success ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}
