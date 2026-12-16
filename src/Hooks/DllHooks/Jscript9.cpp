#include <torito/Hooks/DllHooks/Jscript9.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Clears the result and reports that no JavaScript context exists.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Jscript9::JsParseScript(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_jsParseScript")) return;

	uint64_t script = proc.GetFunctionArgument(0);
	uint64_t sourceContext = proc.GetFunctionArgument(1);
	uint64_t sourceUrl = proc.GetFunctionArgument(2);
	uint64_t result = proc.GetFunctionArgument(3);

	std::string scriptText = script != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(script)) : "";
	std::string url = sourceUrl != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(sourceUrl)) : "";
	APIHooks::Common::WriteNullOutPointer(proc, result);

	// No Chakra JsRT runtime is hosted in this sandbox: parsing always fails as if JsCreateRuntime
	// was never called on this thread
	uint32_t errorCode = 0x10000u; // JsErrorNoCurrentContext

	proc.LogProcess(LogLevel::CodeHook, std::format("JsParseScript(sourceContext: 0x{:X}, sourceUrl: \"{}\", script: \"{}\") -> JsErrorNoCurrentContext",
		sourceContext, url, scriptText.substr(0, 256)), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), errorCode);
}

/**
 * @brief Clears the result and reports that no JavaScript context exists.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Jscript9::JsRunScript(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_jsRunScript")) return;

	uint64_t script = proc.GetFunctionArgument(0);
	uint64_t sourceContext = proc.GetFunctionArgument(1);
	uint64_t sourceUrl = proc.GetFunctionArgument(2);
	uint64_t result = proc.GetFunctionArgument(3);

	std::string scriptText = script != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(script)) : "";
	std::string url = sourceUrl != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(sourceUrl)) : "";
	APIHooks::Common::WriteNullOutPointer(proc, result);

	uint32_t errorCode = 0x10000u; // JsErrorNoCurrentContext

	proc.LogProcess(LogLevel::CodeHook, std::format("JsRunScript(sourceContext: 0x{:X}, sourceUrl: \"{}\", script: \"{}\") -> JsErrorNoCurrentContext",
		sourceContext, url, scriptText.substr(0, 256)), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), errorCode);
}
