#include <torito/Hooks/DllHooks/Gdi32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Records the requested transfer and reports failure without rendering.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Gdi32::BitBlt(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_bitBlt")) return;

	uint64_t hdcDest = proc.GetFunctionArgument(0);
	int32_t x = static_cast<int32_t>(proc.GetFunctionArgument(1));
	int32_t y = static_cast<int32_t>(proc.GetFunctionArgument(2));
	int32_t cx = static_cast<int32_t>(proc.GetFunctionArgument(3));
	int32_t cy = static_cast<int32_t>(proc.GetFunctionArgument(4));
	uint64_t hdcSrc = proc.GetFunctionArgument(5);
	uint32_t rop = static_cast<uint32_t>(proc.GetFunctionArgument(8));

	proc.LogProcess(LogLevel::CodeHook, std::format("BitBlt(hdcDest: 0x{:X}, x: {}, y: {}, cx: {}, cy: {}, hdcSrc: 0x{:X}, rop: 0x{:X}) -> FALSE (no GDI rendering)", hdcDest, x, y, cx, cy, hdcSrc, rop), CATEGORY_WINDOW);
	proc.DispatchTelemetry(CATEGORY_WINDOW, std::format("BitBlt({}x{} at {},{} rop:0x{:X})", cx, cy, x, y, rop), nlohmann::json{
		{"api", "BitBlt"}, {"technique", "screen_capture"}, {"cx", cx}, {"cy", cy}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Records the requested scaled transfer and reports failure without rendering.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Gdi32::StretchBlt(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_stretchBlt")) return;

	uint64_t hdcDest = proc.GetFunctionArgument(0);
	int32_t xDest = static_cast<int32_t>(proc.GetFunctionArgument(1));
	int32_t yDest = static_cast<int32_t>(proc.GetFunctionArgument(2));
	int32_t wDest = static_cast<int32_t>(proc.GetFunctionArgument(3));
	int32_t hDest = static_cast<int32_t>(proc.GetFunctionArgument(4));
	uint64_t hdcSrc = proc.GetFunctionArgument(5);
	int32_t wSrc = static_cast<int32_t>(proc.GetFunctionArgument(8));
	int32_t hSrc = static_cast<int32_t>(proc.GetFunctionArgument(9));
	uint32_t rop = static_cast<uint32_t>(proc.GetFunctionArgument(10));

	proc.LogProcess(LogLevel::CodeHook, std::format("StretchBlt(hdcDest: 0x{:X}, dest: {}x{} at {},{}, hdcSrc: 0x{:X}, src: {}x{}, rop: 0x{:X}) -> FALSE (no GDI rendering)", hdcDest, wDest, hDest, xDest, yDest, hdcSrc, wSrc, hSrc, rop), CATEGORY_WINDOW);
	proc.DispatchTelemetry(CATEGORY_WINDOW, std::format("StretchBlt({}x{} -> {}x{} rop:0x{:X})", wSrc, hSrc, wDest, hDest, rop), nlohmann::json{
		{"api", "StretchBlt"}, {"technique", "screen_capture"}, {"wDest", wDest}, {"hDest", hDest}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
