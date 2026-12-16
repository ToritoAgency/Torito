#include <torito/Hooks/DllHooks/User32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Hook for SystemParametersInfoA/SystemParametersInfoW.
 * @param proc The WindowsProcess instance.
 * @param isWide True for SystemParametersInfoW, false for SystemParametersInfoA.
 */
void APIHooks::User32::SystemParametersInfo(WindowsProcess& proc, bool isWide) {
	uint32_t uiAction = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t uiParam = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t pvParam = proc.GetFunctionArgument(2);

	// No desktop or GDI state exists; acknowledge every action without modifying pvParam.
	(void)pvParam;

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(uiAction: 0x{:X}, uiParam: {}, pvParam: 0x{:X}) -> Success: 1", isWide ? "SystemParametersInfoW" : "SystemParametersInfoA", uiAction, uiParam, pvParam), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}

/**
 * @brief Hook for SystemParametersInfoA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SystemParametersInfoA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_systemParametersInfoA")) return;
	SystemParametersInfo(proc, false);
}

/**
 * @brief Hook for SystemParametersInfoW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SystemParametersInfoW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_systemParametersInfoW")) return;
	SystemParametersInfo(proc, true);
}

/**
 * @brief Hook for CallNextHookEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::CallNextHookEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_callNextHookEx")) return;

	uint64_t hhk = proc.GetFunctionArgument(0);
	int32_t nCode = static_cast<int32_t>(proc.GetFunctionArgument(1));
	uint64_t wParam = proc.GetFunctionArgument(2);
	uint64_t lParam = proc.GetFunctionArgument(3);

	uint64_t result = 0;
	if (!proc.activeHookCalls.empty()) {
		WindowsProcess::HookCallFrame frame = proc.activeHookCalls.back();
		std::vector<uint32_t> chain = proc.BuildHookChain(frame.hookType, frame.threadId);
		size_t nextIndex = frame.chainIndex + 1;

		if (nextIndex < chain.size()) {
			Handle* h = proc.windowsSystem->GetHandle(chain[nextIndex]);
			if (h && h->type == Handle::Type::Hook && h->payload) {
				auto* hookState = reinterpret_cast<HookState*>(h->payload);
				proc.activeHookCalls.push_back({ nextIndex, frame.hookType, frame.threadId });
				result = proc.CallGuestCallback(hookState->hookProc, { static_cast<uint64_t>(nCode), wParam, lParam });
				proc.activeHookCalls.pop_back();
			}
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("CallNextHookEx(hhk: 0x{:X}, nCode: {}, wParam: 0x{:X}, lParam: 0x{:X}) -> Result: 0x{:X}", hhk, nCode, wParam, lParam, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Hook for CreateWindowA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::CreateWindowA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createWindowA")) return;

	uint64_t lpClassName = proc.GetFunctionArgument(0);
	uint64_t lpWindowName = proc.GetFunctionArgument(1);
	uint32_t dwStyle = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	uint32_t hwnd = APIHooks::Common::CreateWindowExImpl(proc, "CreateWindowA", 0, lpClassName, lpWindowName, dwStyle, false);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hwnd);
}

/**
 * @brief Hook for CreateWindowW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::CreateWindowW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createWindowW")) return;

	uint64_t lpClassName = proc.GetFunctionArgument(0);
	uint64_t lpWindowName = proc.GetFunctionArgument(1);
	uint32_t dwStyle = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	uint32_t hwnd = APIHooks::Common::CreateWindowExImpl(proc, "CreateWindowW", 0, lpClassName, lpWindowName, dwStyle, true);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hwnd);
}

/**
 * @brief Hook for CreateWindowExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::CreateWindowExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createWindowExA")) return;

	uint32_t dwExStyle = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpClassName = proc.GetFunctionArgument(1);
	uint64_t lpWindowName = proc.GetFunctionArgument(2);
	uint32_t dwStyle = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	uint32_t hwnd = APIHooks::Common::CreateWindowExImpl(proc, "CreateWindowExA", dwExStyle, lpClassName, lpWindowName, dwStyle, false);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hwnd);
}

/**
 * @brief Hook for CreateWindowExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::CreateWindowExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_createWindowExW")) return;

	uint32_t dwExStyle = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpClassName = proc.GetFunctionArgument(1);
	uint64_t lpWindowName = proc.GetFunctionArgument(2);
	uint32_t dwStyle = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	uint32_t hwnd = APIHooks::Common::CreateWindowExImpl(proc, "CreateWindowExW", dwExStyle, lpClassName, lpWindowName, dwStyle, true);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hwnd);
}

/**
 * @brief Hook for DestroyWindow.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::DestroyWindow(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_destroyWindow")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	Handle* h = proc.windowsSystem->GetHandle(hWnd);
	bool success = h && h->type == Handle::Type::Window;

	if (success) proc.windowsSystem->CloseHandle(hWnd);
	else proc.lastError = ERROR_INVALID_WINDOW_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("DestroyWindow(hWnd: 0x{:X}) -> Success: {}", hWnd, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for DispatchMessageA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::DispatchMessageA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_dispatchMessageA")) return;
	APIHooks::Common::DispatchMessageImpl(proc, "DispatchMessageA");
}

/**
 * @brief Hook for DispatchMessageW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::DispatchMessageW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_dispatchMessageW")) return;
	APIHooks::Common::DispatchMessageImpl(proc, "DispatchMessageW");
}

/**
 * @brief Hook for GetMessageA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetMessageA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getMessageA")) return;
	APIHooks::Common::GetMessageImpl(proc, "GetMessageA");
}

/**
 * @brief Hook for GetMessageW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetMessageW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getMessageW")) return;
	APIHooks::Common::GetMessageImpl(proc, "GetMessageW");
}

/**
 * @brief Hook for GetProcessWindowStation.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetProcessWindowStation(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getProcessWindowStation")) return;

	uint32_t hWinSta = proc.windowsSystem->CreateHandle(Handle::Type::WindowStation, nullptr);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetProcessWindowStation() -> Handle: 0x{:X}", hWinSta), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)hWinSta);
}

/**
 * @brief Hook for MsgWaitForMultipleObjectsEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::MsgWaitForMultipleObjectsEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_msgWaitForMultipleObjectsEx")) return;

	uint32_t nCount = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t pHandles = proc.GetFunctionArgument(1);
	uint32_t dwMilliseconds = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t dwWakeMask = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t dwFlags = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	constexpr uint32_t kMwmoWaitAll = 0x1;
	constexpr uint32_t kMwmoAlertable = 0x2;
	bool bWaitAll = (dwFlags & kMwmoWaitAll) != 0;
	bool bAlertable = (dwFlags & kMwmoAlertable) != 0;

	// Any queued message satisfies the wait before the handle set; QS_* wake-mask bits are ignored.
	WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());
	if (currentThread && !currentThread->msgQueue.empty()) {
		uint32_t status = WAIT_OBJECT_0 + nCount;
		proc.LogProcess(LogLevel::CodeHook, std::format("MsgWaitForMultipleObjectsEx(nCount: {}, pHandles: 0x{:X}, dwMilliseconds: {}, dwWakeMask: 0x{:X}, dwFlags: 0x{:X}) -> Status: 0x{:X} (\"WAIT_OBJECT_0+nCount\", message available)", nCount, pHandles, dwMilliseconds, dwWakeMask, dwFlags, status), CATEGORY_SYNC);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
		return;
	}

	APIHooks::Common::WaitForMultipleObjectsImpl(proc, "MsgWaitForMultipleObjectsEx", nCount, pHandles, bWaitAll, dwMilliseconds, bAlertable);
}

/**
 * @brief Hook for PeekMessageA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::PeekMessageA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_peekMessageA")) return;
	APIHooks::Common::PeekMessageImpl(proc, "PeekMessageA");
}

/**
 * @brief Hook for PeekMessageW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::PeekMessageW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_peekMessageW")) return;
	APIHooks::Common::PeekMessageImpl(proc, "PeekMessageW");
}

/**
 * @brief Hook for PostMessageA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::PostMessageA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_postMessageA")) return;
	APIHooks::Common::PostMessageImpl(proc, "PostMessageA");
}

/**
 * @brief Hook for PostMessageW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::PostMessageW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_postMessageW")) return;
	APIHooks::Common::PostMessageImpl(proc, "PostMessageW");
}

/**
 * @brief Hook for PostQuitMessage.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::PostQuitMessage(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_postQuitMessage")) return;

	int32_t nExitCode = static_cast<int32_t>(proc.GetFunctionArgument(0));

	WindowsThread* currentThread = proc.GetThread(proc.GetCurrentThreadId());
	if (currentThread) currentThread->msgQueue.push_back({ 0, WM_QUIT, static_cast<uint64_t>(nExitCode), 0 });

	proc.LogProcess(LogLevel::CodeHook, std::format("PostQuitMessage(nExitCode: {})", nExitCode), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0); // Real PostQuitMessage is void; AX is left in a defined state purely for consistency with every other hook here
}

/**
 * @brief Hook for PostThreadMessageA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::PostThreadMessageA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_postThreadMessageA")) return;
	APIHooks::Common::PostThreadMessageImpl(proc, "PostThreadMessageA");
}

/**
 * @brief Hook for PostThreadMessageW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::PostThreadMessageW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_postThreadMessageW")) return;
	APIHooks::Common::PostThreadMessageImpl(proc, "PostThreadMessageW");
}

/**
 * @brief Hook for RegisterClassExA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::RegisterClassExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_registerClassExA")) return;
	APIHooks::Common::RegisterClassExImpl(proc, "RegisterClassExA", false);
}

/**
 * @brief Hook for RegisterClassExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::RegisterClassExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_registerClassExW")) return;
	APIHooks::Common::RegisterClassExImpl(proc, "RegisterClassExW", true);
}

/**
 * @brief Hook for SendMessageA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SendMessageA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sendMessageA")) return;
	APIHooks::Common::SendMessageImpl(proc, "SendMessageA");
}

/**
 * @brief Hook for SendMessageW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SendMessageW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sendMessageW")) return;
	APIHooks::Common::SendMessageImpl(proc, "SendMessageW");
}

/**
 * @brief Hook for SendMessageCallbackA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SendMessageCallbackA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sendMessageCallbackA")) return;

	uint64_t hwnd = proc.GetFunctionArgument(0);
	uint32_t msg = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	proc.LogProcess(LogLevel::CodeHook, std::format("SendMessageCallbackA(hwnd: 0x{:X}, msg: 0x{:X}) -> TRUE (stub)", hwnd, msg), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Hook for SendMessageTimeoutA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SendMessageTimeoutA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sendMessageTimeoutA")) return;

	uint64_t hwnd = proc.GetFunctionArgument(0);
	uint32_t msg = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	proc.LogProcess(LogLevel::CodeHook, std::format("SendMessageTimeoutA(hwnd: 0x{:X}, msg: 0x{:X}) -> 0 (timeout stub)", hwnd, msg), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Hook for SendNotifyMessageA / SendNotifyMessageW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SendNotifyMessage(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sendNotifyMessage")) return;

	uint64_t hwnd = proc.GetFunctionArgument(0);
	uint32_t msg = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	proc.LogProcess(LogLevel::CodeHook, std::format("SendNotifyMessage(hwnd: 0x{:X}, msg: 0x{:X}) -> TRUE (stub)", hwnd, msg), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Hook for SetWindowsHookExA/W.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetWindowsHookEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setWindowsHookEx")) return;

	int32_t idHook = static_cast<int32_t>(proc.GetFunctionArgument(0));
	uint64_t lpfn = proc.GetFunctionArgument(1);
	uint64_t hMod = proc.GetFunctionArgument(2);
	uint32_t dwThreadId = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	uint32_t handle = 0;
	if (lpfn != 0) {
		auto* hookState = new HookState();
		hookState->hookProc = lpfn;
		hookState->hookType = idHook;
		hookState->threadId = dwThreadId;

		handle = proc.windowsSystem->CreateHandle(Handle::Type::Hook, hookState);

		auto& chain = proc.hookChains[{ dwThreadId, idHook }];
		chain.insert(chain.begin(), handle); // newest hook first, per real SetWindowsHookEx chain order
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SetWindowsHookExA/W(idHook: {}, lpfn: 0x{:X}, hMod: 0x{:X}, dwThreadId: {}) -> Handle: 0x{:X}", idHook, lpfn, hMod, dwThreadId, handle), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handle);
}

/**
 * @brief Hook for TranslateMessage.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::TranslateMessage(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_translateMessage")) return;

	uint64_t lpMsg = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("TranslateMessage(lpMsg: 0x{:X}) -> Success: 0", lpMsg), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Hook for UnhookWindowsHookEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::UnhookWindowsHookEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_unhookWindowsHookEx")) return;

	uint32_t hhk = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	Handle* h = proc.windowsSystem->GetHandle(hhk);
	bool success = h && h->type == Handle::Type::Hook && h->payload;

	if (success) {
		auto* hookState = reinterpret_cast<HookState*>(h->payload);
		auto chainIt = proc.hookChains.find({ hookState->threadId, hookState->hookType });
		if (chainIt != proc.hookChains.end()) {
			auto& chain = chainIt->second;
			chain.erase(std::remove(chain.begin(), chain.end(), hhk), chain.end());
			if (chain.empty()) proc.hookChains.erase(chainIt);
		}
		proc.windowsSystem->CloseHandle(hhk);
	} else {
		proc.lastError = ERROR_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("UnhookWindowsHookEx(hhk: 0x{:X}) -> Success: {}", hhk, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for ExitWindowsEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::ExitWindowsEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_exitWindowsEx")) return;

	uint32_t uFlags = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t dwReason = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	proc.LogProcess(LogLevel::CodeHook, std::format("ExitWindowsEx(uFlags: 0x{:X}, dwReason: 0x{:X}) -> Success: 1", uFlags, dwReason), CATEGORY_WINDOW);
	proc.DispatchTelemetry(CATEGORY_WINDOW, "ExitWindowsEx", nlohmann::json{
		{"api", "ExitWindowsEx"}, {"flags", uFlags}, {"reason", dwReason}
	}.dump());

	proc.lastError = ERROR_SUCCESS;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);

	// Every ExitWindowsEx mode (logoff/shutdown/reboot/poweroff) ends the calling session; no
	// window-close/WM_QUERYENDSESSION broadcast model exists, so this mirrors InitiateSystemShutdownW
	proc.GetEngine()->Stop();
}

/**
 * @brief Hook for BringWindowToTop.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::BringWindowToTop(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_bringWindowToTop")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	Handle* h = proc.windowsSystem->GetHandle(hWnd);
	bool success = h && h->type == Handle::Type::Window;

	if (!success) proc.lastError = ERROR_INVALID_WINDOW_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("BringWindowToTop(hWnd: 0x{:X}) -> Success: {}", hWnd, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for CallWindowProcA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::CallWindowProcA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_callWindowProcA")) return;

	uint64_t lpPrevWndFunc = proc.GetFunctionArgument(0);
	uint64_t hWnd = proc.GetFunctionArgument(1);
	uint32_t msg = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t wParam = proc.GetFunctionArgument(3);
	uint64_t lParam = proc.GetFunctionArgument(4);

	uint64_t result = lpPrevWndFunc != 0 ? proc.CallGuestCallback(lpPrevWndFunc, { hWnd, msg, wParam, lParam }) : 0;

	proc.LogProcess(LogLevel::CodeHook, std::format("CallWindowProcA(lpPrevWndFunc: 0x{:X}, hWnd: 0x{:X}, Msg: 0x{:X}, wParam: 0x{:X}, lParam: 0x{:X}) -> Result: 0x{:X}", lpPrevWndFunc, hWnd, msg, wParam, lParam, result), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Hook for ChangeWindowMessageFilter.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::ChangeWindowMessageFilter(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_changeWindowMessageFilter")) return;

	uint32_t message = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t dwFlag = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	bool success = dwFlag == MSGFLT_ADD || dwFlag == MSGFLT_REMOVE;
	if (!success) proc.lastError = ERROR_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("ChangeWindowMessageFilter(message: 0x{:X}, dwFlag: 0x{:X}) -> Success: {}", message, dwFlag, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for EnumDesktopWindows.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::EnumDesktopWindows(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumDesktopWindows")) return;

	uint64_t hDesktop = proc.GetFunctionArgument(0);
	uint64_t lpfn = proc.GetFunctionArgument(1);
	uint64_t lParam = proc.GetFunctionArgument(2);

	std::vector<uint32_t> windows;
	for (const auto& [handleValue, handle] : proc.windowsSystem->handleTable)
		if (handle->type == Handle::Type::Window) windows.push_back(handleValue);

	bool success = true;
	if (lpfn != 0) {
		for (uint32_t hwnd : windows) {
			uint64_t keepGoing = proc.CallGuestCallback(lpfn, { hwnd, lParam });
			if (keepGoing == 0) { success = false; break; }
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("EnumDesktopWindows(hDesktop: 0x{:X}, lpfn: 0x{:X}, lParam: 0x{:X}) -> Windows: {}, Success: {}", hDesktop, lpfn, lParam, windows.size(), success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for EnumWindows.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::EnumWindows(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_enumWindows")) return;

	uint64_t lpEnumFunc = proc.GetFunctionArgument(0);
	uint64_t lParam = proc.GetFunctionArgument(1);

	std::vector<uint32_t> windows;
	for (const auto& [handleValue, handle] : proc.windowsSystem->handleTable)
		if (handle->type == Handle::Type::Window) windows.push_back(handleValue);

	bool success = true;
	if (lpEnumFunc != 0) {
		for (uint32_t hwnd : windows) {
			uint64_t keepGoing = proc.CallGuestCallback(lpEnumFunc, { hwnd, lParam });
			if (keepGoing == 0) { success = false; break; }
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("EnumWindows(lpEnumFunc: 0x{:X}, lParam: 0x{:X}) -> Windows: {}, Success: {}", lpEnumFunc, lParam, windows.size(), success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for GetCursorPos.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetCursorPos(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getCursorPos")) return;

	uint64_t lpPoint = proc.GetFunctionArgument(0);
	bool success = lpPoint != 0;

	if (success) {
		POINT_ pt{};
		pt.x = proc.cursorPosX;
		pt.y = proc.cursorPosY;
		proc.GetEngine()->WriteMemory<POINT_>(lpPoint, pt);
	} else {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetCursorPos(lpPoint: 0x{:X}) -> x: {}, y: {}, Success: {}", lpPoint, proc.cursorPosX, proc.cursorPosY, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for SetCursorPos.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetCursorPos(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setCursorPos")) return;

	int32_t x = static_cast<int32_t>(proc.GetFunctionArgument(0));
	int32_t y = static_cast<int32_t>(proc.GetFunctionArgument(1));

	proc.cursorPosX = x;
	proc.cursorPosY = y;

	proc.LogProcess(LogLevel::CodeHook, std::format("SetCursorPos(x: {}, y: {}) -> 1", x, y), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Hook for GetDesktopWindow.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetDesktopWindow(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getDesktopWindow")) return;

	if (proc.desktopWindowHandle == 0)
		proc.desktopWindowHandle = proc.windowsSystem->CreateHandle(Handle::Type::Window, nullptr);

	proc.LogProcess(LogLevel::CodeHook, std::format("GetDesktopWindow() -> Handle: 0x{:X}", proc.desktopWindowHandle), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)proc.desktopWindowHandle);
}

/**
 * @brief Hook for GetForegroundWindow.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetForegroundWindow(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getForegroundWindow")) return;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetForegroundWindow() -> Handle: 0x{:X}", proc.foregroundWindow), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)proc.foregroundWindow);
}

/**
 * @brief Hook for GetLastInputInfo.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetLastInputInfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getLastInputInfo")) return;

	uint64_t plii = proc.GetFunctionArgument(0);
	uint32_t cbSize = plii != 0 ? proc.GetEngine()->ReadMemory<LASTINPUTINFO>(plii).cbSize : 0;

	bool success = plii != 0 && cbSize == sizeof(LASTINPUTINFO);
	uint32_t tickCount = static_cast<uint32_t>(WindowsProcess::VirtualElapsedMs(proc));
	if (success) {
		LASTINPUTINFO lii{};
		lii.cbSize = cbSize;
		lii.dwTime = tickCount; // No idle input tracked — always reports "input just now"
		proc.GetEngine()->WriteMemory<LASTINPUTINFO>(plii, lii);
	} else if (plii != 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetLastInputInfo(plii: 0x{:X}) -> dwTime: {}, Success: {}", plii, tickCount, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for GetWindowDC.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetWindowDC(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getWindowDC")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	bool success = true;
	if (hWnd != 0) {
		Handle* h = proc.windowsSystem->GetHandle(hWnd);
		success = h && h->type == Handle::Type::Window;
	}

	uint64_t hdc = 0;
	if (success) hdc = proc.nextDeviceContextHandle++;
	else proc.lastError = ERROR_INVALID_WINDOW_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("GetWindowDC(hWnd: 0x{:X}) -> HDC: 0x{:X}", hWnd, hdc), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hdc);
}

/**
 * @brief Hook for SetFocus.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetFocus(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setFocus")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	bool success = hWnd == 0;
	if (!success) {
		Handle* h = proc.windowsSystem->GetHandle(hWnd);
		success = h && h->type == Handle::Type::Window;
	}

	uint32_t previous = proc.focusWindow;
	if (success) proc.focusWindow = hWnd;
	else proc.lastError = ERROR_INVALID_WINDOW_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("SetFocus(hWnd: 0x{:X}) -> Previous: 0x{:X}, Success: {}", hWnd, previous, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? (uint64_t)previous : 0);
}

/**
 * @brief Hook for SetForegroundWindow.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetForegroundWindow(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setForegroundWindow")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	Handle* h = proc.windowsSystem->GetHandle(hWnd);
	bool success = h && h->type == Handle::Type::Window;

	if (success) proc.foregroundWindow = hWnd;

	proc.LogProcess(LogLevel::CodeHook, std::format("SetForegroundWindow(hWnd: 0x{:X}) -> Success: {}", hWnd, success ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Hook for SetWindowLongA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetWindowLongA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setWindowLongA")) return;
	APIHooks::Common::SetWindowLongImpl(proc, "SetWindowLongA");
}

/**
 * @brief Hook for SetWindowLongPtrA.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetWindowLongPtrA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setWindowLongPtrA")) return;
	APIHooks::Common::SetWindowLongImpl(proc, "SetWindowLongPtrA");
}

/**
 * @brief Hook for SetWindowLongPtrW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetWindowLongPtrW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setWindowLongPtrW")) return;
	APIHooks::Common::SetWindowLongImpl(proc, "SetWindowLongPtrW");
}

/**
 * @brief Hook for SetWindowLongW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetWindowLongW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setWindowLongW")) return;
	APIHooks::Common::SetWindowLongImpl(proc, "SetWindowLongW");
}

/**
 * @brief Hook for ShowWindow.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::ShowWindow(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_showWindow")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	int32_t nCmdShow = static_cast<int32_t>(proc.GetFunctionArgument(1));

	Handle* h = proc.windowsSystem->GetHandle(hWnd);
	bool success = h && h->type == Handle::Type::Window && h->payload;

	bool wasVisible = false;
	if (success) {
		auto* window = reinterpret_cast<WindowState*>(h->payload);
		wasVisible = window->showCmd != SW_HIDE;
		window->showCmd = nCmdShow;
	} else {
		proc.lastError = ERROR_INVALID_WINDOW_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("ShowWindow(hWnd: 0x{:X}, nCmdShow: {}) -> WasVisible: {}", hWnd, nCmdShow, wasVisible ? 1 : 0), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), wasVisible ? 1 : 0);
}

/**
 * @brief Hook for GetDC.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetDC(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getDC")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t hdc = 0;

	if (hWnd == 0) {
		hdc = proc.nextDeviceContextHandle++;
	} else {
		Handle* h = proc.windowsSystem->GetHandle(hWnd);
		if (h && h->type == Handle::Type::Window) {
			hdc = proc.nextDeviceContextHandle++;
		} else {
			proc.lastError = ERROR_INVALID_WINDOW_HANDLE;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetDC(hWnd: 0x{:X}) -> HDC: 0x{:X}", hWnd, hdc), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hdc);
}

/**
 * @brief Hook for GetDCEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::GetDCEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getDCEx")) return;

	uint32_t hWnd = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t flags = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t hdc = 0;

	Handle* h = proc.windowsSystem->GetHandle(hWnd);
	if (h && h->type == Handle::Type::Window) {
		hdc = proc.nextDeviceContextHandle++;
	} else {
		proc.lastError = ERROR_INVALID_WINDOW_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("GetDCEx(hWnd: 0x{:X}, flags: 0x{:X}) -> HDC: 0x{:X}", hWnd, flags, hdc), CATEGORY_WINDOW);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hdc);
}

/**
 * @brief Hook for SetClipboardData.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::User32::SetClipboardData(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_setClipboardData")) return;

	uint32_t uFormat = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t hMem = proc.GetFunctionArgument(1);

	proc.LogProcess(LogLevel::CodeHook, std::format("SetClipboardData(uFormat: 0x{:X}, hMem: 0x{:X}) -> hMem: 0x{:X}", uFormat, hMem, hMem), CATEGORY_WINDOW);
	proc.DispatchTelemetry(CATEGORY_WINDOW, std::format("SetClipboardData(format: 0x{:X}, hMem: 0x{:X})", uFormat, hMem), nlohmann::json{
		{"api", "SetClipboardData"}, {"technique", "clipboard_write"}, {"format", uFormat}, {"hMem", hMem}
	});
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hMem);
}

