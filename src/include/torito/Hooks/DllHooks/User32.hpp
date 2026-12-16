#ifndef APIHOOKS_USER32_HPP
#define APIHOOKS_USER32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::User32
 * @brief Hooks for User32 APIs.
 */
namespace User32 {

/**
 * @brief Hook for SystemParametersInfoA/SystemParametersInfoW.
 * @param proc The WindowsProcess instance.
 * @param isWide True for SystemParametersInfoW, false for SystemParametersInfoA.
 */
void SystemParametersInfo(WindowsProcess& proc, bool isWide);

/**
 * @brief Hook for SystemParametersInfoA.
 * @param proc The WindowsProcess instance.
 */
void SystemParametersInfoA(WindowsProcess& proc);

/**
 * @brief Hook for SystemParametersInfoW.
 * @param proc The WindowsProcess instance.
 */
void SystemParametersInfoW(WindowsProcess& proc);

/**
 * @brief Hook for BringWindowToTop.
 * @param proc The WindowsProcess instance.
 */
void BringWindowToTop(WindowsProcess& proc);

/**
 * @brief Hook for CallNextHookEx.
 * @param proc The WindowsProcess instance.
 */
void CallNextHookEx(WindowsProcess& proc);

/**
 * @brief Hook for CallWindowProcA.
 * @param proc The WindowsProcess instance.
 */
void CallWindowProcA(WindowsProcess& proc);

/**
 * @brief Hook for ChangeWindowMessageFilter.
 * @param proc The WindowsProcess instance.
 */
void ChangeWindowMessageFilter(WindowsProcess& proc);

/**
 * @brief Hook for CreateWindowA.
 * @param proc The WindowsProcess instance.
 */
void CreateWindowA(WindowsProcess& proc);

/**
 * @brief Hook for CreateWindowW.
 * @param proc The WindowsProcess instance.
 */
void CreateWindowW(WindowsProcess& proc);

/**
 * @brief Hook for CreateWindowExA.
 * @param proc The WindowsProcess instance.
 */
void CreateWindowExA(WindowsProcess& proc);

/**
 * @brief Hook for CreateWindowExW.
 * @param proc The WindowsProcess instance.
 */
void CreateWindowExW(WindowsProcess& proc);

/**
 * @brief Hook for DestroyWindow.
 * @param proc The WindowsProcess instance.
 */
void DestroyWindow(WindowsProcess& proc);

/**
 * @brief Hook for DispatchMessageA.
 * @param proc The WindowsProcess instance.
 */
void DispatchMessageA(WindowsProcess& proc);

/**
 * @brief Hook for DispatchMessageW.
 * @param proc The WindowsProcess instance.
 */
void DispatchMessageW(WindowsProcess& proc);

/**
 * @brief Hook for EnumDesktopWindows.
 * @param proc The WindowsProcess instance.
 */
void EnumDesktopWindows(WindowsProcess& proc);

/**
 * @brief Hook for EnumWindows.
 * @param proc The WindowsProcess instance.
 */
void EnumWindows(WindowsProcess& proc);

/**
 * @brief Hook for GetCursorPos.
 * @param proc The WindowsProcess instance.
 */
void GetCursorPos(WindowsProcess& proc);

/**
 * @brief Hook for SetCursorPos.
 * @param proc The WindowsProcess instance.
 */
void SetCursorPos(WindowsProcess& proc);

/**
 * @brief Hook for GetDC.
 * @param proc The WindowsProcess instance.
 */
void GetDC(WindowsProcess& proc);

/**
 * @brief Hook for GetDCEx.
 * @param proc The WindowsProcess instance.
 */
void GetDCEx(WindowsProcess& proc);

/**
 * @brief Hook for GetDesktopWindow.
 * @param proc The WindowsProcess instance.
 */
void GetDesktopWindow(WindowsProcess& proc);

/**
 * @brief Hook for GetForegroundWindow.
 * @param proc The WindowsProcess instance.
 */
void GetForegroundWindow(WindowsProcess& proc);

/**
 * @brief Hook for GetLastInputInfo.
 * @param proc The WindowsProcess instance.
 */
void GetLastInputInfo(WindowsProcess& proc);

/**
 * @brief Hook for GetMessageA.
 * @param proc The WindowsProcess instance.
 */
void GetMessageA(WindowsProcess& proc);

/**
 * @brief Hook for GetMessageW.
 * @param proc The WindowsProcess instance.
 */
void GetMessageW(WindowsProcess& proc);

/**
 * @brief Hook for GetProcessWindowStation.
 * @param proc The WindowsProcess instance.
 */
void GetProcessWindowStation(WindowsProcess& proc);

/**
 * @brief Hook for GetWindowDC.
 * @param proc The WindowsProcess instance.
 */
void GetWindowDC(WindowsProcess& proc);

/**
 * @brief Hook for MsgWaitForMultipleObjectsEx.
 * @param proc The WindowsProcess instance.
 */
void MsgWaitForMultipleObjectsEx(WindowsProcess& proc);

/**
 * @brief Hook for PeekMessageA.
 * @param proc The WindowsProcess instance.
 */
void PeekMessageA(WindowsProcess& proc);

/**
 * @brief Hook for PeekMessageW.
 * @param proc The WindowsProcess instance.
 */
void PeekMessageW(WindowsProcess& proc);

/**
 * @brief Hook for PostMessageA.
 * @param proc The WindowsProcess instance.
 */
void PostMessageA(WindowsProcess& proc);

/**
 * @brief Hook for PostMessageW.
 * @param proc The WindowsProcess instance.
 */
void PostMessageW(WindowsProcess& proc);

/**
 * @brief Hook for PostQuitMessage.
 * @param proc The WindowsProcess instance.
 */
void PostQuitMessage(WindowsProcess& proc);

/**
 * @brief Hook for PostThreadMessageA.
 * @param proc The WindowsProcess instance.
 */
void PostThreadMessageA(WindowsProcess& proc);

/**
 * @brief Hook for PostThreadMessageW.
 * @param proc The WindowsProcess instance.
 */
void PostThreadMessageW(WindowsProcess& proc);

/**
 * @brief Hook for RegisterClassExA.
 * @param proc The WindowsProcess instance.
 */
void RegisterClassExA(WindowsProcess& proc);

/**
 * @brief Hook for RegisterClassExW.
 * @param proc The WindowsProcess instance.
 */
void RegisterClassExW(WindowsProcess& proc);

/**
 * @brief Hook for SendMessageA.
 * @param proc The WindowsProcess instance.
 */
void SendMessageA(WindowsProcess& proc);

/**
 * @brief Hook for SendMessageW.
 * @param proc The WindowsProcess instance.
 */
void SendMessageW(WindowsProcess& proc);

/**
 * @brief Hook for SendMessageCallbackA.
 * @param proc The WindowsProcess instance.
 */
void SendMessageCallbackA(WindowsProcess& proc);

/**
 * @brief Hook for SendMessageTimeoutA.
 * @param proc The WindowsProcess instance.
 */
void SendMessageTimeoutA(WindowsProcess& proc);

/**
 * @brief Hook for SendNotifyMessageA / SendNotifyMessageW.
 * @param proc The WindowsProcess instance.
 */
void SendNotifyMessage(WindowsProcess& proc);

/**
 * @brief Hook for SetClipboardData.
 * @param proc The WindowsProcess instance.
 */
void SetClipboardData(WindowsProcess& proc);

/**
 * @brief Hook for SetFocus.
 * @param proc The WindowsProcess instance.
 */
void SetFocus(WindowsProcess& proc);

/**
 * @brief Hook for SetForegroundWindow.
 * @param proc The WindowsProcess instance.
 */
void SetForegroundWindow(WindowsProcess& proc);

/**
 * @brief Hook for SetWindowLongA.
 * @param proc The WindowsProcess instance.
 */
void SetWindowLongA(WindowsProcess& proc);

/**
 * @brief Hook for SetWindowLongPtrA.
 * @param proc The WindowsProcess instance.
 */
void SetWindowLongPtrA(WindowsProcess& proc);

/**
 * @brief Hook for SetWindowLongPtrW.
 * @param proc The WindowsProcess instance.
 */
void SetWindowLongPtrW(WindowsProcess& proc);

/**
 * @brief Hook for SetWindowLongW.
 * @param proc The WindowsProcess instance.
 */
void SetWindowLongW(WindowsProcess& proc);

/**
 * @brief Hook for SetWindowsHookExA/W.
 * @param proc The WindowsProcess instance.
 */
void SetWindowsHookEx(WindowsProcess& proc);

/**
 * @brief Hook for ShowWindow.
 * @param proc The WindowsProcess instance.
 */
void ShowWindow(WindowsProcess& proc);

/**
 * @brief Hook for TranslateMessage.
 * @param proc The WindowsProcess instance.
 */
void TranslateMessage(WindowsProcess& proc);

/**
 * @brief Hook for UnhookWindowsHookEx.
 * @param proc The WindowsProcess instance.
 */
void UnhookWindowsHookEx(WindowsProcess& proc);

/**
 * @brief Hook for ExitWindowsEx.
 * @param proc The WindowsProcess instance.
 */
void ExitWindowsEx(WindowsProcess& proc);

}
}

#endif
