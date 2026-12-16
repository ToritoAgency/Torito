#ifndef APIHOOKS_SHELL32_HPP
#define APIHOOKS_SHELL32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Shell32
 * @brief Hooks for Shell32 APIs.
 */
namespace Shell32 {

/**
 * @brief Hook for CommandLineToArgvW.
 * @param proc The WindowsProcess instance.
 */
void CommandLineToArgvW(WindowsProcess& proc);

/**
 * @brief Hook for ShellExecuteA.
 * @param proc The WindowsProcess instance.
 */
void ShellExecuteA(WindowsProcess& proc);

/**
 * @brief Hook for ShellExecuteExA/ShellExecuteExW.
 * @param proc The WindowsProcess instance.
 * @param isWide True for ShellExecuteExW, false for ShellExecuteExA.
 */
void ShellExecuteEx(WindowsProcess& proc, bool isWide);

/**
 * @brief Hook for ShellExecuteExA.
 * @param proc The WindowsProcess instance.
 */
void ShellExecuteExA(WindowsProcess& proc);

/**
 * @brief Hook for ShellExecuteExW.
 * @param proc The WindowsProcess instance.
 */
void ShellExecuteExW(WindowsProcess& proc);

/**
 * @brief Hook for SHGetFileInfoW.
 * @param proc The WindowsProcess instance.
 */
void ShGetFileInfoW(WindowsProcess& proc);

/**
 * @brief Hook for SHGetFolderPathW.
 * @param proc The WindowsProcess instance.
 */
void ShGetFolderPathW(WindowsProcess& proc);

/**
 * @brief Hook for SHGetKnownFolderPath.
 * @param proc The WindowsProcess instance.
 */
void ShGetKnownFolderPath(WindowsProcess& proc);

}
}

#endif
