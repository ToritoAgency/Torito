#ifndef APIHOOKS_WINHTTP_HPP
#define APIHOOKS_WINHTTP_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Winhttp
 * @brief Hooks for Winhttp APIs.
 */
namespace Winhttp {

/**
 * @brief Hook for WinHttpOpen.
 * @param proc The WindowsProcess instance.
 */
void WinHttpOpen(WindowsProcess& proc);

/**
 * @brief Hook for WinHttpConnect.
 * @param proc The WindowsProcess instance.
 */
void WinHttpConnect(WindowsProcess& proc);

/**
 * @brief Hook for WinHttpOpenRequest.
 * @param proc The WindowsProcess instance.
 */
void WinHttpOpenRequest(WindowsProcess& proc);

/**
 * @brief Hook for WinHttpQueryHeaders.
 * @param proc The WindowsProcess instance.
 */
void WinHttpQueryHeaders(WindowsProcess& proc);

}
}

#endif
