#ifndef APIHOOKS_WSOCK32_HPP
#define APIHOOKS_WSOCK32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Wsock32
 * @brief Hooks for Wsock32 APIs.
 */
namespace Wsock32 {

/**
 * @brief Hook for wsock32!connect.
 * @param proc The WindowsProcess instance.
 */
void Wsock32Connect(WindowsProcess& proc);

/**
 * @brief Hook for wsock32!recv.
 * @param proc The WindowsProcess instance.
 */
void Wsock32Recv(WindowsProcess& proc);

/**
 * @brief Hook for wsock32!send.
 * @param proc The WindowsProcess instance.
 */
void Wsock32Send(WindowsProcess& proc);

}
}

#endif
