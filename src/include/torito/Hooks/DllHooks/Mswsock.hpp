#ifndef APIHOOKS_MSWSOCK_HPP
#define APIHOOKS_MSWSOCK_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Mswsock
 * @brief Hooks for Mswsock APIs.
 */
namespace Mswsock {

/**
 * @brief Hook for ConnectEx.
 * @param proc The WindowsProcess instance.
 */
void ConnectEx(WindowsProcess& proc);

/**
 * @brief Hook for NSPStartup.
 * @param proc The WindowsProcess instance.
 */
void NSPStartup(WindowsProcess& proc);

/**
 * @brief Hook for TransmitFile.
 * @param proc The WindowsProcess instance.
 */
void TransmitFile(WindowsProcess& proc);

}
}

#endif
