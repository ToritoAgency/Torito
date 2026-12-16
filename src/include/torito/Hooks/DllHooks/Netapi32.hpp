#ifndef APIHOOKS_NETAPI32_HPP
#define APIHOOKS_NETAPI32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Netapi32
 * @brief Hooks for Netapi32 APIs.
 */
namespace Netapi32 {

/**
 * @brief Hook for NetShareEnum.
 * @param proc The WindowsProcess instance.
 */
void NetShareEnum(WindowsProcess& proc);

/**
 * @brief Hook for NetShareGetInfo.
 * @param proc The WindowsProcess instance.
 */
void NetShareGetInfo(WindowsProcess& proc);

/**
 * @brief Hook for NetGetJoinInformation.
 * @param proc The WindowsProcess instance.
 */
void NetGetJoinInformation(WindowsProcess& proc);

}
}

#endif
