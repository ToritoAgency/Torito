#ifndef APIHOOKS_VERSION_HPP
#define APIHOOKS_VERSION_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Version
 * @brief Hooks for Version APIs.
 */
namespace Version {

/**
 * @brief Hook for GetFileVersionInfoSizeW.
 * @param proc The WindowsProcess instance.
 */
void GetFileVersionInfoSizeW(WindowsProcess& proc);

/**
 * @brief Hook for GetFileVersionInfoW.
 * @param proc The WindowsProcess instance.
 */
void GetFileVersionInfoW(WindowsProcess& proc);

}
}

#endif
