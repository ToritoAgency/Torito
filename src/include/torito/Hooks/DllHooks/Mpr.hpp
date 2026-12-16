#ifndef APIHOOKS_MPR_HPP
#define APIHOOKS_MPR_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Mpr
 * @brief Hooks for Mpr APIs.
 */
namespace Mpr {

/**
 * @brief Hook for WNetAddConnection2A / WNetAddConnectionA.
 * @param proc The WindowsProcess instance.
 */
void WNetAddConnection(WindowsProcess& proc);

/**
 * @brief Hook for WNetCloseEnum.
 * @param proc The WindowsProcess instance.
 */
void WNetCloseEnum(WindowsProcess& proc);

/**
 * @brief Hook for WNetEnumResourceA.
 * @param proc The WindowsProcess instance.
 */
void WNetEnumResourceA(WindowsProcess& proc);

/**
 * @brief Hook for WNetGetProviderNameW.
 * @param proc The WindowsProcess instance.
 */
void WNetGetProviderNameW(WindowsProcess& proc);

/**
 * @brief Hook for WNetOpenEnumA.
 * @param proc The WindowsProcess instance.
 */
void WNetOpenEnumA(WindowsProcess& proc);

/**
 * @brief Hook for WNetUseConnectionW.
 * @param proc The WindowsProcess instance.
 */
void WNetUseConnectionW(WindowsProcess& proc);

}
}

#endif
