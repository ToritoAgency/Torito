#ifndef APIHOOKS_SETUPAPI_HPP
#define APIHOOKS_SETUPAPI_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Setupapi
 * @brief Hooks for Setupapi APIs.
 */
namespace Setupapi {

/**
 * @brief Hook for SetupDiBuildDriverInfoList.
 * @param proc The WindowsProcess instance.
 */
void SetupDiBuildDriverInfoList(WindowsProcess& proc);

/**
 * @brief Hook for IsUserAdmin.
 * @param proc The WindowsProcess instance.
 */
void IsUserAdmin(WindowsProcess& proc);

/**
 * @brief Hook for SetupDiGetClassDevsA.
 * @param proc The WindowsProcess instance.
 */
void SetupDiGetClassDevsA(WindowsProcess& proc);

/**
 * @brief Hook for SetupDiGetClassDevsW.
 * @param proc The WindowsProcess instance.
 */
void SetupDiGetClassDevsW(WindowsProcess& proc);

/**
 * @brief Hook for SetupDiGetDeviceRegistryPropertyA.
 * @param proc The WindowsProcess instance.
 */
void SetupDiGetDeviceRegistryPropertyA(WindowsProcess& proc);

/**
 * @brief Hook for SetupDiGetDeviceRegistryPropertyW.
 * @param proc The WindowsProcess instance.
 */
void SetupDiGetDeviceRegistryPropertyW(WindowsProcess& proc);

}
}

#endif
