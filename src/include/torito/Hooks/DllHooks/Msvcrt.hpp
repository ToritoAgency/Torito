#ifndef APIHOOKS_MSVCRT_HPP
#define APIHOOKS_MSVCRT_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Msvcrt
 * @brief Hooks for Msvcrt APIs.
 */
namespace Msvcrt {

/**
 * @brief Hook for system.
 * @param proc The WindowsProcess instance.
 */
void System(WindowsProcess& proc);

/**
 * @brief Hook for srand.
 * @param proc The WindowsProcess instance.
 */
void Srand(WindowsProcess& proc);

}
}

#endif
