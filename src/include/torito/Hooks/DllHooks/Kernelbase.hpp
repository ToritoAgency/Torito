#ifndef APIHOOKS_KERNELBASE_HPP
#define APIHOOKS_KERNELBASE_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Kernelbase
 * @brief Hooks for Kernelbase APIs.
 */
namespace Kernelbase {

/**
 * @brief Hook for LCMapStringEx.
 * @param proc The WindowsProcess instance.
 */
void LCMapStringEx(WindowsProcess& proc);

/**
 * @brief Hook for K32EnumProcesses.
 * @param proc The WindowsProcess instance.
 */
void K32EnumProcesses(WindowsProcess& proc);

/**
 * @brief Hook for SetThreadDescription.
 * @param proc The WindowsProcess instance.
 */
void SetThreadDescription(WindowsProcess& proc);

}
}

#endif
