#ifndef APIHOOKS_OLEAUT32_HPP
#define APIHOOKS_OLEAUT32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Oleaut32
 * @brief Hooks for Oleaut32 APIs.
 */
namespace Oleaut32 {

/**
 * @brief Hook for SysAllocString.
 * @param proc The WindowsProcess instance.
 */
void SysAllocString(WindowsProcess& proc);

/**
 * @brief Hook for SysFreeString.
 * @param proc The WindowsProcess instance.
 */
void SysFreeString(WindowsProcess& proc);

/**
 * @brief Hook for VarBstrCat.
 * @param proc The WindowsProcess instance.
 */
void VarBstrCat(WindowsProcess& proc);

}
}

#endif
