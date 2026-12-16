#ifndef APIHOOKS_VCRUNTIME140_HPP
#define APIHOOKS_VCRUNTIME140_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Vcruntime140
 * @brief Hooks for Vcruntime140 APIs.
 */
namespace Vcruntime140 {

/**
 * @brief Hook for __C_specific_handler.
 * @param proc The WindowsProcess instance.
 */
void CSpecificHandler(WindowsProcess& proc);

/**
 * @brief Hook for __CxxFrameHandler3.
 * @param proc The WindowsProcess instance.
 */
void CxxFrameHandler3(WindowsProcess& proc);

/**
 * @brief Hook for __CxxFrameHandler4.
 * @param proc The WindowsProcess instance.
 */
void CxxFrameHandler4(WindowsProcess& proc);

/**
 * @brief Hook for _CxxThrowException.
 * @param proc The WindowsProcess instance.
 */
void CxxThrowException(WindowsProcess& proc);

}
}

#endif
