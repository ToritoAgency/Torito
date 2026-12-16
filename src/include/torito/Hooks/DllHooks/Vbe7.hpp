#ifndef APIHOOKS_VBE7_HPP
#define APIHOOKS_VBE7_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Vbe7
 * @brief Hooks for Vbe7 APIs.
 */
namespace Vbe7 {

/**
 * @brief Hook for rtcCreateObject2.
 * @param proc The WindowsProcess instance.
 */
void RtcCreateObject2(WindowsProcess& proc);

/**
 * @brief Hook for rtcEnvironBstr.
 * @param proc The WindowsProcess instance.
 */
void RtcEnvironBstr(WindowsProcess& proc);

}
}

#endif
