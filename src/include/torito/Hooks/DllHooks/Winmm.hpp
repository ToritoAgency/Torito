#ifndef APIHOOKS_WINMM_HPP
#define APIHOOKS_WINMM_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Winmm
 * @brief Hooks for Winmm APIs.
 */
namespace Winmm {

/**
 * @brief Hook for timeGetTime.
 * @param proc The WindowsProcess instance.
 */
void TimeGetTime(WindowsProcess& proc);

/**
 * @brief Hook for timeSetEvent.
 * @param proc The WindowsProcess instance.
 */
void TimeSetEvent(WindowsProcess& proc);

}
}

#endif
