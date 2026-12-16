#ifndef APIHOOKS_RASAPI32_HPP
#define APIHOOKS_RASAPI32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Rasapi32
 * @brief Hooks for Rasapi32 APIs.
 */
namespace Rasapi32 {

/**
 * @brief Hook for RasConnectionNotificationW.
 * @param proc The WindowsProcess instance.
 */
void RasConnectionNotificationW(WindowsProcess& proc);

/**
 * @brief Hook for RasValidateEntryNameW.
 * @param proc The WindowsProcess instance.
 */
void RasValidateEntryNameW(WindowsProcess& proc);

}
}

#endif
