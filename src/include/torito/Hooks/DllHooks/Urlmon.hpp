#ifndef APIHOOKS_URLMON_HPP
#define APIHOOKS_URLMON_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Urlmon
 * @brief Hooks for Urlmon APIs.
 */
namespace Urlmon {

/**
 * @brief Hook for FindFirstUrlCacheEntryA.
 * @param proc The WindowsProcess instance.
 */
void FindFirstUrlCacheEntryA(WindowsProcess& proc);

/**
 * @brief Hook for FindNextUrlCacheEntryA.
 * @param proc The WindowsProcess instance.
 */
void FindNextUrlCacheEntryA(WindowsProcess& proc);

}
}

#endif
