#ifndef APIHOOKS_SHLWAPI_HPP
#define APIHOOKS_SHLWAPI_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Shlwapi
 * @brief Hooks for Shlwapi APIs.
 */
namespace Shlwapi {

/**
 * @brief Hook for PathFileExistsA.
 * @param proc The WindowsProcess instance.
 */
void PathFileExistsA(WindowsProcess& proc);

/**
 * @brief Hook for StrCmpNICW.
 * @param proc The WindowsProcess instance.
 */
void StrCmpNICW(WindowsProcess& proc);

/**
 * @brief Hook for UrlCanonicalizeW.
 * @param proc The WindowsProcess instance.
 */
void UrlCanonicalizeW(WindowsProcess& proc);

}
}

#endif
