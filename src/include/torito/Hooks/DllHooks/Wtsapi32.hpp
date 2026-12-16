#ifndef APIHOOKS_WTSAPI32_HPP
#define APIHOOKS_WTSAPI32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>

/**
 * @namespace APIHooks::Wtsapi32
 * @brief Hooks for Wtsapi32 APIs.
 */
namespace APIHooks::Wtsapi32 {

    /**
     * @brief Hook for WTSEnumerateProcessesExW.
     * @param proc The WindowsProcess instance.
     */
    void WTSEnumerateProcessesExW(WindowsProcess& proc);

    /**
     * @brief Hook for WTSEnumerateProcessesW.
     * @param proc The WindowsProcess instance.
     */
    void WTSEnumerateProcessesW(WindowsProcess& proc);
}

#endif
