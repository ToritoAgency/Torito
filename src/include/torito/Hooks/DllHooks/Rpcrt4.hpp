#ifndef APIHOOKS_RPCRT4_HPP
#define APIHOOKS_RPCRT4_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Rpcrt4
 * @brief Hooks for Rpcrt4 APIs.
 */
namespace APIHooks::Rpcrt4 {

    /**
     * @brief Hook for UuidFromStringA.
     * @param proc The WindowsProcess instance.
     */
    void UuidFromStringA(WindowsProcess& proc);
}

#endif
