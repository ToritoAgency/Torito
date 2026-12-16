#ifndef APIHOOKS_CRYPTBASE_HPP
#define APIHOOKS_CRYPTBASE_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Cryptbase
 * @brief Hooks for Cryptbase APIs.
 */
namespace APIHooks::Cryptbase {

    /**
     * @brief Hook for SystemFunction036 (RtlGenRandom).
     * @param proc The WindowsProcess instance.
     */
    void SystemFunction036(WindowsProcess& proc);

}

#endif
