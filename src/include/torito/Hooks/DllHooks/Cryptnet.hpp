#ifndef APIHOOKS_CRYPTNET_HPP
#define APIHOOKS_CRYPTNET_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Cryptnet
 * @brief Hooks for Cryptnet APIs.
 */
namespace APIHooks::Cryptnet {

    /**
     * @brief Hook for CryptRetrieveObjectByUrlW.
     * @param proc The WindowsProcess instance.
     */
    void CryptRetrieveObjectByUrlW(WindowsProcess& proc);
}

#endif
