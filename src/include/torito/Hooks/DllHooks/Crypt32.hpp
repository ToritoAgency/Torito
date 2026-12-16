#ifndef APIHOOKS_CRYPT32_HPP
#define APIHOOKS_CRYPT32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Crypt32
 * @brief Hooks for Crypt32 APIs.
 */
namespace APIHooks::Crypt32 {

    /**
     * @brief Hook for CryptImportPublicKeyInfo.
     * @param proc The WindowsProcess instance.
     */
    void CryptImportPublicKeyInfo(WindowsProcess& proc);

}

#endif
