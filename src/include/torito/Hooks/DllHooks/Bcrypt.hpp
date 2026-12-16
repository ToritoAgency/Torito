#ifndef APIHOOKS_BCRYPT_HPP
#define APIHOOKS_BCRYPT_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Bcrypt
 * @brief Hooks for Bcrypt APIs.
 */
namespace APIHooks::Bcrypt {

    /**
     * @brief Hook for BCryptCreateHash.
     * @param proc The WindowsProcess instance.
     */
    void BCryptCreateHash(WindowsProcess& proc);

    /**
     * @brief Hook for BCryptImportKey.
     * @param proc The WindowsProcess instance.
     */
    void BCryptImportKey(WindowsProcess& proc);

    /**
     * @brief Hook for BCryptImportKeyPair.
     * @param proc The WindowsProcess instance.
     */
    void BCryptImportKeyPair(WindowsProcess& proc);

    /**
     * @brief Hook for BCryptOpenAlgorithmProvider.
     * @param proc The WindowsProcess instance.
     */
    void BCryptOpenAlgorithmProvider(WindowsProcess& proc);
}

#endif
