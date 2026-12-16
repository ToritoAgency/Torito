#ifndef APIHOOKS_NCRYPT_HPP
#define APIHOOKS_NCRYPT_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Ncrypt
 * @brief Hooks for Ncrypt APIs.
 */
namespace Ncrypt {

/**
 * @brief Hook for NCryptCreatePersistedKey.
 * @param proc The WindowsProcess instance.
 */
void NCryptCreatePersistedKey(WindowsProcess& proc);

/**
 * @brief Hook for NCryptImportKey.
 * @param proc The WindowsProcess instance.
 */
void NCryptImportKey(WindowsProcess& proc);

/**
 * @brief Hook for NCryptOpenKey.
 * @param proc The WindowsProcess instance.
 */
void NCryptOpenKey(WindowsProcess& proc);

/**
 * @brief Hook for SslGenerateMasterKey.
 * @param proc The WindowsProcess instance.
 */
void SslGenerateMasterKey(WindowsProcess& proc);

/**
 * @brief Hook for SslImportMasterKey.
 * @param proc The WindowsProcess instance.
 */
void SslImportMasterKey(WindowsProcess& proc);

}
}

#endif
