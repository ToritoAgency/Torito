#ifndef APIHOOKS_MSI_HPP
#define APIHOOKS_MSI_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Msi
 * @brief Hooks for Msi APIs.
 */
namespace APIHooks::Msi {

    /**
     * @brief Hook for MsiInstallProductA.
     * @param proc The WindowsProcess instance.
     */
    void MsiInstallProductA(WindowsProcess& proc);

    /**
     * @brief Hook for MsiInstallProductW.
     * @param proc The WindowsProcess instance.
     */
    void MsiInstallProductW(WindowsProcess& proc);
}

#endif
