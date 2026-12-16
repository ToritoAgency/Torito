#ifndef APIHOOKS_GDI32_HPP
#define APIHOOKS_GDI32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Gdi32
 * @brief Hooks for Gdi32 APIs.
 */
namespace APIHooks::Gdi32 {

    /**
     * @brief Hook for BitBlt.
     * @param proc The WindowsProcess instance.
     */
    void BitBlt(WindowsProcess& proc);

    /**
     * @brief Hook for StretchBlt.
     * @param proc The WindowsProcess instance.
     */
    void StretchBlt(WindowsProcess& proc);
}

#endif
