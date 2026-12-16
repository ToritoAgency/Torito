#ifndef APIHOOKS_COMBASE_HPP
#define APIHOOKS_COMBASE_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Combase
 * @brief Hooks for Combase APIs.
 */
namespace APIHooks::Combase {

    /**
     * @brief Hook for RoInitialize.
     * @param proc The WindowsProcess instance.
     */
    void RoInitialize(WindowsProcess& proc);

    /**
     * @brief Hook for RoUninitialize.
     * @param proc The WindowsProcess instance.
     */
    void RoUninitialize(WindowsProcess& proc);

    /**
     * @brief Hook for CoCreateInstance (combase!/ole32! - both DLLs export this name).
     * @param proc The WindowsProcess instance.
     */
    void CoCreateInstance(WindowsProcess& proc);

    /**
     * @brief Hook for CoCreateInstanceEx (combase!/ole32! - both DLLs export this name).
     * @param proc The WindowsProcess instance.
     */
    void CoCreateInstanceEx(WindowsProcess& proc);

    /**
     * @brief Hook for CoGetClassObject (combase!/ole32! - both DLLs export this name).
     * @param proc The WindowsProcess instance.
     */
    void CoGetClassObject(WindowsProcess& proc);

    /**
     * @brief Hook for CoGetObject (combase!/ole32! - both DLLs export this name).
     * @param proc The WindowsProcess instance.
     */
    void CoGetObject(WindowsProcess& proc);
}

#endif
