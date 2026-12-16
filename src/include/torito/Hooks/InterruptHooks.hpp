#ifndef INTERRUPTHOOKS_HPP
#define INTERRUPTHOOKS_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>

/**
 * @class InterruptHooks
 * @brief Hooks for x86 interrupts.
 */
class InterruptHooks {
public:
    friend class WindowsSystem;

    /**
     * @brief Hook for 0x2E.
     * @param proc The WindowsProcess instance.
     * @param number The interrupt number.
     */
    static void Int2E(WindowsProcess& proc, uint32_t number);

    /**
     * @brief Hook for 0x3.
     * @param proc The WindowsProcess instance.
     * @param number The interrupt number.
     */
    static void Int3(WindowsProcess& proc, uint32_t number);
};

#endif

