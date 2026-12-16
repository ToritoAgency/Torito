#ifndef INSTRUCTIONHOOKS_HPP
#define INSTRUCTIONHOOKS_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>

/**
 * @class InstructionHooks
 * @brief Hooks for x86 instructions.
 */
class InstructionHooks {
public:
    friend class WindowsSystem;

    /**
     * @brief Hook for UC_X86_INS_CPUID.
     * @param proc The WindowsProcess instance.
     */
    static void Cpuid(WindowsProcess& proc);

    /**
     * @brief Hook for UC_X86_INS_RDTSC.
     * @param proc The WindowsProcess instance.
     */
    static void Rdtsc(WindowsProcess& proc);

    /**
     * @brief Hook for UC_X86_INS_RDTSCP.
     * @param proc The WindowsProcess instance.
     */
    static void Rdtscp(WindowsProcess& proc);

    /**
     * @brief Hook for UC_X86_INS_SYSCALL.
     * @param proc The WindowsProcess instance.
     */
    static void Syscall(WindowsProcess& proc);
};

#endif

