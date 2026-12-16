#ifndef KERNELHOOKS_HPP
#define KERNELHOOKS_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>

/**
 * @class KernelHooks
 * @brief [EXPERIMENTAL] Hooks for the ntoskrnl exports called by emulated kernel-mode drivers.
 */
class KernelHooks {
public:

    /**
     * @brief Hook for IoCreateDevice (kernel-mode ntoskrnl export).
     * @param proc The WindowsProcess instance (the engine DriverEntry is running on).
     */
    static void IoCreateDevice(WindowsProcess& proc);

    /**
     * @brief Hook for IoCreateSymbolicLink (kernel-mode ntoskrnl export).
     * @param proc The WindowsProcess instance (the engine DriverEntry is running on).
     */
    static void IoCreateSymbolicLink(WindowsProcess& proc);

    /**
     * @brief Hook for PsSetCreateProcessNotifyRoutine (kernel-mode ntoskrnl export).
     * @param proc The WindowsProcess instance (the engine DriverEntry is running on).
     */
    static void PsSetCreateProcessNotifyRoutine(WindowsProcess& proc);

    /**
     * @brief Hook for PsSetCreateProcessNotifyRoutineEx (kernel-mode ntoskrnl export).
     * @param proc The WindowsProcess instance.
     */
    static void PsSetCreateProcessNotifyRoutineEx(WindowsProcess& proc);

    /**
     * @brief Hook for ObRegisterCallbacks (kernel-mode ntoskrnl export).
     * @param proc The WindowsProcess instance (the engine DriverEntry is running on).
     */
    static void ObRegisterCallbacks(WindowsProcess& proc);

    /**
     * @brief Hook for ObUnRegisterCallbacks (kernel-mode ntoskrnl export).
     * @param proc The WindowsProcess instance.
     */
    static void ObUnRegisterCallbacks(WindowsProcess& proc);
};

#endif
