#include <torito/Hooks/KernelHooks.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <torito/System/Kernel/WindowsKernel.hpp>
#include <format>

/**
 * @namespace
 * @brief Provides helpers for kernel export hooks.
 */
namespace {

/**
 * @brief Read the text of a guest x64 UNICODE_STRING.
 * @param proc The WindowsProcess instance.
 * @param address Guest address of the UNICODE_STRING, may be null.
 * @return The string as UTF-8, empty when the address, buffer or length is zero.
 */
[[nodiscard]] std::string ReadUnicodeString(WindowsProcess& proc, uint64_t address) {
    if (address == 0)
        return {};
    uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(address);     // Length in bytes
    uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(address + 8); // Buffer pointer
    if (buffer == 0 || length == 0)
        return {};
    return Utils::WStringToString(proc.ReadNullTerminatedWString(buffer));
}

/**
 * @brief Set the NTSTATUS a kernel export returns to the driver.
 * @param proc The WindowsProcess instance.
 * @param status The NTSTATUS value, STATUS_SUCCESS by default.
 */
void ReturnStatus(WindowsProcess& proc, uint64_t status = 0) {
    proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Turn a symbolic link path into the lower-case device name used for lookups.
 * @param symbolicLink The link path, with or without a \DosDevices\ or \??\ prefix.
 * @return The name without the prefix, in lower case.
 */
[[nodiscard]] std::string DeviceNameFromSymbolicLink(std::string symbolicLink) {
    for (const std::string& prefix : { std::string("\\DosDevices\\"), std::string("\\??\\") }) {
        if (symbolicLink.size() > prefix.size() && symbolicLink.substr(0, prefix.size()) == prefix) {
            symbolicLink = symbolicLink.substr(prefix.size());
            break;
        }
    }
    std::transform(symbolicLink.begin(), symbolicLink.end(), symbolicLink.begin(), ::tolower);
    return symbolicLink;
}

/**
 * @brief Add or remove a process creation notify routine and return STATUS_SUCCESS.
 * @param proc The WindowsProcess instance.
 * @param apiName The export name written to the log.
 */
void SetProcessNotifyRoutine(WindowsProcess& proc, const char* apiName) {
    uint64_t notifyRoutine = proc.GetFunctionArgument(0); // RCX
    uint8_t  remove        = static_cast<uint8_t>(proc.GetFunctionArgument(1)); // RDX

    if (remove)
        proc.windowsSystem->windowsKernel.RemoveProcessNotifyCallback(notifyRoutine);
    else
        proc.windowsSystem->windowsKernel.AddProcessNotifyCallback(notifyRoutine);

    ReturnStatus(proc);
    proc.LogProcess(LogLevel::CodeHook, std::format(
        "{}(NotifyRoutine: 0x{:X}, Remove: {}) -> NT Status: 0x0",
        apiName, notifyRoutine, remove ? "TRUE" : "FALSE"));
}

}

/**
 * @brief Creates a device object and writes its address to the guest output parameter.
 * @param proc The WindowsProcess instance.
 */
void KernelHooks::IoCreateDevice(WindowsProcess& proc) {
    uint64_t pDriverObject      = proc.GetFunctionArgument(0); // RCX
    uint64_t deviceExtSz        = proc.GetFunctionArgument(1); // RDX
    uint64_t pDeviceName        = proc.GetFunctionArgument(2); // R8  (PUNICODE_STRING, may be null)
    uint32_t deviceType         = static_cast<uint32_t>(proc.GetFunctionArgument(3)); // R9
    uint32_t characteristics    = static_cast<uint32_t>(proc.GetFunctionArgument(4)); // stack
    // arg5 = Exclusive (BOOLEAN) — ignored in this model
    uint64_t ppDeviceObject     = proc.GetFunctionArgument(6); // stack (output)

    std::string deviceNameStr = ReadUnicodeString(proc, pDeviceName); // Logging only

    WindowsKernel& kernel = proc.windowsSystem->windowsKernel;
    uint64_t deviceObjectBase = kernel.CreateDeviceObject(
        *proc.windowsSystem, *proc.GetEngine(),
        pDriverObject, static_cast<uint32_t>(deviceExtSz), deviceType, characteristics);

    // Write the new DEVICE_OBJECT address to *DeviceObject output parameter
    if (ppDeviceObject != 0)
        proc.GetEngine()->WriteMemory<uint64_t>(ppDeviceObject, deviceObjectBase);

    ReturnStatus(proc);
    proc.LogProcess(LogLevel::CodeHook, std::format(
        "IoCreateDevice(DriverObject: 0x{:X}, DeviceExtensionSize: {}, DeviceName: \"{}\", DeviceType: 0x{:X}, DeviceCharacteristics: 0x{:X}, Exclusive: -, DeviceObject: 0x{:X}) -> NT Status: 0x0",
        pDriverObject, deviceExtSz, deviceNameStr, deviceType, characteristics, deviceObjectBase));
}

/**
 * @brief Registers the normalized symbolic link name and logs the device path.
 * @param proc The WindowsProcess instance.
 */
void KernelHooks::IoCreateSymbolicLink(WindowsProcess& proc) {
    // NTSTATUS IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName)
    uint64_t pSymbolicLinkName = proc.GetFunctionArgument(0); // RCX
    uint64_t pDeviceName       = proc.GetFunctionArgument(1); // RDX

    std::string symLink = ReadUnicodeString(proc, pSymbolicLinkName);
    std::string devPath = ReadUnicodeString(proc, pDeviceName);
    std::string deviceName = DeviceNameFromSymbolicLink(symLink);

    if (!deviceName.empty())
        proc.windowsSystem->windowsKernel.RegisterDeviceSymbolicLink(deviceName);

    ReturnStatus(proc);
    proc.LogProcess(LogLevel::CodeHook, std::format(
        "IoCreateSymbolicLink(SymbolicLinkName: \"{}\", DeviceName: \"{}\") -> NT Status: 0x0",
        symLink, devPath));
}

/**
 * @brief Adds or removes a process creation notification callback.
 * @param proc The WindowsProcess instance.
 */
void KernelHooks::PsSetCreateProcessNotifyRoutine(WindowsProcess& proc) {
    // NTSTATUS PsSetCreateProcessNotifyRoutine(PCREATE_PROCESS_NOTIFY_ROUTINE NotifyRoutine, BOOLEAN Remove)
    SetProcessNotifyRoutine(proc, "PsSetCreateProcessNotifyRoutine");
}

/**
 * @brief Adds or removes an extended process creation notification callback.
 * @param proc The WindowsProcess instance.
 */
void KernelHooks::PsSetCreateProcessNotifyRoutineEx(WindowsProcess& proc) {
    // NTSTATUS PsSetCreateProcessNotifyRoutineEx(PCREATE_PROCESS_NOTIFY_ROUTINE_EX NotifyRoutine, BOOLEAN Remove)
    SetProcessNotifyRoutine(proc, "PsSetCreateProcessNotifyRoutineEx");
}

/**
 * @brief Registers object callbacks and writes their handle to the guest output parameter.
 * @param proc The WindowsProcess instance.
 */
void KernelHooks::ObRegisterCallbacks(WindowsProcess& proc) {
    // NTSTATUS ObRegisterCallbacks(POB_CALLBACK_REGISTRATION CallbackRegistration, PVOID *RegistrationHandle)
    uint64_t pRegistration      = proc.GetFunctionArgument(0); // RCX
    uint64_t ppRegistrationHandle = proc.GetFunctionArgument(1); // RDX (output)

    uint64_t handle = proc.windowsSystem->windowsKernel.RegisterObCallbacks(
        *proc.windowsSystem, *proc.GetEngine(), pRegistration);

    if (ppRegistrationHandle != 0)
        proc.GetEngine()->WriteMemory<uint64_t>(ppRegistrationHandle, handle);

    ReturnStatus(proc);
    proc.LogProcess(LogLevel::CodeHook, std::format(
        "ObRegisterCallbacks(CallbackRegistration: 0x{:X}, RegistrationHandle: 0x{:X}) -> NT Status: 0x0",
        pRegistration, handle));
}

/**
 * @brief Unregisters object callbacks identified by the guest handle.
 * @param proc The WindowsProcess instance.
 */
void KernelHooks::ObUnRegisterCallbacks(WindowsProcess& proc) {
    // VOID ObUnRegisterCallbacks(PVOID RegistrationHandle)
    uint64_t handle = proc.GetFunctionArgument(0); // RCX

    proc.windowsSystem->windowsKernel.UnregisterObCallbacks(handle);

    // ObUnRegisterCallbacks is void — no return value
    proc.LogProcess(LogLevel::CodeHook, std::format(
        "ObUnRegisterCallbacks(RegistrationHandle: 0x{:X})", handle));
}
