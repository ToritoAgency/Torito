#include <torito/System/Kernel/WindowsKernel.hpp>

#ifndef WINDOWSKERNEL_IPP
#define WINDOWSKERNEL_IPP

/**
 * @brief Reads one field of a kernel struct instance as type T.
 * @tparam T The field's real type/width.
 * @param system The WindowsSystem callingEngine belongs to.
 * @param callingEngine The engine to read through.
 * @param base The struct instance's base address in guest memory.
 * @param structName The structure name.
 * @param fieldName The field name within the structure.
 * @return The field's value.
 */
template <typename T>
T WindowsKernel::ReadField(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, const std::string& structName, const std::string& fieldName) const {
    EnsureMapped(system, callingEngine, base, RequireStructLayout(structName).totalSize);
    return callingEngine.ReadMemory<T>(ResolveFieldAddress(base, structName, fieldName));
}

/**
 * @brief Writes one field of a kernel struct instance as type T, then mirrors the write into every other live process's engine.
 * @tparam T The field's real type/width.
 * @param system The WindowsSystem callingEngine belongs to.
 * @param callingEngine The engine to write through first.
 * @param base The struct instance's base address in guest memory.
 * @param structName The structure name.
 * @param fieldName The field name within the structure.
 * @param value The value to write.
 */
template <typename T>
void WindowsKernel::WriteField(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, const std::string& structName, const std::string& fieldName, const T value) const {
    const KernelStructLayout& layout = RequireStructLayout(structName);
    EnsureMapped(system, callingEngine, base, layout.totalSize);

    uint64_t address = ResolveFieldAddress(base, structName, fieldName);
    callingEngine.WriteMemory<T>(address, value);

    std::vector<uint8_t> bytes(sizeof(T));
    std::memcpy(bytes.data(), &value, sizeof(T));
    MirrorWrite(system, callingEngine, base, layout.totalSize, address, bytes);
}

#endif
