#ifndef WINDOWSKERNEL_HPP
#define WINDOWSKERNEL_HPP

#include <torito/Core/Common.hpp>
#include <torito/Emulation/EngineSnapshot.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/Memory/MemoryAllocator.hpp>
#include <torito/System/Kernel/KernelStructLayout.hpp>
#include <torito/System/WindowsSystemStruct.hpp>

/**
 * @class WindowsProcess
 * @brief Windows process using kernel state.
 */
class WindowsProcess;

/**
 * @class WindowsSystem
 * @brief System owning kernel state.
 */
class WindowsSystem;

/**
 * @class WindowsKernel
 * @brief [EXPERIMENTAL] System-wide, single-instance kernel-mode state, owned by WindowsSystem rather than any individual WindowsProcess.
 * @note Kernel/driver emulation (LoadDriver, DispatchDeviceIoControl, ObRegisterCallbacks, decoy PsActiveProcessList) is experimental: it models synthetic x64 kernel objects and a limited subset of NTOSKRNL/WDM exports rather than a full NT kernel.
 */
class TORITO_API WindowsKernel {
private:

    /**
     * @struct KernelHookEntry
     * @brief One registered kernel-mode export hook: a C++ callback installed into a process's fastLookup dispatch table, plus a unique trampoline kernel VA (one NOP byte in the pre-allocated trampoline page) patched into driver IATs in place of the real export.
     */
    struct KernelHookEntry {
        CodeHookCallback callback;      ///< C++ callback dispatched via fastLookup when the trampoline address is hit
        uint64_t trampolineAddress = 0; ///< Kernel VA (NOP byte) from the trampoline page, patched into driver IATs
    };

    /**
     * @struct ObCallbackEntry
     * @brief One entry from an OB_OPERATION_REGISTRATION passed to ObRegisterCallbacks: the object type being observed, the operation bitmask, and the pre/post callback addresses the driver registered.
     */
    struct ObCallbackEntry {
        uint64_t objectTypePtr = 0;  ///< Guest address of the *OBJECT_TYPE pointer (e.g. *PsProcessType)
        uint32_t operations    = 0;  ///< OB_OPERATION bitmask (1=CREATE, 2=DUPLICATE)
        uint64_t preOperation  = 0;  ///< Guest address of the POB_PRE_OPERATION_CALLBACK
        uint64_t postOperation = 0;  ///< Guest address of the POB_POST_OPERATION_CALLBACK
    };

    /**
     * @struct ObRegistration
     * @brief One logical ObRegisterCallbacks registration: the set of ObCallbackEntry objects from a single OB_CALLBACK_REGISTRATION, plus the fake handle issued for it.
     */
    struct ObRegistration {
        std::vector<ObCallbackEntry> entries; ///< Per-object-type callback entries from the registration call
        uint64_t handle = 0;                  ///< Fake handle value returned to the caller and used as the key in obRegistrations
    };

    std::map<uint32_t, uint64_t> decoyProcessBases;             ///< PID -> decoy _EPROCESS instance base address, one per WindowsSystem::knownSystemProcesses entry. Empty until EnsureDecoyProcessListSeeded() runs
    bool decoyProcessListSeeded = false;                         ///< True once EnsureDecoyProcessListSeeded() has allocated/written the decoy nodes (a one-time, host-side bookkeeping step — separate from per-engine memory mapping, which stays lazy per engine even after this is true)
    std::string currentlyLoadingDriverName;                      ///< Set to the driverName being loaded in LoadDriver() before CallGuestCallback(DriverEntry), cleared after — lets IoCreateDevice/IoCreateSymbolicLink hooks know which driver is registering devices
    std::map<std::string, std::string> deviceSymbolicLinks;      ///< Lowercase device name (e.g. "vuln") -> driver name (e.g. "\\Driver\\vuln"). Populated by RegisterDeviceSymbolicLink() from IoCreateSymbolicLink hooks
    std::map<std::string, std::map<std::string, KernelHookEntry>> kernelExportAddresses; ///< Hook table for kernel-mode import patching, keyed by lowercase DLL name (e.g. "ntoskrnl") then function name. Every driver import with a registered entry here gets its trampolineAddress patched into its IAT; all others get MagicTrap::MissingImport. Populated via RegisterKernelHook()
    uint64_t kernelHookTrampolinePage = 0;                       ///< Base of the pre-allocated trampoline NOP page (4096 bytes from kernelAllocator64). 0 until SetupKernelHooks() runs
    bool kernelHooksSetup = false;                               ///< True once SetupKernelHooks() has run and assigned trampolineAddress to every registered entry
    std::map<std::string, LoadedDriver> loadedDrivers;           ///< Driver registry: keyed by driver name (e.g. "\\Driver\\vuln"), one entry per successfully-loaded and DriverEntry-run driver. Populated by LoadDriver()
    uint64_t nextObHandle = 1;                                   ///< Monotonically increasing fake handle counter for ObRegisterCallbacks; starts at 1 so a zero handle always signals failure
    uint64_t nextTrampolineSlot = 0;                             ///< Next available byte offset within kernelHookTrampolinePage to hand out as a new trampoline address
    std::map<uint64_t, ObRegistration> obRegistrations;          ///< ObRegisterCallbacks registrations, keyed by the fake handle issued to the driver. Populated by RegisterObCallbacks(), removed by UnregisterObCallbacks()
    MemoryAllocator kernelAllocator32;                          ///< Kernel memory allocator backing 32-bit guest processes, over the WOW64/x86 kernel range (0x80000000-0x7FFFFFFF)
    MemoryAllocator kernelAllocator64;                          ///< Kernel memory allocator backing 64-bit guest processes, over the real x64 kernel range (0xFFFF800000000000+). Decoy _EPROCESS nodes are always allocated here, regardless of any particular guest process's bitness — real EPROCESS is always native kernel width, even under WOW64
    uint64_t processListHeadAddress = 0;                        ///< Guest address of the decoy PsActiveProcessList head (a standalone _LIST_ENTRY, not embedded in any _EPROCESS). 0 until EnsureDecoyProcessListSeeded() runs
    std::vector<uint64_t> processNotifyCallbacks;                ///< Guest addresses of routines registered via PsSetCreateProcessNotifyRoutine[Ex]. Populated/depopulated by AddProcessNotifyCallback()/RemoveProcessNotifyCallback()
    std::map<std::string, KernelStructLayout> structLayouts;    ///< Kernel struct name (e.g. "_EPROCESS") -> its field layout. Seeded with hand-written stub layouts at construction (see the .cpp), then possibly overwritten once by EnsureStructLayoutsLoaded() with values sourced from a real ntoskrnl.pdb or the KernelOffsetFallback data file
    bool structLayoutsLoaded = false;                            ///< True once EnsureStructLayoutsLoaded() has made its one attempt (success or not) to replace the hand-written stub layouts with PDB- or fallback-sourced ones

    /**
     * @brief Allocates the next available byte from the trampoline NOP page as a unique hook address.
     * @return The kernel VA of the next free NOP byte.
     */
    uint64_t AllocateTrampolineSlot();

    /**
     * @brief Ensures a [base, base + size) byte range is mapped in engine, page-aligned.
     * @param system The WindowsSystem engine belongs to, for finding a sibling engine to sync from.
     * @param engine The engine to map the range into.
     * @param base The start of the range (need not be page-aligned).
     * @param size The range's size in bytes (need not be page-aligned).
     */
    void EnsureMapped(WindowsSystem& system, UnicornEngine& engine, uint64_t base, uint64_t size) const;

    /**
     * @brief One-time (idempotent) attempt to replace structLayouts' hand-written stubs for undocumented NT structures (_EPROCESS, _TOKEN, _HANDLE_TABLE) with per-build layouts.
     * @details Tries configured JSON, PDB extraction, VFS JSON and installed data before retaining built-in layouts.
     * @param system The owning WindowsSystem, for config and VFS access.
     */
    void EnsureStructLayoutsLoaded(WindowsSystem& system);

    /**
     * @brief Replays a write already applied to callingEngine into every other currently-live process's engine in system, mapping each one first via EnsureMapped if needed.
     * @param system The WindowsSystem to find every other live process's engine in.
     * @param callingEngine The engine the write was already applied to — skipped in the replay.
     * @param base The written struct instance's base address (for EnsureMapped's sizing).
     * @param structTotalSize The written struct's total size (for EnsureMapped's sizing).
     * @param address The absolute guest address that was written.
     * @param bytes The exact bytes that were written at address.
     */
    void MirrorWrite(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, uint64_t structTotalSize, uint64_t address, const std::vector<uint8_t>& bytes) const;

    /**
     * @brief Looks up a kernel struct's field layout by struct name, throwing if unknown.
     * @param structName The structure name.
     * @return The matching layout.
     * @throws std::runtime_error if structName has no known layout.
     */
    [[nodiscard]] const KernelStructLayout& RequireStructLayout(const std::string& structName) const;

    /**
     * @brief One-time (idempotent) setup of the kernel hook trampoline page: allocates 4096 NOP bytes from kernelAllocator64, maps and writes them into callingEngine (other engines pick them up lazily via EnsureMapped's sibling-copy logic), and assigns a unique trampolineAddress to every KernelHookEntry in kernelExportAddresses that doesn't yet have one.
     * @param system The owning WindowsSystem.
     * @param callingEngine The active process's engine — the first to map the trampoline page.
     */
    void SetupKernelHooks(WindowsSystem& system, UnicornEngine& callingEngine);

    /**
     * @brief Resolves a field's absolute guest address within one struct instance, looking its offset up in structLayouts.
     * @param base The struct instance's base address in guest memory.
     * @param structName The structure name.
     * @param fieldName The field name within the structure.
     * @return The field's absolute guest address.
     * @throws std::runtime_error if structName or fieldName has no known layout entry.
     */
    [[nodiscard]] uint64_t ResolveFieldAddress(uint64_t base, const std::string& structName, const std::string& fieldName) const;

public:

    /**
     * @brief Constructs the WindowsKernel object, sizing both kernel memory allocators and seeding structLayouts with its development stub.
     */
    WindowsKernel();

    /**
     * @brief Restores dynamic kernel-mode state from a WindowsKernelSnapshot captured earlier by CaptureSnapshot().
     * @param snapshot The snapshot to restore from.
     */
    void ApplySnapshot(const WindowsKernelSnapshot& snapshot);

    /**
     * @brief Captures dynamic kernel-mode state (loaded drivers, kernel allocators, device symbolic links, hook-trampoline bookkeeping, decoy process list, process notify callbacks, ObRegisterCallbacks registrations, struct-layout cache) into a WindowsKernelSnapshot for later restoration by ApplySnapshot().
     * @return The captured snapshot.
     */
    WindowsKernelSnapshot CaptureSnapshot();

    /**
     * @brief Synthesizes a kernel IRP for IRP_MJ_DEVICE_CONTROL and dispatches it into the loaded driver that owns deviceName by calling through its MajorFunction[IRP_MJ_DEVICE_CONTROL] pointer (read from the DRIVER_OBJECT in guest memory) via CallGuestCallback.
     * @param system The owning WindowsSystem.
     * @param callingProcess The process whose engine runs the driver dispatch.
     * @param deviceName Lowercase symbolic device name.
     * @param ioControlCode The IOCTL code to dispatch.
     * @param inputBuffer Raw input bytes to provide to the driver.
     * @param outputBuffer Sized by the caller to the desired output buffer capacity; filled with the driver's response bytes on return (truncated to IoStatus.Information).
     * @return The NTSTATUS value the driver stored in IRP->IoStatus.Status.
     * @throws std::runtime_error if deviceName has no registered driver or the driver has no DEVICE_OBJECT, or if a kernel allocation fails during IRP construction.
     */
    int32_t DispatchDeviceIoControl(WindowsSystem& system, WindowsProcess& callingProcess, const std::string& deviceName, uint32_t ioControlCode, const std::vector<uint8_t>& inputBuffer, std::vector<uint8_t>& outputBuffer);

    /**
     * @brief One-time (idempotent) seeding of the decoy PsActiveProcessList: allocates a standalone _LIST_ENTRY head plus one _EPROCESS-shaped block per WindowsSystem::knownSystemProcesses entry from the 64-bit kernel allocator, writes each one's UniqueProcessId/ImageFileName, and threads them into a real circular doubly-linked list via ActiveProcessLinks — a walk starting from GetProcessListHeadAddress() visits every decoy node and returns to the head, exactly like real Windows' PsActiveProcessList.
     * @param system The owning WindowsSystem (for knownSystemProcesses and the write-through/sync machinery in EnsureMapped/MirrorWrite).
     * @param callingEngine The first process's engine, used to perform the writes.
     */
    void EnsureDecoyProcessListSeeded(WindowsSystem& system, UnicornEngine& callingEngine);

    /**
     * @brief Returns the kernel memory allocator matching a process's bitness.
     * @param is64 True for the 64-bit kernel allocator, false for the 32-bit one.
     * @return Reference to the matching kernel MemoryAllocator.
     */
    MemoryAllocator& GetKernelAllocator(bool is64);

    /**
     * @brief Returns the decoy PsActiveProcessList head's guest address (a standalone _LIST_ENTRY, not embedded in any _EPROCESS) — the starting point for walking the decoy list.
     * @return The list head's guest address, or 0.
     */
    [[nodiscard]] uint64_t GetProcessListHeadAddress() const;

    /**
     * @brief Looks up a kernel struct's field layout by struct name.
     * @param structName The structure name.
     * @return The matching layout, or nullptr if structName has no known layout.
     */
    [[nodiscard]] const KernelStructLayout* GetStructLayout(const std::string& structName) const;

    /**
     * @brief Registers a C++ callback for one kernel-mode export using DLL notation.
     * @param name The exported function in "dll!func" notation.
     * @param callback The C++ callback to install into fastLookup via InstallKernelHooksOnProcess.
     */
    void RegisterKernelHook(const std::string& name, CodeHookCallback callback);

    /**
     * @brief Registers a C++ callback for one kernel-mode export, so LoadDriver() can patch a unique trampoline NOP address into any subsequently-loaded driver's IAT in place of MagicTrap::MissingImport, and route guest calls through that trampoline into callback via fastLookup.
     * @param dllName The exporting DLL/SYS name (extension optional, matching is case-insensitive).
     * @param funcName The exported function name.
     * @param callback The C++ callback to install into fastLookup via InstallKernelHooksOnProcess.
     */
    void RegisterKernelHook(const std::string& dllName, const std::string& funcName, CodeHookCallback callback);

    /**
     * @brief Parses an OB_CALLBACK_REGISTRATION and its OB_OPERATION_REGISTRATION array from guest memory, records the per-object-type pre/post callbacks in obRegistrations, and returns a fake (non-zero) registration handle to give back to the driver.
     * @param system The owning WindowsSystem.
     * @param engine The active process's engine, used to read the registration struct.
     * @param pRegistration Guest address of the OB_CALLBACK_REGISTRATION.
     * @return The fake registration handle to return to the driver.
     */
    uint64_t RegisterObCallbacks(WindowsSystem& system, UnicornEngine& engine, uint64_t pRegistration);

    /**
     * @brief Records a device symbolic link for the driver currently being loaded.
     * @param deviceName Lowercase symbolic device name.
     */
    void RegisterDeviceSymbolicLink(const std::string& deviceName);

    /**
     * @brief Appends a process-create/delete notification callback address (registered via PsSetCreateProcessNotifyRoutine or its Ex variant) to processNotifyCallbacks.
     * @param address Guest address of the notify routine.
     */
    void AddProcessNotifyCallback(uint64_t address);

    /**
     * @brief Allocates and populates a DEVICE_OBJECT in kernel memory on behalf of a driver calling IoCreateDevice during DriverEntry.
     * @param system The owning WindowsSystem.
     * @param callingEngine The active process's engine.
     * @param driverObjectBase Guest address of the DRIVER_OBJECT that owns the new device.
     * @param deviceExtensionSize Bytes to allocate for the per-device private extension (0 = none).
     * @param deviceType FILE_DEVICE_* constant stored in DEVICE_OBJECT.DeviceType.
     * @param deviceCharacteristics FILE_* characteristics stored in DEVICE_OBJECT.Characteristics.
     * @return Guest address of the newly-allocated DEVICE_OBJECT.
     * @throws std::runtime_error if the kernel allocator is exhausted.
     */
    uint64_t CreateDeviceObject(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t driverObjectBase, uint32_t deviceExtensionSize, uint32_t deviceType, uint32_t deviceCharacteristics);

    /**
     * @brief Removes a process-create/delete notification callback that was previously appended by AddProcessNotifyCallback.
     * @param address Guest address of the notify routine to remove.
     */
    void RemoveProcessNotifyCallback(uint64_t address);

    /**
     * @brief Removes one _EPROCESS node from the decoy PsActiveProcessList by patching its neighbors' Flink/Blink pointers (DKOM unlink).
     * @param system The owning WindowsSystem.
     * @param callingEngine The active process's engine, used for reads and the first write.
     * @param base The _EPROCESS instance base address of the node to unlink.
     * @throws std::runtime_error if base == 0, or if the struct layout is unknown.
     */
    void UnlinkProcess(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base);

    /**
     * @brief Removes the ObRegisterCallbacks registration identified by handle from obRegistrations.
     * @param handle The fake handle that ObRegisterCallbacks returned to the driver.
     */
    void UnregisterObCallbacks(uint64_t handle);

    /**
     * @brief Walks the decoy PsActiveProcessList starting from processListHeadAddress, collecting the _EPROCESS base address of every reachable node in list order.
     * @param system The owning WindowsSystem.
     * @param callingEngine The active process's engine, used for all reads.
     * @return Ordered list of _EPROCESS base addresses for every reachable decoy node.
     * @throws std::runtime_error if EnsureDecoyProcessListSeeded() has not run yet, or if the struct layout is unknown.
     */
    [[nodiscard]] std::vector<uint64_t> WalkProcessList(WindowsSystem& system, UnicornEngine& callingEngine) const;

    /**
     * @brief Looks up the LoadedDriver that owns a symbolic device name.
     * @param deviceName Lowercase symbolic device name.
     * @return Pointer to the LoadedDriver, or nullptr if no driver registered that name.
     */
    [[nodiscard]] const LoadedDriver* FindDriverForDevice(const std::string& deviceName) const;

    /**
     * @brief Installs registered kernel hook callbacks into a process dispatch table.
     * @param proc The process to install hooks on.
     */
    void InstallKernelHooksOnProcess(WindowsProcess& proc);

    /**
     * @brief Enumerates every device symbolic link registered so far via RegisterDeviceSymbolicLink() (called from IoCreateSymbolicLink hooks during LoadDriver()'s DriverEntry execution), so a caller can discover what a loaded driver's IOCTL surface actually looks like without knowing device names up front.
     * @return Device name and driver name pairs, with lowercase device names.
     */
    [[nodiscard]] std::vector<std::pair<std::string, std::string>> ListDeviceSymbolicLinks() const;

    /**
     * @brief Enumerates the image base of every driver currently loaded via LoadDriver(), for EnumDeviceDrivers.
     * @return Vector of guest image-base addresses, one per entry in loadedDrivers, in map (driver-name) order.
     */
    [[nodiscard]] std::vector<uint64_t> ListLoadedDrivers() const;

    /**
     * @brief Loads a kernel-mode driver into the system's kernel address space and runs its DriverEntry.
     * @param system The owning WindowsSystem.
     * @param callingProcess The process whose engine DriverEntry runs on.
     * @param driverRealPath Real (host) path to the driver image file (.sys or .dll).
     * @param driverName Driver name used as the key in loadedDrivers.
     * @throws std::runtime_error if the driver PE cannot be parsed, if the kernel allocator is exhausted, or if the driver image is 32-bit.
     */
    void LoadDriver(WindowsSystem& system, WindowsProcess& callingProcess, const std::string& driverRealPath, const std::string& driverName);

    /**
     * @brief Reads one field of a kernel struct instance as type T.
     * @tparam T The field's real type/width.
     * @param system The WindowsSystem callingEngine belongs to (see the class comment).
     * @param callingEngine The engine to read through — the active process's engine.
     * @param base The struct instance's base address in guest memory.
     * @param structName The structure name.
     * @param fieldName The field name within the structure.
     * @return The field's value.
     * @throws std::runtime_error if structName or fieldName has no known layout entry.
     */
    template <typename T>
    [[nodiscard]] T ReadField(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, const std::string& structName, const std::string& fieldName) const;

    /**
     * @brief Reads a kernel structure field as a raw byte buffer.
     * @param system The WindowsSystem callingEngine belongs to.
     * @param callingEngine The engine to read through.
     * @param base The struct instance's base address in guest memory.
     * @param structName The structure name.
     * @param fieldName The field name within the structure.
     * @param size The number of bytes to read, starting at the field's offset.
     * @return The field's raw bytes.
     * @throws std::runtime_error if structName or fieldName has no known layout entry.
     */
    [[nodiscard]] std::vector<uint8_t> ReadFieldBytes(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, const std::string& structName, const std::string& fieldName, uint64_t size) const;

    /**
     * @brief Writes one field of a kernel struct instance as type T, then mirrors the write into every other live process's engine (see the class comment).
     * @tparam T The field's real type/width.
     * @param system The WindowsSystem callingEngine belongs to.
     * @param callingEngine The engine to write through first.
     * @param base The struct instance's base address in guest memory.
     * @param structName The structure name.
     * @param fieldName The field name within the structure.
     * @param value The value to write.
     * @throws std::runtime_error if structName or fieldName has no known layout entry.
     */
    template <typename T>
    void WriteField(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, const std::string& structName, const std::string& fieldName, const T value) const;

    /**
     * @brief Writes one field of a kernel struct instance from a raw byte buffer, then mirrors the write into every other live process's engine — see ReadFieldBytes for why some fields need this instead of WriteField<T>.
     * @param system The WindowsSystem callingEngine belongs to.
     * @param callingEngine The engine to write through first.
     * @param base The struct instance's base address in guest memory.
     * @param structName The structure name.
     * @param fieldName The field name within the structure.
     * @param bytes The raw bytes to write, starting at the field's offset.
     * @throws std::runtime_error if structName or fieldName has no known layout entry.
     */
    void WriteFieldBytes(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, const std::string& structName, const std::string& fieldName, const std::vector<uint8_t>& bytes) const;
};

#include <torito/System/Kernel/WindowsKernel.ipp>

#endif
