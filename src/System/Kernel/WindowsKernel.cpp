#include <torito/System/Kernel/WindowsKernel.hpp>
#include <torito/System/Kernel/KernelOffsetFallback.hpp>
#include <torito/System/Pdb/PdbExtractor.hpp>
#include <torito/System/Pdb/PdbTypeParser.hpp>
#include <torito/System/Vfs/VirtualFileSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <dlfcn.h>
#include <filesystem>
#include <limits>
#include <unordered_set>

/**
 * @namespace
 * @brief Contains helpers for locating installed kernel data.
 */
namespace {

/**
 * @brief Finds the first available installed kernel offsets JSON file.
 * @return The normalized file path, or an empty string if none exists.
 */
std::string ResolveInstalledKernelOffsetsJsonPath() {
    std::vector<std::filesystem::path> candidates;

    Dl_info dlInfo{};
    if (dladdr(reinterpret_cast<const void*>(&ResolveInstalledKernelOffsetsJsonPath), &dlInfo) != 0 && dlInfo.dli_fname) {
        std::filesystem::path libDir = std::filesystem::path(dlInfo.dli_fname).parent_path();
        candidates.push_back(libDir / ".." / "share" / "torito" / "kernel_offsets.json");
        candidates.push_back(libDir / ".." / ".." / "share" / "torito" / "kernel_offsets.json");
    }

#ifdef TORITO_INSTALL_DATADIR
    candidates.push_back(std::filesystem::path(TORITO_INSTALL_DATADIR) / "kernel_offsets.json");
#endif
#ifdef TORITO_SOURCE_DATADIR
    candidates.push_back(std::filesystem::path(TORITO_SOURCE_DATADIR) / "kernel_offsets.json");
#endif

    std::error_code ec;
    for (const auto& candidate : candidates) {
        ec.clear();
        if (std::filesystem::is_regular_file(candidate, ec) && !ec) {
            std::filesystem::path canonical = std::filesystem::weakly_canonical(candidate, ec);
            return (ec ? candidate.lexically_normal() : canonical).string();
        }
    }
    return {};
}
}

/**
 * @brief Constructs the WindowsKernel object, sizing both kernel memory allocators and seeding structLayouts with its development stub.
 */
WindowsKernel::WindowsKernel()
    : kernelAllocator32(0x80000000, 0x7FFFFFFF), kernelAllocator64(0xFFFF800000000000ULL, 0x00007FFFFFFF0000ULL) {
    KernelStructLayout eprocess;
    eprocess.totalSize = 0x900;
    eprocess.fieldOffsets = {
        { "UniqueProcessId",        0x440 },
        { "ActiveProcessLinks",     0x448 },   // Flink half of the embedded _LIST_ENTRY - per NT convention, this address IS the entry's own address, what a neighbor's Flink/Blink points at
        { "ActiveProcessLinksBlink", 0x450 },  // Blink half, 8 bytes after Flink
        { "Token",                  0x4b8 },
        { "ImageFileName",          0x5a8 },
        { "ObjectTable",            0x570 },
    };
    structLayouts["_EPROCESS"] = eprocess;

    KernelStructLayout listEntry;
    listEntry.totalSize = 16;
    listEntry.fieldOffsets = {
        { "Flink", 0 },
        { "Blink", 8 },
    };
    structLayouts["_LIST_ENTRY"] = listEntry;

    KernelStructLayout token;
    token.totalSize = 0x40;
    token.fieldOffsets = {
        { "TokenId",   0x30 },
        { "SessionId", 0x18 },
    };
    structLayouts["_TOKEN"] = token;

    KernelStructLayout handleTable;
    handleTable.totalSize = 0x20;
    handleTable.fieldOffsets = {
        { "HandleCount", 0x0 },
    };
    structLayouts["_HANDLE_TABLE"] = handleTable;

    KernelStructLayout driverObject;
    driverObject.totalSize = 0x150;
    driverObject.fieldOffsets = {
        { "DeviceObject",   0x008 }, // PDEVICE_OBJECT — first device in the driver's linked list
        { "DriverInit",     0x058 }, // PDRIVER_INITIALIZE — DriverEntry address, filled before entry runs
        { "DriverSize",     0x020 }, // ULONG — size of the mapped driver image in bytes
        { "DriverStart",    0x018 }, // PVOID — base address of the mapped driver image
        { "DriverUnload",   0x068 }, // PDRIVER_UNLOAD — unload routine, if the driver sets one
        { "Flags",          0x010 }, // ULONG — DRVO_* flags
        { "MajorFunction",  0x070 }, // PDRIVER_DISPATCH[28] — indexed by IRP_MJ_* constant * 8
    };
    structLayouts["_DRIVER_OBJECT"] = driverObject;

    // Field offsets from wdm.h / public WinDbg `dt nt!_DEVICE_OBJECT` on x64 NT 6.x+.
    KernelStructLayout deviceObject;
    deviceObject.totalSize = 0x150;
    deviceObject.fieldOffsets = {
        { "Characteristics",  0x034 }, // ULONG — FILE_* characteristics
        { "DeviceExtension",  0x040 }, // PVOID — per-device driver-private context
        { "DeviceType",       0x048 }, // ULONG — FILE_DEVICE_* constant
        { "DriverObject",     0x008 }, // PDRIVER_OBJECT — driver that owns this device
        { "Flags",            0x030 }, // ULONG — DO_* flags
        { "NextDevice",       0x010 }, // PDEVICE_OBJECT — next device in driver's linked list
        { "StackSize",        0x04C }, // CCHAR — number of stack locations in IRPs targeting this device
    };
    structLayouts["_DEVICE_OBJECT"] = deviceObject;

    KernelStructLayout irp;
    irp.totalSize = 0x100;
    irp.fieldOffsets = {
        { "CurrentStackLocation",   0x0B8 }, // PIO_STACK_LOCATION — within Tail.Overlay
        { "Flags",                  0x010 }, // ULONG
        { "IoStatus.Information",   0x038 }, // ULONG_PTR — bytes returned to caller
        { "IoStatus.Status",        0x030 }, // NTSTATUS
        { "MdlAddress",             0x008 }, // PMDL — for METHOD_IN/OUT_DIRECT; null for METHOD_BUFFERED
        { "SystemBuffer",           0x018 }, // PVOID (AssociatedIrp.SystemBuffer) — METHOD_BUFFERED I/O buffer
        { "UserBuffer",             0x070 }, // PVOID — METHOD_NEITHER output buffer; METHOD_BUFFERED result copied here by I/O manager on completion
    };
    structLayouts["_IRP"] = irp;

    KernelStructLayout ioStackLocation;
    ioStackLocation.totalSize = 0x48;
    ioStackLocation.fieldOffsets = {
        { "DeviceObject",                                    0x028 }, // PDEVICE_OBJECT
        { "FileObject",                                      0x030 }, // PFILE_OBJECT
        { "MajorFunction",                                   0x000 }, // UCHAR
        { "MinorFunction",                                   0x001 }, // UCHAR
        { "Parameters.DeviceIoControl.InputBufferLength",    0x010 }, // ULONG
        { "Parameters.DeviceIoControl.IoControlCode",        0x018 }, // ULONG
        { "Parameters.DeviceIoControl.OutputBufferLength",   0x008 }, // ULONG
        { "Parameters.DeviceIoControl.Type3InputBuffer",     0x020 }, // PVOID — METHOD_NEITHER input buffer
    };
    structLayouts["_IO_STACK_LOCATION"] = ioStackLocation;
}

/**
 * @brief Appends a process-create/delete notification callback to processNotifyCallbacks.
 * @param address Guest address of the notify routine.
 */
void WindowsKernel::AddProcessNotifyCallback(uint64_t address) {
    for (uint64_t existing : processNotifyCallbacks)
        if (existing == address) return; // idempotent
    processNotifyCallbacks.push_back(address);
}

/**
 * @brief Allocates the next available NOP byte from the trampoline page as a unique hook address.
 * @return The kernel VA of the next free NOP byte.
 */
uint64_t WindowsKernel::AllocateTrampolineSlot() {
    static constexpr uint64_t pageSize = 4096;
    if (nextTrampolineSlot >= pageSize)
        throw std::runtime_error("WindowsKernel::AllocateTrampolineSlot: trampoline page full (> 4096 kernel hooks registered).");
    return kernelHookTrampolinePage + nextTrampolineSlot++;
}

/**
 * @brief Allocates and populates a DEVICE_OBJECT in kernel memory on behalf of IoCreateDevice.
 * @param system The owning WindowsSystem.
 * @param callingEngine The active process's engine.
 * @param driverObjectBase Guest address of the DRIVER_OBJECT owning the new device.
 * @param deviceExtensionSize Bytes to allocate for the per-device private extension (0 = none).
 * @param deviceType FILE_DEVICE_* constant.
 * @param deviceCharacteristics FILE_* characteristics.
 * @return Guest address of the newly-allocated DEVICE_OBJECT.
 */
uint64_t WindowsKernel::CreateDeviceObject(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t driverObjectBase, uint32_t deviceExtensionSize, uint32_t deviceType, uint32_t deviceCharacteristics) {
    const KernelStructLayout& deviceLayout = RequireStructLayout("_DEVICE_OBJECT");
    uint64_t deviceObjectBase = kernelAllocator64.Allocate(deviceLayout.totalSize);
    if (!deviceObjectBase)
        throw std::runtime_error("WindowsKernel::CreateDeviceObject: kernel allocator exhausted allocating DEVICE_OBJECT.");

    EnsureMapped(system, callingEngine, deviceObjectBase, deviceLayout.totalSize);

    WriteField<uint32_t>(system, callingEngine, deviceObjectBase, "_DEVICE_OBJECT", "Characteristics", deviceCharacteristics);
    WriteField<uint64_t>(system, callingEngine, deviceObjectBase, "_DEVICE_OBJECT", "DriverObject",     driverObjectBase);
    WriteField<uint32_t>(system, callingEngine, deviceObjectBase, "_DEVICE_OBJECT", "DeviceType",       deviceType);
    WriteField<uint8_t> (system, callingEngine, deviceObjectBase, "_DEVICE_OBJECT", "StackSize",        1);

    // Link new device at the head of the driver's DeviceObject list.
    uint64_t prevFirst = ReadField<uint64_t>(system, callingEngine, driverObjectBase, "_DRIVER_OBJECT", "DeviceObject");
    WriteField<uint64_t>(system, callingEngine, deviceObjectBase, "_DEVICE_OBJECT",  "NextDevice",   prevFirst);
    WriteField<uint64_t>(system, callingEngine, driverObjectBase, "_DRIVER_OBJECT",  "DeviceObject", deviceObjectBase);

    // Allocate a device extension buffer if the driver requested one.
    if (deviceExtensionSize > 0) {
        uint64_t extBase = kernelAllocator64.Allocate(deviceExtensionSize);
        if (extBase) {
            EnsureMapped(system, callingEngine, extBase, deviceExtensionSize);
            WriteField<uint64_t>(system, callingEngine, deviceObjectBase, "_DEVICE_OBJECT", "DeviceExtension", extBase);
        }
    }

    // Record the new device under the currently-loading driver.
    if (!currentlyLoadingDriverName.empty()) {
        auto it = loadedDrivers.find(currentlyLoadingDriverName);
        if (it != loadedDrivers.end())
            it->second.deviceObjectBases.push_back(deviceObjectBase);
    }

    return deviceObjectBase;
}

/**
 * @brief Ensures a [base, base + size) byte range is mapped in engine, page-aligned.
 * @param system The WindowsSystem engine belongs to, for finding a sibling engine to sync from.
 * @param engine The engine to map the range into.
 * @param base The start of the range (need not be page-aligned).
 * @param size The range's size in bytes (need not be page-aligned).
 */
void WindowsKernel::EnsureMapped(WindowsSystem& system, UnicornEngine& engine, uint64_t base, uint64_t size) const {
    if (size == 0)
        return;

    if (size > std::numeric_limits<uint64_t>::max() - 0xFFFULL ||
        base > std::numeric_limits<uint64_t>::max() - (size + 0xFFFULL)) {
        throw std::runtime_error("WindowsKernel::EnsureMapped: address range overflow.");
    }

    uint64_t pageBase = base & ~static_cast<uint64_t>(0xFFF);
    uint64_t pageEnd = (base + size + 0xFFF) & ~static_cast<uint64_t>(0xFFF);
    uint64_t pageSize = pageEnd - pageBase;

    auto isFullyMapped = [&](const UnicornEngine& candidate) {
        for (uint64_t page = pageBase; page < pageEnd; page += 0x1000) {
            if (!candidate.IsRegionMapped(page))
                return false;
        }
        return true;
    };

    if (isFullyMapped(engine))
        return;

    engine.AllocateMemory(pageBase, pageSize);

    for (auto& [pid, proc] : system.processes) {
        UnicornEngine* other = proc->GetEngine();
        if (other == &engine)
            continue;

        if (isFullyMapped(*other)) {
            engine.WriteMemory(pageBase, other->ReadMemory(pageBase, pageSize));
            break;
        }
    }
}

/**
 * @brief Loads undocumented NT layouts once, preferring configured JSON, PDB, VFS JSON, installed JSON, then built-in layouts.
 * @param system The owning WindowsSystem, for config and VFS access.
 */
void WindowsKernel::EnsureStructLayoutsLoaded(WindowsSystem& system) {
    if (structLayoutsLoaded)
        return;
    structLayoutsLoaded = true; // exactly one attempt, regardless of outcome

    // Determine Windows build number from VFS ntoskrnl.exe if present, else from configured KUSER_SHARED_DATA.
    uint32_t buildNumber = system.systemInfo.kuserSharedData.NtBuildNumber;
    std::string exeRealPath = system.systemInfo.vfs.GetRealPath("C:\\Windows\\System32\\ntoskrnl.exe");
    if (system.systemInfo.vfs.FileExists(exeRealPath)) {
        std::ifstream exeFile(exeRealPath, std::ios::binary);
        if (exeFile.is_open()) {
            std::vector<uint8_t> exeBytes((std::istreambuf_iterator<char>(exeFile)), std::istreambuf_iterator<char>());
            try {
                buildNumber = KernelOffsetFallback::ResolveBuildNumber(exeBytes);
            } catch (const std::exception&) {
                // Fall back to configured NtBuildNumber if ntoskrnl.exe lacks VS_FIXEDFILEINFO.
            }
        }
    }

    static const std::vector<std::string> undocumentedStructs = { "_EPROCESS", "_HANDLE_TABLE", "_TOKEN" };

    // (1) Explicit kernelOffsetsJsonPath from EngineConfig (highest priority when configured)
    const std::string explicitJsonPath = system.systemInfo.kernelOffsetsJsonPath.empty()
        ? std::string()
        : system.systemInfo.kernelOffsetsJsonPath.string();

    // (2) Optional VFS ntoskrnl.pdb via llvm-pdbutil
    std::string pdbDump;
    bool havePdbDump = false;
#if !defined(TORITO_HAS_LLVM_PDBUTIL) || TORITO_HAS_LLVM_PDBUTIL
    std::string pdbRealPath = system.systemInfo.vfs.GetRealPath("C:\\Windows\\System32\\ntoskrnl.pdb");
    if (system.systemInfo.vfs.FileExists(pdbRealPath)) {
        try {
            pdbDump = PdbExtractor::DumpTypes(pdbRealPath);
            havePdbDump = true;
        } catch (const std::exception&) {
            // Optional PDB extraction failed or llvm-pdbutil unavailable; fall through.
        }
    }
#endif

    // (3) VFS C:\kernel_offsets.json fallback
    std::string vfsJsonPath;
    std::string candidateVfsJson = system.systemInfo.vfs.GetRealPath("C:\\kernel_offsets.json");
    if (system.systemInfo.vfs.FileExists(candidateVfsJson)) {
        vfsJsonPath = candidateVfsJson;
    }

    // (4) Installed / source data/kernel_offsets.json fallback
    const std::string installedJsonPath = ResolveInstalledKernelOffsetsJsonPath();

    // Apply for each undocumented struct in priority order:
    // (1) explicit JSON -> (2) PDB -> (3) VFS JSON -> (4) installed JSON -> (5) built-in stubs
    for (const std::string& structName : undocumentedStructs) {
        KernelStructLayout layout;
        bool loaded = false;

        if (!explicitJsonPath.empty() && buildNumber != 0) {
            try {
                layout = KernelOffsetFallback::LoadStructLayout(explicitJsonPath, buildNumber, structName);
                loaded = true;
            } catch (const std::exception&) {
                // Build/struct not in explicit JSON; try next source.
            }
        }

        if (!loaded && havePdbDump) {
            try {
                layout = PdbTypeParser::ParseStruct(pdbDump, structName);
                loaded = true;
            } catch (const std::exception&) {
                // Struct not in this PDB dump; try JSON fallbacks.
            }
        }

        if (!loaded && !vfsJsonPath.empty() && buildNumber != 0) {
            try {
                layout = KernelOffsetFallback::LoadStructLayout(vfsJsonPath, buildNumber, structName);
                loaded = true;
            } catch (const std::exception&) {
                // Not in VFS JSON; try installed JSON.
            }
        }

        if (!loaded && !installedJsonPath.empty() && buildNumber != 0) {
            try {
                layout = KernelOffsetFallback::LoadStructLayout(installedJsonPath, buildNumber, structName);
                loaded = true;
            } catch (const std::exception&) {
                // Not in installed JSON either; keep built-in Windows 10 19045 fallback stub.
            }
        }

        if (!loaded)
            continue;

        if (structName == "_EPROCESS") {
            auto it = layout.fieldOffsets.find("ActiveProcessLinks");
            if (it == layout.fieldOffsets.end())
                continue; // unusable without this field - keep the stub
            layout.fieldOffsets["ActiveProcessLinksBlink"] = it->second + 8;
        } else if (structName == "_HANDLE_TABLE") {
            if (layout.fieldOffsets.find("HandleCount") == layout.fieldOffsets.end()) {
                layout.fieldOffsets["HandleCount"] = layout.totalSize;
                layout.totalSize += 8;
            }
        }

        structLayouts[structName] = layout;
    }
}

/**
 * @brief Replays a write already applied to callingEngine into every other currently-live process's engine in system, mapping each one first via EnsureMapped if needed.
 * @param system The WindowsSystem to find every other live process's engine in.
 * @param callingEngine The engine the write was already applied to — skipped in the replay.
 * @param base The written struct instance's base address (for EnsureMapped's sizing).
 * @param structTotalSize The written struct's total size (for EnsureMapped's sizing).
 * @param address The absolute guest address that was written.
 * @param bytes The exact bytes that were written at address.
 */
void WindowsKernel::MirrorWrite(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, uint64_t structTotalSize, uint64_t address, const std::vector<uint8_t>& bytes) const {
    for (auto& [pid, proc] : system.processes) {
        UnicornEngine* other = proc->GetEngine();
        if (other == &callingEngine)
            continue;

        EnsureMapped(system, *other, base, structTotalSize);
        other->WriteMemory(address, bytes);
    }
}

/**
 * @brief Looks up a kernel struct's field layout by struct name, throwing if unknown.
 * @param structName The kernel structure name.
 * @return The matching layout.
 * @throws std::runtime_error if structName has no known layout.
 */
const KernelStructLayout& WindowsKernel::RequireStructLayout(const std::string& structName) const {
    const KernelStructLayout* layout = GetStructLayout(structName);
    if (!layout)
        throw std::runtime_error("WindowsKernel::RequireStructLayout: no known layout for struct \"" + structName + "\".");

    return *layout;
}

/**
 * @brief One-time (idempotent) setup of the kernel hook trampoline page.
 * @param system The owning WindowsSystem.
 * @param callingEngine The active process's engine — the first to map the trampoline page.
 */
void WindowsKernel::SetupKernelHooks(WindowsSystem& system, UnicornEngine& callingEngine) {
    if (kernelHooksSetup)
        return;
    kernelHooksSetup = true;

    kernelHookTrampolinePage = kernelAllocator64.Allocate(4096);
    if (!kernelHookTrampolinePage)
        throw std::runtime_error("WindowsKernel::SetupKernelHooks: kernel allocator exhausted allocating trampoline page.");

    EnsureMapped(system, callingEngine, kernelHookTrampolinePage, 4096);
    callingEngine.WriteMemory(kernelHookTrampolinePage, std::vector<uint8_t>(4096, 0x90));
    callingEngine.ProtectMemory(kernelHookTrampolinePage, 4096, UC_PROT_READ | UC_PROT_WRITE);
    nextTrampolineSlot = 0;

    // Assign a unique trampoline address to every registered hook that doesn't yet have one.
    for (auto& [dllName, funcs] : kernelExportAddresses) {
        for (auto& [funcName, entry] : funcs) {
            if (entry.trampolineAddress == 0)
                entry.trampolineAddress = AllocateTrampolineSlot();
        }
    }
}

/**
 * @brief Resolves a field's absolute guest address within one struct instance, looking its offset up in structLayouts.
 * @param base The struct instance's base address in guest memory.
 * @param structName The kernel structure name.
 * @param fieldName The field name within the structure.
 * @return The field's absolute guest address.
 * @throws std::runtime_error if structName or fieldName has no known layout entry.
 */
uint64_t WindowsKernel::ResolveFieldAddress(uint64_t base, const std::string& structName, const std::string& fieldName) const {
    const KernelStructLayout& layout = RequireStructLayout(structName);

    auto it = layout.fieldOffsets.find(fieldName);
    if (it == layout.fieldOffsets.end())
        throw std::runtime_error("WindowsKernel::ResolveFieldAddress: struct \"" + structName + "\" has no known field \"" + fieldName + "\".");

    return base + it->second;
}

/**
 * @brief Restores dynamic kernel-mode state captured by CaptureSnapshot().
 * @param snapshot The kernel-mode state to restore.
 */
void WindowsKernel::ApplySnapshot(const WindowsKernelSnapshot& snapshot) {
    decoyProcessBases = snapshot.decoyProcessBases;
    decoyProcessListSeeded = snapshot.decoyProcessListSeeded;
    currentlyLoadingDriverName = snapshot.currentlyLoadingDriverName;
    deviceSymbolicLinks = snapshot.deviceSymbolicLinks;
    kernelHookTrampolinePage = snapshot.kernelHookTrampolinePage;
    kernelHooksSetup = snapshot.kernelHooksSetup;
    loadedDrivers = snapshot.loadedDrivers;
    nextObHandle = snapshot.nextObHandle;
    nextTrampolineSlot = snapshot.nextTrampolineSlot;

    obRegistrations.clear();
    for (const auto& [handle, regSnapshot] : snapshot.obRegistrations) {
        ObRegistration reg;
        reg.handle = regSnapshot.handle;
        reg.entries.reserve(regSnapshot.entries.size());
        for (const auto& entrySnapshot : regSnapshot.entries) {
            ObCallbackEntry entry;
            entry.objectTypePtr = entrySnapshot.objectTypePtr;
            entry.operations = entrySnapshot.operations;
            entry.preOperation = entrySnapshot.preOperation;
            entry.postOperation = entrySnapshot.postOperation;
            reg.entries.push_back(entry);
        }
        obRegistrations[handle] = std::move(reg);
    }

    kernelAllocator32.ApplySnapshot(snapshot.kernelAllocator32);
    kernelAllocator64.ApplySnapshot(snapshot.kernelAllocator64);
    processListHeadAddress = snapshot.processListHeadAddress;
    processNotifyCallbacks = snapshot.processNotifyCallbacks;
    structLayouts = snapshot.structLayouts;
    structLayoutsLoaded = snapshot.structLayoutsLoaded;
}

/**
 * @brief Captures dynamic kernel-mode state for later restoration by ApplySnapshot().
 * @return The captured kernel-mode state.
 */
WindowsKernelSnapshot WindowsKernel::CaptureSnapshot() {
    WindowsKernelSnapshot snapshot;
    snapshot.decoyProcessBases = decoyProcessBases;
    snapshot.decoyProcessListSeeded = decoyProcessListSeeded;
    snapshot.currentlyLoadingDriverName = currentlyLoadingDriverName;
    snapshot.deviceSymbolicLinks = deviceSymbolicLinks;
    snapshot.kernelHookTrampolinePage = kernelHookTrampolinePage;
    snapshot.kernelHooksSetup = kernelHooksSetup;
    snapshot.loadedDrivers = loadedDrivers;
    snapshot.nextObHandle = nextObHandle;
    snapshot.nextTrampolineSlot = nextTrampolineSlot;

    for (const auto& [handle, reg] : obRegistrations) {
        ObRegistrationSnapshot regSnapshot;
        regSnapshot.handle = reg.handle;
        regSnapshot.entries.reserve(reg.entries.size());
        for (const auto& entry : reg.entries) {
            ObCallbackEntrySnapshot entrySnapshot;
            entrySnapshot.objectTypePtr = entry.objectTypePtr;
            entrySnapshot.operations = entry.operations;
            entrySnapshot.preOperation = entry.preOperation;
            entrySnapshot.postOperation = entry.postOperation;
            regSnapshot.entries.push_back(entrySnapshot);
        }
        snapshot.obRegistrations[handle] = std::move(regSnapshot);
    }

    snapshot.kernelAllocator32 = kernelAllocator32.CaptureSnapshot();
    snapshot.kernelAllocator64 = kernelAllocator64.CaptureSnapshot();
    snapshot.processListHeadAddress = processListHeadAddress;
    snapshot.processNotifyCallbacks = processNotifyCallbacks;
    snapshot.structLayouts = structLayouts;
    snapshot.structLayoutsLoaded = structLayoutsLoaded;

    return snapshot;
}

/**
 * @brief [EXPERIMENTAL] Synthesizes a kernel IRP for IRP_MJ_DEVICE_CONTROL and dispatches into the driver that owns deviceName.
 * @note Only METHOD_BUFFERED (0) and METHOD_NEITHER (3) transfer types are supported; METHOD_IN_DIRECT/METHOD_OUT_DIRECT are experimental stubs.
 * @param system The WindowsSystem instance.
 * @param callingProcess The process issuing the DeviceIoControl call.
 * @param deviceName The name of the target device.
 * @param ioControlCode The IOCTL control code.
 * @param inputBuffer The input buffer bytes to pass to the driver.
 * @param outputBuffer The output buffer to receive the driver's response bytes.
 * @return The NTSTATUS result of the dispatched IRP.
 */
int32_t WindowsKernel::DispatchDeviceIoControl(WindowsSystem& system, WindowsProcess& callingProcess, const std::string& deviceName, uint32_t ioControlCode, const std::vector<uint8_t>& inputBuffer, std::vector<uint8_t>& outputBuffer) {
    const LoadedDriver* driver = FindDriverForDevice(deviceName);
    if (!driver)
        throw std::runtime_error("WindowsKernel::DispatchDeviceIoControl: no driver registered for device \"" + deviceName + "\".");
    if (driver->deviceObjectBases.empty())
        throw std::runtime_error("WindowsKernel::DispatchDeviceIoControl: driver \"" + driver->driverName + "\" has no device objects.");

    callingProcess.LogProcess(LogLevel::Warning,
        std::format("[EXPERIMENTAL] Kernel IOCTL dispatch is experimental (device=\"{}\", IOCTL=0x{:08X}).", deviceName, ioControlCode));

    /**
     * @struct KernelAllocGuard
     * @brief Releases a temporary kernel allocation on scope exit.
     */
    struct KernelAllocGuard {
        MemoryAllocator& allocator; ///< Allocator that owns the address.
        uint64_t address = 0; ///< Address to release, or zero.

        /**
         * @brief Releases the allocation if one was assigned.
         */
        ~KernelAllocGuard() { if (address) allocator.Free(address); }
    };
    KernelAllocGuard irpGuard{ kernelAllocator64 };
    KernelAllocGuard islGuard{ kernelAllocator64 };
    KernelAllocGuard systemBufferGuard{ kernelAllocator64 };
    KernelAllocGuard neitherInputGuard{ kernelAllocator64 };
    KernelAllocGuard neitherOutputGuard{ kernelAllocator64 };

    UnicornEngine& engine = *callingProcess.GetEngine();
    const KernelStructLayout& doLayout  = RequireStructLayout("_DRIVER_OBJECT");
    const KernelStructLayout& irpLayout = RequireStructLayout("_IRP");
    const KernelStructLayout& islLayout = RequireStructLayout("_IO_STACK_LOCATION");

    uint64_t driverObjectBase = driver->driverObjectBase;
    uint64_t deviceObjectBase = driver->deviceObjectBases[0];
    uint8_t transferType = static_cast<uint8_t>(ioControlCode & 3);

    // Read MajorFunction[IRP_MJ_DEVICE_CONTROL] dispatch address from the DRIVER_OBJECT.
    uint64_t dispatchSlotAddr = driverObjectBase + doLayout.fieldOffsets.at("MajorFunction") + IRP_MJ_DEVICE_CONTROL * 8;
    EnsureMapped(system, engine, dispatchSlotAddr, 8);
    uint64_t dispatchRoutine = engine.ReadMemory<uint64_t>(dispatchSlotAddr);
    if (dispatchRoutine == 0 || dispatchRoutine == static_cast<uint64_t>(MagicTrap::MissingImport)) {
        callingProcess.LogProcess(LogLevel::Warning,
            std::format("[EXPERIMENTAL] Driver \"{}\" has no IRP_MJ_DEVICE_CONTROL handler; returning STATUS_INVALID_DEVICE_REQUEST.", driver->driverName));
        outputBuffer.clear();
        return static_cast<int32_t>(0xC0000010u); // STATUS_INVALID_DEVICE_REQUEST
    }

    if (transferType == 1 || transferType == 2) {
        callingProcess.LogProcess(LogLevel::Warning,
            std::format("[EXPERIMENTAL] IOCTL 0x{:08X} uses direct I/O transferType={} which is not emulated (MdlAddress will be null).", ioControlCode, transferType));
    }

    // Allocate ephemeral IRP and IO_STACK_LOCATION in kernel memory.
    uint64_t irpBase = kernelAllocator64.Allocate(irpLayout.totalSize);
    if (!irpBase)
        throw std::runtime_error("WindowsKernel::DispatchDeviceIoControl: kernel allocator exhausted (IRP).");

    irpGuard.address = irpBase;
    uint64_t islBase = kernelAllocator64.Allocate(islLayout.totalSize);
    if (!islBase)
        throw std::runtime_error("WindowsKernel::DispatchDeviceIoControl: kernel allocator exhausted (IO_STACK_LOCATION).");

    islGuard.address = islBase;

    EnsureMapped(system, engine, irpBase, irpLayout.totalSize);
    EnsureMapped(system, engine, islBase, islLayout.totalSize);

    engine.WriteMemory(irpBase, std::vector<uint8_t>(irpLayout.totalSize, 0));
    engine.WriteMemory(islBase, std::vector<uint8_t>(islLayout.totalSize, 0));

    // For METHOD_BUFFERED: allocate a SystemBuffer and copy the input into it.
    uint64_t systemBufferBase = 0;
    if (transferType == METHOD_BUFFERED) {
        uint64_t bufSize = std::max(inputBuffer.size(), outputBuffer.size());
        if (bufSize == 0) bufSize = 1;
        
        systemBufferBase = kernelAllocator64.Allocate(bufSize);
        
        if (!systemBufferBase)
            throw std::runtime_error("WindowsKernel::DispatchDeviceIoControl: kernel allocator exhausted (SystemBuffer).");
        
        systemBufferGuard.address = systemBufferBase;
        EnsureMapped(system, engine, systemBufferBase, bufSize);

        if (!inputBuffer.empty())
            engine.WriteMemory(systemBufferBase, inputBuffer);
    }

    uint64_t neitherInputBase = 0;
    uint64_t neitherOutputBase = 0;
    if (transferType == METHOD_NEITHER) {
        if (!inputBuffer.empty()) {
            neitherInputBase = kernelAllocator64.Allocate(inputBuffer.size());
            if (!neitherInputBase)
                throw std::runtime_error("WindowsKernel::DispatchDeviceIoControl: kernel allocator exhausted (Type3InputBuffer).");
            neitherInputGuard.address = neitherInputBase;
            EnsureMapped(system, engine, neitherInputBase, inputBuffer.size());
            engine.WriteMemory(neitherInputBase, inputBuffer);
        }

        if (!outputBuffer.empty()) {
            neitherOutputBase = kernelAllocator64.Allocate(outputBuffer.size());
            if (!neitherOutputBase)
                throw std::runtime_error("WindowsKernel::DispatchDeviceIoControl: kernel allocator exhausted (UserBuffer).");
            neitherOutputGuard.address = neitherOutputBase;
            EnsureMapped(system, engine, neitherOutputBase, outputBuffer.size());
            engine.WriteMemory(neitherOutputBase, std::vector<uint8_t>(outputBuffer.size(), 0));
        }
    }

    // Fill IRP fields directly (ephemeral per-call memory — no mirroring needed)
    engine.WriteMemory<uint64_t>(irpBase + irpLayout.fieldOffsets.at("CurrentStackLocation"), islBase);
    if (systemBufferBase)
        engine.WriteMemory<uint64_t>(irpBase + irpLayout.fieldOffsets.at("SystemBuffer"), systemBufferBase);
    if (neitherOutputBase)
        engine.WriteMemory<uint64_t>(irpBase + irpLayout.fieldOffsets.at("UserBuffer"), neitherOutputBase);

    // Fill IO_STACK_LOCATION fields
    engine.WriteMemory(islBase + islLayout.fieldOffsets.at("MajorFunction"), std::vector<uint8_t>{ IRP_MJ_DEVICE_CONTROL });
    engine.WriteMemory<uint64_t>(islBase + islLayout.fieldOffsets.at("DeviceObject"), deviceObjectBase);
    engine.WriteMemory<uint32_t>(islBase + islLayout.fieldOffsets.at("Parameters.DeviceIoControl.InputBufferLength"),  static_cast<uint32_t>(inputBuffer.size()));
    engine.WriteMemory<uint32_t>(islBase + islLayout.fieldOffsets.at("Parameters.DeviceIoControl.IoControlCode"),      ioControlCode);
    engine.WriteMemory<uint32_t>(islBase + islLayout.fieldOffsets.at("Parameters.DeviceIoControl.OutputBufferLength"), static_cast<uint32_t>(outputBuffer.size()));
    if (neitherInputBase)
        engine.WriteMemory<uint64_t>(islBase + islLayout.fieldOffsets.at("Parameters.DeviceIoControl.Type3InputBuffer"), neitherInputBase);

    // Dispatch: driver's DispatchRoutine(PDEVICE_OBJECT, PIRP)
    callingProcess.CallGuestCallback(dispatchRoutine, { deviceObjectBase, irpBase });

    // Read back IoStatus from the IRP.
    int32_t  ntStatus    = engine.ReadMemory<int32_t> (irpBase + irpLayout.fieldOffsets.at("IoStatus.Status"));
    uint64_t information = engine.ReadMemory<uint64_t>(irpBase + irpLayout.fieldOffsets.at("IoStatus.Information"));

    // For METHOD_NEITHER, the driver wrote its response directly into UserBuffer itself (there is no I/O-manager-owned copy step the way METHOD_BUFFERED has)
    if (transferType == 3 && neitherOutputBase && information > 0) {
        uint64_t copySize = std::min(information, static_cast<uint64_t>(outputBuffer.size()));
        auto responseBytes = engine.ReadMemory(neitherOutputBase, copySize);
        outputBuffer.assign(responseBytes.begin(), responseBytes.end());
    } else if (transferType == 3) {
        outputBuffer.clear();
    }

    // For METHOD_BUFFERED, copy the driver's response back into outputBuffer
    if (transferType == 0 && systemBufferBase && information > 0) {
        uint64_t copySize = std::min(information, static_cast<uint64_t>(outputBuffer.size()));
        auto responseBytes = engine.ReadMemory(systemBufferBase, copySize);
        outputBuffer.assign(responseBytes.begin(), responseBytes.end());
    } else if (transferType != 3) {
        outputBuffer.clear();
    }

    return ntStatus;
}

/**
 * @brief One-time (idempotent) seeding of the decoy PsActiveProcessList: allocates a standalone _LIST_ENTRY head plus one _EPROCESS-shaped block per WindowsSystem::knownSystemProcesses entry from the 64-bit kernel allocator, writes each one's UniqueProcessId/ImageFileName, and threads them into a real circular doubly-linked list via ActiveProcessLinks, and gives each node a real, independently allocated (minimally populated) decoy _TOKEN/_HANDLE_TABLE object via Token/ObjectTable.
 * @param system The owning WindowsSystem (for knownSystemProcesses and the write-through/sync machinery in EnsureMapped/MirrorWrite).
 * @param callingEngine The first process's engine, used to perform the writes.
 */
void WindowsKernel::EnsureDecoyProcessListSeeded(WindowsSystem& system, UnicornEngine& callingEngine) {
    if (decoyProcessListSeeded)
        return;

    EnsureStructLayoutsLoaded(system);

    MemoryAllocator& allocator = GetKernelAllocator(true);
    const KernelStructLayout& eprocessLayout = RequireStructLayout("_EPROCESS");
    const KernelStructLayout& listEntryLayout = RequireStructLayout("_LIST_ENTRY");

    processListHeadAddress = allocator.Allocate(listEntryLayout.totalSize);
    if (!processListHeadAddress)
        throw std::runtime_error("WindowsKernel::EnsureDecoyProcessListSeeded: kernel allocator out of memory for the PsActiveProcessList head.");

    // An empty LIST_ENTRY head points to itself in both directions - the same convention real Windows' InitializeListHead uses. Every step below keeps the list circular at all times
    WriteField<uint64_t>(system, callingEngine, processListHeadAddress, "_LIST_ENTRY", "Flink", processListHeadAddress);
    WriteField<uint64_t>(system, callingEngine, processListHeadAddress, "_LIST_ENTRY", "Blink", processListHeadAddress);

    uint64_t previousBase = 0;   ///< 0 = no decoy node linked yet, so the PREVIOUS neighbor to fix up is the head itself

    for (const auto& [pid, name] : system.knownSystemProcesses) {
        uint64_t base = allocator.Allocate(eprocessLayout.totalSize);
        if (!base)
            throw std::runtime_error("WindowsKernel::EnsureDecoyProcessListSeeded: kernel allocator out of memory for decoy \"" + name + "\".");

        WriteField<uint64_t>(system, callingEngine, base, "_EPROCESS", "UniqueProcessId", static_cast<uint64_t>(pid));

        // Real ImageFileName is a fixed 16-byte ANSI buffer, not necessarily null-terminated if
        // the name fills all 15 usable bytes — zero-pad the rest ourselves instead.
        std::vector<uint8_t> imageName(16, 0);
        std::memcpy(imageName.data(), name.data(), std::min<size_t>(name.size(), 15));
        WriteFieldBytes(system, callingEngine, base, "_EPROCESS", "ImageFileName", imageName);

        const KernelStructLayout& tokenLayout = RequireStructLayout("_TOKEN");
        uint64_t tokenBase = allocator.Allocate(tokenLayout.totalSize);
        if (!tokenBase)
            throw std::runtime_error("WindowsKernel::EnsureDecoyProcessListSeeded: kernel allocator out of memory for \"" + name + "\"'s decoy _TOKEN.");
        WriteField<uint64_t>(system, callingEngine, tokenBase, "_TOKEN", "TokenId", static_cast<uint64_t>(pid));
        WriteField<uint32_t>(system, callingEngine, tokenBase, "_TOKEN", "SessionId", 0u);
        WriteField<uint64_t>(system, callingEngine, base, "_EPROCESS", "Token", tokenBase);

        const KernelStructLayout& handleTableLayout = RequireStructLayout("_HANDLE_TABLE");
        uint64_t handleTableBase = allocator.Allocate(handleTableLayout.totalSize);
        if (!handleTableBase)
            throw std::runtime_error("WindowsKernel::EnsureDecoyProcessListSeeded: kernel allocator out of memory for \"" + name + "\"'s decoy _HANDLE_TABLE.");
        WriteField<uint32_t>(system, callingEngine, handleTableBase, "_HANDLE_TABLE", "HandleCount", 0u);
        WriteField<uint64_t>(system, callingEngine, base, "_EPROCESS", "ObjectTable", handleTableBase);

        uint64_t entryAddress = ResolveFieldAddress(base, "_EPROCESS", "ActiveProcessLinks");
        uint64_t previousEntryAddress = previousBase ? ResolveFieldAddress(previousBase, "_EPROCESS", "ActiveProcessLinks") : processListHeadAddress;

        WriteField<uint64_t>(system, callingEngine, base, "_EPROCESS", "ActiveProcessLinksBlink", previousEntryAddress);
        WriteField<uint64_t>(system, callingEngine, base, "_EPROCESS", "ActiveProcessLinks", processListHeadAddress);

        if (previousBase)
            WriteField<uint64_t>(system, callingEngine, previousBase, "_EPROCESS", "ActiveProcessLinks", entryAddress);
        else
            WriteField<uint64_t>(system, callingEngine, processListHeadAddress, "_LIST_ENTRY", "Flink", entryAddress);

        WriteField<uint64_t>(system, callingEngine, processListHeadAddress, "_LIST_ENTRY", "Blink", entryAddress);

        decoyProcessBases[pid] = base;
        previousBase = base;
    }

    decoyProcessListSeeded = true;
}

/**
 * @brief Returns the kernel memory allocator matching a process's bitness.
 * @param is64 True for the 64-bit kernel allocator, false for the 32-bit one.
 * @return Reference to the matching kernel MemoryAllocator.
 */
MemoryAllocator& WindowsKernel::GetKernelAllocator(bool is64) {
    return is64 ? kernelAllocator64 : kernelAllocator32;
}

/**
 * @brief Returns the decoy PsActiveProcessList head's guest address (a standalone _LIST_ENTRY, not embedded in any _EPROCESS) — the starting point for walking the decoy list.
 * @return The list head's guest address, or 0.
 */
uint64_t WindowsKernel::GetProcessListHeadAddress() const {
    return processListHeadAddress;
}

/**
 * @brief Looks up a kernel struct's field layout by struct name.
 * @param structName The kernel structure name.
 * @return The matching layout, or nullptr if structName has no known layout.
 */
const KernelStructLayout* WindowsKernel::GetStructLayout(const std::string& structName) const {
    auto it = structLayouts.find(structName);
    return it != structLayouts.end() ? &it->second : nullptr;
}

/**
 * @brief Reads raw bytes from a field of a kernel structure instance.
 * @param system The WindowsSystem callingEngine belongs to.
 * @param callingEngine The engine to read through.
 * @param base The struct instance's base address in guest memory.
 * @param structName The kernel structure name.
 * @param fieldName The field name within the structure.
 * @param size The number of bytes to read, starting at the field's offset.
 * @return The field's raw bytes.
 */
std::vector<uint8_t> WindowsKernel::ReadFieldBytes(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, const std::string& structName, const std::string& fieldName, uint64_t size) const {
    EnsureMapped(system, callingEngine, base, RequireStructLayout(structName).totalSize);
    return callingEngine.ReadMemory(ResolveFieldAddress(base, structName, fieldName), size);
}

/**
 * @brief Looks up the LoadedDriver that owns a symbolic device name.
 * @param deviceName Lowercase symbolic device name.
 * @return Pointer to the LoadedDriver, or nullptr if not found.
 */
const LoadedDriver* WindowsKernel::FindDriverForDevice(const std::string& deviceName) const {
    auto symIt = deviceSymbolicLinks.find(deviceName);
    if (symIt == deviceSymbolicLinks.end())
        return nullptr;
    auto drvIt = loadedDrivers.find(symIt->second);
    if (drvIt == loadedDrivers.end())
        return nullptr;
    return &drvIt->second;
}

/**
 * @brief Installs all registered kernel hook callbacks into one process's fastLookup dispatch table.
 * @param proc The process to install hooks on.
 */
void WindowsKernel::InstallKernelHooksOnProcess(WindowsProcess& proc) {
    for (const auto& [dllName, funcs] : kernelExportAddresses) {
        for (const auto& [funcName, entry] : funcs) {
            if (!entry.callback || entry.trampolineAddress == 0)
                continue;
            proc.InstallKernelHookCallback(entry.trampolineAddress, entry.callback, dllName, funcName);
        }
    }
}

/**
 * @brief Enumerates every registered device symbolic link.
 * @return Vector of {deviceName, driverName} pairs from deviceSymbolicLinks.
 */
std::vector<std::pair<std::string, std::string>> WindowsKernel::ListDeviceSymbolicLinks() const {
    std::vector<std::pair<std::string, std::string>> result;
    result.reserve(deviceSymbolicLinks.size());

    for (const auto& [deviceName, driverName] : deviceSymbolicLinks)
        result.emplace_back(deviceName, driverName);

    return result;
}

/**
 * @brief Lists the image base addresses of loaded drivers.
 * @return The loaded driver image base addresses.
 */
std::vector<uint64_t> WindowsKernel::ListLoadedDrivers() const {
    std::vector<uint64_t> result;
    result.reserve(loadedDrivers.size());

    for (const auto& [driverName, driver] : loadedDrivers)
        result.push_back(driver.imageBase);

    return result;
}

/**
 * @brief [EXPERIMENTAL] Loads a kernel-mode driver into the system's kernel address space and runs DriverEntry.
 * @note Driver loading is experimental: only 64-bit images are supported and only a partial subset of NTOSKRNL/WDM exports are hooked.
 * @param system The owning WindowsSystem.
 * @param callingProcess The process whose engine DriverEntry runs on.
 * @param driverRealPath Real (host) path to the driver image file (.sys or .dll).
 * @param driverName Driver name used as the loadedDrivers key.
 */
void WindowsKernel::LoadDriver(WindowsSystem& system, WindowsProcess& callingProcess, const std::string& driverRealPath, const std::string& driverName) {
    if (loadedDrivers.count(driverName))
        return;

    callingProcess.LogProcess(LogLevel::Warning,
        std::format("[EXPERIMENTAL] Kernel driver emulation is experimental (loading \"{}\").", driverName));

    EnsureStructLayoutsLoaded(system);

    // Parse the driver PE.
    PEFile driverPE(driverRealPath);
    PEInfo driverInfo = driverPE.GetPEInfo();

    if (!driverInfo.is64)
        throw std::runtime_error("WindowsKernel::LoadDriver: 32-bit kernel drivers are not supported.");
    if (driverInfo.sizeOfImage == 0 || driverInfo.sizeOfImage > (512ULL * 1024 * 1024))
        throw std::runtime_error("WindowsKernel::LoadDriver: driver \"" + driverName + "\" has invalid or oversized SizeOfImage.");

    /**
     * @struct KernelAllocRollback
     * @brief Releases an uncommitted kernel allocation on scope exit.
     */
    struct KernelAllocRollback {
        MemoryAllocator& allocator; ///< Allocator that owns the address.
        uint64_t address = 0; ///< Address to release, or zero.
        bool committed = false; ///< Whether ownership has been committed.

        /**
         * @brief Releases an assigned allocation unless it was committed.
         */
        ~KernelAllocRollback() { if (!committed && address) allocator.Free(address); }
    };

    // Allocate kernel VA (page-aligned, from 64-bit kernel range).
    uint64_t imageBase = kernelAllocator64.Allocate(driverInfo.sizeOfImage);
    if (!imageBase)
        throw std::runtime_error("WindowsKernel::LoadDriver: kernel allocator exhausted loading \"" + driverName + "\".");
    KernelAllocRollback imageGuard{ kernelAllocator64, imageBase };

    int64_t delta = static_cast<int64_t>(imageBase) - static_cast<int64_t>(driverInfo.preferredBase);
    driverInfo.imageBase = imageBase;

    // Apply relocations into the in-memory section data (no engine writes yet).
    if (delta != 0) {
        for (auto& block : driverInfo.relocations) {
            for (const auto& entry : block.entries) {
                uint64_t rva = block.address + entry.offset;
                for (auto& section : driverInfo.sections) {
                    uint64_t sectionEnd = static_cast<uint64_t>(section.virtualAddress) + section.virtualSize;
                    if (rva >= section.virtualAddress && rva < sectionEnd) {
                        size_t off = static_cast<size_t>(rva - section.virtualAddress);
                        if (entry.type == IMAGE_REL_BASED_DIR64 && off + 8 <= section.data.size()) {
                            uint64_t val; std::memcpy(&val, &section.data[off], 8);
                            val += static_cast<uint64_t>(delta); std::memcpy(&section.data[off], &val, 8);
                        } else if (entry.type == IMAGE_REL_BASED_HIGHLOW && off + 4 <= section.data.size()) {
                            uint32_t val; std::memcpy(&val, &section.data[off], 4);
                            val += static_cast<uint32_t>(delta); std::memcpy(&section.data[off], &val, 4);
                        }
                        break;
                    }
                }
            }
        }
    }

    // Map image into the calling engine first (EnsureMapped, then write headers + sections).
    UnicornEngine& callingEngine = *callingProcess.GetEngine();
    EnsureMapped(system, callingEngine, imageBase, driverInfo.sizeOfImage);
    if (!driverInfo.header.empty()) {
        size_t headerCopySize = std::min<size_t>(driverInfo.header.size(), static_cast<size_t>(driverInfo.sizeOfImage));
        std::vector<uint8_t> clampedHeader(driverInfo.header.begin(), driverInfo.header.begin() + headerCopySize);
        callingEngine.WriteMemory(imageBase, clampedHeader);
    }
    for (const auto& section : driverInfo.sections) {
        if (section.virtualAddress >= driverInfo.sizeOfImage || section.data.empty())
            continue;
        size_t dataCopySize = static_cast<size_t>(std::min<uint64_t>(section.data.size(), driverInfo.sizeOfImage - section.virtualAddress));
        if (dataCopySize == section.data.size()) {
            callingEngine.WriteMemory(imageBase + section.virtualAddress, section.data);
        } else {
            std::vector<uint8_t> clamped(section.data.begin(), section.data.begin() + dataCopySize);
            callingEngine.WriteMemory(imageBase + section.virtualAddress, clamped);
        }
    }

    // Propagate image to every other live engine via EnsureMapped (which bulk-copies from callingEngine).
    for (auto& [pid, proc] : system.processes) {
        UnicornEngine* other = proc->GetEngine();
        if (other == &callingEngine)
            continue;
        EnsureMapped(system, *other, imageBase, driverInfo.sizeOfImage);
    }

    // Ensure the trampoline page is set up and every registered kernel hook has a unique address
    // before we patch IATs — SetupKernelHooks is idempotent after the first call.
    SetupKernelHooks(system, callingEngine);

    // Install all kernel hook callbacks into this process's fastLookup so DriverEntry's outbound
    // calls (IoCreateDevice, etc.) are properly intercepted from the start.
    InstallKernelHooksOnProcess(callingProcess);

    // Patch imports in every engine: registered kernel hooks get their trampoline address;
    // everything else gets MagicTrap::MissingImport so unimplemented calls are caught and logged.
    const uint64_t missingTrap = static_cast<uint64_t>(MagicTrap::MissingImport);
    for (const auto& import : driverInfo.imports) {
        uint64_t realIatAddr = import.iatAddress + delta;
        if (realIatAddr < imageBase || realIatAddr + sizeof(uint64_t) > imageBase + driverInfo.sizeOfImage)
            continue;
        std::string dllKey = import.dllName;
        std::transform(dllKey.begin(), dllKey.end(), dllKey.begin(), ::tolower);
        for (const std::string& ext : { std::string(".sys"), std::string(".dll"), std::string(".exe") }) {
            if (dllKey.size() > ext.size() && dllKey.substr(dllKey.size() - ext.size()) == ext)
                dllKey = dllKey.substr(0, dllKey.size() - ext.size());
        }
        uint64_t hookAddr = missingTrap;
        auto dllIt = kernelExportAddresses.find(dllKey);
        if (dllIt != kernelExportAddresses.end()) {
            auto funcIt = dllIt->second.find(import.functionName);
            if (funcIt != dllIt->second.end())
                hookAddr = funcIt->second.trampolineAddress;
        }
        // Write to all engines — IAT lives in kernel space, shared across all engines.
        callingEngine.WriteMemory(realIatAddr, hookAddr);
        for (auto& [pid, proc] : system.processes) {
            UnicornEngine* other = proc->GetEngine();
            if (other == &callingEngine)
                continue;
            other->WriteMemory(realIatAddr, hookAddr);
        }
    }

    // Allocate and populate DRIVER_OBJECT in kernel memory.
    const KernelStructLayout& doLayout = RequireStructLayout("_DRIVER_OBJECT");
    uint64_t driverObjectBase = kernelAllocator64.Allocate(doLayout.totalSize);
    if (!driverObjectBase)
        throw std::runtime_error("WindowsKernel::LoadDriver: kernel allocator exhausted allocating DRIVER_OBJECT for \"" + driverName + "\".");
    KernelAllocRollback doGuard{ kernelAllocator64, driverObjectBase };

    WriteField<uint64_t>(system, callingEngine, driverObjectBase, "_DRIVER_OBJECT", "DriverInit",  imageBase + driverInfo.addressOfEntryPoint);
    WriteField<uint64_t>(system, callingEngine, driverObjectBase, "_DRIVER_OBJECT", "DriverStart", imageBase);
    WriteField<uint32_t>(system, callingEngine, driverObjectBase, "_DRIVER_OBJECT", "DriverSize",  static_cast<uint32_t>(driverInfo.sizeOfImage));

    // Pre-fill MajorFunction[] with MissingImport trap; DriverEntry will overwrite the slots it handles.
    std::vector<uint8_t> majorFuncBuf((IRP_MJ_MAXIMUM_FUNCTION + 1) * 8);
    for (uint8_t i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i)
        std::memcpy(majorFuncBuf.data() + i * 8, &missingTrap, 8);
    WriteFieldBytes(system, callingEngine, driverObjectBase, "_DRIVER_OBJECT", "MajorFunction", majorFuncBuf);

    const uint64_t unicodeStringSize = 16; // _UNICODE_STRING: Length(2)+MaxLength(2)+pad(4)+Buffer(8)
    uint64_t registryPathBase = kernelAllocator64.Allocate(unicodeStringSize);
    if (!registryPathBase)
        throw std::runtime_error("WindowsKernel::LoadDriver: kernel allocator exhausted allocating registry path for \"" + driverName + "\".");
    KernelAllocRollback regPathGuard{ kernelAllocator64, registryPathBase };
    EnsureMapped(system, callingEngine, registryPathBase, unicodeStringSize);
    // Leave zeroed — Unicorn zero-initializes newly mapped pages, and EnsureMapped allocated fresh.

    const uint64_t entryPoint = imageBase + driverInfo.addressOfEntryPoint;
    LoadedDriver record;
    record.driverEntryAddress = entryPoint;
    record.driverName = driverName;
    record.driverObjectBase = driverObjectBase;
    record.imageBase = imageBase;
    record.imageSize = static_cast<uint32_t>(driverInfo.sizeOfImage);
    loadedDrivers[driverName] = std::move(record);

    currentlyLoadingDriverName = driverName;
    try {
        callingProcess.CallGuestCallback(entryPoint, { driverObjectBase, registryPathBase });
    } catch (...) {
        currentlyLoadingDriverName.clear();
        loadedDrivers.erase(driverName);
        throw;
    }
    currentlyLoadingDriverName.clear();
    imageGuard.committed = true;
    doGuard.committed = true;
    regPathGuard.committed = true;
}

/**
 * @brief Records a symbolic link from a device name to the currently-loading driver.
 * @param deviceName Lowercase symbolic device name.
 */
void WindowsKernel::RegisterDeviceSymbolicLink(const std::string& deviceName) {
    if (!currentlyLoadingDriverName.empty())
        deviceSymbolicLinks[deviceName] = currentlyLoadingDriverName;
}

/**
 * @brief Registers a C++ callback for one kernel-mode export using DLL notation.
 * @param name The exported function in "dll!func" notation.
 * @param callback The C++ callback to install into fastLookup on active processes.
 */
void WindowsKernel::RegisterKernelHook(const std::string& name, CodeHookCallback callback) {
    size_t sepPos = name.find('!');
    if (sepPos == std::string::npos)
        sepPos = name.find('.');

    if (sepPos == std::string::npos)
        return;

    std::string dllName = name.substr(0, sepPos);
    std::string funcName = name.substr(sepPos + 1);
    RegisterKernelHook(dllName, funcName, std::move(callback));
}

/**
 * @brief Registers a C++ callback for one kernel-mode export.
 * @param dllName The exporting DLL/SYS name (extension optional, matching is case-insensitive).
 * @param funcName The exported function name.
 * @param callback The C++ callback to install into fastLookup on active processes.
 */
void WindowsKernel::RegisterKernelHook(const std::string& dllName, const std::string& funcName, CodeHookCallback callback) {
    std::string key = dllName;
    std::transform(key.begin(), key.end(), key.begin(), ::tolower);
    for (const std::string& ext : { std::string(".sys"), std::string(".dll") }) {
        if (key.size() > ext.size() && key.substr(key.size() - ext.size()) == ext)
            key = key.substr(0, key.size() - ext.size());
    }
    auto& entry = kernelExportAddresses[key][funcName];
    entry.callback = std::move(callback);
    // Preserve an already-assigned trampolineAddress if SetupKernelHooks already ran.
}

/**
 * @brief Parses an OB_CALLBACK_REGISTRATION from guest memory and records the per-object-type pre/post callbacks.
 * @param system The owning WindowsSystem.
 * @param engine The active process's engine.
 * @param pRegistration Guest address of the OB_CALLBACK_REGISTRATION.
 * @return The fake registration handle.
 */
uint64_t WindowsKernel::RegisterObCallbacks(WindowsSystem& system, UnicornEngine& engine, uint64_t pRegistration) {
    if (pRegistration == 0)
        return 0;
    EnsureMapped(system, engine, pRegistration, 0x28);
    uint16_t count    = engine.ReadMemory<uint16_t>(pRegistration + 0x02);
    uint64_t pOpArray = engine.ReadMemory<uint64_t>(pRegistration + 0x20);

    ObRegistration reg;
    reg.handle = nextObHandle++;
    if (pOpArray != 0 && count > 0) {
        EnsureMapped(system, engine, pOpArray, static_cast<uint64_t>(count) * 0x20);
        for (uint16_t i = 0; i < count; ++i) {
            uint64_t entry = pOpArray + static_cast<uint64_t>(i) * 0x20;
            ObCallbackEntry cb;
            cb.objectTypePtr = engine.ReadMemory<uint64_t>(entry + 0x00);
            cb.operations    = engine.ReadMemory<uint32_t>(entry + 0x08);
            cb.preOperation  = engine.ReadMemory<uint64_t>(entry + 0x10);
            cb.postOperation = engine.ReadMemory<uint64_t>(entry + 0x18);
            reg.entries.push_back(cb);
        }
    }
    obRegistrations[reg.handle] = std::move(reg);
    return obRegistrations.rbegin()->first; // stable handle
}

/**
 * @brief Removes a process-create/delete notification callback from processNotifyCallbacks.
 * @param address Guest address of the routine to remove.
 */
void WindowsKernel::RemoveProcessNotifyCallback(uint64_t address) {
    auto it = std::find(processNotifyCallbacks.begin(), processNotifyCallbacks.end(), address);
    if (it != processNotifyCallbacks.end())
        processNotifyCallbacks.erase(it);
}

/**
 * @brief Removes one _EPROCESS node from the decoy PsActiveProcessList by patching its neighbors' Flink/Blink pointers (DKOM unlink).
 * @param system The owning WindowsSystem.
 * @param callingEngine The active process's engine, used for reads and the first write.
 * @param base The _EPROCESS instance base address of the node to unlink.
 */
void WindowsKernel::UnlinkProcess(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base) {
    if (!base)
        throw std::runtime_error("WindowsKernel::UnlinkProcess: base address is 0.");

    uint64_t myFlinkAddr = ResolveFieldAddress(base, "_EPROCESS", "ActiveProcessLinks");
    uint64_t myBlinkAddr = ResolveFieldAddress(base, "_EPROCESS", "ActiveProcessLinksBlink");

    EnsureMapped(system, callingEngine, base, RequireStructLayout("_EPROCESS").totalSize);
    uint64_t nextEntryAddr = callingEngine.ReadMemory<uint64_t>(myFlinkAddr);  // next node's _LIST_ENTRY address
    uint64_t prevEntryAddr = callingEngine.ReadMemory<uint64_t>(myBlinkAddr);  // prev node's _LIST_ENTRY address

    uint64_t activeLinkOffset = RequireStructLayout("_EPROCESS").fieldOffsets.at("ActiveProcessLinks");
    if (nextEntryAddr == 0 || prevEntryAddr == 0)
        return;

    auto entryAddrToBase = [&](uint64_t entryAddr) -> uint64_t {
        // Head: the standalone _LIST_ENTRY is its own base.
        if (entryAddr == processListHeadAddress)
            return processListHeadAddress;
        return entryAddr - activeLinkOffset;
    };

    uint64_t nextBase = entryAddrToBase(nextEntryAddr);
    uint64_t prevBase = entryAddrToBase(prevEntryAddr);

    bool nextIsHead = (nextEntryAddr == processListHeadAddress);
    bool prevIsHead = (prevEntryAddr == processListHeadAddress);

    if (nextIsHead)
        WriteField<uint64_t>(system, callingEngine, nextBase, "_LIST_ENTRY", "Blink", prevEntryAddr);
    else
        WriteField<uint64_t>(system, callingEngine, nextBase, "_EPROCESS", "ActiveProcessLinksBlink", prevEntryAddr);

    if (prevIsHead)
        WriteField<uint64_t>(system, callingEngine, prevBase, "_LIST_ENTRY", "Flink", nextEntryAddr);
    else
        WriteField<uint64_t>(system, callingEngine, prevBase, "_EPROCESS", "ActiveProcessLinks", nextEntryAddr);
}

/**
 * @brief Removes the ObRegisterCallbacks registration identified by handle.
 * @param handle The fake handle that RegisterObCallbacks returned.
 */
void WindowsKernel::UnregisterObCallbacks(uint64_t handle) {
    obRegistrations.erase(handle);
}

/**
 * @brief Walks the decoy PsActiveProcessList, returning the _EPROCESS base address of every reachable node.
 * @param system The owning WindowsSystem.
 * @param callingEngine The active process's engine, used for all reads.
 * @return Ordered list of _EPROCESS base addresses for every reachable decoy node.
 */
std::vector<uint64_t> WindowsKernel::WalkProcessList(WindowsSystem& system, UnicornEngine& callingEngine) const {
    if (!processListHeadAddress)
        throw std::runtime_error("WindowsKernel::WalkProcessList: EnsureDecoyProcessListSeeded() has not run yet.");

    const KernelStructLayout& eprocessLayout = RequireStructLayout("_EPROCESS");
    uint64_t activeLinkOffset = eprocessLayout.fieldOffsets.at("ActiveProcessLinks");

    EnsureMapped(system, callingEngine, processListHeadAddress, RequireStructLayout("_LIST_ENTRY").totalSize);
    uint64_t currentEntryAddr = callingEngine.ReadMemory<uint64_t>(processListHeadAddress);  // head's Flink

    std::vector<uint64_t> result;
    std::unordered_set<uint64_t> visitedEntries;
    constexpr size_t kMaxProcessListEntries = 4096;
    while (currentEntryAddr != processListHeadAddress && currentEntryAddr != 0 && result.size() < kMaxProcessListEntries) {
        if (!visitedEntries.insert(currentEntryAddr).second)
            break;
        if (currentEntryAddr < activeLinkOffset)
            break;
        uint64_t nodeBase = currentEntryAddr - activeLinkOffset;
        result.push_back(nodeBase);

        EnsureMapped(system, callingEngine, nodeBase, eprocessLayout.totalSize);
        currentEntryAddr = callingEngine.ReadMemory<uint64_t>(currentEntryAddr);  // read this node's Flink
    }

    return result;
}

/**
 * @brief Writes one field of a kernel struct instance from a raw byte buffer, then mirrors the write into every other live process's engine — see ReadFieldBytes for why some fields need this instead of WriteField<T>.
 * @param system The WindowsSystem callingEngine belongs to.
 * @param callingEngine The engine to write through first.
 * @param base The struct instance's base address in guest memory.
 * @param structName The name of the struct containing the field.
 * @param fieldName The name of the field within the struct.
 * @param bytes The raw bytes to write, starting at the field's offset.
 */
void WindowsKernel::WriteFieldBytes(WindowsSystem& system, UnicornEngine& callingEngine, uint64_t base, const std::string& structName, const std::string& fieldName, const std::vector<uint8_t>& bytes) const {
    const KernelStructLayout& layout = RequireStructLayout(structName);
    EnsureMapped(system, callingEngine, base, layout.totalSize);

    uint64_t address = ResolveFieldAddress(base, structName, fieldName);
    callingEngine.WriteMemory(address, bytes);
    MirrorWrite(system, callingEngine, base, layout.totalSize, address, bytes);
}
