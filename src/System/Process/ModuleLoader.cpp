#include <torito/System/Process/ModuleLoader.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <torito/Format/PEFile.hpp>
#include <torito/Core/Utils.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/Emulation/CapstoneEngine.hpp>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <format>
#include <algorithm>
#include <iostream>
#include <cstring>


/**
 * @namespace
 * @brief Holds limits for mapped images and loader storage.
 */
namespace {
    constexpr uint64_t kMaxMappedPeImageBytes = 512ULL * 1024 * 1024; ///< 512 MiB ceiling on mapped PE SizeOfImage
    constexpr uint32_t kLdrPoolLimitOffset    = 0x2000;               ///< End of LDR entry pool (start of string pool)
    constexpr uint32_t kLdrRegionSize         = 0x10000;              ///< Total mapped LDR page block size
}

/**
 * @brief Associates the loader with a process.
 * @param process Process whose modules are loaded.
 */
ModuleLoader::ModuleLoader(WindowsProcess& process)
    : process(process) {}

/**
 * @brief Adds a module entry to the emulated loader lists.
 * @param name Module name.
 * @param base Module image base address.
 * @param size Module image size in bytes.
 * @param ldrHeadAddress Address of the loader data.
 * @param is64 Whether to use 64-bit loader structures.
 */
void ModuleLoader::AddLdrEntry(const std::string& name, uint64_t base, uint32_t size, uint64_t ldrHeadAddress, bool is64) {
    auto InsertEntry = [this, base, size, ldrHeadAddress, is64](uint16_t stringLength, uint64_t entryAddress, uint64_t stringAddress) {
        auto LinkTailList = [this, is64](uint64_t listHead, uint64_t entryLinks) {
            auto link = [this, listHead, entryLinks](auto type) {

                /**
                 * @brief Integer type used for loader list pointers.
                 */
                using T = decltype(type);
                T currentTailAddr = process.GetEngine()->ReadMemory<T>(listHead + sizeof(T));
                const T listHeadT = static_cast<T>(listHead);
                const T entryLinksT = static_cast<T>(entryLinks);

                process.GetEngine()->WriteMemory<T>(entryLinks, listHeadT);
                process.GetEngine()->WriteMemory<T>(entryLinks + sizeof(T), currentTailAddr);
                process.GetEngine()->WriteMemory<T>(currentTailAddr, entryLinksT);
                process.GetEngine()->WriteMemory<T>(listHead + sizeof(T), entryLinksT);
            };

            if (is64)
                link(uint64_t{});
            else
                link(uint32_t{});
        };

        if (is64) {
            LDR_DATA_TABLE_ENTRY64 entry64{};
            entry64.DllBase = base;
            entry64.SizeOfImage = size;
            entry64.BaseDllName.Length = stringLength * 2;
            entry64.BaseDllName.MaximumLength = (stringLength + 1) * 2;
            entry64.BaseDllName.Buffer = stringAddress;
            entry64.FullDllName = entry64.BaseDllName;

            process.GetEngine()->WriteMemory(entryAddress, entry64);
        } else {
            LDR_DATA_TABLE_ENTRY32 entry32{};
            entry32.DllBase = static_cast<uint32_t>(base);
            entry32.SizeOfImage = size;
            entry32.BaseDllName.Length = stringLength * 2;
            entry32.BaseDllName.MaximumLength = (stringLength + 1) * 2;
            entry32.BaseDllName.Buffer = static_cast<uint32_t>(stringAddress);
            entry32.FullDllName = entry32.BaseDllName;

            process.GetEngine()->WriteMemory(entryAddress, entry32);
        }

        if (is64) {
            LinkTailList(ldrHeadAddress + offsetof(PEB_LDR_DATA64, InLoadOrderModuleList), entryAddress + 0x00);
            LinkTailList(ldrHeadAddress + offsetof(PEB_LDR_DATA64, InMemoryOrderModuleList), entryAddress + 0x10);
            LinkTailList(ldrHeadAddress + offsetof(PEB_LDR_DATA64, InInitializationOrderModuleList), entryAddress + 0x20);
        } else {
            LinkTailList(ldrHeadAddress + offsetof(PEB_LDR_DATA32, InLoadOrderModuleList), entryAddress + 0x00);
            LinkTailList(ldrHeadAddress + offsetof(PEB_LDR_DATA32, InMemoryOrderModuleList), entryAddress + 0x08);
            LinkTailList(ldrHeadAddress + offsetof(PEB_LDR_DATA32, InInitializationOrderModuleList), entryAddress + 0x10);
        }

        LinkTailList(entryAddress, ldrHeadAddress);
    };

    uint32_t* pPoolOffset = is64 ? &process.processInfo.config.context.ldr64_PoolOffset : &process.processInfo.config.context.ldr32_PoolOffset;
    uint32_t* pStringOffset = is64 ? &process.processInfo.config.context.ldr64_StringOffset : &process.processInfo.config.context.ldr32_StringOffset;

    WString wName(name.begin(), name.end());
    if (wName.size() > 1024)
        wName.resize(1024);

    const uint32_t entryBytes = static_cast<uint32_t>(is64 ? sizeof(LDR_DATA_TABLE_ENTRY64) : sizeof(LDR_DATA_TABLE_ENTRY32));
    const uint32_t nameBytes = static_cast<uint32_t>((wName.size() + 1) * 2);
    if (*pPoolOffset > kLdrPoolLimitOffset || entryBytes > kLdrPoolLimitOffset - *pPoolOffset ||
        *pStringOffset > kLdrRegionSize || nameBytes > kLdrRegionSize - *pStringOffset) {
        process.LogProcess(LogLevel::Warning, std::format("AddLdrEntry: LDR region exhausted skipping \"{}\"", name));
        return;
    }

    uint64_t entryAddress = ldrHeadAddress + *pPoolOffset;
    uint64_t stringAddress = ldrHeadAddress + *pStringOffset;

    *pPoolOffset += entryBytes;
    *pStringOffset += nameBytes;

    std::vector<uint8_t> wNameVector((wName.size() + 1) * 2, 0);
    std::memcpy(wNameVector.data(), wName.c_str(), (wName.size() + 1) * 2);

    process.GetEngine()->WriteMemory(stringAddress, wNameVector);
    InsertEntry(static_cast<uint32_t>(wName.size()), entryAddress, stringAddress);
}

/**
 * @brief Applies base relocations to PE section data.
 * @param peInfo Image and relocation data to update.
 */
void ModuleLoader::ApplyRelocation(PEInfo& peInfo) {
    int64_t delta = static_cast<int64_t>(peInfo.imageBase) - static_cast<int64_t>(peInfo.preferredBase);
    if (delta == 0) return;

    process.LogProcess(LogLevel::Info, std::format("Applying relocation -> Preferred Base: 0x{:X}, Image Base: 0x{:X}", peInfo.preferredBase, peInfo.imageBase));

    for (const auto& block : peInfo.relocations) {
        uint64_t blockRva = block.address;

        for (const auto& entry : block.entries) {
            uint64_t rva = blockRva + entry.offset;
            uint8_t type = entry.type;

            for (auto& section : peInfo.sections) {
                if (rva >= section.virtualAddress && rva < static_cast<uint64_t>(section.virtualAddress) + section.virtualSize) {
                    size_t offset = static_cast<size_t>(rva - section.virtualAddress);

                    if (type == IMAGE_REL_BASED_DIR64) {
                        if (offset + 8 <= section.data.size()) {
                            uint64_t val;
                            std::memcpy(&val, &section.data[offset], 8);
                            val += delta;
                            std::memcpy(&section.data[offset], &val, 8);
                        }
                    } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                        if (offset + 4 <= section.data.size()) {
                            uint32_t val;
                            std::memcpy(&val, &section.data[offset], 4);
                            val += static_cast<uint32_t>(delta);
                            std::memcpy(&section.data[offset], &val, 4);
                        }
                    }
                    break;
                }
            }
        }
    }
}

/**
 * @brief Reads the loader data address from the process environment block.
 * @param is64 Whether to read the 64-bit environment block.
 * @return Loader data address.
 */
uint64_t ModuleLoader::GetPebLdrAddress(bool is64) const {
    if (is64) {
        PEB64 peb = process.GetEngine()->ReadMemory<PEB64>(process.processInfo.config.context.pebAddress64);
        return peb.Ldr;
    } else {
        PEB32 peb = process.GetEngine()->ReadMemory<PEB32>(process.processInfo.config.context.pebAddress32);
        return peb.Ldr;
    }
}

/**
 * @brief Allocates and initializes 32-bit and 64-bit loader lists.
 */
void ModuleLoader::InitializeLdr() {
    auto InitListHeads = [this](uint64_t addr, bool is64Bit) {
        if (is64Bit) {
            PEB_LDR_DATA64 ldr{};
            ldr.Length = sizeof(PEB_LDR_DATA64);
            ldr.Initialized = 1;

            uint64_t loadOrder = addr + offsetof(PEB_LDR_DATA64, InLoadOrderModuleList);
            ldr.InLoadOrderModuleList.Flink = loadOrder;
            ldr.InLoadOrderModuleList.Blink = loadOrder;

            uint64_t memOrder = addr + offsetof(PEB_LDR_DATA64, InMemoryOrderModuleList);
            ldr.InMemoryOrderModuleList.Flink = memOrder;
            ldr.InMemoryOrderModuleList.Blink = memOrder;

            uint64_t initOrder = addr + offsetof(PEB_LDR_DATA64, InInitializationOrderModuleList);
            ldr.InInitializationOrderModuleList.Flink = initOrder;
            ldr.InInitializationOrderModuleList.Blink = initOrder;

            process.unicornEngine->WriteMemory(addr, ldr);
        } else {
            PEB_LDR_DATA32 ldr{};
            ldr.Length = sizeof(PEB_LDR_DATA32);
            ldr.Initialized = 1;

            uint32_t loadOrder = static_cast<uint32_t>(addr + offsetof(PEB_LDR_DATA32, InLoadOrderModuleList));
            ldr.InLoadOrderModuleList.Flink = loadOrder;
            ldr.InLoadOrderModuleList.Blink = loadOrder;

            uint32_t memOrder = static_cast<uint32_t>(addr + offsetof(PEB_LDR_DATA32, InMemoryOrderModuleList));
            ldr.InMemoryOrderModuleList.Flink = memOrder;
            ldr.InMemoryOrderModuleList.Blink = memOrder;

            uint32_t initOrder = static_cast<uint32_t>(addr + offsetof(PEB_LDR_DATA32, InInitializationOrderModuleList));
            ldr.InInitializationOrderModuleList.Flink = initOrder;
            ldr.InInitializationOrderModuleList.Blink = initOrder;

            process.unicornEngine->WriteMemory(addr, ldr);
        }
    };

    process.unicornEngine->AllocateMemory(process.processInfo.config.context.ldrAddress64, 0x10000, UC_PROT_READ | UC_PROT_WRITE);
    InitListHeads(process.processInfo.config.context.ldrAddress64, true);

    process.unicornEngine->AllocateMemory(process.processInfo.config.context.ldrAddress32, 0x10000, UC_PROT_READ | UC_PROT_WRITE);
    InitListHeads(process.processInfo.config.context.ldrAddress32, false);
}

/**
 * @brief Maps the process image headers and sections into emulated memory.
 * @param peInfo Image information supplied by the caller.
 */
void ModuleLoader::LoadBinary(const PEInfo& peInfo) {
    uint64_t peStart = process.processInfo.peInfo.imageBase;
    uint64_t peSize = process.processInfo.peInfo.sizeOfImage;
    if (peSize == 0 || peSize > kMaxMappedPeImageBytes)
        throw std::runtime_error("ModuleLoader::LoadBinary: PE image has invalid or oversized SizeOfImage");

    process.unicornEngine->AllocateMemory(peStart, peSize);
    if (!process.processInfo.peInfo.header.empty()) {
        size_t headerCopySize = std::min<size_t>(process.processInfo.peInfo.header.size(), static_cast<size_t>(peSize));
        std::vector<uint8_t> clampedHeader(process.processInfo.peInfo.header.begin(), process.processInfo.peInfo.header.begin() + headerCopySize);
        process.unicornEngine->WriteMemory(peStart, clampedHeader);
    }

    for (const auto& section : process.processInfo.peInfo.sections) {
        if (section.virtualAddress >= peSize)
            continue;
        uint64_t avail = peSize - section.virtualAddress;
        uint64_t maxSize = std::min<uint64_t>(
            section.virtualSize > section.data.size() ? section.virtualSize : section.data.size(),
            avail);
        if (!section.data.empty()) {
            size_t dataCopySize = static_cast<size_t>(std::min<uint64_t>(section.data.size(), avail));
            if (dataCopySize == section.data.size()) {
                process.unicornEngine->WriteMemory(peStart + section.virtualAddress, section.data);
            } else {
                std::vector<uint8_t> clamped(section.data.begin(), section.data.begin() + dataCopySize);
                process.unicornEngine->WriteMemory(peStart + section.virtualAddress, clamped);
            }
        }
        if (maxSize > 0)
            process.unicornEngine->ProtectMemory(peStart + section.virtualAddress, maxSize, process.TranslateWindowsPEProtect(section.permissions));
    }
}

/**
 * @brief Parses, relocates and maps the main executable.
 * @param filePath Path to the executable.
 * @return Parsed image information with the selected image base.
 */
const PEInfo ModuleLoader::LoadBinary(const std::string& filePath) {
    PEFile pe(filePath);
    process.processInfo.peInfo = pe.GetPEInfo();
    bool aslrEnabled = process.windowsSystem->systemInfo.processConfig.aslrEnabled;
    process.processInfo.peInfo.imageBase = aslrEnabled
        ? Utils::GetRandomizedAddress(process.processInfo.peInfo.is64 ? Exe64 : Exe32)
        : process.processInfo.peInfo.preferredBase;

    ApplyRelocation(process.processInfo.peInfo);

    process.DispatchTelemetry(CATEGORY_MODULE, "Main module relocated", nlohmann::json{
        {"api", "MODULE_RELOCATION"},
        {"preferredBase", process.processInfo.peInfo.preferredBase},
        {"imageBase", process.processInfo.peInfo.imageBase}
    }.dump(), process.processInfo.peInfo.imageBase, process.processInfo.peInfo.imageBase);

    process.processInfo.cmdlArgs.push_back(filePath);
    LoadBinary(process.processInfo.peInfo);

    return process.processInfo.peInfo;
}

/**
 * @brief Maps a DLL, registers its exports and patches imports.
 * @param filePath DLL path or name.
 * @param is64 Whether to load into the 64-bit environment.
 */
void ModuleLoader::LoadDll(const std::string& filePath, bool is64) {
    if (filePath.find("api-ms-win-") == 0) {
        std::string apiSetName = filePath;
        std::transform(apiSetName.begin(), apiSetName.end(), apiSetName.begin(), ::tolower);
        LoadDll(process.ResolveApiSetTarget(apiSetName) + ".dll", is64);
        return;
    }

    std::string fullPath = filePath;
    std::transform(fullPath.begin(), fullPath.end(), fullPath.begin(), ::tolower);

    if (fullPath.size() < 4 || fullPath.substr(fullPath.size() - 4) != ".dll")
        fullPath += ".dll";

    if (fullPath.find_last_of("\\/") == std::string::npos) {
        bool foundAlongsideMain = false;
        if (!process.processInfo.cmdlArgs.empty()) {
            std::string mainDir = process.processInfo.cmdlArgs[0];
            size_t sep = mainDir.find_last_of("\\/");
            if (sep != std::string::npos) {
                std::string candidate = mainDir.substr(0, sep + 1) + fullPath;
                if (std::filesystem::exists(process.windowsSystem->systemInfo.vfs.GetRealPath(candidate))) {
                    fullPath = candidate;
                    foundAlongsideMain = true;
                }
            }
        }
        if (!foundAlongsideMain)
            fullPath = std::string(is64 ? "C:\\Windows\\System32\\" : "C:\\Windows\\SysWOW64\\") + fullPath;
    }

    std::string dllName = fullPath.substr(fullPath.find_last_of("\\/") + 1);
    if (dllName.size() >= 4 && dllName.substr(dllName.size() - 4) == ".dll")
        dllName = dllName.substr(0, dllName.size() - 4);

    std::transform(dllName.begin(), dllName.end(), dllName.begin(), ::tolower);

    std::string vfsRealPath = process.windowsSystem->systemInfo.vfs.GetRealPath(fullPath);
    auto& hookInfo = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;

    if (hookInfo.dllAddr.find(dllName) != hookInfo.dllAddr.end())
        return;

    if (!std::filesystem::exists(vfsRealPath)) {
        if (dllName.rfind("api-ms-win-", 0) == 0 || dllName.rfind("ext-ms-win-", 0) == 0) {
            std::string base = is64 ? "C:\\Windows\\System32\\" : "C:\\Windows\\SysWOW64\\";
            std::string downlevelPath = base + "downlevel\\" + dllName + ".dll";
            std::string downlevelRealPath = process.windowsSystem->systemInfo.vfs.GetRealPath(downlevelPath);
            if (std::filesystem::exists(downlevelRealPath)) {
                fullPath = downlevelPath;
                vfsRealPath = downlevelRealPath;
            }
        }

        if (!std::filesystem::exists(vfsRealPath)) {
            std::cerr << std::format(
                "LoadDll(\"{}\") -> not found in VFS at \"{}\" - add it to the configured VFS {}",
                filePath, vfsRealPath, is64 ? "System32" : "SysWOW64") << std::endl;
            process.LogProcess(LogLevel::Warning, std::format(
                "LoadDll(\"{}\") -> not found (returning ERROR_MOD_NOT_FOUND)", dllName));
            return;
        }
    }

    PEFile pe(vfsRealPath);
    PEInfo dllInfo = pe.GetPEInfo();

    if (dllInfo.sizeOfImage == 0 || dllInfo.sizeOfImage > kMaxMappedPeImageBytes) {
        process.LogProcess(LogLevel::Warning, std::format("LoadDll(\"{}\") -> invalid or oversized SizeOfImage, skipping", dllName));
        return;
    }

    if (is64) {
        uint64_t gap = Utils::GetRandomDllGap(true);
        if (dllInfo.sizeOfImage + gap >= process.processInfo.config.dllNextAddr64) {
            process.LogProcess(LogLevel::Warning, std::format("LoadDll(\"{}\") -> x64 DLL address space exhausted", dllName));
            return;
        }
        process.processInfo.config.dllNextAddr64 = Utils::AlignDown(process.processInfo.config.dllNextAddr64 - dllInfo.sizeOfImage - gap, 0x10000);
        dllInfo.imageBase = process.processInfo.config.dllNextAddr64;
    } else {
        uint64_t gap = Utils::GetRandomDllGap(false);
        if (dllInfo.sizeOfImage + gap >= process.processInfo.config.dllNextAddr32) {
            process.LogProcess(LogLevel::Warning, std::format("LoadDll(\"{}\") -> x86 DLL address space exhausted", dllName));
            return;
        }
        process.processInfo.config.dllNextAddr32 = static_cast<uint32_t>(Utils::AlignDown(process.processInfo.config.dllNextAddr32 - dllInfo.sizeOfImage - gap, 0x10000));
        dllInfo.imageBase = process.processInfo.config.dllNextAddr32;
    }
    hookInfo.dllAddr[dllName] = dllInfo.imageBase;

    ApplyRelocation(dllInfo);
    hookInfo.dllInfos[dllName] = dllInfo;

    uint64_t peStart = dllInfo.imageBase;
    uint64_t peSize = dllInfo.sizeOfImage;

    process.unicornEngine->AllocateMemory(peStart, peSize);
    if (!dllInfo.header.empty()) {
        size_t headerCopySize = std::min<size_t>(dllInfo.header.size(), static_cast<size_t>(peSize));
        std::vector<uint8_t> clampedHeader(dllInfo.header.begin(), dllInfo.header.begin() + headerCopySize);
        process.unicornEngine->WriteMemory(peStart, clampedHeader);
    }

    for (const auto& section : dllInfo.sections) {
        if (section.virtualAddress >= peSize)
            continue;
        uint64_t avail = peSize - section.virtualAddress;
        size_t dataCopySize = static_cast<size_t>(std::min<uint64_t>(section.data.size(), avail));
        if (dataCopySize > 0) {
            if (dataCopySize == section.data.size()) {
                process.unicornEngine->WriteMemory(dllInfo.imageBase + section.virtualAddress, section.data);
            } else {
                std::vector<uint8_t> clamped(section.data.begin(), section.data.begin() + dataCopySize);
                process.unicornEngine->WriteMemory(dllInfo.imageBase + section.virtualAddress, clamped);
            }
            process.unicornEngine->ProtectMemory(dllInfo.imageBase + section.virtualAddress, dataCopySize, process.TranslateWindowsPEProtect(section.permissions));
        }
    }

    for (const auto& section : dllInfo.sections) {
        if (section.name == ".text" && !Utils::IsCrtRuntimeModule(dllName)) {
            process.unicornEngine->ProtectMemory(dllInfo.imageBase + section.virtualAddress, section.data.size(), UC_PROT_NONE);
            break;
        }
    }

    if (dllName == "amsi" || dllName == "ntdll") {
        uint64_t watchBase = dllInfo.imageBase;
        uint64_t watchSize = dllInfo.sizeOfImage;
        std::string watchedName = dllName;
        process.unicornEngine->AddMemHook(UC_HOOK_MEM_WRITE, [this, watchedName](uc_mem_type, uint64_t address, int size, int64_t) -> bool {
            uint64_t ip = process.Is64Mode() ? process.unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP)
                                              : static_cast<uint64_t>(process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));
            std::vector<uint8_t> insnBytes = process.unicornEngine->ReadMemory(ip, 16);
            std::string disasm = process.capstoneEngine->Disassemble(insnBytes, ip);

            process.LogProcess(LogLevel::Warning, std::format(
                "Direct write into {}.dll at 0x{:X} (size {}) from 0x{:X}: {}", watchedName, address, size, ip, disasm));
            process.DispatchTelemetry(CATEGORY_MEMORY, std::format("Direct write into {}.dll", watchedName), nlohmann::json{
                {"api", "DirectMemoryWrite"}, {"address", address}, {"size", size},
                {"targetModule", watchedName}, {"instructionAddress", ip}, {"instruction", disasm}
            }.dump(), address, ip);

            return true;
        }, watchBase, watchBase + watchSize);
    }

    for (const auto& exp : dllInfo.exports) {
        uint64_t realAddr = exp.isForwarder ? 0 : dllInfo.imageBase + exp.eatAddressRva;
        std::string forwarder = exp.isForwarder ? exp.forwarderFunction : "";

        hookInfo.hooks[dllName].funcPhysAddr[exp.functionName] = { .addr = realAddr, .forwarder = forwarder };
        hookInfo.hooks[dllName].funcPhysAddr["Ordinal_" + std::to_string(exp.ordinal)] = { .addr = realAddr, .forwarder = forwarder };

        if (realAddr != 0) {
            hookInfo.fastLookup[realAddr] = {
                .callback = nullptr,
                .dllName = dllName,
                .funcName = exp.functionName
            };
        }
    }

    for (const auto& [hookName, cb] : process.windowsSystem->systemCodeHooks) {
        size_t sepPos = hookName.find('!');
        if (sepPos == std::string::npos)
            continue;
        if (hookName.compare(0, sepPos, dllName) == 0)
            process.RegisterCodeHook(hookName, cb);
    }

    uint64_t ldrHead = is64 ? process.processInfo.config.context.ldrAddress64 : process.processInfo.config.context.ldrAddress32;
    std::string fullName = dllName + ".dll";
    AddLdrEntry(fullName, dllInfo.imageBase, static_cast<uint32_t>(dllInfo.sizeOfImage), ldrHead, is64);
    hookInfo.hooks[dllName].filePath = fullPath;

    if (dllName.rfind("api-ms-win-crt-", 0) == 0)
        LoadDll(is64 ? "C:\\Windows\\System32\\ucrtbase.dll" : "C:\\Windows\\SysWOW64\\ucrtbase.dll", is64);

    process.InitializeMagicTraps();

    for (uint32_t rva : dllInfo.tlsCallbacks) {
        process.processInfo.pendingDynamicTls.push(dllInfo.imageBase + rva);
    }

    PatchModuleImports(dllInfo);

    for (auto const& [loadedName, loadedBase] : hookInfo.dllAddr) {
        if (loadedName == dllName)
            continue;

        try {
            PEInfo loadedDllInfo = hookInfo.dllInfos[loadedName];
            loadedDllInfo.imageBase = loadedBase;
            PatchModuleImports(loadedDllInfo);
        } catch (...) { }
    }

    if (is64 == process.processInfo.is64)
        PatchModuleImports(process.processInfo.peInfo);

    hookInfo.loadOrder.push_back(dllName);
    process.LogProcess(LogLevel::Info, std::format("Loaded {} dll \"{}\" -> Base: 0x{:X}", is64 ? "x64" : "x86", dllName, dllInfo.imageBase));
}

/**
 * @brief Decrements the loader entry count for a loaded DLL.
 * @param dllName Normalized name of the loaded DLL.
 * @param is64 Whether to use the 64-bit loader list.
 */
void ModuleLoader::UnloadDll(const std::string& dllName, bool is64) {
    auto& hookInfo = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
    if (!hookInfo.dllAddr.count(dllName))
        return;

    uint64_t baseAddr = hookInfo.dllAddr[dllName];
    uint64_t pebLdrAddress = GetPebLdrAddress(is64);
    uint64_t listHeadAddr = pebLdrAddress + (is64 ? 0x20 : 0x14);

    uint64_t currentLinkPtr = is64 ? process.GetEngine()->ReadMemory<uint64_t>(listHeadAddr) : process.GetEngine()->ReadMemory<uint32_t>(listHeadAddr);

    constexpr uint32_t kMaxLdrEntries = 4096;
    for (uint32_t steps = 0; currentLinkPtr != listHeadAddr && currentLinkPtr != 0 && steps < kMaxLdrEntries; ++steps) {
        uint64_t entryDllBase = 0;
        uint16_t entryLoadCount = 0;

        if (is64) {
            entryDllBase = process.GetEngine()->ReadMemory<uint64_t>(currentLinkPtr + 0x30);

            if (entryDllBase == baseAddr) {
                entryLoadCount = process.GetEngine()->ReadMemory<uint16_t>(currentLinkPtr + 0x6C);
                if (entryLoadCount != 0xFFFF)
                    --entryLoadCount;

                process.GetEngine()->WriteMemory(currentLinkPtr + 0x6C, entryLoadCount);
                return;
            }

            currentLinkPtr = process.GetEngine()->ReadMemory<uint64_t>(currentLinkPtr);
        } else {
            entryDllBase = static_cast<uint64_t>(process.GetEngine()->ReadMemory<uint32_t>(currentLinkPtr + 0x18));

            if (entryDllBase == static_cast<uint32_t>(baseAddr)) {
                entryLoadCount = process.GetEngine()->ReadMemory<uint16_t>(currentLinkPtr + 0x38);
                if (entryLoadCount != 0xFFFF)
                    --entryLoadCount;

                process.GetEngine()->WriteMemory(currentLinkPtr + 0x38, entryLoadCount);
                return;
            }

            currentLinkPtr = process.GetEngine()->ReadMemory<uint32_t>(currentLinkPtr);
        }
    }
}

/**
 * @brief Resolves a module’s imports and writes their addresses to its import table.
 * @param targetPeInfo Image whose imports are patched.
 */
void ModuleLoader::PatchModuleImports(const PEInfo& targetPeInfo) {
    int64_t delta = static_cast<int64_t>(targetPeInfo.imageBase) - static_cast<int64_t>(targetPeInfo.preferredBase);

    for (const auto& import : targetPeInfo.imports) {
        std::string importDllName = import.dllName;
        std::string funcName = import.functionName;

        std::transform(importDllName.begin(), importDllName.end(), importDllName.begin(), ::tolower);
        if (importDllName.size() >= 4 && importDllName.substr(importDllName.size() - 4) == ".dll")
            importDllName = importDllName.substr(0, importDllName.size() - 4);

        if (importDllName.rfind("api-ms-win-crt-", 0) == 0)
            importDllName = "ucrtbase";
        else if (importDllName.find("rtlsupport") != std::string::npos)
            importDllName = "ntdll";
        else if (importDllName.rfind("api-ms-win-", 0) == 0 || importDllName.rfind("ext-ms-win-", 0) == 0)
            importDllName = process.ResolveApiSetTarget(importDllName);

        auto& hookInfo = process.processInfo.is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;

        if (!hookInfo.hooks.count(importDllName))
            continue;

        auto& dllInfo = hookInfo.hooks[importDllName];
        uint64_t targetAddress = 0;

        if (dllInfo.funcPhysAddr.count(funcName)) {
            if (!dllInfo.funcPhysAddr[funcName].forwarder.empty()) {
                std::string fwdStr = dllInfo.funcPhysAddr[funcName].forwarder;
                size_t dotPos = fwdStr.find('.');
                if (dotPos != std::string::npos) {
                    std::string fwdDll = fwdStr.substr(0, dotPos);
                    std::string fwdFunc = fwdStr.substr(dotPos + 1);
                    std::transform(fwdDll.begin(), fwdDll.end(), fwdDll.begin(), ::tolower);
                    if (fwdDll.size() >= 4 && fwdDll.substr(fwdDll.size() - 4) == ".dll")
                        fwdDll = fwdDll.substr(0, fwdDll.size() - 4);

                    if (fwdDll.rfind("api-ms-win-crt-", 0) == 0)
                        fwdDll = "ucrtbase";
                    else if (fwdDll.find("rtlsupport") != std::string::npos)
                        fwdDll = "ntdll";
                    else if (fwdDll.rfind("api-ms-win-", 0) == 0 || fwdDll.rfind("ext-ms-win-", 0) == 0)
                        fwdDll = process.ResolveApiSetTarget(fwdDll);

                    if (hookInfo.hooks.count(fwdDll) && hookInfo.hooks[fwdDll].funcPhysAddr.count(fwdFunc)) {
                        targetAddress = hookInfo.hooks[fwdDll].funcPhysAddr[fwdFunc].addr;

                        const std::string& chainFwd = hookInfo.hooks[fwdDll].funcPhysAddr[fwdFunc].forwarder;
                        if (targetAddress == 0 && !chainFwd.empty()) {
                            size_t chainDot = chainFwd.find('.');
                            if (chainDot != std::string::npos) {
                                std::string chainDll = chainFwd.substr(0, chainDot);
                                std::string chainFunc = chainFwd.substr(chainDot + 1);
                                std::transform(chainDll.begin(), chainDll.end(), chainDll.begin(), ::tolower);
                                if (chainDll.size() >= 4 && chainDll.substr(chainDll.size() - 4) == ".dll")
                                    chainDll = chainDll.substr(0, chainDll.size() - 4);
                                if (hookInfo.hooks.count(chainDll) && hookInfo.hooks[chainDll].funcPhysAddr.count(chainFunc))
                                    targetAddress = hookInfo.hooks[chainDll].funcPhysAddr[chainFunc].addr;
                            }
                        }
                    }
                }
            } else {
                targetAddress = dllInfo.funcPhysAddr[funcName].addr;
            }
        }

        if (targetAddress == 0 && (importDllName == "ntdll" || importDllName == "kernel32" || importDllName == "kernelbase")) {
            for (const char* aliasDll : { "ntdll", "kernel32", "kernelbase" }) {
                if (importDllName == aliasDll) continue;
                auto aliasIt = hookInfo.hooks.find(aliasDll);
                if (aliasIt == hookInfo.hooks.end()) continue;
                auto aliasFuncIt = aliasIt->second.funcPhysAddr.find(funcName);
                if (aliasFuncIt == aliasIt->second.funcPhysAddr.end() || aliasFuncIt->second.addr == 0) continue;
                targetAddress = aliasFuncIt->second.addr;
                break;
            }
        }

        const uint64_t resolvedTarget = (targetAddress != 0)
            ? targetAddress
            : static_cast<uint64_t>(MagicTrap::MissingImport);

        if (targetPeInfo.is64) {
            process.unicornEngine->WriteMemory(import.iatAddress + delta, resolvedTarget);
        } else {
            process.unicornEngine->WriteMemory(import.iatAddress + delta, static_cast<uint32_t>(resolvedTarget));
        }

        if (targetAddress == 0) {
            process.LogProcess(LogLevel::Warning, std::format("Missing Import: {}!{} -> trapping to 0x{:X}", importDllName, funcName, static_cast<uint64_t>(MagicTrap::MissingImport)));
        }
    }
}

/**
 * @brief Loads missing main-image dependencies and patches its imports.
 * @param is64 Whether to use the 64-bit environment.
 */
void ModuleLoader::SetupDependencyDlls(bool is64) {
    if (is64 != process.processInfo.is64)
        return;

    for (const auto& import : process.processInfo.peInfo.imports) {
        std::string dllName = import.dllName;
        std::transform(dllName.begin(), dllName.end(), dllName.begin(), ::tolower);

        if (dllName.size() >= 4 && dllName.substr(dllName.size() - 4) == ".dll")
            dllName = dllName.substr(0, dllName.size() - 4);

        auto& hookInfo = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;

        if (!hookInfo.hooks.count(dllName) || hookInfo.hooks[dllName].funcPhysAddr.empty()) {
            process.LogProcess(LogLevel::Info, std::format("Auto-loading missing dependency: {}", dllName));
            std::string fullDll = (is64 ? "C:\\Windows\\System32\\" : "C:\\Windows\\SysWOW64\\") + dllName + ".dll";
            LoadDll(fullDll, is64);
        }
    }

    PatchModuleImports(process.processInfo.peInfo);
    process.LogProcess(LogLevel::Info, "Import resolution complete.");
}

/**
 * @brief Updates a module loader entry’s load count.
 * @param moduleBase Base address of the module.
 * @param increment Whether to increment instead of decrementing the count.
 * @return Updated count, or -1 if the entry was not found.
 */
int64_t ModuleLoader::UpdateModuleCount(uint64_t moduleBase, bool increment) const {
    uint64_t pebLdrAddress = GetPebLdrAddress(process.Is64Mode());
    if (pebLdrAddress == 0)
        return -1;

    uint64_t listHeadAddr = pebLdrAddress + (process.Is64Mode() ? 0x10 : 0x0C);
    uint64_t currentPtr = process.Is64Mode() ? process.GetEngine()->ReadMemory<uint64_t>(listHeadAddr) : process.GetEngine()->ReadMemory<uint32_t>(listHeadAddr);

    constexpr uint32_t kMaxLdrEntries = 4096;
    for (uint32_t steps = 0; currentPtr != listHeadAddr && currentPtr != 0 && steps < kMaxLdrEntries; ++steps) {
        uint64_t entryDllBase = 0;
        uint16_t entryLoadCount = 0;

        if (process.Is64Mode()) {
            entryDllBase = process.GetEngine()->ReadMemory<uint64_t>(currentPtr + 0x30);

            if (entryDllBase == moduleBase) {
                entryLoadCount = process.GetEngine()->ReadMemory<uint16_t>(currentPtr + 0x6C);

                if (increment) {
                    if (entryLoadCount != 0xFFFF)
                        ++entryLoadCount;
                } else {
                    if (entryLoadCount > 0 && entryLoadCount != 0xFFFF)
                        --entryLoadCount;
                }

                process.GetEngine()->WriteMemory(currentPtr + 0x6C, entryLoadCount);
                return entryLoadCount;
            }

            currentPtr = process.GetEngine()->ReadMemory<uint64_t>(currentPtr);
        } else {
            entryDllBase = static_cast<uint64_t>(process.GetEngine()->ReadMemory<uint32_t>(currentPtr + 0x18));

            if (entryDllBase == static_cast<uint32_t>(moduleBase)) {
                entryLoadCount = process.GetEngine()->ReadMemory<uint16_t>(currentPtr + 0x38);

                if (increment) {
                    if (entryLoadCount != 0xFFFF)
                        ++entryLoadCount;
                } else {
                    if (entryLoadCount > 0 && entryLoadCount != 0xFFFF)
                        --entryLoadCount;
                }

                process.GetEngine()->WriteMemory(currentPtr + 0x38, entryLoadCount);
                return entryLoadCount;
            }

            currentPtr = process.GetEngine()->ReadMemory<uint32_t>(currentPtr);
        }
    }

    return -1;
}
