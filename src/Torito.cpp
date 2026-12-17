#include <torito/Torito.hpp>
#include <torito/Core/Utils.hpp>
#include <torito/Emulation/CapstoneEngine.hpp>
#include <torito/Emulation/EngineSnapshot.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <torito/Hooks/DllHooks.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

// ---------------------------------------------------------------------------
// DiskInfo randomized generators & presets (implemented here to keep
// <torito/EnvironmentTypes.hpp> free of internal Utils/PortableWinTypes deps)
// ---------------------------------------------------------------------------

/**
 * @brief Chooses a disk size from the supported presets.
 * @return Disk size in bytes.
 */
uint64_t DiskInfo::GenerateDiskSize() {
    static constexpr uint64_t kBytesPerGiB = 1024ULL * 1024ULL * 1024ULL;
    static constexpr uint64_t sizes[] = { 256, 512, 1024, 2048 };
    return sizes[Utils::GenerateRandomNumber(0, 3)] * kBytesPerGiB;
}

/**
 * @brief Chooses free space between one fifth and four fifths of the disk size.
 * @param size Disk size in bytes.
 * @return Free space in bytes.
 */
uint64_t DiskInfo::GenerateFreeSpace(uint64_t size) {
    return Utils::GenerateRandomNumber(size / 5, size * 4 / 5);
}

/**
 * @brief Creates a formatted GUID, or an all-zero GUID on failure.
 * @return Formatted GUID.
 */
std::string DiskInfo::GenerateGUID() {
    GUID guid;
    if (UuidCreate(&guid) != RPC_S_OK)
        return "00000000-0000-0000-0000-000000000000";

    char buffer[64];
    std::snprintf(buffer, sizeof(buffer),
        "%08X-%04X-%04X-%04X-%012llX",
        static_cast<unsigned int>(guid.Data1),
        static_cast<unsigned int>(guid.Data2),
        static_cast<unsigned int>(guid.Data3),
        static_cast<unsigned int>((guid.Data4[0] << 8) | guid.Data4[1]),
        static_cast<unsigned long long>(
            (static_cast<uint64_t>(guid.Data4[2]) << 40) |
            (static_cast<uint64_t>(guid.Data4[3]) << 32) |
            (static_cast<uint64_t>(guid.Data4[4]) << 24) |
            (static_cast<uint64_t>(guid.Data4[5]) << 16) |
            (static_cast<uint64_t>(guid.Data4[6]) << 8) |
            static_cast<uint64_t>(guid.Data4[7])));
    return std::string(buffer);
}

/**
 * @brief Generates a vendor-prefixed alphanumeric disk serial.
 * @return Generated disk serial.
 */
std::string DiskInfo::GenerateHardwareSerial() {
    auto GenerateRandomAlnum = [](size_t length) -> std::string {
        static const char charset[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        std::string result;
        result.reserve(length);
        for (size_t i = 0; i < length; ++i) {
            int index = static_cast<int>(Utils::GenerateRandomNumber(0, sizeof(charset) - 2));
            result += charset[index];
        }
        return result;
    };

    static const std::string vendorPrefixes[] = { "WD", "ST", "HGST", "TOSHIBA", "SAMSUNG" };
    constexpr size_t vendorCount = sizeof(vendorPrefixes) / sizeof(vendorPrefixes[0]);
    std::string prefix = vendorPrefixes[Utils::GenerateRandomNumber(0, vendorCount - 1)];

    size_t randomLength = 14;
    if (prefix == "WD") randomLength = 12;
    else if (prefix == "ST") randomLength = 10;
    else if (prefix == "SAMSUNG") randomLength = 15;

    return prefix + "-" + GenerateRandomAlnum(randomLength);
}

/**
 * @brief Creates a fixed NTFS Windows disk mounted at C:.
 * @return Disk preset containing C:.
 */
std::vector<DiskInfo> DiskInfo::Preset_OnlyC() {
    std::vector<DiskInfo> disks;
    uint64_t diskSize = GenerateDiskSize();
    disks.push_back({
        .diskGuid = GenerateGUID(),
        .fileSystem = "NTFS",
        .freeBytes = GenerateFreeSpace(diskSize),
        .fsFlags = GetDiskFlags(DiskType::Fixed),
        .hardwareSerial = GenerateHardwareSerial(),
        .maxComponentLength = 255,
        .mountPoint = "C:\\",
        .sizeBytes = diskSize,
        .type = DiskType::Fixed,
        .volumeName = "Windows",
        .volumeSerial = static_cast<uint32_t>(Utils::GenerateRandomNumber(0xA0000000, 0xFF000000))
    });
    return disks;
}

/**
 * @brief Creates fixed NTFS Windows and data disks mounted at C: and D:.
 * @return Disk preset containing C: and D:.
 */
std::vector<DiskInfo> DiskInfo::Preset_CAndD() {
    std::vector<DiskInfo> disks = Preset_OnlyC();
    uint64_t diskSize = GenerateDiskSize();
    disks.push_back({
        .deviceIndex = 1,
        .diskGuid = GenerateGUID(),
        .fileSystem = "NTFS",
        .freeBytes = GenerateFreeSpace(diskSize),
        .fsFlags = GetDiskFlags(DiskType::Fixed),
        .hardwareSerial = GenerateHardwareSerial(),
        .maxComponentLength = 255,
        .mountPoint = "D:\\",
        .sizeBytes = diskSize,
        .type = DiskType::Fixed,
        .volumeName = "Data",
        .volumeSerial = static_cast<uint32_t>(Utils::GenerateRandomNumber(0xA0000000, 0xFF000000))
    });
    return disks;
}

/**
 * @namespace
 * @brief Checks and writes shared by the calls that drop files into the guest VFS.
 */
namespace {

constexpr size_t kMaxDroppedBinaryBytes = 256ULL * 1024 * 1024;

/**
 * @brief Refuses a target that leaves the VFS root or is a symlink.
 * @param vfs The guest file system.
 * @param realPath Resolved host path of the target.
 * @param guestPath Guest path used in the error message.
 * @param api Public method name used in the error message.
 */
void CheckVfsTarget(const VirtualFileSystem& vfs, const std::string& realPath, const std::string& guestPath, const std::string& api) {
    if (vfs.IsBlockedPath(realPath)) {
        throw torito::LoadError("torito::Engine::" + api + ": refused path escaping VFS boundary: " + guestPath);
    }
    std::error_code ec;
    if (std::filesystem::is_symlink(std::filesystem::symlink_status(realPath, ec))) {
        throw torito::LoadError("torito::Engine::" + api + ": refused writing through symlink or blocked VFS path.");
    }
}

/**
 * @brief Creates the parent folders of a VFS target and writes its bytes.
 * @param vfs The guest file system.
 * @param realPath Resolved host path of the target.
 * @param guestPath Guest path used in the error message.
 * @param data File bytes.
 * @param api Public method name used in the error message.
 */
void WriteVfsFile(const VirtualFileSystem& vfs, const std::string& realPath, const std::string& guestPath,
                  const std::vector<uint8_t>& data, const std::string& api) {
    CheckVfsTarget(vfs, realPath, guestPath, api);

    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(realPath).parent_path(), ec);
    if (ec) {
        throw torito::LoadError("torito::Engine::" + api + ": failed to create parent directories for " + realPath + ": " + ec.message());
    }
    // Re-verify symlink containment after directory creation (defense-in-depth against symlink escapes)
    CheckVfsTarget(vfs, realPath, guestPath, api);

    std::ofstream outFile(realPath, std::ios::binary | std::ios::trunc);
    if (!outFile.is_open()) {
        throw torito::LoadError("torito::Engine::" + api + ": failed to open " + realPath + " for writing.");
    }
    if (!data.empty()) {
        outFile.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    outFile.close();
    if (!outFile.good()) {
        throw torito::LoadError("torito::Engine::" + api + ": failed to write " + std::to_string(data.size()) + " bytes to " + realPath);
    }
}

/**
 * @brief Reads a whole regular host file, up to the drop size limit.
 * @param path Host file.
 * @return The file bytes.
 */
std::vector<uint8_t> ReadHostFile(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) {
        throw torito::LoadError("torito::Engine::DropFile: not a regular file: " + path.string());
    }
    const uintmax_t size = std::filesystem::file_size(path, ec);
    if (ec || size > kMaxDroppedBinaryBytes) {
        throw torito::LoadError("torito::Engine::DropFile: file is unreadable or exceeds 256 MiB: " + path.string());
    }
    std::ifstream in(path, std::ios::binary);
    std::vector<uint8_t> data(static_cast<size_t>(size));
    if (!in.is_open() || (size != 0 && !in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(size)))) {
        throw torito::LoadError("torito::Engine::DropFile: failed to read " + path.string());
    }
    return data;
}

/**
 * @brief Checks that a string is well-formed UTF-8.
 * @param text Bytes to check.
 * @return True if the bytes decode cleanly.
 */
bool IsValidUtf8(const std::string& text) {
    for (size_t i = 0; i < text.size();) {
        const unsigned char lead = static_cast<unsigned char>(text[i]);
        const size_t length = lead < 0x80 ? 1 : (lead >> 5) == 0x6 ? 2 : (lead >> 4) == 0xE ? 3 : (lead >> 3) == 0x1E ? 4 : 0;
        if (length == 0 || i + length > text.size()) return false;
        uint32_t codePoint = length == 1 ? lead : lead & (0x7FU >> length);
        for (size_t k = 1; k < length; ++k) {
            const unsigned char next = static_cast<unsigned char>(text[i + k]);
            if ((next & 0xC0) != 0x80) return false;
            codePoint = (codePoint << 6) | (next & 0x3FU);
        }
        static constexpr uint32_t kSmallest[] = {0, 0, 0x80, 0x800, 0x10000};
        if (codePoint < kSmallest[length] || codePoint > 0x10FFFF || (codePoint >= 0xD800 && codePoint <= 0xDFFF)) return false;
        i += length;
    }
    return true;
}

/**
 * @brief Refuses a file or folder name that Windows would not accept.
 * @param name One path component, in UTF-8.
 */
void CheckGuestName(const std::string& name) {
    bool valid = !name.empty() && name.back() != '.' && name.back() != ' ' && IsValidUtf8(name);
    for (const unsigned char c : name) {
        if (c < 0x20 || c == 0x7F || std::string("<>:\"/\\|?*").find(static_cast<char>(c)) != std::string::npos) valid = false;
    }

    // Device names stay reserved with any extension
    std::string stem = name.substr(0, name.find('.'));
    while (!stem.empty() && stem.back() == ' ') stem.pop_back();
    std::transform(stem.begin(), stem.end(), stem.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$") valid = false;
    if (stem.rfind("COM", 0) == 0 || stem.rfind("LPT", 0) == 0) {
        const std::string digit = stem.substr(3);
        if ((digit.size() == 1 && std::isdigit(static_cast<unsigned char>(digit[0]))) ||
            digit == "\xC2\xB9" || digit == "\xC2\xB2" || digit == "\xC2\xB3") valid = false;
    }

    if (!valid) {
        throw torito::LoadError("torito::Engine::DropFile: invalid Windows file name: \"" + name + "\"");
    }
}

/**
 * @brief Expands %VAR% names and returns a clean absolute guest folder.
 * @param systemInfo Configuration that defines the guest environment.
 * @param directory Guest folder as given by the caller.
 * @return The folder as drive and components joined by backslashes, without a trailing one.
 */
std::string ResolveGuestDirectory(const SystemInfo& systemInfo, const std::string& directory) {
    const std::string refused = "torito::Engine::DropFile: guest folder \"" + directory + "\" ";
    std::string expanded;
    for (size_t i = 0; i < directory.size();) {
        const size_t close = directory[i] == '%' ? directory.find('%', i + 1) : std::string::npos;
        if (close == std::string::npos) {
            expanded += directory[i++];
            continue;
        }
        const std::string name = directory.substr(i + 1, close - i - 1);
        const auto value = APIHooks::Common::LookupEnvironmentVariable(systemInfo, name);
        if (!value) {
            throw torito::LoadError(refused + "uses the unknown variable %" + name + "%");
        }
        expanded += *value;
        i = close + 1;
    }

    if (expanded.size() < 3 || !std::isalpha(static_cast<unsigned char>(expanded[0])) || expanded[1] != ':' ||
        (expanded[2] != '\\' && expanded[2] != '/')) {
        throw torito::LoadError(refused + "is not an absolute guest path");
    }

    std::string clean = expanded.substr(0, 2);
    for (size_t start = 3; start < expanded.size();) {
        size_t end = expanded.find_first_of("\\/", start);
        if (end == std::string::npos) end = expanded.size();
        if (end != start) {
            const std::string part = expanded.substr(start, end - start);
            CheckGuestName(part);
            clean += "\\" + part;
        }
        start = end + 1;
    }
    return clean;
}

}

/**
 * @namespace torito
 * @brief Provides the public emulation interface.
 */
namespace torito {

/**
 * @struct Snapshot::Impl
 * @brief Stores the captured engine state.
 */
struct Snapshot::Impl {
    EngineSnapshot snapshot; ///< Captured engine state.
};

/**
 * @struct Engine::Impl
 * @brief Owns the emulated Windows system.
 */
struct Engine::Impl {
    std::unique_ptr<WindowsSystem> system; ///< Emulated Windows system.

    /**
     * @brief Returns the Windows system or rejects an uninitialized engine.
     * @return Initialized Windows system.
     */
    WindowsSystem& Require() const {
        if (!system) {
            throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState);
        }
        return *system;
    }
};

/**
 * @namespace
 * @brief Contains instruction and register helpers.
 */
namespace {

constexpr size_t kMaxX86InsnBytes = 15; ///< Maximum length of an architectural x86/x86-64 instruction

/**
 * @brief Decodes hexadecimal digits, padding an odd final digit with zero.
 * @param hex Text containing hexadecimal digits.
 * @return Decoded bytes.
 */
std::vector<uint8_t> ParseHexBytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    std::string cleanHex;
    for (char c : hex) {
        if (std::isxdigit(static_cast<unsigned char>(c))) {
            cleanHex += c;
        }
    }
    if (cleanHex.length() % 2 != 0) cleanHex += '0';
    for (size_t i = 0; i < cleanHex.length(); i += 2) {
        bytes.push_back(static_cast<uint8_t>(std::stoul(cleanHex.substr(i, 2), nullptr, 16)));
    }
    return bytes;
}

const std::unordered_map<std::string, RegId> REG_ID_MAP = {
    {"AX", RegId::AX}, {"BX", RegId::BX}, {"CX", RegId::CX},
    {"DX", RegId::DX}, {"DI", RegId::DI}, {"SI", RegId::SI},
    {"BP", RegId::BP}, {"SP", RegId::SP}, {"IP", RegId::IP},

    {"CS", RegId::CS}, {"DS", RegId::DS}, {"ES", RegId::ES},
    {"FS", RegId::FS}, {"GS", RegId::GS}, {"SS", RegId::SS},

    {"FS_BASE", RegId::FS_BASE}, {"GS_BASE", RegId::GS_BASE},

    {"FLAGS", RegId::FLAGS}, {"EFLAGS", RegId::FLAGS}, {"RFLAGS", RegId::FLAGS},

    {"EAX", RegId::AX}, {"EBX", RegId::BX}, {"ECX", RegId::CX},
    {"EDX", RegId::DX}, {"EDI", RegId::DI}, {"ESI", RegId::SI},
    {"EBP", RegId::BP}, {"ESP", RegId::SP}, {"EIP", RegId::IP},

    {"RAX", RegId::AX}, {"RBX", RegId::BX}, {"RCX", RegId::CX},
    {"RDX", RegId::DX}, {"RDI", RegId::DI}, {"RSI", RegId::SI},
    {"RBP", RegId::BP}, {"RSP", RegId::SP}, {"RIP", RegId::IP},

    {"R8",  RegId::R8},  {"R9",  RegId::R9},  {"R10", RegId::R10},
    {"R11", RegId::R11}, {"R12", RegId::R12}, {"R13", RegId::R13},
    {"R14", RegId::R14}, {"R15", RegId::R15},

    {"CR0", RegId::CR0}, {"CR2", RegId::CR2}, {"CR3", RegId::CR3},
    {"CR4", RegId::CR4}, {"CR8", RegId::CR8},

    {"DR0", RegId::DR0}, {"DR1", RegId::DR1}, {"DR2", RegId::DR2},
    {"DR3", RegId::DR3}, {"DR4", RegId::DR4}, {"DR5", RegId::DR5},
    {"DR6", RegId::DR6}, {"DR7", RegId::DR7},
};

}

/**
 * @brief Constructs an Engine instance from an explicit per-instance EngineConfig.
 * @param config Engine configuration.
 */
Engine::Engine(const EngineConfig& config) : impl_(std::make_unique<Impl>()) {
    if (!config.kernelOffsetsJsonPath.empty()) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(config.kernelOffsetsJsonPath, ec) || ec) {
            throw ConfigError(
                "torito::Engine: kernelOffsetsJsonPath \"" + config.kernelOffsetsJsonPath.string() +
                "\" is not an existing regular file.");
        }
    }

    try {
        SystemInfo sysInfo(
            config.vfsDriveLetter,
            config.disks,
            config.vfsRoot,
            config.useTemporaryVfsRoot,
            config.createVfsRootIfMissing
        );
        sysInfo.cpuInfo = config.cpuInfo;
        sysInfo.kuserSharedData = config.kuserSharedData;
        sysInfo.totalPhysicalMemoryBytes = config.totalPhysicalMemoryBytes;
        sysInfo.kernelOffsetsJsonPath = config.kernelOffsetsJsonPath;
        sysInfo.computerName = config.computerName;
        sysInfo.userName = config.userName;
        sysInfo.environmentVariables = config.environmentVariables;
        sysInfo.processConfig.ApplyASLR(config.aslrEnabled);
        sysInfo.processConfig.networkFakeResponsesEnabled = config.networkFakeResponsesEnabled;
        sysInfo.maxInstructions = config.maxInstructions;
        sysInfo.maxGuestMemoryBytes = config.maxGuestMemoryBytes;
        sysInfo.maxEvents = config.maxEvents;
        sysInfo.allowUnsafeLuaLibs = config.allowUnsafeLuaLibs;
        sysInfo.hooksDirectory = config.hooksDirectory;

        impl_->system = std::make_unique<WindowsSystem>(std::move(sysInfo));
    } catch (const std::invalid_argument&) {
        throw;
    } catch (const ConfigError&) {
        throw;
    } catch (const std::exception& e) {
        throw ConfigError(std::string("torito::Engine: initialization failed: ") + e.what());
    }
}

/**
 * @brief Destroys the Engine, halting any active execution state and cleaning up owned temporary VFS roots.
 */
Engine::~Engine() {
    if (impl_ && impl_->system) {
        impl_->system->RequestStop();
    }
}

/**
 * @brief Moves the implementation from another engine.
 * @param other Engine whose implementation is moved.
 */
Engine::Engine(Engine&&) noexcept = default;

/**
 * @brief Moves the implementation from another engine.
 * @param other Engine whose implementation is moved.
 * @return Reference to this engine.
 */
Engine& Engine::operator=(Engine&&) noexcept = default;

/**
 * @brief Adds a breakpoint that triggers when a specific API function is called.
 * @param moduleName Module name to match.
 * @param apiName API name to match.
 */
void Engine::AddApiBreakpoint(const std::string& moduleName, const std::string& apiName) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).AddApiBreakpoint(moduleName, apiName);
}

/**
 * @brief Adds a breakpoint that triggers when execution reaches a specific address.
 * @param address Guest virtual address.
 */
void Engine::AddCodeBreakpoint(uint64_t address) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).AddCodeBreakpoint(address);
}

/**
 * @brief Adds a breakpoint for a specific instruction ID (Unicorn x86 instruction ID).
 * @param insnId Unicorn instruction identifier.
 */
void Engine::AddInstructionBreakpoint(uint32_t insnId) {
    auto& sys = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState));
    sys.RegisterSystemInsnHook(insnId, [&sys](WindowsProcess& proc) {
        uint64_t addr = sys.GetActiveProcessRegister(RegId::IP);
        proc.DispatchEvent(EVENT_BREAKPOINT_HIT, addr, "Instruction Breakpoint Hit");
        proc.processInfo.breakpointStopPending = true;
        proc.GetEngine()->Stop();
    });
}

/**
 * @brief Adds a breakpoint for a specific interrupt number.
 * @param intNo Interrupt number.
 */
void Engine::AddInterruptBreakpoint(uint32_t intNo) {
    auto& sys = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState));
    sys.RegisterSystemIntrHook(intNo, [&sys](WindowsProcess& proc, uint32_t) {
        uint64_t addr = sys.GetActiveProcessRegister(RegId::IP);
        proc.DispatchEvent(EVENT_BREAKPOINT_HIT, addr, "Interrupt Breakpoint Hit");
        proc.processInfo.breakpointStopPending = true;
        proc.GetEngine()->Stop();
    });
}

/**
 * @brief Restores every process, handle table, mapped files, registry, and kernel state from a snapshot.
 * @param snapshot Snapshot to restore.
 */
void Engine::ApplySnapshot(const Snapshot& snapshot) {
    if (!snapshot.IsValid()) {
        throw SnapshotError("torito::Engine::ApplySnapshot: snapshot is empty or uninitialized.");
    }
    try {
        (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).ApplySnapshot(snapshot.impl_->snapshot);
    } catch (const ExecutionError&) {
        throw;
    } catch (const SnapshotError&) {
        throw;
    } catch (const std::exception& e) {
        throw SnapshotError(e.what());
    }
}

/**
 * @brief Captures a full in-memory snapshot of the paused engine state.
 * @return Captured snapshot.
 */
Snapshot Engine::CaptureSnapshot() {
    try {
        auto impl = std::make_shared<Snapshot::Impl>();
        impl->snapshot = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).CaptureSnapshot();
        return Snapshot(std::move(impl));
    } catch (const ExecutionError&) {
        throw;
    } catch (const SnapshotError&) {
        throw;
    } catch (const std::exception& e) {
        throw SnapshotError(e.what());
    }
}

/**
 * @brief Disables ASLR for the next loaded binary.
 */
void Engine::DisableASLR() {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).DisableASLR();
}

/**
 * @brief Disassembles up to count instructions starting at address in the active process.
 * @param address Guest virtual address.
 * @param count Maximum number of instructions.
 * @return Decoded instructions.
 */
std::vector<InstructionData> Engine::Disassemble(uint64_t address, size_t count) {
    std::vector<InstructionData> result;
    if (!impl_ || !impl_->system) return result;
    auto& sys = *impl_->system;
    WindowsProcess* proc = sys.GetProcess(sys.currentActiveProcessId);
    if (!proc || !proc->capstoneEngine) return result;

    uint64_t currentAddress = address;
    for (size_t i = 0; i < count; ++i) {
        std::string hexData = sys.GetActiveProcessMemory(currentAddress, kMaxX86InsnBytes);
        if (hexData.empty()) break;

        std::vector<uint8_t> code;
        for (size_t j = 0; j < hexData.length(); j += 2) {
            code.push_back(static_cast<uint8_t>(std::stoul(hexData.substr(j, 2), nullptr, 16)));
        }

        DecodedInstruction decoded;
        if (proc->capstoneEngine->DecodeInstruction(code, currentAddress, decoded)) {
            uint32_t len = decoded.byteSize;
            if (len == 0 || len > kMaxX86InsnBytes) len = 1;

            InstructionData data;
            data.address = currentAddress;
            data.mnemonic = decoded.mnemonic;
            data.operands = decoded.operands;

            std::string bytesHex;
            for (size_t j = 0; j < len; ++j) {
                char buf[4];
                std::snprintf(buf, 4, j == 0 ? "%02X" : " %02X", code[j]);
                bytesHex += buf;
            }
            data.bytes = bytesHex;

            bool isBranch = decoded.isCall || decoded.isUnconditionalBranch;
            if (isBranch) {
                std::optional<uint64_t> resolvedTarget;

                if (decoded.hasImmediate) {
                    resolvedTarget = decoded.branchTarget;
                } else if (decoded.isIndirectBranch && decoded.memoryBaseRegister == X86_REG_RIP) {
                    uint64_t effectiveAddress = currentAddress + len + decoded.memoryDisplacement;
                    std::string ptrHex = sys.GetActiveProcessMemory(effectiveAddress, 8);
                    if (ptrHex.size() == 16) {
                        uint64_t derefValue = 0;
                        for (int b = 7; b >= 0; --b) {
                            derefValue = (derefValue << 8) | static_cast<uint64_t>(std::stoul(ptrHex.substr(b * 2, 2), nullptr, 16));
                        }
                        resolvedTarget = derefValue;
                    }
                }

                if (resolvedTarget) {
                    auto resolved = sys.ResolveExportAddress(*resolvedTarget);
                    if (resolved) {
                        data.targetAddress = *resolvedTarget;
                        data.targetSymbol = resolved->first + "!" + resolved->second;
                    }
                }
            }

            result.push_back(data);
            currentAddress += len;
        } else {
            InstructionData data;
            data.address = currentAddress;
            data.mnemonic = "???";
            data.operands = "";
            char buf[3];
            std::snprintf(buf, 3, "%02X", code[0]);
            data.bytes = buf;
            result.push_back(data);
            currentAddress += 1;
        }
    }
    return result;
}

/**
 * @brief Dispatches an IOCTL request to a device registered by a driver loaded via LoadDriver().
 * @param deviceName Target device name.
 * @param ioControlCode Device control code.
 * @param inputBuffer Input bytes.
 * @param outputBuffer Receives output bytes.
 * @return NTSTATUS returned by the driver.
 */
int32_t Engine::DispatchDeviceIoControl(const std::string& deviceName, uint32_t ioControlCode,
                                        const std::vector<uint8_t>& inputBuffer, std::vector<uint8_t>& outputBuffer) {
    auto& sys = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState));
    WindowsProcess* proc = sys.GetProcess(sys.currentActiveProcessId);
    if (!proc) {
        throw ExecutionError("torito::Engine::DispatchDeviceIoControl: no active process to dispatch against.", ErrorCode::InvalidState);
    }
    try {
        return sys.windowsKernel.DispatchDeviceIoControl(sys, *proc, deviceName, ioControlCode, inputBuffer, outputBuffer);
    } catch (const ExecutionError&) {
        throw;
    } catch (const std::exception& e) {
        throw ExecutionError(e.what());
    }
}

/**
 * @brief Decodes a base64-encoded binary payload and writes it into the guest VFS at path.
 * @param base64Payload Base64-encoded binary.
 * @param path Destination path in the guest VFS.
 */
void Engine::DropBase64Binary(const std::string& base64Payload, const std::string& path) {
    auto& sys = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState));
    static constexpr size_t kMaxBase64InputBytes   = 360ULL * 1024 * 1024;

    if (base64Payload.size() > kMaxBase64InputBytes) {
        throw LoadError("torito::Engine::DropBase64Binary: base64 payload exceeds 256 MiB limit.");
    }

    auto base64Decode = [](const std::string& input) -> std::vector<uint8_t> {
        static const std::string base64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::vector<uint8_t> decodedData;
        int val = 0, valb = -8;

        for (char c : input) {
            if (std::isspace(static_cast<unsigned char>(c))) continue;
            if (c == '=') break;

            size_t pos = base64Chars.find(c);
            if (pos == std::string::npos) continue;

            val = (val << 6) + static_cast<int>(pos);
            valb += 6;

            if (valb >= 0) {
                if (decodedData.size() >= kMaxDroppedBinaryBytes) {
                    throw LoadError("torito::Engine::DropBase64Binary: decoded payload exceeds 256 MiB limit.");
                }
                decodedData.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
                valb -= 8;
            }
        }

        return decodedData;
    };

    std::vector<uint8_t> binaryData = base64Decode(base64Payload);

    WriteVfsFile(sys.systemInfo.vfs, sys.systemInfo.vfs.GetRealPath(path), path, binaryData, "DropBase64Binary");
}

/**
 * @brief Copies a host file into the guest VFS.
 * @param hostFile Host file to copy.
 * @param guestDirectory Guest folder, may use %VAR% names.
 * @param fileName Guest file name, or empty for the host name.
 * @return Guest path of the dropped file.
 */
std::string Engine::DropFile(const std::filesystem::path& hostFile, const std::string& guestDirectory, const std::string& fileName) {
    auto& sys = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState));
    auto& vfs = sys.systemInfo.vfs;

    const std::string name = fileName.empty() ? hostFile.filename().string() : fileName;
    CheckGuestName(name);
    const std::string guestPath = ResolveGuestDirectory(sys.systemInfo, guestDirectory) + "\\" + name;
    const std::vector<uint8_t> data = ReadHostFile(hostFile);

    const std::string realPath = vfs.GetRealPath(guestPath);
    CheckVfsTarget(vfs, realPath, guestPath, "DropFile");

    // Never replace different bytes, whether they live on disk or only in the guest's memory
    const MemoryFile* memory = vfs.FileExists(realPath) ? vfs.GetMemoryFile(realPath) : nullptr;
    std::error_code ec;
    const bool onDisk = std::filesystem::exists(realPath, ec);
    if ((memory && memory->content != data) || (onDisk && ReadHostFile(realPath) != data)) {
        throw LoadError("torito::Engine::DropFile: a different file already exists at " + vfs.GetVirtualPath(realPath));
    }
    if (!onDisk) {
        WriteVfsFile(vfs, realPath, guestPath, data, "DropFile");
    }
    if (!vfs.FileExists(realPath)) {
        throw LoadError("torito::Engine::DropFile: the guest deleted this path in this session: " + guestPath);
    }
    return vfs.GetVirtualPath(realPath);
}

/**
 * @brief Enables ASLR for the next loaded binary.
 */
void Engine::EnableASLR() {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).EnableASLR();
}

/**
 * @brief Enables instruction disassembly tracing for the current execution session.
 */
void Engine::EnableDisassembly() {
    if (impl_ && impl_->system) {
        impl_->system->EnableDisassembly();
    }
}

/**
 * @brief Forces a conditional branch at the current IP to be taken or skipped.
 * @param takeBranch Whether to take the branch.
 * @return True if the instruction pointer was updated.
 */
bool Engine::ForceBranch(bool takeBranch) {
    if (!impl_ || !impl_->system) return false;
    auto& sys = *impl_->system;
    WindowsProcess* proc = sys.GetProcess(sys.currentActiveProcessId);
    if (!proc || !proc->capstoneEngine) return false;

    uint64_t currentAddress = sys.GetActiveProcessRegister(RegId::IP);
    std::string hexData = sys.GetActiveProcessMemory(currentAddress, kMaxX86InsnBytes);
    if (hexData.empty()) return false;

    std::vector<uint8_t> code;
    for (size_t j = 0; j < hexData.length(); j += 2) {
        code.push_back(static_cast<uint8_t>(std::stoul(hexData.substr(j, 2), nullptr, 16)));
    }

    DecodedInstruction decoded;
    if (!proc->capstoneEngine->DecodeInstruction(code, currentAddress, decoded)) return false;
    if (!decoded.isConditionalBranch || !decoded.hasImmediate) return false;

    uint32_t len = decoded.byteSize;
    if (len == 0 || len > kMaxX86InsnBytes) len = 1;

    uint64_t newIp = takeBranch ? decoded.branchTarget : (currentAddress + len);
    return sys.SetActiveProcessRegister(RegId::IP, newIp);
}

/**
 * @brief Enables or disables the wildcard API breakpoint.
 * @param enabled Whether to enable the setting.
 * @param uniqueOnly Whether to break only on unique API calls.
 */
void Engine::SetBreakOnAnyApiCall(bool enabled, bool uniqueOnly) {
    if (impl_ && impl_->system) {
        impl_->system->SetBreakOnAnyApiCall(enabled, uniqueOnly);
    }
}

/**
 * @brief Enables or disables pausing on an unhandled exception, before it ends the process.
 * @param enabled Whether to pause.
 */
void Engine::SetPauseOnCrash(bool enabled) {
    if (impl_ && impl_->system) {
        impl_->system->pauseOnCrash = enabled;
    }
}

/**
 * @brief Enables or disables pausing before each TLS callback / CRT DllMain entry point.
 * @param enabled Whether to enable the setting.
 */
void Engine::SetBreakOnTlsCallback(bool enabled) {
    if (impl_ && impl_->system) {
        impl_->system->SetBreakOnTlsCallback(enabled);
    }
}

/**
 * @brief Enables or disables auto-pausing at the first captured OEP.
 * @param enabled Whether to enable the setting.
 */
void Engine::SetPauseOnUnpack(bool enabled) {
    if (impl_ && impl_->system) {
        impl_->system->SetPauseOnUnpack(enabled);
    }
}

/**
 * @brief Enables or disables halting execution at the first captured OEP.
 * @param enabled Whether to enable the setting.
 */
void Engine::SetStopOnUnpack(bool enabled) {
    if (impl_ && impl_->system) {
        impl_->system->SetStopOnUnpack(enabled);
    }
}

/**
 * @brief Lists every breakpoint currently configured.
 * @return Configured breakpoints.
 */
Engine::ActiveBreakpoints Engine::GetActiveBreakpoints() {
    ActiveBreakpoints result{};
    if (!impl_ || !impl_->system) return result;
    auto& sys = *impl_->system;

    result.apiBreakpoints.assign(sys.apiBreakpoints.begin(), sys.apiBreakpoints.end());
    result.codeBreakpoints.assign(sys.codeBreakpoints.begin(), sys.codeBreakpoints.end());
    result.wildcardApiEnabled = sys.breakOnAnyApiCall;
    result.wildcardApiUniqueOnly = sys.breakOnAnyApiCallUniqueOnly;
    result.tlsCallbackEnabled = sys.breakOnTlsCallback;
    return result;
}

/**
 * @brief Lists every loaded module's [base, base + size) range across active processes.
 * @return Loaded module ranges.
 */
std::vector<Engine::ModuleRange> Engine::GetLoadedModuleRanges() {
    if (!impl_ || !impl_->system) return {};

    std::vector<ModuleRange> result;
    for (const auto& r : impl_->system->GetLoadedModuleRanges()) {
        result.push_back({ r.name, r.base, r.size });
    }
    return result;
}

/**
 * @brief Lists every mapped region in the emulated address space.
 * @return Mapped guest memory regions.
 */
std::vector<Engine::MemoryRegionInfo> Engine::GetMemoryMap() {
    if (!impl_ || !impl_->system) return {};

    std::vector<MemoryRegionInfo> result;
    for (const auto& r : impl_->system->GetMemoryMap()) {
        result.push_back({ r.begin, r.size, r.perms });
    }
    return result;
}

/**
 * @brief Resolves an absolute address to an exported "module!symbol" pair if known.
 * @param address Guest virtual address.
 * @return Module and export names if the address resolves.
 */
std::optional<std::pair<std::string, std::string>> Engine::ResolveExportAddress(uint64_t address) {
    if (!impl_ || !impl_->system) return std::nullopt;
    return impl_->system->ResolveExportAddress(address);
}

/**
 * @brief Lists handles currently open in the system handle table.
 * @return Open handles.
 */
std::vector<HandleData> Engine::GetHandles() {
    return (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).GetHandles();
}

/**
 * @brief Lists files opened or mapped in the virtual file system.
 * @return Mapped files.
 */
std::vector<FileData> Engine::GetLoadedFiles() {
    return (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).GetMappedFiles();
}

/**
 * @brief Enumerates registered driver device symbolic links ({deviceName, driverName}).
 * @return Registered device and driver name pairs.
 */
std::vector<std::pair<std::string, std::string>> Engine::ListDeviceSymbolicLinks() {
    return (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).windowsKernel.ListDeviceSymbolicLinks();
}

/**
 * @brief Loads a PE binary into a new emulated process.
 * @param filePath Guest executable path.
 * @param args Executable arguments.
 */
void Engine::LoadBinary(const std::string& filePath, std::vector<std::string> args) {
    try {
        (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).LoadExecutable(filePath, args);
    } catch (const ExecutionError&) {
        throw;
    } catch (const LoadError&) {
        throw;
    } catch (const std::exception& e) {
        throw LoadError(e.what(), ErrorCode::BinaryLoadFailed);
    }
}

/**
 * @brief Loads a kernel-mode driver (.sys) into the active process kernel space and executes DriverEntry.
 * @param driverRealPath Host path to the driver.
 * @param driverName Name assigned to the driver.
 */
void Engine::LoadDriver(const std::string& driverRealPath, const std::string& driverName) {
    auto& sys = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState));
    WindowsProcess* proc = sys.GetProcess(sys.currentActiveProcessId);
    if (!proc) {
        throw LoadError("torito::Engine::LoadDriver: no active process to load the driver against.", ErrorCode::DriverLoadFailed);
    }
    try {
        sys.windowsKernel.LoadDriver(sys, *proc, driverRealPath, driverName);
    } catch (const ExecutionError&) {
        throw;
    } catch (const LoadError&) {
        throw;
    } catch (const std::exception& e) {
        throw LoadError(e.what(), ErrorCode::DriverLoadFailed);
    }
}

/**
 * @brief Overrides the return value of the currently trapped API call.
 * @param value Value to apply.
 * @return True after queuing the override.
 */
bool Engine::OverrideReturnValue(uint64_t value) {
    auto& pInfo = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).GetActiveProcessInfo();
    pInfo.overrideReturnPending = true;
    pInfo.overrideReturnValue = value;
    return true;
}

/**
 * @brief Queues an argument override for the currently trapped API call.
 * @param index Argument index.
 * @param value Value to apply.
 * @return True after queuing the override.
 */
bool Engine::OverrideFunctionArgument(uint32_t index, uint64_t value) {
    auto& pInfo = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).GetActiveProcessInfo();
    pInfo.overrideArgsPending.emplace_back(index, value);
    return true;
}

/**
 * @brief Requests execution to pause at the next basic-block boundary. Thread-safe.
 */
void Engine::Pause() {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).Pause();
}

/**
 * @brief Returns true if execution is currently paused (explicit Pause() or breakpoint hit). Thread-safe.
 * @return True if execution is paused.
 */
bool Engine::IsPaused() const {
    return impl_ && impl_->system && impl_->system->IsPaused();
}

/**
 * @brief Returns true while Start() is actively running its scheduler loop. Thread-safe.
 * @return True if the scheduler is running.
 */
bool Engine::IsRunning() const noexcept {
    return impl_ && impl_->system && impl_->system->IsRunning();
}

/**
 * @brief Queues stdin bytes for the active process and resumes it if blocked on stdin. Thread-safe.
 * @param data Standard input bytes.
 */
void Engine::FeedStdin(const std::string& data) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).FeedStdin(data);
}

/**
 * @brief Returns true if the active process is paused waiting for stdin input. Thread-safe.
 * @return True if waiting for stdin.
 */
bool Engine::IsWaitingForStdin() const {
    return impl_ && impl_->system && impl_->system->IsWaitingForStdin();
}

/**
 * @brief Reads guest memory from the active process and returns hex-encoded bytes.
 * @param addr Guest virtual address.
 * @param size Number of bytes to read.
 * @return Hexadecimal guest memory bytes.
 */
std::string Engine::ReadMemory(uint64_t addr, size_t size) {
    return (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).GetActiveProcessMemory(addr, size);
}

/**
 * @brief Reads current CPU registers as hex strings keyed by register name.
 * @return Register values keyed by name.
 */
std::map<std::string, std::string> Engine::ReadRegisters() {
    auto& sys = (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState));
    std::map<std::string, std::string> registers;
    bool is64 = sys.GetActiveProcessInfo().is64;

    auto HexReg = [](uint64_t value) -> std::string {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "0x%016llX", static_cast<unsigned long long>(value));
        return std::string(buf);
    };

    registers[is64 ? "RAX" : "EAX"] = HexReg(sys.GetActiveProcessRegister(RegId::AX));
    registers[is64 ? "RBX" : "EBX"] = HexReg(sys.GetActiveProcessRegister(RegId::BX));
    registers[is64 ? "RCX" : "ECX"] = HexReg(sys.GetActiveProcessRegister(RegId::CX));
    registers[is64 ? "RDX" : "EDX"] = HexReg(sys.GetActiveProcessRegister(RegId::DX));
    registers[is64 ? "RDI" : "EDI"] = HexReg(sys.GetActiveProcessRegister(RegId::DI));
    registers[is64 ? "RSI" : "ESI"] = HexReg(sys.GetActiveProcessRegister(RegId::SI));
    registers[is64 ? "RBP" : "EBP"] = HexReg(sys.GetActiveProcessRegister(RegId::BP));
    registers[is64 ? "RSP" : "ESP"] = HexReg(sys.GetActiveProcessRegister(RegId::SP));
    registers[is64 ? "RIP" : "EIP"] = HexReg(sys.GetActiveProcessRegister(RegId::IP));

    registers["CS"] = HexReg(sys.GetActiveProcessRegister(RegId::CS));
    registers["DS"] = HexReg(sys.GetActiveProcessRegister(RegId::DS));
    registers["ES"] = HexReg(sys.GetActiveProcessRegister(RegId::ES));
    registers["FS"] = HexReg(sys.GetActiveProcessRegister(RegId::FS));
    registers["GS"] = HexReg(sys.GetActiveProcessRegister(RegId::GS));
    registers["SS"] = HexReg(sys.GetActiveProcessRegister(RegId::SS));

    registers["FS_BASE"] = HexReg(sys.GetActiveProcessRegister(RegId::FS_BASE));
    registers["GS_BASE"] = HexReg(sys.GetActiveProcessRegister(RegId::GS_BASE));

    registers[is64 ? "RFLAGS" : "EFLAGS"] = HexReg(sys.GetActiveProcessRegister(RegId::FLAGS));

    registers["R8"] = HexReg(sys.GetActiveProcessRegister(RegId::R8));
    registers["R9"] = HexReg(sys.GetActiveProcessRegister(RegId::R9));
    registers["R10"] = HexReg(sys.GetActiveProcessRegister(RegId::R10));
    registers["R11"] = HexReg(sys.GetActiveProcessRegister(RegId::R11));
    registers["R12"] = HexReg(sys.GetActiveProcessRegister(RegId::R12));
    registers["R13"] = HexReg(sys.GetActiveProcessRegister(RegId::R13));
    registers["R14"] = HexReg(sys.GetActiveProcessRegister(RegId::R14));
    registers["R15"] = HexReg(sys.GetActiveProcessRegister(RegId::R15));

    registers["CR0"] = HexReg(sys.GetActiveProcessRegister(RegId::CR0));
    registers["CR2"] = HexReg(sys.GetActiveProcessRegister(RegId::CR2));
    registers["CR3"] = HexReg(sys.GetActiveProcessRegister(RegId::CR3));
    registers["CR4"] = HexReg(sys.GetActiveProcessRegister(RegId::CR4));
    registers["CR8"] = HexReg(sys.GetActiveProcessRegister(RegId::CR8));

    registers["DR0"] = HexReg(sys.GetActiveProcessRegister(RegId::DR0));
    registers["DR1"] = HexReg(sys.GetActiveProcessRegister(RegId::DR1));
    registers["DR2"] = HexReg(sys.GetActiveProcessRegister(RegId::DR2));
    registers["DR3"] = HexReg(sys.GetActiveProcessRegister(RegId::DR3));
    registers["DR4"] = HexReg(sys.GetActiveProcessRegister(RegId::DR4));
    registers["DR5"] = HexReg(sys.GetActiveProcessRegister(RegId::DR5));
    registers["DR6"] = HexReg(sys.GetActiveProcessRegister(RegId::DR6));
    registers["DR7"] = HexReg(sys.GetActiveProcessRegister(RegId::DR7));

    return registers;
}

/**
 * @brief Reads formatted stack entries starting at stackPointer.
 * @param stackPointer Address of the first stack entry.
 * @param depth Number of stack entries.
 * @return Formatted stack entries.
 */
std::vector<std::string> Engine::ReadStack(uint64_t stackPointer, size_t depth) {
    std::vector<std::string> stackEntries;
    if (!impl_ || !impl_->system) return stackEntries;
    auto& sys = *impl_->system;

    bool is64 = sys.GetActiveProcessInfo().is64;
    size_t wordSize = is64 ? 8 : 4;

    for (size_t i = 0; i < depth; i++) {
        uint64_t currentAddr = stackPointer + (i * wordSize);
        std::string hexData = sys.GetActiveProcessMemory(currentAddr, wordSize);

        char buffer[256];
        if (is64) {
            std::snprintf(buffer, sizeof(buffer), "0x%016llX: %s", static_cast<unsigned long long>(currentAddr), hexData.c_str());
        } else {
            std::snprintf(buffer, sizeof(buffer), "0x%08llX: %s", static_cast<unsigned long long>(currentAddr), hexData.c_str());
        }
        stackEntries.push_back(std::string(buffer));
    }

    return stackEntries;
}

/**
 * @brief Removes a previously registered API breakpoint.
 * @param moduleName Module name to match.
 * @param apiName API name to match.
 */
void Engine::RemoveApiBreakpoint(const std::string& moduleName, const std::string& apiName) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).RemoveApiBreakpoint(moduleName, apiName);
}

/**
 * @brief Removes a previously registered code breakpoint.
 * @param address Guest virtual address.
 */
void Engine::RemoveCodeBreakpoint(uint64_t address) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).RemoveCodeBreakpoint(address);
}

/**
 * @brief Resumes execution from a paused state. Thread-safe.
 */
void Engine::ResumeExecution() {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).ResumeExecution();
}

/**
 * @brief Enables or disables ASLR for the next loaded binary.
 * @param enabled Whether to enable the setting.
 */
void Engine::SetASLR(bool enabled) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetASLR(enabled);
}

/**
 * @brief Registers an optional instruction-level disassembly callback (nullptr to disable).
 * @param callback Callback to register.
 */
void Engine::SetDisassemblyCallback(DisassemblyCallback callback) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetDisassemblyCallback(std::move(callback));
}

/**
 * @brief Sets the DLL export name to invoke after DllMain when loading a DLL as main module.
 * @param exportName DLL export to invoke.
 */
void Engine::SetDllExport(const std::string& exportName) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetDllExport(exportName);
}

/**
 * @brief Registers an optional memory dump callback (nullptr to disable).
 * @param callback Callback to register.
 */
void Engine::SetDumpCallback(DumpCallback callback) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetDumpCallback(std::move(callback));
}

/**
 * @brief Registers an optional file artifact callback (nullptr to disable).
 * @param callback Callback to register.
 */
void Engine::SetFileCallback(FileCallback callback) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetFileCallback(std::move(callback));
}

/**
 * @brief Sets a Lua hook script for the next loaded binary.
 * @param script Lua hook script.
 */
void Engine::SetLuaScript(const std::string& script) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetLuaScript(script);
}

/**
 * @brief Registers an optional execution event and telemetry callback (nullptr to disable).
 * @param callback Callback to register.
 */
void Engine::SetEventCallback(EventCallback callback) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetEventCallback(std::move(callback));
}

/**
 * @brief Registers an optional guest-memory scanner callback for Lua yara_scan() (nullptr to disable).
 * @param callback Callback to register.
 */
void Engine::SetYaraScanCallback(YaraScanCallback callback) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetYaraScanCallback(std::move(callback));
}

/**
 * @brief Registers an optional callback invoked when CreateProcessA/W executes (nullptr to disable).
 * @param reporter Process creation callback.
 */
void Engine::SetSpawnReporter(SpawnReporter reporter) {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).SetSpawnReporter(std::move(reporter));
}

/**
 * @brief Runs the emulation scheduler loop until all processes exit, Stop() is called, or timeoutSeconds elapses.
 * @param timeoutSeconds Maximum runtime in seconds, or zero for no timeout.
 */
void Engine::Start(uint32_t timeoutSeconds) {
    try {
        (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).Run(timeoutSeconds);
    } catch (const ExecutionError&) {
        throw;
    } catch (const std::exception& e) {
        throw ExecutionError(e.what());
    }
}

/**
 * @brief Steps one instruction from the current position (valid while paused at a breakpoint).
 * @return Instruction pointer after stepping.
 */
uint64_t Engine::Step() {
    try {
        return (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).Step();
    } catch (const ExecutionError&) {
        throw;
    } catch (const std::exception& e) {
        throw ExecutionError(e.what());
    }
}

/**
 * @brief Resumes execution and stops at the next hooked API call.
 */
void Engine::StepToNextApiCall() {
    try {
        (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).StepToNextApiCall();
    } catch (const ExecutionError&) {
        throw;
    } catch (const std::exception& e) {
        throw ExecutionError(e.what());
    }
}

/**
 * @brief Requests cancellation and stops all running emulated processes. Thread-safe and idempotent.
 */
void Engine::Stop() {
    (impl_ ? impl_->Require() : throw ExecutionError("torito::Engine: instance has been moved from or is uninitialized.", ErrorCode::InvalidState)).Stop();
}

/**
 * @brief Non-throwing thread-safe cancellation request equivalent to Stop().
 */
void Engine::RequestStop() noexcept {
    if (impl_ && impl_->system) {
        impl_->system->RequestStop();
    }
}

/**
 * @brief Writes hex-encoded bytes to a guest virtual address in the active process.
 * @param addr Guest virtual address.
 * @param hexBytes Hexadecimal bytes to write.
 * @return True if the memory write succeeded.
 */
bool Engine::WriteMemory(uint64_t addr, const std::string& hexBytes) {
    if (!impl_ || !impl_->system) return false;
    try {
        std::vector<uint8_t> bytes = ParseHexBytes(hexBytes);
        return impl_->system->SetActiveProcessMemory(addr, bytes);
    } catch (...) {
        return false;
    }
}

/**
 * @brief Writes a hex-encoded value to a named CPU register in the active process.
 * @param regName Register name.
 * @param hexValue Encoded register value.
 * @return True if the register write succeeded.
 */
bool Engine::WriteRegister(const std::string& regName, const std::string& hexValue) {
    if (!impl_ || !impl_->system) return false;
    try {
        std::string name = regName;
        std::transform(name.begin(), name.end(), name.begin(), ::toupper);
        auto it = REG_ID_MAP.find(name);
        if (it == REG_ID_MAP.end()) return false;

        uint64_t val = std::stoull(hexValue, nullptr, 0);
        return impl_->system->SetActiveProcessRegister(it->second, val);
    } catch (...) {
        return false;
    }
}

}
