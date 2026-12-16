#ifndef TORITO_ENGINECONFIG_HPP
#define TORITO_ENGINECONFIG_HPP

#include <torito/Export.hpp>
#include <torito/EnvironmentTypes.hpp>
#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

/**
 * @struct EngineConfig
 * @brief Explicit per-instance configuration for constructing a torito::Engine.
 */
struct TORITO_API EngineConfig {
    std::filesystem::path vfsRoot; ///< Host directory backing the guest virtual file system. Must be non-empty unless useTemporaryVfsRoot is true.

    bool useTemporaryVfsRoot = false; ///< When true and vfsRoot is empty, creates a unique per-instance temporary directory owned by the engine and removes it on destruction.

    bool createVfsRootIfMissing = false; ///< When true and vfsRoot is non-empty but does not exist yet, creates it (including parent directories). Ignored when useTemporaryVfsRoot is true.

    char vfsDriveLetter = 'C'; ///< Initial drive letter for relative virtual path resolution (default 'C').

    std::filesystem::path kernelOffsetsJsonPath; ///< Optional explicit host path to a kernel_offsets.json file. When non-empty, must point to an existing regular file.

    std::filesystem::path hooksDirectory; ///< Host directory containing built-in Lua hooks; empty selects the build or installed default.

    CPUInfo cpuInfo = CPUInfo::Intel_Core_i7_7700K(); ///< Emulated CPUID / feature profile exposed to guest code.

    std::vector<DiskInfo> disks = DiskInfo::Preset_OnlyC_Deterministic(); ///< Virtual disks visible to the guest (deterministic C: drive by default).

    KUSER_SHARED_DATA kuserSharedData = KUSER_SHARED_DATA::Windows10_22H2(); ///< Windows kernel/user shared data (OS version and build fingerprint).

    std::string computerName = "TORITO-HOST"; ///< Simulated Windows computer/host name (GetComputerName*, gethostname).

    std::string userName = "User"; ///< Simulated Windows user name (GetUserName*).

    std::vector<std::pair<std::string, std::string>> environmentVariables; ///< Optional guest environment variable additions/overrides ("KEY", "VALUE").

    uint64_t totalPhysicalMemoryBytes = 16ULL * 1024 * 1024 * 1024; ///< Total physical RAM reported to the guest (GlobalMemoryStatusEx).

    bool aslrEnabled = true; ///< Enable ASLR randomization for loaded modules and process layout.

    bool networkFakeResponsesEnabled = true; ///< Synthesize plausible offline responses on Winsock recv()/recvfrom().

    uint64_t maxInstructions = 0; ///< Maximum guest instructions executed across the Engine run before halting (0 = unlimited).

    uint64_t maxGuestMemoryBytes = 0; ///< Maximum total host-backed guest memory bytes mapped across emulated processes (0 = unlimited).

    uint64_t maxEvents = 0; ///< Maximum events delivered to EventCallback before dropping excess events (0 = unlimited).

    bool allowUnsafeLuaLibs = false; ///< Explicitly opt into opening host-access Lua libraries (os, io, package, debug, ffi) and unrestricted file/bytecode loaders (dofile, loadfile, binary load). False by default.

    /**
     * @brief Creates a reproducible default configuration.
     * @return Configuration requiring a VFS root or temporary root opt-in.
     */
    static EngineConfig Default() {
        return EngineConfig{};
    }

    /**
     * @brief Creates a configuration with an engine-owned temporary VFS root.
     * @return Configuration using a temporary VFS root.
     */
    static EngineConfig DefaultWithTempVfs() {
        EngineConfig cfg;
        cfg.useTemporaryVfsRoot = true;
        return cfg;
    }
};

}

#endif
