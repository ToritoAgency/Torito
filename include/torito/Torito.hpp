#ifndef TORITO_HPP
#define TORITO_HPP

#include <torito/Export.hpp>
#include <torito/Errors.hpp>
#include <torito/Events.hpp>
#include <torito/Spawn.hpp>
#include <torito/EnvironmentTypes.hpp>
#include <torito/Snapshot.hpp>
#include <torito/EngineConfig.hpp>
#include <torito/Version.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

/**
 * @class Engine
 * @brief Main public SDK entry point for configuring, loading, and executing emulated Windows binaries.
 * @details Each movable, non-copyable engine owns its configured VFS, handle table, registry, and kernel state.
 */
class TORITO_API Engine {
private:

    /**
     * @struct Impl
     * @brief Internal state.
     */
    struct Impl;
    std::unique_ptr<Impl> impl_; ///< Owned engine state.

public:

    /**
     * @brief Constructs an Engine instance from an explicit per-instance EngineConfig.
     * @param config Explicit engine configuration (VFS root, kernel offsets, CPU/disk/OS presets, Windows env).
     * @throws std::invalid_argument if vfsRoot is empty without useTemporaryVfsRoot, or points to a missing/non-directory path.
     * @throws torito::ConfigError if kernelOffsetsJsonPath is invalid or VFS creation fails.
     */
    explicit Engine(const EngineConfig& config);

    /**
     * @brief Destroys the Engine, halting any active execution state and cleaning up owned temporary VFS roots.
     */
    ~Engine();

    /**
     * @brief Copy construction is disabled.
     * @param other Engine that cannot be copied.
     */
    Engine(const Engine&) = delete;

    /**
     * @brief Copy assignment is disabled.
     * @param other Engine that cannot be copied.
     * @return This engine.
     */
    Engine& operator=(const Engine&) = delete;

    /**
     * @brief Moves an engine.
     * @param other Engine to move.
     */
    Engine(Engine&&) noexcept;

    /**
     * @brief Moves an engine into this instance.
     * @param other Engine to move.
     * @return This engine.
     */
    Engine& operator=(Engine&&) noexcept;

    /**
     * @brief Adds a breakpoint that triggers when a specific API function is called.
     * @param moduleName The module name (e.g. "kernel32", or "*" for any module).
     * @param apiName The API name (e.g. "CreateFileW").
     */
    void AddApiBreakpoint(const std::string& moduleName, const std::string& apiName);

    /**
     * @brief Adds a breakpoint that triggers when execution reaches a specific address.
     * @param address The absolute guest virtual address to trap.
     */
    void AddCodeBreakpoint(uint64_t address);

    /**
     * @brief Adds a breakpoint for a specific instruction ID (Unicorn x86 instruction ID).
     * @param insnId The Unicorn instruction ID.
     */
    void AddInstructionBreakpoint(uint32_t insnId);

    /**
     * @brief Adds a breakpoint for a specific interrupt number.
     * @param intNo The interrupt number.
     */
    void AddInterruptBreakpoint(uint32_t intNo);

    /**
     * @brief Restores every process, handle table, mapped files, registry, and kernel state from a snapshot.
     * @param snapshot The snapshot previously returned by CaptureSnapshot().
     * @throws torito::SnapshotError if the snapshot is invalid, the engine is not paused, or restoration fails.
     */
    void ApplySnapshot(const Snapshot& snapshot);

    /**
     * @brief Captures a full in-memory snapshot of the paused engine state.
     * @return An opaque Snapshot handle.
     * @throws torito::SnapshotError if the engine is not paused or capture fails.
     */
    [[nodiscard]] Snapshot CaptureSnapshot();

    /**
     * @brief Disables ASLR for the next loaded binary.
     */
    void DisableASLR();

    /**
     * @brief Disassembles up to count instructions starting at address in the active process.
     * @param address Starting guest address.
     * @param count Maximum instruction count.
     * @return Disassembled instructions.
     */
    std::vector<InstructionData> Disassemble(uint64_t address, size_t count);

    /**
     * @brief Dispatches an IOCTL request to a device registered by a driver loaded via LoadDriver().
     * @return The NTSTATUS value the driver stored in IRP->IoStatus.Status.
     * @throws torito::ExecutionError if no active process exists or dispatch fails.
     * @param deviceName Device symbolic link.
     * @param ioControlCode IOCTL control code.
     * @param inputBuffer Input bytes.
     * @param outputBuffer Receives output bytes.
     */
    int32_t DispatchDeviceIoControl(const std::string& deviceName, uint32_t ioControlCode,
                                    const std::vector<uint8_t>& inputBuffer, std::vector<uint8_t>& outputBuffer);

    /**
     * @brief Decodes a base64-encoded binary payload and writes it into the guest VFS at path.
     * @throws torito::LoadError if the destination file cannot be written.
     * @param base64Payload Encoded binary payload.
     * @param path Destination guest VFS path.
     */
    void DropBase64Binary(const std::string& base64Payload, const std::string& path);

    /**
     * @brief Copies a host file into the guest VFS and returns the guest path to pass to LoadBinary().
     * @param hostFile Host file to copy; a symlink is followed and at most 256 MiB are accepted.
     * @param guestDirectory Absolute guest folder, may use %VAR% names of the guest environment, created if missing.
     * @param fileName Name in the guest folder, or empty to keep the host file name.
     * @return Guest path of the file; an existing file with the same bytes is reused as it is.
     * @throws torito::LoadError if the input is refused, a different file already has that name or writing fails.
     */
    std::string DropFile(const std::filesystem::path& hostFile, const std::string& guestDirectory = "%TEMP%", const std::string& fileName = {});

    /**
     * @brief Enables ASLR for the next loaded binary.
     */
    void EnableASLR();

    /**
     * @brief Enables instruction disassembly tracing for the current execution session.
     */
    void EnableDisassembly();

    /**
     * @brief Forces a conditional branch at the current IP to be taken or skipped.
     * @param takeBranch Whether to take the branch.
     * @return True if the branch was forced.
     */
    bool ForceBranch(bool takeBranch);

    /**
     * @brief Enables or disables the wildcard API breakpoint.
     * @param enabled Whether to enable the breakpoint.
     * @param uniqueOnly Whether to break only on unique calls.
     */
    void SetBreakOnAnyApiCall(bool enabled, bool uniqueOnly = true);

    /**
     * @brief Enables or disables pausing before each TLS callback / CRT DllMain entry point.
     * @param enabled Whether to pause at callbacks.
     */
    void SetBreakOnTlsCallback(bool enabled);

    /**
     * @brief Enables or disables pausing on an unhandled exception, before it ends the process.
     * @param enabled Whether to pause.
     */
    void SetPauseOnCrash(bool enabled);

    /**
     * @brief Enables or disables auto-pausing at the first captured OEP.
     * @param enabled Whether to pause at the captured OEP.
     */
    void SetPauseOnUnpack(bool enabled);

    /**
     * @brief Enables or disables halting execution at the first captured OEP.
     * @param enabled Whether to stop at the captured OEP.
     */
    void SetStopOnUnpack(bool enabled);

    /**
     * @struct ActiveBreakpoints
     * @brief Snapshot of currently configured breakpoints.
     */
    struct ActiveBreakpoints {
        std::vector<std::string> apiBreakpoints;    ///< "module!function" entries
        std::vector<uint64_t> codeBreakpoints;      ///< Raw addresses
        bool tlsCallbackEnabled = false; ///< Whether TLS callback breakpoints are enabled.
        bool wildcardApiEnabled = false; ///< Whether the wildcard API breakpoint is enabled.
        bool wildcardApiUniqueOnly = true; ///< Whether the wildcard breakpoint stops only on unique calls.
    };

    /**
     * @brief Lists every breakpoint currently configured.
     * @return Configured breakpoints.
     */
    ActiveBreakpoints GetActiveBreakpoints();

    /**
     * @struct ModuleRange
     * @brief Loaded module name and [base, base + size) virtual address range.
     */
    struct ModuleRange {
        std::string name; ///< Module name.
        uint64_t base = 0; ///< Starting guest virtual address.
        uint64_t size = 0; ///< Size in bytes.
    };

    /**
     * @brief Lists every loaded module's [base, base + size) range across active processes.
     * @return Loaded module ranges.
     */
    std::vector<ModuleRange> GetLoadedModuleRanges();

    /**
     * @struct MemoryRegionInfo
     * @brief Mapped guest memory region descriptor.
     */
    struct MemoryRegionInfo {
        uint64_t base = 0; ///< Starting guest virtual address.
        uint64_t size = 0; ///< Size in bytes.
        uint32_t perms = 0; ///< Bitmask: 1 = read, 2 = write, 4 = execute
    };

    /**
     * @brief Lists every mapped region in the emulated address space.
     * @return Mapped memory regions.
     */
    std::vector<MemoryRegionInfo> GetMemoryMap();

    /**
     * @brief Resolves an absolute address to an exported "module!symbol" pair if known.
     * @param address Guest address to resolve.
     * @return Module and symbol names if an export is known.
     */
    std::optional<std::pair<std::string, std::string>> ResolveExportAddress(uint64_t address);

    /**
     * @brief Lists handles currently open in the system handle table.
     * @return Open handle metadata.
     */
    std::vector<HandleData> GetHandles();

    /**
     * @brief Lists files opened or mapped in the virtual file system.
     * @return Loaded file metadata.
     */
    std::vector<FileData> GetLoadedFiles();

    /**
     * @brief Enumerates registered driver device symbolic links ({deviceName, driverName}).
     * @return Device and driver name pairs.
     */
    std::vector<std::pair<std::string, std::string>> ListDeviceSymbolicLinks();

    /**
     * @brief Loads a PE binary from the VFS into a new emulated process.
     * @param filePath Virtual Windows path (e.g. "C:\\sample.exe").
     * @param args Command-line arguments passed after argv[0].
     * @throws torito::LoadError if the PE cannot be opened, parsed, or mapped.
     */
    void LoadBinary(const std::string& filePath, std::vector<std::string> args = {});

    /**
     * @brief Loads a kernel-mode driver (.sys) into the active process kernel space and executes DriverEntry.
     * @throws torito::LoadError if no active process exists or the driver fails to load.
     * @param driverRealPath Host path to the driver.
     * @param driverName Name assigned to the driver.
     */
    void LoadDriver(const std::string& driverRealPath, const std::string& driverName);

    /**
     * @brief Overrides the return value of the currently trapped API call.
     * @param value Replacement return value.
     * @return True if the override was accepted.
     */
    bool OverrideReturnValue(uint64_t value);

    /**
     * @brief Queues an argument override for the currently trapped API call.
     * @param index Argument index.
     * @param value Replacement argument value.
     * @return True if the override was accepted.
     */
    bool OverrideFunctionArgument(uint32_t index, uint64_t value);

    /**
     * @brief Requests execution to pause at the next basic-block boundary. Thread-safe.
     */
    void Pause();

    /**
     * @brief Returns true if execution is currently paused (explicit Pause() or breakpoint hit). Thread-safe.
     * @return True if execution is paused.
     */
    [[nodiscard]] bool IsPaused() const;

    /**
     * @brief Returns true while Start() is actively running its scheduler loop. Thread-safe.
     * @return True if the scheduler loop is running.
     */
    [[nodiscard]] bool IsRunning() const noexcept;

    /**
     * @brief Queues stdin bytes for the active process and resumes it if blocked on stdin. Thread-safe.
     * @param data Bytes to queue.
     */
    void FeedStdin(const std::string& data);

    /**
     * @brief Returns true if the active process is paused waiting for stdin input. Thread-safe.
     * @return True if the active process is waiting for input.
     */
    [[nodiscard]] bool IsWaitingForStdin() const;

    /**
     * @brief Reads guest memory from the active process and returns hex-encoded bytes.
     * @param addr Starting guest address.
     * @param size Number of bytes to read.
     * @return Hex-encoded memory bytes.
     */
    std::string ReadMemory(uint64_t addr, size_t size = 0x1000);

    /**
     * @brief Reads current CPU registers as hex strings keyed by register name.
     * @return Register values keyed by name.
     */
    std::map<std::string, std::string> ReadRegisters();

    /**
     * @brief Reads formatted stack entries starting at stackPointer.
     * @param stackPointer Starting stack address.
     * @param depth Number of entries to read.
     * @return Formatted stack entries.
     */
    std::vector<std::string> ReadStack(uint64_t stackPointer, size_t depth);

    /**
     * @brief Removes a previously registered API breakpoint.
     * @param moduleName Module name.
     * @param apiName API name.
     */
    void RemoveApiBreakpoint(const std::string& moduleName, const std::string& apiName);

    /**
     * @brief Removes a previously registered code breakpoint.
     * @param address Guest address of the breakpoint.
     */
    void RemoveCodeBreakpoint(uint64_t address);

    /**
     * @brief Resumes execution from a paused state. Thread-safe.
     */
    void ResumeExecution();

    /**
     * @brief Enables or disables ASLR for the next loaded binary.
     * @param enabled Whether ASLR is enabled.
     */
    void SetASLR(bool enabled);

    /**
     * @brief Registers an optional instruction-level disassembly callback (nullptr to disable).
     * @param callback Callback to register or null to disable.
     */
    void SetDisassemblyCallback(DisassemblyCallback callback);

    /**
     * @brief Sets the DLL export name to invoke after DllMain when loading a DLL as main module.
     * @param exportName DLL export name.
     */
    void SetDllExport(const std::string& exportName);

    /**
     * @brief Registers an optional memory dump callback (nullptr to disable).
     * @param callback Callback to register or null to disable.
     */
    void SetDumpCallback(DumpCallback callback);

    /**
     * @brief Registers an optional file artifact callback (nullptr to disable).
     * @param callback Callback to register or null to disable.
     */
    void SetFileCallback(FileCallback callback);

    /**
     * @brief Sets a Lua hook script for the next loaded binary.
     * @param script Lua hook script.
     */
    void SetLuaScript(const std::string& script);

    /**
     * @brief Registers an optional execution event and telemetry callback (nullptr to disable).
     * @param callback Callback to register or null to disable.
     */
    void SetEventCallback(EventCallback callback);

    /**
     * @brief Registers an optional guest-memory scanner callback for Lua yara_scan() (nullptr to disable).
     * @param callback Callback to register or null to disable.
     */
    void SetYaraScanCallback(YaraScanCallback callback);

    /**
     * @brief Registers an optional callback invoked when CreateProcessA/W executes (nullptr to disable).
     * @param reporter Callback to register or null to disable.
     */
    void SetSpawnReporter(SpawnReporter reporter);

    /**
     * @brief Runs the emulation scheduler loop until all processes exit, Stop() is called, or timeoutSeconds elapses.
     * @param timeoutSeconds Maximum execution time in seconds (0 = no timeout).
     * @throws torito::ExecutionError if the scheduler fails unexpectedly.
     */
    void Start(uint32_t timeoutSeconds = 0);

    /**
     * @brief Steps one instruction from the current position (valid while paused at a breakpoint).
     * @return The target instruction pointer after stepping.
     */
    uint64_t Step();

    /**
     * @brief Resumes execution and stops at the next hooked API call.
     */
    void StepToNextApiCall();

    /**
     * @brief Requests cancellation and stops all running emulated processes. Thread-safe and idempotent.
     */
    void Stop();

    /**
     * @brief Non-throwing thread-safe cancellation request equivalent to Stop().
     */
    void RequestStop() noexcept;

    /**
     * @brief Writes hex-encoded bytes to a guest virtual address in the active process.
     * @param addr Guest address.
     * @param hexBytes Hex-encoded bytes to write.
     * @return True if the write succeeded.
     */
    bool WriteMemory(uint64_t addr, const std::string& hexBytes);

    /**
     * @brief Writes a hex-encoded value to a named CPU register in the active process.
     * @param regName Register name.
     * @param hexValue Hex-encoded value to write.
     * @return True if the write succeeded.
     */
    bool WriteRegister(const std::string& regName, const std::string& hexValue);
};

}

#endif
