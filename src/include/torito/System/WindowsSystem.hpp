#ifndef WINDOWSSYSTEM_HPP
#define WINDOWSSYSTEM_HPP

#include <set>

#include <torito/Events.hpp>
#include <torito/Spawn.hpp>
#include <torito/Core/Common.hpp>
#include <torito/System/Kernel/WindowsKernel.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsStructs.hpp>

/**
 * @class VirtualFileSystem
 * @brief Provides the guest file system.
 */
class VirtualFileSystem;

/**
 * @struct EngineSnapshot
 * @brief Captures emulation state.
 */
struct EngineSnapshot;

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

	/**
	 * @class Engine
	 * @brief Exposes the emulation engine.
	 */
	class Engine;
}

/**
 * @class WindowsSystem
 * @brief The top-level system coordinator for emulated Windows processes.
 */
class TORITO_API WindowsSystem {
	friend class VirtualFileSystem;
	friend class WindowsProcess;
	friend class ExceptionDispatcher;
	friend class torito::Engine;
	friend class InstructionHooks;
	friend class InterruptHooks;
	friend class WindowsKernel;

public:

	/**
	 * @brief Constructs the WindowsSystem object.
	 * @param systemInfo The SystemInfo struct (moved in so VFS ownership stays unique).
	 */
	WindowsSystem(SystemInfo&& systemInfo);

	/**
	 * @brief Disallows copying the system.
	 * @param other The system to copy.
	 */
	WindowsSystem(const WindowsSystem&) = delete;

	/**
	 * @brief Moves the system.
	 * @param other The system to move.
	 */
	WindowsSystem(WindowsSystem&&) = default;

	/**
	 * @brief Destroys the system and its owned resources.
	 */
	~WindowsSystem();

public:
	std::unordered_set<std::string> apiBreakpoints;												///< Active API breakpoints (format: "module!function")
	std::unordered_set<std::string> apiCallsAlreadyBrokenOn;										///< Dedup set for breakOnAnyApiCall in unique-only mode — an API already in here won't pause again
	bool breakOnAnyApiCall = false;																///< Wildcard breakpoint: pause on API calls that aren't individually registered in apiBreakpoints
	bool breakOnAnyApiCallUniqueOnly = true;														///< When breakOnAnyApiCall is set, true = pause once per distinct API (see apiCallsAlreadyBrokenOn), false = pause on every single call
	std::atomic<bool> pauseOnCrash{ false };														///< Pause on an unhandled exception before it ends the process
	bool breakOnTlsCallback = false;																///< Pause before each TLS callback / CRT DllMain entry point runs its first instruction
	std::unordered_set<uint64_t> codeBreakpoints;												///< Active code breakpoints (addresses)
	uint32_t currentActiveProcessId;															///< Current active process ID
	DisassemblyCallback disassemblyCallback = nullptr;													///< Engine-specific disassembly callback
	bool disassemblyEnabled = false;																///< Whether disassembly is enabled
	bool pauseOnUnpackEnabled = false;																///< Whether a captured OEP pauses the run like a breakpoint (live sessions only)
	bool stopOnUnpackEnabled = false;																///< Whether a captured OEP ends the whole run (suitable for automated runs)
	EventCallback eventCallback = nullptr;													///< Engine-specific event callback
	DumpCallback dumpCallback = nullptr;														///< Engine-specific memory dump callback
	FileCallback fileCallback = nullptr;														///< Engine-specific file artifact callback
	YaraScanCallback yaraScanCallback = nullptr;												///< Host-supplied scanner (e.g. YARA) for the Lua yara_scan() binding — see FnYaraScanCallback
	torito::SpawnReporter spawnReporter = nullptr;												///< System-wide default spawn reporter forwarded to newly loaded processes
	std::atomic<bool> emulationThreadActive = false;											///< True while Run()'s scheduler loop is executing, i.e. while some thread may be running guest code. False means nothing is emulating, so the system is trivially quiescent — see WaitForPauseAcknowledged()
	std::atomic<std::thread::id> emulationThreadId;												///< Identity of the thread currently inside Run(). WaitForPauseAcknowledged() compares against it so the emulation thread never waits on its own acknowledgment (a Lua hook calling proc:take_snapshot() runs on this thread and is, by definition, not executing guest instructions while it does)
	std::condition_variable_any executionCv;														///< CV for pausing execution
	mutable std::recursive_mutex executionMutex;												///< Mutex for execution control (recursive to allow re-entrant locking within the same thread). Mutable so the const state-reading accessors (GetLoadedModuleRanges, GetMemoryMap, ResolveExportAddress) can take it too — they walk the same live containers the emulation thread mutates
	std::map<size_t, DiskDeviceContent> diskContents;											///< Real bytes written through a Handle::Type::Device, keyed by index into systemInfo.disks — lazily populated on first device write, shared by every handle open on that disk
	std::map<uint32_t, std::unique_ptr<Handle>> handleTable;									///< System-wide handle table
	std::atomic<bool> isPaused = false;															///< Global pause state. Atomic so IsPaused() can be queried from another thread without taking executionMutex — that mutex is recursive and re-entrant on the worker thread, so condition_variable_any::wait() releasing only one recursion level could otherwise leave it held from another thread's perspective for the entire duration of a pause
	std::atomic<bool> pauseAcked = false;														///< Pause ACKNOWLEDGEMENT, as opposed to isPaused's pause REQUEST. Set by the scheduler loop in Run() at the moment it actually parks on executionCv (no guest instruction can execute until it wakes), cleared the moment it wakes. Only this flag is a real quiescence signal: isPaused merely records that uc_emu_stop was asked for, which takes effect at the next basic-block boundary
	std::atomic<bool> stopRequested = false;													///< Set by Stop() to make the scheduler loop exit at the next wait wakeup
	std::atomic<uint64_t> totalInstructionsExecuted{ 0 };										///< Monotonic count of guest instructions executed across all processes
	std::atomic<bool> instructionLimitNoticeEmitted{ false };									///< Ensures the maxInstructions warning log is emitted only once
	std::atomic<uint64_t> totalMappedGuestMemoryBytes{ 0 };										///< Current sum of host-backed guest memory bytes mapped across UnicornEngine instances
	std::atomic<bool> memoryLimitNoticeEmitted{ false };										///< Ensures the maxGuestMemoryBytes warning log is emitted only once
	std::atomic<uint64_t> deliveredEventCount{ 0 };												///< Count of events delivered to EventCallback across this Engine run
	std::atomic<bool> eventLimitNoticeEmitted{ false };											///< Ensures the maxEvents truncation warning is emitted only once
	std::map<std::string, VFSFile> mappedFiles;													///< System-wide file table
	uint32_t nextHandleValue = 0x40;															///< Next available handle value
	uint32_t nextDumpId = 1;																	///< Next memory dump correlation id
	uint32_t nextFileId = 1;																	///< Next file artifact correlation id
	int nextLuaSnapshotId = 1;																	///< Next id minted by a Lua script's proc:take_snapshot()
	std::map<int, std::unique_ptr<EngineSnapshot>> luaSnapshots;								///< Snapshots taken by a Lua script via proc:take_snapshot()/proc:restore_snapshot() — script-private integer-keyed slots, separate from any host-managed named snapshot store. unique_ptr<EngineSnapshot> rather than by-value: EngineSnapshot is only forward-declared here (see ~WindowsSystem's comment), and unique_ptr<Incomplete> is storable/movable as a member without needing the complete type at this point
	std::map<uint32_t, SocketState> sockets;													///< System-wide simulated Winsock socket table, keyed by handle value
	std::vector<ToritoEvent> pendingLogEvents;													///< Buffered log events waiting to be delivered
	std::mutex pendingLogMutex;																	///< Mutex for buffered log events
	std::map<uint32_t, std::unique_ptr<WindowsProcess>> processes;								///< Map of process IDs to WindowsProcess instances
	uint32_t spawnedChildProcessCount = 0;														///< Monotonic count of CreateProcessA-spawned children across the run; never decremented
	std::map<std::string, uint32_t> namedSyncObjects;											///< Name -> handle, shared across Mutex/Event/Semaphore — a second CreateMutexA/CreateEventA/CreateSemaphoreA with a name already in here returns the SAME handle (+ ERROR_ALREADY_EXISTS), matching real Windows' single Object Manager namespace. This is the mechanism malware's "am I already running" mutex check depends on
	std::map<uint32_t, std::string> knownSystemProcesses;										///< Fake PID->name entries (lsass.exe etc.) for OpenProcess targeting - not real emulated processes, see SeedKnownSystemProcesses()
	uint32_t sehAddress;																		///< Address of the system-wide SEH handler (x86)
	std::map<uint32_t, std::string> syscallFunctionNames;										///< Map of syscall numbers to function names
	std::set<std::string> registeredSystemCodeHookNames; ///< Explicit registrations (excluding generated debug aliases)
	std::map<std::string, CodeHookCallback> systemCodeHooks;									///< System-wide code hooks
	SystemInfo systemInfo;																		///< System-wide information
	std::map<uint32_t, InsnHookCallback> systemInsnHooks;										///< System-wide instruction hooks
	std::map<uint32_t, IntrHookCallback> systemIntrHooks;										///< System-wide interrupt hooks
	std::map<uint32_t, std::pair<std::vector<uint8_t>, InsnHookCallback>> systemOpcodeHooks;	///< System-wide opcode hooks (fallback for unsupported UC_HOOK_INSN)
	static inline const std::map<int, std::vector<uint8_t>> unsupportedInsnOpcodes = {			///< Map of unsupported Unicorn instruction IDs to their corresponding opcodes for opcode hooking fallback
		{ UC_X86_INS_RETF,  { 0xCB } },
		{ UC_X86_INS_RETFQ, { 0x48, 0xCB } },
	};

	WindowsKernel windowsKernel;																///< System-wide kernel-mode state (currently: the kernel memory allocators) shared by every WindowsProcess this system owns — see WindowsKernel.hpp
	std::map<std::string, uint32_t> serviceRunningState;										///< Service Control Manager runtime state: service name -> current SERVICE_* state (SERVICE_STOPPED if absent). Deliberately separate from systemInfo.registry, which only ever holds a service's persistent config (Type/Start/ErrorControl/ImagePath/DisplayName) — real Windows' SCM keeps run state in its own in-memory table too, never in the registry. See APIHooks' advapi32 region (CreateService/OpenService/StartService/ControlService/QueryServiceStatus*/DeleteService)

public:

	/**
	 * @brief Adds an API Breakpoint.
	 * @param moduleName The name of the module.
	 * @param apiName The name of the API function.
	 */
	void AddApiBreakpoint(const std::string& moduleName, const std::string& apiName);

	/**
	 * @brief Adds a code breakpoint.
	 * @param address The memory address to break at.
	 */
	void AddCodeBreakpoint(uint64_t address);

	/**
	 * @brief Restores every process, the system-wide handle table, mapped files, and simulated sockets from a snapshot taken by CaptureSnapshot().
	 * @param snapshot The snapshot to restore from.
	 */
	void ApplySnapshot(const EngineSnapshot& snapshot);

	/**
	 * @brief Captures every process, the system-wide handle table, mapped files, and simulated sockets.
	 * @return The captured snapshot.
	 */
	EngineSnapshot CaptureSnapshot();

	/**
	 * @brief Closes a handle in the system-wide handle table.
	 * @param handleValue The handle value to close.
	 */
	void CloseHandle(uint32_t handleValue);

	/**
	 * @brief Creates a new handle in the system-wide handle table.
	 * @param type The type of the handle.
	 * @param payload Pointer to the underlying object.
	 * @return The created handle value.
	 */
	uint32_t CreateHandle(Handle::Type type, void* payload);

	/**
	 * @brief Disables ASLR for the next loaded binary.
	 */
	void DisableASLR();

	/**
	 * @brief Enables ASLR for the next loaded binary.
	 */
	void EnableASLR();

	/**
	 * @brief Enables disassembly for all processes in the WindowsSystem.
	 */
	void EnableDisassembly();

	/**
	 * @brief Enables (or disables) the wildcard API breakpoint: pausing on API calls that aren't individually registered in apiBreakpoints.
	 * @param enabled True to pause on unregistered API calls.
	 * @param uniqueOnly True to pause once per distinct API (dedup via apiCallsAlreadyBrokenOn), false to pause on every single call including repeats.
	 */
	void SetBreakOnAnyApiCall(bool enabled, bool uniqueOnly = true);

	/**
	 * @brief Enables (or disables) pausing before each TLS callback / CRT DllMain entry point runs its first instruction, for all processes in the WindowsSystem, present and future.
	 * @param enabled True to pause before the next TLS callback runs.
	 */
	void SetBreakOnTlsCallback(bool enabled);

	/**
	 * @brief Enables (or disables) pausing at the first captured OEP for all processes in the WindowsSystem, present and future.
	 * @param enabled True to pause on the next OEP candidate, false to only log/dump it.
	 */
	void SetPauseOnUnpack(bool enabled);

	/**
	 * @brief Enables (or disables) ending the whole run for all processes in the WindowsSystem, present and future, at the first captured OEP.
	 * @param enabled True to stop the run on the next OEP candidate.
	 */
	void SetStopOnUnpack(bool enabled);

	/**
	 * @brief Aggregates WindowsProcess::GetLoadedModuleRanges() across every process in the system.
	 * @return Every loaded module's name and address range, across every process.
	 */
	[[nodiscard]] std::vector<WindowsProcess::ModuleRange> GetLoadedModuleRanges() const;

	/**
	 * @brief Aggregates WindowsProcess::GetMemoryMap() across every process in the system, same single-address-space caveat as GetLoadedModuleRanges above.
	 * @return Every currently mapped memory region, across every process.
	 */
	[[nodiscard]] std::vector<UnicornEngine::MappedRegionInfo> GetMemoryMap() const;

	/**
	 * @brief Tries WindowsProcess::ResolveExportAddress(address) against every process in the system, returning the first hit.
	 * @param address The absolute address to resolve.
	 * @return The (module name, export name) pair, or std::nullopt if no process resolves it.
	 */
	[[nodiscard]] std::optional<std::pair<std::string, std::string>> ResolveExportAddress(uint64_t address) const;

	/**
	 * @brief Queues a log event for deferred delivery to the client callback.
	 * @param evt The event to queue.
	 */
	void EnqueueLogEvent(const ToritoEvent& evt);

	/**
	 * @brief Queues redirected output for deferred delivery to the client callback.
	 * @param processId The process identifier.
	 * @param threadId The thread identifier.
	 * @param stream The stream identifier (0 stdout, 1 stderr).
	 * @param text The UTF-8 output text.
	 */
	void EnqueueOutputEvent(uint32_t processId, uint32_t threadId, int stream, std::string text);

	/**
	 * @brief Flushes buffered log events to the client callback.
	 */
	void FlushPendingLogEvents();

	/**
	 * @brief Delivers one event subject to the event limit.
	 * @param callback The event callback.
	 * @param evt The event to deliver.
	 */
	void DeliverEventToCallback(const EventCallback& callback, const ToritoEvent& evt);

	/**
	 * @brief Atomically reserves host-backed guest memory bytes against systemInfo.maxGuestMemoryBytes.
	 * @param bytes The number of bytes to reserve.
	 * @return True if within budget (or unlimited), false if the reservation would exceed maxGuestMemoryBytes.
	 */
	[[nodiscard]] bool TryReserveGuestMemoryBytes(uint64_t bytes) noexcept;

	/**
	 * @brief Atomically releases previously reserved host-backed guest memory bytes.
	 * @param bytes The number of bytes to release.
	 */
	void ReleaseGuestMemoryBytes(uint64_t bytes) noexcept;

	/**
	 * @brief Generates a random ID.
	 * @return A randomly generated ID.
	 */
	static uint32_t GenerateRandomId();

	/**
	 * @brief Retrieves the ProcessInfo for the currently active process.
	 * @return The ProcessInfo struct.
	 */
	ProcessInfo& GetActiveProcessInfo();

	/**
	 * @brief Retrieves a chunk of memory from the active process.
	 * @param addr The starting address of the memory page.
	 * @param size The size of the memory to retrieve.
	 * @return A hex string representing the contents of the specified memory.
	 */
	std::string GetActiveProcessMemory(uint64_t addr, size_t size);

	/**
	 * @brief Retrieves the value of a register from the active process.
	 * @param regId The register ID.
	 * @return The value of the register.
	 */
	uint64_t GetActiveProcessRegister(RegId regId);

	/**
	 * @brief Queues bytes for the active process's next stdin read (ReadFile/ReadConsole on the stdin handle) and, if that process is currently paused waiting on stdin, resumes it.
	 * @param data The raw bytes to queue.
	 */
	void FeedStdin(const std::string& data);

	/**
	 * @brief True if the active process is currently paused inside a stdin read hook because no input was queued.
	 * @return True if the active process is waiting for stdin.
	 */
	bool IsWaitingForStdin();

	/**
	 * @brief Retrieves a handle from the system-wide handle table.
	 * @param handleValue The handle value to retrieve.
	 * @return A pointer to the Handle instance.
	 */
	Handle* GetHandle(uint32_t handleValue);

	/**
	 * @brief Retrieves a list of handles opened by the process.
	 * @return A vector of HandleData structures representing the opened handles.
	 * @note This function should not be used to retrieve handles to use them to perform operations.
	 */
	std::vector<HandleData> GetHandles();

	/**
	 * @brief Retrieves a list of files mapped in the virtual file system.
	 * @return A vector of FileData structures representing the mapped files.
	 * @note This function should not be used to retrieve files to use them to perform operations.
	 */
	std::vector<FileData> GetMappedFiles();

	/**
	 * @brief Retrieves a process by its ID.
	 * @param pid The process ID.
	 * @return A pointer to the WindowsProcess instance.
	 */
	WindowsProcess* GetProcess(uint32_t pid);

	/**
	 * @brief Handles a syscall made by a process.
	 * @param syscallNumber The syscall number.
	 * @param proc The WindowsProcess instance making the syscall.
	 * @param isSyscall Whether the call was made via SYSCALL or INT 0x2E.
	 * @return The return value of the syscall.
	 */
	uint32_t HandleSyscall(uint32_t syscallNumber, WindowsProcess& proc, bool isSyscall = true);

	/**
	 * @brief Loads an executable file into the WindowsSystem.
	 * @param filePath The path to the executable file.
	 * @param args The command-line arguments to pass to the executable.
	 * @param parentPid The parent process ID.
	 * @param customConfig Optional layout configuration for this specific process (uses system default if nullptr).
	 * @return The process ID of the loaded executable.
	 */
	uint32_t LoadExecutable(const std::string& filePath, const std::vector<std::string>& args, uint32_t parentPid = 0, const ProcessConfig* customConfig = nullptr);

	/**
	 * @brief Disallows copy assignment.
	 * @param other The system to copy.
	 * @return This system.
	 */
	WindowsSystem& operator=(const WindowsSystem&) = delete;

	/**
	 * @brief Moves another system into this one.
	 * @param other The system to move.
	 * @return This system.
	 */
	WindowsSystem& operator=(WindowsSystem&&) = default;

	/**
	 * @brief Pauses the system execution.
	 */
	void Pause();

	/**
	 * @brief Returns whether the emulation scheduler loop is currently running.
	 * @return True while the scheduler loop is running.
	 */
	[[nodiscard]] bool IsRunning() const noexcept;

	/**
	 * @brief Returns whether execution is currently paused — true both for an explicit Pause() and for an autonomous pause from hitting a breakpoint mid-run.
	 * @return True if execution is currently paused.
	 */
	[[nodiscard]] bool IsPaused() const noexcept;

	/**
	 * @brief Requests the scheduler loop to halt at its next wakeup and marks running processes Stopped.
	 */
	void Stop();

	/**
	 * @brief Thread-safe, idempotent cancellation request that halts active execution without throwing.
	 */
	void RequestStop() noexcept;

	/**
	 * @brief Registers the default API hooks for the WindowsSystem.
	 */
	void RegisterDefaultHooks();

	/**
	 * @brief Registers a handle with a specific handle value in the system-wide handle table.
	 * @param handleValue The exact handle value to register.
	 * @param type The type of the handle.
	 * @param payload Pointer to the underlying object.
	 */
	void RegisterHandle(uint32_t handleValue, Handle::Type type, void* payload = nullptr);

	/**
	 * @brief Registers a system-wide function hook.
	 * @param name The name of the function to hook.
	 * @param cb The callback function.
	 */
	void RegisterSystemCodeHook(const std::string& name, CodeHookCallback cb);

	/**
	 * @brief Registers a system-wide instruction hook.
	 * @param insnId The Unicorn instruction ID.
	 * @param cb The callback function.
	 */
	void RegisterSystemInsnHook(uint32_t insnId, InsnHookCallback cb);

	/**
	 * @brief Registers a system-wide interrupt hook.
	 * @param number The interrupt number.
	 * @param cb The callback function.
	 */
	void RegisterSystemIntrHook(uint32_t number, IntrHookCallback cb);

	/**
	 * @brief Removes an API Breakpoint.
	 * @param moduleName The name of the module.
	 * @param apiName The name of the API function.
	 */
	void RemoveApiBreakpoint(const std::string& moduleName, const std::string& apiName);

	/**
	 * @brief Removes a code breakpoint.
	 * @param address The memory address to remove the breakpoint from.
	 */
	void RemoveCodeBreakpoint(uint64_t address);

	/**
	 * @brief Looks up a simulated well-known system process.
	 * @param pid The process ID.
	 * @return The process name, or an empty string if pid isn't a known system process.
	 */
	[[nodiscard]] std::string ResolveKnownSystemProcessName(uint32_t pid) const;

	/**
	 * @brief Resumes the system execution.
	 */
	void ResumeExecution();

	/**
	 * @brief Runs the main process.
	 * @param timeoutSeconds The timeout for execution in seconds (0 for infinite).
	 */
	void Run(uint32_t timeoutSeconds = 0);

	/**
	 * @brief Writes a chunk of memory into the active process.
	 * @param addr The starting address of the memory to write.
	 * @param bytes The bytes to write.
	 * @return True if successful, false otherwise.
	 */
	bool SetActiveProcessMemory(uint64_t addr, const std::vector<uint8_t>& bytes);

	/**
	 * @brief Sets the value of a register on the active process.
	 * @param regId The register ID.
	 * @param value The value to write to the register.
	 * @return True if successful, false otherwise.
	 */
	bool SetActiveProcessRegister(RegId regId, uint64_t value);

	/**
	 * @brief Enables or disables ASLR for the next loaded binary.
	 * @param enabled True to randomize addresses, false to use deterministic bases.
	 */
	void SetASLR(bool enabled);

	/**
	 * @brief Sets a callback for instruction execution disassembly.
	 * @param callback The callback.
	 */
	void SetDisassemblyCallback(DisassemblyCallback callback);

	/**
	 * @brief Sets the export to call after DllMain(DLL_PROCESS_ATTACH) for the next loaded binary, when that binary's main module is itself a DLL (see PEInfo::isDll) - ignored for an EXE main module.
	 * @param exportName The export's name, resolved from the main module's own export table.
	 */
	void SetDllExport(const std::string& exportName);

	/**
	 * @brief Sets the system-wide memory dump callback.
	 * @param cb The callback function.
	 */
	void SetDumpCallback(DumpCallback cb);

	/**
	 * @brief Sets the system-wide file artifact callback.
	 * @param cb The callback function.
	 */
	void SetFileCallback(FileCallback cb);

	/**
	 * @brief Sets the Lua hook script for the next loaded binary.
	 * @param script The Lua source to compile and register hook_* functions from.
	 */
	void SetLuaScript(const std::string& script);

	/**
	 * @brief Sets the system-wide event callback.
	 * @param cb The callback function.
	 */
	void SetEventCallback(EventCallback cb);

	/**
	 * @brief Sets the system-wide guest-memory-scan callback.
	 * @param cb The callback function.
	 */
	void SetYaraScanCallback(YaraScanCallback cb);

	/**
	 * @brief Sets the system-wide spawn reporter callback forwarded to processes.
	 * @param reporter The callback function, or nullptr to disable.
	 */
	void SetSpawnReporter(torito::SpawnReporter reporter);

	/**
	 * @brief Sets up the system call handlers for the the WindowsSystem.
	 */
	void SetupSyscalls();

	/**
	 * @brief Steps one instruction in the current process (only valid after a breakpoint).
	 * @return The address of the next instruction after stepping.
	 */
	uint64_t Step();

	/**
	 * @brief Resumes the current process and stops at the next hooked API call rather than the next single instruction.
	 */
	void StepToNextApiCall();

	/**
	 * @brief Blocks until the emulation thread acknowledges the pause request.
	 * @param lock A lock on executionMutex, already held by the caller, which stays held on return so the caller's subsequent state walk is protected by the same critical section that observed the acknowledgement.
	 * @param timeout How long to wait before giving up.
	 * @return True if the system is quiescent, false if the timeout elapsed first.
	 */
	bool WaitForPauseAcknowledged(std::unique_lock<std::recursive_mutex>& lock, std::chrono::milliseconds timeout);
};

#endif
