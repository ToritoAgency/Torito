#ifndef WINDOWSPROCESS_HPP
#define WINDOWSPROCESS_HPP

#include <torito/Core/Common.hpp>
#include <torito/Emulation/CapstoneEngine.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/Format/PEFile.hpp>
#include <torito/Memory/HeapManager.hpp>
#include <torito/System/WindowsSystemStruct.hpp>
#include <torito/System/Process/WindowsThread.hpp>
#include <torito/System/Process/UnpackDetector.hpp>
#include <torito/System/Process/ExceptionUnwinder.hpp>
#include <torito/System/Process/ModuleLoader.hpp>
#include <torito/System/Process/SpawnReporter.hpp>

/**
 * @class WindowsSystem
 * @brief Emulated Windows system.
 */
class WindowsSystem;

/**
 * @struct ProcessSnapshot
 * @brief Captured process state.
 */
struct ProcessSnapshot;

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

    /**
     * @class Engine
     * @brief Emulation engine interface.
     */
    class Engine;
}

/**
 * @class WindowsProcessException
 * @brief Exception thrown for errors encountered in the WindowsProcess class.
 */
class WindowsProcessException : public std::runtime_error {
public:

    /**
     * @brief Constructs an exception with an error message.
     * @param message Description of the error.
     */
    WindowsProcessException(const std::string& message) : std::runtime_error(message) {}
};

/**
 * @class WindowsProcess
 * @brief Represents an emulated Windows process (x86/x64) and its execution state.
 */
class TORITO_API WindowsProcess {
    friend class WindowsSystem;
    friend class WindowsThread;
    friend class UnicornEngine;
    friend class ExceptionDispatcher;
    friend class torito::Engine;
    friend class InstructionHooks;
    friend class InterruptHooks;
    friend class ModuleLoader;

public:

    /**
     * @struct LuaStateImpl
     * @brief Internal Lua state.
     */
    struct LuaStateImpl;

    /**
     * @brief Lists effective Lua registrations and their registering scripts.
     * @return Hook registrations and their script layers.
     */
    std::pair<std::map<std::string, std::string>, std::multimap<std::string, std::string>> GetLuaHookRegistrations() const;

    /**
     * @struct LuaChain
     * @brief Opaque layers resolved for one hook dispatch.
     */
    struct LuaChain;

    /**
     * @struct CryptKeyState
     * @brief CryptoAPIKeyState struct.
     */
    struct CryptKeyState {
        uint32_t algId = 0; ///< Cryptographic algorithm identifier.
        std::vector<uint8_t> keyBytes; ///< Key material.
    };

    /**
     * @struct DynamicFunctionTable
     * @brief An unwind function table registered for code without its own .pdata.
     */
    struct DynamicFunctionTable {
        uint32_t entryCount = 0;        ///< RUNTIME_FUNCTION entries currently valid in the table
        uint64_t functionTable = 0;     ///< Guest address of the caller-owned RUNTIME_FUNCTION array
        uint32_t maximumEntryCount = 0; ///< Entries the caller reserved room for; equal to entryCount for a non-growable table
        uint64_t rangeBase = 0;         ///< First address the table describes, and the base every entry's RVAs are relative to
        uint64_t rangeEnd = 0;          ///< One past the last address the table describes
    };

    /**
     * @struct ModuleRange
     * @brief A loaded module's name plus its [base, base+size) address range.
     */
    struct ModuleRange {
        std::string name; ///< Module name.
        uint64_t base; ///< Module base address.
        uint64_t size; ///< Range size in bytes.
    };

    /**
     * @struct SectionState
     * @brief A memory-mapped section object.
     */
    struct SectionState {
        uint64_t size = 0; ///< Section size in bytes.
        std::vector<uint8_t> lastViewBytes; ///< Snapshot taken at the last NtUnmapViewOfSection/UnmapViewOfFile, seeds the next view
    };

    /**
     * @struct SectionView
     * @brief A live mapped view.
     */
    struct SectionView {
        uint64_t sectionHandle; ///< Owning section handle.
        uint64_t size; ///< Range size in bytes.
        uint64_t offset = 0; ///< Byte offset into the section this view starts at (MapViewOfFile's dwFileOffsetHigh/Low)
    };

    /**
     * @struct HookCallFrame
     * @brief One frame of WindowsProcess::activeHookCalls — the (hookType, threadId) chain a currently-running hook procedure belongs to, plus its position in that chain, so a nested CallNextHookEx call knows which hook to invoke next without trusting the (real Windows also ignores it) HHOOK argument the guest passed to CallNextHookEx.
     */
    struct HookCallFrame {
        size_t chainIndex; ///< Position in the hook chain.
        int32_t hookType; ///< Hook type.
        uint32_t threadId; ///< Target thread ID.
    };

    std::string activeFunctionHookName;                                 ///< Current function hooked
    std::vector<HookCallFrame> activeHookCalls;                         ///< Stack of hook procedures currently executing, innermost (most recent CallNextHookEx target) last — see InvokeHookChain
    std::unique_ptr<CapstoneEngine> capstoneEngine;                     ///< Capstone engine
    CPUInfo cpuInfo;                                                    ///< CPUInfo struct
    std::unordered_map<uint64_t, CryptKeyState> cryptKeys;              ///< Fake HCRYPTKEY handle -> key state
    std::string currentLuaScript;                                       ///< User's optional Lua script
    uint32_t currentThreadId = 0;                                       ///< ID of the thread currently executing on the CPU
    int32_t cursorPosX = 0;                                             ///< Simulated cursor X, set by the guest via SetCursorPos and read back by GetCursorPos (this engine never moves it on its own)
    int32_t cursorPosY = 0;                                             ///< Simulated cursor Y, set by the guest via SetCursorPos and read back by GetCursorPos (this engine never moves it on its own)
    uint32_t desktopWindowHandle = 0;                                   ///< Lazily created Handle::Type::Window standing in for the desktop window, returned by every GetDesktopWindow call
    bool dllExportCalled = false;                                       ///< Set once the requested dllExportName call has been dispatched, so HandleTlsStateTransition schedules it exactly once after DllMain(DLL_PROCESS_ATTACH) returns, not on every subsequent pass
    std::string dllExportName;                                          ///< When the main module is a DLL (see PEInfo::isDll), the optional export name to call after DllMain(DLL_PROCESS_ATTACH) returns - empty means skip straight to DLL_PROCESS_DETACH
    std::map<uint64_t, DynamicFunctionTable> dynamicFunctionTables;     ///< Opaque table handle -> registered unwind table, populated by RtlAddFunctionTable/RtlAddGrowableFunctionTable and consulted by ExceptionDispatcher::LookupFunctionEntry. Not captured by EngineSnapshot (the same accepted gap nextEtwRegHandle already carries): a restore rewinds the JIT's own code and heap with everything else, but a table registered after the capture stays registered
    std::unordered_map<uint64_t, FindFileState> findHandles;            ///< Fake FindFirstFile search handle -> enumeration state
    uint32_t focusWindow = 0;                                           ///< HWND of the window with keyboard focus, set by SetFocus; read back by GetFocus
    uint32_t foregroundWindow = 0;                                      ///< HWND of the foreground window, set by SetForegroundWindow/CreateWindowExA/W; read back by GetForegroundWindow
    std::map<std::string, std::optional<uint32_t>> functionStackSizeScanned; ///< Disassembly-derived cleanup bytes per "dll!func" (see ResolveStackCleanup), nullopt cached when analysis failed so a failure is never re-walked
    uint64_t gateReturnAddress = 0;                                     ///< Address to return to after executing the pending Heaven Gate switch
    bool gateSwitchPending = false;                                     ///< Is therea a pending Heaven Gate switch to execute
    uc_mode gateTargetMode = UC_MODE_32;                                ///< Target mode for the pending Heaven Gate switch
    std::unique_ptr<HeapManager> heapManager32;                         ///< 32 bit HeapManager
    std::unique_ptr<HeapManager> heapManager64;                         ///< 64 bit HeapManager
    std::map<std::pair<uint32_t, int32_t>, std::vector<uint32_t>> hookChains; ///< (threadId, WH_* hookType) -> installed HHOOK values, newest-first; threadId 0 is the process-wide chain merged in by InvokeHookChain
    uint64_t lastError = ERROR_SUCCESS;                                 ///< Last error code
    static inline Verbosity logVerbosity = Verbosity::Debug;            ///< Process-wide console log verbosity (see SetLogVerbosity/GetLogVerbosity). Defaults to Debug so behavior is unchanged until a caller opts into a quieter level
    std::unique_ptr<LuaStateImpl> luaState;                             ///< LuaState ptr

    /**
     * @brief Implements proc:original() for the current Lua layer.
     * @return EAX/RAX as left by the inner layer.
     */
    int64_t CallOriginalHook();

    /**
     * @brief Resolves the Lua layers that apply to a hooked address.
     * @param address Guest address of the export.
     * @param name Normalized dll!export of the export.
     * @param chain Receives the layers and name; its C++ callback must already be set.
     * @return True when Lua takes part in this dispatch.
     */
    bool ResolveLuaChain(uint64_t address, const std::string& name, LuaChain& chain);

    /**
     * @brief Runs one layer of a chain, leaving its result in EAX/RAX.
     * @param chain The resolved chain.
     * @param index Layer index; one past the last Lua layer selects the C++ implementation.
     */
    void RunLuaLayer(LuaChain& chain, size_t index);
    // One-entry locality cache for ResolveModuleNameForRip - instruction traces have extreme
    // locality, so this turns almost every lookup into a range check instead of a map scan
    uint64_t moduleNameCacheBase = 0; ///< Cached module range start.
    uint64_t moduleNameCacheEnd = 0; ///< Cached module range end.
    std::string moduleNameCacheName; ///< Cached module name.
    std::map<std::string, uint64_t> namedSections;                       ///< Section name -> fake section handle, this process's slice of the Object Manager namespace CreateFileMappingA/W register into — a second Create* call with a name already in here returns the SAME handle (+ ERROR_ALREADY_EXISTS), and OpenFileMappingA/W resolves names through it
    uint64_t nextCryptHandle = 0x8000;                                  ///< Fake HCRYPTPROV/HCRYPTKEY handle counter (never collides with the real handle table)
    uint64_t nextDeviceContextHandle = 0xF000;                          ///< Fake HDC counter for GetWindowDC (never collides with the real handle table, nor with the crypt/find/section/event-log/ETW/function-table counters) — this engine renders nothing, so a distinct nonzero value per call is all a caller can observe
    uint64_t nextDynamicFunctionTableHandle = 0xE000;                   ///< Opaque PVOID handle counter for RtlAddFunctionTable/RtlAddGrowableFunctionTable registrations (never collides with the real handle table, nor with the crypt/find/section/event-log/ETW counters). The caller only ever passes it back into RtlGrowFunctionTable/RtlDeleteGrowableFunctionTable, so a distinct nonzero value per table is all that is observable
    uint64_t nextEventLogHandle = 0xC000;                               ///< Fake RegisterEventSourceW HANDLE counter (never collides with the real handle table, nor with the crypt/find/section counters) — ReportEventW/DeregisterEventSource don't validate it against any real state, same as the crypt/section counters
    uint64_t nextEtwRegHandle = 0xD000;                                 ///< Fake EtwEventRegister REGHANDLE counter (never collides with the real handle table, nor with the crypt/find/section/event-log counters). A REGHANDLE is an opaque ULONGLONG that only ever travels back into EtwEventWrite/EtwEventUnregister, so a distinct nonzero value per registration is all a caller can observe — what matters is that it is not 0, which real ETW never returns on success
    uint64_t nextFindHandle = 0xB000;                                 ///< Fake FindFirstFile search handle counter (never collides with the real handle table, nor with the crypt/section counters)
    uint8_t nextFlsSlot32 = 0;                                          ///< Next available x86 FLS index
    uint8_t nextFlsSlot64 = 0;                                          ///< Next available x64 FLS index
    uint64_t nextSectionHandle = 0xA000;                                ///< Fake section handle counter
    uint8_t nextTlsSlot32 = 0;                                          ///< Next available x86 TLS index (TlsAlloc), separate index space from the FLS counters above
    uint8_t nextTlsSlot64 = 0;                                          ///< Next available x64 TLS index (TlsAlloc), separate index space from the FLS counters above
    std::unordered_map<uint64_t, FindFileState> ntDirectoryEnum;        ///< NtQueryDirectoryFile enumeration state, keyed by the directory's FileHandle — a distinct map from findHandles so its handle keyspace (from CreateHandle) can never collide with a FindFirstFile search handle (from nextFindHandle)
    std::set<std::string> objectManagerDirectories;                     ///< Object Manager directory paths (e.g. "\\BaseNamedObjects") created by NtCreateDirectoryObject — child objects inside them are not modeled, so NtQueryDirectoryObject always reports an empty enumeration
    ProcessInfo processInfo;                                            ///< ProcessInfo struct
    uint32_t processPid = 0;                                            ///< Process ID
    std::unordered_map<uint64_t, SectionState> sections;                ///< Fake section handle -> state
    std::unordered_map<uint64_t, SectionView> sectionViews;             ///< Live mapped-view base address -> {owning section handle, this view's size}
    torito::SpawnReporter spawnReporter = nullptr;                      ///< Optional callback invoked with a populated SpawnRequest by CreateProcessA/W hooks, no-op when unset (see SetSpawnReporter)
    std::map<uint32_t, std::unique_ptr<WindowsThread>> threads;         ///< Map of TIDs to Thread Objects
    uint64_t totalCyclesExecuted = 0;                                   ///< Number of fake CPU cycles executed
    uint32_t tscRngState = 0x1337BEEF;                                  ///< Fast PRNG state for TSC jitter
    std::unique_ptr<UnpackDetector> unpackDetector;                     ///< Unpack detection and artifact dump engine
    std::unique_ptr<ExceptionUnwinder> exceptionUnwinder;               ///< Exception unwinding and context engine
    std::unique_ptr<ModuleLoader> moduleLoader;                         ///< PE and DLL module loader
    std::unique_ptr<UnicornEngine> unicornEngine;                       ///< Unicorn engine
    std::map<std::string, WindowClassState> windowClasses;              ///< Class name -> state, registered by RegisterClassExA/W
    WindowsSystem* windowsSystem = nullptr;                             ///< WindowsSystem instance

    /**
     * @brief Constructs the WindowsProcess object.
     * @param windowsSystem The WindowsSystem instance.
     * @param is64 Whether the process is x64.
     * @param processPid The process ID.
     * @param parentPid The parent process ID.
     * @param disassembly Whether to enable disassembly tracing.
     * @param luaScript The user's optional Lua script.
     * @param dllExport When the main module is a DLL, the optional export name to call after DllMain(DLL_PROCESS_ATTACH) returns - see PrepareTlsCallbacks/HandleTlsStateTransition for where this is dispatched.
     */
    WindowsProcess(WindowsSystem* windowsSystem, bool is64, uint32_t processPid, uint32_t parentPid, bool disassembly, std::string luaScript = "", std::string dllExport = "");

    /**
     * @brief Destroys the WindowsProcess object.
     */
    ~WindowsProcess();

    /**
     * @brief Adds an entry to the LDR module list.
     * @param name The name of the module.
     * @param base The base address of the module.
     * @param size The size of the module.
     * @param ldrHeadAddress The address of the LDR list head.
     * @param is64 Whether the module is 64-bit or not.
     */
    void AddLdrEntry(const std::string& name, uint64_t base, uint32_t size, uint64_t ldrHeadAddress, bool is64);

    /**
     * @brief Invokes the next pending function pointer in processInfo.initTermState's table.
     */
    void AdvanceInitTerm();

    /**
     * @brief Allocate memory on the heap.
     * @param heapHandle The address of the heap base.
     * @param size The size of the heap.
     * @return The address of the allocated memory.
     */
    uint64_t AllocateFromHeap(uint64_t heapHandle, uint64_t size);

    /**
     * @brief Physically writes every register in a CONTEXT64 (GPRs, RIP, EFlags, MxCsr, XMM0-15) back to the CPU, mirroring RtlRestoreContext.
     * @param context The CONTEXT64 to apply.
     */
    void ApplyCONTEXT(const CONTEXT64& context);

    /**
     * @brief Physically writes every register in a CONTEXT32 (GPRs, EIP, EFlags, MxCsr, XMM0-7) back to the CPU, the WOW64 counterpart to ApplyCONTEXT.
     * @param context The CONTEXT32 to apply.
     */
    void ApplyCONTEXT32(const CONTEXT32& context);

    /**
     * @brief Apply a relocation on the process.
     * @param peInfo The PEInfo struct of the PE to relocate.
     */
    void ApplyRelocation(PEInfo& peInfo);

    /**
     * @brief Restores this process's full state (registers, memory, heap metadata, ProcessInfo, and every thread) from a snapshot taken by CaptureSnapshot().
     * @param snapshot The snapshot to restore from.
     */
    void ApplySnapshot(const ProcessSnapshot& snapshot);

    /**
     * @brief Synchronously calls an x64 SEH/C++ EH funclet (filter, __finally, __except body, catch body).
     * @param funcletAddr The absolute address of the funclet to call.
     * @param rcx The value to pass in RCX (meaning depends on the funclet kind - see callers).
     * @param rdx The value to pass in RDX (0 if unused).
     * @param r8 The value to pass in R8 (0 if unused).
     * @return The funclet's return value (RAX).
     */
    uint64_t CallFunclet(uint64_t funcletAddr, uint64_t rcx, uint64_t rdx, uint64_t r8);

    /**
     * @brief Synchronously calls an x86 SEH/C++ EH funclet (unwind-map cleanup action, catch body, or a thiscall copy constructor).
     * @param funcletAddr The absolute address of the funclet to call.
     * @param ebpValue EBP to set for the call (the frame base dtor/catch bodies address locals through), 0 to leave EBP unchanged.
     * @param ecx The value to pass in ECX (thiscall this-pointer; 0 if unused).
     * @param stackArgs Arguments to push right-to-left before the call, cdecl-style (empty for a no-arg call).
     * @return The funclet's return value (EAX).
     */
    uint32_t CallFunclet32(uint64_t funcletAddr, uint32_t ebpValue, uint32_t ecx, const std::vector<uint32_t>& stackArgs);

    /**
     * @brief Runs a guest callback to completion in a nested engine invocation.
     * @param callback Guest address of the routine to call.
     * @param args Arguments, passed by register (RCX/RDX/R8/R9 on x64, stack on x86) then by stack once the register slots run out.
     * @param escaped Optional out-flag, set to true when the callback never returned through its own RET because a guest exception raised inside it was dispatched to a handler in a frame OUTSIDE the nested call (the stack pointer ended up above this call's own entry SP).
     * @return The callback's return value (AX for the calling convention in effect), or 0 if it escaped.
     */
    uint64_t CallGuestCallback(uint64_t callback, const std::vector<uint64_t>& args, bool* escaped = nullptr);

    /**
     * @brief Drains and runs every APC queued on a thread (WindowsThread::apcQueue), one at a time via CallGuestCallback, until the queue is empty or the thread stops running.
     * @param thread The thread whose queue should be delivered.
     */
    void DeliverPendingApcs(WindowsThread* thread);

    /**
     * @brief Installs a kernel hook callback into this process's fastLookup dispatch table, so that when guest code on this engine hits addr the global code hook fires and routes to cb.
     * @param addr The trampoline guest address to bind (one NOP byte from the trampoline page).
     * @param cb The C++ callback to dispatch when addr is hit.
     * @param dllName The DLL name for the DispatchEntry record.
     * @param funcName The function name for the DispatchEntry record.
     */
    void InstallKernelHookCallback(uint64_t addr, CodeHookCallback cb, std::string dllName, std::string funcName);

    /**
     * @brief Invokes the FIRST hook procedure in the merged Windows-hook chain for (hookType, threadId) — the thread-scoped chain (newest SetWindowsHookEx call first) followed by the process-wide chain (threadId 0, same newest-first order).
     * @param hookType WH_* hook id.
     * @param threadId Thread the event belongs to (its thread-scoped chain runs before the process-wide one).
     * @param args Arguments passed to the hook procedure (nCode, wParam, lParam).
     * @return The head hook procedure's return value, or 0 if the chain is empty.
     */
    uint64_t InvokeHookChain(int32_t hookType, uint32_t threadId, const std::vector<uint64_t>& args);

    /**
     * @brief Merges the thread-scoped and process-wide hook chains for one (hookType, threadId) into installation order (thread-scoped first, newest hook first in each), as real Win32 hook dispatch orders them.
     * @param hookType WH_* hook id.
     * @param threadId Thread whose chain runs first.
     * @return The merged chain of HHOOK handle values, empty if nothing is installed.
     */
    std::vector<uint32_t> BuildHookChain(int32_t hookType, uint32_t threadId);

    /**
     * @brief Captures this process's full state: registers + memory (via UnicornEngine::SaveState), both HeapManagers' metadata, both MemoryAllocators, a full ProcessInfo value copy, and every thread (registers + plain-data fields).
     * @return The captured snapshot.
     */
    ProcessSnapshot CaptureSnapshot();

    /**
     * @brief Checks if a Lua override exists and executes it.
     * @param hookName The name of the Lua hook.
     * @return true if the hook was overridden, false otherwise.
     */
    bool CheckLuaOverride(const std::string& hookName);

    /**
     * @brief Runs Lua layers for a direct syscall, if any cover the ntdll handler.
     * @param handler Guest address of the ntdll export.
     * @return True when Lua handled the syscall.
     */
    bool DispatchLuaSyscallHook(uint64_t handler);

    /**
     * @brief Creates a new thread in this process.
     * @param startAddress The entry point for the thread.
     * @param lpParameter User-defined parameter passed to the thread.
     * @return The new Thread ID.
     */
    uint32_t CreateThread(uint64_t startAddress, uint64_t lpParameter);

    /**
     * @brief Dispatches a special ToritoEvent callback if registered.
     * @param type The type of the event.
     * @param address Relevant address related to the event.
     * @param description Brief text describing the event.
     * @param logLevel The logging level for the event.
     */
    void DispatchEvent(int type, uint64_t address, const std::string& description, LogLevel logLevel = LogLevel::Info);

    /**
     * @brief Captures a memory region and delivers it via the dump callback, plus a CATEGORY_MEMORY telemetry event carrying the dump's correlation id ("dumpId" in detail JSON).
     * @param address Start address of the region to capture.
     * @param size Number of bytes to capture (clamped to a sane ceiling to avoid runaway dumps from huge allocations).
     * @param reason Short label for why the dump was taken.
     * @param oepAddress For an OEP-candidate dump only: the actual entry-point address execution jumped to.
     * @param stage For an OEP-candidate dump only: this process's 1-based unpack stage number (see nextUnpackStage) — how many OEP candidates, including this one, have fired so far in this run.
     */
    void DispatchMemoryDump(uint64_t address, uint64_t size, const std::string& reason, std::optional<uint64_t> oepAddress = std::nullopt, std::optional<uint32_t> stage = std::nullopt);

    /**
     * @brief Delivers a captured file's bytes via the file callback, plus a CATEGORY_FILE telemetry event carrying the artifact's correlation id ("fileId" in detail JSON).
     * @param virtualPath The guest-visible path the file was written under.
     * @param data The file's full contents at close time.
     */
    void DispatchFileArtifact(const std::string& virtualPath, const std::vector<uint8_t>& data);

    /**
     * @brief Records [address, address+size) as a candidate unpacked-code region.
     * @param address Start address of the region.
     * @param size Number of bytes in the region.
     */
    void MarkDirtyWrite(uint64_t address, uint64_t size);

    /**
     * @brief Check the address to write then to execute.
     * @param address The address about to execute.
     */
    void CheckWriteThenExecute(uint64_t address);

    /**
     * @brief Checks whether an address is the first execution to enter a PE section that had no raw data on disk.
     * @param address The address about to execute.
     */
    void CheckSectionHopUnpack(uint64_t address);

    /**
     * @brief Sets pausing at the first write-then-execute hit.
     * @param enabled True to pause on the next write-then-execute hit.
     */
    void SetPauseOnUnpack(bool enabled);

    /**
     * @brief Assigns the next unpack stage number, dumps the candidate region tagged with it, and, depending on stopOnUnpack/pauseOnUnpack, ends or pauses the run.
     * @param address Start address of the candidate region.
     * @param size Size of the candidate region.
     * @param reason Distinct label identifying which detection channel fired.
     * @param oepAddress The real address execution jumped to.
     */
    void HandleOepCandidate(uint64_t address, uint64_t size, const std::string& reason, uint64_t oepAddress);

    /**
     * @brief Sets ending the whole run at the first write-then-execute hit.
     * @param enabled True to stop the run on the next OEP candidate.
     */
    void SetStopOnUnpack(bool enabled);

    /**
     * @brief Dispatches a structured EVENT_TELEMETRY callback if registered.
     * @param category Behavioral category of the telemetry (file/process/memory/etc.).
     * @param description Brief human-readable text, kept for back-compat with the trace view.
     * @param detailJson Structured JSON payload with the full event detail (api, args, ret, ts, ...).
     * @param address Relevant address related to the event.
     * @param callerRip The RIP to attribute this event to.
     */
    void DispatchTelemetry(int category, const std::string& description, const std::string& detailJson, uint64_t address = 0, uint64_t callerRip = 0);

    /**
     * @brief Dispatches a structured EVENT_TELEMETRY callback with a JSON object.
     * @param category Behavioral category of the telemetry (file/process/memory/etc.).
     * @param description Brief human-readable text, kept for back-compat with the trace view.
     * @param detailJson Structured JSON object payload.
     * @param address Relevant address related to the event.
     * @param callerRip The RIP to attribute this event to.
     */
    void DispatchTelemetry(int category, const std::string& description, const nlohmann::json& detailJson, uint64_t address = 0, uint64_t callerRip = 0);

    /**
     * @brief Enables tracing for the current process.
     */
    void EnableDisassembly();

    /**
     * @brief Tests whether one wait target of this process is currently satisfied for a given waiter, and optionally consumes it (an auto-reset event's signal, a mutex's ownership, a semaphore's count) exactly as acquiring it in a real wait would.
     * @param targetId The pid, tid or handle value to test.
     * @param waiterTid The thread that would be acquiring the target (mutex ownership/recursion).
     * @param consume True to actually acquire the target when it is satisfied, false to only test.
     * @return True if the target is currently satisfied for that waiter.
     */
    bool EvaluateWaitTarget(uint32_t targetId, uint32_t waiterTid, bool consume);

    /**
     * @brief Extracts the return address from the stack based on the current process mode.
     * @return The extracted return address.
     */
    [[nodiscard]] uint64_t ExtractReturnAddress() const;

    /**
     * @brief Free memory on the heap.
     * @param heapHandle The address of the heap base.
     * @param heapAddress The address of the heap.
     * @return True if the addess was successfully freed, false otherwise.
     */
    bool FreeFromHeap(uint64_t heapHandle, uint64_t heapAddress);

    /**
     * @brief Gets the current thread's CONTEXT structure.
     * @return The current thread's CONTEXT structure.
     */
    [[nodiscard]] CONTEXT64 GetCONTEXT() const;

    /**
     * @brief Gets the current thread's CONTEXT32 structure (x86 mode).
     * @return The current thread's CONTEXT32 structure.
     */
    [[nodiscard]] CONTEXT32 GetCONTEXT32() const;

    /**
     * @brief Gets a register value from the CONTEXT64 struct based on the index.
     * @param ctx The CONTEXT64 struct to read from.
     * @param index The register index defined in PE specs.
     * @return The value of the register, or 0 if index is out of range.
     */
    uint64_t GetContextRegister(const CONTEXT64& ctx, uint8_t index);

    /**
     * @brief Gets the current thread ID.
     * @return The current thread ID.
     */
    [[nodiscard]] uint32_t GetCurrentThreadId() const;

    /**
     * @brief Gets the UnicornEngine instance.
     * @return The UnicornEngine instance.
     */
    [[nodiscard]] UnicornEngine* GetEngine() const;

    /**
     * @brief Gets the register ID of the establisher frame from the UNWIND_INFO FrameRegister field.
     * @param unwindInfo The UNWIND_INFO structure.
     * @param pUnwindInfo The address of the UNWIND_INFO structure in memory.
     * @param context The CONTEXT structure to read the register value from.
     * @return The establisher frame value.
     */
    uint64_t GetEstablisherFrame(const UNWIND_INFO& unwindInfo, uint64_t pUnwindInfo, const CONTEXT64& context);

    /**
     * @brief Retrieves the address of a function exported by a loaded DLL.
     * @param dllName The name of the DLL without extension.
     * @param funcName The name of the exported function.
     * @return The address of the function, or 0 if not found.
     */
    uint64_t GetFunctionAddress(std::string dllName, std::string funcName);

    /**
     * @brief Retrieves the value of a function argument based on its index.
     * @param index The index of the argument (first is 0).
     * @return The value of the argument.
     */
    uint64_t GetFunctionArgument(uint32_t index);

    /**
     * @brief Writes a value to a function argument based on its index.
     * @param index The index of the argument (first is 0).
     * @param value The value to write.
     */
    void SetFunctionArgument(uint32_t index, uint64_t value);

    /**
     * @brief Sets the console log verbosity applied by every WindowsProcess instance (process- wide, not per-instance — matches LogProcess's console output being a shared sink).
     * @param verbosity The verbosity level to apply.
     */
    static void SetLogVerbosity(Verbosity verbosity);

    /**
     * @brief Registers the callback CreateProcessA/W hooks invoke with a populated SpawnRequest.
     * @param reporter The callback to invoke, or nullptr to disable reporting (the default).
     */
    void SetSpawnReporter(torito::SpawnReporter reporter);

    /**
     * @brief Reports a populated spawn request to the registered SpawnReporter, if any is set.
     * @param request The spawn request to report.
     */
    void ReportSpawn(const torito::SpawnRequest& request);

    /**
     * @brief Translates a RegId to the corresponding mode Unicorn register.
     * @param reg The generic RegId to parse.
     * @return The corresponding specific mode Unicorn register.
     */
    [[nodiscard]] uint32_t GetModeRegister(RegId reg) const;

    /**
     * @brief Lists every loaded module's address range.
     * @return Every loaded module's name and address range.
     */
    [[nodiscard]] std::vector<ModuleRange> GetLoadedModuleRanges() const;

    /**
     * @brief Returns the current console log verbosity (see LogProcess and Verbosity).
     * @return The current verbosity level.
     */
    static Verbosity GetLogVerbosity();

    /**
     * @brief Lists every region this process's address space currently has mapped, with base/size/permissions.
     * @return Every currently mapped memory region.
     */
    [[nodiscard]] std::vector<UnicornEngine::MappedRegionInfo> GetMemoryMap() const;

    /**
     * @brief Retrieves the LDR address from the PEB.
     * @param is64 True to read from PEB64, false for PEB32.
     * @return The LDR address.
     */
    [[nodiscard]] uint64_t GetPebLdrAddress(bool is64) const;

    /**
     * @brief Gets the main EXE's display name (basename of argv[0]), or "<unknown>" if not yet available.
     * @return The main program's display name.
     */
    [[nodiscard]] std::string GetProgramName() const;

    /**
     * @brief Retrieves a thread by its TID.
     * @param tid The thread ID.
     * @return The WindowsThread object, or nullptr if not found.
     */
    WindowsThread* GetThread(uint32_t tid);

    /**
     * @brief Handles a pending CPU mode switch if there is one.
     * @return True if a mode switch was pending and has been handled, false otherwise.
     */
    bool HandlePendingGateSwitch();

    /**
     * @brief Handles a TLS state transition during thread execution.
     * @param thread The thread executing the TLS callbacks.
     * @param targetTlsState The target TLS state to transition to.
     * @param attachStateFlag Reference to the thread's attach state flag.
     * @param lastFinishedFlag Reference to the last execution finished flag.
     * @param nextTlsState The next TLS state after the transition.
     * @param ip Reference to the instruction pointer.
     * @param endAddress Reference to the end address of execution.
     * @param onComplete Optional callback to execute after the transition is complete.
     * @return True if the transition was handled, false otherwise.
     */
    bool HandleTlsStateTransition(WindowsThread* thread, uint8_t targetTlsState, bool& attachStateFlag, bool& lastFinishedFlag, uint8_t nextTlsState, uint64_t& ip, uint64_t& endAddress, std::function<void()> onComplete = nullptr);

    /**
     * @brief Initializes the LDR module list.
     */
    void InitializeLdr();

    /**
     * @brief Maps the magic trap page (TLS return gadget, CFG return gadget) into the process, if not already done.
     */
    void InitializeMagicTraps();

    /**
     * @brief Checks if the current process CPU state is running in x64 mode.
     * @return True if the current process CPU state is running in x64 mode, false otherwise.
     */
    [[nodiscard]] bool Is64Mode() const;

    /**
     * @brief Loads a PE binary into the Unicorn memory.
     * @param peInfo The PEInfo structure.
     */
    void LoadBinary(const PEInfo& peInfo);

    /**
     * @brief Loads a PE binary into the Unicorn memory.
     * @param filePath The path to the PE binary on disk.
     * @return The PEInfo structure.
     */
    const PEInfo LoadBinary(const std::string& filePath);

    /**
     * @brief Loads a DLL into the process, resolving api-ms-win- redirects to kernelbase.dll.
     * @param filePath The path to the DLL binary on disk.
     * @param is64 True if the DLL is 64 bit, false if it's 32 bit.
     */
    void LoadDll(const std::string& filePath, bool is64);

    /**
     * @brief Logs a message related to the process.
     * @param level The log level.
     * @param message The message to log.
     * @param category Behavioral category for this event (ToritoEventCategory ordinal; default 0 = CATEGORY_NONE).
     */
    void LogProcess(LogLevel level, const std::string& message, int category = 0);

    /**
     * @brief Normalize an import name into this codebase's canonical "dll!function" hook-name shape.
     * @param dllName The dll name.
     * @param funcName The function name.
     * @return The normalized name.
     */
    static std::string NormalizeApiName(std::string dllName, const std::string& funcName);

    /**
     * @brief Patches the Import Address Table (IAT) for a loaded module.
     * @param targetPeInfo The PEInfo of the target module.
     */
    void PatchModuleImports(const PEInfo& targetPeInfo);

    /**
     * @brief Starts (or continues) an x64 RtlUnwindEx pass.
     * @param targetFrame The establisher frame to unwind to.
     * @param targetIp The address execution resumes at once the target frame is reached.
     * @param exceptionRecordPtr Guest pointer to the EXCEPTION_RECORD being unwound (0 if none).
     * @param returnValue Value to place in RAX once the target frame is reached (0 if unused).
     * @param contextRecordPtr Guest pointer to the CONTEXT to unwind and resume from.
     */
    void PerformUnwind(uint64_t targetFrame, uint64_t targetIp, uint64_t exceptionRecordPtr, uint64_t returnValue, uint64_t contextRecordPtr);

    /**
     * @brief Prepares the execution of the TLS callback.
     * @param thread The thread for which the TLS callback is being prepared.
     * @param reason The reason code for the TLS callback execution.
     * @return The address of the callback to be executed callback, 0 if none is found.
     */
    uint64_t PrepareTlsCallbacks(WindowsThread* thread, uint8_t reason);

    /**
     * @brief Reads a null-terminated string from memory.
     * @param address The starting address of the string.
     * @param maxLen The maximum length to read.
     * @return The read string.
     */
    std::string ReadNullTerminatedString(uint64_t address, size_t maxLen = 1024);

    /**
     * @brief Reads a null-terminated wide string from memory.
     * @param address The starting address of the wide string.
     * @param maxLen The maximum length to read.
     * @return The read wide string.
     */
    WString ReadNullTerminatedWString(uint64_t address, size_t maxLen = 1024);

    /**
     * @brief Registers a function hook.
     * @param name The name of the function to hook.
     * @param cb The callback function to execute when the hook is triggered.
     */
    void RegisterCodeHook(const std::string& name, CodeHookCallback cb);

    /**
     * @brief Assigns each loaded module carrying __declspec(thread) storage a TLS array slot.
     */
    void RegisterTlsModules();

    /**
     * @brief Requests a Heaven's Gate CPU mode switch.
     * @param targetMode The target CPU mode to switch to.
     * @param returnAddress The address to return to in the new mode after the switch.
     */
    void RequestGateSwitch(uc_mode targetMode, uint64_t returnAddress);

    /**
     * @brief Resolves a normalized API set stub name to its target module.
     * @param apiSetName The apiset stub name.
     * @return The real target module name (no ".dll" suffix).
     */
    std::string ResolveApiSetTarget(const std::string& apiSetName);

    /**
     * @brief Parses the namespace stored in the .apiset section of apisetschema.dll.
     * @param data The raw section bytes.
     * @return Default target module per API set name, both without ".dll".
     */
    static std::unordered_map<std::string, std::string> ParseApiSetNamespace(const std::vector<uint8_t>& data);

    bool apiSetSchemaLoaded = false;                           ///< Set once the schema file has been looked for
    std::unordered_map<std::string, std::string> apiSetSchema; ///< API set targets read from the VFS schema

    /**
     * @brief Resolves an absolute address to the exported function it points at.
     * @param address The absolute address to resolve.
     * @return {dllName, functionName} if address is a known named export's address, else nullopt.
     */
    [[nodiscard]] std::optional<std::pair<std::string, std::string>> ResolveExportAddress(uint64_t address) const;

    /**
     * @brief Resolves the loaded module (main EXE or DLL) owning a given RIP, for x64 SEH exception-table lookups.
     * @param rip The instruction pointer to resolve.
     * @param imageBase Receives the owning module's image base.
     * @param exceptionTableRva Receives the owning module's exception directory RVA.
     * @param exceptionTableSize Receives the owning module's exception directory size.
     * @return True if the RIP falls within a known loaded module, false otherwise.
     */
    [[nodiscard]] bool ResolveModuleForRip(uint64_t rip, uint64_t& imageBase, uint64_t& exceptionTableRva, uint64_t& exceptionTableSize) const;

    /**
     * @brief Resolves a RIP to the display name of the module owning it.
     * @param rip The instruction pointer to resolve.
     * @return The owning module's display name.
     */
    std::string ResolveModuleNameForRip(uint64_t rip);

    /**
     * @brief Resolves an x86 __stdcall callee's argument-cleanup byte count.
     * @param hookName The normalized "dll!function" name of the hooked function.
     * @param entryAddress The real entry address the hook fired at.
     * @return The derived cleanup byte count, or std::nullopt when the code could not be resolved unambiguously.
     */
    std::optional<uint32_t> ResolveStackCleanup(const std::string& hookName, uint64_t entryAddress);

    /**
     * @brief Code hook target for MagicTrap::CxxCatchTrampoline.
     */
    void ResumeCxxCatch();

    /**
     * @brief Builds a CONTEXT64 representing the caller's view at the current API hook site.
     * @return The synthesized CONTEXT64.
     */
    [[nodiscard]] CONTEXT64 SynthesizeCallerContext() const;

    /**
     * @brief Runs a specific thread in the emulated process.
     * @param tid The Thread ID to run.
     */
    void RunThread(uint32_t tid);

    /**
     * @brief Pauses execution on an unhandled exception, with the registers as they were at the fault.
     * @param address Faulting address.
     * @param code Exception code.
     */
    void PauseOnCrash(uint64_t address, uint32_t code);

    /**
     * @brief Simple Round-Robin Scheduler for threads within this process.
     * @param timeoutSeconds The timeout for scheduling in seconds (0 for infinite).
     * @return True if any thread ran, False if all are waiting/stopped.
     */
    bool Schedule(uint32_t timeoutSeconds = 0);

    /**
     * @brief Sets a register in the CONTEXT64 struct based on the index.
     * @param ctx The CONTEXT64 struct to modify.
     * @param index The register index defined in PE specs.
     * @param value The value to set in the register.
     */
    void SetContextRegister(CONTEXT64& ctx, uint8_t index, uint64_t value);

    /**
     * @brief Sets up the Windows Context (GDT/LDR/PEB) for the process.
     * @param ctxInfo The ContextInfo struct.
     */
    void SetupContext(ContextInfo& ctxInfo);

    /**
     * @brief Reports whether the emulated CPU has a PF_* processor feature.
     * @param processorFeature The PF_* identifier.
     * @return True if present.
     */
    [[nodiscard]] bool IsCpuFeaturePresent(uint32_t processorFeature) const;

    /**
     * @brief Sets up the fake CPU for the environment.
     * @param cpuInfo The CPUInfo struct.
     */
    void SetupCPU(const CPUInfo& cpuInfo);

    /**
     * @brief Sets up the dependency dlls for the emulated process.
     * @param is64 True for 64 bit dlls, false otherwise.
     */
    void SetupDependencyDlls(bool is64);

    /**
     * @brief Sets up the dispatcher for the emulated process.
     */
    void SetupDispatcher();

    /**
     * @brief Sets up the process environment (Global, LDR, Main Thread).
     * @param processConfiguration The process configuration to use.
     */
    void SetupEnvironment(const ProcessConfig& processConfiguration);

    /**
     * @brief Setup the process heap.
     * @param heapInfo The HeapInfo struct.
     */
    void SetupHeap(HeapInfo& heapInfo);

    /**
     * @brief Sets up the KUSER_SHARED_DATA structure.
     * @param kuserSharedData The KUSER_SHARED_DATA struct.
     */
    void SetupKUserSharedData(const KUSER_SHARED_DATA& kuserSharedData);

    /**
     * @brief Sets up a stack for a specific thread.
     * @param stackInfo The StackInfo struct to populate and allocate.
     */
    void SetupStack(StackInfo& stackInfo);

    /**
     * @brief Steps one instruction from the current position (only valid after a breakpoint).
     * @return The address of the next instruction after stepping.
     */
    uint64_t Step();

    /**
     * @brief Resumes execution and stops at the next hooked API call.
     */
    void StepToNextApiCall();

    /**
     * @brief Copies an arithmetic value into a byte vector.
     * @tparam T The type of the value.
     * @param value The value to convert.
     * @return The bytes of the value.
     */
    template <typename T>
    static std::vector<uint8_t> ToBytes(T value);

    /**
     * @brief Translates a Unicorn error code to Windows error code.
     * @param err The Unicorn error code.
     * @return The corresponding Windows error code.
     */
    uint32_t TranslateErrorCode(uc_err err);

    /**
     * @brief Translates Unicorn memory protection flags to Windows memory protection flags.
     * @param protection The Unicorn memory protection flags.
     * @return The corresponding Windows memory protection flags.
     */
    static uint32_t TranslateUnicornMemoryProtect(uint32_t protection);

    /**
     * @brief Translates Windows memory protection flags to Unicorn memory protection flags.
     * @param protection The Windows memory protection flags.
     * @return The corresponding Unicorn memory protection flags.
     */
    static uint32_t TranslateWindowsMemoryProtect(uint32_t protection);

    /**
     * @brief Atomically acquires the targets of a WaitForMultipleObjects/Ex wait, or acquires nothing at all.
     * @param targetIds The pids/tids/handle values being waited on, in lpHandles order.
     * @param waiterTid The waiting thread.
     * @param waitAll True for bWaitAll semantics, false for wait-for-any.
     * @param outIndex Receives the index of the target that satisfied a wait-for-any (0 for a wait-for-all, where no index is reported to the caller either).
     * @return True if the wait was satisfied and the targets were acquired.
     */
    bool TryAcquireWaitTargets(const std::vector<uint32_t>& targetIds, uint32_t waiterTid, bool waitAll, uint32_t& outIndex);

    /**
     * @brief Converts a process's totalCyclesExecuted into elapsed virtual milliseconds — the same virtual clock GetTickCount/"CPU Virtual Uptime" already expose to the guest.
     * @param proc The process whose virtual clock to read.
     * @return Elapsed virtual milliseconds since the process started.
     */
    static uint64_t VirtualElapsedMs(const WindowsProcess& proc);

    /**
     * @brief Real (host) wall-clock milliseconds since epoch, monotonic.
     * @return Current monotonic wall-clock time in milliseconds.
     */
    static uint64_t NowMs();

    /**
     * @brief Translates PE section characteristics to Unicorn memory protection flags.
     * @param characteristics The PE section characteristics.
     * @return The corresponding Unicorn memory protection flags.
     */
    static uint32_t TranslateWindowsPEProtect(uint32_t characteristics);

    /**
     * @brief Unloads a dll from the Unicorn memory.
     * @param dllName The name of the dll to unload.
     * @param is64 Whether the dll is 64-bit or not.
     */
    void UnloadDll(const std::string& dllName, bool is64);

    /**
     * @brief Updates the GDT for the process.
     * @param tebAddress The TEB address.
     */
	void UpdateGDT(uint64_t tebAddress);

    /**
     * @brief Updates the module count in the PEB LDR data.
     * @param moduleBase The base address of the module.
     * @param increment True to increment, false to decrement.
     * @return The new module count.
     */
    [[nodiscard]] int64_t UpdateModuleCount(uint64_t moduleBase, bool increment) const;
};

#include <torito/System/Process/WindowsProcess.ipp>

#endif
