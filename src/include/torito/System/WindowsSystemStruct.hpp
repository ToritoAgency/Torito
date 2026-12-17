#ifndef WINDOWSSYSTEMSTRUCTS_HPP
#define WINDOWSSYSTEMSTRUCTS_HPP

#include <torito/Core/Common.hpp>
#include <torito/EnvironmentTypes.hpp>
#include <torito/Core/Utils.hpp>
#include <torito/Format/PEStructs.hpp>
#include <torito/Memory/MemoryAllocator.hpp>
#include <torito/System/Vfs/VirtualFileSystem.hpp>
#include <torito/System/Vfs/VirtualRegistry.hpp>
#include <torito/System/WindowsStructs.hpp>

/**
 * @class WindowsProcess
 * @brief Represents a Windows process.
 */
class WindowsProcess;

/**
 * @brief Callback invoked for a code hook.
 */
using CodeHookCallback = std::function<void(WindowsProcess&)>;

/**
 * @brief Callback invoked for an instruction hook.
 */
using InsnHookCallback = std::function<void(WindowsProcess&)>;

/**
 * @brief Callback invoked for an interrupt hook.
 */
using IntrHookCallback = std::function<void(WindowsProcess&, uint32_t)>;

/**
 * @struct VFSFile
 * @brief The VFSFile structure represents a file opened by the guest in the virtual file system.
 */
struct VFSFile {
	uint64_t currentPosition = 0;			///< Guest-visible read/write offset, mirrored from the backing MemoryFile::position after every operation so snapshots and telemetry can read it without resolving the store
    std::string realPath;					///< Real path on the host file system — the key into VirtualFileSystem's in-memory file store
	std::string virtualPath;				///< Virtual path in the VFS
	bool wasWritten = false;				///< Set once a WriteFile succeeds against this handle — CloseHandle captures the file as an artifact only when this is true
};

/**
 * @struct ContextInfo
 * @brief The ContextInfo structure contains the context data.
 */
struct ContextInfo {
    uint64_t gdtAddress = 0x000000007EFF0000;		            ///< GDT address
    uint64_t kuserSharedDataAddress = 0x000000007FFE0000;	    ///< KUSER_SHARED_DATA address
    uint32_t ldr32_PoolOffset = 0x100;                          ///< x86 LDR pool offset
    uint32_t ldr32_StringOffset = 0x2000;                       ///< x86 LDR string offset
    uint32_t ldr64_PoolOffset = 0x100;                          ///< x64 LDR pool offset
    uint32_t ldr64_StringOffset = 0x2000;                       ///< x64 LDR string offset
    uint32_t ldrAddress32 = 0x000000007EFE0000;                 ///< x86 LDR address
    uint64_t ldrAddress64 = 0x0000006000002000;                 ///< x64 LDR address
    uint32_t pebAddress32 = 0x000000007EFDE000;		            ///< x86 PEB address
    uint64_t pebAddress64 = 0x0000006000001000;		            ///< x64 PEB address
    uint32_t processParametersAddress32 = 0x000000007EFDC000;   ///< x86 ProcessParameters address
    uint64_t processParametersAddress64 = 0x0000006000020000;   ///< x64 ProcessParameters address
    uint32_t tebAddress32 = 0x000000007EFDD000;		            ///< x86 TEB address
    uint64_t tebAddress64 = 0x0000006000000000;		            ///< x64 TEB address
	uint32_t wow64SyscallAddress = 0x0000000070FFF000;		    ///< x86 WoW64 syscall handler address
};

/**
 * @struct HeapInfo
 * @brief The HeapInfo structure contains the process heap data.
 */
struct HeapInfo {
    uint32_t address32 = 0;								        ///< Process heap address for x86
    uint64_t address64 = 0;								        ///< Process heap address for x64
};

/**
 * @struct StackInfo
 * @brief The StackInfo structure contains the stack data.
 */
struct StackInfo {
    uint64_t base = 0;							                ///< Stack base address
    uint64_t size = 0;							                ///< Stack size
};

/**
 * @struct ProcessConfig
 * @brief The ProcessConfig structure contains the layout parameters for a Process.
 */
struct TORITO_API ProcessConfig {

    /**
     * @brief Initializes the process layout with ASLR enabled.
     */
    ProcessConfig() {
        ApplyASLR(true);
    }

    ContextInfo context;                                        ///< Context configuration
    bool aslrEnabled = true;                                    ///< Is ASLR enabled
    std::string dllExport;                                      ///< When the submitted binary's main module is a DLL, the optional export name to call after DllMain(DLL_PROCESS_ATTACH) returns - see WindowsProcess's own dllExportName
    uint32_t dllNextAddr32 = 0;                                 ///< Next descending DLL address cursor for x86
    uint64_t dllNextAddr64 = 0;                                 ///< Next descending DLL address cursor for x64
    HeapInfo heap;                                              ///< Heap configuration
    std::string luaScript;                                      ///< Lua script
    bool networkFakeResponsesEnabled = true;                    ///< Whether recv()/recvfrom() synthesize a plausible plaintext reply (e.g. a fake HTTP 200) instead of always reporting a peer close; set false to restore the fully isolated, no-response behavior
    StackInfo stack32{};                                        ///< x86 StackInfo
    StackInfo stack64{};                                        ///< x64 StackInfo
    uint64_t stderrHandle = 0x10080;                            ///< Standard error handle
    uint64_t stdinHandle = 0x10000;                             ///< Standard input handle
    uint64_t stdoutHandle = 0x10040;                            ///< Standard output handle

    /**
     * @brief Recomputes process layout addresses using the ASLR setting.
     * @param enableASLR True to randomize addresses, false to use deterministic bases.
     */
    void ApplyASLR(bool enableASLR) {
        aslrEnabled = enableASLR;

        stack32.base = enableASLR ? Utils::GetRandomizedAddress(Stack32) : Utils::GetDefaultAddress(Stack32);
        stack32.size = 0x01000000;

        stack64.base = enableASLR ? Utils::GetRandomizedAddress(Stack64) : Utils::GetDefaultAddress(Stack64);
        stack64.size = 0x10000000;

        heap.address32 = static_cast<uint32_t>(enableASLR ? Utils::GetRandomizedAddress(Heap32) : Utils::GetDefaultAddress(Heap32));
        heap.address64 = enableASLR ? Utils::GetRandomizedAddress(Heap64) : Utils::GetDefaultAddress(Heap64);

        dllNextAddr32 = static_cast<uint32_t>(enableASLR ? Utils::GetRandomizedAddress(Dll32) : Utils::GetDefaultAddress(Dll32));
        dllNextAddr64 = enableASLR ? Utils::GetRandomizedAddress(Dll64) : Utils::GetDefaultAddress(Dll64);
    }
};

#ifdef CR0
#undef CR0
#endif
#ifdef CR2
#undef CR2
#endif
#ifdef CR3
#undef CR3
#endif
#ifdef CR4
#undef CR4
#endif
#ifdef CR8
#undef CR8
#endif

/**
 * @enum RegId
 * @brief Register identifiers for the interface.
 */
enum RegId {
    AX, BX, CX, DX, DI, SI,
    BP, SP, IP,
    CS, DS, ES, FS, GS, SS,
    FS_BASE, GS_BASE, FLAGS,
    R8, R9, R10, R11, R12, R13, R14, R15,
    CR0, CR2, CR3, CR4, CR8,
    DR0, DR1, DR2, DR3, DR4, DR5, DR6, DR7
};

/**
 * @struct SystemInfo
 * @brief The SystemInfo structure contains the WindowsSystem information.
 */
struct SystemInfo {

    /**
     * @brief Constructs the SystemInfo object with explicit VFS root configuration.
     * @param vfsLetter The drive letter the virtual file system is rooted at.
     * @param disks The system's disks and their information.
     * @param vfsRoot Explicit host directory for the VFS root (or empty if useTemporaryVfsRoot is true).
     * @param useTemporaryVfsRoot Create an engine-owned temporary VFS root when vfsRoot is empty.
     * @param createVfsRootIfMissing Create vfsRoot if it does not yet exist.
     */
    SystemInfo(char vfsLetter,
               std::vector<DiskInfo> disks,
               const std::filesystem::path& vfsRoot = {},
               bool useTemporaryVfsRoot = false,
               bool createVfsRootIfMissing = false)
        : disks(std::move(disks)),
          vfs(vfsLetter, vfsRoot, useTemporaryVfsRoot, createVfsRootIfMissing) {
        cpuInfo = CPUInfo::Intel_Core_i7_7700K();
        kuserSharedData = KUSER_SHARED_DATA::Windows10_22H2();
    }

    /**
     * @brief Disallows copying system information.
     * @param (unnamed) Source system information.
     */
    SystemInfo(const SystemInfo&) = delete;

    /**
     * @brief Disallows copy assignment of system information.
     * @param (unnamed) Source system information.
     * @return This system information.
     */
    SystemInfo& operator=(const SystemInfo&) = delete;

    /**
     * @brief Moves system information.
     * @param (unnamed) Source system information.
     */
    SystemInfo(SystemInfo&&) noexcept = default;

    /**
     * @brief Moves system information into this object.
     * @param (unnamed) Source system information.
     * @return This system information.
     */
    SystemInfo& operator=(SystemInfo&&) noexcept = default;

    std::filesystem::path hooksDirectory; ///< Directory containing hooks
    std::vector<std::pair<std::string, std::string>> builtinLuaHooks; ///< Built-in Lua hook names and sources
    CPUInfo cpuInfo;														///< CPUInfo struct
    std::vector<DiskInfo> disks{};											///< List of the system's disks and their information
    KUSER_SHARED_DATA kuserSharedData;										///< KUSER_SHARED_DATA struct
    ProcessConfig processConfig;											///< ProcessConfig struct
    uint64_t totalPhysicalMemoryBytes = 16ull * 1024 * 1024 * 1024;			///< Physical RAM the emulated machine reports through GlobalMemoryStatusEx.
    std::filesystem::path kernelOffsetsJsonPath;							///< Optional explicit path to kernel_offsets.json
    std::string computerName = "TORITO-HOST";								///< Simulated Windows computer/host name
    std::string userName = "User";											///< Simulated Windows user name
    std::vector<std::pair<std::string, std::string>> environmentVariables;	///< Configured guest environment variable additions/overrides
    uint64_t maxInstructions = 0;											///< Maximum guest instructions executed across the system (0 = unlimited)
    uint64_t maxGuestMemoryBytes = 0;										///< Maximum host-backed guest memory bytes mapped across processes (0 = unlimited)
    uint64_t maxEvents = 0;													///< Maximum events delivered to EventCallback before dropping excess events (0 = unlimited)
    bool allowUnsafeLuaLibs = false;										///< Explicit opt-in to open host-access Lua libraries (os, io, package, debug, ffi)
    VirtualFileSystem vfs;						                            ///< VirtualFileSystem class
    VirtualRegistry registry;												///< VirtualRegistry class (in-memory hive, seeded with defaults)
};

/**
 * @struct HookInfo
 * @brief The HookInfo structure contains the hook data.
 */
struct HookInfo {

    /**
     * @struct DllInfo
     * @brief The DllInfo structure contains the dll hook data.
     */
    struct DllInfo {

        /**
         * @struct FunctionInfo
         * @brief The FunctionInfo structure contains the function hook data.
         */
        struct FunctionInfo {
            uint64_t addr{};                                    ///< Function address
            std::string forwarder{};						    ///< Forwarder function name
        };

        std::string filePath;                                   ///< Fully qualified path of the loaded module
        std::map<std::string, FunctionInfo> funcPhysAddr;       ///< Map of function names to their physical addresses
    };

    /**
     * @struct DispatchEntry
     * @brief The DispatchEntry structure contains the dll name, function name and function Hook.
     */
    struct DispatchEntry {
		CodeHookCallback callback = nullptr;                    ///< Function hook callback
		std::string dllName;                                    ///< Dll name
		std::string funcName;                                   ///< Function name
    };

    std::map<std::string, uint64_t> dllAddr;                    ///< Map of dll names to their addresses
	std::map<std::string, PEInfo> dllInfos;                     ///< Map of dll names to their PEInfo
	std::map<uint64_t, DispatchEntry> fastLookup;               ///< Map of function addresses to their DispatchEntry for O(1) hook dispatching
    std::map<std::string, DllInfo> hooks;                       ///< Map of dll names to their DllInfo
    std::vector<std::string> loadOrder;                         ///< Dll names in the order LoadDll() finished loading them (dependency-first)
};

/**
 * @enum MagicTrap
 * @brief Unified magic trap addresses for intercepting emulation events
 */
enum class MagicTrap : uint64_t {
    Base = 0x7FFF0000,
    CfgRetGadget = Base + 0x10,
    MissingImport = Base + 0x20,
    SehReturn = Base + 0x30,
    TlsReturn = Base + 0x00,
    InitTermReturn = Base + 0x40,
    FuncletReturn = Base + 0x50,
    CxxCatchTrampoline = Base + 0x60,
    VectoredReturn = Base + 0x70
};

/**
 * @struct ProcessInfo
 * @brief The ProcessInfo structure contains all the information regarding the current process.
 */
struct ProcessInfo {

    /**
     * @brief Default constructor.
     */
    ProcessInfo() = default;

    /**
     * @brief Moves all process information, including the user allocator.
     * @param (unnamed) Source process information.
     */
    ProcessInfo(ProcessInfo&&) = default;

    /**
     * @brief Moves all process information, including the user allocator.
     * @param (unnamed) Source process information.
     * @return This process information.
     */
    ProcessInfo& operator=(ProcessInfo&&) = default;

    /**
     * @brief Copy constructor.
     * @param other The ProcessInfo to copy from.
     */
    ProcessInfo(const ProcessInfo& other) : ProcessInfo() {
        *this = other;
    }

    /**
     * @brief Copy-assigns every field except userAllocator, which is snapshotted separately via MemoryAllocator's own CaptureSnapshot()/ApplySnapshot() against the same live allocator object — never touched here, so this object's own allocator (if any) survives the assignment untouched.
     * @param other The ProcessInfo to copy from.
     * @return *this.
     */
    ProcessInfo& operator=(const ProcessInfo& other) {
        if (this == &other) return *this;

        status = other.status;
        activeSeh64 = other.activeSeh64;
        activeSeh32 = other.activeSeh32;
        activeVectored = other.activeVectored;
        pendingCxxCatch = other.pendingCxxCatch;
        pendingCxxCatch32 = other.pendingCxxCatch32;
        attached = other.attached;
        breakpointStopPending = other.breakpointStopPending;
        waitingForStdin = other.waitingForStdin;
        stdinBuffer = other.stdinBuffer;
        cachedArgcSlotAddress = other.cachedArgcSlotAddress;
        cachedArgvArrayAddress = other.cachedArgvArrayAddress;
        cachedArgvSlotAddress = other.cachedArgvSlotAddress;
        cachedCommandLineAAddress = other.cachedCommandLineAAddress;
        cachedCommandLineWAddress = other.cachedCommandLineWAddress;
        cachedCommodeSlotAddress = other.cachedCommodeSlotAddress;
        cachedFmodeSlotAddress = other.cachedFmodeSlotAddress;
        cmdlArgs = other.cmdlArgs;
        config = other.config;
        detached = other.detached;
        detaching = other.detaching;
        dynamicTlsRunning = other.dynamicTlsRunning;
        envOverrides = other.envOverrides;
        errorMode = other.errorMode;
        exitCode = other.exitCode;
        hasStarted = other.hasStarted;
        hookInfo32 = other.hookInfo32;
        hookInfo64 = other.hookInfo64;
        is64 = other.is64;
        isContextSwitching = other.isContextSwitching;
        initTermState = other.initTermState;
        lastAttachedFinished = other.lastAttachedFinished;
        lastBreakpointAddress = other.lastBreakpointAddress;
        lastCodeBreakpointAddress = other.lastCodeBreakpointAddress;
        lastDetachedFinished = other.lastDetachedFinished;
        lastFaultAddress = other.lastFaultAddress;
        lastFaultIsWrite = other.lastFaultIsWrite;
        lastHookHandled = other.lastHookHandled;
        lastTraceAddress = other.lastTraceAddress;
        atomTable = other.atomTable;
        nextLocalAtom = other.nextLocalAtom;
        nextVectoredHandle = other.nextVectoredHandle;
        parentPid = other.parentPid;
        peInfo = other.peInfo;
        pendingDynamicTls = other.pendingDynamicTls;
        pendingInsnHookStop = other.pendingInsnHookStop;
        pendingTlsBreakpointAddress = other.pendingTlsBreakpointAddress;
        programExited = other.programExited;
        retTrampolineMapped = other.retTrampolineMapped;
        overrideReturnPending = other.overrideReturnPending;
        overrideReturnValue = other.overrideReturnValue;
        overrideArgsPending = other.overrideArgsPending;
        safetyNetsInitialized = other.safetyNetsInitialized;
        stepBreakpoint = other.stepBreakpoint;
        stepBreakpointAlt = other.stepBreakpointAlt;
        stepUseNativeSingleInstruction = other.stepUseNativeSingleInstruction;
        stopAtNextApiCall = other.stopAtNextApiCall;
        tlsModules = other.tlsModules;
        unhandledExceptionFilter = other.unhandledExceptionFilter;
        unwindState = other.unwindState;
        vectoredContinueHandlers = other.vectoredContinueHandlers;
        vectoredExceptionHandlers = other.vectoredExceptionHandlers;
        waitTargetPid = other.waitTargetPid;
        waitTimeout = other.waitTimeout;

        return *this;
    }

    /**
     * @struct UnwindState
     * @brief Structure to hold the state of the unwind process.
     */
    struct UnwindState {
        bool active = false; ///< Whether unwinding is active
        uint64_t contextRecordPtr = 0; ///< Guest context record address
        CONTEXT64 currentContext = {}; ///< Current unwind context
        uint64_t currentFrame = 0;                              ///< x86 RtlUnwind only: FS:0 node currently being unwound past (search proceeds node-by-node, unlike x64's table-driven walk)
        uint64_t espAdjust = 20;                                ///< Bytes added to originalEsp on the x86 final unwind jump: 20 for RtlUnwind's stdcall arg cleanup, 0 for an FH3 catch dispatch (no guest call frame to pop)
        uint64_t exceptionRecordPtr = 0; ///< Guest exception record address
        uint64_t originalEsp = 0; ///< Original x86 stack pointer
        uint64_t returnValue = 0; ///< Unwind return value
        uint64_t targetFrame = 0; ///< Target unwind frame
        bool targetFrameReached = false; ///< Whether the target frame was reached
        uint64_t targetIp = 0; ///< Target instruction pointer
    };

	/**
	 * @enum Status
	 * @brief The Status enum contains the process statuses.
	 */
    enum class Status {
		Running,                                                ///< Process is running
		Stopped,                                                ///< Process is stopped
		Suspended,                                              ///< Process is suspended
		Waiting                                                 ///< Process is waiting
	} status = ProcessInfo::Status::Running; ///< Current process status

    /**
     * @struct activeSeh64
     * @brief Tracks an active x64 SEH dispatch.
     */
    struct {
        uint64_t establisherFrame = 0;                          ///< Current SEH frame being processed during unwinding
        uint64_t pContextRecord = 0;                            ///< Pointer to the current exception context record
        uint64_t pExceptionRecord = 0;                          ///< Pointer to the current exception record
        CONTEXT64 workingContext{};                             ///< Temporary CONTEXT used during SEH unwinding and dispatching
    } activeSeh64; ///< Active x64 SEH dispatch state

    /**
     * @struct ActiveSeh32
     * @brief Transient state for an in-flight x86 SEH search-pass handler call.
     */
    struct {
        uint32_t currentNode = 0;                               ///< FS:0 node whose handler is currently executing
        uint64_t pContextRecord = 0;                            ///< Heap address of the CONTEXT32 passed to the handler
        uint64_t pExceptionRecord = 0;                          ///< Heap address of the EXCEPTION_RECORD32_ passed to the handler
    } activeSeh32; ///< Active x86 SEH dispatch state

    /**
     * @struct VectoredHandlerEntry
     * @brief One registered vectored exception/continue handler.
     */
    struct VectoredHandlerEntry {
        uint32_t handle = 0;                                    ///< Opaque handle returned by AddVectored*Handler
        uint64_t handlerAddress = 0;                            ///< Guest address of the handler function
    };

    /**
     * @struct ActiveVectoredDispatch
     * @brief Transient state for an in-flight vectored (VEH/VCH/unhandled-filter) handler call.
     */
    struct ActiveVectoredDispatch {

        /**
         * @enum Phase
         * @brief Which handler list the in-flight call belongs to.
         */
        enum class Phase { Inactive, Veh, Vch, UnhandledFilter };

        std::vector<uint64_t> args;                             ///< Saved ExceptionInformation args of the original dispatch
        uint32_t exceptionCode = 0;                             ///< Saved exception code of the original dispatch
        uint64_t exceptionAddress = 0;                          ///< Saved faulting address of the original dispatch
        uint32_t flags = 0;                                     ///< Saved exception flags of the original dispatch
        std::vector<uint64_t> handlerSnapshot;                  ///< Handler addresses of the phase's list, copied at phase start (immune to Add/Remove during iteration)
        size_t nextIndex = 0;                                   ///< Index into handlerSnapshot of the NEXT handler to call
        uint64_t pContextRecord = 0;                            ///< Guest address of the CONTEXT32/CONTEXT64
        uint64_t pExceptionPointers = 0;                        ///< Guest address of the EXCEPTION_POINTERS32/64
        uint64_t pExceptionRecord = 0;                          ///< Guest address of the EXCEPTION_RECORD32_/__EXCEPTION_RECORD64
        Phase phase = Phase::Inactive;                          ///< Current dispatch phase
        uint64_t savedSp = 0;                                   ///< RSP/ESP captured at dispatch entry; every handler call rebuilds its stack from this, never from current SP
        uint32_t tid = 0;                                       ///< Thread the exception occurred on
    } activeVectored; ///< Active vectored dispatch state

    /**
     * @struct PendingCxxCatch
     * @brief State stashed by __CxxFrameHandler4 across the PerformUnwind -> CxxCatchTrampoline round-trip.
     */
    struct {
        uint64_t handlerFuncletAddr = 0;                        ///< The matched catch funclet to call
        uint64_t continuationAddr[2] = { 0, 0 };                ///< Resume addresses the funclet may select by index
        uint32_t numContinuations = 0;                          ///< How many of continuationAddr[] are valid
        uint64_t establisherFrame = 0;                          ///< Parent frame pointer, passed to the funclet in RCX; 0 when not pending
        int32_t targetTryLow = -1;                              ///< Matched try low state where reentrant unwinding stops cleanup
    } pendingCxxCatch; ///< Pending x64 C++ catch state

    /**
     * @struct PendingCxxCatch32
     * @brief x86 counterpart of pendingCxxCatch, stashed across the DispatchUnwindFrame32 -> CxxCatchTrampoline round-trip.
     */
    struct {
        uint32_t establisherNode = 0;                           ///< FS:0 node (EHRegistrationNode) of the matched frame; 0 when not pending
        uint32_t frameBase = 0;                                 ///< EBP value for the frame (establisherNode + 0x0C) - dtor/catch funclets are called with EBP set to this
        uint32_t funcInfoAddr = 0;                              ///< Absolute address of the frame's FuncInfo, re-decoded by the trampoline
        uint32_t handlerFuncletAddr = 0;                        ///< The matched catch funclet to call
        int32_t targetState = -1;                               ///< tryLow - 1: local cleanup stops here
    } pendingCxxCatch32; ///< Pending x86 C++ catch state

    std::map<uint16_t, WString> atomTable;                      ///< Local/global atom table backing NtAddAtom/NtFindAtom/NtDeleteAtom/NtQueryInformationAtom
    bool attached = false;                                      ///< Did the DLL_PROCESS_ATTACH tls run
    bool breakpointStopPending = false;                         ///< True when Unicorn stop was requested by a breakpoint hook
    bool waitingForStdin = false;                               ///< True when a ReadFile/ReadConsole hook on the stdin handle paused because stdinBuffer was empty — set alongside breakpointStopPending, cleared once FeedStdin() supplies bytes and the hook drains them
    std::string stdinBuffer;                                    ///< Bytes queued by FeedStdin() but not yet consumed by a guest stdin read
    uint64_t cachedArgcSlotAddress = 0;                         ///< Guest address of the __p___argc slot, allocated on first call
    uint64_t cachedArgvArrayAddress = 0;                        ///< Guest address of the __p___argv pointer array, allocated on first call
    uint64_t cachedArgvSlotAddress = 0;                         ///< Guest address of the __p___argv slot, allocated on first call
    uint64_t cachedCommandLineAAddress = 0;                     ///< Guest address of the ANSI command line string, allocated on first call
    uint64_t cachedCommandLineWAddress = 0;                     ///< Guest address of the wide command line string, allocated on first call
    uint64_t cachedCommodeSlotAddress = 0;                      ///< Guest address of the __p__commode slot, allocated on first call
    uint64_t cachedFmodeSlotAddress = 0;                        ///< Guest address of the __p__fmode slot, allocated on first call
    std::vector<std::string> cmdlArgs;							///< PE command line arguments
    ProcessConfig config;                                       ///< Process configuration struct
    bool detached = false;                                      ///< Did the DLL_PROCESS_DETACH tls run
	bool detaching = false;                                     ///< Is the process in the middle of executing DLL_PROCESS_DETACH
    bool dynamicTlsRunning = false;                             ///< Current TLS callback reason being executed
    std::map<std::string, std::string> envOverrides;            ///< Environment variables set by SetEnvironmentVariableA/W, consulted before the built-in defaults
    uint32_t errorMode = 0;                                     ///< Process error mode bitmask last set by SetErrorMode
    uint32_t exitCode = 0;										///< Process exit code
    bool hasStarted = false;									///< Has the process started
	HookInfo hookInfo32;                                        ///< HookInfo struct for x86
	HookInfo hookInfo64;                                        ///< HookInfo struct for x64
    bool is64;													///< Environment mode
    bool isContextSwitching = false;							///< Is the process performing a context switch

    /**
     * @struct InitTermState
     * @brief Tracks progress walking a _initterm/_initterm_e function-pointer table.
     */
    struct InitTermState {
        uint64_t current = 0;                                   ///< Address of the next function pointer slot to read
        uint64_t end = 0;                                       ///< One-past-the-end address of the table
        bool isE = false;                                       ///< True if called via _initterm_e (returns int, RAX must be set)
        uint64_t callerReturnAddr = 0;                          ///< Real return address of _initterm/_initterm_e's caller, captured before RSP is repurposed
        uint64_t callerStackAfterReturn = 0;                    ///< RSP/ESP value to restore once the table is exhausted (as if _initterm/_initterm_e had executed RET)
    } initTermState; ///< Initializer table traversal state

    bool lastAttachedFinished = true;                           ///< Has the last DLL_PROCESS_ATTACH finished executing
	uint64_t lastBreakpointAddress = 0;                         ///< Address of the last tripped breakpoint
    uint64_t lastCodeBreakpointAddress = 0;                     ///< Absolute address of the last tripped code breakpoint
    bool lastDetachedFinished = true;                           ///< Has the last DLL_PROCESS_DETACH finished executing
    uint64_t lastFaultAddress = 0;                              ///< Address of the last invalid memory access seen by the memory fault hook
    bool lastFaultIsWrite = false;                              ///< Was the last invalid memory access a write
    bool lastHookHandled = false;                               ///< Was the last hook correctly handled
    uint64_t lastTraceAddress = 0;                              ///< Last traced executable instruction address
    uint16_t nextLocalAtom = 0xC000;                            ///< Next local atom value minted by NtAddAtom, matches Windows' local atom range
    uint32_t nextVectoredHandle = 1;                            ///< Next opaque handle value minted by AddVectored*Handler
    uint32_t parentPid;                                         ///< Parent Process ID
    PEInfo peInfo;										        ///< PEInfo struct
    std::queue<uint64_t> pendingDynamicTls; ///< Pending dynamic TLS callbacks
    bool pendingInsnHookStop = false;                           ///< Instruction hook requested a stop at the next code hook
    uint64_t crashPausedAddress = 0;                            ///< Faulting address already paused on, so resuming from it ends the process
    uint64_t pendingTlsBreakpointAddress = 0;                   ///< Address of a just-scheduled TLS callback/DLL entry point still awaiting its first instruction, checked by the code hook when WindowsSystem::breakOnTlsCallback is enabled
    bool programExited = false;                                 ///< Did the program exit call get executed
    bool retTrampolineMapped = false;                           ///< The RET trampoline for SEH dispatch has been mapped in the process address space
    
    bool overrideReturnPending = false;                         ///< Flag indicating an API return value should be overridden
    uint64_t overrideReturnValue = 0;                           ///< The custom return value to apply
    std::vector<std::pair<uint32_t, uint64_t>> overrideArgsPending; ///< (index, value) pairs to write into the next trapped call's arguments before its hook body runs — unlike overrideReturnPending, this doesn't skip the hook, it just feeds it different input
    bool safetyNetsInitialized = false;                         ///< SEH safety nets (hardware and software) have been initialized
	uint64_t stepBreakpoint = 0;                                ///< Temporary breakpoint address set by step command (silent, no event dispatch)
    uint64_t stepBreakpointAlt = 0;                             ///< Second valid step-completion address (0 if unused) — set alongside stepBreakpoint when stepping onto a conditional branch, since the branch may or may not be taken; whichever the code hook sees first ends the step
    bool stepUseNativeSingleInstruction = false;                ///< One-shot flag: the next Start() call should cap Unicorn to exactly 1 instruction instead of using stepBreakpoint — set when Step() lands on a branch whose target can't be resolved statically (indirect jmp/call)
    bool stopAtNextApiCall = false;                             ///< One-shot flag set by Step() when disassembly is disabled — stops at the next hooked API call instead of the next instruction

    /**
     * @struct TlsModuleSlot
     * @brief One module's __declspec(thread) raw-data template, registered under its assigned TLS array slot.
     */
    struct TlsModuleSlot {
        uint64_t imageBase = 0;                                 ///< Base address of the owning module
        uint32_t dataRva = 0;                                   ///< RVA of the raw-data template (PEInfo::tlsDataRva)
        uint32_t dataSize = 0;                                  ///< Size of the raw-data template (PEInfo::tlsDataSize)
        uint32_t zeroFillSize = 0;                              ///< Extra zero-initialized bytes after the template (PEInfo::tlsZeroFillSize)
    };
    std::vector<TlsModuleSlot> tlsModules;                      ///< Registered __declspec(thread) modules, indexed by their assigned TLS slot — see TlsModuleSlot
    uint64_t unhandledExceptionFilter = 0;                      ///< Guest address of the filter stored by SetUnhandledExceptionFilter, 0 if none
    UnwindState unwindState; ///< Current unwind state
    std::unique_ptr<MemoryAllocator> userAllocator;             ///< User memory allocator
    std::vector<VectoredHandlerEntry> vectoredContinueHandlers; ///< Process-wide VCH list (AddVectoredContinueHandler), front-to-back call order
    std::vector<VectoredHandlerEntry> vectoredExceptionHandlers;///< Process-wide VEH list (AddVectoredExceptionHandler), front-to-back call order
    uint32_t waitTargetPid = 0;									///< Target PID for wait functions
    uint64_t waitTimeout = 0;									///< Timeout for wait functions
};

/**
 * @struct Handle
 * @brief The Handle structure contains the handle data.
 */
struct Handle {

    /**
     * @enum Type
     * @brief The Type enum contains the handle types.
     */
    enum class Type {
        AccessToken,
        CommunicationsDevice,
        ConsoleInput,
        ConsoleScreenBuffer,
        ConsoleScreenNuffer = ConsoleScreenBuffer,
        Device,
        Event,
        File,
        FileMapping,
        Hook,
        IOCompletionPort,
        Job,
        LsaPolicy,
        Mailslot,
        MemoryResourceNotification,
        Mutex,
        NamedPipe,
        ObjectDirectory,
        Pipe,
        Process,
        RegistryKey,
        Semaphore,
        ServiceControlManager,
        ServiceHandle,
        Socket,
        Thread,
        Toolhelp32Snapshot,
        Transaction,
        WaitableTimer,
        Window,
        WindowStation
	} type;             ///< Type of the handle

	uint32_t access;    ///< Access rights
	bool inheritable;   ///< Is the handle inheritable
    std::string name;   ///< Name or description of the handle (e.g., file path, registry key path, mutex name)
	bool ownsPayload = true; ///< False only for a handle produced by DuplicateHandle, which aliases the source handle's payload instead of owning a copy of it — real Windows duplicates refer to one shared kernel object, so closing one duplicate must not destroy the object the other still refers to. WindowsSystem::CloseHandle promotes a surviving alias to owner when the owning handle is closed first, so the object outlives its original handle exactly as it does on Windows
	void* payload;      ///< Pointer to the underlying object
};

/**
 * @struct MutexState
 * @brief Payload for a Handle::Type::Mutex.
 */
struct MutexState {
    uint32_t ownerTid = 0;       ///< 0 = unowned
    uint32_t recursionCount = 0; ///< How many times ownerTid has acquired it without releasing
};

/**
 * @struct EventState
 * @brief Payload for a Handle::Type::Event.
 */
struct EventState {
    bool signaled = false; ///< Whether the event is signaled
    bool manualReset = false; ///< Manual-reset events stay signaled until ResetEvent; auto-reset events clear themselves the moment a wait consumes the signal
};

/**
 * @struct NamedPipeState
 * @brief Payload for a Handle::Type::NamedPipe — the server end of a pipe created by CreateNamedPipeA/W.
 */
struct NamedPipeState {
    bool connected = false;       ///< True only while a client is attached — never set today, since nothing in this emulation opens the client end
    uint32_t defaultTimeOut = 0;  ///< nDefaultTimeOut, in milliseconds
    uint32_t inBufferSize = 0;    ///< nInBufferSize, in bytes
    uint32_t maxInstances = 0;    ///< nMaxInstances (PIPE_UNLIMITED_INSTANCES == 255 means no limit)
    uint32_t openMode = 0;        ///< dwOpenMode, as passed to CreateNamedPipe
    uint32_t outBufferSize = 0;   ///< nOutBufferSize, in bytes
    uint32_t pipeMode = 0;        ///< dwPipeMode, as passed to CreateNamedPipe
};

/**
 * @struct DeviceState
 * @brief Payload for a raw disk, volume, or driver device.
 */
struct DeviceState {
    uint64_t baseOffset = 0;       ///< 0 for \\.\PhysicalDriveN; DiskInfo::partitionOffsetBytes for the corresponding \\.\<Letter>: volume device. Ignored when isDriverDevice is true
    size_t diskIndex = 0;          ///< Index into SystemInfo::disks (and WindowsSystem::diskContents) this device resolves to. Ignored when isDriverDevice is true
    std::string driverDeviceName;  ///< For isDriverDevice: lowercase symbolic device name (e.g. "foo" for \\.\Foo), used to look up the LoadedDriver in WindowsKernel::deviceSymbolicLinks
    bool isDriverDevice = false;   ///< True if this device is backed by a loaded kernel driver; false for raw disk/volume devices
    uint64_t position = 0;         ///< This handle's own file pointer, relative to baseOffset. Ignored when isDriverDevice is true
};

/**
 * @struct DiskDeviceContent
 * @brief Guest-written disk bytes indexed by absolute disk offset.
 */
struct DiskDeviceContent {
    std::map<uint64_t, std::vector<uint8_t>> guestWrittenChunks; ///< Real guest-written bytes, keyed by start offset; adjacent/overlapping writes are coalesced on insert. This is the artifact
    bool wasWritten = false;                                     ///< Set once guestWrittenChunks is non-empty — mirrors VFSFile::wasWritten's role for the exit-time artifact flush
};

/**
 * @struct WindowClassState
 * @brief One class registered via RegisterClassExA/W, keyed by class name on WindowsProcess::windowClasses.
 */
struct WindowClassState {
    uint64_t hInstance = 0; ///< Guest HINSTANCE the class was registered under
    uint32_t style = 0;     ///< CS_* style bits from WNDCLASSEX::style
    uint64_t wndProc = 0;   ///< Guest WNDPROC address every window created from this class dispatches to
};

/**
 * @struct WindowState
 * @brief Payload for a Handle::Type::Window, created by CreateWindowExA/W.
 */
struct WindowState {
    std::string className;                    ///< Name of the WindowClassState this window was created from
    std::map<int32_t, int64_t> extraData;      ///< GWL_*/GWLP_* index -> value, set/read by SetWindowLong(Ptr)A/W and GetWindowLong(Ptr)A/W
    uint32_t ownerTid = 0;                    ///< Thread that created the window — PostMessage targets this thread's WindowsThread::msgQueue
    int32_t showCmd = 0;                      ///< Last SW_* value passed to ShowWindow (SW_HIDE at creation, matching a window not yet shown)
    uint64_t wndProc = 0;                     ///< Copied from the owning class at creation time, so a later RegisterClass under the same name can't retroactively redirect an existing window
};

/**
 * @struct HookState
 * @brief Payload for a Handle::Type::Hook, created by SetWindowsHookExA/W.
 */
struct HookState {
    uint64_t hookProc = 0; ///< Guest HOOKPROC address
    int32_t hookType = 0;  ///< WH_* hook id (idHook)
    uint32_t threadId = 0; ///< Thread this hook is scoped to; 0 means every thread in this process (real dwThreadId==0 is process-wide within one desktop — there is only one process here, so it's equivalent)
};

/**
 * @struct Toolhelp32ProcessEntry
 * @brief One process row captured into a Toolhelp32SnapshotState at CreateToolhelp32Snapshot time — real Windows snapshots are a point-in-time copy, not a live view, so this is captured once rather than re-queried on every Process32NextW call.
 */
struct Toolhelp32ProcessEntry {
    uint32_t pid = 0; ///< Process ID
    uint32_t parentPid = 0; ///< Parent process ID
    uint32_t threadCount = 0; ///< Number of threads
    WString exeFile; ///< Base filename only (e.g. "malware.exe"), not a full path — matches real PROCESSENTRY32W::szExeFile
};

/**
 * @struct Toolhelp32ModuleEntry
 * @brief One module row captured into a Toolhelp32SnapshotState at CreateToolhelp32Snapshot time, only when TH32CS_SNAPMODULE(32) was requested.
 */
struct Toolhelp32ModuleEntry {
    uint32_t pid = 0;        ///< Owning process id (th32ProcessID)
    uint64_t moduleBase = 0; ///< modBaseAddr / hModule
    uint32_t moduleSize = 0; ///< modBaseSize
    std::string moduleName;  ///< Base file name only (e.g. "kernel32.dll"), matches real MODULEENTRY32::szModule
    std::string exePath;     ///< Fully qualified path, matches real MODULEENTRY32::szExePath
};

/**
 * @struct Toolhelp32ThreadEntry
 * @brief One thread row captured into a Toolhelp32SnapshotState at CreateToolhelp32Snapshot time, only when TH32CS_SNAPTHREAD was requested.
 */
struct Toolhelp32ThreadEntry {
    uint32_t threadId = 0;      ///< th32ThreadID
    uint32_t ownerProcessId = 0; ///< th32OwnerProcessID
};

/**
 * @struct Toolhelp32SnapshotState
 * @brief Payload for a Handle::Type::Toolhelp32Snapshot.
 */
struct Toolhelp32SnapshotState {
    std::vector<Toolhelp32ProcessEntry> entries; ///< Captured process entries
    size_t cursor = 0; ///< Index of the next entry Process32NextW will return
    std::vector<Toolhelp32ModuleEntry> moduleEntries; ///< Populated only when TH32CS_SNAPMODULE(32) was requested
    size_t moduleCursor = 0;                           ///< Index of the next entry Module32Next(W) will return
    std::vector<Toolhelp32ThreadEntry> threadEntries;  ///< Populated only when TH32CS_SNAPTHREAD was requested
    size_t threadCursor = 0;                            ///< Index of the next entry Thread32Next will return
};

/**
 * @struct FindFileState
 * @brief One in-flight FindFirstFile/FindNextFile enumeration, keyed by the search handle in WindowsProcess::findHandles.
 */
struct FindFileState {
    size_t cursor = 0;                              ///< Index of the next entry FindNextFile will return
    std::vector<VirtualDirectoryEntry> entries;     ///< Every match for the search pattern, including the "." and ".." pseudo-entries when they matched
    std::string virtualDirectory;                   ///< Guest-visible directory the search was opened on, for telemetry
};

/**
 * @struct SemaphoreState
 * @brief Payload for a Handle::Type::Semaphore.
 */
struct SemaphoreState {
    int32_t count = 0; ///< Current semaphore count
    int32_t maxCount = 0; ///< Maximum semaphore count
};

/**
 * @struct SocketState
 * @brief Simulated Winsock socket state.
 */
struct SocketState {
    int addressFamily = 0;      ///< AF_INET, AF_INET6, ..
    int socketType = 0;         ///< SOCK_STREAM, SOCK_DGRAM, ..
    int protocol = 0;           ///< IPPROTO_TCP, IPPROTO_UDP, ..
    bool connected = false;     ///< Whether connect() has been "accepted"
    bool closed = false;        ///< Whether closesocket() was called
    bool fakeResponseServed = false;           ///< Whether a fake response has already been queued for this socket, so recv()/recvfrom() only build one per connection
    std::vector<uint8_t> pendingResponse;      ///< Buffered fake-response bytes still to be drained via recv()/recvfrom() when fake network responses are enabled
    std::string remoteIp;       ///< Dotted-quad remote address from connect()/sendto()
    uint16_t remotePort = 0;    ///< Remote port, host byte order
};

/**
 * @struct LoadedDriver
 * @brief Host-side record for one kernel-mode driver that has been loaded and whose DriverEntry has run.
 */
struct LoadedDriver {
    std::vector<uint64_t> deviceObjectBases; ///< Guest DEVICE_OBJECT addresses created by this driver via IoCreateDevice, in creation order
    uint64_t driverEntryAddress = 0;         ///< Guest address of this driver's DriverEntry function
    std::string driverName;                  ///< Driver/registry name, e.g. "\\Driver\\vuln" — the same key used in WindowsKernel::loadedDrivers
    uint64_t driverObjectBase = 0;           ///< Guest address of this driver's DRIVER_OBJECT in kernel memory
    uint64_t imageBase = 0;                  ///< Guest address at which the driver PE image was mapped
    uint32_t imageSize = 0;                  ///< Size in bytes of the mapped driver image
};

#endif
