#ifndef WINDOWSTHREAD_HPP
#define WINDOWSTHREAD_HPP

#include <torito/System/WindowsSystemStruct.hpp>

// Forward declarations

/**
 * @class WindowsProcess
 * @brief Emulated Windows process.
 */
class WindowsProcess;

/**
 * @struct ThreadSnapshot
 * @brief Captured thread state.
 */
struct ThreadSnapshot;

/**
 * @enum ThreadStatus
 * @brief Enum representing the status of a thread.
 */
enum class ThreadStatus {
    Running,
    Stopped,
    Suspended,
    Waiting
};

/**
 * @class WindowsThread
 * @brief Represents a thread in the Windows environment, managing its state, context, and associated information.
 */
class WindowsThread {
public:

    /**
     * @struct ApcEntry
     * @brief Queued asynchronous procedure call.
     */
    struct ApcEntry {
        uint64_t routine = 0; ///< Guest routine address.
        uint64_t context = 0; ///< Routine argument.
    };

    /**
     * @struct QueuedMessage
     * @brief Message queued for the thread.
     */
    struct QueuedMessage {
        uint32_t hwnd = 0; ///< Target window handle.
        uint32_t message = 0; ///< Message identifier.
        uint64_t wParam = 0; ///< First message parameter.
        uint64_t lParam = 0; ///< Second message parameter.
    };

    /**
     * @brief Constructs a new WindowsThread.
     * @param owner The owning process.
     * @param tid The Thread ID.
     */
    WindowsThread(WindowsProcess* owner, uint32_t tid);

    /**
     * @brief Destroys the WindowsThread and frees the context.
     */
    ~WindowsThread();

    bool alertable = false;                             ///< True while the thread is inside an alertable wait (SleepEx/WaitForSingleObjectEx/WaitForMultipleObjectsEx with bAlertable), so a queued APC wakes it early
    uint32_t apartmentInitCount = 0;                    ///< Number of unmatched RoInitialize calls on this thread (mirrors real WinRT's per-thread reference count). 0 means never initialized/fully uninitialized; RoUninitialize decrements it and only the last matching call actually tears down apartmentType. Real COM/WinRT share this apartment-initialization state per MSDN's "Windows Runtime and COM" remarks, but this codebase has no CoInitializeEx/COM apartment concept yet to unify with, so this field is WinRT-only for now
    uint32_t apartmentType = 0;                         ///< RO_INIT_SINGLETHREADED (0) or RO_INIT_MULTITHREADED (1) this thread last initialized WinRT with. Only meaningful while apartmentInitCount > 0
    bool apcExecuting = false;                          ///< True while DeliverPendingApcs is running an APC routine on this thread, guarding against re-entrant delivery
    std::deque<ApcEntry> apcQueue;                       ///< Routines queued via QueueUserAPC/NtQueueApcThread, delivered on the next alertable wait or scheduler dispatch
    uc_context* cpuContext;                             ///< Pointer to the Unicorn context for this thread
    uint32_t currentEsp;                                ///< Current ESP value
    uint8_t currentExecPhase = 0;                       ///< 0=normal, 1=TLS callback, 2=CRT init entry point — mirrors Torito's ExecPhase. Per-thread, not per-process: the scheduler can interleave a thread mid-callback with another thread's ordinary execution, so a process-global flag would mislabel the other thread's instructions
    uint64_t currentRsp;                                ///< Current RSP value
    uint8_t currentTlsReason = 0;                       ///< DLL_PROCESS_ATTACH/DLL_THREAD_ATTACH/DLL_THREAD_DETACH/DLL_PROCESS_DETACH the thread is currently running a TLS callback for — only meaningful while currentExecPhase == 1 (TLS callback), set alongside it in PrepareTlsCallbacks
    uint32_t errorMode = 0;                             ///< Per-thread error mode set by SetThreadErrorMode (SEM_FAILCRITICALERRORS/SEM_NOGPFAULTERRORBOX/SEM_NOOPENFILEERRORBOX). 0 means "inherit the process error mode", which is this engine's own default of 0 — nothing in this emulation displays a critical-error dialog either way, so the value is recorded and reported back faithfully rather than acted on
    uint32_t exitCode;                                  ///< Exit code for the thread
    uint32_t FlsSlotData32[128] = { 0 };                ///< FLS x86 slots for the thread, tracking thread-local storage usage
    uint64_t FlsSlotData64[128] = { 0 };                ///< FLS x64 slots for the thread, tracking thread-local storage usage
    std::deque<QueuedMessage> msgQueue;                 ///< Messages queued via PostMessage/PostThreadMessage, consumed by GetMessage/PeekMessage
    WindowsProcess* owner;                              ///< Pointer to the owning WindowsProcess
    uint32_t ownerPid;                                  ///< Owner Process ID
    uint64_t preTlsBp = 0;                              ///< Pre-TLS BP value
    uint64_t preTlsCx = 0;                              ///< Pre-TLS CX value
    uint64_t preTlsIp = 0;                              ///< Pre-TLS IP value
    uint64_t preTlsSp = 0;                              ///< Pre-TLS SP value
    int32_t priority = THREAD_PRIORITY_NORMAL;          ///< Scheduling priority last set by SetThreadPriority, reported back by GetThreadPriority. Recorded and reported faithfully but never acted on: this engine's scheduler is cooperative round-robin with no preemption (see WindowsProcess::Schedule), so there is no priority-ordered run queue for a value to influence — the same "no real preemptive scheduling" simplification SuspendThread/ResumeThread already carry
    StackInfo stackInfo32;                              ///< StackInfo for 32-bit threads
    StackInfo stackInfo64;                              ///< StackInfo for 64-bit threads
    ThreadStatus status;                                ///< Thread status
    uint32_t tebAddress32;                              ///< TEB address for 32-bit threads
    uint64_t tebAddress64;                              ///< TEB address for 64-bit threads
    uint32_t tid;                                       ///< Thread ID
    uint32_t TlsSlotData32[128] = { 0 };                ///< TLS x86 slots for the thread (TlsAlloc/TlsSetValue/TlsGetValue), distinct from the FLS slots above
    uint64_t TlsSlotData64[128] = { 0 };                ///< TLS x64 slots for the thread (TlsAlloc/TlsSetValue/TlsGetValue), distinct from the FLS slots above

    /**
     * @struct WindowsThread::tls
     * @brief TLS structure keeping track of the thread's TLS state.
     */
    struct {
        bool attached = false;                          ///< True when THREAD_ATTACH is done
        size_t callbackIndex = 0;                       ///< Current index in the TLS callback array
        uint8_t currentState = DLL_PROCESS_ATTACH;      ///< Which stage of the DLL_PROCESS_ATTACH -> DLL_THREAD_ATTACH -> DLL_THREAD_DETACH -> DLL_PROCESS_DETACH cascade this thread is currently in. Per-thread, deliberately: it used to be one process-wide ProcessInfo::currentTLS, which meant the first thread to finish its own DLL_THREAD_ATTACH advanced the phase for every other thread mid-attach too, permanently stranding them (see WindowsProcess::HandleTlsStateTransition)
        bool detached = false;                          ///< True when THREAD_DETACH is done
        bool detaching = false;                         ///< True when THREAD_DETACH has been requested
        uint64_t entryPoint = 0;                        ///< Where to go after TLS Attach is done
        bool lastAttachedFinished = true;               ///< Has the last THREAD_ATTACH finished executing
        bool lastDetachedFinished = true;               ///< Has the last THREAD_DETACH finished executing
    } tls;                                              ///< TLS state structure

    bool waitAll = false;                               ///< bWaitAll of the WaitForMultipleObjects/Ex call this thread is blocked in: true means every entry of waitTargetIds must be satisfied simultaneously before the thread wakes, false means any single one does. Only meaningful while waitTargetIds is non-empty
    bool waitingForMessage = false;                     ///< True while blocked in GetMessage on an empty msgQueue — woken by WindowsProcess::Schedule() once a message is posted
    bool waitSatisfied = false;                         ///< Set by WindowsProcess::Schedule() when it woke this thread by actually acquiring its wait target(s) — the wake side is what consumes an auto-reset event's signal, acquires a mutex or decrements a semaphore, so the wait hook must NOT re-run its own call-time satisfiability check on re-entry (it would find the object it was just handed already consumed and block again forever). Cleared by the hook as it reports WAIT_OBJECT_0
    uint32_t waitSatisfiedIndex = 0;                    ///< Index into waitTargetIds of the handle that satisfied a bWaitAll == false multi-object wait, so the hook can report WAIT_OBJECT_0 + index on re-entry. Meaningless unless waitSatisfied is set and waitTargetIds is non-empty
    uint32_t waitTargetId;                              ///< ID of the target for which the thread is waiting
    std::vector<uint32_t> waitTargetIds;                ///< Targets of a WaitForMultipleObjects/Ex wait, in the caller's own lpHandles order (each entry is a pid, a tid or a sync-object handle value, exactly as waitTargetId is). Empty for a single-object wait, which keeps using waitTargetId — the two are deliberately separate so WaitForSingleObject/Ex's path is untouched
    uint64_t waitDeadlineMs = 0;                         ///< Real wall-clock deadline (WindowsProcess::NowMs(), monotonic host time — NOT the simulated per-instruction clock GetTickCount/"CPU Virtual Uptime" use, which never advances while this thread is the only one running and is now blocked) at which this wait times out; 0 means no deadline (an INFINITE wait). Was a per-call millisecond duration ("waitTimeout") that nothing ever set or read — see WindowsProcess::Schedule()'s timeout check for why an absolute deadline is what's actually needed
    bool waitTimedOut = false;                           ///< Set by WindowsProcess::Schedule() when waitDeadlineMs is reached before the wait target became satisfiable; checked by the wait hook (WaitForSingleObject/Ex) on re-entry so it returns WAIT_TIMEOUT instead of re-checking the target and blocking again

    /**
     * @brief Restores this thread's state from a previously captured snapshot.
     * @param snapshot The snapshot to restore from.
     * @param isActiveThread True if this is the process's currently-scheduled thread.
     */
    void ApplySnapshot(const ThreadSnapshot& snapshot, bool isActiveThread);

    /**
     * @brief Captures this thread's full state into a snapshot.
     * @param isActiveThread True if this is the process's currently-scheduled thread.
     * @return The captured snapshot.
     */
    ThreadSnapshot CaptureSnapshot(bool isActiveThread);

    /**
     * @brief Restores the CPU state (registers) from this thread object to the engine.
     */
    void RestoreContext();

    /**
     * @brief Saves the current CPU state (registers) into this thread object.
     */
    void SaveContext();
};

#endif
