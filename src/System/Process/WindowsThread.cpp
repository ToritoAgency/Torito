#include <torito/System/Process/WindowsThread.hpp>
#include <torito/Emulation/EngineSnapshot.hpp>
#include <torito/System/Process/WindowsProcess.hpp>

#include <cstring>
#include <stdexcept>

/**
 * @brief Constructs a new WindowsThread.
 * @param owner The owning process.
 * @param tid The Thread ID.
 */
WindowsThread::WindowsThread(WindowsProcess* owner, uint32_t tid) {
    this->owner = owner;
    this->tid = tid;
    this->ownerPid = owner->processPid;
    this->status = ThreadStatus::Suspended;
    this->exitCode = 0;
    this->waitTargetId = 0;
    this->waitDeadlineMs = 0;
    this->waitTimedOut = false;
    this->waitAll = false;
    this->waitSatisfied = false;
    this->waitSatisfiedIndex = 0;
    this->tebAddress32 = 0;
    this->tebAddress64 = 0;
    this->cpuContext = nullptr;
    this->apcExecuting = false;

    if (!owner || !owner->GetEngine())
        throw std::runtime_error("WindowsThread: owner process or engine is null.");

    // Allocate the Unicorn Context structure
    // We access the raw handle via the Process helper
    if (uc_context_alloc(owner->GetEngine()->uc.get(), &this->cpuContext) != UC_ERR_OK || !this->cpuContext)
        throw std::runtime_error("WindowsThread: failed to allocate Unicorn CPU context.");
}

/**
 * @brief Destroys the WindowsThread and frees the context.
 */
WindowsThread::~WindowsThread() {
    if (this->cpuContext) {
        uc_free(this->cpuContext);
    }
}

/**
 * @brief Restores this thread's state from a previously captured snapshot.
 * @param snapshot The snapshot to restore from.
 * @param isActiveThread True if this is the process's currently-scheduled thread.
 */
void WindowsThread::ApplySnapshot(const ThreadSnapshot& snapshot, bool isActiveThread) {
    if (!owner || !owner->GetEngine() || !this->cpuContext)
        throw std::runtime_error("WindowsThread::ApplySnapshot: thread has no initialized engine or context.");

    size_t sz = uc_context_size(owner->GetEngine()->uc.get());

    if (sz != snapshot.cpuContextBlob.size())
        throw std::runtime_error("WindowsThread::ApplySnapshot: cpuContext size mismatch — snapshot was captured against a different Unicorn context layout.");

    std::memcpy(this->cpuContext, snapshot.cpuContextBlob.data(), sz);

    if (isActiveThread)
        RestoreContext();

    this->alertable = snapshot.alertable;
    this->apartmentInitCount = snapshot.apartmentInitCount;
    this->apartmentType = snapshot.apartmentType;
    this->apcExecuting = snapshot.apcExecuting;
    this->apcQueue = snapshot.apcQueue;
    this->currentEsp = snapshot.currentEsp;
    this->currentExecPhase = snapshot.currentExecPhase;
    this->currentRsp = snapshot.currentRsp;
    this->currentTlsReason = snapshot.currentTlsReason;
    this->errorMode = snapshot.errorMode;
    this->exitCode = snapshot.exitCode;
    std::memcpy(this->FlsSlotData32, snapshot.FlsSlotData32, sizeof(this->FlsSlotData32));
    std::memcpy(this->FlsSlotData64, snapshot.FlsSlotData64, sizeof(this->FlsSlotData64));
    std::memcpy(this->TlsSlotData32, snapshot.TlsSlotData32, sizeof(this->TlsSlotData32));
    std::memcpy(this->TlsSlotData64, snapshot.TlsSlotData64, sizeof(this->TlsSlotData64));
    this->msgQueue = snapshot.msgQueue;
    this->preTlsBp = snapshot.preTlsBp;
    this->preTlsCx = snapshot.preTlsCx;
    this->preTlsIp = snapshot.preTlsIp;
    this->preTlsSp = snapshot.preTlsSp;
    this->priority = snapshot.priority;
    this->stackInfo32 = snapshot.stackInfo32;
    this->stackInfo64 = snapshot.stackInfo64;
    this->status = snapshot.status;
    this->tebAddress32 = snapshot.tebAddress32;
    this->tebAddress64 = snapshot.tebAddress64;
    this->tls.attached = snapshot.tls.attached;
    this->tls.callbackIndex = snapshot.tls.callbackIndex;
    this->tls.currentState = snapshot.tls.currentState;
    this->tls.detached = snapshot.tls.detached;
    this->tls.detaching = snapshot.tls.detaching;
    this->tls.entryPoint = snapshot.tls.entryPoint;
    this->tls.lastAttachedFinished = snapshot.tls.lastAttachedFinished;
    this->tls.lastDetachedFinished = snapshot.tls.lastDetachedFinished;
    this->waitAll = snapshot.waitAll;
    this->waitingForMessage = snapshot.waitingForMessage;
    this->waitSatisfied = snapshot.waitSatisfied;
    this->waitSatisfiedIndex = snapshot.waitSatisfiedIndex;
    this->waitTargetId = snapshot.waitTargetId;
    this->waitTargetIds = snapshot.waitTargetIds;
    this->waitDeadlineMs = snapshot.waitDeadlineMs;
    this->waitTimedOut = snapshot.waitTimedOut;
}

/**
 * @brief Captures this thread's full state into a snapshot.
 * @param isActiveThread True if this is the process's currently-scheduled thread.
 * @return The captured snapshot.
 */
ThreadSnapshot WindowsThread::CaptureSnapshot(bool isActiveThread) {
    if (!owner || !owner->GetEngine() || !this->cpuContext)
        throw std::runtime_error("WindowsThread::CaptureSnapshot: thread has no initialized engine or context.");

    if (isActiveThread)
        SaveContext();

    ThreadSnapshot snapshot;

    size_t sz = uc_context_size(owner->GetEngine()->uc.get());
    snapshot.cpuContextBlob.assign(reinterpret_cast<uint8_t*>(this->cpuContext), reinterpret_cast<uint8_t*>(this->cpuContext) + sz);

    snapshot.alertable = this->alertable;
    snapshot.apartmentInitCount = this->apartmentInitCount;
    snapshot.apartmentType = this->apartmentType;
    snapshot.apcExecuting = this->apcExecuting;
    snapshot.apcQueue = this->apcQueue;
    snapshot.currentEsp = this->currentEsp;
    snapshot.currentExecPhase = this->currentExecPhase;
    snapshot.currentRsp = this->currentRsp;
    snapshot.currentTlsReason = this->currentTlsReason;
    snapshot.errorMode = this->errorMode;
    snapshot.exitCode = this->exitCode;
    std::memcpy(snapshot.FlsSlotData32, this->FlsSlotData32, sizeof(this->FlsSlotData32));
    std::memcpy(snapshot.FlsSlotData64, this->FlsSlotData64, sizeof(this->FlsSlotData64));
    std::memcpy(snapshot.TlsSlotData32, this->TlsSlotData32, sizeof(this->TlsSlotData32));
    std::memcpy(snapshot.TlsSlotData64, this->TlsSlotData64, sizeof(this->TlsSlotData64));
    snapshot.msgQueue = this->msgQueue;
    snapshot.preTlsBp = this->preTlsBp;
    snapshot.preTlsCx = this->preTlsCx;
    snapshot.preTlsIp = this->preTlsIp;
    snapshot.preTlsSp = this->preTlsSp;
    snapshot.priority = this->priority;
    snapshot.stackInfo32 = this->stackInfo32;
    snapshot.stackInfo64 = this->stackInfo64;
    snapshot.status = this->status;
    snapshot.tebAddress32 = this->tebAddress32;
    snapshot.tebAddress64 = this->tebAddress64;
    snapshot.tls.attached = this->tls.attached;
    snapshot.tls.callbackIndex = this->tls.callbackIndex;
    snapshot.tls.currentState = this->tls.currentState;
    snapshot.tls.detached = this->tls.detached;
    snapshot.tls.detaching = this->tls.detaching;
    snapshot.tls.entryPoint = this->tls.entryPoint;
    snapshot.tls.lastAttachedFinished = this->tls.lastAttachedFinished;
    snapshot.tls.lastDetachedFinished = this->tls.lastDetachedFinished;
    snapshot.waitAll = this->waitAll;
    snapshot.waitingForMessage = this->waitingForMessage;
    snapshot.waitSatisfied = this->waitSatisfied;
    snapshot.waitSatisfiedIndex = this->waitSatisfiedIndex;
    snapshot.waitTargetId = this->waitTargetId;
    snapshot.waitTargetIds = this->waitTargetIds;
    snapshot.waitDeadlineMs = this->waitDeadlineMs;
    snapshot.waitTimedOut = this->waitTimedOut;

    return snapshot;
}

/**
 * @brief Restores the CPU state (registers) from this thread object to the engine.
 */
void WindowsThread::RestoreContext() {
    uc_context_restore(owner->GetEngine()->uc.get(), this->cpuContext);
}

/**
 * @brief Saves the current CPU state (registers) into this thread object.
 */
void WindowsThread::SaveContext() {
    uc_context_save(owner->GetEngine()->uc.get(), this->cpuContext);
}
