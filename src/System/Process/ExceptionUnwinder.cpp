#include <torito/System/Process/ExceptionUnwinder.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/ExceptionDispatcher.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <cstring>
#include <memory>

/**
 * @brief Binds the unwinder to a Windows process.
 * @param process Process whose execution state is unwound.
 */
ExceptionUnwinder::ExceptionUnwinder(WindowsProcess& process)
    : process(process) {}

/**
 * @brief Writes a 64-bit context to the emulated registers.
 * @param context Context containing the register values.
 */
void ExceptionUnwinder::ApplyCONTEXT(const CONTEXT64& context) {
    auto& uc = *process.unicornEngine;
    uc.WriteRegister(UC_X86_REG_RAX, context.Rax);
    uc.WriteRegister(UC_X86_REG_RCX, context.Rcx);
    uc.WriteRegister(UC_X86_REG_RDX, context.Rdx);
    uc.WriteRegister(UC_X86_REG_RBX, context.Rbx);
    uc.WriteRegister(UC_X86_REG_RSP, context.Rsp);
    uc.WriteRegister(UC_X86_REG_RBP, context.Rbp);
    uc.WriteRegister(UC_X86_REG_RSI, context.Rsi);
    uc.WriteRegister(UC_X86_REG_RDI, context.Rdi);
    uc.WriteRegister(UC_X86_REG_R8, context.R8);
    uc.WriteRegister(UC_X86_REG_R9, context.R9);
    uc.WriteRegister(UC_X86_REG_R10, context.R10);
    uc.WriteRegister(UC_X86_REG_R11, context.R11);
    uc.WriteRegister(UC_X86_REG_R12, context.R12);
    uc.WriteRegister(UC_X86_REG_R13, context.R13);
    uc.WriteRegister(UC_X86_REG_R14, context.R14);
    uc.WriteRegister(UC_X86_REG_R15, context.R15);
    uc.WriteRegister(UC_X86_REG_RIP, context.Rip);
    uc.WriteRegister(UC_X86_REG_EFLAGS, context.EFlags);
    uc.WriteRegister(UC_X86_REG_MXCSR, context.MxCsr);

    for (int i = 0; i < 16; i++)
        uc.WriteRegister(UC_X86_REG_XMM0 + i, *reinterpret_cast<const M128A*>(reinterpret_cast<const uint8_t*>(&context.Xmm0) + i * sizeof(M128A)));
}

/**
 * @brief Writes a 32-bit context to the emulated registers.
 * @param context Context containing the register values.
 */
void ExceptionUnwinder::ApplyCONTEXT32(const CONTEXT32& context) {
    auto& uc = *process.unicornEngine;
    uc.WriteRegister(UC_X86_REG_EAX, context.Eax);
    uc.WriteRegister(UC_X86_REG_ECX, context.Ecx);
    uc.WriteRegister(UC_X86_REG_EDX, context.Edx);
    uc.WriteRegister(UC_X86_REG_EBX, context.Ebx);
    uc.WriteRegister(UC_X86_REG_ESP, context.Esp);
    uc.WriteRegister(UC_X86_REG_EBP, context.Ebp);
    uc.WriteRegister(UC_X86_REG_ESI, context.Esi);
    uc.WriteRegister(UC_X86_REG_EDI, context.Edi);
    uc.WriteRegister(UC_X86_REG_EIP, context.Eip);
    uc.WriteRegister(UC_X86_REG_EFLAGS, context.EFlags);

    uint32_t mxcsr = 0;
    std::memcpy(&mxcsr, &context.ExtendedRegisters[24], 4);
    uc.WriteRegister(UC_X86_REG_MXCSR, mxcsr);

    for (int i = 0; i < 8; i++) {
        std::vector<uint8_t> xmm(context.ExtendedRegisters + 160 + (i * 16), context.ExtendedRegisters + 160 + (i * 16) + 16);
        uc.WriteRegister(UC_X86_REG_XMM0 + i, xmm);
    }
}

/**
 * @brief Captures the emulated registers in a 64-bit context.
 * @return The captured context.
 */
CONTEXT64 ExceptionUnwinder::GetCONTEXT() const {
    CONTEXT64 context{};
    auto& uc = *process.unicornEngine;

    context.ContextFlags = CONTEXT_ALL;
    context.MxCsr = uc.ReadRegister<uint32_t>(UC_X86_REG_MXCSR);

    context.Dr0 = uc.ReadRegister<uint64_t>(UC_X86_REG_DR0); context.Dr1 = uc.ReadRegister<uint64_t>(UC_X86_REG_DR1);
    context.Dr2 = uc.ReadRegister<uint64_t>(UC_X86_REG_DR2); context.Dr3 = uc.ReadRegister<uint64_t>(UC_X86_REG_DR3);
    context.Dr6 = uc.ReadRegister<uint64_t>(UC_X86_REG_DR6); context.Dr7 = uc.ReadRegister<uint64_t>(UC_X86_REG_DR7);

    std::vector<M128A> legacySave(8);
    for (int i = 0; i < 8; i++)
        legacySave[i] = uc.ReadRegister<M128A>(UC_X86_REG_ST0 + i);

    std::memcpy(&context.Legacy, legacySave.data(), sizeof(M128A) * 8);

    std::vector<M128A> xmmRegs(26);
    for (int i = 0; i < 16; i++)
        xmmRegs[i] = uc.ReadRegister<M128A>(UC_X86_REG_XMM0 + i);

    std::memcpy(&context.Xmm0, xmmRegs.data(), sizeof(M128A) * 16);
    std::memcpy(&context.VectorRegister, xmmRegs.data(), sizeof(M128A) * 16);

    context.SegCs = uc.ReadRegister<uint16_t>(UC_X86_REG_CS); context.SegDs = uc.ReadRegister<uint16_t>(UC_X86_REG_DS);
    context.SegEs = uc.ReadRegister<uint16_t>(UC_X86_REG_ES); context.SegFs = uc.ReadRegister<uint16_t>(UC_X86_REG_FS);
    context.SegGs = uc.ReadRegister<uint16_t>(UC_X86_REG_GS); context.SegSs = uc.ReadRegister<uint16_t>(UC_X86_REG_SS);
    context.EFlags = uc.ReadRegister<uint32_t>(UC_X86_REG_EFLAGS);

    if (process.Is64Mode()) {
        context.Rax = uc.ReadRegister<uint64_t>(UC_X86_REG_RAX); context.Rcx = uc.ReadRegister<uint64_t>(UC_X86_REG_RCX);
        context.Rdx = uc.ReadRegister<uint64_t>(UC_X86_REG_RDX); context.Rbx = uc.ReadRegister<uint64_t>(UC_X86_REG_RBX);
        context.Rsp = uc.ReadRegister<uint64_t>(UC_X86_REG_RSP); context.Rbp = uc.ReadRegister<uint64_t>(UC_X86_REG_RBP);
        context.Rsi = uc.ReadRegister<uint64_t>(UC_X86_REG_RSI); context.Rdi = uc.ReadRegister<uint64_t>(UC_X86_REG_RDI);
        context.R8 = uc.ReadRegister<uint64_t>(UC_X86_REG_R8); context.R9 = uc.ReadRegister<uint64_t>(UC_X86_REG_R9);
        context.R10 = uc.ReadRegister<uint64_t>(UC_X86_REG_R10); context.R11 = uc.ReadRegister<uint64_t>(UC_X86_REG_R11);
        context.R12 = uc.ReadRegister<uint64_t>(UC_X86_REG_R12); context.R13 = uc.ReadRegister<uint64_t>(UC_X86_REG_R13);
        context.R14 = uc.ReadRegister<uint64_t>(UC_X86_REG_R14); context.R15 = uc.ReadRegister<uint64_t>(UC_X86_REG_R15);
    } else {
        context.Rax = uc.ReadRegister<uint32_t>(UC_X86_REG_EAX); context.Rcx = uc.ReadRegister<uint32_t>(UC_X86_REG_ECX);
        context.Rdx = uc.ReadRegister<uint32_t>(UC_X86_REG_EDX); context.Rbx = uc.ReadRegister<uint32_t>(UC_X86_REG_EBX);
        context.Rsp = uc.ReadRegister<uint32_t>(UC_X86_REG_ESP); context.Rbp = uc.ReadRegister<uint32_t>(UC_X86_REG_EBP);
        context.Rsi = uc.ReadRegister<uint32_t>(UC_X86_REG_ESI); context.Rdi = uc.ReadRegister<uint32_t>(UC_X86_REG_EDI);
    }

    context.Rip = process.Is64Mode() ? uc.ReadRegister<uint64_t>(UC_X86_REG_RIP) : uc.ReadRegister<uint32_t>(UC_X86_REG_EIP);

    for (int i = 16; i < 26; i++)
        context.VectorRegister[i] = M128A{};

    return context;
}

/**
 * @brief Captures the emulated registers in a 32-bit context.
 * @return The captured context.
 */
CONTEXT32 ExceptionUnwinder::GetCONTEXT32() const {
    CONTEXT32 context{};
    auto& uc = *process.unicornEngine;
    context.ContextFlags = WOW64_CONTEXT_ALL;

    context.Dr0 = uc.ReadRegister<uint32_t>(UC_X86_REG_DR0);  context.Dr1 = uc.ReadRegister<uint32_t>(UC_X86_REG_DR1);
    context.Dr2 = uc.ReadRegister<uint32_t>(UC_X86_REG_DR2);  context.Dr3 = uc.ReadRegister<uint32_t>(UC_X86_REG_DR3);
    context.Dr6 = uc.ReadRegister<uint32_t>(UC_X86_REG_DR6);  context.Dr7 = uc.ReadRegister<uint32_t>(UC_X86_REG_DR7);

    context.SegGs = uc.ReadRegister<uint32_t>(UC_X86_REG_GS); context.SegFs = uc.ReadRegister<uint32_t>(UC_X86_REG_FS);
    context.SegEs = uc.ReadRegister<uint32_t>(UC_X86_REG_ES); context.SegDs = uc.ReadRegister<uint32_t>(UC_X86_REG_DS);

    context.Edi = uc.ReadRegister<uint32_t>(UC_X86_REG_EDI);  context.Esi = uc.ReadRegister<uint32_t>(UC_X86_REG_ESI);
    context.Ebx = uc.ReadRegister<uint32_t>(UC_X86_REG_EBX);  context.Edx = uc.ReadRegister<uint32_t>(UC_X86_REG_EDX);
    context.Ecx = uc.ReadRegister<uint32_t>(UC_X86_REG_ECX);  context.Eax = uc.ReadRegister<uint32_t>(UC_X86_REG_EAX);

    context.Ebp = uc.ReadRegister<uint32_t>(UC_X86_REG_EBP);  context.Eip = uc.ReadRegister<uint32_t>(UC_X86_REG_EIP);
    context.SegCs = uc.ReadRegister<uint32_t>(UC_X86_REG_CS); context.EFlags = uc.ReadRegister<uint32_t>(UC_X86_REG_EFLAGS);
    context.Esp = uc.ReadRegister<uint32_t>(UC_X86_REG_ESP);  context.SegSs = uc.ReadRegister<uint32_t>(UC_X86_REG_SS);

    uint32_t mxcsr = uc.ReadRegister<uint32_t>(UC_X86_REG_MXCSR);
    std::memcpy(&context.ExtendedRegisters[24], &mxcsr, 4);

    for (int i = 0; i < 8; i++) {
        std::vector<uint8_t> xmm = uc.ReadRegister(UC_X86_REG_XMM0 + i);
        if (xmm.size() == 16)
            std::memcpy(context.ExtendedRegisters + 160 + (i * 16), xmm.data(), 16);
    }

    return context;
}

/**
 * @brief Builds a caller context using the return address on the stack.
 * @return The synthesized caller context.
 */
CONTEXT64 ExceptionUnwinder::SynthesizeCallerContext() const {
    CONTEXT64 context = GetCONTEXT();
    context.Rip = process.unicornEngine->ReadMemory<uint64_t>(context.Rsp);
    context.Rsp += 8;
    return context;
}

/**
 * @brief Executes a 64-bit funclet with three register arguments.
 * @param funcletAddr Guest address of the funclet.
 * @param rcx First argument.
 * @param rdx Second argument.
 * @param r8 Third argument.
 * @return The value returned in RAX.
 */
uint64_t ExceptionUnwinder::CallFunclet(uint64_t funcletAddr, uint64_t rcx, uint64_t rdx, uint64_t r8) {
    process.InitializeMagicTraps();
    const uint64_t FUNCLET_RETURN_TRAP = static_cast<uint64_t>(MagicTrap::FuncletReturn);
    auto& uc = *process.unicornEngine;
    uc.WriteMemory<uint8_t>(FUNCLET_RETURN_TRAP, 0x90);

    uint64_t savedRsp = uc.ReadRegister<uint64_t>(UC_X86_REG_RSP);
    uint64_t savedRbp = uc.ReadRegister<uint64_t>(UC_X86_REG_RBP);

    uint64_t sp = savedRsp;
    sp &= ~0xFULL;
    sp -= 32;
    sp -= 8;

    uc.WriteMemory<uint64_t>(sp, FUNCLET_RETURN_TRAP);

    uc.WriteRegister(UC_X86_REG_RSP, sp);
    uc.WriteRegister(UC_X86_REG_RCX, rcx);
    uc.WriteRegister(UC_X86_REG_RDX, rdx);
    uc.WriteRegister(UC_X86_REG_R8, r8);

    uc.Start(funcletAddr, FUNCLET_RETURN_TRAP, 0, 0);

    uint64_t result = uc.ReadRegister<uint64_t>(UC_X86_REG_RAX);

    uc.WriteRegister(UC_X86_REG_RSP, savedRsp);
    uc.WriteRegister(UC_X86_REG_RBP, savedRbp);

    return result;
}

/**
 * @brief Executes a 32-bit funclet with register and stack arguments.
 * @param funcletAddr Guest address of the funclet.
 * @param ebpValue Frame pointer to use, or zero to retain it.
 * @param ecx Value to place in ECX.
 * @param stackArgs Arguments to place on the stack.
 * @return The value returned in EAX.
 */
uint32_t ExceptionUnwinder::CallFunclet32(uint64_t funcletAddr, uint32_t ebpValue, uint32_t ecx, const std::vector<uint32_t>& stackArgs) {
    process.InitializeMagicTraps();
    const uint64_t FUNCLET_RETURN_TRAP = static_cast<uint64_t>(MagicTrap::FuncletReturn);
    auto& uc = *process.unicornEngine;
    uc.WriteMemory<uint8_t>(FUNCLET_RETURN_TRAP, 0x90);

    uint32_t savedEsp = uc.ReadRegister<uint32_t>(UC_X86_REG_ESP);
    uint32_t savedEbp = uc.ReadRegister<uint32_t>(UC_X86_REG_EBP);

    uint32_t sp = savedEsp;

    for (auto it = stackArgs.rbegin(); it != stackArgs.rend(); ++it) {
        sp -= 4;
        uc.WriteMemory<uint32_t>(sp, *it);
    }

    sp -= 4;
    uc.WriteMemory<uint32_t>(sp, static_cast<uint32_t>(FUNCLET_RETURN_TRAP));

    uc.WriteRegister(UC_X86_REG_ESP, sp);
    uc.WriteRegister(UC_X86_REG_ECX, ecx);

    if (ebpValue != 0)
        uc.WriteRegister(UC_X86_REG_EBP, ebpValue);

    uc.Start(funcletAddr, FUNCLET_RETURN_TRAP, 0, 0);

    uint32_t result = uc.ReadRegister<uint32_t>(UC_X86_REG_EAX);

    uc.WriteRegister(UC_X86_REG_ESP, savedEsp);
    uc.WriteRegister(UC_X86_REG_EBP, savedEbp);

    return result;
}

/**
 * @brief Executes a guest callback and restores the saved context when it returns.
 * @param callback Guest address of the callback.
 * @param args Arguments passed to the callback.
 * @param escaped Receives whether execution escaped the callback, if non-null.
 * @return The callback result, or zero if absent or escaped.
 */
uint64_t ExceptionUnwinder::CallGuestCallback(uint64_t callback, const std::vector<uint64_t>& args, bool* escaped) {
    if (escaped) *escaped = false;
    if (!callback) return 0;
    process.InitializeMagicTraps();
    const uint64_t trap = static_cast<uint64_t>(MagicTrap::FuncletReturn);
    auto& uc = *process.unicornEngine;
    uc.WriteMemory<uint8_t>(trap, 0x90);
    uc_context* rawSaved = nullptr;
    if (uc_context_alloc(uc.uc.get(), &rawSaved) != UC_ERR_OK || !rawSaved)
        throw UnicornEngineException("CallGuestCallback: failed to allocate saved uc_context", UC_ERR_NOMEM);

    std::unique_ptr<uc_context, void(*)(uc_context*)> saved(rawSaved, [](uc_context* ctx) {
        if (ctx) uc_free(ctx);
    });
    uc_context_save(uc.uc.get(), saved.get());

    uint64_t entrySp = 0;

    if (process.Is64Mode()) {
        uint64_t rsp = uc.ReadRegister<uint64_t>(UC_X86_REG_RSP);
        rsp = (rsp & ~0xFULL) - 32 - 8;
        uc.WriteMemory<uint64_t>(rsp, trap);
        uc.WriteRegister(UC_X86_REG_RSP, rsp);
        entrySp = rsp;
        const uc_x86_reg regs[] = {UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9};
        for (size_t i = 0; i < args.size() && i < 4; ++i) uc.WriteRegister(regs[i], args[i]);
        for (size_t i = 4; i < args.size(); ++i) uc.WriteMemory<uint64_t>(rsp + 40 + (i - 4) * 8, args[i]);
    } else {
        uint32_t esp = uc.ReadRegister<uint32_t>(UC_X86_REG_ESP);
        for (auto it = args.rbegin(); it != args.rend(); ++it) { esp -= 4; uc.WriteMemory<uint32_t>(esp, static_cast<uint32_t>(*it)); }
        esp -= 4; uc.WriteMemory<uint32_t>(esp, static_cast<uint32_t>(trap));
        uc.WriteRegister(UC_X86_REG_ESP, esp);
        entrySp = esp;
    }
    uint64_t currentAddr = callback;
    bool didEscape = false;

    for (int guard = 0; guard < 1000000; ++guard) {
        try {
            uc.Start(currentAddr, trap, 0, 0);
        } catch (UnicornEngineException&) {
            if (!process.processInfo.lastHookHandled) throw;
        }

        process.processInfo.lastHookHandled = false;

        uint64_t ip = process.Is64Mode() ? uc.ReadRegister<uint64_t>(UC_X86_REG_RIP) : uc.ReadRegister<uint32_t>(UC_X86_REG_EIP);
        uint64_t sp = process.Is64Mode() ? uc.ReadRegister<uint64_t>(UC_X86_REG_RSP) : uc.ReadRegister<uint32_t>(UC_X86_REG_ESP);

        if (ip == trap) break;

        if (process.processInfo.programExited) {
            didEscape = true;
            break;
        }

        if (sp > entrySp) {
            didEscape = true;
            break;
        }

        if (process.windowsSystem && process.windowsSystem->stopRequested) {
            didEscape = true;
            break;
        }

        currentAddr = ip;
    }

    if (didEscape) {
        if (escaped) *escaped = true;
        else process.LogProcess(LogLevel::Warning, std::format(
            "CallGuestCallback: callback 0x{:X} never returned - a guest exception raised inside it was handled in an outer frame. Continuing at the guest's own resume point.", callback));

        return 0;
    }

    uint64_t result = uc.ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX));
    uc_context_restore(uc.uc.get(), saved.get());
    return result;
}

/**
 * @brief Initializes unwind state and continues exception unwinding.
 * @param targetFrame Destination frame for the unwind.
 * @param targetIp Instruction pointer at the destination.
 * @param exceptionRecordPtr Guest address of the exception record, or zero.
 * @param returnValue Return value for the destination context.
 * @param contextRecordPtr Guest address of the context record.
 */
void ExceptionUnwinder::PerformUnwind(uint64_t targetFrame, uint64_t targetIp, uint64_t exceptionRecordPtr, uint64_t returnValue, uint64_t contextRecordPtr) {
    auto& state = process.processInfo.unwindState;

    state.active = true;
    state.targetFrame = targetFrame;
    state.targetIp = targetIp;

    state.returnValue = returnValue;
    state.contextRecordPtr = contextRecordPtr;
    state.exceptionRecordPtr = exceptionRecordPtr;

    if (exceptionRecordPtr != 0) {
        __EXCEPTION_RECORD64 exRec = process.unicornEngine->ReadMemory<__EXCEPTION_RECORD64>(exceptionRecordPtr);
        exRec.ExceptionFlags |= 0x2; // EXCEPTION_UNWINDING

        process.unicornEngine->WriteMemory(exceptionRecordPtr, exRec);
    }

    state.currentContext = process.unicornEngine->ReadMemory<CONTEXT64>(contextRecordPtr);

    ExceptionDispatcher(process).ContinueUnwind();

    process.processInfo.isContextSwitching = true;
}

/**
 * @brief Runs the pending C++ catch funclet and resumes at its continuation.
 */
void ExceptionUnwinder::ResumeCxxCatch() {
    if (process.Is64Mode()) {
        auto& pending = process.processInfo.pendingCxxCatch;

        uint64_t result = CallFunclet(pending.handlerFuncletAddr, pending.establisherFrame, 0, 0);

        uint64_t continuationAddr = result;
        if (result < pending.numContinuations)
            continuationAddr = pending.continuationAddr[result];

        process.LogProcess(LogLevel::Info, std::format("__CxxFrameHandler4: Catch funclet returned. Resuming at 0x{:X}", continuationAddr));

        pending.establisherFrame = 0;

        process.unicornEngine->WriteRegister(UC_X86_REG_RIP, continuationAddr);
        return;
    }

    auto& pending = process.processInfo.pendingCxxCatch32;

    uint32_t maxState = process.unicornEngine->ReadMemory<uint32_t>(pending.funcInfoAddr + 4);
    uint32_t unwindMapAddr = process.unicornEngine->ReadMemory<uint32_t>(pending.funcInfoAddr + 8);

    int32_t s = process.unicornEngine->ReadMemory<int32_t>(pending.establisherNode + 8);

    while (s > pending.targetState) {
        if (unwindMapAddr == 0 || s < 0 || s >= static_cast<int32_t>(maxState)) {
            process.LogProcess(LogLevel::Fatal, std::format("ResumeCxxCatch (x86): state {} out of range [0,{}) - aborting local cleanup.", s, maxState));
            break;
        }

        uint32_t entryAddr = unwindMapAddr + static_cast<uint32_t>(s) * 8;
        int32_t toState = process.unicornEngine->ReadMemory<int32_t>(entryAddr);
        uint32_t action = process.unicornEngine->ReadMemory<uint32_t>(entryAddr + 4);

        if (toState >= s) {
            process.LogProcess(LogLevel::Fatal, std::format("ResumeCxxCatch (x86): non-decreasing toState ({} -> {}) - corrupt unwind map, aborting local cleanup.", s, toState));
            break;
        }

        process.unicornEngine->WriteMemory<int32_t>(pending.establisherNode + 8, toState);

        if (action != 0) {
            process.LogProcess(LogLevel::Info, std::format("__CxxFrameHandler3: Running cleanup for state {} at 0x{:X}", s, action));
            CallFunclet32(action, pending.frameBase, 0, {});
        }

        s = toState;
    }

    process.unicornEngine->WriteMemory<int32_t>(pending.establisherNode + 8, pending.targetState);

    uint32_t continuationAddr = CallFunclet32(pending.handlerFuncletAddr, pending.frameBase, 0, {});

    process.LogProcess(LogLevel::Info, std::format("__CxxFrameHandler3: Catch funclet returned. Resuming at 0x{:X}", continuationAddr));

    pending.establisherNode = 0;

    process.unicornEngine->WriteRegister(UC_X86_REG_EIP, continuationAddr);
}

/**
 * @brief Resolves the establisher frame from unwind information and a context.
 * @param unwindInfo Initial unwind information.
 * @param pUnwindInfo Guest address of the initial unwind information.
 * @param context Register context used to resolve the frame.
 * @return The establisher frame address.
 */
uint64_t ExceptionUnwinder::GetEstablisherFrame(const UNWIND_INFO& unwindInfo, uint64_t pUnwindInfo, const CONTEXT64& context) {
    UNWIND_INFO info = unwindInfo;
    uint64_t infoAddr = pUnwindInfo;

    constexpr uint32_t kMaxUnwindChainDepth = 32;
    for (uint32_t depth = 0; (info.Flags & UNW_FLAG_CHAININFO) && depth < kMaxUnwindChainDepth; ++depth) {
        uint64_t endOfUnwindInfo = infoAddr + 4 + Utils::AlignUp(2 * info.CountOfCodes, 4);
        RUNTIME_FUNCTION chained = process.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(endOfUnwindInfo);

        infoAddr = process.processInfo.peInfo.imageBase + chained.UnwindInfoAddress;
        info = ExceptionDispatcher::ReadUnwindInfo(process, process.processInfo.peInfo.imageBase, chained.UnwindInfoAddress);
    }

    if (info.FrameRegister == 0)
        return context.Rsp;

    return process.GetContextRegister(context, info.FrameRegister) - static_cast<uint64_t>(info.FrameOffset * 16);
}

/**
 * @brief Reads the return address at the current stack pointer.
 * @return The guest return address.
 */
uint64_t ExceptionUnwinder::ExtractReturnAddress() const {
    return process.Is64Mode()
        ? process.GetEngine()->ReadMemory<uint64_t>(process.GetEngine()->ReadRegister<uint64_t>(UC_X86_REG_RSP))
        : static_cast<uint64_t>(process.GetEngine()->ReadMemory<uint32_t>(process.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_ESP)));
}
