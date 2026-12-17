#include <torito/System/Process/ExceptionDispatcher.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>

/**
 * @brief Constructs the ExceptionDispatcher.
 * @param process The associated WindowsProcess.
 */
ExceptionDispatcher::ExceptionDispatcher(WindowsProcess& process) : process(process) {}

/**
 * @brief Calls the next handler in the active vectored dispatch phase's snapshot.
 * @return True if a handler call was set up, false if the snapshot is exhausted.
 */
bool ExceptionDispatcher::CallNextVectoredHandler() {
	auto& av = process.processInfo.activeVectored;

	if (av.nextIndex >= av.handlerSnapshot.size())
		return false;

	uint64_t handlerAddress = av.handlerSnapshot[av.nextIndex++];
	uint64_t trap = static_cast<uint64_t>(MagicTrap::VectoredReturn);

	// PVECTORED_EXCEPTION_HANDLER/PVECTORED_CONTINUE_HANDLER/LPTOP_LEVEL_EXCEPTION_FILTER all
	// share the same signature: LONG CALLBACK Handler(PEXCEPTION_POINTERS ExceptionInfo)
	if (process.Is64Mode()) {
		process.unicornEngine->WriteRegister(UC_X86_REG_RCX, av.pExceptionPointers);

		// Always rebuild from savedSp, never from the current SP: a handler that returned
		// CONTINUE_SEARCH may have clobbered its own frame, and the next call must not inherit that
		uint64_t rsp = av.savedSp;
		rsp &= ~0xFULL;
		rsp -= 32;
		rsp -= 8;

		process.unicornEngine->WriteMemory(rsp, trap);
		process.unicornEngine->WriteRegister(UC_X86_REG_RSP, rsp);
		process.unicornEngine->WriteRegister(UC_X86_REG_RBP, rsp);
		process.unicornEngine->WriteRegister(UC_X86_REG_RIP, handlerAddress);
	}

	else {
		// stdcall, one 4-byte stack arg; the handler executes "ret 4"
		uint32_t sp = static_cast<uint32_t>(av.savedSp);

		sp -= 4;
		process.unicornEngine->WriteMemory<uint32_t>(sp, static_cast<uint32_t>(av.pExceptionPointers));

		sp -= 4;
		process.unicornEngine->WriteMemory<uint32_t>(sp, static_cast<uint32_t>(trap));

		process.unicornEngine->WriteRegister(UC_X86_REG_ESP, sp);
		process.unicornEngine->WriteRegister(UC_X86_REG_EIP, static_cast<uint32_t>(handlerAddress));
	}

	return true;
}

/**
 * @brief Finishes an x64 unwind once the target frame has been reached: honours STATUS_UNWIND_CONSOLIDATE, writes the final context back to the caller's ContextRecord and physically restores the CPU to it.
 */
void ExceptionDispatcher::CompleteUnwindToTarget() {
	auto& state = process.processInfo.unwindState;

	CONTEXT64 context = state.currentContext;
	const uint64_t contextRecordPtr = state.contextRecordPtr;
	const uint64_t exceptionRecordPtr = state.exceptionRecordPtr;

	// Set return value
	if (state.returnValue != 0)
		context.Rax = state.returnValue;

	// Set IP to target
	context.Rip = state.targetIp;

	state.active = false;
	state.targetFrameReached = false;

	if (exceptionRecordPtr != 0) {
		__EXCEPTION_RECORD64 exRec = process.unicornEngine->ReadMemory<__EXCEPTION_RECORD64>(exceptionRecordPtr);

		if (exRec.ExceptionCode == STATUS_UNWIND_CONSOLIDATE && exRec.NumberParameters >= 1 && exRec.ExceptionInformation[0] != 0) {
			process.LogProcess(LogLevel::Info, std::format(
				"RtlUnwindEx: STATUS_UNWIND_CONSOLIDATE - calling consolidate callback 0x{:X}", exRec.ExceptionInformation[0]));

			bool escaped = false;
			uint64_t continuation = process.CallGuestCallback(exRec.ExceptionInformation[0], { exceptionRecordPtr }, &escaped);

			if (escaped) {
				process.LogProcess(LogLevel::Info,
					"RtlUnwindEx: consolidate callback did not return - its own exception was handled in an outer frame; leaving the guest at that handler.");

				return;
			}

			if (continuation != 0) {
				context.Rip = continuation;
				process.LogProcess(LogLevel::Info, std::format("RtlUnwindEx: Consolidate callback resolved continuation 0x{:X}", continuation));
			}

			else
				process.LogProcess(LogLevel::Warning, "RtlUnwindEx: Consolidate callback returned 0; falling back to TargetIp.");
		}
	}

	// Write back to the ContextRecord provided by the caller of RtlUnwindEx
	if (contextRecordPtr != 0)
		process.unicornEngine->WriteMemory(contextRecordPtr, context);

	// Physically restore CPU state to jump there
	process.unicornEngine->WriteRegister(UC_X86_REG_RIP, context.Rip);
	process.unicornEngine->WriteRegister(UC_X86_REG_RSP, context.Rsp);
	process.unicornEngine->WriteRegister(UC_X86_REG_RBX, context.Rbx);
	process.unicornEngine->WriteRegister(UC_X86_REG_RBP, context.Rbp);
	process.unicornEngine->WriteRegister(UC_X86_REG_RSI, context.Rsi);
	process.unicornEngine->WriteRegister(UC_X86_REG_RDI, context.Rdi);
	process.unicornEngine->WriteRegister(UC_X86_REG_R12, context.R12);
	process.unicornEngine->WriteRegister(UC_X86_REG_R13, context.R13);
	process.unicornEngine->WriteRegister(UC_X86_REG_R14, context.R14);
	process.unicornEngine->WriteRegister(UC_X86_REG_R15, context.R15);
	process.unicornEngine->WriteRegister(UC_X86_REG_RAX, context.Rax);
}

/**
 * @brief Continues unwinding the stack for SEH until the target frame is reached, executing handlers on the way.
 */
void ExceptionDispatcher::ContinueUnwind() {
	auto& state = process.processInfo.unwindState;
	CONTEXT64& context = state.currentContext;

	bool isResumedFrame = false;
	constexpr uint32_t kMaxStackFrames = 1024;

	for (uint32_t frameDepth = 0; frameDepth < kMaxStackFrames; ++frameDepth) {
		if (context.Rip == 0) {
			process.LogProcess(LogLevel::Fatal, "RtlUnwindEx: Reached top of stack (RIP=0).");
			state.active = false;
			process.processInfo.programExited = true;
			process.GetEngine()->Stop();
			return;
		}

		if (context.Rip == process.windowsSystem->sehAddress) {
			if (process.processInfo.activeSeh64.workingContext.Rip == 0) {
				process.LogProcess(LogLevel::Fatal, "RtlUnwindEx: Unwound past a dispatched handler with no saved context.");
				state.active = false;
				process.processInfo.programExited = true;
				process.GetEngine()->Stop();

				return;
			}

			context = process.processInfo.activeSeh64.workingContext;
			isResumedFrame = true;
		}

		// Every frame walked here is a parent frame: RIP is a return address, which may point just past the
		// end of the call's function, so the lookup has to use the address of the call instruction itself
		uint64_t lookupRip = isResumedFrame ? context.Rip : context.Rip - 1;
		isResumedFrame = false;

		uint64_t imageBase = 0;
		uint64_t runtimeFuncStart = 0;
		uint64_t runtimeFuncSize = 0;
		bool moduleFound = process.ResolveModuleForRip(lookupRip, imageBase, runtimeFuncStart, runtimeFuncSize);

		uint64_t ripRva = lookupRip - imageBase;
		uint64_t runtimeFuncAddr = 0;
		uint32_t runtimeFuncCount = moduleFound ? static_cast<uint32_t>(runtimeFuncSize / sizeof(RUNTIME_FUNCTION)) : 0;

		uint32_t unwindInfoRva = 0;

		// Find the address of the runtime function to use
		for (uint32_t i = 0; i < runtimeFuncCount; i++) {
			runtimeFuncAddr = imageBase + runtimeFuncStart + (i * sizeof(RUNTIME_FUNCTION));
			RUNTIME_FUNCTION func = process.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(runtimeFuncAddr);

			if (func.BeginAddress <= ripRva && func.EndAddress > ripRva) {
				unwindInfoRva = func.UnwindInfoAddress;

				break;
			}

			// Reset if not found
			runtimeFuncAddr = 0;
		}

		// Handle Leaf Functions
		if (unwindInfoRva == 0) {
			uint64_t retAddr = process.unicornEngine->ReadMemory<uint64_t>(context.Rsp);

			context.Rip = retAddr;
			context.Rsp += 8;

			continue;
		}

		UNWIND_INFO unwindInfo = ReadUnwindInfo(process, imageBase, unwindInfoRva);

		// Calculate Frame for Collision Check
		uint64_t establisherFrame = process.GetEstablisherFrame(unwindInfo, imageBase + unwindInfoRva, context);

		// If the establisher frame is the target frame, mark it as reached
		if (state.active && establisherFrame == state.targetFrame) {
			process.LogProcess(LogLevel::Info, "RtlUnwindEx: Target Frame reached. Marking for completion.");
			state.targetFrameReached = true;

			if (state.exceptionRecordPtr != 0) {
				__EXCEPTION_RECORD64 exRec = process.unicornEngine->ReadMemory<__EXCEPTION_RECORD64>(state.exceptionRecordPtr);
				exRec.ExceptionFlags |= 0x20; // EXCEPTION_TARGET_UNWIND
				process.unicornEngine->WriteMemory(state.exceptionRecordPtr, exRec);
			}
		}

		// Check for Handlers (following UNW_FLAG_CHAININFO chains)
		uint64_t handlerFunc = 0;
		uint64_t handlerData = 0;

		if (ResolveLanguageHandler(process, imageBase, unwindInfoRva, handlerFunc, handlerData)) {
			process.LogProcess(LogLevel::Info, std::format("RtlUnwindEx: Executing Handler at current frame (RIP: 0x{:X})", context.Rip));

			process.unicornEngine->WriteMemory(state.contextRecordPtr, context);

			// Setup Dispatcher Context
			DISPATCHER_CONTEXT64 disp = {};

			disp.ControlPc = context.Rip;
			disp.ImageBase = imageBase;
			disp.FunctionEntry = runtimeFuncAddr;

			disp.EstablisherFrame = establisherFrame;
			disp.TargetIp = state.targetIp;
			disp.ContextRecord = state.contextRecordPtr;
			disp.LanguageHandler = handlerFunc;

			disp.HandlerData = handlerData;

			uint64_t pDisp = process.heapManager64->Allocate(process.processInfo.config.heap.address64, sizeof(DISPATCHER_CONTEXT64));
			if (!pDisp) {
				process.LogProcess(LogLevel::Fatal, "RtlUnwindEx: failed to allocate DISPATCHER_CONTEXT64 on heap.");
				state.active = false;
				process.processInfo.programExited = true;
				process.GetEngine()->Stop();
				return;
			}
			process.unicornEngine->WriteMemory(pDisp, disp);

			// Update the ContextRecord in memory so the handler sees current state
			process.unicornEngine->WriteMemory(state.contextRecordPtr, context);

			// Setup arguments for the handler
			process.unicornEngine->WriteRegister(UC_X86_REG_RCX, state.exceptionRecordPtr);
			process.unicornEngine->WriteRegister(UC_X86_REG_RDX, establisherFrame);
			process.unicornEngine->WriteRegister(UC_X86_REG_R8, state.contextRecordPtr);
			process.unicornEngine->WriteRegister(UC_X86_REG_R9, pDisp);

			// Setup Stack
			uint64_t rsp = process.unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RSP);

			rsp &= ~0xF;
			rsp -= 32;
			rsp -= 8;

			// Push the trap address
			process.unicornEngine->WriteMemory(rsp, static_cast<uint64_t>(process.windowsSystem->sehAddress));

			// Write stack registers, and jump to the handler
			process.unicornEngine->WriteRegister(UC_X86_REG_RBP, rsp);
			process.unicornEngine->WriteRegister(UC_X86_REG_RSP, rsp);

			process.unicornEngine->WriteRegister(UC_X86_REG_RIP, handlerFunc);

			return;
		}

		// If it's the target frame but no handler (or handler finished), restore context
		if (state.targetFrameReached) {
			process.LogProcess(LogLevel::Info, "RtlUnwindEx: Target Frame reached (no handler). Restoring context.");

			CompleteUnwindToTarget();
			return;
		}

		// If no handler are found, or the handler is done, step to the parent
		VirtualUnwind(imageBase, unwindInfo, imageBase + unwindInfoRva, context);

		if (context.Rip == 0) {
			process.LogProcess(LogLevel::Fatal, "RtlUnwindEx: Reached top of stack (RIP=0).");
			state.active = false;
			process.processInfo.programExited = true;
			process.GetEngine()->Stop();

			return;
		}
	}

	process.LogProcess(LogLevel::Fatal, "RtlUnwindEx: stack frame depth limit exceeded - aborting unwind.");
	state.active = false;
	process.processInfo.programExited = true;
	process.GetEngine()->Stop();
}

/**
 * @brief Top-level first-chance exception dispatch: Vectored Exception Handlers, then SEH, then Vectored Continue Handlers, then the stored SetUnhandledExceptionFilter filter.
 * @param tid The Thread ID.
 * @param exceptionCode The exception code.
 * @param exceptionAddress The memory address where the exception occurred.
 * @param flags The exception flags.
 * @param args Additional arguments for the exception.
 * @return True if the exception was handled or a handler call is in flight, false if unhandled.
 */
bool ExceptionDispatcher::DispatchException(uint32_t tid, uint32_t exceptionCode, uint64_t exceptionAddress, uint32_t flags, const std::vector<uint64_t>& args) {
	auto& av = process.processInfo.activeVectored;

	// Save the dispatch parameters unconditionally - OnSehSearchExhausted needs them even when
	// the VEH list is empty and no guest structures get allocated here
	av.tid = tid;
	av.exceptionCode = exceptionCode;
	av.exceptionAddress = exceptionAddress;
	av.flags = flags;
	av.args = args;
	av.pExceptionPointers = 0;
	av.pExceptionRecord = 0;
	av.pContextRecord = 0;

	bool vehEligible = av.phase == ProcessInfo::ActiveVectoredDispatch::Phase::Inactive
		&& !process.processInfo.unwindState.active
		&& !process.processInfo.vectoredExceptionHandlers.empty();

	if (vehEligible) {
		PopulateVectoredStructures(process, exceptionCode, exceptionAddress, flags, args);

		av.handlerSnapshot.clear();
		for (auto& entry : process.processInfo.vectoredExceptionHandlers)
			av.handlerSnapshot.push_back(entry.handlerAddress);

		av.nextIndex = 0;
		av.savedSp = process.Is64Mode()
			? process.unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RSP)
			: static_cast<uint64_t>(process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP));
		av.phase = ProcessInfo::ActiveVectoredDispatch::Phase::Veh;

		CallNextVectoredHandler();
		return true;
	}

	bool handled = DispatchSoftwareSEH(tid, exceptionCode, exceptionAddress, flags, args);
	if (handled)
		return true;

	return OnSehSearchExhausted();
}

/**
 * @brief Dispatches a hardware SEH exception.
 * @param tid The thread ID where the exception occurred.
 * @param ex The UnicornEngineException object.
 * @return True if the exception was handled, false otherwise.
 */
bool ExceptionDispatcher::DispatchHardwareSEH(uint32_t tid, UnicornEngineException& ex) {
	// Read instruction pointer
	uint64_t rip = process.Is64Mode() ? process.unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : static_cast<uint64_t>(process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));

	// Get the Windows exception code. ex.code is a uc_err, so it must be translated before being compared
	// against a Win32 exception code
	uint32_t exceptionCode = process.TranslateErrorCode(ex.code);

	// The faulting address is captured by the invalid-memory hook installed in SetupDispatcher
	uint64_t faultAddress = process.processInfo.lastFaultAddress;

	std::vector<uint64_t> args;

	if (exceptionCode == EXCEPTION_ACCESS_VIOLATION) {
		args.push_back((ex.code == UC_ERR_WRITE_UNMAPPED || ex.code == UC_ERR_WRITE_PROT) ? 1 : 0);
		args.push_back(faultAddress);
	}

	return DispatchException(tid, exceptionCode, rip, 0, args);
}

/**
 * @brief Sets up and jumps to the x86 SEH search-pass call for one FS:0 node - shared by the initial dispatch (DispatchSoftwareSEH) and the continue-search loop in RegisterSehTrapHook.
 * @param node Guest address of the EXCEPTION_REGISTRATION_RECORD (FS:0 node) to call.
 * @return True if a handler call was set up, false for the 0 or 0xFFFFFFFF chain sentinel.
 */
bool ExceptionDispatcher::DispatchSehHandler32(uint32_t node) {
	if (node == 0xFFFFFFFF || node == 0)
		return false;

	uint32_t handlerFunc = process.unicornEngine->ReadMemory<uint32_t>(node + 4);
	auto& seh = process.processInfo.activeSeh32;

	uint32_t prevLink = process.unicornEngine->ReadMemory<uint32_t>(node);
	process.LogProcess(LogLevel::Info, std::format("SEH32: Dispatching to handler at 0x{:X} (Frame: 0x{:X}, prev: 0x{:X})", handlerFunc, node, prevLink));

	uint32_t stackPtr = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP);

	// Push ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext (x86 handlers reuse
	// the ContextRecord pointer as DispatcherContext - matches real _except_handler3/4's signature)
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, static_cast<uint32_t>(seh.pContextRecord));
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, static_cast<uint32_t>(seh.pContextRecord));
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, node);
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, static_cast<uint32_t>(seh.pExceptionRecord));

	// Return Address (trap)
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, process.windowsSystem->sehAddress);

	process.unicornEngine->WriteRegister(UC_X86_REG_ESP, stackPtr);
	process.unicornEngine->WriteRegister(UC_X86_REG_EIP, handlerFunc);

	seh.currentNode = node;
	return true;
}

/**
 * @brief Dispatches a software SEH exception.
 * @param tid The thread ID where the exception occurred.
 * @param exceptionCode The exception code.
 * @param exceptionAddress The address where the exception occurred.
 * @param flags The exception flags.
 * @param args The exception arguments.
 * @return True if the exception was handled, false otherwise.
 */
bool ExceptionDispatcher::DispatchSoftwareSEH(uint32_t tid, uint32_t exceptionCode, uint64_t exceptionAddress, uint32_t flags, const std::vector<uint64_t>& args) {

	/**
	 * @brief Dispatches the software x86 SEH exception.
	 * @return True if a handler call was set up, false otherwise.
	 */
	auto DispatchSoftwareSEH32 = [&]() -> bool {
		uint32_t currentEip = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP);

		process.LogProcess(LogLevel::Warning, std::format("Exception 0x{:X} at EIP: 0x{:X}. Dispatching SEH...", exceptionCode, currentEip));

		uint64_t hHeap = process.processInfo.config.heap.address32;
		uint64_t pExceptionRecord = process.heapManager32->Allocate(hHeap, sizeof(EXCEPTION_RECORD32_));
		if (!pExceptionRecord)
			return false;

		EXCEPTION_RECORD32_ rec{};
		rec.ExceptionCode = exceptionCode;
		rec.ExceptionFlags = flags;
		rec.ExceptionRecord = 0;
		rec.ExceptionAddress = static_cast<uint32_t>(exceptionAddress);
		rec.NumberParameters = static_cast<uint32_t>(std::min<size_t>(args.size(), EXCEPTION_MAXIMUM_PARAMETERS));

		for (size_t i = 0; i < args.size() && i < EXCEPTION_MAXIMUM_PARAMETERS; i++)
			rec.ExceptionInformation[i] = static_cast<uint32_t>(args[i]);

		process.unicornEngine->WriteMemory(pExceptionRecord, rec);

		uint64_t pContext = process.heapManager32->Allocate(hHeap, sizeof(CONTEXT32));
		if (!pContext)
			return false;

		// Save current CPU state to this memory address
		CONTEXT32 context{};
		context.ContextFlags = WOW64_CONTEXT_ALL;

		// Debug Registers
		context.Dr0 = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_DR0);  context.Dr1 = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_DR1);
		context.Dr2 = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_DR2);  context.Dr3 = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_DR3);
		context.Dr6 = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_DR6);  context.Dr7 = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_DR7);

		// Segment Registers
		context.SegGs = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_GS); context.SegFs = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_FS);
		context.SegEs = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ES); context.SegDs = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_DS);

		// Integer Registers
		context.Edi = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EDI);  context.Esi = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESI);
		context.Ebx = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EBX);  context.Edx = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EDX);
		context.Ecx = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ECX);  context.Eax = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EAX);

		// Control Registers
		context.Ebp = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EBP);  context.Eip = static_cast<uint32_t>(exceptionAddress);
		context.SegCs = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_CS); context.EFlags = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EFLAGS);
		context.Esp = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP);  context.SegSs = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_SS);

		// Extended Registers
		uint32_t mxcsr = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_MXCSR);
		if (mxcsr == 0)
			mxcsr = 0x1F80;

		memcpy(&context.ExtendedRegisters[24], &mxcsr, 4);

		for (int i = 0; i < 8; ++i) {
			std::vector<uint8_t> xmm(16);
			xmm = process.unicornEngine->ReadRegister(UC_X86_REG_XMM0 + i);

			memcpy(&context.ExtendedRegisters[160 + (i * 16)], xmm.data(), 16);
		}

		// Write context to memory
		process.unicornEngine->WriteMemory(pContext, context);

		WindowsThread* thread = process.GetThread(tid);
		if (!thread) {
			process.LogProcess(LogLevel::Fatal, std::format("SEH32: thread {} not found during dispatch.", tid));
			return false;
		}
		TEB32 teb = process.unicornEngine->ReadMemory<TEB32>(thread->tebAddress32);
		uint32_t sehHead = teb.NtTib.ExceptionList;

		// Validate the SEH chain head before proceeding
		try {
			process.unicornEngine->ReadMemory<uint32_t>(sehHead);

			// If the list is exhausted it's an unhandled crash
			if (sehHead == 0xFFFFFFFF) {
				process.LogProcess(LogLevel::Fatal, "SEH Chain exhausted or empty. Crash is unhandled.");
				return false;
			}
		}

		catch (...) {
			process.LogProcess(LogLevel::Fatal, std::format("Corrupted SEH Chain: Head 0x{:X} is unmapped.", sehHead));
			return false;
		}

		auto& seh = process.processInfo.activeSeh32;
		seh.pExceptionRecord = pExceptionRecord;
		seh.pContextRecord = pContext;

		return DispatchSehHandler32(sehHead);
	};

	/**
	 * @brief Dispatches the software x64 SEH exception.
	 * @return True if a handler call was set up, false otherwise.
	 */
	auto DispatchSoftwareSEH64 = [&]() -> bool {
		// Save the current context and the working context (the one used to walk the stack)
		CONTEXT64 originalContext = process.GetCONTEXT();
		CONTEXT64 workingContext = originalContext;

		process.LogProcess(LogLevel::Warning, std::format(
			"Exception 0x{:X} at RIP: 0x{:X}. Dispatching SEH... (RCX: 0x{:X}, R15: 0x{:X}, R8: 0x{:X}, RBX: 0x{:X}, FaultAddr: 0x{:X})",
			exceptionCode, exceptionAddress, originalContext.Rcx, originalContext.R15, originalContext.R8,
			originalContext.Rbx, process.processInfo.lastFaultAddress));

		// Allocate structures on the heap and populate them
		uint64_t hHeap = process.processInfo.config.heap.address64;
		uint64_t pExceptionRecord = process.heapManager64->Allocate(hHeap, sizeof(__EXCEPTION_RECORD64));
		uint64_t pContextRecord = process.heapManager64->Allocate(hHeap, sizeof(CONTEXT64));
		if (!pExceptionRecord || !pContextRecord)
			return false;

		__EXCEPTION_RECORD64 exceptionRecord{};
		exceptionRecord.ExceptionCode = exceptionCode;
		exceptionRecord.ExceptionFlags = flags;
		exceptionRecord.ExceptionRecord = 0;
		exceptionRecord.ExceptionAddress = exceptionAddress;
		exceptionRecord.NumberParameters = static_cast<uint32_t>(std::min<size_t>(args.size(), EXCEPTION_MAXIMUM_PARAMETERS));

		for (size_t i = 0; i < args.size() && i < EXCEPTION_MAXIMUM_PARAMETERS; ++i)
			exceptionRecord.ExceptionInformation[i] = args[i];

		process.unicornEngine->WriteMemory(pExceptionRecord, exceptionRecord);
		process.unicornEngine->WriteMemory(pContextRecord, originalContext);

		// Start walking the stack to check for handlers
		bool isFaultingFrame = true;
		constexpr uint32_t kMaxStackFrames = 1024;

		for (uint32_t frameDepth = 0; frameDepth < kMaxStackFrames; ++frameDepth) {
			if (!isFaultingFrame && workingContext.Rip == 0) {
				process.LogProcess(LogLevel::Fatal, "SEH64: Reached top of stack without handler.");
				return false;
			}
			// The first frame is looked up with the faulting instruction's own RIP. Every frame after it is a
			// parent frame whose RIP is a return address, so the lookup must use the call instruction instead
			uint64_t lookupRip = isFaultingFrame ? workingContext.Rip : workingContext.Rip - 1;

			uint64_t imageBase = 0;
			uint64_t runtimeFuncStart = 0;
			uint64_t runtimeFuncSize = 0;
			bool moduleFound = process.ResolveModuleForRip(lookupRip, imageBase, runtimeFuncStart, runtimeFuncSize);

			uint64_t ripRva = lookupRip - imageBase;
			isFaultingFrame = false;

			// Lookup Runtime Function for the current RIP
			uint32_t runtimeFuncCount = moduleFound ? static_cast<uint32_t>(runtimeFuncSize / sizeof(RUNTIME_FUNCTION)) : 0;

			uint64_t runtimeFuncAddr = 0;
			uint32_t unwindInfoRva = 0;

			for (uint32_t i = 0; i < runtimeFuncCount; ++i) {
				uint64_t entryAddr = imageBase + runtimeFuncStart + (i * sizeof(RUNTIME_FUNCTION));
				RUNTIME_FUNCTION func = process.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(entryAddr);

				if (func.BeginAddress <= ripRva && func.EndAddress > ripRva) {
					unwindInfoRva = func.UnwindInfoAddress;
					runtimeFuncAddr = entryAddr;

					break;
				}
			}

			// If no unwind info it's a leaf function
			if (unwindInfoRva == 0) {
				// If no handler found and the top of the stack is reached, it's an unhandled crash
				if (workingContext.Rip == 0) {
					process.LogProcess(LogLevel::Fatal, "SEH64: Reached top of stack without handler.");
					return false;
				}

				// Simulate Leaf Unwind
				uint64_t retAddr = process.unicornEngine->ReadMemory<uint64_t>(workingContext.Rsp);

				workingContext.Rip = retAddr;
				workingContext.Rsp += 8;

				// Continue searching in the parent frame
				continue;
			}

			// Read UNWIND_INFO
			UNWIND_INFO unwindInfo = ReadUnwindInfo(process, imageBase, unwindInfoRva);

			// Check if this function has a handler (following UNW_FLAG_CHAININFO chains)
			uint64_t languageHandler = 0;
			uint64_t handlerData = 0;

			if (ResolveLanguageHandler(process, imageBase, unwindInfoRva, languageHandler, handlerData)) {
				// If the function has a handler, prepare the call to the handler and execute it
				process.LogProcess(LogLevel::Info, std::format("SEH64: Found handler in frame 0x{:X} (RIP: 0x{:X})", workingContext.Rsp, workingContext.Rip));

				// Calculate Establisher Frame
				uint64_t establisherFrame = process.GetEstablisherFrame(unwindInfo, imageBase + unwindInfoRva, workingContext);

				// Setup Dispatcher Context
				DISPATCHER_CONTEXT64 dispatcherContext{};

				dispatcherContext.ControlPc = workingContext.Rip;
				dispatcherContext.ImageBase = imageBase;
				dispatcherContext.FunctionEntry = runtimeFuncAddr;

				dispatcherContext.EstablisherFrame = establisherFrame;
				dispatcherContext.TargetIp = 0;
				dispatcherContext.ContextRecord = pContextRecord;

				dispatcherContext.LanguageHandler = languageHandler;
				dispatcherContext.HandlerData = handlerData;
				dispatcherContext.HistoryTable = 0;

				dispatcherContext.ScopeIndex = 0;

				uint64_t pDispatcherContext = process.heapManager64->Allocate(hHeap, sizeof(DISPATCHER_CONTEXT64));
				if (!pDispatcherContext)
					return false;
				process.unicornEngine->WriteMemory(pDispatcherContext, dispatcherContext);

				// Setup Registers for Handler Call
				process.unicornEngine->WriteRegister(UC_X86_REG_RCX, pExceptionRecord);
				process.unicornEngine->WriteRegister(UC_X86_REG_RDX, establisherFrame);
				process.unicornEngine->WriteRegister(UC_X86_REG_R8, pContextRecord);
				process.unicornEngine->WriteRegister(UC_X86_REG_R9, pDispatcherContext);

				// Align Stack and Setup Trap
				uint64_t currentRsp = process.unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RSP);

				currentRsp &= ~0xF;
				currentRsp -= 32;
				currentRsp -= 8;

				// Write a trap return address to prevent the handler from returning to the faulty instruction
				process.unicornEngine->WriteMemory(currentRsp, static_cast<uint64_t>(process.windowsSystem->sehAddress));

				// Set RSP and RBP to the new stack and jump to the handler
				process.unicornEngine->WriteRegister(UC_X86_REG_RSP, currentRsp);
				process.unicornEngine->WriteRegister(UC_X86_REG_RBP, currentRsp);
				process.unicornEngine->WriteRegister(UC_X86_REG_RIP, languageHandler);

				// Update active SEH tracking info for this thread
				process.processInfo.activeSeh64.pContextRecord = pContextRecord;
				process.processInfo.activeSeh64.pExceptionRecord = pExceptionRecord;
				process.processInfo.activeSeh64.workingContext = workingContext;

				return true;
			}

			// If no handler was found, unwind to the parent frame and continue searching
			process.LogProcess(LogLevel::Trace, std::format("SEH64: No handler in frame 0x{:X}. Unwinding...", workingContext.Rip));
			VirtualUnwind(imageBase, unwindInfo, imageBase + unwindInfoRva, workingContext);

			// Break if we reached the top of the stack
			if (workingContext.Rip == 0)
				return false;
		}

		process.LogProcess(LogLevel::Fatal, "SEH64: stack frame depth limit exceeded - treating as unhandled.");
		return false;
	};

	// Dispatch based on current mode
	if (process.Is64Mode())
		return DispatchSoftwareSEH64();

	else
		return DispatchSoftwareSEH32();
}

/**
 * @brief Calls the x86 unwind-pass handler for an FS:0 chain node.
 * @param node Guest address of the EXCEPTION_REGISTRATION_RECORD (FS:0 node) to call.
 * @return True if a handler call was set up, false if node is the unwind target frame.
 */
bool ExceptionDispatcher::DispatchUnwindFrame32(uint32_t node) {
	auto& state = process.processInfo.unwindState;

	if (node == static_cast<uint32_t>(state.targetFrame)) {
		process.LogProcess(LogLevel::Info, "RtlUnwind: Target Frame reached. Jumping to TargetIP.");

		uint32_t tebAddr = process.GetThread(process.GetCurrentThreadId())->tebAddress32;
		process.unicornEngine->WriteMemory<uint32_t>(tebAddr, node);

		process.unicornEngine->WriteRegister(UC_X86_REG_EIP, static_cast<uint32_t>(state.targetIp));
		process.unicornEngine->WriteRegister(UC_X86_REG_ESP, static_cast<uint32_t>(state.originalEsp + state.espAdjust));

		state.active = false;
		return false;
	}

	process.LogProcess(LogLevel::Info, std::format("RtlUnwind: Unwinding frame 0x{:X} -> Target 0x{:X}", node, state.targetFrame));

	uint32_t handlerFunc = process.unicornEngine->ReadMemory<uint32_t>(node + 4);
	uint32_t stackPtr = process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP);

	// Push ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext - the same
	// heap-allocated record/context are reused across every intervening frame in the chain
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, static_cast<uint32_t>(state.contextRecordPtr));
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, static_cast<uint32_t>(state.contextRecordPtr));
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, node);
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, static_cast<uint32_t>(state.exceptionRecordPtr));

	// Return Address (trap) - MagicTrap::SehReturn, distinct from the search-pass sehAddress trap
	stackPtr -= 4; process.unicornEngine->WriteMemory<uint32_t>(stackPtr, static_cast<uint32_t>(MagicTrap::SehReturn));

	process.unicornEngine->WriteRegister(UC_X86_REG_ESP, stackPtr);
	process.unicornEngine->WriteRegister(UC_X86_REG_EIP, handlerFunc);

	state.active = true;
	state.currentFrame = node;
	return true;
}

/**
 * @brief Looks up the RUNTIME_FUNCTION entry (if any) covering a given RIP, mirroring RtlLookupFunctionEntry.
 * @param proc The WindowsProcess instance.
 * @param controlPc The control/instruction pointer to look up.
 * @param imageBase Output parameter for the image base address.
 * @param entryGuestAddr Output parameter for the entry address.
 * @param unwindInfoRva Output parameter for the unwind info RVA.
 * @return True if a function entry was found, false otherwise.
 */
bool ExceptionDispatcher::LookupFunctionEntry(WindowsProcess& proc, uint64_t controlPc, uint64_t& imageBase, uint64_t& entryGuestAddr, uint32_t& unwindInfoRva) {
	imageBase = 0;
	entryGuestAddr = 0;
	unwindInfoRva = 0;

	for (const auto& [tableHandle, table] : proc.dynamicFunctionTables) {
		if (controlPc < table.rangeBase || controlPc >= table.rangeEnd) continue;

		uint64_t tableRva = controlPc - table.rangeBase;
		imageBase = table.rangeBase;

		for (uint32_t i = 0; i < table.entryCount; i++) {
			uint64_t entryAddr = table.functionTable + (i * sizeof(RUNTIME_FUNCTION));
			RUNTIME_FUNCTION func = proc.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(entryAddr);

			if (func.BeginAddress <= tableRva && func.EndAddress > tableRva) {
				entryGuestAddr = entryAddr;
				unwindInfoRva = func.UnwindInfoAddress;
				return true;
			}
		}

		return true;
	}

	uint64_t runtimeFuncStart = 0;
	uint64_t runtimeFuncSize = 0;
	bool moduleFound = proc.ResolveModuleForRip(controlPc, imageBase, runtimeFuncStart, runtimeFuncSize);

	if (!moduleFound)
		return false;

	uint64_t rva = controlPc - imageBase;
	uint32_t count = static_cast<uint32_t>(runtimeFuncSize / sizeof(RUNTIME_FUNCTION));

	for (uint32_t i = 0; i < count; i++) {
		uint64_t entryAddr = imageBase + runtimeFuncStart + (i * sizeof(RUNTIME_FUNCTION));
		RUNTIME_FUNCTION func = proc.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(entryAddr);

		if (func.BeginAddress <= rva && func.EndAddress > rva) {
			entryGuestAddr = entryAddr;
			unwindInfoRva = func.UnwindInfoAddress;
			break;
		}
	}

	return true;
}

/**
 * @brief Called once the SEH search has concluded unhandled; starts the Vectored Continue Handler phase, or calls the stored SetUnhandledExceptionFilter filter if the VCH list is empty.
 * @return True if a guest call was launched (caller must not terminate), false otherwise.
 */
bool ExceptionDispatcher::OnSehSearchExhausted() {
	auto& av = process.processInfo.activeVectored;

	if (process.processInfo.unwindState.active)
		return false;

	if (process.processInfo.vectoredContinueHandlers.empty() && process.processInfo.unhandledExceptionFilter == 0)
		return false;

	// The VEH phase may never have run (empty list) - allocate the guest structures now if so
	if (av.pExceptionPointers == 0)
		PopulateVectoredStructures(process, av.exceptionCode, av.exceptionAddress, av.flags, av.args);

	av.handlerSnapshot.clear();
	for (auto& entry : process.processInfo.vectoredContinueHandlers)
		av.handlerSnapshot.push_back(entry.handlerAddress);

	av.nextIndex = 0;
	av.savedSp = process.Is64Mode()
		? process.unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RSP)
		: static_cast<uint64_t>(process.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP));

	if (!av.handlerSnapshot.empty()) {
		av.phase = ProcessInfo::ActiveVectoredDispatch::Phase::Vch;
		CallNextVectoredHandler();
		return true;
	}

	// VCH list empty but a top-level filter is stored - call it directly via the same
	// single-entry-snapshot path (LPTOP_LEVEL_EXCEPTION_FILTER shares the vectored handler signature)
	av.phase = ProcessInfo::ActiveVectoredDispatch::Phase::UnhandledFilter;
	av.handlerSnapshot = { process.processInfo.unhandledExceptionFilter };
	av.nextIndex = 0;

	CallNextVectoredHandler();
	return true;
}

/**
 * @brief Reads the UNWIND_INFO structure for a function from the process's memory.
 * @param proc The WindowsProcess to read from.
 * @param imageBase The base address of the module.
 * @param unwindInfoRva The RVA of the UNWIND_INFO structure.
 * @return The UNWIND_INFO structure.
 */
UNWIND_INFO ExceptionDispatcher::ReadUnwindInfo(WindowsProcess& proc, uint64_t imageBase, uint64_t unwindInfoRva) {
	return proc.unicornEngine->ReadMemory<UNWIND_INFO>(imageBase + unwindInfoRva);
}

/**
 * @brief Registers the SEH trap hook to catch and handle unwinds.
 */
void ExceptionDispatcher::RegisterSehTrapHook() {
	WindowsProcess& proc = this->process;

	proc.unicornEngine->AddCodeHook(proc.windowsSystem->sehAddress, proc.windowsSystem->sehAddress, [&proc](uint64_t address, uint32_t size) {
		proc.GetEngine()->Stop();

		// x64 SEH
		if (proc.Is64Mode()) {
			if (proc.processInfo.unwindState.active) {
				try {
					proc.LogProcess(LogLevel::Info, "SEH64: Unwind Handler returned. Continuing unwind...");
					
					auto& state = proc.processInfo.unwindState;
					
					if (state.targetFrameReached) {
						proc.LogProcess(LogLevel::Info, "RtlUnwindEx: Target Frame reached. Restoring context.");

						ExceptionDispatcher(proc).CompleteUnwindToTarget();
						return;
					}

					uint64_t lookupRip = state.currentContext.Rip - 1;

					uint64_t imageBase = 0;
					uint64_t runtimeFuncStart = 0;
					uint64_t runtimeFuncSize = 0;
					bool moduleFound = proc.ResolveModuleForRip(lookupRip, imageBase, runtimeFuncStart, runtimeFuncSize);

					uint64_t ripRva = lookupRip - imageBase;
					uint32_t count = moduleFound ? static_cast<uint32_t>(runtimeFuncSize / sizeof(RUNTIME_FUNCTION)) : 0;
					uint32_t unwindInfoRva = 0;

					for (uint32_t i = 0; i < count; i++) {
						uint64_t entryAddr = imageBase + runtimeFuncStart + (i * sizeof(RUNTIME_FUNCTION));
						RUNTIME_FUNCTION func = proc.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(entryAddr);
						if (func.BeginAddress <= ripRva && func.EndAddress > ripRva) {
							unwindInfoRva = func.UnwindInfoAddress;
							break;
						}
					}

					if (unwindInfoRva != 0) {
						UNWIND_INFO unwindInfo = ReadUnwindInfo(proc, imageBase, unwindInfoRva);
						ExceptionDispatcher(proc).VirtualUnwind(imageBase, unwindInfo, imageBase + unwindInfoRva, state.currentContext);
					} else {
						uint64_t retAddr = proc.unicornEngine->ReadMemory<uint64_t>(state.currentContext.Rsp);
						state.currentContext.Rip = retAddr;
						state.currentContext.Rsp += 8;
					}

					ExceptionDispatcher(proc).ContinueUnwind();
					return;
				} catch (UnicornEngineException& ex) {
					proc.LogProcess(LogLevel::Fatal, std::format("Unicorn Engine Exception during SEH Unwind Return: {}", proc.TranslateErrorCode(ex.code)));
					proc.processInfo.unwindState.active = false;
					proc.processInfo.programExited = true;
					return;
				}
			}

			uint64_t disposition = proc.unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RAX);

			// ExceptionContinueExecution
			if (disposition == 0) {
				proc.LogProcess(LogLevel::Info, "SEH64: Handler returned ContinueExecution. Restoring Context...");

				// Restore the original context we saved before dispatching
				CONTEXT64 ctx = proc.unicornEngine->ReadMemory<CONTEXT64>(proc.processInfo.activeSeh64.pContextRecord);

				// Physically write registers back to CPU
				proc.unicornEngine->WriteRegister(UC_X86_REG_RAX, ctx.Rax);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RCX, ctx.Rcx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RDX, ctx.Rdx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RBX, ctx.Rbx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RSP, ctx.Rsp);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RBP, ctx.Rbp);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RSI, ctx.Rsi);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RDI, ctx.Rdi);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R8, ctx.R8);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R9, ctx.R9);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R10, ctx.R10);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R11, ctx.R11);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R12, ctx.R12);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R13, ctx.R13);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R14, ctx.R14);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R15, ctx.R15);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RIP, ctx.Rip);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EFLAGS, ctx.EFlags);

				return;
			}

			// ExceptionContinueSearch
			else if (disposition == 1) {
				proc.LogProcess(LogLevel::Info, "SEH64: Handler returned ContinueSearch. Unwinding to next frame...");

				uint64_t pContextRecord = proc.processInfo.activeSeh64.pContextRecord;
				uint64_t pExceptionRecord = proc.processInfo.activeSeh64.pExceptionRecord;
				uint64_t hHeap = proc.processInfo.config.heap.address64;

				// Read the current context (use workingContext if available, otherwise read from pContextRecord)
				CONTEXT64 currentContext = proc.processInfo.activeSeh64.workingContext.Rip != 0
					? proc.processInfo.activeSeh64.workingContext
					: proc.unicornEngine->ReadMemory<CONTEXT64>(proc.processInfo.activeSeh64.pContextRecord);

		if (currentContext.Rip == 0) {
			proc.LogProcess(LogLevel::Fatal, "SEH64: Invalid null context RIP during ContinueSearch.");
			return;
		}
		{
					uint64_t lookupRip = currentContext.Rip - 1;

					uint64_t imageBase = 0;
					uint64_t runtimeFuncStart = 0;
					uint64_t runtimeFuncSize = 0;
					bool moduleFound = proc.ResolveModuleForRip(lookupRip, imageBase, runtimeFuncStart, runtimeFuncSize);

					uint64_t ripRva = lookupRip - imageBase;
					uint32_t unwindInfoRva = 0;
					uint32_t count = moduleFound ? static_cast<uint32_t>(runtimeFuncSize / sizeof(RUNTIME_FUNCTION)) : 0;

					for (uint32_t i = 0; i < count; i++) {
						uint64_t entryAddr = imageBase + runtimeFuncStart + (i * sizeof(RUNTIME_FUNCTION));
						RUNTIME_FUNCTION func = proc.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(entryAddr);

						if (func.BeginAddress <= ripRva && func.EndAddress > ripRva) {
							unwindInfoRva = func.UnwindInfoAddress;
							break;
						}
					}

					if (unwindInfoRva != 0) {
						UNWIND_INFO unwindInfo = ReadUnwindInfo(proc, imageBase, unwindInfoRva);
						ExceptionDispatcher(proc).VirtualUnwind(imageBase, unwindInfo, imageBase + unwindInfoRva, currentContext);
					}

					else {
						// Leaf function
						uint64_t retAddr = proc.unicornEngine->ReadMemory<uint64_t>(currentContext.Rsp);

						currentContext.Rip = retAddr;
						currentContext.Rsp += 8;
					}
				}

				// Search for the next handler in the parent frames until we reach the target frame
				constexpr uint32_t kMaxStackFrames = 1024;
				for (uint32_t frameDepth = 0; frameDepth < kMaxStackFrames; ++frameDepth) {
					if (currentContext.Rip == 0) {
						proc.LogProcess(LogLevel::Info, "SEH64: Reached top of stack (RIP=0). Searching Vectored Continue Handlers...");

						if (ExceptionDispatcher(proc).OnSehSearchExhausted())
							return;

						proc.LogProcess(LogLevel::Fatal, "SEH64: No Vectored Continue Handler or filter handled the exception. Process Terminated.");

						proc.processInfo.programExited = true;
						proc.processInfo.exitCode = 0xC0000005;
						proc.processInfo.status = ProcessInfo::Status::Stopped;

						proc.GetEngine()->Stop();
						return;
					}

					uint64_t lookupRip = currentContext.Rip - 1;

					uint64_t imageBase = 0;
					uint64_t runtimeFuncStart = 0;
					uint64_t runtimeFuncSize = 0;
					bool moduleFound = proc.ResolveModuleForRip(lookupRip, imageBase, runtimeFuncStart, runtimeFuncSize);

					uint64_t ripRva = lookupRip - imageBase;
					uint32_t count = moduleFound ? static_cast<uint32_t>(runtimeFuncSize / sizeof(RUNTIME_FUNCTION)) : 0;
					uint32_t unwindInfoRva = 0;
					uint64_t runtimeFuncAddr = 0;

					for (uint32_t i = 0; i < count; i++) {
						uint64_t entryAddr = imageBase + runtimeFuncStart + (i * sizeof(RUNTIME_FUNCTION));
						RUNTIME_FUNCTION func = proc.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(entryAddr);
						if (func.BeginAddress <= ripRva && func.EndAddress > ripRva) {
							unwindInfoRva = func.UnwindInfoAddress;
							runtimeFuncAddr = entryAddr;

							break;
						}
					}

					// Leaf unwind
					if (unwindInfoRva == 0) {
						uint64_t retAddr = proc.unicornEngine->ReadMemory<uint64_t>(currentContext.Rsp);

						currentContext.Rip = retAddr;
						currentContext.Rsp += 8;

						continue;
					}

					UNWIND_INFO unwindInfo = ReadUnwindInfo(proc, imageBase, unwindInfoRva);

					// If this frame has a handler, dispatch to it (following UNW_FLAG_CHAININFO chains)
					uint64_t languageHandler = 0;
					uint64_t handlerData = 0;

					if (ExceptionDispatcher::ResolveLanguageHandler(proc, imageBase, unwindInfoRva, languageHandler, handlerData)) {
						proc.LogProcess(LogLevel::Info, std::format("SEH64: Found parent handler at Frame 0x{:X} (RIP: 0x{:X})", currentContext.Rsp, currentContext.Rip));

						// Calculate Establisher Frame
						uint64_t establisherFrame = proc.GetEstablisherFrame(unwindInfo, imageBase + unwindInfoRva, currentContext);

						// Setup Dispatcher Context
						DISPATCHER_CONTEXT64 dispatcherContext{};

						dispatcherContext.ControlPc = currentContext.Rip;
						dispatcherContext.ImageBase = imageBase;
						dispatcherContext.FunctionEntry = runtimeFuncAddr;

						dispatcherContext.EstablisherFrame = establisherFrame;
						dispatcherContext.TargetIp = 0;
						dispatcherContext.ContextRecord = pContextRecord;

						dispatcherContext.LanguageHandler = languageHandler;
						dispatcherContext.HandlerData = handlerData;
						dispatcherContext.HistoryTable = 0;

						dispatcherContext.ScopeIndex = 0;

						uint64_t pDispatcherContext = proc.heapManager64->Allocate(hHeap, sizeof(DISPATCHER_CONTEXT64));
						if (!pDispatcherContext) {
							proc.LogProcess(LogLevel::Fatal, "SEH64: heap exhausted allocating DISPATCHER_CONTEXT64.");
							proc.processInfo.programExited = true;
							proc.processInfo.status = ProcessInfo::Status::Stopped;
							proc.GetEngine()->Stop();
							return;
						}
						proc.unicornEngine->WriteMemory(pDispatcherContext, dispatcherContext);

						// Setup Registers for Handler Call
						proc.unicornEngine->WriteRegister(UC_X86_REG_RCX, pExceptionRecord);
						proc.unicornEngine->WriteRegister(UC_X86_REG_RDX, establisherFrame);
						proc.unicornEngine->WriteRegister(UC_X86_REG_R8, pContextRecord);
						proc.unicornEngine->WriteRegister(UC_X86_REG_R9, pDispatcherContext);

						// Align Stack and Setup Trap
						uint64_t currentRsp = proc.unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RSP);

						currentRsp &= ~0xF;
						currentRsp -= 32;
						currentRsp -= 8;

						// Write a trap return address to prevent the handler from returning to the faulty instruction
						proc.unicornEngine->WriteMemory(currentRsp, static_cast<uint64_t>(proc.windowsSystem->sehAddress));

						// Set RSP and RBP to the new stack and jump to the handler
						proc.unicornEngine->WriteRegister(UC_X86_REG_RSP, currentRsp);
						proc.unicornEngine->WriteRegister(UC_X86_REG_RBP, currentRsp);
						proc.unicornEngine->WriteRegister(UC_X86_REG_RIP, languageHandler);

						// Update active SEH tracking info for this thread
						proc.unicornEngine->WriteMemory(pContextRecord, currentContext);
						proc.processInfo.activeSeh64.pContextRecord = pContextRecord;
						proc.processInfo.activeSeh64.pExceptionRecord = pExceptionRecord;
						proc.processInfo.activeSeh64.workingContext = currentContext;

						return;
					}

					// No handler, keep unwinding
					ExceptionDispatcher(proc).VirtualUnwind(imageBase, unwindInfo, imageBase + unwindInfoRva, currentContext);

					// Break if we reached the top of the stack
					if (currentContext.Rip == 0)
						return;
				}

				proc.LogProcess(LogLevel::Fatal, "SEH64: stack frame depth limit exceeded during ContinueSearch. Process Terminated.");
				proc.processInfo.programExited = true;
				proc.processInfo.exitCode = 0xC0000005;
				proc.processInfo.status = ProcessInfo::Status::Stopped;
				proc.GetEngine()->Stop();
			}
		}

		// x86 SEH
		else {
			uint32_t disposition = proc.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EAX);
			auto& seh = proc.processInfo.activeSeh32;

			// ExceptionContinueExecution
			if (disposition == 0) {
				proc.LogProcess(LogLevel::Info, "SEH32: Handler returned ContinueExecution. Restoring Context...");

				CONTEXT32 ctx = proc.unicornEngine->ReadMemory<CONTEXT32>(seh.pContextRecord);

				proc.unicornEngine->WriteRegister(UC_X86_REG_EAX, ctx.Eax);
				proc.unicornEngine->WriteRegister(UC_X86_REG_ECX, ctx.Ecx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EDX, ctx.Edx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EBX, ctx.Ebx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_ESP, ctx.Esp);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EBP, ctx.Ebp);
				proc.unicornEngine->WriteRegister(UC_X86_REG_ESI, ctx.Esi);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EDI, ctx.Edi);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EIP, ctx.Eip);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EFLAGS, ctx.EFlags);
				proc.unicornEngine->WriteRegister(UC_X86_REG_CS, ctx.SegCs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_SS, ctx.SegSs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_DS, ctx.SegDs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_ES, ctx.SegEs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_FS, ctx.SegFs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_GS, ctx.SegGs);

				return;
			}

			// ExceptionContinueSearch - advance to the next FS:0 node (the "prev" link is the node's first field)
			else if (disposition == 1) {
				proc.LogProcess(LogLevel::Info, "SEH32: Handler returned ContinueSearch. Advancing to next frame...");

				try {
					uint32_t nextNode = proc.unicornEngine->ReadMemory<uint32_t>(seh.currentNode);

					if (ExceptionDispatcher(proc).DispatchSehHandler32(nextNode))
						return;
				} catch (UnicornEngineException& ex) {
					proc.LogProcess(LogLevel::Fatal, std::format("Unicorn Engine Exception advancing the x86 SEH chain past frame 0x{:X}: {}", seh.currentNode, proc.TranslateErrorCode(ex.code)));

					proc.processInfo.programExited = true;
					proc.processInfo.exitCode = 0xC0000005;
					proc.processInfo.status = ProcessInfo::Status::Stopped;

					proc.GetEngine()->Stop();
					return;
				}

				proc.LogProcess(LogLevel::Fatal, "SEH32: SEH Chain exhausted. Searching Vectored Continue Handlers...");

				if (ExceptionDispatcher(proc).OnSehSearchExhausted())
					return;

				proc.LogProcess(LogLevel::Fatal, "SEH32: No Vectored Continue Handler or filter handled the exception. Process Terminated.");

				proc.processInfo.programExited = true;
				proc.processInfo.exitCode = 0xC0000005;
				proc.processInfo.status = ProcessInfo::Status::Stopped;

				proc.GetEngine()->Stop();
			}
		}
	});
}

/**
 * @brief Registers the MagicTrap::SehReturn trap hook used to continue an x86 RtlUnwind past intervening FS:0 frames once each one's unwind-pass handler call returns.
 */
void ExceptionDispatcher::RegisterSehUnwindTrapHook() {
	WindowsProcess& proc = this->process;

	proc.unicornEngine->AddCodeHook(static_cast<uint64_t>(MagicTrap::SehReturn), static_cast<uint64_t>(MagicTrap::SehReturn), [&proc](uint64_t address, uint32_t size) {
		proc.GetEngine()->Stop();

		auto& state = proc.processInfo.unwindState;

		try {
			uint32_t nextNode = proc.unicornEngine->ReadMemory<uint32_t>(static_cast<uint32_t>(state.currentFrame));
			ExceptionDispatcher(proc).DispatchUnwindFrame32(nextNode);
		} catch (UnicornEngineException& ex) {
			proc.LogProcess(LogLevel::Fatal, std::format("Unicorn Engine Exception during x86 RtlUnwind past frame 0x{:X}: {}", state.currentFrame, proc.TranslateErrorCode(ex.code)));

			state.active = false;
			proc.processInfo.programExited = true;
			proc.processInfo.exitCode = 0xC0000005;
			proc.processInfo.status = ProcessInfo::Status::Stopped;

			proc.GetEngine()->Stop();
		}
	});
}

/**
 * @brief Registers the MagicTrap::VectoredReturn trap hook used to resume after a VEH/VCH handler or the top-level unhandled-exception filter returns.
 */
void ExceptionDispatcher::RegisterVectoredTrapHook() {
	WindowsProcess& proc = this->process;

	proc.unicornEngine->AddCodeHook(static_cast<uint64_t>(MagicTrap::VectoredReturn), static_cast<uint64_t>(MagicTrap::VectoredReturn), [&proc](uint64_t address, uint32_t size) {
		proc.GetEngine()->Stop();

		/**
		 * @brief Names the active vectored dispatch phase type.
		 */
		using Phase = ProcessInfo::ActiveVectoredDispatch::Phase;
		auto& av = proc.processInfo.activeVectored;

		if (av.phase == Phase::Inactive) {
			proc.LogProcess(LogLevel::Error, "VectoredReturn trap hit with no active vectored dispatch.");
			return;
		}

		int32_t ret = static_cast<int32_t>(proc.unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EAX));

		/**
		 * @brief Restores CPU registers from the active guest context.
		 */
		auto RestoreContextToCpu = [&proc, &av]() {
			if (proc.Is64Mode()) {
				CONTEXT64 ctx = proc.unicornEngine->ReadMemory<CONTEXT64>(av.pContextRecord);

				proc.unicornEngine->WriteRegister(UC_X86_REG_RAX, ctx.Rax);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RCX, ctx.Rcx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RDX, ctx.Rdx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RBX, ctx.Rbx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RSP, ctx.Rsp);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RBP, ctx.Rbp);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RSI, ctx.Rsi);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RDI, ctx.Rdi);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R8, ctx.R8);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R9, ctx.R9);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R10, ctx.R10);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R11, ctx.R11);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R12, ctx.R12);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R13, ctx.R13);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R14, ctx.R14);
				proc.unicornEngine->WriteRegister(UC_X86_REG_R15, ctx.R15);
				proc.unicornEngine->WriteRegister(UC_X86_REG_RIP, ctx.Rip);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EFLAGS, ctx.EFlags);
			}

			else {
				CONTEXT32 ctx = proc.unicornEngine->ReadMemory<CONTEXT32>(av.pContextRecord);

				proc.unicornEngine->WriteRegister(UC_X86_REG_EAX, ctx.Eax);
				proc.unicornEngine->WriteRegister(UC_X86_REG_ECX, ctx.Ecx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EDX, ctx.Edx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EBX, ctx.Ebx);
				proc.unicornEngine->WriteRegister(UC_X86_REG_ESP, ctx.Esp);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EBP, ctx.Ebp);
				proc.unicornEngine->WriteRegister(UC_X86_REG_ESI, ctx.Esi);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EDI, ctx.Edi);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EIP, ctx.Eip);
				proc.unicornEngine->WriteRegister(UC_X86_REG_EFLAGS, ctx.EFlags);
				proc.unicornEngine->WriteRegister(UC_X86_REG_CS, ctx.SegCs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_SS, ctx.SegSs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_DS, ctx.SegDs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_ES, ctx.SegEs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_FS, ctx.SegFs);
				proc.unicornEngine->WriteRegister(UC_X86_REG_GS, ctx.SegGs);
			}
		};

		/**
		 * @brief Stops the process after an unhandled exception.
		 */
		auto TerminateUnhandled = [&proc, &av, &RestoreContextToCpu]() {
			// Pause on the faulting state first; resuming faults again and then terminates.
			if (proc.windowsSystem->pauseOnCrash && proc.processInfo.crashPausedAddress != av.exceptionAddress) {
				RestoreContextToCpu();
				av.phase = Phase::Inactive;
				proc.PauseOnCrash(av.exceptionAddress, av.exceptionCode);
				return;
			}
			proc.LogProcess(LogLevel::Fatal, std::format("Unhandled exception 0x{:X}: no VEH/SEH/VCH handler or top-level filter resolved it. Terminating process.", av.exceptionCode));

			proc.processInfo.programExited = true;
			proc.processInfo.exitCode = av.exceptionCode;
			proc.processInfo.status = ProcessInfo::Status::Stopped;
			av.phase = Phase::Inactive;

			proc.GetEngine()->Stop();
		};

		// EXCEPTION_CONTINUE_EXECUTION - identical handling for VEH, VCH, and the unhandled filter
		if (ret == -1) {
			proc.LogProcess(LogLevel::Info, "VectoredReturn: Handler returned ContinueExecution. Restoring Context...");

			RestoreContextToCpu();
			av.phase = Phase::Inactive;
			return;
		}

		// EXCEPTION_CONTINUE_SEARCH (or, for the filter phase, anything other than -1 - real Windows
		// treats EXCEPTION_EXECUTE_HANDLER the same as CONTINUE_SEARCH here: both lead to termination)
		if (av.phase == Phase::Veh) {
			if (ExceptionDispatcher(proc).CallNextVectoredHandler())
				return;

			RestoreContextToCpu();
			av.phase = Phase::Inactive;

			bool handled = ExceptionDispatcher(proc).DispatchSoftwareSEH(av.tid, av.exceptionCode, av.exceptionAddress, av.flags, av.args);
			if (handled)
				return;

			if (!ExceptionDispatcher(proc).OnSehSearchExhausted())
				TerminateUnhandled();

			return;
		}

		if (av.phase == Phase::Vch) {
			if (ExceptionDispatcher(proc).CallNextVectoredHandler())
				return;

			// VCH exhausted - fall to the stored top-level filter, if any
			if (proc.processInfo.unhandledExceptionFilter != 0) {
				av.phase = Phase::UnhandledFilter;
				av.handlerSnapshot = { proc.processInfo.unhandledExceptionFilter };
				av.nextIndex = 0;

				ExceptionDispatcher(proc).CallNextVectoredHandler();
				return;
			}

			TerminateUnhandled();
			return;
		}

		TerminateUnhandled();
	});
}

/**
 * @brief Resolves the language handler of a frame, following UNW_FLAG_CHAININFO chains to the primary entry.
 * @param proc The WindowsProcess to read from.
 * @param imageBase The base address of the module.
 * @param unwindInfoRva The RVA of the UNWIND_INFO structure of the frame.
 * @param languageHandler Receives the absolute address of the language handler.
 * @param handlerData Receives the absolute address of the handler specific data.
 * @return True if a handler was found on the frame or anywhere along its chain, false otherwise.
 */
bool ExceptionDispatcher::ResolveLanguageHandler(WindowsProcess& proc, uint64_t imageBase, uint32_t unwindInfoRva, uint64_t& languageHandler, uint64_t& handlerData) {
	languageHandler = 0;
	handlerData = 0;

	// Bound the walk so a malformed or cyclic chain cannot loop forever
	for (uint32_t depth = 0; depth < 32 && unwindInfoRva != 0; ++depth) {
		UNWIND_INFO unwindInfo = ReadUnwindInfo(proc, imageBase, unwindInfoRva);

		// The optional trailer (handler RVA or chained RUNTIME_FUNCTION) starts right after the unwind codes
		uint64_t endOfUnwindInfo = imageBase + unwindInfoRva + 4 + Utils::AlignUp(2 * unwindInfo.CountOfCodes, 4);

		if ((unwindInfo.Flags & UNW_FLAG_EHANDLER) || (unwindInfo.Flags & UNW_FLAG_UHANDLER)) {
			languageHandler = proc.unicornEngine->ReadMemory<uint32_t>(endOfUnwindInfo) + imageBase;
			handlerData = endOfUnwindInfo + 4;

			return true;
		}

		// No handler here: if this is a chained entry, the trailer is not a handler RVA but the primary
		// RUNTIME_FUNCTION triplet, so follow it and repeat the check on the primary UNWIND_INFO
		if (!(unwindInfo.Flags & UNW_FLAG_CHAININFO))
			return false;

		RUNTIME_FUNCTION chained = proc.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(endOfUnwindInfo);
		unwindInfoRva = chained.UnwindInfoAddress;
	}

	return false;
}

/**
 * @brief Performs a virtual unwind of the current frame based on the provided UNWIND_INFO and updates the context.
 * @param imageBase The base address of the module.
 * @param info The UNWIND_INFO struct for the current frame.
 * @param pUnwindInfo The address of the UNWIND_INFO in memory.
 * @param context The CONTEXT64 struct to update with the unwound state.
 */
void ExceptionDispatcher::VirtualUnwind(uint64_t imageBase, const UNWIND_INFO& info, uint64_t pUnwindInfo, CONTEXT64& context) {
	UNWIND_INFO currentInfo = info;
	uint64_t currentUnwindInfo = pUnwindInfo;

	constexpr uint32_t kMaxUnwindChainDepth = 32;	///< Maximum UNW_FLAG_CHAININFO links followed from one frame
	uint32_t chainDepth = 0;

	while (true) {
		// Read raw codes safely (CountOfCodes is uint8_t, max 255)
		std::vector<UNWIND_CODE> codes(currentInfo.CountOfCodes);
		if (currentInfo.CountOfCodes > 0) {
			const uint64_t alignedBytes = Utils::AlignUp(static_cast<uint64_t>(currentInfo.CountOfCodes) * 2, 4);
			std::vector<uint8_t> rawCodes = process.unicornEngine->ReadMemory(currentUnwindInfo + 4, alignedBytes);
			const size_t copyBytes = std::min<size_t>(rawCodes.size(), sizeof(UNWIND_CODE) * currentInfo.CountOfCodes);
			std::memcpy(codes.data(), rawCodes.data(), copyBytes);
		}

		// Execute unwind codes with explicit slot bounds checks for multi-slot ops
		const int codeCount = static_cast<int>(codes.size());
		for (int i = 0; i < codeCount; ++i) {
			const auto& c = codes[i];

			switch (c.UnwindOp) {
				case UWOP_PUSH_NONVOL: {
					uint64_t val = process.unicornEngine->ReadMemory<uint64_t>(context.Rsp);
					process.SetContextRegister(context, c.OpInfo, val);
					context.Rsp += 8;
					break;
				}

				case UWOP_ALLOC_LARGE: {
					uint32_t size = 0;

					if (c.OpInfo == 0) {
						if (i + 1 >= codeCount) {
							process.LogProcess(LogLevel::Warning, "VirtualUnwind: truncated UWOP_ALLOC_LARGE(0) unwind code.");
							i = codeCount;
							break;
						}
						uint16_t rawSize = 0;
						std::memcpy(&rawSize, &codes[i + 1], sizeof(rawSize));
						size = static_cast<uint32_t>(rawSize) * 8;
						i += 1;
					} else {
						if (i + 2 >= codeCount) {
							process.LogProcess(LogLevel::Warning, "VirtualUnwind: truncated UWOP_ALLOC_LARGE(1) unwind code.");
							i = codeCount;
							break;
						}
						std::memcpy(&size, &codes[i + 1], sizeof(size));
						i += 2;
					}

					context.Rsp += size;
					break;
				}

				case UWOP_ALLOC_SMALL: {
					context.Rsp += (c.OpInfo * 8) + 8;
					break;
				}

				case UWOP_SET_FPREG: {
					uint64_t framePtr = process.GetContextRegister(context, currentInfo.FrameRegister);
					context.Rsp = framePtr - (currentInfo.FrameOffset * 16);

					break;
				}

				case UWOP_SAVE_NONVOL: {
					if (i + 1 >= codeCount) {
						process.LogProcess(LogLevel::Warning, "VirtualUnwind: truncated UWOP_SAVE_NONVOL unwind code.");
						i = codeCount;
						break;
					}
					uint16_t off = 0;
					std::memcpy(&off, &codes[i + 1], sizeof(off));
					++i;

					uint64_t val = process.unicornEngine->ReadMemory<uint64_t>(context.Rsp + static_cast<uint64_t>(off) * 8);
					process.SetContextRegister(context, c.OpInfo, val);

					break;
				}

				case UWOP_SAVE_NONVOL_FAR: {
					if (i + 2 >= codeCount) {
						process.LogProcess(LogLevel::Warning, "VirtualUnwind: truncated UWOP_SAVE_NONVOL_FAR unwind code.");
						i = codeCount;
						break;
					}
					uint32_t off = 0;
					std::memcpy(&off, &codes[i + 1], sizeof(off));
					i += 2;

					uint64_t val = process.unicornEngine->ReadMemory<uint64_t>(context.Rsp + off);
					process.SetContextRegister(context, c.OpInfo, val);

					break;
				}

				case UWOP_SAVE_XMM128: {
					if (i + 1 >= codeCount) {
						i = codeCount;
						break;
					}
					++i;
					break;
				}

				case UWOP_SAVE_XMM128_FAR: {
					if (i + 2 >= codeCount) {
						i = codeCount;
						break;
					}
					i += 2;
					break;
				}

				case UWOP_PUSH_MACHFRAME:
					context.Rsp += (c.OpInfo ? 48 : 40);
					break;
			}
		}

		if (!(currentInfo.Flags & UNW_FLAG_CHAININFO))
			break;

		if (++chainDepth >= kMaxUnwindChainDepth) {
			process.LogProcess(LogLevel::Fatal, "VirtualUnwind: UNW_FLAG_CHAININFO chain exceeded the maximum depth - malformed or cyclic unwind data, stopping the walk.");
			break;
		}

		uint64_t endOfUnwindInfo = currentUnwindInfo + 4 + Utils::AlignUp(2 * currentInfo.CountOfCodes, 4);
		RUNTIME_FUNCTION chained = process.unicornEngine->ReadMemory<RUNTIME_FUNCTION>(endOfUnwindInfo);

		currentUnwindInfo = imageBase + chained.UnwindInfoAddress;
		currentInfo = ReadUnwindInfo(process, imageBase, chained.UnwindInfoAddress);
	}

	// Pop the return address
	context.Rip = process.unicornEngine->ReadMemory<uint64_t>(context.Rsp);
	context.Rsp += 8;
}

/**
 * @brief Allocates and populates the guest EXCEPTION_RECORD/CONTEXT/EXCEPTION_POINTERS (bitness-appropriate) for a vectored dispatch, storing their addresses on processInfo.activeVectored.
 * @param proc The WindowsProcess to allocate/write into.
 * @param exceptionCode The exception code.
 * @param exceptionAddress The memory address where the exception occurred.
 * @param flags The exception flags.
 * @param args Additional arguments for the exception.
 */
void ExceptionDispatcher::PopulateVectoredStructures(WindowsProcess& proc, uint32_t exceptionCode, uint64_t exceptionAddress, uint32_t flags, const std::vector<uint64_t>& args) {
	auto& av = proc.processInfo.activeVectored;

	if (proc.Is64Mode()) {
		uint64_t hHeap = proc.processInfo.config.heap.address64;

		uint64_t pExceptionRecord = proc.heapManager64->Allocate(hHeap, sizeof(__EXCEPTION_RECORD64));
		uint64_t pContextRecord = proc.heapManager64->Allocate(hHeap, sizeof(CONTEXT64));
		uint64_t pExceptionPointers = proc.heapManager64->Allocate(hHeap, sizeof(EXCEPTION_POINTERS64));
		if (!pExceptionRecord || !pContextRecord || !pExceptionPointers)
			return;

		__EXCEPTION_RECORD64 record{};
		record.ExceptionCode = exceptionCode;
		record.ExceptionFlags = flags;
		record.ExceptionRecord = 0;
		record.ExceptionAddress = exceptionAddress;
		record.NumberParameters = static_cast<uint32_t>(std::min<size_t>(args.size(), EXCEPTION_MAXIMUM_PARAMETERS));

		for (size_t i = 0; i < args.size() && i < EXCEPTION_MAXIMUM_PARAMETERS; ++i)
			record.ExceptionInformation[i] = args[i];

		EXCEPTION_POINTERS64 pointers{};
		pointers.ExceptionRecord = pExceptionRecord;
		pointers.ContextRecord = pContextRecord;

		proc.unicornEngine->WriteMemory(pExceptionRecord, record);
		proc.unicornEngine->WriteMemory(pContextRecord, proc.GetCONTEXT());
		proc.unicornEngine->WriteMemory(pExceptionPointers, pointers);

		av.pExceptionRecord = pExceptionRecord;
		av.pContextRecord = pContextRecord;
		av.pExceptionPointers = pExceptionPointers;
	}

	else {
		uint64_t hHeap = proc.processInfo.config.heap.address32;

		uint64_t pExceptionRecord = proc.heapManager32->Allocate(hHeap, sizeof(EXCEPTION_RECORD32_));
		uint64_t pContextRecord = proc.heapManager32->Allocate(hHeap, sizeof(CONTEXT32));
		uint64_t pExceptionPointers = proc.heapManager32->Allocate(hHeap, sizeof(EXCEPTION_POINTERS32));
		if (!pExceptionRecord || !pContextRecord || !pExceptionPointers)
			return;

		EXCEPTION_RECORD32_ record{};
		record.ExceptionCode = exceptionCode;
		record.ExceptionFlags = flags;
		record.ExceptionRecord = 0;
		record.ExceptionAddress = static_cast<uint32_t>(exceptionAddress);
		record.NumberParameters = static_cast<uint32_t>(std::min<size_t>(args.size(), EXCEPTION_MAXIMUM_PARAMETERS));

		for (size_t i = 0; i < args.size() && i < EXCEPTION_MAXIMUM_PARAMETERS; ++i)
			record.ExceptionInformation[i] = static_cast<uint32_t>(args[i]);

		EXCEPTION_POINTERS32 pointers{};
		pointers.ExceptionRecord = static_cast<uint32_t>(pExceptionRecord);
		pointers.ContextRecord = static_cast<uint32_t>(pContextRecord);

		proc.unicornEngine->WriteMemory(pExceptionRecord, record);
		proc.unicornEngine->WriteMemory(pContextRecord, proc.GetCONTEXT32());
		proc.unicornEngine->WriteMemory(pExceptionPointers, pointers);

		av.pExceptionRecord = pExceptionRecord;
		av.pContextRecord = pContextRecord;
		av.pExceptionPointers = pExceptionPointers;
	}
}


