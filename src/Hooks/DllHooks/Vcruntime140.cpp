#include <torito/Hooks/DllHooks/Vcruntime140.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @namespace anonymous
 * @brief Internal exception metadata and cleanup helpers.
 */
namespace {

	/**
	 * @struct Eh4Reader
	 * @brief Sequential reader for MSVC's EH4 byte-stream format (ehdata4_export.h).
	 */
	struct Eh4Reader {
		WindowsProcess& proc; ///< Process supplying guest memory.
		uint64_t addr; ///< Current guest read address.

		/**
		 * @brief Reads one byte and advances the cursor.
		 * @return The byte read.
		 */
		uint8_t ReadByte() { uint8_t b = proc.GetEngine()->ReadMemory<uint8_t>(addr); addr += 1; return b; }

		/**
		 * @brief Reads four bytes and advances the cursor.
		 * @return The 32-bit value read.
		 */
		uint32_t ReadInt32() { uint32_t v = proc.GetEngine()->ReadMemory<uint32_t>(addr); addr += 4; return v; }

		/**
		 * @brief Decodes an EH4 compressed unsigned integer.
		 * @return The decoded integer.
		 */
		uint32_t ReadUnsigned() {
			uint32_t b0 = ReadByte();

			if ((b0 & 1) == 0) return b0 >> 1;
			if ((b0 & 3) == 1) { uint32_t b1 = ReadByte(); return (b0 | (b1 << 8)) >> 2; }
			if ((b0 & 7) == 3) { uint32_t b1 = ReadByte(), b2 = ReadByte(); return (b0 | (b1 << 8) | (b2 << 16)) >> 3; }
			if ((b0 & 0xF) == 7) { uint32_t b1 = ReadByte(), b2 = ReadByte(), b3 = ReadByte(); return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >> 4; }

			return ReadInt32(); // 0x0F: 5-byte form, byte0 discarded
		}

		/**
		 * @brief Decodes an EH4 state with its bias removed.
		 * @return The decoded state.
		 */
		int32_t ReadState() { return static_cast<int32_t>(ReadUnsigned()) - 1; } // states are +1-biased
	};

	/**
	 * @struct FuncInfo4
	 * @brief Decoded EH4 function header and table addresses.
	 */
	struct FuncInfo4 {
		uint8_t header = 0; ///< Encoded header flags.
		uint64_t unwindMapAddr = 0; ///< Guest unwind map address.
		uint64_t tryBlockMapAddr = 0; ///< Guest try-block map address.
		uint64_t ipToStateMapAddr = 0; ///< Guest IP-to-state map address.
	};

	/**
	 * @brief Decodes an EH4 function header and resolves its tables.
	 * @param proc Process supplying guest memory and execution.
	 * @param imageBase Image base used to resolve relative addresses.
	 * @param funcInfoAddr Guest function information address.
	 * @param functionEntryBegin Function entry RVA.
	 * @return The decoded function information.
	 */
	FuncInfo4 DecodeFuncInfo4(WindowsProcess& proc, uint64_t imageBase, uint64_t funcInfoAddr, uint64_t functionEntryBegin) {
		Eh4Reader r{ proc, funcInfoAddr };
		FuncInfo4 fi;

		fi.header = r.ReadByte();

		if (fi.header & 0x04) r.ReadUnsigned();                          // bbtFlags - unused here
		if (fi.header & 0x08) fi.unwindMapAddr = imageBase + r.ReadInt32();
		if (fi.header & 0x10) fi.tryBlockMapAddr = imageBase + r.ReadInt32();

		fi.ipToStateMapAddr = imageBase + r.ReadInt32();               // always present

		if (fi.header & 0x01) r.ReadUnsigned();                          // dispFrame - unused here (only needed to locate the parent frame from inside a catch funclet's own handler, which this emulator never re-enters)

		// isSeparated (bit1): dispIPtoStateMap points at a SepIPtoStateMap indirection instead of
		// the IP map directly - resolve to the segment matching this function's own start
		if (fi.header & 0x02) {
			Eh4Reader sr{ proc, fi.ipToStateMapAddr };
			uint32_t n = sr.ReadUnsigned();
			uint64_t resolved = 0;

			// n is decoded from a table the guest can forge, so it can name billions of segments;
			// clamp it before it drives that many ReadMemory calls
			if (n > APIHooks::Common::kMaxGuestTableEntries) n = APIHooks::Common::kMaxGuestTableEntries;

			for (uint32_t i = 0; i < n; i++) {
				uint32_t addrStartRva = sr.ReadInt32();
				uint32_t dispOfIpMap = sr.ReadInt32();

				if (addrStartRva == functionEntryBegin)
					resolved = imageBase + dispOfIpMap;
			}

			fi.ipToStateMapAddr = resolved;
		}

		return fi;
	}

	/**
	 * @brief Finds the EH4 state active at the control PC.
	 * @param proc Process supplying guest memory and execution.
	 * @param funcInfo Decoded function information.
	 * @param imageBase Image base used to resolve relative addresses.
	 * @param functionEntryBegin Function entry RVA.
	 * @param controlPc Guest instruction address to look up.
	 * @return The active state, or -1 if none.
	 */
	int32_t StateFromIp(WindowsProcess& proc, const FuncInfo4& funcInfo, uint64_t imageBase, uint64_t functionEntryBegin, uint64_t controlPc) {
		if (funcInfo.ipToStateMapAddr == 0)
			return -1;

		Eh4Reader r{ proc, funcInfo.ipToStateMapAddr };
		uint32_t n = r.ReadUnsigned();

		// n is decoded from a table the guest can forge, so it can name billions of entries; clamp it
		// before it drives that many ReadMemory calls
		if (n > APIHooks::Common::kMaxGuestTableEntries) n = APIHooks::Common::kMaxGuestTableEntries;

		uint64_t funcRelIp = 0;
		int32_t prevState = -1;

		for (uint32_t i = 0; i < n; i++) {
			funcRelIp += r.ReadUnsigned();

			if (controlPc < imageBase + functionEntryBegin + funcRelIp)
				break;

			prevState = r.ReadState();
		}

		return prevState;
	}

	/**
	 * @struct UnwindMapEntry4
	 * @brief Decoded EH4 unwind action.
	 */
	struct UnwindMapEntry4 {
		uint8_t type = 0; // 0=NoUW, 1=DtorWithObj, 2=DtorWithPtrToObj, 3=RVA (full cleanup funclet)
		uint64_t action = 0; ///< Guest cleanup address, or zero.
		uint32_t object = 0; ///< Frame-relative object offset.
	};

	/**
	 * @brief Decodes an EH4 unwind map.
	 * @param proc Process supplying guest memory and execution.
	 * @param imageBase Image base used to resolve relative addresses.
	 * @param unwindMapAddr Guest unwind map address.
	 * @return The decoded unwind entries.
	 */
	std::vector<UnwindMapEntry4> DecodeUnwindMap(WindowsProcess& proc, uint64_t imageBase, uint64_t unwindMapAddr) {
		std::vector<UnwindMapEntry4> entries;
		if (unwindMapAddr == 0) return entries;

		Eh4Reader r{ proc, unwindMapAddr };
		uint32_t n = r.ReadUnsigned();

		// n is decoded from a table the guest can forge, so it can name billions of entries; clamp it
		// before it sizes the host vector and drives that many ReadMemory calls
		if (n > APIHooks::Common::kMaxGuestTableEntries) n = APIHooks::Common::kMaxGuestTableEntries;

		entries.reserve(n);

		for (uint32_t i = 0; i < n; i++) {
			uint32_t field = r.ReadUnsigned();

			UnwindMapEntry4 e;
			e.type = static_cast<uint8_t>(field & 0x3);

			if (e.type == 1 || e.type == 2) {
				e.action = imageBase + r.ReadInt32();
				e.object = r.ReadUnsigned();
			} else if (e.type == 3) {
				e.action = imageBase + r.ReadInt32();
			}

			entries.push_back(e);
		}

		return entries;
	}

	/**
	 * @brief Runs EH4 cleanup actions between two states.
	 * @param proc Process supplying guest memory and execution.
	 * @param unwindMap Decoded unwind entries.
	 * @param fromState Initial unwind state.
	 * @param toState Final unwind state.
	 * @param establisherFrame Guest establisher frame address.
	 */
	void RunUnwindCleanup(WindowsProcess& proc, const std::vector<UnwindMapEntry4>& unwindMap, int32_t fromState, int32_t toState, uint64_t establisherFrame) {
		for (int32_t s = fromState; s > toState; s--) {
			if (s < 0 || s >= static_cast<int32_t>(unwindMap.size())) continue;

			const UnwindMapEntry4& e = unwindMap[s];
			if (e.type == 0) continue;

			proc.LogProcess(LogLevel::Info, std::format("__CxxFrameHandler4: Running cleanup for state {} at 0x{:X}", s, e.action));

			if (e.type == 1) { // DtorWithObj: dtor(object at frame+offset)
				proc.CallFunclet(e.action, establisherFrame + e.object, 0, 0);
			} else if (e.type == 2) { // DtorWithPtrToObj: offset holds a pointer to the object
				uint64_t objPtr = proc.GetEngine()->ReadMemory<uint64_t>(establisherFrame + e.object);
				proc.CallFunclet(e.action, objPtr, 0, 0);
			} else if (e.type == 3) { // RVA: full cleanup funclet, takes only the establisher frame
				proc.CallFunclet(e.action, establisherFrame, 0, 0);
			}
		}
	}

	/**
	 * @struct HandlerType4
	 * @brief Decoded EH4 catch clause; a zero type address denotes catch-all.
	 */
	struct HandlerType4 {
		uint32_t adjectives = 0; ///< Catch qualifier flags.
		uint64_t typeDescriptorAddr = 0; ///< Guest type descriptor address, or zero for catch-all.
		bool hasCatchObj = false; ///< Whether the clause has a catch object.
		uint32_t catchObjOffset = 0; ///< Frame-relative catch object offset.
		uint64_t handlerFuncletAddr = 0; ///< Guest catch handler address.
		uint64_t continuationAddr[2] = { 0, 0 }; ///< Guest continuation addresses.
		uint32_t numContinuations = 0; ///< Number of encoded continuations.
	};

	/**
	 * @brief Decodes an EH4 catch clause.
	 * @param r Reader positioned at the handler data.
	 * @param imageBase Image base used to resolve relative addresses.
	 * @param functionEntryBegin Function entry RVA.
	 * @return The decoded handler.
	 */
	HandlerType4 DecodeHandlerType4(Eh4Reader& r, uint64_t imageBase, uint64_t functionEntryBegin) {
		HandlerType4 h;

		uint8_t header = r.ReadByte();
		bool hasAdjectives = header & 0x01;
		bool hasType = header & 0x02;
		bool hasCatchObj = header & 0x04;
		bool contIsRva = header & 0x08;
		uint8_t contCount = (header >> 4) & 0x03;

		if (hasAdjectives) h.adjectives = r.ReadUnsigned();
		if (hasType) h.typeDescriptorAddr = imageBase + r.ReadInt32();

		h.hasCatchObj = hasCatchObj;
		if (hasCatchObj) h.catchObjOffset = r.ReadUnsigned();

		h.handlerFuncletAddr = imageBase + r.ReadInt32();

		h.numContinuations = contCount;
		for (uint8_t i = 0; i < contCount && i < 2; i++)
			h.continuationAddr[i] = contIsRva ? (imageBase + r.ReadInt32()) : (imageBase + functionEntryBegin + r.ReadUnsigned());

		return h;
	}

	/**
	 * @struct TryBlockMapEntry4
	 * @brief Decoded EH4 try region and handlers.
	 */
	struct TryBlockMapEntry4 {
		int32_t tryLow = 0, tryHigh = 0, catchHigh = 0; ///< Protected state range and highest catch state.
		std::vector<HandlerType4> handlers; ///< Catch clauses for this region.
	};

	/**
	 * @brief Decodes EH4 try regions and handlers.
	 * @param proc Process supplying guest memory and execution.
	 * @param imageBase Image base used to resolve relative addresses.
	 * @param functionEntryBegin Function entry RVA.
	 * @param tryBlockMapAddr Guest try-block map address.
	 * @return The decoded try regions.
	 */
	std::vector<TryBlockMapEntry4> DecodeTryBlockMap(WindowsProcess& proc, uint64_t imageBase, uint64_t functionEntryBegin, uint64_t tryBlockMapAddr) {
		std::vector<TryBlockMapEntry4> tries;
		if (tryBlockMapAddr == 0) return tries;

		Eh4Reader r{ proc, tryBlockMapAddr };
		uint32_t n = r.ReadUnsigned();

		// Both n and numHandlers below are decoded from a table the guest can forge, so either can
		// name billions of entries; clamp them before they drive host allocations and ReadMemory calls
		if (n > APIHooks::Common::kMaxGuestTableEntries) n = APIHooks::Common::kMaxGuestTableEntries;

		for (uint32_t i = 0; i < n; i++) {
			TryBlockMapEntry4 t;
			t.tryLow = static_cast<int32_t>(r.ReadUnsigned());
			t.tryHigh = static_cast<int32_t>(r.ReadUnsigned());
			t.catchHigh = static_cast<int32_t>(r.ReadUnsigned());

			uint64_t handlerArrayAddr = imageBase + r.ReadInt32();

			Eh4Reader hr{ proc, handlerArrayAddr };
			uint32_t numHandlers = hr.ReadUnsigned();
			if (numHandlers > APIHooks::Common::kMaxGuestTableEntries) numHandlers = APIHooks::Common::kMaxGuestTableEntries;

			for (uint32_t j = 0; j < numHandlers; j++)
				t.handlers.push_back(DecodeHandlerType4(hr, imageBase, functionEntryBegin));

			tries.push_back(t);
		}

		return tries;
	}

	/**
	 * @brief Checks EH4 catch type and qualifier compatibility.
	 * @param proc Process supplying guest memory and execution.
	 * @param handler Decoded catch clause.
	 * @param catchableTypeAddr Guest catchable type address.
	 * @param throwImageBase Base of the image containing throw metadata.
	 * @param throwAttributes Thrown type qualifier flags.
	 * @return Whether the handler matches the thrown type.
	 */
	bool MatchesCatchType(WindowsProcess& proc, const HandlerType4& handler, uint64_t catchableTypeAddr, uint64_t throwImageBase, uint32_t throwAttributes) {
		uint32_t properties = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr);
		int32_t pTypeRva = static_cast<int32_t>(proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr + 4));
		uint64_t catchableTypeDescAddr = throwImageBase + pTypeRva;

		// TypeDescriptor = { vfptr:8, spare:8, name[] } - decorated name starts at +16
		std::string handlerName = proc.ReadNullTerminatedString(handler.typeDescriptorAddr + 16, 512);
		std::string thrownName = proc.ReadNullTerminatedString(catchableTypeDescAddr + 16, 512);

		if (handlerName != thrownName)
			return false;

		bool byRefOnly = (properties & 0x02) != 0;             // CT_ByReferenceOnly
		bool handlerIsRef = (handler.adjectives & 0x08) != 0;   // HT_IsReference
		bool throwIsConst = (throwAttributes & 0x01) != 0;      // TI_IsConst
		bool handlerIsConst = (handler.adjectives & 0x01) != 0; // HT_IsConst
		bool throwIsUnaligned = (throwAttributes & 0x04) != 0;      // TI_IsUnaligned
		bool handlerIsUnaligned = (handler.adjectives & 0x04) != 0; // HT_IsUnaligned
		bool throwIsVolatile = (throwAttributes & 0x02) != 0;      // TI_IsVolatile
		bool handlerIsVolatile = (handler.adjectives & 0x02) != 0; // HT_IsVolatile

		return (!byRefOnly || handlerIsRef)
			&& (!throwIsConst || handlerIsConst)
			&& (!throwIsUnaligned || handlerIsUnaligned)
			&& (!throwIsVolatile || handlerIsVolatile);
	}

	/**
	 * @brief Constructs an EH4 catch object in the establisher frame.
	 * @param proc Process supplying guest memory and execution.
	 * @param handler Decoded catch clause.
	 * @param establisherFrame Guest establisher frame address.
	 * @param thrownObjectAddr Guest thrown object address.
	 * @param catchableTypeAddr Guest catchable type address.
	 * @param throwImageBase Base of the image containing throw metadata.
	 */
	void BuildCatchObject(WindowsProcess& proc, const HandlerType4& handler, uint64_t establisherFrame, uint64_t thrownObjectAddr, uint64_t catchableTypeAddr, uint64_t throwImageBase) {
		if (!handler.hasCatchObj)
			return;

		uint64_t destAddr = establisherFrame + handler.catchObjOffset;

		uint32_t properties = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr);
		int32_t mdisp = static_cast<int32_t>(proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr + 8));
		uint32_t sizeOrOffset = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr + 20);
		int32_t copyFunctionRva = static_cast<int32_t>(proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr + 24));

		bool isReference = (handler.adjectives & 0x08) != 0; // HT_IsReference
		bool isSimpleType = (properties & 0x01) != 0;         // CT_IsSimpleType

		uint64_t adjustedSrc = thrownObjectAddr + mdisp;

		if (isReference) {
			proc.GetEngine()->WriteMemory<uint64_t>(destAddr, adjustedSrc);
		} else if (isSimpleType || copyFunctionRva == 0) {
			if (sizeOrOffset <= APIHooks::Common::kMaxGuestBufferBytes)
				proc.GetEngine()->WriteMemory(destAddr, proc.GetEngine()->ReadMemory(adjustedSrc, sizeOrOffset));
			else
				proc.LogProcess(LogLevel::Fatal, std::format("BuildCatchObject: CatchableType size 0x{:X} exceeds the guest copy limit - catch object not constructed.", sizeOrOffset));
		} else {
			// Non-trivial copy constructor: thiscall-style, RCX = this (dest), RDX = source
			proc.CallFunclet(throwImageBase + copyFunctionRva, destAddr, adjustedSrc, 0);
		}
	}
}

/**
 * @brief Handles x64 structured exception filters and unwind cleanup.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Vcruntime140::CSpecificHandler(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cSpecificHandler")) return;

	uint64_t pExceptionRecord = proc.GetFunctionArgument(0);
	uint64_t establisherFrame = proc.GetFunctionArgument(1);
	uint64_t pContextRecord = proc.GetFunctionArgument(2);
	uint64_t pDispatcherContext = proc.GetFunctionArgument(3);

	proc.LogProcess(LogLevel::CodeHook, std::format(
		"__C_specific_handler(ExceptionRecord: 0x{:X}, EstablisherFrame: 0x{:X}, ContextRecord: 0x{:X}, DispatcherContext: 0x{:X})", pExceptionRecord, establisherFrame, pContextRecord, pDispatcherContext));

	if (!proc.Is64Mode()) {
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1); // ExceptionContinueSearch
		return;
	}

	DISPATCHER_CONTEXT64 dispatch = proc.GetEngine()->ReadMemory<DISPATCHER_CONTEXT64>(pDispatcherContext);
	__EXCEPTION_RECORD64 exceptionRecord = proc.GetEngine()->ReadMemory<__EXCEPTION_RECORD64>(pExceptionRecord);

	// EXCEPTION_UNWINDING (0x2) or EXCEPTION_EXIT_UNWIND (0x4): this is the unwind pass (run __finally
	// blocks only). Otherwise it's the exception pass (evaluate __except filters only)
	bool isUnwinding = (exceptionRecord.ExceptionFlags & 0x6) != 0;

	uint32_t scopeCount = proc.GetEngine()->ReadMemory<uint32_t>(dispatch.HandlerData);
	uint64_t controlPcRva = dispatch.ControlPc - dispatch.ImageBase;

	// The scope table lives in guest memory, so its count can be forged; clamp it before it drives
	// four ReadMemory calls per iteration. Real compiler-emitted scope tables are tiny
	if (scopeCount > APIHooks::Common::kMaxGuestTableEntries) scopeCount = APIHooks::Common::kMaxGuestTableEntries;

	for (uint32_t i = 0; i < scopeCount; i++) {
		uint64_t recordAddr = dispatch.HandlerData + 4 + (static_cast<uint64_t>(i) * 16);

		uint32_t beginAddress = proc.GetEngine()->ReadMemory<uint32_t>(recordAddr);
		uint32_t endAddress = proc.GetEngine()->ReadMemory<uint32_t>(recordAddr + 4);
		uint32_t handlerAddress = proc.GetEngine()->ReadMemory<uint32_t>(recordAddr + 8);
		uint32_t jumpTarget = proc.GetEngine()->ReadMemory<uint32_t>(recordAddr + 12);

		if (controlPcRva < beginAddress || controlPcRva >= endAddress)
			continue;

		if (isUnwinding) {
			if (jumpTarget != 0) continue; // __except record - only runs during the exception pass

			// Don't run a __finally that guards the code we're unwinding TO - it hasn't been left yet
			if (dispatch.TargetIp != 0) {
				uint64_t targetRva = dispatch.TargetIp - dispatch.ImageBase;
				if (targetRva >= beginAddress && targetRva < endAddress)
					break;
			}

			proc.LogProcess(LogLevel::Info, std::format("__C_specific_handler: Running __finally at 0x{:X}", dispatch.ImageBase + handlerAddress));

			// Finally-body funclets take a single parameter: the establisher (parent) frame, in RCX
			proc.CallFunclet(dispatch.ImageBase + handlerAddress, establisherFrame, 0, 0);
		} else {
			if (jumpTarget == 0) continue; // __finally record - only runs during the unwind pass

			int32_t filterResult;

			if (handlerAddress == 1) {
				filterResult = 1; // EXCEPTION_EXECUTE_HANDLER, folded to a constant by the compiler
			} else {
				// Filter funclets take two parameters: a pointer to an EXCEPTION_POINTERS
				// { PEXCEPTION_RECORD; PCONTEXT } pair in RCX, and the establisher frame in RDX
				uint64_t hHeap = proc.processInfo.config.heap.address64;
				uint64_t pExceptionPointers = proc.heapManager64->Allocate(hHeap, 16);

				proc.GetEngine()->WriteMemory<uint64_t>(pExceptionPointers, pExceptionRecord);
				proc.GetEngine()->WriteMemory<uint64_t>(pExceptionPointers + 8, pContextRecord);

				proc.LogProcess(LogLevel::Info, std::format("__C_specific_handler: Evaluating filter at 0x{:X}", dispatch.ImageBase + handlerAddress));

				filterResult = static_cast<int32_t>(proc.CallFunclet(dispatch.ImageBase + handlerAddress, pExceptionPointers, establisherFrame, 0));
			}

			if (filterResult > 0) { // EXCEPTION_EXECUTE_HANDLER: unwind to the __except block
				proc.LogProcess(LogLevel::Info, std::format(
					"__C_specific_handler: Filter accepted. Unwinding to __except block at 0x{:X}", dispatch.ImageBase + jumpTarget));

				proc.PerformUnwind(establisherFrame, dispatch.ImageBase + jumpTarget, pExceptionRecord, 0, pContextRecord);
				return; // PerformUnwind already redirected RIP/RSP and set isContextSwitching
			}

			if (filterResult < 0) { // EXCEPTION_CONTINUE_EXECUTION: resume at the original fault site
				proc.LogProcess(LogLevel::Info, "__C_specific_handler: Filter requested ContinueExecution.");
				proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)0); // ExceptionContinueExecution
				return;
			}

			// EXCEPTION_CONTINUE_SEARCH (0): keep scanning this frame's remaining scope records
		}
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1); // ExceptionContinueSearch
}

/**
 * @namespace anonymous
 * @brief Internal exception metadata and cleanup helpers.
 */
namespace {

	/**
	 * @struct FuncInfo3
	 * @brief Decoded x86 function header with absolute table addresses.
	 */
	struct FuncInfo3 {
		uint32_t magic = 0;         ///< Masked to bits [0,28]; EH_MAGIC_NUMBER1/2/3 (0x19930520/21/22)
		int32_t maxState = 0; ///< Number of unwind states.
		uint32_t unwindMapAddr = 0; ///< Guest unwind map address.
		uint32_t nTryBlocks = 0; ///< Number of try regions.
		uint32_t tryBlockMapAddr = 0; ///< Guest try-block map address.
	};

	/**
	 * @brief Reads an x86 function information header.
	 * @param proc Process supplying guest memory and execution.
	 * @param funcInfoAddr Guest function information address.
	 * @return The decoded function information.
	 */
	FuncInfo3 ReadFuncInfo3(WindowsProcess& proc, uint32_t funcInfoAddr) {
		FuncInfo3 fi;

		fi.magic = proc.GetEngine()->ReadMemory<uint32_t>(funcInfoAddr) & 0x1FFFFFFF;
		fi.maxState = proc.GetEngine()->ReadMemory<int32_t>(funcInfoAddr + 4);
		fi.unwindMapAddr = proc.GetEngine()->ReadMemory<uint32_t>(funcInfoAddr + 8);
		fi.nTryBlocks = proc.GetEngine()->ReadMemory<uint32_t>(funcInfoAddr + 0xC);
		fi.tryBlockMapAddr = proc.GetEngine()->ReadMemory<uint32_t>(funcInfoAddr + 0x10);

		return fi;
	}

	/**
	 * @struct UnwindMapEntry3
	 * @brief Decoded x86 unwind action.
	 */
	struct UnwindMapEntry3 {
		int32_t toState = -1; ///< State reached after cleanup.
		uint32_t action = 0; ///< Guest cleanup address, or zero.
	};

	/**
	 * @brief Reads an x86 unwind map.
	 * @param proc Process supplying guest memory and execution.
	 * @param funcInfo Decoded function information.
	 * @return The decoded unwind entries.
	 */
	std::vector<UnwindMapEntry3> ReadUnwindMap3(WindowsProcess& proc, const FuncInfo3& funcInfo) {
		std::vector<UnwindMapEntry3> entries;
		if (funcInfo.unwindMapAddr == 0) return entries;

		// maxState is read straight out of guest memory, so it can name billions of entries; clamp it
		// before it sizes the host vector and drives that many ReadMemory calls
		int32_t maxState = funcInfo.maxState > 0 ? funcInfo.maxState : 0;
		if (maxState > static_cast<int32_t>(APIHooks::Common::kMaxGuestTableEntries)) maxState = static_cast<int32_t>(APIHooks::Common::kMaxGuestTableEntries);

		entries.reserve(maxState);

		for (int32_t i = 0; i < maxState; i++) {
			uint32_t entryAddr = funcInfo.unwindMapAddr + static_cast<uint32_t>(i) * 8;

			UnwindMapEntry3 e;
			e.toState = proc.GetEngine()->ReadMemory<int32_t>(entryAddr);
			e.action = proc.GetEngine()->ReadMemory<uint32_t>(entryAddr + 4);

			entries.push_back(e);
		}

		return entries;
	}

	/**
	 * @struct HandlerType3
	 * @brief Decoded x86 catch clause; a zero type address denotes catch-all.
	 */
	struct HandlerType3 {
		uint32_t adjectives = 0; ///< Catch qualifier flags.
		uint32_t typeDescriptorAddr = 0; ///< Guest type descriptor address, or zero for catch-all.
		int32_t dispCatchObj = 0; ///< Frame-relative catch object displacement.
		uint32_t handlerFuncletAddr = 0; ///< Guest catch handler address.
	};

	/**
	 * @brief Reads an x86 catch clause.
	 * @param proc Process supplying guest memory and execution.
	 * @param handlerAddr Guest handler record address.
	 * @return The decoded handler.
	 */
	HandlerType3 ReadHandlerType3(WindowsProcess& proc, uint32_t handlerAddr) {
		HandlerType3 h;

		h.adjectives = proc.GetEngine()->ReadMemory<uint32_t>(handlerAddr);
		h.typeDescriptorAddr = proc.GetEngine()->ReadMemory<uint32_t>(handlerAddr + 4);
		h.dispCatchObj = proc.GetEngine()->ReadMemory<int32_t>(handlerAddr + 8);
		h.handlerFuncletAddr = proc.GetEngine()->ReadMemory<uint32_t>(handlerAddr + 0xC);

		return h;
	}

	/**
	 * @struct TryBlockMapEntry3
	 * @brief Decoded x86 try region and handlers.
	 */
	struct TryBlockMapEntry3 {
		int32_t tryLow = 0, tryHigh = 0, catchHigh = 0; ///< Protected state range and highest catch state.
		std::vector<HandlerType3> handlers; ///< Catch clauses for this region.
	};

	/**
	 * @brief Reads x86 try regions and handlers.
	 * @param proc Process supplying guest memory and execution.
	 * @param funcInfo Decoded function information.
	 * @return The decoded try regions.
	 */
	std::vector<TryBlockMapEntry3> ReadTryBlockMap3(WindowsProcess& proc, const FuncInfo3& funcInfo) {
		std::vector<TryBlockMapEntry3> tries;
		if (funcInfo.tryBlockMapAddr == 0) return tries;

		// nTryBlocks and nCatches below are read straight out of guest memory, so either can name
		// billions of entries; clamp them before they drive host allocations and ReadMemory calls
		uint32_t nTryBlocks = funcInfo.nTryBlocks > APIHooks::Common::kMaxGuestTableEntries ? APIHooks::Common::kMaxGuestTableEntries : funcInfo.nTryBlocks;

		for (uint32_t i = 0; i < nTryBlocks; i++) {
			uint32_t entryAddr = funcInfo.tryBlockMapAddr + i * 0x14;

			TryBlockMapEntry3 t;
			t.tryLow = proc.GetEngine()->ReadMemory<int32_t>(entryAddr);
			t.tryHigh = proc.GetEngine()->ReadMemory<int32_t>(entryAddr + 4);
			t.catchHigh = proc.GetEngine()->ReadMemory<int32_t>(entryAddr + 8);

			uint32_t nCatches = proc.GetEngine()->ReadMemory<uint32_t>(entryAddr + 0xC);
			uint32_t handlerArrayAddr = proc.GetEngine()->ReadMemory<uint32_t>(entryAddr + 0x10);

			if (nCatches > APIHooks::Common::kMaxGuestTableEntries) nCatches = APIHooks::Common::kMaxGuestTableEntries;

			for (uint32_t j = 0; j < nCatches; j++)
				t.handlers.push_back(ReadHandlerType3(proc, handlerArrayAddr + j * 0x10));

			tries.push_back(t);
		}

		return tries;
	}

	/**
	 * @brief Checks x86 catch type and qualifier compatibility.
	 * @param proc Process supplying guest memory and execution.
	 * @param handler Decoded catch clause.
	 * @param catchableTypeAddr Guest catchable type address.
	 * @param throwAttributes Thrown type qualifier flags.
	 * @return Whether the handler matches the thrown type.
	 */
	bool MatchesCatchType3(WindowsProcess& proc, const HandlerType3& handler, uint32_t catchableTypeAddr, uint32_t throwAttributes) {
		uint32_t properties = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr);
		uint32_t catchableTypeDescAddr = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr + 4);

		std::string handlerName = proc.ReadNullTerminatedString(handler.typeDescriptorAddr + 8, 512);
		std::string thrownName = proc.ReadNullTerminatedString(catchableTypeDescAddr + 8, 512);

		if (handlerName != thrownName)
			return false;

		bool byRefOnly = (properties & 0x02) != 0;             // CT_ByReferenceOnly
		bool handlerIsRef = (handler.adjectives & 0x08) != 0;   // HT_IsReference
		bool throwIsConst = (throwAttributes & 0x01) != 0;      // TI_IsConst
		bool handlerIsConst = (handler.adjectives & 0x01) != 0; // HT_IsConst
		bool throwIsUnaligned = (throwAttributes & 0x04) != 0;      // TI_IsUnaligned
		bool handlerIsUnaligned = (handler.adjectives & 0x04) != 0; // HT_IsUnaligned
		bool throwIsVolatile = (throwAttributes & 0x02) != 0;      // TI_IsVolatile
		bool handlerIsVolatile = (handler.adjectives & 0x02) != 0; // HT_IsVolatile

		return (!byRefOnly || handlerIsRef)
			&& (!throwIsConst || handlerIsConst)
			&& (!throwIsUnaligned || handlerIsUnaligned)
			&& (!throwIsVolatile || handlerIsVolatile);
	}

	/**
	 * @brief Constructs an x86 catch object in the frame.
	 * @param proc Process supplying guest memory and execution.
	 * @param handler Decoded catch clause.
	 * @param frameBase Guest frame base address.
	 * @param thrownObjectAddr Guest thrown object address.
	 * @param catchableTypeAddr Guest catchable type address.
	 */
	void BuildCatchObject3(WindowsProcess& proc, const HandlerType3& handler, uint32_t frameBase, uint32_t thrownObjectAddr, uint32_t catchableTypeAddr) {
		if (handler.dispCatchObj == 0)
			return;

		uint32_t destAddr = frameBase + static_cast<uint32_t>(handler.dispCatchObj);

		uint32_t properties = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr);
		int32_t mdisp = proc.GetEngine()->ReadMemory<int32_t>(catchableTypeAddr + 8);
		uint32_t sizeOrOffset = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr + 0x14);
		uint32_t copyFunction = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypeAddr + 0x18);

		bool isReference = (handler.adjectives & 0x08) != 0;   // HT_IsReference
		bool isSimpleType = (properties & 0x01) != 0;           // CT_IsSimpleType
		bool hasVirtualBase = (properties & 0x04) != 0;         // CT_HasVirtualBase

		uint32_t adjustedSrc = thrownObjectAddr + static_cast<uint32_t>(mdisp);

		if (isReference) {
			proc.GetEngine()->WriteMemory<uint32_t>(destAddr, adjustedSrc);
		} else if (isSimpleType || copyFunction == 0) {
			// Limit the guest-supplied catch object size before copying.
			if (sizeOrOffset <= APIHooks::Common::kMaxGuestBufferBytes)
				proc.GetEngine()->WriteMemory(destAddr, proc.GetEngine()->ReadMemory(adjustedSrc, sizeOrOffset));
			else
				proc.LogProcess(LogLevel::Fatal, std::format("BuildCatchObject3: CatchableType size 0x{:X} exceeds the guest copy limit - catch object not constructed.", sizeOrOffset));
		} else {
			std::vector<uint32_t> args = { adjustedSrc };
			if (hasVirtualBase) args.insert(args.begin(), 1);

			proc.CallFunclet32(copyFunction, 0, destAddr, args);
		}
	}

	/**
	 * @brief Runs x86 frame cleanup down to the target state.
	 * @param proc Process supplying guest memory and execution.
	 * @param establisherNode Guest exception registration node address.
	 * @param unwindMap Decoded unwind entries.
	 * @param targetState State at which cleanup stops.
	 */
	void FrameUnwindToState32(WindowsProcess& proc, uint32_t establisherNode, const std::vector<UnwindMapEntry3>& unwindMap, int32_t targetState) {
		int32_t s = proc.GetEngine()->ReadMemory<int32_t>(establisherNode + 8);

		while (s > targetState) {
			if (s < 0 || s >= static_cast<int32_t>(unwindMap.size())) {
				proc.LogProcess(LogLevel::Fatal, std::format("FrameUnwindToState32: state {} out of range [0,{}) - aborting cleanup.", s, unwindMap.size()));
				break;
			}

			const UnwindMapEntry3& e = unwindMap[s];

			if (e.toState >= s) {
				proc.LogProcess(LogLevel::Fatal, std::format("FrameUnwindToState32: non-decreasing toState ({} -> {}) - corrupt unwind map, aborting cleanup.", s, e.toState));
				break;
			}

			proc.GetEngine()->WriteMemory<int32_t>(establisherNode + 8, e.toState);

			if (e.action != 0) {
				proc.LogProcess(LogLevel::Info, std::format("__CxxFrameHandler3: Running cleanup for state {} at 0x{:X}", s, e.action));
				proc.CallFunclet32(e.action, establisherNode + 0x0C, 0, {});
			}

			s = e.toState;
		}

		proc.GetEngine()->WriteMemory<int32_t>(establisherNode + 8, targetState);
	}
}

/**
 * @brief Handles x86 C++ exception matching and unwinding.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Vcruntime140::CxxFrameHandler3(WindowsProcess& proc) {
	uint32_t funcInfoAddr = proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_EAX);

	if (proc.CheckLuaOverride("hook_cxxFrameHandler3")) return;

	uint32_t pExceptionRecord = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t establisherNode = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t pContextRecord = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t pDispatcherContext = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	proc.LogProcess(LogLevel::CodeHook, std::format(
		"__CxxFrameHandler3(ExceptionRecord: 0x{:X}, EstablisherFrame: 0x{:X}, ContextRecord: 0x{:X}, DispatcherContext: 0x{:X})", pExceptionRecord, establisherNode, pContextRecord, pDispatcherContext));

	// FH3 is x86-only (matches __CxxFrameHandler4's guard - see CxxFrameHandler4)
	if (proc.Is64Mode()) {
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1); // ExceptionContinueSearch
		return;
	}

	FuncInfo3 funcInfo = ReadFuncInfo3(proc, funcInfoAddr);

	if (funcInfo.magic < 0x19930520 || funcInfo.magic > 0x19930522) {
		proc.LogProcess(LogLevel::Fatal, std::format("__CxxFrameHandler3: Bad FuncInfo magic 0x{:X} at 0x{:X} (EAX) - not a real FuncInfo. Treating as unhandled.", funcInfo.magic, funcInfoAddr));
		proc.GetEngine()->WriteRegister(UC_X86_REG_EAX, (uint32_t)1);
		return;
	}

	EXCEPTION_RECORD32_ exceptionRecord = proc.GetEngine()->ReadMemory<EXCEPTION_RECORD32_>(pExceptionRecord);
	bool isUnwinding = (exceptionRecord.ExceptionFlags & 0x6) != 0; // EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND

	auto unwindMap = ReadUnwindMap3(proc, funcInfo);

	if (isUnwinding) {
		FrameUnwindToState32(proc, establisherNode, unwindMap, -1);
		proc.GetEngine()->WriteRegister(UC_X86_REG_EAX, (uint32_t)1); // ExceptionContinueSearch
		return;
	}

	int32_t curState = proc.GetEngine()->ReadMemory<int32_t>(establisherNode + 8);

	if (funcInfo.tryBlockMapAddr == 0 || curState < 0 || curState >= funcInfo.maxState) {
		proc.GetEngine()->WriteRegister(UC_X86_REG_EAX, (uint32_t)1);
		return;
	}

	auto tryBlocks = ReadTryBlockMap3(proc, funcInfo);

	// Only a real _CxxThrowException-raised object carries type info to match against - anything
	// else (a hardware AV, or RaiseException with some other code) can only be caught by catch(...)
	bool isCxxException = exceptionRecord.ExceptionCode == 0xE06D7363 && exceptionRecord.NumberParameters == 3
		&& exceptionRecord.ExceptionInformation[0] == 0x19930520;

	uint32_t pExceptionObject = isCxxException ? exceptionRecord.ExceptionInformation[1] : 0;
	uint32_t pThrowInfo = isCxxException ? exceptionRecord.ExceptionInformation[2] : 0;

	if (isCxxException && pThrowInfo == 0)
		// throw; (rethrow) - the currently-propagating object isn't tracked, so this can only be
		// matched against catch(...); a typed catch downstream sees a null ThrowInfo and matches nothing
		proc.LogProcess(LogLevel::Warning, "__CxxFrameHandler3: rethrow (pThrowInfo == 0) - only catch(...) can match, propagating exception object is not tracked.");

	uint32_t throwAttributes = 0;
	uint32_t catchableTypesAddr = 0;
	uint32_t numCatchableTypes = 0;

	if (isCxxException && pThrowInfo != 0) {
		// ThrowInfo = { attributes:u32, pmfnUnwind:u32, pForwardCompat:u32, pCatchableTypeArray:u32(absolute) }
		throwAttributes = proc.GetEngine()->ReadMemory<uint32_t>(pThrowInfo);
		uint32_t catchableArrayAddr = proc.GetEngine()->ReadMemory<uint32_t>(pThrowInfo + 12);

		// CatchableTypeArray = { nCatchableTypes:u32, arrayOfCatchableTypes[nCatchableTypes]:u32[] (absolute) }
		numCatchableTypes = proc.GetEngine()->ReadMemory<uint32_t>(catchableArrayAddr);
		catchableTypesAddr = catchableArrayAddr + 4;

		// nCatchableTypes is read out of a ThrowInfo the guest can forge, and it bounds the match loop
		// below (one ReadMemory plus two string reads per iteration); clamp it
		if (numCatchableTypes > APIHooks::Common::kMaxGuestTableEntries) numCatchableTypes = APIHooks::Common::kMaxGuestTableEntries;
	}

	for (const TryBlockMapEntry3& tryBlock : tryBlocks) {
		if (curState < tryBlock.tryLow || curState > tryBlock.tryHigh)
			continue;

		for (const HandlerType3& handler : tryBlock.handlers) {
			bool isEllipsis = handler.typeDescriptorAddr == 0;
			uint32_t matchedCatchableAddr = 0;

			if (!isEllipsis) {
				if (!isCxxException) continue; // typed catch, but nothing C++-typed was thrown

				for (uint32_t k = 0; k < numCatchableTypes; k++) {
					uint32_t ctAddr = proc.GetEngine()->ReadMemory<uint32_t>(catchableTypesAddr + k * 4);

					if (MatchesCatchType3(proc, handler, ctAddr, throwAttributes)) {
						matchedCatchableAddr = ctAddr;
						break;
					}
				}

				if (matchedCatchableAddr == 0) continue;
			}

			proc.LogProcess(LogLevel::Info, std::format(
				"__CxxFrameHandler3: Matched catch at 0x{:X} (state {} in try [{},{}])",
				handler.handlerFuncletAddr, curState, tryBlock.tryLow, tryBlock.tryHigh));

			uint32_t frameBase = establisherNode + 0x0C;

			if (matchedCatchableAddr != 0)
				BuildCatchObject3(proc, handler, frameBase, pExceptionObject, matchedCatchableAddr);

			auto& pending = proc.processInfo.pendingCxxCatch32;
			pending.establisherNode = establisherNode;
			pending.frameBase = frameBase;
			pending.funcInfoAddr = funcInfoAddr;
			pending.handlerFuncletAddr = handler.handlerFuncletAddr;
			pending.targetState = tryBlock.tryLow - 1;

			exceptionRecord.ExceptionFlags |= 0x2; // EXCEPTION_UNWINDING
			proc.GetEngine()->WriteMemory(pExceptionRecord, exceptionRecord);

			auto& state = proc.processInfo.unwindState;
			state.targetFrame = establisherNode;
			state.targetIp = static_cast<uint64_t>(MagicTrap::CxxCatchTrampoline);
			state.exceptionRecordPtr = pExceptionRecord;
			state.contextRecordPtr = pContextRecord;
			state.originalEsp = proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_ESP);
			state.espAdjust = 0; // no guest call frame to pop - this isn't a stdcall RtlUnwind return

			uint32_t tebAddr = proc.GetThread(proc.GetCurrentThreadId())->tebAddress32;
			uint32_t headNode = proc.GetEngine()->ReadMemory<uint32_t>(tebAddr);

			ExceptionDispatcher(proc).DispatchUnwindFrame32(headNode);
			proc.processInfo.isContextSwitching = true;
			return;
		}
	}

	proc.GetEngine()->WriteRegister(UC_X86_REG_EAX, (uint32_t)1); // ExceptionContinueSearch
}

/**
 * @brief Handles x64 EH4 exception matching and unwinding.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Vcruntime140::CxxFrameHandler4(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cxxFrameHandler4")) return;

	uint64_t pExceptionRecord = proc.GetFunctionArgument(0);
	uint64_t establisherFrame = proc.GetFunctionArgument(1);
	uint64_t pContextRecord = proc.GetFunctionArgument(2);
	uint64_t pDispatcherContext = proc.GetFunctionArgument(3);

	proc.LogProcess(LogLevel::CodeHook, std::format(
		"__CxxFrameHandler4(ExceptionRecord: 0x{:X}, EstablisherFrame: 0x{:X}, ContextRecord: 0x{:X}, DispatcherContext: 0x{:X})", pExceptionRecord, establisherFrame, pContextRecord, pDispatcherContext));

	// EH4 is x64-only (matches __C_specific_handler's guard - see CSpecificHandler)
	if (!proc.Is64Mode()) {
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1); // ExceptionContinueSearch
		return;
	}

	DISPATCHER_CONTEXT64 dispatch = proc.GetEngine()->ReadMemory<DISPATCHER_CONTEXT64>(pDispatcherContext);
	__EXCEPTION_RECORD64 exceptionRecord = proc.GetEngine()->ReadMemory<__EXCEPTION_RECORD64>(pExceptionRecord);

	bool isUnwinding = (exceptionRecord.ExceptionFlags & 0x6) != 0; // EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND

	// HandlerData -> ULONG RVA to the FuncInfo4 blob (__GSHandlerCheck_EH4's leading GS-cookie
	// descriptor, when present, is not modeled - matches the common non-/GS binary case)
	uint32_t funcInfoRva = proc.GetEngine()->ReadMemory<uint32_t>(dispatch.HandlerData);
	uint64_t functionEntryBegin = proc.GetEngine()->ReadMemory<RUNTIME_FUNCTION>(dispatch.FunctionEntry).BeginAddress;

	FuncInfo4 funcInfo = DecodeFuncInfo4(proc, dispatch.ImageBase, dispatch.ImageBase + funcInfoRva, functionEntryBegin);
	int32_t curState = StateFromIp(proc, funcInfo, dispatch.ImageBase, functionEntryBegin, dispatch.ControlPc);
	auto unwindMap = DecodeUnwindMap(proc, dispatch.ImageBase, funcInfo.unwindMapAddr);

	if (isUnwinding) {
		// A catch in this frame stops unwinding at its tryLow state.
		auto& pending = proc.processInfo.pendingCxxCatch;
		int32_t stopState = -1;

		if (proc.processInfo.unwindState.active && pending.establisherFrame == establisherFrame)
			stopState = pending.targetTryLow;

		RunUnwindCleanup(proc, unwindMap, curState, stopState, establisherFrame);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1); // ExceptionContinueSearch
		return;
	}

	if (funcInfo.tryBlockMapAddr == 0 || curState < 0) {
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
		return;
	}

	auto tryBlocks = DecodeTryBlockMap(proc, dispatch.ImageBase, functionEntryBegin, funcInfo.tryBlockMapAddr);

	// Only a real _CxxThrowException-raised object carries type info to match against - anything
	// else (a hardware AV, or RaiseException with some other code) can only be caught by catch(...)
	bool isCxxException = exceptionRecord.ExceptionCode == 0xE06D7363 && exceptionRecord.NumberParameters == 4
		&& exceptionRecord.ExceptionInformation[0] == 0x19930520;

	uint64_t pExceptionObject = isCxxException ? exceptionRecord.ExceptionInformation[1] : 0;
	uint64_t pThrowInfo = isCxxException ? exceptionRecord.ExceptionInformation[2] : 0;
	uint64_t throwImageBase = isCxxException ? exceptionRecord.ExceptionInformation[3] : 0;

	uint32_t throwAttributes = 0;
	uint64_t catchableTypesAddr = 0;
	uint32_t numCatchableTypes = 0;

	if (isCxxException && pThrowInfo != 0) {
		// ThrowInfo = { attributes:u32, pmfnUnwind:i32, pForwardCompat:i32, pCatchableTypeArray:i32 }
		throwAttributes = proc.GetEngine()->ReadMemory<uint32_t>(pThrowInfo);
		int32_t catchableArrayRva = static_cast<int32_t>(proc.GetEngine()->ReadMemory<uint32_t>(pThrowInfo + 12));
		uint64_t catchableArrayAddr = throwImageBase + catchableArrayRva;

		// CatchableTypeArray = { nCatchableTypes:i32, arrayOfCatchableTypes[nCatchableTypes]:i32[] }
		numCatchableTypes = proc.GetEngine()->ReadMemory<uint32_t>(catchableArrayAddr);
		catchableTypesAddr = catchableArrayAddr + 4;

		// nCatchableTypes is read out of a ThrowInfo the guest can forge, and it bounds the match loop
		// below (one ReadMemory plus two string reads per iteration); clamp it
		if (numCatchableTypes > APIHooks::Common::kMaxGuestTableEntries) numCatchableTypes = APIHooks::Common::kMaxGuestTableEntries;
	}

	for (const TryBlockMapEntry4& tryBlock : tryBlocks) {
		if (curState < tryBlock.tryLow || curState > tryBlock.tryHigh)
			continue;

		for (const HandlerType4& handler : tryBlock.handlers) {
			bool isEllipsis = handler.typeDescriptorAddr == 0;
			uint64_t matchedCatchableAddr = 0;

			if (!isEllipsis) {
				if (!isCxxException) continue; // typed catch, but nothing C++-typed was thrown

				for (uint32_t k = 0; k < numCatchableTypes; k++) {
					int32_t ctRva = static_cast<int32_t>(proc.GetEngine()->ReadMemory<uint32_t>(catchableTypesAddr + static_cast<uint64_t>(k) * 4));
					uint64_t ctAddr = throwImageBase + ctRva;

					if (MatchesCatchType(proc, handler, ctAddr, throwImageBase, throwAttributes)) {
						matchedCatchableAddr = ctAddr;
						break;
					}
				}

				if (matchedCatchableAddr == 0) continue;
			}

			proc.LogProcess(LogLevel::Info, std::format(
				"__CxxFrameHandler4: Matched catch at 0x{:X} (state {} in try [{},{}])",
				handler.handlerFuncletAddr, curState, tryBlock.tryLow, tryBlock.tryHigh));

			if (matchedCatchableAddr != 0)
				BuildCatchObject(proc, handler, establisherFrame, pExceptionObject, matchedCatchableAddr, throwImageBase);

			auto& pending = proc.processInfo.pendingCxxCatch;
			pending.handlerFuncletAddr = handler.handlerFuncletAddr;
			pending.continuationAddr[0] = handler.continuationAddr[0];
			pending.continuationAddr[1] = handler.continuationAddr[1];
			pending.numContinuations = handler.numContinuations;
			pending.establisherFrame = establisherFrame;
			pending.targetTryLow = tryBlock.tryLow;

			proc.PerformUnwind(establisherFrame, static_cast<uint64_t>(MagicTrap::CxxCatchTrampoline), pExceptionRecord, 0, pContextRecord);
			return; // PerformUnwind already redirected RIP/RSP and set isContextSwitching
		}
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1); // ExceptionContinueSearch
}

/**
 * @brief Dispatches a C++ exception and terminates if unhandled.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Vcruntime140::CxxThrowException(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cxxThrowException")) return;

	uint64_t pExceptionObject = proc.GetFunctionArgument(0);
	uint64_t pThrowInfo = proc.GetFunctionArgument(1);

	uint32_t tid = proc.GetCurrentThreadId();
	uint64_t returnAddress = proc.ExtractReturnAddress();

	proc.LogProcess(LogLevel::CodeHook, std::format("_CxxThrowException(pExceptionObject: 0x{:X}, pThrowInfo: 0x{:X})", pExceptionObject, pThrowInfo));

	std::vector<uint64_t> args;
	args.push_back(0x19930520); // EH magic number - stable since VC++ 2005, identifies a C++ (vs SEH) exception
	args.push_back(pExceptionObject);
	args.push_back(pThrowInfo);

	if (proc.Is64Mode()) {
		// ThrowInfo/CatchableTypeArray/TypeDescriptor pointers are image-relative int32 offsets on
		// x64, not absolute pointers - resolving them needs the throwing module's image base
		uint64_t imageBase = 0, unusedRva = 0, unusedSize = 0;
		(void)proc.ResolveModuleForRip(returnAddress, imageBase, unusedRva, unusedSize);
		args.push_back(imageBase);
	}

	ExceptionDispatcher dispatcher(proc);
	bool handled = dispatcher.DispatchException(tid, 0xE06D7363, returnAddress, EXCEPTION_NONCONTINUABLE, args);

	// If handled, prevent FinishHook from running because ExceptionDispatcher already modified the context
	if (handled) {
		proc.processInfo.isContextSwitching = true;
	}
	// If not handled, terminate the process
	else {
		proc.LogProcess(LogLevel::Fatal, "Unhandled C++ exception in _CxxThrowException. Terminating process.");
		proc.processInfo.programExited = true;
		proc.processInfo.exitCode = 0xE06D7363;
		proc.GetEngine()->Stop();
	}
}
