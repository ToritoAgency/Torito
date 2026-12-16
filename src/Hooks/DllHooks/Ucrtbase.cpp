#include <torito/Hooks/DllHooks/Ucrtbase.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Returns the configured standard stream handle for an index.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Acrt_iob_func(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_acrt_iob_func")) return;

	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t result = 0;
	std::string streamName;

	switch (index) {
	case 0:
		result = proc.processInfo.config.stdinHandle;
		streamName = "STDIN";
		break;

	case 1:
		result = proc.processInfo.config.stdoutHandle;
		streamName = "STDOUT";
		break;

	case 2:
		result = proc.processInfo.config.stderrHandle;
		streamName = "STDERR";
		break;

	default:
		result = 0;
		break;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("__acrt_iob_func(index: {} (\"{}\")) -> FILE* 0x{:X}", index, streamName, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)result);
}

/**
 * @brief Frees a guest allocation from the configured heap.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Free(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_free")) return;

	uint64_t ptr = proc.GetFunctionArgument(0);

	uint64_t hHeap;
	if (proc.Is64Mode())
		hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	else
		hHeap = proc.processInfo.config.heap.address32;

	proc.FreeFromHeap(hHeap, ptr);

	proc.LogProcess(LogLevel::CodeHook, std::format("free(ptr: 0x{:X})", ptr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Starts processing an error-returning initializer range.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Initterm_e(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_initterm_e")) return;

	uint64_t begin = proc.GetFunctionArgument(0);
	uint64_t end = proc.GetFunctionArgument(1);

	proc.LogProcess(LogLevel::CodeHook, std::format("_initterm_e(pfbegin: 0x{:X}, pfend: 0x{:X})", begin, end));

	proc.processInfo.initTermState.current = begin;
	proc.processInfo.initTermState.end = end;
	proc.processInfo.initTermState.isE = true;

	// Capture the real return address/RSP now, before AdvanceInitTerm() starts repurposing RSP
	// for per-entry fake calls - it can no longer be read off the (by-then-drifted) stack later
	uint64_t callerSp = proc.Is64Mode()
		? proc.GetEngine()->ReadRegister<uint64_t>(UC_X86_REG_RSP)
		: static_cast<uint64_t>(proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_ESP));
	proc.processInfo.initTermState.callerReturnAddr = proc.Is64Mode()
		? proc.GetEngine()->ReadMemory<uint64_t>(callerSp)
		: static_cast<uint64_t>(proc.GetEngine()->ReadMemory<uint32_t>(callerSp));
	proc.processInfo.initTermState.callerStackAfterReturn = callerSp + (proc.Is64Mode() ? 8 : 4);

	proc.processInfo.isContextSwitching = true;
	proc.AdvanceInitTerm();
}

/**
 * @brief Starts processing an initializer range.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Intiterm(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_initterm")) return;

	uint64_t begin = proc.GetFunctionArgument(0);
	uint64_t end = proc.GetFunctionArgument(1);

	proc.LogProcess(LogLevel::CodeHook, std::format("_initterm(pfbegin: 0x{:X}, pfend: 0x{:X})", begin, end));

	proc.processInfo.initTermState.current = begin;
	proc.processInfo.initTermState.end = end;
	proc.processInfo.initTermState.isE = false;

	// Capture the real return address/RSP now, before AdvanceInitTerm() starts repurposing RSP
	// for per-entry fake calls - it can no longer be read off the (by-then-drifted) stack later
	uint64_t callerSp = proc.Is64Mode()
		? proc.GetEngine()->ReadRegister<uint64_t>(UC_X86_REG_RSP)
		: static_cast<uint64_t>(proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_ESP));
	proc.processInfo.initTermState.callerReturnAddr = proc.Is64Mode()
		? proc.GetEngine()->ReadMemory<uint64_t>(callerSp)
		: static_cast<uint64_t>(proc.GetEngine()->ReadMemory<uint32_t>(callerSp));
	proc.processInfo.initTermState.callerStackAfterReturn = callerSp + (proc.Is64Mode() ? 8 : 4);

	proc.processInfo.isContextSwitching = true;
	proc.AdvanceInitTerm();
}

/**
 * @brief Allocates guest memory from the configured heap.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Malloc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_malloc")) return;

	uint64_t size = static_cast<uint64_t>(proc.GetFunctionArgument(0));
	// Decide which heap to allocate from based on process mode
	uint64_t hHeap;
	if (proc.Is64Mode())
		hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	else
		hHeap = proc.processInfo.config.heap.address32;

	uint64_t resultAddr = proc.AllocateFromHeap(hHeap, size);

	proc.LogProcess(LogLevel::CodeHook, std::format("malloc(size: 0x{:X}) -> Address: 0x{:X}", size, resultAddr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), resultAddr);
}

/**
 * @brief Returns a cached guest slot containing the argument count.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::P_argc(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_p_argc")) return;

	uint64_t& slotAddr = proc.processInfo.cachedArgcSlotAddress;

	if (slotAddr == 0) {
		// Identify the correct Heap handle for the current mode
		uint64_t hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;

		slotAddr = proc.AllocateFromHeap(hHeap, 0x1000);

		uint32_t count = static_cast<uint32_t>(proc.processInfo.cmdlArgs.size());

		proc.GetEngine()->WriteMemory(slotAddr, count);

		proc.LogProcess(LogLevel::CodeHook, std::format("__p___argc() -> slot: 0x{:X} (value: {})", slotAddr, count));
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)slotAddr);
}

/**
 * @brief Returns a cached guest slot containing the argument vector.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::P_argv(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_p_argv")) return;

	// Remember the argv address if it's called multiple times
	uint64_t& argvArrayAddr = proc.processInfo.cachedArgvArrayAddress;
    uint64_t& slotAddr = proc.processInfo.cachedArgvSlotAddress;
    if (argvArrayAddr == 0) {
		bool currentModeIs64 = proc.Is64Mode();

		// Identify the correct Heap handle for the current mode
		uint64_t hHeap = currentModeIs64 ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;

		slotAddr = proc.AllocateFromHeap(hHeap, 0x1000);

		// Even in x64 proc, if we are in compatibility mode, pointers are 4 bytes
		size_t ptrSize = currentModeIs64 ? 8 : 4;

		// Calculate sizes
		size_t totalStringsSize = 0;
		for (const auto& arg : proc.processInfo.cmdlArgs)
			totalStringsSize += arg.size() + 1;

		size_t arraySize = (proc.processInfo.cmdlArgs.size() + 1) * ptrSize;

		// Allocate the heap
		argvArrayAddr = proc.AllocateFromHeap(hHeap, arraySize);
		uint64_t stringsBuffer = proc.AllocateFromHeap(hHeap, totalStringsSize);

		// Write strings and Build Pointer Array
		uint64_t currentStringPtr = stringsBuffer;
		std::vector<uint8_t> rawArrayBytes;

		for (const auto& arg : proc.processInfo.cmdlArgs) {
			// Write the actual characters
			std::vector<uint8_t> strBytes(arg.begin(), arg.end());
			strBytes.push_back(0);
			proc.GetEngine()->WriteMemory(currentStringPtr, strBytes);

			// Write pointer to that string into the byte array
			if (ptrSize == 8) {
				auto b = proc.ToBytes<uint64_t>(static_cast<uint64_t>(currentStringPtr));
				rawArrayBytes.insert(rawArrayBytes.end(), b.begin(), b.end());
			}
			else {
				auto b = proc.ToBytes<uint32_t>(static_cast<uint32_t>(currentStringPtr));
				rawArrayBytes.insert(rawArrayBytes.end(), b.begin(), b.end());
			}

			currentStringPtr += strBytes.size();
		}

		// Null-terminate the array
		for (size_t i = 0; i < ptrSize; ++i) rawArrayBytes.push_back(0);

		// Write the memory
		proc.GetEngine()->WriteMemory(argvArrayAddr, rawArrayBytes);
		proc.GetEngine()->WriteMemory(slotAddr, argvArrayAddr);

		proc.LogProcess(LogLevel::CodeHook, std::format("__p___argv() -> slot: 0x{:X} (array: 0x{:X})", slotAddr, argvArrayAddr));
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)slotAddr);
}

/**
 * @brief Returns a cached guest slot for the commit mode.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::P_commode(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_p_commode")) return;

	uint64_t& slotAddr = proc.processInfo.cachedCommodeSlotAddress;

	if (slotAddr == 0) {
		uint64_t hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
		slotAddr = proc.AllocateFromHeap(hHeap, 0x1000);
		proc.GetEngine()->WriteMemory<uint32_t>(slotAddr, 0);
		proc.LogProcess(LogLevel::CodeHook, std::format("__p__commode() -> slot: 0x{:X}", slotAddr));
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)slotAddr);
}

/**
 * @brief Returns a cached guest slot for the file mode.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::P_fmode(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_p_fmode")) return;

	uint64_t& slotAddr = proc.processInfo.cachedFmodeSlotAddress;

	if (slotAddr == 0) {
		uint64_t hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
		slotAddr = proc.AllocateFromHeap(hHeap, 0x1000);
		proc.GetEngine()->WriteMemory<uint32_t>(slotAddr, 0);
		proc.LogProcess(LogLevel::CodeHook, std::format("__p__fmode() -> slot: 0x{:X}", slotAddr));
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)slotAddr);
}

/**
 * @brief Logs an exception filter request and returns one.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Seh_filter_exe(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_seh_filter_exe")) return;

	uint32_t xcptCode = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t xcptPtrs = proc.GetFunctionArgument(1);

	proc.LogProcess(LogLevel::CodeHook, std::format("_seh_filter_exe(exceptionNum: 0x{:X}, exceptionPtr: 0x{:X})", xcptCode, xcptPtrs));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Formats arguments and writes the result to a stream.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Stdio_common_vfprintf(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_stdio_common_vfprintf")) return;

	// Skip the options argument (note that in x86 this catches the first 2 arguments)
	uint64_t options = proc.GetFunctionArgument(0);

	if (!proc.Is64Mode())
		options |= (proc.GetFunctionArgument(1) << 32);

	char idx = proc.Is64Mode() ? 0 : 1;

	uint64_t stream = proc.GetFunctionArgument(1 + idx);
	uint64_t fmtAddr = proc.GetFunctionArgument(2 + idx);

	uint64_t locale = proc.GetFunctionArgument(3 + idx);
	uint64_t vaListPtr = proc.GetFunctionArgument(4 + idx);

	std::string fmt = proc.ReadNullTerminatedString(fmtAddr);
	std::string finalResult = APIHooks::Common::FormatStdioString(proc, fmt, vaListPtr);

	std::string safeResult = Utils::SanitizeString(finalResult);
	proc.LogProcess(LogLevel::CodeHook, std::format("__stdio_common_vfprintf(options: {}, stream: 0x{:X}, format: 0x{:X} (\"{}\"), locale: {}, arglist: 0x{:X}) -> Characters printed: {}", options, stream, fmtAddr, Utils::SanitizeString(fmt), locale, vaListPtr, finalResult.length()));

	APIHooks::Common::WriteToHandle(proc, stream, finalResult, "__stdio_common_vfprintf");
}

/**
 * @brief Formats arguments and writes the result to guest memory.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Stdio_common_vsprintf(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_stdio_common_vsprintf")) return;

	// Skip the options argument (note that in x86 this catches the first 2 arguments)
	uint64_t options = proc.GetFunctionArgument(0);

	if (!proc.Is64Mode())
		options |= (proc.GetFunctionArgument(1) << 32);

	char idx = proc.Is64Mode() ? 0 : 1;

	uint64_t destAddr = proc.GetFunctionArgument(1 + idx);
	uint64_t buffer_count = proc.GetFunctionArgument(2 + idx);

	uint64_t fmtAddr = proc.GetFunctionArgument(3 + idx);
	uint64_t locale = proc.GetFunctionArgument(4 + idx);
	uint64_t vaListPtr = proc.GetFunctionArgument(5 + idx);

	std::string fmt = proc.ReadNullTerminatedString(fmtAddr);
	std::string finalResult = APIHooks::Common::FormatStdioString(proc, fmt, vaListPtr);

	// Write the formatted string back to the emulator
	proc.GetEngine()->WriteMemory(destAddr, std::vector<uint8_t>(finalResult.begin(), finalResult.end()));
	proc.GetEngine()->WriteMemory<uint8_t>(destAddr + finalResult.length(), 0);

	std::string safeResult = Utils::SanitizeString(finalResult);
	proc.LogProcess(LogLevel::CodeHook, std::format("__stdio_common_vsprintf(options: {}, buffer: 0x{:X} (\"{}\"), buffer_count: {}, format: 0x{:X} (\"{}\"), locale: {}, arglist: 0x{:X}) -> Size: {}", options, destAddr, safeResult, buffer_count, fmtAddr, Utils::SanitizeString(fmt), locale, vaListPtr, finalResult.length()));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)finalResult.length());
}

/**
 * @brief Copies a bounded guest string and reports write errors.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Strcpy_s(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_strcpy_s")) return;

	uint64_t destAddr = proc.GetFunctionArgument(0);
	uint64_t destSize = proc.GetFunctionArgument(1);
	uint64_t srcAddr = proc.GetFunctionArgument(2);

	std::string string = proc.ReadNullTerminatedString(srcAddr, destSize);

	uint64_t errorCode = 0;

	try {
		proc.GetEngine()->WriteMemory(destAddr, std::vector<uint8_t>(string.begin(), string.end()));
		proc.GetEngine()->WriteMemory<uint8_t>(destAddr + string.length(), 0);
	}

	catch (...) {
		errorCode = 1;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("strcpy_s(strDestination: 0x{:X}, numberOfElements: {}, strSource: 0x{:X} (\"{}\")) -> Error: {}", destAddr, destSize, srcAddr, string, errorCode));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), errorCode);
}

/**
 * @brief Returns the length of a guest string.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Strlen(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_strlen")) return;

	uint64_t str = proc.GetFunctionArgument(0);
	std::string string = proc.ReadNullTerminatedString(str);

	proc.LogProcess(LogLevel::CodeHook, std::format("strlen(str: 0x{:X} (\"{}\")) -> Length: {}", str, string, strlen(string.c_str())));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(strlen(string.c_str())));
}

/**
 * @brief Writes a guest buffer to a handle.
 * @param proc Process whose call and guest state are handled.
 */
void APIHooks::Ucrtbase::Write(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_write")) return;

	// In _write, fd is usually 0, 1, 2. 
	// But if they call _write(fileno(stdout)), they are passing the FD
	uint64_t stream = proc.GetFunctionArgument(0);
	uint64_t bufferAddr = proc.GetFunctionArgument(1);
	uint32_t count = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	if (static_cast<uint64_t>(count) > APIHooks::Common::kMaxGuestBufferBytes) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("_write(fd: 0x{:X}, buffer: 0x{:X}, count: 0x{:X}) -> Bytes written: -1", stream, bufferAddr, count));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(-1));
		return;
	}

	std::vector<uint8_t> contentBytes;

	try {
		contentBytes = proc.GetEngine()->ReadMemory(bufferAddr, count);
	}
	catch (const std::exception&) {
		// An unreadable buffer (UnicornEngineException) or a failed allocation returns -1 rather than
		// propagating out of the hook
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.LogProcess(LogLevel::CodeHook, std::format("_write(fd: 0x{:X}, buffer: 0x{:X}, count: 0x{:X}) -> Bytes written: -1", stream, bufferAddr, count));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(-1));
		return;
	}

  	std::string content(contentBytes.begin(), contentBytes.end());

  	proc.LogProcess(LogLevel::CodeHook, std::format("_write(fd: 0x{:X}, buffer: 0x{:X}, count: 0x{:X}) -> Bytes written: 0x{:X}", stream, bufferAddr, count, content.length()));
  	
  	// Delegate to the unified write logic
  	APIHooks::Common::WriteToHandle(proc, stream, content, "_write");
  }
