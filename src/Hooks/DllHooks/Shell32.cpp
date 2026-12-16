#include <torito/Hooks/DllHooks/Shell32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @namespace
 * @brief Holds command-line parsing helpers.
 */
namespace {

/**
 * @brief Splits a command line by the CommandLineToArgvW quoting and backslash rules.
 * @param line The command line.
 * @return The arguments; the first is the program name.
 */
std::vector<std::string> SplitCommandLine(const std::string& line) {
	auto blank = [](char c) { return c == ' ' || c == '\t'; };
	std::vector<std::string> args(1);
	size_t i = 0;

	// The program name takes backslashes literally and a leading quote runs to the next quote
	if (i < line.size() && line[i] == '"') {
		for (++i; i < line.size() && line[i] != '"'; ++i) args[0] += line[i];
		if (i < line.size()) ++i;
	} else {
		for (; i < line.size() && !blank(line[i]); ++i) args[0] += line[i];
	}

	while (i < line.size() && blank(line[i])) ++i;
	if (i == line.size())
		return args;
	args.emplace_back();

	int quotes = 0;          // 1 inside a quoted part
	size_t backslashes = 0;  // Length of the run just copied
	while (i < line.size()) {
		const char c = line[i];
		if (blank(c) && quotes == 0) {
			while (i < line.size() && blank(line[i])) ++i;
			if (i < line.size()) args.emplace_back();
			backslashes = 0;
		} else if (c == '\\') {
			args.back() += c;
			++backslashes;
			++i;
		} else if (c == '"') {
			// 2n backslashes give n and a quote delimiter; 2n+1 give n and a literal quote
			const bool literal = backslashes % 2 != 0;
			args.back().resize(args.back().size() - (backslashes + 1) / 2);
			if (literal) args.back() += '"';
			else ++quotes;
			backslashes = 0;
			// In a run of quotes every third one is literal
			for (++i; i < line.size() && line[i] == '"'; ++i) {
				if (++quotes == 3) {
					args.back() += '"';
					quotes = 0;
				}
			}
			if (quotes == 2) quotes = 0;
		} else {
			args.back() += c;
			backslashes = 0;
			++i;
		}
	}

	return args;
}
}

/**
 * @brief Splits a command line and writes an argument array to guest memory.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shell32::CommandLineToArgvW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_commandLineToArgvW")) return;

	uint64_t lpCmdLine = proc.GetFunctionArgument(0);
	uint64_t pNumArgs = proc.GetFunctionArgument(1);

	std::string cmdLine = lpCmdLine != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(lpCmdLine)) : "";

	const std::vector<std::string> args = SplitCommandLine(cmdLine);

	uint32_t argc = static_cast<uint32_t>(args.size());
	std::vector<WString> wideArgs;
	size_t stringsTotalBytes = 0;
	for (const auto& a : args) {
		wideArgs.push_back(Utils::StringToWString(a));
		stringsTotalBytes += (wideArgs.back().size() + 1) * sizeof(WChar);
	}

	const size_t pointerBytes = proc.Is64Mode() ? sizeof(uint64_t) : sizeof(uint32_t);
	size_t ptrsBytes = (argc + 1) * pointerBytes;
	size_t totalBytes = Utils::AlignUp(ptrsBytes + stringsTotalBytes, 0x1000);

	uint64_t argvArray = APIHooks::Common::VirtualAllocImpl(proc, 0, totalBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (argvArray != 0) {
		uint64_t currentStrAddr = argvArray + ptrsBytes;
		std::vector<uint8_t> argvPtrs(ptrsBytes, 0);
		for (uint32_t i = 0; i < argc; i++) {
			size_t strBytes = (wideArgs[i].size() + 1) * sizeof(WChar);
			std::vector<uint8_t> bytes(strBytes, 0);
			std::memcpy(bytes.data(), wideArgs[i].data(), wideArgs[i].size() * sizeof(WChar));
			proc.GetEngine()->WriteMemory(currentStrAddr, bytes);
			std::memcpy(argvPtrs.data() + i * pointerBytes, &currentStrAddr, pointerBytes);
			currentStrAddr += strBytes;
		}
		proc.GetEngine()->WriteMemory(argvArray, argvPtrs);
	}

	if (pNumArgs != 0) proc.GetEngine()->WriteMemory<uint32_t>(pNumArgs, argc);

	proc.LogProcess(LogLevel::CodeHook, std::format("CommandLineToArgvW(lpCmdLine: \"{}\") -> argc: {} (argv: 0x{:X})", cmdLine, argc, argvArray), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), argvArray);
}

/**
 * @brief Reports that launching a shell command is unsupported.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shell32::ShellExecuteA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_shellExecuteA")) return;

	uint64_t lpOperation = proc.GetFunctionArgument(1);
	uint64_t lpFile = proc.GetFunctionArgument(2);
	uint64_t lpParameters = proc.GetFunctionArgument(3);

	std::string operation = lpOperation != 0 ? proc.ReadNullTerminatedString(lpOperation) : "";
	std::string file = lpFile != 0 ? proc.ReadNullTerminatedString(lpFile) : "";
	std::string parameters = lpParameters != 0 ? proc.ReadNullTerminatedString(lpParameters) : "";

	// Child process spawning is not emulated; ShellExecute's own return isn't a real HINSTANCE
	constexpr uint64_t kSeErrFnf = 2; // SE_ERR_FNF

	proc.LogProcess(LogLevel::CodeHook, std::format("ShellExecuteA(lpOperation: \"{}\", lpFile: \"{}\", lpParameters: \"{}\") -> Result: {} (unsupported; child process creation is not emulated)", operation, file, parameters, kSeErrFnf), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("ShellExecuteA \"{}\" \"{}\"", file, parameters), nlohmann::json{
		{"api", "ShellExecuteA"}, {"operation", operation}, {"file", file}, {"parameters", parameters}, {"emulated", false}, {"supported", false}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kSeErrFnf);
}

/**
 * @brief Reports an invalid request or an unsupported shell launch.
 * @param proc The process whose API call is being handled.
 * @param isWide Whether the request uses wide-character strings.
 */
void APIHooks::Shell32::ShellExecuteEx(WindowsProcess& proc, bool isWide) {
	uint64_t lpExecInfo = proc.GetFunctionArgument(0);
	if (lpExecInfo == 0) {
		proc.lastError = ERROR_INVALID_PARAMETER;
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	bool is64 = proc.Is64Mode();
	uint32_t ptrSize = is64 ? 8u : 4u;
	// SHELLEXECUTEINFO(A/W): cbSize(4) + fMask(4) + hwnd(ptr) + lpVerb(ptr) + lpFile(ptr) + ..
	uint64_t lpFilePtr = lpExecInfo + 8 + ptrSize * 2;
	uint64_t filePtrValue = is64 ? proc.GetEngine()->ReadMemory<uint64_t>(lpFilePtr) : proc.GetEngine()->ReadMemory<uint32_t>(lpFilePtr);

	std::string file;
	if (filePtrValue != 0) file = isWide ? Utils::WStringToString(proc.ReadNullTerminatedWString(filePtrValue)) : proc.ReadNullTerminatedString(filePtrValue);

	// Standalone engine does not spawn child processes; return explicit unsupported failure
	proc.lastError = ERROR_NOT_SUPPORTED;

	proc.LogProcess(LogLevel::CodeHook, std::format("{}(lpExecInfo: 0x{:X} (file: \"{}\")) -> Success: 0 (unsupported; child process creation is not emulated)", isWide ? "ShellExecuteExW" : "ShellExecuteExA", lpExecInfo, file), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, std::format("{} \"{}\"", isWide ? "ShellExecuteExW" : "ShellExecuteExA", file), nlohmann::json{
		{"api", isWide ? "ShellExecuteExW" : "ShellExecuteExA"}, {"file", file}, {"emulated", false}, {"supported", false}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Handles an ANSI extended shell launch request.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shell32::ShellExecuteExA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_shellExecuteExA")) return;
	ShellExecuteEx(proc, false);
}

/**
 * @brief Handles a wide-character extended shell launch request.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shell32::ShellExecuteExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_shellExecuteExW")) return;
	ShellExecuteEx(proc, true);
}

/**
 * @brief Returns simulated file information for the requested flags.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shell32::ShGetFileInfoW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_shGetFileInfoW")) return;

	uint64_t pszPath = proc.GetFunctionArgument(0);
	uint32_t dwFileAttributes = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t psfi = proc.GetFunctionArgument(2);
	uint32_t cbFileInfo = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t uFlags = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	constexpr uint32_t kShgfiIcon = 0x100;
	constexpr uint32_t kShgfiAttributes = 0x800;
	constexpr uint32_t kShgfiDisplayName = 0x200;
	constexpr uint32_t kShgfiTypeName = 0x400;
	constexpr uint32_t kShgfiExeType = 0x2000;
	constexpr uint32_t kShgfiUseFileAttributes = 0x10;

	std::string path = pszPath != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszPath)) : "";
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string realPath = vfs.GetRealPath(path);
	uint32_t attributes = (uFlags & kShgfiUseFileAttributes) != 0 ? dwFileAttributes : vfs.GetAttributes(realPath);
	bool isDirectory = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;

	uint64_t result = 0;

	if (uFlags & kShgfiExeType) {
		// MSDN: returns 0 for a non-executable, else a packed type/version word — this engine does
		// not classify executable subtypes, so any file at all is reported as a plain Win32 EXE
		std::string lower = path;
		std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
		result = (!isDirectory && lower.size() >= 4 && lower.compare(lower.size() - 4, 4, ".exe") == 0) ? 0x00004D5Au /* 'MZ' low word, WIN32 */ : 0;
	} else if (uFlags & kShgfiIcon) {
		// No real icon/GDI subsystem exists to extract an icon from (this engine does not
		// render pixels or GDI) — reported as failure rather than fabricating a handle
		result = 0;
	} else {
		result = 1;
		if (psfi != 0) {
			proc.GetEngine()->WriteMemory<uint64_t>(psfi, 0);   // hIcon
			proc.GetEngine()->WriteMemory<uint32_t>(psfi + 8, 0); // iIcon

			if (uFlags & kShgfiAttributes) proc.GetEngine()->WriteMemory<uint32_t>(psfi + 12, attributes);

			if (uFlags & kShgfiDisplayName) {
				std::filesystem::path p(path);
				WString displayName = Utils::StringToWString(p.filename().string());
				std::vector<uint8_t> bytes(reinterpret_cast<const uint8_t*>(displayName.c_str()), reinterpret_cast<const uint8_t*>(displayName.c_str()) + (displayName.size() + 1) * sizeof(WChar));
				bytes.resize(static_cast<size_t>(MAX_PATH) * sizeof(WChar), 0);
				proc.GetEngine()->WriteMemory(psfi + 16, bytes);
			}

			if (uFlags & kShgfiTypeName) {
				const char* typeName = isDirectory ? "File folder" : "File";
				WString wideType = Utils::StringToWString(typeName);
				std::vector<uint8_t> bytes(reinterpret_cast<const uint8_t*>(wideType.c_str()), reinterpret_cast<const uint8_t*>(wideType.c_str()) + (wideType.size() + 1) * sizeof(WChar));
				bytes.resize(80 * sizeof(WChar), 0);
				proc.GetEngine()->WriteMemory(psfi + 16 + static_cast<uint64_t>(MAX_PATH) * sizeof(WChar), bytes);
			}
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SHGetFileInfoW(pszPath: 0x{:X} (\"{}\"), dwFileAttributes: 0x{:X}, psfi: 0x{:X}, cbFileInfo: {}, uFlags: 0x{:X}) -> Result: 0x{:X}", pszPath, path, dwFileAttributes, psfi, cbFileInfo, uFlags, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Writes a fixed path for the requested folder identifier.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shell32::ShGetFolderPathW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_shGetFolderPathW")) return;

	uint32_t csidl = static_cast<uint32_t>(proc.GetFunctionArgument(1)) & 0xFF;
	uint64_t pszPath = proc.GetFunctionArgument(4);

	// Fixed folder set, same identity this engine reports elsewhere (GetTempPathA/W etc.)
	std::string path;
	switch (csidl) {
		case 0x1A: path = "C:\\Users\\user\\AppData\\Roaming"; break; // CSIDL_APPDATA
		case 0x05: path = "C:\\Users\\user\\Documents"; break;        // CSIDL_PERSONAL
		case 0x28: path = "C:\\Users\\user"; break;                   // CSIDL_PROFILE
		case 0x25: path = "C:\\Windows\\System32"; break;             // CSIDL_SYSTEM
		case 0x24: path = "C:\\Windows"; break;                       // CSIDL_WINDOWS
		default: path = "C:\\Users\\user\\AppData\\Roaming"; break;
	}

	if (pszPath != 0) {
		WString wide = Utils::StringToWString(path);
		std::vector<uint8_t> bytes((wide.size() + 1) * sizeof(WChar), 0);
		std::memcpy(bytes.data(), wide.data(), wide.size() * sizeof(WChar));
		proc.GetEngine()->WriteMemory(pszPath, bytes);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SHGetFolderPathW(csidl: 0x{:X}) -> \"{}\" (S_OK)", csidl, path), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Allocates a fixed roaming application data path.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Shell32::ShGetKnownFolderPath(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_shGetKnownFolderPath")) return;

	uint64_t ppszPath = proc.GetFunctionArgument(3);
	std::string path = "C:\\Users\\user\\AppData\\Roaming";

	if (ppszPath != 0) {
		WString wide = Utils::StringToWString(path);
		size_t strBytes = (wide.size() + 1) * sizeof(WChar);
		uint64_t bufferAddr = APIHooks::Common::VirtualAllocImpl(proc, 0, Utils::AlignUp(strBytes, 0x1000), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
		if (bufferAddr != 0) {
			std::vector<uint8_t> bytes(strBytes, 0);
			std::memcpy(bytes.data(), wide.data(), wide.size() * sizeof(WChar));
			proc.GetEngine()->WriteMemory(bufferAddr, bytes);
			proc.GetEngine()->WriteMemory<uint64_t>(ppszPath, bufferAddr);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SHGetKnownFolderPath(...) -> \"{}\" (S_OK)", path), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}
