#include <torito/Hooks/DllHooks/Ntdll.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Reports version fields from shared data and returns success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlGetVersion(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlGetVersion")) return;

	uint64_t lpVersionInformation = proc.GetFunctionArgument(0);

	// ReactOS/Wine both implement RtlGetVersion as an unconditional success - it never validates or
	// reports back dwOSVersionInfoSize, unlike GetVersionExA/W
	if (lpVersionInformation != 0) {
		KUSER_SHARED_DATA kuser = proc.GetEngine()->ReadMemory<KUSER_SHARED_DATA>(proc.processInfo.config.context.kuserSharedDataAddress);

		proc.GetEngine()->WriteMemory<uint32_t>(lpVersionInformation + 4, kuser.NtMajorVersion);
		proc.GetEngine()->WriteMemory<uint32_t>(lpVersionInformation + 8, kuser.NtMinorVersion);
		proc.GetEngine()->WriteMemory<uint32_t>(lpVersionInformation + 0xC, kuser.NtBuildNumber);
		proc.GetEngine()->WriteMemory<uint32_t>(lpVersionInformation + 0x10, static_cast<uint32_t>(VER_PLATFORM_WIN32_NT));

		uint32_t size = proc.GetEngine()->ReadMemory<uint32_t>(lpVersionInformation);
		if (size >= 0x11C) { // sizeof(RTL_OSVERSIONINFOEXW) - Ex tail present
			proc.GetEngine()->WriteMemory<uint16_t>(lpVersionInformation + 0x118, static_cast<uint16_t>(kuser.SuiteMask));
			proc.GetEngine()->WriteMemory<uint8_t>(lpVersionInformation + 0x11A, kuser.ProductTypeIsValid ? static_cast<uint8_t>(kuser.NtProductType) : 0);
		}

		proc.LogProcess(LogLevel::CodeHook, std::format("RtlGetVersion(VersionInformation: 0x{:X}) -> NT Status: 0x0 ({}.{}.{})", lpVersionInformation, kuser.NtMajorVersion, kuser.NtMinorVersion, kuser.NtBuildNumber), CATEGORY_ANTI_ANALYSIS);
	} else {
		proc.LogProcess(LogLevel::CodeHook, "RtlGetVersion(VersionInformation: 0x0) -> NT Status: 0x0");
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0)); // STATUS_SUCCESS
}

/**
 * @brief Waits on guest handles using the requested wait mode and timeout.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtWaitForMultipleObjects(WindowsProcess& proc) {
    if (proc.CheckLuaOverride("hook_ntWaitForMultipleObjects")) return;

    uint32_t count = static_cast<uint32_t>(proc.GetFunctionArgument(0));
    uint64_t handles = proc.GetFunctionArgument(1);
    uint32_t waitType = static_cast<uint32_t>(proc.GetFunctionArgument(2)); // 0 = WaitAll, 1 = WaitAny
    bool alertable = proc.GetFunctionArgument(3) != 0;
    uint64_t timeout = proc.GetFunctionArgument(4);

    bool waitAll = (waitType == 0);
    uint32_t milliseconds = APIHooks::Common::ParseNtRelativeTimeoutMs(proc, timeout);

    APIHooks::Common::WaitForMultipleObjectsImpl(proc, "NtWaitForMultipleObjects", count, handles, waitAll, milliseconds, alertable);
}

/**
 * @brief Allocates a registration handle when the required pointers are present.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::EtwEventRegister(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_etwEventRegister")) return;

	uint64_t ProviderId = proc.GetFunctionArgument(0);
	uint64_t EnableCallback = proc.GetFunctionArgument(1);
	uint64_t CallbackContext = proc.GetFunctionArgument(2);
	uint64_t RegHandle = proc.GetFunctionArgument(3);

	uint32_t status = ERROR_SUCCESS;
	uint64_t regHandleValue = 0;

	if (ProviderId == 0 || RegHandle == 0) {
		status = ERROR_INVALID_PARAMETER;
	}
	else {
		regHandleValue = proc.nextEtwRegHandle++;
		proc.GetEngine()->WriteMemory<uint64_t>(RegHandle, regHandleValue);

	}

	proc.LogProcess(LogLevel::CodeHook, std::format("EtwEventRegister(ProviderId: 0x{:X}, EnableCallback: 0x{:X}, CallbackContext: 0x{:X}, RegHandle: 0x{:X} (0x{:X})) -> Error code: {}", ProviderId, EnableCallback, CallbackContext, RegHandle, regHandleValue, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Reports success for a nonzero registration handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::EtwEventSetInformation(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_etwEventSetInformation")) return;

	uint64_t RegHandle = proc.GetFunctionArgument(0);
	uint32_t InformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t EventInformation = proc.GetFunctionArgument(2);
	uint32_t InformationLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	uint32_t status = (RegHandle == 0) ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;

	proc.LogProcess(LogLevel::CodeHook, std::format("EtwEventSetInformation(RegHandle: 0x{:X}, InformationClass: {}, EventInformation: 0x{:X}, InformationLength: {}) -> Error code: {}", RegHandle, InformationClass, EventInformation, InformationLength, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Reports success for a nonzero registration handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::EtwEventUnregister(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_etwEventUnregister")) return;

	uint64_t RegHandle = proc.GetFunctionArgument(0);

	uint32_t status = (RegHandle == 0) ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;

	proc.LogProcess(LogLevel::CodeHook, std::format("EtwEventUnregister(RegHandle: 0x{:X}) -> Error code: {}", RegHandle, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Logs CVE telemetry and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::CveEventWrite(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_cveEventWrite")) return;

	uint64_t cveId = proc.GetFunctionArgument(0);
	uint64_t additionalDetails = proc.GetFunctionArgument(1);

	std::string cveIdStr = cveId != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(cveId)) : "";

	// No ETW consumer is modeled to observe this telemetry write; the call always reports success
	constexpr uint32_t kSOk = 0;

	proc.LogProcess(LogLevel::CodeHook, std::format("CveEventWrite(CveId: \"{}\", AdditionalDetails: 0x{:X}) -> HRESULT: 0x{:X} (S_OK)", cveIdStr, additionalDetails, kSOk), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("CveEventWrite \"{}\"", cveIdStr), nlohmann::json{
		{"api", "CveEventWrite"}, {"cveId", cveIdStr}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(kSOk));
}

/**
 * @brief Reports an empty security descriptor for a valid GUID pointer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::EventAccessQuery(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_eventAccessQuery")) return;

	uint64_t guid = proc.GetFunctionArgument(0);
	uint64_t buffer = proc.GetFunctionArgument(1);
	uint64_t bufferSize = proc.GetFunctionArgument(2);

	// No per-provider security descriptor store is modeled; report an empty descriptor rather than
	// fail the call outright, matching the no-op posture of the sibling Etw*/EventAccess* hooks
	uint32_t status = (guid == 0) ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
	if (status == ERROR_SUCCESS && bufferSize != 0) proc.GetEngine()->WriteMemory<uint32_t>(bufferSize, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("EventAccessQuery(Guid: 0x{:X}, Buffer: 0x{:X}) -> Error code: {}", guid, buffer, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Reports success for a valid GUID pointer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::EventAccessControl(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_eventAccessControl")) return;

	uint64_t guid = proc.GetFunctionArgument(0);
	uint32_t operation = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t sid = proc.GetFunctionArgument(2);
	uint32_t rights = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	bool allowOrDeny = proc.GetFunctionArgument(4) != 0;

	uint32_t status = (guid == 0) ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;

	proc.LogProcess(LogLevel::CodeHook, std::format("EventAccessControl(Guid: 0x{:X}, Operation: {}, Sid: 0x{:X}, Rights: 0x{:X}, AllowOrDeny: {}) -> Error code: {}", guid, operation, sid, rights, allowOrDeny, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Reports success for a valid GUID pointer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::EventAccessRemove(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_eventAccessRemove")) return;

	uint64_t guid = proc.GetFunctionArgument(0);

	uint32_t status = (guid == 0) ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;

	proc.LogProcess(LogLevel::CodeHook, std::format("EventAccessRemove(Guid: 0x{:X}) -> Error code: {}", guid, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Allocates guest memory and reports the aligned region.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtAllocateVirtualMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntAllocateVirtualMemory")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t baseAddressPtr = proc.GetFunctionArgument(1);
	uint64_t regionSizePtr = proc.GetFunctionArgument(3);
	uint32_t allocationType = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint32_t protect = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	bool is64 = proc.Is64Mode();
	uint64_t lpAddress = 0, dwSize = 0;
	if (baseAddressPtr != 0) lpAddress = is64 ? proc.GetEngine()->ReadMemory<uint64_t>(baseAddressPtr) : proc.GetEngine()->ReadMemory<uint32_t>(baseAddressPtr);
	if (regionSizePtr != 0) dwSize = is64 ? proc.GetEngine()->ReadMemory<uint64_t>(regionSizePtr) : proc.GetEngine()->ReadMemory<uint32_t>(regionSizePtr);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t addr = APIHooks::Common::VirtualAllocImpl(proc, lpAddress, dwSize, allocationType, protect);
	bool isRwx = (protect & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE;
	uint64_t status = 0;

	if (addr == 0) {
		status = 0xC0000017u; // STATUS_NO_MEMORY
	} else {
		if (baseAddressPtr != 0) {
			if (is64) proc.GetEngine()->WriteMemory<uint64_t>(baseAddressPtr, addr);
			else proc.GetEngine()->WriteMemory<uint32_t>(baseAddressPtr, static_cast<uint32_t>(addr));
		}
		uint64_t alignedSize = Utils::AlignUp(dwSize, 0x1000);
		if (regionSizePtr != 0) {
			if (is64) proc.GetEngine()->WriteMemory<uint64_t>(regionSizePtr, alignedSize);
			else proc.GetEngine()->WriteMemory<uint32_t>(regionSizePtr, static_cast<uint32_t>(alignedSize));
		}
		if (isRwx) proc.DispatchMemoryDump(addr, dwSize, "NtAllocateVirtualMemory RWX");
		if (APIHooks::Common::IsExecutableProtect(protect)) proc.MarkDirtyWrite(addr, dwSize);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtAllocateVirtualMemory(ProcessHandle: 0x{:X}, BaseAddress: 0x{:X}, RegionSize: 0x{:X}, AllocationType: 0x{:X}, Protect: 0x{:X}) -> Address: 0x{:X}", hProcess, lpAddress, dwSize, allocationType, protect, addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("NtAllocateVirtualMemory 0x{:X} ({} bytes){}", addr, dwSize, isRwx ? " -> RWX" : ""), nlohmann::json{
		{"api", "NtAllocateVirtualMemory"}, {"address", addr}, {"size", dwSize}, {"allocationType", allocationType},
		{"protect", protect}, {"isRwx", isRwx}, {"cross_process", !target.isSelf}, {"resolved", target.isSelf}
	}.dump(), addr);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Creates a thread through the resolved process target.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateThreadEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateThreadEx")) return;

	uint64_t threadHandleOut = proc.GetFunctionArgument(0);
	uint64_t hProcess = proc.GetFunctionArgument(3);
	uint64_t startRoutine = proc.GetFunctionArgument(4);
	uint64_t argument = proc.GetFunctionArgument(5);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	APIHooks::Common::RemoteThreadResult result = APIHooks::Common::CreateRemoteThreadImpl(proc, target, startRoutine, argument);

	if (threadHandleOut != 0)
		proc.GetEngine()->WriteMemory(threadHandleOut, static_cast<uint64_t>(result.handle));

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateThreadEx(ProcessHandle: 0x{:X}, StartRoutine: 0x{:X}, Argument: 0x{:X}) -> NT Status: 0x{:X} (ThreadHandle: 0x{:X}, executed: {})", hProcess, startRoutine, argument, result.handle != 0 ? 0u : 0xC0000001u, result.handle, result.executed), CATEGORY_THREAD);
	proc.DispatchTelemetry(CATEGORY_THREAD, std::format("NtCreateThreadEx -> 0x{:X}", startRoutine), nlohmann::json{
		{"api", "NtCreateThreadEx"}, {"startAddress", startRoutine}, {"parameter", argument},
		{"cross_process", !target.isSelf}, {"resolved", target.isSelf}, {"handle", result.handle}
	}.dump(), startRoutine);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result.handle != 0 ? 0u : STATUS_UNSUCCESSFUL);
}

/**
 * @brief Starts the service named by a guest driver service path.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtLoadDriver(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntLoadDriver")) return;

	uint64_t pDriverServiceName = proc.GetFunctionArgument(0);

	std::string driverServicePath;
	if (pDriverServiceName != 0) {
		uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(pDriverServiceName);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(pDriverServiceName + 8);
		if (buffer != 0 && length > 0 && length <= APIHooks::Common::kMaxGuestStringChars * sizeof(WChar)) {
			auto bytes = proc.GetEngine()->ReadMemory(buffer, length);
			WString wide(reinterpret_cast<const WChar*>(bytes.data()), length / sizeof(WChar));
			driverServicePath = Utils::WStringToString(wide);
		}
	}

	size_t lastSep = driverServicePath.find_last_of('\\');
	std::string serviceName = lastSep != std::string::npos ? driverServicePath.substr(lastSep + 1) : driverServicePath;

	uint32_t ntStatus;
	if (serviceName.empty()) {
		ntStatus = 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
	} else {
		bool success = APIHooks::Common::StartServiceImpl(proc, serviceName, "NtLoadDriver");
		ntStatus = success ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtLoadDriver(DriverServiceName: \"{}\") -> NT Status: 0x{:X}", driverServicePath, ntStatus), CATEGORY_SERVICE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Dispatches a device control request and writes its status block.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtDeviceIoControlFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntDeviceIoControlFile")) return;

	uint64_t fileHandle = proc.GetFunctionArgument(0);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(4);
	uint32_t ioControlCode = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint64_t inputBuffer = proc.GetFunctionArgument(6);
	uint32_t inputBufferLength = static_cast<uint32_t>(proc.GetFunctionArgument(7));
	uint64_t outputBuffer = proc.GetFunctionArgument(8);
	uint32_t outputBufferLength = static_cast<uint32_t>(proc.GetFunctionArgument(9));

	uint32_t bytesReturned = 0;
	bool success = APIHooks::Common::DeviceIoControlImpl(proc, fileHandle, ioControlCode, inputBuffer, inputBufferLength, outputBuffer, outputBufferLength, bytesReturned);

	uint32_t ntStatus;
	if (success) {
		ntStatus = 0u; // STATUS_SUCCESS
	} else {
		switch (proc.lastError) {
			case ERROR_INVALID_HANDLE:      ntStatus = 0xC0000008u; break; // STATUS_INVALID_HANDLE
			case ERROR_INSUFFICIENT_BUFFER: ntStatus = 0xC0000023u; break; // STATUS_BUFFER_TOO_SMALL
			case ERROR_INVALID_FUNCTION:    ntStatus = 0xC0000010u; break; // STATUS_INVALID_DEVICE_REQUEST
			default:                        ntStatus = 0xC0000001u; break; // STATUS_UNSUCCESSFUL
		}
	}

	if (ioStatusBlock != 0) {
		if (proc.Is64Mode()) {
			proc.GetEngine()->WriteMemory<uint64_t>(ioStatusBlock, ntStatus);
			proc.GetEngine()->WriteMemory<uint64_t>(ioStatusBlock + 8, bytesReturned);
		} else {
			proc.GetEngine()->WriteMemory<uint32_t>(ioStatusBlock, ntStatus);
			proc.GetEngine()->WriteMemory<uint32_t>(ioStatusBlock + 4, bytesReturned);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtDeviceIoControlFile(FileHandle: 0x{:X}, IoControlCode: 0x{:X}, InputBuffer: 0x{:X}, InputBufferLength: 0x{:X}, OutputBuffer: 0x{:X}, OutputBufferLength: 0x{:X}) -> NT Status: 0x{:X}", fileHandle, ioControlCode, inputBuffer, inputBufferLength, outputBuffer, outputBufferLength, ntStatus), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Maps a tracked section into guest memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtMapViewOfSection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntMapViewOfSection")) return;

	uint64_t sectionHandle = proc.GetFunctionArgument(0);
	uint64_t hProcess = proc.GetFunctionArgument(1);
	uint64_t baseAddressPtr = proc.GetFunctionArgument(2);
	uint64_t viewSizePtr = proc.GetFunctionArgument(6);
	uint32_t win32Protect = static_cast<uint32_t>(proc.GetFunctionArgument(9));

	bool is64 = proc.Is64Mode();
	uint64_t requestedViewSize = 0;
	if (viewSizePtr != 0) requestedViewSize = is64 ? proc.GetEngine()->ReadMemory<uint64_t>(viewSizePtr) : proc.GetEngine()->ReadMemory<uint32_t>(viewSizePtr);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t addr = 0;
	uint32_t status = 0xC0000008u; // STATUS_INVALID_HANDLE

	auto it = proc.sections.find(sectionHandle);
	if (it != proc.sections.end()) {
		auto& section = it->second;
		uint64_t viewSize = requestedViewSize != 0 ? requestedViewSize : section.size;

		if (viewSize > APIHooks::Common::kMaxGuestAllocationBytes) {
			status = 0xC0000017u; // STATUS_NO_MEMORY
		}
		else {
			try {
				uint64_t alignedSize = Utils::AlignUp(viewSize, 0x1000);
				// NtMapViewOfSection places a system-chosen view on the same 64 KB allocation
				// granularity MapViewOfFile does - it is the routine MapViewOfFile is built on
				addr = proc.processInfo.userAllocator->Allocate(alignedSize, APIHooks::Common::kAllocationGranularity);
				if (addr != 0) {
					proc.GetEngine()->AllocateMemory(addr, alignedSize, WindowsProcess::TranslateWindowsMemoryProtect(win32Protect != 0 ? win32Protect : PAGE_EXECUTE_READWRITE));
					if (!section.lastViewBytes.empty()) {
						std::vector<uint8_t> seed = section.lastViewBytes;
						seed.resize(static_cast<size_t>(alignedSize), 0);
						proc.GetEngine()->WriteMemory(addr, seed);
					}
					if (baseAddressPtr != 0) {
						if (is64) proc.GetEngine()->WriteMemory<uint64_t>(baseAddressPtr, addr);
						else proc.GetEngine()->WriteMemory<uint32_t>(baseAddressPtr, static_cast<uint32_t>(addr));
					}
					if (viewSizePtr != 0) {
						if (is64) proc.GetEngine()->WriteMemory<uint64_t>(viewSizePtr, alignedSize);
						else proc.GetEngine()->WriteMemory<uint32_t>(viewSizePtr, static_cast<uint32_t>(alignedSize));
					}
					proc.sectionViews[addr] = { sectionHandle, alignedSize };
					status = 0; // STATUS_SUCCESS
				} else {
					status = 0xC0000017u; // STATUS_NO_MEMORY
				}
			}
			catch (const std::exception&) {
				// A refused mapping (UnicornEngineException) or a failed allocation reports a failed
				// view rather than propagating out of the hook
				addr = 0;
				status = 0xC0000017u; // STATUS_NO_MEMORY
			}
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtMapViewOfSection(SectionHandle: 0x{:X}, ProcessHandle: 0x{:X}, BaseAddress: 0x{:X}, ViewSize: {}, Win32Protect: 0x{:X}) -> NT Status: 0x{:X}", sectionHandle, hProcess, addr, requestedViewSize, win32Protect, status), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("NtMapViewOfSection 0x{:X} ({} bytes)", addr, requestedViewSize), nlohmann::json{
		{"api", "NtMapViewOfSection"}, {"section", sectionHandle}, {"address", addr}, {"size", requestedViewSize},
		{"cross_process", !target.isSelf}, {"resolved", target.isSelf}
	}.dump(), addr);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Changes guest memory protection and reports the aligned region.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtProtectVirtualMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntProtectVirtualMemory")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t baseAddressPtr = proc.GetFunctionArgument(1);
	uint64_t regionSizePtr = proc.GetFunctionArgument(2);
	uint32_t newProtect = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t oldProtectPtr = proc.GetFunctionArgument(4);

	bool is64 = proc.Is64Mode();
	uint64_t lpAddress = 0, dwSize = 0;
	if (baseAddressPtr != 0) lpAddress = is64 ? proc.GetEngine()->ReadMemory<uint64_t>(baseAddressPtr) : proc.GetEngine()->ReadMemory<uint32_t>(baseAddressPtr);
	if (regionSizePtr != 0) dwSize = is64 ? proc.GetEngine()->ReadMemory<uint64_t>(regionSizePtr) : proc.GetEngine()->ReadMemory<uint32_t>(regionSizePtr);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t status = 0xC000000Du; // STATUS_INVALID_PARAMETER
	uint32_t oldProtect = 0;

	if (baseAddressPtr != 0 && lpAddress != 0) {
		try {
			oldProtect = WindowsProcess::TranslateUnicornMemoryProtect(proc.GetEngine()->ProtectMemory(lpAddress, dwSize, WindowsProcess::TranslateWindowsMemoryProtect(newProtect)));
			if (oldProtectPtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(oldProtectPtr, oldProtect);

			uint64_t alignedBase = Utils::AlignDown(lpAddress, 0x1000);
			uint64_t alignedSize = Utils::AlignUp(lpAddress + dwSize, 0x1000) - alignedBase;
			if (is64) proc.GetEngine()->WriteMemory<uint64_t>(baseAddressPtr, alignedBase);
			else proc.GetEngine()->WriteMemory<uint32_t>(baseAddressPtr, static_cast<uint32_t>(alignedBase));
			if (regionSizePtr != 0) {
				if (is64) proc.GetEngine()->WriteMemory<uint64_t>(regionSizePtr, alignedSize);
				else proc.GetEngine()->WriteMemory<uint32_t>(regionSizePtr, static_cast<uint32_t>(alignedSize));
			}

			status = 0;
		} catch (const std::exception&) {
			status = 0xC000000Du; // STATUS_INVALID_PARAMETER
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtProtectVirtualMemory(ProcessHandle: 0x{:X}, BaseAddress: 0x{:X}, RegionSize: 0x{:X}, NewProtect: 0x{:X}, OldProtect: 0x{:X} ({})) -> NT Status: 0x{:X}", hProcess, lpAddress, dwSize, newProtect, oldProtectPtr, oldProtect, status), CATEGORY_MEMORY);

	bool isRwx = (newProtect & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE;
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("NtProtectVirtualMemory 0x{:X} ({} bytes){}", lpAddress, dwSize, isRwx ? " -> RWX" : ""), nlohmann::json{
		{"api", "NtProtectVirtualMemory"}, {"address", lpAddress}, {"size", dwSize},
		{"newProtect", newProtect}, {"isRwx", isRwx}, {"success", status == 0}, {"cross_process", !target.isSelf}, {"resolved", target.isSelf}
	}.dump(), lpAddress);

	if (isRwx && status == 0) {
		proc.DispatchMemoryDump(lpAddress, dwSize, "NtProtectVirtualMemory RWX");
	}
	if (status == 0 && APIHooks::Common::IsExecutableProtect(newProtect)) proc.MarkDirtyWrite(lpAddress, dwSize);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Saves the contents of a tracked section view and removes its record.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtUnmapViewOfSection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntUnmapViewOfSection")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t baseAddress = proc.GetFunctionArgument(1);

	uint32_t status = 0xC0000008u; // STATUS_INVALID_HANDLE

	auto viewIt = proc.sectionViews.find(baseAddress);
	if (viewIt != proc.sectionViews.end()) {
		auto sectionIt = proc.sections.find(viewIt->second.sectionHandle);
		if (sectionIt != proc.sections.end()) {
			auto& section = sectionIt->second;
			std::vector<uint8_t> finalBytes = proc.GetEngine()->ReadMemory(baseAddress, viewIt->second.size);
			proc.DispatchMemoryDump(baseAddress, finalBytes.size(), "NtUnmapViewOfSection final content");
			section.lastViewBytes = std::move(finalBytes);
			status = 0; // STATUS_SUCCESS
		}
		proc.sectionViews.erase(viewIt);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtUnmapViewOfSection(ProcessHandle: 0x{:X}, BaseAddress: 0x{:X}) -> NT Status: 0x{:X}", hProcess, baseAddress, status), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("NtUnmapViewOfSection 0x{:X}", baseAddress), nlohmann::json{
		{"api", "NtUnmapViewOfSection"}, {"address", baseAddress}, {"success", status == 0}
	}.dump(), baseAddress);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Copies guest memory and records write telemetry.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtWriteVirtualMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntWriteVirtualMemory")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t baseAddress = proc.GetFunctionArgument(1);
	uint64_t buffer = proc.GetFunctionArgument(2);
	uint64_t numberOfBytes = proc.GetFunctionArgument(3);
	uint64_t numberOfBytesWrittenOut = proc.GetFunctionArgument(4);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint64_t bytesWritten = APIHooks::Common::WriteProcessMemoryImpl(proc, baseAddress, buffer, numberOfBytes);

	if (numberOfBytesWrittenOut != 0)
		proc.GetEngine()->WriteMemory(numberOfBytesWrittenOut, bytesWritten);

	std::string tamperedModule = APIHooks::Common::ResolveTamperedModule(proc, baseAddress, numberOfBytes);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtWriteVirtualMemory(ProcessHandle: 0x{:X}, BaseAddress: 0x{:X}, Buffer: 0x{:X}, NumberOfBytesToWrite: {}, NumberOfBytesWritten: 0x{:X} ({})) -> NT Status: 0x0", hProcess, baseAddress, buffer, numberOfBytes, numberOfBytesWrittenOut, bytesWritten), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("NtWriteVirtualMemory 0x{:X} ({} bytes)", baseAddress, numberOfBytes), nlohmann::json{
		{"api", "NtWriteVirtualMemory"}, {"address", baseAddress}, {"size", numberOfBytes},
		{"cross_process", !target.isSelf}, {"resolved", target.isSelf}, {"targetModule", tamperedModule}
	}.dump(), baseAddress);

	if (bytesWritten > 0) {
		proc.DispatchMemoryDump(baseAddress, bytesWritten, "NtWriteVirtualMemory payload");
		proc.MarkDirtyWrite(baseAddress, bytesWritten);
	}

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Logs an exclusive SRW lock acquisition without modeling the lock.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlAcquireSRWLockExclusive(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlAcquireSRWLockExclusive")) return;

	uint64_t SRWLock = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlAcquireSRWLockExclusive(SRWLock: 0x{:X})", SRWLock));
}

/**
 * @brief Registers a nonempty dynamic function table and its address range.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlAddFunctionTable(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlAddFunctionTable")) return;

	uint64_t functionTable = proc.GetFunctionArgument(0);
	uint32_t entryCount = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t baseAddress = proc.GetFunctionArgument(2);

	uint64_t rangeEnd = baseAddress;
	for (uint32_t i = 0; i < entryCount; i++) {
		RUNTIME_FUNCTION entry = proc.GetEngine()->ReadMemory<RUNTIME_FUNCTION>(functionTable + (i * sizeof(RUNTIME_FUNCTION)));
		rangeEnd = std::max<uint64_t>(rangeEnd, baseAddress + entry.EndAddress);
	}

	// MSDN: returns TRUE on success, FALSE on failure. A null table or a zero entry count
	// describes nothing and cannot be registered
	bool success = functionTable != 0 && entryCount != 0 && rangeEnd > baseAddress;

	if (success) {
		uint64_t tableHandle = proc.nextDynamicFunctionTableHandle++;
		proc.dynamicFunctionTables[tableHandle] = { entryCount, functionTable, entryCount, baseAddress, rangeEnd };
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlAddFunctionTable(FunctionTable: 0x{:X}, EntryCount: {}, BaseAddress: 0x{:X}) -> Success: {}", functionTable, entryCount, baseAddress, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Registers a validated growable function table.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlAddGrowableFunctionTable(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlAddGrowableFunctionTable")) return;

	uint64_t DynamicTable = proc.GetFunctionArgument(0);
	uint64_t FunctionTable = proc.GetFunctionArgument(1);
	uint32_t EntryCount = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint32_t MaximumEntryCount = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t RangeBase = proc.GetFunctionArgument(4);
	uint64_t RangeEnd = proc.GetFunctionArgument(5);

	uint32_t status = 0; // STATUS_SUCCESS
	uint64_t tableHandle = 0;

	if (DynamicTable == 0 || FunctionTable == 0 || RangeEnd <= RangeBase || EntryCount > MaximumEntryCount) {
		status = STATUS_INVALID_PARAMETER;
	}
	else {
		tableHandle = proc.nextDynamicFunctionTableHandle++;
		proc.dynamicFunctionTables[tableHandle] = { EntryCount, FunctionTable, MaximumEntryCount, RangeBase, RangeEnd };

		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(DynamicTable, tableHandle);
		else                 proc.GetEngine()->WriteMemory<uint32_t>(DynamicTable, static_cast<uint32_t>(tableHandle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlAddGrowableFunctionTable(DynamicTable: 0x{:X} (0x{:X}), FunctionTable: 0x{:X}, EntryCount: {}, MaximumEntryCount: {}, RangeBase: 0x{:X}, RangeEnd: 0x{:X}) -> NT Status: 0x{:X}", DynamicTable, tableHandle, FunctionTable, EntryCount, MaximumEntryCount, RangeBase, RangeEnd, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Allocates a guest heap block, optionally zeroing it.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlAllocateHeap(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlAllocateHeap")) return;

	uint64_t HeapHandle = proc.GetFunctionArgument(0);
	uint64_t Flags = proc.GetFunctionArgument(1);
	uint64_t Size = proc.GetFunctionArgument(2);

	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;

	if (Size > APIHooks::Common::kMaxGuestAllocationBytes) {
		proc.LogProcess(LogLevel::CodeHook, std::format("RtlAllocateHeap(HeapHandle: 0x{:X}, Flags: 0x{:X}, Size: 0x{:X}) -> Heap address: 0x0", HeapHandle, Flags, Size));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	uint64_t heapAddress = 0;

	try {
		heapAddress = heapManager->Allocate(HeapHandle, Size);

		if (heapAddress != 0 && (Flags & HEAP_ZERO_MEMORY)) {
			std::vector<uint8_t> zeroBytes(Size, 0);
			proc.GetEngine()->WriteMemory(heapAddress, zeroBytes);
		}
	}
	catch (const std::exception&) {
		// A refused mapping (UnicornEngineException) or a failed allocation returns NULL rather than
		// propagating out of the hook
		heapAddress = 0;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlAllocateHeap(HeapHandle: 0x{:X}, Flags: 0x{:X}, Size: 0x{:X}) -> Heap address: 0x{:X}", HeapHandle, Flags, Size, heapAddress));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), heapAddress);
}

/**
 * @brief Allocates a replacement heap block and copies the old contents.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlReAllocateHeap(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlReAllocateHeap")) return;

	uint64_t HeapHandle = proc.GetFunctionArgument(0);
	uint64_t Flags = proc.GetFunctionArgument(1);
	uint64_t Address = proc.GetFunctionArgument(2);
	uint64_t Size = proc.GetFunctionArgument(3);

	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;

	if (Size > APIHooks::Common::kMaxGuestAllocationBytes) {
		proc.LogProcess(LogLevel::CodeHook, std::format("RtlReAllocateHeap(HeapHandle: 0x{:X}, Flags: 0x{:X}, Address: 0x{:X}, Size: 0x{:X}) -> Heap address: 0x0", HeapHandle, Flags, Address, Size));
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
		return;
	}

	uint64_t newAddress = 0;

	try {
		newAddress = heapManager->Allocate(HeapHandle, Size);
	}
	catch (const std::exception&) {
		// A refused mapping (UnicornEngineException) or a failed allocation returns NULL rather than
		// propagating out of the hook
		newAddress = 0;
	}

	if (newAddress != 0) {
		try {
			if (Address != 0) {
				uint64_t oldSize = heapManager->GetAllocationSize(HeapHandle, Address);
				uint64_t copySize = oldSize != 0 ? (std::min)(oldSize, Size) : Size;
				std::vector<uint8_t> oldContents = proc.GetEngine()->ReadMemory(Address, copySize);
				proc.GetEngine()->WriteMemory(newAddress, oldContents);
				heapManager->Free(HeapHandle, Address);
			} else if (Flags & HEAP_ZERO_MEMORY) {
				std::vector<uint8_t> zeroBytes(Size, 0);
				proc.GetEngine()->WriteMemory(newAddress, zeroBytes);
			}
		}
		catch (const std::exception&) {
			newAddress = 0;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlReAllocateHeap(HeapHandle: 0x{:X}, Flags: 0x{:X}, Address: 0x{:X}, Size: 0x{:X}) -> Heap address: 0x{:X}", HeapHandle, Flags, Address, Size, newAddress));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), newAddress);
}

/**
 * @brief Writes a synthesized caller context in 64-bit mode.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlCaptureContext(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlCaptureContext")) return;
	if (!proc.Is64Mode()) return;

	uint64_t pContextRecord = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlCaptureContext(ContextRecord: 0x{:X})", pContextRecord));

	if (pContextRecord != 0)
		proc.GetEngine()->WriteMemory(pContextRecord, proc.SynthesizeCallerContext());
}

/**
 * @brief Returns the number of matching leading bytes in two guest buffers.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlCompareMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlCompareMemory")) return;

	uint64_t source1 = proc.GetFunctionArgument(0);
	uint64_t source2 = proc.GetFunctionArgument(1);
	uint64_t length = proc.GetFunctionArgument(2);

	uint64_t matching = 0;

	if (length > 0 && length <= APIHooks::Common::kMaxGuestBufferBytes) {
		try {
			std::vector<uint8_t> buf1 = proc.GetEngine()->ReadMemory(source1, length);
			std::vector<uint8_t> buf2 = proc.GetEngine()->ReadMemory(source2, length);

			while (matching < length && buf1[matching] == buf2[matching])
				matching++;
		}
		catch (const std::exception&) {
			// An unreadable source (UnicornEngineException) or a failed allocation reports 0 matched
			// rather than propagating out of the hook
			matching = 0;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlCompareMemory(Source1: 0x{:X}, Source2: 0x{:X}, Length: {}) -> Matching: {}", source1, source2, length, matching));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), matching);
}

/**
 * @brief Returns the supplied pointer unchanged.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDecodePointer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDecodePointer")) return;

	uint64_t ptr = proc.GetFunctionArgument(0);

	// Pointer encoding is not modeled.
	proc.LogProcess(LogLevel::CodeHook, std::format("RtlDecodePointer(Ptr: 0x{:X}) -> Decoded pointer: 0x{:X}", ptr, ptr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ptr);
}

/**
 * @brief Reports that decompression is unsupported.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDecompressBuffer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDecompressBuffer")) return;

	uint16_t compressionFormat = static_cast<uint16_t>(proc.GetFunctionArgument(0) & 0xFF);
	uint64_t uncompressedBuffer = proc.GetFunctionArgument(1);
	uint64_t uncompressedBufferSize = proc.GetFunctionArgument(2);
	uint64_t compressedBuffer = proc.GetFunctionArgument(3);
	uint64_t compressedBufferSize = proc.GetFunctionArgument(4);
	uint64_t finalSizePtr = proc.GetFunctionArgument(5);

	uint32_t status = 0xC00000BBu; // STATUS_NOT_SUPPORTED
	uint32_t finalSize = 0;

	if (finalSizePtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(finalSizePtr, finalSize);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlDecompressBuffer(CompressionFormat: {}, UncompressedBuffer: 0x{:X}, UncompressedBufferSize: {}, CompressedBuffer: 0x{:X}, CompressedBufferSize: {}) -> NT Status: 0x{:X}, FinalSize: {}", compressionFormat, uncompressedBuffer, uncompressedBufferSize, compressedBuffer, compressedBufferSize, status, finalSize), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("RtlDecompressBuffer format={} ({} -> {} bytes)", compressionFormat, compressedBufferSize, finalSize), nlohmann::json{
		{"api", "RtlDecompressBuffer"}, {"format", compressionFormat}, {"compressedSize", compressedBufferSize},
		{"decompressedSize", finalSize}, {"supported", status == 0}
	}.dump(), uncompressedBuffer);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Reports successful deletion without modeling the critical section.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDeleteCriticalSection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDeleteCriticalSection")) return;

	uint64_t CriticalSection = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlDeleteCriticalSection(CriticalSection: 0x{:X}) -> NT Status: 0", CriticalSection));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Removes a matching dynamic function table.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDeleteFunctionTable(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDeleteFunctionTable")) return;

	uint64_t functionTable = proc.GetFunctionArgument(0);

	bool success = false;

	for (auto it = proc.dynamicFunctionTables.begin(); it != proc.dynamicFunctionTables.end(); ++it) {
		if (it->second.functionTable != functionTable) continue;

		proc.dynamicFunctionTables.erase(it);
		success = true;
		break;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlDeleteFunctionTable(FunctionTable: 0x{:X}) -> Success: {}", functionTable, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Removes a growable function table by handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDeleteGrowableFunctionTable(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDeleteGrowableFunctionTable")) return;

	uint64_t DynamicTable = proc.GetFunctionArgument(0);

	size_t erased = proc.dynamicFunctionTables.erase(DynamicTable);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlDeleteGrowableFunctionTable(DynamicTable: 0x{:X}) -> Tables removed: {}", DynamicTable, erased));
}

/**
 * @brief Reports whether the process is detaching or has exited.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDllShutdownInProgress(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDllShutdownInProgress")) return;

	bool shuttingDown = proc.processInfo.detaching || proc.processInfo.programExited;

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlDllShutdownInProgress() -> Return value: {}", shuttingDown ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), shuttingDown ? 1 : 0);
}

/**
 * @brief Returns the supplied pointer unchanged.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlEncodePointer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlEncodePointer")) return;

	uint64_t ptr = proc.GetFunctionArgument(0);

	// Pointer encoding is not modeled.
	proc.LogProcess(LogLevel::CodeHook, std::format("RtlEncodePointer(Ptr: 0x{:X}) -> Encoded pointer: 0x{:X}", ptr, ptr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ptr);
}

/**
 * @brief Reports success without modeling the critical section.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlEnterCriticalSection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlEnterCriticalSection")) return;

	uint64_t CriticalSection = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlEnterCriticalSection(CriticalSection: 0x{:X}) -> NT Status: 0", CriticalSection));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Returns the current thread’s fiber-local slot value when initialized.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlFlsGetValue2(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlFlsGetValue2")) return;

	uint32_t dwFlsIndex = proc.GetFunctionArgument(0); // RCX

	// Select the initialized slot limit for the guest mode.
	uint32_t maxFlsSlot = proc.Is64Mode() ? proc.nextFlsSlot64 : proc.nextFlsSlot32;
	uint64_t fiberSlot = 0;

	// Read only initialized slots.
	if (dwFlsIndex < maxFlsSlot) {
		if (proc.Is64Mode()) {
			fiberSlot = proc.GetThread(proc.GetCurrentThreadId())->FlsSlotData64[dwFlsIndex];
		} else {
			fiberSlot = static_cast<uint32_t>(proc.GetThread(proc.GetCurrentThreadId())->FlsSlotData32[dwFlsIndex]);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlFlsGetValue2(dwFlsIndex: {}) -> FLS data: 0x{:X}", dwFlsIndex, fiberSlot));
	
	// Write back to RAX
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), fiberSlot);
}

/**
 * @brief Destroys a non-process heap and returns its handle on failure.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDestroyHeap(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDestroyHeap")) return;

	uint64_t HeapHandle = proc.GetFunctionArgument(0);
	const uint64_t processHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;

	// Returns NULL on success and the handle on failure
	const bool success = HeapHandle != processHeap && heapManager->DestroyHeap(HeapHandle);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlDestroyHeap(HeapHandle: 0x{:X}) -> Success: {}", HeapHandle, success ? 1 : 0), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 0 : HeapHandle);
}

/**
 * @brief Returns the requested size of a heap block or the failure sentinel.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlSizeHeap(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlSizeHeap")) return;

	uint64_t HeapHandle = proc.GetFunctionArgument(0);
	uint64_t Flags = proc.GetFunctionArgument(1);
	uint64_t Address = proc.GetFunctionArgument(2);
	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;

	// (SIZE_T)-1 reports an unknown block
	const uint64_t size = heapManager->GetRequestedSize(HeapHandle, Address).value_or(proc.Is64Mode() ? UINT64_MAX : UINT32_MAX);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlSizeHeap(HeapHandle: 0x{:X}, Flags: 0x{:X}, BaseAddress: 0x{:X}) -> Size: 0x{:X}", HeapHandle, Flags, Address, size));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), size);
}

/**
 * @brief Frees a guest heap block.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlFreeHeap(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlFreeHeap")) return;

	uint64_t HeapHandle = proc.GetFunctionArgument(0);
	uint64_t Flags = proc.GetFunctionArgument(1);
	uint64_t Address = proc.GetFunctionArgument(2);

	auto& heapManager = proc.Is64Mode() ? proc.heapManager64 : proc.heapManager32;

	bool success = heapManager->Free(HeapHandle, Address);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlFreeHeap(HeapHandle: 0x{:X}, Flags: 0x{:X}, BaseAddress: 0x{:X}) -> Success: {}", HeapHandle, Flags, Address, success ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1 : 0);
}

/**
 * @brief Updates a dynamic function table entry count up to its maximum.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlGrowFunctionTable(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlGrowFunctionTable")) return;

	uint64_t DynamicTable = proc.GetFunctionArgument(0);
	uint32_t NewEntryCount = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	uint32_t appliedEntryCount = 0;
	bool found = false;

	if (auto it = proc.dynamicFunctionTables.find(DynamicTable); it != proc.dynamicFunctionTables.end()) {
		found = true;
		appliedEntryCount = std::min(NewEntryCount, it->second.maximumEntryCount);
		it->second.entryCount = appliedEntryCount;
	}

	proc.LogProcess(found ? LogLevel::CodeHook : LogLevel::Warning, std::format("RtlGrowFunctionTable(DynamicTable: 0x{:X}, NewEntryCount: {}) -> Entries now published: {}", DynamicTable, NewEntryCount, appliedEntryCount));
}

/**
 * @brief Reports success without modeling the critical section.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlInitializeCriticalSection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlInitializeCriticalSection")) return;

	uint64_t CriticalSection = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlInitializeCriticalSection(CriticalSection: 0x{:X}) -> NT Status: 0", CriticalSection));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Zeroes the guest singly linked list head.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlInitializeSListHead(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlInitializeSListHead")) return;

	uint64_t ListHead = proc.GetFunctionArgument(0);

	std::vector<uint8_t> zeroBlock(16, 0);
	proc.GetEngine()->WriteMemory(ListHead, zeroBlock);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlInitializeSListHead(ListHead: 0x{:X})", ListHead));
}

/**
 * @brief Initializes a guest Unicode string to reference its source.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlInitUnicodeString(WindowsProcess& proc) {
    // void RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString)
    uint64_t pDest   = proc.GetFunctionArgument(0); // RCX — PUNICODE_STRING to fill
    uint64_t pSource = proc.GetFunctionArgument(1); // RDX — null-terminated UTF-16 string, or null

    std::string logSource;
    if (pDest != 0) {
        if (pSource == 0) {
            // Null SourceString: zero-init the UNICODE_STRING
            proc.GetEngine()->WriteMemory<uint16_t>(pDest,     0); // Length
            proc.GetEngine()->WriteMemory<uint16_t>(pDest + 2, 0); // MaximumLength
            proc.GetEngine()->WriteMemory<uint64_t>(pDest + 8, 0); // Buffer
        } else {
            WString wstr = proc.ReadNullTerminatedWString(pSource);
            logSource = Utils::WStringToString(wstr);
            uint16_t byteLen = static_cast<uint16_t>(wstr.size() * sizeof(char16_t));
            proc.GetEngine()->WriteMemory<uint16_t>(pDest,     byteLen);          // Length
            proc.GetEngine()->WriteMemory<uint16_t>(pDest + 2, byteLen);          // MaximumLength (same — no null terminator counted)
            proc.GetEngine()->WriteMemory<uint64_t>(pDest + 8, pSource);          // Buffer — point directly at guest source
        }
    }

    // RtlInitUnicodeString returns void — no return value to set
    proc.LogProcess(LogLevel::CodeHook, std::format(
        "RtlInitUnicodeString(DestinationString: 0x{:X}, SourceString: \"{}\")",
        pDest, logSource));
}

/**
 * @brief Reports success without registering a callback.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlInstallFunctionTableCallback(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlInstallFunctionTableCallback")) return;

	uint64_t tableIdentifier = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::Warning, std::format("RtlInstallFunctionTableCallback(TableIdentifier: 0x{:X}) - stubbing TRUE", tableIdentifier));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(1));
}

/**
 * @brief Reports success without modeling the critical section.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlLeaveCriticalSection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlLeaveCriticalSection")) return;

	uint64_t CriticalSection = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlLeaveCriticalSection(CriticalSection: 0x{:X}) -> NT Status: 0", CriticalSection));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Looks up the function entry and image base for a guest address.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlLookupFunctionEntry(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlLookupFunctionEntry")) return;
	if (!proc.Is64Mode()) return;

	uint64_t controlPc = proc.GetFunctionArgument(0);
	uint64_t pImageBase = proc.GetFunctionArgument(1);
	// arg2 = HistoryTable, ignored - not modeled

	uint64_t imageBase = 0, entryGuestAddr = 0;
	uint32_t unwindInfoRva = 0;
	ExceptionDispatcher::LookupFunctionEntry(proc, controlPc, imageBase, entryGuestAddr, unwindInfoRva);

	if (pImageBase != 0)
		proc.GetEngine()->WriteMemory<uint64_t>(pImageBase, imageBase);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlLookupFunctionEntry(ControlPc: 0x{:X}, ImageBase: 0x{:X}) -> Entry: 0x{:X}", controlPc, pImageBase, entryGuestAddr));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), entryGuestAddr);
}

/**
 * @brief Resolves the image base containing a guest address.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlPcToFileHeader(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlPcToFileHeader")) return;
	if (!proc.Is64Mode()) return;

	uint64_t pcValue = proc.GetFunctionArgument(0);
	uint64_t pBaseOfImage = proc.GetFunctionArgument(1);

	uint64_t imageBase = 0, exceptionTableRva = 0, exceptionTableSize = 0;
	(void)proc.ResolveModuleForRip(pcValue, imageBase, exceptionTableRva, exceptionTableSize);

	if (pBaseOfImage != 0)
		proc.GetEngine()->WriteMemory<uint64_t>(pBaseOfImage, imageBase);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlPcToFileHeader(PcValue: 0x{:X}, BaseOfImage: 0x{:X}) -> BaseOfImage: 0x{:X}", pcValue, pBaseOfImage, imageBase));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), imageBase);
}

/**
 * @brief Reports a fixed 10 MHz performance counter frequency.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlQueryPerformanceFrequency(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlQueryPerformanceFrequency")) return;

	uint64_t performanceFrequencyPtr = proc.GetFunctionArgument(0);
	constexpr uint64_t frequency = 10'000'000; // 10 MHz

	if (performanceFrequencyPtr != 0)
		proc.GetEngine()->WriteMemory<uint64_t>(performanceFrequencyPtr, frequency);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlQueryPerformanceFrequency(PerformanceFrequency: 0x{:X}) -> Frequency: {}, Return value: 1", performanceFrequencyPtr, frequency));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), (uint64_t)1);
}

/**
 * @brief Dispatches a guest exception using the caller address.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlRaiseException(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlRaiseException")) return;
	if (!proc.Is64Mode()) return;

	uint64_t pExceptionRecord = proc.GetFunctionArgument(0);
	__EXCEPTION_RECORD64 rec = proc.GetEngine()->ReadMemory<__EXCEPTION_RECORD64>(pExceptionRecord);

	uint32_t numParams = rec.NumberParameters;
	if (numParams > EXCEPTION_MAXIMUM_PARAMETERS)
		numParams = EXCEPTION_MAXIMUM_PARAMETERS;

	std::vector<uint64_t> args;
	for (uint32_t i = 0; i < numParams; ++i)
		args.push_back(rec.ExceptionInformation[i]);

	uint32_t tid = proc.GetCurrentThreadId();

	// Real ntdll overwrites ExceptionAddress with the caller's own PC rather than trusting the record
	uint64_t exceptionAddress = proc.ExtractReturnAddress();

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlRaiseException(ExceptionRecord: 0x{:X} (Code: 0x{:X}, Flags: 0x{:X}, NumberParameters: {}))", pExceptionRecord, rec.ExceptionCode, rec.ExceptionFlags, numParams));

	ExceptionDispatcher dispatcher(proc);
	bool handled = dispatcher.DispatchException(tid, rec.ExceptionCode, exceptionAddress, rec.ExceptionFlags, args);

	if (handled) {
		proc.processInfo.isContextSwitching = true;
	} else {
		proc.LogProcess(LogLevel::Fatal, "Unhandled exception in RtlRaiseException. Terminating process.");
		proc.processInfo.programExited = true;
		proc.processInfo.exitCode = rec.ExceptionCode;
		proc.GetEngine()->Stop();
	}
}

/**
 * @brief Hook for RtlReleaseSRWLockExclusive.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlReleaseSRWLockExclusive(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlReleaseSRWLockExclusive")) return;

	uint64_t SRWLock = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlReleaseSRWLockExclusive(SRWLock: 0x{:X})", SRWLock));
}

/**
 * @brief Restores a 64-bit guest context and switches execution to it.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlRestoreContext(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlRestoreContext")) return;
	if (!proc.Is64Mode()) return;

	uint64_t pContextRecord = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlRestoreContext(ContextRecord: 0x{:X})", pContextRecord));

	if (pContextRecord == 0) return;

	CONTEXT64 ctx = proc.GetEngine()->ReadMemory<CONTEXT64>(pContextRecord);
	proc.ApplyCONTEXT(ctx);

	// ApplyCONTEXT already placed the restored RIP/RSP on the CPU - FinishHook's implicit ret would
	// pop a stack that's no longer the one we're executing on
	proc.processInfo.isContextSwitching = true;
}

/**
 * @brief Clears the guest run-once state.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlRunOnceInitialize(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlRunOnceInitialize")) return;

	uint64_t RunOnce = proc.GetFunctionArgument(0);

	if (RunOnce != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(RunOnce, 0);
		else                 proc.GetEngine()->WriteMemory<uint32_t>(RunOnce, 0);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlRunOnceInitialize(RunOnce: 0x{:X})", RunOnce));
}

/**
 * @brief Prepares an exception record and unwinds 64-bit frames.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlUnwindEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlUnwindEx")) return;

	uint64_t targetFrame = proc.GetFunctionArgument(0);
	uint64_t targetIp = proc.GetFunctionArgument(1);
	uint64_t exceptionRecordPtr = proc.GetFunctionArgument(2);

	uint64_t returnValue = proc.GetFunctionArgument(3);
	uint64_t contextRecordPtr = proc.GetFunctionArgument(4);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlUnwindEx(TargetFrame: 0x{:X}, TargetIp: 0x{:X}, ExceptionRecord: 0x{:X}, ReturnValue: 0x{:X}, ContextRecord: 0x{:X})", targetFrame, targetIp, exceptionRecordPtr, returnValue, contextRecordPtr));

	uint64_t hHeap = proc.processInfo.config.heap.address64;

	if (contextRecordPtr != 0)
		proc.GetEngine()->WriteMemory(contextRecordPtr, proc.SynthesizeCallerContext());

	if (exceptionRecordPtr == 0) {
		exceptionRecordPtr = proc.heapManager64->Allocate(hHeap, sizeof(__EXCEPTION_RECORD64));

		__EXCEPTION_RECORD64 rec{};
		rec.ExceptionCode = 0xC0000027; // STATUS_UNWIND
		rec.ExceptionFlags = 0x2; // EXCEPTION_UNWINDING
		rec.ExceptionAddress = proc.ExtractReturnAddress();

		proc.GetEngine()->WriteMemory(exceptionRecordPtr, rec);
	}

	proc.PerformUnwind(targetFrame, targetIp, exceptionRecordPtr, returnValue, contextRecordPtr);
}

/**
 * @brief Unwinds guest exception frames toward a target frame and instruction.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlUnwind(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlUnwind")) return;

	// x64 RtlUnwind is a thin wrapper: RtlUnwindEx with the caller's own current context. The rest of
	// this function (below) is the x86 FS:[0]-chain implementation and doesn't apply to x64 at all
	if (proc.Is64Mode()) {
		uint64_t targetFrame = proc.GetFunctionArgument(0);
		uint64_t targetIp = proc.GetFunctionArgument(1);
		uint64_t exceptionRecordPtr = proc.GetFunctionArgument(2);
		uint64_t returnValue = proc.GetFunctionArgument(3);

		proc.LogProcess(LogLevel::CodeHook, std::format("RtlUnwind(TargetFrame: 0x{:X}, TargetIp: 0x{:X}, ExceptionRecord: 0x{:X}, ReturnValue: 0x{:X})", targetFrame, targetIp, exceptionRecordPtr, returnValue));

		uint64_t hHeap = proc.processInfo.config.heap.address64;
		uint64_t contextRecordPtr = proc.heapManager64->Allocate(hHeap, sizeof(CONTEXT64));
		proc.GetEngine()->WriteMemory(contextRecordPtr, proc.SynthesizeCallerContext());

		if (exceptionRecordPtr == 0) {
			exceptionRecordPtr = proc.heapManager64->Allocate(hHeap, sizeof(__EXCEPTION_RECORD64));

			__EXCEPTION_RECORD64 rec{};
			rec.ExceptionCode = 0xC0000027; // STATUS_UNWIND
			rec.ExceptionFlags = 0x2; // EXCEPTION_UNWINDING
			rec.ExceptionAddress = proc.ExtractReturnAddress();

			proc.GetEngine()->WriteMemory(exceptionRecordPtr, rec);
		}

		proc.PerformUnwind(targetFrame, targetIp, exceptionRecordPtr, returnValue, contextRecordPtr);
		return;
	}

	uint32_t targetFrame = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t targetIp = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	// Get Current Frame
	uint32_t tebAddr = proc.GetThread(proc.GetCurrentThreadId())->tebAddress32;
	uint32_t currentFrame = proc.GetEngine()->ReadMemory<uint32_t>(tebAddr);

	uint32_t entryEsp = proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_ESP);

	auto& state = proc.processInfo.unwindState;

	state.targetFrame = targetFrame;
	state.targetIp = targetIp;
	state.originalEsp = entryEsp;
	state.espAdjust = 20; // RtlUnwind's stdcall arg cleanup - see UnwindState::espAdjust

	if (currentFrame != targetFrame && currentFrame != 0xFFFFFFFF) {
		proc.LogProcess(LogLevel::CodeHook, std::format("RtlUnwind: Unwinding frame 0x{:X} -> Target 0x{:X}", currentFrame, targetFrame));

		uint64_t hHeap = proc.processInfo.config.heap.address32;
		uint32_t pRecord = static_cast<uint32_t>(proc.heapManager32->Allocate(hHeap, sizeof(EXCEPTION_RECORD32_)));
		uint32_t pContext = static_cast<uint32_t>(proc.heapManager32->Allocate(hHeap, sizeof(CONTEXT32)));

		EXCEPTION_RECORD32_ rec{};

		rec.ExceptionCode = 0x80000029; // STATUS_UNWIND_CONSOLIDATE
		rec.ExceptionFlags |= 0x2; // EXCEPTION_UNWINDING
		proc.GetEngine()->WriteMemory(pRecord, rec);
		proc.GetEngine()->WriteMemory(pContext, CONTEXT32{});

		state.exceptionRecordPtr = pRecord;
		state.contextRecordPtr = pContext;

		ExceptionDispatcher(proc).DispatchUnwindFrame32(currentFrame);

		// Prevent the dispatcher from messing the control flow
		proc.processInfo.isContextSwitching = true;
		return;
	}

	// If it's the end of the chain, perform the final jump
	if (targetIp != 0) {
		proc.LogProcess(LogLevel::CodeHook, "RtlUnwind: Target reached. Jumping to TargetIP.");

		// Unlink up to targetFrame
		proc.GetEngine()->WriteMemory<uint32_t>(tebAddr, targetFrame);

		proc.GetEngine()->WriteRegister(UC_X86_REG_EIP, targetIp);

		// Manually cleanup stdcall stack for RtlUnwind
		proc.GetEngine()->WriteRegister(UC_X86_REG_ESP, entryEsp + 20);

		// Prevent the dispatcher from messing the control flow
		proc.processInfo.isContextSwitching = true;
	}

	else {
		// Prevent the dispatcher from messing the control flow
		proc.processInfo.isContextSwitching = true;
	}
}

/**
 * @brief Evaluates version conditions and returns an NT status.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlVerifyVersionInfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlVerifyVersionInfo")) return;

	uint64_t pVersionInfo = proc.GetFunctionArgument(0);
	uint32_t typeMask = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	uint64_t conditionMask;
	if (proc.Is64Mode()) {
		conditionMask = proc.GetFunctionArgument(2);
	} else {
		// x86 stdcall: the 64-bit ConditionMask occupies two 4-byte stack slots (low, then high) -
		// same split VerSetConditionMaskHook's own x86 path already needs for the same reason
		uint32_t low = static_cast<uint32_t>(proc.GetFunctionArgument(2));
		uint32_t high = static_cast<uint32_t>(proc.GetFunctionArgument(3));
		conditionMask = (static_cast<uint64_t>(high) << 32) | low;
	}

	OSVERSIONINFOEXW versionInfo{};
	if (pVersionInfo != 0) versionInfo = proc.GetEngine()->ReadMemory<OSVERSIONINFOEXW>(pVersionInfo);

	uint32_t status = APIHooks::Common::EvaluateVersionConditions(proc, versionInfo, typeMask, conditionMask) ? 0u : STATUS_REVISION_MISMATCH;

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlVerifyVersionInfo(VersionInfo: 0x{:X}, TypeMask: 0x{:X}, ConditionMask: 0x{:X}) -> NT Status: 0x{:X}", pVersionInfo, typeMask, conditionMask, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Unwinds a 64-bit context and writes handler information.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlVirtualUnwind2(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlVirtualUnwind2")) return;
	if (!proc.Is64Mode()) return;

	uint32_t handlerType = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t imageBase = proc.GetFunctionArgument(1);
	uint64_t controlPc = proc.GetFunctionArgument(2);
	uint64_t pFunctionEntry = proc.GetFunctionArgument(3);
	uint64_t pContextRecord = proc.GetFunctionArgument(4);
	uint64_t pMachineFrame = proc.GetFunctionArgument(5);
	uint64_t pHandlerData = proc.GetFunctionArgument(6);
	uint64_t pEstablisherFrame = proc.GetFunctionArgument(7);
	// arg8 = ContextPointers, arg9 = LowLimit, arg10 = HighLimit ignored
	uint64_t pHandlerRoutine = proc.GetFunctionArgument(11);
	// arg12 = Flags, ignored

	uint64_t handlerData = 0, establisherFrame = 0;
	uint64_t handlerFunc = APIHooks::Common::VirtualUnwindCore(proc, imageBase, pFunctionEntry, pContextRecord, handlerData, establisherFrame);

	if (pMachineFrame != 0) proc.GetEngine()->WriteMemory<uint8_t>(pMachineFrame, 0);
	if (pHandlerData != 0) proc.GetEngine()->WriteMemory<uint64_t>(pHandlerData, handlerData);
	if (pEstablisherFrame != 0) proc.GetEngine()->WriteMemory<uint64_t>(pEstablisherFrame, establisherFrame);
	if (pHandlerRoutine != 0) proc.GetEngine()->WriteMemory<uint64_t>(pHandlerRoutine, handlerFunc);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlVirtualUnwind2(HandlerType: 0x{:X}, ImageBase: 0x{:X}, ControlPc: 0x{:X}, FunctionEntry: 0x{:X}, ContextRecord: 0x{:X}, MachineFrame: 0x{:X}, HandlerData: 0x{:X}, EstablisherFrame: 0x{:X}, HandlerRoutine: 0x{:X}) -> NT Status: 0x0 (Handler: 0x{:X}, HandlerData: 0x{:X}, EstablisherFrame: 0x{:X})", handlerType, imageBase, controlPc, pFunctionEntry, pContextRecord, pMachineFrame, pHandlerData, pEstablisherFrame, pHandlerRoutine, handlerFunc, handlerData, establisherFrame));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0)); // STATUS_SUCCESS
}

/**
 * @brief Unwinds a 64-bit context and returns its handler.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlVirtualUnwind(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlVirtualUnwind")) return;
	if (!proc.Is64Mode()) return;

	uint32_t handlerType = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t imageBase = proc.GetFunctionArgument(1);
	uint64_t controlPc = proc.GetFunctionArgument(2);
	uint64_t pFunctionEntry = proc.GetFunctionArgument(3);
	uint64_t pContextRecord = proc.GetFunctionArgument(4);
	uint64_t pHandlerData = proc.GetFunctionArgument(5);
	uint64_t pEstablisherFrame = proc.GetFunctionArgument(6);
	// arg7 = ContextPointers, ignored - engine tracks no per-register save locations

	uint64_t handlerData = 0, establisherFrame = 0;
	uint64_t handlerFunc = APIHooks::Common::VirtualUnwindCore(proc, imageBase, pFunctionEntry, pContextRecord, handlerData, establisherFrame);

	if (pHandlerData != 0) proc.GetEngine()->WriteMemory<uint64_t>(pHandlerData, handlerData);
	if (pEstablisherFrame != 0) proc.GetEngine()->WriteMemory<uint64_t>(pEstablisherFrame, establisherFrame);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlVirtualUnwind(HandlerType: 0x{:X}, ImageBase: 0x{:X}, ControlPc: 0x{:X}, FunctionEntry: 0x{:X}, ContextRecord: 0x{:X}, HandlerData: 0x{:X}, EstablisherFrame: 0x{:X}) -> Handler: 0x{:X} (HandlerData: 0x{:X}, EstablisherFrame: 0x{:X})", handlerType, imageBase, controlPc, pFunctionEntry, pContextRecord, pHandlerData, pEstablisherFrame, handlerFunc, handlerData, establisherFrame));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), handlerFunc);
}

/**
 * @brief Logs a condition variable wake-all request.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlWakeAllConditionVariable(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlWakeAllConditionVariable")) return;

	uint64_t ConditionVariable = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlWakeAllConditionVariable(ConditionVariable: 0x{:X})", ConditionVariable));
}

/**
 * @brief Adds a version comparison condition to a condition mask.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::VerSetConditionMask(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_verSetConditionMask")) return;

	uint64_t conditionMask;
	uint32_t typeMask;
	uint8_t condition;

	if (proc.Is64Mode()) {
		conditionMask = proc.GetFunctionArgument(0);
		typeMask = static_cast<uint32_t>(proc.GetFunctionArgument(1));
		condition = static_cast<uint8_t>(proc.GetFunctionArgument(2));
	} else {
		// x86 stdcall: the 64-bit ConditionMask occupies two 4-byte stack slots (low, then high),
		// pushing TypeMask/Condition out by one slot each versus the x64 register-passed case
		uint32_t low = static_cast<uint32_t>(proc.GetFunctionArgument(0));
		uint32_t high = static_cast<uint32_t>(proc.GetFunctionArgument(1));
		conditionMask = (static_cast<uint64_t>(high) << 32) | low;
		typeMask = static_cast<uint32_t>(proc.GetFunctionArgument(2));
		condition = static_cast<uint8_t>(proc.GetFunctionArgument(3));
	}

	uint64_t result = conditionMask;
	uint8_t op = condition & 0x07;
	if (typeMask != 0 && op != 0) {
		if (typeMask & VER_PRODUCT_TYPE)             result |= (uint64_t)op << (7 * 3);
		else if (typeMask & VER_SUITENAME)           result |= (uint64_t)op << (6 * 3);
		else if (typeMask & VER_SERVICEPACKMAJOR)    result |= (uint64_t)op << (5 * 3);
		else if (typeMask & VER_SERVICEPACKMINOR)    result |= (uint64_t)op << (4 * 3);
		else if (typeMask & VER_PLATFORMID)          result |= (uint64_t)op << (3 * 3);
		else if (typeMask & VER_BUILDNUMBER)         result |= (uint64_t)op << (2 * 3);
		else if (typeMask & VER_MAJORVERSION)        result |= (uint64_t)op << (1 * 3);
		else if (typeMask & VER_MINORVERSION)        result |= (uint64_t)op << (0 * 3);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("VerSetConditionMask(ConditionMask: 0x{:X}, TypeMask: 0x{:X}, Condition: 0x{:X}) -> ConditionMask: 0x{:X}", conditionMask, typeMask, condition, result));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}

/**
 * @brief Evaluates version conditions and sets the result and last error.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::VerifyVersionInfoW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_verifyVersionInfoW")) return;

	uint64_t lpVersionInformation = proc.GetFunctionArgument(0);
	uint32_t dwTypeMask = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	uint64_t dwlConditionMask;
	if (proc.Is64Mode()) {
		dwlConditionMask = proc.GetFunctionArgument(2);
	} else {
		uint32_t low = static_cast<uint32_t>(proc.GetFunctionArgument(2));
		uint32_t high = static_cast<uint32_t>(proc.GetFunctionArgument(3));
		dwlConditionMask = (static_cast<uint64_t>(high) << 32) | low;
	}

	OSVERSIONINFOEXW versionInfo{};
	if (lpVersionInformation != 0) versionInfo = proc.GetEngine()->ReadMemory<OSVERSIONINFOEXW>(lpVersionInformation);

	bool matches = APIHooks::Common::EvaluateVersionConditions(proc, versionInfo, dwTypeMask, dwlConditionMask);
	if (!matches) proc.lastError = ERROR_OLD_WIN_VERSION;

	proc.LogProcess(LogLevel::CodeHook, std::format("VerifyVersionInfoW(lpVersionInformation: 0x{:X}, dwTypeMask: 0x{:X}, dwlConditionMask: 0x{:X}) -> Success: {}", lpVersionInformation, dwTypeMask, dwlConditionMask, matches ? 1 : 0));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), matches ? 1u : 0u);
}

/**
 * @brief Returns a randomly selected emulated processor number.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::ZwGetCurrentProcessorNumber(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_zwGetCurrentProcessorNumber")) return;

	uint32_t processorNumber = static_cast<uint32_t>(Utils::GenerateRandomNumber(0, proc.cpuInfo.leaf4.cores - 1));

	proc.LogProcess(LogLevel::CodeHook, std::format("ZwGetCurrentProcessorNumber() -> Processor number: {}", processorNumber));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), processorNumber);
}

/**
 * @brief Resumes a suspended thread and reports its previous suspend count.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtAlertResumeThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntAlertResumeThread")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint64_t previousSuspendCountOut = proc.GetFunctionArgument(1);

	WindowsThread* target = APIHooks::Common::ResolveThreadHandle(proc, hThread);
	uint32_t previousSuspendCount = 0;
	uint32_t ntStatus;

	if (target == nullptr) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		if (target->status == ThreadStatus::Suspended) {
			previousSuspendCount = 1;
			target->status = ThreadStatus::Running;
		}
		// Alert delivery isn't tracked separately from an ordinary resume in this engine
		ntStatus = 0u; // STATUS_SUCCESS
	}

	if (previousSuspendCountOut != 0) proc.GetEngine()->WriteMemory<uint32_t>(previousSuspendCountOut, previousSuspendCount);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtAlertResumeThread(ThreadHandle: 0x{:X}) -> NT Status: 0x{:X} (PreviousSuspendCount: {})", hThread, ntStatus, previousSuspendCount), CATEGORY_SYNC);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Reports child process creation as unsupported for the Nt and Rtl creation hooks.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateProcess")) return;

	// Kernel-level process creation is not emulated, same limitation as the CreateProcess* family
	constexpr uint32_t kStatusNotSupported = 0xC00000BBu;

	proc.LogProcess(LogLevel::CodeHook, "NtCreateProcess/NtCreateProcessEx/NtCreateUserProcess/RtlCreateUserProcess() -> NT Status: 0xC00000BB (unsupported; child process creation is not emulated)", CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, "NtCreateProcess (unsupported)", nlohmann::json{
		{"api", "NtCreateProcess"}, {"emulated", false}, {"supported", false}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kStatusNotSupported);
}

/**
 * @brief Reports legacy context-based thread creation as unsupported.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateThread")) return;

	// Legacy, superseded by NtCreateThreadEx (fully emulated) — raw CONTEXT/TEB-based creation isn't
	constexpr uint32_t kStatusNotSupported = 0xC00000BBu;

	proc.LogProcess(LogLevel::CodeHook, "NtCreateThread() -> NT Status: 0xC00000BB (not emulated, use NtCreateThreadEx)", CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kStatusNotSupported);
}

/**
 * @namespace
 * @brief Provides helpers for NT file hooks.
 */
namespace {

	/**
	 * @brief Translates a Win32 error code into its RtlNtStatusToDosError-inverse NTSTATUS, for the Nt* file hooks that share error semantics with their Win32 counterparts.
	 * @param win32Error The proc.lastError value a Win32-equivalent hook would have set.
	 * @return The matching NTSTATUS, or STATUS_UNSUCCESSFUL for anything not explicitly mapped.
	 */
	uint32_t WindowsErrorToNtStatus(uint32_t win32Error) {
		switch (win32Error) {
			case ERROR_SUCCESS:             return 0x00000000u; // STATUS_SUCCESS
			case ERROR_FILE_NOT_FOUND:      return 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
			case ERROR_PATH_NOT_FOUND:      return 0xC000003Au; // STATUS_OBJECT_PATH_NOT_FOUND
			case ERROR_FILE_EXISTS:         return 0xC0000035u; // STATUS_OBJECT_NAME_COLLISION
			case ERROR_ALREADY_EXISTS:      return 0xC0000035u; // STATUS_OBJECT_NAME_COLLISION
			case ERROR_ACCESS_DENIED:       return 0xC0000022u; // STATUS_ACCESS_DENIED
			case ERROR_INVALID_HANDLE:      return 0xC0000008u; // STATUS_INVALID_HANDLE
			case ERROR_INVALID_PARAMETER:   return 0xC000000Du; // STATUS_INVALID_PARAMETER
			case ERROR_DIR_NOT_EMPTY:       return 0xC0000101u; // STATUS_DIRECTORY_NOT_EMPTY
			case ERROR_DIRECTORY:           return 0xC0000103u; // STATUS_NOT_A_DIRECTORY
			case ERROR_NO_MORE_FILES:       return 0x80000006u; // STATUS_NO_MORE_FILES
			case ERROR_NOT_ENOUGH_MEMORY:   return 0xC0000017u; // STATUS_NO_MEMORY
			default:                        return 0xC0000001u; // STATUS_UNSUCCESSFUL
		}
	}

	/**
	 * @brief Writes an ntdll IO_STATUS_BLOCK, honoring the caller-width union/Information layout (Status padded to 8 bytes on x64, Information right after it at the caller's pointer width).
	 * @param proc The WindowsProcess instance.
	 * @param ioStatusBlockAddr The guest address of the IO_STATUS_BLOCK, 0 to skip the write.
	 * @param status The NTSTATUS to store in the Status/Pointer union.
	 * @param information The Information field (bytes transferred, or a disposition code).
	 */
	void WriteIoStatusBlock(WindowsProcess& proc, uint64_t ioStatusBlockAddr, uint32_t status, uint64_t information) {
		if (ioStatusBlockAddr == 0) return;

		if (proc.Is64Mode()) {
			proc.GetEngine()->WriteMemory<uint32_t>(ioStatusBlockAddr, status);
			proc.GetEngine()->WriteMemory<uint64_t>(ioStatusBlockAddr + 8, information);
		} else {
			proc.GetEngine()->WriteMemory<uint32_t>(ioStatusBlockAddr, status);
			proc.GetEngine()->WriteMemory<uint32_t>(ioStatusBlockAddr + 4, static_cast<uint32_t>(information));
		}
	}
}

/**
 * @brief Creates or opens a virtual file or directory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateFile")) return;

	uint64_t fileHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(3);
	uint32_t fileAttributes = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint32_t createDisposition = static_cast<uint32_t>(proc.GetFunctionArgument(7));
	uint32_t createOptions = static_cast<uint32_t>(proc.GetFunctionArgument(8));

	std::string fileName = APIHooks::Common::ResolveObjectAttributesFilePath(proc, objectAttributes);
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string fullFileName = vfs.GetRealPath(fileName);

	bool isDirectoryRequest = (createOptions & 0x00000001u) != 0; // FILE_DIRECTORY_FILE

	uint32_t status;
	uint64_t handle = APIHooks::Common::InvalidHandleValue(proc);
	uint64_t information = 0;

	if (isDirectoryRequest) {
		bool exists = vfs.DirectoryExists(fullFileName);

		if (createDisposition == FILE_CREATE && exists) {
			status = 0xC0000035u; // STATUS_OBJECT_NAME_COLLISION
		} else if (createDisposition == FILE_OPEN && !exists) {
			status = 0xC000003Au; // STATUS_OBJECT_PATH_NOT_FOUND
		} else {
			if (!exists) vfs.CreateDirectoryEntry(fullFileName);

			VFSFile* dirVfs = new VFSFile{ 0, fullFileName, vfs.GetVirtualPath(fullFileName), false };
			handle = proc.windowsSystem->CreateHandle(Handle::Type::File, dirVfs);
			proc.windowsSystem->GetHandle(static_cast<uint32_t>(handle))->name = dirVfs->virtualPath;
			status = 0; // STATUS_SUCCESS
			information = exists ? FILE_OPENED : 2u; // FILE_CREATED
		}
	} else {
		uint32_t dwCreationDisposition;
		switch (createDisposition) {
			case 0: dwCreationDisposition = CREATE_ALWAYS; break;     // FILE_SUPERSEDE
			case 1: dwCreationDisposition = OPEN_EXISTING; break;     // FILE_OPEN
			case 2: dwCreationDisposition = CREATE_NEW; break;        // FILE_CREATE
			case 3: dwCreationDisposition = OPEN_ALWAYS; break;       // FILE_OPEN_IF
			case 4: dwCreationDisposition = TRUNCATE_EXISTING; break; // FILE_OVERWRITE
			case 5: dwCreationDisposition = CREATE_ALWAYS; break;     // FILE_OVERWRITE_IF
			default: dwCreationDisposition = OPEN_EXISTING; break;
		}

		VFSFile vsfFile = { .realPath = fullFileName, .virtualPath = vfs.GetVirtualPath(fullFileName) };
		uint64_t hVF = APIHooks::Common::OpenFileImpl(proc, vsfFile, dwCreationDisposition, fileAttributes);

		if (hVF == APIHooks::Common::InvalidHandleValue(proc)) {
			status = WindowsErrorToNtStatus(proc.lastError);
		} else {
			handle = hVF;
			status = 0; // STATUS_SUCCESS
			information = (proc.lastError == ERROR_ALREADY_EXISTS) ? FILE_OPENED : 2u; // FILE_CREATED
		}
	}

	if (fileHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(fileHandleOut, handle) : proc.GetEngine()->WriteMemory<uint32_t>(fileHandleOut, static_cast<uint32_t>(handle));
	WriteIoStatusBlock(proc, ioStatusBlock, status, information);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateFile(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\", CreateDisposition: {}, CreateOptions: 0x{:X}) -> NT Status: 0x{:X} (Handle: 0x{:X})", desiredAccess, fileName, createDisposition, createOptions, status, handle), CATEGORY_FILE);
	proc.DispatchTelemetry(CATEGORY_FILE, std::format("NtCreateFile \"{}\"", fileName), nlohmann::json{
		{"api", "NtCreateFile"}, {"path", fileName}, {"status", status}, {"handle", handle}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Opens an existing virtual file or directory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenFile")) return;

	uint64_t fileHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(3);
	uint32_t openOptions = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string fileName = APIHooks::Common::ResolveObjectAttributesFilePath(proc, objectAttributes);
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string fullFileName = vfs.GetRealPath(fileName);

	bool isDirectoryRequest = (openOptions & 0x00000001u) != 0; // FILE_DIRECTORY_FILE

	uint32_t status;
	uint64_t handle = APIHooks::Common::InvalidHandleValue(proc);

	if (isDirectoryRequest) {
		if (!vfs.DirectoryExists(fullFileName)) {
			status = 0xC000003Au; // STATUS_OBJECT_PATH_NOT_FOUND
		} else {
			VFSFile* dirVfs = new VFSFile{ 0, fullFileName, vfs.GetVirtualPath(fullFileName), false };
			handle = proc.windowsSystem->CreateHandle(Handle::Type::File, dirVfs);
			proc.windowsSystem->GetHandle(static_cast<uint32_t>(handle))->name = dirVfs->virtualPath;
			status = 0; // STATUS_SUCCESS
		}
	} else {
		VFSFile vsfFile = { .realPath = fullFileName, .virtualPath = vfs.GetVirtualPath(fullFileName) };
		uint64_t hVF = APIHooks::Common::OpenFileImpl(proc, vsfFile, OPEN_EXISTING, 0);

		if (hVF == APIHooks::Common::InvalidHandleValue(proc)) {
			status = WindowsErrorToNtStatus(proc.lastError);
		} else {
			handle = hVF;
			status = 0; // STATUS_SUCCESS
		}
	}

	if (fileHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(fileHandleOut, handle) : proc.GetEngine()->WriteMemory<uint32_t>(fileHandleOut, static_cast<uint32_t>(handle));
	WriteIoStatusBlock(proc, ioStatusBlock, status, status == 0 ? 1u : 0u);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenFile(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\", OpenOptions: 0x{:X}) -> NT Status: 0x{:X} (Handle: 0x{:X})", desiredAccess, fileName, openOptions, status, handle), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Reads bytes from a virtual file into guest memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtReadFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntReadFile")) return;

	uint64_t fileHandle = proc.GetFunctionArgument(0);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(4);
	uint64_t buffer = proc.GetFunctionArgument(5);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(6));
	uint64_t byteOffset = proc.GetFunctionArgument(7);

	uint32_t status;
	uint64_t bytesRead = 0;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(fileHandle));

	if (h == nullptr || h->type != Handle::Type::File) {
		status = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile);

		if (file == nullptr) {
			status = 0xC0000008u; // STATUS_INVALID_HANDLE
		} else {
			if (byteOffset != 0) {
				int64_t requested = proc.GetEngine()->ReadMemory<int64_t>(byteOffset);
				if (requested >= 0) file->position = static_cast<uint64_t>(requested);
			}

			uint64_t available = file->position < file->content.size() ? file->content.size() - file->position : 0;
			bytesRead = (std::min)(available, static_cast<uint64_t>(length));

			if (bytesRead == 0 && length != 0) {
				status = 0xC0000011u; // STATUS_END_OF_FILE
			} else {
				if (bytesRead > 0 && buffer != 0) {
					std::vector<uint8_t> bytes(file->content.begin() + static_cast<size_t>(file->position), file->content.begin() + static_cast<size_t>(file->position) + bytesRead);
					file->position += bytesRead;
					vfsFile->currentPosition = file->position;
					proc.GetEngine()->WriteMemory(buffer, bytes);
				}
				status = 0; // STATUS_SUCCESS
			}
		}
	}

	WriteIoStatusBlock(proc, ioStatusBlock, status, bytesRead);
	proc.LogProcess(LogLevel::CodeHook, std::format("NtReadFile(FileHandle: 0x{:X}, Buffer: 0x{:X}, Length: 0x{:X}) -> NT Status: 0x{:X} (Bytes read: 0x{:X})", fileHandle, buffer, length, status, bytesRead), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Writes guest bytes to a virtual file.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtWriteFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntWriteFile")) return;

	uint64_t fileHandle = proc.GetFunctionArgument(0);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(4);
	uint64_t buffer = proc.GetFunctionArgument(5);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(6));
	uint64_t byteOffset = proc.GetFunctionArgument(7);

	uint32_t status;
	uint64_t bytesWritten = 0;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(fileHandle));

	if (fileHandle == proc.processInfo.config.stdoutHandle || fileHandle == proc.processInfo.config.stderrHandle) {
		if (static_cast<uint64_t>(length) > APIHooks::Common::kMaxGuestBufferBytes) {
			status = 0xC0000017u; // STATUS_NO_MEMORY
		} else {
			try {
				if (length && !buffer) throw std::runtime_error("Null write buffer");
				auto bytes = length ? proc.GetEngine()->ReadMemory(buffer, length) : std::vector<uint8_t>{};
				APIHooks::Common::WriteToHandle(proc, fileHandle, std::string(bytes.begin(), bytes.end()), "NtWriteFile");
				bytesWritten = bytes.size();
				status = 0; // STATUS_SUCCESS
			} catch (const std::exception&) {
				status = 0xC0000005u; // STATUS_ACCESS_VIOLATION
			}
		}
	} else if (h == nullptr || h->type != Handle::Type::File) {
		status = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile);

		if (file == nullptr) {
			status = 0xC0000008u; // STATUS_INVALID_HANDLE
		} else if (static_cast<uint64_t>(length) > APIHooks::Common::kMaxGuestBufferBytes) {
			status = 0xC0000017u; // STATUS_NO_MEMORY
		} else {
			if (byteOffset != 0) {
				int64_t requested = proc.GetEngine()->ReadMemory<int64_t>(byteOffset);
				if (requested >= 0) file->position = static_cast<uint64_t>(requested);
			}

			if (file->position > APIHooks::Common::kMaxVfsFileBytes ||
				static_cast<uint64_t>(length) > APIHooks::Common::kMaxVfsFileBytes - file->position) {
				status = 0xC000007Fu; // STATUS_DISK_FULL
			} else {
				std::vector<uint8_t> bytes;
				bool readOk = true;
				if (length > 0 && buffer != 0) {
					try {
						bytes = proc.GetEngine()->ReadMemory(buffer, length);
					} catch (const std::exception&) {
						readOk = false;
					}
				}

				if (!readOk) {
					status = 0xC0000005u; // STATUS_ACCESS_VIOLATION
				} else {
					if (!bytes.empty()) {
						size_t end = static_cast<size_t>(file->position) + bytes.size();
						if (file->content.size() < end) file->content.resize(end, 0);
						std::copy(bytes.begin(), bytes.end(), file->content.begin() + static_cast<size_t>(file->position));
						file->position += bytes.size();
						vfsFile->currentPosition = file->position;
						vfsFile->wasWritten = true;
					}

					bytesWritten = bytes.size();
					status = 0; // STATUS_SUCCESS
				}
			}
		}
	}

	WriteIoStatusBlock(proc, ioStatusBlock, status, bytesWritten);
	proc.LogProcess(LogLevel::CodeHook, std::format("NtWriteFile(FileHandle: 0x{:X}, Buffer: 0x{:X}, Length: 0x{:X}) -> NT Status: 0x{:X} (Bytes written: 0x{:X})", fileHandle, buffer, length, status, bytesWritten), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Deletes a virtual file.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtDeleteFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntDeleteFile")) return;

	uint64_t objectAttributes = proc.GetFunctionArgument(0);
	std::string fileName = APIHooks::Common::ResolveObjectAttributesFilePath(proc, objectAttributes);
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string fullFileName = vfs.GetRealPath(fileName);

	bool removed = vfs.FileExists(fullFileName) && vfs.DeleteFileEntry(fullFileName);
	uint32_t status = removed ? 0u : 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND

	proc.LogProcess(LogLevel::CodeHook, std::format("NtDeleteFile(ObjectAttributes: \"{}\") -> NT Status: 0x{:X}", fileName, status), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Returns basic attributes for a virtual file.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryAttributesFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryAttributesFile")) return;

	uint64_t objectAttributes = proc.GetFunctionArgument(0);
	uint64_t fileInformation = proc.GetFunctionArgument(1);

	std::string fileName = APIHooks::Common::ResolveObjectAttributesFilePath(proc, objectAttributes);
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string fullFileName = vfs.GetRealPath(fileName);
	uint32_t attributes = vfs.GetAttributes(fullFileName);

	uint32_t status;
	if (attributes == INVALID_FILE_ATTRIBUTES) {
		status = 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
	} else {
		// FILE_BASIC_INFORMATION: LARGE_INTEGER CreationTime/LastAccessTime/LastWriteTime/ChangeTime; ULONG FileAttributes
		FileTimestamps timestamps = vfs.GetTimestamps(fullFileName);
		if (fileInformation != 0) {
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation, timestamps.creationTime);
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 8, timestamps.lastAccessTime);
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 16, timestamps.lastWriteTime);
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 24, timestamps.lastWriteTime);
			proc.GetEngine()->WriteMemory<uint32_t>(fileInformation + 32, attributes);
		}
		status = 0; // STATUS_SUCCESS
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryAttributesFile(ObjectAttributes: \"{}\") -> NT Status: 0x{:X}", fileName, status), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Returns timestamps, size and attributes for a virtual file.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryFullAttributesFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryFullAttributesFile")) return;

	uint64_t objectAttributes = proc.GetFunctionArgument(0);
	uint64_t fileInformation = proc.GetFunctionArgument(1);

	std::string fileName = APIHooks::Common::ResolveObjectAttributesFilePath(proc, objectAttributes);
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string fullFileName = vfs.GetRealPath(fileName);
	uint32_t attributes = vfs.GetAttributes(fullFileName);

	uint32_t status;
	if (attributes == INVALID_FILE_ATTRIBUTES) {
		status = 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
	} else {
		// FILE_NETWORK_OPEN_INFORMATION: LARGE_INTEGER CreationTime/LastAccessTime/LastWriteTime/ChangeTime; LARGE_INTEGER AllocationSize/EndOfFile; ULONG FileAttributes
		FileTimestamps timestamps = vfs.GetTimestamps(fullFileName);
		uint64_t size = 0;
		if (MemoryFile* file = vfs.GetMemoryFile(fullFileName)) size = file->content.size();

		if (fileInformation != 0) {
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation, timestamps.creationTime);
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 8, timestamps.lastAccessTime);
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 16, timestamps.lastWriteTime);
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 24, timestamps.lastWriteTime);
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 32, size);
			proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 40, size);
			proc.GetEngine()->WriteMemory<uint32_t>(fileInformation + 48, attributes);
		}
		status = 0; // STATUS_SUCCESS
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryFullAttributesFile(ObjectAttributes: \"{}\") -> NT Status: 0x{:X}", fileName, status), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Returns selected information for an open virtual file.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryInformationFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryInformationFile")) return;

	uint64_t fileHandle = proc.GetFunctionArgument(0);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(1);
	uint64_t fileInformation = proc.GetFunctionArgument(2);
	uint32_t fileInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	uint32_t status;
	uint64_t information = 0;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(fileHandle));

	if (h == nullptr || h->type != Handle::Type::File) {
		status = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

		switch (fileInformationClass) {
			case 4: { // FileBasicInformation
				FileTimestamps timestamps = vfs.GetTimestamps(vfsFile->realPath);
				uint32_t attributes = vfs.GetAttributes(vfsFile->realPath);
				if (fileInformation != 0) {
					proc.GetEngine()->WriteMemory<uint64_t>(fileInformation, timestamps.creationTime);
					proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 8, timestamps.lastAccessTime);
					proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 16, timestamps.lastWriteTime);
					proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 24, timestamps.lastWriteTime);
					proc.GetEngine()->WriteMemory<uint32_t>(fileInformation + 32, attributes);
				}
				information = 40;
				status = 0;
				break;
			}
			case 5: { // FileStandardInformation: LARGE_INTEGER AllocationSize/EndOfFile; ULONG NumberOfLinks; BOOLEAN DeletePending; BOOLEAN Directory
				MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile);
				uint64_t size = file != nullptr ? file->content.size() : 0;
				bool isDirectory = (vfs.GetAttributes(vfsFile->realPath) & FILE_ATTRIBUTE_DIRECTORY) != 0;
				if (fileInformation != 0) {
					proc.GetEngine()->WriteMemory<uint64_t>(fileInformation, size);
					proc.GetEngine()->WriteMemory<uint64_t>(fileInformation + 8, size);
					proc.GetEngine()->WriteMemory<uint32_t>(fileInformation + 16, 1u);
					proc.GetEngine()->WriteMemory<uint8_t>(fileInformation + 20, 0);
					proc.GetEngine()->WriteMemory<uint8_t>(fileInformation + 21, isDirectory ? 1 : 0);
				}
				information = 24;
				status = 0;
				break;
			}
			case 14: { // FilePositionInformation: LARGE_INTEGER CurrentByteOffset
				MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile);
				if (fileInformation != 0) proc.GetEngine()->WriteMemory<uint64_t>(fileInformation, file != nullptr ? file->position : 0);
				information = 8;
				status = 0;
				break;
			}
			default:
				status = 0xC0000003u; // STATUS_INVALID_INFO_CLASS
				break;
		}
	}

	WriteIoStatusBlock(proc, ioStatusBlock, status, information);
	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryInformationFile(FileHandle: 0x{:X}, FileInformationClass: {}) -> NT Status: 0x{:X}", fileHandle, fileInformationClass, status), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Updates selected information for an open virtual file.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetInformationFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetInformationFile")) return;

	uint64_t fileHandle = proc.GetFunctionArgument(0);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(1);
	uint64_t fileInformation = proc.GetFunctionArgument(2);
	uint32_t fileInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	uint32_t status;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(fileHandle));

	if (h == nullptr || h->type != Handle::Type::File) {
		status = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

		switch (fileInformationClass) {
			case 4: { // FileBasicInformation
				FileTimestamps timestamps{};
				timestamps.creationTime = proc.GetEngine()->ReadMemory<uint64_t>(fileInformation);
				timestamps.lastAccessTime = proc.GetEngine()->ReadMemory<uint64_t>(fileInformation + 8);
				timestamps.lastWriteTime = proc.GetEngine()->ReadMemory<uint64_t>(fileInformation + 16);
				vfs.SetTimestamps(vfsFile->realPath, timestamps);
				uint32_t attributes = proc.GetEngine()->ReadMemory<uint32_t>(fileInformation + 32);
				if (attributes != 0 && attributes != INVALID_FILE_ATTRIBUTES) vfs.SetAttributes(vfsFile->realPath, attributes);
				status = 0;
				break;
			}
			case 13: { // FileDispositionInformation: BOOLEAN DeleteFile
				uint8_t deleteFile = proc.GetEngine()->ReadMemory<uint8_t>(fileInformation);
				if (deleteFile != 0) vfs.DeleteFileEntry(vfsFile->realPath);
				status = 0;
				break;
			}
			case 14: { // FilePositionInformation: LARGE_INTEGER CurrentByteOffset
				int64_t position = proc.GetEngine()->ReadMemory<int64_t>(fileInformation);
				if (MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile); file != nullptr && position >= 0) file->position = static_cast<uint64_t>(position);
				status = 0;
				break;
			}
			case 20: { // FileEndOfFileInformation: LARGE_INTEGER EndOfFile
				int64_t endOfFile = proc.GetEngine()->ReadMemory<int64_t>(fileInformation);
				if (endOfFile < 0 || static_cast<uint64_t>(endOfFile) > APIHooks::Common::kMaxVfsFileBytes) {
					status = 0xC000007Fu; // STATUS_DISK_FULL
				} else {
					if (MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, vfsFile); file != nullptr) {
						file->content.resize(static_cast<size_t>(endOfFile), 0);
					}
					status = 0;
				}
				break;
			}
			case 10: { // FileRenameInformation: BOOLEAN ReplaceIfExists; HANDLE RootDirectory; ULONG FileNameLength; WCHAR FileName[1]
				uint8_t replaceIfExists = proc.GetEngine()->ReadMemory<uint8_t>(fileInformation);
				uint32_t fileNameLength = proc.GetEngine()->ReadMemory<uint32_t>(fileInformation + 16);
				if (fileNameLength > APIHooks::Common::kMaxGuestStringChars) {
					status = 0xC000000Du; // STATUS_INVALID_PARAMETER
					break;
				}
				std::string newName;
				if (fileNameLength >= sizeof(WChar)) {
					auto nameBytes = proc.GetEngine()->ReadMemory(fileInformation + 20, (fileNameLength / sizeof(WChar)) * sizeof(WChar));
					WString wide(reinterpret_cast<const WChar*>(nameBytes.data()), nameBytes.size() / sizeof(WChar));
					newName = Utils::WStringToString(wide);
				}
				if (!newName.empty() && newName.front() == '\\') newName.erase(0, 1);
				std::string destinationReal = vfs.GetRealPath(newName);
				bool destinationExists = vfs.FileExists(destinationReal) || vfs.DirectoryExists(destinationReal);
				if (destinationExists && replaceIfExists == 0) {
					status = 0xC0000035u; // STATUS_OBJECT_NAME_COLLISION
				} else {
					if (destinationExists) vfs.DeleteFileEntry(destinationReal);
					bool moved = vfs.MoveFileEntry(vfsFile->realPath, destinationReal);
					if (moved) {
						vfsFile->realPath = destinationReal;
						vfsFile->virtualPath = vfs.GetVirtualPath(destinationReal);
						h->name = vfsFile->virtualPath;
					}
					status = moved ? 0u : 0xC0000001u; // STATUS_SUCCESS / STATUS_UNSUCCESSFUL
				}
				break;
			}
			default:
				// Every other information class (allocation, mode, IO-priority hint, ...) is accepted
				// and otherwise ignored, matching this codebase's stance on unmodeled facilities
				status = 0;
				break;
		}
	}

	WriteIoStatusBlock(proc, ioStatusBlock, status, 0);
	proc.LogProcess(LogLevel::CodeHook, std::format("NtSetInformationFile(FileHandle: 0x{:X}, FileInformationClass: {}) -> NT Status: 0x{:X}", fileHandle, fileInformationClass, status), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Enumerates entries in an open virtual directory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryDirectoryFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryDirectoryFile")) return;

	uint64_t fileHandle = proc.GetFunctionArgument(0);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(4);
	uint64_t fileInformation = proc.GetFunctionArgument(5);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(6));
	uint32_t fileInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(7));
	uint32_t restartScan = static_cast<uint32_t>(proc.GetFunctionArgument(10));

	uint32_t status;
	uint64_t information = 0;
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(fileHandle));

	if (h == nullptr || h->type != Handle::Type::File) {
		status = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
		VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;

		if (restartScan != 0) proc.ntDirectoryEnum.erase(fileHandle);

		auto [it, inserted] = proc.ntDirectoryEnum.try_emplace(fileHandle);
		if (inserted) {
			it->second.virtualDirectory = vfsFile->virtualPath;
			it->second.entries = vfs.ListDirectory(vfsFile->realPath);
		}

		if (it->second.cursor >= it->second.entries.size()) {
			status = 0x80000006u; // STATUS_NO_MORE_FILES
		} else {
			const VirtualDirectoryEntry& entry = it->second.entries[it->second.cursor++];
			WString wideName = Utils::StringToWString(entry.name);

			// One shared minimal FILE_NAMES_INFORMATION-shaped record (offset/index + name) covers
			// every FileInformationClass this engine's callers actually read the name back out of
			uint32_t nameBytes = static_cast<uint32_t>(wideName.size() * sizeof(WChar));
			if (fileInformation != 0 && length >= 0x40 + nameBytes) {
				proc.GetEngine()->WriteMemory<uint32_t>(fileInformation, 0);      // NextEntryOffset
				proc.GetEngine()->WriteMemory<uint32_t>(fileInformation + 4, 0);  // FileIndex
				proc.GetEngine()->WriteMemory<uint32_t>(fileInformation + 0x3C, nameBytes); // FileNameLength (offset matches FileBothDirectoryInformation)
				proc.GetEngine()->WriteMemory(fileInformation + 0x40, std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(wideName.c_str()), reinterpret_cast<const uint8_t*>(wideName.c_str()) + nameBytes));
			}

			information = 0x40 + nameBytes;
			status = 0; // STATUS_SUCCESS
		}
	}

	WriteIoStatusBlock(proc, ioStatusBlock, status, information);
	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryDirectoryFile(FileHandle: 0x{:X}, FileInformationClass: {}) -> NT Status: 0x{:X}", fileHandle, fileInformationClass, status), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Returns emulated volume size information.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryVolumeInformationFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryVolumeInformationFile")) return;

	uint64_t fileHandle = proc.GetFunctionArgument(0);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(1);
	uint64_t fsInformation = proc.GetFunctionArgument(2);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t fsInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	// FileFsSizeInformation (3): LARGE_INTEGER TotalAllocationUnits/AvailableAllocationUnits; ULONG SectorsPerAllocationUnit/BytesPerSector
	uint32_t status = 0; // STATUS_SUCCESS
	uint64_t information = 0;

	const DiskInfo& disk = proc.windowsSystem->systemInfo.disks[0];

	if (fsInformationClass == 3 && fsInformation != 0 && length >= 24) {
		uint64_t totalUnits = disk.sizeBytes / disk.bytesPerSector;
		uint64_t freeUnits = disk.freeBytes / disk.bytesPerSector;
		proc.GetEngine()->WriteMemory<uint64_t>(fsInformation, totalUnits);
		proc.GetEngine()->WriteMemory<uint64_t>(fsInformation + 8, freeUnits);
		proc.GetEngine()->WriteMemory<uint32_t>(fsInformation + 16, 1u);
		proc.GetEngine()->WriteMemory<uint32_t>(fsInformation + 20, disk.bytesPerSector);
		information = 24;
	}

	WriteIoStatusBlock(proc, ioStatusBlock, status, information);
	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryVolumeInformationFile(FileHandle: 0x{:X}, FsInformationClass: {}) -> NT Status: 0x{:X}", fileHandle, fsInformationClass, status), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Creates a named pipe handle with the requested settings.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateNamedPipeFile(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateNamedPipeFile")) return;

	uint64_t fileHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);
	uint64_t ioStatusBlock = proc.GetFunctionArgument(3);
	uint32_t namedPipeType = static_cast<uint32_t>(proc.GetFunctionArgument(7));
	uint32_t maximumInstances = static_cast<uint32_t>(proc.GetFunctionArgument(10));
	uint32_t inboundQuota = static_cast<uint32_t>(proc.GetFunctionArgument(11));
	uint32_t outboundQuota = static_cast<uint32_t>(proc.GetFunctionArgument(12));

	std::string name = APIHooks::Common::ResolveObjectAttributesFilePath(proc, objectAttributes);

	auto* state = new NamedPipeState();
	state->maxInstances = maximumInstances != 0 ? maximumInstances : 1;
	state->inBufferSize = inboundQuota;
	state->outBufferSize = outboundQuota;
	state->pipeMode = namedPipeType;

	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::NamedPipe, state);
	proc.windowsSystem->GetHandle(handle)->name = name;

	if (fileHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(fileHandleOut, handle) : proc.GetEngine()->WriteMemory<uint32_t>(fileHandleOut, handle);
	WriteIoStatusBlock(proc, ioStatusBlock, 0, 2); // FILE_CREATED

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateNamedPipeFile(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\") -> NT Status: 0x0 (Handle: 0x{:X})", desiredAccess, name, handle), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Creates an object manager directory handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateDirectoryObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateDirectoryObject")) return;

	uint64_t directoryHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);

	// Object Manager directory paths (e.g. "\BaseNamedObjects") — unrelated to file-system directories
	uint64_t objectNameAddr = proc.GetEngine()->ReadMemory<uint64_t>(objectAttributes + 16);
	std::string name;
	if (objectAttributes != 0 && objectNameAddr != 0) {
		uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(objectNameAddr);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(objectNameAddr + 8);
		if (buffer != 0 && length > 0) {
			WString wide(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, length).data()), length / sizeof(WChar));
			name = Utils::WStringToString(wide);
		}
	}

	proc.objectManagerDirectories.insert(name);
	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::ObjectDirectory, nullptr);
	proc.windowsSystem->GetHandle(handle)->name = name;

	if (directoryHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(directoryHandleOut, handle) : proc.GetEngine()->WriteMemory<uint32_t>(directoryHandleOut, handle);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateDirectoryObject(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\") -> NT Status: 0x0 (Handle: 0x{:X})", desiredAccess, name, handle), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Opens an existing object manager directory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenDirectoryObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenDirectoryObject")) return;

	uint64_t directoryHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);

	uint64_t objectNameAddr = proc.GetEngine()->ReadMemory<uint64_t>(objectAttributes + 16);
	std::string name;
	if (objectAttributes != 0 && objectNameAddr != 0) {
		uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(objectNameAddr);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(objectNameAddr + 8);
		if (buffer != 0 && length > 0) {
			WString wide(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, length).data()), length / sizeof(WChar));
			name = Utils::WStringToString(wide);
		}
	}

	uint32_t status;
	uint32_t handle = 0;

	if (proc.objectManagerDirectories.find(name) == proc.objectManagerDirectories.end()) {
		status = 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
	} else {
		handle = proc.windowsSystem->CreateHandle(Handle::Type::ObjectDirectory, nullptr);
		proc.windowsSystem->GetHandle(handle)->name = name;
		status = 0; // STATUS_SUCCESS
	}

	if (status == 0 && directoryHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(directoryHandleOut, handle) : proc.GetEngine()->WriteMemory<uint32_t>(directoryHandleOut, handle);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenDirectoryObject(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\") -> NT Status: 0x{:X} (Handle: 0x{:X})", desiredAccess, name, status, handle), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Reports that object manager directory enumeration is exhausted.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryDirectoryObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryDirectoryObject")) return;

	uint64_t directoryHandle = proc.GetFunctionArgument(0);

	// Child objects inside an Object Manager directory are not modeled (nothing in this engine
	// registers itself into one), so every query reports the enumeration as already exhausted
	constexpr uint32_t kStatusNoMoreEntries = 0x8000001Au; // STATUS_NO_MORE_ENTRIES

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryDirectoryObject(DirectoryHandle: 0x{:X}) -> NT Status: 0x8000001A (STATUS_NO_MORE_ENTRIES)", directoryHandle), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kStatusNoMoreEntries);
}

/**
 * @brief Hook for NtCreateKey.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateKey")) return;

	uint64_t keyHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);
	// arg 3: TitleIndex, arg 4: Class, arg 5: CreateOptions — unused in this in-memory model
	uint64_t disposition = proc.GetFunctionArgument(6);

	std::string keyPath = APIHooks::Common::ResolveObjectAttributesKeyPath(proc, objectAttributes);
	VirtualRegistry& registry = proc.windowsSystem->systemInfo.registry;
	bool existedBefore = registry.KeyExists(keyPath);
	registry.CreateKey(keyPath);

	uint32_t hKeyHandle = proc.windowsSystem->CreateHandle(Handle::Type::RegistryKey, nullptr);
	proc.windowsSystem->GetHandle(hKeyHandle)->name = keyPath;

	if (keyHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(keyHandleOut, hKeyHandle) : proc.GetEngine()->WriteMemory<uint32_t>(keyHandleOut, hKeyHandle);
	if (disposition != 0) proc.GetEngine()->WriteMemory<uint32_t>(disposition, existedBefore ? REG_OPENED_EXISTING_KEY : REG_CREATED_NEW_KEY);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateKey(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\") -> NT Status: 0x0 (KeyHandle: 0x{:X})", desiredAccess, keyPath, hKeyHandle), CATEGORY_REGISTRY);
	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("NtCreateKey \"{}\"", keyPath), nlohmann::json{
		{"api", "NtCreateKey"}, {"path", keyPath}, {"handle", hKeyHandle}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull /* STATUS_SUCCESS */);
}

/**
 * @brief Hook for NtDeleteKey.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtDeleteKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntDeleteKey")) return;

	uint64_t keyHandle = proc.GetFunctionArgument(0);
	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, keyHandle);

	bool removed = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.DeleteKey(keyPath);
	uint32_t status = removed ? 0u : 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND

	proc.LogProcess(LogLevel::CodeHook, std::format("NtDeleteKey(KeyHandle: 0x{:X} (\"{}\")) -> NT Status: 0x{:X}", keyHandle, keyPath, status), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Hook for NtDeleteValueKey.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtDeleteValueKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntDeleteValueKey")) return;

	uint64_t keyHandle = proc.GetFunctionArgument(0);
	uint64_t valueNameAddr = proc.GetFunctionArgument(1);

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, keyHandle);

	std::string valueName;
	if (valueNameAddr != 0) {
		uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(valueNameAddr);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(valueNameAddr + 8);
		if (buffer != 0 && length > 0)
			valueName = Utils::WStringToString(WString(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, length).data()), length / sizeof(WChar)));
	}

	bool removed = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.DeleteValue(keyPath, valueName);
	uint32_t status = removed ? 0u : 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND

	proc.LogProcess(LogLevel::CodeHook, std::format("NtDeleteValueKey(KeyHandle: 0x{:X} (\"{}\"), ValueName: \"{}\") -> NT Status: 0x{:X}", keyHandle, keyPath, valueName, status), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Hook for NtOpenKey/NtOpenKeyEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenKey")) return;

	uint64_t keyHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);
	// arg 3 (NtOpenKeyEx only): OpenOptions — unused in this in-memory model

	std::string keyPath = APIHooks::Common::ResolveObjectAttributesKeyPath(proc, objectAttributes);
	bool exists = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.KeyExists(keyPath);

	if (!exists) {
		proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenKey(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\") -> NT Status: 0xC0000034 (STATUS_OBJECT_NAME_NOT_FOUND)", desiredAccess, keyPath), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0xC0000034u);
		return;
	}

	uint32_t hKeyHandle = proc.windowsSystem->CreateHandle(Handle::Type::RegistryKey, nullptr);
	proc.windowsSystem->GetHandle(hKeyHandle)->name = keyPath;

	if (keyHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(keyHandleOut, hKeyHandle) : proc.GetEngine()->WriteMemory<uint32_t>(keyHandleOut, hKeyHandle);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenKey(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\") -> NT Status: 0x0 (KeyHandle: 0x{:X})", desiredAccess, keyPath, hKeyHandle), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Hook for NtQueryKey.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryKey")) return;

	uint64_t keyHandle = proc.GetFunctionArgument(0);
	uint32_t keyInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t keyInformation = proc.GetFunctionArgument(2);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t resultLength = proc.GetFunctionArgument(4);

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, keyHandle);

	constexpr uint32_t kKeyNameInformation = 3;
	if (keyInformationClass != kKeyNameInformation) {
		if (resultLength != 0) proc.GetEngine()->WriteMemory<uint32_t>(resultLength, 0);
		proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryKey(KeyHandle: 0x{:X} (\"{}\"), KeyInformationClass: {}) -> NT Status: 0xC0000003 (STATUS_INVALID_INFO_CLASS)", keyHandle, keyPath, keyInformationClass), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0xC0000003u);
		return;
	}

	WString nameWide = Utils::StringToWString(keyPath);
	uint32_t needed = static_cast<uint32_t>(sizeof(uint32_t) + nameWide.size() * sizeof(WChar));

	if (resultLength != 0) proc.GetEngine()->WriteMemory<uint32_t>(resultLength, needed);

	if (length < needed) {
		proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryKey(KeyHandle: 0x{:X} (\"{}\")) -> NT Status: 0xC0000004 (STATUS_INFO_LENGTH_MISMATCH)", keyHandle, keyPath), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0xC0000004u);
		return;
	}

	if (keyInformation != 0) {
		proc.GetEngine()->WriteMemory<uint32_t>(keyInformation, static_cast<uint32_t>(nameWide.size() * sizeof(WChar)));
		if (!nameWide.empty()) {
			std::vector<uint8_t> nameBytes(reinterpret_cast<const uint8_t*>(nameWide.data()), reinterpret_cast<const uint8_t*>(nameWide.data()) + nameWide.size() * sizeof(WChar));
			proc.GetEngine()->WriteMemory(keyInformation + sizeof(uint32_t), nameBytes);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryKey(KeyHandle: 0x{:X} (\"{}\")) -> NT Status: 0x0", keyHandle, keyPath), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Hook for NtSetValueKey.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetValueKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetValueKey")) return;

	uint64_t keyHandle = proc.GetFunctionArgument(0);
	uint64_t valueNameAddr = proc.GetFunctionArgument(1);
	// arg 2: TitleIndex — unused in this in-memory model
	uint32_t type = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t dataAddr = proc.GetFunctionArgument(4);
	uint32_t dataSize = static_cast<uint32_t>(proc.GetFunctionArgument(5));

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, keyHandle);

	std::string valueName;
	if (valueNameAddr != 0) {
		uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(valueNameAddr);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(valueNameAddr + 8);
		if (buffer != 0 && length > 0)
			valueName = Utils::WStringToString(WString(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, length).data()), length / sizeof(WChar)));
	}

	if (dataSize > APIHooks::Common::kMaxGuestBufferBytes) {
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0xC000000Du); // STATUS_INVALID_PARAMETER
		return;
	}

	std::vector<uint8_t> data;
	if (dataSize > 0 && dataAddr != 0) {
		try {
			data = proc.GetEngine()->ReadMemory(dataAddr, dataSize);
		} catch (const std::exception&) {
			proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0xC000000Du); // STATUS_INVALID_PARAMETER
			return;
		}
	}

	bool success = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.SetValue(keyPath, valueName, type, data);
	uint32_t status = success ? 0u : 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND

	proc.LogProcess(LogLevel::CodeHook, std::format("NtSetValueKey(KeyHandle: 0x{:X} (\"{}\"), ValueName: \"{}\", Type: {}, DataSize: {}) -> NT Status: 0x{:X}", keyHandle, keyPath, valueName, type, dataSize, status), CATEGORY_REGISTRY);
	proc.DispatchTelemetry(CATEGORY_REGISTRY, std::format("NtSetValueKey \"{}\\{}\"", keyPath, valueName), nlohmann::json{
		{"api", "NtSetValueKey"}, {"path", keyPath}, {"valueName", valueName}, {"type", type}, {"size", dataSize}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Hook for NtOpenProcess/ZwOpenProcess.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenProcess")) return;

	uint64_t processHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t clientId = proc.GetFunctionArgument(3);

	uint32_t targetPid = 0;
	if (clientId != 0) targetPid = static_cast<uint32_t>(proc.Is64Mode() ? proc.GetEngine()->ReadMemory<uint64_t>(clientId) : proc.GetEngine()->ReadMemory<uint32_t>(clientId));

	WindowsProcess* target = proc.windowsSystem->GetProcess(targetPid);
	uint32_t ntStatus;
	uint32_t hProcess = 0;

	if (target == nullptr) {
		ntStatus = 0xC000003Au; // STATUS_OBJECT_PATH_NOT_FOUND (no such PID)
	} else {
		hProcess = proc.windowsSystem->CreateHandle(Handle::Type::Process, target);
		ntStatus = 0u; // STATUS_SUCCESS
	}

	if (processHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(processHandleOut, hProcess) : proc.GetEngine()->WriteMemory<uint32_t>(processHandleOut, hProcess);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenProcess(DesiredAccess: 0x{:X}, ClientId->UniqueProcess: {}) -> NT Status: 0x{:X} (ProcessHandle: 0x{:X})", desiredAccess, targetPid, ntStatus, hProcess), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtOpenProcessToken/ZwOpenProcessToken.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenProcessToken(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenProcessToken")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t tokenHandleOut = proc.GetFunctionArgument(2);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint32_t ntStatus;
	uint32_t hToken = 0;

	if (target.process == nullptr) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		hToken = proc.windowsSystem->CreateHandle(Handle::Type::AccessToken, nullptr);
		ntStatus = 0u; // STATUS_SUCCESS
	}

	if (tokenHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(tokenHandleOut, hToken) : proc.GetEngine()->WriteMemory<uint32_t>(tokenHandleOut, hToken);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenProcessToken(ProcessHandle: 0x{:X}, DesiredAccess: 0x{:X}) -> NT Status: 0x{:X} (TokenHandle: 0x{:X})", hProcess, desiredAccess, ntStatus, hToken));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtAdjustPrivilegesToken/ZwAdjustPrivilegesToken.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtAdjustPrivilegesToken(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntAdjustPrivilegesToken")) return;

	uint64_t tokenHandle = proc.GetFunctionArgument(0);
	uint32_t disableAllPrivileges = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t newState = proc.GetFunctionArgument(2);
	uint32_t bufferLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t previousState = proc.GetFunctionArgument(4);
	uint64_t returnLength = proc.GetFunctionArgument(5);

	Handle* handle = proc.windowsSystem->GetHandle(static_cast<uint32_t>(tokenHandle));
	bool validHandle = handle != nullptr && handle->type == Handle::Type::AccessToken;
	uint32_t ntStatus;

	if (!validHandle) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else if (disableAllPrivileges == 0 && newState != 0) {
		ntStatus = STATUS_NOT_ALL_ASSIGNED; // no privileges are modeled as held on the token
	} else {
		ntStatus = 0u; // STATUS_SUCCESS
	}

	if (validHandle && previousState != 0 && returnLength != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(returnLength, 0) : proc.GetEngine()->WriteMemory<uint32_t>(returnLength, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtAdjustPrivilegesToken(TokenHandle: 0x{:X}, DisableAllPrivileges: {}, NewState: 0x{:X}, BufferLength: 0x{:X}, PreviousState: 0x{:X}) -> NT Status: 0x{:X}", tokenHandle, disableAllPrivileges, newState, bufferLength, previousState, ntStatus));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtQueryInformationToken/ZwQueryInformationToken.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryInformationToken(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryInformationToken")) return;

	uint64_t tokenHandle = proc.GetFunctionArgument(0);
	uint32_t tokenInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t tokenInformation = proc.GetFunctionArgument(2);
	uint32_t tokenInformationLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t returnLength = proc.GetFunctionArgument(4);

	Handle* handle = proc.windowsSystem->GetHandle(static_cast<uint32_t>(tokenHandle));
	bool validHandle = handle != nullptr && handle->type == Handle::Type::AccessToken;
	uint32_t ntStatus;
	uint32_t requiredLength = sizeof(uint32_t); // no token data is modeled; assume DWORD-sized info classes

	if (!validHandle) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else if (tokenInformation == 0 || tokenInformationLength < requiredLength) {
		ntStatus = STATUS_BUFFER_TOO_SMALL;
	} else {
		for (uint32_t i = 0; i < requiredLength; i++) proc.GetEngine()->WriteMemory<uint8_t>(tokenInformation + i, 0);
		ntStatus = 0u; // STATUS_SUCCESS
	}

	if (validHandle && returnLength != 0) proc.GetEngine()->WriteMemory<uint32_t>(returnLength, requiredLength);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryInformationToken(TokenHandle: 0x{:X}, TokenInformationClass: {}, TokenInformation: 0x{:X}, TokenInformationLength: 0x{:X}) -> NT Status: 0x{:X}", tokenHandle, tokenInformationClass, tokenInformation, tokenInformationLength, ntStatus));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtOpenThread/ZwOpenThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenThread")) return;

	uint64_t threadHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t clientId = proc.GetFunctionArgument(3);

	bool is64 = proc.Is64Mode();
	uint32_t ptrSize = is64 ? 8u : 4u;
	uint32_t targetTid = 0;
	if (clientId != 0) targetTid = static_cast<uint32_t>(is64 ? proc.GetEngine()->ReadMemory<uint64_t>(clientId + ptrSize) : proc.GetEngine()->ReadMemory<uint32_t>(clientId + ptrSize));

	// Only this process's own threads are resolvable — there is no system-wide TID registry
	WindowsThread* target = proc.GetThread(targetTid);
	uint32_t ntStatus;
	uint32_t hThread = 0;

	if (target == nullptr) {
		ntStatus = 0xC000003Au; // STATUS_OBJECT_PATH_NOT_FOUND (no such TID)
	} else {
		hThread = proc.windowsSystem->CreateHandle(Handle::Type::Thread, target);
		ntStatus = 0u; // STATUS_SUCCESS
	}

	if (threadHandleOut != 0) is64 ? proc.GetEngine()->WriteMemory<uint64_t>(threadHandleOut, hThread) : proc.GetEngine()->WriteMemory<uint32_t>(threadHandleOut, hThread);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenThread(DesiredAccess: 0x{:X}, ClientId->UniqueThread: {}) -> NT Status: 0x{:X} (ThreadHandle: 0x{:X})", desiredAccess, targetTid, ntStatus, hThread), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtQuerySystemEnvironmentValueEx/ZwQuerySystemEnvironmentValueEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQuerySystemEnvironmentValueEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQuerySystemEnvironmentValueEx")) return;

	// Requires SeSystemEnvironmentPrivilege, which the emulated sandbox process never holds
	constexpr uint32_t kStatusPrivilegeNotHeld = 0xC0000061u;

	proc.LogProcess(LogLevel::CodeHook, "NtQuerySystemEnvironmentValueEx() -> NT Status: 0xC0000061 (STATUS_PRIVILEGE_NOT_HELD)");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kStatusPrivilegeNotHeld);
}

/**
 * @brief Hook for NtQuerySystemInformation/ZwQuerySystemInformation.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQuerySystemInformation(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQuerySystemInformation")) return;

	uint32_t systemInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t systemInformation = proc.GetFunctionArgument(1);
	uint32_t systemInformationLength = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t returnLengthOut = proc.GetFunctionArgument(3);

	// SystemBasicInformation (0) includes a processor count; other classes receive
	// a zero-filled buffer of the requested size.
	uint32_t ntStatus = 0; // STATUS_SUCCESS
	if (systemInformation != 0 && systemInformationLength > 0) {
		std::vector<uint8_t> zeroed(systemInformationLength, 0);
		if (systemInformationClass == 0 && systemInformationLength >= 4) {
			uint32_t numberOfProcessors = proc.cpuInfo.leaf4.cores;
			std::memcpy(zeroed.data() + (systemInformationLength >= 8 ? systemInformationLength - 4 : 0), &numberOfProcessors, sizeof(numberOfProcessors));
		}
		proc.GetEngine()->WriteMemory(systemInformation, zeroed);
	}

	if (returnLengthOut != 0) proc.GetEngine()->WriteMemory<uint32_t>(returnLengthOut, systemInformationLength);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQuerySystemInformation(SystemInformationClass: {}, SystemInformationLength: {}) -> NT Status: 0x{:X}", systemInformationClass, systemInformationLength, ntStatus), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtDelayExecution/ZwDelayExecution.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtDelayExecution(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntDelayExecution")) return;

	bool alertable = proc.GetFunctionArgument(0) != 0;
	int64_t delayInterval = static_cast<int64_t>(proc.GetFunctionArgument(1));

	proc.LogProcess(LogLevel::CodeHook, std::format("NtDelayExecution(Alertable: {}, DelayInterval: {}) -> 0x0 (no-op)", alertable, delayInterval), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("NtDelayExecution({})", delayInterval), nlohmann::json{
		{"api", "NtDelayExecution"}, {"technique", "sleep_evasion"}, {"delay", delayInterval}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Hook for NtQueryPerformanceCounter.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryPerformanceCounter(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryPerformanceCounter")) return;

	uint64_t performanceCounterOut = proc.GetFunctionArgument(0);
	uint64_t performanceFrequencyOut = proc.GetFunctionArgument(1);

	uint64_t counterValue = proc.windowsSystem->processes[proc.windowsSystem->currentActiveProcessId].get()->totalCyclesExecuted / 10;
	constexpr uint64_t kFrequency = 10'000'000;

	if (performanceCounterOut != 0) proc.GetEngine()->WriteMemory<uint64_t>(performanceCounterOut, counterValue);
	if (performanceFrequencyOut != 0) proc.GetEngine()->WriteMemory<uint64_t>(performanceFrequencyOut, kFrequency);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryPerformanceCounter(counter: 0x{:X}, freq: 0x{:X}) -> 0x0", performanceCounterOut, performanceFrequencyOut), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Hook for NtSetTimer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetTimer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetTimer")) return;
	APIHooks::Common::NtSetTimerImpl(proc, "NtSetTimer");
}

/**
 * @brief Hook for NtSetTimerEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetTimerEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetTimerEx")) return;
	APIHooks::Common::NtSetTimerImpl(proc, "NtSetTimerEx");
}

/**
 * @brief Hook for NtQuerySystemTime/ZwQuerySystemTime.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQuerySystemTime(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQuerySystemTime")) return;

	uint64_t systemTimeOut = proc.GetFunctionArgument(0);

	auto now = std::chrono::system_clock::now();
	auto nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
	uint64_t windowsTicks = (nanoseconds / 100) + 116444736000000000ULL;

	if (systemTimeOut != 0) proc.GetEngine()->WriteMemory<uint64_t>(systemTimeOut, windowsTicks);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQuerySystemTime(SystemTime: 0x{:X}) -> NT Status: 0x0 (ticks: {})", systemTimeOut, windowsTicks));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Hook for NtResumeProcess/ZwResumeProcess.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtResumeProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntResumeProcess")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint32_t ntStatus;

	if (target.process == nullptr) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		for (auto& [tid, thread] : target.process->threads) {
			if (thread->status == ThreadStatus::Suspended) thread->status = ThreadStatus::Running;
		}
		ntStatus = 0u; // STATUS_SUCCESS
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtResumeProcess(ProcessHandle: 0x{:X}) -> NT Status: 0x{:X}", hProcess, ntStatus), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtResumeThread/ZwResumeThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtResumeThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntResumeThread")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint64_t previousSuspendCountOut = proc.GetFunctionArgument(1);

	WindowsThread* target = APIHooks::Common::ResolveThreadHandle(proc, hThread);
	uint32_t previousSuspendCount = 0;
	uint32_t ntStatus;

	if (target == nullptr) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		if (target->status == ThreadStatus::Suspended) {
			previousSuspendCount = 1;
			target->status = ThreadStatus::Running;
		}
		ntStatus = 0u; // STATUS_SUCCESS
	}

	if (previousSuspendCountOut != 0) proc.GetEngine()->WriteMemory<uint32_t>(previousSuspendCountOut, previousSuspendCount);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtResumeThread(ThreadHandle: 0x{:X}) -> NT Status: 0x{:X} (PreviousSuspendCount: {})", hThread, ntStatus, previousSuspendCount), CATEGORY_SYNC);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtSetSystemEnvironmentValueEx/ZwSetSystemEnvironmentValueEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetSystemEnvironmentValueEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetSystemEnvironmentValueEx")) return;

	// Requires SeSystemEnvironmentPrivilege, which the emulated sandbox process never holds
	constexpr uint32_t kStatusPrivilegeNotHeld = 0xC0000061u;

	proc.LogProcess(LogLevel::CodeHook, "NtSetSystemEnvironmentValueEx() -> NT Status: 0xC0000061 (STATUS_PRIVILEGE_NOT_HELD)");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kStatusPrivilegeNotHeld);
}

/**
 * @brief Hook for NtSetSystemPowerState/ZwSetSystemPowerState.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetSystemPowerState(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetSystemPowerState")) return;

	// Requires SeShutdownPrivilege, which the emulated sandbox process never holds
	constexpr uint32_t kStatusPrivilegeNotHeld = 0xC0000061u;

	proc.LogProcess(LogLevel::CodeHook, "NtSetSystemPowerState() -> NT Status: 0xC0000061 (STATUS_PRIVILEGE_NOT_HELD)");
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kStatusPrivilegeNotHeld);
}

/**
 * @brief Hook for NtShutdownSystem/ZwShutdownSystem.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtShutdownSystem(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntShutdownSystem")) return;

	// Requires SeShutdownPrivilege, which the emulated sandbox process never holds
	constexpr uint32_t kStatusPrivilegeNotHeld = 0xC0000061u;

	proc.LogProcess(LogLevel::CodeHook, "NtShutdownSystem() -> NT Status: 0xC0000061 (STATUS_PRIVILEGE_NOT_HELD)", CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), kStatusPrivilegeNotHeld);
}

/**
 * @brief Hook for NtSuspendProcess/ZwSuspendProcess.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSuspendProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSuspendProcess")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint32_t ntStatus;

	if (target.process == nullptr) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		for (auto& [tid, thread] : target.process->threads) {
			if (thread->status == ThreadStatus::Running || thread->status == ThreadStatus::Waiting) thread->status = ThreadStatus::Suspended;
		}
		ntStatus = 0u; // STATUS_SUCCESS
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtSuspendProcess(ProcessHandle: 0x{:X}) -> NT Status: 0x{:X}", hProcess, ntStatus), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtSuspendThread/ZwSuspendThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSuspendThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSuspendThread")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint64_t previousSuspendCountOut = proc.GetFunctionArgument(1);

	WindowsThread* target = APIHooks::Common::ResolveThreadHandle(proc, hThread);
	uint32_t previousSuspendCount = 0;
	uint32_t ntStatus;

	if (target == nullptr) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else if (target->status == ThreadStatus::Running || target->status == ThreadStatus::Waiting) {
		target->status = ThreadStatus::Suspended;
		ntStatus = 0u; // STATUS_SUCCESS
	} else if (target->status == ThreadStatus::Suspended) {
		previousSuspendCount = 1;
		ntStatus = 0u; // STATUS_SUCCESS
	} else {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE (already Stopped)
	}

	if (previousSuspendCountOut != 0) proc.GetEngine()->WriteMemory<uint32_t>(previousSuspendCountOut, previousSuspendCount);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtSuspendThread(ThreadHandle: 0x{:X}) -> NT Status: 0x{:X} (PreviousSuspendCount: {})", hThread, ntStatus, previousSuspendCount), CATEGORY_SYNC);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtTerminateProcess/ZwTerminateProcess.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtTerminateProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntTerminateProcess")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint32_t exitStatus = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	// A NULL handle means "the current process", per NtTerminateProcess's documented behavior
	APIHooks::Common::ProcessTarget target = hProcess == 0 ? APIHooks::Common::ProcessTarget{ &proc, true } : APIHooks::Common::ResolveProcessHandle(proc, hProcess);
	uint32_t ntStatus;

	if (target.process == nullptr) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		target.process->processInfo.programExited = true;
		target.process->processInfo.exitCode = exitStatus;
		for (auto& [tid, thread] : target.process->threads) {
			thread->exitCode = exitStatus;
			thread->status = ThreadStatus::Stopped;
		}
		ntStatus = 0u; // STATUS_SUCCESS
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtTerminateProcess(ProcessHandle: 0x{:X}, ExitStatus: 0x{:X}) -> NT Status: 0x{:X}", hProcess, exitStatus, ntStatus), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);

	if (target.process != nullptr && target.isSelf) proc.GetEngine()->Stop();
}

/**
 * @brief Hook for NtTerminateThread/ZwTerminateThread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtTerminateThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntTerminateThread")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint32_t exitStatus = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	// A NULL handle means "the current thread", per NtTerminateThread's documented behavior
	WindowsThread* target = hThread == 0 ? proc.GetThread(proc.GetCurrentThreadId()) : APIHooks::Common::ResolveThreadHandle(proc, hThread);
	uint32_t ntStatus;

	if (target == nullptr) {
		ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	} else {
		target->exitCode = exitStatus;
		target->status = ThreadStatus::Stopped;
		ntStatus = 0u; // STATUS_SUCCESS
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtTerminateThread(ThreadHandle: 0x{:X}, ExitStatus: 0x{:X}) -> NT Status: 0x{:X}", hThread, exitStatus, ntStatus), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtClose.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtClose(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntClose")) return;

	uint64_t hObjectRaw = proc.GetFunctionArgument(0);
	bool success = APIHooks::Common::CloseHandleImpl(proc, hObjectRaw);
	uint32_t ntStatus = success ? 0u : 0xC0000008u; // STATUS_SUCCESS / STATUS_INVALID_HANDLE

	proc.LogProcess(LogLevel::CodeHook, std::format("NtClose(Handle: 0x{:X}) -> NT Status: 0x{:X}", hObjectRaw, ntStatus), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtCreateEvent.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateEvent(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateEvent")) return;

	uint64_t eventHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);
	uint32_t eventType = static_cast<uint32_t>(proc.GetFunctionArgument(3)); // 0 = NotificationEvent (manual reset), 1 = SynchronizationEvent (auto reset)
	bool initialState = proc.GetFunctionArgument(4) != 0;

	std::string name = APIHooks::Common::ResolveObjectAttributesObjectName(proc, objectAttributes);
	bool manualReset = (eventType == 0);

	bool alreadyExisted = false;
	uint32_t handle = APIHooks::Common::CreateEventImpl(proc, manualReset, initialState, name, alreadyExisted);
	uint32_t ntStatus = alreadyExisted ? 0x40000000u : 0u; // STATUS_OBJECT_NAME_EXISTS / STATUS_SUCCESS

	if (eventHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(eventHandleOut, handle) : proc.GetEngine()->WriteMemory<uint32_t>(eventHandleOut, handle);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateEvent(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\", EventType: {}, InitialState: {}) -> NT Status: 0x{:X} (EventHandle: 0x{:X})", desiredAccess, name, eventType, initialState, ntStatus, handle), CATEGORY_SYNC);
	proc.DispatchTelemetry(CATEGORY_SYNC, std::format("NtCreateEvent \"{}\"", name), nlohmann::json{
		{"api", "NtCreateEvent"}, {"name", name}, {"alreadyExisted", alreadyExisted}, {"manualReset", manualReset}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtOpenEvent.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenEvent(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenEvent")) return;

	uint64_t eventHandleOut = proc.GetFunctionArgument(0);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t objectAttributes = proc.GetFunctionArgument(2);

	std::string name = APIHooks::Common::ResolveObjectAttributesObjectName(proc, objectAttributes);
	uint32_t handle = APIHooks::Common::OpenNamedSyncObjectImpl(proc, name);
	uint32_t ntStatus = (handle != 0) ? 0u : 0xC0000034u; // STATUS_SUCCESS / STATUS_OBJECT_NAME_NOT_FOUND

	if (handle != 0 && eventHandleOut != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(eventHandleOut, handle) : proc.GetEngine()->WriteMemory<uint32_t>(eventHandleOut, handle);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenEvent(DesiredAccess: 0x{:X}, ObjectAttributes: \"{}\") -> NT Status: 0x{:X} (EventHandle: 0x{:X})", desiredAccess, name, ntStatus, handle), CATEGORY_SYNC);
	proc.DispatchTelemetry(CATEGORY_SYNC, std::format("NtOpenEvent \"{}\"", name), nlohmann::json{
		{"api", "NtOpenEvent"}, {"name", name}, {"resolved", handle != 0}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtDuplicateObject.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtDuplicateObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntDuplicateObject")) return;

	uint64_t hSourceProcessHandle = proc.GetFunctionArgument(0);
	uint64_t hSourceHandle = proc.GetFunctionArgument(1);
	uint64_t hTargetProcessHandle = proc.GetFunctionArgument(2);
	uint64_t targetHandleOut = proc.GetFunctionArgument(3);
	uint32_t desiredAccess = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint32_t handleAttributes = static_cast<uint32_t>(proc.GetFunctionArgument(5));
	uint32_t options = static_cast<uint32_t>(proc.GetFunctionArgument(6));

	// -1 is the documented NtCurrentProcess() pseudo-handle, same value DuplicateHandle's callers
	// pass via GetCurrentProcess(); a real Process handle whose payload is this process is equally valid
	auto namesThisProcess = [&proc](uint64_t handleValue) {
		if (handleValue == static_cast<uint64_t>(-1))
			return true;

		Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(handleValue));
		return h != nullptr && h->type == Handle::Type::Process && h->payload == &proc;
	};

	uint32_t ntStatus = 0xC0000008u; // STATUS_INVALID_HANDLE
	uint64_t duplicate = 0;

	if (namesThisProcess(hSourceProcessHandle) && namesThisProcess(hTargetProcessHandle)) {
		Handle* source = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hSourceHandle));

		if (source != nullptr) {
			duplicate = proc.windowsSystem->CreateHandle(source->type, source->payload);
			Handle* dup = proc.windowsSystem->GetHandle(static_cast<uint32_t>(duplicate));
			dup->access = (options & DUPLICATE_SAME_ACCESS) ? source->access : desiredAccess;
			dup->inheritable = (handleAttributes & 0x2) != 0; // OBJ_INHERIT
			dup->name = source->name;
			dup->ownsPayload = false;
			ntStatus = 0u; // STATUS_SUCCESS

			if (options & DUPLICATE_CLOSE_SOURCE)
				proc.windowsSystem->CloseHandle(static_cast<uint32_t>(hSourceHandle));
		}
	}

	if (ntStatus == 0 && targetHandleOut != 0)
		proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(targetHandleOut, duplicate) : proc.GetEngine()->WriteMemory<uint32_t>(targetHandleOut, static_cast<uint32_t>(duplicate));

	proc.LogProcess(LogLevel::CodeHook, std::format("NtDuplicateObject(SourceProcessHandle: 0x{:X}, SourceHandle: 0x{:X}, TargetProcessHandle: 0x{:X}, DesiredAccess: 0x{:X}, Options: 0x{:X}) -> NT Status: 0x{:X} (TargetHandle: 0x{:X})", hSourceProcessHandle, hSourceHandle, hTargetProcessHandle, desiredAccess, options, ntStatus, duplicate), CATEGORY_HANDLE);
	proc.DispatchTelemetry(CATEGORY_HANDLE, std::format("NtDuplicateObject 0x{:X} -> 0x{:X}", hSourceHandle, duplicate), nlohmann::json{
		{"api", "NtDuplicateObject"}, {"source", hSourceHandle}, {"duplicate", duplicate}, {"status", ntStatus}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtMakePermanentObject.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtMakePermanentObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntMakePermanentObject")) return;

	uint64_t objectHandle = proc.GetFunctionArgument(0);
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(objectHandle));

	// This engine has no distinct temporary/permanent object lifetime model — every handle already
	// outlives its creating call until explicitly closed, so this is a faithful no-op on success
	uint32_t ntStatus = (h != nullptr) ? 0u : 0xC0000008u; // STATUS_SUCCESS / STATUS_INVALID_HANDLE

	proc.LogProcess(LogLevel::CodeHook, std::format("NtMakePermanentObject(Handle: 0x{:X}) -> NT Status: 0x{:X}", objectHandle, ntStatus), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtMakeTemporaryObject.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtMakeTemporaryObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntMakeTemporaryObject")) return;

	uint64_t objectHandle = proc.GetFunctionArgument(0);
	Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(objectHandle));

	uint32_t ntStatus = (h != nullptr) ? 0u : 0xC0000008u; // STATUS_SUCCESS / STATUS_INVALID_HANDLE

	proc.LogProcess(LogLevel::CodeHook, std::format("NtMakeTemporaryObject(Handle: 0x{:X}) -> NT Status: 0x{:X}", objectHandle, ntStatus), CATEGORY_HANDLE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), ntStatus);
}

/**
 * @brief Hook for NtWaitForSingleObject.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtWaitForSingleObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntWaitForSingleObject")) return;

	uint32_t hValue = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	bool alertable = proc.GetFunctionArgument(1) != 0;
	uint64_t timeout = proc.GetFunctionArgument(2);

	uint32_t milliseconds = APIHooks::Common::ParseNtRelativeTimeoutMs(proc, timeout);

	// The shared wait core returns Win32 wait values corresponding to NT status values.
	// WAIT_FAILED corresponds to STATUS_INVALID_HANDLE as an equivalent failure.
	APIHooks::Common::WaitForSingleObjectImpl(proc, "NtWaitForSingleObject", hValue, milliseconds, alertable);
}

/**
 * @brief Hook for NtCreateSection.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateSection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateSection")) return;

	uint64_t sectionHandlePtr = proc.GetFunctionArgument(0);
	uint64_t maximumSizePtr = proc.GetFunctionArgument(3);
	uint32_t sectionPageProtection = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t hFile = proc.GetFunctionArgument(6);

	uint64_t requestedSize = 0;
	if (maximumSizePtr != 0) {
		if (proc.Is64Mode()) requestedSize = proc.GetEngine()->ReadMemory<uint64_t>(maximumSizePtr);
		else requestedSize = proc.GetEngine()->ReadMemory<uint32_t>(maximumSizePtr);
	}
	if (requestedSize == 0) requestedSize = 0x1000;

	std::vector<uint8_t> initialBytes;
	bool fileBacked = (hFile != 0 && hFile != 0xFFFFFFFFFFFFFFFFull);
	if (fileBacked) {
		if (Handle* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hFile)); h && h->type == Handle::Type::File) {
			if (MemoryFile* file = APIHooks::Common::ResolveMemoryFile(proc, reinterpret_cast<VFSFile*>(h->payload))) {
				uint64_t readSize = requestedSize < file->content.size() ? requestedSize : file->content.size();
				initialBytes.assign(file->content.begin(), file->content.begin() + static_cast<size_t>(readSize));
			}
		}
	}
	if (initialBytes.empty()) initialBytes.resize(static_cast<size_t>(requestedSize), 0);

	uint64_t handle = proc.nextSectionHandle++;
	proc.sections[handle] = { requestedSize, std::move(initialBytes) };

	if (sectionHandlePtr != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(sectionHandlePtr, handle);
		else proc.GetEngine()->WriteMemory<uint32_t>(sectionHandlePtr, static_cast<uint32_t>(handle));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateSection(SectionHandle->0x{:X}, MaximumSize: {}, PageProtect: 0x{:X}, FileHandle: 0x{:X}) -> NT Status: 0x0", handle, requestedSize, sectionPageProtection, hFile), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("NtCreateSection {} bytes", requestedSize), nlohmann::json{
		{"api", "NtCreateSection"}, {"handle", handle}, {"size", requestedSize},
		{"protect", sectionPageProtection}, {"fileBacked", fileBacked}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Hook for NtOpenSection.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenSection(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenSection")) return;

	uint64_t sectionHandlePtr = proc.GetFunctionArgument(0);
	uint64_t objectAttributesPtr = proc.GetFunctionArgument(2);

	std::string name = APIHooks::Common::ResolveObjectAttributesObjectName(proc, objectAttributesPtr);

	uint32_t status = 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
	uint64_t handle = 0;

	auto it = proc.namedSections.find(name);
	if (it != proc.namedSections.end()) {
		handle = it->second;
		status = 0;
		if (sectionHandlePtr != 0) {
			if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(sectionHandlePtr, handle);
			else proc.GetEngine()->WriteMemory<uint32_t>(sectionHandlePtr, static_cast<uint32_t>(handle));
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenSection(name: \"{}\") -> Handle: 0x{:X}, NT Status: 0x{:X}", name, handle, status), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Hook for NtQueueApcThreadEx/NtQueueApcThreadEx2.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueueApcThreadEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueueApcThreadEx")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);
	uint64_t routine = proc.GetFunctionArgument(2);
	uint64_t context = proc.GetFunctionArgument(3);

	WindowsThread* target = nullptr;
	if (auto* h = proc.windowsSystem->GetHandle(static_cast<uint32_t>(hThread)); h && h->type == Handle::Type::Thread) target = reinterpret_cast<WindowsThread*>(h->payload);

	uint64_t status = 0xC0000008ULL;
	if (target && routine) {
		target->apcQueue.push_back({ routine, context });
		status = 0;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueueApcThreadEx(ThreadHandle: 0x{:X}, ApcRoutine: 0x{:X}) -> NT Status: 0x{:X}", hThread, routine, status));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), status);
}

/**
 * @brief Hook for NtReadVirtualMemory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtReadVirtualMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntReadVirtualMemory")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t baseAddress = proc.GetFunctionArgument(1);
	uint64_t buffer = proc.GetFunctionArgument(2);
	uint64_t numberOfBytes = proc.GetFunctionArgument(3);
	uint64_t numberOfBytesReadOut = proc.GetFunctionArgument(4);

	APIHooks::Common::ProcessTarget target = APIHooks::Common::ResolveProcessHandle(proc, hProcess);

	uint64_t bytesRead = 0;
	uint32_t status = 0xC0000005u; // STATUS_ACCESS_VIOLATION
	if (buffer != 0 && baseAddress != 0 && numberOfBytes > 0 && numberOfBytes <= APIHooks::Common::kMaxGuestBufferBytes) {
		try {
			std::vector<uint8_t> data = proc.GetEngine()->ReadMemory(baseAddress, numberOfBytes);
			proc.GetEngine()->WriteMemory(buffer, data);
			bytesRead = data.size();
			status = 0;
		}
		catch (const std::exception&) {}
	}

	if (numberOfBytesReadOut != 0) {
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory<uint64_t>(numberOfBytesReadOut, bytesRead);
		else proc.GetEngine()->WriteMemory<uint32_t>(numberOfBytesReadOut, static_cast<uint32_t>(bytesRead));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtReadVirtualMemory(hProcess: 0x{:X}, BaseAddress: 0x{:X}, NumberOfBytes: {}) -> NT Status: 0x{:X}", hProcess, baseAddress, numberOfBytes, status), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("NtReadVirtualMemory 0x{:X} ({} bytes)", baseAddress, numberOfBytes), nlohmann::json{
		{"api", "NtReadVirtualMemory"}, {"address", baseAddress}, {"size", numberOfBytes},
		{"cross_process", !target.isSelf}
	}.dump(), baseAddress);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Hook for NtWow64ReadVirtualMemory64.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtWow64ReadVirtualMemory64(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntWow64ReadVirtualMemory64")) return;

	uint64_t baseAddress = proc.GetFunctionArgument(1);
	uint64_t numberOfBytes = proc.GetFunctionArgument(3);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtWow64ReadVirtualMemory64(BaseAddress: 0x{:X}, NumberOfBytes: {}) -> NT Status: 0x0 (stub)", baseAddress, numberOfBytes), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Hook for NtWow64WriteVirtualMemory64.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtWow64WriteVirtualMemory64(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntWow64WriteVirtualMemory64")) return;

	uint64_t baseAddress = proc.GetFunctionArgument(1);
	uint64_t numberOfBytes = proc.GetFunctionArgument(3);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtWow64WriteVirtualMemory64(BaseAddress: 0x{:X}, NumberOfBytes: {}) -> NT Status: 0x0 (stub)", baseAddress, numberOfBytes), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Hook for RtlCreateHeap.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlCreateHeap(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlCreateHeap")) return;

	uint32_t flags = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t initialSize = proc.GetFunctionArgument(2);
	uint64_t maximumSize = proc.GetFunctionArgument(3);

	constexpr uint64_t kGrowableHeapReserveBytes = 64ull * 1024 * 1024;
	uint64_t reserveSize = maximumSize != 0 ? maximumSize : kGrowableHeapReserveBytes;

	uint64_t heapHandle = 0;
	try {
		auto* heapManager = proc.Is64Mode() ? proc.heapManager64.get() : proc.heapManager32.get();
		heapHandle = heapManager->CreateHeap(reserveSize);
		if (heapHandle != 0 && initialSize > 0) {
			heapManager->Allocate(heapHandle, initialSize);
		}
	}
	catch (const std::exception&) {
		heapHandle = 0;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlCreateHeap(Flags: 0x{:X}, InitialSize: {}, MaximumSize: {}) -> Handle: 0x{:X}", flags, initialSize, maximumSize, heapHandle), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), heapHandle);
}

/**
 * @brief Hook for RtlWow64GetThreadContext.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlWow64GetThreadContext(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlWow64GetThreadContext")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlWow64GetThreadContext(hThread: 0x{:X}) -> Success: 1 (stub)", hThread), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Hook for RtlWow64SetThreadContext.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlWow64SetThreadContext(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlWow64SetThreadContext")) return;

	uint64_t hThread = proc.GetFunctionArgument(0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlWow64SetThreadContext(hThread: 0x{:X}) -> NT Status: 0x0 (stub)", hThread), CATEGORY_PROCESS);
	proc.DispatchTelemetry(CATEGORY_PROCESS, "RtlWow64SetThreadContext", nlohmann::json{
		{"api", "RtlWow64SetThreadContext"}, {"thread", hThread}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0ull);
}

/**
 * @brief Hook for NtAddAtom.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtAddAtom(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntAddAtom")) return;

	uint64_t atomName = proc.GetFunctionArgument(0);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t atomPtr = proc.GetFunctionArgument(2);

	WString name;
	if (atomName != 0 && length > 0) {
		std::vector<uint8_t> raw = proc.GetEngine()->ReadMemory(atomName, length);
		name = WString(reinterpret_cast<const WChar*>(raw.data()), length / sizeof(WChar));
	}

	uint16_t atom = 0;
	for (auto& [existingAtom, existingName] : proc.processInfo.atomTable) {
		if (existingName == name) { atom = existingAtom; break; }
	}
	if (atom == 0) {
		atom = proc.processInfo.nextLocalAtom++;
		proc.processInfo.atomTable[atom] = name;
	}

	if (atomPtr != 0) proc.GetEngine()->WriteMemory<uint16_t>(atomPtr, atom);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtAddAtom(Name: \"{}\") -> Atom: 0x{:X}", Utils::WStringToString(name), atom), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Hook for NtAddAtomEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtAddAtomEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntAddAtomEx")) return;
	// Same atom-table semantics as NtAddAtom; the Flags argument (pinned/global) does not affect
	// this engine's single flat table
	NtAddAtom(proc);
}

/**
 * @brief Hook for NtAllocateVirtualMemoryEx.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtAllocateVirtualMemoryEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntAllocateVirtualMemoryEx")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t baseAddressPtr = proc.GetFunctionArgument(1);
	uint64_t regionSizePtr = proc.GetFunctionArgument(2);
	uint32_t allocationType = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint32_t protect = static_cast<uint32_t>(proc.GetFunctionArgument(4));

	uint64_t lpAddress = baseAddressPtr != 0 ? proc.GetEngine()->ReadMemory<uint64_t>(baseAddressPtr) : 0;
	uint64_t dwSize = regionSizePtr != 0 ? proc.GetEngine()->ReadMemory<uint64_t>(regionSizePtr) : 0;

	uint64_t addr = APIHooks::Common::VirtualAllocImpl(proc, lpAddress, dwSize, allocationType, protect);
	uint32_t status = addr != 0 ? 0u : STATUS_NO_MEMORY;

	if (addr != 0) {
		if (baseAddressPtr != 0) proc.GetEngine()->WriteMemory<uint64_t>(baseAddressPtr, addr);
		if (regionSizePtr != 0) proc.GetEngine()->WriteMemory<uint64_t>(regionSizePtr, dwSize);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtAllocateVirtualMemoryEx(ProcessHandle: 0x{:X}, RegionSize: 0x{:X}, AllocationType: 0x{:X}, Protect: 0x{:X}) -> Address: 0x{:X}", hProcess, dwSize, allocationType, protect, addr), CATEGORY_MEMORY);
	proc.DispatchTelemetry(CATEGORY_MEMORY, std::format("NtAllocateVirtualMemoryEx 0x{:X} ({} bytes)", addr, dwSize), nlohmann::json{
		{"api", "NtAllocateVirtualMemoryEx"}, {"address", addr}, {"size", dwSize}, {"allocationType", allocationType}, {"protect", protect}
	}.dump(), addr);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Hook for NtCommitTransaction.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCommitTransaction(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCommitTransaction")) return;

	uint32_t hTransaction = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	Handle* h = proc.windowsSystem->GetHandle(hTransaction);
	uint32_t status = (h && h->type == Handle::Type::Transaction) ? 0u : STATUS_INVALID_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCommitTransaction(TransactionHandle: 0x{:X}) -> NT Status: 0x{:X}", hTransaction, status), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Hook for NtCreateMutant.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateMutant(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateMutant")) return;

	uint64_t mutantHandlePtr = proc.GetFunctionArgument(0);
	uint64_t objectAttributesAddr = proc.GetFunctionArgument(2);
	bool initialOwner = proc.GetFunctionArgument(3) != 0;

	std::string name = APIHooks::Common::ResolveObjectAttributesKeyPath(proc, objectAttributesAddr);

	bool alreadyExisted = false;
	uint32_t handle = APIHooks::Common::CreateMutexImpl(proc, initialOwner, name, alreadyExisted);
	if (mutantHandlePtr != 0) proc.GetEngine()->WriteMemory<uint64_t>(mutantHandlePtr, handle);

	uint32_t status = alreadyExisted ? STATUS_OBJECT_NAME_EXISTS : 0u;
	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateMutant(ObjectName: \"{}\", InitialOwner: {}) -> Handle: 0x{:X} (NT Status: 0x{:X})", name, initialOwner, handle, status), CATEGORY_SYNC);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Creates a transaction handle.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtCreateTransaction(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntCreateTransaction")) return;

	uint64_t transactionHandlePtr = proc.GetFunctionArgument(0);
	uint32_t handle = proc.windowsSystem->CreateHandle(Handle::Type::Transaction, nullptr);
	if (transactionHandlePtr != 0) proc.GetEngine()->WriteMemory<uint64_t>(transactionHandlePtr, handle);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtCreateTransaction(...) -> Handle: 0x{:X}", handle), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Removes an atom from the process atom table.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtDeleteAtom(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntDeleteAtom")) return;

	uint16_t atom = static_cast<uint16_t>(proc.GetFunctionArgument(0));
	bool found = proc.processInfo.atomTable.erase(atom) != 0;
	uint32_t status = found ? 0u : 0xC0000017u /* STATUS_NO_MEMORY (closest analog: invalid atom) */;

	proc.LogProcess(LogLevel::CodeHook, std::format("NtDeleteAtom(Atom: 0x{:X}) -> NT Status: 0x{:X}", atom, status), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Enumerates a registry subkey using the basic information layout.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtEnumerateKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntEnumerateKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t keyInformation = proc.GetFunctionArgument(3);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t resultLengthPtr = proc.GetFunctionArgument(5);

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	std::string subKeyName;
	bool found = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.EnumKey(keyPath, index, subKeyName);

	if (!found) {
		proc.LogProcess(LogLevel::CodeHook, std::format("NtEnumerateKey(hKey: 0x{:X} (\"{}\"), Index: {}) -> STATUS_NO_MORE_ENTRIES", hKey, keyPath, index), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_NO_MORE_ENTRIES);
		return;
	}

	// All information classes use KEY_BASIC_INFORMATION: LastWriteTime(8), TitleIndex(4), NameLength(4), Name[].
	// The registry tracks only the name.
	WString wideName = Utils::StringToWString(subKeyName);
	uint32_t needed = 16 + static_cast<uint32_t>(wideName.size() * sizeof(WChar));
	if (resultLengthPtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(resultLengthPtr, needed);

	uint32_t status = 0;
	if (keyInformation != 0 && length >= needed) {
		proc.GetEngine()->WriteMemory<uint64_t>(keyInformation + 0, 0);
		proc.GetEngine()->WriteMemory<uint32_t>(keyInformation + 8, 0);
		proc.GetEngine()->WriteMemory<uint32_t>(keyInformation + 12, static_cast<uint32_t>(wideName.size() * sizeof(WChar)));
		std::vector<uint8_t> nameBytes(wideName.size() * sizeof(WChar));
		std::memcpy(nameBytes.data(), wideName.data(), nameBytes.size());
		proc.GetEngine()->WriteMemory(keyInformation + 16, nameBytes);
	} else if (keyInformation != 0) {
		status = STATUS_BUFFER_OVERFLOW;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtEnumerateKey(hKey: 0x{:X} (\"{}\"), Index: {}) -> \"{}\" (NT Status: 0x{:X})", hKey, keyPath, index, subKeyName, status), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Enumerates a registry value using the full information layout.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtEnumerateValueKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntEnumerateValueKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint32_t index = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t keyValueInformation = proc.GetFunctionArgument(3);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t resultLengthPtr = proc.GetFunctionArgument(5);

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	std::string valueName;
	uint32_t type = 0;
	std::vector<uint8_t> data;
	bool found = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.EnumValue(keyPath, index, valueName, type, data);

	if (!found) {
		proc.LogProcess(LogLevel::CodeHook, std::format("NtEnumerateValueKey(hKey: 0x{:X} (\"{}\"), Index: {}) -> STATUS_NO_MORE_ENTRIES", hKey, keyPath, index), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_NO_MORE_ENTRIES);
		return;
	}

	// KEY_VALUE_FULL_INFORMATION: TitleIndex(4) Type(4) DataOffset(4) DataLength(4) NameLength(4) Name[] Data[]
	WString wideName = Utils::StringToWString(valueName);
	uint32_t nameBytes = static_cast<uint32_t>(wideName.size() * sizeof(WChar));
	uint32_t dataOffset = 20 + nameBytes;
	uint32_t needed = dataOffset + static_cast<uint32_t>(data.size());
	if (resultLengthPtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(resultLengthPtr, needed);

	uint32_t status = 0;
	if (keyValueInformation != 0 && length >= needed) {
		proc.GetEngine()->WriteMemory<uint32_t>(keyValueInformation + 0, 0);
		proc.GetEngine()->WriteMemory<uint32_t>(keyValueInformation + 4, type);
		proc.GetEngine()->WriteMemory<uint32_t>(keyValueInformation + 8, dataOffset);
		proc.GetEngine()->WriteMemory<uint32_t>(keyValueInformation + 12, static_cast<uint32_t>(data.size()));
		proc.GetEngine()->WriteMemory<uint32_t>(keyValueInformation + 16, nameBytes);
		std::vector<uint8_t> nameData(nameBytes);
		std::memcpy(nameData.data(), wideName.data(), nameBytes);
		proc.GetEngine()->WriteMemory(keyValueInformation + 20, nameData);
		if (!data.empty()) proc.GetEngine()->WriteMemory(keyValueInformation + dataOffset, data);
	} else if (keyValueInformation != 0) {
		status = STATUS_BUFFER_OVERFLOW;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtEnumerateValueKey(hKey: 0x{:X} (\"{}\"), Index: {}) -> \"{}\" (NT Status: 0x{:X})", hKey, keyPath, index, valueName, status), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Looks up an atom by name.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtFindAtom(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntFindAtom")) return;

	uint64_t atomName = proc.GetFunctionArgument(0);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint64_t atomPtr = proc.GetFunctionArgument(2);

	WString name;
	if (atomName != 0 && length > 0) {
		std::vector<uint8_t> raw = proc.GetEngine()->ReadMemory(atomName, length);
		name = WString(reinterpret_cast<const WChar*>(raw.data()), length / sizeof(WChar));
	}

	uint16_t atom = 0;
	for (auto& [existingAtom, existingName] : proc.processInfo.atomTable) {
		if (existingName == name) { atom = existingAtom; break; }
	}

	if (atomPtr != 0) proc.GetEngine()->WriteMemory<uint16_t>(atomPtr, atom);
	uint32_t status = atom != 0 ? 0u : STATUS_OBJECT_NAME_NOT_FOUND;

	proc.LogProcess(LogLevel::CodeHook, std::format("NtFindAtom(Name: \"{}\") -> Atom: 0x{:X} (NT Status: 0x{:X})", Utils::WStringToString(name), atom, status), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Frees a guest virtual memory region.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtFreeVirtualMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntFreeVirtualMemory")) return;

	uint64_t hProcess = proc.GetFunctionArgument(0);
	uint64_t baseAddressPtr = proc.GetFunctionArgument(1);
	uint64_t regionSizePtr = proc.GetFunctionArgument(2);
	uint32_t freeType = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	uint64_t lpAddress = baseAddressPtr != 0 ? proc.GetEngine()->ReadMemory<uint64_t>(baseAddressPtr) : 0;
	uint64_t dwSize = regionSizePtr != 0 ? proc.GetEngine()->ReadMemory<uint64_t>(regionSizePtr) : 0;

	bool success = APIHooks::Common::VirtualFreeImpl(proc, lpAddress, dwSize, freeType);
	uint32_t status = success ? 0u : STATUS_INVALID_PARAMETER;

	proc.LogProcess(LogLevel::CodeHook, std::format("NtFreeVirtualMemory(ProcessHandle: 0x{:X}, BaseAddress: 0x{:X}, RegionSize: 0x{:X}, FreeType: 0x{:X}) -> NT Status: 0x{:X}", hProcess, lpAddress, dwSize, freeType, status), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Reads the context of a thread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtGetContextThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntGetContextThread")) return;

	uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpContext = proc.GetFunctionArgument(1);

	bool isCurrentThread = (static_cast<int32_t>(hThread) == -2);
	WindowsThread* target = nullptr;
	if (!isCurrentThread) {
		if (Handle* h = proc.windowsSystem->GetHandle(hThread); h && h->type == Handle::Type::Thread && h->payload) {
			target = reinterpret_cast<WindowsThread*>(h->payload);
			isCurrentThread = (target->tid == proc.GetCurrentThreadId());
		}
	}

	bool success = isCurrentThread || target != nullptr;
	if (success && lpContext != 0) {
		WindowsThread* activeThread = proc.GetThread(proc.GetCurrentThreadId());
		if (!isCurrentThread) { activeThread->SaveContext(); target->RestoreContext(); }
		if (proc.Is64Mode()) proc.GetEngine()->WriteMemory(lpContext, proc.GetCONTEXT());
		else proc.GetEngine()->WriteMemory(lpContext, proc.GetCONTEXT32());
		if (!isCurrentThread) activeThread->RestoreContext();
	}

	uint32_t status = success ? 0u : STATUS_INVALID_HANDLE;
	proc.LogProcess(LogLevel::CodeHook, std::format("NtGetContextThread(ThreadHandle: 0x{:X}) -> NT Status: 0x{:X}", hThread, status), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Opens a named synchronization object.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtOpenMutant(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntOpenMutant")) return;

	uint64_t mutantHandlePtr = proc.GetFunctionArgument(0);
	uint64_t objectAttributesAddr = proc.GetFunctionArgument(2);
	std::string name = APIHooks::Common::ResolveObjectAttributesKeyPath(proc, objectAttributesAddr);

	uint32_t handle = APIHooks::Common::OpenNamedSyncObjectImpl(proc, name);
	if (mutantHandlePtr != 0) proc.GetEngine()->WriteMemory<uint64_t>(mutantHandlePtr, handle);
	uint32_t status = handle != 0 ? 0u : STATUS_OBJECT_NAME_NOT_FOUND;

	proc.LogProcess(LogLevel::CodeHook, std::format("NtOpenMutant(ObjectName: \"{}\") -> Handle: 0x{:X} (NT Status: 0x{:X})", name, handle, status), CATEGORY_SYNC);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Writes basic information for an atom.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryInformationAtom(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryInformationAtom")) return;

	uint16_t atom = static_cast<uint16_t>(proc.GetFunctionArgument(0));
	uint64_t atomInformation = proc.GetFunctionArgument(2);
	uint32_t atomInformationLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));
	uint64_t resultLengthPtr = proc.GetFunctionArgument(4);

	auto it = proc.processInfo.atomTable.find(atom);
	bool found = it != proc.processInfo.atomTable.end();

	uint32_t status;
	if (!found) {
		status = STATUS_OBJECT_NAME_NOT_FOUND;
	} else {
		// ATOM_BASIC_INFORMATION: UsageCount(2) Flags(2) NameLength(2) Name[]
		uint32_t nameBytes = static_cast<uint32_t>(it->second.size() * sizeof(WChar));
		uint32_t needed = 6 + nameBytes;
		if (resultLengthPtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(resultLengthPtr, needed);
		if (atomInformation != 0 && atomInformationLength >= needed) {
			proc.GetEngine()->WriteMemory<uint16_t>(atomInformation + 0, 1);
			proc.GetEngine()->WriteMemory<uint16_t>(atomInformation + 2, 0);
			proc.GetEngine()->WriteMemory<uint16_t>(atomInformation + 4, static_cast<uint16_t>(nameBytes));
			std::vector<uint8_t> nameData(nameBytes);
			std::memcpy(nameData.data(), it->second.data(), nameBytes);
			proc.GetEngine()->WriteMemory(atomInformation + 6, nameData);
			status = 0;
		} else {
			status = atomInformation != 0 ? STATUS_BUFFER_OVERFLOW : 0u;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryInformationAtom(Atom: 0x{:X}) -> NT Status: 0x{:X}", atom, status), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Queries metadata for multiple registry values.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryMultipleValueKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryMultipleValueKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t valueEntries = proc.GetFunctionArgument(1);
	uint32_t entryCount = static_cast<uint32_t>(proc.GetFunctionArgument(2));

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	uint32_t status = 0;

	// KEY_VALUE_ENTRY contains a caller-supplied ValueName pointer followed by DataLength, DataOffset and Type.
	// Only the latter three fields are written back.
	uint64_t dataCursor = 0;
	for (uint32_t i = 0; i < entryCount && valueEntries != 0; i++) {
		uint64_t entryAddr = valueEntries + i * 20;
		uint64_t valueNameAddr = proc.GetEngine()->ReadMemory<uint64_t>(entryAddr);
		std::string valueName;
		if (valueNameAddr != 0) {
			uint16_t length = proc.GetEngine()->ReadMemory<uint16_t>(valueNameAddr);
			uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(valueNameAddr + 8);
			if (buffer != 0 && length > 0) {
				WString wide(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, length).data()), length / sizeof(WChar));
				valueName = Utils::WStringToString(wide);
			}
		}

		uint32_t type = 0;
		std::vector<uint8_t> data;
		bool found = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.QueryValue(keyPath, valueName, type, data);
		if (!found) { status = STATUS_OBJECT_NAME_NOT_FOUND; continue; }

		proc.GetEngine()->WriteMemory<uint32_t>(entryAddr + 8, static_cast<uint32_t>(data.size()));
		proc.GetEngine()->WriteMemory<uint32_t>(entryAddr + 12, static_cast<uint32_t>(dataCursor));
		proc.GetEngine()->WriteMemory<uint32_t>(entryAddr + 16, type);
		dataCursor += data.size();
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryMultipleValueKey(hKey: 0x{:X} (\"{}\"), EntryCount: {}) -> NT Status: 0x{:X}", hKey, keyPath, entryCount, status), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Zeroes the supplied timer information buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryTimer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryTimer")) return;

	uint64_t timerInformation = proc.GetFunctionArgument(2);
	uint32_t timerInformationLength = static_cast<uint32_t>(proc.GetFunctionArgument(3));

	if (timerInformation != 0 && timerInformationLength > 0 && timerInformationLength <= APIHooks::Common::kMaxGuestBufferBytes)
		proc.GetEngine()->WriteMemory(timerInformation, std::vector<uint8_t>(timerInformationLength, 0));

	proc.LogProcess(LogLevel::CodeHook, "NtQueryTimer(...) -> NT Status: 0x0", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Queries a registry value using the partial information layout.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtQueryValueKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntQueryValueKey")) return;

	uint64_t hKey = proc.GetFunctionArgument(0);
	uint64_t valueNameAddr = proc.GetFunctionArgument(1);
	uint64_t keyValueInformation = proc.GetFunctionArgument(3);
	uint32_t length = static_cast<uint32_t>(proc.GetFunctionArgument(4));
	uint64_t resultLengthPtr = proc.GetFunctionArgument(5);

	std::string valueName;
	if (valueNameAddr != 0) {
		uint16_t nameLen = proc.GetEngine()->ReadMemory<uint16_t>(valueNameAddr);
		uint64_t buffer = proc.GetEngine()->ReadMemory<uint64_t>(valueNameAddr + 8);
		if (buffer != 0 && nameLen > 0) {
			WString wide(reinterpret_cast<const WChar*>(proc.GetEngine()->ReadMemory(buffer, nameLen).data()), nameLen / sizeof(WChar));
			valueName = Utils::WStringToString(wide);
		}
	}

	std::string keyPath = APIHooks::Common::ResolveHKeyPath(proc, hKey);
	uint32_t type = 0;
	std::vector<uint8_t> data;
	bool found = !keyPath.empty() && proc.windowsSystem->systemInfo.registry.QueryValue(keyPath, valueName, type, data);

	if (!found) {
		proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryValueKey(hKey: 0x{:X} (\"{}\"), ValueName: \"{}\") -> STATUS_OBJECT_NAME_NOT_FOUND", hKey, keyPath, valueName), CATEGORY_REGISTRY);
		proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_OBJECT_NAME_NOT_FOUND);
		return;
	}

	// KEY_VALUE_PARTIAL_INFORMATION: TitleIndex(4) Type(4) DataLength(4) Data[]
	uint32_t needed = 12 + static_cast<uint32_t>(data.size());
	if (resultLengthPtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(resultLengthPtr, needed);

	uint32_t status = 0;
	if (keyValueInformation != 0 && length >= needed) {
		proc.GetEngine()->WriteMemory<uint32_t>(keyValueInformation + 0, 0);
		proc.GetEngine()->WriteMemory<uint32_t>(keyValueInformation + 4, type);
		proc.GetEngine()->WriteMemory<uint32_t>(keyValueInformation + 8, static_cast<uint32_t>(data.size()));
		if (!data.empty()) proc.GetEngine()->WriteMemory(keyValueInformation + 12, data);
	} else if (keyValueInformation != 0) {
		status = STATUS_BUFFER_OVERFLOW;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtQueryValueKey(hKey: 0x{:X} (\"{}\"), ValueName: \"{}\") -> NT Status: 0x{:X} ({} bytes)", hKey, keyPath, valueName, status, data.size()), CATEGORY_REGISTRY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Returns the supplied exception code as the status.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtRaiseException(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntRaiseException")) return;

	uint64_t exceptionRecord = proc.GetFunctionArgument(0);
	bool firstChance = proc.GetFunctionArgument(2) != 0;

	uint32_t exceptionCode = exceptionRecord != 0 ? proc.GetEngine()->ReadMemory<uint32_t>(exceptionRecord) : 0;
	proc.LogProcess(LogLevel::CodeHook, std::format("NtRaiseException(ExceptionCode: 0x{:X}, FirstChance: {}) -> NT Status: 0x{:X}", exceptionCode, firstChance, exceptionCode), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(exceptionCode));
}

/**
 * @brief Returns success and an OK response for a hard error.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtRaiseHardError(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntRaiseHardError")) return;

	uint32_t errorStatus = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t responsePtr = proc.GetFunctionArgument(4);
	// This engine never shows the blue "hard error" dialog — respond as if the user chose OK
	if (responsePtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(responsePtr, 1u /* ResponseOk */);

	proc.LogProcess(LogLevel::CodeHook, std::format("NtRaiseHardError(ErrorStatus: 0x{:X}) -> NT Status: 0x0 (ResponseOk)", errorStatus), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Releases one ownership level of a mutex.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtReleaseMutant(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntReleaseMutant")) return;

	uint32_t hMutant = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	Handle* h = proc.windowsSystem->GetHandle(hMutant);
	uint32_t status;
	if (h && h->type == Handle::Type::Mutex && h->payload) {
		auto* state = reinterpret_cast<MutexState*>(h->payload);
		uint32_t currentTid = proc.GetCurrentThreadId();
		if (state->ownerTid == currentTid && state->recursionCount > 0) {
			state->recursionCount--;
			if (state->recursionCount == 0) state->ownerTid = 0;
			status = 0;
		} else {
			status = STATUS_MUTANT_NOT_OWNED;
		}
	} else {
		status = STATUS_INVALID_HANDLE;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("NtReleaseMutant(MutantHandle: 0x{:X}) -> NT Status: 0x{:X}", hMutant, status), CATEGORY_SYNC);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Handles a registry rename through the hive stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtRenameKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntRenameKey")) return;
	APIHooks::Common::NtRegistryHiveStub(proc, "NtRenameKey");
}

/**
 * @brief Handles a registry replacement through the hive stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtReplaceKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntReplaceKey")) return;
	APIHooks::Common::NtRegistryHiveStub(proc, "NtReplaceKey");
}

/**
 * @brief Checks whether the transaction handle is valid.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtRollbackTransaction(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntRollbackTransaction")) return;

	uint32_t hTransaction = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	Handle* h = proc.windowsSystem->GetHandle(hTransaction);
	uint32_t status = (h && h->type == Handle::Type::Transaction) ? 0u : STATUS_INVALID_HANDLE;

	proc.LogProcess(LogLevel::CodeHook, std::format("NtRollbackTransaction(TransactionHandle: 0x{:X}) -> NT Status: 0x{:X}", hTransaction, status), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Handles a registry save through the hive stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSaveKey(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSaveKey")) return;
	APIHooks::Common::NtRegistryHiveStub(proc, "NtSaveKey");
}

/**
 * @brief Handles an extended registry save through the hive stub.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSaveKeyEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSaveKeyEx")) return;
	APIHooks::Common::NtRegistryHiveStub(proc, "NtSaveKeyEx");
}

/**
 * @brief Applies a context to a thread.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetContextThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetContextThread")) return;

	uint32_t hThread = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpContext = proc.GetFunctionArgument(1);

	bool isCurrentThread = (static_cast<int32_t>(hThread) == -2);
	WindowsThread* target = nullptr;
	if (!isCurrentThread) {
		if (Handle* h = proc.windowsSystem->GetHandle(hThread); h && h->type == Handle::Type::Thread && h->payload) {
			target = reinterpret_cast<WindowsThread*>(h->payload);
			isCurrentThread = (target->tid == proc.GetCurrentThreadId());
		}
	}

	bool success = (isCurrentThread || target != nullptr) && lpContext != 0;
	if (success) {
		WindowsThread* activeThread = proc.GetThread(proc.GetCurrentThreadId());
		if (!isCurrentThread) activeThread->SaveContext();
		if (proc.Is64Mode()) proc.ApplyCONTEXT(proc.GetEngine()->ReadMemory<CONTEXT64>(lpContext));
		else proc.ApplyCONTEXT32(proc.GetEngine()->ReadMemory<CONTEXT32>(lpContext));
		if (!isCurrentThread) { target->SaveContext(); activeThread->RestoreContext(); }
	}

	uint32_t status = success ? 0u : STATUS_INVALID_HANDLE;
	proc.LogProcess(LogLevel::CodeHook, std::format("NtSetContextThread(ThreadHandle: 0x{:X}) -> NT Status: 0x{:X}", hThread, status), CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Logs the process information class and returns success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetInformationProcess(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetInformationProcess")) return;

	uint32_t processInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	proc.LogProcess(LogLevel::CodeHook, std::format("NtSetInformationProcess(ProcessInformationClass: {}) -> NT Status: 0x0", processInformationClass), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Logs the thread information class and emits telemetry.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtSetInformationThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntSetInformationThread")) return;

	uint32_t threadInformationClass = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	// ThreadHideFromDebugger (class 0x11) is the interesting anti-debug signal here; this engine
	// never actually hides the thread from anything, but the call is logged for telemetry
	proc.LogProcess(LogLevel::CodeHook, std::format("NtSetInformationThread(ThreadInformationClass: {}) -> NT Status: 0x0", threadInformationClass), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, std::format("NtSetInformationThread class={}", threadInformationClass), nlohmann::json{
		{"api", "NtSetInformationThread"}, {"informationClass", threadInformationClass}, {"hideFromDebugger", threadInformationClass == 0x11}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Returns success for an alert test.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtTestAlert(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntTestAlert")) return;
	proc.LogProcess(LogLevel::CodeHook, "NtTestAlert() -> NT Status: 0x0", CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Returns STATUS_NO_YIELD_PERFORMED.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::NtYieldExecution(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_ntYieldExecution")) return;
	proc.LogProcess(LogLevel::CodeHook, "NtYieldExecution() -> STATUS_NO_YIELD_PERFORMED", CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_NO_YIELD_PERFORMED);
}

/**
 * @brief Registers a vectored exception handler through Kernel32.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlAddVectoredExceptionHandler(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlAddVectoredExceptionHandler")) return;
	// AddVectoredExceptionHandler is documented as a thin wrapper over this same ntdll export
	APIHooks::Kernel32::AddVectoredExceptionHandler(proc);
}

/**
 * @brief Reports that compression is unsupported.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlCompressBuffer(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlCompressBuffer")) return;

	uint16_t compressionFormat = static_cast<uint16_t>(proc.GetFunctionArgument(0) & 0xFF);
	uint64_t uncompressedBuffer = proc.GetFunctionArgument(1);
	uint32_t uncompressedBufferSize = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t compressedBuffer = proc.GetFunctionArgument(3);
	uint64_t finalCompressedSizePtr = proc.GetFunctionArgument(5);

	// No compression engine is implemented — matches RtlDecompressBuffer's STATUS_NOT_SUPPORTED
	uint32_t status = 0xC00000BBu; // STATUS_NOT_SUPPORTED
	if (finalCompressedSizePtr != 0) proc.GetEngine()->WriteMemory<uint32_t>(finalCompressedSizePtr, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlCompressBuffer(CompressionFormat: {}, UncompressedBuffer: 0x{:X}, UncompressedBufferSize: {}, CompressedBuffer: 0x{:X}) -> NT Status: 0x{:X}", compressionFormat, uncompressedBuffer, uncompressedBufferSize, compressedBuffer, status), CATEGORY_MEMORY);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(status));
}

/**
 * @brief Copies a bounded region of guest memory.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlCopyMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlCopyMemory")) return;

	uint64_t destination = proc.GetFunctionArgument(0);
	uint64_t source = proc.GetFunctionArgument(1);
	uint64_t length = proc.GetFunctionArgument(2);

	if (destination != 0 && source != 0 && length > 0 && length <= APIHooks::Common::kMaxGuestBufferBytes) {
		try {
			proc.GetEngine()->WriteMemory(destination, proc.GetEngine()->ReadMemory(source, length));
		} catch (const std::exception&) {
			proc.LogProcess(LogLevel::CodeHook, std::format("RtlCopyMemory(Destination: 0x{:X}, Source: 0x{:X}, Length: {}) -> unmapped access", destination, source, length), CATEGORY_MEMORY);
			return;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlCopyMemory(Destination: 0x{:X}, Source: 0x{:X}, Length: {})", destination, source, length), CATEGORY_MEMORY);
}

/**
 * @brief Reports that direct user thread creation is unimplemented.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlCreateUserThread(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlCreateUserThread")) return;
	// Thread creation is implemented through CreateRemoteThread and CreateThread.
	proc.LogProcess(LogLevel::CodeHook, "RtlCreateUserThread(...) -> STATUS_NOT_IMPLEMENTED", CATEGORY_THREAD);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_NOT_IMPLEMENTED);
}

/**
 * @brief Reports that the exception was not handled.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDispatchException(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDispatchException")) return;
	// Full SEH dispatch is driven internally by this engine's own fault/exception hooks
	// (see ProcessInfo::activeSeh64/activeSeh32), never re-entered via a direct guest call
	proc.LogProcess(LogLevel::CodeHook, "RtlDispatchException(...) -> Handled: 0", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Constructs an NT path from a DOS path.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlDosPathNameToNtPathName_U(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlDosPathNameToNtPathName_U")) return;

	uint64_t dosFileName = proc.GetFunctionArgument(0);
	uint64_t ntFileNameAddr = proc.GetFunctionArgument(1);

	std::string dosPath = dosFileName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(dosFileName)) : "";
	std::string ntPath = "\\??\\" + dosPath;
	WString wideNtPath = Utils::StringToWString(ntPath);

	bool success = ntFileNameAddr != 0 && dosFileName != 0;
	if (success) {
		size_t strBytes = (wideNtPath.size() + 1) * sizeof(WChar);
		uint64_t bufferAddr = APIHooks::Common::VirtualAllocImpl(proc, 0, Utils::AlignUp(strBytes, 0x1000), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
		if (bufferAddr != 0) {
			std::vector<uint8_t> bytes(strBytes, 0);
			std::memcpy(bytes.data(), wideNtPath.data(), strBytes);
			proc.GetEngine()->WriteMemory(bufferAddr, bytes);

			// UNICODE_STRING: Length(2) MaximumLength(2) Padding(4) Buffer(8)
			proc.GetEngine()->WriteMemory<uint16_t>(ntFileNameAddr + 0, static_cast<uint16_t>(wideNtPath.size() * sizeof(WChar)));
			proc.GetEngine()->WriteMemory<uint16_t>(ntFileNameAddr + 2, static_cast<uint16_t>((wideNtPath.size() + 1) * sizeof(WChar)));
			proc.GetEngine()->WriteMemory<uint64_t>(ntFileNameAddr + 8, bufferAddr);
		} else {
			success = false;
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlDosPathNameToNtPathName_U(DosFileName: \"{}\") -> \"{}\" (Success: {})", dosPath, ntPath, success ? 1 : 0), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 1u : 0u);
}

/**
 * @brief Copies guest memory through a staging buffer.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlMoveMemory(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlMoveMemory")) return;
	// RtlCopyMemory stages guest data in a host buffer, so overlapping regions are safe.
	RtlCopyMemory(proc);
}

/**
 * @brief Removes a vectored exception handler through Kernel32.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlRemoveVectoredExceptionHandler(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlRemoveVectoredExceptionHandler")) return;
	APIHooks::Kernel32::RemoveVectoredExceptionHandler(proc);
}

/**
 * @brief Logs the exit code and returns success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlReportSilentProcessExit(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlReportSilentProcessExit")) return;

	uint32_t exitCode = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	proc.LogProcess(LogLevel::CodeHook, std::format("RtlReportSilentProcessExit(ExitCode: 0x{:X}) -> NT Status: 0x0", exitCode), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Logs the transaction handle and returns success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlSetCurrentTransaction(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlSetCurrentTransaction")) return;

	uint32_t hTransaction = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	proc.LogProcess(LogLevel::CodeHook, std::format("RtlSetCurrentTransaction(TransactionHandle: 0x{:X}) -> Success: 1", hTransaction), CATEGORY_PROCESS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1u);
}

/**
 * @brief Reports the critical flag and returns success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlSetProcessIsCritical(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlSetProcessIsCritical")) return;

	bool newValue = proc.GetFunctionArgument(0) != 0;
	uint64_t oldValuePtr = proc.GetFunctionArgument(1);
	if (oldValuePtr != 0) proc.GetEngine()->WriteMemory<uint8_t>(oldValuePtr, 0);

	proc.LogProcess(LogLevel::CodeHook, std::format("RtlSetProcessIsCritical(NewValue: {}) -> NT Status: 0x0", newValue), CATEGORY_ANTI_ANALYSIS);
	proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "RtlSetProcessIsCritical", nlohmann::json{
		{"api", "RtlSetProcessIsCritical"}, {"critical", newValue}, {"technique", "critical_process_protection"}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Logs a call to the thread-start export.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::RtlUserThreadStart(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_rtlUserThreadStart")) return;
	// Thread creation jumps directly to the supplied start routine; this export only logs calls.
	proc.LogProcess(LogLevel::CodeHook, "RtlUserThreadStart(...)", CATEGORY_THREAD);
}

/**
 * @brief Logs the prefix and unformatted debug format string.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::VDbgPrintExWithPrefixInternal(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_vDbgPrintExWithPrefixInternal")) return;

	uint64_t prefixAddr = proc.GetFunctionArgument(0);
	uint64_t formatAddr = proc.GetFunctionArgument(3);

	std::string prefix = prefixAddr != 0 ? proc.ReadNullTerminatedString(prefixAddr) : "";
	std::string format = formatAddr != 0 ? proc.ReadNullTerminatedString(formatAddr) : "";

	// The raw format string is logged without formatting its variable arguments.
	proc.LogProcess(LogLevel::CodeHook, std::format("vDbgPrintExWithPrefixInternal(Prefix: \"{}\", Format: \"{}\") -> NT Status: 0x0", prefix, format), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), STATUS_SUCCESS);
}

/**
 * @brief Hook for memcmp, comparing the two buffers as unsigned bytes.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::Memcmp(WindowsProcess& proc) {
	const uint64_t lhs = proc.GetFunctionArgument(0);
	const uint64_t rhs = proc.GetFunctionArgument(1);
	const uint64_t length = proc.GetFunctionArgument(2);
	int result = 0;
	if (length && length <= APIHooks::Common::kMaxGuestBufferBytes) {
		auto a = proc.GetEngine()->ReadMemory(lhs, length);
		auto b = proc.GetEngine()->ReadMemory(rhs, length);
		for (size_t i = 0; i < length; ++i) {
			if (a[i] != b[i]) { result = int(a[i]) - int(b[i]); break; }
		}
	}
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint32_t>(result));
}

/**
 * @brief Hook for ResolveDelayLoadedAPI, loading the module and patching the delay import slot.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ntdll::ResolveDelayLoadedAPI(WindowsProcess& proc) {
	const uint64_t image = proc.GetFunctionArgument(0);
	const uint64_t descriptor = proc.GetFunctionArgument(1);
	const uint64_t thunk = proc.GetFunctionArgument(4);
	auto* engine = proc.GetEngine();
	uint64_t address = 0;
	try {
		const uint32_t attrs = engine->ReadMemory<uint32_t>(descriptor);
		const uint32_t nameRva = engine->ReadMemory<uint32_t>(descriptor + 4);
		const uint32_t moduleRva = engine->ReadMemory<uint32_t>(descriptor + 8);
		const uint32_t iatRva = engine->ReadMemory<uint32_t>(descriptor + 12);
		const uint32_t intRva = engine->ReadMemory<uint32_t>(descriptor + 16);
		const uint64_t width = proc.Is64Mode() ? 8 : 4;
		if (attrs == 1 && thunk >= image + iatRva && (thunk - image - iatRva) % width == 0) {
			const uint64_t offset = thunk - image - iatRva;
			const uint64_t entry = proc.Is64Mode() ? engine->ReadMemory<uint64_t>(image + intRva + offset)
				: engine->ReadMemory<uint32_t>(image + intRva + offset);
			const uint64_t ordinalFlag = proc.Is64Mode() ? (1ull << 63) : (1ull << 31);
			std::string function = entry & ordinalFlag ? "Ordinal_" + std::to_string(entry & 0xffff)
				: proc.ReadNullTerminatedString(image + entry + 2);
			std::string dll = proc.ReadNullTerminatedString(image + nameRva);
			proc.LoadDll(dll, proc.Is64Mode());
			address = proc.GetFunctionAddress(dll, function);
			if (address) {
				std::string normalized = dll;
				std::transform(normalized.begin(), normalized.end(), normalized.begin(), [](unsigned char c) { return std::tolower(c); });
				if (normalized.ends_with(".dll")) normalized.resize(normalized.size() - 4);
				if (normalized.rfind("api-ms-win-", 0) == 0 || normalized.rfind("ext-ms-win-", 0) == 0) normalized = proc.ResolveApiSetTarget(normalized);
				auto& info = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;
				const auto module = info.dllAddr.find(normalized);
				if (proc.Is64Mode()) {
					engine->WriteMemory<uint64_t>(thunk, address);
					if (moduleRva && module != info.dllAddr.end()) engine->WriteMemory<uint64_t>(image + moduleRva, module->second);
				} else {
					engine->WriteMemory<uint32_t>(thunk, static_cast<uint32_t>(address));
					if (moduleRva && module != info.dllAddr.end()) engine->WriteMemory<uint32_t>(image + moduleRva, static_cast<uint32_t>(module->second));
				}
			}
			proc.LogProcess(LogLevel::CodeHook, std::format("ResolveDelayLoadedAPI({}!{}) -> 0x{:X}", dll, function, address));
		}
	} catch (const std::exception&) { }
	engine->WriteRegister(proc.GetModeRegister(RegId::AX), address);
}
