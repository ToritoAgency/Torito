#include <torito/Core/Utils.hpp>
#include <torito/Emulation/EngineSnapshot.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Vfs/VirtualFileSystem.hpp>
#include <torito/System/Process/ExceptionDispatcher.hpp>
#include <sol/sol.hpp>
#include <dlfcn.h>
#include <fstream>
#include <algorithm>
#include <iterator>

/**
 * @namespace
 * @brief Contains constants and helpers for Windows system state.
 */
namespace {

    /**
     * @brief How long CaptureSnapshot()/ApplySnapshot() wait for the emulation thread to actually park after a pause request before giving up.
     */
    constexpr std::chrono::milliseconds kPauseAckTimeout{ 5000 };

    constexpr uint32_t kHandleAlignmentStride = 4;     ///< Windows kernel handle step (bottom 2 bits unused)
    constexpr uint64_t kRandomEntityIdMin     = 1000;  ///< Lower bound for generated PID/TID values (above fixed decoy PIDs)
    constexpr uint64_t kRandomEntityIdMax     = 20000; ///< Upper bound for generated PID/TID values
    constexpr size_t   kX64SyscallStubMinBytes = 20;   ///< Minimum ntdll syscall stub length needed to read number + opcode
    constexpr uint16_t kX64SyscallOpcode      = 0x050F;///< Little-endian x86-64 `syscall` (0F 05) encoding

    /**
     * @brief Frees the heap-allocated payload of a handle type that owns its payload outright.
     * @param handle The handle whose payload should be freed; its payload is nulled afterwards.
     */
    void DestroyOwnedHandlePayload(Handle& handle) {
        if (!handle.payload)
            return;

        if (!handle.ownsPayload) {
            handle.payload = nullptr;
            return;
        }

        switch (handle.type) {
            case Handle::Type::Device:
                delete reinterpret_cast<DeviceState*>(handle.payload);
                handle.payload = nullptr;
                break;
            case Handle::Type::Event:
                delete reinterpret_cast<EventState*>(handle.payload);
                handle.payload = nullptr;
                break;
            case Handle::Type::Hook:
                delete reinterpret_cast<HookState*>(handle.payload);
                handle.payload = nullptr;
                break;
            case Handle::Type::Mutex:
                delete reinterpret_cast<MutexState*>(handle.payload);
                handle.payload = nullptr;
                break;
            case Handle::Type::NamedPipe:
                delete reinterpret_cast<NamedPipeState*>(handle.payload);
                handle.payload = nullptr;
                break;
            case Handle::Type::Semaphore:
                delete reinterpret_cast<SemaphoreState*>(handle.payload);
                handle.payload = nullptr;
                break;
            case Handle::Type::Toolhelp32Snapshot:
                delete reinterpret_cast<Toolhelp32SnapshotState*>(handle.payload);
                handle.payload = nullptr;
                break;
            case Handle::Type::Window:
                delete reinterpret_cast<WindowState*>(handle.payload);
                handle.payload = nullptr;
                break;
            default:
                break;
        }
    }
}

/**
 * @brief Constructs the WindowsSystem object.
 * @param systemInfo The SystemInfo struct (moved in so VFS ownership stays unique).
 */
WindowsSystem::WindowsSystem(SystemInfo&& systemInfo) : systemInfo(std::move(systemInfo)) {
    auto dir = this->systemInfo.hooksDirectory;
    if (dir.empty()) {
        Dl_info self{};
        dladdr(reinterpret_cast<void*>(&DestroyOwnedHandlePayload), &self);
        const auto libraryDir = self.dli_fname ? std::filesystem::weakly_canonical(self.dli_fname).parent_path() : std::filesystem::path{};
        if (libraryDir == std::filesystem::weakly_canonical(TORITO_BUILD_DIR)) {
            dir = TORITO_SOURCE_HOOKS_DIR;
        } else {
            dir = (libraryDir / TORITO_HOOKS_FROM_LIBDIR).lexically_normal();
            if (libraryDir.empty() || !std::filesystem::is_directory(dir))
                dir = TORITO_INSTALLED_HOOKS_DIR;
        }
    }
    if (!std::filesystem::is_directory(dir))
        throw std::runtime_error("Lua hooks directory missing: " + dir.string());
    // Base files replace removed C++ hooks, so each one is required; wrap files are optional
    for (const char* required : {"amsi.lua", "cryptbase.lua", "crypt32.lua", "dnsapi.lua", "inseng.lua", "iphlpapi.lua", "kernel32_1.lua", "pstorec.lua", "sechost.lua", "usp10.lua", "wintrust.lua"})
        if (!std::filesystem::is_regular_file(dir / required))
            throw std::runtime_error("Required Lua hook missing: " + (dir / required).string());
    std::vector<std::filesystem::path> paths;
    for (const auto& entry : std::filesystem::directory_iterator(dir))
        if (entry.path().extension() == ".lua" && entry.is_regular_file()) paths.push_back(entry.path());
    std::sort(paths.begin(), paths.end());
    sol::state compiler;
    for (const auto& path : paths) {
        std::ifstream input(path, std::ios::binary);
        if (!input) throw std::runtime_error("Cannot read Lua hook: " + path.string());
        std::string source((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        if (input.bad()) throw std::runtime_error("Cannot read Lua hook: " + path.string());
        const auto name = "@" + path.string();
        if (luaL_loadbufferx(compiler.lua_state(), source.data(), source.size(), name.c_str(), "t") != LUA_OK)
            throw std::runtime_error("Lua hook load failed: " + std::string(lua_tostring(compiler.lua_state(), -1)));
        lua_pop(compiler.lua_state(), 1);
        this->systemInfo.builtinLuaHooks.emplace_back(name, std::move(source));
    }
    currentActiveProcessId = 0;
    disassemblyEnabled = false;

    RegisterDefaultHooks();
    SetupSyscalls();

    // Get a new address for SEH handling
    sehAddress = static_cast<uint32_t>(Utils::GetNextKernelAddress(false));

    // Fixed PIDs below GenerateRandomId()'s [1000, 20000) range, so real spawned
    // processes can never collide with these
    knownSystemProcesses = {
        {700, "lsass.exe"}, {812, "services.exe"}, {924, "csrss.exe"}, {988, "winlogon.exe"},
    };
}

/**
 * @brief Destroys the WindowsSystem object.
 */
WindowsSystem::~WindowsSystem() {
    for (auto& [handleValue, handle] : handleTable)
        DestroyOwnedHandlePayload(*handle);
}

/**
 * @brief Adds an API Breakpoint.
 * @param moduleName The name of the module.
 * @param apiName The name of the API function.
 */
void WindowsSystem::AddApiBreakpoint(const std::string& moduleName, const std::string& apiName) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	std::string mod = moduleName;
	if (mod.size() > 4 && (mod.compare(mod.size() - 4, 4, ".dll") == 0 || mod.compare(mod.size() - 4, 4, ".DLL") == 0)) {
		mod = mod.substr(0, mod.size() - 4);
	}
	if (mod.empty() || mod == "*") {
		apiBreakpoints.insert(apiName);
	} else {
		apiBreakpoints.insert(mod + "!" + apiName);
	}
}

/**
 * @brief Adds a code breakpoint.
 * @param address The memory address to break at.
 */
void WindowsSystem::AddCodeBreakpoint(uint64_t address) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	codeBreakpoints.insert(address);
}

/**
 * @brief Restores every process, the system-wide handle table, mapped files, and simulated sockets from a snapshot taken by CaptureSnapshot().
 * @param snapshot The snapshot to restore from.
 */
void WindowsSystem::ApplySnapshot(const EngineSnapshot& snapshot) {
	if (!IsPaused())
		throw std::runtime_error("WindowsSystem::ApplySnapshot: system must be paused.");

	std::unique_lock<std::recursive_mutex> lock(executionMutex);

	if (!WaitForPauseAcknowledged(lock, kPauseAckTimeout))
		throw std::runtime_error("WindowsSystem::ApplySnapshot: the emulation thread did not acknowledge the pause in time; refusing to restore into live state.");

	for (auto& [pid, procSnapshot] : snapshot.processes) {
		auto it = processes.find(pid);

		if (it == processes.end())
			throw std::runtime_error("WindowsSystem::ApplySnapshot: process " + std::to_string(pid) + " from the snapshot no longer exists.");

		it->second->ApplySnapshot(procSnapshot);
	}

	currentActiveProcessId = snapshot.currentActiveProcessId;

	systemInfo.vfs.ResetMemoryFiles();
	mappedFiles.clear();

	systemInfo.vfs.deletedPaths = snapshot.vfsDeletedPaths;
	systemInfo.vfs.directories = snapshot.vfsDirectories;
	systemInfo.vfs.listedDirectories = snapshot.vfsListedDirectories;
	systemInfo.vfs.pathAttributes = snapshot.vfsPathAttributes;

	for (auto& [path, vfs] : snapshot.mappedFiles) {
		VFSFile file;
		file.realPath = vfs.realPath;
		file.virtualPath = vfs.virtualPath;
		file.currentPosition = vfs.currentPosition;
		file.wasWritten = vfs.wasWritten;

		MemoryFile& memoryFile = systemInfo.vfs.OpenMemoryFile(file.realPath, vfs.contentSnapshot.has_value());
		if (vfs.contentSnapshot)
			memoryFile.content = *vfs.contentSnapshot;

		memoryFile.position = vfs.currentPosition;

		mappedFiles[path] = std::move(file);
	}

	for (const auto& [path, memoryFile] : snapshot.vfsUnmappedFiles)
		systemInfo.vfs.memoryFiles[path] = memoryFile;

	systemInfo.vfs.deletedPaths = snapshot.vfsDeletedPaths;
	systemInfo.vfs.directories = snapshot.vfsDirectories;
	systemInfo.vfs.pathAttributes = snapshot.vfsPathAttributes;

	for (auto& [handleValue, handle] : handleTable)
		DestroyOwnedHandlePayload(*handle);

	handleTable.clear();

	for (auto& [handleValue, hs] : snapshot.handleTable) {
		auto handle = std::make_unique<Handle>();
		handle->type = hs.type;
		handle->access = hs.access;
		handle->inheritable = hs.inheritable;
		handle->name = hs.name;
		handle->payload = nullptr;

		switch (hs.type) {
			case Handle::Type::Mutex:
				handle->payload = new MutexState(hs.mutexState);
				break;
			case Handle::Type::Event:
				handle->payload = new EventState(hs.eventState);
				break;
			case Handle::Type::Semaphore:
				handle->payload = new SemaphoreState(hs.semaphoreState);
				break;
			case Handle::Type::Device:
				handle->payload = new DeviceState(hs.deviceState);
				break;
			case Handle::Type::File: {
				auto fileIt = mappedFiles.find(hs.filePayloadKey);
				if (fileIt != mappedFiles.end())
					handle->payload = &fileIt->second;
				break;
			}
			case Handle::Type::Process: {
				WindowsProcess* target = GetProcess(hs.processPayloadPid);
				if (target)
					handle->payload = target;
				break;
			}
			case Handle::Type::Thread: {
				auto procIt = processes.find(hs.threadPayloadOwnerPid);
				if (procIt != processes.end()) {
					auto threadIt = procIt->second->threads.find(hs.threadPayloadTid);
					if (threadIt != procIt->second->threads.end())
						handle->payload = threadIt->second.get();
				}
				break;
			}
			case Handle::Type::RegistryKey:
			case Handle::Type::ConsoleInput:
			case Handle::Type::WindowStation:
			case Handle::Type::ConsoleScreenBuffer:
			case Handle::Type::Socket:
			case Handle::Type::ServiceControlManager:
			case Handle::Type::ServiceHandle:
			case Handle::Type::MemoryResourceNotification:
			case Handle::Type::ObjectDirectory:
				break;
			case Handle::Type::Toolhelp32Snapshot:
				break;
			case Handle::Type::NamedPipe:
				handle->payload = new NamedPipeState(hs.namedPipeState);
				break;
			case Handle::Type::AccessToken:
			case Handle::Type::CommunicationsDevice:
			case Handle::Type::FileMapping:
			case Handle::Type::Hook:
			case Handle::Type::IOCompletionPort:
			case Handle::Type::Job:
			case Handle::Type::LsaPolicy:
			case Handle::Type::Mailslot:
			case Handle::Type::Pipe:
			case Handle::Type::Transaction:
			case Handle::Type::WaitableTimer:
			case Handle::Type::Window:
				throw std::runtime_error("WindowsSystem::ApplySnapshot: handle type has no snapshot support implemented.");
		}

		handleTable[handleValue] = std::move(handle);
	}

	sockets = snapshot.sockets;
	diskContents = snapshot.diskContents;

	// See the matching capture in CaptureSnapshot for why these must round-trip too
	systemInfo.registry.hive = snapshot.registryHive;
	serviceRunningState = snapshot.serviceRunningState;
	windowsKernel.ApplySnapshot(snapshot.windowsKernel);
}

/**
 * @brief Captures every process, the system-wide handle table, mapped files, and simulated sockets.
 * @return The captured snapshot.
 */
EngineSnapshot WindowsSystem::CaptureSnapshot() {
	if (!IsPaused())
		throw std::runtime_error("WindowsSystem::CaptureSnapshot: system must be paused.");

	std::unique_lock<std::recursive_mutex> lock(executionMutex);

	if (!WaitForPauseAcknowledged(lock, kPauseAckTimeout))
		throw std::runtime_error("WindowsSystem::CaptureSnapshot: the emulation thread did not acknowledge the pause in time; refusing to snapshot live state.");

	EngineSnapshot snapshot;
	snapshot.currentActiveProcessId = currentActiveProcessId;

	for (auto& [pid, proc] : processes)
		snapshot.processes[pid] = proc->CaptureSnapshot();

	for (auto& [handleValue, handle] : handleTable) {
		HandleSnapshot hs;
		hs.type = handle->type;
		hs.access = handle->access;
		hs.inheritable = handle->inheritable;
		hs.name = handle->name;

		switch (handle->type) {
			case Handle::Type::Mutex:
				if (handle->payload) hs.mutexState = *reinterpret_cast<MutexState*>(handle->payload);
				break;
			case Handle::Type::Event:
				if (handle->payload) hs.eventState = *reinterpret_cast<EventState*>(handle->payload);
				break;
			case Handle::Type::Semaphore:
				if (handle->payload) hs.semaphoreState = *reinterpret_cast<SemaphoreState*>(handle->payload);
				break;
			case Handle::Type::Device:
				if (handle->payload) hs.deviceState = *reinterpret_cast<DeviceState*>(handle->payload);
				break;
			case Handle::Type::File: {
				if (handle->payload) {
					VFSFile* vf = reinterpret_cast<VFSFile*>(handle->payload);

					for (auto& [path, file] : mappedFiles) {
						if (&file == vf) {
							hs.filePayloadKey = path;
							break;
						}
					}
				}
				break;
			}
			case Handle::Type::Process:
				if (handle->payload)
					hs.processPayloadPid = reinterpret_cast<WindowsProcess*>(handle->payload)->processPid;
				break;
			case Handle::Type::Thread:
				if (handle->payload) {
					WindowsThread* wt = reinterpret_cast<WindowsThread*>(handle->payload);
					hs.threadPayloadOwnerPid = wt->ownerPid;
					hs.threadPayloadTid = wt->tid;
				}
				break;
			case Handle::Type::RegistryKey:
			case Handle::Type::ConsoleInput:
			case Handle::Type::WindowStation:
			case Handle::Type::ConsoleScreenBuffer:
			case Handle::Type::Socket:
			case Handle::Type::ServiceControlManager:
			case Handle::Type::ServiceHandle:
			case Handle::Type::MemoryResourceNotification:
			case Handle::Type::ObjectDirectory:
				break;
			case Handle::Type::Toolhelp32Snapshot:
				// Not captured — see the matching case in ApplySnapshot for why this is an
				// accepted gap rather than a snapshot-blocking throw
				break;
			case Handle::Type::NamedPipe:
				if (handle->payload) hs.namedPipeState = *reinterpret_cast<NamedPipeState*>(handle->payload);
				break;
			case Handle::Type::AccessToken:
			case Handle::Type::CommunicationsDevice:
			case Handle::Type::FileMapping:
			case Handle::Type::Hook:
			case Handle::Type::IOCompletionPort:
			case Handle::Type::Job:
			case Handle::Type::LsaPolicy:
			case Handle::Type::Mailslot:
			case Handle::Type::Pipe:
			case Handle::Type::Transaction:
			case Handle::Type::WaitableTimer:
			case Handle::Type::Window:
				throw std::runtime_error("WindowsSystem::CaptureSnapshot: handle type has no snapshot support implemented.");
		}

		snapshot.handleTable[handleValue] = std::move(hs);
	}

	constexpr uint64_t kMaxCapturedFileBytes = 16 * 1024 * 1024;
	for (auto& [path, file] : mappedFiles) {
		VfsFileSnapshot vfs;
		vfs.currentPosition = file.currentPosition;
		vfs.realPath = file.realPath;
		vfs.virtualPath = file.virtualPath;
		vfs.wasWritten = file.wasWritten;

		if (file.wasWritten) {
			MemoryFile* memoryFile = systemInfo.vfs.GetMemoryFile(file.realPath);
			if (memoryFile == nullptr)
				throw std::runtime_error("WindowsSystem::CaptureSnapshot: cannot snapshot -- file \"" + file.virtualPath + "\" was written to but has no in-memory record to read it back from.");
			if (static_cast<uint64_t>(memoryFile->content.size()) > kMaxCapturedFileBytes)
				throw std::runtime_error("WindowsSystem::CaptureSnapshot: cannot snapshot -- written file \"" + file.virtualPath + "\" exceeds the " + std::to_string(kMaxCapturedFileBytes / (1024 * 1024)) + "MB snapshot content cap.");

			vfs.contentSnapshot = memoryFile->content;
		}

		snapshot.mappedFiles[path] = std::move(vfs);
	}

	for (auto& [path, memoryFile] : systemInfo.vfs.memoryFiles) {
		if (mappedFiles.find(path) != mappedFiles.end())
			continue;
		if (static_cast<uint64_t>(memoryFile.content.size()) > kMaxCapturedFileBytes)
			throw std::runtime_error("WindowsSystem::CaptureSnapshot: cannot snapshot -- in-memory file \"" + systemInfo.vfs.GetVirtualPath(path) + "\" exceeds the " + std::to_string(kMaxCapturedFileBytes / (1024 * 1024)) + "MB snapshot content cap.");

		snapshot.vfsUnmappedFiles[path] = memoryFile;
	}

	// Directory/attribute/tombstone state, captured alongside the file contents above — see the
	// matching restore in ApplySnapshot
	snapshot.vfsDeletedPaths = systemInfo.vfs.deletedPaths;
	snapshot.vfsDirectories = systemInfo.vfs.directories;
	snapshot.vfsListedDirectories = systemInfo.vfs.listedDirectories;
	snapshot.vfsPathAttributes = systemInfo.vfs.pathAttributes;

	snapshot.sockets = sockets;
	snapshot.diskContents = diskContents;

	snapshot.registryHive = systemInfo.registry.hive;
	snapshot.serviceRunningState = serviceRunningState;
	snapshot.windowsKernel = windowsKernel.CaptureSnapshot();

	return snapshot;
}

/**
 * @brief Closes a handle in the system-wide handle table.
 * @param handleValue The handle value to close.
 */
void WindowsSystem::CloseHandle(uint32_t handleValue) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	auto it = handleTable.find(handleValue);
	if (it != handleTable.end()) {
		Handle* h = it->second.get();

		// There is no host file handle to close — a File handle is backed only by the in-memory
		// record, which is marked closed (contents kept, so a reopen still sees the guest's writes)
		if (h->type == Handle::Type::File) {
			VFSFile* vfsFile = reinterpret_cast<VFSFile*>(h->payload);
			if (vfsFile)
				systemInfo.vfs.CloseMemoryFile(vfsFile->realPath);
		}

		else {
			if (h->ownsPayload && h->payload) {
				for (auto& [otherValue, otherHandle] : handleTable) {
					if (otherValue == handleValue || otherHandle->payload != h->payload || otherHandle->ownsPayload)
						continue;

					otherHandle->ownsPayload = true;
					h->ownsPayload = false;
					break;
				}
			}

			DestroyOwnedHandlePayload(*h);
		}

		handleTable.erase(it);
	}
}

/**
 * @brief Creates a new handle in the system-wide handle table.
 * @param type The type of the handle.
 * @param payload Pointer to the underlying object.
 * @return The created handle value.
 */
uint32_t WindowsSystem::CreateHandle(Handle::Type type, void* payload) {
	// Inserts into handleTable and bumps nextHandleValue, both of which the debugger RPC thread
	// reads concurrently — see CloseHandle for the full rationale
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	uint32_t hValue = nextHandleValue;

	auto handle = std::make_unique<Handle>();
	handle->type = type;
	handle->payload = payload;

	handleTable[hValue] = std::move(handle);

	// Align handles by 4
	nextHandleValue += kHandleAlignmentStride;
	return hValue;
}

/**
 * @brief Disables ASLR for the next loaded binary.
 */
void WindowsSystem::DisableASLR() {
	SetASLR(false);
}

/**
 * @brief Enables ASLR for the next loaded binary.
 */
void WindowsSystem::EnableASLR() {
	SetASLR(true);
}

/**
 * @brief Enables tracing for all processes in the WindowsSystem.
 */
void WindowsSystem::EnableDisassembly() {
	disassemblyEnabled = true;

	// Enable tracing on all existing processes
	for (auto& [pid, proc] : processes) {
		if (proc) {
			proc->EnableDisassembly();
		}
	}
}

/**
 * @brief Configures breaks on API calls and clears the set of previously broken calls.
 * @param enabled Whether API calls trigger breaks.
 * @param uniqueOnly Whether to break only on previously unseen calls.
 */
void WindowsSystem::SetBreakOnAnyApiCall(bool enabled, bool uniqueOnly) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	breakOnAnyApiCall = enabled;
	breakOnAnyApiCallUniqueOnly = uniqueOnly;
	apiCallsAlreadyBrokenOn.clear();
}

/**
 * @brief Configures breaks on TLS callbacks.
 * @param enabled Whether TLS callbacks trigger breaks.
 */
void WindowsSystem::SetBreakOnTlsCallback(bool enabled) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	breakOnTlsCallback = enabled;
}

/**
 * @brief Configures pausing on unpacking for existing and future processes.
 * @param enabled Whether unpacking pauses execution.
 */
void WindowsSystem::SetPauseOnUnpack(bool enabled) {
	pauseOnUnpackEnabled = enabled;

	for (auto& [pid, proc] : processes) {
		if (proc) {
			proc->SetPauseOnUnpack(enabled);
		}
	}
}

/**
 * @brief Configures stopping on unpacking for existing and future processes.
 * @param enabled Whether unpacking stops execution.
 */
void WindowsSystem::SetStopOnUnpack(bool enabled) {
	stopOnUnpackEnabled = enabled;

	for (auto& [pid, proc] : processes) {
		if (proc) {
			proc->SetStopOnUnpack(enabled);
		}
	}
}

/**
 * @brief Collects loaded module ranges from all processes.
 * @return The combined module ranges.
 */
std::vector<WindowsProcess::ModuleRange> WindowsSystem::GetLoadedModuleRanges() const {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	std::vector<WindowsProcess::ModuleRange> ranges;

	for (const auto& [pid, proc] : processes) {
		if (!proc) continue;
		auto procRanges = proc->GetLoadedModuleRanges();
		ranges.insert(ranges.end(), procRanges.begin(), procRanges.end());
	}

	return ranges;
}

/**
 * @brief Collects mapped memory regions from all processes.
 * @return The combined memory regions.
 */
std::vector<UnicornEngine::MappedRegionInfo> WindowsSystem::GetMemoryMap() const {
	// Same cross-thread walk of `processes` as GetLoadedModuleRanges above
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	std::vector<UnicornEngine::MappedRegionInfo> regions;

	for (const auto& [pid, proc] : processes) {
		if (!proc) continue;
		auto procRegions = proc->GetMemoryMap();
		regions.insert(regions.end(), procRegions.begin(), procRegions.end());
	}

	return regions;
}

/**
 * @brief Resolves an export address across all processes.
 * @param address The address to resolve.
 * @return The resolved name pair, or an empty optional if no export matches.
 */
std::optional<std::pair<std::string, std::string>> WindowsSystem::ResolveExportAddress(uint64_t address) const {
	// Same cross-thread walk of `processes` as GetLoadedModuleRanges above; the returned pair is
	// a copy, so nothing outlives the lock
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	for (const auto& [pid, proc] : processes) {
		if (!proc) continue;
		if (auto resolved = proc->ResolveExportAddress(address)) {
			return resolved;
		}
	}
	return std::nullopt;
}

/**
 * @brief Queues a log event for later delivery.
 * @param evt The event to queue.
 */
void WindowsSystem::EnqueueLogEvent(const ToritoEvent& evt) {
	static constexpr size_t kMaxPendingLogQueue = 65536;
	const uint64_t limit = systemInfo.maxEvents;
	if (limit > 0 && deliveredEventCount.load(std::memory_order_relaxed) >= limit) {
		if (eventCallback && !eventLimitNoticeEmitted.exchange(true, std::memory_order_relaxed)) {
			std::cerr << "[WARNING] [Torito] Event delivery limit (maxEvents=" << limit << ") reached; dropping excess events." << std::endl;
		}
		return;
	}

	std::lock_guard<std::mutex> lock(pendingLogMutex);
	if (limit > 0 && pendingLogEvents.size() > limit)
		return;
	if (pendingLogEvents.size() >= kMaxPendingLogQueue)
		return;
	pendingLogEvents.push_back(evt);
}

/**
 * @brief Queues redirected output for later delivery.
 * @param processId The process identifier.
 * @param threadId The thread identifier.
 * @param stream The stream identifier (0 stdout, 1 stderr).
 * @param text The UTF-8 output text.
 */
void WindowsSystem::EnqueueOutputEvent(uint32_t processId, uint32_t threadId, int stream, std::string text) {
	// Create a ToritoEvent so output is delivered via the normal event callback path
	ToritoEvent evt = {};
	evt.processId = processId;
	evt.threadId = threadId;
	evt.type = EVENT_LOG;
	evt.logLevel = (stream == 0) ? LogLevel::Stdout : LogLevel::Stderr;
	evt.address = 0;
	std::string safeText = Utils::RepairUtf8(text);
	strncpy_s(evt.description, sizeof(evt.description), safeText.c_str(), _TRUNCATE);

	EnqueueLogEvent(evt);
}

/**
 * @brief Delivers an event to a callback subject to the event limit.
 * @param callback The callback receiving the event.
 * @param evt The event to deliver.
 */
void WindowsSystem::DeliverEventToCallback(const EventCallback& callback, const ToritoEvent& evt) {
	if (!callback)
		return;

	const uint64_t limit = systemInfo.maxEvents;
	if (limit > 0) {
		uint64_t prev = deliveredEventCount.load(std::memory_order_relaxed);
		while (true) {
			if (prev >= limit) {
				if (!eventLimitNoticeEmitted.exchange(true, std::memory_order_relaxed)) {
					std::cerr << "[WARNING] [Torito] Event delivery limit (maxEvents=" << limit << ") reached; dropping excess events." << std::endl;
				}
				return;
			}
			if (deliveredEventCount.compare_exchange_weak(prev, prev + 1, std::memory_order_relaxed))
				break;
		}
	} else {
		deliveredEventCount.fetch_add(1, std::memory_order_relaxed);
	}

	callback(evt);
}

/**
 * @brief Reserves guest memory within the configured limit.
 * @param bytes The number of bytes to reserve.
 * @return True if the reservation succeeds.
 */
bool WindowsSystem::TryReserveGuestMemoryBytes(uint64_t bytes) noexcept {
	if (bytes == 0)
		return true;

	const uint64_t limit = systemInfo.maxGuestMemoryBytes;
	uint64_t prev = totalMappedGuestMemoryBytes.load(std::memory_order_relaxed);
	while (true) {
		if (bytes > std::numeric_limits<uint64_t>::max() - prev)
			return false;
		const uint64_t next = prev + bytes;
		if (limit > 0 && next > limit) {
			if (!memoryLimitNoticeEmitted.exchange(true, std::memory_order_relaxed)) {
				std::cerr << "[WARNING] [Torito] Guest memory limit (maxGuestMemoryBytes=" << limit << ") reached; refusing mapping of " << bytes << " bytes." << std::endl;
			}
			return false;
		}
		if (totalMappedGuestMemoryBytes.compare_exchange_weak(prev, next, std::memory_order_relaxed))
			return true;
	}
}

/**
 * @brief Releases reserved guest memory bytes.
 * @param bytes The number of bytes to release.
 */
void WindowsSystem::ReleaseGuestMemoryBytes(uint64_t bytes) noexcept {
	if (bytes == 0)
		return;

	uint64_t prev = totalMappedGuestMemoryBytes.load(std::memory_order_relaxed);
	while (true) {
		const uint64_t next = (prev >= bytes) ? (prev - bytes) : 0;
		if (totalMappedGuestMemoryBytes.compare_exchange_weak(prev, next, std::memory_order_relaxed))
			return;
	}
}

/**
 * @brief Flushes queued log events to the client callback outside of engine locks.
 */
void WindowsSystem::FlushPendingLogEvents() {
	EventCallback callback = eventCallback;

	std::vector<ToritoEvent> events;
	{
		std::lock_guard<std::mutex> lock(pendingLogMutex);
		if (pendingLogEvents.empty())
			return;

		events.swap(pendingLogEvents);
	}

	if (!callback)
		return;

	for (const auto& evt : events)
		DeliverEventToCallback(callback, evt);
}

/**
 * @brief Generates a random ID.
 * @return A randomly generated ID.
 */
uint32_t WindowsSystem::GenerateRandomId() {
	// Mask the last two bits to ensure it's a multiple of 4
	return static_cast<uint32_t>(Utils::GenerateRandomNumber(kRandomEntityIdMin, kRandomEntityIdMax)) & ~0b11u;
};

/**
 * @brief Retrieves the ProcessInfo for the currently active process.
 * @return The ProcessInfo struct.
 */
ProcessInfo& WindowsSystem::GetActiveProcessInfo() { return processes.at(currentActiveProcessId)->processInfo; }

/**
 * @brief Retrieves a chunk of memory from the active process.
 * @param addr The starting address of the memory page.
 * @param size The size of the memory to retrieve.
 * @return A hex string representing the contents of the specified memory.
 */
std::string WindowsSystem::GetActiveProcessMemory(uint64_t addr, size_t size) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	WindowsProcess* activeProc = GetProcess(currentActiveProcessId);

	if (!activeProc)
		return "";
	
	constexpr size_t kMaxHostQueryBytes = 64ull * 1024 * 1024;

	if (size > kMaxHostQueryBytes)
		return "";

	std::vector<uint8_t> buffer;

	try {
		buffer.resize(size);
		buffer = activeProc->GetEngine()->ReadMemory(addr, buffer.size());
	}

	catch (...) {
		return ""; // Return an empty string on failure
	}

	return Utils::BytesToHex(buffer);
}

/**
 * @brief Retrieves the value of a register from the active process.
 * @param regId The register ID.
 * @return The value of the register.
 */
uint64_t WindowsSystem::GetActiveProcessRegister(RegId regId) {
	WindowsProcess* activeProc = GetProcess(currentActiveProcessId);

	if (!activeProc)
		return 0;

	return activeProc->GetEngine()->ReadRegister<uint64_t>(activeProc->GetModeRegister(regId));
}

/**
 * @brief Queues bytes for the active process's next stdin read and resumes it if it was paused waiting on stdin.
 * @param data The raw bytes to queue.
 */
void WindowsSystem::FeedStdin(const std::string& data) {
	bool shouldResume = false;
	{
		std::lock_guard<std::recursive_mutex> lock(executionMutex);
		WindowsProcess* activeProc = GetProcess(currentActiveProcessId);
		if (!activeProc) return;

		activeProc->processInfo.stdinBuffer += data;
		shouldResume = activeProc->processInfo.waitingForStdin;
		if (shouldResume) {
			activeProc->processInfo.waitingForStdin = false;
		}
	}

	// ResumeExecution() takes executionMutex itself, so this stays outside the lock above
	if (shouldResume) ResumeExecution();
}

/**
 * @brief True if the active process is currently paused inside a stdin read hook.
 * @return True if the active process is waiting for stdin.
 */
bool WindowsSystem::IsWaitingForStdin() {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	WindowsProcess* activeProc = GetProcess(currentActiveProcessId);
	return activeProc && activeProc->processInfo.waitingForStdin;
}

/**
 * @brief Retrieves a handle from the system-wide handle table.
 * @param handleValue The handle value to retrieve.
 * @return A pointer to the Handle instance.
 */
Handle* WindowsSystem::GetHandle(uint32_t handleValue) {
	auto it = handleTable.find(handleValue);
	if (it != handleTable.end())
		return it->second.get();

	return nullptr;
}

/**
 * @brief Retrieves a list of handles opened by the process.
 * @return A vector of HandleData structures representing the opened handles.
 * @note This function should not be used to retrieve handles to use them to perform operations.
 */
std::vector<HandleData> WindowsSystem::GetHandles() {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	std::vector<HandleData> handles;

	for (const auto& [handleValue, handle] : handleTable) {
		std::string handleType;

		switch (handle->type) {
			case Handle::Type::AccessToken:
				handleType = "AccessToken";
				break;

			case Handle::Type::CommunicationsDevice:
				handleType = "CommunicationsDevice";
				break;

			case Handle::Type::ConsoleInput:
				handleType = "ConsoleInput";
				break;

			case Handle::Type::ConsoleScreenBuffer:
				handleType = "ConsoleScreenBuffer";
				break;

			case Handle::Type::Event:
				handleType = "Event";
				break;

			case Handle::Type::File:
				handleType = "File";
				break;

			case Handle::Type::FileMapping:
				handleType = "FileMapping";
				break;

			case Handle::Type::IOCompletionPort:
				handleType = "IOCompletionPort";
				break;

			case Handle::Type::Job:
				handleType = "Job";
				break;

			case Handle::Type::LsaPolicy:
				handleType = "LsaPolicy";
				break;

			case Handle::Type::Mailslot:
				handleType = "Mailslot";
				break;

			case Handle::Type::MemoryResourceNotification:
				handleType = "MemoryResourceNotification";
				break;

			case Handle::Type::Mutex:
				handleType = "Mutex";
				break;

			case Handle::Type::NamedPipe:

				handleType = "NamedPipe";
				break;

			case Handle::Type::Pipe:
				handleType = "Pipe";
				break;

			case Handle::Type::Process:
				handleType = "Process";
				break;

			case Handle::Type::Semaphore:
				handleType = "Semaphore";
				break;

			case Handle::Type::Thread:

				handleType = "Thread";
				break;

			case Handle::Type::Transaction:
				handleType = "Transaction";
				break;

			case Handle::Type::WaitableTimer:
				handleType = "WaitableTimer";
				break;
			
			default:
				handleType = "Unknown";
		}

		handles.push_back({
			handleValue,
			handle->name,
			handleType
		});
	}
	
	return handles;
}

/**
 * @brief Retrieves a list of files mapped in the virtual file system.
 * @return A vector of FileData structures representing the mapped files.
 * @note This function should not be used to retrieve files to use them to perform operations.
 */
std::vector<FileData> WindowsSystem::GetMappedFiles() {
	// Same race shape as GetHandles: the emulation thread inserts into mappedFiles from the
	// CreateFile hooks (APIHooks.cpp) while this walks it. Copies out by value
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	std::vector<FileData> files;

	for (const auto& [path, file] : mappedFiles)
		files.push_back({ file.virtualPath });

	return files;
}

/**
 * @brief Retrieves a process by its ID.
 * @param pid The process ID.
 * @return A pointer to the WindowsProcess instance.
 */
WindowsProcess* WindowsSystem::GetProcess(uint32_t pid) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	auto it = processes.find(pid);
	if (it != processes.end())
		return it->second.get();

	return nullptr;
}

/**
 * @brief Handles a syscall made by a process.
 * @param syscallNumber The syscall number.
 * @param proc The WindowsProcess instance making the syscall.
 * @param isSyscall Whether the call was made via SYSCALL or INT 0x2E.
 * @return The return value of the syscall.
 */
uint32_t WindowsSystem::HandleSyscall(uint32_t syscallNumber, WindowsProcess& proc, bool isSyscall) {
	// Simulate the overhead of a Ring 3 to Ring 0 context switch
	uint32_t syscallLatency = (Utils::FastRand32(proc.tscRngState) % 1500) + 3000;
	proc.totalCyclesExecuted += syscallLatency;

	uint32_t eax = 0;

	// Safely lookup the syscall name
	std::string syscallHandler = "";
	auto itSys = proc.windowsSystem->syscallFunctionNames.find(syscallNumber);
	if (itSys != proc.windowsSystem->syscallFunctionNames.end())
		syscallHandler = itSys->second;

	const auto& hookInfo = proc.Is64Mode() ? proc.processInfo.hookInfo64 : proc.processInfo.hookInfo32;

	// Safely lookup the ntdll handler address (resolve function physical address)
	uint64_t handler = 0;
	auto itNtdll = hookInfo.hooks.find("ntdll");
	if (itNtdll != hookInfo.hooks.end()) {
		auto itFuncPhys = itNtdll->second.funcPhysAddr.find(syscallHandler);
		if (itFuncPhys != itNtdll->second.funcPhysAddr.end())
			handler = itFuncPhys->second.addr;
		else
			// Try to resolve (forwarders or missing entries)
			handler = proc.GetFunctionAddress("ntdll", syscallHandler);
	}

	// Lookup dispatch entry in the fast lookup table and call its callback if present
	auto itDispatch = hookInfo.fastLookup.find(handler);
	const bool handledByLua = proc.DispatchLuaSyscallHook(handler);
	if (handledByLua || (itDispatch != hookInfo.fastLookup.end() && itDispatch->second.callback)) {
		// Call the registered code hook callback for this syscall
		if (!handledByLua) itDispatch->second.callback(proc);

		eax = proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_EAX);

		if (isSyscall)
			proc.LogProcess(LogLevel::InsnHook, std::format("SYSCALL(number: 0x{:X} (\"{}\")) -> EAX: 0x{:X}", syscallNumber, syscallHandler, eax));

		else 
			proc.LogProcess(LogLevel::InsnHook, std::format("INT 0x2E (number: 0x{:X} (\"{}\")) -> EAX: 0x{:X}", syscallNumber, syscallHandler, eax));

		// Return the value the callback placed in EAX so the caller can write it back consistently
		return eax;
	}

	// No handler / dispatch entry found
	if (isSyscall)
		proc.LogProcess(LogLevel::Warning, std::format("(Unhandled) SYSCALL(number: 0x{:X} (\"{}\")) -> EAX: 0x{:X}", syscallNumber, syscallHandler, eax));

	else
		proc.LogProcess(LogLevel::Warning, std::format("(Unhandled) INT 0x2E (number: 0x{:X} (\"{}\")) -> EAX: 0x{:X}", syscallNumber, syscallHandler, eax));

	return eax;
}

/**
 * @brief Loads an executable file into the WindowsSystem.
 * @param filePath The path to the executable file.
 * @param args The command-line arguments to pass to the executable.
 * @param parentPid The parent process ID.
 * @param customConfig Optional layout configuration for this specific process (uses system default if nullptr).
 * @return The process ID of the loaded executable.
 */
uint32_t WindowsSystem::LoadExecutable(const std::string& filePath, const std::vector<std::string>& args, uint32_t parentPid, const ProcessConfig* customConfig) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);

	uint32_t newPid = GenerateRandomId();
	for (int attempt = 0; attempt < 100 && processes.count(newPid) > 0; ++attempt) {
		newPid = GenerateRandomId();
	}

	PEFile pe(systemInfo.vfs.GetRealPath(filePath));
	PEInfo peInfo = pe.GetPEInfo();

    const ProcessConfig& configToUse = customConfig ? *customConfig : systemInfo.processConfig;

	const uint32_t prevActivePid = currentActiveProcessId;

	// Create the new process
	processes[newPid] = std::make_unique<WindowsProcess>(this, peInfo.is64, newPid, parentPid, disassemblyEnabled, configToUse.luaScript, configToUse.dllExport);
	WindowsProcess* newProc = processes[newPid].get();
	if (spawnReporter)
		newProc->SetSpawnReporter(spawnReporter);

	currentActiveProcessId = newPid;

	try {
		// Load the binary
		newProc->LoadBinary(systemInfo.vfs.GetRealPath(filePath));

		// Setup process environment
		newProc->SetupEnvironment(configToUse);
		newProc->SetupCPU(systemInfo.cpuInfo);

		// Register process-wide hooks
		for (const auto& [name, cb] : systemCodeHooks)
			newProc->RegisterCodeHook(name, cb);

		for (const auto& [insnId, cb] : systemInsnHooks)
			newProc->GetEngine()->AddInsnHook(static_cast<uc_x86_insn>(insnId), [newProc, cb]() {
				cb(*newProc);
			});

		for (const auto& [insnId, pair] : systemOpcodeHooks) {
			const auto& [opcodes, cb] = pair;
			newProc->GetEngine()->AddOpcodeHook(opcodes, [newProc, cb](uint64_t address, uint32_t size) {
				cb(*newProc);
			});
		}

		for (const auto& [intNo, cb] : systemIntrHooks) {
			// Dispatch only the registered interrupt number
			newProc->GetEngine()->AddIntrHook([newProc, cb, intNo](uint32_t interruptNumber) {
				if (interruptNumber == intNo)
					cb(*newProc, interruptNumber);
			});
		}
	} catch (...) {
		processes.erase(newPid);
		currentActiveProcessId = prevActivePid;
		throw;
	}

	size_t dirSep = filePath.find_last_of("\\/");
	if (dirSep != std::string::npos)
		systemInfo.vfs.SetCurrentDir(filePath.substr(0, dirSep + 1));

	// Store the executable path as argv[0] and append the remaining arguments
	newProc->processInfo.cmdlArgs.clear();
	newProc->processInfo.cmdlArgs.push_back(filePath);
	newProc->processInfo.cmdlArgs.insert(newProc->processInfo.cmdlArgs.end(), args.begin(), args.end());

	// Mark the process as running
	newProc->processInfo.status = ProcessInfo::Status::Running;

	newProc->DispatchTelemetry(CATEGORY_PROCESS, std::format("Process created: \"{}\"", filePath), nlohmann::json{
		{"api", "LoadExecutable"}, {"pid", newPid}, {"parentPid", parentPid},
		{"imagePath", filePath}, {"args", args}
	}.dump());

	return newPid;
}

/**
 * @brief Pauses the system execution.
 */
void WindowsSystem::Pause() {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	isPaused = true;

	for (auto& [pid, proc] : processes)
		if (proc && proc->processInfo.status == ProcessInfo::Status::Running)
			proc->GetEngine()->RequestStop();
}

/**
 * @brief Reports whether the emulation thread is active.
 * @return True while the emulation thread is active.
 */
bool WindowsSystem::IsRunning() const noexcept {
	return emulationThreadActive.load();
}

/**
 * @brief Returns whether execution is currently paused.
 * @return True if execution is currently paused.
 */
bool WindowsSystem::IsPaused() const noexcept {
	return isPaused.load() && !stopRequested.load();
}

/**
 * @brief Requests the scheduler loop to halt and marks running processes Stopped.
 */
void WindowsSystem::Stop() {
	// Publish stopRequested with release ordering immediately so the emulation thread's
	// per-instruction UC_HOOK_CODE sees cancellation without waiting on executionMutex.
	stopRequested.store(true, std::memory_order_release);

	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	for (auto& [pid, proc] : processes)
		if (proc && proc->processInfo.status != ProcessInfo::Status::Stopped) {
			proc->GetEngine()->RequestStop();
			proc->processInfo.status = ProcessInfo::Status::Stopped;
		}

	isPaused = false;
	executionCv.notify_all();
}

/**
 * @brief Requests execution to stop and wakes the scheduler if stopping throws.
 */
void WindowsSystem::RequestStop() noexcept {
	stopRequested.store(true, std::memory_order_release);
	try {
		Stop();
	} catch (...) {
		isPaused = false;
		executionCv.notify_all();
	}
}


/**
 * @brief Registers a handle with a specific handle value in the system-wide handle table.
 * @param handleValue The exact handle value to register.
 * @param type The type of the handle.
 * @param payload Pointer to the underlying object.
 */
void WindowsSystem::RegisterHandle(uint32_t handleValue, Handle::Type type, void* payload) {
	auto handle = std::make_unique<Handle>();
	handle->type = type;
	handle->payload = payload;

	handleTable[handleValue] = std::move(handle);
}

/**
 * @brief Registers a system-wide code hook.
 * @param name The name of the function to hook.
 * @param cb The callback function.
 */
void WindowsSystem::RegisterSystemCodeHook(const std::string& name, CodeHookCallback cb) {
    registeredSystemCodeHookNames.insert(name);
	systemCodeHooks[name] = cb;

	size_t sepPos = name.find('!');
	if (sepPos == std::string::npos)
		sepPos = name.find('.');

	if (sepPos != std::string::npos) {
		std::string dllName = name.substr(0, sepPos);
		std::string funcName = name.substr(sepPos + 1);
		std::string debugDll = Utils::GetCrtDebugDllName(dllName);
		if (!debugDll.empty())
			systemCodeHooks[debugDll + "!" + funcName] = cb;
	}
}

/**
 * @brief Registers a system-wide instruction hook.
 * @param insnId The Unicorn instruction ID.
 * @param cb The callback function.
 */
void WindowsSystem::RegisterSystemInsnHook(uint32_t insnId, InsnHookCallback cb) {
	auto it = unsupportedInsnOpcodes.find(insnId);

	if (it != unsupportedInsnOpcodes.end())
		systemOpcodeHooks[insnId] = { it->second, cb };

	else
		systemInsnHooks[insnId] = cb;
}

/**
 * @brief Registers a system-wide interrupt hook.
 * @param number The interrupt number.
 * @param cb The callback function.
 */
void WindowsSystem::RegisterSystemIntrHook(uint32_t number, IntrHookCallback cb) {
	systemIntrHooks[number] = cb;
}

/**
 * @brief Removes an API Breakpoint.
 * @param moduleName The name of the module.
 * @param apiName The name of the API function.
 */
void WindowsSystem::RemoveApiBreakpoint(const std::string& moduleName, const std::string& apiName) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	std::string mod = moduleName;
	if (mod.size() > 4 && (mod.compare(mod.size() - 4, 4, ".dll") == 0 || mod.compare(mod.size() - 4, 4, ".DLL") == 0)) {
		mod = mod.substr(0, mod.size() - 4);
	}
	std::string targetFull = (mod.empty() || mod == "*") ? apiName : (mod + "!" + apiName);
	std::string targetFullLower = targetFull;
	std::transform(targetFullLower.begin(), targetFullLower.end(), targetFullLower.begin(), ::tolower);
	std::string apiLower = apiName;
	std::transform(apiLower.begin(), apiLower.end(), apiLower.begin(), ::tolower);

	for (auto it = apiBreakpoints.begin(); it != apiBreakpoints.end(); ) {
		std::string s = *it;
		std::transform(s.begin(), s.end(), s.begin(), ::tolower);
		if (s == targetFullLower || (mod.empty() && s == apiLower)) {
			it = apiBreakpoints.erase(it);
		} else {
			++it;
		}
	}
}

/**
 * @brief Removes a code breakpoint.
 * @param address The memory address to remove the breakpoint from.
 */
void WindowsSystem::RemoveCodeBreakpoint(uint64_t address) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	codeBreakpoints.erase(address);
}

/**
 * @brief Looks up the name of a known system process.
 * @param pid The process ID to look up.
 * @return The process name, or an empty string if unknown.
 */
std::string WindowsSystem::ResolveKnownSystemProcessName(uint32_t pid) const {
    auto it = knownSystemProcesses.find(pid);
    return it == knownSystemProcesses.end() ? std::string() : it->second;
}

/**
 * @brief Resumes the system execution.
 */
void WindowsSystem::ResumeExecution() {
	{
		std::lock_guard<std::recursive_mutex> lock(executionMutex);
		isPaused = false;
	}

	executionCv.notify_all();
}

/**
 * @brief Runs the main process.
 * @param timeoutSeconds The timeout for execution in seconds (0 for infinite).
 */
void WindowsSystem::Run(uint32_t timeoutSeconds) {
	static constexpr uint32_t kStdinWaitTimeoutSeconds = 300;

	/**
	 * @struct EmulationThreadMarker
	 * @brief RAII marker publishing the calling thread as the emulation thread for as long as the scheduler loop runs.
	 */
	struct EmulationThreadMarker {
		WindowsSystem& system;																	///< The system whose scheduler loop is running

		/**
		 * @brief Marks the calling thread as the active emulation thread.
		 * @param system The system running the scheduler.
		 */
		EmulationThreadMarker(WindowsSystem& system) : system(system) {
			system.emulationThreadId = std::this_thread::get_id();
			system.emulationThreadActive = true;
		}

		/**
		 * @brief Clears the emulation thread and pause markers and wakes waiters.
		 */
		~EmulationThreadMarker() {
			{
				std::lock_guard<std::recursive_mutex> lock(system.executionMutex);
				system.emulationThreadActive = false;
				system.pauseAcked = false;
			}

			system.executionCv.notify_all();
		}
	} emulationThreadMarker(*this);

	bool activeProcessesExist = true;
	auto startTime = std::chrono::steady_clock::now();

	while (activeProcessesExist) {
		if (timeoutSeconds > 0) {
			auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - startTime).count();
				if (elapsed >= timeoutSeconds) {
				std::cout << "[System Scheduler] Execution timed out." << std::endl;
				for (const auto& [pid, proc] : processes) {
					if (proc && proc->processInfo.status == ProcessInfo::Status::Running) {
						proc->GetEngine()->RequestStop();
						proc->processInfo.status = ProcessInfo::Status::Stopped;
					}
				}
				break;
			}
		}

		bool waitingOnStdin = IsWaitingForStdin();
		auto stdinWaitStarted = std::chrono::steady_clock::now();
		bool stdinTimedOut = false;

		{
			std::unique_lock<std::recursive_mutex> lock(executionMutex);

			bool parking = isPaused.load() && !stopRequested.load();

			if (parking) {
				pauseAcked = true;
				executionCv.notify_all();
			}

			if (waitingOnStdin) {
				stdinTimedOut = !executionCv.wait_for(lock, std::chrono::seconds(kStdinWaitTimeoutSeconds), [this]() { return !isPaused || stopRequested; });
			} else if (timeoutSeconds > 0) {
				auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - startTime).count();
				if (elapsed < timeoutSeconds) {
					executionCv.wait_for(lock, std::chrono::seconds(timeoutSeconds - elapsed), [this]() { return !isPaused || stopRequested; });
				}
			} else {
				executionCv.wait(lock, [this]() { return !isPaused || stopRequested; });
			}

			pauseAcked = false;
		}

		if (waitingOnStdin) {
			startTime += (std::chrono::steady_clock::now() - stdinWaitStarted);

			if (!stopRequested && stdinTimedOut) {
				std::cout << "[System Scheduler] Stdin wait timed out after " << kStdinWaitTimeoutSeconds << "s." << std::endl;
				for (const auto& [pid, proc] : processes) {
					if (proc && proc->processInfo.status == ProcessInfo::Status::Running) {
						proc->GetEngine()->Stop();
						proc->processInfo.status = ProcessInfo::Status::Stopped;
					}
				}
				break;
			}
		}

		if (stopRequested) {
			std::cout << "[System Scheduler] Execution stopped." << std::endl;
			break;
		}

		activeProcessesExist = false;

		// Snapshot the PIDs to avoid iterator invalidation
		std::vector<uint32_t> pids;
		for (const auto& [pid, _] : processes) pids.push_back(pid);

		for (uint32_t pid : pids) {
			auto it = processes.find(pid);
			if (it == processes.end())
				continue;
			
			WindowsProcess* proc = it->second.get();
			if (!proc)
				continue;

			// If Process is Running
			if (proc->processInfo.status == ProcessInfo::Status::Running) {
				activeProcessesExist = true;
				currentActiveProcessId = pid;

				uint32_t remaining = 0;
				if (timeoutSeconds > 0) {
					auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - startTime).count();
					if (elapsed >= timeoutSeconds) {
						proc->processInfo.status = ProcessInfo::Status::Stopped;
						continue;
					}
					remaining = timeoutSeconds - static_cast<uint32_t>(elapsed);
				}

				// Run the process thread scheduler
				proc->Schedule(remaining);
				FlushPendingLogEvents();
			}
		}
	}

	if (!processes.empty()) {
		WindowsProcess* attributionProc = processes.begin()->second.get();
		std::set<VFSFile*> captured;
		std::set<size_t> capturedDisks;

		for (auto& [handleValue, handle] : handleTable) {
			if (!handle || !handle->payload)
				continue;

			if (handle->type == Handle::Type::File) {
				VFSFile* vfsFile = reinterpret_cast<VFSFile*>(handle->payload);
				if (!vfsFile->wasWritten || !captured.insert(vfsFile).second)
					continue;

				if (MemoryFile* file = systemInfo.vfs.GetMemoryFile(vfsFile->realPath))
					attributionProc->DispatchFileArtifact(vfsFile->virtualPath, file->content);
			} else if (handle->type == Handle::Type::Device) {
				auto* device = reinterpret_cast<DeviceState*>(handle->payload);
				if (!capturedDisks.insert(device->diskIndex).second)
					continue;

				auto contentIt = diskContents.find(device->diskIndex);
				if (contentIt == diskContents.end() || !contentIt->second.wasWritten || device->diskIndex >= systemInfo.disks.size())
					continue;

				const DiskInfo& disk = systemInfo.disks[device->diskIndex];
				for (const auto& [chunkStart, bytes] : contentIt->second.guestWrittenChunks)
					attributionProc->DispatchFileArtifact(std::format("\\\\.\\PhysicalDrive{}@0x{:X}", disk.deviceIndex, chunkStart), bytes);
			}
		}
	}

	FlushPendingLogEvents();
	std::cout << "[System Scheduler] No active processes remaining. System Halted." << std::endl;
}

/**
 * @brief Writes a chunk of memory into the active process.
 * @param addr The starting address of the memory to write.
 * @param bytes The bytes to write.
 * @return True if successful, false otherwise.
 */
bool WindowsSystem::SetActiveProcessMemory(uint64_t addr, const std::vector<uint8_t>& bytes) {
    WindowsProcess* activeProc = GetProcess(currentActiveProcessId);
    if (!activeProc) return false;
    try {
        activeProc->GetEngine()->WriteMemory(addr, bytes);
        return true;
    } catch (...) { return false; }
}

/**
 * @brief Sets the value of a register on the active process.
 * @param regId The register ID.
 * @param value The value to write to the register.
 * @return True if successful, false otherwise.
 */
bool WindowsSystem::SetActiveProcessRegister(RegId regId, uint64_t value) {
    WindowsProcess* activeProc = GetProcess(currentActiveProcessId);
    if (!activeProc) return false;
    try {
        activeProc->GetEngine()->WriteRegister<uint64_t>(activeProc->GetModeRegister(regId), value);
        // Resuming reloads the thread's saved context, so a paused edit has to be saved into it.
        if (IsPaused()) {
            if (WindowsThread* thread = activeProc->GetThread(activeProc->GetCurrentThreadId())) thread->SaveContext();
        }
        return true;
    } catch (...) { return false; }
}

/**
 * @brief Enables or disables ASLR for the next loaded binary.
 * @param enabled True to randomize addresses, false to use deterministic bases.
 */
void WindowsSystem::SetASLR(bool enabled) {
	systemInfo.processConfig.ApplyASLR(enabled);
}

/**
 * @brief Sets a callback for instruction execution disassembly.
 * @param cb The callback function.
 */
void WindowsSystem::SetDisassemblyCallback(DisassemblyCallback cb) {
	this->disassemblyCallback = std::move(cb);
}

/**
 * @brief Sets the export to call after DllMain(DLL_PROCESS_ATTACH) for the next loaded binary.
 * @param exportName The export name.
 */
void WindowsSystem::SetDllExport(const std::string& exportName) {
	systemInfo.processConfig.dllExport = exportName;
}

/**
 * @brief Sets the system-wide memory dump callback.
 * @param cb The callback function.
 */
void WindowsSystem::SetDumpCallback(DumpCallback cb) {
	this->dumpCallback = std::move(cb);
}

/**
 * @brief Sets the system-wide event callback.
 * @param cb The callback function.
 */
void WindowsSystem::SetEventCallback(EventCallback cb) {
	this->eventCallback = std::move(cb);
}

/**
 * @brief Sets the system-wide file artifact callback.
 * @param cb The callback function.
 */
void WindowsSystem::SetFileCallback(FileCallback cb) {
	this->fileCallback = std::move(cb);
}

/**
 * @brief Sets the Lua hook script for the next loaded binary.
 * @param script The Lua source script.
 */
void WindowsSystem::SetLuaScript(const std::string& script) {
	systemInfo.processConfig.luaScript = script;
}

/**
 * @brief Sets the system-wide guest-memory-scan callback.
 * @param cb The callback function.
 */
void WindowsSystem::SetYaraScanCallback(YaraScanCallback cb) {
	this->yaraScanCallback = std::move(cb);
}

/**
 * @brief Sets the spawn reporter for existing and future processes.
 * @param reporter The reporter to install.
 */
void WindowsSystem::SetSpawnReporter(torito::SpawnReporter reporter) {
	std::lock_guard<std::recursive_mutex> lock(executionMutex);
	this->spawnReporter = std::move(reporter);
	for (auto& [pid, proc] : processes) {
		if (proc) {
			proc->SetSpawnReporter(this->spawnReporter);
		}
	}
}

/**
 * @brief Maps syscall numbers to exported names from ntdll syscall stubs.
 */
void WindowsSystem::SetupSyscalls() {
	try {
		std::string ntdllPath = systemInfo.vfs.GetRealPath("C:\\Windows\\System32\\ntdll.dll");
		if (!std::filesystem::exists(ntdllPath)) {
			return;
		}
		PEFile peFile(ntdllPath);
		const PEInfo& ntdllInfo = peFile.GetPEInfo();
		const uint8_t* rawPe = peFile.GetRawData();
		const size_t rawSize = peFile.GetRawSize();

		for (size_t i = 0; i < ntdllInfo.exports.size(); i++) {
			const auto& exp = ntdllInfo.exports[i];
			if (exp.isForwarder || exp.eatAddressRva == 0)
				continue;

			uint32_t expRva = static_cast<uint32_t>(exp.eatAddressRva);
			uint64_t fileOffset = peFile.MemRVAToFileOffset(expRva);
			if (fileOffset > rawSize || (rawSize - fileOffset) < kX64SyscallStubMinBytes)
				continue;

			std::string funcName = exp.functionName;

			// Read syscall stub bytes safely within bounds
			const uint8_t* ptr = rawPe + fileOffset;

			uint32_t syscallNumber = 0;
			uint16_t syscallOpcode = 0;
			std::memcpy(&syscallNumber, ptr + 4, sizeof(syscallNumber));
			std::memcpy(&syscallOpcode, ptr + 18, sizeof(syscallOpcode));

			if (syscallOpcode == kX64SyscallOpcode)
				syscallFunctionNames[syscallNumber] = funcName;
		}
	} catch (...) {}
}

/**
 * @brief Steps one instruction in the current process.
 * @return The number of cycles executed.
 */
uint64_t WindowsSystem::Step() {
	// Find the current active process and step it
	if (currentActiveProcessId != 0 && processes.count(currentActiveProcessId) > 0) {
		auto& proc = processes[currentActiveProcessId];

		if (proc)
			return proc->Step();
	}

	return 0;
}

/**
 * @brief Advances the active process to its next API call.
 */
void WindowsSystem::StepToNextApiCall() {
	if (currentActiveProcessId != 0 && processes.count(currentActiveProcessId) > 0) {
		auto& proc = processes[currentActiveProcessId];

		if (proc)
			proc->StepToNextApiCall();
	}
}

/**
 * @brief Waits for the emulation thread to acknowledge the pause request.
 * @param lock A lock on executionMutex held by the caller; still held on return.
 * @param timeout How long to wait before giving up.
 * @return True if the system is quiescent, false if the timeout elapsed first.
 */
bool WindowsSystem::WaitForPauseAcknowledged(std::unique_lock<std::recursive_mutex>& lock, std::chrono::milliseconds timeout) {
	if (!emulationThreadActive.load() || emulationThreadId.load() == std::this_thread::get_id())
		return true;

	// Bounded on purpose: an emulation thread wedged inside a guest basic block must not hang the
	// RPC dispatch thread with it. The caller treats a false return as a hard failure
	return executionCv.wait_for(lock, timeout, [this]() {
		return pauseAcked.load() || !emulationThreadActive.load();
	});
}


