#ifndef ENGINESNAPSHOT_HPP
#define ENGINESNAPSHOT_HPP

#include <torito/Core/Common.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/Memory/HeapPool.hpp>
#include <torito/System/Kernel/KernelStructLayout.hpp>
#include <torito/System/Vfs/VirtualFileSystem.hpp>
#include <torito/System/WindowsSystemStruct.hpp>
#include <torito/System/Process/WindowsThread.hpp>

/**
 * @struct HeapPoolSnapshot
 * @brief Metadata for one HeapPool, captured by HeapManager::CaptureSnapshot().
 */
struct HeapPoolSnapshot {
	std::map<uint64_t, HeapPool::Allocation> allocations;	///< Key: address, value: allocation size
	uint64_t baseAddress = 0;								///< Heap pool base address
	uint64_t committedSize = 0;								///< Actual heap pool size
	bool is64 = true;										///< Is the heap pool x64 or x86
	uint64_t reservedSize = 0;								///< Max heap pool size
};

/**
 * @struct HeapManagerSnapshot
 * @brief All heap-pool metadata for one process, captured by HeapManager::CaptureSnapshot().
 */
struct HeapManagerSnapshot {
	std::vector<uint64_t> activeHandles;					///< Active heap pool addresses
	std::map<uint64_t, HeapPoolSnapshot> pools;				///< Key: heap handle, value: pool state
};

/**
 * @struct MemoryAllocatorSnapshot
 * @brief Allocator bookkeeping for one process, captured by MemoryAllocator::CaptureSnapshot().
 */
struct MemoryAllocatorSnapshot {
	std::map<uint64_t, uint64_t> allocatedBlocks;			///< Key: address, value: size, for allocated blocks
	uint64_t baseAddress = 0;								///< The base address of the allocator
	std::map<uint64_t, uint64_t> freeBlocks;				///< Key: address, value: size, for free blocks
	uint64_t maxSize = 0;									///< The maximum size of the allocator
};

/**
 * @struct ObCallbackEntrySnapshot
 * @brief Snapshot of the CallbackEntry.
 */
struct ObCallbackEntrySnapshot {
	uint64_t objectTypePtr = 0;						///< Mirrors WindowsKernel::ObCallbackEntry::objectTypePtr
	uint32_t operations = 0;						///< Mirrors WindowsKernel::ObCallbackEntry::operations
	uint64_t preOperation = 0;						///< Mirrors WindowsKernel::ObCallbackEntry::preOperation
	uint64_t postOperation = 0;						///< Mirrors WindowsKernel::ObCallbackEntry::postOperation
};

/**
 * @struct ObRegistrationSnapshot
 * @brief Snapshot of the Registration.
 */
struct ObRegistrationSnapshot {
	std::vector<ObCallbackEntrySnapshot> entries;	///< Mirrors WindowsKernel::ObRegistration::entries
	uint64_t handle = 0;							///< Mirrors WindowsKernel::ObRegistration::handle
};

/**
 * @struct WindowsKernelSnapshot
 * @brief System-wide kernel-mode state captured by WindowsKernel::CaptureSnapshot().
 */
struct WindowsKernelSnapshot {
	std::map<uint32_t, uint64_t> decoyProcessBases;				///< Mirrors WindowsKernel::decoyProcessBases
	bool decoyProcessListSeeded = false;						///< Mirrors WindowsKernel::decoyProcessListSeeded
	std::string currentlyLoadingDriverName;						///< Mirrors WindowsKernel::currentlyLoadingDriverName
	std::map<std::string, std::string> deviceSymbolicLinks;		///< Mirrors WindowsKernel::deviceSymbolicLinks
	uint64_t kernelHookTrampolinePage = 0;						///< Mirrors WindowsKernel::kernelHookTrampolinePage
	bool kernelHooksSetup = false;								///< Mirrors WindowsKernel::kernelHooksSetup
	std::map<std::string, LoadedDriver> loadedDrivers;			///< Mirrors WindowsKernel::loadedDrivers
	uint64_t nextObHandle = 1;									///< Mirrors WindowsKernel::nextObHandle
	uint64_t nextTrampolineSlot = 0;							///< Mirrors WindowsKernel::nextTrampolineSlot
	std::map<uint64_t, ObRegistrationSnapshot> obRegistrations;	///< Mirrors WindowsKernel::obRegistrations
	MemoryAllocatorSnapshot kernelAllocator32;					///< Mirrors WindowsKernel::kernelAllocator32
	MemoryAllocatorSnapshot kernelAllocator64;					///< Mirrors WindowsKernel::kernelAllocator64
	uint64_t processListHeadAddress = 0;						///< Mirrors WindowsKernel::processListHeadAddress
	std::vector<uint64_t> processNotifyCallbacks;				///< Mirrors WindowsKernel::processNotifyCallbacks
	std::map<std::string, KernelStructLayout> structLayouts;	///< Mirrors WindowsKernel::structLayouts
	bool structLayoutsLoaded = false;							///< Mirrors WindowsKernel::structLayoutsLoaded
};

/**
 * @struct ThreadSnapshot
 * @brief Full per-thread state captured by WindowsThread::CaptureSnapshot().
 */
struct ThreadSnapshot {
	bool alertable = false;								///< True while the thread is inside an alertable wait
	uint32_t apartmentInitCount = 0;					///< Unmatched RoInitialize call count — see WindowsThread::apartmentInitCount
	uint32_t apartmentType = 0;							///< Last RoInitialize apartment type — see WindowsThread::apartmentType
	bool apcExecuting = false;							///< True while an APC routine is currently running on this thread
	std::deque<WindowsThread::ApcEntry> apcQueue;		///< Routines queued via QueueUserAPC/NtQueueApcThread, not yet delivered
	std::vector<uint8_t> cpuContextBlob;				///< Raw copy of the thread's uc_context buffer, sized via uc_context_size()
	uint32_t currentEsp = 0;							///< Current ESP value
	uint8_t currentExecPhase = 0;						///< 0=normal, 1=TLS callback, 2=CRT init entry point
	uint64_t currentRsp = 0;							///< Current RSP value
	uint8_t currentTlsReason = 0;						///< DLL_PROCESS_ATTACH/DLL_THREAD_ATTACH/DLL_THREAD_DETACH/DLL_PROCESS_DETACH reason, valid only while currentExecPhase == 1
	uint32_t errorMode = 0;								///< Per-thread error mode set by SetThreadErrorMode — see WindowsThread::errorMode
	uint32_t exitCode = 0;								///< Exit code for the thread
	uint32_t FlsSlotData32[128] = {};					///< FLS x86 slots for the thread
	uint64_t FlsSlotData64[128] = {};					///< FLS x64 slots for the thread
	std::deque<WindowsThread::QueuedMessage> msgQueue;	///< Messages queued via PostMessage/PostThreadMessage, not yet consumed
	uint64_t preTlsBp = 0;								///< Pre-TLS BP value
	uint64_t preTlsCx = 0;								///< Pre-TLS CX value
	uint64_t preTlsIp = 0;								///< Pre-TLS IP value
	uint64_t preTlsSp = 0;								///< Pre-TLS SP value
	int32_t priority = THREAD_PRIORITY_NORMAL;			///< Scheduling priority set by SetThreadPriority — see WindowsThread::priority
	StackInfo stackInfo32;								///< StackInfo for 32-bit threads
	StackInfo stackInfo64;								///< StackInfo for 64-bit threads
	ThreadStatus status = ThreadStatus::Suspended;		///< Thread status
	uint32_t tebAddress32 = 0;							///< TEB address for 32-bit threads
	uint64_t tebAddress64 = 0;							///< TEB address for 64-bit threads
	uint32_t TlsSlotData32[128] = {};					///< TLS x86 slots for the thread
	uint64_t TlsSlotData64[128] = {};					///< TLS x64 slots for the thread

	/**
	 * @struct ThreadSnapshot::tls
	 * @brief TLS callback progress for this thread.
	 */
	struct {
		bool attached = false;							///< True when THREAD_ATTACH is done
		size_t callbackIndex = 0;						///< Current index in the TLS callback array
		uint8_t currentState = DLL_PROCESS_ATTACH;		///< Which stage of the TLS attach/detach cascade this thread is in - mirrors WindowsThread::tls.currentState
		bool detached = false;							///< True when THREAD_DETACH is done
		bool detaching = false;							///< True when THREAD_DETACH has been requested
		uint64_t entryPoint = 0;						///< Where to go after TLS Attach is done
		bool lastAttachedFinished = true;				///< Has the last THREAD_ATTACH finished executing
		bool lastDetachedFinished = true;				///< Has the last THREAD_DETACH finished executing
	} tls;												///< TLS state structure

	bool waitAll = false;								///< bWaitAll of the WaitForMultipleObjects/Ex call this thread is blocked in — see WindowsThread::waitAll
	bool waitingForMessage = false;						///< True while blocked in GetMessage on an empty msgQueue
	bool waitSatisfied = false;							///< Set when Schedule() woke this thread by actually acquiring its wait target(s) — see WindowsThread::waitSatisfied
	uint32_t waitSatisfiedIndex = 0;					///< Index into waitTargetIds of the handle that satisfied a wait-for-any — see WindowsThread::waitSatisfiedIndex
	uint32_t waitTargetId = 0;							///< ID of the target for which the thread is waiting
	std::vector<uint32_t> waitTargetIds;				///< Targets of a WaitForMultipleObjects/Ex wait, in lpHandles order — see WindowsThread::waitTargetIds
	uint64_t waitDeadlineMs = 0;						///< Virtual-clock deadline at which this wait times out; 0 means no deadline (an INFINITE wait) — see WindowsThread::waitDeadlineMs
	bool waitTimedOut = false;							///< Set when waitDeadlineMs was reached before the wait target became satisfiable — see WindowsThread::waitTimedOut
};

/**
 * @struct ProcessSnapshot
 * @brief Full state for one WindowsProcess, captured by WindowsProcess::CaptureSnapshot().
 */
struct ProcessSnapshot {
	UnicornEngine::EngineState engineState;				///< Registers (current thread's) + full memory contents
	HeapManagerSnapshot heapManager32;					///< 32-bit HeapManager metadata
	HeapManagerSnapshot heapManager64;					///< 64-bit HeapManager metadata
	MemoryAllocatorSnapshot userAllocator;				///< ProcessInfo::userAllocator metadata
	ProcessInfo processInfo;							///< Value copy via ProcessInfo::Clone() — userAllocator left null, never used from here
	std::map<uint32_t, ThreadSnapshot> threads;			///< Key: tid, mirrors WindowsProcess::threads
	uint32_t currentThreadId = 0;						///< ID of the thread that was executing on the CPU at capture time
};

/**
 * @struct HandleSnapshot
 * @brief One entry of WindowsSystem::handleTable, captured by WindowsSystem::CaptureSnapshot().
 */
struct HandleSnapshot {
	Handle::Type type = Handle::Type::File;		///< Type of the handle
	uint32_t access = 0;						///< Access rights
	bool inheritable = false;					///< Is the handle inheritable
	std::string name;							///< Name or description of the handle

	DeviceState deviceState{};					///< Valid only when type == Device and payload was non-null
	MutexState mutexState{};					///< Valid only when type == Mutex and payload was non-null
	NamedPipeState namedPipeState{};			///< Valid only when type == NamedPipe and payload was non-null
	EventState eventState{};					///< Valid only when type == Event and payload was non-null
	SemaphoreState semaphoreState{};			///< Valid only when type == Semaphore and payload was non-null
	std::string filePayloadKey;					///< Valid only when type == File and payload was non-null — key into WindowsSystem::mappedFiles
	uint32_t processPayloadPid = 0;				///< Valid only when type == Process and payload was non-null
	uint32_t threadPayloadOwnerPid = 0;			///< Valid only when type == Thread and payload was non-null
	uint32_t threadPayloadTid = 0;				///< Valid only when type == Thread and payload was non-null
};

/**
 * @struct VfsFileSnapshot
 * @brief One entry of WindowsSystem::mappedFiles, captured by WindowsSystem::CaptureSnapshot().
 */
struct VfsFileSnapshot {
	uint64_t currentPosition = 0;							///< Guest-visible read/write offset at capture time
	std::string realPath;									///< Real path on the host file system at capture time (origin for a copied snapshot when contentSnapshot is set; reopened directly otherwise)
	std::string virtualPath;								///< Virtual path in the VFS
	bool wasWritten = false;								///< Mirrors VFSFile::wasWritten; round-tripped so a restored branch still emits a file artifact on CloseHandle
	std::optional<std::vector<uint8_t>> contentSnapshot;	///< Full file bytes at capture time, present only when wasWritten == true
};

/**
 * @struct EngineSnapshot
 * @brief Full in-memory-only snapshot of one WindowsSystem, captured by WindowsSystem::CaptureSnapshot().
 */
struct EngineSnapshot {
	uint32_t currentActiveProcessId = 0;					///< Which process was active at capture time
	std::map<uint32_t, ProcessSnapshot> processes;			///< Key: pid, mirrors WindowsSystem::processes
	std::map<uint32_t, HandleSnapshot> handleTable;			///< Key: handle value, mirrors WindowsSystem::handleTable
	std::map<std::string, VfsFileSnapshot> mappedFiles;		///< Key: real path, mirrors WindowsSystem::mappedFiles
	std::set<std::string> vfsDeletedPaths;					///< Mirrors VirtualFileSystem::deletedPaths — the guest's delete tombstones, so a file the guest deleted after the capture comes back on restore
	std::set<std::string> vfsDirectories;					///< Mirrors VirtualFileSystem::directories — the guest-visible directory model, so a directory the guest created after the capture is gone again on restore
	std::set<std::string> vfsListedDirectories;				///< Mirrors VirtualFileSystem::listedDirectories — which directories have already imported their real host children. Uncaptured, this one bit leaked across branches in both directions: a restored branch either re-imported host children it had already deleted, or refused to import children it had never seen
	std::map<std::string, uint32_t> vfsPathAttributes;		///< Mirrors VirtualFileSystem::pathAttributes — per-path Windows file attributes, so a SetFileAttributes made after the capture is reverted on restore
	std::map<std::string, MemoryFile> vfsUnmappedFiles;		///< Key: real path. Contents of every VirtualFileSystem::memoryFiles record with no WindowsSystem::mappedFiles counterpart — a file the guest produced through CopyFile/MoveFile rather than by opening a handle. Its attributes were always captured in vfsPathAttributes, so without its bytes a restore left the path existing but empty
	std::map<uint32_t, SocketState> sockets;				///< Key: handle value, mirrors WindowsSystem::sockets — plain simulated state, no live OS socket, copied verbatim
	std::map<size_t, DiskDeviceContent> diskContents;		///< Key: disk index, mirrors WindowsSystem::diskContents — guest-written disk bytes, copied verbatim (no live host resource behind it, same as sockets)
	nlohmann::json registryHive;							///< Mirrors VirtualRegistry::hive (systemInfo.registry) verbatim — without this, a RegSetValueEx/RegCreateKeyEx/CreateServiceA write made after capture survives a restore instead of being rolled back, leaving the registry disagreeing with the just-reverted CPU/memory/handle state
	std::map<std::string, uint32_t> serviceRunningState;	///< Mirrors WindowsSystem::serviceRunningState — a service's SERVICE_RUNNING/SERVICE_STOPPED state, same rationale as registryHive (a StartServiceA call after capture must not survive a restore either)
	WindowsKernelSnapshot windowsKernel;					///< Mirrors WindowsSystem::windowsKernel — see WindowsKernelSnapshot's own doc comment for what this covers and why
};

#endif
