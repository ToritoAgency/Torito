#ifndef UNICORNENGINE_HPP
#define UNICORNENGINE_HPP

#include <torito/Core/Common.hpp>
#include <torito/Format/PEStructs.hpp>

/**
 * @class WindowsProcess
 * @brief Represents an emulated Windows process.
 */
class WindowsProcess;

/**
 * @class WindowsSystem
 * @brief Represents the emulated Windows system.
 */
class WindowsSystem;

/**
 * @brief Defines the callback for code execution hooks.
 * @param address Address where code execution hook triggered.
 * @param size Size in bytes of the executed instruction or block.
 */
using HookCodeCallback = std::function<void(uint64_t address, uint32_t size)>;

/**
 * @brief Defines the callback for instruction execution hooks.
 */
using HookInsnCallback = std::function<void()>;

/**
 * @brief Defines the callback for interrupt hooks.
 * @param code The interrupt or exception number.
 */
using HookIntrCallback = std::function<void(uint32_t code)>;

/**
 * @brief Defines the callback for memory access hooks.
 * @param type The type of memory access (read, write, fetch).
 * @param address The target virtual address of the memory access.
 * @param size The size of the memory access in bytes.
 * @param value The value being written, or 0 on read.
 * @return True to allow the memory operation, false to abort.
 */
using HookMemCallback = std::function<bool(uc_mem_type type, uint64_t address, int size, int64_t value)>;

/**
 * @class UnicornEngineException
 * @brief Exception thrown for errors encountered during Unicorn emulation.
 */
class UnicornEngineException : public std::runtime_error {
public:
	uc_err code;																///< The Unicorn error code
	std::string str;															///< The Unicorn error string

	/**
	 * @brief Constructs the UnicornEngineException object.
	 * @param message The error message.
	 * @param errorCode The Unicorn error code.
	 */
	UnicornEngineException(const std::string& message, uc_err errorCode) : std::runtime_error(message), code(errorCode), str(uc_strerror(errorCode)) {}
};

/**
 * @class ExceptionUnwinder
 * @brief Unwinds exceptions in emulated code.
 */
class ExceptionUnwinder;

/**
 * @class UnicornEngine
 * @brief Wraps the Unicorn C library.
 */
class UnicornEngine {
	friend class WindowsProcess;
	friend class WindowsThread;
	friend class ExceptionUnwinder;

	/**
	 * @struct CodeHookDesc
	 * @brief Hook descriptors for code hook replay during mode switches.
	 */
	struct CodeHookDesc {
		uint64_t begin;					///< Start address
		uint64_t end;					///< End address
		
		HookCodeCallback* callback;		///< API callback
	};

	/**
	 * @struct InsnHookDesc
	 * @brief Hook descriptors for instruction hook replay during mode switches.
	 */
	struct InsnHookDesc {
		uc_x86_insn instruction;		///< Instruction

		HookInsnCallback* callback;		///< Instruction callback
	};

	/**
	 * @struct IntrHookDesc
	 * @brief Hook descriptors for interrupt hook replay during mode switches.
	 */
	struct IntrHookDesc {
		HookIntrCallback* callback;		///< Interrupt callback
	};

	/**
	 * @struct MemHookDesc
	 * @brief Hook descriptors for memory hook replay during mode switches.
	 */
	struct MemHookDesc {
		uc_hook_type type;				///< Memory hook type

		uint64_t begin;					///< Start address
		uint64_t end;					///< End address

		HookMemCallback* callback;		///< Memory callback
	};

private:
	uc_err err;																	///< Unicorn errors
	uc_mode currentMode;														///< Current CPU mode

	std::vector<CodeHookDesc> codeHookDescs;									///< Code hook descriptors for replay
	std::vector<std::unique_ptr<HookCodeCallback>> codehooks;					///< Store code hooks to manage their lifetime

	std::vector<InsnHookDesc> insnHookDescs;									///< Instruction hook descriptors for replay
	std::vector<std::unique_ptr<HookInsnCallback>> insnHooks;					///< Store instruction hooks to manage their lifetime

	std::vector<IntrHookDesc> intrHookDescs;									///< Interrupt hook descriptors for replay
	std::vector<std::unique_ptr<HookIntrCallback>> intrHooks;					///< Store interrupt hooks to manage their lifetime

	std::vector<MemHookDesc> memHookDescs;										///< Memory hook descriptors for replay
	std::vector<std::unique_ptr<HookMemCallback>> memHooks;						///< Store memory hooks to manage their lifetime

	std::unique_ptr<uc_engine, void(*)(uc_engine*)> uc;							///< Unicorn pointer
	WindowsSystem* budgetOwner = nullptr;										///< Optional system tracking host-backed guest memory limits
	uint64_t ownMappedBytes = 0;												///< Total bytes currently mapped on this UnicornEngine instance

public:
	static const uint64_t INVALID64 = 0xFFFFFFFFFFFFFFFF;						///< Invalid data in 64 bits registers

	static constexpr size_t kRegisterStagingSize = 64;							///< Staging buffer size for register reads/writes — must cover the widest x86 register Unicorn can return (ZMM, 64 bytes)

private:

	/**
	 * @brief Checks whether there is an error.
	 * @return True if there is an error, otherwise false.
	 */
	[[nodiscard]] bool IsError() const;

	/**
	 * @brief Re-registers all stored hooks on the current engine after a mode switch.
	 */
	void ReplayHooks();

	/**
	 * @brief Switches the current engine to UC_TLB_VIRTUAL and installs the TLB fill hook that drives ToPhysicalAddress()/ToVirtualAddress() translation.
	 */
	void SetupTlbTranslation();

	/**
	 * @brief Translates a guest NT kernel-mode virtual address (canonical high half, >= kKernelVaBase) into a physical address inside kKernelShadowPaBase.
	 * @param virtualAddress The guest virtual address.
	 * @return The physical address to use for the equivalent uc_mem_* call.
	 */
	[[nodiscard]] uint64_t ToPhysicalAddress(uint64_t virtualAddress) const;

	/**
	 * @brief Maps a physical address to the guest virtual address callers of this class actually deal in.
	 * @param physicalAddress The physical address as reported by Unicorn.
	 * @return The equivalent guest virtual address.
	 */
	[[nodiscard]] uint64_t ToVirtualAddress(uint64_t physicalAddress) const;

public:
	static constexpr uint64_t kKernelVaBase = 0xFFFF800000000000ULL;			///< Canonical NT kernel-mode VA base
	static constexpr uint64_t kKernelShadowPaBase = 0x0008000000000000ULL;		///< Physical shadow base for the kernel VA range (2^51 - above every canonical user-mode VA, still under QEMU's 2^52 physical limit)

	/**
	 * @struct MemoryRegion
	 * @brief Holds information about a memory region.
	 */
	struct MemoryRegion {
		uint64_t begin;					///< Region start address
		uint64_t size;					///< Region size

		uint32_t perms;					///< Region permissions

		std::vector<uint8_t> data;		///< Memory
	};

	/**
	 * @struct EngineState
	 * @brief Contains the full engine state.
	 */
	struct EngineState {

		/**
		 * @struct XmmValue
		 * @brief One 128-bit XMM register's raw bit pattern, low and high part.
		 */
		struct XmmValue {
			uint64_t low = 0; ///< Low 64 bits
			uint64_t high = 0; ///< High 64 bits
		};

		/**
		 * @struct Fp80Value
		 * @brief One x87 register's raw 80-bit (10-byte) floatx80 bit pattern.
		 */
		struct Fp80Value {
			uint8_t bytes[10] = {}; ///< Raw 80-bit register value
		};

		uint64_t gprValues[10] = {};	///< General-purpose registers, in gprMap order, widened to 64 bits
		uint64_t extRegs[8] = {};		///< R8 - R15, mode-independent
		uint16_t segRegs[6] = {};		///< CS, DS, ES, FS, GS, SS selectors, in segRegIds order
		XmmValue xmmRegs[16] = {};		///< XMM0-15, mode-independent
		uint32_t mxcsr = 0;				///< SSE control/status register
		Fp80Value fpRegs[8] = {};		///< FP0-7 (absolute x87 physical register file, which MM0-7 physically alias — covers MMX too), mode-independent
		uint16_t fpControlWord = 0;		///< FPCW (x87 control word), mode-independent
		uint16_t fpStatusWord = 0;		///< FPSW (x87 status word — embeds the current stack-top pointer in bits 11-13), mode-independent
		uint16_t fpTagWord = 0;			///< FPTAG (x87 tag word — per-register empty/valid), mode-independent

		uc_x86_mmr gdtr = {};			///< GDTR

		std::vector<MemoryRegion> regions;	///< Every mapped region and its full contents
	};

	uint64_t shadowExtRegs64[8] = {};				///< Last real R8-R15 values seen while in 64-bit mode
	EngineState::XmmValue shadowXmm8to15[8] = {};	///< Last real XMM8-15 values seen while in 64-bit mode

	/**
	 * @struct MappedRegionInfo
	 * @brief Base/size/permissions of one mapped memory region.
	 */
	struct MappedRegionInfo {
		uint64_t begin;					///< Region start address
		uint64_t size;					///< Region size in bytes
		uint32_t perms;					///< Region permissions (UC_PROT_* bitmask)
	};

	/**
	 * @brief Constructs the unicorn engine.
	 * @param mode The current mode for the unicorn engine.
	 */
	UnicornEngine(uc_mode mode);

	/**
	 * @brief Destroys the unicorn engine and releases tracked memory budget bytes.
	 */
	~UnicornEngine();

	/**
	 * @brief Associates this engine instance with a WindowsSystem guest-memory budget tracker.
	 * @param owner The system tracking the memory budget.
	 */
	void SetBudgetOwner(WindowsSystem* owner) noexcept;

	/**
	 * @brief Adds a code hook to the unicorn engine.
	 * @param begin The starting address for the hook.
	 * @param end The ending address for the hook.
	 * @param callback The callback function to execute when the hook is triggered.
	 */
	void AddCodeHook(uint64_t begin, uint64_t end, HookCodeCallback callback);

	/**
	 * @brief Adds an instruction hook to the unicorn engine.
	 * @param instruction The instruction to hook.
	 * @param callback The callback function to execute when the hook is triggered.
	 */
	void AddInsnHook(uc_x86_insn instruction, HookInsnCallback callback);

	/**
	 * @brief Adds an interrupt hook to the unicorn engine.
	 * @param callback The callback function to execute when the hook is triggered.
	 */
	void AddIntrHook(HookIntrCallback callback);

	/**
	 * @brief Adds a memory hook to the unicorn engine.
	 * @param type The type of memory access to hook.
	 * @param callback The callback function to execute when the hook is triggered.
	 * @param begin The starting address for the hook (defaults to 1).
	 * @param end The ending address for the hook (defaults to 0, meaning no limit).
	 */
	void AddMemHook(uc_hook_type type, HookMemCallback callback, uint64_t begin = 1, uint64_t end = 0);

	/**
	 * @brief Adds an opcode-based hook to the unicorn engine.
	 * @param opcodes The sequence of opcodes to hook.
	 * @param callback The callback function to execute when the hook is triggered.
	 */
	void AddOpcodeHook(const std::vector<uint8_t>& opcodes, HookCodeCallback callback);

	/**
	 * @brief Allocate memory.
	 * @param address The starting address for the memory allocation.
	 * @param size The size to allocate.
	 * @param permission The memory permission flags (defaults to all).
	 */
	void AllocateMemory(uint64_t address, uint64_t size, int permission = UC_PROT_ALL);

	/**
	 * @brief Unmaps memory, releasing the host backing Unicorn holds for it.
	 * @param address The starting address to unmap.
	 * @param size The size to unmap.
	 */
	void FreeMemory(uint64_t address, uint64_t size);

	/**
	 * @brief Returns the current CPU mode.
	 * @return The current mode.
	 */
	[[nodiscard]] uc_mode GetCurrentMode() const;

	/**
	 * @brief Returns the latest encountered error.
	 * @return The last encountered error.
	 */
	[[nodiscard]] uc_err GetLastError() const;

	/**
	 * @brief Lists every region Unicorn currently has mapped, with base/size/permissions.
	 * @return A vector of MappedRegionInfo, in the order Unicorn reports them (ascending address).
	 */
	[[nodiscard]] std::vector<MappedRegionInfo> GetMappedRegions() const;

	/**
	 * @brief Gets the memory protection of a specific address.
	 * @param address The address to check.
	 * @return The memory protection flags.
	 */
	[[nodiscard]] uint32_t GetMemoryProtection(uint64_t address) const;

	/**
	 * @brief Checks if a region is mapped in memory.
	 * @param address The starting address to check.
	 * @return True if the region is mapped, otherwise false.
	 */
	[[nodiscard]] bool IsRegionMapped(uint64_t address) const;

	/**
	 * @brief Protect memory.
	 * @param address The starting address in which the memory will be protected.
	 * @param size The size of the data to protect in memory.
	 * @param permission The new memory protect permission.
	 * @return The old memory protection flags.
	 */
	uint32_t ProtectMemory(uint64_t address, uint64_t size, uint32_t permission);

	/**
	 * @brief Read memory.
	 * @tparam T The type where the memory is going to be read.
	 * @param address The starting address in which the memory will be read.
	 * @return The type containing the read memory.
	 */
	template <typename T>
	T ReadMemory(uint64_t address);

	/**
	 * @brief Read memory.
	 * @param address The starting address in which the memory will be read.
	 * @param size The size of the data to read.
	 * @return A vector containing the read memory.
	 */
	std::vector<uint8_t> ReadMemory(uint64_t address, uint64_t size);

	/**
	 * @brief Read a register value into a specific type.
	 * @tparam T The type of the value to read.
	 * @param registerType The register in which the data will be written.
	 * @return The value of the register cast to T.
	 */
	template <typename T>
	T ReadRegister(int registerType);

	/**
	 * @brief Read a register value.
	 * @param registerType The register in which the data will be read.
	 * @return A vector with the registers bytes.
	 */
	const std::vector<uint8_t> ReadRegister(int registerType);

	/**
	 * @brief Restores GPRs, R8-R15 (if in 64-bit mode), all 6 segment selectors, the GDTR, and every memory region from a snapshot taken by SaveState().
	 * @param state The state previously captured by SaveState().
	 * @param restoreSegments Whether to also restore the snapshot's segment selectors.
	 */
	void RestoreState(const EngineState& state, bool restoreSegments = true);

	/**
	 * @brief Captures GPRs, R8-R15 (if in 64-bit mode), all 6 segment selectors, the GDTR, and every mapped memory region with its full contents.
	 * @return The captured state, suitable for a later RestoreState() call.
	 */
	EngineState SaveState();

	/**
	 * @brief Setup the CPU features.
	 * @param cpuInfo The CPUInfo struct.
	 */
	void SetupCPUFeaures(const CPUInfo& cpuInfo);

	/**
	 * @brief Starts the simulation.
	 * @param startingAddress The address where the simulation starts.
	 * @param endAddress The address where the simulation ends.
	 * @param timeoutSeconds The seconds limit for the simulation.
	 * @param timeoutInstructions The instructions limit for the simulation.
	 */
	void Start(uint64_t startingAddress, uint64_t endAddress = UnicornEngine::INVALID64, uint64_t timeoutSeconds = 0, uint64_t timeoutInstructions = 0);

	/**
	 * @brief Stops the simulation.
	 */
	void Stop();

	/**
	 * @brief Requests Unicorn to stop without mutating non-atomic error state (safe for cross-thread cancellation under executionMutex).
	 */
	void RequestStop() noexcept;

	/**
	 * @brief Switches the CPU mode.
	 * @param mode The mode to switch to.
	 * @param proc The WindowsProcess instance, used to manage the mode switch context and replay hooks.
	 */
	void SwitchMode(uc_mode mode, WindowsProcess& proc);

	/**
	 * @brief Write memory.
	 * @tparam T The type of the memory to be written.
	 * @param address The starting address in which the memory will be written.
	 * @param data The type where the memory to be written is.
	 */
	template <typename T, typename = std::enable_if_t<!std::is_same_v<T, std::vector<uint8_t>>>>
	void WriteMemory(uint64_t address, const T data);

	/**
	 * @brief Write memory.
	 * @param address The starting address in which the memory will be written.
	 * @param bytes A vector containing the bytes to write.
	 */
	void WriteMemory(uint64_t address, const std::vector<uint8_t>& bytes);

	/**
	 * @brief Write a value of type T to a register.
	 * @tparam T The type of the value.
	 * @param registerType The register in which the data will be written.
	 * @param value The value to write.
	 */
	template <typename T>
	void WriteRegister(int registerType, T value);

	/**
	 * @brief Writes a value to a register.
	 * @param registerType The register in which the data will be written.
	 * @param bytes A vector containing the bytes to write to the register.
	 */
	void WriteRegister(int registerType, const std::vector<uint8_t>& bytes);
};

#include <torito/Emulation/UnicornEngine.ipp>

#endif
