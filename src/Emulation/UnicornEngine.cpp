#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <limits>

/**
 * @namespace
 * @brief Holds register mappings and constants used by the engine.
 */
namespace {
	// General-purpose register pairs: { 32-bit ID, 64-bit ID }. Shared by SaveState/RestoreState/SwitchMode
	const std::pair<int, int> gprMap[] = {
		{ UC_X86_REG_EAX,    UC_X86_REG_RAX },
		{ UC_X86_REG_EBX,    UC_X86_REG_RBX },
		{ UC_X86_REG_ECX,    UC_X86_REG_RCX },
		{ UC_X86_REG_EDX,    UC_X86_REG_RDX },
		{ UC_X86_REG_ESI,    UC_X86_REG_RSI },
		{ UC_X86_REG_EDI,    UC_X86_REG_RDI },
		{ UC_X86_REG_EBP,    UC_X86_REG_RBP },
		{ UC_X86_REG_ESP,    UC_X86_REG_RSP },
		{ UC_X86_REG_EIP,    UC_X86_REG_RIP },
		{ UC_X86_REG_EFLAGS, UC_X86_REG_RFLAGS },
	};

	// Extended registers array (R8 - R15, only exist in 64-bit mode)
	const int extRegIds[] = {
		UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
		UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
	};

	// Segment registers array
	const int segRegIds[] = {
		UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_FS, UC_X86_REG_GS, UC_X86_REG_SS,
	};

	// Segment selectors used during 32/64-bit mode switches
	constexpr uint16_t kSelectorCs64 = 0x33;
	constexpr uint16_t kSelectorDs64 = 0x2B;
	constexpr uint16_t kSelectorCs32 = 0x23;
	constexpr uint16_t kSelectorDs32 = 0x10;
	constexpr uint16_t kSelectorFs32 = 0x1B;
	constexpr uint64_t kPageSize = 0x1000;
	constexpr uint64_t kPageOffsetMask = kPageSize - 1;
}

/**
 * @brief Checks whether the last Unicorn operation reported an error.
 * @return True if there is an error, otherwise false.
 */
bool UnicornEngine::IsError() const {
	return err != UC_ERR_OK;
}

/**
 * @brief Re-registers all stored hooks on the current engine after a mode switch.
 */
void UnicornEngine::ReplayHooks() {
	// Re-register code hooks
	for (auto& desc : codeHookDescs) {
		auto trampoline = [](uc_engine* uc, uint64_t address, uint32_t size, void* user_data) {
			auto* callback = static_cast<HookCodeCallback*>(user_data);

			if (callback)
				(*callback)(address, size);
		};

		uc_hook hh;
		uc_err e = uc_hook_add(uc.get(), &hh, UC_HOOK_CODE, reinterpret_cast<void*>(+trampoline), desc.callback, desc.begin, desc.end);

		if (e != UC_ERR_OK)
			throw UnicornEngineException("ReplayHooks: Unable to replay code hook: " + std::string(uc_strerror(e)), e);
	}

	// Re-register instruction hooks
	for (auto& desc : insnHookDescs) {
		void* trampoline = nullptr;

		switch (desc.instruction) {
			case UC_X86_INS_IN:
			case UC_X86_INS_OUT: {
				auto portTrampoline = [](uc_engine* uc, uint32_t port, int size, void* user_data) {
					auto* cb = static_cast<HookInsnCallback*>(user_data);

					if (cb)
						(*cb)();
				};

				trampoline = reinterpret_cast<void*>(reinterpret_cast<void*>(+portTrampoline));
				break;
			}

			case UC_X86_INS_CPUID:
			case UC_X86_INS_RDTSC:
			case UC_X86_INS_RDTSCP: {
				auto skipTrampoline = [](uc_engine* uc, void* user_data) -> int {
					auto* cb = static_cast<HookInsnCallback*>(user_data);

					if (cb)
						(*cb)();

					return 1;
				};

				trampoline = reinterpret_cast<void*>(reinterpret_cast<void*>(+skipTrampoline));
				break;
			}

			default: {
				auto standardTrampoline = [](uc_engine* uc, void* user_data) {
					auto* cb = static_cast<HookInsnCallback*>(user_data);

					if (cb)
						(*cb)();
				};

				trampoline = reinterpret_cast<void*>(reinterpret_cast<void*>(+standardTrampoline));
				break;
			}
		}

		uc_hook hh;
		uc_err e = uc_hook_add(uc.get(), &hh, UC_HOOK_INSN, trampoline, desc.callback, 1, 0, desc.instruction);

		if (e != UC_ERR_OK)
			throw UnicornEngineException("ReplayHooks: Unable to replay instruction hook: " + std::string(uc_strerror(e)), e);
	}

	// Re-register interrupt hooks
	for (auto& desc : intrHookDescs) {
		auto trampoline = [](uc_engine* uc, uint32_t number, void* user_data) {
			auto* func = static_cast<HookIntrCallback*>(user_data);

			if (func && *func)
				(*func)(number);
		};

		uc_hook hh;
		uc_err e = uc_hook_add(uc.get(), &hh, UC_HOOK_INTR, reinterpret_cast<void*>(+trampoline), desc.callback, 1, 0);

		if (e != UC_ERR_OK)
			throw UnicornEngineException("ReplayHooks: Unable to replay interrupt hook: " + std::string(uc_strerror(e)), e);
	}

	// Re-register memory hooks
	for (auto& desc : memHookDescs) {
		auto trampoline = [](uc_engine* uc, uc_mem_type type, uint64_t address, int size, int64_t value, void* user_data) -> bool {
			auto* callback = static_cast<HookMemCallback*>(user_data);

			if (callback)
				return (*callback)(type, address, size, value);

			return false;
		};

		uc_hook hh;
		uc_err e = uc_hook_add(uc.get(), &hh, desc.type, reinterpret_cast<void*>(+trampoline), desc.callback, desc.begin, desc.end);

		if (e != UC_ERR_OK)
			throw UnicornEngineException("ReplayHooks: Unable to replay memory hook: " + std::string(uc_strerror(e)), e);
	}
}

/**
 * @brief Switches the current engine to UC_TLB_VIRTUAL and installs the TLB fill hook that drives ToPhysicalAddress()/ToVirtualAddress() translation.
 */
void UnicornEngine::SetupTlbTranslation() {
	err = uc_ctl_tlb_mode(uc.get(), UC_TLB_VIRTUAL);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to set UC_TLB_VIRTUAL mode: " + std::string(uc_strerror(err)), err);

	auto tlbFillTrampoline = [](uc_engine* uc, uint64_t vaddr, uc_mem_type type, uc_tlb_entry* result, void* user_data) -> bool {
		auto* self = static_cast<UnicornEngine*>(user_data);

		result->paddr = self->ToPhysicalAddress(vaddr);
		result->perms = UC_PROT_ALL;

		return true;
	};

	uc_hook tlbHook;
	err = uc_hook_add(uc.get(), &tlbHook, UC_HOOK_TLB_FILL, reinterpret_cast<void*>(+tlbFillTrampoline), static_cast<void*>(this), 1, 0);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to add the TLB fill hook: " + std::string(uc_strerror(err)), err);
}

/**
 * @brief Translates a guest NT kernel-mode virtual address into its below-2^52 physical shadow.
 * @param virtualAddress The guest virtual address.
 * @return The physical address to use for the equivalent uc_mem_* call.
 */
uint64_t UnicornEngine::ToPhysicalAddress(uint64_t virtualAddress) const {
	if (virtualAddress >= kKernelVaBase)
		return kKernelShadowPaBase + (virtualAddress - kKernelVaBase);

	return virtualAddress;
}

/**
 * @brief Reverses ToPhysicalAddress().
 * @param physicalAddress The physical address as reported by Unicorn.
 * @return The equivalent guest virtual address.
 */
uint64_t UnicornEngine::ToVirtualAddress(uint64_t physicalAddress) const {
	if (physicalAddress >= kKernelShadowPaBase)
		return kKernelVaBase + (physicalAddress - kKernelShadowPaBase);

	return physicalAddress;
}

/**
 * @brief Constructs the unicorn engine.
 * @param mode The current mode for the unicorn engine.
 */
UnicornEngine::UnicornEngine(uc_mode mode) : err(UC_ERR_OK), currentMode(mode), uc(nullptr, [](uc_engine* engine) { if (engine) uc_close(engine); }) {
	uc_engine* uc = nullptr;
	err = uc_open(UC_ARCH_X86, mode, &uc);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to load unicorn: " + std::string(uc_strerror(err)), err);

	this->uc.reset(uc);

	SetupTlbTranslation();
}

/**
 * @brief Releases the engine's guest memory reservation.
 */
UnicornEngine::~UnicornEngine() {
	if (budgetOwner && ownMappedBytes > 0) {
		budgetOwner->ReleaseGuestMemoryBytes(ownMappedBytes);
		ownMappedBytes = 0;
	}
}

/**
 * @brief Transfers the guest memory reservation to a new budget owner.
 * @param owner The new budget owner, or null to detach it.
 */
void UnicornEngine::SetBudgetOwner(WindowsSystem* owner) noexcept {
	if (budgetOwner == owner)
		return;
	if (budgetOwner && ownMappedBytes > 0)
		budgetOwner->ReleaseGuestMemoryBytes(ownMappedBytes);
	budgetOwner = owner;
	if (budgetOwner && ownMappedBytes > 0)
		(void)budgetOwner->TryReserveGuestMemoryBytes(ownMappedBytes);
}

/**
 * @brief Adds a code hook to the unicorn engine.
 * @param begin The starting address for the hook.
 * @param end The ending address for the hook.
 * @param callback The callback function to execute when the hook is triggered.
 */
void UnicornEngine::AddCodeHook(uint64_t begin, uint64_t end, HookCodeCallback callback) {
	// Allocate the callback on the heap and store in hooks to manage lifetime
	auto callbackPtr = std::make_unique<HookCodeCallback>(std::move(callback));

	/**
	 * @brief Trampoline function for code hooks.
	 * @param uc The unicorn engine pointer.
	 * @param address The address where the hook was triggered.
	 * @param size The size of the hooked code.
	 * @param user_data User data passed to the hook.
	 */
	auto CodeHookTrampoline = [](uc_engine* uc, uint64_t address, uint32_t size, void* user_data) {
		auto* callback = static_cast<HookCodeCallback*>(user_data);

		if (callback)
			(*callback)(address, size);
	};

	uc_hook hh;

	uc_err err = uc_hook_add(uc.get(), &hh, UC_HOOK_CODE, reinterpret_cast<void*>(+CodeHookTrampoline), static_cast<void*>(callbackPtr.get()), begin, end);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to add a code hook: " + std::string(uc_strerror(err)), err);

	// Keep the unique_ptr alive
	codehooks.push_back(std::move(callbackPtr));
	codeHookDescs.push_back({ begin, end, codehooks.back().get() });
}

/**
 * @brief Adds an instruction hook to the unicorn engine.
 * @param instruction The instruction to hook.
 * @param callback The callback function to execute when the hook is triggered.
 */
void UnicornEngine::AddInsnHook(uc_x86_insn instruction, HookInsnCallback callback) {
	// Save the unique_ptr for persistence
	auto funcPtr = std::make_unique<HookInsnCallback>(std::move(callback));
	void* rawFuncPtr = static_cast<void*>(funcPtr.get());

	void* targetTrampoline = nullptr;

	// Select the correct trampoline signature
	switch (instruction) {
		case UC_X86_INS_CPUID:
		case UC_X86_INS_RDTSC:
		case UC_X86_INS_RDTSCP: {
			/**
			 * @brief Invokes the callback and replaces CPUID, RDTSC, or RDTSCP.
			 * @param uc The unicorn engine pointer.
			 * @param user_data User data passed to the hook.
			 * @return Always 1 - our hook fully replaces the instruction.
			 */
			auto skipTrampoline = [](uc_engine* uc, void* user_data) -> int {
				auto* cb = static_cast<HookInsnCallback*>(user_data);

				if (cb)
					(*cb)();

				return 1;
			};

			targetTrampoline = reinterpret_cast<void*>(+skipTrampoline);
			break;
		}

		case UC_X86_INS_IN:
		case UC_X86_INS_OUT: {
			/**
			 * @brief Trampoline function for IN and OUT instructions (2 args).
			 * @param uc The unicorn engine pointer.
			 * @param port The I/O port number.
			 * @param size The size of the I/O operation.
			 * @param user_data User data passed to the hook.
			 */
			auto portTrampoline = [](uc_engine* uc, uint32_t port, int size, void* user_data) {
				auto* cb = static_cast<HookInsnCallback*>(user_data);

				if (cb)
					(*cb)();
			};

			targetTrampoline = reinterpret_cast<void*>(+portTrampoline);
			break;
		}

		default: {
			/**
			 * @brief Standard trampoline function for instructions without arguments.
			 * @param uc The unicorn engine pointer.
			 * @param user_data User data passed to the hook.
			 */
			auto standardTrampoline = [](uc_engine* uc, void* user_data) {
				auto* cb = static_cast<HookInsnCallback*>(user_data);

				if (cb)
					(*cb)();
			};

			targetTrampoline = reinterpret_cast<void*>(+standardTrampoline);
			break;
		}
	}

	// Register with the correct trampoline before taking ownership in descriptors
	uc_hook hh;
	uc_err err = uc_hook_add(uc.get(), &hh, UC_HOOK_INSN, targetTrampoline, rawFuncPtr, 1, 0, instruction);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to add an instruction hook: " + std::string(uc_strerror(err)), err);

	insnHooks.push_back(std::move(funcPtr));
	insnHookDescs.push_back({ instruction, insnHooks.back().get() });
}

/**
 * @brief Adds an interrupt hook to the unicorn engine.
 * @param callback The callback function to execute when the hook is triggered.
 */
void UnicornEngine::AddIntrHook(HookIntrCallback callback) {
	// Store the unique_ptr for persistence
	auto funcPtr = std::make_unique<HookIntrCallback>(std::move(callback));
	void* rawFuncPtr = static_cast<void*>(funcPtr.get());

	/**
	 * @brief Trampoline function for interrupt hooks.
	 * @param uc The unicorn engine pointer.
	 * @param number The interrupt number.
	 * @param user_data User data passed to the hook.
	 */
	auto IntrHookTrampoline = [](uc_engine* uc, uint32_t number, void* user_data) {
		auto* func = static_cast<HookIntrCallback*>(user_data);

		if (func && *func)
			(*func)(number);
	};

	uc_hook hh;

	uc_err err = uc_hook_add(uc.get(), &hh, UC_HOOK_INTR, reinterpret_cast<void*>(+IntrHookTrampoline), rawFuncPtr, 1, 0);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to add an interrupt hook: " + std::string(uc_strerror(err)), err);

	intrHooks.push_back(std::move(funcPtr));
	intrHookDescs.push_back({ intrHooks.back().get() });
}

/**
 * @brief Adds a memory hook to the unicorn engine.
 * @param type The type of memory access to hook.
 * @param callback The callback function to execute when the hook is triggered.
 * @param begin The starting address for the hook (defaults to 1).
 * @param end The ending address for the hook (defaults to 0, meaning no limit).
 */
void UnicornEngine::AddMemHook(uc_hook_type type, HookMemCallback callback, uint64_t begin, uint64_t end) {
	uc_hook hh;

	// Allocate the callback on the heap to keep it alive
	auto callbackPtr = std::make_unique<HookMemCallback>(std::move(callback));

	/**
	 * @brief Trampoline function for memory hooks.
	 * @param uc The unicorn engine pointer.
	 * @param type The type of memory access.
	 * @param address The address where the hook was triggered.
	 * @param size The size of the memory access.
	 * @param value The value being written (for write hooks).
	 * @param user_data User data passed to the hook.
	 * @return The callback result, or false if no callback is available.
	 */
	auto MemHookTrampoline = [](uc_engine* uc, uc_mem_type type, uint64_t address, int size, int64_t value, void* user_data) -> bool {
		// Cast user_data back to our C++ std::function
		auto* callback = static_cast<HookMemCallback*>(user_data);

		if (callback)
			return (*callback)(type, address, size, value);

		return false;
	};

	uc_err err = uc_hook_add(uc.get(), &hh, type, reinterpret_cast<void*>(+MemHookTrampoline), static_cast<void*>(callbackPtr.get()), begin, end);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to add a memory hook: " + std::string(uc_strerror(err)), err);

	// Store the unique_ptr so the callback is not deleted
	memHooks.push_back(std::move(callbackPtr));
	memHookDescs.push_back({ type, begin, end, memHooks.back().get() });
}

/**
 * @brief Adds an opcode-based hook to the unicorn engine.
 * @param opcodes The sequence of opcodes to hook.
 * @param callback The callback function to execute when the hook is triggered.
 */
void UnicornEngine::AddOpcodeHook(const std::vector<uint8_t>& opcodes, HookCodeCallback callback) {
	AddCodeHook(1, 0, [this, opcodes, cb = std::move(callback)](uint64_t address, uint32_t size) {
		if (opcodes.empty())
			return;

		// Read as many bytes as the opcode signature length
		auto bytes = ReadMemory(address, opcodes.size());

		if (bytes.size() < opcodes.size())
			return;

		if (std::equal(opcodes.begin(), opcodes.end(), bytes.begin()))
			cb(address, size);
	});
}

/**
 * @brief Allocate memory.
 * @param address The starting address for the memory allocation.
 * @param size The size to allocate.
 * @param permission The memory permission flags (defaults to all).
 */
void UnicornEngine::AllocateMemory(uint64_t address, uint64_t size, int permission) {
	if (size == 0)
		return;

	if (size > std::numeric_limits<uint64_t>::max() - kPageOffsetMask ||
		address > std::numeric_limits<uint64_t>::max() - (size + kPageOffsetMask)) {
		err = UC_ERR_ARG;
		throw UnicornEngineException("Unable to allocate memory: address range overflow", err);
	}

	uint64_t alignedAddress = address & ~kPageOffsetMask;
	uint64_t alignedEnd = (address + size + kPageOffsetMask) & ~kPageOffsetMask;

	for (uint64_t page = alignedAddress; page < alignedEnd; ) {
		if (IsRegionMapped(page)) {
			page += kPageSize;
			continue;
		}

		uint64_t runStart = page;
		do {
			page += kPageSize;
		} while (page < alignedEnd && !IsRegionMapped(page));

		const uint64_t runSize = page - runStart;
		if (budgetOwner && !budgetOwner->TryReserveGuestMemoryBytes(runSize)) {
			err = UC_ERR_NOMEM;
			throw UnicornEngineException("Unable to allocate memory: maxGuestMemoryBytes limit exceeded", err);
		}

		err = uc_mem_map(uc.get(), ToPhysicalAddress(runStart), runSize, permission);
		if (IsError()) {
			if (budgetOwner)
				budgetOwner->ReleaseGuestMemoryBytes(runSize);
			throw UnicornEngineException("Unable to allocate memory: " + std::string(uc_strerror(err)), err);
		}
		ownMappedBytes += runSize;
	}
}

/**
 * @brief Unmaps memory, releasing the host backing Unicorn holds for it.
 * @param address The starting address to unmap.
 * @param size The size to unmap.
 */
void UnicornEngine::FreeMemory(uint64_t address, uint64_t size) {
	if (size == 0)
		return;

	if (size > std::numeric_limits<uint64_t>::max() - kPageOffsetMask ||
		address > std::numeric_limits<uint64_t>::max() - (size + kPageOffsetMask)) {
		err = UC_ERR_ARG;
		throw UnicornEngineException("Unable to free memory: address range overflow", err);
	}

	uint64_t alignedAddress = address & ~kPageOffsetMask;
	uint64_t alignedEnd = (address + size + kPageOffsetMask) & ~kPageOffsetMask;

	for (uint64_t page = alignedAddress; page < alignedEnd; ) {
		if (!IsRegionMapped(page)) {
			page += kPageSize;
			continue;
		}

		uint64_t runStart = page;
		do {
			page += kPageSize;
		} while (page < alignedEnd && IsRegionMapped(page));

		const uint64_t runSize = page - runStart;
		err = uc_mem_unmap(uc.get(), ToPhysicalAddress(runStart), runSize);
		if (IsError())
			throw UnicornEngineException("Unable to free memory: " + std::string(uc_strerror(err)), err);
		ownMappedBytes = (ownMappedBytes >= runSize) ? (ownMappedBytes - runSize) : 0;
		if (budgetOwner)
			budgetOwner->ReleaseGuestMemoryBytes(runSize);
	}
}

/**
 * @brief Returns the current CPU mode.
 * @return The current mode.
 */
uc_mode UnicornEngine::GetCurrentMode() const {
	return currentMode;
}

/**
 * @brief Returns the latest encountered error.
 * @return The last encountered error.
 */
uc_err UnicornEngine::GetLastError() const {
	return err;
}

/**
 * @brief Lists every region Unicorn currently has mapped, with base/size/permissions.
 * @return A vector of MappedRegionInfo, in the order Unicorn reports them (ascending address).
 */
std::vector<UnicornEngine::MappedRegionInfo> UnicornEngine::GetMappedRegions() const {
	uc_mem_region* regions;
	uint32_t count;

	uc_err err = uc_mem_regions(uc.get(), &regions, &count);
	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to fetch memory regions: " + std::string(uc_strerror(err)), err);

	std::vector<MappedRegionInfo> result;
	result.reserve(count);
	for (uint32_t i = 0; i < count; i++) {
		result.push_back({ ToVirtualAddress(regions[i].begin), regions[i].end - regions[i].begin + 1, static_cast<uint32_t>(regions[i].perms) });
	}

	uc_free(regions);
	return result;
}

/**
 * @brief Gets the memory protection of a specific address.
 * @param address The address to check.
 * @return The memory protection flags.
 */
uint32_t UnicornEngine::GetMemoryProtection(uint64_t address) const {
	uc_mem_region* regions;
	uint32_t count;

	// Get all mapped regions from Unicorn
	uc_err err = uc_mem_regions(uc.get(), &regions, &count);
	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to fetch memory regions: " + std::string(uc_strerror(err)), err);

	uint32_t perms = UC_PROT_NONE;
	uint64_t physicalAddress = ToPhysicalAddress(address);

	// Iterate to find the range containing our address
	for (uint32_t i = 0; i < count; i++) {
		if (physicalAddress >= regions[i].begin && physicalAddress <= regions[i].end) {
			perms = regions[i].perms;
			break;
		}
	}

	// Free the memory allocated by Unicorn
	uc_free(regions);
	return perms;
}

/**
 * @brief Checks if a region is mapped in memory.
 * @param address The starting address to check.
 * @return True if the region is mapped, otherwise false.
 */
bool UnicornEngine::IsRegionMapped(uint64_t address) const {
	uc_mem_region* regions;
	uint32_t count;

	// Get all mapped regions from the engine
	if (uc_mem_regions(uc.get(), &regions, &count) != UC_ERR_OK)
		return false;

	bool found = false;
	uint64_t physicalAddress = ToPhysicalAddress(address);
	for (uint32_t i = 0; i < count; i++) {
		if (physicalAddress >= regions[i].begin && physicalAddress <= regions[i].end) {
			found = true;
			break;
		}
	}

	// Unicorn requires us to free the regions array allocated by uc_mem_regions
	uc_free(regions);
	return found;
}

/**
 * @brief Protect memory.
 * @param address The starting address in which the memory will be protected.
 * @param size The size of the data to protect in memory.
 * @param permission The new memory protect permission.
 * @return The old memory protection flags.
 */
uint32_t UnicornEngine::ProtectMemory(uint64_t address, uint64_t size, uint32_t permission) {
	uint64_t alignedAddress = address & ~kPageOffsetMask;
	if (size == 0)
		return GetMemoryProtection(alignedAddress);

	if (size > std::numeric_limits<uint64_t>::max() - kPageOffsetMask ||
		address > std::numeric_limits<uint64_t>::max() - (size + kPageOffsetMask)) {
		err = UC_ERR_ARG;
		throw UnicornEngineException("Unable to protect memory: address range overflow", err);
	}

	uint64_t alignedEnd = (address + size + kPageOffsetMask) & ~kPageOffsetMask;
	size = alignedEnd - alignedAddress;

	// Load the old permissions before changing them
	uint32_t oldPerms = GetMemoryProtection(alignedAddress);

	// Perform the protection change
	err = uc_mem_protect(uc.get(), ToPhysicalAddress(alignedAddress), size, permission);

	if (IsError())
		throw UnicornEngineException("Unable to protect memory: " + std::string(uc_strerror(err)), err);

	return oldPerms;
}

/**
 * @brief Read memory.
 * @param address The starting address in which the memory will be read.
 * @param size The size of the data to read.
 * @return A vector containing the read memory.
 */
std::vector<uint8_t> UnicornEngine::ReadMemory(uint64_t address, uint64_t size) {
	std::vector<uint8_t> memory(size);
	err = uc_mem_read(uc.get(), ToPhysicalAddress(address), reinterpret_cast<void*>(memory.data()), size);

	if (IsError())
		throw UnicornEngineException("Unable to read memory: " + std::string(uc_strerror(err)), err);

	return memory;
}

/**
 * @brief Read a register value.
 * @param registerType The register in which the data will be read.
 * @return A vector with the registers bytes.
 */
const std::vector<uint8_t> UnicornEngine::ReadRegister(int registerType) {
	std::vector<uint8_t> bytes(kRegisterStagingSize);
	err = uc_reg_read(uc.get(), static_cast<uc_x86_reg>(registerType), reinterpret_cast<void*>(bytes.data()));

	if (IsError())
		throw UnicornEngineException("Unable to read data from the register: " + std::string(uc_strerror(err)), err);

	return bytes;
}

/**
 * @brief Restores GPRs, R8-R15, XMM0-15, MXCSR, x87/MMX state (FP0-7, FPCW, FPSW, FPTAG), all 6 segment selectors, the GDTR, and every memory region from a snapshot taken by SaveState().
 * @param state The state previously captured by SaveState().
 * @param restoreSegments Whether to also restore the snapshot's segment selectors (see header doc).
 */
void UnicornEngine::RestoreState(const EngineState& state, bool restoreSegments) {
	bool is64 = currentMode == UC_MODE_64;

	uint64_t incomingBytes = 0;
	for (const auto& sr : state.regions) {
		if (sr.size > std::numeric_limits<uint64_t>::max() - incomingBytes) {
			err = UC_ERR_NOMEM;
			throw UnicornEngineException("RestoreState: region size overflow", err);
		}
		incomingBytes += sr.size;
	}

	if (budgetOwner && incomingBytes > ownMappedBytes) {
		const uint64_t extraNeeded = incomingBytes - ownMappedBytes;
		if (!budgetOwner->TryReserveGuestMemoryBytes(extraNeeded)) {
			err = UC_ERR_NOMEM;
			throw UnicornEngineException("RestoreState: snapshot exceeds maxGuestMemoryBytes limit", err);
		}
		budgetOwner->ReleaseGuestMemoryBytes(extraNeeded);
	}

	uc_mem_region* regions;
	uint32_t regionCount;
	err = uc_mem_regions(uc.get(), &regions, &regionCount);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("RestoreState: Unable to enumerate memory regions: " + std::string(uc_strerror(err)), err);

	for (uint32_t i = 0; i < regionCount; i++) {
		const uint64_t regSize = regions[i].end - regions[i].begin + 1;
		err = uc_mem_unmap(uc.get(), regions[i].begin, regSize);

		if (err != UC_ERR_OK) {
			uc_free(regions);
			throw UnicornEngineException("RestoreState: Unable to unmap memory region: " + std::string(uc_strerror(err)), err);
		}
		ownMappedBytes = (ownMappedBytes >= regSize) ? (ownMappedBytes - regSize) : 0;
		if (budgetOwner)
			budgetOwner->ReleaseGuestMemoryBytes(regSize);
	}

	uc_free(regions);

	for (auto& sr : state.regions) {
		if (budgetOwner && !budgetOwner->TryReserveGuestMemoryBytes(sr.size)) {
			err = UC_ERR_NOMEM;
			throw UnicornEngineException("RestoreState: maxGuestMemoryBytes limit exceeded", err);
		}
		err = uc_mem_map(uc.get(), ToPhysicalAddress(sr.begin), sr.size, sr.perms);

		if (err != UC_ERR_OK) {
			if (budgetOwner)
				budgetOwner->ReleaseGuestMemoryBytes(sr.size);
			throw UnicornEngineException("RestoreState: Unable to map memory region: " + std::string(uc_strerror(err)), err);
		}
		ownMappedBytes += sr.size;

		WriteMemory(sr.begin, sr.data);
	}

	// Restore general-purpose registers
	for (int i = 0; i < 10; i++) {
		int regId = is64 ? gprMap[i].second : gprMap[i].first;

		if (is64)
			WriteRegister(regId, state.gprValues[i]);
		else
			WriteRegister(regId, static_cast<uint32_t>(state.gprValues[i]));
	}

	for (int i = 0; i < 8; i++)
		WriteRegister(extRegIds[i], state.extRegs[i]);
	for (int i = 0; i < 16; i++)
		WriteRegister(UC_X86_REG_XMM0 + i, state.xmmRegs[i]);
	WriteRegister(UC_X86_REG_MXCSR, state.mxcsr);

	for (int i = 0; i < 8; i++)
		WriteRegister(UC_X86_REG_FP0 + i, state.fpRegs[i]);
	WriteRegister(UC_X86_REG_FPCW, state.fpControlWord);
	WriteRegister(UC_X86_REG_FPSW, state.fpStatusWord);
	WriteRegister(UC_X86_REG_FPTAG, state.fpTagWord);

	WriteRegister(UC_X86_REG_GDTR, state.gdtr);

	if (restoreSegments) {
		// Restore segment selectors
		for (int i = 0; i < 6; i++)
			WriteRegister(segRegIds[i], state.segRegs[i]);
	}
}

/**
 * @brief Captures GPRs, R8-R15, XMM0-15, MXCSR, x87/MMX state (FP0-7, FPCW, FPSW, FPTAG), all 6 segment selectors, the GDTR, and every mapped memory region with its full contents.
 * @return The captured state, suitable for a later RestoreState() call.
 */
UnicornEngine::EngineState UnicornEngine::SaveState() {
	bool is64 = currentMode == UC_MODE_64;
	EngineState state;

	// Save general-purpose registers
	for (int i = 0; i < 10; i++) {
		int regId = is64 ? gprMap[i].second : gprMap[i].first;

		if (is64)
			state.gprValues[i] = ReadRegister<uint64_t>(regId);
		else
			state.gprValues[i] = static_cast<uint64_t>(ReadRegister<uint32_t>(regId));
	}

	for (int i = 0; i < 8; i++)
		state.extRegs[i] = ReadRegister<uint64_t>(extRegIds[i]);
	for (int i = 0; i < 16; i++)
		state.xmmRegs[i] = ReadRegister<EngineState::XmmValue>(UC_X86_REG_XMM0 + i);
	state.mxcsr = ReadRegister<uint32_t>(UC_X86_REG_MXCSR);

	// Save x87/MMX state — mode-independent, see EngineState::fpRegs's doc comment
	for (int i = 0; i < 8; i++)
		state.fpRegs[i] = ReadRegister<EngineState::Fp80Value>(UC_X86_REG_FP0 + i);
	state.fpControlWord = ReadRegister<uint16_t>(UC_X86_REG_FPCW);
	state.fpStatusWord = ReadRegister<uint16_t>(UC_X86_REG_FPSW);
	state.fpTagWord = ReadRegister<uint16_t>(UC_X86_REG_FPTAG);

	// Save segment selectors
	for (int i = 0; i < 6; i++)
		state.segRegs[i] = ReadRegister<uint16_t>(segRegIds[i]);

	// Save the GDTR
	state.gdtr = ReadRegister<uc_x86_mmr>(UC_X86_REG_GDTR);

	// Enumerate and save all memory regions with their contents
	uc_mem_region* regions;
	uint32_t regionCount;
	err = uc_mem_regions(uc.get(), &regions, &regionCount);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("SaveState: Unable to enumerate memory regions: " + std::string(uc_strerror(err)), err);

	state.regions.reserve(regionCount);

	for (uint32_t i = 0; i < regionCount; i++) {
		MemoryRegion sr;
		sr.begin = ToVirtualAddress(regions[i].begin);
		sr.size = regions[i].end - regions[i].begin + 1;
		sr.perms = regions[i].perms;
		sr.data = ReadMemory(sr.begin, sr.size);

		state.regions.push_back(std::move(sr));
	}

	uc_free(regions);

	return state;
}

/**
 * @brief Setup the CPU features.
 * @param cpuInfo The CPUInfo struct.
 */
void UnicornEngine::SetupCPUFeaures(const CPUInfo& cpuInfo) {
	// Enable SSE: clear EM (bit 2), set MP (bit 1) and PE (bit 0) in CR0
	uint64_t cr0 = ReadRegister<uint64_t>(UC_X86_REG_CR0);
	cr0 |= (1ULL << 0);   // PE - Protected Mode
	cr0 |= (1ULL << 1);   // MP - Monitor Coprocessor
	cr0 &= ~(1ULL << 2);  // EM - Clear Emulation (required for SSE)

	WriteRegister(UC_X86_REG_CR0, cr0);

	// Enable OSFXSR (bit 9) and OSXMMEXCPT (bit 10) in CR4 for SSE support
	uint64_t cr4 = ReadRegister<uint64_t>(UC_X86_REG_CR4);
	
	cr4 |= (1ULL << 9);   // OSFXSR - OS supports FXSAVE/FXRSTOR
	cr4 |= (1ULL << 10);  // OSXMMEXCPT - OS supports unmasked SIMD exceptions

	if (cpuInfo.leaf1.features & CPUInfo::OSXSAVE)
		cr4 |= (1ULL << 18);  // OSXSAVE - OS supports XSAVE/XRSTOR
	if (cpuInfo.leaf7.hasFSGSBASE)
		cr4 |= (1ULL << 16);  // FSGSBASE

	WriteRegister(UC_X86_REG_CR4, cr4);
}

/**
 * @brief Starts the simulation.
 * @param startingAddress The address where the simulation starts.
 * @param endAddress The address where the simulation ends.
 * @param timeoutSeconds The seconds limit for the simulation.
 * @param timeoutInstructions The instructions limit for the simulation.
 */
void UnicornEngine::Start(uint64_t startingAddress, uint64_t endAddress, uint64_t timeoutSeconds, uint64_t timeoutInstructions) {
	err = uc_emu_start(uc.get(), startingAddress, endAddress, timeoutSeconds, timeoutInstructions);

	if (IsError())
		throw UnicornEngineException("Unable to start the simulation: " + std::string(uc_strerror(err)), err);
}

/**
 * @brief Stops the simulation.
 */
void UnicornEngine::Stop() {
	err = uc_emu_stop(uc.get());

	if (IsError())
		throw UnicornEngineException("Unable to stop the simulation: " + std::string(uc_strerror(err)), err);
}

/**
 * @brief Requests that the engine stop emulation if it exists.
 */
void UnicornEngine::RequestStop() noexcept {
	if (uc) {
		(void)uc_emu_stop(uc.get());
	}
}

/**
 * @brief Switches the CPU mode.
 * @param mode The mode to switch to.
 * @param proc The WindowsProcess instance, used to manage the mode switch context and replay hooks.
 */
void UnicornEngine::SwitchMode(uc_mode mode, WindowsProcess& proc) {
	if (mode == currentMode)
		return;

	bool newIs64 = mode == UC_MODE_64;
	bool oldIs64 = currentMode == UC_MODE_64;

	// Capture everything from the old engine via the general-purpose primitive
	EngineState state = SaveState();

	if (oldIs64) {
		for (int i = 0; i < 8; i++) shadowExtRegs64[i] = state.extRegs[i];
		for (int i = 0; i < 8; i++) shadowXmm8to15[i] = state.xmmRegs[8 + i];
	}

	// Save TEB addresses — mode-switch-specific, not part of general engine state
	auto threadIt = proc.threads.find(proc.currentThreadId);
	if (threadIt == proc.threads.end() || !threadIt->second) {
		err = UC_ERR_ARG;
		throw UnicornEngineException("SwitchMode: current thread not found", err);
	}
	uint64_t teb64 = threadIt->second->tebAddress64;
	uint32_t teb32 = threadIt->second->tebAddress32;

	// Stop the old engine so uc_emu_start can return cleanly
	uc_emu_stop(uc.get());

	// Create new engine with the target mode
	uc_engine* newUc = nullptr;
	err = uc_open(UC_ARCH_X86, mode, &newUc);

	if (err != UC_ERR_OK)
		throw UnicornEngineException("SwitchMode: Unable to create new engine: " + std::string(uc_strerror(err)), err);

	if (budgetOwner && ownMappedBytes > 0) {
		budgetOwner->ReleaseGuestMemoryBytes(ownMappedBytes);
		ownMappedBytes = 0;
	}

	uc.reset(newUc);
	currentMode = mode;

	// This engine was opened directly above (not via the constructor), so UC_TLB_VIRTUAL and the
	// TLB fill hook need setting up again here too
	SetupTlbTranslation();

	SetupCPUFeaures(proc.cpuInfo);

	RestoreState(state, false);

	if (newIs64) {
		for (int i = 0; i < 8; i++) WriteRegister(extRegIds[i], shadowExtRegs64[i]);
		for (int i = 0; i < 8; i++) WriteRegister(UC_X86_REG_XMM0 + 8 + i, shadowXmm8to15[i]);
	}

	if (newIs64) {
		WriteRegister(UC_X86_REG_FS_BASE, teb32);
		WriteRegister(UC_X86_REG_GS_BASE, teb64);

		WriteRegister(UC_X86_REG_CS, kSelectorCs64);
		WriteRegister(UC_X86_REG_DS, kSelectorDs64);
		WriteRegister(UC_X86_REG_ES, kSelectorDs64);
		WriteRegister(UC_X86_REG_SS, kSelectorDs64);
		WriteRegister(UC_X86_REG_FS, 0);
		WriteRegister(UC_X86_REG_GS, 0);
	}

	else {
		WriteRegister(UC_X86_REG_CS, kSelectorCs32);
		WriteRegister(UC_X86_REG_DS, kSelectorDs32);
		WriteRegister(UC_X86_REG_ES, kSelectorDs32);
		WriteRegister(UC_X86_REG_SS, kSelectorDs32);

		WriteRegister(UC_X86_REG_FS, kSelectorFs32);
		WriteRegister(UC_X86_REG_GS, kSelectorDs32);
	}

	// Re-register all hooks on the new engine
	ReplayHooks();
}

/**
 * @brief Write memory.
 * @param address The starting address in which the memory will be written.
 * @param bytes A vector containing the bytes to write.
 */
void UnicornEngine::WriteMemory(uint64_t address, const std::vector<uint8_t>& bytes) {
	err = uc_mem_write(uc.get(), ToPhysicalAddress(address), reinterpret_cast<const void*>(bytes.data()), bytes.size());

	if (IsError())
		throw UnicornEngineException("Unable to write memory: " + std::string(uc_strerror(err)), err);
}


/**
 * @brief Writes a value to a register.
 * @param registerType The register in which the data will be written.
 * @param bytes A vector containing the bytes to write to the register.
 */
void UnicornEngine::WriteRegister(int registerType, const std::vector<uint8_t>& bytes) {
	std::vector<uint8_t> reBytes(bytes);

	err = uc_reg_write(uc.get(), static_cast<uc_x86_reg>(registerType), reinterpret_cast<const void*>(reBytes.data()));

	if (IsError())
		throw UnicornEngineException("Unable to write data to the register: " + std::string(uc_strerror(err)), err);
}
