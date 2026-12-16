#include <torito/Hooks/InstructionHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <nlohmann/json.hpp>

/**
 * @brief Hook for UC_X86_INS_CPUID.
 * @param proc The WindowsProcess instance.
 */
void InstructionHooks::Cpuid(WindowsProcess& proc) {
	// Read Input Registers
	uint32_t leaf = proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_EAX);
	uint32_t subLeaf = proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_ECX);

	uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;

	// Clamp invalid leaves to the max base supported
	if (leaf > proc.cpuInfo.maxBasicLeaf && leaf < 0x40000000)
		leaf = proc.cpuInfo.maxBasicLeaf;

	// Clamp invalid extended leaves to the max supported
	if (leaf > proc.cpuInfo.maxExtendedLeaf && leaf >= 0x80000000)
		leaf = proc.cpuInfo.maxExtendedLeaf;

	switch (leaf) {
	case 0x00:
	{
		eax = proc.cpuInfo.maxBasicLeaf;
		proc.cpuInfo.GetLeaf0(ebx, edx, ecx);

		std::string vendor = std::string((char*)&ebx, 4) + std::string((char*)&edx, 4) + std::string((char*)&ecx, 4);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x0) -> Vendor: \"{}\"", vendor));

		break;
	}

	case 0x01:
	{
		proc.cpuInfo.GetLeaf1(eax, ebx, ecx, edx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x1) -> Family: {}, Model: {}, Stepping: {}", proc.cpuInfo.leaf1.family, proc.cpuInfo.leaf1.model, proc.cpuInfo.leaf1.stepping));

		break;
	}

	case 0x04:
	{
		proc.cpuInfo.GetLeaf4(subLeaf, eax, ebx, ecx, edx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x4, subLeaf: 0x{:X}) -> Cores: {}, Threads: {}", subLeaf, proc.cpuInfo.leaf4.cores, proc.cpuInfo.leaf4.threads));

		break;
	}

	case 0x07:
	{
		proc.cpuInfo.GetLeaf7(subLeaf, eax, ebx, ecx, edx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x7, subLeaf: 0x{:X}) -> AVX2: {}, AVX512F: {}, BMI1: {}, BMI2: {}, ERMS: {}, FSGSBASE: {}, RDPID: {}, RDSEED: {}, ADX: {}, SMAP: {}",
			subLeaf, proc.cpuInfo.leaf7.hasAVX2, proc.cpuInfo.leaf7.hasAVX512F, proc.cpuInfo.leaf7.hasBMI1, proc.cpuInfo.leaf7.hasBMI2,
			proc.cpuInfo.leaf7.hasERMS, proc.cpuInfo.leaf7.hasFSGSBASE, proc.cpuInfo.leaf7.hasRDPID, proc.cpuInfo.leaf7.hasRDSEED,
			proc.cpuInfo.leaf7.hasADX, proc.cpuInfo.leaf7.hasSMAP));

		break;
	}

	case 0x15:
	{
		proc.cpuInfo.GetLeaf15(eax, ebx, ecx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x15) -> Crystal Clock: {} Hz", proc.cpuInfo.leaf15.crystalClockHz));

		break;
	}

	case 0x16:
	{
		proc.cpuInfo.GetLeaf16(eax, ebx, ecx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x16) -> Base: {} MHz, Max: {} MHz, Bus: {} MHz", proc.cpuInfo.leaf16.baseMhz, proc.cpuInfo.leaf16.maxMhz, proc.cpuInfo.leaf16.busMhz));

		break;
	}

	case 0x40000000:
	{
		proc.cpuInfo.GetLeaf40000000(eax, ebx, ecx, edx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x40000000) -> Hypervisor: {}", proc.cpuInfo.leaf40000000.vendorId.empty() ? "(none)" : proc.cpuInfo.leaf40000000.vendorId));

		proc.DispatchTelemetry(CATEGORY_ANTI_ANALYSIS, "CPUID hypervisor vendor query (leaf 0x40000000)", nlohmann::json{
			{"api", "CPUID"}, {"technique", "vm_check"}, {"leaf", "0x40000000"}
		}.dump());

		break;
	}

	case 0x80000000:
	{
		eax = proc.cpuInfo.maxExtendedLeaf;
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x80000000) -> Max Extended Leaf: 0x{:X}", proc.cpuInfo.maxExtendedLeaf));

		break;
	}

	case 0x80000001:
	{
		proc.cpuInfo.GetLeaf80000001(eax, ebx, ecx, edx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x80000001) -> Extended Features upper bytes: 0x{:08X}, Extended features lower bytes: 0x{:08X}", edx, ecx));

		break;
	}

	case 0x80000002:
	case 0x80000003:
	case 0x80000004:
	{
		proc.cpuInfo.GetLeaf80000002_4(leaf, eax, ebx, ecx, edx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x{:X}) -> Brand String: {}", leaf, proc.cpuInfo.leaf80000002_4.brandString));

		break;
	}

	case 0x8000001D:
	{
		proc.cpuInfo.GetLeaf8000001D(subLeaf, eax, ebx, ecx, edx);
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x8000001D, subLeaf: 0x{:X}) -> Cache Level {}", subLeaf, (subLeaf <= 1) ? 1 : (subLeaf == 2 ? 2 : 3)));

		break;
	}

	default:
		proc.LogProcess(LogLevel::InsnHook, std::format("CPUID(leaf: 0x{:X}, subLeaf: 0x{:X}) -> Unhandled", leaf, subLeaf));

		break;
	}

	proc.GetEngine()->WriteRegister(UC_X86_REG_EAX, eax);
	proc.GetEngine()->WriteRegister(UC_X86_REG_EBX, ebx);
	proc.GetEngine()->WriteRegister(UC_X86_REG_ECX, ecx);
	proc.GetEngine()->WriteRegister(UC_X86_REG_EDX, edx);

	proc.processInfo.pendingInsnHookStop = true;
}

/**
 * @brief Hook for UC_X86_INS_RDTSC.
 * @param proc The WindowsProcess instance.
 */
void InstructionHooks::Rdtsc(WindowsProcess& proc) {
	// Add some jitter to the TSC read using fast PRNG
	uint32_t jitter = (Utils::FastRand32(proc.tscRngState) % 25) + 15;
	proc.totalCyclesExecuted += jitter;
	uint64_t currentTsc = proc.totalCyclesExecuted;

	uint32_t low = static_cast<uint32_t>((currentTsc & 0xFFFFFFFF));
	uint32_t high = static_cast<uint32_t>((currentTsc >> 32));

	proc.GetEngine()->WriteRegister(UC_X86_REG_EAX, low);
	proc.GetEngine()->WriteRegister(UC_X86_REG_EDX, high);

	proc.LogProcess(LogLevel::InsnHook, std::format("RDTSC -> TSC: {} (0x{:X})", currentTsc, currentTsc));
	
	proc.processInfo.pendingInsnHookStop = true;
}

/**
 * @brief Hook for UC_X86_INS_RDTSCP.
 * @param proc The WindowsProcess instance.
 */
void InstructionHooks::Rdtscp(WindowsProcess& proc) {
	// Add some jitter to the TSC read using fast PRNG
	uint32_t jitter = (Utils::FastRand32(proc.tscRngState) % 25) + 20;
	proc.totalCyclesExecuted += jitter;
	uint64_t currentTsc = proc.totalCyclesExecuted;

	uint32_t low = static_cast<uint32_t>((currentTsc & 0xFFFFFFFF));
	uint32_t high = static_cast<uint32_t>((currentTsc >> 32));

	uint32_t ecx = static_cast<uint32_t>(Utils::GenerateRandomNumber(0, proc.cpuInfo.leaf4.cores - 1));

	proc.GetEngine()->WriteRegister(UC_X86_REG_EAX, low);
	proc.GetEngine()->WriteRegister(UC_X86_REG_EDX, high);
	proc.GetEngine()->WriteRegister(UC_X86_REG_ECX, ecx);

	proc.LogProcess(LogLevel::InsnHook, std::format("RDTSCP -> TSC: {} (0x{:X}), IA32_TSC_AUX: 0x{:X}", currentTsc, currentTsc, ecx));

	proc.processInfo.pendingInsnHookStop = true;
}

/**
 * @brief Hook for UC_X86_INS_SYSCALL.
 * @param proc The WindowsProcess instance.
 */
void InstructionHooks::Syscall(WindowsProcess& proc) {
	proc.GetEngine()->WriteRegister<uint32_t>(UC_X86_REG_EAX, proc.windowsSystem->HandleSyscall(proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_EAX), proc));
	proc.processInfo.pendingInsnHookStop = true;
}
