#include <torito/Hooks/DllHooks/Cryptbase.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Fills the guest buffer with pseudorandom bytes and reports success.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Cryptbase::SystemFunction036(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_systemFunction036")) return;

	uint64_t RandomBuffer = proc.GetFunctionArgument(0);
	uint32_t RandomBufferLength = static_cast<uint32_t>(proc.GetFunctionArgument(1));

	static std::mt19937 rng(std::random_device{}());
	std::uniform_int_distribution<int> dist(0, 255);

	if (RandomBuffer != 0 && RandomBufferLength > 0) {
		std::vector<uint8_t> bytes(RandomBufferLength);
		for (auto& b : bytes) b = static_cast<uint8_t>(dist(rng));
		proc.GetEngine()->WriteMemory(RandomBuffer, bytes);
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("SystemFunction036(RandomBuffer: 0x{:X}, RandomBufferLength: {}) -> TRUE", RandomBuffer, RandomBufferLength), CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 1);
}
