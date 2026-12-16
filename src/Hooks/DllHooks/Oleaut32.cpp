#include <torito/Hooks/DllHooks/Oleaut32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Allocates a BSTR containing the supplied string.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Oleaut32::SysAllocString(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sysAllocString")) return;

	uint64_t psz = proc.GetFunctionArgument(0);
	std::string value;
	if (psz != 0) {
		WString wstr = proc.ReadNullTerminatedWString(psz);
		value = Utils::WStringToString(wstr);
	}

	uint64_t hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	uint64_t bstr = APIHooks::Common::AllocBstr(proc, hHeap, value);

	proc.LogProcess(LogLevel::CodeHook, std::format("SysAllocString(psz: \"{}\") -> 0x{:X}", value, bstr), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), bstr);
}

/**
 * @brief Logs a BSTR release without reclaiming its allocation.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Oleaut32::SysFreeString(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sysFreeString")) return;

	uint64_t bstrString = proc.GetFunctionArgument(0);

	// MSDN: a NULL BSTR is legal and this is a no-op. This sandbox does not track individual BSTR
	// heap allocations for reclamation, matching a leak-tolerant allocator rather than a crash
	proc.LogProcess(LogLevel::CodeHook, std::format("SysFreeString(bstrString: 0x{:X}) -> void", bstrString), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
}

/**
 * @brief Concatenates two BSTR values into a new allocation.
 * @param proc The process whose API call is being handled.
 */
void APIHooks::Oleaut32::VarBstrCat(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_varBstrCat")) return;

	uint64_t bstrLeft = proc.GetFunctionArgument(0);
	uint64_t bstrRight = proc.GetFunctionArgument(1);
	uint64_t pbstrResult = proc.GetFunctionArgument(2);

	std::string left = APIHooks::Common::ReadBstr(proc, bstrLeft);
	std::string right = APIHooks::Common::ReadBstr(proc, bstrRight);
	std::string concatenated = left + right;

	uint64_t hHeap = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : proc.processInfo.config.heap.address32;
	uint64_t resultBstr = APIHooks::Common::AllocBstr(proc, hHeap, concatenated);
	int32_t hr;
	if (resultBstr == 0) {
		hr = static_cast<int32_t>(0x8007000Eu); // E_OUTOFMEMORY
	} else {
		hr = 0x0; // S_OK
		if (pbstrResult != 0) proc.Is64Mode() ? proc.GetEngine()->WriteMemory<uint64_t>(pbstrResult, resultBstr) : proc.GetEngine()->WriteMemory<uint32_t>(pbstrResult, static_cast<uint32_t>(resultBstr));
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("VarBstrCat(bstrLeft: \"{}\", bstrRight: \"{}\") -> \"{}\"", left, right, concatenated), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}
