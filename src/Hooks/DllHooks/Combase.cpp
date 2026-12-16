#include <torito/Hooks/DllHooks/Combase.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Tracks the current thread’s WinRT apartment initialization count and type.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Combase::RoInitialize(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_roInitialize")) return;

	uint32_t initType = static_cast<uint32_t>(proc.GetFunctionArgument(0)) & 1; // RO_INIT_SINGLETHREADED (0) / RO_INIT_MULTITHREADED (1)

	WindowsThread* thread = proc.GetThread(proc.GetCurrentThreadId());

	int32_t hr;
	if (thread->apartmentInitCount == 0) {
		// First RoInitialize on this thread: record the apartment type and succeed
		thread->apartmentType = initType;
		thread->apartmentInitCount = 1;
		hr = 0x0; // S_OK
	} else if (thread->apartmentType == initType) {
		// Real WinRT/COM: a nested call with the same apartment type just bumps the ref count
		thread->apartmentInitCount++;
		hr = 0x1; // S_FALSE
	} else {
		// Real WinRT/COM: re-initializing with a different apartment type on the same thread fails
		// outright and does not affect the existing ref count
		hr = static_cast<int32_t>(0x80010106); // RPC_E_CHANGED_MODE
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("RoInitialize(initType: {}) -> HRESULT: 0x{:X}", initType, static_cast<uint32_t>(hr)), CATEGORY_MODULE);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}

/**
 * @brief Decrements the current thread’s apartment initialization count when nonzero.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Combase::RoUninitialize(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_roUninitialize")) return;

	WindowsThread* thread = proc.GetThread(proc.GetCurrentThreadId());

	// MSDN: void return; unmatched calls (apartmentInitCount already 0) are a caller bug on real
	// Windows too and are simply ignored here rather than underflowing the counter
	if (thread->apartmentInitCount > 0)
		thread->apartmentInitCount--;

	proc.LogProcess(LogLevel::CodeHook, std::format("RoUninitialize() -> void (apartmentInitCount now {})", thread->apartmentInitCount), CATEGORY_MODULE);

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(0));
}

/**
 * @namespace
 * @brief GUID helpers used by COM hooks.
 */
namespace {

	/**
	 * @brief Formats a GUID as its canonical registry/MSDN string form.
	 * @param guid The GUID to format.
	 * @return The GUID formatted as "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}".
	 */
	std::string formatGuid(const GUID& guid) {
		return std::format("{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
			guid.Data1, guid.Data2, guid.Data3,
			guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
			guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
	}

	/**
	 * @brief Reads a GUID from guest memory, or a zeroed GUID if the pointer is null.
	 * @param proc The WindowsProcess instance.
	 * @param address The guest address of the GUID.
	 * @return The GUID read, or all-zero if address is 0.
	 */
	GUID readGuid(WindowsProcess& proc, uint64_t address) {
		if (address == 0) return GUID{};
		return proc.GetEngine()->ReadMemory<GUID>(address);
	}


}

/**
 * @brief Reads a BSTR's characters from guest memory (NULL BSTR reads as an empty string).
 * @param proc The WindowsProcess instance.
 * @param bstr The guest address of the BSTR (points at the character data, not the length prefix).
 * @return The BSTR's contents converted to a narrow string.
 */
std::string APIHooks::Common::ReadBstr(WindowsProcess& proc, uint64_t bstr) {
	if (bstr < 4) return "";
	try {
		uint32_t byteLen = proc.GetEngine()->ReadMemory<uint32_t>(bstr - 4);
		if (byteLen < sizeof(WChar) || byteLen > APIHooks::Common::kMaxGuestStringChars) return "";
		const size_t charCount = byteLen / sizeof(WChar);
		const size_t copyBytes = charCount * sizeof(WChar);
		std::vector<uint8_t> bytes = proc.GetEngine()->ReadMemory(bstr, copyBytes);
		WString wstr(charCount, 0);
		std::memcpy(wstr.data(), bytes.data(), copyBytes);
		return Utils::WStringToString(wstr);
	} catch (const std::exception&) {
		return "";
	}
}

/**
 * @brief Allocates a new BSTR on the given heap and writes its length prefix.
 * @param proc The WindowsProcess instance.
 * @param hHeap The heap handle to allocate from (the caller's process default heap).
 * @param value The narrow string to store as the BSTR's contents.
 * @return The guest address of the BSTR's character data (past the length prefix), or 0 on failure.
 */
uint64_t APIHooks::Common::AllocBstr(WindowsProcess& proc, uint64_t hHeap, const std::string& value) {
	WString wvalue = Utils::StringToWString(value);
	uint32_t byteLen = static_cast<uint32_t>(wvalue.size() * sizeof(WChar));
	uint64_t base = proc.AllocateFromHeap(hHeap, byteLen + 4 + sizeof(WChar));
	if (base == 0) return 0;

	proc.GetEngine()->WriteMemory<uint32_t>(base, byteLen);
	std::vector<uint8_t> bytes(byteLen + sizeof(WChar), 0);
	if (byteLen > 0) std::memcpy(bytes.data(), wvalue.data(), byteLen);
	proc.GetEngine()->WriteMemory(base + 4, bytes);

	return base + 4;
}

/**
 * @brief Clears the output pointer and reports that the COM class is unregistered.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Combase::CoCreateInstance(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_coCreateInstance")) return;

	uint64_t rclsid = proc.GetFunctionArgument(0);
	uint64_t dwClsContext = proc.GetFunctionArgument(2);
	uint64_t riid = proc.GetFunctionArgument(3);
	uint64_t ppv = proc.GetFunctionArgument(4);

	GUID clsid = readGuid(proc, rclsid);
	GUID iid = readGuid(proc, riid);
	APIHooks::Common::WriteNullOutPointer(proc, ppv);

	// No COM server activation exists in this sandbox: every class is unregistered, matching a
	// real machine with the requested class's COM server never installed
	int32_t hr = static_cast<int32_t>(0x80040154u); // REGDB_E_CLASSNOTREG

	proc.LogProcess(LogLevel::CodeHook, std::format("CoCreateInstance(rclsid: {}, dwClsContext: 0x{:X}, riid: {}) -> REGDB_E_CLASSNOTREG",
		formatGuid(clsid), dwClsContext, formatGuid(iid)), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}

/**
 * @brief Marks requested interfaces as unavailable and reports that the COM class is unregistered.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Combase::CoCreateInstanceEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_coCreateInstanceEx")) return;

	uint64_t rclsid = proc.GetFunctionArgument(0);
	uint64_t dwClsCtx = proc.GetFunctionArgument(2);
	uint64_t cmq = proc.GetFunctionArgument(4);
	uint64_t pResults = proc.GetFunctionArgument(5);

	GUID clsid = readGuid(proc, rclsid);

	// MULTI_QI is { const IID *pIID; IUnknown *pItf; HRESULT hr; }, pointer-aligned
	uint32_t ptrSize = proc.Is64Mode() ? 8 : 4;
	uint32_t entrySize = ptrSize * 2 + 4;
	if (proc.Is64Mode()) entrySize = (entrySize + 7) & ~7u; // pad to 8-byte alignment

	uint32_t count = static_cast<uint32_t>(cmq) > 256 ? 256 : static_cast<uint32_t>(cmq);
	for (uint32_t i = 0; i < count && pResults != 0; ++i) {
		uint64_t entry = pResults + i * entrySize;
		APIHooks::Common::WriteNullOutPointer(proc, entry + ptrSize); // pItf
		proc.GetEngine()->WriteMemory<uint32_t>(entry + ptrSize * 2, 0x80040154u); // hr = REGDB_E_CLASSNOTREG
	}

	int32_t hr = static_cast<int32_t>(0x80040154u); // REGDB_E_CLASSNOTREG (no interface could be satisfied)

	proc.LogProcess(LogLevel::CodeHook, std::format("CoCreateInstanceEx(rclsid: {}, dwClsCtx: 0x{:X}, cmq: {}) -> REGDB_E_CLASSNOTREG",
		formatGuid(clsid), dwClsCtx, cmq), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}

/**
 * @brief Clears the output pointer and reports that the COM class is unregistered.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Combase::CoGetClassObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_coGetClassObject")) return;

	uint64_t rclsid = proc.GetFunctionArgument(0);
	uint64_t dwClsContext = proc.GetFunctionArgument(1);
	uint64_t riid = proc.GetFunctionArgument(3);
	uint64_t ppv = proc.GetFunctionArgument(4);

	GUID clsid = readGuid(proc, rclsid);
	GUID iid = readGuid(proc, riid);
	APIHooks::Common::WriteNullOutPointer(proc, ppv);

	int32_t hr = static_cast<int32_t>(0x80040154u); // REGDB_E_CLASSNOTREG

	proc.LogProcess(LogLevel::CodeHook, std::format("CoGetClassObject(rclsid: {}, dwClsContext: 0x{:X}, riid: {}) -> REGDB_E_CLASSNOTREG",
		formatGuid(clsid), dwClsContext, formatGuid(iid)), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}

/**
 * @brief Clears the output pointer and reports that the moniker has no object.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Combase::CoGetObject(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_coGetObject")) return;

	uint64_t pszName = proc.GetFunctionArgument(0);
	uint64_t ppv = proc.GetFunctionArgument(3);

	std::string name = pszName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pszName)) : "";
	APIHooks::Common::WriteNullOutPointer(proc, ppv);

	// No moniker-parsing infrastructure exists, so the display name never resolves to an object
	int32_t hr = static_cast<int32_t>(0x800401E5u); // MK_E_NOOBJECT

	proc.LogProcess(LogLevel::CodeHook, std::format("CoGetObject(pszName: \"{}\") -> MK_E_NOOBJECT", name), CATEGORY_MODULE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(static_cast<int64_t>(hr)));
}
