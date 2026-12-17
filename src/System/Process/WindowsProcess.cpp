#include <torito/System/Process/ExceptionDispatcher.hpp>
#include <torito/Core/Utils.hpp>
#include <torito/Emulation/EngineSnapshot.hpp>
#include <torito/Emulation/StackCleanupAnalyzer.hpp>
#include <torito/System/Vfs/VirtualFileSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <algorithm>
#include <bit>
#include <nlohmann/json.hpp>
#include <sol/sol.hpp>
#include <format>
#include <unordered_map>
#include <set>

/**
 * @namespace
 * @brief Holds process-wide implementation constants.
 */
namespace {
	constexpr size_t kMaxGuestScanChars = 16 * 1024 * 1024;	///< Maximum characters a null-terminated guest string scan will walk
	constexpr uint64_t kMaxLuaMemoryReadBytes = 16 * 1024 * 1024;	///< Maximum bytes Lua bindings read_bytes/yara_scan may read at once
	constexpr uint64_t kUserSpaceBase = 0x10000;                    ///< Lowest allocatable guest virtual address (64KB null-guard boundary)
	constexpr uint64_t kUserSpaceLimit64 = 0x00007FFFFFFF0000ULL;   ///< x64 canonical user-space ceiling
	constexpr uint64_t kUserSpaceLimit32 = 0x7FFDFFFFULL;           ///< x86 2GB user-space ceiling
	constexpr uint64_t kDefaultThreadStackSize = 0x100000;          ///< Default 1 MiB reserved stack per emulated thread
	constexpr uint64_t kThreadStackGuardGap = 0x1000;               ///< 4 KiB guard page separating thread stacks
	constexpr uint64_t kProcessHeapReserveBytes = 0x4000000;        ///< 64 MiB default process heap reserve
	constexpr uint64_t kShadowSpaceReserve64 = 40;                  ///< x64 home space (32) + return slot (8)
	constexpr uint32_t kMinApiLatencyCycles = 10000;                ///< Minimum simulated syscall/API cycle cost
	constexpr uint32_t kApiLatencyJitterRange = 15000;              ///< Cycle jitter range added to API calls

	const std::unordered_map<std::string, std::string> kApiSetOverrides = {
		{"api-ms-win-core-winrt", "combase"},
		{"api-ms-win-core-com-l1", "combase"},
	};
}

/**
 * @struct std::formatter<uc_err>
 * @brief Formats a Unicorn error as its integer value.
 */
template <>
struct std::formatter<uc_err> : std::formatter<int> {

    /**
     * @brief Formats the Unicorn error code.
     * @param e Error code to format.
     * @param ctx Output formatting context.
     * @return Iterator past the formatted value.
     */
    template <typename FormatContext>
    auto format(uc_err e, FormatContext& ctx) const {
        return std::formatter<int>::format(static_cast<int>(e), ctx);
    }
};

/**
 * @brief Instruction allowances for active Lua invocations.
 */
using LuaBudgets = std::vector<unsigned int>;

/**
 * @brief Charges each active Lua invocation for executed instructions.
 * @param L Lua state containing the budget stack.
 * @param (unnamed) Unused debug information.
 */
static void lua_instruction_hook(lua_State* L, lua_Debug*) {
    auto* budgets = *static_cast<LuaBudgets**>(lua_getextraspace(L));
    for (auto& remaining : *budgets) {
        if (remaining <= 1000) { remaining = 0; luaL_error(L, "Instruction limit exceeded!"); }
        remaining -= 1000;
    }
}

/**
 * @class LuaInvocationBudget
 * @brief Tracks an invocation and installs the Lua instruction hook.
 */
class LuaInvocationBudget {
public:

    /**
     * @brief Starts an instruction budget for an invocation.
     * @param state Lua state to monitor.
     * @param budgets Active budget stack.
     */
    LuaInvocationBudget(lua_State* state, LuaBudgets& budgets) : state_(state), budgets_(budgets) {
        if (budgets_.empty()) lua_sethook(state_, lua_instruction_hook, LUA_MASKCOUNT, 1000);
        budgets_.push_back(1000000);
    }

    /**
     * @brief Removes the invocation budget and updates the instruction hook.
     */
    ~LuaInvocationBudget() {
        budgets_.pop_back();
        if (budgets_.empty()) lua_sethook(state_, nullptr, 0, 0);
        else if (std::any_of(budgets_.begin(), budgets_.end(), [](unsigned int n) { return n == 0; }))
            lua_sethook(state_, lua_instruction_hook, LUA_MASKCOUNT, 1);
    }
private:
    lua_State* state_; ///< Monitored Lua state.
    LuaBudgets& budgets_; ///< Active instruction budgets.
};

/**
 * @class LuaBudgetSuspension
 * @brief Stops charging active Lua budgets while a C++ hook runs under original().
 */
class LuaBudgetSuspension {
private:
    LuaBudgets saved_;          ///< Suspended budgets
    lua_State* state_;          ///< Lua VM
    LuaBudgets& budgets_;       ///< Live budget stack
public:

    /**
     * @brief Suspend all budgets.
     * @param state The Lua VM.
     * @param budgets The live budget stack.
     */
    LuaBudgetSuspension(lua_State* state, LuaBudgets& budgets) : state_(state), budgets_(budgets) {
        saved_.swap(budgets_);
        lua_sethook(state_, nullptr, 0, 0);
    }

    /**
     * @brief Resume the suspended budgets.
     */
    ~LuaBudgetSuspension() {
        budgets_.swap(saved_);
        if (budgets_.empty()) return;
        const bool exhausted = std::any_of(budgets_.begin(), budgets_.end(), [](unsigned int n) { return n == 0; });
        lua_sethook(state_, lua_instruction_hook, LUA_MASKCOUNT, exhausted ? 1 : 1000);
    }
};

/**
 * @brief Builds the registration key for an export.
 * @param dll Module name, any case, with or without .dll.
 * @param func Export name.
 * @return The normalized dll!export key.
 */
static std::string NormalizeLuaHookName(std::string dll, const std::string& func) {
    std::transform(dll.begin(), dll.end(), dll.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (dll.size() > 4 && dll.substr(dll.size() - 4) == ".dll") dll.resize(dll.size() - 4);
    return dll + "!" + func;
}

/**
 * @brief Resolves a Lua register name to a register identifier.
 * @param name Register name, optionally including a width prefix.
 * @param outId Receives the register identifier.
 * @return True if the name is recognized.
 */
static bool ResolveLuaRegisterName(const std::string& name, RegId& outId) {
    std::string upper = name;
    std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);

    static const std::unordered_map<std::string, RegId> names = {
        {"AX", RegId::AX}, {"BX", RegId::BX}, {"CX", RegId::CX}, {"DX", RegId::DX},
        {"DI", RegId::DI}, {"SI", RegId::SI}, {"BP", RegId::BP}, {"SP", RegId::SP}, {"IP", RegId::IP},
        {"FLAGS", RegId::FLAGS},
        {"R8", RegId::R8}, {"R9", RegId::R9}, {"R10", RegId::R10}, {"R11", RegId::R11},
        {"R12", RegId::R12}, {"R13", RegId::R13}, {"R14", RegId::R14}, {"R15", RegId::R15},
    };

    if (auto it = names.find(upper); it != names.end()) { outId = it->second; return true; }
    // Strip a leading E/R width prefix (EAX/RAX -> AX, EIP/RIP -> IP) and retry once — R8-R15
    // never reach this branch since they already matched directly above
    if (upper.size() > 1 && (upper[0] == 'E' || upper[0] == 'R')) {
        if (auto it2 = names.find(upper.substr(1)); it2 != names.end()) { outId = it2->second; return true; }
    }
    return false;
}

/**
 * @brief Maps a Capstone general-purpose register to Unicorn.
 * @param capstoneReg Capstone register identifier.
 * @param outUcReg Receives the Unicorn register identifier.
 * @param outWidthBytes Receives the register width in bytes.
 * @return True if the register is supported.
 */
static bool MapCapstoneGpRegToUnicorn(uint32_t capstoneReg, int& outUcReg, int& outWidthBytes) {
    switch (capstoneReg) {
        case X86_REG_AL: outUcReg = UC_X86_REG_AL; outWidthBytes = 1; return true;
        case X86_REG_CL: outUcReg = UC_X86_REG_CL; outWidthBytes = 1; return true;
        case X86_REG_DL: outUcReg = UC_X86_REG_DL; outWidthBytes = 1; return true;
        case X86_REG_BL: outUcReg = UC_X86_REG_BL; outWidthBytes = 1; return true;
        case X86_REG_AH: outUcReg = UC_X86_REG_AH; outWidthBytes = 1; return true;
        case X86_REG_CH: outUcReg = UC_X86_REG_CH; outWidthBytes = 1; return true;
        case X86_REG_DH: outUcReg = UC_X86_REG_DH; outWidthBytes = 1; return true;
        case X86_REG_BH: outUcReg = UC_X86_REG_BH; outWidthBytes = 1; return true;
        case X86_REG_SPL: outUcReg = UC_X86_REG_SPL; outWidthBytes = 1; return true;
        case X86_REG_BPL: outUcReg = UC_X86_REG_BPL; outWidthBytes = 1; return true;
        case X86_REG_SIL: outUcReg = UC_X86_REG_SIL; outWidthBytes = 1; return true;
        case X86_REG_DIL: outUcReg = UC_X86_REG_DIL; outWidthBytes = 1; return true;
        case X86_REG_R8B: outUcReg = UC_X86_REG_R8B; outWidthBytes = 1; return true;
        case X86_REG_R9B: outUcReg = UC_X86_REG_R9B; outWidthBytes = 1; return true;
        case X86_REG_R10B: outUcReg = UC_X86_REG_R10B; outWidthBytes = 1; return true;
        case X86_REG_R11B: outUcReg = UC_X86_REG_R11B; outWidthBytes = 1; return true;
        case X86_REG_R12B: outUcReg = UC_X86_REG_R12B; outWidthBytes = 1; return true;
        case X86_REG_R13B: outUcReg = UC_X86_REG_R13B; outWidthBytes = 1; return true;
        case X86_REG_R14B: outUcReg = UC_X86_REG_R14B; outWidthBytes = 1; return true;
        case X86_REG_R15B: outUcReg = UC_X86_REG_R15B; outWidthBytes = 1; return true;

        case X86_REG_AX: outUcReg = UC_X86_REG_AX; outWidthBytes = 2; return true;
        case X86_REG_CX: outUcReg = UC_X86_REG_CX; outWidthBytes = 2; return true;
        case X86_REG_DX: outUcReg = UC_X86_REG_DX; outWidthBytes = 2; return true;
        case X86_REG_BX: outUcReg = UC_X86_REG_BX; outWidthBytes = 2; return true;
        case X86_REG_SP: outUcReg = UC_X86_REG_SP; outWidthBytes = 2; return true;
        case X86_REG_BP: outUcReg = UC_X86_REG_BP; outWidthBytes = 2; return true;
        case X86_REG_SI: outUcReg = UC_X86_REG_SI; outWidthBytes = 2; return true;
        case X86_REG_DI: outUcReg = UC_X86_REG_DI; outWidthBytes = 2; return true;
        case X86_REG_R8W: outUcReg = UC_X86_REG_R8W; outWidthBytes = 2; return true;
        case X86_REG_R9W: outUcReg = UC_X86_REG_R9W; outWidthBytes = 2; return true;
        case X86_REG_R10W: outUcReg = UC_X86_REG_R10W; outWidthBytes = 2; return true;
        case X86_REG_R11W: outUcReg = UC_X86_REG_R11W; outWidthBytes = 2; return true;
        case X86_REG_R12W: outUcReg = UC_X86_REG_R12W; outWidthBytes = 2; return true;
        case X86_REG_R13W: outUcReg = UC_X86_REG_R13W; outWidthBytes = 2; return true;
        case X86_REG_R14W: outUcReg = UC_X86_REG_R14W; outWidthBytes = 2; return true;
        case X86_REG_R15W: outUcReg = UC_X86_REG_R15W; outWidthBytes = 2; return true;

        case X86_REG_EAX: outUcReg = UC_X86_REG_EAX; outWidthBytes = 4; return true;
        case X86_REG_ECX: outUcReg = UC_X86_REG_ECX; outWidthBytes = 4; return true;
        case X86_REG_EDX: outUcReg = UC_X86_REG_EDX; outWidthBytes = 4; return true;
        case X86_REG_EBX: outUcReg = UC_X86_REG_EBX; outWidthBytes = 4; return true;
        case X86_REG_ESP: outUcReg = UC_X86_REG_ESP; outWidthBytes = 4; return true;
        case X86_REG_EBP: outUcReg = UC_X86_REG_EBP; outWidthBytes = 4; return true;
        case X86_REG_ESI: outUcReg = UC_X86_REG_ESI; outWidthBytes = 4; return true;
        case X86_REG_EDI: outUcReg = UC_X86_REG_EDI; outWidthBytes = 4; return true;
        case X86_REG_R8D: outUcReg = UC_X86_REG_R8D; outWidthBytes = 4; return true;
        case X86_REG_R9D: outUcReg = UC_X86_REG_R9D; outWidthBytes = 4; return true;
        case X86_REG_R10D: outUcReg = UC_X86_REG_R10D; outWidthBytes = 4; return true;
        case X86_REG_R11D: outUcReg = UC_X86_REG_R11D; outWidthBytes = 4; return true;
        case X86_REG_R12D: outUcReg = UC_X86_REG_R12D; outWidthBytes = 4; return true;
        case X86_REG_R13D: outUcReg = UC_X86_REG_R13D; outWidthBytes = 4; return true;
        case X86_REG_R14D: outUcReg = UC_X86_REG_R14D; outWidthBytes = 4; return true;
        case X86_REG_R15D: outUcReg = UC_X86_REG_R15D; outWidthBytes = 4; return true;

        case X86_REG_RAX: outUcReg = UC_X86_REG_RAX; outWidthBytes = 8; return true;
        case X86_REG_RCX: outUcReg = UC_X86_REG_RCX; outWidthBytes = 8; return true;
        case X86_REG_RDX: outUcReg = UC_X86_REG_RDX; outWidthBytes = 8; return true;
        case X86_REG_RBX: outUcReg = UC_X86_REG_RBX; outWidthBytes = 8; return true;
        case X86_REG_RSP: outUcReg = UC_X86_REG_RSP; outWidthBytes = 8; return true;
        case X86_REG_RBP: outUcReg = UC_X86_REG_RBP; outWidthBytes = 8; return true;
        case X86_REG_RSI: outUcReg = UC_X86_REG_RSI; outWidthBytes = 8; return true;
        case X86_REG_RDI: outUcReg = UC_X86_REG_RDI; outWidthBytes = 8; return true;
        case X86_REG_R8: outUcReg = UC_X86_REG_R8; outWidthBytes = 8; return true;
        case X86_REG_R9: outUcReg = UC_X86_REG_R9; outWidthBytes = 8; return true;
        case X86_REG_R10: outUcReg = UC_X86_REG_R10; outWidthBytes = 8; return true;
        case X86_REG_R11: outUcReg = UC_X86_REG_R11; outWidthBytes = 8; return true;
        case X86_REG_R12: outUcReg = UC_X86_REG_R12; outWidthBytes = 8; return true;
        case X86_REG_R13: outUcReg = UC_X86_REG_R13; outWidthBytes = 8; return true;
        case X86_REG_R14: outUcReg = UC_X86_REG_R14; outWidthBytes = 8; return true;
        case X86_REG_R15: outUcReg = UC_X86_REG_R15; outWidthBytes = 8; return true;

        default: return false;
    }
}

/**
 * @brief Calculates the effective address of a decoded memory operand.
 * @param engine Engine supplying register values.
 * @param decoded Decoded instruction containing the operand.
 * @param outAddress Receives the effective address.
 * @return True if the address could be resolved.
 */
static bool ResolveMemoryOperandAddress(UnicornEngine& engine, const DecodedInstruction& decoded, uint64_t& outAddress) {
    if (!decoded.hasMemoryOperand) return false;

    uint64_t base = 0;
    if (decoded.memoryBaseRegister == X86_REG_RIP) {
        base = decoded.address + decoded.byteSize;
    } else if (decoded.memoryBaseRegister != X86_REG_INVALID) {
        int ucReg, widthBytes;
        if (!MapCapstoneGpRegToUnicorn(decoded.memoryBaseRegister, ucReg, widthBytes)) return false;
        base = engine.ReadRegister<uint64_t>(ucReg);
    }

    uint64_t index = 0;
    if (decoded.memoryIndexRegister != X86_REG_INVALID) {
        int ucReg, widthBytes;
        if (!MapCapstoneGpRegToUnicorn(decoded.memoryIndexRegister, ucReg, widthBytes)) return false;
        index = engine.ReadRegister<uint64_t>(ucReg) * decoded.memoryScale;
    }

    outAddress = base + index + decoded.memoryDisplacement;
    return true;
}

/**
 * @struct WindowsProcess::LuaStateImpl
 * @brief Holds the Lua runtime, hook registrations, and dispatch state.
 */
struct WindowsProcess::LuaStateImpl {

    /**
     * @struct Hook
     * @brief One Lua layer: a base registered by torito.hook or a layer registered by torito.wrap.
     */
    struct Hook {
        std::optional<unsigned int> argc;       ///< x86 stdcall argument count, if declared
        sol::protected_function callback;       ///< Lua callback
        std::string overrideName;               ///< Optional hook_<Name> global consulted first
        uint64_t sequence;                      ///< Registration order
        std::string source;                     ///< Script registering this layer
    };

    /**
     * @struct Frame
     * @brief The Lua layer currently entitled to call original().
     */
    struct Frame {
        LuaChain* chain;    ///< Chain being run
        size_t index;       ///< Layer index
        bool called;        ///< original() already used
    };
    sol::state lua;                                                     ///< Lua VM, declared first so it outlives callbacks
    LuaBudgets budgets;                                                 ///< Active instruction budgets
    std::map<std::string, std::shared_ptr<const Hook>> hooks;           ///< Lua bases by name
    std::multimap<std::string, std::shared_ptr<const Hook>> wraps;      ///< Wrap layers by name
    std::map<uint64_t, std::vector<std::string>> aliases;               ///< Address to covering registration names
    std::tuple<uint64_t, bool, size_t> aliasKey{};                      ///< Invalidation key of the alias cache
    uint64_t sequence = 0;                                              ///< Last registration number
    std::string source;                                                 ///< Currently executing script
    Frame* frame = nullptr;                                             ///< Current layer
};

/**
 * @struct WindowsProcess::LuaChain
 * @brief Layers resolved for one dispatch, outermost first, ending in the optional C++ hook.
 */
struct WindowsProcess::LuaChain {
    std::vector<std::shared_ptr<const LuaStateImpl::Hook>> layers;    ///< Lua layers
    CodeHookCallback cpp;                               ///< C++ implementation, may be empty
    std::string name;                                   ///< dll!export for diagnostics
    std::exception_ptr pending;                         ///< C++ exception raised inside original()
    bool cppRan = false;                                ///< Whether the C++ implementation ran
    bool switched = false;                              ///< C++ hook moved, parked or ended execution
};

/**
 * @namespace
 * @brief Holds hook address lookup helpers.
 */
namespace {

/**
 * @brief Collects the guest addresses a C++ registration of a name would cover.
 * @param name The dll!export or forwarder dll.export name.
 * @param info The module export tables.
 * @param out Receives the addresses.
 * @param depth Recursion guard for forwarder cycles.
 */
void CollectHookAddresses(const std::string& name, const HookInfo& info, std::set<uint64_t>& out, int depth) {
    size_t sep = name.find('!');
    if (sep == std::string::npos) sep = name.find('.');
    if (sep == std::string::npos || depth > 6) return;
    std::string dll = name.substr(0, sep);
    const std::string func = name.substr(sep + 1);
    std::transform(dll.begin(), dll.end(), dll.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (dll == "kernel32") CollectHookAddresses("kernelbase!" + func, info, out, depth + 1);
    const std::string debugDll = Utils::GetCrtDebugDllName(dll);
    if (!debugDll.empty()) CollectHookAddresses(debugDll + "!" + func, info, out, depth + 1);
    const auto find = [&](const std::string& module) -> const auto* {
        auto moduleIt = info.hooks.find(module);
        if (moduleIt == info.hooks.end()) return static_cast<decltype(&moduleIt->second.funcPhysAddr.begin()->second)>(nullptr);
        auto funcIt = moduleIt->second.funcPhysAddr.find(func);
        return funcIt == moduleIt->second.funcPhysAddr.end() ? nullptr : &funcIt->second;
    };
    if (dll == "ntdll" || dll == "kernel32" || dll == "kernelbase") {
        for (const char* alias : { "ntdll", "kernel32", "kernelbase" })
            if (const auto* entry = find(alias); entry && entry->addr != 0) out.insert(entry->addr);
    }
    if (const auto* entry = find(dll)) {
        if (entry->addr != 0) out.insert(entry->addr);
        else if (!entry->forwarder.empty()) CollectHookAddresses(entry->forwarder, info, out, depth + 1);
    }
}
}

/**
 * @brief Resolves the Lua layers that apply to a hooked address.
 * @param address Guest address of the export.
 * @param name Normalized dll!export of the export.
 * @param chain Receives the layers and name; its C++ callback must already be set.
 * @return True when Lua takes part in this dispatch.
 */
bool WindowsProcess::ResolveLuaChain(uint64_t address, const std::string& name, LuaChain& chain) {
    auto& state = *luaState;
    if (state.hooks.empty() && state.wraps.empty()) return false;
    const auto& info = Is64Mode() ? processInfo.hookInfo64 : processInfo.hookInfo32;
    const std::tuple<uint64_t, bool, size_t> key{state.sequence, Is64Mode(), info.fastLookup.size()};
    if (key != state.aliasKey) {
        state.aliasKey = key;
        state.aliases.clear();
        std::set<std::string> names;
        for (const auto& pair : state.hooks) names.insert(pair.first);
        for (const auto& pair : state.wraps) names.insert(pair.first);
        for (const auto& registered : names) {
            std::set<uint64_t> addresses;
            CollectHookAddresses(registered, info, addresses, 0);
            for (uint64_t covered : addresses) state.aliases[covered].push_back(registered);
        }
    }
    std::shared_ptr<const LuaStateImpl::Hook> base;
    const auto add = [&](const std::string& registered) {
        if (auto it = state.hooks.find(registered); it != state.hooks.end() && (!base || it->second->sequence > base->sequence))
            base = it->second;
        for (auto [it, end] = state.wraps.equal_range(registered); it != end; ++it) chain.layers.push_back(it->second);
    };
    add(name);
    if (auto it = state.aliases.find(address); it != state.aliases.end())
        for (const auto& alias : it->second)
            if (alias != name) add(alias);
    // Latest wrap is outermost; the base sits under every wrap
    std::sort(chain.layers.begin(), chain.layers.end(), [](const auto& a, const auto& b) { return a->sequence > b->sequence; });
    if (base) chain.layers.push_back(base);
    else if (!chain.cpp) chain.layers.clear();
    chain.name = name;
    return !chain.layers.empty();
}

/**
 * @brief Runs one layer of a chain, leaving its result in EAX/RAX.
 * @param chain The resolved chain.
 * @param index Layer index; one past the last Lua layer selects the C++ implementation.
 */
void WindowsProcess::RunLuaLayer(LuaChain& chain, size_t index) {
    auto& state = *luaState;

    /**
     * @struct FrameScope
     * @brief Swaps the current frame for the duration of a scope.
     */
    struct FrameScope {
        LuaStateImpl& state;                ///< Owner
        LuaStateImpl::Frame* previous;      ///< Frame to restore

        /**
         * @brief Restore the previous frame.
         */
        ~FrameScope() { state.frame = previous; }
    } scope{state, state.frame};
    state.frame = nullptr;

    if (index == chain.layers.size()) {
        LuaBudgetSuspension suspension(state.lua.lua_state(), state.budgets);
        const uint64_t ip = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::IP));
        const uint64_t sp = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::SP));
        chain.cppRan = true;
        chain.cpp(*this);
        const WindowsThread* thread = GetThread(currentThreadId);
        chain.switched = processInfo.isContextSwitching || processInfo.programExited || processInfo.waitingForStdin ||
            processInfo.status != ProcessInfo::Status::Running || (thread && thread->status != ThreadStatus::Running) ||
            unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::IP)) != ip ||
            unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::SP)) != sp;
        return;
    }

    const auto hook = chain.layers[index];
    if (!hook->overrideName.empty() && CheckLuaOverride(hook->overrideName)) return;

    LuaStateImpl::Frame frame{&chain, index, false};
    state.frame = &frame;
    std::string failure;
    try {
        LuaInvocationBudget budget(state.lua.lua_state(), state.budgets);
        sol::protected_function_result result = hook->callback(this);
        if (chain.pending) {}
        else if (!result.valid()) {
            sol::error error = result;
            failure = std::format("Lua runtime error in {}: {}", chain.name, error.what());
        } else if (!frame.called) {
            unicornEngine->WriteRegister(GetModeRegister(RegId::AX), result.get<uint64_t>());
        } else if (result.return_count() > 0 && result.get_type() != sol::type::lua_nil) {
            uint64_t value = static_cast<uint64_t>(result.get<int64_t>());
            if (!Is64Mode()) value &= 0xFFFFFFFFu;
            if (value != unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::AX))) {
                if (chain.switched)
                    LogProcess(LogLevel::Warning, std::format("Lua return value ignored in {}: the original hook switched or parked execution", chain.name));
                else
                    unicornEngine->WriteRegister(GetModeRegister(RegId::AX), value);
            }
        }
    } catch (const std::exception& e) {
        if (!chain.pending) failure = std::format("Lua exception in {}: {}", chain.name, e.what());
    }
    if (chain.pending) std::rethrow_exception(chain.pending);
    if (!failure.empty()) {
        LogProcess(LogLevel::Error, failure);
        // After original() the guest state already holds the inner result
        if (!frame.called) unicornEngine->WriteRegister(GetModeRegister(RegId::AX), uint64_t{0});
    }
}

/**
 * @brief Implements proc:original() for the current Lua layer.
 * @return EAX/RAX as left by the inner layer.
 */
int64_t WindowsProcess::CallOriginalHook() {
    LuaStateImpl::Frame* frame = luaState->frame;
    if (!frame)
        throw std::runtime_error("original() is only valid directly inside a torito.hook or torito.wrap callback");
    LuaChain& chain = *frame->chain;
    if (frame->called) throw std::runtime_error("original() called twice in " + chain.name);
    if (frame->index + 1 == chain.layers.size() && !chain.cpp)
        throw std::runtime_error("original() unavailable: " + chain.name + " has no implementation below this layer");
    frame->called = true;
    try {
        RunLuaLayer(chain, frame->index + 1);
    } catch (...) {
        chain.pending = std::current_exception();
        throw std::runtime_error("original() failed in " + chain.name);
    }
    return static_cast<int64_t>(unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::AX)));
}

/**
 * @brief Runs Lua layers for a direct syscall, if any cover the ntdll handler.
 * @param handler Guest address of the ntdll export.
 * @return True when Lua handled the syscall.
 */
bool WindowsProcess::DispatchLuaSyscallHook(uint64_t handler) {
    const auto& info = Is64Mode() ? processInfo.hookInfo64 : processInfo.hookInfo32;
    auto it = info.fastLookup.find(handler);
    if (!luaState || it == info.fastLookup.end()) return false;
    LuaChain chain;
    chain.cpp = it->second.callback;
    if (!ResolveLuaChain(handler, NormalizeLuaHookName(it->second.dllName, it->second.funcName), chain)) return false;
    RunLuaLayer(chain, 0);
    return true;
}

/**
 * @brief Constructs the WindowsProcess object.
 * @param windowsSystem The WindowsSystem instance.
 * @param is64 Whether the process is x64.
 * @param processPid The process ID.
 * @param parentPid The parent process ID.
 * @param disassembly Whether to enable disassembly tracing.
 * @param luaScript The user's optional Lua script.
 * @param dllExport When the main module is a DLL, the optional export name to call after DllMain(DLL_PROCESS_ATTACH) returns.
 */
WindowsProcess::WindowsProcess(WindowsSystem* windowsSystem, bool is64, uint32_t processPid, uint32_t parentPid, bool disassembly, std::string luaScript, std::string dllExport) : currentLuaScript(std::move(luaScript)), dllExportName(std::move(dllExport)), processInfo{} {
	this->windowsSystem = windowsSystem;
	luaState = std::make_unique<LuaStateImpl>();
	
	const bool allowUnsafeLua = windowsSystem && windowsSystem->systemInfo.allowUnsafeLuaLibs;
	if (allowUnsafeLua) {
		luaState->lua.open_libraries(
			sol::lib::base, sol::lib::string, sol::lib::table, sol::lib::math,
			sol::lib::utf8, sol::lib::bit32, sol::lib::os, sol::lib::io,
			sol::lib::package, sol::lib::debug, sol::lib::ffi);
	} else {
		// Default sandboxed mode: open only pure computation libraries and remove host filesystem / bytecode-escape entry points from base
		luaState->lua.open_libraries(
			sol::lib::base, sol::lib::string, sol::lib::table,
			sol::lib::math, sol::lib::utf8, sol::lib::bit32);
		luaState->lua["os"] = sol::lua_nil;
		luaState->lua["io"] = sol::lua_nil;
		luaState->lua["package"] = sol::lua_nil;
		luaState->lua["debug"] = sol::lua_nil;
		luaState->lua["ffi"] = sol::lua_nil;
		luaState->lua["require"] = sol::lua_nil;
		luaState->lua["dofile"] = sol::lua_nil;
		luaState->lua["loadfile"] = sol::lua_nil;

		sol::function rawLoad = luaState->lua["load"];
		luaState->lua.set_function("load", [rawLoad](sol::object chunk,
		                                             sol::optional<std::string> chunkname,
		                                             sol::optional<std::string> mode,
		                                             sol::optional<sol::object> env,
		                                             sol::this_state ts) -> std::tuple<sol::object, sol::object> {
			sol::state_view lua(ts);
			if (mode.has_value() && mode->find('b') != std::string::npos) {
				return { sol::make_object(lua, sol::lua_nil),
				         sol::make_object(lua, "binary bytecode chunks are disabled when allowUnsafeLuaLibs is false") };
			}
			sol::protected_function_result res = env.has_value()
				? rawLoad(chunk, chunkname.value_or("=(load)"), "t", *env)
				: rawLoad(chunk, chunkname.value_or("=(load)"), "t");
			if (!res.valid()) {
				sol::error err = res;
				return { sol::make_object(lua, sol::lua_nil), sol::make_object(lua, err.what()) };
			}
			if (res.return_count() >= 2) {
				return { res.get<sol::object>(0), res.get<sol::object>(1) };
			}
			return { res.get<sol::object>(0), sol::make_object(lua, sol::lua_nil) };
		});
	}

	// Module names are case insensitive; export names retain their spelling.
    auto makeHook = [this](const std::string& name, const sol::optional<sol::table>& options, sol::protected_function callback, bool isBase) {
        auto bang = name.find('!');
        if (bang == std::string::npos || bang == 0 || bang + 1 == name.size())
            throw std::invalid_argument("hook name must be dll!function");
        sol::optional<int> argc = options ? (*options)["argc"].template get<sol::optional<int>>() : sol::nullopt;
        sol::optional<std::string> overrideName = options ? (*options)["override"].template get<sol::optional<std::string>>() : sol::nullopt;
        if ((isBase && !argc) || (argc && (*argc < 0 || *argc > 64)) || !callback.valid())
            throw std::invalid_argument("hook requires a function and argc between 0 and 64");
        auto hook = std::make_shared<LuaStateImpl::Hook>();
        if (argc) hook->argc = static_cast<unsigned int>(*argc);
        hook->callback = std::move(callback);
        hook->overrideName = overrideName.value_or("");
        hook->sequence = ++luaState->sequence;
        hook->source = luaState->source;
        return std::pair{NormalizeLuaHookName(name.substr(0, bang), name.substr(bang + 1)), hook};
    };
    sol::table torito = luaState->lua.create_named_table("torito");
    torito.set_function("hook", [this, makeHook](const std::string& name, sol::table options, sol::protected_function callback) {
        auto [key, hook] = makeHook(name, options, std::move(callback), true);
        // A replaced base keeps its hook_<Name> override point
        if (auto it = luaState->hooks.find(key); it != luaState->hooks.end() && hook->overrideName.empty())
            hook->overrideName = it->second->overrideName;
        luaState->hooks.insert_or_assign(key, std::move(hook));
    });
    torito.set_function("wrap", sol::overload(
        [this, makeHook](const std::string& name, sol::protected_function callback) {
            auto [key, hook] = makeHook(name, sol::nullopt, std::move(callback), false);
            luaState->wraps.emplace(key, std::move(hook));
        },
        [this, makeHook](const std::string& name, sol::table options, sol::protected_function callback) {
            auto [key, hook] = makeHook(name, options, std::move(callback), false);
            luaState->wraps.emplace(key, std::move(hook));
        }));
    // Stateless conversion keeps large guest buffers within the Lua instruction budget.
    torito.set_function("base64_encode", [](const std::string& bytes) {
        static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve((bytes.size() + 2) / 3 * 4);
        for (size_t i = 0; i < bytes.size(); i += 3) {
            const auto a = static_cast<uint8_t>(bytes[i]);
            const auto b = i + 1 < bytes.size() ? static_cast<uint8_t>(bytes[i + 1]) : 0;
            const auto c = i + 2 < bytes.size() ? static_cast<uint8_t>(bytes[i + 2]) : 0;
            const uint32_t value = (a << 16) | (b << 8) | c;
            out += alphabet[(value >> 18) & 63];
            out += alphabet[(value >> 12) & 63];
            out += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
            out += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
        }
        return out;
    });
    // Case mapping of UTF-16LE bytes with the same tables as the C++ locale hooks
    torito.set_function("map_case", [](const std::string& bytes, bool upper) {
        std::vector<WChar> source(bytes.size() / 2);
        std::memcpy(source.data(), bytes.data(), source.size() * sizeof(WChar));
        std::vector<WChar> mapped(source.size());
        if (!source.empty())
            ::LCMapStringEx(nullptr, upper ? LCMAP_UPPERCASE : LCMAP_LOWERCASE, source.data(), static_cast<int>(source.size()),
                mapped.data(), static_cast<int>(mapped.size()), nullptr, nullptr, 0);
        return std::string(reinterpret_cast<const char*>(mapped.data()), mapped.size() * sizeof(WChar));
    });
    torito["CAT"] = luaState->lua.create_table_with(
        "NONE", CATEGORY_NONE, "FILE", CATEGORY_FILE, "PROCESS", CATEGORY_PROCESS, "THREAD", CATEGORY_THREAD,
        "MODULE", CATEGORY_MODULE, "MEMORY", CATEGORY_MEMORY, "HANDLE", CATEGORY_HANDLE, "REGISTRY", CATEGORY_REGISTRY,
        "NETWORK", CATEGORY_NETWORK, "SYNC", CATEGORY_SYNC, "ANTI_ANALYSIS", CATEGORY_ANTI_ANALYSIS,
        "SERVICE", CATEGORY_SERVICE, "WINDOW", CATEGORY_WINDOW);

	// Setup user bindings
	luaState->lua.new_usertype<WindowsProcess>("WindowsProcess",

		/**
		 * @brief Retrieves the value of a function argument based on its index (0-indexed).
		 */
		// Lua integers are signed; 64-bit guest values retain their bit pattern.
        "get_arg", [](WindowsProcess& proc, uint32_t index) { return std::bit_cast<int64_t>(proc.GetFunctionArgument(index)); },
        // DWORD arguments have undefined upper bits in x64 slots.
        "get_arg32", [](WindowsProcess& proc, uint32_t index) { return static_cast<uint32_t>(proc.GetFunctionArgument(index)); },
        "set_arg", [](WindowsProcess& proc, uint32_t index, int64_t value) { proc.SetFunctionArgument(index, static_cast<uint64_t>(value)); },
        "original", [](WindowsProcess& proc) { return proc.CallOriginalHook(); },
        "read_wstring", [](WindowsProcess& proc, uint64_t addr, size_t maxLen) {
            return Utils::WStringToString(proc.ReadNullTerminatedWString(addr, maxLen));
        },
        "log_hook", [](WindowsProcess& proc, int category, const std::string& message) {
            proc.LogProcess(LogLevel::CodeHook, message, category);
        },
        "dump_memory", [](WindowsProcess& proc, uint64_t addr, uint64_t size, const std::string& reason) {
            proc.DispatchMemoryDump(addr, size, reason);
        },
        "telemetry", [](WindowsProcess& proc, int category, const std::string& description, sol::table fields, sol::optional<uint64_t> addr) {
            nlohmann::json detail = nlohmann::json::object();
            for (const auto& pair : fields) {
                std::string key = pair.first.as<std::string>();
                sol::object value = pair.second;
                switch (value.get_type()) {
                    case sol::type::string: detail[key] = value.as<std::string>(); break;
                    case sol::type::number: detail[key] = value.as<int64_t>(); break;
                    case sol::type::boolean: detail[key] = value.as<bool>(); break;
                    default: throw std::invalid_argument("telemetry fields must be strings, integers or booleans");
                }
            }
            proc.DispatchTelemetry(category, description, detail.dump(), addr.value_or(0));
        },

		/**
		 * @brief Logs a message to the emulation execution trace with the CodeHook log level.
		 */
		"log", [](WindowsProcess& proc, const std::string& msg) {
			proc.LogProcess(LogLevel::CodeHook, msg);
		},

		/**
		 * @brief Reads bytes from memory and returns them as a binary string.
		 */
		"read_bytes", [](WindowsProcess& proc, uint64_t addr, size_t count) -> std::string {
			if (!proc.GetEngine() || count == 0 || count > kMaxLuaMemoryReadBytes) return {};
			try {
				auto bytes = proc.GetEngine()->ReadMemory(addr, count);
				return std::string(bytes.begin(), bytes.end());
			} catch (const std::exception&) {
				return {};
			}
		},

		/**
		 * @brief Reads a null-terminated string from memory up to max_len bytes.
		 */
		"read_string", [](WindowsProcess& proc, uint64_t addr, size_t max_len) -> std::string {
			if (!proc.GetEngine()) return {};
			try {
				return proc.ReadNullTerminatedString(addr, max_len);
			} catch (const std::exception&) {
				return {};
			}
		},

		/**
		 * @brief Reads a 32-bit unsigned integer from memory.
		 */
		"read_u32", [](WindowsProcess& proc, uint64_t addr) -> uint32_t {
			if (!proc.GetEngine()) return 0;
			try {
				return proc.GetEngine()->ReadMemory<uint32_t>(addr);
			} catch (const std::exception&) {
				return 0;
			}
		},

		/**
		 * @brief Reports whether the process runs x64 code.
		 */
		"is_64", &WindowsProcess::Is64Mode,

		/**
		 * @brief Sets the thread's last error value.
		 */
		"set_last_error", [](WindowsProcess& proc, uint32_t error) { proc.lastError = error; },

		/**
		 * @brief Sets the return value of the hooked API (overwrites EAX/RAX register).
		 */
		"set_return", [](WindowsProcess& proc, uint64_t val) {
			if (!proc.GetEngine()) return;
			try {
				proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), val);
			} catch (const std::exception& e) {
				proc.LogProcess(LogLevel::Error, std::format("Lua set_return error: {}", e.what()));
			}
		},

		/**
		 * @brief Writes a binary string to memory.
		 */
        // A silent, stateless write for hooks whose C++ implementations ignore write failures.
        "try_write_bytes", [](WindowsProcess& proc, uint64_t addr, const std::string& bytes) -> bool {
            try {
                proc.GetEngine()->WriteMemory(addr, std::vector<uint8_t>(bytes.begin(), bytes.end()));
                return true;
            } catch (const std::exception&) { return false; }
        },
        "try_write_u32", [](WindowsProcess& proc, uint64_t addr, uint32_t value) -> bool {
            try {
                proc.GetEngine()->WriteMemory<uint32_t>(addr, value);
                return true;
            } catch (const std::exception&) { return false; }
        },

		"write_bytes", [](WindowsProcess& proc, uint64_t addr, const std::string& bytes) -> bool {
			if (!proc.GetEngine()) return false;
			try {
				proc.GetEngine()->WriteMemory(addr, std::vector<uint8_t>(bytes.begin(), bytes.end()));
				return true;
			} catch (const std::exception& e) {
				proc.LogProcess(LogLevel::Error, std::format("Lua write_bytes error: {}", e.what()));
				return false;
			}
		},

		/**
		 * @brief Writes a 32-bit unsigned integer to memory.
		 */
		"write_u32", [](WindowsProcess& proc, uint64_t addr, uint32_t val) -> bool {
			if (!proc.GetEngine()) return false;
			try {
				proc.GetEngine()->WriteMemory<uint32_t>(addr, val);
				return true;
			} catch (const std::exception& e) {
				proc.LogProcess(LogLevel::Error, std::format("Lua write_u32 error: {}", e.what()));
				return false;
			}
		},

		/**
		 * @brief Reads a 64-bit unsigned integer from memory.
		 */
		"read_u64", [](WindowsProcess& proc, uint64_t addr) -> int64_t {
			if (!proc.GetEngine()) return 0;
			try {
				return std::bit_cast<int64_t>(proc.GetEngine()->ReadMemory<uint64_t>(addr));
			} catch (const std::exception&) {
				return 0;
			}
		},

		/**
		 * @brief Writes a 64-bit unsigned integer to memory.
		 */
		"write_u64", [](WindowsProcess& proc, uint64_t addr, int64_t val) -> bool {
			if (!proc.GetEngine()) return false;
			try {
				proc.GetEngine()->WriteMemory<uint64_t>(addr, static_cast<uint64_t>(val));
				return true;
			} catch (const std::exception& e) {
				proc.LogProcess(LogLevel::Error, std::format("Lua write_u64 error: {}", e.what()));
				return false;
			}
		},

		/**
		 * @brief Reads a named general-purpose register (e.g.
		 */
		"get_register", [](WindowsProcess& proc, const std::string& name) -> std::optional<uint64_t> {
			RegId id;
			if (!proc.GetEngine() || !ResolveLuaRegisterName(name, id)) return std::nullopt;
			try {
				return proc.GetEngine()->ReadRegister<uint64_t>(proc.GetModeRegister(id));
			} catch (const std::exception&) {
				return std::nullopt;
			}
		},

		/**
		 * @brief Writes a named general-purpose register.
		 * @return True if the name was recognized and the write applied, false otherwise.
		 */
		"set_register", [](WindowsProcess& proc, const std::string& name, uint64_t value) -> bool {
			RegId id;
			if (!proc.GetEngine() || !ResolveLuaRegisterName(name, id)) return false;
			try {
				proc.GetEngine()->WriteRegister(proc.GetModeRegister(id), value);
				return true;
			} catch (const std::exception&) {
				return false;
			}
		},

		/**
		 * @brief Decodes the instruction at addr, for scripts that want to inspect code shape (e.g.
		 * @return A table {mnemonic, operands, length, is_call, is_conditional_branch, is_unconditional_branch}, or {error = "..."} if decoding failed.
		 */
		"decode_instruction", [](WindowsProcess& proc, uint64_t addr, sol::this_state ts) -> sol::table {
			sol::state_view lua(ts);
			sol::table result = lua.create_table();
			if (!proc.capstoneEngine || !proc.GetEngine()) { result["error"] = "no disassembler for this process"; return result; }
			try {
				std::vector<uint8_t> bytes = proc.GetEngine()->ReadMemory(addr, 15);
				DecodedInstruction decoded;
				if (!proc.capstoneEngine->DecodeInstruction(bytes, addr, decoded)) { result["error"] = "decode failed"; return result; }
				result["mnemonic"] = decoded.mnemonic;
				result["operands"] = decoded.operands;
				result["length"] = decoded.byteSize;
				result["is_call"] = decoded.isCall;
				result["is_conditional_branch"] = decoded.isConditionalBranch;
				result["is_unconditional_branch"] = decoded.isUnconditionalBranch;
			} catch (const std::exception& e) {
				result["error"] = e.what();
			}
			return result;
		},

		/**
		 * @brief Scans a block of guest memory against whatever scanner the host registered via SetYaraScanCallback (normally real YARA rules).
		 * @param addr Guest address to start scanning from.
		 * @param size Number of bytes to read and scan.
		 * @return An array table of {rule, description, technique, tags}, or an empty table if nothing matched or no scanner is registered (never nil — always safe to iterate).
		 */
		"yara_scan", [](WindowsProcess& proc, uint64_t addr, uint64_t size, sol::this_state ts) -> sol::table {
			sol::state_view lua(ts);
			sol::table result = lua.create_table();
			if (!proc.windowsSystem || !proc.windowsSystem->yaraScanCallback || !proc.GetEngine()) return result;
			if (size == 0 || size > kMaxLuaMemoryReadBytes) return result;

			try {
				std::vector<uint8_t> bytes = proc.GetEngine()->ReadMemory(addr, size);
				std::string matchesJson = proc.windowsSystem->yaraScanCallback(
					bytes.data(), bytes.size());

				auto parsed = nlohmann::json::parse(matchesJson, nullptr, false);
				if (parsed.is_discarded() || !parsed.is_array()) return result;

				int i = 1;
				for (const auto& match : parsed) {
					sol::table entry = lua.create_table();
					entry["rule"] = match.value("rule", "");
					entry["description"] = match.value("description", "");
					entry["technique"] = match.value("technique", "");
					sol::table tags = lua.create_table();
					int t = 1;
					for (const auto& tag : match.value("tags", nlohmann::json::array())) {
						if (tag.is_string()) tags[t++] = tag.get<std::string>();
					}
					entry["tags"] = tags;
					result[i++] = entry;
				}
			} catch (const std::exception& e) {
				proc.LogProcess(LogLevel::Error, std::format("Lua yara_scan error: {}", e.what()));
			}
			return result;
		},

		/**
		 * @brief Lists every open handle in the system-wide handle table.
		 * @return An array table of {handle, name, type}.
		 */
		"list_handles", [](WindowsProcess& proc, sol::this_state ts) -> sol::table {
			sol::state_view lua(ts);
			sol::table result = lua.create_table();
			int i = 1;
			for (const auto& h : proc.windowsSystem->GetHandles()) {
				sol::table entry = lua.create_table();
				entry["handle"] = h.handle;
				entry["name"] = h.name;
				entry["type"] = h.type;
				result[i++] = entry;
			}
			return result;
		},

		/**
		 * @brief Lists every emulated process, real spawned ones only (not the fake OpenProcess-target entries in knownSystemProcesses, which have no thread/parent data worth exposing).
		 * @return An array table of {pid, parent_pid, thread_count}.
		 */
		"list_processes", [](WindowsProcess& proc, sol::this_state ts) -> sol::table {
			sol::state_view lua(ts);
			sol::table result = lua.create_table();
			int i = 1;
			for (const auto& [pid, p] : proc.windowsSystem->processes) {
				sol::table entry = lua.create_table();
				entry["pid"] = pid;
				entry["parent_pid"] = p->processInfo.parentPid;
				entry["thread_count"] = p->threads.size();
				result[i++] = entry;
			}
			return result;
		},

		/**
		 * @brief Lists this process's threads.
		 * @return An array table of {tid}.
		 */
		"list_threads", [](WindowsProcess& proc, sol::this_state ts) -> sol::table {
			sol::state_view lua(ts);
			sol::table result = lua.create_table();
			int i = 1;
			for (const auto& [tid, t] : proc.threads) {
				sol::table entry = lua.create_table();
				entry["tid"] = tid;
				result[i++] = entry;
			}
			return result;
		},

		/**
		 * @brief Lists every VFS-mapped file.
		 * @return An array table of {virtual_path, was_written}.
		 */
		"list_files", [](WindowsProcess& proc, sol::this_state ts) -> sol::table {
			sol::state_view lua(ts);
			sol::table result = lua.create_table();
			int i = 1;
			for (const auto& [path, file] : proc.windowsSystem->mappedFiles) {
				sol::table entry = lua.create_table();
				entry["virtual_path"] = file.virtualPath;
				entry["was_written"] = file.wasWritten;
				result[i++] = entry;
			}
			return result;
		},

		/**
		 * @brief Checks whether a registry key exists in the virtual hive.
		 */
		"registry_key_exists", [](WindowsProcess& proc, const std::string& path) {
			return proc.windowsSystem->systemInfo.registry.KeyExists(path);
		},

		/**
		 * @brief Reads a named value from an existing registry key.
		 * @return The value data as a binary string, or nil if the key/value doesn't exist.
		 */
		"registry_read_value", [](WindowsProcess& proc, const std::string& keyPath, const std::string& valueName) -> std::optional<std::string> {
			uint32_t type = 0;
			std::vector<uint8_t> data;
			if (!proc.windowsSystem->systemInfo.registry.QueryValue(keyPath, valueName, type, data)) return std::nullopt;
			return std::string(data.begin(), data.end());
		},

		/**
		 * @brief Adds a code breakpoint at addr (system-wide — same table the debugger uses).
		 */
		"add_code_breakpoint", [](WindowsProcess& proc, uint64_t addr) { proc.windowsSystem->AddCodeBreakpoint(addr); },

		/**
		 * @brief Removes a previously added code breakpoint.
		 */
		"remove_code_breakpoint", [](WindowsProcess& proc, uint64_t addr) { proc.windowsSystem->RemoveCodeBreakpoint(addr); },

		/**
		 * @brief Adds an API breakpoint (system-wide — same table the debugger uses).
		 */
		"add_api_breakpoint", [](WindowsProcess& proc, const std::string& moduleName, const std::string& apiName) {
			proc.windowsSystem->AddApiBreakpoint(moduleName, apiName);
		},

		/**
		 * @brief Removes a previously added API breakpoint.
		 */
		"remove_api_breakpoint", [](WindowsProcess& proc, const std::string& moduleName, const std::string& apiName) {
			proc.windowsSystem->RemoveApiBreakpoint(moduleName, apiName);
		},

		/**
		 * @brief Captures a full engine snapshot into a script-private integer-keyed slot (independent of any host-managed snapshot storage).
		 * @return ok, id (0 if !ok), error_message (empty if ok).
		 */
		"take_snapshot", [](WindowsProcess& proc) -> std::tuple<bool, int, std::string> {
			try {
				EngineSnapshot snapshot = proc.windowsSystem->CaptureSnapshot();
				constexpr size_t kMaxLuaSnapshots = 20;
				if (proc.windowsSystem->luaSnapshots.size() >= kMaxLuaSnapshots) {
					proc.windowsSystem->luaSnapshots.erase(proc.windowsSystem->luaSnapshots.begin());
				}
				int id = proc.windowsSystem->nextLuaSnapshotId++;
				proc.windowsSystem->luaSnapshots[id] = std::make_unique<EngineSnapshot>(std::move(snapshot));
				return {true, id, ""};
			} catch (const std::exception& e) {
				return {false, 0, std::string(e.what())};
			}
		},

		/**
		 * @brief Restores a snapshot previously captured by take_snapshot().
		 * @return ok, error_message (empty if ok).
		 */
		"restore_snapshot", [](WindowsProcess& proc, int id) -> std::tuple<bool, std::string> {
			auto it = proc.windowsSystem->luaSnapshots.find(id);
			if (it == proc.windowsSystem->luaSnapshots.end()) {
				return {false, "no snapshot with that id"};
			}
			try {
				proc.windowsSystem->ApplySnapshot(*it->second);
				return {true, ""};
			} catch (const std::exception& e) {
				return {false, std::string(e.what())};
			}
		},

		/**
		 * @brief Requests a pause, closing the reachability gap take_snapshot()/restore_snapshot() otherwise have from inside a hook: hook_<ApiName> dispatch (CheckLuaOverride) runs synchronously while the engine is actively executing, so IsPaused() can never be true inside a hook by construction, and the two snapshot primitives above always decline with "must be paused" as a result.
		 * @return ok, error_message (empty if ok) — false (not a thrown error) if already paused, so a script can check the result rather than needing pcall.
		 */
		"pause", [](WindowsProcess& proc) -> std::tuple<bool, std::string> {
			try {
				if (proc.windowsSystem->IsPaused()) {
					return {false, "engine is already paused"};
				}
				proc.windowsSystem->Pause();
				return {true, ""};
			} catch (const std::exception& e) {
				return {false, std::string(e.what())};
			}
		}
	);

	// Expose proc instance to lua environment
	luaState->lua["proc"] = this;

	*static_cast<LuaBudgets**>(lua_getextraspace(luaState->lua.lua_state())) = &luaState->budgets;

	// Construct the UnicornEngine and CapstoneEngine pointers with the appropriate mode
	unicornEngine = std::make_unique<UnicornEngine>(is64 ? UC_MODE_64 : UC_MODE_32);
	unicornEngine->SetBudgetOwner(windowsSystem);
	capstoneEngine = std::make_unique<CapstoneEngine>(is64 ? CS_MODE_64 : CS_MODE_32);

	// Set the process and parent PID
	this->processPid = processPid;
	processInfo.parentPid = parentPid;

	// Set the current architecture
	processInfo.is64 = is64;

		// Initialize the user memory allocator. The kernel memory allocator is system-wide, owned
		// by WindowsSystem::windowsKernel rather than per-process — see WindowsKernel.hpp
	if (is64) {
		processInfo.userAllocator = std::make_unique<MemoryAllocator>(kUserSpaceBase, kUserSpaceLimit64);
	} else {
		processInfo.userAllocator = std::make_unique<MemoryAllocator>(kUserSpaceBase, kUserSpaceLimit32);
	}

	windowsSystem->windowsKernel.EnsureDecoyProcessListSeeded(*windowsSystem, *unicornEngine);

// Enable tracing if requested
	if (disassembly)
		EnableDisassembly();

	unpackDetector = std::make_unique<UnpackDetector>(*this);
	unpackDetector->SetPauseOnUnpack(windowsSystem->pauseOnUnpackEnabled);
	unpackDetector->SetStopOnUnpack(windowsSystem->stopOnUnpackEnabled);

	exceptionUnwinder = std::make_unique<ExceptionUnwinder>(*this);
	moduleLoader = std::make_unique<ModuleLoader>(*this);

    for (const auto& [name, source] : windowsSystem->systemInfo.builtinLuaHooks) {
        luaState->source = name;
        LuaInvocationBudget budget(luaState->lua.lua_state(), luaState->budgets);
        luaState->lua.script(source, name);
    }

    luaState->source.clear();
	// Execute the user's Lua script only after all process subsystems are initialized
	if (!currentLuaScript.empty()) {
		if (!allowUnsafeLua && currentLuaScript[0] == '\x1b') {
			LogProcess(LogLevel::Error, "Lua compilation error: binary bytecode chunks are disabled when allowUnsafeLuaLibs is false");
		} else {
			try {
				LuaInvocationBudget budget(luaState->lua.lua_state(), luaState->budgets);
				luaState->lua.script(currentLuaScript);
			} catch (const sol::error& e) {
				LogProcess(LogLevel::Error, std::format("Lua compilation error: {}", e.what()));
			} catch (const std::exception& e) {
				LogProcess(LogLevel::Error, std::format("Lua initialization error: {}", e.what()));
			}
		}
	}
};

/**
 * @brief Lists Lua base hooks and wrap layers with their source scripts.
 * @return Base and wrap registrations mapped to source names.
 */
std::pair<std::map<std::string, std::string>, std::multimap<std::string, std::string>>
WindowsProcess::GetLuaHookRegistrations() const {
    std::map<std::string, std::string> bases;
    std::multimap<std::string, std::string> wraps;
    for (const auto& [name, hook] : luaState->hooks) bases.emplace(name, hook->source);
    for (const auto& [name, hook] : luaState->wraps) wraps.emplace(name, hook->source);
    return {std::move(bases), std::move(wraps)};
}

/**
 * @brief Releases the Lua state before the execution engines.
 */
WindowsProcess::~WindowsProcess() {
	// Tear down Lua before Unicorn/Capstone engines so finalizers cannot touch destroyed engines
	luaState.reset();
}

/**
 * @brief Adds an entry to the LDR module list.
 * @param name The name of the module.
 * @param base The base address of the module.
 * @param size The size of the module.
 * @param ldrHeadAddress The address of the LDR list head.
 * @param is64 Whether the module is 64-bit or not.
 */
void WindowsProcess::AddLdrEntry(const std::string& name, uint64_t base, uint32_t size, uint64_t ldrHeadAddress, bool is64) {
	moduleLoader->AddLdrEntry(name, base, size, ldrHeadAddress, is64);
}

/**
 * @brief Invokes the next pending function pointer in the _initterm/_initterm_e table, or emulates the return to the original caller once the table is exhausted.
 */
void WindowsProcess::AdvanceInitTerm() {
	auto& state = processInfo.initTermState;
	uint64_t ptrSize = Is64Mode() ? 8 : 4;

	while (state.current < state.end) {
		uint64_t funcPtr = Is64Mode()
			? unicornEngine->ReadMemory<uint64_t>(state.current)
			: static_cast<uint64_t>(unicornEngine->ReadMemory<uint32_t>(state.current));
		state.current += ptrSize;

		if (funcPtr == 0) continue; // Padding slot, not a real initializer

		uint64_t retTrap = static_cast<uint64_t>(MagicTrap::InitTermReturn);

		if (Is64Mode()) {
			uint64_t sp = unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RSP);
			sp &= ~0xFULL;
			sp -= 32; // Shadow space
			sp -= 8;
			unicornEngine->WriteMemory<uint64_t>(sp, retTrap);
			unicornEngine->WriteRegister(UC_X86_REG_RSP, sp);
			unicornEngine->WriteRegister(UC_X86_REG_RIP, funcPtr);
		} else {
			uint32_t sp = unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP);
			sp -= 4;
			unicornEngine->WriteMemory<uint32_t>(sp, static_cast<uint32_t>(retTrap));
			unicornEngine->WriteRegister(UC_X86_REG_ESP, sp);
			unicornEngine->WriteRegister(UC_X86_REG_EIP, static_cast<uint32_t>(funcPtr));
		}

		return;
	}

	if (state.isE)
		unicornEngine->WriteRegister(GetModeRegister(RegId::AX), static_cast<uint64_t>(0));

	if (Is64Mode()) {
		unicornEngine->WriteRegister(UC_X86_REG_RSP, state.callerStackAfterReturn);
		unicornEngine->WriteRegister(UC_X86_REG_RIP, state.callerReturnAddr);
	} else {
		unicornEngine->WriteRegister(UC_X86_REG_ESP, static_cast<uint32_t>(state.callerStackAfterReturn));
		unicornEngine->WriteRegister(UC_X86_REG_EIP, static_cast<uint32_t>(state.callerReturnAddr));
	}
}

/**
 * @brief Allocate memory on the heap.
 * @param heapHandle The address of the heap base.
 * @param size The size of the heap.
 * @return The address of the allocated memory.
 */
uint64_t WindowsProcess::AllocateFromHeap(uint64_t heapHandle, uint64_t size) {
	// x64
	if (Is64Mode())
		return heapManager64->Allocate(heapHandle, size);

	// x86
	return heapManager32->Allocate(heapHandle, size);
}

/**
 * @brief Physically writes every register in a CONTEXT64 back to the CPU, mirroring RtlRestoreContext.
 * @param context The CONTEXT64 to apply.
 */
void WindowsProcess::ApplyCONTEXT(const CONTEXT64& context) {
	exceptionUnwinder->ApplyCONTEXT(context);
}

/**
 * @brief Physically writes every register in a CONTEXT32 (GPRs, EIP, EFlags, MxCsr, XMM0-7) back to the CPU, the WOW64 counterpart to ApplyCONTEXT.
 * @param context The CONTEXT32 to apply.
 */
void WindowsProcess::ApplyCONTEXT32(const CONTEXT32& context) {
	exceptionUnwinder->ApplyCONTEXT32(context);
}

/**
 * @brief Applies base relocation to the loaded process image.
 * @param peInfo The PEInfo struct of the PE to relocate.
 */
void WindowsProcess::ApplyRelocation(PEInfo& peInfo) {
	moduleLoader->ApplyRelocation(peInfo);
}

/**
 * @brief Restores this process's full state (registers, memory, heap metadata, ProcessInfo, and every thread) from a snapshot taken by CaptureSnapshot().
 * @param snapshot The snapshot to restore from.
 */
void WindowsProcess::ApplySnapshot(const ProcessSnapshot& snapshot) {
	GetEngine()->RestoreState(snapshot.engineState);

	if (heapManager32) heapManager32->ApplySnapshot(snapshot.heapManager32);
	if (heapManager64) heapManager64->ApplySnapshot(snapshot.heapManager64);
	if (processInfo.userAllocator) processInfo.userAllocator->ApplySnapshot(snapshot.userAllocator);

	processInfo = snapshot.processInfo;

	currentThreadId = snapshot.currentThreadId;

	for (auto it = threads.begin(); it != threads.end(); ) {
		auto snapIt = snapshot.threads.find(it->first);

		if (snapIt == snapshot.threads.end()) {
			it = threads.erase(it);
		} else {
			bool isActiveThread = (it->first == currentThreadId);
			it->second->ApplySnapshot(snapIt->second, isActiveThread);
			++it;
		}
	}

	// Re-create any thread that existed at capture time but exited/disappeared before restore
	for (const auto& [tid, threadSnap] : snapshot.threads) {
		if (threads.find(tid) == threads.end()) {
			auto restoredThread = std::make_unique<WindowsThread>(this, tid);
			restoredThread->ApplySnapshot(threadSnap, tid == currentThreadId);
			threads.emplace(tid, std::move(restoredThread));
		}
	}
}

/**
 * @brief Synchronously calls an x64 SEH/C++ EH funclet (filter, __finally, __except body, catch body) on the current thread's stack and returns its RAX result, leaving CPU state exactly as it was before the call (funclets are ABI-compliant callees, so only RSP/RBP need restoring).
 * @param funcletAddr The absolute address of the funclet to call.
 * @param rcx The value to pass in RCX (meaning depends on the funclet kind - see callers).
 * @param rdx The value to pass in RDX (0 if unused).
 * @param r8 The value to pass in R8 (0 if unused).
 * @return The funclet's return value (RAX).
 */
uint64_t WindowsProcess::CallFunclet(uint64_t funcletAddr, uint64_t rcx, uint64_t rdx, uint64_t r8) {
	return exceptionUnwinder->CallFunclet(funcletAddr, rcx, rdx, r8);
}

/**
 * @brief Synchronously calls an x86 SEH/C++ EH funclet (unwind-map cleanup action, catch body, or a thiscall copy constructor) and returns its EAX result, restoring ESP/EBP afterward.
 * @param funcletAddr The absolute address of the funclet to call.
 * @param ebpValue EBP to set for the call (the frame base dtor/catch bodies address locals through), 0 to leave EBP unchanged.
 * @param ecx The value to pass in ECX (thiscall this-pointer; 0 if unused).
 * @param stackArgs Arguments to push right-to-left before the call, cdecl-style (empty for a no-arg call).
 * @return The funclet's return value (EAX).
 */
uint32_t WindowsProcess::CallFunclet32(uint64_t funcletAddr, uint32_t ebpValue, uint32_t ecx, const std::vector<uint32_t>& stackArgs) {
	return exceptionUnwinder->CallFunclet32(funcletAddr, ebpValue, ecx, stackArgs);
}

/**
 * @brief Calls a guest callback through the exception unwinder.
 * @param callback Guest callback address.
 * @param args Arguments passed to the callback.
 * @param escaped Receives whether execution escaped, if supplied.
 * @return The callback result.
 */
uint64_t WindowsProcess::CallGuestCallback(uint64_t callback, const std::vector<uint64_t>& args, bool* escaped) {
	return exceptionUnwinder->CallGuestCallback(callback, args, escaped);
}

/**
 * @brief Delivers queued APCs while the thread is running.
 * @param thread Thread whose APC queue is drained.
 */
void WindowsProcess::DeliverPendingApcs(WindowsThread* thread) {
	if (!thread || thread->apcExecuting) return;
	while (!thread->apcQueue.empty() && thread->status == ThreadStatus::Running) {
		auto apc = thread->apcQueue.front();
		thread->apcQueue.pop_front();
		thread->apcExecuting = true;
		CallGuestCallback(apc.routine, {apc.context});
		thread->apcExecuting = false;
	}
}

/**
 * @brief Combines thread-specific and process-wide hook chains.
 * @param hookType Hook type to collect.
 * @param threadId Thread whose hooks run first.
 * @return Hook handles in dispatch order.
 */
std::vector<uint32_t> WindowsProcess::BuildHookChain(int32_t hookType, uint32_t threadId) {
	std::vector<uint32_t> chain;

	if (auto it = hookChains.find({ threadId, hookType }); it != hookChains.end())
		chain.insert(chain.end(), it->second.begin(), it->second.end());

	// The process-wide (threadId 0) chain always runs after the thread-scoped one, and isn't
	// re-appended when threadId is already 0 (that's the same chain, not a second one)
	if (threadId != 0) {
		if (auto it = hookChains.find({ 0u, hookType }); it != hookChains.end())
			chain.insert(chain.end(), it->second.begin(), it->second.end());
	}

	return chain;
}

/**
 * @brief Installs a kernel hook callback into this process's fastLookup dispatch table.
 * @param addr The trampoline guest address to bind.
 * @param cb The C++ callback.
 * @param dllName The DLL name for the DispatchEntry record.
 * @param funcName The function name for the DispatchEntry record.
 */
void WindowsProcess::InstallKernelHookCallback(uint64_t addr, CodeHookCallback cb, std::string dllName, std::string funcName) {
    HookInfo::DispatchEntry entry;
    entry.callback = std::move(cb);
    entry.dllName  = std::move(dllName);
    entry.funcName = std::move(funcName);
    processInfo.hookInfo64.fastLookup[addr] = std::move(entry);
}

/**
 * @brief Invokes the first hook in the applicable chain.
 * @param hookType Hook type to invoke.
 * @param threadId Thread whose hooks are selected.
 * @param args Arguments passed to the hook.
 * @return The hook result, or zero if no valid hook exists.
 */
uint64_t WindowsProcess::InvokeHookChain(int32_t hookType, uint32_t threadId, const std::vector<uint64_t>& args) {
	std::vector<uint32_t> chain = BuildHookChain(hookType, threadId);
	if (chain.empty()) return 0;

	Handle* h = windowsSystem->GetHandle(chain[0]);
	if (!h || h->type != Handle::Type::Hook || !h->payload) return 0;
	auto* hookState = reinterpret_cast<HookState*>(h->payload);

	activeHookCalls.push_back({ 0, hookType, threadId });
	uint64_t result = CallGuestCallback(hookState->hookProc, args);
	activeHookCalls.pop_back();
	return result;
}

/**
 * @brief Captures this process's full state: registers + memory (via UnicornEngine::SaveState), both HeapManagers' metadata, both MemoryAllocators, a full ProcessInfo value copy, and every thread (registers + plain-data fields).
 * @return The captured snapshot.
 */
ProcessSnapshot WindowsProcess::CaptureSnapshot() {
	ProcessSnapshot snapshot;

	snapshot.engineState = GetEngine()->SaveState();

	if (heapManager32) snapshot.heapManager32 = heapManager32->CaptureSnapshot();
	if (heapManager64) snapshot.heapManager64 = heapManager64->CaptureSnapshot();
	if (processInfo.userAllocator) snapshot.userAllocator = processInfo.userAllocator->CaptureSnapshot();

	snapshot.processInfo = processInfo;
	snapshot.currentThreadId = currentThreadId;

	for (auto& [tid, thread] : threads) {
		bool isActiveThread = (tid == currentThreadId);
		snapshot.threads[tid] = thread->CaptureSnapshot(isActiveThread);
	}

	return snapshot;
}

/**
 * @brief Checks if a Lua override exists and executes it.
 * @param hookName The name of the Lua hook.
 * @return true if the hook was overridden, false otherwise.
 */
bool WindowsProcess::CheckLuaOverride(const std::string& hookName) {
    if (!luaState || currentLuaScript.empty()) return false;
    
    sol::optional<sol::protected_function> maybe_hook = luaState->lua[hookName];
    if (maybe_hook) {
        try {
            sol::protected_function hook = maybe_hook.value();
            LuaInvocationBudget budget(luaState->lua.lua_state(), luaState->budgets);
            sol::protected_function_result result = hook(this);
            if (result.valid()) {
                if (result.return_count() > 0 && result.get_type() == sol::type::boolean)
                    return result.get<bool>();
                return false;
            } else {
                sol::error err = result;
                LogProcess(LogLevel::Error, std::format("Lua runtime error in {}: {}", hookName, err.what()));
            }
        } catch (const std::exception& e) {
            LogProcess(LogLevel::Error, std::format("Lua exception in {}: {}", hookName, e.what()));
        }
    }
    return false;
}

/**
 * @brief Creates a new thread within the process, allocating its stack, TEBs, and initializing context.
 * @param startAddress The entry point address for the new thread.
 * @param lpParameter User-defined parameter passed to the thread.
 * @return The generated Thread ID (TID).
 */
uint32_t WindowsProcess::CreateThread(uint64_t startAddress, uint64_t lpParameter) {
	std::lock_guard<std::recursive_mutex> lock(windowsSystem->executionMutex);

	uint32_t newTid = WindowsSystem::GenerateRandomId();
	auto newThread = std::make_unique<WindowsThread>(this, newTid);

	// Allocate a unique stack portion for the thread
	uint64_t stackStride = kDefaultThreadStackSize + kThreadStackGuardGap;
	uint64_t stackOffset = threads.size() * stackStride;

	uint64_t stackBase32 = processInfo.config.stack32.base - stackOffset;
	uint64_t stackBase64 = processInfo.config.stack64.base - stackOffset;

	newThread->stackInfo32.base = stackBase32;
	newThread->stackInfo32.size = kDefaultThreadStackSize;

	newThread->stackInfo64.base = stackBase64;
	newThread->stackInfo64.size = kDefaultThreadStackSize;

	// Allocate stack memory
	SetupStack(newThread->stackInfo32);
	SetupStack(newThread->stackInfo64);

	uint64_t t64 = heapManager64->Allocate(processInfo.config.heap.address64, sizeof(TEB64));
	uint32_t t32 = static_cast<uint32_t>(heapManager32->Allocate(processInfo.config.heap.address32, 0x1000));
	if (!t64 || !t32)
		throw WindowsProcessException("CreateThread: heap exhausted allocating TEB.");

	newThread->tebAddress32 = t32;
	newThread->tebAddress64 = t64;

	uint64_t rsp = stackBase64 - kShadowSpaceReserve64;
	uint32_t esp = static_cast<uint32_t>(stackBase32) - 8;

	// Save the stack pointer
	newThread->currentRsp = rsp;
	newThread->currentEsp = esp;

	unicornEngine->WriteRegister(GetModeRegister(RegId::SP), Is64Mode() ? rsp : esp);
	unicornEngine->WriteRegister(GetModeRegister(RegId::BP), Is64Mode() ? rsp : esp);

	// Setup parameters according to architecture calling conventions
	if (Is64Mode()) {
		// x64: First argument goes in RCX
		unicornEngine->WriteRegister(GetModeRegister(RegId::CX), lpParameter);
	} else {
		// x86 stdcall: arguments pushed to the stack
		// [ESP] = Return Address, [ESP+4] = lpParameter
		unicornEngine->WriteMemory<uint32_t>(esp, 0); // Dummy return address
		unicornEngine->WriteMemory<uint32_t>(esp + 4, static_cast<uint32_t>(lpParameter));
	}

	// Set IP to Start Address
	unicornEngine->WriteRegister(GetModeRegister(RegId::IP), startAddress);

	// Setup Segment Bases for thread isolation
	if (Is64Mode())
		unicornEngine->WriteRegister(GetModeRegister(RegId::GS_BASE), t64);
	else
		unicornEngine->WriteRegister(GetModeRegister(RegId::FS), 0x1B);

	// Fill x64 TEB
	auto threadTeb64 = std::make_unique<TEB64>();

	threadTeb64->NtTib.StackBase = stackBase64;
	threadTeb64->NtTib.StackLimit = stackBase64 - kDefaultThreadStackSize;
	threadTeb64->NtTib.Self = t64;

	threadTeb64->ClientId[0] = this->processPid;
	threadTeb64->ClientId[1] = newTid;

	threadTeb64->ProcessEnvironmentBlock = processInfo.config.context.pebAddress64;

	if (Is64Mode() && !processInfo.tlsModules.empty()) {
		uint64_t tlsArray64 = heapManager64->Allocate(processInfo.config.heap.address64, processInfo.tlsModules.size() * sizeof(uint64_t));
		if (tlsArray64 != 0) {
			for (size_t i = 0; i < processInfo.tlsModules.size(); ++i) {
				const auto& mod = processInfo.tlsModules[i];
				uint64_t blockSize = static_cast<uint64_t>(mod.dataSize) + mod.zeroFillSize;
				uint64_t block = heapManager64->Allocate(processInfo.config.heap.address64, blockSize);
				if (block == 0)
					continue;

				if (mod.dataSize > 0)
					unicornEngine->WriteMemory(block, unicornEngine->ReadMemory(mod.imageBase + mod.dataRva, mod.dataSize));
				if (mod.zeroFillSize > 0)
					unicornEngine->WriteMemory(block + mod.dataSize, std::vector<uint8_t>(mod.zeroFillSize, 0));

				unicornEngine->WriteMemory<uint64_t>(tlsArray64 + i * sizeof(uint64_t), block);
			}

			threadTeb64->ThreadLocalStoragePointer = tlsArray64;
		}
	}

	unicornEngine->WriteMemory(t64, *threadTeb64);

	// Fill x86 TEB
	auto threadTeb32 = std::make_unique<TEB32>();

	threadTeb32->NtTib.StackBase = static_cast<uint32_t>(stackBase32);
	threadTeb32->NtTib.StackLimit = static_cast<uint32_t>(stackBase32 - kDefaultThreadStackSize);
	threadTeb32->NtTib.Self = static_cast<uint32_t>(t32);

	threadTeb32->ClientId[0] = static_cast<uint32_t>(this->processPid);
	threadTeb32->ClientId[1] = static_cast<uint32_t>(newTid);

	threadTeb32->ProcessEnvironmentBlock = static_cast<uint32_t>(processInfo.config.context.pebAddress32);
	threadTeb32->Wow64FastSysCall = processInfo.config.context.wow64SyscallAddress;

	// x86 mirror of the x64 setup above - see the comment there. fs:[0x2C] is the 32-bit
	// equivalent of gs:[0x58]
	if (!Is64Mode() && !processInfo.tlsModules.empty()) {
		uint32_t tlsArray32 = static_cast<uint32_t>(heapManager32->Allocate(processInfo.config.heap.address32, processInfo.tlsModules.size() * sizeof(uint32_t)));
		if (tlsArray32 != 0) {
			for (size_t i = 0; i < processInfo.tlsModules.size(); ++i) {
				const auto& mod = processInfo.tlsModules[i];
				uint64_t blockSize = static_cast<uint64_t>(mod.dataSize) + mod.zeroFillSize;
				uint32_t block = static_cast<uint32_t>(heapManager32->Allocate(processInfo.config.heap.address32, blockSize));
				if (block == 0)
					continue;

				if (mod.dataSize > 0)
					unicornEngine->WriteMemory(block, unicornEngine->ReadMemory(mod.imageBase + mod.dataRva, mod.dataSize));
				if (mod.zeroFillSize > 0)
					unicornEngine->WriteMemory(static_cast<uint64_t>(block) + mod.dataSize, std::vector<uint8_t>(mod.zeroFillSize, 0));

				unicornEngine->WriteMemory<uint32_t>(tlsArray32 + static_cast<uint32_t>(i * sizeof(uint32_t)), block);
			}

			threadTeb32->ThreadLocalStoragePointer = tlsArray32;
		}
	}

	unicornEngine->WriteMemory(t32, *threadTeb32);

	newThread->tls.entryPoint = startAddress;
	newThread->preTlsCx = lpParameter;

	// Save the initial context
	newThread->SaveContext();
	newThread->status = ThreadStatus::Running;

	// Store the thread in the process map
	threads[newTid] = std::move(newThread);

	LogProcess(LogLevel::ProcScheduler, std::format("Thread Created -> TID: {}, EntryPoint: 0x{:X}, Stack base: 0x{:X}, TEB: 0x{:X}", newTid, startAddress, (Is64Mode() ? stackBase64 : stackBase32), (Is64Mode() ? t64 : t32)));

	return newTid;
}

/**
 * @brief Dispatches a special ToritoEvent callback if registered.
 * @param type The type of the event.
 * @param address Relevant address related to the event.
 * @param description Brief text describing the event.
 * @param logLevel The logging level for the event.
 */
void WindowsProcess::DispatchEvent(int type, uint64_t address, const std::string& description, LogLevel logLevel) {
	ToritoEvent evt = {};
	evt.processId = this->processPid;
	evt.threadId = this->currentThreadId;
	evt.type = static_cast<ToritoEventType>(type);
	evt.logLevel = logLevel;
	evt.address = address;
	// Same backstop as LogProcess/DispatchTelemetry - a third independent producer of
	// ToritoEvent::description, otherwise bypassing both of those fixes entirely
	std::string safeDescription = Utils::RepairUtf8(description);
	strncpy_s(evt.description, sizeof(evt.description), safeDescription.c_str(), _TRUNCATE);
	windowsSystem->EnqueueLogEvent(evt);
}

/**
 * @brief Captures a memory region and delivers it via the dump callback, plus a correlating CATEGORY_MEMORY telemetry event.
 * @param address Start address of the region to capture.
 * @param size Number of bytes to capture.
 * @param reason Short label for why the dump was taken.
 * @param oepAddress For an OEP-candidate dump only: the real entry-point address, recorded in the detail JSON as "oepAddress" when set.
 * @param stage For a section-hop-unpack dump only: the unpack stage number, recorded in the detail JSON when set.
 */
void WindowsProcess::DispatchMemoryDump(uint64_t address, uint64_t size, const std::string& reason, std::optional<uint64_t> oepAddress, std::optional<uint32_t> stage) {
	unpackDetector->DispatchMemoryDump(address, size, reason, oepAddress, stage);
}

/**
 * @brief Passes a file artifact to the unpack detector.
 * @param virtualPath Guest path of the file.
 * @param data File contents.
 */
void WindowsProcess::DispatchFileArtifact(const std::string& virtualPath, const std::vector<uint8_t>& data) {
	unpackDetector->DispatchFileArtifact(virtualPath, data);
}

/**
 * @brief Marks a written memory range for unpack detection.
 * @param address Start of the written range.
 * @param size Number of bytes written.
 */
void WindowsProcess::MarkDirtyWrite(uint64_t address, uint64_t size) {
	unpackDetector->MarkDirtyWrite(address, size);
}

/**
 * @brief Passes an entry-point candidate to the unpack detector.
 * @param address Start of the candidate region.
 * @param size Size of the candidate region.
 * @param reason Reason for the candidate.
 * @param oepAddress Candidate entry-point address.
 */
void WindowsProcess::HandleOepCandidate(uint64_t address, uint64_t size, const std::string& reason, uint64_t oepAddress) {
	unpackDetector->HandleOepCandidate(address, size, reason, oepAddress);
}

/**
 * @brief Checks execution at an address for prior writes.
 * @param address Address being executed.
 */
void WindowsProcess::CheckWriteThenExecute(uint64_t address) {
	unpackDetector->CheckWriteThenExecute(address);
}

/**
 * @brief Checks execution at an address for section-hop unpacking.
 * @param address Address being executed.
 */
void WindowsProcess::CheckSectionHopUnpack(uint64_t address) {
	unpackDetector->CheckSectionHopUnpack(address);
}

/**
 * @brief Sets whether unpack detection pauses execution.
 * @param enabled True to pause on unpack detection.
 */
void WindowsProcess::SetPauseOnUnpack(bool enabled) {
	unpackDetector->SetPauseOnUnpack(enabled);
}

/**
 * @brief Sets whether unpack detection stops execution.
 * @param enabled True to stop on unpack detection.
 */
void WindowsProcess::SetStopOnUnpack(bool enabled) {
	unpackDetector->SetStopOnUnpack(enabled);
}

/**
 * @brief Collects address ranges of loaded 32-bit and 64-bit modules.
 * @return Loaded module names, bases, and image sizes.
 */
std::vector<WindowsProcess::ModuleRange> WindowsProcess::GetLoadedModuleRanges() const {
	std::vector<ModuleRange> ranges;

	for (const auto* hookInfo : { &processInfo.hookInfo64, &processInfo.hookInfo32 }) {
		for (const auto& [name, base] : hookInfo->dllAddr) {
			auto it = hookInfo->dllInfos.find(name);
			if (it == hookInfo->dllInfos.end() || base == 0 || it->second.sizeOfImage == 0) continue;
			ranges.push_back({ name, base, it->second.sizeOfImage });
		}
	}

	return ranges;
}

/**
 * @brief Returns the current console log verbosity (see LogProcess and Verbosity).
 * @return The current verbosity level.
 */
Verbosity WindowsProcess::GetLogVerbosity() {
	return logVerbosity;
}

/**
 * @brief Retrieves the engine memory map.
 * @return Mapped memory regions.
 */
std::vector<UnicornEngine::MappedRegionInfo> WindowsProcess::GetMemoryMap() const {
	return unicornEngine->GetMappedRegions();
}

/**
 * @brief Looks up an export at a guest address.
 * @param address Guest address to look up.
 * @return DLL and function names, or an empty optional.
 */
std::optional<std::pair<std::string, std::string>> WindowsProcess::ResolveExportAddress(uint64_t address) const {
	for (const auto* hookInfo : { &processInfo.hookInfo64, &processInfo.hookInfo32 }) {
		auto it = hookInfo->fastLookup.find(address);
		if (it != hookInfo->fastLookup.end()) {
			return std::make_pair(it->second.dllName, it->second.funcName);
		}
	}
	return std::nullopt;
}

/**
 * @brief Dispatches a structured EVENT_TELEMETRY callback if registered.
 * @param category Behavioral category of the telemetry (file/process/memory/etc.).
 * @param description Brief human-readable text, kept for back-compat with the trace view.
 * @param detailJson Structured JSON payload with the full event detail (api, args, ret, ts, ...).
 * @param address Relevant address related to the event.
 * @param callerRip The RIP to attribute this event to.
 */
void WindowsProcess::DispatchTelemetry(int category, const std::string& description, const std::string& detailJson, uint64_t address, uint64_t callerRip) {
	EventCallback callback = windowsSystem->eventCallback;
	if (callback) {
		ToritoEvent evt = {};
		evt.processId = this->processPid;
		evt.threadId = this->currentThreadId;
		evt.type = EVENT_TELEMETRY;
		evt.category = static_cast<ToritoEventCategory>(category);
		evt.logLevel = LogLevel::Info;
		evt.address = address;
		evt.detail = detailJson;
		uint64_t resolvedCallerRip = callerRip;
		if (resolvedCallerRip == 0) {
			try {
				resolvedCallerRip = ExtractReturnAddress();
			} catch (const UnicornEngineException&) {
				resolvedCallerRip = 0;
			}
		}
		evt.callerModule = ResolveModuleNameForRip(resolvedCallerRip);
		std::string safeDescription = Utils::RepairUtf8(description);
		strncpy_s(evt.description, sizeof(evt.description), safeDescription.c_str(), _TRUNCATE);
		windowsSystem->DeliverEventToCallback(callback, evt);
	}
}

/**
 * @brief Dispatches a structured EVENT_TELEMETRY callback with a JSON object.
 * @param category Behavioral category of the telemetry (file/process/memory/etc.).
 * @param description Brief human-readable text, kept for back-compat with the trace view.
 * @param detailJson Structured JSON object payload.
 * @param address Relevant address related to the event.
 * @param callerRip The RIP to attribute this event to.
 */
void WindowsProcess::DispatchTelemetry(int category, const std::string& description, const nlohmann::json& detailJson, uint64_t address, uint64_t callerRip) {
	DispatchTelemetry(category, description, detailJson.dump(), address, callerRip);
}

/**
 * @brief Enables tracing for the current process.
 */
void WindowsProcess::EnableDisassembly() {
	unicornEngine->AddCodeHook(0, 0xFFFFFFFFFFFFFFFF, [this](uint64_t address, uint32_t size) {
		DisassemblyCallback callback = windowsSystem->disassemblyCallback;
		if (callback) {
			TraceFrame frame = {};
			frame.processId = this->processPid;
			frame.threadId = this->currentThreadId; // Uses current executing thread
			frame.address = address;
			processInfo.lastTraceAddress = address;

			std::string moduleName = ResolveModuleNameForRip(address);
			strncpy_s(frame.moduleName, sizeof(frame.moduleName), moduleName.c_str(), _TRUNCATE);
			WindowsThread* execThread = GetThread(this->currentThreadId);
			frame.execPhase = static_cast<ExecPhase>(execThread ? execThread->currentExecPhase : 0);
			frame.tlsReason = execThread ? execThread->currentTlsReason : 0;

			// Read machine code safely up to MAX_OPCODE_LENGTH
			std::vector<uint8_t> code = unicornEngine->ReadMemory(address, size);
			frame.opcodeLength = static_cast<uint32_t>(code.size());
			if (frame.opcodeLength > MAX_OPCODE_LENGTH) {
				frame.opcodeLength = MAX_OPCODE_LENGTH;
			}
			std::copy(code.begin(), code.begin() + frame.opcodeLength, frame.opcodes);

			// Disassemble — structured decode (not DisassembleRaw) so a memory operand's
			// base/index/scale/disp is available to resolve its effective address below
			DecodedInstruction decoded{};
			if (capstoneEngine->DecodeInstruction(code, address, decoded)) {
				strncpy_s(frame.mnemonic, MAX_DISASM_LENGTH, decoded.mnemonic.c_str(), _TRUNCATE);
				strncpy_s(frame.operands, MAX_DISASM_LENGTH, decoded.operands.c_str(), _TRUNCATE);
				frame.hasMemoryAddress = ResolveMemoryOperandAddress(*unicornEngine, decoded, frame.memoryAddress);
			} else {
				strncpy_s(frame.mnemonic, MAX_DISASM_LENGTH, "???", _TRUNCATE);
				frame.operands[0] = '\0';
			}

			// Invoke the callback
			callback(frame);
		} else {
			// Fallback or legacy log tracing if callback is not set
			auto ToHex = [this](const std::vector<uint8_t>& data) -> std::string {
				std::string strBytes;

				for (uint8_t byte : data)
					strBytes += std::format("{:02X} ", byte);

				if (!strBytes.empty())
					strBytes.erase(strBytes.length() - 1);

				return std::format("{:<32}", strBytes);
			};

			std::vector<uint8_t> code = unicornEngine->ReadMemory(address, size);
			LogProcess(LogLevel::Trace, std::format("0x{:016X} | {} | {}", address, ToHex(code), capstoneEngine->Disassemble(code, address)));
		}
	});
}

/**
 * @brief Tests whether one wait target is currently satisfied for a given waiter, optionally consuming it.
 * @param targetId The pid, tid or handle value to test.
 * @param waiterTid The thread that would be acquiring the target.
 * @param consume True to actually acquire the target when it is satisfied, false to only test.
 * @return True if the target is currently satisfied for that waiter.
 */
bool WindowsProcess::EvaluateWaitTarget(uint32_t targetId, uint32_t waiterTid, bool consume) {
	if (auto it = threads.find(targetId); it != threads.end())
		return it->second->status == ThreadStatus::Stopped;

	// Else a real process — processes are never erased from windowsSystem->processes (they are
	// only marked Stopped), so GetProcess() returning non-null is exactly "this id was a real pid"
	if (WindowsProcess* targetProc = windowsSystem->GetProcess(targetId); targetProc != nullptr)
		return targetProc->processInfo.status == ProcessInfo::Status::Stopped;

	Handle* targetHandle = windowsSystem->GetHandle(targetId);

	if (targetHandle == nullptr || targetHandle->payload == nullptr)
		return true;

	if (targetHandle->type == Handle::Type::Event) {
		auto* es = reinterpret_cast<EventState*>(targetHandle->payload);
		if (!es->signaled) return false;
		if (consume && !es->manualReset) es->signaled = false; // auto-reset consumes the signal on the thread that wakes
		return true;
	}

	if (targetHandle->type == Handle::Type::Mutex) {
		auto* ms = reinterpret_cast<MutexState*>(targetHandle->payload);
		if (ms->ownerTid == 0) {
			if (consume) { ms->ownerTid = waiterTid; ms->recursionCount = 1; }
			return true;
		}
		// Real Windows mutexes are recursive: the owning thread re-acquires its own mutex
		// without blocking
		if (ms->ownerTid == waiterTid) {
			if (consume) ms->recursionCount++;
			return true;
		}
		return false;
	}

	if (targetHandle->type == Handle::Type::Semaphore) {
		auto* ss = reinterpret_cast<SemaphoreState*>(targetHandle->payload);
		if (ss->count <= 0) return false;
		if (consume) ss->count--;
		return true;
	}

	return true;
}

/**
 * @brief Extracts the return address from the stack based on the current process mode.
 * @return The extracted return address.
 */
uint64_t WindowsProcess::ExtractReturnAddress() const {
    return exceptionUnwinder->ExtractReturnAddress();
}

/**
 * @brief Free memory on the heap.
 * @param heapHandle The address of the heap base.
 * @param heapAddress The address of the heap.
 * @return True if the addess was successfully freed, false otherwise.
 */
bool WindowsProcess::FreeFromHeap(uint64_t heapHandle, uint64_t heapAddress) {
	// x64
	if (Is64Mode())
		return heapManager64->Free(heapHandle, heapAddress);

	// x86
	return heapManager32->Free(heapHandle, heapAddress);
}

/**
 * @brief Gets the current thread's CONTEXT structure.
 * @return The current thread's CONTEXT structure.
 */
CONTEXT64 WindowsProcess::GetCONTEXT() const {
	return exceptionUnwinder->GetCONTEXT();
}

/**
 * @brief Gets the current thread's CONTEXT32 structure (x86 mode).
 * @return The current thread's CONTEXT32 structure.
 */
CONTEXT32 WindowsProcess::GetCONTEXT32() const {
	return exceptionUnwinder->GetCONTEXT32();
}

/**
 * @brief Gets a register value from the CONTEXT64 struct based on the index.
 * @param ctx The CONTEXT64 struct to read from.
 * @param index The register index defined in PE specs.
 * @return The value of the register, or 0 if index is out of range.
 */
uint64_t WindowsProcess::GetContextRegister(const CONTEXT64& ctx, uint8_t index) {
	switch (index) {
		case 0: return ctx.Rax;
		case 1: return ctx.Rcx;
		case 2: return ctx.Rdx;
		case 3: return ctx.Rbx;
		case 4: return ctx.Rsp;
		case 5: return ctx.Rbp;
		case 6: return ctx.Rsi;
		case 7: return ctx.Rdi;
		case 8: return ctx.R8;
		case 9: return ctx.R9;
		case 10: return ctx.R10;
		case 11: return ctx.R11;
		case 12: return ctx.R12;
		case 13: return ctx.R13;
		case 14: return ctx.R14;
		case 15: return ctx.R15;
		default: return 0;
	}
}

/**
 * @brief Gets the current thread ID.
 * @return The current thread ID.
 */
uint32_t WindowsProcess::GetCurrentThreadId() const {
	return currentThreadId;
}

/**
 * @brief Gets the UnicornEngine instance.
 * @return The UnicornEngine instance.
 */
UnicornEngine* WindowsProcess::GetEngine() const {
	return unicornEngine.get();
}

/**
 * @brief Gets the establisher frame (frame base) of a function from its UNWIND_INFO FrameRegister field.
 * @param unwindInfo The UNWIND_INFO structure.
 * @param pUnwindInfo The address of the UNWIND_INFO structure in memory (unused, kept for API compatibility).
 * @param context The CONTEXT structure to read the register value from.
 * @return The address of the establisher frame.
 */
uint64_t WindowsProcess::GetEstablisherFrame(const UNWIND_INFO& unwindInfo, uint64_t pUnwindInfo, const CONTEXT64& context) {
	return exceptionUnwinder->GetEstablisherFrame(unwindInfo, pUnwindInfo, context);
}

/**
 * @brief Retrieves the address of a function exported by a loaded DLL.
 * @param dllName The name of the DLL without extension.
 * @param funcName The name of the exported function.
 * @return The address of the function, or 0 if not found.
 */
uint64_t WindowsProcess::GetFunctionAddress(std::string dllName, std::string funcName) {
	auto& hookInfo = Is64Mode() ? processInfo.hookInfo64 : processInfo.hookInfo32;
	std::set<std::pair<std::string, std::string>> visited;
	bool forwarded = false;
	for (;;) {
		std::transform(dllName.begin(), dllName.end(), dllName.begin(), [](unsigned char c) { return std::tolower(c); });
		if (dllName.ends_with(".dll")) dllName.resize(dllName.size() - 4);
		if (dllName.rfind("api-ms-win-crt-", 0) == 0) dllName = "ucrtbase";
		else if (dllName.find("rtlsupport") != std::string::npos) dllName = "ntdll";
		else if (dllName.rfind("api-ms-win-", 0) == 0 || dllName.rfind("ext-ms-win-", 0) == 0) dllName = ResolveApiSetTarget(dllName);
		if (!visited.emplace(dllName, funcName).second) return 0;
		if (!hookInfo.dllAddr.contains(dllName) && forwarded) LoadDll(dllName + ".dll", Is64Mode());
		auto module = hookInfo.hooks.find(dllName);
		if (module == hookInfo.hooks.end()) return 0;
		auto entry = module->second.funcPhysAddr.find(funcName);
		if (entry == module->second.funcPhysAddr.end()) return 0;
		if (entry->second.addr) return entry->second.addr;
		std::string forwarder = entry->second.forwarder;
		auto dot = forwarder.rfind('.');
		if (dot == std::string::npos) return 0;
		dllName = forwarder.substr(0, dot);
		funcName = forwarder.substr(dot + 1);
		if (funcName.starts_with("#")) funcName = "Ordinal_" + funcName.substr(1);
		forwarded = true;
	}

};

/**
 * @brief Retrieves the value of a function argument based on its index.
 * @param index The index of the argument (first is 0).
 * @return The value of the argument.
 */
uint64_t WindowsProcess::GetFunctionArgument(uint32_t index) {
	// x86
	if (!Is64Mode()) {
		// x86 Calling Convention: Everything on the stack spaced by an offset of 4
		uint32_t esp = unicornEngine->ReadRegister<uint32_t>(GetModeRegister(RegId::SP));
		uint32_t argAddr = esp + 4 + (index * 4);

		return static_cast<uint64_t>(unicornEngine->ReadMemory<uint32_t>(argAddr));
	}

	// x64
	else {
		// x64 Calling Convention: RCX, RDX, R8, R9, then Stack
		switch (index) {
			case 0:
				return unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::CX));

			case 1:
				return unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::DX));

			case 2:
				return unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::R8));

			case 3:
				return unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::R9));

			default:
				// Arguments 4+ are on stack (after 32-byte Shadow Space)
				uint64_t rsp = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::SP));

				// rsp + 8 (return uint64_t) + 32 (shadow Space) + ((index - 4) * 8)
				uint64_t argAddr = rsp + 40 + ((static_cast<uint64_t>(index) - 4) * 8);
				return unicornEngine->ReadMemory<uint64_t>(argAddr);
		}
	}
}

/**
 * @brief Writes a value to a function argument based on its index (0-indexed).
 * @param index The index of the argument.
 * @param value The value to write.
 */
void WindowsProcess::SetFunctionArgument(uint32_t index, uint64_t value) {
	// x86
	if (!Is64Mode()) {
		uint32_t esp = unicornEngine->ReadRegister<uint32_t>(GetModeRegister(RegId::SP));
		uint32_t argAddr = esp + 4 + (index * 4);
		unicornEngine->WriteMemory<uint32_t>(argAddr, static_cast<uint32_t>(value));
		return;
	}

	// x64
	switch (index) {
		case 0:
			unicornEngine->WriteRegister(GetModeRegister(RegId::CX), value);
			return;

		case 1:
			unicornEngine->WriteRegister(GetModeRegister(RegId::DX), value);
			return;

		case 2:
			unicornEngine->WriteRegister(GetModeRegister(RegId::R8), value);
			return;

		case 3:
			unicornEngine->WriteRegister(GetModeRegister(RegId::R9), value);
			return;

		default:
			uint64_t rsp = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::SP));
			uint64_t argAddr = rsp + 40 + ((static_cast<uint64_t>(index) - 4) * 8);
			unicornEngine->WriteMemory<uint64_t>(argAddr, value);
			return;
	}
}

/**
 * @brief Sets the console log verbosity applied by every WindowsProcess instance.
 * @param verbosity The verbosity level to apply.
 */
void WindowsProcess::SetLogVerbosity(Verbosity verbosity) {
	logVerbosity = verbosity;
}

/**
 * @brief Registers the callback CreateProcessA/W hooks invoke with a populated SpawnRequest.
 * @param reporter The callback to invoke, or nullptr to disable reporting.
 */
void WindowsProcess::SetSpawnReporter(torito::SpawnReporter reporter) {
	spawnReporter = std::move(reporter);
}

/**
 * @brief Reports a populated spawn request to the registered SpawnReporter, if any is set.
 * @param request The spawn request to report.
 */
void WindowsProcess::ReportSpawn(const torito::SpawnRequest& request) {
	if (spawnReporter) spawnReporter(request);
}

/**
 * @brief Translates a RegId to the corresponding mode Unicorn register.
 * @param reg The generic RegId to parse.
 * @return The corresponding specific mode Unicorn register.
 */
uint32_t WindowsProcess::GetModeRegister(RegId reg) const {
	uc_x86_reg r;

	switch (reg) {
		case RegId::AX:
			r = Is64Mode() ? UC_X86_REG_RAX : UC_X86_REG_EAX;
			break;

		case RegId::BX:
			r = Is64Mode() ? UC_X86_REG_RBX : UC_X86_REG_EBX;
			break;

		case RegId::CX:
			r = Is64Mode() ? UC_X86_REG_RCX : UC_X86_REG_ECX;
			break;

		case RegId::DX:
			r = Is64Mode() ? UC_X86_REG_RDX : UC_X86_REG_EDX;
			break;

		case RegId::DI:
			r = Is64Mode() ? UC_X86_REG_RDI : UC_X86_REG_EDI;
			break;

		case RegId::SI:
			r = Is64Mode() ? UC_X86_REG_RSI : UC_X86_REG_ESI;
			break;

		case RegId::BP:
			r = Is64Mode() ? UC_X86_REG_RBP : UC_X86_REG_EBP;
			break;

		case RegId::SP:
			r = Is64Mode() ? UC_X86_REG_RSP : UC_X86_REG_ESP;
			break;

		case RegId::IP:
			r = Is64Mode() ? UC_X86_REG_RIP : UC_X86_REG_EIP;
			break;

		case RegId::CS:
			r = UC_X86_REG_CS;
			break;

		case RegId::DS:
			r = UC_X86_REG_DS;
			break;

		case RegId::ES:
			r = UC_X86_REG_ES;
			break;

		case RegId::FS:
			r = UC_X86_REG_FS;
			break;

		case RegId::GS:
			r = UC_X86_REG_GS;
			break;

		case RegId::SS:
			r = UC_X86_REG_SS;
			break;

		case RegId::FS_BASE:
			r = UC_X86_REG_FS_BASE;
			break;

		case RegId::GS_BASE:
			r = UC_X86_REG_GS_BASE;
			break;

		case RegId::FLAGS:
			r = Is64Mode() ? UC_X86_REG_RFLAGS : UC_X86_REG_EFLAGS;
			break;

		case RegId::R8:
			r = UC_X86_REG_R8;
			break;

		case RegId::R9:
			r = UC_X86_REG_R9;
			break;

		case RegId::R10:
			r = UC_X86_REG_R10;
			break;

		case RegId::R11:
			r = UC_X86_REG_R11;
			break;

		case RegId::R12:
			r = UC_X86_REG_R12;
			break;

		case RegId::R13:
			r = UC_X86_REG_R13;
			break;

		case RegId::R14:
			r = UC_X86_REG_R14;
			break;

		case RegId::R15:
			r = UC_X86_REG_R15;
			break;

		case RegId::CR0:
			r = UC_X86_REG_CR0;
			break;

		case RegId::CR2:
			r = UC_X86_REG_CR2;
			break;

		case RegId::CR3:
			r = UC_X86_REG_CR3;
			break;

		case RegId::CR4:
			r = UC_X86_REG_CR4;
			break;

		case RegId::CR8:
			r = UC_X86_REG_CR8;
			break;

		case RegId::DR0:
			r = UC_X86_REG_DR0;
			break;

		case RegId::DR1:
			r = UC_X86_REG_DR1;
			break;

		case RegId::DR2:
			r = UC_X86_REG_DR2;
			break;

		case RegId::DR3:
			r = UC_X86_REG_DR3;
			break;

		case RegId::DR4:
			r = UC_X86_REG_DR4;
			break;

		case RegId::DR5:
			r = UC_X86_REG_DR5;
			break;
		
		case RegId::DR6:
			r = UC_X86_REG_DR6;
			break;

		case RegId::DR7:
			r = UC_X86_REG_DR7;
			break;

		default:
			r = UC_X86_REG_INVALID;
			break;
	}

	return static_cast<int>(r);
}

/**
 * @brief Retrieves the LDR address from the PEB.
 * @param is64 True to read from PEB64, false for PEB32.
 * @return The LDR address.
 */
uint64_t WindowsProcess::GetPebLdrAddress(bool is64) const {
    return moduleLoader->GetPebLdrAddress(is64);
}

/**
 * @brief Gets the main EXE's display name (basename of argv[0]), or "<unknown>" if not yet available.
 * @return The main program's display name.
 */
std::string WindowsProcess::GetProgramName() const {
	std::string programName = processInfo.cmdlArgs.empty() ? "" : processInfo.cmdlArgs[0];
	if (programName.empty())
		return "<unknown>";

	size_t lastDash = programName.find_last_of("\\/");
	if (lastDash != std::string::npos)
		programName = programName.substr(lastDash + 1);

	return programName;
}

/**
 * @brief Retrieves a thread by its TID.
 * @param tid The thread ID.
 * @return The WindowsThread object, or nullptr if not found.
 */
WindowsThread* WindowsProcess::GetThread(uint32_t tid) {
	auto it = threads.find(tid);
	if (it != threads.end())
		return it->second.get();

	return nullptr;
}

/**
 * @brief Handles a pending CPU mode switch if there is one.
 * @return True if a mode switch was pending and has been handled, false otherwise.
 */
bool WindowsProcess::HandlePendingGateSwitch() {
	if (!gateSwitchPending)
		return false;

	std::lock_guard<std::recursive_mutex> lock(windowsSystem->executionMutex);
	gateSwitchPending = false;

	bool wasIn64Mode = unicornEngine->GetCurrentMode() == UC_MODE_64;
	uint64_t carriedStackPointer = wasIn64Mode
		? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RSP)
		: static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP));

	// Perform the actual mode switch now that we are outside the Unicorn callback
	unicornEngine->SwitchMode(gateTargetMode, *this);

	// Restore IP
	if (gateTargetMode == UC_MODE_64)
		unicornEngine->WriteRegister(UC_X86_REG_RIP, gateReturnAddress);

	else
		unicornEngine->WriteRegister(UC_X86_REG_EIP, static_cast<uint32_t>(gateReturnAddress));

	// Carry the stack pointer across the switch, and keep the thread's bookkeeping consistent with it
	if (gateTargetMode == UC_MODE_64) {
		threads[currentThreadId]->currentRsp = carriedStackPointer;
		unicornEngine->WriteRegister<uint64_t>(UC_X86_REG_RSP, carriedStackPointer);
	}

	else {
		// 32-bit mode cannot address above 4GB, so the truncation here mirrors what real hardware
		// does to a stack pointer on a 64-to-32 far return
		uint32_t carriedEsp = static_cast<uint32_t>(carriedStackPointer);

		threads[currentThreadId]->currentEsp = carriedEsp;
		unicornEngine->WriteRegister<uint32_t>(UC_X86_REG_ESP, carriedEsp);
	}

	// Update capstone mode
	capstoneEngine = std::make_unique<CapstoneEngine>(gateTargetMode == UC_MODE_64 ? CS_MODE_64 : CS_MODE_32);

	return true;
}

/**
 * @brief Handles a TLS state transition during thread execution.
 * @param thread The thread executing the TLS callbacks.
 * @param targetTlsState The target TLS state to transition to.
 * @param attachStateFlag Reference to the thread's attach state flag.
 * @param lastFinishedFlag Reference to the last execution finished flag.
 * @param nextTlsState The next TLS state after the transition.
 * @param ip Reference to the instruction pointer.
 * @param endAddress Reference to the end address of execution.
 * @param onComplete Optional callback to execute after the transition is complete.
 * @return True if the transition was handled, false otherwise.
 */
bool WindowsProcess::HandleTlsStateTransition(WindowsThread* thread, uint8_t targetTlsState, bool& attachStateFlag, bool& lastFinishedFlag, uint8_t nextTlsState, uint64_t& ip, uint64_t& endAddress, std::function<void()> onComplete) {
    if (!attachStateFlag && lastFinishedFlag && thread->tls.currentState == targetTlsState) {
        
        // Save SP, BP, and CX if TLS processing is just starting
        if (thread->tls.callbackIndex == 0) {
            thread->preTlsSp = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::SP));
            thread->preTlsBp = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::BP));
            thread->preTlsCx = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::CX));
        }

        lastFinishedFlag = false;

        // Check if the TLS exists
        if (!PrepareTlsCallbacks(thread, targetTlsState)) {
            thread->tls.currentState = nextTlsState;

            attachStateFlag = true;
            lastFinishedFlag = true;

            if (onComplete) onComplete();

            // Zombie Thread Mutation: do not overwrite registers if the thread has been stopped
            if (thread->status == ThreadStatus::Stopped) {
                return true;
            }

            // Reset for detach
            thread->tls.callbackIndex = 0;

            if (targetTlsState == DLL_PROCESS_ATTACH && processInfo.peInfo.isDll) {
                ip = 0;
            } else {
                // Restore the entrypoint and stack
                ip = thread->tls.entryPoint;

                // Restore the stack with saved values
                unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::BP), thread->preTlsBp);
                unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::SP), thread->preTlsSp);
                if (Is64Mode()) {
                    unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::CX), thread->preTlsCx);
                }
            }
        } else {
            // If it exists, execute it
            endAddress = static_cast<uint64_t>(static_cast<uint64_t>(MagicTrap::TlsReturn));
            ip = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));

            if (windowsSystem->breakOnTlsCallback) {
                processInfo.pendingTlsBreakpointAddress = ip;
            }
        }
        return true;
    }
    return false;
}

/**
 * @brief Initializes the LDR module list.
 */
void WindowsProcess::InitializeLdr() {
	moduleLoader->InitializeLdr();
}

/**
 * @brief Maps the magic trap page (TLS return gadget, CFG return gadget) into the process, if not already done.
 */
void WindowsProcess::InitializeMagicTraps() {
	if (!processInfo.safetyNetsInitialized) {
		unicornEngine->AllocateMemory(static_cast<uint64_t>(MagicTrap::Base), 0x1000, UC_PROT_ALL);
		unicornEngine->WriteMemory<uint8_t>(static_cast<uint64_t>(MagicTrap::TlsReturn), 0x90);
		unicornEngine->WriteMemory<uint8_t>(static_cast<uint64_t>(MagicTrap::CfgRetGadget), 0xC3); // RET

		unicornEngine->AddCodeHook(static_cast<uint64_t>(MagicTrap::FuncletReturn), static_cast<uint64_t>(MagicTrap::FuncletReturn) + 1,
			[this](uint64_t, uint32_t) { unicornEngine->Stop(); });

		processInfo.safetyNetsInitialized = true;
	}
}

/**
 * @brief Checks if the current process CPU state is running in x64 mode.
 * @return True if the current process CPU state is running in x64 mode, false otherwise.
 */
bool WindowsProcess::Is64Mode() const {
	// Check the CPU selector (0x33 for 64 bit, 0x23 for 32 bit)
	return GetEngine()->ReadRegister<uint16_t>(GetModeRegister(RegId::CS)) == 0x33;
}

/**
 * @brief Loads a PE binary into the Unicorn memory.
 * @param peInfo The PEInfo structure.
 */
void WindowsProcess::LoadBinary(const PEInfo& peInfo) {
	moduleLoader->LoadBinary(peInfo);
}

/**
 * @brief Loads a PE binary into the Unicorn memory.
 * @param filePath The path to the PE binary on disk.
 * @return The PEInfo structure.
 */
const PEInfo WindowsProcess::LoadBinary(const std::string& filePath) {
	return moduleLoader->LoadBinary(filePath);
}

/**
 * @brief Loads a DLL into the process, resolving api-ms-win- redirects to their real target module (kernelbase.dll by default, with known exceptions per kApiSetOverrides).
 * @param filePath The path to the DLL binary on disk.
 * @param is64 True if the DLL is 64 bit, false if it's 32 bit.
 */
void WindowsProcess::LoadDll(const std::string& filePath, bool is64) {
	moduleLoader->LoadDll(filePath, is64);
}

/**
 * @brief Logs a message related to the process.
 * @param level The log level.
 * @param message The message to log.
 * @param category Behavioral category for this event (ToritoEventCategory ordinal; default 0 = CATEGORY_NONE) — see the declaration in WindowsProcess.hpp for why this stays an int.
 */
void WindowsProcess::LogProcess(LogLevel level, const std::string& message, int category) {
    uint32_t processPid = this->processPid;

	// Check for Special Events
	uint64_t apiHookAddr = 0;
	bool isApiHook = level == LogLevel::CodeHook;
	bool isUnhandledCall = level == LogLevel::Warning && message.rfind("(Unhandled) ", 0) == 0;
	bool isProcessExit = level == LogLevel::ProcScheduler && message.find("exited") != std::string::npos;
	if (isApiHook) {
		// API Hook - queued below like every other log level (see EnqueueLogEvent call), so it's
		// delivered in true chronological order instead of jumping ahead of the rest of the batch
		apiHookAddr = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP);
	}

	std::string programName;
	if (isApiHook || isUnhandledCall) {
		try {
			programName = ResolveModuleNameForRip(ExtractReturnAddress());
		} catch (const UnicornEngineException&) {
			programName = GetProgramName();
		}
	}
	else if (level == LogLevel::Trace)
		programName = ResolveModuleNameForRip(Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));
	else
		programName = GetProgramName();

	// Force clean logging
	if (level == LogLevel::Error || level == LogLevel::Fatal)
		processPid = 0;

	// Buffer log delivery so the client callback runs after execution yields
	ToritoEvent evt = {};
	evt.processId = this->processPid;
	evt.threadId = this->currentThreadId;
	evt.type = isApiHook ? EVENT_API_HOOK : (isProcessExit ? EVENT_PROCESS_EXIT : EVENT_LOG);
	evt.logLevel = level;
	evt.address = apiHookAddr;
	evt.category = static_cast<ToritoEventCategory>(category);
	{
		WindowsThread* logThread = GetThread(this->currentThreadId);
		evt.execPhase = static_cast<ExecPhase>(logThread ? logThread->currentExecPhase : 0);
		evt.tlsReason = logThread ? logThread->currentTlsReason : 0;
	}
	if (isApiHook || isUnhandledCall) evt.callerModule = programName;
	std::string safeMessage = Utils::RepairUtf8(message);
	strncpy_s(evt.description, sizeof(evt.description), safeMessage.c_str(), _TRUNCATE);
	windowsSystem->EnqueueLogEvent(evt);

	if (ShouldLog(level, logVerbosity)) {
		std::string finalMessage = std::format("[{}] [{}] [PID: {}] [TID: {}] {}",
			LogLevelToString(level), programName, processPid, GetCurrentThreadId(), message);

		if (level == LogLevel::Error || level == LogLevel::Fatal) {
			std::cerr << finalMessage << std::endl;
		} else {
			std::cout << finalMessage << std::endl;
		}
	}
}

/**
 * @brief Normalize an import name into this codebase's canonical "dll!function" hook-name shape.
 * @param dllName The dll name.
 * @param funcName The function name.
 * @return The normalized name.
 */
std::string WindowsProcess::NormalizeApiName(std::string dllName, const std::string& funcName) {
	std::transform(dllName.begin(), dllName.end(), dllName.begin(), ::tolower);

	if (dllName.size() >= 4 && dllName.substr(dllName.size() - 4) == ".dll")
		dllName = dllName.substr(0, dllName.size() - 4);

	return dllName + "!" + funcName;
}

/**
 * @brief Patches the Import Address Table (IAT) for a loaded module.
 * @param targetPeInfo The PEInfo of the target module.
 */
void WindowsProcess::PatchModuleImports(const PEInfo& targetPeInfo) {
	moduleLoader->PatchModuleImports(targetPeInfo);
}

/**
 * @brief Starts (or continues) an x64 RtlUnwindEx pass: marks the exception record as unwinding and drives ExceptionDispatcher::ContinueUnwind() toward targetFrame/targetIp.
 * @param targetFrame The establisher frame to unwind to.
 * @param targetIp The address execution resumes at once the target frame is reached.
 * @param exceptionRecordPtr Guest pointer to the EXCEPTION_RECORD being unwound (0 if none).
 * @param returnValue Value to place in RAX once the target frame is reached (0 if unused).
 * @param contextRecordPtr Guest pointer to the CONTEXT to unwind and resume from.
 */
void WindowsProcess::PerformUnwind(uint64_t targetFrame, uint64_t targetIp, uint64_t exceptionRecordPtr, uint64_t returnValue, uint64_t contextRecordPtr) {
	exceptionUnwinder->PerformUnwind(targetFrame, targetIp, exceptionRecordPtr, returnValue, contextRecordPtr);
}

/**
 * @brief Prepares the execution of the next DllMain/TLS callback for the given attach/detach reason.
 * @param thread The thread for which the callback is being prepared.
 * @param reason The reason code for the callback execution.
 * @return 1 if a callback was prepared, or 0 if none remains.
 */
uint64_t WindowsProcess::PrepareTlsCallbacks(WindowsThread* thread, uint8_t reason) {

	/**
	 * @struct PendingCall
	 * @brief A pending DLL entry point or TLS callback.
	 */
	struct PendingCall {
		uint64_t address; ///< Guest address of the callback.
		uint64_t hinstDLL; ///< Module base passed to the callback.
		bool isDllMain; ///< Whether the callback is a DLL entry point.
	};

	// Dynamically build a flattened list of all pending calls for this reason
	std::vector<PendingCall> allCallbacks;

	std::optional<size_t> exportCallbackIndex;

	auto& hookInfo = Is64Mode() ? processInfo.hookInfo64 : processInfo.hookInfo32;

	if (reason == DLL_PROCESS_DETACH && processInfo.peInfo.isDll) {
		allCallbacks.push_back({ processInfo.peInfo.imageBase + processInfo.peInfo.addressOfEntryPoint, processInfo.peInfo.imageBase, true });
	}

	if (reason == DLL_PROCESS_ATTACH) {
		for (auto it = hookInfo.loadOrder.rbegin(); it != hookInfo.loadOrder.rend(); ++it) {
			const PEInfo& dllInfo = hookInfo.dllInfos[*it];
			if (dllInfo.addressOfEntryPoint != 0 && Utils::IsCrtRuntimeModule(*it))
				allCallbacks.push_back({ dllInfo.imageBase + dllInfo.addressOfEntryPoint, dllInfo.imageBase, true });
		}
	} else if (reason == DLL_PROCESS_DETACH) {
		for (const auto& dllName : hookInfo.loadOrder) {
			const PEInfo& dllInfo = hookInfo.dllInfos[dllName];
			if (dllInfo.addressOfEntryPoint != 0 && Utils::IsCrtRuntimeModule(dllName))
				allCallbacks.push_back({ dllInfo.imageBase + dllInfo.addressOfEntryPoint, dllInfo.imageBase, true });
		}
	}

	// 2. Add main executable TLS callbacks
	for (uint32_t rva : processInfo.peInfo.tlsCallbacks) {
		allCallbacks.push_back({ processInfo.peInfo.imageBase + rva, processInfo.peInfo.imageBase, false });
	}

	// 3. Add DLL TLS callbacks (only for CRT modules with unwatchpointed .text)
	for (const auto& [dllName, peInfo] : hookInfo.dllInfos) {
		if (!Utils::IsCrtRuntimeModule(dllName))
			continue;
		for (uint32_t rva : peInfo.tlsCallbacks) {
			allCallbacks.push_back({ peInfo.imageBase + rva, peInfo.imageBase, false });
		}
	}

	// 4. See the comment above item 0: the main module's own DllMain(ATTACH) runs last, after
	//    every dependency and every TLS callback collected above
	if (reason == DLL_PROCESS_ATTACH && processInfo.peInfo.isDll) {
		allCallbacks.push_back({ processInfo.peInfo.imageBase + processInfo.peInfo.addressOfEntryPoint, processInfo.peInfo.imageBase, true });

		if (!dllExportName.empty() && !dllExportCalled) {
			auto exportIt = std::find_if(processInfo.peInfo.exports.begin(), processInfo.peInfo.exports.end(),
				[this](const PEExport& e) { return e.functionName == dllExportName; });

			if (exportIt != processInfo.peInfo.exports.end() && !exportIt->isForwarder) {
				exportCallbackIndex = allCallbacks.size();
				allCallbacks.push_back({ processInfo.peInfo.imageBase + exportIt->eatAddressRva, processInfo.peInfo.imageBase, false });
			} else if (exportIt != processInfo.peInfo.exports.end()) {
				dllExportCalled = true;
				LogProcess(LogLevel::Error, std::format("Requested dll_export \"{}\" is a forwarder export ({}) - calling a forwarded export is not supported, proceeding to DLL_PROCESS_DETACH without calling it.", dllExportName, exportIt->forwarderFunction));
			} else {
				dllExportCalled = true;
				LogProcess(LogLevel::Error, std::format("Requested dll_export \"{}\" was not found in the submitted DLL's export table - proceeding to DLL_PROCESS_DETACH without calling it.", dllExportName));
			}
		}
	}

	// Check if we are out of bounds (no more callbacks)
	if (thread->tls.callbackIndex >= allCallbacks.size())
		return 0;

	// This fetch is actually dispatching the export callback - mark it done now, at the point of
	// real dispatch, not when it was merely computed as list content (see the comment above item 5)
	if (exportCallbackIndex && *exportCallbackIndex == thread->tls.callbackIndex)
		dllExportCalled = true;

	// Get the current call and increment the index for the next pass
	PendingCall call = allCallbacks[thread->tls.callbackIndex];
	thread->tls.callbackIndex++;

	// Magic address to catch the return of the callback
	const uint64_t TLS_RETURN_TRAP = static_cast<uint64_t>(MagicTrap::TlsReturn);

	// Ensure the trap memory is mapped
	InitializeMagicTraps();

	uint64_t sp = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::SP));

	std::string reasonStr;

	switch (reason) {
		case DLL_PROCESS_ATTACH: reasonStr = "DLL_PROCESS_ATTACH"; break;
		case DLL_THREAD_ATTACH: reasonStr = "DLL_THREAD_ATTACH"; break;
		case DLL_THREAD_DETACH: reasonStr = "DLL_THREAD_DETACH"; break;
		case DLL_PROCESS_DETACH: reasonStr = "DLL_PROCESS_DETACH"; break;
	}

	LogProcess(LogLevel::Info, std::format("Scheduling {} [{}/{}] at 0x{:X} (Reason: {})",
		call.isDllMain ? "DLL Entry Point" : "TLS Callback", thread->tls.callbackIndex, allCallbacks.size(), call.address, reasonStr));

	if (Is64Mode()) {
		sp &= ~0xF;
		sp -= 32;

		// Push Trap Address as return address
		sp -= 8;
		unicornEngine->WriteMemory<uint64_t>(sp, TLS_RETURN_TRAP);

		unicornEngine->WriteRegister(GetModeRegister(RegId::SP), sp);

		unicornEngine->WriteRegister(GetModeRegister(RegId::CX), call.hinstDLL);
		unicornEngine->WriteRegister(GetModeRegister(RegId::DX), static_cast<uint64_t>(reason));
		unicornEngine->WriteRegister(GetModeRegister(RegId::R8), static_cast<uint64_t>(0ULL));
	}
	else {
		sp -= 4; unicornEngine->WriteMemory<uint32_t>(sp, static_cast<uint32_t>(0));
		sp -= 4; unicornEngine->WriteMemory<uint32_t>(sp, static_cast<uint32_t>(reason));
		sp -= 4; unicornEngine->WriteMemory<uint32_t>(sp, static_cast<uint32_t>(call.hinstDLL));

		// Push Trap Address as return address
		sp -= 4;
		unicornEngine->WriteMemory<uint32_t>(sp, static_cast<uint32_t>(TLS_RETURN_TRAP));

		unicornEngine->WriteRegister(GetModeRegister(RegId::SP), sp);
	}

	// Set IP to the callback
	unicornEngine->WriteRegister(GetModeRegister(RegId::IP), call.address);

	thread->currentExecPhase = call.isDllMain ? 2 : 1;
	thread->currentTlsReason = reason;

	return 1;
}

/**
 * @brief Reads a null-terminated string from memory.
 * @param address The starting address of the string.
 * @param maxLen The maximum length to read.
 * @return The read string.
 */
std::string WindowsProcess::ReadNullTerminatedString(uint64_t address, size_t maxLen) {
	std::string result;
	result.reserve(64);

	if (maxLen > kMaxGuestScanChars) maxLen = kMaxGuestScanChars;

	for (size_t i = 0; i < maxLen; ++i) {
		uint8_t c = 0;

		try {
			auto bytes = unicornEngine->ReadMemory(address + i, 1);
			c = bytes[0];
		}

		catch (...) {
			break;
		}

		if (c == '\0')
			break;

		result += static_cast<char>(c);
	}

	return result;
}

/**
 * @brief Reads a null-terminated wide string from memory.
 * @param address The starting address of the wide string.
 * @param maxLen The maximum length to read.
 * @return The read wide string.
 */
WString WindowsProcess::ReadNullTerminatedWString(uint64_t address, size_t maxLen) {
	WString result;

	result.reserve(128);

	if (maxLen > kMaxGuestScanChars) maxLen = kMaxGuestScanChars;

	for (size_t i = 0; i < maxLen; ++i) {
		uint16_t c = 0;

		try {
			auto bytes = unicornEngine->ReadMemory(address + (i * 2), 2);
			c = *reinterpret_cast<uint16_t*>(bytes.data());
		}

		catch (...) {
			break;
		}

		if (c == L'\0')
			break;

		result += static_cast<WChar>(c);
	}

	return result;
}

/**
 * @brief Registers a function hook.
 * @param name The name of the function to hook.
 * @param cb The callback function to execute when the hook is triggered.
 */
void WindowsProcess::RegisterCodeHook(const std::string& name, CodeHookCallback cb) {
	// Parse the names
	size_t sepPos = name.find('!', 0);

	if (sepPos == std::string::npos)
		sepPos = name.find('.', 0);

	if (sepPos == std::string::npos)
		return;

	std::string dllName = name.substr(0, sepPos);
	std::string funcName = name.substr(sepPos + 1);

	// Normalize dll name
	std::transform(dllName.begin(), dllName.end(), dllName.begin(), ::tolower);

	if (dllName == "kernel32")
		RegisterCodeHook("kernelbase!" + funcName, cb);

	std::string debugDll = Utils::GetCrtDebugDllName(dllName);
	if (!debugDll.empty())
		RegisterCodeHook(debugDll + "!" + funcName, cb);

	for (auto* hookInfoPtr : { &processInfo.hookInfo32, &processInfo.hookInfo64 }) {
		auto& hookInfo = *hookInfoPtr;

		if (dllName == "ntdll" || dllName == "kernel32" || dllName == "kernelbase") {
			for (const char* aliasDll : { "ntdll", "kernel32", "kernelbase" }) {
				if (dllName == aliasDll) continue;

				auto dllIt = hookInfo.hooks.find(aliasDll);

				if (dllIt == hookInfo.hooks.end())
					continue;

				auto funcIt = dllIt->second.funcPhysAddr.find(funcName);

				if (funcIt == dllIt->second.funcPhysAddr.end() || funcIt->second.addr == 0)
					continue;

				hookInfo.fastLookup[funcIt->second.addr].callback = cb;
			}
		}

		// Store the callback
		auto& dllInfo = hookInfo.hooks[dllName];
		auto& funcInfo = dllInfo.funcPhysAddr[funcName];

		// Update the Accelerator
		if (funcInfo.addr != 0)
			// We update the callback stored directly in the map
			hookInfo.fastLookup[funcInfo.addr].callback = cb;

		else if (!funcInfo.forwarder.empty()) {
			std::string fwdTarget = funcInfo.forwarder;
			RegisterCodeHook(fwdTarget, cb);
		}
	}
}

/**
 * @brief Assigns each loaded module carrying __declspec(thread) storage a TLS array slot, patches that slot number into the module's `_tls_index` global, and records the module's raw-data template in processInfo.tlsModules.
 */
void WindowsProcess::RegisterTlsModules() {
	auto& hookInfo = Is64Mode() ? processInfo.hookInfo64 : processInfo.hookInfo32;

	auto RegisterModule = [this](const PEInfo& peInfo) {
		// Nothing to back - the module has no raw-data template and no zero-fill region
		if (peInfo.tlsDataSize == 0 && peInfo.tlsZeroFillSize == 0)
			return;

		uint32_t slot = static_cast<uint32_t>(processInfo.tlsModules.size());
		processInfo.tlsModules.push_back({ peInfo.imageBase, peInfo.tlsDataRva, peInfo.tlsDataSize, peInfo.tlsZeroFillSize });

		if (peInfo.tlsIndexRva != 0)
			unicornEngine->WriteMemory<uint32_t>(peInfo.imageBase + peInfo.tlsIndexRva, slot);
	};

	RegisterModule(processInfo.peInfo);

	for (const auto& [dllName, peInfo] : hookInfo.dllInfos)
		RegisterModule(peInfo);
}

/**
 * @brief Requests a Heaven's Gate CPU mode switch.
 * @param targetMode The target CPU mode to switch to.
 * @param returnAddress The address to return to in the new mode after the switch.
 */
void WindowsProcess::RequestGateSwitch(uc_mode targetMode, uint64_t returnAddress) {
	gateSwitchPending = true;
	gateTargetMode = targetMode;
	gateReturnAddress = returnAddress;
}

/**
 * @brief Parses the namespace stored in the .apiset section of apisetschema.dll.
 * @param data The raw section bytes.
 * @return Default target module per API set name, both without ".dll".
 */
std::unordered_map<std::string, std::string> WindowsProcess::ParseApiSetNamespace(const std::vector<uint8_t>& data) {
	std::unordered_map<std::string, std::string> result;
	auto read32 = [&](size_t offset, uint32_t& value) {
		if (offset > data.size() || data.size() - offset < 4) return false;
		std::memcpy(&value, data.data() + offset, 4);
		return true;
	};
	auto readName = [&](uint32_t offset, uint32_t length) {
		std::string name;
		if ((length & 1) || offset > data.size() || length > data.size() - offset) return name;
		for (size_t i = offset; i < size_t(offset) + length; i += 2) {
			if (data[i + 1] || !data[i]) return std::string{};
			name += static_cast<char>(std::tolower(static_cast<unsigned char>(data[i])));
		}
		return name;
	};
	uint32_t version, size, count, entries;
	if (!read32(0, version) || version != 6 || !read32(4, size) || size > data.size() || size < 28 ||
		!read32(12, count) || !read32(16, entries) || entries > size || count > (size - entries) / 24) return result;
	for (uint32_t i = 0; i < count; ++i) {
		size_t e = size_t(entries) + i * 24;
		uint32_t no, nl, values, nvalues;
		if (!read32(e + 4, no) || !read32(e + 8, nl) || !read32(e + 16, values) || !read32(e + 20, nvalues) ||
			values > size || nvalues > (size - values) / 20) continue;
		auto name = readName(no, nl);
		for (uint32_t j = 0; j < nvalues && !name.empty(); ++j) {
			size_t v = size_t(values) + j * 20;
			uint32_t aliasLength, targetOffset, targetLength;
			if (!read32(v + 8, aliasLength) || !read32(v + 12, targetOffset) || !read32(v + 16, targetLength) || aliasLength) continue;
			auto target = readName(targetOffset, targetLength);
			if (target.ends_with(".dll")) target.resize(target.size() - 4);
			if (!target.empty()) result[name] = target;
			break;
		}
	}
	return result;
}

/**
 * @brief Resolves an api-ms-win-* / ext-ms-win-* apiset stub name to its real target module name.
 * @param apiSetName The apiset stub name (lowercased, ".dll" stripped).
 * @return The real target module name (no ".dll" suffix).
 */
std::string WindowsProcess::ResolveApiSetTarget(const std::string& apiSetName) {
	if (!apiSetSchemaLoaded) {
		apiSetSchemaLoaded = true;
		try {
			PEFile schema(windowsSystem->systemInfo.vfs.GetRealPath("C:\\Windows\\System32\\apisetschema.dll"));
			for (const auto& section : schema.GetPEInfo().sections)
				if (section.name == ".apiset") { apiSetSchema = ParseApiSetNamespace(section.data); break; }
		} catch (const std::exception&) { }
	}
	std::string name = apiSetName;
	std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
	if (name.ends_with(".dll")) name.resize(name.size() - 4);
	if (auto it = apiSetSchema.find(name); it != apiSetSchema.end()) return it->second;
	for (const auto& [prefix, target] : kApiSetOverrides) {
		if (name.rfind(prefix, 0) == 0)
			return target;
	}
	return "kernelbase";
}

/**
 * @brief Resolves the loaded module (main EXE or DLL) owning a given RIP, for x64 SEH exception-table lookups.
 * @param rip The instruction pointer to resolve.
 * @param imageBase Receives the owning module's image base.
 * @param exceptionTableRva Receives the owning module's exception directory RVA.
 * @param exceptionTableSize Receives the owning module's exception directory size.
 * @return True if the RIP falls within a known loaded module, false otherwise.
 */
bool WindowsProcess::ResolveModuleForRip(uint64_t rip, uint64_t& imageBase, uint64_t& exceptionTableRva, uint64_t& exceptionTableSize) const {
	const PEInfo& mainPeInfo = processInfo.peInfo;

	if (rip >= mainPeInfo.imageBase && rip < mainPeInfo.imageBase + mainPeInfo.sizeOfImage) {
		imageBase = mainPeInfo.imageBase;
		exceptionTableRva = mainPeInfo.exceptionTableRva;
		exceptionTableSize = mainPeInfo.exceptionTableSize;

		return true;
	}

	for (const auto& [name, dllInfo] : processInfo.hookInfo64.dllInfos) {
		if (rip >= dllInfo.imageBase && rip < dllInfo.imageBase + dllInfo.sizeOfImage) {
			imageBase = dllInfo.imageBase;
			exceptionTableRva = dllInfo.exceptionTableRva;
			exceptionTableSize = dllInfo.exceptionTableSize;

			return true;
		}
	}

	return false;
}

/**
 * @brief Resolves a RIP to the display name of the module owning it.
 * @param rip The instruction pointer to resolve.
 * @return The owning module's display name.
 */
std::string WindowsProcess::ResolveModuleNameForRip(uint64_t rip) {
	if (rip >= moduleNameCacheBase && rip < moduleNameCacheEnd)
		return moduleNameCacheName;

	const PEInfo& mainPeInfo = processInfo.peInfo;
	if (rip >= mainPeInfo.imageBase && rip < mainPeInfo.imageBase + mainPeInfo.sizeOfImage) {
		moduleNameCacheBase = mainPeInfo.imageBase;
		moduleNameCacheEnd = mainPeInfo.imageBase + mainPeInfo.sizeOfImage;
		moduleNameCacheName = GetProgramName();
		return moduleNameCacheName;
	}

	auto& hookInfo = Is64Mode() ? processInfo.hookInfo64 : processInfo.hookInfo32;
	for (const auto& [name, dllInfo] : hookInfo.dllInfos) {
		if (rip >= dllInfo.imageBase && rip < dllInfo.imageBase + dllInfo.sizeOfImage) {
			moduleNameCacheBase = dllInfo.imageBase;
			moduleNameCacheEnd = dllInfo.imageBase + dllInfo.sizeOfImage;
			moduleNameCacheName = name;
			return moduleNameCacheName;
		}
	}

	// Don't cache the miss - an unresolved range says nothing about what the NEXT unresolved rip is
	// (could be a totally different heap/shellcode region), unlike a hit's well-defined module bounds
	return "<dynamic>";
}

/**
 * @brief Resolves an x86 __stdcall callee's argument-cleanup byte count by disassembling its real, unexecuted machine code at the hooked entry address (StackCleanupAnalyzer).
 * @param hookName The normalized "dll!function" name of the hooked function.
 * @param entryAddress The real entry address the hook fired at.
 * @return The derived cleanup byte count, or std::nullopt when the code could not be resolved unambiguously.
 */
std::optional<uint32_t> WindowsProcess::ResolveStackCleanup(const std::string& hookName, uint64_t entryAddress) {
	if (Is64Mode())
		return std::nullopt;

	auto cached = functionStackSizeScanned.find(hookName);
	if (cached != functionStackSizeScanned.end())
		return cached->second;

	size_t sepPos = hookName.find('!');
	std::string dllName = sepPos == std::string::npos ? "" : hookName.substr(0, sepPos);
	std::string funcName = sepPos == std::string::npos ? "" : hookName.substr(sepPos + 1);

	auto& hookInfo = processInfo.hookInfo32;
	auto dllIt = hookInfo.dllInfos.find(dllName);

	auto AnalyzeInModule = [&](const PEInfo& peInfo, uint64_t addr) -> StackCleanupResult {
		uint64_t rangeStart = peInfo.imageBase;
		uint64_t rangeEnd = peInfo.imageBase + peInfo.sizeOfImage;

		for (const PESection& section : peInfo.sections) {
			if (section.name == ".text") {
				rangeStart = peInfo.imageBase + section.virtualAddress;
				rangeEnd = rangeStart + section.virtualSize;
				break;
			}
		}

		StackCleanupRequest request;
		request.entryAddress = addr;
		request.codeRangeStart = rangeStart;
		request.codeRangeEnd = rangeEnd;

		request.readCode = [this](uint64_t address, size_t size, std::vector<uint8_t>& bytes) -> bool {
			try {
				bytes = unicornEngine->ReadMemory(address, size);
				return bytes.size() == size;
			} catch (...) {
				return false;
			}
		};

		return StackCleanupAnalyzer::Analyze(*capstoneEngine, request);
	};

	StackCleanupResult scan = dllIt != hookInfo.dllInfos.end()
		? AnalyzeInModule(dllIt->second, entryAddress)
		: StackCleanupResult{};

	if (!scan.resolved && dllName == "kernel32") {
		std::string chainDll = "kernelbase";
		std::string chainFunc = funcName;

		for (int hop = 0; hop < 4 && !scan.resolved; ++hop) {
			auto hooksIt = hookInfo.hooks.find(chainDll);
			if (hooksIt == hookInfo.hooks.end())
				break;

			auto funcIt = hooksIt->second.funcPhysAddr.find(chainFunc);
			if (funcIt == hooksIt->second.funcPhysAddr.end())
				break;

			if (funcIt->second.addr != 0) {
				auto chainDllIt = hookInfo.dllInfos.find(chainDll);
				if (chainDllIt != hookInfo.dllInfos.end())
					scan = AnalyzeInModule(chainDllIt->second, funcIt->second.addr);
				break;
			}

			// Forwarder entry (addr == 0) - follow it one more hop, applying the same apiset/CRT
			// DLL-name normalization PatchModuleImports uses when resolving IAT forwarders
			const std::string& fwdStr = funcIt->second.forwarder;
			size_t dotPos = fwdStr.find('.');
			if (dotPos == std::string::npos)
				break;

			std::string fwdDll = fwdStr.substr(0, dotPos);
			chainFunc = fwdStr.substr(dotPos + 1);
			std::transform(fwdDll.begin(), fwdDll.end(), fwdDll.begin(), ::tolower);
			if (fwdDll.size() >= 4 && fwdDll.substr(fwdDll.size() - 4) == ".dll")
				fwdDll = fwdDll.substr(0, fwdDll.size() - 4);

			if (fwdDll.rfind("api-ms-win-crt-", 0) == 0)
				fwdDll = "ucrtbase";
			else if (fwdDll.find("rtlsupport") != std::string::npos)
				fwdDll = "ntdll";
			else if (fwdDll.rfind("api-ms-win-", 0) == 0 || fwdDll.rfind("ext-ms-win-", 0) == 0)
				fwdDll = ResolveApiSetTarget(fwdDll);

			chainDll = fwdDll;
		}
	}

	std::optional<uint32_t> result;

	if (scan.resolved) {
		result = scan.cleanupBytes;

		LogProcess(LogLevel::Info, std::format("ResolveStackCleanup: '{}' -> {} bytes (walked {} instructions, terminator at 0x{:X})", hookName, scan.cleanupBytes, scan.instructionsWalked, scan.terminatorAddress));
	}

	else
		LogProcess(LogLevel::Info, std::format("ResolveStackCleanup: '{}' unresolved ({} at 0x{:X}, walked {} instructions) - defaulting to 0 bytes.", hookName, scan.failureReason, scan.failureAddress, scan.instructionsWalked));

	functionStackSizeScanned[hookName] = result;
	return result;
}

/**
 * @brief Code hook target for MagicTrap::CxxCatchTrampoline.
 */
void WindowsProcess::ResumeCxxCatch() {
	exceptionUnwinder->ResumeCxxCatch();
}

/**
 * @brief Builds a CONTEXT64 representing the caller's view at the current API hook site.
 * @return The synthesized CONTEXT64.
 */
CONTEXT64 WindowsProcess::SynthesizeCallerContext() const {
	return exceptionUnwinder->SynthesizeCallerContext();
}

/**
 * @brief Runs a specific thread in the emulated process.
 * @param tid The Thread ID to run.
 */
void WindowsProcess::RunThread(uint32_t tid) {
	uint64_t endAddress = 0xFFFFFFFFFFFFFFFF;

	WindowsThread* thread = GetThread(tid);

	if (!thread || thread->status != ThreadStatus::Running)
		return;

	// Which stage of the TLS attach/detach cascade this thread is in. Per-thread state, not
	// process-wide: see WindowsThread::tls.currentState and the note on the promotion below
	uint8_t& currentTLS = thread->tls.currentState;

	if (currentTLS == DLL_PROCESS_ATTACH && processInfo.attached)
		currentTLS = DLL_THREAD_ATTACH;

	// Context Switch to the target thread
	currentThreadId = tid;
	thread->RestoreContext();
	DeliverPendingApcs(thread);

	// Update the GDT if in x86 mode
	if (!Is64Mode()) {
		UpdateGDT(thread->tebAddress32);
		unicornEngine->WriteRegister(UC_X86_REG_FS, 0x1B);
	}

	// Determine Start Address from restored context
	uint64_t ip = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));

	uint32_t hookIterations = 0;
	static constexpr uint32_t kHookIterationsPerQuantum = 1024;

	while (true) {
		// If the process is exiting, kick off TLS detach before stopping the thread
		if (processInfo.programExited && !thread->tls.detaching && !thread->tls.detached) {
			thread->tls.detaching = true;
			thread->tls.callbackIndex = 0;
			currentTLS = DLL_THREAD_DETACH;

			thread->status = ThreadStatus::Running;

			unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::BP), (Is64Mode() ? thread->stackInfo64.base : thread->stackInfo32.base) - 40);
			unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::SP), (Is64Mode() ? thread->stackInfo64.base : thread->stackInfo32.base) - 40);

			continue;
		}

		if (processInfo.programExited && processInfo.detached) {
			thread->status = ThreadStatus::Stopped;
			return;
		}

		try {
			// Check if the process attach TLS was executed
			if (HandleTlsStateTransition(thread, DLL_PROCESS_ATTACH, processInfo.attached, processInfo.lastAttachedFinished, DLL_THREAD_ATTACH, ip, endAddress, [&]() {
				thread->tls.attached = true;
			})) { }

			// Check if the thread attach TLS was executed
			else if (HandleTlsStateTransition(thread, DLL_THREAD_ATTACH, thread->tls.attached, thread->tls.lastAttachedFinished, DLL_THREAD_DETACH, ip, endAddress)) { }
			
			// Check if the thread detach TLS was executed
			else if (thread->tls.detaching && HandleTlsStateTransition(thread, DLL_THREAD_DETACH, thread->tls.detached, thread->tls.lastDetachedFinished, DLL_PROCESS_DETACH, ip, endAddress, [&]() {
				if (processInfo.programExited) {
					processInfo.detaching = true;
				} else {
					thread->status = ThreadStatus::Stopped;
				}
			})) {
				if (thread->status == ThreadStatus::Stopped) return;

				if (processInfo.programExited) continue;
			}

			// Check if the process detach TLS was executed
			else if (processInfo.detaching && HandleTlsStateTransition(thread, DLL_PROCESS_DETACH, processInfo.detached, processInfo.lastDetachedFinished, DLL_PROCESS_DETACH, ip, endAddress, [&]() {
				processInfo.status = ProcessInfo::Status::Stopped;
				thread->status = ThreadStatus::Stopped;
			})) {
				if (processInfo.status == ProcessInfo::Status::Stopped) return;
			}

		if (windowsSystem->stopRequested || processInfo.status == ProcessInfo::Status::Stopped) return;

		bool nativeSingleStep = processInfo.stepUseNativeSingleInstruction;
		unicornEngine->Start(ip, endAddress, 0, nativeSingleStep ? 1 : 0);
		if (nativeSingleStep) {
			processInfo.stepUseNativeSingleInstruction = false;
			std::lock_guard<std::recursive_mutex> lock(windowsSystem->executionMutex);
			windowsSystem->isPaused = true;
		}

		// If a mode switch was requested inside a hook, perform it now (outside the Unicorn callback)
		if (HandlePendingGateSwitch()) {
			ip = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));
			continue;
		}

		ip = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));

			// If we're done with the TLS, prepare the code for the next TLS
			if (ip == static_cast<uint64_t>(MagicTrap::TlsReturn)) {
				switch (currentTLS) {
					case DLL_PROCESS_ATTACH:
						processInfo.lastAttachedFinished = true;
						break;

					case DLL_THREAD_ATTACH:
						thread->tls.lastAttachedFinished = true;
						break;

					case DLL_THREAD_DETACH:
						thread->tls.lastDetachedFinished = true;
						break;

					case DLL_PROCESS_DETACH:
						processInfo.lastDetachedFinished = true;
						break;
				}

				// Back to ordinary execution — see PrepareTlsCallbacks for where this got set
				thread->currentExecPhase = 0;

				// Restore the stack with shadow space
				unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::BP), (Is64Mode() ? thread->stackInfo64.base : thread->stackInfo32.base) - 40);
				unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::SP), (Is64Mode() ? thread->stackInfo64.base : thread->stackInfo32.base) - 40);
			}

			// Save context after execution
			thread->SaveContext();

			break;
		}

		catch (UnicornEngineException& ex) {
			if (processInfo.breakpointStopPending) {
				processInfo.breakpointStopPending = false;
				thread->SaveContext();
				return;
			}

			// Check if the thread stopped intentionally or is waiting
			if (thread->status == ThreadStatus::Waiting || processInfo.status == ProcessInfo::Status::Waiting || windowsSystem->isPaused || windowsSystem->stopRequested || processInfo.status == ProcessInfo::Status::Stopped) {
				thread->SaveContext();
				return;
			}

			uint64_t currentIP = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP);

			if ((currentIP == 0 || thread->status == ThreadStatus::Stopped || processInfo.programExited) && !thread->tls.detached) {

				// Get return value before we mess with registers
				uint32_t retVal = Is64Mode() ? static_cast<uint32_t>(unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RAX)) : unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EAX);
				thread->exitCode = retVal;

				// Check for last thread
				bool isLastThread = true;
				for (auto& [id, t] : threads) {
					if (id != tid && t->status != ThreadStatus::Stopped && !t->tls.detaching) {
						isLastThread = false;
						break;
					}
				}

				if (isLastThread || processInfo.programExited)
					processInfo.programExited = true;

				// Initiate Thread Detach
				if (!thread->tls.detaching) {
					thread->tls.detaching = true;
					thread->tls.callbackIndex = 0;
					currentTLS = DLL_THREAD_DETACH;

					// Reset Thread Status to running so callbacks can execute
					thread->status = ThreadStatus::Running;

					// Restore stack to a safe place for the callbacks
					unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::BP), (Is64Mode() ? thread->stackInfo64.base : thread->stackInfo32.base) - 40);
					unicornEngine->WriteRegister<uint64_t>(GetModeRegister(RegId::SP), (Is64Mode() ? thread->stackInfo64.base : thread->stackInfo32.base) - 40);

					// Loop again to pick up the Detach Block
					continue;
				}
			}

			// Check Hook Redirection (Guard Page)
			if (processInfo.lastHookHandled) {
				processInfo.lastHookHandled = false;

				// Load the next instruction after the hook
				ip = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));

				if (++hookIterations >= kHookIterationsPerQuantum) {
					hookIterations = 0;

					bool otherRunnableWork = false;
					for (const auto& [otherTid, otherThread] : threads) {
						if (otherTid != tid && otherThread
							&& (otherThread->status == ThreadStatus::Running || otherThread->status == ThreadStatus::Waiting)) {
							otherRunnableWork = true;
							break;
						}
					}
					if (!otherRunnableWork) {
						for (const auto& [otherPid, otherProc] : windowsSystem->processes) {
							if (otherProc.get() != this && otherProc->processInfo.status == ProcessInfo::Status::Running) { otherRunnableWork = true; break; }
						}
					}

					bool midTransaction = gateSwitchPending
						|| processInfo.stepUseNativeSingleInstruction
						|| processInfo.breakpointStopPending
						|| thread->currentExecPhase != 0
						|| thread->tls.detaching
						|| processInfo.detaching
						|| processInfo.programExited
						|| windowsSystem->isPaused;

					if (otherRunnableWork && !midTransaction) {
						thread->SaveContext();
						return;
					}
				}

				continue;
			}

			// Attempt to dispatch the exception via SEH
			if (ExceptionDispatcher(*this).DispatchHardwareSEH(tid, ex)) {
				thread->SaveContext();

				ip = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));
				LogProcess(LogLevel::Info, "Exception Handled via SEH. Resuming execution.");

				continue;
			}

			else {
				const uint64_t faulting = Is64Mode() ? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP) : static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));
				if (windowsSystem->pauseOnCrash && processInfo.crashPausedAddress != faulting) {
					PauseOnCrash(faulting, TranslateErrorCode(ex.code));
					thread->SaveContext();
					return;
				}

				LogProcess(LogLevel::Error, std::format("Unhandled Exception in Thread {}: {}", tid, TranslateErrorCode(ex.code)));

				thread->status = ThreadStatus::Stopped;
				thread->exitCode = TranslateErrorCode(ex.code);
			}

			// Real thread crash, save context and throw to system scheduler
			thread->SaveContext();
			windowsSystem->FlushPendingLogEvents();
			throw;
		}
	}
}

/**
 * @brief Pauses execution on an unhandled exception, with the registers as they were at the fault.
 * @param address Faulting address.
 * @param code Exception code.
 */
void WindowsProcess::PauseOnCrash(uint64_t address, uint32_t code) {
	processInfo.crashPausedAddress = address;
	windowsSystem->isPaused = true;
	processInfo.breakpointStopPending = true;
	DispatchEvent(EVENT_BREAKPOINT_HIT, address, std::format("Unhandled Exception Breakpoint Hit: 0x{:X}", code));
	unicornEngine->Stop();
}

/**
 * @brief Simple Round-Robin Scheduler for threads within this process.
 * @param timeoutSeconds The execution timeout.
 * @return True if any thread ran, False if all are waiting/stopped.
 */
bool WindowsProcess::Schedule(uint32_t timeoutSeconds) {
	// Wake up waiting threads if their target has exited
	for (auto& [tid, t] : threads) {
		if (t->status == ThreadStatus::Waiting) {

			if (t->alertable && !t->apcQueue.empty()) {
				t->status = ThreadStatus::Running;
				t->waitTargetId = 0;
				t->waitTargetIds.clear();
				t->alertable = false;
				LogProcess(LogLevel::ProcScheduler, std::format("Waking Thread {} (Pending APC, Alertable Wait)", tid));
				continue;
			}

			if (t->waitingForMessage) {
				if (!t->msgQueue.empty()) {
					t->status = ThreadStatus::Running;
					t->waitingForMessage = false;
					LogProcess(LogLevel::ProcScheduler, std::format("Waking Thread {} (Message Posted)", tid));
				}
				continue;
			}

			if (!t->waitTargetIds.empty()) {
				uint32_t satisfiedIndex = 0;

				if (TryAcquireWaitTargets(t->waitTargetIds, tid, t->waitAll, satisfiedIndex)) {
					t->status = ThreadStatus::Running;
					t->waitSatisfied = true;
					t->waitSatisfiedIndex = satisfiedIndex;
					t->alertable = false;
					LogProcess(LogLevel::ProcScheduler, std::format("Waking Thread {} (Multi-Object Wait Satisfied, {} of {} targets, index {})", tid, t->waitAll ? t->waitTargetIds.size() : 1, t->waitTargetIds.size(), satisfiedIndex));
					t->waitTargetIds.clear();
				}
			}

			// If it's waiting for a local thread
			else if (threads.count(t->waitTargetId)) {
				WindowsThread* target = threads[t->waitTargetId].get();

				// If target thread is Stopped, wake it up
				if (target->status == ThreadStatus::Stopped) {
					uint32_t waitedTid = t->waitTargetId;
					t->status = ThreadStatus::Running;
					t->waitSatisfied = true;
					t->waitTargetId = 0;

					LogProcess(LogLevel::ProcScheduler, std::format("Waking Thread {} (Target Thread {} Exited)", tid, waitedTid));
				}
			}

			else if (WindowsProcess* targetProc = windowsSystem->GetProcess(t->waitTargetId); targetProc != nullptr) {
				// If target process is gone, wake the thread
				if (!targetProc || targetProc->processInfo.status == ProcessInfo::Status::Stopped) {
					uint32_t waitedPid = t->waitTargetId;
					t->status = ThreadStatus::Running;
					t->waitSatisfied = true;
					t->waitTargetId = 0;

					LogProcess(LogLevel::ProcScheduler, std::format("Waking Thread {} (Target Process {} Exited)", tid, waitedPid));
				}
			}

			else if (Handle* targetHandle = windowsSystem->GetHandle(t->waitTargetId); targetHandle && targetHandle->payload) {
				bool wake = false;
				if (targetHandle->type == Handle::Type::Event) {
					auto* es = reinterpret_cast<EventState*>(targetHandle->payload);
					if (es->signaled) {
						wake = true;
						if (!es->manualReset) es->signaled = false; // auto-reset consumes the signal on the thread that wakes
					}
				} else if (targetHandle->type == Handle::Type::Mutex) {
					auto* ms = reinterpret_cast<MutexState*>(targetHandle->payload);
					if (ms->ownerTid == 0) {
						ms->ownerTid = tid;
						ms->recursionCount = 1;
						wake = true;
					}
				} else if (targetHandle->type == Handle::Type::Semaphore) {
					auto* ss = reinterpret_cast<SemaphoreState*>(targetHandle->payload);
					if (ss->count > 0) {
						ss->count--;
						wake = true;
					}
				}

				if (wake) {
					t->status = ThreadStatus::Running;
					t->waitSatisfied = true;
					LogProcess(LogLevel::ProcScheduler, std::format("Waking Thread {} (Sync Object 0x{:X} Signaled)", tid, t->waitTargetId));
					t->waitTargetId = 0;
				}
			}

			if (t->status == ThreadStatus::Waiting && t->waitDeadlineMs != 0 && WindowsProcess::NowMs() >= t->waitDeadlineMs) {
				t->status = ThreadStatus::Running;
				t->waitTargetId = 0;
				t->waitTargetIds.clear();
				t->waitDeadlineMs = 0;
				t->waitTimedOut = true;
				LogProcess(LogLevel::ProcScheduler, std::format("Waking Thread {} (Wait Timed Out)", tid));
			}
		}
	}

	// Run the next runnable thread (round robin)
	auto it = threads.find(currentThreadId);

	if (it != threads.end())
		++it;

	if (it == threads.end())
		it = threads.begin();

	uint64_t count = threads.size();

	while (count-- > 0) {
		WindowsThread* t = it->second.get();

		// Runnable thread found
		if (t->status == ThreadStatus::Running) {
			RunThread(t->tid);
			return true;
		}

		++it;

		if (it == threads.end())
			it = threads.begin();
	}

	// No runnable threads found
	return false;
}

/**
 * @brief Sets a register in the CONTEXT64 struct based on the index.
 * @param ctx The CONTEXT64 struct to modify.
 * @param index The register index defined in PE specs.
 * @param value The value to set in the register.
 */
void WindowsProcess::SetContextRegister(CONTEXT64& ctx, uint8_t index, uint64_t value) {
	switch (index) {
		case 0: ctx.Rax = value; break;
		case 1: ctx.Rcx = value; break;
		case 2: ctx.Rdx = value; break;
		case 3: ctx.Rbx = value; break;
		case 4: ctx.Rsp = value; break;
		case 5: ctx.Rbp = value; break;
		case 6: ctx.Rsi = value; break;
		case 7: ctx.Rdi = value; break;
		case 8: ctx.R8 = value; break;
		case 9: ctx.R9 = value; break;
		case 10: ctx.R10 = value; break;
		case 11: ctx.R11 = value; break;
		case 12: ctx.R12 = value; break;
		case 13: ctx.R13 = value; break;
		case 14: ctx.R14 = value; break;
		case 15: ctx.R15 = value; break;
	}
}

/**
 * @brief Sets up the Windows Context for the emulated process.
 * @param ctxInfo The ContextInfo struct.
 */
void WindowsProcess::SetupContext(ContextInfo& ctxInfo) {

	/**
	 * @brief Setup the GDT and point a specific TEB address.
	 * @param tebAddress The TEB address to point.
	 */
	auto SetupGDT = [this](uint32_t tebAddress) {

		/**
		 * @brief Creates a GDT entry with specific values
		 * @param base The entry base address.
		 * @param limit The entry limit.
		 * @param access The entry access.
		 * @param gran The entry access flags.
		 * @return The entry value.
		 */
		auto CreateGdtEntry = [this](uint32_t base, uint32_t limit, uint8_t access, uint8_t gran) {
			return
				(static_cast<uint64_t>(limit) & 0xFFFF) |				// Bits 00-15: Limit Low
				((static_cast<uint64_t>(base) & 0xFFFF) << 16) |		// Bits 16-31: Base Low
				((static_cast<uint64_t>(base) & 0xFF0000) << 16) |		// Bits 32-39: Base Middle
				(static_cast<uint64_t>(access) << 40) |					// Bits 40-47: Access
				((static_cast<uint64_t>(limit) & 0xF0000) << 32) |		// Bits 48-51: Limit High
				((static_cast<uint64_t>(gran & 0xF0)) << 48) |			// Bits 52-55: Granularity/Flags
				((static_cast<uint64_t>(base & 0xFF000000) << 32));		// Bits 56-63: Base High
			};

		uint64_t gdtAddr = processInfo.config.context.gdtAddress;

		// We need 7 entries to cover up to selector 0x33 (Index 6)
		unicornEngine->AllocateMemory(gdtAddr, 0x1000, UC_PROT_READ | UC_PROT_WRITE);

		uint64_t gdtEntries[7] = { 0 };

		// Entry 0: NULL Descriptor
		gdtEntries[0] = 0;

		// Entry 1: Kernel Code Segment (Base = 0, Limit = 4GB, Exec / Read, Ring 0)
		gdtEntries[1] = CreateGdtEntry(0, 0xFFFFF, 0x9A, 0xC0);

		// Entry 2: Kernel Data Segment (Base = 0, Limit = 4GB, Read / Write, Ring 0)
		gdtEntries[2] = CreateGdtEntry(0, 0xFFFFF, 0x92, 0xC0);

		// Entry 3 (Selector 0x1B): TEB
		gdtEntries[3] = CreateGdtEntry(tebAddress, 0xFFF, 0xF2, 0xC0);

		// Entry 4 (Selector 0x23): 32-bit Code
		gdtEntries[4] = CreateGdtEntry(0, 0xFFFFF, 0xFA, 0xC0);

		// Entry 5 (Selector 0x2B): Data Segment
		gdtEntries[5] = CreateGdtEntry(0, 0xFFFFF, 0xF2, 0xC0);

		// Entry 6 (Selector 0x33): 64-bit Code (Long Mode)
		gdtEntries[6] = CreateGdtEntry(0, 0xFFFFF, 0xFA, 0xA0);

		// Write GDT to memory
		for (int i = 0; i < 7; i++)
			unicornEngine->WriteMemory(gdtAddr + (i * sizeof(uint64_t)), gdtEntries[i]);

		// Update GDTR
		uc_x86_mmr gdtr{};
		gdtr.base = gdtAddr;
		gdtr.limit = (7 * sizeof(uint64_t)) - 1;

		unicornEngine->WriteRegister<uc_x86_mmr>(UC_X86_REG_GDTR, gdtr);

		// x64 Process
		if (processInfo.is64) {
			// Force CPU into 64-bit Mode using Selector 0x33
			unicornEngine->WriteRegister(GetModeRegister(RegId::CS), 0x33);
			unicornEngine->WriteRegister(GetModeRegister(RegId::DS), 0x2B);
			unicornEngine->WriteRegister(GetModeRegister(RegId::ES), 0x2B);
			unicornEngine->WriteRegister(GetModeRegister(RegId::SS), 0x2B);

			// FS and GS BASES are handled via MSRs in SetupContext
		}

		// x86 Process
		else {
			// Force CPU into 32-bit Mode using Selector 0x23
			unicornEngine->WriteRegister(GetModeRegister(RegId::CS), 0x23);
			unicornEngine->WriteRegister(GetModeRegister(RegId::DS), 0x10);
			unicornEngine->WriteRegister(GetModeRegister(RegId::ES), 0x10);
			unicornEngine->WriteRegister(GetModeRegister(RegId::SS), 0x10);

			// FS points to TEB (Selector 0x1B)
			unicornEngine->WriteRegister(GetModeRegister(RegId::FS), 0x1B);
			unicornEngine->WriteRegister(GetModeRegister(RegId::GS), 0x10);
		}

		LogProcess(LogLevel::Info, std::format("GDT Setup Complete -> CS selector: 0x{:X}", (processInfo.is64 ? 0x33 : 0x23)));
		};

	const auto& peInfo = processInfo.peInfo;

	SetupGDT(static_cast<uint32_t>(processInfo.config.context.tebAddress32));

	// Allocate memory for the x64 PEB and TEB
	unicornEngine->AllocateMemory(processInfo.config.context.pebAddress64, 0x1000, UC_PROT_READ | UC_PROT_WRITE);

	// Setup the x64 PEB
	auto peb64 = std::make_unique<PEB64>();

	peb64->ImageBaseAddress = peInfo.imageBase;
	peb64->ProcessHeap = processInfo.config.heap.address64;

	// Link the x64 LDR to the PEB
	peb64->Ldr = processInfo.config.context.ldrAddress64;

	// Allocate and setup the x64 ProcessParameters
	uint64_t procParamsAddr64 = processInfo.config.context.processParametersAddress64;
	unicornEngine->AllocateMemory(procParamsAddr64, 0x1000, UC_PROT_READ | UC_PROT_WRITE);
	peb64->ProcessParameters = procParamsAddr64;
	RTL_USER_PROCESS_PARAMETERS64 params64;
	params64.StandardInput = processInfo.config.stdinHandle;
	params64.StandardOutput = processInfo.config.stdoutHandle;
	params64.StandardError = processInfo.config.stderrHandle;
	unicornEngine->WriteMemory(procParamsAddr64, params64);

	// Write the x64 PEB and TEB
	unicornEngine->WriteMemory(processInfo.config.context.pebAddress64, *peb64);

	// Allocate memory for the x86 PEB and TEB
	unicornEngine->AllocateMemory(processInfo.config.context.pebAddress32, 0x1000, UC_PROT_READ | UC_PROT_WRITE);
	unicornEngine->AllocateMemory(processInfo.config.context.tebAddress32, 0x1000, UC_PROT_READ | UC_PROT_WRITE);

	// Setup the x86 PEB
	auto peb32 = std::make_unique<PEB32>();

	peb32->ImageBaseAddress = static_cast<uint32_t>(peInfo.imageBase);
	peb32->ProcessHeap = processInfo.config.heap.address32;

	// Link the x86 LDR to the PEB
	peb32->Ldr = static_cast<uint32_t>(processInfo.config.context.ldrAddress32);

	// Allocate and setup the x86 ProcessParameters
	uint32_t procParamsAddr32 = processInfo.config.context.processParametersAddress32;
	unicornEngine->AllocateMemory(procParamsAddr32, 0x1000, UC_PROT_READ | UC_PROT_WRITE);
	peb32->ProcessParameters = procParamsAddr32;
	
	RTL_USER_PROCESS_PARAMETERS32 params32;
	params32.StandardInput = static_cast<uint32_t>(processInfo.config.stdinHandle);
	params32.StandardOutput = static_cast<uint32_t>(processInfo.config.stdoutHandle);
	params32.StandardError = static_cast<uint32_t>(processInfo.config.stderrHandle);
	unicornEngine->WriteMemory(procParamsAddr32, params32);

	// Allocate and setup the initial TEB
	auto initialTeb = std::make_unique<TEB32>();

	// Setup the x86 initial TEB (the starting SEH is set to none)
	initialTeb->NtTib.ExceptionList = 0xFFFFFFFF;
	initialTeb->NtTib.Self = static_cast<uint32_t>(processInfo.config.context.tebAddress32);
	initialTeb->ProcessEnvironmentBlock = static_cast<uint32_t>(processInfo.config.context.pebAddress32);

	// Point to the main process stack (defined in config)
	initialTeb->NtTib.StackBase = static_cast<uint32_t>(processInfo.config.stack32.base);
	initialTeb->NtTib.StackLimit = static_cast<uint32_t>(processInfo.config.stack32.base - processInfo.config.stack32.size);

	// Link the Wow64FastSyscall to the TEB
	initialTeb->Wow64FastSysCall = processInfo.config.context.wow64SyscallAddress;

	// Write the x86 PEB and TEB
	unicornEngine->WriteMemory(processInfo.config.context.tebAddress32, *initialTeb);
	unicornEngine->WriteMemory(processInfo.config.context.pebAddress32, *peb32);

	// Allocate _iobuf structures for stdin, stdout, stderr
	unicornEngine->AllocateMemory(processInfo.config.stdinHandle, 0x1000, UC_PROT_READ | UC_PROT_WRITE);

	__iobuf buffer[3]{};

	// Setup stdin
	buffer[0]._flag = 0x1000;				// _IOREAD
	buffer[0]._file = 0;

	// Setup stdout
	buffer[1]._flag = 0x800 | 0x40 | 0x20;	// _IOWRT | _IOFBF | _IOSTRG
	buffer[1]._file = 1;

	// Setup stderr
	buffer[2]._flag = 0x800 | 0x10;			// _IOWRT | _IONBF
	buffer[2]._file = 2;

	unicornEngine->WriteMemory(processInfo.config.stdinHandle,  buffer[0]);
	unicornEngine->WriteMemory(processInfo.config.stdoutHandle, buffer[1]);
	unicornEngine->WriteMemory(processInfo.config.stderrHandle, buffer[2]);

	LogProcess(LogLevel::Info, std::format("Context successfully initialized"));
}

/**
 * @brief Reports whether the emulated CPU has a PF_* processor feature.
 * @param processorFeature The PF_* identifier.
 * @return True if present.
 */
bool WindowsProcess::IsCpuFeaturePresent(uint32_t processorFeature) const {
	const CPUInfo& cpu = cpuInfo;
	bool present = false;

	switch (processorFeature) {
		// Baseline on any x86 CPU capable of running current Windows - not modeled per preset
		case PF_COMPARE_EXCHANGE_DOUBLE:
		case PF_RDTSC_INSTRUCTION_AVAILABLE:
		case PF_PAE_ENABLED:
		case PF_FASTFAIL_AVAILABLE:
			present = true;
			break;

		case PF_MMX_INSTRUCTIONS_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::MMX) != 0; break;
		case PF_XMMI_INSTRUCTIONS_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::SSE) != 0; break;
		case PF_XMMI64_INSTRUCTIONS_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::SSE2) != 0; break;
		case PF_SSE_DAZ_MODE_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::SSE) != 0; break;
		case PF_SSE3_INSTRUCTIONS_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::SSE3) != 0; break;
		case PF_SSSE3_INSTRUCTIONS_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::SSSE3) != 0; break;
		case PF_SSE4_1_INSTRUCTIONS_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::SSE4_1) != 0; break;
		case PF_SSE4_2_INSTRUCTIONS_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::SSE4_2) != 0; break;
		case PF_AVX_INSTRUCTIONS_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::AVX) != 0; break;
		case PF_AVX2_INSTRUCTIONS_AVAILABLE: present = cpu.leaf7.hasAVX2; break;
		case PF_AVX512F_INSTRUCTIONS_AVAILABLE: present = cpu.leaf7.hasAVX512F; break;
		case PF_COMPARE_EXCHANGE128:
		case PF_COMPARE64_EXCHANGE128:
			present = (cpu.leaf1.features & CPUInfo::CMPXCHG16B) != 0;
			break;
		case PF_XSAVE_ENABLED: present = (cpu.leaf1.features & CPUInfo::OSXSAVE) != 0; break;
		case PF_NX_ENABLED: present = (cpu.leaf80000001.extendedFeatures & CPUInfo::NX) != 0; break;
		case PF_RDRAND_INSTRUCTION_AVAILABLE: present = (cpu.leaf1.features & CPUInfo::RDRAND) != 0; break;
		case PF_RDTSCP_INSTRUCTION_AVAILABLE: present = (cpu.leaf80000001.extendedFeatures & CPUInfo::RDTSCP) != 0; break;
		case PF_RDWRFSGSBASE_AVAILABLE: present = cpu.leaf7.hasFSGSBASE; break;
		case PF_ERMS_AVAILABLE: present = cpu.leaf7.hasERMS; break;
		case PF_RDPID_INSTRUCTION_AVAILABLE: present = cpu.leaf7.hasRDPID; break;
		case PF_BMI2_INSTRUCTIONS_AVAILABLE: present = cpu.leaf7.hasBMI2; break;

		case PF_SECOND_LEVEL_ADDRESS_TRANSLATION:
		case PF_VIRT_FIRMWARE_ENABLED:
			present = !cpu.leaf40000000.vendorId.empty();
			break;

		default:
			present = false;
			break;
	}

	return present;
}

/**
 * @brief Sets up the fake CPU for the environment.
 * @param cpuInfo The CPUInfo struct.
 */
void WindowsProcess::SetupCPU(const CPUInfo& cpuInfo) {
	this->cpuInfo = cpuInfo;
	if (!cpuInfo.reportUnsupportedFeatures)
		this->cpuInfo.MaskUnsupportedFeatures();

	// Update the CPU info in the Unicorn engine
	unicornEngine->SetupCPUFeaures(this->cpuInfo);
}

/**
 * @brief Sets up the dependency dlls for the emulated process.
 * @param is64 True for 64 bit dlls, false otherwise.
 */
void WindowsProcess::SetupDependencyDlls(bool is64) {
	moduleLoader->SetupDependencyDlls(is64);
}

/**
 * @brief Sets up the dispatcher for the emulated process.
 */
void WindowsProcess::SetupDispatcher() {
	unicornEngine->AddMemHook(static_cast<uc_hook_type>(UC_HOOK_MEM_INVALID), [this](uc_mem_type type, uint64_t address, int size, int64_t value) -> bool {
		processInfo.lastFaultAddress = address;
		processInfo.lastFaultIsWrite = (type == UC_MEM_WRITE_UNMAPPED || type == UC_MEM_WRITE_PROT);

		return false;
	});

	// Code hook based on memory protection violation (guard page)
	unicornEngine->AddMemHook(UC_HOOK_MEM_FETCH_PROT, [this](uc_mem_type type, uint64_t address, int size, int64_t value) -> bool {

		/**
		 * @brief Finishes the hook by setting the return value and emulating a 'ret' instruction.
		 * @param stackBytes The function stack parameter size.
		 */
		auto FinishHook = [this](uint64_t stackBytes) {
			// x86
			if (!Is64Mode()) {
				// Emulate RET instruction
				uint32_t esp = unicornEngine->ReadRegister<uint32_t>(GetModeRegister(RegId::SP));
				uint32_t returnAddr = unicornEngine->ReadMemory<uint32_t>(esp);

				// Pop the old arguments and jump
				unicornEngine->WriteRegister(GetModeRegister(RegId::SP), esp + 4 + static_cast<uint32_t>(stackBytes));
				unicornEngine->WriteRegister(GetModeRegister(RegId::IP), static_cast<uint32_t>(returnAddr));
			}

			// x64
			else {
				// Emulate RET instruction
				uint64_t esp = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::SP));
				uint64_t returnAddr = unicornEngine->ReadMemory<uint64_t>(esp);

				// Pop the address and jump
				unicornEngine->WriteRegister(GetModeRegister(RegId::SP), static_cast<uint64_t>(esp + 8));
				unicornEngine->WriteRegister(GetModeRegister(RegId::IP), static_cast<uint64_t>(returnAddr));
			}
			};

		// Select the correct hook info based on the process mode
		auto& hookInfo = Is64Mode() ? processInfo.hookInfo64 : processInfo.hookInfo32;

		address = unicornEngine->ToVirtualAddress(address);

		auto& cache = hookInfo.fastLookup;
		auto it = cache.find(address);

		if (it != cache.end()) {
			// Access the struct fields directly
			const auto& entry = it->second;
			const auto& lookUpAddr = hookInfo.fastLookup[address];

			// Set the function name
			activeFunctionHookName = lookUpAddr.dllName + "!" + lookUpAddr.funcName;
			processInfo.isContextSwitching = false;

			// Check API breakpoints and a one-shot request to stop at the next call
			bool hitApiBreakpoint = false;
			bool hitWildcardApiBreakpoint = false;
			bool hitStepToCall = false;
			{
				std::lock_guard<std::recursive_mutex> lock(windowsSystem->executionMutex);
				std::string baseDll = lookUpAddr.dllName;
				if (baseDll.size() > 4 && (baseDll.compare(baseDll.size() - 4, 4, ".dll") == 0 || baseDll.compare(baseDll.size() - 4, 4, ".DLL") == 0)) {
					baseDll = baseDll.substr(0, baseDll.size() - 4);
				}
				std::string lowerBaseDll = baseDll;
				std::transform(lowerBaseDll.begin(), lowerBaseDll.end(), lowerBaseDll.begin(), ::tolower);
				std::string lowerFunc = lookUpAddr.funcName;
				std::transform(lowerFunc.begin(), lowerFunc.end(), lowerFunc.begin(), ::tolower);

				bool matchApi = false;
				for (const auto& bp : windowsSystem->apiBreakpoints) {
					std::string bpLower = bp;
					std::transform(bpLower.begin(), bpLower.end(), bpLower.begin(), ::tolower);
					size_t bang = bpLower.find('!');
					if (bang == std::string::npos) {
						if (bpLower == lowerFunc) {
							matchApi = true;
							break;
						}
					} else {
						std::string bpMod = bpLower.substr(0, bang);
						std::string bpFn = bpLower.substr(bang + 1);
						if (bpMod.size() > 4 && bpMod.compare(bpMod.size() - 4, 4, ".dll") == 0) {
							bpMod = bpMod.substr(0, bpMod.size() - 4);
						}
						if (bpFn == lowerFunc && (bpMod.empty() || bpMod == "*" || bpMod == lowerBaseDll)) {
							matchApi = true;
							break;
						}
					}
				}
				if (matchApi && processInfo.lastBreakpointAddress != address) {
					processInfo.lastBreakpointAddress = address;
					windowsSystem->isPaused = true;
					hitApiBreakpoint = true;
				} else if (windowsSystem->breakOnAnyApiCall && processInfo.lastBreakpointAddress != address &&
						   (!windowsSystem->breakOnAnyApiCallUniqueOnly || windowsSystem->apiCallsAlreadyBrokenOn.insert(activeFunctionHookName).second)) {
					processInfo.lastBreakpointAddress = address;
					windowsSystem->isPaused = true;
					hitWildcardApiBreakpoint = true;
				} else if (processInfo.stopAtNextApiCall) {
					processInfo.stopAtNextApiCall = false;
					windowsSystem->isPaused = true;
					hitStepToCall = true;
				}
			}

			if (hitApiBreakpoint || hitWildcardApiBreakpoint || hitStepToCall) {
				DispatchEvent(EVENT_BREAKPOINT_HIT, address, hitStepToCall ? "Step Breakpoint Hit: " + activeFunctionHookName
					: hitWildcardApiBreakpoint ? "Wildcard API Breakpoint Hit: " + activeFunctionHookName : activeFunctionHookName);
				// Keep IP at the guarded entry so resume re-enters the same hook address
				unicornEngine->WriteRegister(GetModeRegister(RegId::IP), address);
				processInfo.breakpointStopPending = true;
				unicornEngine->Stop();
				return false;
			}

			processInfo.lastBreakpointAddress = 0;

			if (!processInfo.overrideArgsPending.empty()) {
				for (const auto& [argIndex, argValue] : processInfo.overrideArgsPending) {
					SetFunctionArgument(argIndex, argValue);
					LogProcess(LogLevel::Info, std::format("API parameter {} overridden to 0x{:X}", argIndex, argValue));
				}
				processInfo.overrideArgsPending.clear();
			}

            LuaChain luaChain;
            luaChain.cpp = entry.callback;
            const bool hasLuaHook = ResolveLuaChain(address, NormalizeLuaHookName(entry.dllName, entry.funcName), luaChain);
            std::optional<unsigned int> luaArgc;
            if (hasLuaHook) {
                // The base's argc wins over a wrap's
                for (const auto& layer : luaChain.layers)
                    if (layer->argc) luaArgc = layer->argc;
            }

			// Check for API Evasion Return Override
			if (processInfo.overrideReturnPending) {
				unicornEngine->WriteRegister(GetModeRegister(RegId::AX), processInfo.overrideReturnValue);
				processInfo.overrideReturnPending = false;
				LogProcess(LogLevel::Info, std::format("API Callback bypassed. Overriding Return Value to 0x{:X}", processInfo.overrideReturnValue));
			}
            else if (hasLuaHook) {
                uint32_t apiLatency = (Utils::FastRand32(tscRngState) % kApiLatencyJitterRange) + kMinApiLatencyCycles;
                totalCyclesExecuted += apiLatency;
                RunLuaLayer(luaChain, 0);
            }
			// If a callback is registered, call it
			else if (entry.callback != nullptr) {
				// Simulate the massive overhead of a Ring 3 to Ring 0 API transition (kernel routines, I/O, etc.)
				uint32_t apiLatency = (Utils::FastRand32(tscRngState) % kApiLatencyJitterRange) + kMinApiLatencyCycles;
				totalCyclesExecuted += apiLatency;
				entry.callback(*this);
			}

			// If a callback is not registered, return a default value
			else {
				uint64_t ax = 0;

				unicornEngine->WriteRegister(GetModeRegister(RegId::AX), ax);
				LogProcess(LogLevel::Warning, std::format("(Unhandled) {}() -> Return value: 0x{:X}", entry.dllName + "!" + entry.funcName, ax));
			}

			WindowsThread* currentThread = GetThread(currentThreadId);

			if (currentThread && (currentThread->status != ThreadStatus::Running))
				return false;

			if (processInfo.status != ProcessInfo::Status::Running)
				return false;

			if (processInfo.isContextSwitching) {
				processInfo.isContextSwitching = false;
				processInfo.lastHookHandled = true;
				return false; // Stop execution to pick up the new IP
			}

			std::optional<uint32_t> scanned = ResolveStackCleanup(activeFunctionHookName, address);

			uint32_t cleanupBytes = 0;

			if (scanned.has_value())
				cleanupBytes = *scanned;
            // A C++ hook that ran keeps its own cleanup rules
            else if (!Is64Mode() && luaArgc && !luaChain.cppRan)
                cleanupBytes = *luaArgc * 4;
			else if (!Is64Mode())
				LogProcess(LogLevel::Warning, std::format("Disassembly could not resolve stack cleanup for '{}' - popping 0 bytes. If this is a __stdcall/NTAPI function, its caller's ESP will desync.", activeFunctionHookName));

			FinishHook(cleanupBytes);
			processInfo.lastHookHandled = true;

			// We return false because we need unicorn to stop execution so we can write the new RIP (handled in the Run())
			return false;
		}

		LogProcess(LogLevel::Fatal, std::format("Guard Page Violation at unmapped address: 0x{:X}", address));

		return false;
		});

	// Allocate executable memory for the return traps
	unicornEngine->AllocateMemory(windowsSystem->sehAddress, 0x1000, UC_PROT_READ | UC_PROT_EXEC);

	// Write NOPs
	unicornEngine->WriteMemory<uint8_t>(windowsSystem->sehAddress,     0x90);
	unicornEngine->WriteMemory<uint8_t>(windowsSystem->sehAddress + 1, 0x90);
	unicornEngine->WriteMemory<uint8_t>(windowsSystem->sehAddress + 2, 0x90);

	// Register the SEH Trap
	ExceptionDispatcher(*this).RegisterSehTrapHook();

	// SehReturn lives inside the shared MagicTrap::Base page - ensure it's mapped first
	InitializeMagicTraps();
	unicornEngine->WriteMemory<uint8_t>(static_cast<uint64_t>(MagicTrap::SehReturn), 0x90);
	ExceptionDispatcher(*this).RegisterSehUnwindTrapHook();

	// Allocate executable memory for the syscall hook
	unicornEngine->AllocateMemory(processInfo.config.context.wow64SyscallAddress, 0x1000, UC_PROT_READ | UC_PROT_EXEC);
	unicornEngine->WriteMemory<uint8_t>(processInfo.config.context.wow64SyscallAddress, 0x90);

	// Wow64 Syscall Hook
	unicornEngine->AddCodeHook(processInfo.config.context.wow64SyscallAddress, processInfo.config.context.wow64SyscallAddress, [this](uint64_t address, uint32_t size) {
		GetEngine()->WriteRegister<uint32_t>(UC_X86_REG_EAX, windowsSystem->HandleSyscall(GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_EAX), *this));

		// Emulate RET (the call instruction pushed the return address)
		uint32_t esp = unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP);
		uint32_t returnAddr = unicornEngine->ReadMemory<uint32_t>(esp);

		unicornEngine->WriteRegister(UC_X86_REG_ESP, esp + 4);
		unicornEngine->WriteRegister(UC_X86_REG_EIP, returnAddr);

		GetEngine()->Stop();
		});

	// InitTermReturn lives inside the shared MagicTrap::Base page - ensure it's mapped first
	InitializeMagicTraps();
	unicornEngine->WriteMemory<uint8_t>(static_cast<uint64_t>(MagicTrap::InitTermReturn), 0x90);

	// InitTerm Return Trap: fires when an initializer called by AdvanceInitTerm() returns
	unicornEngine->AddCodeHook(static_cast<uint64_t>(MagicTrap::InitTermReturn), static_cast<uint64_t>(MagicTrap::InitTermReturn), [this](uint64_t address, uint32_t size) {
		GetEngine()->Stop();
		AdvanceInitTerm();
		});

	unicornEngine->AddCodeHook(static_cast<uint64_t>(MagicTrap::TlsReturn), static_cast<uint64_t>(MagicTrap::TlsReturn), [this](uint64_t address, uint32_t size) {
		GetEngine()->Stop();
		});

	unicornEngine->WriteMemory<uint8_t>(static_cast<uint64_t>(MagicTrap::MissingImport), 0x90);
	unicornEngine->AddCodeHook(static_cast<uint64_t>(MagicTrap::MissingImport), static_cast<uint64_t>(MagicTrap::MissingImport), [this](uint64_t address, uint32_t size) {
		GetEngine()->Stop();

		if (Is64Mode()) {
			uint64_t esp = unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RSP);
			uint64_t returnAddr = unicornEngine->ReadMemory<uint64_t>(esp);

			LogProcess(LogLevel::Warning, std::format("Missing Import called (unresolved) - returning 0. Caller: 0x{:X}", returnAddr));

			unicornEngine->WriteRegister(UC_X86_REG_RAX, static_cast<uint64_t>(0));
			unicornEngine->WriteRegister(UC_X86_REG_RSP, esp + 8);
			unicornEngine->WriteRegister(UC_X86_REG_RIP, returnAddr);
		} else {
			uint32_t esp = unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_ESP);
			uint32_t returnAddr = unicornEngine->ReadMemory<uint32_t>(esp);

			LogProcess(LogLevel::Warning, std::format("Missing Import called (unresolved) - returning 0. Caller: 0x{:X}", returnAddr));

			unicornEngine->WriteRegister(UC_X86_REG_EAX, static_cast<uint32_t>(0));
			unicornEngine->WriteRegister(UC_X86_REG_ESP, esp + 4);
			unicornEngine->WriteRegister(UC_X86_REG_EIP, returnAddr);
		}
		});

	// CxxCatchTrampoline: fires once PerformUnwind has restored RSP/RBP for a matched C++ catch -
	// see ResumeCxxCatch()/processInfo.pendingCxxCatch
	unicornEngine->WriteMemory<uint8_t>(static_cast<uint64_t>(MagicTrap::CxxCatchTrampoline), 0x90);
	unicornEngine->AddCodeHook(static_cast<uint64_t>(MagicTrap::CxxCatchTrampoline), static_cast<uint64_t>(MagicTrap::CxxCatchTrampoline), [this](uint64_t address, uint32_t size) {
		GetEngine()->Stop();
		ResumeCxxCatch();
		});

	// VectoredReturn: fires when a VEH/VCH handler or the SetUnhandledExceptionFilter filter
	// returns - see ExceptionDispatcher::RegisterVectoredTrapHook()
	unicornEngine->WriteMemory<uint8_t>(static_cast<uint64_t>(MagicTrap::VectoredReturn), 0x90);
	ExceptionDispatcher(*this).RegisterVectoredTrapHook();
}

/**
 * @brief Sets up the process.
 * @param processConfiguration The process configuration to use.
 */
void WindowsProcess::SetupEnvironment(const ProcessConfig& processConfiguration) {

	/**
	 * @brief Initializes the simulated CPU uptime between 1 and 10 hours.
	 */
	auto InitializeCpuUptime = [this]() {
		// Generate a random uptime between 1 and 10 hours
		std::random_device rd;
		std::mt19937 gen(rd());
		std::uniform_int_distribution<int> secondsDist(3600, 36000);

		int randomSeconds = secondsDist(gen);

		// Convert to Cycles (Seconds * MHz * 1,000,000)
		uint64_t baseCycles = randomSeconds * static_cast<uint64_t>(cpuInfo.leaf16.baseMhz) * 1000000ULL;
		uint64_t jitter = Utils::GenerateRandomNumber(10000, 999999);
		totalCyclesExecuted = baseCycles + jitter;

		LogProcess(LogLevel::Info, std::format("CPU Virtual Uptime: {}h {}m {}s (Initial TSC: {})", (randomSeconds / 3600), ((randomSeconds / 60) % 60), ((randomSeconds % 3600) % 60), totalCyclesExecuted));
		};

	// Add a hook to count executed instructions and check for code breakpoints
	unicornEngine->AddCodeHook(0, 0xFFFFFFFFFFFFFFFF, [this](uint64_t address, uint32_t size) {
		if (windowsSystem->stopRequested.load(std::memory_order_acquire)) {
			processInfo.status = ProcessInfo::Status::Stopped;
			unicornEngine->Stop();
			return;
		}

		if (processInfo.pendingInsnHookStop) {
			processInfo.pendingInsnHookStop = false;
			unicornEngine->Stop();
			return;
		}

		const uint64_t maxInsns = windowsSystem->systemInfo.maxInstructions;
		if (maxInsns > 0) {
			uint64_t prev = windowsSystem->totalInstructionsExecuted.load(std::memory_order_relaxed);
			while (true) {
				if (prev >= maxInsns) {
					if (!windowsSystem->instructionLimitNoticeEmitted.exchange(true, std::memory_order_relaxed)) {
						LogProcess(LogLevel::Warning, std::format("Execution halted: maxInstructions limit ({}) reached.", maxInsns));
					}
					windowsSystem->stopRequested.store(true, std::memory_order_release);
					processInfo.status = ProcessInfo::Status::Stopped;
					unicornEngine->Stop();
					return;
				}
				if (windowsSystem->totalInstructionsExecuted.compare_exchange_weak(prev, prev + 1, std::memory_order_relaxed)) {
					break;
				}
			}
		} else {
			windowsSystem->totalInstructionsExecuted.fetch_add(1, std::memory_order_relaxed);
		}

		{
			uint8_t opcode = unicornEngine->ReadMemory<uint8_t>(address);
			bool isFarReturn = (opcode == 0xCB);

			if (!isFarReturn && (opcode & 0xF8) == 0x48) // REX prefix with W bit set
				isFarReturn = unicornEngine->ReadMemory<uint8_t>(address + 1) == 0xCB;

			if (isFarReturn) {
				uint64_t sp = unicornEngine->ReadRegister<uint64_t>(GetModeRegister(RegId::SP));
				uint64_t returnAddress, codeSelector;

				if (Is64Mode()) {
					returnAddress = unicornEngine->ReadMemory<uint64_t>(sp);
					codeSelector = unicornEngine->ReadMemory<uint64_t>(sp + 8);
				} else {
					returnAddress = unicornEngine->ReadMemory<uint32_t>(sp);
					codeSelector = unicornEngine->ReadMemory<uint32_t>(sp + 4);
				}

				if (codeSelector != 0x23 && codeSelector != 0x33) {
					LogProcess(LogLevel::Warning, std::format(
						"retf to invalid selector 0x{:X} at 0x{:X} - not present in the GDT, dispatching as an access violation.",
						codeSelector, address));

					ExceptionDispatcher dispatcher(*this);
					std::vector<uint64_t> args;
					bool handled = dispatcher.DispatchException(currentThreadId, EXCEPTION_ACCESS_VIOLATION, address, 0, args);

					if (!handled) {
						LogProcess(LogLevel::Fatal, "Unhandled exception from invalid retf selector. Terminating process.");
						processInfo.programExited = true;
						processInfo.exitCode = EXCEPTION_ACCESS_VIOLATION;
					}

					unicornEngine->Stop();
					return;
				}

				uc_mode targetMode = (codeSelector == 0x33) ? UC_MODE_64 : UC_MODE_32;

				// Pop the return arguments
				if (Is64Mode())
					unicornEngine->WriteRegister(UC_X86_REG_RSP, sp + 16);
				else
					unicornEngine->WriteRegister(UC_X86_REG_ESP, static_cast<uint32_t>(sp + 8));

				RequestGateSwitch(targetMode, returnAddress);
				unicornEngine->Stop();
				return;
			}
		}

		{
			uint8_t opcode = unicornEngine->ReadMemory<uint8_t>(address);
			uint8_t modrmOffset = 1;

			if ((opcode & 0xF0) == 0x40) { // REX prefix
				opcode = unicornEngine->ReadMemory<uint8_t>(address + 1);
				modrmOffset = 2;
			}

			if (opcode == 0xF6 || opcode == 0xF7) {
				uint8_t modrm = unicornEngine->ReadMemory<uint8_t>(address + modrmOffset);
				uint8_t regField = (modrm >> 3) & 0x7;

				if (regField == 6 || regField == 7) { // /6 = div, /7 = idiv
					std::vector<uint8_t> code = unicornEngine->ReadMemory(address, 15);
					DecodedInstruction decoded;

					if (capstoneEngine && capstoneEngine->DecodeInstruction(code, address, decoded) &&
						(decoded.id == X86_INS_DIV || decoded.id == X86_INS_IDIV) &&
						decoded.registerOperand != X86_REG_INVALID) {
						int ucReg = 0, widthBytes = 0;

						if (MapCapstoneGpRegToUnicorn(decoded.registerOperand, ucReg, widthBytes)) {
							bool isZero = false;

							switch (widthBytes) {
								case 1: isZero = unicornEngine->ReadRegister<uint8_t>(ucReg) == 0; break;
								case 2: isZero = unicornEngine->ReadRegister<uint16_t>(ucReg) == 0; break;
								case 4: isZero = unicornEngine->ReadRegister<uint32_t>(ucReg) == 0; break;
								case 8: isZero = unicornEngine->ReadRegister<uint64_t>(ucReg) == 0; break;
							}

							if (isZero) {
								LogProcess(LogLevel::Warning, std::format(
									"{} by zero at 0x{:X} - Unicorn does not trap #DE natively, dispatching manually.",
									decoded.mnemonic, address));

								ExceptionDispatcher dispatcher(*this);
								std::vector<uint64_t> args;
								bool handled = dispatcher.DispatchException(currentThreadId, EXCEPTION_INT_DIVIDE_BY_ZERO, address, 0, args);

								if (!handled) {
									LogProcess(LogLevel::Fatal, "Unhandled divide-by-zero exception. Terminating process.");
									processInfo.programExited = true;
									processInfo.exitCode = EXCEPTION_INT_DIVIDE_BY_ZERO;
								}

								unicornEngine->Stop();
								return;
							}
						}
					}
				}
			}
		}

		uint8_t insnCycle = (Utils::FastRand32(tscRngState) & 3) + 1; // 1 to 4 cycles

		/*
		 * @TODO: Implement instruction specific cycle count.
		 */

		 // Update total cycles executed
		totalCyclesExecuted += insnCycle;

		auto& system = *windowsSystem;
		bool hitStepBreakpoint = false;
		bool hitCodeBreakpoint = false;
		bool hitTlsBreakpoint = false;
		{
			std::lock_guard<std::recursive_mutex> lock(system.executionMutex);

			if (processInfo.stepBreakpoint != 0 &&
				(processInfo.stepBreakpoint == address || (processInfo.stepBreakpointAlt != 0 && processInfo.stepBreakpointAlt == address))) {
				processInfo.stepBreakpoint = 0;
				processInfo.stepBreakpointAlt = 0;
				system.isPaused = true;
				hitStepBreakpoint = true;
			}
			if (system.codeBreakpoints.count(address) > 0 && processInfo.lastCodeBreakpointAddress != address) {
				processInfo.lastCodeBreakpointAddress = address;
				system.isPaused = true;
				hitCodeBreakpoint = true;
			} else if (processInfo.lastCodeBreakpointAddress != 0 && processInfo.lastCodeBreakpointAddress != address) {
				processInfo.lastCodeBreakpointAddress = 0;
			}

			if (processInfo.pendingTlsBreakpointAddress != 0 && processInfo.pendingTlsBreakpointAddress == address) {
				processInfo.pendingTlsBreakpointAddress = 0;
				system.isPaused = true;
				hitTlsBreakpoint = true;
			}
		}

		CheckWriteThenExecute(address);
		CheckSectionHopUnpack(address);

		if (hitStepBreakpoint) {
			DispatchEvent(EVENT_BREAKPOINT_HIT, address, "Step Breakpoint Hit");
			processInfo.breakpointStopPending = true;
			unicornEngine->Stop();
		} else if (hitCodeBreakpoint) {
			DispatchEvent(EVENT_BREAKPOINT_HIT, address, "Code Breakpoint Hit");
			processInfo.breakpointStopPending = true;
			unicornEngine->Stop();
		} else if (hitTlsBreakpoint) {
			DispatchEvent(EVENT_BREAKPOINT_HIT, address, "TLS Callback Breakpoint Hit");
			processInfo.breakpointStopPending = true;
			unicornEngine->Stop();
		}
	});

	processInfo.config = processConfiguration;

	if (processInfo.config.stdinHandle) {
		windowsSystem->RegisterHandle(static_cast<uint32_t>(processInfo.config.stdinHandle), Handle::Type::ConsoleInput);
		if (auto* h = windowsSystem->GetHandle(static_cast<uint32_t>(processInfo.config.stdinHandle)))
			h->name = "CONIN$";
	}
	if (processInfo.config.stdoutHandle) {
		windowsSystem->RegisterHandle(static_cast<uint32_t>(processInfo.config.stdoutHandle), Handle::Type::ConsoleScreenBuffer);
		if (auto* h = windowsSystem->GetHandle(static_cast<uint32_t>(processInfo.config.stdoutHandle)))
			h->name = "CONOUT$ (stdout)";
	}
	if (processInfo.config.stderrHandle) {
		windowsSystem->RegisterHandle(static_cast<uint32_t>(processInfo.config.stderrHandle), Handle::Type::ConsoleScreenBuffer);
		if (auto* h = windowsSystem->GetHandle(static_cast<uint32_t>(processInfo.config.stderrHandle)))
			h->name = "CONOUT$ (stderr)";
	}

	// Setup Context
	SetupContext(processInfo.config.context);

	// Setup LDR
	InitializeLdr();

	// Load the three main dlls both for x86 and x64
	LoadDll("ntdll.dll", true);
	LoadDll("kernelbase.dll", true);
	LoadDll("kernel32.dll", true);

	LoadDll("ntdll.dll", false);
	LoadDll("kernelbase.dll", false);
	LoadDll("kernel32.dll", false);

	// Setup Dependencies for both x86 and x64
	SetupDependencyDlls(true);
	SetupDependencyDlls(false);

	// Register Default Hooks
	SetupDispatcher();

	// Setup Heap
	SetupHeap(processInfo.config.heap);

	SetupCPU(windowsSystem->systemInfo.cpuInfo);
	SetupKUserSharedData(windowsSystem->systemInfo.kuserSharedData);

	// Setup the fake CPU uptime
	InitializeCpuUptime();

	// Assign __declspec(thread) storage slots before any thread (including the main one) exists,
	// so CreateThread's TLS array allocation below has processInfo.tlsModules to work from
	RegisterTlsModules();

	uint64_t entryPoint = processInfo.peInfo.imageBase + processInfo.peInfo.addressOfEntryPoint;

	// Create the main thread
	currentThreadId = CreateThread(entryPoint, 0);

	// Mark Process as Running
	processInfo.status = ProcessInfo::Status::Running;
}

/**
 * @brief Setup the process heap.
 * @param heapInfo The HeapInfo struct.
 */
void WindowsProcess::SetupHeap(HeapInfo& heapInfo) {
	heapManager64 = std::make_unique<HeapManager>(GetEngine(), processInfo.userAllocator.get(), true);
	heapInfo.address64 = heapManager64->CreateHeap(kProcessHeapReserveBytes);

	LogProcess(LogLevel::Info, std::format("x64 Heap initialized -> Address: 0x{:X}", heapInfo.address64));

	heapManager32 = std::make_unique<HeapManager>(GetEngine(), processInfo.userAllocator.get(), false);
	heapInfo.address32 = heapManager32->CreateHeap(kProcessHeapReserveBytes); // Same growable-heap reasoning as the x64 pool above; still small against the 32-bit allocator's ~2 GiB span

	LogProcess(LogLevel::Info, std::format("x86 Heap initialized -> Address: 0x{:X}", heapInfo.address32));
}

/**
 * @brief Sets up the KUSER_SHARED_DATA structure.
 * @param kuserSharedData The KUSER_SHARED_DATA struct.
 */
void WindowsProcess::SetupKUserSharedData(const KUSER_SHARED_DATA& kuserSharedData) {
	if (processInfo.config.context.kuserSharedDataAddress == 0)
		throw WindowsProcessException("Failed to setup KUSER_SHARED_DATA: Environment not initialized");

	unicornEngine->AllocateMemory(processInfo.config.context.kuserSharedDataAddress, 0x1000, UC_PROT_READ);
	// Guests read ProcessorFeatures directly, so it follows the same CPU description as CPUID
	KUSER_SHARED_DATA data = kuserSharedData;
	for (uint32_t feature = 0; feature < std::size(data.ProcessorFeatures); ++feature)
		data.ProcessorFeatures[feature] = IsCpuFeaturePresent(feature);
	unicornEngine->WriteMemory(processInfo.config.context.kuserSharedDataAddress, data);
}

/**
 * @brief Sets up the stack for the emulated process.
 * @param stackInfo The StackInfo struct.
 */
void WindowsProcess::SetupStack(StackInfo& stackInfo) {
	uint64_t size = stackInfo.size;
	uint64_t base = stackInfo.base;

	// Allocate a thread specific stack
	uint64_t allocAddr = base - size;
	unicornEngine->AllocateMemory(allocAddr, size);

	// Shallow space
	unicornEngine->WriteMemory(base - 40, ToBytes<uint64_t>(0));
}

/**
 * @brief Steps one instruction from the current position.
 * @return The address of the next instruction after stepping.
 */
uint64_t WindowsProcess::Step() {
	// Get current RIP
	uint64_t currentRip = Is64Mode() 
		? unicornEngine->ReadRegister<uint64_t>(UC_X86_REG_RIP)
		: static_cast<uint64_t>(unicornEngine->ReadRegister<uint32_t>(UC_X86_REG_EIP));

	// If we stopped on a hooked API, step from the real call-site seen in the trace stream
	auto& hookInfo = Is64Mode() ? processInfo.hookInfo64 : processInfo.hookInfo32;
	bool stoppedOnHookedApi = hookInfo.fastLookup.count(currentRip) > 0;
	uint64_t stepSourceAddress = stoppedOnHookedApi && processInfo.lastTraceAddress != 0 ? processInfo.lastTraceAddress : currentRip;

	// Read and decode the instruction at the step source address
	std::vector<uint8_t> code = unicornEngine->ReadMemory(stepSourceAddress, 15);
	DecodedInstruction decoded;
	bool ok = capstoneEngine->DecodeInstruction(code, stepSourceAddress, decoded);
	uint32_t insnLength = ok ? decoded.byteSize : 0;

	if (!ok || insnLength == 0) {
		LogProcess(LogLevel::Warning, std::format("Failed to decode instruction at 0x{:X}; stepping one byte as fallback.", stepSourceAddress));
		insnLength = 1;
	}

	uint64_t nextInsnAddr = stepSourceAddress + insnLength;

	if (stoppedOnHookedApi || (ok && decoded.isCall)) {
		uint64_t returnAddr = stoppedOnHookedApi ? ExtractReturnAddress() : nextInsnAddr;

		if (returnAddr != 0) {
			processInfo.stepBreakpoint = returnAddr;
			processInfo.stepBreakpointAlt = 0;
			processInfo.stepUseNativeSingleInstruction = false;
			LogProcess(LogLevel::Info, std::format("Stepping over call at 0x{:X}, will break at 0x{:X}", stepSourceAddress, returnAddr));
			{
				std::lock_guard<std::recursive_mutex> lock(windowsSystem->executionMutex);
				windowsSystem->isPaused = false;
			}
			windowsSystem->executionCv.notify_all();
			return returnAddr;
		}
	}

	if (ok && decoded.isReturn) {
		uint64_t retTarget = ExtractReturnAddress();
		if (retTarget != 0) {
			processInfo.stepBreakpoint = retTarget;
			processInfo.stepBreakpointAlt = 0;
			processInfo.stepUseNativeSingleInstruction = false;
			LogProcess(LogLevel::Info, std::format("Stepping over return at 0x{:X}, will break at 0x{:X}", stepSourceAddress, retTarget));
			{
				std::lock_guard<std::recursive_mutex> lock(windowsSystem->executionMutex);
				windowsSystem->isPaused = false;
			}
			windowsSystem->executionCv.notify_all();
			return retTarget;
		}
	}

	processInfo.stepBreakpointAlt = 0;
	processInfo.stepUseNativeSingleInstruction = false;
	uint64_t reportedAddr = nextInsnAddr;

	if (ok && (decoded.isConditionalBranch || decoded.isUnconditionalBranch)) {
		if (decoded.isIndirectBranch || !decoded.hasImmediate || decoded.branchTarget == 0) {
			processInfo.stepUseNativeSingleInstruction = true;
			processInfo.stepBreakpoint = 0;
			LogProcess(LogLevel::Info, std::format("Stepping over indirect/unresolvable branch at 0x{:X}", stepSourceAddress));
		} else if (decoded.isUnconditionalBranch) {
			processInfo.stepBreakpoint = decoded.branchTarget;
			reportedAddr = decoded.branchTarget;
			LogProcess(LogLevel::Info, std::format("Stepping single instruction from 0x{:X} to 0x{:X} (unconditional branch)", stepSourceAddress, decoded.branchTarget));
		} else {
			processInfo.stepBreakpoint = nextInsnAddr;
			processInfo.stepBreakpointAlt = decoded.branchTarget;
			LogProcess(LogLevel::Info, std::format("Stepping single instruction from 0x{:X} to 0x{:X} or 0x{:X} (conditional branch)", stepSourceAddress, nextInsnAddr, decoded.branchTarget));
		}
	} else {
		processInfo.stepBreakpoint = nextInsnAddr;
		LogProcess(LogLevel::Info, std::format("Stepping single instruction from 0x{:X} to 0x{:X}", stepSourceAddress, nextInsnAddr));
	}

	{
		std::lock_guard<std::recursive_mutex> lock(windowsSystem->executionMutex);
		windowsSystem->isPaused = false;
	}
	windowsSystem->executionCv.notify_all();

	return reportedAddr;
}

/**
 * @brief Resumes execution until the next API call.
 */
void WindowsProcess::StepToNextApiCall() {
	LogProcess(LogLevel::Info, "Stepping to next API call.");
	{
		std::lock_guard<std::recursive_mutex> lock(windowsSystem->executionMutex);
		processInfo.stopAtNextApiCall = true;
		windowsSystem->isPaused = false;
	}
	windowsSystem->executionCv.notify_all();
}

/**
 * @brief Translates a Unicorn error code to Windows error code.
 * @param err The Unicorn error code.
 * @return The corresponding Windows error code.
 */
uint32_t WindowsProcess::TranslateErrorCode(uc_err err) {
	switch (err)
	{
		case UC_ERR_READ_UNMAPPED:
		case UC_ERR_READ_PROT:
		case UC_ERR_WRITE_UNMAPPED:
		case UC_ERR_WRITE_PROT:
		case UC_ERR_FETCH_UNMAPPED:
		case UC_ERR_FETCH_PROT:
			return EXCEPTION_ACCESS_VIOLATION;

		case UC_ERR_INSN_INVALID:
			return EXCEPTION_ILLEGAL_INSTRUCTION;
			break;

		default:
			return EXCEPTION_NONCONTINUABLE_EXCEPTION;
			break;
	}
}

/**
 * @brief Translates Unicorn memory protection flags to Windows memory protection flags.
 * @param protection The Unicorn memory protection flags.
 * @return The corresponding Windows memory protection flags.
 */
uint32_t WindowsProcess::TranslateUnicornMemoryProtect(uint32_t protection) {
    bool r = (protection & UC_PROT_READ) != 0;
    bool w = (protection & UC_PROT_WRITE) != 0;
    bool x = (protection & UC_PROT_EXEC) != 0;

    // Execute variants first when present
    if (x) {
        if (r && w)
            return PAGE_EXECUTE_READWRITE;

        if (r)
            return PAGE_EXECUTE_READ;

        if (w)
            return PAGE_EXECUTE_WRITECOPY;

        return PAGE_EXECUTE;
    }
		
    // Non-executable variants
    if (r && w)
        return PAGE_READWRITE;

    if (r)
        return PAGE_READONLY;

    if (w)
        return PAGE_WRITECOPY;

    return PAGE_NOACCESS;
}

/**
 * @brief Translates Windows memory protection flags to Unicorn memory protection flags.
 * @param protection The Windows memory protection flags.
 * @return The corresponding Unicorn memory protection flags.
 */
uint32_t WindowsProcess::TranslateWindowsMemoryProtect(uint32_t protection) {
	uint32_t prot = UC_PROT_NONE;

	// Map Windows protection flags to Unicorn flags
	if (protection & PAGE_EXECUTE)
		prot |= UC_PROT_EXEC;

	if (protection & PAGE_EXECUTE_READ)
		prot |= UC_PROT_EXEC | UC_PROT_READ;

	if (protection & PAGE_EXECUTE_READWRITE || protection & PAGE_EXECUTE_WRITECOPY)
		prot |= UC_PROT_EXEC | UC_PROT_READ | UC_PROT_WRITE;

	if (protection & PAGE_READONLY)
		prot |= UC_PROT_READ;

	if (protection & PAGE_READWRITE || protection & PAGE_WRITECOPY)
		prot |= UC_PROT_READ | UC_PROT_WRITE;

	return prot;
}

/**
 * @brief Atomically acquires the targets of a WaitForMultipleObjects/Ex wait, or acquires nothing at all.
 * @param targetIds The pids/tids/handle values being waited on, in lpHandles order.
 * @param waiterTid The waiting thread.
 * @param waitAll True for bWaitAll semantics, false for wait-for-any.
 * @param outIndex Receives the index of the target that satisfied a wait-for-any.
 * @return True if the wait was satisfied and the targets were acquired.
 */
bool WindowsProcess::TryAcquireWaitTargets(const std::vector<uint32_t>& targetIds, uint32_t waiterTid, bool waitAll, uint32_t& outIndex) {
	outIndex = 0;

	if (targetIds.empty())
		return false;

	if (!waitAll) {
		for (uint32_t i = 0; i < targetIds.size(); ++i) {
			if (EvaluateWaitTarget(targetIds[i], waiterTid, false)) {
				EvaluateWaitTarget(targetIds[i], waiterTid, true);
				outIndex = i;
				return true;
			}
		}
		return false;
	}

	for (uint32_t targetId : targetIds) {
		if (!EvaluateWaitTarget(targetId, waiterTid, false))
			return false;
	}

	for (uint32_t targetId : targetIds)
		EvaluateWaitTarget(targetId, waiterTid, true);

	return true;
}

/**
 * @brief Converts executed cycles into elapsed virtual milliseconds.
 * @param proc The WindowsProcess instance.
 * @return Elapsed virtual milliseconds.
 */
uint64_t WindowsProcess::VirtualElapsedMs(const WindowsProcess& proc) {
	uint64_t cyclesPerMs = static_cast<uint64_t>(proc.cpuInfo.leaf16.baseMhz) * 1000ULL;
	return cyclesPerMs > 0 ? proc.totalCyclesExecuted / cyclesPerMs : 0;
}

/**
 * @brief Reads the host monotonic clock for wait deadlines.
 * @return Milliseconds since the steady clock epoch.
 */
uint64_t WindowsProcess::NowMs() {
	return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
		std::chrono::steady_clock::now().time_since_epoch()).count());
}

/**
 * @brief Translates PE section characteristics to Unicorn memory protection flags.
 * @param characteristics The PE section characteristics.
 * @return The corresponding Unicorn memory protection flags.
 */
uint32_t WindowsProcess::TranslateWindowsPEProtect(uint32_t characteristics) {
	uint32_t prot = UC_PROT_NONE;

	if (characteristics & IMAGE_SCN_MEM_READ)
		prot |= UC_PROT_READ;

	if (characteristics & IMAGE_SCN_MEM_WRITE)
		prot |= UC_PROT_WRITE;

	if (characteristics & IMAGE_SCN_MEM_EXECUTE)
		prot |= UC_PROT_EXEC;

	return prot;
}

/**
 * @brief Unloads a dll from the Unicorn memory.
 * @param dllName The name of the dll to unload.
 * @param is64 Whether the dll is 64-bit or not.
 */
void WindowsProcess::UnloadDll(const std::string& dllName, bool is64) {
	moduleLoader->UnloadDll(dllName, is64);
}

/**
 * @brief Updates the GDT for the process.
 * @param tebAddress The TEB address.
 */
void WindowsProcess::UpdateGDT(uint64_t tebAddress) {
	// x64 mode does not use GDT for TEB base
	if (Is64Mode())
		return;

	uint64_t gdtAddr = processInfo.config.context.gdtAddress;

	uint32_t base = static_cast<uint32_t>(tebAddress);
	uint32_t limit = 0xFFF;
	uint8_t access = 0xF2;
	uint8_t gran = 0xC0;

	uint64_t entry =
		(static_cast<uint64_t>(limit) & 0xFFFF) |
		((static_cast<uint64_t>(base) & 0xFFFF) << 16) |
		((static_cast<uint64_t>(base) & 0xFF0000) << 16) |
		(static_cast<uint64_t>(access) << 40) |
		((static_cast<uint64_t>(limit) & 0xF0000) << 32) |
		((static_cast<uint64_t>(gran & 0xF0)) << 48) |
		((static_cast<uint64_t>(base) & 0xFF000000) << 32);

	// Write the new descriptor to GDT Entry 3
	unicornEngine->WriteMemory(gdtAddr + (3 * sizeof(uint64_t)), entry);
}

/**
 * @brief Updates the module count in the PEB LDR data.
 * @param moduleBase The base address of the module.
 * @param increment True to increment, false to decrement.
 * @return The new module count.
 */
int64_t WindowsProcess::UpdateModuleCount(uint64_t moduleBase, bool increment) const {
	return moduleLoader->UpdateModuleCount(moduleBase, increment);
}
