#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <filesystem>
#include <format>
#include <fstream>
#include <unistd.h>

/**
 * @namespace
 * @brief Helpers for Lua hook layer tests.
 */
namespace {
constexpr uint64_t kHook = 0x300000;    ///< Hooked export address
constexpr uint64_t kReturn = 0x200000;  ///< Guest return address
constexpr uint64_t kStack = 0x201000;   ///< Stack pointer at entry
constexpr uint64_t kData = 0x202000;    ///< Scratch buffer

/**
 * @struct Call
 * @brief One emulated API call.
 */
struct Call {
    std::string dll;                        ///< Module name
    std::string function;                   ///< Export name
    std::vector<uint64_t> args;             ///< Arguments
    std::string script;                     ///< User Lua script
    std::filesystem::path hooksDirectory;   ///< Hook folder override
};

/**
 * @struct Outcome
 * @brief Guest-visible state after a call.
 */
struct Outcome {
    uint64_t ax = 0;                    ///< EAX/RAX
    uint64_t sp = 0;                    ///< Stack pointer
    uint64_t lastError = 0;             ///< Last error
    uint64_t cycles = 0;                ///< Emulated cycles
    std::vector<uint8_t> memory;        ///< Scratch buffer
    std::vector<std::string> events;    ///< Serialized events
};

/**
 * @brief Dispatch one call through the guard-page hook path.
 * @param is64 Process bitness.
 * @param call Call description.
 * @param setup Optional guest memory preparation.
 * @return Resulting state.
 */
Outcome Dispatch(bool is64, const Call& call, const std::function<void(WindowsProcess&)>& setup = {}) {
    SystemInfo info('C', {}, {}, true);
    info.hooksDirectory = call.hooksDirectory;
    WindowsSystem system(std::move(info));
    WindowsProcess process(&system, is64, 123, 0, false, call.script);
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(kReturn, 0x3000, UC_PROT_ALL);
    engine->AllocateMemory(kHook, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
    CodeHookCallback cpp;
    if (auto it = system.systemCodeHooks.find(call.dll + "!" + call.function); it != system.systemCodeHooks.end()) cpp = it->second;
    hooks.fastLookup[kHook] = {cpp, call.dll, call.function};
    process.functionStackSizeScanned[call.dll + "!" + call.function] = static_cast<uint32_t>(call.args.size() * 4);
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{kStack});
    if (is64) engine->WriteMemory<uint64_t>(kStack, kReturn);
    else engine->WriteMemory<uint32_t>(kStack, static_cast<uint32_t>(kReturn));
    for (size_t i = 0; i < call.args.size(); ++i) process.SetFunctionArgument(static_cast<uint32_t>(i), call.args[i]);
    engine->WriteRegister(process.GetModeRegister(RegId::AX), uint64_t{0xAAAAAAAAAAAAAAAA});
    if (setup) setup(process);
    Outcome outcome;
    system.FlushPendingLogEvents();
    system.eventCallback = [&](const ToritoEvent& event) {
        outcome.events.push_back(std::format("{}|{}|{:X}|{}|{}", static_cast<int>(event.type), static_cast<int>(event.category),
            event.address, event.description, event.detail));
    };
    try { engine->Start(kHook, 0); } catch (const UnicornEngineException&) {}
    system.FlushPendingLogEvents();
    outcome.ax = engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX));
    outcome.sp = engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::SP));
    outcome.lastError = process.lastError;
    outcome.cycles = process.totalCyclesExecuted;
    outcome.memory = engine->ReadMemory(kData, 64);
    return outcome;
}

/**
 * @brief Whether any event contains a substring.
 * @param outcome Result to search.
 * @param text Substring.
 * @return True when found.
 */
bool Logged(const Outcome& outcome, const std::string& text) {
    for (const auto& event : outcome.events)
        if (event.find(text) != std::string::npos) return true;
    return false;
}

/**
 * @brief Prepare a UUID string at the scratch buffer.
 * @param process Target process.
 */
void WriteUuid(WindowsProcess& process) {
    const std::string uuid = "01234567-89ab-cdef-0123-456789abcdef";
    std::vector<uint8_t> bytes(uuid.begin(), uuid.end());
    bytes.push_back(0);
    process.GetEngine()->WriteMemory(kData + 0x100, bytes);
}

const Call kUuid{"rpcrt4", "UuidFromStringA", {kData + 0x100, kData}, "", {}};

/**
 * @brief Build the UUID call with a script.
 * @param script Lua script.
 * @return The call.
 */
Call Uuid(std::string script) {
    Call call = kUuid;
    call.script = std::move(script);
    return call;
}

/**
 * @brief Builds a Lua hook or wrapper for the UUID call.
 * @param kind Registration method.
 * @param body Lua function body.
 * @return Lua registration script.
 */
std::string Wrap(const std::string& kind, const std::string& body) {
    return "torito." + kind + "('rpcrt4!UuidFromStringA', {argc=2}, function(proc) " + body + " end)";
}
}

TEST(LuaLayers, UntouchedWrapperIsIdentical) {
    for (bool is64 : {false, true}) {
        for (const std::string kind : {"hook", "wrap"}) {
            const Outcome plain = Dispatch(is64, kUuid, WriteUuid);
            const Outcome wrapped = Dispatch(is64, Uuid(Wrap(kind, "return proc:original()")), WriteUuid);
            EXPECT_EQ(plain.ax, wrapped.ax);
            EXPECT_EQ(plain.sp, wrapped.sp);
            EXPECT_EQ(plain.lastError, wrapped.lastError);
            EXPECT_EQ(plain.cycles, wrapped.cycles);
            EXPECT_EQ(plain.memory, wrapped.memory);
            EXPECT_EQ(plain.events, wrapped.events);
            EXPECT_TRUE(Logged(plain, "UuidFromStringA("));
        }
    }
}

TEST(LuaLayers, ArgumentReturnAndReplacement) {
    for (bool is64 : {false, true}) {
        const Outcome plain = Dispatch(is64, kUuid, WriteUuid);
        const Outcome moved = Dispatch(is64, Uuid(Wrap("wrap", "proc:set_arg(1, proc:get_arg(1) + 16); return proc:original()")), WriteUuid);
        EXPECT_NE(moved.memory, plain.memory);
        EXPECT_TRUE(std::equal(plain.memory.begin(), plain.memory.begin() + 16, moved.memory.begin() + 16));
        const Outcome changed = Dispatch(is64, Uuid(Wrap("hook", "return proc:original() + 5")), WriteUuid);
        EXPECT_EQ(changed.ax, 5u);
        EXPECT_EQ(changed.memory, plain.memory);
        const Outcome replaced = Dispatch(is64, Uuid(Wrap("hook", "return 9")), WriteUuid);
        EXPECT_EQ(replaced.ax, 9u);
        EXPECT_EQ(replaced.sp, plain.sp);
        EXPECT_EQ(replaced.memory, std::vector<uint8_t>(64, 0));
    }
}

TEST(LuaLayers, ContextSwitchingHooksKeepTheirState) {
    Call init{"ucrtbase", "_initterm", {kData, kData}, "", {}};
    Call wrapped = init;
    wrapped.script = "torito.wrap('ucrtbase!_initterm', function(proc) proc:original(); return 77 end)";
    const Outcome plain = Dispatch(false, init);
    const Outcome layered = Dispatch(false, wrapped);
    EXPECT_EQ(layered.ax, plain.ax);
    EXPECT_EQ(layered.sp, plain.sp);
    EXPECT_TRUE(Logged(layered, "Lua return value ignored"));

    Call restore{"ntdll", "RtlRestoreContext", {kData + 0x400, 0}, "", {}};
    const auto context = [](WindowsProcess& process) {
        CONTEXT64 ctx{};
        ctx.ContextFlags = 0x10000B;
        ctx.Rip = kReturn;
        ctx.Rsp = kStack + 0x800;
        ctx.Rax = 0x55;
        ctx.EFlags = 0x202;
        process.GetEngine()->WriteMemory(kData + 0x400, ctx);
    };
    Call restoreWrapped = restore;
    restoreWrapped.script = "torito.wrap('ntdll!RtlRestoreContext', function(proc) proc:original(); return 77 end)";
    const Outcome a = Dispatch(true, restore, context);
    const Outcome b = Dispatch(true, restoreWrapped, context);
    EXPECT_EQ(a.sp, kStack + 0x800);
    EXPECT_EQ(b.sp, a.sp);
    EXPECT_EQ(a.ax, 0x55u);
    EXPECT_EQ(b.ax, a.ax);
}

TEST(LuaLayers, WrapOverLuaBaseAndStackedWraps) {
    for (bool is64 : {false, true}) {
        Call call{"example", "Layered", {1}, R"(
            torito.wrap('example!Layered', function(proc) return proc:original() * 10 end)
            torito.hook('example!Layered', {argc=1}, function(proc) return proc:get_arg(0) + 1 end)
            torito.wrap('example!Layered', function(proc) proc:set_arg(0, 4); return proc:original() + 3 end)
        )", {}};
        EXPECT_EQ(Dispatch(is64, call).ax, 53u);
    }
}

TEST(LuaLayers, OriginalRefusals) {
    for (bool is64 : {false, true}) {
        const Outcome twice = Dispatch(is64, Uuid(Wrap("wrap", "proc:original(); proc:original(); return 1")), WriteUuid);
        EXPECT_TRUE(Logged(twice, "original() called twice"));
        EXPECT_EQ(twice.ax, 0u);
        EXPECT_EQ(twice.memory, Dispatch(is64, kUuid, WriteUuid).memory);
        Call missing{"example", "NoBase", {}, "torito.hook('example!NoBase', {argc=0}, function(proc) return proc:original() end)", {}};
        EXPECT_TRUE(Logged(Dispatch(is64, missing), "has no implementation below"));
        Call overrideCall = Uuid(Wrap("wrap", "return proc:original()") + " function hook_uuidFromStringA(proc) proc:original() end");
        EXPECT_TRUE(Logged(Dispatch(is64, overrideCall, WriteUuid), "only valid directly inside"));
    }
}

TEST(LuaLayers, AliasesAndSyscallsFollowCppCoverage) {
    for (bool is64 : {false, true}) {
        Call call{"kernelbase", "GetLastError", {}, "torito.wrap('kernel32!GetLastError', function(proc) return proc:original() + 1 end)", {}};
        const Outcome outcome = Dispatch(is64, call, [is64](WindowsProcess& process) {
            auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
            hooks.hooks["kernelbase"].funcPhysAddr["GetLastError"] = {.addr = kHook, .forwarder = ""};
            process.lastError = 41;
        });
        EXPECT_EQ(outcome.ax, 42u);

        WindowsSystem system(SystemInfo('C', {}, {}, true));
        WindowsProcess process(&system, is64, 124, 0, false, "torito.wrap('ntdll!NtExample', function(proc) return proc:original() + 1 end)");
        process.SetupContext(process.processInfo.config.context);
        auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
        hooks.hooks["ntdll"].funcPhysAddr["NtExample"] = {.addr = kHook, .forwarder = ""};
        hooks.fastLookup[kHook] = {[](WindowsProcess& proc) {
            proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), uint64_t{6});
        }, "ntdll", "NtExample"};
        system.syscallFunctionNames[0x1234] = "NtExample";
        EXPECT_EQ(system.HandleSyscall(0x1234, process), 7u);
    }
}

// Expected values were captured from the C++ hooks before they were moved to Lua
TEST(LuaBaseHooks, PilotMatchesRemovedCpp) {

    /**
     * @struct Case
     * @brief Expected behavior of a base hook.
     */
    struct Case {
        const char* dll; ///< Module name.
        const char* function; ///< Export name.
        size_t argc; ///< Argument count.
        uint64_t ax; ///< Expected return value.
        int category; ///< Expected event category.
        const char* message; ///< Expected event description.
        const char* overrideName; ///< Lua override name.
    };
    const Case cases[] = {
        {"pstorec", "PStoreCreateInstance", 4, 0x80004001, 10, "PStoreCreateInstance(...) -> E_NOTIMPL", "hook_pStoreCreateInstance"},
        {"usp10", "ScriptIsComplex", 3, 1, 10, "ScriptIsComplex(...) -> S_FALSE (not complex)", "hook_scriptIsComplex"},
        {"inseng", "DownloadFile", 0, 0, 1, "DownloadFile() -> HRESULT: 0x0 (S_OK, no-op — undocumented API, not modeled)", "hook_downloadFile"},
    };
    for (bool is64 : {false, true}) {
        for (const Case& test : cases) {
            Call call{test.dll, test.function, std::vector<uint64_t>(test.argc, 0), "", {}};
            const Outcome outcome = Dispatch(is64, call);
            EXPECT_EQ(outcome.ax, test.ax) << test.function;
            EXPECT_EQ(outcome.sp, is64 ? kStack + 8 : kStack + 4 + test.argc * 4);
            EXPECT_EQ(outcome.events, (std::vector<std::string>{std::format("{}|{}|{:X}|{}|", static_cast<int>(EVENT_API_HOOK), test.category, kHook, test.message)}));
            call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
            const Outcome overridden = Dispatch(is64, call);
            EXPECT_EQ(overridden.ax, 31u) << test.function;
            EXPECT_TRUE(overridden.events.empty());
        }
    }
}

TEST(LuaBaseHooks, AmsiOverrideStillRunsBeforeTheBase) {
    for (bool is64 : {false, true}) {
        Call call{"amsi", "AmsiScanBuffer", std::vector<uint64_t>(6, 0),
            "function hook_amsiScanBuffer(proc) proc:set_return(31) return true end", {}};
        const Outcome outcome = Dispatch(is64, call);
        EXPECT_EQ(outcome.ax, 31u);
        EXPECT_FALSE(Logged(outcome, "AmsiScanBuffer("));
    }
}

TEST(LuaWrapFiles, WaitWrapMatchesUnwrappedCppAndCanBeDeleted) {
    const auto dir = std::filesystem::temp_directory_path() / ("torito-wrap-test-" + std::to_string(getpid()));
    std::filesystem::create_directories(dir);

    /**
     * @struct Cleanup
     * @brief Removes the temporary hook directory.
     */
    struct Cleanup {
        std::filesystem::path path; ///< Directory to remove.

        /**
         * @brief Removes the directory and its contents.
         */
        ~Cleanup() { std::filesystem::remove_all(path); }
    } cleanup{dir};
    {
        WindowsSystem system(SystemInfo('C', {}, {}, true));
        bool wrapped = false;
        for (const auto& [name, source] : system.systemInfo.builtinLuaHooks) {
            const auto file = std::filesystem::path(name.substr(1)).filename();
            if (file == "wrap_waits.lua") { wrapped = true; continue; }
            std::ofstream out(dir / file);
            out << source;
        }
        ASSERT_TRUE(wrapped);
    }
    const Call calls[] = {
        {"kernel32", "WaitForSingleObject", {0xBAD0, 0}, "", {}},
        {"kernel32", "WaitForSingleObjectEx", {0xBAD0, 0, 0}, "", {}},
        {"kernel32", "WaitForMultipleObjects", {0, 0, 0, 0}, "", {}},
        {"kernel32", "WaitForMultipleObjectsEx", {0, 0, 0, 0, 0}, "", {}},
    };
    // An unsignaled event parks the current thread inside the C++ hook
    const auto park = [](WindowsProcess& process) {
        process.threads[7] = std::make_unique<WindowsThread>(&process, 7);
        process.threads[7]->status = ThreadStatus::Running;
        process.currentThreadId = 7;
        const uint32_t handle = process.windowsSystem->CreateHandle(Handle::Type::Event, new EventState{});
        process.SetFunctionArgument(0, handle);
        process.SetFunctionArgument(1, INFINITE);
    };
    for (bool is64 : {false, true}) {
        for (Call call : calls) {
            const bool parks = call.function == "WaitForSingleObject";
            const std::function<void(WindowsProcess&)> setup = parks ? std::function<void(WindowsProcess&)>(park) : nullptr;
            const Outcome wrapped = Dispatch(is64, call, setup);
            call.hooksDirectory = dir;
            const Outcome plain = Dispatch(is64, call, setup);
            EXPECT_EQ(wrapped.ax, plain.ax) << call.function;
            EXPECT_EQ(wrapped.sp, plain.sp) << call.function;
            EXPECT_EQ(wrapped.lastError, plain.lastError) << call.function;
            EXPECT_EQ(wrapped.memory, plain.memory) << call.function;
            EXPECT_EQ(wrapped.events.size(), plain.events.size()) << call.function;
            if (parks) {
                EXPECT_EQ(plain.sp, kStack);
            }
        }
    }
}

TEST(LuaLayers, IntegerArgumentAndMemoryRoundTrip) {
    for (uint64_t value : {0x0020000000000001ULL, 0x8000000000000001ULL}) {
        Call call{"example", "Integer", {value, kData, 0, 0, value}, R"(
            torito.hook('example!Integer', {argc=5}, function(proc)
                local a, b = proc:get_arg(0), proc:get_arg(4)
                assert(math.type(a) == 'integer' and math.type(b) == 'integer' and a == b)
                assert(proc:write_u64(proc:get_arg(1), a))
                local read = proc:read_u64(proc:get_arg(1))
                assert(math.type(read) == 'integer' and read == a)
                proc:set_arg(0, read)
                proc:set_arg(4, read)
                assert(proc:get_arg(0) == a and proc:get_arg(4) == a)
                assert(proc:write_u64(proc:get_arg(1) + 8, proc:get_arg(4)))
                return 1
            end)
        )", {}};
        auto out = Dispatch(true, call);
        EXPECT_EQ(out.ax, 1u);
        std::vector<uint8_t> expected(64, 0);
        for (size_t i = 0; i < 8; ++i) expected[i] = expected[i + 8] = static_cast<uint8_t>(value >> (8 * i));
        EXPECT_EQ(out.memory, expected);
    }
}
