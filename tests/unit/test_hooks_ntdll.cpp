#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <filesystem>
#include <format>
#include <fstream>
#include <unistd.h>

/**
 * @namespace
 * @brief Test helpers and fixtures with internal linkage.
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
    CodeHookCallback builtin;
    if (auto it = system.systemCodeHooks.find(call.dll + "!" + call.function); it != system.systemCodeHooks.end()) builtin = it->second;
    hooks.fastLookup[kHook] = {builtin, call.dll, call.function};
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

}

// Expected guest-visible behaviour of each hook.
TEST(NtdllHooks, ExpectedBehavior) {

    /**
     * @struct Case
     * @brief Expected behavior for an API call.
     */
    struct Case {
        const char* name; ///< API or case name.
        size_t argc; ///< Number of arguments.
        uint64_t result; ///< Expected return value.
        decltype(CATEGORY_THREAD) category; ///< Expected event category.
        const char* message; ///< Expected hook message.
        const char* overrideName; ///< Lua override name.
    };
    const Case cases[] = {
        {"DbgUiWaitStateChange", 2, 0xC0000001, CATEGORY_ANTI_ANALYSIS, "DbgUiWaitStateChange(...) -> STATUS_UNSUCCESSFUL (no debug object attached)", "hook_dbgUiWaitStateChange"},
        {"NtContinue", 2, 0, CATEGORY_THREAD, "NtContinue(...) -> NT Status: 0x0", "hook_ntContinue"},
        {"NtContinueEx", 2, 0, CATEGORY_THREAD, "NtContinueEx(...) -> NT Status: 0x0", "hook_ntContinueEx"},
        {"NtCreateThread", 8, 0xC00000BB, CATEGORY_THREAD, "NtCreateThread() -> NT Status: 0xC00000BB (not emulated, use NtCreateThreadEx)", "hook_ntCreateThread"},
        {"EtwEventRegister", 4, 87, CATEGORY_NONE, "EtwEventRegister(ProviderId: 0x0, EnableCallback: 0x0, CallbackContext: 0x0, RegHandle: 0x0 (0x0)) -> Error code: 87", "hook_etwEventRegister"},
        {"NtAddAtomEx", 4, 0, CATEGORY_PROCESS, "NtAddAtom(Name: \"\") -> Atom: 0xC000", "hook_ntAddAtomEx"},
        {"NtOpenMutant", 3, 0xC0000034, CATEGORY_SYNC, "NtOpenMutant(ObjectName: \"\") -> Handle: 0x0 (NT Status: 0xC0000034)", "hook_ntOpenMutant"},
        {"NtOpenSection", 3, 0xC0000034, CATEGORY_MEMORY, "NtOpenSection(name: \"\") -> Handle: 0x0, NT Status: 0xC0000034", "hook_ntOpenSection"},
        {"NtQueryInformationProcess", 5, 0, CATEGORY_NONE, "NtQueryInformationProcess(ProcessHandle: 0x0, ProcessInformationClass: 0, ProcessInformation: 0x0, ProcessInformationLength: 0, ReturnLength: 0x0) -> NT Status: 0x0 (unimplemented info class (default success, buffer untouched))", "hook_ntQueryInformationProcess"},
        {"EtwEventSetInformation", 4, 87, CATEGORY_NONE, "EtwEventSetInformation(RegHandle: 0x0, InformationClass: 0, EventInformation: 0x0, InformationLength: 0) -> Error code: 87", "hook_etwEventSetInformation"},
        {"EtwEventUnregister", 1, 87, CATEGORY_NONE, "EtwEventUnregister(RegHandle: 0x0) -> Error code: 87", "hook_etwEventUnregister"},
        {"NtLoadKey", 2, 0xC0000022, CATEGORY_REGISTRY, "NtLoadKey(...) -> STATUS_ACCESS_DENIED (hive persistence unsupported)", "hook_ntLoadKey"},
        {"NtLoadKey2", 3, 0xC0000022, CATEGORY_REGISTRY, "NtLoadKey2(...) -> STATUS_ACCESS_DENIED (hive persistence unsupported)", "hook_ntLoadKey2"},
        {"NtLoadKeyEx", 8, 0xC0000022, CATEGORY_REGISTRY, "NtLoadKeyEx(...) -> STATUS_ACCESS_DENIED (hive persistence unsupported)", "hook_ntLoadKeyEx"},
        {"NtQueryDirectoryObject", 7, 0x8000001A, CATEGORY_HANDLE, "NtQueryDirectoryObject(DirectoryHandle: 0x0) -> NT Status: 0x8000001A (STATUS_NO_MORE_ENTRIES)", "hook_ntQueryDirectoryObject"},
        {"NtOpenTransaction", 3, 0xC0000034, CATEGORY_PROCESS, "NtOpenTransaction(...) -> STATUS_OBJECT_NAME_NOT_FOUND", "hook_ntOpenTransaction"},
        {"NtPowerInformation", 5, 0, CATEGORY_ANTI_ANALYSIS, "NtPowerInformation(InformationLevel: 0) -> NT Status: 0x0", "hook_ntPowerInformation"},
        {"NtQueryDefaultUILanguage", 1, 0, CATEGORY_ANTI_ANALYSIS, "NtQueryDefaultUILanguage() -> LangId: 0x409", "hook_ntQueryDefaultUILanguage"},
        {"NtQueryInstallUILanguage", 1, 0, CATEGORY_ANTI_ANALYSIS, "NtQueryInstallUILanguage() -> LangId: 0x409", "hook_ntQueryInstallUILanguage"},
        {"NtQueryInformationThread", 5, 0, CATEGORY_ANTI_ANALYSIS, "NtQueryInformationThread(ThreadInformationClass: 0) -> NT Status: 0x0", "hook_ntQueryInformationThread"},
        {"NtQueryLicenseValue", 5, 0xC0000034, CATEGORY_ANTI_ANALYSIS, "NtQueryLicenseValue(...) -> STATUS_OBJECT_NAME_NOT_FOUND", "hook_ntQueryLicenseValue"},
    };
    for (bool is64 : {false, true}) for (const auto& test : cases) {
        Call call{"ntdll", test.name, std::vector<uint64_t>(test.argc, 0), "", {}};
        auto result = Dispatch(is64, call, [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); });
        EXPECT_EQ(result.ax, test.result) << test.name;
        EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 4 + 4 * test.argc) << test.name;
        EXPECT_EQ(result.memory, std::vector<uint8_t>(64, 0x5a)) << test.name;
        ASSERT_EQ(result.events.size(), 1u) << test.name;
        EXPECT_EQ(result.events[0], std::format("{}|{}|{:X}|{}|", static_cast<int>(EVENT_API_HOOK), static_cast<int>(test.category), kHook, test.message)) << test.name;
        call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
        auto overridden = Dispatch(is64, call);
        EXPECT_EQ(overridden.ax, 31u) << test.name;
        EXPECT_TRUE(overridden.events.empty()) << test.name;
    }
}

TEST(NtdllHooks, OutputMemory) {
    for (bool is64 : {false, true}) {
        for (const char* name : {"NtQueryDefaultUILanguage", "NtQueryInstallUILanguage"}) {
            Call call{"ntdll", name, {kData + 8}, "", {}};
            auto result = Dispatch(is64, call, [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); });
            auto expected = std::vector<uint8_t>(64, 0x5a);
            expected[8] = 9; expected[9] = 4;
            EXPECT_EQ(result.memory, expected) << name;
        }
        for (const char* name : {"NtPowerInformation", "NtQueryInformationThread"}) {
            Call call{"ntdll", name, name == std::string("NtPowerInformation") ? std::vector<uint64_t>{5, 0, 0, kData + 8, 16} : std::vector<uint64_t>{0, 5, kData + 8, 16, 0}, "", {}};
            auto result = Dispatch(is64, call, [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); });
            auto expected = std::vector<uint8_t>(64, 0x5a);
            std::fill(expected.begin() + 8, expected.begin() + 24, 0);
            EXPECT_EQ(result.memory, expected) << name;
        }
    }
}

TEST(NtdllHooks, ProcessCreationAndDelay) {
    for (bool is64 : {false, true}) {
        for (const auto& entry : {std::pair{"NtCreateProcess", 8u}, {"NtCreateProcessEx", 9u}, {"NtCreateUserProcess", 11u}}) {
            Call call{"ntdll", entry.first, std::vector<uint64_t>(entry.second, 0), "", {}};
            auto result = Dispatch(is64, call, [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); });
            EXPECT_EQ(result.ax, 0xC00000BBu);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 4 + 4 * entry.second);
            EXPECT_EQ(result.memory, std::vector<uint8_t>(64, 0x5a));
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_NE(result.events[0].find("NtCreateProcess (unsupported)"), std::string::npos);
            EXPECT_NE(result.events[0].find("\"supported\":false"), std::string::npos);
            EXPECT_NE(result.events[1].find("NtCreateProcess/NtCreateProcessEx/NtCreateUserProcess/RtlCreateUserProcess()"), std::string::npos);
            call.script = "function hook_ntCreateProcess(proc) proc:set_return(31) return true end";
            EXPECT_EQ(Dispatch(is64, call).ax, 31u);
        }
        Call call{"ntdll", "NtDelayExecution", {1, 123}, "", {}};
        auto result = Dispatch(is64, call, [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); });
        EXPECT_EQ(result.ax, 0u);
        EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 12);
        EXPECT_EQ(result.memory, std::vector<uint8_t>(64, 0x5a));
        ASSERT_EQ(result.events.size(), 2u);
        EXPECT_NE(result.events[0].find("NtDelayExecution(123)"), std::string::npos);
        EXPECT_NE(result.events[0].find("\"delay\":123"), std::string::npos);
        EXPECT_NE(result.events[1].find("NtDelayExecution(Alertable: true, DelayInterval: 123) -> 0x0 (no-op)"), std::string::npos);
        call.script = "function hook_ntDelayExecution(proc) proc:set_return(31) return true end";
        EXPECT_EQ(Dispatch(is64, call).ax, 31u);
    }
}

TEST(NtdllHooks, OpenEventMiss) {
    for (bool is64 : {false, true}) {
        Call call{"ntdll", "NtOpenEvent", {kData, 0, 0}, "", {}};
        auto result = Dispatch(is64, call, [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); });
        EXPECT_EQ(result.ax, 0xC0000034u);
        EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 16);
        EXPECT_EQ(result.memory, std::vector<uint8_t>(64, 0x5a));
        ASSERT_EQ(result.events.size(), 2u);
        EXPECT_NE(result.events[0].find("\"resolved\":false"), std::string::npos);
        EXPECT_NE(result.events[1].find("NtOpenEvent(DesiredAccess: 0x0, ObjectAttributes: \"\") -> NT Status: 0xC0000034 (EventHandle: 0x0)"), std::string::npos);
        call.script = "function hook_ntOpenEvent(proc) proc:set_return(31) return true end";
        EXPECT_EQ(Dispatch(is64, call).ax, 31u);
    }
}

TEST(NtdllHooks, StatefulWrites) {
    for (bool is64 : {false, true}) {
        for (const auto& entry : {std::pair{"EtwEventRegister", std::vector<uint64_t>{1, 0, 0, kData + 8}}, {"NtAddAtomEx", std::vector<uint64_t>{0, 0, kData + 8, 0}}, {"NtOpenMutant", std::vector<uint64_t>{kData + 8, 0, 0}}}) {
            Call call{"ntdll", entry.first, entry.second, "", {}};
            auto result = Dispatch(is64, call, [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); });
            auto expected = std::vector<uint8_t>(64, 0x5a);
            if (call.function == "EtwEventRegister") {
                std::fill(expected.begin() + 8, expected.begin() + 16, 0); expected[9] = 0xD0;
            } else if (call.function == "NtAddAtomEx") { expected[8] = 0; expected[9] = 0xC0; }
            else std::fill(expected.begin() + 8, expected.begin() + 16, 0);
            EXPECT_EQ(result.memory, expected) << entry.first;
        }
    }
}

TEST(NtdllHooks, SharedImplementationsMatch) {
    for (bool is64 : {false, true}) {
        for (const auto& args : {std::vector<uint64_t>{42}, std::vector<uint64_t>{0}}) {
            auto viaAdvapi32 = Dispatch(is64, {"advapi32", "EtwEventUnregister", args, "", {}});
            auto viaNtdll = Dispatch(is64, {"ntdll", "EtwEventUnregister", args, "", {}});
            EXPECT_EQ(viaNtdll.ax, viaAdvapi32.ax); EXPECT_EQ(viaNtdll.sp, viaAdvapi32.sp);
            EXPECT_EQ(viaNtdll.memory, viaAdvapi32.memory); EXPECT_EQ(viaNtdll.events, viaAdvapi32.events);
        }
        auto directoryArgs = std::vector<uint64_t>{42, 0, 0, 0, 0, 0, 0};
        auto zwDirectory = Dispatch(is64, {"ntdll", "ZwQueryDirectoryObject", directoryArgs, "", {}});
        auto ntDirectory = Dispatch(is64, {"ntdll", "NtQueryDirectoryObject", directoryArgs, "", {}});
        EXPECT_EQ(ntDirectory.ax, zwDirectory.ax); EXPECT_EQ(ntDirectory.sp, zwDirectory.sp);
        EXPECT_EQ(ntDirectory.memory, zwDirectory.memory); EXPECT_EQ(ntDirectory.events, zwDirectory.events);
        auto args = std::vector<uint64_t>{42, 0x100000005, kData, 0x100000007};
        auto viaAdvapi32 = Dispatch(is64, {"advapi32", "EtwEventSetInformation", args, "", {}});
        auto viaNtdll = Dispatch(is64, {"ntdll", "EtwEventSetInformation", args, "", {}});
        EXPECT_EQ(viaNtdll.ax, viaAdvapi32.ax); EXPECT_EQ(viaNtdll.sp, viaAdvapi32.sp);
        EXPECT_EQ(viaNtdll.memory, viaAdvapi32.memory); EXPECT_EQ(viaNtdll.events, viaAdvapi32.events);
    }
}
