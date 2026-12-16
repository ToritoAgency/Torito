#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <filesystem>
#include <format>
#include <fstream>
#include <unistd.h>

/**
 * @namespace
 * @brief Local helpers and fixtures for these hook tests.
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
TEST(Crypt32SechostHooks, ExpectedBehavior) {

    /**
     * @struct Case
     * @brief An API call and its expected behavior.
     */
    struct Case {
        const char* dll; ///< Module name.
        const char* name; ///< Export name.
        unsigned argc; ///< Number of arguments.
        uint64_t result; ///< Expected return value.
        const char* message; ///< Expected hook message.
        const char* overrideName; ///< Lua override function name.
        int category; ///< Expected event category.
    };
    const Case cases[] = {
        {"sechost", "CloseTrace", 1, 5, "CloseTrace(...) -> ERROR_ACCESS_DENIED", "hook_closeTrace", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "ControlTraceA", 4, 5, "ControlTraceA(...) -> ERROR_ACCESS_DENIED", "hook_controlTraceA", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "ControlTraceW", 4, 5, "ControlTraceW(...) -> ERROR_ACCESS_DENIED", "hook_controlTraceW", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "EnableTraceEx2", 8, 5, "EnableTraceEx2(...) -> ERROR_ACCESS_DENIED", "hook_enableTraceEx2", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "OpenTraceA", 1, 5, "OpenTraceA(...) -> ERROR_ACCESS_DENIED", "hook_openTraceA", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "OpenTraceW", 1, 5, "OpenTraceW(...) -> ERROR_ACCESS_DENIED", "hook_openTraceW", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "QueryAllTracesA", 3, 5, "QueryAllTracesA(...) -> ERROR_ACCESS_DENIED", "hook_queryAllTracesA", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "QueryAllTracesW", 3, 5, "QueryAllTracesW(...) -> ERROR_ACCESS_DENIED", "hook_queryAllTracesW", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "StartTraceA", 3, 5, "StartTraceA(...) -> ERROR_ACCESS_DENIED", "hook_startTraceA", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "StartTraceW", 3, 5, "StartTraceW(...) -> ERROR_ACCESS_DENIED", "hook_startTraceW", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "StopTraceA", 3, 5, "StopTraceA(...) -> ERROR_ACCESS_DENIED", "hook_stopTraceA", CATEGORY_ANTI_ANALYSIS},
        {"sechost", "StopTraceW", 3, 5, "StopTraceW(...) -> ERROR_ACCESS_DENIED", "hook_stopTraceW", CATEGORY_ANTI_ANALYSIS},
        {"crypt32", "CryptDecodeObjectEx", 8, 1, "CryptDecodeObjectEx(dwCertEncodingType: 0x0, pbEncoded: 0x0, cbEncoded: 0) -> Success: 1 (stub)", "hook_cryptDecodeObjectEx", CATEGORY_NONE},
        {"crypt32", "CryptSignMessage", 6, 1, "CryptSignMessage(pSignPara: 0x0) -> Success: 1 (stub)", "hook_cryptSignMessage", CATEGORY_NONE},
        {"crypt32", "CryptVerifyMessageSignature", 7, 1, "CryptVerifyMessageSignature(pVerifyPara: 0x0) -> Success: 1 (stub)", "hook_cryptVerifyMessageSignature", CATEGORY_NONE},
        {"crypt32", "CryptDecryptMessage", 5, 1, "CryptDecryptMessage(pDecryptPara: 0x0) -> Success: 1 (stub)", "hook_cryptDecryptMessage", CATEGORY_MEMORY},
        {"crypt32", "CryptEncryptMessage", 6, 1, "CryptEncryptMessage(pEncryptPara: 0x0) -> Success: 1 (stub)", "hook_cryptEncryptMessage", CATEGORY_MEMORY},
        {"crypt32", "CryptHashMessage", 9, 1, "CryptHashMessage(pHashPara: 0x0) -> Success: 1 (stub)", "hook_cryptHashMessage", CATEGORY_NONE},
        {"crypt32", "CryptUnprotectData", 7, 1, "CryptUnprotectData(pDataIn: 0x0) -> Success: 1 (stub)", "hook_cryptUnprotectData", CATEGORY_MEMORY},
        {"crypt32", "CryptProtectMemory", 3, 1, "CryptProtectMemory(pData: 0x0, cbData: 0) -> Success: 1 (data unmodified)", "hook_cryptProtectMemory", CATEGORY_MEMORY},
        {"crypt32", "CryptUnprotectMemory", 3, 1, "CryptUnprotectMemory(pData: 0x0, cbData: 0) -> Success: 1 (data unmodified)", "hook_cryptUnprotectMemory", CATEGORY_MEMORY},
    };
    for (bool is64 : {false, true}) for (const auto& test : cases) {
        Call call{test.dll, test.name, std::vector<uint64_t>(test.argc), "", {}};
        auto setup = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); };
        auto result = Dispatch(is64, call, setup);
        EXPECT_EQ(result.ax, test.result) << test.name;
        EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 4 + 4 * test.argc) << test.name;
        EXPECT_EQ(result.memory, std::vector<uint8_t>(64, 0x5a)) << test.name;
        ASSERT_EQ(result.events.size(), 1u) << test.name;
        EXPECT_EQ(result.events[0], std::format("{}|{}|{:X}|{}|", static_cast<int>(EVENT_API_HOOK), test.category, kHook, test.message)) << test.name;
        call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
        auto overridden = Dispatch(is64, call, setup);
        EXPECT_EQ(overridden.ax, 31u) << test.name;
        EXPECT_TRUE(overridden.events.empty()) << test.name;
    }
}

TEST(Crypt32SechostHooks, MemoryAndTelemetry) {
    for (bool is64 : {false, true}) {
        auto setup = [](WindowsProcess& p) {
            auto* e = p.GetEngine();
            e->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a));
            e->WriteMemory(kData, std::vector<uint8_t>{'a', 'b', 'c', 0});
        };
        for (const char* suffix : {"A", "W"}) {
            Call binary{"crypt32", std::string("CryptBinaryToString") + suffix, {kData, 3, 7, kData + 16, kData + 32}, "", {}};
            auto result = Dispatch(is64, binary, setup);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 24);
            EXPECT_EQ(std::vector<uint8_t>(result.memory.begin() + 16, result.memory.begin() + 21), (std::vector<uint8_t>{'Y','W','J','j',0}));
            EXPECT_EQ(std::vector<uint8_t>(result.memory.begin() + 32, result.memory.begin() + 36), (std::vector<uint8_t>{5,0,0,0}));
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_NE(result.events[0].find("CryptBinaryToString 3 bytes"), std::string::npos);
            EXPECT_NE(result.events[0].find("\"flags\":7"), std::string::npos);
            EXPECT_NE(result.events[1].find("CryptBinaryToString(pbBinary: 0x202000, cbBinary: 3, dwFlags: 0x7) -> Success: 1"), std::string::npos);
            Call str{"crypt32", std::string("CryptStringToBinary") + suffix, {kData, 3, 7, 0, kData + 32, 0, 0}, "", {}};
            result = Dispatch(is64, str, setup);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 32);
            EXPECT_EQ(std::vector<uint8_t>(result.memory.begin() + 32, result.memory.begin() + 36), (std::vector<uint8_t>{2,0,0,0}));
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_NE(result.events[0].find("CryptStringToBinary 3 chars"), std::string::npos);
            EXPECT_NE(result.events[1].find("CryptStringToBinary(pszString: 0x202000, cchString: 3, dwFlags: 0x7) -> Success: 1"), std::string::npos);
        }
        Call protect{"crypt32", "CryptProtectData", {kData, 0, 0, 0, kData + 16, 0, 0}, "", {}};
        auto result = Dispatch(is64, protect, setup);
        EXPECT_EQ(result.ax, 1u);
        EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 32);
        EXPECT_EQ(result.memory[16], 0x5a);
        ASSERT_EQ(result.events.size(), 2u);
        EXPECT_NE(result.events[0].find("\"dataIn\":2105344"), std::string::npos);
        EXPECT_NE(result.events[1].find("CryptProtectData(pDataIn: 0x202000, ppDataOut: 0x202010) -> Success: 1 (stub)"), std::string::npos);
    }
}

TEST(Crypt32SechostHooks, EventAccess) {
    for (bool is64 : {false, true}) for (uint64_t guid : {uint64_t{0}, kData}) {
        for (const char* name : {"EventAccessControl", "EventAccessRemove"}) {
            bool control = std::string(name) == "EventAccessControl";
            Call call{"sechost", name, control ? std::vector<uint64_t>{guid, 2, 3, 4, 1} : std::vector<uint64_t>{guid}, "", {}};
            auto result = Dispatch(is64, call);
            EXPECT_EQ(result.ax, guid ? 0u : 87u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 4 + 4 * call.args.size());
            EXPECT_EQ(result.memory, std::vector<uint8_t>(64, 0));
            ASSERT_EQ(result.events.size(), 1u);
            auto message = control ? std::format("EventAccessControl(Guid: 0x{:X}, Operation: 2, Sid: 0x3, Rights: 0x4, AllowOrDeny: true) -> Error code: {}", guid, guid ? 0 : 87) : std::format("EventAccessRemove(Guid: 0x{:X}) -> Error code: {}", guid, guid ? 0 : 87);
            EXPECT_NE(result.events[0].find(message), std::string::npos);
            call.script = std::string("function hook_eventAccess") + (control ? "Control" : "Remove") + "(p) p:set_return(31) return true end";
            EXPECT_EQ(Dispatch(is64, call).ax, 31u);
        }
    }
}

TEST(Crypt32SechostHooks, LargeBinaryEncodingWithinHookBudget) {
    for (bool is64 : {false, true}) {
        constexpr uint64_t input = 0x400000, output = 0x500000;
        constexpr uint32_t size = 100000;
        Call call{"crypt32", "CryptBinaryToStringA", {input, size, 0, output, kData}, "", {}};
        auto result = Dispatch(is64, call, [](WindowsProcess& p) {
            auto* e = p.GetEngine();
            e->AllocateMemory(input, 0x20000, UC_PROT_ALL);
            e->AllocateMemory(output, 0x30000, UC_PROT_ALL);
            e->WriteMemory(input, std::vector<uint8_t>(size, 'a'));
        });
        EXPECT_EQ(result.ax, 1u);
        EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 24);
        EXPECT_EQ(std::vector<uint8_t>(result.memory.begin(), result.memory.begin() + 4), (std::vector<uint8_t>{0xd9, 0x08, 0x02, 0}));
        ASSERT_EQ(result.events.size(), 2u);
        EXPECT_NE(result.events[0].find("CryptBinaryToString 100000 bytes"), std::string::npos);
    }
}
