#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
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

}

// Expected guest-visible behaviour of each hook.
TEST(BcryptHooks, ExpectedBehavior) {

    /**
     * @struct Case
     * @brief An API call and its expected behavior.
     */
    struct Case {
        const char* name; ///< Export name.
        std::vector<uint64_t> args; ///< Call arguments.
        const char* log; ///< Expected hook message.
        const char* telemetry; ///< Expected telemetry substring.
        const char* overrideName; ///< Lua override function name.
    };
    const Case cases[] = {
        {"BCryptCloseAlgorithmProvider", {42, 0}, "BCryptCloseAlgorithmProvider(hAlgorithm: 0x2A) -> Status: 0x0", "", "hook_bCryptCloseAlgorithmProvider"},
        {"BCryptDestroyHash", {42}, "BCryptDestroyHash(hHash: 0x2A) -> Status: 0x0", "", "hook_bCryptDestroyHash"},
        {"BCryptDecrypt", {42, kData+32, 4, 0, kData, 4, kData+16, 0, 0, 0}, "BCryptDecrypt(hKey: 0x2A, cbInput: 4) -> Status: 0x0", "BCryptDecrypt 4 bytes", "hook_bCryptDecrypt"},
        {"BCryptEncrypt", {42, kData+32, 4, 0, kData, 4, kData+16, 0, 0, 0}, "BCryptEncrypt(hKey: 0x2A, cbInput: 4) -> Status: 0x0", "BCryptEncrypt 4 bytes", "hook_bCryptEncrypt"},
        {"BCryptDeriveKey", {42, 0, 0, kData, 4, kData+16, 0}, "BCryptDeriveKey(hSharedSecret: 0x2A, pszKdf: \"\", cbDerivedKey: 4) -> Status: 0x0", "BCryptDeriveKey kdf=", "hook_bCryptDeriveKey"},
        {"BCryptKeyDerivation", {42, 0, kData, 4, kData+16, 0}, "BCryptKeyDerivation(hKey: 0x2A, cbDerivedKey: 4) -> Status: 0x0", "BCryptKeyDerivation 4 bytes", "hook_bCryptKeyDerivation"},
        {"BCryptGenRandom", {42, kData, 4, 0}, "BCryptGenRandom(hAlgorithm: 0x2A, cbBuffer: 4) -> Status: 0x0", "BCryptGenRandom 4 bytes", "hook_bCryptGenRandom"},
        {"BCryptHashData", {42, kData+32, 4, 0}, "BCryptHashData(hHash: 0x2A, pbInput: 0x202020, cbInput: 4) -> Status: 0x0", "BCryptHashData 4 bytes", "hook_bCryptHashData"},
    };
    const std::map<std::string, std::vector<std::string>> events = {
        {"BCryptCloseAlgorithmProvider", {R"event(0|0|300000|BCryptCloseAlgorithmProvider(hAlgorithm: 0x2A) -> Status: 0x0|)event"}},
        {"BCryptDestroyHash", {R"event(0|0|300000|BCryptDestroyHash(hHash: 0x2A) -> Status: 0x0|)event"}},
        {"BCryptDecrypt", {R"event(4|5|202020|BCryptDecrypt 4 bytes|{"api":"BCryptDecrypt","key":42,"size":4})event", R"event(0|5|300000|BCryptDecrypt(hKey: 0x2A, cbInput: 4) -> Status: 0x0|)event"}},
        {"BCryptEncrypt", {R"event(4|5|202020|BCryptEncrypt 4 bytes|{"api":"BCryptEncrypt","key":42,"size":4})event", R"event(0|5|300000|BCryptEncrypt(hKey: 0x2A, cbInput: 4) -> Status: 0x0|)event"}},
        {"BCryptDeriveKey", {R"event(4|4|0|BCryptDeriveKey kdf=|{"api":"BCryptDeriveKey","kdf":"","size":4})event", R"event(0|4|300000|BCryptDeriveKey(hSharedSecret: 0x2A, pszKdf: "", cbDerivedKey: 4) -> Status: 0x0|)event"}},
        {"BCryptKeyDerivation", {R"event(4|4|0|BCryptKeyDerivation 4 bytes|{"api":"BCryptKeyDerivation","key":42,"size":4})event", R"event(0|4|300000|BCryptKeyDerivation(hKey: 0x2A, cbDerivedKey: 4) -> Status: 0x0|)event"}},
        {"BCryptGenRandom", {R"event(4|4|0|BCryptGenRandom 4 bytes|{"api":"BCryptGenRandom","size":4})event", R"event(0|4|300000|BCryptGenRandom(hAlgorithm: 0x2A, cbBuffer: 4) -> Status: 0x0|)event"}},
        {"BCryptHashData", {R"event(4|4|202020|BCryptHashData 4 bytes|{"api":"BCryptHashData","size":4})event", R"event(0|4|300000|BCryptHashData(hHash: 0x2A, pbInput: 0x202020, cbInput: 4) -> Status: 0x0|)event"}},
    };
    for (bool is64 : {false, true}) for (const auto& test : cases) {
        SCOPED_TRACE(test.name);
        Call call{"bcrypt", test.name, test.args, "", {}};
        auto setup = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData+32, std::vector<uint8_t>{1,2,3,4}); };
        const auto result = Dispatch(is64, call, setup);
        EXPECT_EQ(result.ax, 0u);
        EXPECT_EQ(result.sp, is64 ? kStack+8 : kStack+4+4*test.args.size());
        EXPECT_EQ(result.events, events.at(test.name));
        EXPECT_TRUE(Logged(result, test.log));
        if (*test.telemetry) { EXPECT_TRUE(Logged(result, test.telemetry)); }
        std::vector<uint8_t> expected(64, 0); expected[32]=1; expected[33]=2; expected[34]=3; expected[35]=4;
        std::string name(test.name);
        if (name == "BCryptEncrypt" || name == "BCryptDecrypt") { expected[0]=1; expected[1]=2; expected[2]=3; expected[3]=4; expected[16]=4; }
        if (name == "BCryptDeriveKey" || name == "BCryptKeyDerivation") { std::fill_n(expected.begin(), 4, 0xAA); expected[16]=4; }
        if (name == "BCryptGenRandom") { expected[0]=0x42; expected[1]=0x43; expected[2]=0x40; expected[3]=0x41; }
        EXPECT_EQ(result.memory, expected);
        call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
        const auto overridden = Dispatch(is64, call, setup);
        EXPECT_EQ(overridden.ax, 31u);
        EXPECT_TRUE(overridden.events.empty());
    }
}

TEST(BcryptHooks, BufferGuardsAndSilentFailures) {
    for (bool is64 : {false, true}) {
        for (const std::string name : {"BCryptEncrypt", "BCryptDecrypt"}) {
            for (const auto& args : std::vector<std::vector<uint64_t>>{
                    {1, kData+32, 4, 0, kData, 3, kData+16, 0, 0, 0},
                    {1, kData+32, 0x4000001, 0, kData, 0x4000001, kData+16, 0, 0, 0},
                    {1, 0x1234, 4, 0, kData, 4, kData+16, 0, 0, 0},
                    {1, kData+32, 4, 0, 0x1234, 4, kData+16, 0, 0, 0}}) {
                const auto outcome = Dispatch(is64, {"bcrypt", name, args, "", {}}, [](WindowsProcess& p) {
                    p.GetEngine()->WriteMemory(kData+32, std::vector<uint8_t>{1,2,3,4});
                });
                EXPECT_EQ(outcome.ax, 0u);
                EXPECT_EQ(outcome.memory[0], 0u);
                EXPECT_EQ(outcome.memory[16], 0u);
                EXPECT_EQ(outcome.events.size(), 2u);
            }
        }
        for (const std::string name : {"BCryptGenRandom", "BCryptDeriveKey", "BCryptKeyDerivation"}) {
            std::vector<uint64_t> args = name == "BCryptGenRandom" ? std::vector<uint64_t>{1, 0x1234, 4, 0} :
                name == "BCryptDeriveKey" ? std::vector<uint64_t>{1, 0, 0, 0x1234, 4, kData+16, 0} :
                std::vector<uint64_t>{1, 0, 0x1234, 4, kData+16, 0};
            const auto outcome = Dispatch(is64, {"bcrypt", name, args, "", {}});
            EXPECT_EQ(outcome.ax, 0u);
            EXPECT_EQ(outcome.events.size(), 2u);
            if (name != "BCryptGenRandom") { EXPECT_EQ(outcome.memory[16], 4u); }
        }
    }
}
