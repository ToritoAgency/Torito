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
TEST(DnsTrustRandomHooks, ExpectedBehavior) {

    /**
     * @struct Case
     * @brief Expected behavior for an API call.
     */
    struct Case {
        const char* dll; ///< Module name.
        const char* name; ///< API or case name.
        std::vector<uint64_t> args; ///< Arguments passed to the call.
        uint64_t result; ///< Expected return value.
        const char* message; ///< Expected hook message.
        const char* overrideName; ///< Lua override name.
    };
    const Case cases[] = {
        {"dnsapi", "DnsQuery_A", {kData, 0x10001, 0, 0, 0, 0}, 9003, "DnsQuery(pszName: \"example.test\", wType: 1) -> DNS_ERROR_RCODE_NAME_ERROR", "hook_DnsQuery"},
        {"dnsapi", "DnsQuery_UTF8", {kData, 1, 0, 0, 0, 0}, 9003, "DnsQuery(pszName: \"example.test\", wType: 1) -> DNS_ERROR_RCODE_NAME_ERROR", "hook_DnsQuery"},
        {"dnsapi", "DnsQueryEx", {kData, 1, 0}, 9003, "DnsQuery(pszName: \"example.test\", wType: 1) -> DNS_ERROR_RCODE_NAME_ERROR", "hook_DnsQuery"},
        {"dnsapi", "DnsQuery_W", {kData, 1, 0, 0, 0, 0}, 9003, "DnsQuery_W(pszName: \"example.test\", wType: 1) -> DNS_ERROR_RCODE_NAME_ERROR", "hook_DnsQuery_W"},
        {"wintrust", "HTTPSCertificateTrust", {0}, 0, "HTTPSCertificateTrust(...) -> NT Status: 0x0 (trusted)", "hook_hTTPSCertificateTrust"},
        {"wintrust", "HTTPSFinalProv", {0}, 0, "HTTPSFinalProv(...) -> NT Status: 0x0 (trusted)", "hook_hTTPSFinalProv"},
        {"wintrust", "WTGetSignatureInfo", {0, 0, 0, 0, 0}, 0x800B0100, "WTGetSignatureInfo(...) -> TRUST_E_NOSIGNATURE", "hook_wTGetSignatureInfo"},
        {"cryptbase", "SystemFunction036", {0, 0}, 1, "SystemFunction036(RandomBuffer: 0x0, RandomBufferLength: 0) -> TRUE", "hook_systemFunction036"},
        {"cryptbase", "SystemFunction040", {kData, 0x100000002, 0x100000003}, 0, "SystemFunction040(Memory: 0x202000, MemoryLength: 2, OptionFlags: 0x3) -> NT Status: 0x0 (STATUS_SUCCESS, no-op)", "hook_systemFunction040"},
        {"cryptbase", "SystemFunction041", {kData, 2, 3}, 0, "SystemFunction041(Memory: 0x202000, MemoryLength: 2, OptionFlags: 0x3) -> NT Status: 0x0 (STATUS_SUCCESS, no-op)", "hook_systemFunction041"},
    };
    for (bool is64 : {false, true}) for (const auto& test : cases) {
        Call call{test.dll, test.name, test.args, "", {}};
        auto setup = [&](WindowsProcess& p) {
            std::vector<uint8_t> bytes(64, 0x5a);
            if (call.dll == "dnsapi") {
                bytes.assign(64, 0);
                std::string name = "example.test";
                for (size_t i = 0; i < name.size(); ++i) bytes[i * (call.function == "DnsQuery_W" ? 2 : 1)] = name[i];
            }
            p.GetEngine()->WriteMemory(kData, bytes);
        };
        auto result = Dispatch(is64, call, setup);
        EXPECT_EQ(result.ax, test.result) << test.name;
        EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 4 + 4 * test.args.size()) << test.name;
        std::vector<uint8_t> expected(64, 0x5a);
        if (call.dll == "dnsapi") {
            expected.assign(64, 0);
            std::string name = "example.test";
            for (size_t i = 0; i < name.size(); ++i) expected[i * (call.function == "DnsQuery_W" ? 2 : 1)] = name[i];
        }
        EXPECT_EQ(result.memory, expected) << test.name;
        ASSERT_FALSE(result.events.empty()) << test.name;
        EXPECT_EQ(result.events.back(), std::format("{}|{}|{:X}|{}|", static_cast<int>(EVENT_API_HOOK), static_cast<int>(call.dll == "dnsapi" ? CATEGORY_NETWORK : CATEGORY_ANTI_ANALYSIS), kHook, test.message)) << test.name;
        if (call.dll == "dnsapi") {
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_NE(result.events[0].find("\"name\":\"example.test\""), std::string::npos);
            EXPECT_NE(result.events[0].find("\"type\":1"), std::string::npos);
            EXPECT_NE(result.events[0].find(call.function == "DnsQuery_W" ? "DnsQuery_W \"example.test\" type=1" : "DnsQuery \"example.test\" type=1"), std::string::npos);
        } else EXPECT_EQ(result.events.size(), 1u);
        call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
        auto overridden = Dispatch(is64, call, setup);
        EXPECT_EQ(overridden.ax, 31u) << test.name;
        EXPECT_TRUE(overridden.events.empty()) << test.name;
    }
}

TEST(DnsTrustRandomHooks, RandomBufferWrite) {
    for (bool is64 : {false, true}) {
        Call call{"cryptbase", "SystemFunction036", {kData + 8, 32}, "", {}};
        auto result = Dispatch(is64, call, [](WindowsProcess& p) {
            p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a));
        });
        EXPECT_EQ(result.ax, 1u);
        EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 12);
        EXPECT_EQ(std::vector<uint8_t>(result.memory.begin(), result.memory.begin() + 8), std::vector<uint8_t>(8, 0x5a));
        EXPECT_NE(std::vector<uint8_t>(result.memory.begin() + 8, result.memory.begin() + 40), std::vector<uint8_t>(32, 0x5a));
        EXPECT_EQ(std::vector<uint8_t>(result.memory.begin() + 40, result.memory.end()), std::vector<uint8_t>(24, 0x5a));
    }
}
