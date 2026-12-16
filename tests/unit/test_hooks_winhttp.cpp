#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <nlohmann/json.hpp>

/**
 * @namespace
 * @brief Test helpers and fixtures with internal linkage.
 */
namespace {

/**
 * @brief Check a WinHTTP call and its emitted events.
 * @param is64 Whether the guest is 64-bit.
 * @param name Export name.
 * @param argc Number of arguments.
 * @param log Expected hook log.
 * @param telemetry Whether request telemetry is expected.
 */
void Check(bool is64, const char* name, unsigned argc, const char* log, bool telemetry) {
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    WindowsProcess process(&system, is64, 123, 0, false);
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(0x200000, 0x3000, UC_PROT_ALL);
    engine->AllocateMemory(0x300000, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
    auto it = system.systemCodeHooks.find(std::string("winhttp!") + name);
    CodeHookCallback builtin;
    if (it != system.systemCodeHooks.end()) builtin = it->second;
    hooks.fastLookup[0x300000] = {builtin, "winhttp", name};
    process.functionStackSizeScanned[std::string("winhttp!") + name] = argc * 4;
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{0x201000});
    if (is64) engine->WriteMemory<uint64_t>(0x201000, 0x200000);
    else engine->WriteMemory<uint32_t>(0x201000, 0x200000);
    for (unsigned i = 0; i < argc; ++i) process.SetFunctionArgument(i, i == 0 ? 0x1234 : (i == 1 && telemetry ? 0x202100 : 0));
    engine->WriteMemory(0x202100, std::vector<uint8_t>{'X',0,':',0,' ',0,'y',0,0,0});
    engine->WriteMemory(0x202000, std::vector<uint8_t>(64, 0xa5));
    engine->WriteRegister(process.GetModeRegister(RegId::AX), uint64_t{99});
    std::vector<std::string> logs;
    std::vector<nlohmann::json> details;
    system.FlushPendingLogEvents();
    system.eventCallback = [&](const ToritoEvent& e) {
        if (e.type == EVENT_API_HOOK) logs.emplace_back(e.description);
        if (e.type == EVENT_TELEMETRY) {
            EXPECT_EQ(e.category, CATEGORY_NETWORK);
            EXPECT_STREQ(e.description, "WinHttpSendRequest hRequest=0x1234");
            details.push_back(nlohmann::json::parse(e.detail));
        }
    };
    try { engine->Start(0x300000, 0); } catch (const UnicornEngineException&) {}
    system.FlushPendingLogEvents();
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX)), 1u);
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::SP)), is64 ? 0x201008u : 0x201004u + argc * 4);
    EXPECT_EQ(engine->ReadMemory(0x202000, 64), std::vector<uint8_t>(64, 0xa5));
    ASSERT_EQ(logs.size(), 1u);
    EXPECT_EQ(logs[0], log);
    ASSERT_EQ(details.size(), telemetry ? 1u : 0u);
    if (telemetry) { EXPECT_EQ(details[0], (nlohmann::json{{"api", "WinHttpSendRequest"}, {"headers", "X: y"}})); }
}

/**
 * @brief Check the WinHTTP stub calls for one guest architecture.
 * @param is64 Whether the guest is 64-bit.
 */
void CheckAll(bool is64) {
    Check(is64, "WinHttpSendRequest", 7, "WinHttpSendRequest(hRequest: 0x1234) -> TRUE (stub)", true);
    Check(is64, "WinHttpReceiveResponse", 2, "WinHttpReceiveResponse(hRequest: 0x1234) -> TRUE (stub)", false);
    Check(is64, "WinHttpSetOption", 4, "WinHttp stub -> TRUE", false);
    Check(is64, "WinHttpSetTimeouts", 5, "WinHttp stub -> TRUE", false);
    Check(is64, "WinHttpGetIEProxyConfigForCurrentUser", 1, "WinHttp stub -> TRUE", false);
    Check(is64, "WinHttpGetProxyForUrl", 4, "WinHttp stub -> TRUE", false);
}
}
TEST(WinhttpHooks, X86) { CheckAll(false); }
TEST(WinhttpHooks, X64) { CheckAll(true); }
