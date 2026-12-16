#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <format>

/**
 * @namespace
 * @brief Test helpers and fixtures with internal linkage.
 */
namespace {

/**
 * @struct Case
 * @brief Expected behavior for an API call.
 */
struct Case {
    const char* name; ///< API or case name.
    unsigned argc; ///< Number of arguments.
    uint64_t result; ///< Expected return value.
    const char* log; ///< Expected hook log.
    const char* overrideName; ///< Lua override name.
    std::vector<uint64_t> args; ///< Arguments passed to the call.
    std::vector<std::pair<int,int>> writes; ///< Expected zeroed memory ranges.
    const char* telemetry; ///< Expected telemetry description.
};
const Case cases[] = {
 {"NetShareAdd",4,5,"NetShareAdd(servername: 0x1234, level: 2, buf: 0x5678, parm_err: 0x202000) -> NET_API_STATUS: 5","hook_netShareAdd",{0x1234,2,0x5678,0x202000},{{0,4}},"NetShareAdd() share creation attempt|{\"api\":\"NetShareAdd\",\"level\":2,\"technique\":\"share_enum\"}"},
 {"NetShareCheck",3,2306,"NetShareCheck(servername: 0x1234, device: \"\", type: 0x5678) -> NET_API_STATUS: 2306 (not shared)","hook_netShareCheck",{0x1234,0,0x5678},{},nullptr},
 {"NetShareEnum",7,0,"NetShareEnum(servername: 0x1234, level: 2, bufptr: 0x202000, prefmaxlen: 0x5678) -> NET_API_STATUS: 0 (0 shares)","hook_netShareEnum",{0x1234,2,0x202000,0x5678,0x202010,0x202020,0x202030},{{0,-1},{16,4},{32,4},{48,4}},"NetShareEnum() share enumeration|{\"api\":\"NetShareEnum\",\"shareCount\":0,\"technique\":\"share_enum\"}"},
 {"NetShareGetInfo",4,2310,"NetShareGetInfo(servername: 0x1234, netname: \"\", level: 2) -> NET_API_STATUS: 2310 (not found)","hook_netShareGetInfo",{0x1234,0,2,0x202000},{{0,-1}},nullptr},
 {"NetShareSetInfo",5,2310,"NetShareSetInfo(servername: 0x1234, netname: \"\", level: 2, buf: 0x5678) -> NET_API_STATUS: 2310 (not found)","hook_netShareSetInfo",{0x1234,0,2,0x5678,0x202000},{{0,4}},nullptr},
 {"DsEnumerateDomainTrustsW",5,0,"DsEnumerateDomainTrustsW(...) -> ERROR_SUCCESS (0 trusts)","hook_dsEnumerateDomainTrustsW",{0,0,0,0x202000,0x202010},{{0,4},{16,8}},nullptr},
 {"NetUserGetInfo",4,0x8ad1,"NetUserGetInfo(...) -> NERR_UserNotFound","hook_netUserGetInfo",{0,0,0,0},{},nullptr},
 {"NetUserGetLocalGroups",8,0,"NetUserGetLocalGroups(...) -> NERR_Success (0 groups)","hook_netUserGetLocalGroups",{0,0,0,0,0,0x202000,0x202010,0x202020},{{0,8},{16,4},{32,4}},nullptr},
};

/**
 * @brief Check a NetAPI call and its optional override.
 * @param is64 Whether the guest is 64-bit.
 * @param test Expected call behavior.
 * @param overridden Whether the Lua override is enabled.
 */
void Check(bool is64, const Case& test, bool overridden) {
    SCOPED_TRACE(std::format("{}!{} x{} override={}", "netapi32", test.name, is64 ? 64 : 86, overridden));
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    std::string script = overridden ? std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end" : "";
    WindowsProcess process(&system, is64, 123, 0, false, script);
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(0x200000, 0x3000, UC_PROT_ALL);
    engine->AllocateMemory(0x300000, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
    const std::string key = std::string("netapi32!") + test.name;
    CodeHookCallback builtin;
    if (auto it = system.systemCodeHooks.find(key); it != system.systemCodeHooks.end()) builtin = it->second;
    hooks.fastLookup[0x300000] = {builtin, "netapi32", test.name};
    process.functionStackSizeScanned[key] = test.argc * 4;
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{0x201000});
    if (is64) engine->WriteMemory<uint64_t>(0x201000, 0x200000);
    else engine->WriteMemory<uint32_t>(0x201000, 0x200000);
    for (unsigned i = 0; i < test.argc; ++i) process.SetFunctionArgument(i, test.args[i]);
    engine->WriteMemory(0x202000, std::vector<uint8_t>(64, 0xa5));
    engine->WriteRegister(process.GetModeRegister(RegId::AX), uint64_t{99});
    std::vector<std::string> events;
    system.FlushPendingLogEvents();
    system.eventCallback = [&](const ToritoEvent& e) { events.push_back(std::format("{}|{}|{:X}|{}|{}", static_cast<int>(e.type), static_cast<int>(e.category), e.address, e.description, e.detail)); };
    try { engine->Start(0x300000, 0); } catch (const UnicornEngineException&) {}
    system.FlushPendingLogEvents();
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX)), overridden ? 31u : test.result);
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::SP)), is64 ? 0x201008u : 0x201004u + test.argc * 4);
    std::vector<uint8_t> expectedMemory(64, 0xa5);
    if (!overridden) for (auto [offset, width] : test.writes) for (int i = 0; i < (width == -1 ? (is64 ? 8 : 4) : width); ++i) expectedMemory[offset+i] = 0;
    EXPECT_EQ(engine->ReadMemory(0x202000, 64), expectedMemory);
    std::vector<std::string> expected;
    if (!overridden) {
        if (test.telemetry) expected.push_back(std::format("{}|{}|0|{}", static_cast<int>(EVENT_TELEMETRY), static_cast<int>(CATEGORY_ANTI_ANALYSIS), test.telemetry));
        expected.push_back(std::format("{}|{}|300000|{}|", static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_ANTI_ANALYSIS), test.log));
    }
    EXPECT_EQ(events, expected);
}
}
// Expected guest-visible behaviour of each hook.
TEST(Netapi32Hooks, X86) { for (const auto& test : cases) { Check(false, test, false); Check(false, test, true); } }
TEST(Netapi32Hooks, X64) { for (const auto& test : cases) { Check(true, test, false); Check(true, test, true); } }
