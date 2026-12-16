#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <format>

/**
 * @namespace
 * @brief Local helpers and fixtures for these hook tests.
 */
namespace {

/**
 * @struct Case
 * @brief An API call and its expected behavior.
 */
struct Case {
    const char* dll; ///< Module name.
    const char* name; ///< Export name.
    unsigned argc; ///< Number of arguments.
    uint64_t result; ///< Expected return value.
    const char* log; ///< Expected hook message.
    const char* overrideName; ///< Lua override function name.
    bool telemetry; ///< Whether telemetry is expected.
};
const Case cases[] = {
    {"iphlpapi", "GetAdaptersAddresses", 5, 232, "GetAdaptersAddresses(Family: 4660) -> ERROR_NO_DATA", "hook_GetAdaptersAddresses", false},
    {"iphlpapi", "GetAdaptersInfo", 2, 232, "GetAdaptersInfo() -> ERROR_NO_DATA", "hook_GetAdaptersInfo", false},
    {"iphlpapi", "GetIpNetTable", 3, 232, "GetIpNetTable() -> ERROR_NO_DATA", "hook_GetIpNetTable", false},
    {"iphlpapi", "IcmpSendEcho", 8, 0, "IcmpSendEcho(hIcmpFile: 0x1234, DestinationAddress: 0x5678) -> 0 (timeout)", "hook_IcmpSendEcho", true},
    {"iphlpapi", "IcmpSendEcho2", 11, 0, "IcmpSendEcho(hIcmpFile: 0x1234, DestinationAddress: 0x5678) -> 0 (timeout)", "hook_IcmpSendEcho", true},
    {"kernel32", "IcmpSendEcho", 8, 0, "IcmpSendEcho(hIcmpFile: 0x1234, DestinationAddress: 0x5678) -> 0 (timeout)", "hook_IcmpSendEcho", true},
};

/**
 * @brief Check a hook call and its emitted events.
 * @param is64 Whether the guest uses 64-bit mode.
 * @param test Call and expected behavior.
 * @param overridden Whether to install a Lua override.
 */
void Check(bool is64, const Case& test, bool overridden) {
    SCOPED_TRACE(std::format("{}!{} x{} override={}", test.dll, test.name, is64 ? 64 : 86, overridden));
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    std::string script = overridden ? std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end" : "";
    WindowsProcess process(&system, is64, 123, 0, false, script);
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(0x200000, 0x3000, UC_PROT_ALL);
    engine->AllocateMemory(0x300000, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
    const std::string key = std::string(test.dll) + "!" + test.name;
    CodeHookCallback builtin;
    if (auto it = system.systemCodeHooks.find(key); it != system.systemCodeHooks.end()) builtin = it->second;
    hooks.fastLookup[0x300000] = {builtin, test.dll, test.name};
    process.functionStackSizeScanned[key] = test.argc * 4;
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{0x201000});
    if (is64) engine->WriteMemory<uint64_t>(0x201000, 0x200000);
    else engine->WriteMemory<uint32_t>(0x201000, 0x200000);
    for (unsigned i = 0; i < test.argc; ++i) process.SetFunctionArgument(i, i == 0 ? 0x1234 : i == 1 ? 0x5678 : 0x202000);
    engine->WriteMemory(0x202000, std::vector<uint8_t>(64, 0xa5));
    engine->WriteRegister(process.GetModeRegister(RegId::AX), uint64_t{99});
    std::vector<std::string> events;
    system.FlushPendingLogEvents();
    system.eventCallback = [&](const ToritoEvent& e) { events.push_back(std::format("{}|{}|{:X}|{}|{}", static_cast<int>(e.type), static_cast<int>(e.category), e.address, e.description, e.detail)); };
    try { engine->Start(0x300000, 0); } catch (const UnicornEngineException&) {}
    system.FlushPendingLogEvents();
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX)), overridden ? 31u : test.result);
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::SP)), is64 ? 0x201008u : 0x201004u + test.argc * 4);
    EXPECT_EQ(engine->ReadMemory(0x202000, 64), std::vector<uint8_t>(64, 0xa5));
    std::vector<std::string> expected;
    if (!overridden) {
        if (test.telemetry) expected.push_back(std::format("{}|{}|0|IcmpSendEcho|{{\"api\":\"IcmpSendEcho\",\"dest\":22136}}", static_cast<int>(EVENT_TELEMETRY), static_cast<int>(CATEGORY_NETWORK)));
        expected.push_back(std::format("{}|{}|300000|{}|", static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_NETWORK), test.log));
    }
    EXPECT_EQ(events, expected);
}
}
// Expected guest-visible behaviour of each hook.
TEST(IphlpapiHooks, X86) { for (const auto& test : cases) { Check(false, test, false); Check(false, test, true); } }
TEST(IphlpapiHooks, X64) { for (const auto& test : cases) { Check(true, test, false); Check(true, test, true); } }
