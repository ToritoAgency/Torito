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

/**
 * @brief Whether any event contains a substring.
 * @param outcome Result to search.
 * @param text Substring.
 * @return True when found.
 */
[[maybe_unused]] bool Logged(const Outcome& outcome, const std::string& text) {
    for (const auto& event : outcome.events)
        if (event.find(text) != std::string::npos) return true;
    return false;
}

}

// Expected guest-visible behaviour of each hook.
TEST(Ws2Hooks, ExpectedBehavior) {

    /**
     * @struct Case
     * @brief Expected behavior for an API call.
     */
    struct Case {
        const char* name; ///< API name.
        std::vector<uint64_t> args; ///< Call arguments.
        uint64_t result; ///< Expected return value.
        const char* log; ///< Expected hook log.
        const char* overrideName; ///< Lua override name.
    };
    const Case cases[] = {
        {"bind", {42, 0, 0}, 0, "bind(s: 0x2A) -> 0 (success)", "hook_bind"},
        {"Bind", {42, 0, 0}, 0, "bind(s: 0x2A) -> 0 (success)", "hook_bind"},
        {"freeaddrinfo", {42}, 0xAAAAAAAAAAAAAAAAull, "freeaddrinfo(pAddrInfo: 0x2A)", "hook_freeaddrinfo"},
        {"htonl", {0x12345678}, 0x78563412, "byte_swap(value: 0x12345678) -> Swapped: 0x78563412", "hook_htonl"},
        {"ntohl", {0x12345678}, 0x78563412, "byte_swap(value: 0x12345678) -> Swapped: 0x78563412", "hook_htonl"},
        {"htons", {0x12345678}, 0x7856, "byte_swap(value: 0x5678) -> Swapped: 0x7856", "hook_htons"},
        {"ntohs", {0x12345678}, 0x7856, "byte_swap(value: 0x5678) -> Swapped: 0x7856", "hook_htons"},
        {"inet_addr", {kData+32}, 0x04030201, "inet_addr(cp: 0x202020 (\"1.2.3.4\")) -> 0x4030201", "hook_inet_addr"},
        {"ioctlsocket", {42, 18, 0}, 0, "ioctlsocket(s: 0x2A, cmd: 0x12) -> 0 (success)", "hook_ioctlsocket"},
        {"listen", {42, 3}, 0, "listen(s: 0x2A, backlog: 3) -> 0 (success)", "hook_listen"},
        {"Listen", {42, 3}, 0, "listen(s: 0x2A, backlog: 3) -> 0 (success)", "hook_listen"},
        {"select", {3, 0, 0, 0, 0}, 0, "select(nfds: 3) -> 0 (timeout)", "hook_select"},
        {"setsockopt", {42, 2, 3, 0, 0}, 0, "setsockopt(s: 0x2A, level: 2, optname: 3) -> 0 (success)", "hook_setsockopt"},
        {"WSACleanup", {}, 0, "WSACleanup() -> Return: 0", "hook_wsaCleanup"},
        {"WSAIoctl", {42, 18, 0, 0, 0, 0, 0, 0, 0}, 0, "WSAIoctl(s: 0x2A, dwIoControlCode: 0x12) -> 0 (success, stub)", "hook_WSAIoctl"},
        {"WSASend", {42, 0, 0, 0, 0, 0, 0}, 0, "WSASend(s: 0x2A) -> 0 (success, stub)", "hook_WSASend"},
        {"WSASendTo", {42, 0, 0, 0, 0, 0, 0, 0, 0}, 0, "WSASend(s: 0x2A) -> 0 (success, stub)", "hook_WSASend"},
        {"WSASendMsg", {42, 0, 0, 0, 0, 0}, 0, "WSASend(s: 0x2A) -> 0 (success, stub)", "hook_WSASend"},
        {"WSAStartup", {0x202, kData}, 0, "WSAStartup(wVersionRequested: 0x202, lpWSAData: 0x202000) -> Return: 0", "hook_wsaStartup"},
    };
    for (bool is64 : {false, true}) for (const auto& test : cases) {
        SCOPED_TRACE(test.name);
        SCOPED_TRACE(is64);
        Call call{"ws2_32", test.name, test.args, "", {}};
        auto setup = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData+32, std::vector<uint8_t>{'1','.','2','.','3','.','4',0}); };
        const auto result = Dispatch(is64, call, setup);
        EXPECT_EQ(result.ax, is64 ? test.result : (test.result & 0xFFFFFFFFull));
        EXPECT_EQ(result.sp, is64 ? kStack+8 : kStack+4+4*test.args.size());
        EXPECT_TRUE(Logged(result, test.log));
        if (std::string(test.name) == "listen" || std::string(test.name) == "Listen") {
            EXPECT_TRUE(Logged(result, R"(listen on socket 0x2A|{"api":"listen","backlog":3,"socket":42})"));
            EXPECT_EQ(result.events.size(), 2u);
        } else EXPECT_EQ(result.events.size(), 1u);
        std::vector<uint8_t> expected(64, 0);
        if (std::string(test.name) == "WSAStartup") { expected[0]=2; expected[1]=2; expected[2]=2; expected[3]=2; }
        else { const std::string ip = "1.2.3.4"; std::copy(ip.begin(), ip.end(), expected.begin()+32); }
        EXPECT_EQ(result.memory, expected);
        call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
        const auto overridden = Dispatch(is64, call, setup);
        EXPECT_EQ(overridden.ax, 31u);
        EXPECT_TRUE(overridden.events.empty());
    }
}
