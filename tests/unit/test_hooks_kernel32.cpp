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
TEST(Kernel32Hooks, Behavior) {

    /**
     * @struct Case
     * @brief An API call and its expected behavior.
     */
    struct Case {
        const char* name; ///< Export name.
        std::vector<uint64_t> args; ///< Call arguments.
        uint64_t value; ///< Expected return value.
        int category; ///< Expected event category.
        const char* message; ///< Expected hook message.
        const char* overrideName; ///< Lua override function name.
    };
    const Case cases[] = {
        {"AreFileApisANSI", {}, 0, CATEGORY_NONE, "AreFileApisANSI() -> Return value: 0x0", "hook_areFileApisANSI"},
        {"DecodePointer", {0x1234}, 0x1234, CATEGORY_NONE, "DecodePointer(Ptr: 0x1234) -> Decoded pointer: 0x1234", "hook_decodePointer"},
        {"EncodePointer", {0x1234}, 0x1234, CATEGORY_NONE, "EncodePointer(Ptr: 0x1234) -> Encoded pointer: 0x1234", "hook_encodePointer"},
        {"EnumCalendarInfoA", {0,0,0,0}, 1, CATEGORY_ANTI_ANALYSIS, "EnumCalendarInfoA(...) -> Success: 1 (0 calendars enumerated)", "hook_enumCalendarInfoA"},
        {"EnumCalendarInfoW", {0,0,0,0}, 1, CATEGORY_ANTI_ANALYSIS, "EnumCalendarInfoW(...) -> Success: 1 (0 calendars enumerated)", "hook_enumCalendarInfoW"},
        {"EnumTimeFormatsA", {0,0,0}, 1, CATEGORY_ANTI_ANALYSIS, "EnumTimeFormatsA(...) -> Success: 1 (0 formats enumerated)", "hook_enumTimeFormatsA"},
        {"EnumTimeFormatsW", {0,0,0}, 1, CATEGORY_ANTI_ANALYSIS, "EnumTimeFormatsW(...) -> Success: 1 (0 formats enumerated)", "hook_enumTimeFormatsW"},
        {"EnumSystemFirmwareTables", {0x1234,0x5678,42}, 0, CATEGORY_ANTI_ANALYSIS, "EnumSystemFirmwareTables(FirmwareTableProviderSignature: 0x1234, pFirmwareTableEnumBuffer: 0x5678, BufferSize: 42) -> 0", "hook_enumSystemFirmwareTables"},
        {"EnumSystemLocalesA", {0x1234,0x5678}, 1, CATEGORY_ANTI_ANALYSIS, "EnumSystemLocalesA(lpLocaleEnumProc: 0x1234, dwFlags: 0x5678) -> Success: 1 (0 locales enumerated, callback not invoked)", "hook_enumSystemLocalesA"},
        {"FlsAlloc", {0x1234}, 0, CATEGORY_NONE, "FlsAlloc(lpCallback: 0x1234) -> FLS index: 0", "hook_flsAlloc"},
        {"FlsGetValue", {42}, 0, CATEGORY_NONE, "FlsGetValue(dwFlsIndex: 42) -> FLS data: 0x0", "hook_flsGetValue"},
        {"GetCurrentProcessId", {}, 123, CATEGORY_NONE, "GetCurrentProcessId() -> PID: 123", "hook_getCurrentProcessId"},
        {"GetCurrentThreadId", {}, 0, CATEGORY_NONE, "GetCurrentThreadId() -> TID: 0", "hook_getCurrentThreadId"},
        {"FlsFree", {42}, 1, CATEGORY_NONE, "FlsFree(dwFlsIndex: 42) -> Success: 1", "hook_flsFree"},
        {"FlushEfsCache", {0}, 1, CATEGORY_ANTI_ANALYSIS, "FlushEfsCache(...) -> Success: 1", "hook_flushEfsCache"},
        {"GetACP", {}, 1252, CATEGORY_NONE, "GetACP() -> Code page: 1252", "hook_getACP"},
        {"GetConsoleOutputCP", {}, 437, CATEGORY_NONE, "GetConsoleOutputCP() -> Code page: 437", "hook_getConsoleOutputCP"},
        {"GetCurrentProcess", {}, UINT64_MAX, CATEGORY_NONE, "GetCurrentProcess() -> -1 (pseudo-handle)", "hook_getCurrentProcess"},
        {"GetCurrentThread", {}, UINT64_MAX-1, CATEGORY_NONE, "GetCurrentThread() -> -2 (pseudo-handle)", "hook_getCurrentThread"},
        {"GetDiskFreeSpaceA", {0,kData,kData+4,kData+8,kData+12}, 1, CATEGORY_ANTI_ANALYSIS, "GetDiskFreeSpaceA() -> Success: 1 (67108864 total clusters, 33554432 free)", "hook_getDiskFreeSpaceA"},
        {"DecryptFileA", {kData+16,0}, 1, CATEGORY_MEMORY, "DecryptFileA(lpFileName: \"test\") -> Success: 1 (stub)", "hook_decryptFileA"},
        {"DecryptFileW", {kData+16,0}, 1, CATEGORY_MEMORY, "DecryptFileW(lpFileName: \"test\") -> Success: 1 (stub)", "hook_decryptFileW"},
        {"EncryptFileA", {kData+16}, 1, CATEGORY_MEMORY, "EncryptFileA(lpFileName: \"test\") -> Success: 1 (stub)", "hook_encryptFileA"},
        {"EncryptFileW", {kData+16}, 1, CATEGORY_MEMORY, "EncryptFileW(lpFileName: \"test\") -> Success: 1 (stub)", "hook_encryptFileW"},
    };
    for (bool is64 : {false,true}) for (const auto& test : cases) {
        Call call{"kernel32", test.name, test.args, "", {}};
        auto setup = [&](WindowsProcess& p) {
            std::vector<uint8_t> bytes(64, 0);
            bool wide = call.function == "DecryptFileW" || call.function == "EncryptFileW";
            for (size_t i=0; i<4; ++i) bytes[16+i*(wide ? 2 : 1)] = "test"[i];
            p.GetEngine()->WriteMemory(kData, bytes);
        };
        auto out = Dispatch(is64, call, setup);
        EXPECT_EQ(out.ax, is64 ? test.value : (test.value & 0xffffffff)) << test.name;
        EXPECT_EQ(out.sp, is64 ? kStack+8 : kStack+4+4*test.args.size()) << test.name;
        ASSERT_FALSE(out.events.empty()) << test.name;
        EXPECT_EQ(out.events.back(), std::format("{}|{}|{:X}|{}|", static_cast<int>(EVENT_API_HOOK), test.category, kHook, test.message)) << test.name;
        std::vector<uint8_t> expected(64, 0);
        bool wide = call.function == "DecryptFileW" || call.function == "EncryptFileW";
        for (size_t i=0; i<4; ++i) expected[16+i*(wide ? 2 : 1)] = "test"[i];
        if (call.function == "GetDiskFreeSpaceA") { expected[0]=8; expected[5]=2; expected[11]=2; expected[15]=4; }
        EXPECT_EQ(out.memory, expected) << test.name;
        bool crypt = call.function.find("cryptFile") != std::string::npos;
        EXPECT_EQ(out.events.size(), crypt ? 2u : 1u) << test.name;
        if (crypt) { EXPECT_NE(out.events[0].find(std::string("\"file\":\"test\"")), std::string::npos); }
        call.script = std::string("function ")+test.overrideName+"(proc) proc:set_return(31) return true end";
        auto overridden=Dispatch(is64, call, setup);
        EXPECT_EQ(overridden.ax, 31u) << test.name;
        EXPECT_TRUE(overridden.events.empty()) << test.name;
    }
}

TEST(Kernel32Hooks, ThreadTermination) {
    for (bool is64 : {false, true}) for (bool freeLibrary : {false, true}) {
        Call call{"kernel32", freeLibrary ? "FreeLibraryAndExitThread" : "ExitThread",
                  freeLibrary ? std::vector<uint64_t>{0x1234, 42} : std::vector<uint64_t>{42}, "", {}};
        auto out = Dispatch(is64, call);
        EXPECT_EQ(out.ax, is64 ? 0xAAAAAAAAAAAAAAAAull : 0xAAAAAAAAull);
        EXPECT_EQ(out.sp, is64 ? kStack + 8 : kStack + 4 + 4 * call.args.size());
        EXPECT_EQ(out.memory, std::vector<uint8_t>(64, 0));
        ASSERT_EQ(out.events.size(), 1u);
        EXPECT_EQ(out.events[0], std::format("{}|{}|{:X}|{}|", static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_NONE), kHook,
            freeLibrary ? "FreeLibraryAndExitThread(hLibModule: 0x1234, dwExitCode: 42 (0x2A))" : "ExitThread(dwExitCode: 42 (0x2A))"));
    }
}

TEST(Kernel32Hooks, InitializeCriticalSectionExWritesCallerStructure) {
    for (bool is64 : {false, true}) {
        Call call{"kernel32", "InitializeCriticalSectionEx", {kData + 8, 0xFF123456, 0}, "", {}};
        auto out = Dispatch(is64, call, [](WindowsProcess& p) {
            p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0xA5));
        });
        EXPECT_EQ(out.ax, 1u);
        std::vector<uint8_t> expected(64, 0xA5);
        const size_t size = is64 ? 40 : 24;
        std::fill(expected.begin() + 8, expected.begin() + 8 + size, 0);
        std::fill(expected.begin() + 8, expected.begin() + 8 + (is64 ? 12 : 8), 0xFF);
        const size_t spin = 8 + (is64 ? 32 : 20);
        expected[spin] = 0x56; expected[spin + 1] = 0x34; expected[spin + 2] = 0x12;
        EXPECT_EQ(out.memory, expected);
        call.args[0] = 0;
        out = Dispatch(is64, call);
        EXPECT_EQ(out.ax, 0u);
        EXPECT_EQ(out.lastError, 87u);
    }
}
