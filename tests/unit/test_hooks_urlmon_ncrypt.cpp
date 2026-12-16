#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <cstring>
#include <format>
#include <functional>
#include <map>
#include <string>
#include <vector>

/**
 * @namespace
 * @brief Local helpers and fixtures for these hook tests.
 */
namespace {
constexpr uint64_t kHook = 0x300000;    ///< Hooked export address
constexpr uint64_t kReturn = 0x200000;  ///< Guest return address
constexpr uint64_t kStack = 0x201000;   ///< Stack pointer at entry
constexpr uint64_t kData = 0x202000;    ///< Scratch buffer (256 bytes)
constexpr uint64_t kUrlA = kData + 64;  ///< ANSI URL string
constexpr uint64_t kFileA = kData + 96; ///< ANSI file path string
constexpr uint64_t kUrlW = kData + 128; ///< Wide URL string
constexpr uint64_t kFileW = kData + 192;///< Wide file path string

/**
 * @struct Call
 * @brief An emulated API call.
 */
struct Call {
    std::string dll; ///< Module name.
    std::string function; ///< Export name.
    std::vector<uint64_t> args; ///< Call arguments.
    std::string script; ///< Lua override script.
};

/**
 * @struct Outcome
 * @brief Guest state and events after a call.
 */
struct Outcome {
    uint64_t ax = 0; ///< Return register.
    uint64_t sp = 0; ///< Stack pointer after the call.
    uint64_t lastError = 0; ///< Process last-error value.
    std::vector<uint8_t> memory; ///< Scratch buffer contents.
    std::vector<std::string> events; ///< Serialized events.
};

/**
 * @brief Write a null-terminated byte string to guest memory.
 * @param proc Guest process.
 * @param addr Guest destination address.
 * @param text Input string.
 */
void WriteAnsi(WindowsProcess& proc, uint64_t addr, const std::string& text) {
    std::vector<uint8_t> buf(text.begin(), text.end());
    buf.push_back(0);
    proc.GetEngine()->WriteMemory(addr, buf);
}

/**
 * @brief Write a null-terminated UTF-16LE string from ASCII to guest memory.
 * @param proc Guest process.
 * @param addr Guest destination address.
 * @param ascii ASCII input string.
 */
void WriteWide(WindowsProcess& proc, uint64_t addr, const std::string& ascii) {
    std::vector<uint8_t> buf;
    buf.reserve((ascii.size() + 1) * 2);
    for (char c : ascii) {
        buf.push_back(static_cast<uint8_t>(c));
        buf.push_back(0);
    }
    buf.push_back(0);
    buf.push_back(0);
    proc.GetEngine()->WriteMemory(addr, buf);
}

/**
 * @brief Dispatch an API call through the guard-page hook path.
 * @param is64 Whether the guest uses 64-bit mode.
 * @param call API call and override script.
 * @param setup Optional guest memory preparation.
 * @param setScannedStack Whether to record the argument stack size.
 * @return Guest state and events after dispatch.
 */
Outcome Dispatch(bool is64, const Call& call, const std::function<void(WindowsProcess&)>& setup = {},
                 bool setScannedStack = true) {
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    WindowsProcess process(&system, is64, 123, 0, false, call.script);
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(kReturn, 0x3000, UC_PROT_ALL);
    engine->AllocateMemory(kHook, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
    CodeHookCallback builtin;
    if (auto it = system.systemCodeHooks.find(call.dll + "!" + call.function); it != system.systemCodeHooks.end())
        builtin = it->second;
    hooks.fastLookup[kHook] = {builtin, call.dll, call.function};
    if (setScannedStack)
        process.functionStackSizeScanned[call.dll + "!" + call.function] = static_cast<uint32_t>(call.args.size() * 4);
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{kStack});
    if (is64) engine->WriteMemory<uint64_t>(kStack, kReturn);
    else engine->WriteMemory<uint32_t>(kStack, static_cast<uint32_t>(kReturn));
    for (size_t i = 0; i < call.args.size(); ++i)
        process.SetFunctionArgument(static_cast<uint32_t>(i), call.args[i]);
    engine->WriteRegister(process.GetModeRegister(RegId::AX), uint64_t{0xAAAAAAAAAAAAAAAA});
    if (setup) setup(process);
    Outcome outcome;
    system.FlushPendingLogEvents();
    system.eventCallback = [&](const ToritoEvent& event) {
        outcome.events.push_back(std::format("{}|{}|{:X}|{}|{}", static_cast<int>(event.type),
            static_cast<int>(event.category), event.address, event.description, event.detail));
    };
    try { engine->Start(kHook, 0); } catch (const UnicornEngineException&) {}
    system.FlushPendingLogEvents();
    outcome.ax = engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX));
    outcome.sp = engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::SP));
    outcome.lastError = process.lastError;
    outcome.memory = engine->ReadMemory(kData, 64);
    return outcome;
}

}

// Expected guest-visible behaviour of each hook.
TEST(UrlmonHooks, ExpectedBehavior) {

    /**
     * @struct Case
     * @brief An API call and its expected behavior.
     */
    struct Case {
        const char* name; ///< Export name.
        std::vector<uint64_t> args; ///< Call arguments.
        uint64_t expectedAx; ///< Expected return register.
        const char* overrideName; ///< Lua override function name.
    };
    const Case cases[] = {
        {"URLDownloadToFile", {0, kUrlA, kFileA, 0, 0}, 0x80070005u, "hook_URLDownloadToFile"},
        {"URLDownloadToFileA", {0, kUrlA, kFileA, 0, 0}, 0x80070005u, "hook_URLDownloadToFile"},
        {"URLDownloadToCacheFile", {0, kUrlA, kFileA, 260, 0, 0}, 0x80070005u, "hook_URLDownloadToFile"},
        {"URLDownloadToFileW", {0, kUrlW, kFileW, 0, 0}, 0x80070005u, "hook_URLDownloadToFileW"},
        {"URLDownloadToCacheFileW", {0, kUrlW, kFileW, 260, 0, 0}, 0x80070005u, "hook_URLDownloadToFileW"},
        {"URLOpenBlockingStream", {0, kUrlA, 0, 0, 0}, 0x80070005u, "hook_URLOpenStream"},
        {"URLOpenStream", {0, kUrlA, 0, 0}, 0x80070005u, "hook_URLOpenStream"},
        {"URLOpenStreamA", {0, kUrlA, 0, 0}, 0x80070005u, "hook_URLOpenStream"},
        {"CoInternetSetFeatureEnabled", {7, 0x10, 1}, 0u, "hook_CoInternetSetFeatureEnabled"},
        {"ObtainUserAgentString", {0, kData, 64}, 0u, "hook_ObtainUserAgentString"},
        {"IsValidURL", {0, kUrlW, 0}, 0x80004001u, "hook_urlmonStub"},
        {"MkParseDisplayNameEx", {0, kUrlW, 0, 0}, 0x80004001u, "hook_urlmonStub"},
    };
    const std::vector<std::string> dlAEvents = {
        R"event(4|8|0|URLDownloadToFile "http://a.test/x"|{"api":"URLDownloadToFile","dest":"C:\\x.bin","url":"http://a.test/x"})event",
        R"event(0|8|300000|URLDownloadToFile(url: "http://a.test/x", file: "C:\x.bin") -> E_ACCESSDENIED (stub)|)event",
    };
    const std::vector<std::string> dlWEvents = {
        R"event(4|8|0|URLDownloadToFileW "http://w.test/y"|{"api":"URLDownloadToFileW","dest":"C:\\y.bin","url":"http://w.test/y"})event",
        R"event(0|8|300000|URLDownloadToFileW(url: "http://w.test/y", file: "C:\y.bin") -> E_ACCESSDENIED (stub)|)event",
    };
    const std::vector<std::string> openEvents = {
        R"event(4|8|0|URLOpenStream "http://a.test/x"|{"api":"URLOpenStream","url":"http://a.test/x"})event",
        R"event(0|8|300000|URLOpenStream(url: "http://a.test/x") -> E_ACCESSDENIED (stub)|)event",
    };
    const std::map<std::string, std::vector<std::string>> events = {
        {"URLDownloadToFile", dlAEvents},
        {"URLDownloadToFileA", dlAEvents},
        {"URLDownloadToCacheFile", dlAEvents},
        {"URLDownloadToFileW", dlWEvents},
        {"URLDownloadToCacheFileW", dlWEvents},
        {"URLOpenBlockingStream", openEvents},
        {"URLOpenStream", openEvents},
        {"URLOpenStreamA", openEvents},
        {"CoInternetSetFeatureEnabled", {R"event(0|0|300000|CoInternetSetFeatureEnabled(feature: 7, dwFlags: 0x10) -> S_OK (stub)|)event"}},
        {"ObtainUserAgentString", {R"event(0|0|300000|ObtainUserAgentString(pszUAOut: 0x202000) -> S_OK, ua="Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"|)event"}},
        {"IsValidURL", {R"event(0|0|300000|urlmon stub -> E_NOTIMPL|)event"}},
        {"MkParseDisplayNameEx", {R"event(0|0|300000|urlmon stub -> E_NOTIMPL|)event"}},
    };
    auto setup = [](WindowsProcess& p) {
        WriteAnsi(p, kUrlA, "http://a.test/x");
        WriteAnsi(p, kFileA, "C:\\x.bin");
        WriteWide(p, kUrlW, "http://w.test/y");
        WriteWide(p, kFileW, "C:\\y.bin");
    };
    for (bool is64 : {false, true}) {
        for (const auto& test : cases) {
            SCOPED_TRACE(std::string(is64 ? "x64:" : "x86:") + test.name);
            Call call{"urlmon", test.name, test.args, ""};
            const auto result = Dispatch(is64, call, setup);
            EXPECT_EQ(result.ax, test.expectedAx);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 4 + 4 * test.args.size());
            EXPECT_EQ(result.lastError, 0u);
            EXPECT_EQ(result.events, events.at(test.name));
            std::vector<uint8_t> expectedMem(64, 0);
            if (std::string(test.name) == "ObtainUserAgentString") {
                static constexpr char kUA[] = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)";
                std::memcpy(expectedMem.data(), kUA, sizeof(kUA));
            }
            EXPECT_EQ(result.memory, expectedMem);

            call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
            const auto overridden = Dispatch(is64, call, setup);
            EXPECT_EQ(overridden.ax, 31u);
            EXPECT_TRUE(overridden.events.empty());
        }
    }
}

TEST(UrlmonHooks, ObtainUserAgentEdgeCases) {
    for (bool is64 : {false, true}) {
        // Truncated buffer (cbSize = 8 -> "Mozilla\0")
        {
            const auto res = Dispatch(is64, {"urlmon", "ObtainUserAgentString", {0, kData, 8}, ""},
                [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0xCC)); });
            EXPECT_EQ(res.ax, 0u);
            EXPECT_EQ(std::string(reinterpret_cast<const char*>(res.memory.data()), 8), std::string("Mozilla\0", 8));
            EXPECT_EQ(res.memory[8], 0xCCu);
        }
        // cbSize = 1 -> "\0"
        {
            const auto res = Dispatch(is64, {"urlmon", "ObtainUserAgentString", {0, kData, 1}, ""},
                [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0xCC)); });
            EXPECT_EQ(res.ax, 0u);
            EXPECT_EQ(res.memory[0], 0u);
            EXPECT_EQ(res.memory[1], 0xCCu);
        }
        // Unmapped destination -> silent write failure, still logs and returns S_OK
        {
            const auto res = Dispatch(is64, {"urlmon", "ObtainUserAgentString", {0, 0x1234, 64}, ""});
            EXPECT_EQ(res.ax, 0u);
            EXPECT_EQ(res.events.size(), 1u);
        }
        // Null destination / zero size -> no write
        {
            const auto res = Dispatch(is64, {"urlmon", "ObtainUserAgentString", {0, 0, 64}, ""});
            EXPECT_EQ(res.ax, 0u);
            EXPECT_EQ(res.events.size(), 1u);
        }
    }
}

// Expected guest-visible behaviour of each hook.
TEST(NcryptHooks, ExpectedBehavior) {

    /**
     * @struct Case
     * @brief An API call and its expected behavior.
     */
    struct Case {
        const char* name; ///< Export name.
        std::vector<uint64_t> args; ///< Call arguments.
        const char* overrideName; ///< Lua override function name.
    };
    const Case cases[] = {
        {"NCryptDecrypt", {42, kData + 32, 4, 0, kData, 4, kData + 16, 0}, "hook_nCryptDecrypt"},
        {"NCryptEncrypt", {42, kData + 32, 4, 0, kData, 4, kData + 16, 0}, "hook_nCryptEncrypt"},
        {"NCryptFinalizeKey", {42, 0}, "hook_nCryptFinalizeKey"},
        {"SslDecryptPacket", {42, 0, kData + 32, 4, 0, 0, 0, 0, 0, 0}, "hook_sslDecryptPacket"},
        {"SslEncryptPacket", {42, 0, kData + 32, 4, 0, 0, 0, 0, 0, 0, 0}, "hook_sslEncryptPacket"},
        {"SslExpandExporterMasterKey", {42, 0, 0, 0, 0, 0, 0}, "hook_sslExpandExporterMasterKey"},
        {"SslExpandTrafficKeys", {42, 0, 0, 0, 0, 0}, "hook_sslExpandTrafficKeys"},
        {"SslGenerateSessionKeys", {42, 0, 0, 0, 0, 0}, "hook_sslGenerateSessionKeys"},
        {"SslHashHandshake", {42, 0, kData + 32, 4, 0}, "hook_sslHashHandshake"},
    };
    const std::map<std::string, std::vector<std::string>> events = {
        {"NCryptDecrypt", {
            R"event(4|5|202020|NCryptDecrypt 4 bytes|{"api":"NCryptDecrypt","key":42,"size":4})event",
            R"event(0|5|300000|NCryptDecrypt(hKey: 0x2A, cbInput: 4) -> Status: 0x0|)event",
        }},
        {"NCryptEncrypt", {
            R"event(4|5|202020|NCryptEncrypt 4 bytes|{"api":"NCryptEncrypt","key":42,"size":4})event",
            R"event(0|5|300000|NCryptEncrypt(hKey: 0x2A, cbInput: 4) -> Status: 0x0|)event",
        }},
        {"NCryptFinalizeKey", {R"event(0|0|300000|NCryptFinalizeKey(hKey: 0x2A) -> Status: 0x0|)event"}},
        {"SslDecryptPacket", {
            R"event(4|5|202020|SslDecryptPacket 4 bytes|{"api":"SslDecryptPacket","size":4})event",
            R"event(0|5|300000|SslDecryptPacket(hSslProvider: 0x2A, cbInput: 4) -> Status: 0x0 (stub)|)event",
        }},
        {"SslEncryptPacket", {
            R"event(4|5|202020|SslEncryptPacket 4 bytes|{"api":"SslEncryptPacket","size":4})event",
            R"event(0|5|300000|SslEncryptPacket(hSslProvider: 0x2A, cbInput: 4) -> Status: 0x0 (stub)|)event",
        }},
        {"SslExpandExporterMasterKey", {R"event(0|0|300000|SslExpandExporterMasterKey(hSslProvider: 0x2A) -> Status: 0x0 (stub)|)event"}},
        {"SslExpandTrafficKeys", {R"event(0|0|300000|SslExpandTrafficKeys(hSslProvider: 0x2A) -> Status: 0x0 (stub)|)event"}},
        {"SslGenerateSessionKeys", {R"event(0|0|300000|SslGenerateSessionKeys(hSslProvider: 0x2A) -> Status: 0x0 (stub)|)event"}},
        {"SslHashHandshake", {R"event(0|0|300000|SslHashHandshake(hSslProvider: 0x2A, cbInput: 4) -> Status: 0x0|)event"}},
    };
    auto setup = [](WindowsProcess& p) {
        p.GetEngine()->WriteMemory(kData + 32, std::vector<uint8_t>{1, 2, 3, 4});
    };
    for (bool is64 : {false, true}) {
        for (const auto& test : cases) {
            SCOPED_TRACE(std::string(is64 ? "x64:" : "x86:") + test.name);
            Call call{"ncrypt", test.name, test.args, ""};
            const auto result = Dispatch(is64, call, setup);
            EXPECT_EQ(result.ax, 0u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 4 + 4 * test.args.size());
            EXPECT_EQ(result.lastError, 0u);
            EXPECT_EQ(result.events, events.at(test.name));
            std::vector<uint8_t> expected(64, 0);
            expected[32] = 1; expected[33] = 2; expected[34] = 3; expected[35] = 4;
            std::string name(test.name);
            if (name == "NCryptDecrypt" || name == "NCryptEncrypt") {
                expected[0] = 1; expected[1] = 2; expected[2] = 3; expected[3] = 4;
                expected[16] = 4;
            }
            EXPECT_EQ(result.memory, expected);

            call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
            const auto overridden = Dispatch(is64, call, setup);
            EXPECT_EQ(overridden.ax, 31u);
            EXPECT_TRUE(overridden.events.empty());
        }
    }
}

TEST(NcryptHooks, BufferGuardsAndSilentFailures) {
    for (bool is64 : {false, true}) {
        for (const std::string name : {"NCryptDecrypt", "NCryptEncrypt"}) {
            for (const auto& args : std::vector<std::vector<uint64_t>>{
                    {1, kData + 32, 0x4000001, 0, kData, 0x4000001, kData + 16, 0},
                    {1, 0x1234, 4, 0, kData, 4, kData + 16, 0},
                    {1, kData + 32, 4, 0, 0x1234, 4, kData + 16, 0}}) {
                const auto outcome = Dispatch(is64, {"ncrypt", name, args, ""}, [](WindowsProcess& p) {
                    p.GetEngine()->WriteMemory(kData + 32, std::vector<uint8_t>{1, 2, 3, 4});
                });
                EXPECT_EQ(outcome.ax, 0u);
                EXPECT_EQ(outcome.memory[0], 0u);
                EXPECT_EQ(outcome.memory[16], 0u);
                EXPECT_EQ(outcome.events.size(), 2u);
            }
        }
    }
}
