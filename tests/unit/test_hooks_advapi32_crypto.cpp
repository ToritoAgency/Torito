#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <filesystem>
#include <format>
#include <functional>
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
constexpr uint64_t kData = 0x202000;    ///< Scratch buffer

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
 * @brief Dispatch an API call through the guard-page hook path.
 * @param is64 Whether the guest uses 64-bit mode.
 * @param call API call and override script.
 * @param setup Optional guest memory preparation.
 * @return Guest state and events after dispatch.
 */
Outcome Dispatch(bool is64, const Call& call, const std::function<void(WindowsProcess&)>& setup = {}) {
    SystemInfo info('C', {}, {}, true);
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
    outcome.memory = engine->ReadMemory(kData, 64);
    return outcome;
}

}

// Expected guest-visible behaviour of each hook.
TEST(Advapi32CryptoHooks, SimpleStubsAndOverrides) {

    /**
     * @struct Case
     * @brief An API call and its expected behavior.
     */
    struct Case {
        const char* name; ///< Export name.
        std::vector<uint64_t> args; ///< Call arguments.
        int category; ///< Expected event category.
        const char* message; ///< Expected hook message.
        const char* overrideName; ///< Lua override function name.
    };
    const Case cases[] = {
        {"CryptDecodeMessage", {0x1F, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, CATEGORY_MEMORY,
            "CryptDecodeMessage(dwMsgTypeFlags: 0x1F) -> Success: 1 (stub)", "hook_cryptDecodeMessage"},
        {"CryptDecryptMessage", {kData, 0, 0, 0, 0, 0}, CATEGORY_MEMORY,
            "CryptDecryptMessage(pDecryptPara: 0x202000) -> Success: 1 (stub)", "hook_cryptDecryptMessage"},
        {"CryptDestroyHash", {0x8001}, CATEGORY_NONE,
            "CryptDestroyHash(hHash: 0x8001) -> Success: 1", "hook_cryptDestroyHash"},
        {"CryptEncryptMessage", {kData, 0, 0, 0, 0, 0, 0}, CATEGORY_MEMORY,
            "CryptEncryptMessage(pEncryptPara: 0x202000) -> Success: 1 (stub)", "hook_cryptEncryptMessage"},
        {"CryptHashMessage", {kData, 0, 0, 0, 0, 0, 0, 0, 0}, CATEGORY_NONE,
            "CryptHashMessage(pHashPara: 0x202000) -> Success: 1 (stub)", "hook_cryptHashMessage"},
        {"CryptHashSessionKey", {0x8001, 0x8002, 0}, CATEGORY_NONE,
            "CryptHashSessionKey(hHash: 0x8001, hKey: 0x8002) -> Success: 1", "hook_cryptHashSessionKey"},
        {"CryptReleaseContext", {0x8003, 0}, CATEGORY_NONE,
            "CryptReleaseContext(hProv: 0x8003) -> Success: 1", "hook_cryptReleaseContext"},
        {"CryptUnprotectData", {kData, 0, 0, 0, 0, 0, 0}, CATEGORY_MEMORY,
            "CryptUnprotectData(pDataIn: 0x202000) -> Success: 1 (stub)", "hook_cryptUnprotectData"},
    };
    for (bool is64 : {false, true}) {
        for (const auto& test : cases) {
            auto setup = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); };
            Call call{"advapi32", test.name, test.args, ""};
            auto result = Dispatch(is64, call, setup);
            EXPECT_EQ(result.ax, 1u) << test.name;
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 4 + 4 * test.args.size()) << test.name;
            EXPECT_EQ(result.memory, std::vector<uint8_t>(64, 0x5a)) << test.name;
            ASSERT_EQ(result.events.size(), 1u) << test.name;
            EXPECT_EQ(result.events[0], std::format("{}|{}|{:X}|{}|",
                static_cast<int>(EVENT_API_HOOK), test.category, kHook, test.message)) << test.name;

            call.script = std::string("function ") + test.overrideName + "(proc) proc:set_return(31) return true end";
            auto overridden = Dispatch(is64, call, setup);
            EXPECT_EQ(overridden.ax, 31u) << test.name;
            EXPECT_TRUE(overridden.events.empty()) << test.name;
        }
    }
}

TEST(Advapi32CryptoHooks, BinaryAndStringConversions) {
    for (bool is64 : {false, true}) {
        auto setup = [](WindowsProcess& p) {
            auto* e = p.GetEngine();
            e->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a));
            e->WriteMemory(kData, std::vector<uint8_t>{'a', 'b', 'c', 0});
        };
        for (const char* suffix : {"A", "W"}) {
            Call binary{"advapi32", std::string("CryptBinaryToString") + suffix, {kData, 3, 7, kData + 16, kData + 32}, ""};
            auto result = Dispatch(is64, binary, setup);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 24);
            EXPECT_EQ(std::vector<uint8_t>(result.memory.begin() + 16, result.memory.begin() + 21),
                (std::vector<uint8_t>{'Y', 'W', 'J', 'j', 0}));
            EXPECT_EQ(std::vector<uint8_t>(result.memory.begin() + 32, result.memory.begin() + 36),
                (std::vector<uint8_t>{5, 0, 0, 0}));
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_EQ(result.events[0], std::format("{}|{}|{:X}|CryptBinaryToString 3 bytes|{{\"api\":\"CryptBinaryToString\",\"flags\":7,\"size\":3}}",
                static_cast<int>(EVENT_TELEMETRY), static_cast<int>(CATEGORY_MEMORY), kData));
            EXPECT_EQ(result.events[1], std::format("{}|{}|{:X}|CryptBinaryToString(pbBinary: 0x202000, cbBinary: 3, dwFlags: 0x7) -> Success: 1|",
                static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_MEMORY), kHook));

            binary.script = "function hook_cryptBinaryToString(proc) proc:set_return(31) return true end";
            auto binOver = Dispatch(is64, binary, setup);
            EXPECT_EQ(binOver.ax, 31u);
            EXPECT_TRUE(binOver.events.empty());

            Call str{"advapi32", std::string("CryptStringToBinary") + suffix, {kData, 3, 7, 0, kData + 32, 0, 0}, ""};
            result = Dispatch(is64, str, setup);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 32);
            EXPECT_EQ(std::vector<uint8_t>(result.memory.begin() + 32, result.memory.begin() + 36),
                (std::vector<uint8_t>{2, 0, 0, 0}));
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_EQ(result.events[0], std::format("{}|{}|0|CryptStringToBinary 3 chars|{{\"api\":\"CryptStringToBinary\",\"flags\":7,\"input\":3}}",
                static_cast<int>(EVENT_TELEMETRY), static_cast<int>(CATEGORY_MEMORY)));
            EXPECT_EQ(result.events[1], std::format("{}|{}|{:X}|CryptStringToBinary(pszString: 0x202000, cchString: 3, dwFlags: 0x7) -> Success: 1|",
                static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_MEMORY), kHook));

            str.script = "function hook_cryptStringToBinary(proc) proc:set_return(31) return true end";
            auto strOver = Dispatch(is64, str, setup);
            EXPECT_EQ(strOver.ax, 31u);
            EXPECT_TRUE(strOver.events.empty());
        }
    }
}

TEST(Advapi32CryptoHooks, EncryptHashRandomAndProtect) {
    for (bool is64 : {false, true}) {
        // CryptEncrypt
        {
            auto setup = [](WindowsProcess& p) {
                auto* e = p.GetEngine();
                e->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a));
                e->WriteMemory<uint32_t>(kData + 32, 48u);
            };
            Call call{"advapi32", "CryptEncrypt", {0x8005, 0, 1, 0, kData, kData + 32, 64}, ""};
            auto result = Dispatch(is64, call, setup);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 32);
            EXPECT_EQ(result.memory[0], 0x5a);
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_EQ(result.events[0], std::format("{}|{}|{:X}|CryptEncrypt 48 bytes|{{\"api\":\"CryptEncrypt\",\"key\":32773,\"size\":48}}",
                static_cast<int>(EVENT_TELEMETRY), static_cast<int>(CATEGORY_MEMORY), kData));
            EXPECT_EQ(result.events[1], std::format("{}|{}|{:X}|CryptEncrypt(hKey: 0x8005, pbData: 0x202000, dwDataLen: 48) -> Success: 1 (data unmodified)|",
                static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_MEMORY), kHook));
            call.script = "function hook_cryptEncrypt(proc) proc:set_return(31) return true end";
            EXPECT_EQ(Dispatch(is64, call, setup).ax, 31u);
        }

        // CryptGenRandom
        {
            auto setup = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); };
            Call call{"advapi32", "CryptGenRandom", {0x8006, 16, kData}, ""};
            auto result = Dispatch(is64, call, setup);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 16);
            for (uint32_t i = 0; i < 16; ++i) EXPECT_EQ(result.memory[i], static_cast<uint8_t>(0x42 ^ (i & 0xFF)));
            EXPECT_EQ(result.memory[16], 0x5a);
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_EQ(result.events[0], std::format("{}|{}|0|CryptGenRandom 16 bytes|{{\"api\":\"CryptGenRandom\",\"size\":16}}",
                static_cast<int>(EVENT_TELEMETRY), static_cast<int>(CATEGORY_MODULE)));
            EXPECT_EQ(result.events[1], std::format("{}|{}|{:X}|CryptGenRandom(hProv: 0x8006, dwLen: 16) -> Success: 1|",
                static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_MODULE), kHook));
            call.script = "function hook_cryptGenRandom(proc) proc:set_return(31) return true end";
            EXPECT_EQ(Dispatch(is64, call, setup).ax, 31u);
        }

        // CryptGetHashParam (HP_HASHVAL = 2 and other param)
        {
            auto setup = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); };
            Call hpHash{"advapi32", "CryptGetHashParam", {0x8007, 2, kData, kData + 32, 0}, ""};
            auto result = Dispatch(is64, hpHash, setup);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 24);
            EXPECT_EQ(std::vector<uint8_t>(result.memory.begin(), result.memory.begin() + 32), std::vector<uint8_t>(32, 0));
            EXPECT_EQ(std::vector<uint8_t>(result.memory.begin() + 32, result.memory.begin() + 36), (std::vector<uint8_t>{32, 0, 0, 0}));
            ASSERT_EQ(result.events.size(), 1u);
            EXPECT_EQ(result.events[0], std::format("{}|{}|{:X}|CryptGetHashParam(hHash: 0x8007, dwParam: 2) -> Success: 1|",
                static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_MODULE), kHook));

            Call hpOther{"advapi32", "CryptGetHashParam", {0x8007, 4, kData, kData + 32, 0}, ""};
            auto other = Dispatch(is64, hpOther, setup);
            EXPECT_EQ(other.ax, 1u);
            EXPECT_EQ(other.memory[0], 0x5a);
            EXPECT_EQ(std::vector<uint8_t>(other.memory.begin() + 32, other.memory.begin() + 36), (std::vector<uint8_t>{0, 0, 0, 0}));
            ASSERT_EQ(other.events.size(), 1u);
            EXPECT_EQ(other.events[0], std::format("{}|{}|{:X}|CryptGetHashParam(hHash: 0x8007, dwParam: 4) -> Success: 1|",
                static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_MODULE), kHook));

            hpHash.script = "function hook_cryptGetHashParam(proc) proc:set_return(31) return true end";
            EXPECT_EQ(Dispatch(is64, hpHash, setup).ax, 31u);
        }

        // CryptHashData
        {
            Call call{"advapi32", "CryptHashData", {0x8008, kData, 24, 0}, ""};
            auto result = Dispatch(is64, call);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 20);
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_EQ(result.events[0], std::format("{}|{}|{:X}|CryptHashData 24 bytes|{{\"api\":\"CryptHashData\",\"size\":24}}",
                static_cast<int>(EVENT_TELEMETRY), static_cast<int>(CATEGORY_MODULE), kData));
            EXPECT_EQ(result.events[1], std::format("{}|{}|{:X}|CryptHashData(hHash: 0x8008, pbData: 0x202000, dwDataLen: 24) -> Success: 1|",
                static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_MODULE), kHook));
            call.script = "function hook_cryptHashData(proc) proc:set_return(31) return true end";
            EXPECT_EQ(Dispatch(is64, call).ax, 31u);
        }

        // CryptProtectData
        {
            auto setup = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(64, 0x5a)); };
            Call call{"advapi32", "CryptProtectData", {kData, 0, 0, 0, kData + 16, 0, 0}, ""};
            auto result = Dispatch(is64, call, setup);
            EXPECT_EQ(result.ax, 1u);
            EXPECT_EQ(result.sp, is64 ? kStack + 8 : kStack + 32);
            EXPECT_EQ(result.memory[16], 0x5a);
            ASSERT_EQ(result.events.size(), 2u);
            EXPECT_EQ(result.events[0], std::format("{}|{}|0|CryptProtectData|{{\"api\":\"CryptProtectData\",\"dataIn\":2105344}}",
                static_cast<int>(EVENT_TELEMETRY), static_cast<int>(CATEGORY_MEMORY)));
            EXPECT_EQ(result.events[1], std::format("{}|{}|{:X}|CryptProtectData(pDataIn: 0x202000, ppDataOut: 0x202010) -> Success: 1 (stub)|",
                static_cast<int>(EVENT_API_HOOK), static_cast<int>(CATEGORY_MEMORY), kHook));
            call.script = "function hook_cryptProtectData(proc) proc:set_return(31) return true end";
            EXPECT_EQ(Dispatch(is64, call, setup).ax, 31u);
        }
    }
}
