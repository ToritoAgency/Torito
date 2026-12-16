#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <nlohmann/json.hpp>
#include <torito/Torito.hpp>
#include <fstream>
#include <filesystem>
#include <unistd.h>

/**
 * @namespace
 * @brief Helpers for AMSI hook tests.
 */
namespace {

/**
 * @brief Checks AMSI scan behavior and telemetry.
 * @param is64 Whether to use a 64-bit process.
 */
void CheckAmsi(bool is64) {
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    WindowsProcess process(&system, is64, 123, 0, false);
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(0x200000, 0x3000, UC_PROT_ALL);
    engine->AllocateMemory(0x300000, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
    hooks.fastLookup[0x300000] = {nullptr, "amsi", "AmsiScanBuffer"};
    process.functionStackSizeScanned["amsi!AmsiScanBuffer"] = 24;
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{0x201000});
    if (is64) engine->WriteMemory<uint64_t>(0x201000, 0x200000);
    else engine->WriteMemory<uint32_t>(0x201000, 0x200000);
    const uint64_t args[] = {0x1234, 0x202000, 3, 0x202100, 0x5678, 0x202200};
    for (unsigned i = 0; i < 6; ++i) process.SetFunctionArgument(i, args[i]);
    engine->WriteMemory(0x202000, std::vector<uint8_t>{1, 2, 3});
    engine->WriteMemory(0x202100, std::vector<uint8_t>{'a', 0, 'b', 0, 0, 0});
    engine->WriteMemory<uint32_t>(0x202200, 0xdeadbeef);
    engine->WriteRegister(process.GetModeRegister(RegId::AX), uint64_t{99});
    std::vector<ToritoEvent> events;
    system.eventCallback = [&](const ToritoEvent& event) { events.push_back(event); };
    std::vector<uint8_t> dumped;
    system.dumpCallback = [&](const char*, uint64_t, const uint8_t* data, size_t size) {
        dumped.assign(data, data + size);
    };
    try { engine->Start(0x300000, 0); } catch (const UnicornEngineException&) {}
    system.FlushPendingLogEvents();
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX)), 0u);
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::SP)), is64 ? 0x201008u : 0x20101cu);
    EXPECT_EQ(engine->ReadMemory<uint32_t>(0x202200), 0u);
    EXPECT_EQ(dumped, (std::vector<uint8_t>{1, 2, 3}));
    ASSERT_EQ(events.size(), 5u);
    EXPECT_EQ(events[0].type, EVENT_TELEMETRY);
    EXPECT_EQ(events[0].category, CATEGORY_MODULE);
    EXPECT_EQ(events[0].address, 0x202000u);
    EXPECT_STREQ(events[0].description, "AmsiScanBuffer \"ab\" (3 bytes)");
    EXPECT_EQ(nlohmann::json::parse(events[0].detail), (nlohmann::json{{"api", "AmsiScanBuffer"}, {"contentName", "ab"}, {"size", 3}}));
    EXPECT_EQ(events[1].type, EVENT_TELEMETRY);
    EXPECT_EQ(events[1].category, CATEGORY_MEMORY);
    EXPECT_EQ(events[1].address, 0x202000u);
    EXPECT_STREQ(events[1].description, "Memory dump captured (AmsiScanBuffer content)");
    EXPECT_EQ(nlohmann::json::parse(events[1].detail), (nlohmann::json{{"address", 0x202000}, {"api", "MEMORY_DUMP"}, {"dumpId", "dump_1_123"}, {"reason", "AmsiScanBuffer content"}, {"size", 3}, {"truncated", false}}));
    EXPECT_EQ(events[4].type, EVENT_API_HOOK);
    EXPECT_EQ(events[4].category, CATEGORY_MODULE);
    EXPECT_EQ(events[4].address, 0x300000u);
    EXPECT_STREQ(events[4].description, "AmsiScanBuffer(amsiContext: 0x1234, buffer: 0x202000, length: 3, contentName: 0x202100 (\"ab\"), amsiSession: 0x5678, result: 0x202200) -> HRESULT: 0x0 (AMSI_RESULT_CLEAN)");
}
}
TEST(AmsiEquivalence, X86) { CheckAmsi(false); }
TEST(AmsiEquivalence, X64) { CheckAmsi(true); }

TEST(LuaRegisteredHook, DispatchesAnUnimplementedExportWithDeclaredCleanup) {
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    WindowsProcess process(&system, false, 124, 0, false, R"(
        torito.hook('EXAMPLE.DLL!Function', {argc = 2}, function(proc)
            return proc:get_arg(0) + proc:get_arg(1)
        end)
    )");
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(0x200000, 0x2000, UC_PROT_ALL);
    engine->AllocateMemory(0x300000, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    process.processInfo.hookInfo32.fastLookup[0x300000] = {nullptr, "example", "Function"};
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint32_t{0x201000});
    engine->WriteMemory<uint32_t>(0x201000, 0x200000);
    process.SetFunctionArgument(0, 7);
    process.SetFunctionArgument(1, 11);
    try { engine->Start(0x300000, 0); } catch (const UnicornEngineException&) {}
    EXPECT_EQ(engine->ReadRegister<uint32_t>(process.GetModeRegister(RegId::AX)), 18u);
    EXPECT_EQ(engine->ReadRegister<uint32_t>(process.GetModeRegister(RegId::SP)), 0x20100cu);
}

TEST(LuaHookFiles, StartupValidationAndEditedHook) {
    const auto dir = std::filesystem::temp_directory_path() / ("torito-hooks-test-" + std::to_string(getpid()));
    std::filesystem::create_directories(dir);

    /**
     * @struct Cleanup
     * @brief Removes the temporary hook directory.
     */
    struct Cleanup {
        std::filesystem::path path; ///< Directory to remove.

        /**
         * @brief Removes the directory and its contents.
         */
        ~Cleanup() { std::filesystem::remove_all(path); }
    } cleanup{dir};
    auto cfg = torito::EngineConfig::DefaultWithTempVfs();
    cfg.hooksDirectory = dir / "missing";
    try { torito::Engine engine(cfg); FAIL() << "missing directory accepted"; }
    catch (const torito::ConfigError& e) { EXPECT_NE(std::string(e.what()).find("Lua hooks directory missing"), std::string::npos); }
    cfg.hooksDirectory = dir;
    try { torito::Engine engine(cfg); FAIL() << "missing hook accepted"; }
    catch (const torito::ConfigError& e) { EXPECT_NE(std::string(e.what()).find("amsi.lua"), std::string::npos); }
    WindowsSystem original(SystemInfo('C', {}, {}, true));
    for (const auto& [name, source] : original.systemInfo.builtinLuaHooks) {
        std::ofstream out(dir / std::filesystem::path(name.substr(1)).filename());
        out << source;
    }
    { std::ofstream out(dir / "amsi.lua"); out << "-- broken\nthis is not lua !\n"; }
    try { torito::Engine engine(cfg); FAIL() << "broken hook accepted"; }
    catch (const torito::ConfigError& e) {
        EXPECT_NE(std::string(e.what()).find("amsi.lua:2"), std::string::npos);
    }
    std::string originalSource;
    for (const auto& [name, source] : original.systemInfo.builtinLuaHooks)
        if (std::filesystem::path(name.substr(1)).filename() == "amsi.lua") originalSource = source;
    ASSERT_FALSE(originalSource.empty());
    { std::ofstream out(dir / "amsi.lua"); out << originalSource; }
    auto modified = originalSource;
    const auto returnPos = modified.rfind("return 0");
    ASSERT_NE(returnPos, std::string::npos);
    modified.replace(returnPos, 8, "return 77");
    { std::ofstream out(dir / "amsi.lua"); out << modified; }
    SystemInfo info('C', {}, {}, true);
    info.hooksDirectory = dir;
    WindowsSystem system(std::move(info));
    WindowsProcess process(&system, true, 123, 0, false);
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(0x200000, 0x2000, UC_PROT_ALL);
    engine->AllocateMemory(0x300000, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    process.processInfo.hookInfo64.fastLookup[0x300000] = {nullptr, "amsi", "AmsiScanBuffer"};
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{0x201000});
    engine->WriteMemory<uint64_t>(0x201000, 0x200000);
    try { engine->Start(0x300000, 0); } catch (const UnicornEngineException&) {}
    EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX)), 77u);
}

TEST(LuaRegisteredHook, SetsArgumentsOnBothAbis) {
    for (bool is64 : {false, true}) {
        WindowsSystem system(SystemInfo('C', {}, {}, true));
        WindowsProcess process(&system, is64, 125, 0, false, R"(
            torito.hook('example!SetArgs', {argc = 6}, function(proc)
                for i = 0, 5 do proc:set_arg(i, 100 + i) end
                return proc:get_arg(0) + proc:get_arg(3) + proc:get_arg(4) + proc:get_arg(5)
            end)
        )");
        process.SetupContext(process.processInfo.config.context);
        auto* engine = process.GetEngine();
        engine->AllocateMemory(0x200000, 0x2000, UC_PROT_ALL);
        engine->AllocateMemory(0x300000, 0x1000, UC_PROT_READ);
        process.SetupDispatcher();
        auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
        hooks.fastLookup[0x300000] = {nullptr, "example", "SetArgs"};
        engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{0x201000});
        if (is64) engine->WriteMemory<uint64_t>(0x201000, 0x200000);
        else engine->WriteMemory<uint32_t>(0x201000, 0x200000);
        try { engine->Start(0x300000, 0); } catch (const UnicornEngineException&) {}
        EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX)), 412u);
        EXPECT_EQ(engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::SP)), is64 ? 0x201008u : 0x20101cu);
    }
}
