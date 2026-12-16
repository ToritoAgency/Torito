#include <gtest/gtest.h>
#include <torito/Torito.hpp>
#include "fixtures/PeFixtureBuilder.hpp"

#include <filesystem>
#include <string>
#include <vector>

/**
 * @namespace
 * @brief Test-local fixture helpers.
 */
namespace {

/**
 * @struct ScopedTempDir
 * @brief Creates and removes a temporary test directory.
 */
struct ScopedTempDir {
    std::filesystem::path path; ///< Temporary directory path.

    /**
     * @brief Creates a clean temporary directory.
     * @param name Directory name suffix.
     */
    explicit ScopedTempDir(const std::string& name) {
        path = std::filesystem::temp_directory_path() / ("torito-lua-" + name);
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }

    /**
     * @brief Removes the temporary directory.
     */
    ~ScopedTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

}

TEST(LuaRuntimeIntegration, MalformedTopLevelLuaScriptDoesNotCrashHost) {
    ScopedTempDir vfs("syntax-err");
    const std::vector<uint8_t> code = { 0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3 };
    torito::test::PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "lua_syntax.exe",
        torito::test::PeFixtureBuilder::BuildMinimalPe64(code));

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;

    torito::Engine engine(cfg);
    engine.SetLuaScript("this is invalid lua syntax ((( !!!");
    engine.LoadBinary("C:\\lua_syntax.exe");
    engine.Start(5);
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x0000000000000005");
}

TEST(LuaRuntimeIntegration, TopLevelLuaAccessToProcessApiAndInvalidGuestAddressIsSafe) {
    ScopedTempDir vfs("top-level-api");
    const std::vector<uint8_t> code = { 0xB8, 0x21, 0x00, 0x00, 0x00, 0xC3 };
    torito::test::PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "lua_api.exe",
        torito::test::PeFixtureBuilder::BuildMinimalPe64(code));

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;

    torito::Engine engine(cfg);
    bool sawLuaLog = false;
    engine.SetEventCallback([&](const ToritoEvent& evt) {
        if (evt.logLevel == LogLevel::CodeHook &&
            std::string(evt.description).find("lua-ready") != std::string::npos) {
            sawLuaLog = true;
        }
    });

    // Exercises top-level proc:log and safe error handling on unmapped guest read
    engine.SetLuaScript(
        "proc:log('lua-ready')\n"
        "local val = proc:read_u32(0)\n"
        "local big = proc:read_bytes(0, 0x10000000)\n"
        "assert(val == 0)\n"
        "assert(big == '')\n"
    );
    engine.LoadBinary("C:\\lua_api.exe");
    engine.Start(5);

    EXPECT_TRUE(sawLuaLog);
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x0000000000000021");
}
