#include <gtest/gtest.h>
#include <torito/Torito.hpp>
#include "fixtures/PeFixtureBuilder.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

/**
 * @namespace
 * @brief Test-local fixture for DropFile.
 */
namespace {

namespace fs = std::filesystem;
using torito::test::PeFixtureBuilder;

/**
 * @class DropFileTest
 * @brief Provides a VFS root and a host folder that are removed afterwards.
 */
class DropFileTest : public ::testing::Test {
protected:
    fs::path root; ///< Temporary directory of the running test.
    fs::path host; ///< Folder holding the host files.
    fs::path vfs; ///< VFS root.

    /**
     * @brief Creates the folders.
     */
    void SetUp() override {
        root = fs::temp_directory_path() / (std::string("torito-drop-") + ::testing::UnitTest::GetInstance()->current_test_info()->name());
        fs::remove_all(root);
        host = root / "host";
        vfs = root / "vfs";
        fs::create_directories(host);
        fs::create_directories(vfs);
    }

    /**
     * @brief Removes the folders.
     */
    void TearDown() override {
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    /**
     * @brief Returns an engine configuration for the test VFS.
     * @return The configuration.
     */
    [[nodiscard]] torito::EngineConfig Config() const {
        torito::EngineConfig config = torito::EngineConfig::Default();
        config.vfsRoot = vfs;
        config.aslrEnabled = false;
        return config;
    }

    /**
     * @brief Writes a host file with text content.
     * @param name File name.
     * @param content File content.
     * @return Host path.
     */
    [[nodiscard]] fs::path HostFile(const std::string& name, const std::string& content = "payload") const {
        std::ofstream(host / name, std::ios::binary) << content;
        return host / name;
    }

    /**
     * @brief Reads a file of the C: drive in the VFS.
     * @param relative Path under the drive.
     * @return File content.
     */
    [[nodiscard]] std::string Read(const std::string& relative) const {
        std::ifstream in(vfs / "C" / relative, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), {});
    }
};

}

TEST_F(DropFileTest, DefaultsToTemp) {
    torito::Engine engine(Config());
    EXPECT_EQ(engine.DropFile(HostFile("tool.exe")), "C:\\Windows\\Temp\\tool.exe");
    EXPECT_EQ(Read("Windows/Temp/tool.exe"), "payload");
}

TEST_F(DropFileTest, CreatesCustomFolderAndRenames) {
    torito::Engine engine(Config());
    EXPECT_EQ(engine.DropFile(HostFile("a.bin"), "C:\\one\\two\\", "b.bin"), "C:\\one\\two\\b.bin");
    EXPECT_EQ(Read("one/two/b.bin"), "payload");
}

TEST_F(DropFileTest, ExpandsGuestVariables) {
    torito::Engine engine(Config());
    const fs::path file = HostFile("v.exe");
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"%TEMP%", "C:\\Windows\\Temp\\v.exe"},
        {"%tmp%", "C:\\Windows\\Temp\\v.exe"},
        {"%APPDATA%", "C:\\Users\\User\\AppData\\Roaming\\v.exe"},
        {"%LOCALAPPDATA%", "C:\\Users\\User\\AppData\\Local\\v.exe"},
        {"%USERPROFILE%\\Desktop", "C:\\Users\\User\\Desktop\\v.exe"},
        {"%PROGRAMDATA%", "C:\\ProgramData\\v.exe"},
    };
    for (const auto& [folder, expected] : cases) {
        EXPECT_EQ(engine.DropFile(file, folder), expected) << folder;
    }
}

TEST_F(DropFileTest, UsesConfiguredEnvironmentAndUserName) {
    torito::EngineConfig config = Config();
    config.userName = "alice";
    config.environmentVariables = {{"Temp", "C:\\scratch"}};
    torito::Engine engine(config);
    EXPECT_EQ(engine.DropFile(HostFile("c.exe")), "C:\\scratch\\c.exe");
    EXPECT_EQ(engine.DropFile(HostFile("c.exe"), "%APPDATA%"), "C:\\Users\\alice\\AppData\\Roaming\\c.exe");
}

TEST_F(DropFileTest, RefusesUnknownRelativeAndTraversingFolders) {
    torito::Engine engine(Config());
    const fs::path file = HostFile("t.exe");
    for (const char* folder : {"%NOPE%", "%TEMP", "relative\\dir", "C:dir", "\\Windows", "\\\\server\\share", "",
                               "C:\\..\\..\\x", "%TEMP%\\..\\..\\..\\..", "C:\\a\\.\\b", "C:\\a:stream", "C:\\nul"}) {
        EXPECT_THROW(engine.DropFile(file, folder), torito::LoadError) << folder;
    }
}

TEST_F(DropFileTest, RefusesSymlinks) {
    fs::create_directories(root / "outside");
    fs::create_directories(vfs / "C");
    fs::create_directory_symlink(root / "outside", vfs / "C" / "escape");
    fs::create_symlink(root / "outside" / "dangling", vfs / "C" / "link.exe");
    torito::Engine engine(Config());
    EXPECT_THROW(engine.DropFile(HostFile("x.exe"), "C:\\escape"), torito::LoadError);
    EXPECT_THROW(engine.DropFile(HostFile("x.exe"), "C:\\", "link.exe"), torito::LoadError);
    EXPECT_TRUE(fs::is_empty(root / "outside"));
}

TEST_F(DropFileTest, RefusesBadNamesAndSources) {
    torito::Engine engine(Config());
    const fs::path file = HostFile("ok.exe");
    for (const char* name : {".", "..", "a/b", "a\\b", "a:b", "a*b", "a?b", "a\"b", "a<b", "a>b", "a|b", "a\nb", "a\x7F",
                             "trail.", "trail ", "CON", "nul.txt", "Com1", "LPT9.exe", "aux .log", "bad\xFF"}) {
        EXPECT_THROW(engine.DropFile(file, "%TEMP%", name), torito::LoadError) << name;
    }
    EXPECT_THROW(engine.DropFile(host / "missing.exe"), torito::LoadError);
    EXPECT_THROW(engine.DropFile(host), torito::LoadError);
    EXPECT_NO_THROW(engine.DropFile(file, "%TEMP%", "console.exe"));
}

TEST_F(DropFileTest, RefusesOversizedSource) {
    const fs::path file = HostFile("big.bin");
    fs::resize_file(file, 256ULL * 1024 * 1024 + 1);
    torito::Engine engine(Config());
    EXPECT_THROW(engine.DropFile(file), torito::LoadError);
}

TEST_F(DropFileTest, KeepsDifferentExistingFile) {
    torito::Engine engine(Config());
    const std::string first = engine.DropFile(HostFile("same.exe", "one"));
    EXPECT_EQ(engine.DropFile(HostFile("same.exe", "one")), first);
    EXPECT_EQ(engine.DropFile(host / "same.exe", "%TEMP%", "SAME.EXE"), first);
    EXPECT_THROW(engine.DropFile(HostFile("same.exe", "two")), torito::LoadError);
    EXPECT_EQ(Read("Windows/Temp/same.exe"), "one");
}

TEST_F(DropFileTest, KeepsUnicodeNames) {
    torito::Engine engine(Config());
    const std::string name = "caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC \xF0\x9F\x90\x82.exe";
    EXPECT_EQ(engine.DropFile(HostFile(name)), "C:\\Windows\\Temp\\" + name);
    EXPECT_EQ(Read("Windows/Temp/" + name), "payload");
}

TEST_F(DropFileTest, LoadsAndRunsX64AndX86) {
    const std::vector<uint8_t> code = {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}; // mov eax, 42; ret
    PeFixtureBuilder::WriteBinaryFile(host / "w64 \xC3\xA9.exe", PeFixtureBuilder::BuildMinimalPe64(code));
    PeFixtureBuilder::WriteBinaryFile(host / "w32.exe", PeFixtureBuilder::BuildMinimalPe32(code));

    for (const auto& [name, reg] : std::vector<std::pair<std::string, std::string>>{{"w64 \xC3\xA9.exe", "RAX"}, {"w32.exe", "EAX"}}) {
        torito::Engine engine(Config());
        std::string details;
        engine.SetEventCallback([&](const torito::Event& event) { details += event.detail; });
        const std::string guestPath = engine.DropFile(host / name);
        engine.LoadBinary(guestPath);
        engine.Start(5);
        auto registers = engine.ReadRegisters();
        EXPECT_EQ(std::stoull(registers[reg], nullptr, 16), 42U) << name;
        EXPECT_NE(details.find("\"imagePath\":\"C:\\\\Windows\\\\Temp\\\\" + name + "\""), std::string::npos) << name;
    }
}
