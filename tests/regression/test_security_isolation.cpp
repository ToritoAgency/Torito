#include <torito/Torito.hpp>
#include <gtest/gtest.h>
#include "fixtures/PeFixtureBuilder.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <string>
#include <thread>
#include <vector>

/**
 * @namespace
 * @brief Helpers for security isolation tests.
 */
namespace {

using torito::test::PeFixtureBuilder;

/**
 * @struct ScopedTempDir
 * @brief Temporary directory with a virtual drive.
 */
struct ScopedTempDir {
    std::filesystem::path path; ///< Temporary directory path.

    /**
     * @brief Creates a temporary directory and drive.
     * @param tag Identifier included in the directory name.
     */
    explicit ScopedTempDir(const std::string& tag) {
        static std::atomic<uint64_t> counter{ 0 };
        const uint64_t id = counter.fetch_add(1, std::memory_order_relaxed);
        path = std::filesystem::temp_directory_path() /
               ("torito-sec-p7-" + tag + "-" + std::to_string(id));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path / "C", ec);
    }

    /**
     * @brief Removes the temporary directory.
     */
    ~ScopedTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

/**
 * @brief Reads a file as binary text.
 * @param p File path.
 * @return File contents.
 */
std::string ReadTextFile(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

/**
 * @brief Writes text to a file, creating parent directories.
 * @param p File path.
 * @param content Text to write.
 */
void WriteTextFile(const std::filesystem::path& p, const std::string& content) {
    std::filesystem::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(out.is_open());
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    ASSERT_TRUE(out.good());
}

}

TEST(Phase7SecurityIsolation, VfsSymlinkEscapeOutsideRootIsBlocked) {
    ScopedTempDir vfs("symlink-vfs");
    ScopedTempDir outside("symlink-outside");

    // Prepare outside host files that must never be read as PEs or overwritten via VFS symlinks
    const auto outsideExe = outside.path / "outside_payload.exe";
    PeFixtureBuilder::WriteBinaryFile(
        outsideExe,
        PeFixtureBuilder::BuildMinimalPe64({ 0xB8, 0x99, 0x00, 0x00, 0x00, 0xC3 }));

    const auto outsideSecret = outside.path / "host_secret.txt";
    WriteTextFile(outsideSecret, "HOST_SENTINEL_UNTOUCHED");

    const auto outsideDangling = outside.path / "should_never_be_created.bin";

    // Create symlinks inside vfsRoot/C pointing outside vfsRoot
    std::filesystem::create_symlink(outsideExe, vfs.path / "C" / "link_exec.exe");
    std::filesystem::create_symlink(outsideSecret, vfs.path / "C" / "link_secret.txt");
    std::filesystem::create_symlink(outsideDangling, vfs.path / "C" / "link_dangling.bin");
    std::filesystem::create_directory_symlink(outside.path, vfs.path / "C" / "escape_dir");

    // Chained symlink: hop -> sub (inside VFS), sub/chained.exe -> outsideExe (outside VFS)
    std::filesystem::create_directories(vfs.path / "C" / "sub");
    std::filesystem::create_symlink(outsideExe, vfs.path / "C" / "sub" / "chained.exe");
    std::filesystem::create_directory_symlink(vfs.path / "C" / "sub", vfs.path / "C" / "hop");

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;
    torito::Engine engine(cfg);

    // 1. Loading binaries through direct, directory, or chained escaping symlinks must fail
    EXPECT_THROW(engine.LoadBinary("C:\\link_exec.exe"), torito::LoadError);
    EXPECT_THROW(engine.LoadBinary("C:\\escape_dir\\outside_payload.exe"), torito::LoadError);
    EXPECT_THROW(engine.LoadBinary("C:\\hop\\chained.exe"), torito::LoadError);

    // 2. Dropping base64 payloads through existing, dangling, or directory symlinks must be blocked
    EXPECT_THROW(engine.DropBase64Binary("TVqQ", "C:\\link_secret.txt"), torito::LoadError);
    EXPECT_EQ(ReadTextFile(outsideSecret), "HOST_SENTINEL_UNTOUCHED");

    EXPECT_THROW(engine.DropBase64Binary("TVqQ", "C:\\link_dangling.bin"), torito::LoadError);
    EXPECT_FALSE(std::filesystem::exists(outsideDangling));

    EXPECT_THROW(engine.DropBase64Binary("TVqQ", "C:\\escape_dir\\dropped.bin"), torito::LoadError);
    EXPECT_FALSE(std::filesystem::exists(outside.path / "dropped.bin"));

    // 3. Control characters and NTFS Alternate Data Stream colons must be rejected
    EXPECT_THROW(engine.DropBase64Binary("TVqQ", "C:\\bad\nname.bin"), torito::LoadError);
    EXPECT_THROW(engine.DropBase64Binary("TVqQ", "C:\\normal.bin:Zone.Identifier"), torito::LoadError);
}

TEST(Phase7SecurityIsolation, LuaSandboxBlocksOsExecuteAndIoOpenByDefault) {
    ScopedTempDir vfs("lua-sandbox");
    PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "ret1.exe",
        PeFixtureBuilder::BuildMinimalPe64({ 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }));

    // Default config must have allowUnsafeLuaLibs == false
    torito::EngineConfig cfg = torito::EngineConfig::Default();
    EXPECT_FALSE(cfg.allowUnsafeLuaLibs);
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;

    // 1. Direct unguarded os.execute and io.open calls must fail safely with a Lua error
    const auto pwnMarker = vfs.path / "lua_host_escape_marker.txt";
    const std::vector<std::string> unsafeScripts = {
        "os.execute('touch " + pwnMarker.string() + "')",
        "local f = io.open('/etc/passwd', 'r')"
    };
    for (const std::string& unsafeScript : unsafeScripts) {
        bool sawError = false;
        torito::Engine engine(cfg);
        engine.SetEventCallback([&](const torito::Event& evt) {
            if (evt.logLevel == torito::LogLevel::Error) {
                sawError = true;
            }
        });
        engine.SetLuaScript(unsafeScript);
        ASSERT_NO_THROW(engine.LoadBinary("C:\\ret1.exe"));
        ASSERT_NO_THROW(engine.Start(2));
        EXPECT_TRUE(sawError);
        EXPECT_FALSE(std::filesystem::exists(pwnMarker));
    }

    // 2. Verify full sandbox surface: host libs & file/bytecode loaders nil/restricted, safe libs active
    bool sandboxVerified = false;
    {
        torito::Engine engine(cfg);
        engine.SetEventCallback([&](const torito::Event& evt) {
            if (std::string(evt.description).find("LUA_SANDBOX_OK") != std::string::npos) {
                sandboxVerified = true;
            }
        });
        engine.SetLuaScript(
            "assert(os == nil, 'os must be nil')\n"
            "assert(io == nil, 'io must be nil')\n"
            "assert(package == nil, 'package must be nil')\n"
            "assert(require == nil, 'require must be nil')\n"
            "assert(debug == nil, 'debug must be nil')\n"
            "assert(ffi == nil, 'ffi must be nil')\n"
            "assert(dofile == nil, 'dofile must be nil')\n"
            "assert(loadfile == nil, 'loadfile must be nil')\n"
            "local binChunk, binErr = load('\\27LuaR', 'bin', 'b')\n"
            "assert(binChunk == nil and binErr ~= nil, 'binary bytecode load must be rejected')\n"
            "local txtFn = assert(load('return math.max(20, 42)'))\n"
            "assert(txtFn() == 42)\n"
            "assert(string.upper('ok') == 'OK')\n"
            "assert(utf8.len('abc') == 3)\n"
            "proc:log('LUA_SANDBOX_OK')\n"
        );
        engine.LoadBinary("C:\\ret1.exe");
        engine.Start(2);
    }
    EXPECT_TRUE(sandboxVerified);

    // 3. Explicit opt-in (allowUnsafeLuaLibs = true) exposes os and io for trusted host scripts
    bool unsafeOptInVerified = false;
    {
        torito::EngineConfig optInCfg = cfg;
        optInCfg.allowUnsafeLuaLibs = true;
        torito::Engine engine(optInCfg);
        engine.SetEventCallback([&](const torito::Event& evt) {
            if (std::string(evt.description).find("LUA_OPTIN_OK") != std::string::npos) {
                unsafeOptInVerified = true;
            }
        });
        engine.SetLuaScript(
            "assert(type(os) == 'table' and type(os.execute) == 'function')\n"
            "assert(type(io) == 'table' and type(io.open) == 'function')\n"
            "proc:log('LUA_OPTIN_OK')\n"
        );
        engine.LoadBinary("C:\\ret1.exe");
        engine.Start(2);
    }
    EXPECT_TRUE(unsafeOptInVerified);
}

TEST(Phase7SecurityIsolation, MaxInstructionsHaltsSpinningGuestCleanly) {
    ScopedTempDir vfs("max-insns");
    // xor eax, eax; loop: inc eax; jmp loop
    const std::vector<uint8_t> spinCounter = { 0x31, 0xC0, 0xFF, 0xC0, 0xEB, 0xFC };
    PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "spin_count.exe",
        PeFixtureBuilder::BuildMinimalPe64(spinCounter));

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;
    cfg.maxInstructions = 50;

    bool sawLimitWarning = false;
    torito::Engine engine(cfg);
    engine.SetEventCallback([&](const torito::Event& evt) {
        if (std::string(evt.description).find("maxInstructions") != std::string::npos) {
            sawLimitWarning = true;
        }
    });

    engine.LoadBinary("C:\\spin_count.exe");
    const auto t0 = std::chrono::steady_clock::now();
    engine.Start(5); // Must stop immediately on instruction budget, well under the 5s wall timeout
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    EXPECT_LT(elapsedMs, 1000);
    EXPECT_TRUE(sawLimitWarning);

    const auto regs = engine.ReadRegisters();
    auto raxIt = regs.find("RAX");
    ASSERT_NE(raxIt, regs.end());
    const uint64_t raxVal = std::stoull(raxIt->second, nullptr, 16);
    EXPECT_GT(raxVal, 0u);
    EXPECT_LE(raxVal, 50u);
}

TEST(Phase7SecurityIsolation, MaxGuestMemoryBytesEnforcesMappingCeiling) {
    ScopedTempDir vfs("max-mem");
    auto smallPe = PeFixtureBuilder::BuildMinimalPe64({ 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3 });
    PeFixtureBuilder::WriteBinaryFile(vfs.path / "C" / "small.exe", smallPe);

    // Craft a PE whose SizeOfImage is 16 MiB (0x01000000)
    auto largeImagePe = smallPe;
    const uint32_t largeImageSize = 16U * 1024U * 1024U;
    std::memcpy(largeImagePe.data() + 0x40 + 4 + 20 + 56, &largeImageSize, sizeof(largeImageSize));
    PeFixtureBuilder::WriteBinaryFile(vfs.path / "C" / "large16m.exe", largeImagePe);

    // 1. A 256 KiB ceiling cannot accommodate even basic thread stacks + PE mapping -> throws LoadError
    {
        torito::EngineConfig tightCfg = torito::EngineConfig::Default();
        tightCfg.vfsRoot = vfs.path;
        tightCfg.aslrEnabled = false;
        tightCfg.maxGuestMemoryBytes = 256ULL * 1024ULL;

        torito::Engine tightEngine(tightCfg);
        EXPECT_THROW(tightEngine.LoadBinary("C:\\small.exe"), torito::LoadError);
    }

    // 2. An 8 MiB ceiling allows small.exe (~2.3 MiB mapped) to run, while rejecting large16m.exe
    {
        torito::EngineConfig boundedCfg = torito::EngineConfig::Default();
        boundedCfg.vfsRoot = vfs.path;
        boundedCfg.aslrEnabled = false;
        boundedCfg.maxGuestMemoryBytes = 8ULL * 1024ULL * 1024ULL;

        torito::Engine okEngine(boundedCfg);
        ASSERT_NO_THROW(okEngine.LoadBinary("C:\\small.exe"));
        ASSERT_NO_THROW(okEngine.Start(2));
        EXPECT_EQ(okEngine.ReadRegisters()["RAX"], "0x0000000000000007");

        torito::Engine rejectEngine(boundedCfg);
        EXPECT_THROW(rejectEngine.LoadBinary("C:\\large16m.exe"), torito::LoadError);
    }
}

TEST(Phase7SecurityIsolation, MaxEventsCapsDeliveredCallbackVolume) {
    ScopedTempDir vfs("max-events");
    PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "ret0.exe",
        PeFixtureBuilder::BuildMinimalPe64({ 0x31, 0xC0, 0xC3 }));

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;
    cfg.maxEvents = 5;

    std::atomic<uint64_t> callbackDeliveries{ 0 };
    torito::Engine engine(cfg);
    engine.SetEventCallback([&](const torito::Event&) {
        callbackDeliveries.fetch_add(1, std::memory_order_relaxed);
    });
    engine.SetLuaScript(
        "for i = 1, 40 do\n"
        "    proc:log('flood-' .. tostring(i))\n"
        "end\n"
    );

    engine.LoadBinary("C:\\ret0.exe");
    engine.Start(2);

    EXPECT_EQ(callbackDeliveries.load(), 5u);
}

TEST(Phase7SecurityIsolation, CrossThreadRequestStopTerminatesInfiniteLoopUnderOneSecond) {
    ScopedTempDir vfs("cancel-loop");
    // Pure x64 infinite loop: jmp $ (eb fe)
    PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "infinite_jmp.exe",
        PeFixtureBuilder::BuildMinimalPe64({ 0xEB, 0xFE }));

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;

    torito::Engine engine(cfg);
    engine.LoadBinary("C:\\infinite_jmp.exe");

    std::promise<void> startedPromise;
    auto startedFuture = startedPromise.get_future();

    std::thread stopper([&]() {
        startedFuture.wait();
        const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
        while (!engine.IsRunning() && std::chrono::steady_clock::now() < waitDeadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        engine.RequestStop();
    });

    const auto t0 = std::chrono::steady_clock::now();
    startedPromise.set_value();
    EXPECT_NO_THROW(engine.Start(0)); // 0 = no timeout; only RequestStop() can terminate it
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    stopper.join();

    EXPECT_FALSE(engine.IsRunning());
    EXPECT_LT(elapsedMs, 1000) << "Cross-thread RequestStop() took " << elapsedMs << " ms (>= 1s)";
}

TEST(CompatibilityRegressions, NonRelocatableImageUsesPreferredBaseWithAslrEnabled) {
    ScopedTempDir vfs("non-relocatable");
    // Read a value through an absolute address, as a fixed-base executable does.
    const std::vector<uint8_t> code = {
        0x48, 0xb8, 0x10, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00,
        0x8b, 0x00, 0xc3, 0x90, 0x90, 0x90, 0x78, 0x56, 0x34, 0x12
    };
    PeFixtureBuilder::WriteBinaryFile(vfs.path / "C" / "fixed.exe", PeFixtureBuilder::BuildMinimalPe64(code));
    auto cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = true;
    torito::Engine engine(cfg);
    engine.LoadBinary("C:\\fixed.exe");
    engine.Start(5);
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x0000000012345678");
}

namespace {
// Minimal import/export tables let a guest exercise a built-in API without host DLLs.
void Put32(std::vector<uint8_t>& b, size_t p, uint32_t v) {
    for (size_t i = 0; i < 4; ++i) b[p + i] = static_cast<uint8_t>(v >> (8 * i));
}
void Put64(std::vector<uint8_t>& b, size_t p, uint64_t v) {
    for (size_t i = 0; i < 8; ++i) b[p + i] = static_cast<uint8_t>(v >> (8 * i));
}
void PutString(std::vector<uint8_t>& b, size_t p, const std::string& s) {
    std::copy(s.begin(), s.end(), b.begin() + p);
}
void MakeApiFixtures(const std::filesystem::path& root, const std::string& dll, const std::string& api,
                     std::vector<uint8_t> code) {
    code.resize(0x400);
    Put32(code, 0x100, 0x1180); // import lookup table
    Put32(code, 0x10c, 0x1160); // DLL name
    Put32(code, 0x110, 0x11a0); // IAT
    PutString(code, 0x160, dll + ".dll");
    Put64(code, 0x180, 0x11c0);
    Put64(code, 0x1a0, 0x11c0);
    PutString(code, 0x1c2, api);
    auto exe = PeFixtureBuilder::BuildMinimalPe64(code);
    Put32(exe, 0x40 + 24 + 112 + 8, 0x1100); // import directory
    Put32(exe, 0x40 + 24 + 112 + 12, 40);
    PeFixtureBuilder::WriteBinaryFile(root / "C" / "api.exe", exe);

    std::vector<uint8_t> exports(0x300);
    exports[0] = 0xc3;
    Put32(exports, 0x110, 1); // ordinal base
    Put32(exports, 0x114, 1); // function count
    Put32(exports, 0x118, 1); // name count
    Put32(exports, 0x11c, 0x1140);
    Put32(exports, 0x120, 0x1148);
    Put32(exports, 0x124, 0x1150);
    Put32(exports, 0x140, 0x1000);
    Put32(exports, 0x148, 0x1160);
    PutString(exports, 0x160, api);
    auto image = PeFixtureBuilder::BuildMinimalPe64(exports, 0x180000000, true);
    Put32(image, 0x40 + 24 + 112, 0x1100);
    Put32(image, 0x40 + 24 + 116, 0x80);
    PeFixtureBuilder::WriteBinaryFile(root / "C" / "Windows" / "System32" / (dll + ".dll"), image);
}
}

TEST(CompatibilityRegressions, RegistryAcceptsSignExtendedPredefinedHandle) {
    ScopedTempDir vfs("registry-hkey64");
    std::vector<uint8_t> code = {
        0x48, 0x83, 0xec, 0x38,                         // sub rsp, 38h
        0x48, 0xc7, 0xc1, 0x02, 0x00, 0x00, 0x80,       // mov rcx, sign-extended HKLM
        0x48, 0x8d, 0x15, 0xee, 0x01, 0x00, 0x00,       // lea rdx, [rip+1eeh]
        0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9,             // zero options and access
        0x48, 0x8d, 0x44, 0x24, 0x30,                   // lea rax, [rsp+30h]
        0x48, 0x89, 0x44, 0x24, 0x20,                   // fifth argument
        0xff, 0x15, 0x78, 0x01, 0x00, 0x00,             // call [IAT]
        0x48, 0x83, 0xc4, 0x38, 0xc3
    };
    code.resize(0x240);
    PutString(code, 0x200, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
    MakeApiFixtures(vfs.path, "advapi32", "RegOpenKeyExA", code);
    auto cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;
    torito::Engine engine(cfg);
    engine.LoadBinary("C:\\api.exe");
    engine.Start(5);
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x0000000000000000");
}

TEST(CompatibilityRegressions, NativeWriteToStandardOutputReportsBytesAndEmitsOutput) {
    ScopedTempDir vfs("native-stdout");
    std::vector<uint8_t> code = {
        0x48, 0x83, 0xec, 0x58,                         // stack arguments and IO_STATUS_BLOCK
        0xb9, 0x40, 0x00, 0x01, 0x00,                   // stdout
        0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9,
        0x48, 0x8d, 0x44, 0x24, 0x48,
        0x48, 0x89, 0x44, 0x24, 0x20,
        0x48, 0x8d, 0x05, 0, 0, 0, 0,                  // buffer address, patched below
        0x48, 0x89, 0x44, 0x24, 0x28,
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0, 0, 0,
        0x48, 0xc7, 0x44, 0x24, 0x38, 0, 0, 0, 0,
        0xff, 0x15, 0, 0, 0, 0,                        // call IAT, patched below
        0x48, 0x83, 0xc4, 0x58, 0xc3
    };
    Put32(code, 30, 0x200 - 34);
    Put32(code, 59, 0x1a0 - 63);
    code.resize(0x240);
    PutString(code, 0x200, "test");
    MakeApiFixtures(vfs.path, "ntdll", "NtWriteFile", code);
    auto cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;
    torito::Engine engine(cfg);
    std::string output;
    engine.SetEventCallback([&](const torito::Event& event) {
        if (event.logLevel == LogLevel::Stdout) output += event.description;
    });
    engine.LoadBinary("C:\\api.exe");
    engine.Start(5);
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x0000000000000000");
    EXPECT_EQ(output, "test");
}

TEST(CompatibilityRegressions, CodePage1252ConvertsSingleByteCharacters) {
    ScopedTempDir vfs("cp1252");
    std::vector<uint8_t> code = {
        0x48, 0x83, 0xec, 0x38,
        0xb9, 0xe4, 0x04, 0, 0,                        // CP 1252
        0x31, 0xd2,
        0x4c, 0x8d, 0x05, 0, 0, 0, 0,                  // source
        0x41, 0xb9, 0x03, 0, 0, 0,                    // length
        0x48, 0x8d, 0x44, 0x24, 0x30,
        0x48, 0x89, 0x44, 0x24, 0x20,
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x03, 0, 0, 0,
        0xff, 0x15, 0, 0, 0, 0,
        0x0f, 0xb7, 0x44, 0x24, 0x32,                  // second output character
        0x48, 0x83, 0xc4, 0x38, 0xc3
    };
    Put32(code, 14, 0x200 - 18);
    Put32(code, 45, 0x1a0 - 49);
    code.resize(0x240);
    code[0x200] = 'A'; code[0x201] = 0xe9; code[0x202] = 'B';
    MakeApiFixtures(vfs.path, "kernel32", "MultiByteToWideChar", code);
    auto cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;
    torito::Engine engine(cfg);
    engine.LoadBinary("C:\\api.exe");
    engine.Start(5);
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x00000000000000E9");
}
