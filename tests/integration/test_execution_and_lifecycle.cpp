#include <gtest/gtest.h>
#include <torito/Torito.hpp>
#include "fixtures/PeFixtureBuilder.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <string>
#include <thread>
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
        path = std::filesystem::temp_directory_path() / ("torito-itest-" + name);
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

TEST(ExecutionAndLifecycleIntegration, ExecutesMinimalPe64WithAndWithoutCallbacks) {
    // 1. Execution with NO optional callbacks registered (verifies safe defaults)
    {
        ScopedTempDir vfs("exec64-nocb");
        const std::vector<uint8_t> code = { 0x48, 0x31, 0xC0, 0x48, 0x83, 0xC0, 0x2A, 0xC3 }; // xor rax, rax; add rax, 42; ret
        torito::test::PeFixtureBuilder::WriteBinaryFile(
            vfs.path / "C" / "minimal64.exe",
            torito::test::PeFixtureBuilder::BuildMinimalPe64(code));

        torito::EngineConfig cfg = torito::EngineConfig::Default();
        cfg.vfsRoot = vfs.path;
        cfg.aslrEnabled = false;

        torito::Engine engine(cfg);
        engine.LoadBinary("C:\\minimal64.exe");
        engine.Start(5);
        EXPECT_FALSE(engine.IsRunning());
        auto regs = engine.ReadRegisters();
        EXPECT_EQ(regs["RAX"], "0x000000000000002A");
    }

    // 2. Execution with EventCallback and DisassemblyCallback attached
    {
        ScopedTempDir vfs("exec64-cb");
        const std::vector<uint8_t> code = { 0xB8, 0x7B, 0x00, 0x00, 0x00, 0xC3 }; // mov eax, 123; ret
        torito::test::PeFixtureBuilder::WriteBinaryFile(
            vfs.path / "C" / "minimal64_cb.exe",
            torito::test::PeFixtureBuilder::BuildMinimalPe64(code));

        torito::EngineConfig cfg = torito::EngineConfig::Default();
        cfg.vfsRoot = vfs.path;
        cfg.aslrEnabled = false;

        torito::Engine engine(cfg);
        std::atomic<int> eventCount{0};
        std::atomic<int> traceCount{0};
        engine.SetEventCallback([&](const ToritoEvent&) { eventCount.fetch_add(1); });
        engine.SetDisassemblyCallback([&](const TraceFrame&) { traceCount.fetch_add(1); });
        engine.EnableDisassembly();

        engine.LoadBinary("C:\\minimal64_cb.exe");
        engine.Start(5);
        EXPECT_GT(eventCount.load(), 0);
        EXPECT_GT(traceCount.load(), 0);
        EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x000000000000007B");
    }
}

TEST(ExecutionAndLifecycleIntegration, ExecutesMinimalPe32Cleanly) {
    ScopedTempDir vfs("exec32");
    const std::vector<uint8_t> code = { 0xB8, 0x37, 0x00, 0x00, 0x00, 0xC3 }; // mov eax, 55; ret
    torito::test::PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "minimal32.exe",
        torito::test::PeFixtureBuilder::BuildMinimalPe32(code));

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;

    torito::Engine engine(cfg);
    engine.LoadBinary("C:\\minimal32.exe");
    engine.Start(5);

    auto regs = engine.ReadRegisters();
    EXPECT_EQ(regs["EAX"], "0x0000000000000037");
}

TEST(ExecutionAndLifecycleIntegration, CodeBreakpointPauseStepResumeAndMoveSemantics) {
    ScopedTempDir vfs("bp-step");
    // nop; mov eax, 99; ret
    const std::vector<uint8_t> code = { 0x90, 0xB8, 0x63, 0x00, 0x00, 0x00, 0xC3 };
    torito::test::PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "step64.exe",
        torito::test::PeFixtureBuilder::BuildMinimalPe64(code));

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;

    torito::Engine engine(cfg);
    torito::Engine movedEngine = std::move(engine);

    EXPECT_THROW({
        try {
            engine.GetHandles();
        } catch (const torito::Exception& e) {
            EXPECT_EQ(e.code(), torito::ErrorCode::InvalidState);
            throw;
        }
    }, torito::ExecutionError);

    std::atomic<bool> bpHit{false};
    movedEngine.SetEventCallback([&](const ToritoEvent& evt) {
        if (evt.type == EVENT_BREAKPOINT_HIT)
            bpHit.store(true);
    });

    movedEngine.LoadBinary("C:\\step64.exe");
    const uint64_t entryVa = torito::test::PeFixtureBuilder::kDefaultImageBase64 +
                             torito::test::PeFixtureBuilder::kDefaultEntryRva;
    movedEngine.AddCodeBreakpoint(entryVa + 1); // Break on `mov eax, 99`

    std::thread runner([&]() { movedEngine.Start(5); });

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (!bpHit.load() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    ASSERT_TRUE(bpHit.load());
    ASSERT_TRUE(movedEngine.IsPaused());

    auto disasm = movedEngine.Disassemble(entryVa, 3);
    ASSERT_EQ(disasm.size(), 3u);
    EXPECT_EQ(disasm[0].mnemonic, "nop");
    EXPECT_EQ(disasm[1].mnemonic, "mov");
    EXPECT_EQ(disasm[2].mnemonic, "ret");

    movedEngine.RemoveCodeBreakpoint(entryVa + 1);
    movedEngine.ResumeExecution();
    runner.join();

    EXPECT_EQ(movedEngine.ReadRegisters()["RAX"], "0x0000000000000063");
}

TEST(ExecutionAndLifecycleIntegration, SequentialEngineInstancesStayIsolated) {
    const std::vector<uint8_t> code1 = { 0xB8, 0x0A, 0x00, 0x00, 0x00, 0xC3 };
    const std::vector<uint8_t> code2 = { 0xB8, 0x14, 0x00, 0x00, 0x00, 0xC3 };

    for (int i = 0; i < 4; ++i) {
        ScopedTempDir vfs("seq-" + std::to_string(i));
        const auto& code = (i % 2 == 0) ? code1 : code2;
        torito::test::PeFixtureBuilder::WriteBinaryFile(
            vfs.path / "C" / "seq.exe",
            torito::test::PeFixtureBuilder::BuildMinimalPe64(code));

        torito::EngineConfig cfg = torito::EngineConfig::Default();
        cfg.vfsRoot = vfs.path;
        cfg.aslrEnabled = false;

        torito::Engine engine(cfg);
        engine.LoadBinary("C:\\seq.exe");
        engine.Start(5);

        const std::string expected = (i % 2 == 0) ? "0x000000000000000A" : "0x0000000000000014";
        EXPECT_EQ(engine.ReadRegisters()["RAX"], expected);
    }
}
