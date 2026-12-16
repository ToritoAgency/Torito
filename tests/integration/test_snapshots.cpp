#include <gtest/gtest.h>
#include <torito/Torito.hpp>
#include "fixtures/PeFixtureBuilder.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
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
        path = std::filesystem::temp_directory_path() / ("torito-snap-" + name);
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

TEST(SnapshotsIntegration, EmptySnapshotThrowsSnapshotError) {
    torito::Engine engine(torito::EngineConfig::DefaultWithTempVfs());
    torito::Snapshot empty;
    EXPECT_FALSE(empty.IsValid());
    EXPECT_THROW(engine.ApplySnapshot(empty), torito::SnapshotError);
}

TEST(SnapshotsIntegration, CaptureWhileNotPausedThrowsSnapshotError) {
    torito::Engine engine(torito::EngineConfig::DefaultWithTempVfs());
    EXPECT_THROW({ (void)engine.CaptureSnapshot(); }, torito::SnapshotError);
}

TEST(SnapshotsIntegration, CaptureAndRestoreRollsBackRegistersAndMemory) {
    ScopedTempDir vfs("rollback");
    // mov eax, 11; nop; ret
    const std::vector<uint8_t> code = { 0xB8, 0x0B, 0x00, 0x00, 0x00, 0x90, 0xC3 };
    torito::test::PeFixtureBuilder::WriteBinaryFile(
        vfs.path / "C" / "snap.exe",
        torito::test::PeFixtureBuilder::BuildMinimalPe64(code));

    torito::EngineConfig cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    cfg.aslrEnabled = false;

    torito::Engine engine(cfg);
    std::atomic<bool> bpHit{false};
    engine.SetEventCallback([&](const ToritoEvent& evt) {
        if (evt.type == EVENT_BREAKPOINT_HIT)
            bpHit.store(true);
    });

    engine.LoadBinary("C:\\snap.exe");
    const uint64_t entryVa = torito::test::PeFixtureBuilder::kDefaultImageBase64 +
                             torito::test::PeFixtureBuilder::kDefaultEntryRva;
    engine.AddCodeBreakpoint(entryVa + 5); // Break at `nop` after `mov eax, 11`

    std::thread runner([&]() { engine.Start(5); });

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (!bpHit.load() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    ASSERT_TRUE(bpHit.load());
    ASSERT_TRUE(engine.IsPaused());

    torito::Snapshot snap = engine.CaptureSnapshot();
    ASSERT_TRUE(snap.IsValid());
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x000000000000000B");

    // Mutate register and stack memory while paused
    ASSERT_TRUE(engine.WriteRegister("RAX", "0x1234"));
    const uint64_t rsp = std::stoull(engine.ReadRegisters()["RSP"], nullptr, 16);
    const std::string originalMem = engine.ReadMemory(rsp, 4);
    ASSERT_TRUE(engine.WriteMemory(rsp, "DEADBEEF"));
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x0000000000001234");
    EXPECT_EQ(engine.ReadMemory(rsp, 4), "DEADBEEF");

    // Restore snapshot and confirm complete rollback
    engine.ApplySnapshot(snap);
    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x000000000000000B");
    EXPECT_EQ(engine.ReadMemory(rsp, 4), originalMem);

    engine.RemoveCodeBreakpoint(entryVa + 5);
    engine.ResumeExecution();
    runner.join();

    EXPECT_EQ(engine.ReadRegisters()["RAX"], "0x000000000000000B");
}
