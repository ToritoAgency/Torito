#include <torito/Torito.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>

/**
 * @namespace
 * @brief Test-local fixture helpers.
 */
namespace {

/**
 * @brief Lists temporary VFS directories for this process.
 * @return Paths of matching directories.
 */
std::set<std::string> ListTempVfsDirs() {
    std::set<std::string> dirs;
    std::error_code ec;
    auto tmp = std::filesystem::temp_directory_path(ec);
    if (ec) return dirs;

    const std::string prefix = "torito-vfs-" + std::to_string(getpid()) + "-";
    for (const auto& entry : std::filesystem::directory_iterator(tmp, ec)) {
        if (ec) break;
        const std::string name = entry.path().filename().string();
        if (name.rfind(prefix, 0) == 0 && entry.is_directory(ec)) {
            dirs.insert(entry.path().string());
        }
    }
    return dirs;
}

/**
 * @brief Copies a value into a byte buffer.
 * @param buf Destination buffer.
 * @param offset Destination byte offset.
 * @param value Value to copy.
 */
template <typename T>
void WriteLe(std::vector<uint8_t>& buf, size_t offset, T value) {
    static_assert(std::is_trivially_copyable_v<T>);
    std::memcpy(buf.data() + offset, &value, sizeof(T));
}

/**
 * @brief Builds an x86-64 PE32+ executable with one text section at RVA 0x1000.
 * @param code Executable section bytes.
 * @return PE file bytes.
 */
std::vector<uint8_t> BuildMinimalPe64(const std::vector<uint8_t>& code) {
    constexpr size_t kFileAlign = 0x200;
    constexpr size_t kCodeRawOffset = 0x200;
    const size_t rawCodeSize = ((code.size() + kFileAlign - 1) / kFileAlign) * kFileAlign;
    const size_t totalSize = kCodeRawOffset + (rawCodeSize > 0 ? rawCodeSize : kFileAlign);
    std::vector<uint8_t> pe(totalSize, 0);

    // DOS Header
    pe[0] = 'M';
    pe[1] = 'Z';
    WriteLe<uint32_t>(pe, 0x3C, 0x80); // e_lfanew

    // NT Signature + FileHeader (24 bytes at 0x80)
    const size_t nt = 0x80;
    pe[nt + 0] = 'P';
    pe[nt + 1] = 'E';
    WriteLe<uint16_t>(pe, nt + 4, 0x8664);  // Machine: AMD64
    WriteLe<uint16_t>(pe, nt + 6, 1);       // NumberOfSections
    WriteLe<uint16_t>(pe, nt + 20, 0xF0);   // SizeOfOptionalHeader
    WriteLe<uint16_t>(pe, nt + 22, 0x0022); // Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // OptionalHeader64 (starts at nt + 24 = 0x98, size 0xF0)
    const size_t opt = nt + 24;
    WriteLe<uint16_t>(pe, opt + 0, 0x020B);       // Magic: PE32+
    WriteLe<uint32_t>(pe, opt + 4, 0x1000);       // SizeOfCode
    WriteLe<uint32_t>(pe, opt + 16, 0x1000);      // AddressOfEntryPoint
    WriteLe<uint32_t>(pe, opt + 20, 0x1000);      // BaseOfCode
    WriteLe<uint64_t>(pe, opt + 24, 0x140000000); // ImageBase
    WriteLe<uint32_t>(pe, opt + 32, 0x1000);      // SectionAlignment
    WriteLe<uint32_t>(pe, opt + 36, 0x0200);      // FileAlignment
    WriteLe<uint16_t>(pe, opt + 40, 6);           // MajorOperatingSystemVersion
    WriteLe<uint16_t>(pe, opt + 48, 6);           // MajorSubsystemVersion
    WriteLe<uint32_t>(pe, opt + 56, 0x2000);      // SizeOfImage
    WriteLe<uint32_t>(pe, opt + 60, 0x0200);      // SizeOfHeaders
    WriteLe<uint16_t>(pe, opt + 68, 3);           // Subsystem: CONSOLE
    WriteLe<uint64_t>(pe, opt + 72, 0x100000);    // SizeOfStackReserve
    WriteLe<uint64_t>(pe, opt + 80, 0x1000);      // SizeOfStackCommit
    WriteLe<uint64_t>(pe, opt + 88, 0x100000);    // SizeOfHeapReserve
    WriteLe<uint64_t>(pe, opt + 96, 0x1000);      // SizeOfHeapCommit
    WriteLe<uint32_t>(pe, opt + 108, 16);         // NumberOfRvaAndSizes

    // Section Header ".text" (40 bytes at opt + 0xF0 = 0x188)
    const size_t sec = opt + 0xF0;
    std::memcpy(pe.data() + sec, ".text\0\0\0", 8);
    WriteLe<uint32_t>(pe, sec + 8, 0x1000);             // VirtualSize
    WriteLe<uint32_t>(pe, sec + 12, 0x1000);            // VirtualAddress
    WriteLe<uint32_t>(pe, sec + 16, static_cast<uint32_t>(rawCodeSize)); // SizeOfRawData
    WriteLe<uint32_t>(pe, sec + 20, kCodeRawOffset);    // PointerToRawData
    WriteLe<uint32_t>(pe, sec + 36, 0x60000020);        // CODE | EXECUTE | READ

    if (!code.empty()) {
        std::memcpy(pe.data() + kCodeRawOffset, code.data(), code.size());
    }
    return pe;
}

/**
 * @brief Writes bytes to a file, creating parent directories.
 * @param path Destination path.
 * @param bytes Bytes to write.
 */
void WriteBytes(const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary);
    ASSERT_TRUE(out.is_open());
    if (!bytes.empty()) {
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    ASSERT_TRUE(out.good());
}

/**
 * @struct ScopedTempDir
 * @brief Creates and removes a temporary test directory.
 */
struct ScopedTempDir {
    std::filesystem::path path; ///< Temporary directory path.

    /**
     * @brief Creates a clean temporary directory.
     * @param suffix Directory name suffix.
     */
    explicit ScopedTempDir(const std::string& suffix) {
        path = std::filesystem::temp_directory_path() / ("torito-reg-" + suffix);
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path / "C");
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

TEST(Phase1To5Regressions, TempVfsMemberInitAndRaiiCleanup) {
    const auto before = ListTempVfsDirs();
    std::set<std::string> created;

    {
        torito::Engine engine(torito::EngineConfig::DefaultWithTempVfs());
        const auto during = ListTempVfsDirs();
        for (const auto& d : during) {
            if (!before.count(d)) created.insert(d);
        }
        EXPECT_EQ(created.size(), 1u);
    }

    for (const auto& d : created) {
        EXPECT_FALSE(std::filesystem::exists(d));
    }
}

TEST(Phase1To5Regressions, ConfigValidationRejectsEmptyVfsAndMissingKernelOffsets) {
    EXPECT_THROW({
        torito::Engine engine(torito::EngineConfig::Default());
    }, std::invalid_argument);

    auto cfg = torito::EngineConfig::DefaultWithTempVfs();
    cfg.kernelOffsetsJsonPath = "/tmp/torito-nonexistent-kernel-offsets-999999.json";
    try {
        torito::Engine engine(cfg);
        FAIL() << "Expected torito::ConfigError";
    } catch (const torito::ConfigError& ex) {
        EXPECT_EQ(ex.code(), torito::ErrorCode::InvalidConfig);
    }
}

TEST(Phase1To5Regressions, MovedFromEngineThrowsInvalidState) {
    torito::Engine original(torito::EngineConfig::DefaultWithTempVfs());
    torito::Engine movedTo = std::move(original);
    EXPECT_FALSE(movedTo.IsRunning());

    try {
        original.Start(1);
        FAIL() << "Expected torito::ExecutionError on moved-from Engine::Start";
    } catch (const torito::Exception& ex) {
        EXPECT_EQ(ex.code(), torito::ErrorCode::InvalidState);
    }

    try {
        original.LoadBinary("C:\\sample.exe", {});
        FAIL() << "Expected torito::ExecutionError on moved-from Engine::LoadBinary";
    } catch (const torito::Exception& ex) {
        EXPECT_EQ(ex.code(), torito::ErrorCode::InvalidState);
    }
}

TEST(Phase1To5Regressions, MalformedAndTruncatedPeInputsThrowLoadError) {
    ScopedTempDir vfs("malformed-pe");
    auto cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;

    // 1. Empty 0-byte file
    WriteBytes(vfs.path / "C/empty.exe", {});
    // 2. Truncated 16-byte MZ header
    WriteBytes(vfs.path / "C/truncated.exe", std::vector<uint8_t>{'M', 'Z', 0x90, 0x00, 0x03, 0, 0, 0, 4, 0, 0, 0, 0xFF, 0xFF, 0, 0});

    // 3. Invalid OptionalHeader.Magic = 0xDEAD
    auto badMagic = BuildMinimalPe64({0xC3});
    WriteLe<uint16_t>(badMagic, 0x80 + 24, 0xDEAD);
    WriteBytes(vfs.path / "C/bad_magic.exe", badMagic);

    // 4. Overflowing SizeOfOptionalHeader = 0xFFFF
    auto hugeOpt = BuildMinimalPe64({0xC3});
    WriteLe<uint16_t>(hugeOpt, 0x80 + 20, 0xFFFF);
    WriteBytes(vfs.path / "C/huge_opt.exe", hugeOpt);

    // 5. Out-of-bounds section header table (NumberOfSections = 1000)
    auto badSectionTable = BuildMinimalPe64({0xC3});
    WriteLe<uint16_t>(badSectionTable, 0x80 + 6, 1000); // NumberOfSections
    WriteBytes(vfs.path / "C/bad_section_table.exe", badSectionTable);

    // 6. Out-of-bounds section PointerToRawData / SizeOfRawData (dropped safely without crashing)
    auto badSectionRaw = BuildMinimalPe64({0xC3});
    WriteLe<uint32_t>(badSectionRaw, 0x80 + 24 + 0xF0 + 16, 0x7FFFFFFFu); // SizeOfRawData
    WriteLe<uint32_t>(badSectionRaw, 0x80 + 24 + 0xF0 + 20, 0x7FFFFFFFu); // PointerToRawData
    WriteBytes(vfs.path / "C/bad_section_raw.exe", badSectionRaw);

    torito::Engine engine(cfg);
    for (const char* name : {"C:\\empty.exe", "C:\\truncated.exe", "C:\\bad_magic.exe", "C:\\huge_opt.exe", "C:\\bad_section_table.exe"}) {
        EXPECT_THROW(engine.LoadBinary(name, {}), torito::LoadError) << "Fixture: " << name;
    }
    EXPECT_NO_THROW(engine.LoadBinary("C:\\bad_section_raw.exe", {}));
}

TEST(Phase1To5Regressions, VfsTraversalAttemptsAreBlocked) {
    ScopedTempDir vfs("traversal");
    auto cfg = torito::EngineConfig::Default();
    cfg.vfsRoot = vfs.path;
    torito::Engine engine(cfg);

    EXPECT_THROW(engine.LoadBinary("..\\..\\..\\etc\\passwd", {}), torito::LoadError);
    EXPECT_THROW(engine.LoadBinary("/etc/passwd", {}), torito::LoadError);

    // Attempting to drop a binary outside the VFS root via .. traversal must not escape vfs.path
    const std::filesystem::path escapedTarget = vfs.path.parent_path() / "torito_escaped_payload.bin";
    std::filesystem::remove(escapedTarget);
    engine.DropBase64Binary("TVqQ", "C:\\..\\torito_escaped_payload.bin");
    EXPECT_FALSE(std::filesystem::exists(escapedTarget));
}

TEST(Phase1To5Regressions, InvalidSnapshotAndUnpausedCaptureThrowSnapshotError) {
    torito::Snapshot empty;
    EXPECT_FALSE(empty.IsValid());

    torito::Engine engine(torito::EngineConfig::DefaultWithTempVfs());
    EXPECT_THROW(engine.ApplySnapshot(empty), torito::SnapshotError);
    EXPECT_THROW((void)engine.CaptureSnapshot(), torito::SnapshotError);
}

TEST(Phase1To5Regressions, LuaSyntaxAndRuntimeErrorsDoNotCrashHost) {
    ScopedTempDir vfs("lua-errors");
    // mov eax, 7; ret
    WriteBytes(vfs.path / "C/ok.exe", BuildMinimalPe64({0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3}));

    for (const char* badScript : {
        "function hook_broken( (",
        "error('intentional lua top-level runtime error')"
    }) {
        auto cfg = torito::EngineConfig::Default();
        cfg.vfsRoot = vfs.path;
        cfg.aslrEnabled = false;

        bool sawErrorLog = false;
        torito::Engine engine(cfg);
        engine.SetEventCallback([&](const torito::Event& evt) {
            if (evt.logLevel == torito::LogLevel::Error) {
                sawErrorLog = true;
            }
        });
        engine.SetLuaScript(badScript);
        ASSERT_NO_THROW(engine.LoadBinary("C:\\ok.exe", {}));
        ASSERT_NO_THROW(engine.Start(2));
        EXPECT_TRUE(sawErrorLog);
    }
}

TEST(Phase1To5Regressions, RepeatedEngineLifecycleCleansUpResources) {
    ScopedTempDir vfs("lifecycle-loop");
    // mov eax, 42; ret
    WriteBytes(vfs.path / "C/ret42.exe", BuildMinimalPe64({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}));

    const auto baselineTemps = ListTempVfsDirs();
    for (int i = 0; i < 10; ++i) {
        {
        auto cfg = torito::EngineConfig::DefaultWithTempVfs();
        cfg.aslrEnabled = false;

        torito::Engine tempEngine(cfg);
        tempEngine.DropBase64Binary("", "C:\\noop.bin"); // exercise temp VFS write
        const auto during = ListTempVfsDirs();
        EXPECT_EQ(during.size(), baselineTemps.size() + 1);

        auto fileCfg = torito::EngineConfig::Default();
        fileCfg.vfsRoot = vfs.path;
        fileCfg.aslrEnabled = false;
        torito::Engine engine(fileCfg);
        engine.LoadBinary("C:\\ret42.exe", {});
        engine.Start(2);

        const auto regs = engine.ReadRegisters();
        auto it = regs.find("RAX");
        ASSERT_NE(it, regs.end());
        EXPECT_EQ(it->second, "0x000000000000002A");
        }
        EXPECT_EQ(ListTempVfsDirs(), baselineTemps);
    }
}
