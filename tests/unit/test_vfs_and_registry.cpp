#include <gtest/gtest.h>
#include <torito/System/Vfs/VirtualFileSystem.hpp>
#include <torito/System/Vfs/VirtualRegistry.hpp>

#include <filesystem>
#include <fstream>

TEST(VirtualFileSystemUnit, TemporaryRootLifecycleAndIsolation) {
    std::filesystem::path tempRoot;
    {
        VirtualFileSystem vfs('C', {}, true, false);
        tempRoot = vfs.GetBasePath();
        EXPECT_TRUE(vfs.OwnsRootDirectory());
        EXPECT_TRUE(std::filesystem::exists(tempRoot));

        const std::string pForward = vfs.GetRealPath("C:/Windows/System32/test.txt");
        const std::string pBack = vfs.GetRealPath("C:\\Windows\\System32\\test.txt");
        EXPECT_EQ(pForward, pBack);
    }
    EXPECT_FALSE(std::filesystem::exists(tempRoot));
}

TEST(VirtualFileSystemUnit, BlocksTraversalNullBytesAndRootEscape) {
    VirtualFileSystem vfs('C', {}, true, false);
    const std::string base = vfs.GetBasePath().string();

    const std::string traversal1 = vfs.GetRealPath("..\\..\\etc\\passwd");
    const std::string traversal2 = vfs.GetRealPath("/etc/passwd");
    const std::string rootEscape = vfs.GetRealPath("C:\\foo\\..\\..");
    const std::string nullByte = vfs.GetRealPath(std::string("C:\\a\0b", 6));

    EXPECT_NE(traversal1.find("blocked_traversal_attempt_"), std::string::npos);
    EXPECT_NE(traversal2.find("blocked_traversal_attempt_"), std::string::npos);
    EXPECT_NE(rootEscape.find("blocked_traversal_attempt_"), std::string::npos);
    EXPECT_NE(nullByte.find("blocked_traversal_attempt_"), std::string::npos);
    EXPECT_EQ(traversal1.rfind(base, 0), 0u);
}

TEST(VirtualFileSystemUnit, MemoryFileCopySelfMoveAndDeleteTombstone) {
    VirtualFileSystem vfs('C', {}, true, false);
    const std::string realPath = vfs.GetRealPath("C:\\work\\sample.bin");

    MemoryFile& mf = vfs.OpenMemoryFile(realPath, true);
    mf.content = { 'T', 'O', 'R', 'I', 'T', 'O' };
    vfs.CloseMemoryFile(realPath + "/");

    EXPECT_TRUE(vfs.FileExists(realPath));
    // Self-move must keep the file intact
    EXPECT_TRUE(vfs.MoveFileEntry(realPath, realPath));
    EXPECT_TRUE(vfs.FileExists(realPath));
    ASSERT_NE(vfs.GetMemoryFile(realPath), nullptr);
    EXPECT_EQ(vfs.GetMemoryFile(realPath)->content.size(), 6u);

    const std::string copyPath = vfs.GetRealPath("C:\\work\\copy.bin");
    EXPECT_TRUE(vfs.CopyFileEntry(realPath, copyPath));
    EXPECT_TRUE(vfs.FileExists(copyPath));

    EXPECT_TRUE(vfs.DeleteFileEntry(realPath));
    EXPECT_FALSE(vfs.FileExists(realPath));
    EXPECT_TRUE(vfs.FileExists(copyPath));
}

TEST(VirtualFileSystemUnit, PathsResolveCaseInsensitively) {
    VirtualFileSystem vfs('C', {}, true);
    const auto root = vfs.GetBasePath();
    std::filesystem::create_directories(root / "C" / "Windows" / "System32");
    std::ofstream(root / "C" / "Windows" / "System32" / "MsvCrt.dll") << "x";

    const std::string expected = (root / "C" / "Windows" / "System32" / "MsvCrt.dll").string();
    EXPECT_EQ(vfs.GetRealPath("c:\\windows\\system32\\msvcrt.DLL"), expected);
    EXPECT_TRUE(vfs.FileExists(expected));
    EXPECT_EQ(vfs.GetRealPath("C:\\WINDOWS\\new.bin"), (root / "C" / "Windows" / "new.bin").string());

    // Guest-created entries match in any case, including after deletion
    const std::string created = vfs.GetRealPath("C:\\Windows\\Temp.bin");
    vfs.OpenMemoryFile(created, true);
    EXPECT_EQ(vfs.GetRealPath("C:\\windows\\TEMP.BIN"), created);
    ASSERT_TRUE(vfs.DeleteFileEntry(created));
    EXPECT_FALSE(vfs.FileExists(vfs.GetRealPath("C:\\windows\\temp.bin")));
}

TEST(VirtualFileSystemUnit, AmbiguousCaseIsDeterministic) {
    VirtualFileSystem vfs('C', {}, true);
    const auto directory = vfs.GetBasePath() / "C";
    std::filesystem::create_directories(directory);
    std::ofstream(directory / "b.txt") << "lower";
    std::ofstream(directory / "B.txt") << "upper";

    EXPECT_EQ(vfs.GetRealPath("C:\\b.txt"), (directory / "b.txt").string());
    EXPECT_EQ(vfs.GetRealPath("C:\\B.txt"), (directory / "B.txt").string());
    EXPECT_EQ(vfs.GetRealPath("C:\\b.TXT"), (directory / "B.txt").string());
}

TEST(VirtualFileSystemUnit, CaseResolutionKeepsSandbox) {
    VirtualFileSystem vfs('C', {}, true);
    VirtualFileSystem outside('C', {}, true);
    const auto directory = vfs.GetBasePath() / "C";
    std::filesystem::create_directories(directory);
    std::ofstream(outside.GetBasePath() / "secret.txt") << "secret";
    std::filesystem::create_directory_symlink(outside.GetBasePath(), directory / "Escape");

    for (const char* path : {"C:\\escape\\secret.txt", "C:\\ESCAPE\\SECRET.TXT", "c:\\Escape", "C:\\x\\..\\..\\..\\escape"}) {
        const std::string resolved = vfs.GetRealPath(path);
        EXPECT_TRUE(vfs.IsBlockedPath(resolved)) << path;
        EXPECT_FALSE(vfs.FileExists(resolved)) << path;
    }
}

TEST(VirtualRegistryUnit, NormalizationCrudCopyTreeAndCorruptHex) {
    VirtualRegistry reg;
    EXPECT_TRUE(reg.KeyExists("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"));

    EXPECT_TRUE(reg.CreateKey("HKEY_LOCAL_MACHINE\\\\Software//Torito/"));
    EXPECT_TRUE(reg.KeyExists("HKEY_LOCAL_MACHINE\\SOFTWARE\\TORITO"));

    std::vector<uint8_t> payload = { 0xDE, 0xAD, 0xBE, 0xEF };
    EXPECT_TRUE(reg.SetValue("HKEY_LOCAL_MACHINE\\Software\\Torito", "Magic", 3, payload));

    uint32_t outType = 0;
    std::vector<uint8_t> outData;
    EXPECT_TRUE(reg.QueryValue("HKEY_LOCAL_MACHINE\\software\\torito", "magic", outType, outData));
    EXPECT_EQ(outType, 3u);
    EXPECT_EQ(outData, payload);

    EXPECT_TRUE(reg.CopyTree("HKEY_LOCAL_MACHINE\\Software\\Torito", "HKEY_CURRENT_USER\\Software\\ToritoCopy"));
    EXPECT_TRUE(reg.QueryValue("HKEY_CURRENT_USER\\Software\\ToritoCopy", "Magic", outType, outData));
    EXPECT_EQ(outData, payload);

    EXPECT_TRUE(reg.DeleteTree("HKEY_LOCAL_MACHINE\\Software\\Torito"));
    EXPECT_FALSE(reg.KeyExists("HKEY_LOCAL_MACHINE\\Software\\Torito"));
}
