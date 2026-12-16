#ifndef TORITO_TEST_PE_FIXTURE_BUILDER_HPP
#define TORITO_TEST_PE_FIXTURE_BUILDER_HPP

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

/**
 * @namespace torito::test
 * @brief PE fixture utilities for tests.
 */
namespace torito::test {

/**
 * @class PeFixtureBuilder
 * @brief Builds PE file fixtures for tests.
 */
class PeFixtureBuilder {
private:

    /**
     * @brief Writes a 16-bit value in little-endian order.
     * @param buf Destination byte buffer.
     * @param off Byte offset in the buffer.
     * @param val Value to write.
     */
    static void WriteU16(std::vector<uint8_t>& buf, size_t off, uint16_t val) {
        buf[off] = static_cast<uint8_t>(val & 0xFF);
        buf[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFF);
    }

    /**
     * @brief Writes a 32-bit value in little-endian order.
     * @param buf Destination byte buffer.
     * @param off Byte offset in the buffer.
     * @param val Value to write.
     */
    static void WriteU32(std::vector<uint8_t>& buf, size_t off, uint32_t val) {
        buf[off] = static_cast<uint8_t>(val & 0xFF);
        buf[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFF);
        buf[off + 2] = static_cast<uint8_t>((val >> 16) & 0xFF);
        buf[off + 3] = static_cast<uint8_t>((val >> 24) & 0xFF);
    }

    /**
     * @brief Writes a 64-bit value in little-endian order.
     * @param buf Destination byte buffer.
     * @param off Byte offset in the buffer.
     * @param val Value to write.
     */
    static void WriteU64(std::vector<uint8_t>& buf, size_t off, uint64_t val) {
        for (size_t i = 0; i < 8; ++i)
            buf[off + i] = static_cast<uint8_t>((val >> (i * 8)) & 0xFF);
    }

    /**
     * @brief Rounds a value up to an alignment boundary.
     * @param value Value to align.
     * @param align Power-of-two alignment.
     * @return Aligned value.
     */
    static size_t AlignUp(size_t value, size_t align) {
        return (value + align - 1) & ~(align - 1);
    }

public:
    static constexpr uint32_t kDefaultEntryRva = 0x1000; ///< Default entry point RVA.
    static constexpr uint64_t kDefaultImageBase64 = 0x140000000ULL; ///< Default PE32+ image base.
    static constexpr uint32_t kDefaultImageBase32 = 0x00400000U; ///< Default PE32 image base.

    /**
     * @brief Builds a minimal 64-bit PE executable with code at RVA 0x1000.
     * @param code Bytes for the executable section.
     * @param imageBase Preferred image base.
     * @param asDll Whether to set the DLL flag.
     * @return PE file bytes.
     */
    static std::vector<uint8_t> BuildMinimalPe64(
        const std::vector<uint8_t>& code,
        uint64_t imageBase = kDefaultImageBase64,
        bool asDll = false) {
        constexpr size_t kLfanew = 0x40;
        constexpr size_t kNtSize = 4 + 20 + 240; // Signature + IMAGE_FILE_HEADER + IMAGE_OPTIONAL_HEADER64
        constexpr size_t kSectionHeaderSize = 40;
        constexpr size_t kHeadersSize = 0x200;
        const size_t codeRawSize = std::max<size_t>(0x200, AlignUp(std::max<size_t>(code.size(), 1), 0x200));
        const size_t imageSize = 0x1000 + AlignUp(std::max<size_t>(code.size(), 1), 0x1000);

        std::vector<uint8_t> pe(kHeadersSize + codeRawSize, 0);

        // DOS header
        WriteU16(pe, 0x00, 0x5A4D); // MZ
        WriteU32(pe, 0x3C, kLfanew);

        // NT signature
        WriteU32(pe, kLfanew, 0x00004550); // PE\0\0

        // IMAGE_FILE_HEADER
        const size_t fh = kLfanew + 4;
        WriteU16(pe, fh + 0, 0x8664); // IMAGE_FILE_MACHINE_AMD64
        WriteU16(pe, fh + 2, 1);      // NumberOfSections
        WriteU16(pe, fh + 16, 240);   // SizeOfOptionalHeader
        WriteU16(pe, fh + 18, asDll ? 0x2022 : 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE [| DLL]

        // IMAGE_OPTIONAL_HEADER64
        const size_t opt = fh + 20;
        WriteU16(pe, opt + 0, 0x020B); // PE32+
        WriteU32(pe, opt + 16, kDefaultEntryRva);
        WriteU32(pe, opt + 20, kDefaultEntryRva); // BaseOfCode
        WriteU64(pe, opt + 24, imageBase);
        WriteU32(pe, opt + 32, 0x1000); // SectionAlignment
        WriteU32(pe, opt + 36, 0x200);  // FileAlignment
        WriteU16(pe, opt + 48, 6);      // MajorSubsystemVersion
        WriteU32(pe, opt + 56, static_cast<uint32_t>(imageSize));
        WriteU32(pe, opt + 60, kHeadersSize);
        WriteU16(pe, opt + 68, 3);      // IMAGE_SUBSYSTEM_WINDOWS_CUI
        WriteU64(pe, opt + 72, 0x100000);
        WriteU64(pe, opt + 80, 0x1000);
        WriteU64(pe, opt + 88, 0x100000);
        WriteU64(pe, opt + 96, 0x1000);
        WriteU32(pe, opt + 108, 16);    // NumberOfRvaAndSizes

        // .text section header
        const size_t sh = kLfanew + kNtSize;
        static_assert(kLfanew + kNtSize + kSectionHeaderSize <= kHeadersSize);
        std::memcpy(pe.data() + sh, ".text", 5);
        WriteU32(pe, sh + 8, static_cast<uint32_t>(std::max<size_t>(code.size(), 1)));
        WriteU32(pe, sh + 12, kDefaultEntryRva);
        WriteU32(pe, sh + 16, static_cast<uint32_t>(codeRawSize));
        WriteU32(pe, sh + 20, kHeadersSize);
        WriteU32(pe, sh + 36, 0x60000020); // CNT_CODE | MEM_EXECUTE | MEM_READ

        if (!code.empty())
            std::memcpy(pe.data() + kHeadersSize, code.data(), code.size());

        return pe;
    }

    /**
     * @brief Builds a minimal 32-bit PE executable with code at RVA 0x1000.
     * @param code Bytes for the executable section.
     * @param imageBase Preferred image base.
     * @param asDll Whether to set the DLL flag.
     * @return PE file bytes.
     */
    static std::vector<uint8_t> BuildMinimalPe32(
        const std::vector<uint8_t>& code,
        uint32_t imageBase = kDefaultImageBase32,
        bool asDll = false) {
        constexpr size_t kLfanew = 0x40;
        constexpr size_t kNtSize = 4 + 20 + 224; // Signature + IMAGE_FILE_HEADER + IMAGE_OPTIONAL_HEADER32
        constexpr size_t kSectionHeaderSize = 40;
        constexpr size_t kHeadersSize = 0x200;
        const size_t codeRawSize = std::max<size_t>(0x200, AlignUp(std::max<size_t>(code.size(), 1), 0x200));
        const size_t imageSize = 0x1000 + AlignUp(std::max<size_t>(code.size(), 1), 0x1000);

        std::vector<uint8_t> pe(kHeadersSize + codeRawSize, 0);

        WriteU16(pe, 0x00, 0x5A4D);
        WriteU32(pe, 0x3C, kLfanew);
        WriteU32(pe, kLfanew, 0x00004550);

        const size_t fh = kLfanew + 4;
        WriteU16(pe, fh + 0, 0x014C); // IMAGE_FILE_MACHINE_I386
        WriteU16(pe, fh + 2, 1);
        WriteU16(pe, fh + 16, 224);
        WriteU16(pe, fh + 18, asDll ? 0x2102 : 0x0102); // EXECUTABLE_IMAGE | 32BIT_MACHINE [| DLL]

        const size_t opt = fh + 20;
        WriteU16(pe, opt + 0, 0x010B); // PE32
        WriteU32(pe, opt + 16, kDefaultEntryRva);
        WriteU32(pe, opt + 20, kDefaultEntryRva);
        WriteU32(pe, opt + 28, imageBase);
        WriteU32(pe, opt + 32, 0x1000);
        WriteU32(pe, opt + 36, 0x200);
        WriteU16(pe, opt + 48, 6);
        WriteU32(pe, opt + 56, static_cast<uint32_t>(imageSize));
        WriteU32(pe, opt + 60, kHeadersSize);
        WriteU16(pe, opt + 68, 3);
        WriteU32(pe, opt + 72, 0x100000);
        WriteU32(pe, opt + 76, 0x1000);
        WriteU32(pe, opt + 80, 0x100000);
        WriteU32(pe, opt + 84, 0x1000);
        WriteU32(pe, opt + 92, 16);

        const size_t sh = kLfanew + kNtSize;
        static_assert(kLfanew + kNtSize + kSectionHeaderSize <= kHeadersSize);
        std::memcpy(pe.data() + sh, ".text", 5);
        WriteU32(pe, sh + 8, static_cast<uint32_t>(std::max<size_t>(code.size(), 1)));
        WriteU32(pe, sh + 12, kDefaultEntryRva);
        WriteU32(pe, sh + 16, static_cast<uint32_t>(codeRawSize));
        WriteU32(pe, sh + 20, kHeadersSize);
        WriteU32(pe, sh + 36, 0x60000020);

        if (!code.empty())
            std::memcpy(pe.data() + kHeadersSize, code.data(), code.size());

        return pe;
    }

    /**
     * @brief Builds a truncated DOS header fixture.
     * @return Truncated PE file bytes.
     */
    static std::vector<uint8_t> BuildTruncatedDosHeader() {
        std::vector<uint8_t> pe(16, 0);
        WriteU16(pe, 0, 0x5A4D);
        return pe;
    }

    /**
     * @brief Builds a PE fixture with an invalid optional-header magic.
     * @return Malformed PE file bytes.
     */
    static std::vector<uint8_t> BuildInvalidOptionalMagicPe() {
        auto pe = BuildMinimalPe64({0xC3});
        WriteU16(pe, 0x40 + 4 + 20, 0xDEAD);
        return pe;
    }

    /**
     * @brief Builds a PE fixture with an out-of-bounds section table.
     * @return Malformed PE file bytes.
     */
    static std::vector<uint8_t> BuildOutOfBoundsSectionTablePe() {
        auto pe = BuildMinimalPe64({0xC3});
        WriteU16(pe, 0x40 + 4 + 2, 1000);
        return pe;
    }

    /**
     * @brief Builds a PE fixture with an oversized optional-header length.
     * @return Malformed PE file bytes.
     */
    static std::vector<uint8_t> BuildHugeSizeOfOptionalHeaderPe() {
        auto pe = BuildMinimalPe64({0xC3});
        WriteU16(pe, 0x40 + 4 + 16, 0xFFFF);
        return pe;
    }

    /**
     * @brief Builds a PE fixture with an excessive data-directory count.
     * @return Malformed PE file bytes.
     */
    static std::vector<uint8_t> BuildHugeNumberOfRvaAndSizesPe() {
        auto pe = BuildMinimalPe64({0xC3});
        WriteU32(pe, 0x40 + 4 + 20 + 108, 0xFFFFFFFF);
        return pe;
    }

    /**
     * @brief Writes bytes to a file, creating parent directories.
     * @param path Destination path.
     * @param bytes Bytes to write.
     */
    static void WriteBinaryFile(const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
        std::filesystem::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        if (!out.is_open())
            throw std::runtime_error("PeFixtureBuilder: failed to open " + path.string());
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!out.good())
            throw std::runtime_error("PeFixtureBuilder: failed to write " + path.string());
    }
};

}

#endif
