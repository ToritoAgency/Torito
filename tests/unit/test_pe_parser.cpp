#include <gtest/gtest.h>
#include <torito/Format/PEFile.hpp>
#include "fixtures/PeFixtureBuilder.hpp"

using torito::test::PeFixtureBuilder;

TEST(PeParserUnit, ParsesValidMinimalPe64) {
    const std::vector<uint8_t> code = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 }; // mov eax, 42; ret
    auto bytes = PeFixtureBuilder::BuildMinimalPe64(code);

    PEFile pe(bytes);
    EXPECT_TRUE(pe.Is64Bit());
    EXPECT_EQ(pe.GetRawSize(), bytes.size());

    PEInfo info = pe.GetPEInfo();
    EXPECT_TRUE(info.is64);
    EXPECT_FALSE(info.isDll);
    EXPECT_FALSE(info.isDriver);
    EXPECT_EQ(info.addressOfEntryPoint, PeFixtureBuilder::kDefaultEntryRva);
    EXPECT_EQ(info.preferredBase, PeFixtureBuilder::kDefaultImageBase64);
    ASSERT_EQ(info.sections.size(), 1u);
    EXPECT_EQ(info.sections[0].name, ".text");
    EXPECT_EQ(pe.MemRVAToFileOffset(PeFixtureBuilder::kDefaultEntryRva), 0x200u);
}

TEST(PeParserUnit, ParsesValidMinimalPe32) {
    const std::vector<uint8_t> code = { 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3 }; // mov eax, 7; ret
    auto bytes = PeFixtureBuilder::BuildMinimalPe32(code);

    PEFile pe(bytes);
    EXPECT_FALSE(pe.Is64Bit());

    PEInfo info = pe.GetPEInfo();
    EXPECT_FALSE(info.is64);
    EXPECT_EQ(info.addressOfEntryPoint, PeFixtureBuilder::kDefaultEntryRva);
    EXPECT_EQ(info.preferredBase, PeFixtureBuilder::kDefaultImageBase32);
    ASSERT_EQ(info.sections.size(), 1u);
}

TEST(PeParserUnit, RejectsMalformedAndTruncatedInputsCleanly) {
    EXPECT_THROW(PEFile(std::vector<uint8_t>{}), PEFileException);
    EXPECT_THROW(PEFile(PeFixtureBuilder::BuildTruncatedDosHeader()), PEFileException);
    EXPECT_THROW(PEFile(PeFixtureBuilder::BuildInvalidOptionalMagicPe()), PEFileException);
    EXPECT_THROW(PEFile(PeFixtureBuilder::BuildOutOfBoundsSectionTablePe()), PEFileException);
    EXPECT_THROW(PEFile(PeFixtureBuilder::BuildHugeSizeOfOptionalHeaderPe()), PEFileException);

    // Oversized NumberOfRvaAndSizes must not read past OptionalHeader into section headers
    PEFile rvaClampedPe(PeFixtureBuilder::BuildHugeNumberOfRvaAndSizesPe());
    PEInfo info = rvaClampedPe.GetPEInfo();
    EXPECT_FALSE(info.isManaged);
    EXPECT_TRUE(info.exports.empty());
    EXPECT_TRUE(info.imports.empty());
}
