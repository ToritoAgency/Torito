#include <torito/Torito.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

/**
 * @namespace
 * @brief Helpers for the minimal execution example.
 */
namespace {

/**
 * @brief Writes a 16-bit value in little-endian order.
 * @param buf Destination byte buffer.
 * @param off Byte offset in the buffer.
 * @param val Value to write.
 */
void WriteU16(std::vector<uint8_t>& buf, size_t off, uint16_t val) {
    buf[off] = static_cast<uint8_t>(val & 0xFFU);
    buf[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFU);
}

/**
 * @brief Writes a 32-bit value in little-endian order.
 * @param buf Destination byte buffer.
 * @param off Byte offset in the buffer.
 * @param val Value to write.
 */
void WriteU32(std::vector<uint8_t>& buf, size_t off, uint32_t val) {
    buf[off] = static_cast<uint8_t>(val & 0xFFU);
    buf[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFU);
    buf[off + 2] = static_cast<uint8_t>((val >> 16) & 0xFFU);
    buf[off + 3] = static_cast<uint8_t>((val >> 24) & 0xFFU);
}

/**
 * @brief Writes a 64-bit value in little-endian order.
 * @param buf Destination byte buffer.
 * @param off Byte offset in the buffer.
 * @param val Value to write.
 */
void WriteU64(std::vector<uint8_t>& buf, size_t off, uint64_t val) {
    for (size_t i = 0; i < 8; ++i) {
        buf[off + i] = static_cast<uint8_t>((val >> (i * 8)) & 0xFFU);
    }
}

/**
 * @brief Rounds a value up to an alignment boundary.
 * @param value Value to align.
 * @param align Power-of-two alignment.
 * @return Aligned value.
 */
size_t AlignUp(size_t value, size_t align) {
    return (value + align - 1) & ~(align - 1);
}

/**
 * @brief Builds a minimal 64-bit PE executable with code at RVA 0x1000.
 * @param code Bytes for the executable section.
 * @return PE file bytes.
 */
std::vector<uint8_t> BuildMinimalPe64(const std::vector<uint8_t>& code) {
    constexpr size_t kLfanew = 0x40;
    constexpr size_t kNtSize = 4 + 20 + 240;
    constexpr size_t kHeadersSize = 0x200;
    constexpr uint32_t kEntryRva = 0x1000;
    constexpr uint64_t kImageBase = 0x140000000ULL;

    const size_t codeRawSize = std::max<size_t>(0x200, AlignUp(std::max<size_t>(code.size(), 1), 0x200));
    const size_t imageSize = 0x1000 + AlignUp(std::max<size_t>(code.size(), 1), 0x1000);

    std::vector<uint8_t> pe(kHeadersSize + codeRawSize, 0);

    // DOS header
    WriteU16(pe, 0x00, 0x5A4D); // MZ
    WriteU32(pe, 0x3C, kLfanew);

    // NT signature
    WriteU32(pe, kLfanew, 0x00004550); // PE\0\0

    // IMAGE_FILE_HEADER (AMD64)
    const size_t fh = kLfanew + 4;
    WriteU16(pe, fh + 0, 0x8664);
    WriteU16(pe, fh + 2, 1);
    WriteU16(pe, fh + 16, 240);
    WriteU16(pe, fh + 18, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // IMAGE_OPTIONAL_HEADER64
    const size_t opt = fh + 20;
    WriteU16(pe, opt + 0, 0x020B);
    WriteU32(pe, opt + 16, kEntryRva);
    WriteU32(pe, opt + 20, kEntryRva);
    WriteU64(pe, opt + 24, kImageBase);
    WriteU32(pe, opt + 32, 0x1000);
    WriteU32(pe, opt + 36, 0x200);
    WriteU16(pe, opt + 48, 6);
    WriteU32(pe, opt + 56, static_cast<uint32_t>(imageSize));
    WriteU32(pe, opt + 60, kHeadersSize);
    WriteU16(pe, opt + 68, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    WriteU64(pe, opt + 72, 0x100000);
    WriteU64(pe, opt + 80, 0x1000);
    WriteU64(pe, opt + 88, 0x100000);
    WriteU64(pe, opt + 96, 0x1000);
    WriteU32(pe, opt + 108, 16);

    // .text section header
    const size_t sh = kLfanew + kNtSize;
    std::memcpy(pe.data() + sh, ".text", 5);
    WriteU32(pe, sh + 8, static_cast<uint32_t>(std::max<size_t>(code.size(), 1)));
    WriteU32(pe, sh + 12, kEntryRva);
    WriteU32(pe, sh + 16, static_cast<uint32_t>(codeRawSize));
    WriteU32(pe, sh + 20, kHeadersSize);
    WriteU32(pe, sh + 36, 0x60000020); // CNT_CODE | MEM_EXECUTE | MEM_READ

    if (!code.empty()) {
        std::memcpy(pe.data() + kHeadersSize, code.data(), code.size());
    }
    return pe;
}

/**
 * @brief Encodes bytes as Base64.
 * @param bytes Bytes to encode.
 * @return Base64-encoded string.
 */
std::string EncodeBase64(const std::vector<uint8_t>& bytes) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);
    for (size_t i = 0; i < bytes.size(); i += 3) {
        const uint32_t b0 = bytes[i];
        const bool hasB1 = (i + 1) < bytes.size();
        const bool hasB2 = (i + 2) < bytes.size();
        const uint32_t b1 = hasB1 ? bytes[i + 1] : 0U;
        const uint32_t b2 = hasB2 ? bytes[i + 2] : 0U;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        out.push_back(kAlphabet[(triple >> 18) & 0x3FU]);
        out.push_back(kAlphabet[(triple >> 12) & 0x3FU]);
        out.push_back(hasB1 ? kAlphabet[(triple >> 6) & 0x3FU] : '=');
        out.push_back(hasB2 ? kAlphabet[triple & 0x3FU] : '=');
    }
    return out;
}

}

/**
 * @brief Runs the minimal PE execution example.
 * @return Process exit status.
 */
int main() {
    try {
        // Minimal harmless x64 payload: mov rax, 0x1337; ret
        const std::vector<uint8_t> code = {
            0x48, 0xC7, 0xC0, 0x37, 0x13, 0x00, 0x00, // mov rax, 0x1337
            0xC3                                      // ret
        };
        const std::vector<uint8_t> peBytes = BuildMinimalPe64(code);

        torito::EngineConfig config = torito::EngineConfig::DefaultWithTempVfs();
        config.aslrEnabled = false;
        config.maxInstructions = 100000;

        torito::Engine engine(config);

        std::atomic<size_t> eventCount{ 0 };
        engine.SetEventCallback([&eventCount](const torito::Event&) {
            eventCount.fetch_add(1, std::memory_order_relaxed);
        });

        engine.DropBase64Binary(EncodeBase64(peBytes), "C:\\minimal.exe");
        engine.LoadBinary("C:\\minimal.exe");
        engine.Start(5);

        const auto regs = engine.ReadRegisters();
        const auto raxIt = regs.find("RAX");
        const std::string raxValue = (raxIt != regs.end()) ? raxIt->second : "<unavailable>";

        std::cout << "Torito " << TORITO_VERSION_STRING << " minimal_runner finished\n"
                  << "  RAX    : " << raxValue << "\n"
                  << "  Events : " << eventCount.load(std::memory_order_relaxed) << "\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "minimal_runner error: " << ex.what() << "\n";
        return 1;
    }
}
