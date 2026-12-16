#ifndef STACKCLEANUPANALYZER_HPP
#define STACKCLEANUPANALYZER_HPP

#include <torito/Core/Common.hpp>
#include <torito/Emulation/CapstoneEngine.hpp>

/**
 * @brief Reads guest code bytes for StackCleanupAnalyzer.
 * @param address The virtual address to read code bytes from.
 * @param size The number of bytes to read.
 * @param bytes Output buffer populated with read code bytes.
 * @return True if the read succeeded, false otherwise.
 */
using FnReadCode = std::function<bool(uint64_t address, size_t size, std::vector<uint8_t>& bytes)>;

/**
 * @struct StackCleanupRequest
 * @brief Inputs for one stack-cleanup analysis.
 */
struct StackCleanupRequest {
    uint32_t maxInstructions = 4096;        ///< Hard cap on decoded instructions before giving up
    uint32_t maxPendingBlocks = 256;        ///< Hard cap on queued conditional-branch targets

    uint64_t codeRangeEnd = 0;              ///< Exclusive upper bound of the owning module's executable range
    uint64_t codeRangeStart = 0;            ///< Inclusive lower bound of the owning module's executable range
    uint64_t entryAddress = 0;              ///< Real entry address of the function to analyze

    FnReadCode readCode;                    ///< Guest code byte reader
};

/**
 * @struct StackCleanupResult
 * @brief Outcome of one stack-cleanup analysis.
 */
struct StackCleanupResult {
    bool resolved = false;                  ///< True only if every reachable terminator agreed on cleanupBytes

    uint32_t cleanupBytes = 0;              ///< Callee-popped argument byte count, valid only if resolved is true
    uint64_t failureAddress = 0;            ///< Address the walk was at when it failed, for diagnostics (0 if resolved)
    uint32_t instructionsWalked = 0;        ///< Instructions decoded during the walk, for diagnostics

    uint64_t terminatorAddress = 0;         ///< Address of one accepted terminator, for diagnostics

    std::string failureReason;              ///< Short diagnostic describing why resolution failed, empty on success
};

/**
 * @class StackCleanupAnalyzer
 * @brief Derives an x86 __stdcall/NTAPI callee's argument-cleanup byte count from its real machine.
 */
class StackCleanupAnalyzer {
public:

    /**
     * @brief Walks a function's real machine code and derives its callee stack-cleanup byte count.
     * @param capstone The 32-bit Capstone engine to decode with.
     * @param request The analysis inputs (entry address, module code range, byte reader, caps).
     * @return The analysis result; resolved is false whenever the answer is not unambiguous.
     */
    static StackCleanupResult Analyze(const CapstoneEngine& capstone, const StackCleanupRequest& request);
};

#endif
