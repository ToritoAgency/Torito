#include <torito/Emulation/StackCleanupAnalyzer.hpp>

/**
 * @namespace
 * @brief Helpers for analyzing stack cleanup instructions.
 */
namespace {

    /**
     * @brief Check if the instruction marks the end of a walked path.
     * @param ins The decoded instruction to inspect.
     * @return True for the instructions that terminate a walked path without producing a terminator.
     */
    bool IsDeadEnd(const DecodedInstruction& ins) {
        if (ins.id == X86_INS_INT3 || ins.id == X86_INS_UD0 || ins.id == X86_INS_UD1 || ins.id == X86_INS_UD2 || ins.id == X86_INS_HLT)
            return true;

        if (ins.id == X86_INS_INT && ins.hasImmediate && ins.immediate == 0x29)
            return true;

        return false;
    }

    /**
     * @brief Check if the instruction marks a far ret.
     * @param id The instruction ID.
     * @return True for far returns.
     */
    bool IsFarReturn(uint32_t id) {
        return id == X86_INS_RETF || id == X86_INS_RETFQ || id == X86_INS_IRET || id == X86_INS_IRETD;
    }

    /**
     * @brief Check if the instruction is legal for usermode despite the privilege tag.
     * @param id The instruction ID.
     * @return True for usermode legal instructions.
     */
    bool IsUsermodeLegalDespitePrivilegeTag(uint32_t id) {
        return id == X86_INS_RDTSC || id == X86_INS_RDTSCP || id == X86_INS_RDPMC;
    }

    /**
     * @brief Check if the instruction touches the stack.
     * @param id The instruction ID.
     * @return True for instructions that touch the stack.
     */
    bool DisturbsIdiomWindow(uint32_t id) {
        switch (id) {
            case X86_INS_PUSH:
            case X86_INS_PUSHF:
            case X86_INS_PUSHFD:
            case X86_INS_PUSHAL:
            case X86_INS_POPF:
            case X86_INS_POPFD:
            case X86_INS_POPAL:
            case X86_INS_LEAVE:
            case X86_INS_ENTER:
            case X86_INS_CALL:
                return true;

            default:
                return false;
        }
    }
}

/**
 * @brief Walks a function's real machine code and derives its callee stack-cleanup byte count.
 * @param capstone The 32-bit Capstone engine to decode with.
 * @param request The analysis inputs (entry address, module code range, byte reader, caps).
 * @return The analysis result; resolved is false whenever the answer is not unambiguous.
 */
StackCleanupResult StackCleanupAnalyzer::Analyze(const CapstoneEngine& capstone, const StackCleanupRequest& request) {
    StackCleanupResult result;

    uint32_t instructionsWalked = 0;

    auto Fail = [&](const std::string& reason, uint64_t atAddress) -> StackCleanupResult {
        result.resolved = false;
        result.failureAddress = atAddress;
        result.failureReason = reason;
        result.instructionsWalked = instructionsWalked;
        return result;
    };

    if (!request.readCode)
        return Fail("no-reader", request.entryAddress);

    if (request.entryAddress < request.codeRangeStart || request.entryAddress >= request.codeRangeEnd)
        return Fail("entry-out-of-range", request.entryAddress);

    std::vector<uint64_t> pending = { request.entryAddress };
    std::unordered_set<uint64_t> visited;
    std::set<uint32_t> terminators;
    uint64_t terminatorAddress = 0;

    // 0x1000-page cache so a multi-thousand-instruction walk costs a handful of reads, not one per instruction
    std::map<uint64_t, std::vector<uint8_t>> pageCache;

    auto GetPage = [&](uint64_t page) -> const std::vector<uint8_t>* {
        auto it = pageCache.find(page);
        if (it != pageCache.end())
            return &it->second;

        std::vector<uint8_t> bytes;
        if (!request.readCode(page, 0x1000, bytes))
            return nullptr;

        return &pageCache.emplace(page, std::move(bytes)).first->second;
    };

    auto ReadWindow = [&](uint64_t address, std::vector<uint8_t>& out) -> bool {
        uint64_t page = address & ~static_cast<uint64_t>(0xFFF);
        const std::vector<uint8_t>* current = GetPage(page);
        if (!current)
            return false;

        uint64_t offset = address - page;
        if (offset > current->size())
            return false;
        if (offset + 16 <= current->size()) {
            out.assign(current->begin() + offset, current->begin() + offset + 16);
            return true;
        }

        const std::vector<uint8_t>* next = GetPage(page + 0x1000);
        if (!next)
            return false;

        out.assign(current->begin() + offset, current->end());
        uint64_t remaining = 16 - out.size();
        uint64_t available = static_cast<uint64_t>(next->size());
        uint64_t take = remaining < available ? remaining : available;
        out.insert(out.end(), next->begin(), next->begin() + take);
        return out.size() == 16;
    };

    while (!pending.empty()) {
        uint64_t addr = pending.back();
        pending.pop_back();

        // Per-path state for the pop-reg/add-esp,N/jmp-reg idiom - reset at every new block, since
        // it only ever applies to a tight, uninterrupted instruction window
        uint32_t popRegister = X86_REG_INVALID;
        uint32_t popDelta = 0;
        bool windowClean = true;

        while (true) {
            if (visited.count(addr))
                break; // this block is already covered by another path

            if (addr < request.codeRangeStart || addr >= request.codeRangeEnd)
                return Fail("out-of-range", addr);

            visited.insert(addr);

            if (++instructionsWalked > request.maxInstructions)
                return Fail("instruction-cap", addr);

            std::vector<uint8_t> window;
            if (!ReadWindow(addr, window))
                return Fail("unreadable", addr);

            DecodedInstruction ins;
            if (!capstone.DecodeInstruction(window, addr, ins))
                return Fail("undecodable", addr);

            if (ins.isReturn) {
                if (IsFarReturn(ins.id))
                    return Fail("far-return", addr);

                uint32_t n = ins.hasImmediate ? static_cast<uint32_t>(ins.immediate) : 0;
                terminators.insert(n);
                terminatorAddress = addr;
                break;
            }

            if (IsDeadEnd(ins))
                break; // this path contributes no terminator, but isn't a failure by itself

            if (ins.isPrivileged && !IsUsermodeLegalDespitePrivilegeTag(ins.id))
                return Fail("privileged", addr);

            if (ins.isUnconditionalBranch) {
                if (!ins.isIndirectBranch) {
                    addr = ins.branchTarget;
                    continue; // same frame, same cleanup contract - keep walking
                }

                // pop reg / add esp,N / jmp reg: the only indirect jump this analyzer accepts
                if (popRegister != X86_REG_INVALID && ins.registerOperand == popRegister && windowClean) {
                    terminators.insert(popDelta);
                    terminatorAddress = addr;
                    break;
                }

                return Fail("indirect-jmp", addr);
            }

            if (ins.isConditionalBranch) {
                if (ins.isIndirectBranch)
                    return Fail("indirect-jcc", addr);

                if (pending.size() >= request.maxPendingBlocks)
                    return Fail("block-cap", addr);

                pending.push_back(ins.branchTarget);
                addr = ins.address + ins.byteSize;
                continue; // fall-through arm, explored in this same loop
            }

            // Calls are never followed - a callee cleans its own frame, so it cannot affect this
            // function's N. A noreturn callee just leads to a dead end (int3) a few instructions later

            if (ins.id == X86_INS_POP && ins.registerOperand != X86_REG_INVALID && ins.registerOperand != X86_REG_ESP) {
                popRegister = ins.registerOperand;
                popDelta = 0;
                windowClean = true;
            }

            else if ((ins.id == X86_INS_ADD || ins.id == X86_INS_LEA) && popRegister != X86_REG_INVALID
                     && (ins.registerOperand == X86_REG_ESP || ins.memoryBaseRegister == X86_REG_ESP)) {
                popDelta += ins.hasImmediate ? static_cast<uint32_t>(ins.immediate) : static_cast<uint32_t>(ins.memoryDisplacement);
            }

            else if (DisturbsIdiomWindow(ins.id))
                windowClean = false;

            addr = ins.address + ins.byteSize;
        }
    }

    if (terminators.empty())
        return Fail("no-terminator", request.entryAddress);

    if (terminators.size() > 1)
        return Fail("disagree", terminatorAddress);

    uint32_t n = *terminators.begin();

    if (n % 4 != 0 || n > 128)
        return Fail("implausible-value", terminatorAddress);

    result.resolved = true;
    result.cleanupBytes = n;
    result.instructionsWalked = instructionsWalked;
    result.terminatorAddress = terminatorAddress;

    return result;
}
