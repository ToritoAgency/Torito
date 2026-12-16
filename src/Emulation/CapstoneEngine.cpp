#include <torito/Emulation/CapstoneEngine.hpp>

/**
 * @brief Constructs the Capstone engine.
 * @param mode The current mode for the Capstone engine.
 */
CapstoneEngine::CapstoneEngine(cs_mode mode) {
    // Load capstone
    err = cs_open(CS_ARCH_X86, mode, &cs);

    if (err == CS_ERR_OK) {
        cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    } else if (!cs_support(CS_ARCH_X86)) {
        throw CapstoneEngineException("Failed to load Capstone: library was built without X86 support");
    } else {
        throw CapstoneEngineException("Failed to load Capstone: " + std::string(cs_strerror(err)));
    }
}

/**
 * @brief Destroys the Capstone engine.
 */
CapstoneEngine::~CapstoneEngine() {
    cs_close(&cs);
}

/**
 * @brief Decodes a single machine code instruction into a structured form with operand detail.
 * @param code A vector containing the bytes to decode.
 * @param address The virtual address the first byte lives at.
 * @param instruction Receives the decoded instruction on success.
 * @return True if decoding succeeded, false if the bytes are not a valid instruction.
 */
bool CapstoneEngine::DecodeInstruction(const std::vector<uint8_t>& code, uint64_t address, DecodedInstruction& instruction) const {
    cs_insn* insn;

    size_t count = cs_disasm(cs, code.data(), code.size(), address, 1, &insn);

    if (count == 0)
        return false;

    const cs_insn& raw = insn[0];
    if (!raw.detail) {
        cs_free(insn, count);
        return false;
    }
    const cs_x86& detail = raw.detail->x86;

    instruction = DecodedInstruction{};
    instruction.address = raw.address;
    instruction.byteSize = raw.size;
    instruction.id = raw.id;
    instruction.mnemonic = raw.mnemonic;
    instruction.operands = raw.op_str;
    instruction.operandCount = detail.op_count;

    instruction.isCall = cs_insn_group(cs, &raw, X86_GRP_CALL);
    instruction.isReturn = cs_insn_group(cs, &raw, X86_GRP_RET) || cs_insn_group(cs, &raw, X86_GRP_IRET);
    instruction.isPrivileged = cs_insn_group(cs, &raw, X86_GRP_PRIVILEGE);

    bool isJumpGroup = cs_insn_group(cs, &raw, X86_GRP_JUMP);
    bool isPlainJmp = raw.id == X86_INS_JMP || raw.id == X86_INS_LJMP;

    bool isLoopFamily = raw.id == X86_INS_LOOP || raw.id == X86_INS_LOOPE || raw.id == X86_INS_LOOPNE
        || raw.id == X86_INS_JECXZ || raw.id == X86_INS_JCXZ;

    instruction.isUnconditionalBranch = isPlainJmp;
    instruction.isConditionalBranch = (isJumpGroup && !isPlainJmp) || isLoopFamily;

    bool isBranchLike = instruction.isCall || instruction.isUnconditionalBranch || instruction.isConditionalBranch;
    instruction.registerOperand = X86_REG_INVALID;
    instruction.secondRegisterOperand = X86_REG_INVALID;

    for (uint8_t i = 0; i < detail.op_count; ++i) {
        const cs_x86_op& op = detail.operands[i];

        if (op.type == X86_OP_IMM) {
            if (!instruction.hasImmediate) {
                instruction.hasImmediate = true;
                instruction.immediate = op.imm;
            }

            if (isBranchLike && instruction.branchTarget == 0)
                instruction.branchTarget = static_cast<uint64_t>(op.imm);
        }

        else if (op.type == X86_OP_REG) {
            if (instruction.registerOperand == X86_REG_INVALID)
                instruction.registerOperand = op.reg;
            else if (instruction.secondRegisterOperand == X86_REG_INVALID)
                instruction.secondRegisterOperand = op.reg;
        }

        else if (op.type == X86_OP_MEM) {
            instruction.hasMemoryOperand = true;
            instruction.memoryBaseRegister = op.mem.base;
            instruction.memoryIndexRegister = op.mem.index;
            instruction.memoryScale = op.mem.index != X86_REG_INVALID ? static_cast<uint32_t>(op.mem.scale) : 1;
            instruction.memoryDisplacement = static_cast<uint64_t>(op.mem.disp);
        }
    }

    // A jump/call is indirect when it has no immediate target - the operand is a register or a
    // memory location instead (jmp eax, jmp dword ptr [addr], call dword ptr [__imp_X], ...)
    instruction.isIndirectBranch = isBranchLike && !instruction.hasImmediate;

    cs_free(insn, count);
    return true;
}

/**
 * @brief Disassemble a machine code instruction.
 * @param code A vector containing the bytes to disassemble.
 * @param address The current instruction address.
 * @return A string containing the disassembled machine code instruction.
 */
std::string CapstoneEngine::Disassemble(const std::vector<uint8_t>& code, uint64_t address) const {
    cs_insn* insn;

    // Disassemble the machine code instruction
    size_t count = cs_disasm(cs, code.data(), code.size(), address, 1, &insn);

    if (count > 0) {
        std::string result = std::format("{:<8} {}", insn[0].mnemonic, insn[0].op_str);
        cs_free(insn, count);
        return result;
    }

    // If the instruction is unknown
    return "???";
}

/**
 * @brief Disassemble a machine code instruction into raw strings.
 * @param code A vector containing the bytes to disassemble.
 * @param address The current instruction address.
 * @param p_mnemonic Buffer to store the mnemonic.
 * @param maxMnemonic Maximum size of the mnemonic buffer.
 * @param p_operands Buffer to store the operands.
 * @param maxOperands Maximum size of the operands buffer.
 * @return True if disassembly was successful, false otherwise.
 */
bool CapstoneEngine::DisassembleRaw(const std::vector<uint8_t>& code, uint64_t address, char* p_mnemonic, size_t maxMnemonic, char* p_operands, size_t maxOperands) const {
    cs_insn* insn;

    // Disassemble the machine code instruction
    size_t count = cs_disasm(cs, code.data(), code.size(), address, 1, &insn);

    // Copy the mnemonic and operands truncating if needed
    if (count > 0) {
        if (p_mnemonic && maxMnemonic > 0)
            strncpy_s(p_mnemonic, maxMnemonic, insn[0].mnemonic, _TRUNCATE);

        if (p_operands && maxOperands > 0)
            strncpy_s(p_operands, maxOperands, insn[0].op_str, _TRUNCATE);
        
        cs_free(insn, count);
        return true;
    }

    // Invalid instruction
    if (p_mnemonic && maxMnemonic > 0)
        strncpy_s(p_mnemonic, maxMnemonic, "???", _TRUNCATE);
    
    if (p_operands && maxOperands > 0)
        p_operands[0] = '\0';
        
    return false;
}
