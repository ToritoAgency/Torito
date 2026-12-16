#ifndef CAPSTONEENGINE_HPP
#define CAPSTONEENGINE_HPP

#include <torito/Core/Common.hpp>

/**
 * @class CapstoneEngineException
 * @brief Exception thrown for errors encountered during Capstone disasm.
 */
class TORITO_API CapstoneEngineException : public std::runtime_error {
public:

    /**
     * @brief Constructs a new CapstoneEngineException object.
     * @param message The error message.
     */
    CapstoneEngineException(const std::string& message) : std::runtime_error(message) {}
};

/**
 * @struct DecodedInstruction
 * @brief One decoded instruction with structured operand access, for static code analysis.
 */
struct DecodedInstruction {
    bool hasImmediate = false;              ///< True if the instruction has at least one immediate operand
    bool hasMemoryOperand = false;          ///< True if the instruction has a memory operand (base/index/disp fields below are meaningful)
    bool isCall = false;                    ///< True if the instruction belongs to Capstone's CALL group
    bool isConditionalBranch = false;       ///< True for Jcc/LOOP/JECXZ (branch group, but not JMP)
    bool isIndirectBranch = false;          ///< True if the branch target is a register or memory operand
    bool isPrivileged = false;              ///< True for HLT/IN/OUT/IRET/SYSENTER/SYSEXIT and other non-user-mode-linear-flow instructions
    bool isReturn = false;                  ///< True if the instruction belongs to Capstone's RET group (RET/RETF/IRET)
    bool isUnconditionalBranch = false;     ///< True for JMP (near or far), direct or indirect

    uint32_t byteSize = 0;                  ///< Encoded length in bytes
    uint32_t id = 0;                        ///< Capstone x86_insn id (X86_INS_RET, X86_INS_JMP, ...)
    uint32_t memoryBaseRegister = 0;        ///< x86_reg of a memory operand's base register, X86_REG_INVALID if none
    uint32_t memoryIndexRegister = 0;       ///< x86_reg of a memory operand's index register, X86_REG_INVALID if none
    uint32_t memoryScale = 1;               ///< Scale factor applied to memoryIndexRegister (1, 2, 4, or 8), meaningless if memoryIndexRegister is X86_REG_INVALID
    uint32_t operandCount = 0;              ///< Number of explicit operands
    uint32_t registerOperand = 0;           ///< x86_reg of the first register operand, X86_REG_INVALID if none
    uint32_t secondRegisterOperand = 0;     ///< x86_reg of the second register operand, X86_REG_INVALID if none

    uint64_t address = 0;                   ///< Virtual address the instruction was decoded at
    uint64_t branchTarget = 0;              ///< Absolute target of a relative branch, 0 if not a relative branch
    uint64_t memoryDisplacement = 0;        ///< Absolute displacement of a [disp32] memory operand, 0 otherwise

    int64_t immediate = 0;                  ///< First immediate operand's value, 0 if the instruction has none

    std::string mnemonic;                   ///< Textual mnemonic, for diagnostics only
    std::string operands;                   ///< Textual operand string, for diagnostics only
};

/**
 * @class CapstoneEngine
 * @brief Wraps the Capstone C library.
 */
class TORITO_API CapstoneEngine {
private:
    csh cs;             ///< Capstone
    cs_err err;         ///< Capstone errors

public:

    /**
     * @brief Constructs the Capstone engine.
     * @param mode The current mode for the Capstone engine.
     */
    CapstoneEngine(cs_mode mode);

    /**
     * @brief Destroys the Capstone engine.
     */
    ~CapstoneEngine();

    /**
     * @brief Decodes a single machine code instruction into a structured form with operand detail.
     * @param code A vector containing the bytes to decode.
     * @param address The virtual address the first byte lives at.
     * @param instruction Receives the decoded instruction on success.
     * @return True if decoding succeeded, false if the bytes are not a valid instruction.
     */
    [[nodiscard]] bool DecodeInstruction(const std::vector<uint8_t>& code, uint64_t address, DecodedInstruction& instruction) const;

    /**
     * @brief Disassemble a machine code instruction.
     * @param code A vector containing the bytes to disassemble.
     * @param address The current instruction address.
     * @return A string containing the disassembled machine code instruction.
     */
    [[nodiscard]] std::string Disassemble(const std::vector<uint8_t>& code, uint64_t address) const;

    /**
     * @brief Disassemble a machine code instruction into raw strings.
     * @param code A vector containing the bytes to disassemble.
     * @param address The current instruction address.
     * @param mnemonic Buffer to store the mnemonic.
     * @param maxMnemonic Maximum size of the mnemonic buffer.
     * @param operands Buffer to store the operands.
     * @param maxOperands Maximum size of the operands buffer.
     * @return True if disassembly was successful, false otherwise.
     */
    [[nodiscard]] bool DisassembleRaw(const std::vector<uint8_t>& code, uint64_t address, char* mnemonic, size_t maxMnemonic, char* operands, size_t maxOperands) const;
};

#endif
