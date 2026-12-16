#ifndef PDBTYPEPARSER_HPP
#define PDBTYPEPARSER_HPP

#include <torito/Core/Common.hpp>
#include <torito/System/Kernel/KernelStructLayout.hpp>

/**
 * @class PdbTypeParser
 * @brief Parses llvm-pdbutil type output into a kernel structure layout.
 */
class TORITO_API PdbTypeParser {
public:

    /**
     * @brief Finds structName's real (non-forward-reference) definition within dumpOutput and builds its KernelStructLayout from the matching LF_FIELDLIST's LF_MEMBER entries.
     * @param dumpOutput Raw stdout from PdbExtractor::DumpTypes.
     * @param structName The structure name as it appears in the PDB.
     * @return The parsed layout: every member's name -> byte offset, plus totalSize.
     * @throws std::runtime_error if structName has no real definition in dumpOutput, or its field list cannot be located.
     */
    static KernelStructLayout ParseStruct(const std::string& dumpOutput, const std::string& structName);
};

#endif
