#include <torito/System/Pdb/PdbTypeParser.hpp>

#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>

/**
 * @namespace
 * @brief Holds PDB parsing limits and helpers.
 */
namespace {
    constexpr size_t kMaxPdbDumpParseBytes = 64ULL * 1024 * 1024; ///< 64 MiB upper bound on dump text parsed
    constexpr size_t kMaxStructNameChars   = 256;                 ///< Maximum accepted PDB struct identifier length
    constexpr size_t kMaxPdbLineChars      = 64 * 1024;           ///< Skip/reject pathological lines before std::regex
    constexpr size_t kMaxRecordBodyLines   = 512;                 ///< Maximum lines accumulated for a single LF_STRUCTURE header

    /**
     * @brief Escapes regular expression metacharacters in a literal string.
     * @param input Literal string to escape.
     * @return The escaped string.
     */
    std::string EscapeRegexLiteral(const std::string& input) {
        std::string out;
        out.reserve(input.size() * 2);
        for (char c : input) {
            switch (c) {
                case '\\': case '^': case '$': case '.': case '|':
                case '?':  case '*': case '+': case '(': case ')':
                case '[':  case ']': case '{': case '}':
                    out.push_back('\\');
                    break;
                default:
                    break;
            }
            out.push_back(c);
        }
        return out;
    }
}

/**
 * @brief Finds structName's real (non-forward-reference) definition within dumpOutput and builds its KernelStructLayout from the matching LF_FIELDLIST's LF_MEMBER entries.
 * @param dumpOutput Raw stdout from PdbExtractor::DumpTypes.
 * @param structName The struct's name as it appears in the PDB, e.g. "_EPROCESS".
 * @return The parsed layout: every member's name -> byte offset, plus totalSize.
 * @throws std::runtime_error if inputs exceed bounds, structName has no real definition in dumpOutput, or its field list cannot be located.
 */
KernelStructLayout PdbTypeParser::ParseStruct(const std::string& dumpOutput, const std::string& structName) {
    if (structName.empty() || structName.size() > kMaxStructNameChars)
        throw std::invalid_argument("PdbTypeParser::ParseStruct: invalid structName length.");
    if (dumpOutput.size() > kMaxPdbDumpParseBytes)
        throw std::runtime_error("PdbTypeParser::ParseStruct: dumpOutput exceeds 64 MiB parse cap.");

    const std::string escapedName = EscapeRegexLiteral(structName);
    const std::regex recordHeader("0x([0-9A-Fa-f]+) \\| LF_(?:STRUCTURE|CLASS) \\[size = \\d+\\] `" + escapedName + "`");
    const std::regex topLevelRecord("^\\s*0x[0-9A-Fa-f]+ \\|");
    const std::regex fieldListRef("field list: 0x([0-9A-Fa-f]+)");
    const std::regex sizeofRef("sizeof (\\d+)");
    const std::regex fieldListHeader("0x([0-9A-Fa-f]+) \\| LF_FIELDLIST");
    const std::regex memberLine("- LF_MEMBER \\[name = `([^`]+)`, Type = 0x[0-9A-Fa-f]+[^,]*, offset = (\\d+),");

    std::istringstream lines(dumpOutput);
    std::string line;
    std::string fieldListId;
    uint64_t totalSize = 0;
    bool found = false;

    while (std::getline(lines, line)) {
        if (line.size() > kMaxPdbLineChars)
            continue;

        std::smatch headerMatch;
        if (!std::regex_search(line, headerMatch, recordHeader))
            continue;

        std::string body = line;
        std::streampos afterHeader = lines.tellg();
        std::string bodyLine;
        size_t bodyLineCount = 0;
        while (bodyLineCount < kMaxRecordBodyLines && std::getline(lines, bodyLine)) {
            if (bodyLine.size() > kMaxPdbLineChars)
                break;
            if (std::regex_search(bodyLine, topLevelRecord))
                break;
            body += "\n" + bodyLine;
            ++bodyLineCount;
        }
        if (afterHeader != std::streampos(-1)) {
            lines.clear();
            lines.seekg(afterHeader);
        }

        std::smatch fieldListMatch;
        std::smatch sizeofMatch;
        bool hasFieldList = std::regex_search(body, fieldListMatch, fieldListRef);
        bool hasSizeof = std::regex_search(body, sizeofMatch, sizeofRef);

        if (!hasFieldList || !hasSizeof)
            continue; // forward reference - keep looking for the real definition

        uint64_t candidateSize = std::stoull(sizeofMatch[1].str());
        if (candidateSize == 0)
            continue; // forward reference

        fieldListId = fieldListMatch[1].str();
        totalSize = candidateSize;
        found = true;
        break;
    }

    if (!found)
        throw std::runtime_error("PdbTypeParser::ParseStruct: no real (non-forward-reference) definition of \"" + structName + "\" found.");

    // Re-scan from the top for the LF_FIELDLIST record matching fieldListId, then collect every
    // LF_MEMBER line that follows it up to the next top-level record
    std::istringstream lines2(dumpOutput);
    bool inFieldList = false;
    KernelStructLayout layout;
    layout.totalSize = totalSize;

    while (std::getline(lines2, line)) {
        if (line.size() > kMaxPdbLineChars)
            continue;

        if (!inFieldList) {
            std::smatch flHeaderMatch;
            if (std::regex_search(line, flHeaderMatch, fieldListHeader) && flHeaderMatch[1].str() == fieldListId)
                inFieldList = true;
            continue;
        }

        if (std::regex_search(line, topLevelRecord))
            break; // next top-level record - field list block is over

        std::smatch memberMatch;
        if (std::regex_search(line, memberMatch, memberLine))
            layout.fieldOffsets[memberMatch[1].str()] = std::stoull(memberMatch[2].str());
    }

    if (layout.fieldOffsets.empty())
        throw std::runtime_error("PdbTypeParser::ParseStruct: could not locate field list 0x" + fieldListId + " for \"" + structName + "\".");

    return layout;
}
