#ifndef PEFILE_HPP
#define PEFILE_HPP

#include <torito/Core/Common.hpp>
#include <torito/Format/PEStructs.hpp>

/**
 * @class PEFileException
 * @brief Exception thrown for errors encountered during PE file parsing.
 */
class TORITO_API PEFileException : public std::runtime_error {
public:

    /**
     * @brief Constructs the PEFileException.
     * @param message A string containing the error message.
     */
	explicit PEFileException(const std::string& message) : std::runtime_error(message) {}
};

/**
 * @class PEFile
 * @brief Responsible for parsing a Windows PE binary and extracting metadata.
 */
class TORITO_API PEFile {
private:
    std::vector<uint8_t> peFile{};                      ///< Raw PE bytes
    std::vector<PESection> sections{};                  ///< PE Sections

    /**
     * @brief Validates and parses the already-populated peFile buffer into the section table.
     */
    void ParseLoadedBuffer();

public:

    /**
     * @brief Constructs the PEFile class.
     * @param filePath A string containing the PE file to load.
     */
    explicit PEFile(const std::string& filePath);

    /**
     * @brief Constructs the PEFile class directly from an in-memory image, with no filesystem access at all.
     * @param buffer The raw PE file bytes.
     */
    explicit PEFile(std::vector<uint8_t> buffer);

    /**
     * @brief Generates the file information.
     * @return The PEInfo struct containing the PE data.
     */
    [[nodiscard]] PEInfo GetPEInfo() const;

    /**
     * @brief Retrieves the raw PE file data.
     * @return A pointer to the raw PE file data.
     */
    [[nodiscard]] const uint8_t* GetRawData() const;

    /**
     * @brief Retrieves the size of the raw PE file buffer in bytes.
     * @return The raw buffer size.
     */
    [[nodiscard]] size_t GetRawSize() const;

    /**
     * @brief Checks if the file is a PE+ (64 bit PE).
     * @return true if the file is a PE+, false if PE.
     */
    [[nodiscard]] bool Is64Bit() const;

    /**
     * @brief Converts a RVA to the real file data offset.
     * @param rva The relative virtual address to convert.
     * @return The real file data offset calculated from the RVA.
     */
    [[nodiscard]] uint64_t MemRVAToFileOffset(uint32_t rva) const;
};

#endif
