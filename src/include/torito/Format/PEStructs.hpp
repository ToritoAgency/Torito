#ifndef PESTRUCTS_HPP
#define PESTRUCTS_HPP

#include <torito/Core/Common.hpp>
#include <torito/EnvironmentTypes.hpp>
#include <torito/Format/PortablePEFormat.hpp>

/**
 * @struct PERelocationBlock
 * @brief Represents a relocation block.
 */
struct PERelocationBlock {

    /**
     * @struct PERelocationEntry
     * @brief Represents a single relocation entry within a block.
     */
    struct PERelocationEntry {
        uint16_t offset{};								///< The relocation offset
        uint8_t type{};									///< The relocation type
    };

	uint32_t address{};									///< The virtual address (RVA) of the relocation block
	std::vector<PERelocationEntry> entries{};			///< The relocation entries within this block
};

/**
 * @struct PESection
 * @brief Represents a single section within the PE file.
 */
struct PESection {
	std::vector<uint8_t> data{};					    ///< Actual raw bytes stored on disk for this section
	std::string name{};							        ///< Name of the section (up to 8 characters)
	uint32_t permissions{};						        ///< PE characteristics flags (Read/Write/Execute)
	uint32_t pointerToRawData{};					    ///< File offset to the section's data
	uint32_t virtualAddress{};					        ///< The RVA of the section in memory
	uint32_t virtualSize{};						        ///< Total size of the section when loaded in RAM
};

/**
 * @struct PEExport
 * @brief Represents a single exported function from a PE.
 */
struct PEExport {
    uint64_t eatAddressRva{};				            ///< The RVA of this function's EAT slot
    std::string forwarderFunction{};				    ///< The name of the forwarder function
    std::string functionName{};					        ///< Name of the function or ordinal string
    bool isForwarder;				                    ///< Is the function a forwarder (references another function)
    uint32_t ordinal{};				                    ///< The export ordinal (AddressOfNameOrdinals[i] + the export directory's Base)
};

/**
 * @struct PEImport
 * @brief Represents a single imported function from a PE.
 */
struct PEImport {
    std::string dllName{};						        ///< Name of the source dll
	std::string functionName{};					        ///< Name of the function or ordinal string
    uint64_t iatAddress{};				                ///< The absolute virtual address of this function's IAT slot
};

/**
 * @struct PERuntimeFunction
 * @brief Represents a single runtime function entry in the PE's exception directory.
 */
struct PERuntimeFunction {
    uint32_t BeginAddress{};                            ///< The starting RVA of the function
    uint32_t EndAddress{};                              ///< The ending RVA of the function
    uint32_t UnwindInfoAddress{};                       ///< The RVA of the unwind information
};

/**
 * @struct PEInfo
 * @brief Container for all essential data extracted from the PE file for emulation.
 */
struct PEInfo {
	bool is64;				                            ///< Is the PE a 64-bit binary
	bool isDll{};                                       ///< True when the image has the DLL characteristic.
	bool isDriver{};                                    ///< True when the image uses the native subsystem.
	bool isManaged{};                                   ///< True when the image has a CLR descriptor.

    uint32_t exceptionTableRva{};                       ///< RVA of the Exception Directory
    uint32_t exceptionTableSize{};                      ///< Size of the Exception Directory
    uint32_t tlsDataRva{};                              ///< RVA of the module's TLS raw-data template (StartAddressOfRawData), 0 if no TLS directory
    uint32_t tlsDataSize{};                             ///< Size in bytes of the raw-data template (EndAddressOfRawData - StartAddressOfRawData)
    uint32_t tlsIndexRva{};                             ///< RVA of the module's `_tls_index` global (AddressOfIndex) to be patched with its assigned TLS slot
    uint32_t tlsZeroFillSize{};                         ///< Extra zero-initialized bytes appended after the raw-data template (SizeOfZeroFill)

    uint64_t addressOfEntryPoint{};	                    ///< RVA of the first instruction to execute
    uint64_t imageBase{};				                ///< Image base address in memory
    uint64_t preferredBase{};				            ///< Preferred base address in memory
    uint64_t sizeOfImage{};			                    ///< Total size of the image in memory including all headers/sections

	std::vector<PEExport> exports{};		            ///< List of the exports
	std::vector<uint8_t> header{};				        ///< The raw PE header data
	std::vector<PEImport> imports{};		            ///< List of the imports
	std::vector<PERelocationBlock> relocations{};		///< List of all the relocation blocks
	std::vector<PERuntimeFunction> runtimeFunctions{};  ///< List of the PE SEH runtime functions
	std::vector<PESection> sections{};			        ///< List of all sections found in the file
	std::vector<uint32_t> tlsCallbacks{};               ///< List of TLS callback RVAs
};

#endif
