#ifndef PORTABLEPEFORMAT_HPP
#define PORTABLEPEFORMAT_HPP

#include <torito/Core/Common.hpp>

#pragma pack(push, 1)

/**
 * @struct IMAGE_DOS_HEADER
 * @brief DOS executable header and PE header offset.
 */
struct IMAGE_DOS_HEADER {
    uint16_t e_magic; ///< DOS signature.
    uint16_t e_cblp; ///< Bytes on the last page.
    uint16_t e_cp; ///< Pages in the file.
    uint16_t e_crlc; ///< Relocation count.
    uint16_t e_cparhdr; ///< Header size in paragraphs.
    uint16_t e_minalloc; ///< Minimum extra paragraphs.
    uint16_t e_maxalloc; ///< Maximum extra paragraphs.
    uint16_t e_ss; ///< Initial relative stack segment.
    uint16_t e_sp; ///< Initial stack pointer.
    uint16_t e_csum; ///< Checksum.
    uint16_t e_ip; ///< Initial instruction pointer.
    uint16_t e_cs; ///< Initial relative code segment.
    uint16_t e_lfarlc; ///< File offset of relocation table.
    uint16_t e_ovno; ///< Overlay number.
    uint16_t e_res[4]; ///< Reserved words.
    uint16_t e_oemid; ///< OEM identifier.
    uint16_t e_oeminfo; ///< OEM information.
    uint16_t e_res2[10]; ///< Reserved words.
    int32_t  e_lfanew; ///< File offset of PE header.
};

/**
 * @struct IMAGE_FILE_HEADER
 * @brief COFF file header.
 */
struct IMAGE_FILE_HEADER {
    uint16_t Machine; ///< Target machine type.
    uint16_t NumberOfSections; ///< Number of sections.
    uint32_t TimeDateStamp; ///< Timestamp.
    uint32_t PointerToSymbolTable; ///< File offset of COFF symbol table.
    uint32_t NumberOfSymbols; ///< Number of COFF symbols.
    uint16_t SizeOfOptionalHeader; ///< Optional header size in bytes.
    uint16_t Characteristics; ///< Characteristics flags.
};

/**
 * @struct IMAGE_DATA_DIRECTORY
 * @brief Image data directory location and size.
 */
struct IMAGE_DATA_DIRECTORY {
    uint32_t VirtualAddress; ///< Relative virtual address.
    uint32_t Size; ///< Size in bytes.
};

#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES 16

/**
 * @struct IMAGE_OPTIONAL_HEADER32
 * @brief PE32 optional header.
 */
struct IMAGE_OPTIONAL_HEADER32 {
    uint16_t Magic; ///< Optional header format identifier.
    uint8_t MajorLinkerVersion; ///< Major linker version.
    uint8_t MinorLinkerVersion; ///< Minor linker version.
    uint32_t SizeOfCode; ///< Code size in bytes.
    uint32_t SizeOfInitializedData; ///< Initialized data size in bytes.
    uint32_t SizeOfUninitializedData; ///< Uninitialized data size in bytes.
    uint32_t AddressOfEntryPoint; ///< Entry point RVA.
    uint32_t BaseOfCode; ///< Code section RVA.
    uint32_t BaseOfData; ///< Data section RVA.
    uint32_t ImageBase; ///< Preferred image base address.
    uint32_t SectionAlignment; ///< Section alignment in memory.
    uint32_t FileAlignment; ///< Section alignment in the file.
    uint16_t MajorOperatingSystemVersion; ///< Major required operating system version.
    uint16_t MinorOperatingSystemVersion; ///< Minor required operating system version.
    uint16_t MajorImageVersion; ///< Major image version.
    uint16_t MinorImageVersion; ///< Minor image version.
    uint16_t MajorSubsystemVersion; ///< Major required subsystem version.
    uint16_t MinorSubsystemVersion; ///< Minor required subsystem version.
    uint32_t Win32VersionValue; ///< Reserved Win32 version value.
    uint32_t SizeOfImage; ///< Image size in memory.
    uint32_t SizeOfHeaders; ///< Combined header size in the file.
    uint32_t CheckSum; ///< Image checksum.
    uint16_t Subsystem; ///< Required subsystem.
    uint16_t DllCharacteristics; ///< DLL characteristics flags.
    uint32_t SizeOfStackReserve; ///< Reserved stack size.
    uint32_t SizeOfStackCommit; ///< Initially committed stack size.
    uint32_t SizeOfHeapReserve; ///< Reserved heap size.
    uint32_t SizeOfHeapCommit; ///< Initially committed heap size.
    uint32_t LoaderFlags; ///< Reserved loader flags.
    uint32_t NumberOfRvaAndSizes; ///< Number of data directory entries.
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]; ///< Image data directories.
};

/**
 * @struct IMAGE_OPTIONAL_HEADER64
 * @brief PE32+ optional header.
 */
struct IMAGE_OPTIONAL_HEADER64 {
    uint16_t Magic; ///< Optional header format identifier.
    uint8_t MajorLinkerVersion; ///< Major linker version.
    uint8_t MinorLinkerVersion; ///< Minor linker version.
    uint32_t SizeOfCode; ///< Code size in bytes.
    uint32_t SizeOfInitializedData; ///< Initialized data size in bytes.
    uint32_t SizeOfUninitializedData; ///< Uninitialized data size in bytes.
    uint32_t AddressOfEntryPoint; ///< Entry point RVA.
    uint32_t BaseOfCode; ///< Code section RVA.
    uint64_t ImageBase; ///< Preferred image base address.
    uint32_t SectionAlignment; ///< Section alignment in memory.
    uint32_t FileAlignment; ///< Section alignment in the file.
    uint16_t MajorOperatingSystemVersion; ///< Major required operating system version.
    uint16_t MinorOperatingSystemVersion; ///< Minor required operating system version.
    uint16_t MajorImageVersion; ///< Major image version.
    uint16_t MinorImageVersion; ///< Minor image version.
    uint16_t MajorSubsystemVersion; ///< Major required subsystem version.
    uint16_t MinorSubsystemVersion; ///< Minor required subsystem version.
    uint32_t Win32VersionValue; ///< Reserved Win32 version value.
    uint32_t SizeOfImage; ///< Image size in memory.
    uint32_t SizeOfHeaders; ///< Combined header size in the file.
    uint32_t CheckSum; ///< Image checksum.
    uint16_t Subsystem; ///< Required subsystem.
    uint16_t DllCharacteristics; ///< DLL characteristics flags.
    uint64_t SizeOfStackReserve; ///< Reserved stack size.
    uint64_t SizeOfStackCommit; ///< Initially committed stack size.
    uint64_t SizeOfHeapReserve; ///< Reserved heap size.
    uint64_t SizeOfHeapCommit; ///< Initially committed heap size.
    uint32_t LoaderFlags; ///< Reserved loader flags.
    uint32_t NumberOfRvaAndSizes; ///< Number of data directory entries.
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]; ///< Image data directories.
};

/**
 * @struct IMAGE_NT_HEADERS32
 * @brief PE signature and PE32 headers.
 */
struct IMAGE_NT_HEADERS32 {
    uint32_t Signature; ///< PE signature.
    IMAGE_FILE_HEADER FileHeader; ///< COFF file header.
    IMAGE_OPTIONAL_HEADER32 OptionalHeader; ///< Optional image header.
};

/**
 * @struct IMAGE_NT_HEADERS64
 * @brief PE signature and PE32+ headers.
 */
struct IMAGE_NT_HEADERS64 {
    uint32_t Signature; ///< PE signature.
    IMAGE_FILE_HEADER FileHeader; ///< COFF file header.
    IMAGE_OPTIONAL_HEADER64 OptionalHeader; ///< Optional image header.
};

/**
 * @brief NT headers selected for a 64-bit target.
 */
using IMAGE_NT_HEADERS = IMAGE_NT_HEADERS64;

/**
 * @struct IMAGE_SECTION_HEADER
 * @brief PE section header.
 */
struct IMAGE_SECTION_HEADER {
    uint8_t Name[8]; ///< Section name bytes.
    union {
        uint32_t PhysicalAddress; ///< Physical address.
        uint32_t VirtualSize; ///< Section size in memory.
    } Misc; ///< Physical address or virtual size.
    uint32_t VirtualAddress; ///< Relative virtual address.
    uint32_t SizeOfRawData; ///< Section data size in the file.
    uint32_t PointerToRawData; ///< File offset of section data.
    uint32_t PointerToRelocations; ///< File offset of relocations.
    uint32_t PointerToLinenumbers; ///< File offset of line numbers.
    uint16_t NumberOfRelocations; ///< Number of relocations.
    uint16_t NumberOfLinenumbers; ///< Number of line numbers.
    uint32_t Characteristics; ///< Characteristics flags.
};

#define IMAGE_FIRST_SECTION(ntheader) \
    reinterpret_cast<IMAGE_SECTION_HEADER*>( \
        reinterpret_cast<uint8_t*>(const_cast<std::remove_const_t<std::remove_pointer_t<decltype(ntheader)>>*>(ntheader)) + \
        offsetof(std::remove_const_t<std::remove_pointer_t<decltype(ntheader)>>, OptionalHeader) + \
        (ntheader)->FileHeader.SizeOfOptionalHeader)

/**
 * @struct IMAGE_EXPORT_DIRECTORY
 * @brief Export directory header.
 */
struct IMAGE_EXPORT_DIRECTORY {
    uint32_t Characteristics; ///< Characteristics flags.
    uint32_t TimeDateStamp; ///< Timestamp.
    uint16_t MajorVersion; ///< Major version.
    uint16_t MinorVersion; ///< Minor version.
    uint32_t Name; ///< Name or name location.
    uint32_t Base; ///< Starting export ordinal.
    uint32_t NumberOfFunctions; ///< Number of export address entries.
    uint32_t NumberOfNames; ///< Number of named exports.
    uint32_t AddressOfFunctions; ///< RVA of export address table.
    uint32_t AddressOfNames; ///< RVA of export name pointer table.
    uint32_t AddressOfNameOrdinals; ///< RVA of export ordinal table.
};

/**
 * @struct IMAGE_IMPORT_DESCRIPTOR
 * @brief Import directory entry for one DLL.
 */
struct IMAGE_IMPORT_DESCRIPTOR {
    union {
        uint32_t Characteristics; ///< Characteristics flags.
        uint32_t OriginalFirstThunk; ///< RVA of import lookup table.
    };
    uint32_t TimeDateStamp; ///< Timestamp.
    uint32_t ForwarderChain; ///< Index of first forwarder reference.
    uint32_t Name; ///< Name or name location.
    uint32_t FirstThunk; ///< RVA of import address table.
};

/**
 * @struct IMAGE_THUNK_DATA32
 * @brief 32-bit import table entry.
 */
struct IMAGE_THUNK_DATA32 {
    union {
        uint32_t ForwarderString; ///< Forwarder string address.
        uint32_t Function; ///< Imported function address.
        uint32_t Ordinal; ///< Import ordinal and flag.
        uint32_t AddressOfData; ///< Address of import-by-name entry.
    } u1; ///< Alternative thunk representations.
};

/**
 * @struct IMAGE_THUNK_DATA64
 * @brief 64-bit import table entry.
 */
struct IMAGE_THUNK_DATA64 {
    union {
        uint64_t ForwarderString; ///< Forwarder string address.
        uint64_t Function; ///< Imported function address.
        uint64_t Ordinal; ///< Import ordinal and flag.
        uint64_t AddressOfData; ///< Address of import-by-name entry.
    } u1; ///< Alternative thunk representations.
};

/**
 * @struct IMAGE_IMPORT_BY_NAME
 * @brief Import name and lookup hint.
 */
struct IMAGE_IMPORT_BY_NAME {
    uint16_t Hint; ///< Index hint into the export name table.
    char Name[1]; ///< First byte of the null-terminated import name.
};

/**
 * @struct IMAGE_RESOURCE_DIRECTORY
 * @brief Resource directory header.
 */
struct IMAGE_RESOURCE_DIRECTORY {
    uint32_t Characteristics; ///< Characteristics flags.
    uint32_t TimeDateStamp; ///< Timestamp.
    uint16_t MajorVersion; ///< Major version.
    uint16_t MinorVersion; ///< Minor version.
    uint16_t NumberOfNamedEntries; ///< Number of named entries.
    uint16_t NumberOfIdEntries; ///< Number of integer ID entries.
};

/**
 * @struct IMAGE_RESOURCE_DIRECTORY_ENTRY
 * @brief Resource directory entry.
 */
struct IMAGE_RESOURCE_DIRECTORY_ENTRY {
    uint32_t Name; ///< Name or name location.
    uint32_t OffsetToData; ///< Resource data offset or directory flag and offset.
};

/**
 * @struct IMAGE_RESOURCE_DIR_STRING_U
 * @brief Length-prefixed Unicode resource name.
 */
struct IMAGE_RESOURCE_DIR_STRING_U {
    uint16_t Length; ///< Number of UTF-16 code units.
    uint16_t NameString[1]; ///< First UTF-16 code unit of the name.
};

/**
 * @struct IMAGE_RESOURCE_DATA_ENTRY
 * @brief Resource data location and attributes.
 */
struct IMAGE_RESOURCE_DATA_ENTRY {
    uint32_t OffsetToData; ///< RVA of the resource data.
    uint32_t Size; ///< Size in bytes.
    uint32_t CodePage; ///< Resource data code page.
    uint32_t Reserved; ///< Reserved value.
};

/**
 * @struct IMAGE_BASE_RELOCATION
 * @brief Base relocation block header.
 */
struct IMAGE_BASE_RELOCATION {
    uint32_t VirtualAddress; ///< Relative virtual address.
    uint32_t SizeOfBlock; ///< Relocation block size in bytes.
};

/**
 * @struct IMAGE_TLS_DIRECTORY32
 * @brief 32-bit thread-local storage directory.
 */
struct IMAGE_TLS_DIRECTORY32 {
    uint32_t StartAddressOfRawData; ///< Virtual address of TLS template start.
    uint32_t EndAddressOfRawData; ///< Virtual address of TLS template end.
    uint32_t AddressOfIndex; ///< Virtual address of TLS index storage.
    uint32_t AddressOfCallBacks; ///< Virtual address of TLS callback array.
    uint32_t SizeOfZeroFill; ///< Extra zero-filled TLS bytes.
    uint32_t Characteristics; ///< Characteristics flags.
};

/**
 * @struct IMAGE_TLS_DIRECTORY64
 * @brief 64-bit thread-local storage directory.
 */
struct IMAGE_TLS_DIRECTORY64 {
    uint64_t StartAddressOfRawData; ///< Virtual address of TLS template start.
    uint64_t EndAddressOfRawData; ///< Virtual address of TLS template end.
    uint64_t AddressOfIndex; ///< Virtual address of TLS index storage.
    uint64_t AddressOfCallBacks; ///< Virtual address of TLS callback array.
    uint32_t SizeOfZeroFill; ///< Extra zero-filled TLS bytes.
    uint32_t Characteristics; ///< Characteristics flags.
};

#pragma pack(pop)

#define IMAGE_DOS_SIGNATURE 0x5A4D
#define IMAGE_NT_SIGNATURE  0x00004550

#define IMAGE_NT_OPTIONAL_HDR32_MAGIC 0x10b
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x20b

#define IMAGE_FILE_MACHINE_I386  0x014c
#define IMAGE_FILE_MACHINE_AMD64 0x8664

// IMAGE_FILE_HEADER::Characteristics bit distinguishing a DLL from an EXE - its real entry point
// is a DllMain(hinstDLL, fdwReason, lpvReserved), not a plain main()/WinMainCRTStartup
#define IMAGE_FILE_DLL 0x2000

// IMAGE_OPTIONAL_HEADER::Subsystem value distinguishing a kernel-mode driver (.sys) from an
// ordinary user-mode EXE/DLL - drivers use this, ordinary EXEs/DLLs never do
#define IMAGE_SUBSYSTEM_NATIVE 1

#define IMAGE_DIRECTORY_ENTRY_EXPORT        0
#define IMAGE_DIRECTORY_ENTRY_IMPORT        1
#define IMAGE_DIRECTORY_ENTRY_RESOURCE      2
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION     3
#define IMAGE_DIRECTORY_ENTRY_SECURITY      4
#define IMAGE_DIRECTORY_ENTRY_BASERELOC     5
#define IMAGE_DIRECTORY_ENTRY_DEBUG         6
#define IMAGE_DIRECTORY_ENTRY_ARCHITECTURE  7
#define IMAGE_DIRECTORY_ENTRY_GLOBALPTR     8
#define IMAGE_DIRECTORY_ENTRY_TLS           9
#define IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG   10
#define IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT  11
#define IMAGE_DIRECTORY_ENTRY_IAT           12
#define IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT  13
#define IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR 14

#define IMAGE_RESOURCE_NAME_IS_STRING       0x80000000
#define IMAGE_RESOURCE_DATA_IS_DIRECTORY    0x80000000

#define IMAGE_ORDINAL_FLAG64 0x8000000000000000ULL
#define IMAGE_ORDINAL_FLAG32 0x80000000UL
#define IMAGE_SNAP_BY_ORDINAL64(Ordinal) (((Ordinal) & IMAGE_ORDINAL_FLAG64) != 0)
#define IMAGE_SNAP_BY_ORDINAL32(Ordinal) (((Ordinal) & IMAGE_ORDINAL_FLAG32) != 0)
#define IMAGE_ORDINAL64(Ordinal) ((Ordinal) & 0xffff)
#define IMAGE_ORDINAL32(Ordinal) ((Ordinal) & 0xffff)

#define IMAGE_REL_BASED_ABSOLUTE 0
#define IMAGE_REL_BASED_HIGHLOW  3
#define IMAGE_REL_BASED_DIR64    10

#define IMAGE_SCN_CNT_INITIALIZED_DATA 0x00000040
#define IMAGE_SCN_MEM_EXECUTE 0x20000000
#define IMAGE_SCN_MEM_READ    0x40000000
#define IMAGE_SCN_MEM_WRITE   0x80000000

#endif
