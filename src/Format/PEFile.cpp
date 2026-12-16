#include <torito/Format/PEFile.hpp>

#include <limits>

/**
 * @namespace
 * @brief Holds PE parser limits.
 */
namespace {
    constexpr size_t kMaxPeFileBytes = 512ULL * 1024 * 1024;    ///< Maximum raw PE file size accepted by parser (512 MiB)
    constexpr size_t kMaxImportEntries = 50000;                 ///< Maximum number of imports parsed from one PE file
    constexpr size_t kMaxExportEntries = 50000;                 ///< Maximum number of exports parsed from one PE file
    constexpr size_t kMaxTlsCallbacks = 4096;                   ///< Maximum number of TLS callbacks parsed from one PE file
    constexpr size_t kMaxRelocationEntries = 500000;            ///< Maximum total base-relocation entries parsed from one PE file
    constexpr size_t kMaxRuntimeFunctions = 250000;             ///< Maximum x64 RUNTIME_FUNCTION unwind entries parsed from one PE file
    constexpr uint64_t kSectionDataBudgetMultiplier = 2;        ///< Multiple of the file size allowed as total section raw data
    constexpr size_t kMaxCStringChars = 2 * 1024;               ///< Maximum length of one null-terminated string read from the file
}

/**
 * @brief Constructs the PEFile class.
 * @param filePath A string containing the PE file to load.
 */
PEFile::PEFile(const std::string& filePath) {
    // Load the file bytes
    std::ifstream file(filePath, std::ios::binary | std::ios::ate);

    if (!file.is_open())
        throw PEFileException("Could not open file: " + filePath);

    std::streamsize size = file.tellg();
    if (size < 0)
        throw PEFileException("Could not determine file size: " + filePath);
    if (static_cast<uint64_t>(size) > kMaxPeFileBytes)
        throw PEFileException("PE file exceeds 512 MiB size limit: " + filePath);

    file.seekg(0, std::ios::beg);
    peFile.resize(static_cast<size_t>(size));

    if (size > 0 && !file.read(reinterpret_cast<char*>(peFile.data()), size))
        throw PEFileException("Failed to read file: " + filePath);

    file.close();

    ParseLoadedBuffer();
}

/**
 * @brief Constructs the PEFile class directly from an in-memory image.
 * @param buffer The raw PE file bytes.
 */
PEFile::PEFile(std::vector<uint8_t> buffer) {
    peFile = std::move(buffer);

    ParseLoadedBuffer();
}

/**
 * @brief Validates and parses the already-populated peFile buffer into the section table.
 */
void PEFile::ParseLoadedBuffer() {
    if (peFile.size() > kMaxPeFileBytes)
        throw PEFileException("PE buffer exceeds 512 MiB size limit");
    if (peFile.size() < sizeof(IMAGE_DOS_HEADER))
        throw PEFileException("File too small for a DOS header");

    // Checks if the file is a valid PE
    auto* dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(peFile.data());

    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        throw PEFileException("Invalid DOS Header");

    // e_lfanew is a signed LONG read from the file; reject negative values and anything
    // that would put the 32-bit NT header past the end of the buffer
    if (dosHeader->e_lfanew < 0 ||
        static_cast<uint64_t>(dosHeader->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > peFile.size())
        throw PEFileException("e_lfanew out of bounds");

    auto* ntHeader32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(peFile.data() + dosHeader->e_lfanew);

    if (ntHeader32->Signature != IMAGE_NT_SIGNATURE)
        throw PEFileException("Invalid NT Signature");

    const uint16_t magic = ntHeader32->OptionalHeader.Magic;
    if (magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC && magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        throw PEFileException("Unsupported OptionalHeader Magic");

    const bool is64 = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    const size_t requiredNtSize = is64 ? sizeof(IMAGE_NT_HEADERS64) : sizeof(IMAGE_NT_HEADERS32);
    if (static_cast<uint64_t>(dosHeader->e_lfanew) + requiredNtSize > peFile.size())
        throw PEFileException("NT headers extend past end of file");

    // Compute section table bounds with integer arithmetic before forming sectionPtr
    // so a malformed SizeOfOptionalHeader cannot produce an out-of-bounds pointer
    const uint64_t sectionTableOffset =
        static_cast<uint64_t>(dosHeader->e_lfanew) +
        offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
        static_cast<uint64_t>(ntHeader32->FileHeader.SizeOfOptionalHeader);
    const uint64_t sectionTableBytes =
        static_cast<uint64_t>(ntHeader32->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    if (sectionTableOffset > peFile.size() || sectionTableBytes > peFile.size() - sectionTableOffset)
        throw PEFileException("Section header table out of bounds");

    IMAGE_SECTION_HEADER* sectionPtr = reinterpret_cast<IMAGE_SECTION_HEADER*>(peFile.data() + sectionTableOffset);

    // Aggregate budget for section raw data. Each individual copy is already bounds-checked against
    // the file, but nothing bounds their sum, so this caps the total the parser will ever hold
    uint64_t sectionDataBudget = static_cast<uint64_t>(peFile.size()) * kSectionDataBudgetMultiplier;
    uint64_t sectionDataUsed = 0;

    for (uint16_t i = 0; i < ntHeader32->FileHeader.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER& section = sectionPtr[i];
        PESection peSection;

        // Load the section name
        char name[9] = { 0 };
        std::memcpy(name, section.Name, 8);
        peSection.name = std::string(name);

        // Load the section miscs
        peSection.virtualAddress = section.VirtualAddress;
        peSection.virtualSize = section.Misc.VirtualSize;
        peSection.pointerToRawData = section.PointerToRawData;
        peSection.permissions = section.Characteristics;

        // Save the section raw bytes into the vector
        uint64_t rawEnd = static_cast<uint64_t>(section.PointerToRawData) + static_cast<uint64_t>(section.SizeOfRawData);

        // Over-budget sections keep their header metadata but carry no bytes, matching how an
        // out-of-bounds rawEnd is already handled — the parse stays useful instead of being lost
        if (rawEnd <= peFile.size() && static_cast<uint64_t>(section.SizeOfRawData) <= sectionDataBudget - sectionDataUsed) {
            peSection.data.assign(peFile.begin() + section.PointerToRawData, peFile.begin() + section.PointerToRawData + section.SizeOfRawData);
            sectionDataUsed += section.SizeOfRawData;
        }

        // Save the section
        sections.push_back(peSection);
    }
}

/**
 * @brief Generates the file information.
 * @return The PEInfo struct containing the PE data.
 */
PEInfo PEFile::GetPEInfo() const {
    PEInfo info;

    // Populate the PE sections
    info.sections = this->sections;

    const IMAGE_DOS_HEADER* dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(peFile.data());
    const uint8_t* ntHeaderBase = (peFile.data() + dosHeader->e_lfanew);

    info.is64 = Is64Bit();

    // FileHeader sits at the same offset regardless of which optional-header variant follows it,
    // so this doesn't need the is64 branch below
    const auto* ntHeaderCommon = reinterpret_cast<const IMAGE_NT_HEADERS32*>(ntHeaderBase);
    info.isDll = (ntHeaderCommon->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;

    /**
     * @brief Reads a data directory when it fits in the optional header.
     * @param index The directory index.
     * @return The directory, or an empty entry if unavailable.
     */
    auto GetDataDirectory = [&](uint32_t index) -> IMAGE_DATA_DIRECTORY {
        if (index >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
            return {};

        const uint32_t numDirs = info.is64
            ? reinterpret_cast<const IMAGE_NT_HEADERS64*>(ntHeaderBase)->OptionalHeader.NumberOfRvaAndSizes
            : reinterpret_cast<const IMAGE_NT_HEADERS32*>(ntHeaderBase)->OptionalHeader.NumberOfRvaAndSizes;
        if (index >= numDirs)
            return {};

        const size_t dataDirOffset = info.is64
            ? offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)
            : offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);
        if (ntHeaderCommon->FileHeader.SizeOfOptionalHeader < dataDirOffset + (index + 1) * sizeof(IMAGE_DATA_DIRECTORY))
            return {};

        return info.is64
            ? reinterpret_cast<const IMAGE_NT_HEADERS64*>(ntHeaderBase)->OptionalHeader.DataDirectory[index]
            : reinterpret_cast<const IMAGE_NT_HEADERS32*>(ntHeaderBase)->OptionalHeader.DataDirectory[index];
    };

    // CLI header presence is checked per optional-header variant since DataDirectory sits
    // at a different offset in IMAGE_NT_HEADERS32 vs IMAGE_NT_HEADERS64
    {
        IMAGE_DATA_DIRECTORY comDescriptor = GetDataDirectory(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR);
        info.isManaged = (comDescriptor.VirtualAddress != 0 && comDescriptor.Size != 0);
    }

    uint32_t exportRva, exportRvaSize, importRva;
    uint64_t imageBaseAddr = 0;

    if (info.is64) {
        auto* nt = (IMAGE_NT_HEADERS64*)ntHeaderBase;

        info.addressOfEntryPoint = nt->OptionalHeader.AddressOfEntryPoint;
        info.imageBase = nt->OptionalHeader.ImageBase;
        info.sizeOfImage = nt->OptionalHeader.SizeOfImage;
        info.isDriver = nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE;

        // Header Copy
        uint32_t headerSize = nt->OptionalHeader.SizeOfHeaders;

        if (headerSize <= peFile.size())
            info.header.assign(peFile.begin(), peFile.begin() + headerSize);

        const auto exportDir = GetDataDirectory(IMAGE_DIRECTORY_ENTRY_EXPORT);
        exportRva = exportDir.VirtualAddress;
        exportRvaSize = exportDir.Size;

        importRva = GetDataDirectory(IMAGE_DIRECTORY_ENTRY_IMPORT).VirtualAddress;
        imageBaseAddr = nt->OptionalHeader.ImageBase;

        const auto exceptionDir = GetDataDirectory(IMAGE_DIRECTORY_ENTRY_EXCEPTION);
        info.exceptionTableRva = exceptionDir.VirtualAddress;
        info.exceptionTableSize = exceptionDir.Size;
    }

    else {
        auto* nt = (IMAGE_NT_HEADERS32*)ntHeaderBase;

        info.addressOfEntryPoint = nt->OptionalHeader.AddressOfEntryPoint;
        info.imageBase = nt->OptionalHeader.ImageBase;
        info.sizeOfImage = nt->OptionalHeader.SizeOfImage;
        info.isDriver = nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE;

        // Header Copy
        uint32_t headerSize = nt->OptionalHeader.SizeOfHeaders;

        if (headerSize <= peFile.size())
            info.header.assign(peFile.begin(), peFile.begin() + headerSize);

        const auto exportDir = GetDataDirectory(IMAGE_DIRECTORY_ENTRY_EXPORT);
        exportRva = exportDir.VirtualAddress;
        exportRvaSize = exportDir.Size;

        importRva = GetDataDirectory(IMAGE_DIRECTORY_ENTRY_IMPORT).VirtualAddress;
        imageBaseAddr = nt->OptionalHeader.ImageBase;

        info.exceptionTableRva = 0;
        info.exceptionTableSize = 0;
    }

    info.preferredBase = info.imageBase;

    /**
     * @brief Checks whether a file range lies within the loaded buffer.
     * @param offset The file offset to check.
     * @param size The range size in bytes.
     * @return Whether the range lies within the buffer.
     */
    auto InBounds = [this](uint64_t offset, uint64_t size) -> bool {
        return offset <= peFile.size() && size <= peFile.size() - offset;
    };

    /**
     * @brief Reads a bounded string from a file offset.
     * @param offset The file offset of the string.
     * @return The string up to its terminator or the length limit.
     */
    auto SafeCString = [this](uint64_t offset) -> std::string {
        if (offset >= peFile.size()) return "";

        const char* start = reinterpret_cast<const char*>(peFile.data() + offset);

        // Stop at kMaxCStringChars even when no terminator is found, so one unterminated string
        // cannot be as long as the whole file (and so N strings cannot be O(N^2) in total)
        uint64_t available = std::min<uint64_t>(peFile.size() - offset, kMaxCStringChars);
        const char* end = start + available;
        const char* terminator = std::find(start, end, '\0');

        return std::string(start, terminator);
    };

    // Exports Parsing
    if (exportRva != 0) {
        uint64_t exportDirOffset = MemRVAToFileOffset(exportRva);
        if (InBounds(exportDirOffset, sizeof(IMAGE_EXPORT_DIRECTORY))) {
            auto* exportDir = (IMAGE_EXPORT_DIRECTORY*)(peFile.data() + exportDirOffset);

            uint64_t nameArrayOffset = MemRVAToFileOffset(exportDir->AddressOfNames);
            uint64_t ordinalArrayOffset = MemRVAToFileOffset(exportDir->AddressOfNameOrdinals);
            uint64_t functionArrayOffset = MemRVAToFileOffset(exportDir->AddressOfFunctions);
            uint64_t nameArrayBytes = static_cast<uint64_t>(exportDir->NumberOfNames) * sizeof(uint32_t);
            uint64_t ordinalArrayBytes = static_cast<uint64_t>(exportDir->NumberOfNames) * sizeof(uint16_t);
            uint64_t functionArrayBytes = static_cast<uint64_t>(exportDir->NumberOfFunctions) * sizeof(uint32_t);

            if (InBounds(nameArrayOffset, nameArrayBytes) && InBounds(ordinalArrayOffset, ordinalArrayBytes) && InBounds(functionArrayOffset, functionArrayBytes)) {
                auto* nameArray = (uint32_t*)(peFile.data() + nameArrayOffset);
                auto* ordinalArray = (uint16_t*)(peFile.data() + ordinalArrayOffset);
                auto* functionArray = (uint32_t*)(peFile.data() + functionArrayOffset);

                uint64_t exportEnd = static_cast<uint64_t>(exportRva) + exportRvaSize;

                for (uint32_t i = 0; i < exportDir->NumberOfNames; i++) {
                    // NumberOfNames is bounded only by the name array fitting in the file, which
                    // still allows one entry per four bytes of a fully attacker-chosen file
                    if (info.exports.size() >= kMaxExportEntries) break;

                    PEExport exp;

                    uint32_t nameRva = nameArray[i];
                    exp.functionName = SafeCString(MemRVAToFileOffset(nameRva));

                    uint16_t funcIndex = ordinalArray[i];
                    if (funcIndex >= exportDir->NumberOfFunctions) continue; // Malformed export table

                    uint32_t funcRva = functionArray[funcIndex];

                    // The array index is 0-based from the export directory's own Base, not the real ordinal
                    exp.ordinal = funcIndex + exportDir->Base;

                    // Check if the function is a forwarder
                    if (funcRva >= exportRva && funcRva < exportEnd) {
                        exp.isForwarder = true;
                        exp.forwarderFunction = SafeCString(MemRVAToFileOffset(funcRva));
                        exp.eatAddressRva = 0;
                    }
                    else {
                        exp.isForwarder = false;
                        exp.forwarderFunction = "";
                        exp.eatAddressRva = funcRva;
                    }

                    info.exports.push_back(exp);
                }
            }
        }
    }

    // Imports Parsing
    if (importRva != 0) {
        uint64_t importDescOffset = MemRVAToFileOffset(importRva);

        while (InBounds(importDescOffset, sizeof(IMAGE_IMPORT_DESCRIPTOR))) {
            if (info.imports.size() >= kMaxImportEntries) break;

            auto* importDesc = (IMAGE_IMPORT_DESCRIPTOR*)(peFile.data() + importDescOffset);
            if (importDesc->Name == 0) break;

            std::string dllName = SafeCString(MemRVAToFileOffset(importDesc->Name));

            uint32_t thunkRva = importDesc->OriginalFirstThunk ? importDesc->OriginalFirstThunk : importDesc->FirstThunk;
            uint32_t iatRva = importDesc->FirstThunk; // Used for the hook address
            if (thunkRva == 0) {
                importDescOffset += sizeof(IMAGE_IMPORT_DESCRIPTOR);
                continue;
            }

            uint64_t thunkOffset = MemRVAToFileOffset(thunkRva);
            size_t thunkEntrySize = info.is64 ? sizeof(IMAGE_THUNK_DATA64) : sizeof(IMAGE_THUNK_DATA32);

            // Loop until we hit a null thunk (or run off the end of the buffer)
            while (InBounds(thunkOffset, thunkEntrySize)) {
                if (info.imports.size() >= kMaxImportEntries) break;

                PEImport imp;
                imp.dllName = dllName;
                imp.iatAddress = imageBaseAddr + iatRva; // Calculate absolute IAT address

                bool isOrdinal = false;
                bool isTerminator = false;

                uint64_t ordinal = 0;
                uint32_t nameRva = 0;

                // Handle different arch thunks
                if (info.is64) {
                    auto* thunk = (IMAGE_THUNK_DATA64*)(peFile.data() + thunkOffset);
                    if (thunk->u1.AddressOfData == 0)
                        isTerminator = true;

                    else {
                        if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
                            isOrdinal = true;
                            ordinal = IMAGE_ORDINAL64(thunk->u1.Ordinal);
                        }
                        else
                            nameRva = (uint32_t)thunk->u1.AddressOfData;

                        // Advance
                        thunkOffset += sizeof(IMAGE_THUNK_DATA64);
                        iatRva += 8;
                    }
                }
                else {
                    auto* thunk = (IMAGE_THUNK_DATA32*)(peFile.data() + thunkOffset);
                    if (thunk->u1.AddressOfData == 0) { isTerminator = true; }
                    else {
                        if (IMAGE_SNAP_BY_ORDINAL32(thunk->u1.Ordinal)) {
                            isOrdinal = true;
                            ordinal = IMAGE_ORDINAL32(thunk->u1.Ordinal);
                        }
                        else
                            nameRva = (uint32_t)thunk->u1.AddressOfData;

                        // Advance
                        thunkOffset += sizeof(IMAGE_THUNK_DATA32);
                        iatRva += 4;
                    }
                }

                if (isTerminator) break;

                if (isOrdinal)
                    imp.functionName = "Ordinal_" + std::to_string(ordinal);

                else {
                    uint64_t nameOffset = MemRVAToFileOffset(nameRva);
                    
                    // IMAGE_IMPORT_BY_NAME is a uint16_t Hint followed by the null-terminated name
                    if (!InBounds(nameOffset, sizeof(uint16_t))) break;
                    imp.functionName = SafeCString(nameOffset + sizeof(uint16_t));
                }

                info.imports.push_back(imp);
            }

            importDescOffset += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }
    }

    // Load the PE relocation table
    IMAGE_DATA_DIRECTORY relocPtr = GetDataDirectory(IMAGE_DIRECTORY_ENTRY_BASERELOC);

    if (relocPtr.VirtualAddress != 0 && relocPtr.Size > 0) {
        std::vector<PERelocationBlock> relocationBlocks;

        uint64_t currentOffset = MemRVAToFileOffset(relocPtr.VirtualAddress);
        uint64_t relocSize = relocPtr.Size;
        uint64_t currentSize = 0;
        size_t totalRelocEntries = 0;

        // For every block
        while (currentSize < relocSize && totalRelocEntries < kMaxRelocationEntries &&
               InBounds(currentOffset, sizeof(IMAGE_BASE_RELOCATION))) {
            const auto* imageBaseRelocation = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(peFile.data() + currentOffset);

            // If the header is null or the size is invalid, there are padding bytes
            if (imageBaseRelocation->VirtualAddress == 0 || imageBaseRelocation->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION))
                break;

            uint32_t entries = (imageBaseRelocation->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
            uint64_t entriesOffset = currentOffset + sizeof(IMAGE_BASE_RELOCATION);

            if (!InBounds(entriesOffset, static_cast<uint64_t>(entries) * sizeof(uint16_t))) break;

            PERelocationBlock relocationBlock;
            relocationBlock.address = imageBaseRelocation->VirtualAddress;

            const uint16_t* currentEntry = reinterpret_cast<const uint16_t*>(peFile.data() + entriesOffset);
            const uint32_t clampedEntries = static_cast<uint32_t>(
                std::min<size_t>(entries, kMaxRelocationEntries - totalRelocEntries));
            relocationBlock.entries.reserve(clampedEntries);

            // For every entry
            for (uint32_t i = 0; i < clampedEntries; i++) {
                relocationBlock.entries.push_back({
                    .offset = static_cast<uint16_t>(currentEntry[i] & 0x0FFF),
                    .type = static_cast<uint8_t>(currentEntry[i] >> 12)
                });
            }
            totalRelocEntries += clampedEntries;

            relocationBlocks.push_back(std::move(relocationBlock));

            // SizeOfBlock is attacker-controlled but >= sizeof(IMAGE_BASE_RELOCATION) is
            // already enforced above, so this always advances
            currentOffset += imageBaseRelocation->SizeOfBlock;
            currentSize += imageBaseRelocation->SizeOfBlock;
        }

        info.relocations = relocationBlocks;
    }

    info.preferredBase = info.imageBase;

    // Load the TLS Callbacks
    IMAGE_DATA_DIRECTORY tlsPtr = GetDataDirectory(IMAGE_DIRECTORY_ENTRY_TLS);

    if (tlsPtr.VirtualAddress != 0 && tlsPtr.Size > 0) {
        uint64_t tlsFileOffset = MemRVAToFileOffset(tlsPtr.VirtualAddress);
        size_t tlsDirSize = info.is64 ? sizeof(IMAGE_TLS_DIRECTORY64) : sizeof(IMAGE_TLS_DIRECTORY32);

        if (InBounds(tlsFileOffset, tlsDirSize)) {
            if (info.is64) {
                auto* tlsDir = (IMAGE_TLS_DIRECTORY64*)(peFile.data() + tlsFileOffset);

                // 1. Convert VA to RVA: RVA = VA - ImageBase (guarded — a callback VA below
                // the image base or > 4GiB above it would otherwise underflow or wrap)
                if (tlsDir->AddressOfCallBacks >= info.imageBase &&
                    (tlsDir->AddressOfCallBacks - info.imageBase) <= std::numeric_limits<uint32_t>::max()) {
                    uint64_t callbacksRVA = tlsDir->AddressOfCallBacks - info.imageBase;

                    // 2. Convert RVA to File Offset
                    uint64_t callbacksFileOffset = MemRVAToFileOffset(static_cast<uint32_t>(callbacksRVA));

                    // 3. Iterate until null entry, one file offset at a time (walking a raw
                    // pointer here would be UB the moment it steps outside peFile's bounds)
                    while (info.tlsCallbacks.size() < kMaxTlsCallbacks && InBounds(callbacksFileOffset, sizeof(uint64_t))) {
                        const uint64_t* callbackPtr = reinterpret_cast<const uint64_t*>(peFile.data() + callbacksFileOffset);
                        uint64_t funcVA = *callbackPtr;

                        if (funcVA == 0) break;

                        if (funcVA >= info.imageBase && (funcVA - info.imageBase) <= std::numeric_limits<uint32_t>::max())
                            info.tlsCallbacks.push_back(static_cast<uint32_t>(funcVA - info.imageBase));
                        callbacksFileOffset += sizeof(uint64_t);
                    }
                }

                // Raw-data template backing every __declspec(thread) variable, plus the module's
                // `_tls_index` slot - both VAs, converted to RVA the same way as AddressOfCallBacks
                if (tlsDir->StartAddressOfRawData != 0 &&
                    tlsDir->EndAddressOfRawData > tlsDir->StartAddressOfRawData &&
                    tlsDir->StartAddressOfRawData >= info.imageBase &&
                    (tlsDir->StartAddressOfRawData - info.imageBase) <= std::numeric_limits<uint32_t>::max() &&
                    (tlsDir->EndAddressOfRawData - tlsDir->StartAddressOfRawData) <= std::numeric_limits<uint32_t>::max()) {
                    info.tlsDataRva = static_cast<uint32_t>(tlsDir->StartAddressOfRawData - info.imageBase);
                    info.tlsDataSize = static_cast<uint32_t>(tlsDir->EndAddressOfRawData - tlsDir->StartAddressOfRawData);
                }
                if (tlsDir->AddressOfIndex != 0 &&
                    tlsDir->AddressOfIndex >= info.imageBase &&
                    (tlsDir->AddressOfIndex - info.imageBase) <= std::numeric_limits<uint32_t>::max())
                    info.tlsIndexRva = static_cast<uint32_t>(tlsDir->AddressOfIndex - info.imageBase);

                info.tlsZeroFillSize = tlsDir->SizeOfZeroFill;
            }

            else {
                auto* tlsDir = (IMAGE_TLS_DIRECTORY32*)(peFile.data() + tlsFileOffset);
                uint32_t imageBase32 = static_cast<uint32_t>(info.imageBase);

                if (tlsDir->AddressOfCallBacks >= imageBase32) {
                    // 1. Convert VA to RVA (32-bit)
                    uint32_t callbacksRVA = tlsDir->AddressOfCallBacks - imageBase32;
                    uint64_t callbacksFileOffset = MemRVAToFileOffset(callbacksRVA);

                    while (info.tlsCallbacks.size() < kMaxTlsCallbacks && InBounds(callbacksFileOffset, sizeof(uint32_t))) {
                        const uint32_t* callbackPtr = reinterpret_cast<const uint32_t*>(peFile.data() + callbacksFileOffset);
                        uint32_t funcVA = *callbackPtr;
                        if (funcVA == 0) break;

                        if (funcVA >= imageBase32) info.tlsCallbacks.push_back(funcVA - imageBase32);
                        callbacksFileOffset += sizeof(uint32_t);
                    }
                }

                if (tlsDir->StartAddressOfRawData != 0 && tlsDir->EndAddressOfRawData > tlsDir->StartAddressOfRawData && tlsDir->StartAddressOfRawData >= imageBase32) {
                    info.tlsDataRva = tlsDir->StartAddressOfRawData - imageBase32;
                    info.tlsDataSize = tlsDir->EndAddressOfRawData - tlsDir->StartAddressOfRawData;
                }
                if (tlsDir->AddressOfIndex != 0 && tlsDir->AddressOfIndex >= imageBase32)
                    info.tlsIndexRva = tlsDir->AddressOfIndex - imageBase32;

                info.tlsZeroFillSize = tlsDir->SizeOfZeroFill;
            }
        }
    }

    // Parse the SEH table for 64-bit PE files
    if (info.is64 && info.exceptionTableRva != 0 && info.exceptionTableSize != 0) {

        // Convert the Directory RVA to a file offset
        uint64_t fileOffset = MemRVAToFileOffset(info.exceptionTableRva);

        // Calculate number of entries (Size / 12 bytes)
        uint32_t entryCount = info.exceptionTableSize / sizeof(PERuntimeFunction);

        // Safety check to ensure we don't read past EOF — widened to 64-bit so
        // entryCount * sizeof(PERuntimeFunction) can't wrap before the comparison
        if (InBounds(fileOffset, static_cast<uint64_t>(entryCount) * sizeof(PERuntimeFunction))) {
            const uint32_t clampedCount = static_cast<uint32_t>(
                std::min<size_t>(entryCount, kMaxRuntimeFunctions));
            info.runtimeFunctions.reserve(clampedCount);

            const auto* entries = reinterpret_cast<const PERuntimeFunction*>(peFile.data() + fileOffset);

            for (uint32_t i = 0; i < clampedCount; ++i) {
                // Because PERuntimeFunction now uses uint32_t, this cast is valid
                info.runtimeFunctions.push_back(entries[i]);
            }
        }
    }

    return info;
}

/**
 * @brief Retrieves the raw PE file data.
 * @return A pointer to the raw PE file data.
 */
const uint8_t* PEFile::GetRawData() const {
	return peFile.data();
}

/**
 * @brief Retrieves the size of the raw PE file buffer in bytes.
 * @return The raw buffer size.
 */
size_t PEFile::GetRawSize() const {
	return peFile.size();
}

/**
 * @brief Checks if the file is a PE+ (64 bit PE).
 * @return true if the file is a PE+, false if PE.
 */
bool PEFile::Is64Bit() const {
    const IMAGE_DOS_HEADER* dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(peFile.data());
    const IMAGE_NT_HEADERS32* ntHeader = reinterpret_cast<const IMAGE_NT_HEADERS32*>(peFile.data() + dosHeader->e_lfanew);

    return ntHeader->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
}

/**
 * @brief Converts a RVA to the real file data offset.
 * @param rva The relative virtual address to convert.
 * @return The real file data offset calculated from the RVA.
 */
uint64_t PEFile::MemRVAToFileOffset(uint32_t rva) const {
    for (const auto& section : sections) {
        uint64_t sectionEnd = static_cast<uint64_t>(section.virtualAddress) + section.virtualSize;
        if (rva >= section.virtualAddress && rva < sectionEnd)
            return static_cast<uint64_t>(rva - section.virtualAddress) + section.pointerToRawData;
    }

    return rva;
}
