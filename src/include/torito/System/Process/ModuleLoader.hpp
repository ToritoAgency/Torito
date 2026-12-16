#ifndef MODULELOADER_HPP
#define MODULELOADER_HPP

#include <torito/Format/PEFile.hpp>

/**
 * @class WindowsProcess
 * @brief Represents a Windows process.
 */
class WindowsProcess;

/**
 * @class ModuleLoader
 * @brief Handles PE loading, base relocations, import patching, and LDR table management.
 */
class ModuleLoader {
private:
    WindowsProcess& process;                ///< Owning WindowsProcess reference

public:
    /**
     * @brief Constructs a ModuleLoader bound to a WindowsProcess.
     * @param process The owning WindowsProcess instance.
     */
    explicit ModuleLoader(WindowsProcess& process);

    /**
     * @brief Adds an entry to the LDR module list.
     * @param name The name of the module.
     * @param base The base address of the module.
     * @param size The size of the module.
     * @param ldrHeadAddress The address of the LDR list head.
     * @param is64 Whether the module is 64-bit or not.
     */
    void AddLdrEntry(const std::string& name, uint64_t base, uint32_t size, uint64_t ldrHeadAddress, bool is64);

    /**
     * @brief Applies base relocation to the loaded process image.
     * @param peInfo The PEInfo struct of the PE to relocate.
     */
    void ApplyRelocation(PEInfo& peInfo);

    /**
     * @brief Gets the address of the PEB LDR data structure.
     * @param is64 True if the 64-bit PEB is requested, false for 32-bit.
     * @return The address of the PEB LDR data structure.
     */
    [[nodiscard]] uint64_t GetPebLdrAddress(bool is64) const;

    /**
     * @brief Initializes the LDR data structures for the process.
     */
    void InitializeLdr();

    /**
     * @brief Loads a PE binary into Unicorn memory.
     * @param peInfo The PEInfo structure containing headers and sections.
     */
    void LoadBinary(const PEInfo& peInfo);

    /**
     * @brief Loads a PE binary from disk into Unicorn memory.
     * @param filePath The path to the PE binary on disk.
     * @return The PEInfo structure of the loaded binary.
     */
    const PEInfo LoadBinary(const std::string& filePath);

    /**
     * @brief Loads a DLL into the process.
     * @param filePath The path to the DLL binary on disk.
     * @param is64 True if the DLL is 64 bit, false if it is 32 bit.
     */
    void LoadDll(const std::string& filePath, bool is64);

    /**
     * @brief Unloads a previously loaded DLL from the process.
     * @param dllName The name of the DLL to unload.
     * @param is64 True if 64-bit DLL, false if 32-bit DLL.
     */
    void UnloadDll(const std::string& dllName, bool is64);

    /**
     * @brief Patches import addresses for a module against loaded dependencies.
     * @param targetPeInfo The PEInfo of the module whose imports should be patched.
     */
    void PatchModuleImports(const PEInfo& targetPeInfo);

    /**
     * @brief Loads the default set of dependency DLLs for the process architecture.
     * @param is64 True for 64-bit architecture, false for 32-bit.
     */
    void SetupDependencyDlls(bool is64);

    /**
     * @brief Updates the reference count of a module in the LDR table.
     * @param moduleBase The base address of the module.
     * @param increment True to increment the count, false to decrement.
     * @return The updated reference count, or -1 if the module was not found.
     */
    [[nodiscard]] int64_t UpdateModuleCount(uint64_t moduleBase, bool increment) const;
};

#endif
