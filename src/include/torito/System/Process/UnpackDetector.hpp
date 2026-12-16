#ifndef UNPACKDETECTOR_HPP
#define UNPACKDETECTOR_HPP

#include <torito/Core/Common.hpp>

/**
 * @class WindowsProcess
 * @brief Represents a Windows process.
 */
class WindowsProcess;

/**
 * @struct DirtyWriteRegion
 * @brief One external-write region tracked for the write-then-execute heuristic.
 */
struct DirtyWriteRegion {
    uint64_t start;                                                    ///< Start virtual address
    uint64_t end;                                                      ///< End virtual address (exclusive)
};

/**
 * @class UnpackDetector
 * @brief Encapsulates heuristic unpack detection and artifact dumps for a process.
 */
class UnpackDetector {
private:
    WindowsProcess& process;                                           ///< Owning process reference
    std::vector<DirtyWriteRegion> dirtyWriteRegions;                   ///< Regions written by WriteProcessMemory/NtWriteVirtualMemory
    std::unordered_set<uint32_t> firedSectionHopIndices;               ///< Section indices already flagged by CheckSectionHopUnpack
    uint32_t nextUnpackStage = 1;                                      ///< 1-based counter assigned to each OEP candidate
    bool pauseOnUnpack = false;                                        ///< If set, write-then-execute hit pauses the run
    bool stopOnUnpack = false;                                         ///< If set, write-then-execute hit ends the run

public:
    /**
     * @brief Constructs an UnpackDetector bound to a WindowsProcess.
     * @param process The owning WindowsProcess instance.
     */
    explicit UnpackDetector(WindowsProcess& process);

    /**
     * @brief Captures a memory region and delivers it via the dump callback and telemetry.
     * @param address Start address of the region to capture.
     * @param size Number of bytes to capture.
     * @param reason Short label for why the dump was taken.
     * @param oepAddress For an OEP-candidate dump only: entry-point address jumped to.
     * @param stage For an OEP-candidate dump only: 1-based unpack stage number.
     */
    void DispatchMemoryDump(uint64_t address, uint64_t size, const std::string& reason, std::optional<uint64_t> oepAddress = std::nullopt, std::optional<uint32_t> stage = std::nullopt);

    /**
     * @brief Delivers captured file bytes via the file callback and telemetry.
     * @param virtualPath The guest-visible path the file was written under.
     * @param data The file full contents at close time.
     */
    void DispatchFileArtifact(const std::string& virtualPath, const std::vector<uint8_t>& data);

    /**
     * @brief Records [address, address+size) as a candidate unpacked-code region.
     * @param address Start address of the region.
     * @param size Number of bytes in the region.
     */
    void MarkDirtyWrite(uint64_t address, uint64_t size);

    /**
     * @brief Checks whether an address about to execute was previously written.
     * @param address The address about to execute.
     */
    void CheckWriteThenExecute(uint64_t address);

    /**
     * @brief Checks whether an address is the first execution to enter a PE section that had no raw data on disk.
     * @param address The address about to execute.
     */
    void CheckSectionHopUnpack(uint64_t address);

    /**
     * @brief Assigns the next unpack stage number, dumps the candidate region, and ends/pauses the run.
     * @param address Start address of the candidate region.
     * @param size Size of the candidate region.
     * @param reason Distinct label identifying which detection channel fired.
     * @param oepAddress The real address execution jumped to.
     */
    void HandleOepCandidate(uint64_t address, uint64_t size, const std::string& reason, uint64_t oepAddress);

    /**
     * @brief Sets pausing at the first write-then-execute hit.
     * @param enabled True to pause on the next write-then-execute hit.
     */
    void SetPauseOnUnpack(bool enabled);

    /**
     * @brief Sets ending the whole run at the first write-then-execute hit.
     * @param enabled True to stop the run on the next OEP candidate.
     */
    void SetStopOnUnpack(bool enabled);

    /**
     * @brief Checks whether pause on unpack is enabled.
     * @return True if pause on unpack is enabled.
     */
    [[nodiscard]] bool IsPauseOnUnpack() const;

    /**
     * @brief Checks whether stop on unpack is enabled.
     * @return True if stop on unpack is enabled.
     */
    [[nodiscard]] bool IsStopOnUnpack() const;

    /**
     * @brief Returns the next unpack stage number.
     * @return The 1-based counter for the next unpack stage.
     */
    [[nodiscard]] uint32_t GetNextUnpackStage() const;

    /**
     * @brief Returns the tracked dirty write regions.
     * @return Const reference to the tracked dirty write regions vector.
     */
    [[nodiscard]] const std::vector<DirtyWriteRegion>& GetDirtyWriteRegions() const;
};

#endif
