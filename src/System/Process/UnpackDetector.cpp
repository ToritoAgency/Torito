#include <torito/System/Process/UnpackDetector.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <format>
#include <limits>

/**
 * @brief Associates the detector with a process.
 * @param process Process whose execution and memory are monitored.
 */
UnpackDetector::UnpackDetector(WindowsProcess& process)
    : process(process) {}

/**
 * @brief Captures up to four MiB of process memory and dispatches dump telemetry.
 * @param address Start address of the memory to capture.
 * @param size Requested capture size in bytes.
 * @param reason Reason reported with the dump.
 * @param oepAddress Optional candidate entry point address.
 * @param stage Optional unpacking stage number.
 */
void UnpackDetector::DispatchMemoryDump(uint64_t address, uint64_t size, const std::string& reason, std::optional<uint64_t> oepAddress, std::optional<uint32_t> stage) {
    constexpr uint64_t kMaxDumpBytes = 4 * 1024 * 1024;
    uint64_t captureSize = (std::min)(size, kMaxDumpBytes);
    if (captureSize == 0) return;

    std::vector<uint8_t> bytes = process.unicornEngine->ReadMemory(address, captureSize);

    std::string dumpId = "dump_" + std::to_string(process.windowsSystem->nextDumpId++) + "_" + std::to_string(process.processPid);

    DumpCallback dumpCb = process.windowsSystem->dumpCallback;
    if (dumpCb) {
        dumpCb(dumpId.c_str(), address, bytes.data(), bytes.size());
    }

    nlohmann::json detail = {
        {"api", "MEMORY_DUMP"}, {"dumpId", dumpId}, {"address", address},
        {"size", bytes.size()}, {"truncated", captureSize < size}, {"reason", reason}
    };
    if (oepAddress) detail["oepAddress"] = *oepAddress;
    if (stage) detail["stage"] = *stage;
    process.DispatchTelemetry(CATEGORY_MEMORY, "Memory dump captured (" + reason + ")", detail.dump(), address);
}

/**
 * @brief Dispatches a file artifact and its telemetry, limiting the captured bytes.
 * @param virtualPath Path reported for the artifact.
 * @param data File bytes to capture.
 */
void UnpackDetector::DispatchFileArtifact(const std::string& virtualPath, const std::vector<uint8_t>& data) {
    if (data.empty()) return;

    constexpr uint64_t kMaxFileArtifactBytes = 4 * 1024 * 1024;
    uint64_t captureSize = (std::min)(static_cast<uint64_t>(data.size()), kMaxFileArtifactBytes);

    std::string fileId = "file_" + std::to_string(process.windowsSystem->nextFileId++) + "_" + std::to_string(process.processPid);

    FileCallback fileCb = process.windowsSystem->fileCallback;
    if (fileCb) {
        fileCb(fileId.c_str(), virtualPath.c_str(), data.data(), captureSize);
    }

    nlohmann::json detail = {
        {"api", "FILE_ARTIFACT"}, {"fileId", fileId}, {"path", virtualPath},
        {"size", data.size()}, {"truncated", captureSize < data.size()}
    };
    process.DispatchTelemetry(CATEGORY_FILE, "File artifact captured: " + virtualPath, detail.dump());
}

/**
 * @brief Records a written address range for later execution checks.
 * @param address Start address of the write.
 * @param size Number of bytes written.
 */
void UnpackDetector::MarkDirtyWrite(uint64_t address, uint64_t size) {
    if (size == 0) return;
    constexpr size_t kMaxDirtyRegions = 2048;
    if (dirtyWriteRegions.size() >= kMaxDirtyRegions) return;
    if (size > std::numeric_limits<uint64_t>::max() - address) return;
    dirtyWriteRegions.push_back({address, address + size});
}

/**
 * @brief Reports an unpacking candidate and applies the configured stop or pause policy.
 * @param address Start address of the region to dump.
 * @param size Size of the region to dump.
 * @param reason Reason the candidate was detected.
 * @param oepAddress Candidate entry point address.
 */
void UnpackDetector::HandleOepCandidate(uint64_t address, uint64_t size, const std::string& reason, uint64_t oepAddress) {
    uint32_t stage = nextUnpackStage++;
    DispatchMemoryDump(address, size, reason, oepAddress, stage);
    process.LogProcess(LogLevel::Info, std::format("[UNPACK] Stage {} candidate: {} at 0x{:X} (OEP 0x{:X})", stage, reason, address, oepAddress));

    if (stopOnUnpack) {
        process.windowsSystem->Stop();
    } else if (pauseOnUnpack) {
        {
            std::lock_guard<std::recursive_mutex> lock(process.windowsSystem->executionMutex);
            process.windowsSystem->isPaused = true;
        }
        process.processInfo.breakpointStopPending = true;
        process.unicornEngine->Stop();
    }
}

/**
 * @brief Detects execution in a previously written region and reports the first match.
 * @param address Address about to be executed.
 */
void UnpackDetector::CheckWriteThenExecute(uint64_t address) {
    if (dirtyWriteRegions.empty()) return;
    for (auto it = dirtyWriteRegions.begin(); it != dirtyWriteRegions.end(); ++it) {
        if (address < it->start || address >= it->end) continue;
        uint64_t start = it->start, end = it->end;
        dirtyWriteRegions.erase(it);
        HandleOepCandidate(start, end - start, "OEP Candidate (write-then-execute)", address);
        break;
    }
}

/**
 * @brief Detects execution in an initially empty non-entry image section.
 * @param address Address about to be executed.
 */
void UnpackDetector::CheckSectionHopUnpack(uint64_t address) {
    const auto& sections = process.processInfo.peInfo.sections;
    if (sections.empty()) return;

    uint64_t imageBase = process.processInfo.peInfo.imageBase;
    if (address < imageBase || (address - imageBase) >= process.processInfo.peInfo.sizeOfImage) return;
    uint64_t rva = address - imageBase;
    uint64_t entryRva = process.processInfo.peInfo.addressOfEntryPoint;

    for (uint32_t i = 0; i < sections.size(); i++) {
        const auto& s = sections[i];
        uint64_t sectionEnd = static_cast<uint64_t>(s.virtualAddress) + s.virtualSize;
        if (rva < s.virtualAddress || rva >= sectionEnd) continue;

        bool isEntrySection = entryRva >= s.virtualAddress && entryRva < sectionEnd;
        if (isEntrySection) return;

        if (!s.data.empty()) return;

        if (firedSectionHopIndices.count(i)) return;
        firedSectionHopIndices.insert(i);

        HandleOepCandidate(imageBase, process.processInfo.peInfo.sizeOfImage, "OEP Candidate (section hop)", address);
        return;
    }
}

/**
 * @brief Sets whether a detected unpacking candidate pauses execution.
 * @param enabled Whether to pause on a candidate.
 */
void UnpackDetector::SetPauseOnUnpack(bool enabled) {
    pauseOnUnpack = enabled;
}

/**
 * @brief Sets whether a detected unpacking candidate stops the system.
 * @param enabled Whether to stop on a candidate.
 */
void UnpackDetector::SetStopOnUnpack(bool enabled) {
    stopOnUnpack = enabled;
}

/**
 * @brief Checks whether detection pauses execution.
 * @return True when pausing on a candidate is enabled.
 */
bool UnpackDetector::IsPauseOnUnpack() const {
    return pauseOnUnpack;
}

/**
 * @brief Checks whether detection stops the system.
 * @return True when stopping on a candidate is enabled.
 */
bool UnpackDetector::IsStopOnUnpack() const {
    return stopOnUnpack;
}

/**
 * @brief Reads the stage number assigned to the next candidate.
 * @return Next unpacking stage number.
 */
uint32_t UnpackDetector::GetNextUnpackStage() const {
    return nextUnpackStage;
}

/**
 * @brief Accesses the recorded write regions.
 * @return Reference to the current dirty write regions.
 */
const std::vector<DirtyWriteRegion>& UnpackDetector::GetDirtyWriteRegions() const {
    return dirtyWriteRegions;
}
