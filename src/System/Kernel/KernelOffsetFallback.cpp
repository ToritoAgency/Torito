#include <torito/System/Kernel/KernelOffsetFallback.hpp>

/**
 * @brief Loads structName's layout for buildNumber out of a KernelOffsetFallback-shaped JSON file.
 * @param jsonPath Path to the fallback data file.
 * @param buildNumber Windows build number to look up.
 * @param structName Name of the structure to look up.
 * @return The struct's layout for that build.
 * @throws std::runtime_error if jsonPath cannot be read/parsed, or has no entry for buildNumber/structName.
 */
KernelStructLayout KernelOffsetFallback::LoadStructLayout(const std::string& jsonPath, uint32_t buildNumber, const std::string& structName) {
    std::ifstream file(jsonPath);
    if (!file.is_open())
        throw std::runtime_error("KernelOffsetFallback::LoadStructLayout: could not open \"" + jsonPath + "\".");

    nlohmann::json root;
    try {
        file >> root;
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error("KernelOffsetFallback::LoadStructLayout: failed to parse \"" + jsonPath + "\": " + e.what());
    }

    std::string buildKey = std::to_string(buildNumber);
    if (!root.contains(buildKey))
        throw std::runtime_error("KernelOffsetFallback::LoadStructLayout: no entry for build " + buildKey + " in \"" + jsonPath + "\".");

    const nlohmann::json& buildEntry = root.at(buildKey);
    if (!buildEntry.contains(structName))
        throw std::runtime_error("KernelOffsetFallback::LoadStructLayout: build " + buildKey + " has no entry for \"" + structName + "\" in \"" + jsonPath + "\".");

    const nlohmann::json& structEntry = buildEntry.at(structName);
    if (!structEntry.contains("totalSize") || !structEntry.contains("fields"))
        throw std::runtime_error("KernelOffsetFallback::LoadStructLayout: \"" + structName + "\" entry for build " + buildKey + " is missing \"totalSize\" or \"fields\".");

    KernelStructLayout layout;
    layout.totalSize = structEntry.at("totalSize").get<uint64_t>();
    for (const auto& [fieldName, offset] : structEntry.at("fields").items())
        layout.fieldOffsets[fieldName] = offset.get<uint64_t>();

    return layout;
}

/**
 * @brief Extracts the Windows build number from a loaded PE image's VS_VERSIONINFO resource, by scanning the raw image for the VS_FIXEDFILEINFO signature.
 * @param peBytes Raw bytes of the PE image.
 * @return The build number.
 * @throws std::runtime_error if no VS_FIXEDFILEINFO signature is found in peBytes.
 */
uint32_t KernelOffsetFallback::ResolveBuildNumber(const std::vector<uint8_t>& peBytes) {
    static constexpr uint32_t signature = 0xFEEF04BDu;
    static constexpr size_t fileVersionLsOffset = 12; // bytes past the start of dwSignature

    if (peBytes.size() < fileVersionLsOffset + sizeof(uint32_t))
        throw std::runtime_error("KernelOffsetFallback::ResolveBuildNumber: image too small to contain VS_FIXEDFILEINFO.");

    for (size_t i = 0; i + sizeof(uint32_t) <= peBytes.size(); ++i) {
        uint32_t candidate;
        std::memcpy(&candidate, &peBytes[i], sizeof(candidate));
        if (candidate != signature)
            continue;

        size_t fileVersionLsPos = i + fileVersionLsOffset;
        if (fileVersionLsPos + sizeof(uint32_t) > peBytes.size())
            continue;

        uint32_t fileVersionLs;
        std::memcpy(&fileVersionLs, &peBytes[fileVersionLsPos], sizeof(fileVersionLs));
        return (fileVersionLs >> 16) & 0xFFFFu;
    }

    throw std::runtime_error("KernelOffsetFallback::ResolveBuildNumber: no VS_FIXEDFILEINFO signature found in image.");
}
