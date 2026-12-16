#ifndef KERNELOFFSETFALLBACK_HPP
#define KERNELOFFSETFALLBACK_HPP

#include <torito/Core/Common.hpp>
#include <torito/System/Kernel/KernelStructLayout.hpp>

/**
 * @class KernelOffsetFallback
 * @brief Loads fallback kernel layouts and resolves Windows build numbers.
 */
class TORITO_API KernelOffsetFallback {
public:

    /**
     * @brief Loads structName's layout for buildNumber out of a KernelOffsetFallback-shaped JSON file.
     * @param jsonPath Path to the fallback data file.
     * @param buildNumber Windows build number to look up.
     * @param structName The structure name.
     * @return The struct's layout for that build.
     * @throws std::runtime_error if jsonPath cannot be read/parsed, or has no entry for buildNumber/structName.
     */
    static KernelStructLayout LoadStructLayout(const std::string& jsonPath, uint32_t buildNumber, const std::string& structName);

    /**
     * @brief Extracts the Windows build number from a PE image.
     * @param peBytes Raw bytes of the PE image.
     * @return The build number (the high 16 bits of dwFileVersionLS).
     * @throws std::runtime_error if no VS_FIXEDFILEINFO signature is found in peBytes.
     */
    static uint32_t ResolveBuildNumber(const std::vector<uint8_t>& peBytes);
};

#endif
