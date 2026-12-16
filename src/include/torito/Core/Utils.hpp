#ifndef UTILS_HPP
#define UTILS_HPP

#include <torito/Core/Common.hpp>

/**
 * @enum ASLR
 * @brief The ASLR enum contains the different ASLR types for address randomization.
 */
enum ASLR {
	Dll32,		///< x86 Dll address
	Dll64,		///< x64 Dll address
	Exe32,		///< x86 Exe address
	Exe64,		///< x64 Exe address
	Heap32,		///< x86 Heap address
	Heap64,		///< x64 Heap address
	Stack32,	///< x86 Stack address
	Stack64,	///< x64 Stack address
};

static constexpr uint32_t kernelBlock32 = 0x00100000; ///< x86 Kernel block size
static constexpr uint32_t kernelBlock64 = 0x10000000; ///< x64 Kernel block size

/**
 * @class Utils
 * @brief Utility class containing helpful methods for the environment.
 */
class TORITO_API Utils {
public:

	/**
	 * @brief Align an address down to the specified alignment boundary.
	 * @param addr The address to align.
	 * @param alignment The alignment boundary (must be a power of 2).
	 * @return The aligned address.
	 */
	static uint64_t AlignDown(uint64_t addr, uint64_t alignment);

	/**
	 * @brief Align an address up to the specified alignment boundary.
	 * @param addr The address to align.
	 * @param alignment The alignment boundary (must be a power of 2).
	 * @return The aligned address.
	 */
	static uint64_t AlignUp(uint64_t addr, uint64_t alignment);

	/**
	 * @brief Converts a vector of bytes to a hex string.
	 * @param bytes The vector of bytes to convert.
	 * @return A hex string representation of the input bytes.
	 */
	static std::string BytesToHex(const std::vector<uint8_t>& bytes);

	/**
	 * @brief Very fast inline PRNG for high-frequency jitter (e.g., cycle spoofing).
	 * @param state The PRNG state to advance.
	 * @return A pseudo-random 32-bit integer.
	 */
	static inline uint32_t FastRand32(uint32_t& state) {
		state ^= state << 13;
		state ^= state >> 17;
		state ^= state << 5;

		return state;
	}

	/**
	 * @brief Generates a random number within a specified range.
	 * @param min The minimum value (inclusive).
	 * @param max The maximum value (inclusive).
	 * @return A randomly generated number within the specified range.
	 */
	static uint64_t GenerateRandomNumber(uint64_t min, uint64_t max);

	/**
	 * @brief Checks if a DLL name belongs to the C runtime (CRT) family.
	 * @param dllName The name of the DLL without extension.
	 * @return True if the DLL is a CRT module, false otherwise.
	 */
	static bool IsCrtRuntimeModule(const std::string& dllName);

	/**
	 * @brief Gets the debug variant DLL name for a CRT module, if applicable.
	 * @param dllName The name of the DLL without extension.
	 * @return The debug DLL name, or empty string if not a release CRT DLL.
	 */
	static std::string GetCrtDebugDllName(const std::string& dllName);

	/**
	 * @brief Returns the deterministic base address for the specified ASLR type.
	 * @param type The ASLR type for which to generate the base address.
	 * @return The fixed base address corresponding to the specified ASLR type.
	 */
	static uint64_t GetDefaultAddress(ASLR type);

	/**
	 * @brief Get the next available kernel address for allocation.
	 * @param is64 True for x64 address, false for x86 address.
	 * @return The next available kernel address.
	 */
	static uint64_t GetNextKernelAddress(bool is64);

	/**
	 * @brief Generate a random gap between DLLs to simulate realistic ASLR spacing.
	 * @param is64 True for x64 gap range, false for x86 gap range.
	 * @return A randomized gap size aligned to 64KB.
	 */
	static uint64_t GetRandomDllGap(bool is64);

	/**
	 * @brief Generate a randomized address based on the specified ASLR type.
	 * @param type The ASLR type for which to generate the address.
	 * @return A randomized address corresponding to the specified ASLR type.
	 */
	static uint64_t GetRandomizedAddress(ASLR type);

	/**
	 * @brief Hex-escapes any byte sequence that isn't valid UTF-8.
	 * @param str The input string to repair.
	 * @return The UTF-8-safe string.
	 */
	static std::string RepairUtf8(const std::string& str);

	/**
	 * @brief Sanitize a string by modifying special characters with their escape representation.
	 * @param str The input string to sanitize.
	 * @return The sanitized string.
	 */
	static std::string SanitizeString(const std::string& str);

	/**
	 * @brief Split a string into a vector of substrings based on a specified delimiter.
	 * @param str The input string to split.
	 * @param delimiter The character used to delimit the substrings.
	 * @return A vector containing the split substrings.
	 */
	static std::vector<std::string> SplitString(const std::string& str, char delimiter);

	/**
	 * @brief Converts a standard string to a wide string.
	 * @param str The input standard string.
	 * @return The converted wide string.
	 */
	static WString StringToWString(const std::string& str);

	/**
	 * @brief Converts a wide string to a standard string.
	 * @param wstr The input wide string.
	 * @return The converted standard string.
	 */
	static std::string WStringToString(const WString& wstr);
};

#endif
