#include <torito/Core/Utils.hpp>
#include <algorithm>
#include <random>
#include <chrono>
#include <format>

/**
 * @brief Align an address down to the specified alignment boundary.
 * @param addr The address to align.
 * @param alignment The alignment boundary (must be a power of 2).
 * @return The aligned address.
 */
uint64_t Utils::AlignDown(uint64_t addr, uint64_t alignment) {
	return addr & ~(alignment - 1);
}

/**
 * @brief Align an address up to the specified alignment boundary.
 * @param addr The address to align.
 * @param alignment The alignment boundary (must be a power of 2).
 * @return The aligned address.
 */
uint64_t Utils::AlignUp(uint64_t addr, uint64_t alignment) {
	return (addr + alignment - 1) & ~(alignment - 1);
}

/**
 * @brief Converts a vector of bytes to a hex string.
 * @param bytes The vector of bytes to convert.
 * @return A hex string representation of the input bytes.
 */
std::string Utils::BytesToHex(const std::vector<uint8_t>& bytes) {
	std::string hexStr;
	hexStr.reserve(bytes.size() * 2);

	for (uint8_t byte : bytes) {
		const char* hexDigits = "0123456789ABCDEF";
		hexStr.push_back(hexDigits[byte >> 4]);
		hexStr.push_back(hexDigits[byte & 0x0F]);
	}

	return hexStr;
}

/**
 * @brief Generates a random number within a specified range.
 * @param min The minimum value (inclusive).
 * @param max The maximum value (inclusive).
 * @return A randomly generated number within the specified range.
 */
uint64_t Utils::GenerateRandomNumber(uint64_t min, uint64_t max) {
	thread_local static std::random_device rd;
	thread_local static std::mt19937_64 gen(rd());

	std::uniform_int_distribution<uint64_t> dis(min, max);

	return dis(gen);
}

/**
 * @brief Checks if a DLL name belongs to the C runtime (CRT) family.
 * @param dllName The name of the DLL without extension.
 * @return True if the DLL is a CRT module, false otherwise.
 */
bool Utils::IsCrtRuntimeModule(const std::string& dllName) {
	std::string lower = dllName;
	std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
	static const char* prefixes[] = { "ucrtbase", "vcruntime", "msvcp", "concrt", "vcomp", "msvcrt", "msvcr" };
	for (const char* prefix : prefixes) {
		if (lower.rfind(prefix, 0) == 0)
			return true;
	}
	return false;
}

/**
 * @brief Gets the debug variant DLL name for a CRT module, if applicable.
 * @param dllName The name of the DLL without extension.
 * @return The debug DLL name, or empty string if not a release CRT DLL.
 */
std::string Utils::GetCrtDebugDllName(const std::string& dllName) {
	std::string lower = dllName;
	std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
	if (!IsCrtRuntimeModule(lower) || lower.ends_with('d'))
		return "";

	return dllName + "d";
}

/**
 * @brief Returns the deterministic base address for the specified ASLR type.
 * @param type The ASLR type for which to generate the base address.
 * @return The fixed base address corresponding to the specified ASLR type.
 */
uint64_t Utils::GetDefaultAddress(ASLR type) {
	switch (type) {
		case ASLR::Exe32: 	return 0x00400000;
		case ASLR::Dll32: 	return 0x71000000;
		case ASLR::Heap32: 	return 0x01000000;
		case ASLR::Stack32: return 0x10000000;
		case ASLR::Exe64: 	return 0x00007FF600000000;
		case ASLR::Dll64: 	return 0x00007FFB00000000;
		case ASLR::Heap64: 	return 0x0000020000000000;
		case ASLR::Stack64: return 0x0000030010000000;
		default: 			return 0;
	}
}

/**
 * @brief Get the next available kernel address for allocation.
 * @param is64 True for x64 address, false for x86 address.
 * @return The next available kernel address.
 */
uint64_t Utils::GetNextKernelAddress(bool is64) {
	thread_local static uint64_t nextAddress32 = 0x0000000080000000;		///< Starting point for x86 kernel addresses
	thread_local static uint64_t nextAddress64 = 0xFFFF800000000000;		///< Starting point for x64 kernel addresses

	if (is64) {
		uint64_t address = nextAddress64;
		nextAddress64 += 0x10000000;						// Increment by 256MB for the next allocation
		return address;

	} else {
		uint64_t address = nextAddress32;
		nextAddress32 += 0x00100000;						// Increment by 1MB for the next allocation
		return address;
	}
}

/**
 * @brief Generate a random gap between DLLs to simulate realistic ASLR spacing.
 * @param is64 True for x64 gap range, false for x86 gap range.
 * @return A randomized gap size aligned to 64KB.
 */
uint64_t Utils::GetRandomDllGap(bool is64) {
	thread_local static std::random_device rd;
	thread_local static std::mt19937_64 engine(rd());

	// x64: gap between 64KB and 2MB, x86: gap between 64KB and 512KB
	uint64_t minGap = 0x10000;
	uint64_t maxGap = is64 ? 0x200000 : 0x80000;

	std::uniform_int_distribution<uint64_t> dist(minGap, maxGap);
	return dist(engine) & ~0xFFFFULL; // Align to 64KB
}

/**
 * @brief Generate a randomized address based on the specified ASLR type.
 * @param type The ASLR type for which to generate the address.
 * @return A randomized address corresponding to the specified ASLR type.
 */
uint64_t Utils::GetRandomizedAddress(ASLR type) {
	thread_local static std::random_device rd;
	thread_local static std::mt19937 engine(rd());

	uint64_t minAddress = 0, maxAddress = 0;

	// Get the address range based on the ASLR type
	switch (type) {
		case ASLR::Exe32:
			minAddress = 0x00400000; maxAddress = 0x006FFFFF;
			break;

		case ASLR::Dll32:
			minAddress = 0x71000000; maxAddress = 0x7E000000;
			break;

		case ASLR::Heap32:
			minAddress = 0x01000000; maxAddress = 0x0FFFFFFF;
			break;

		case ASLR::Stack32:
			minAddress = 0x10000000; maxAddress = 0x6FFFFFFF;
			break;

		case ASLR::Exe64:
			minAddress = 0x00007FF600000000; maxAddress = 0x00007FF60FFFFFFF;
			break;

		case ASLR::Dll64:
			minAddress = 0x00007FFB00000000; maxAddress = 0x00007FFBFFFFFFFF;
			break;

		case ASLR::Heap64:
			minAddress = 0x0000020000000000; maxAddress = 0x0000020FFFFFFFFF;
			break;

		case ASLR::Stack64:
			minAddress = 0x0000030010000000; maxAddress = 0x0000040000000000;
			break;
	}


	std::uniform_int_distribution<uint64_t> dist(minAddress, maxAddress);

	// Generate the random address and align it to 4k bytes
	return (dist(engine) + 0xFFF) & ~0xFFF;
}

/**
 * @brief Escape bytes that do not form a structurally valid UTF-8 sequence.
 * @param str The input string to repair.
 * @return The string with invalid bytes represented as hexadecimal escapes.
 */
std::string Utils::RepairUtf8(const std::string& str) {
	std::string output;
	size_t i = 0, n = str.size();

	while (i < n) {
		unsigned char c = static_cast<unsigned char>(str[i]);

		if (c < 0x80) {
			output += static_cast<char>(c);
			i++;
			continue;
		}
		
		size_t seqLen = 0;

		if ((c & 0xE0) == 0xC0) seqLen = 2;
		else if ((c & 0xF0) == 0xE0) seqLen = 3;
		else if ((c & 0xF8) == 0xF0) seqLen = 4;

		bool valid = (seqLen != 0) && ((i + seqLen) <= n);

		for (size_t k = 1; valid && k < seqLen; k++) {
			unsigned char cont = static_cast<unsigned char>(str[i + k]);
			if ((cont & 0xC0) != 0x80) valid = false;
		}

		if (valid) {
			output.append(str, i, seqLen);
			i += seqLen;
		} else {
			output += std::format("\\x{:02X}", c);
			i++;
		}
	}

	return output;
}

/**
 * @brief Sanitize a string by modifying special characters with their escape representation.
 * @param str The input string to sanitize.
 * @return The sanitized string.
 */
std::string Utils::SanitizeString(const std::string& str) {
	std::string output;
	for (char ch : RepairUtf8(str)) {
		unsigned char c = static_cast<unsigned char>(ch);

		switch (c) {
			case '\n': output += "\\n"; break;
			case '\r': output += "\\r"; break;
			case '\t': output += "\\t"; break;
			case '\"': output += "\\\""; break;
			case '\'': output += "\\\'"; break;
			case '\\': output += "\\\\"; break;
			default: output += static_cast<char>(c); break;
		}
	}

	return output;
}

/**
 * @brief Split a string into a vector of substrings based on a specified delimiter.
 * @param str The input string to split.
 * @param delimiter The character used to delimit the substrings.
 * @return A vector containing the split substrings.
 */
std::vector<std::string> Utils::SplitString(const std::string& str, char delimiter) {
	std::vector<std::string> result;
	size_t start = 0, end = 0;

	while ((end = str.find(delimiter, start)) != std::string::npos) {
		result.push_back(str.substr(start, end - start));
		start = end + 1;
	}

	result.push_back(str.substr(start));
	return result;
}

/**
 * @brief Converts a standard string to a wide string.
 * @param str The input standard string.
 * @return The converted wide string.
 */
WString Utils::StringToWString(const std::string& str) {
	if (str.empty())
		return WTEXT("");

	int size_needed = MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), NULL, 0);
	WString wstrTo(size_needed, 0);
	MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), &wstrTo[0], size_needed);
	
	return wstrTo;
}

/**
 * @brief Converts a wide string to a standard string.
 * @param wstr The input wide string.
 * @return The converted standard string.
 */
std::string Utils::WStringToString(const WString& wstr) {
	if (wstr.empty())
		return "";

	int size_needed = WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), NULL, 0, NULL, NULL);
	std::string strTo(size_needed, 0);
	WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), &strTo[0], size_needed, NULL, NULL);

	return strTo;
}
