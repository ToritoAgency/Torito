#ifndef WINDOWSPROCESS_IPP
#define WINDOWSPROCESS_IPP

#include <torito/System/Process/WindowsProcess.hpp>

/**
 * @brief Copies an arithmetic value into a byte vector.
 * @tparam T The type of the value.
 * @param value The value to convert.
 * @return The bytes of the value.
 */
template <typename T>
std::vector<uint8_t> WindowsProcess::ToBytes(T value) {
	// Check if the type is not integral type
	static_assert(std::is_arithmetic<T>::value, "T must be a numeric type!");

	std::vector<uint8_t> bytes(sizeof(T));

	std::memcpy(bytes.data(), &value, sizeof(T));

	return bytes;
}

#endif