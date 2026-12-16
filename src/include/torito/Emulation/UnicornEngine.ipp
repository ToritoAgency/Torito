#include <torito/Emulation/UnicornEngine.hpp>

#ifndef UNICORNENGINE_IPP
#define UNICORNENGINE_IPP

/**
 * @brief Read memory.
 * @tparam T The type where the memory is going to be read.
 * @param address The starting address in which the memory will be read.
 * @return The type containing the read memory.
 */
template <typename T>
T UnicornEngine::ReadMemory(uint64_t address) {
	T mem{};
	err = uc_mem_read(uc.get(), ToPhysicalAddress(address), reinterpret_cast<void*>(&mem), sizeof(T));

	if (IsError())
		throw UnicornEngineException("Unable to read memory: " + std::string(uc_strerror(err)), err);

	return mem;
}

/**
 * @brief Read a register value into a specific type.
 * @tparam T The type of the value to read.
 * @param registerType The register in which the data will be written.
 * @return The value of the register cast to T.
 */
template <typename T>
T UnicornEngine::ReadRegister(int registerType) {
	static_assert(std::is_trivially_copyable_v<T>, "T must be a POD type");
	static_assert(sizeof(T) <= kRegisterStagingSize, "T is wider than the register staging buffer");

	alignas(16) uint8_t buffer[kRegisterStagingSize] = {};
	err = uc_reg_read(uc.get(), static_cast<uc_x86_reg>(registerType), reinterpret_cast<void*>(buffer));

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to read register: " + std::string(uc_strerror(err)), err);

	T value{};
	std::memcpy(&value, buffer, sizeof(T));

	return value;
}

/**
 * @brief Write memory.
 * @tparam T The type of the memory to be written.
 * @param address The starting address in which the memory will be written.
 * @param data The type where the memory to be written is.
 */
template <typename T, typename Enable>
void UnicornEngine::WriteMemory(uint64_t address, const T data) {
	err = uc_mem_write(uc.get(), ToPhysicalAddress(address), reinterpret_cast<const void*>(&data), sizeof(T));

	if (IsError())
		throw UnicornEngineException("Unable to write memory: " + std::string(uc_strerror(err)), err);
}

/**
 * @brief Write a value of type T to a register.
 * @tparam T The type of the value.
 * @param registerType The register in which the data will be written.
 * @param value The value to write.
 */
template <typename T>
void UnicornEngine::WriteRegister(int registerType, T value) {
	static_assert(std::is_trivially_copyable_v<T>, "T must be a POD type");
	static_assert(sizeof(T) <= kRegisterStagingSize, "T is wider than the register staging buffer");

	alignas(16) uint8_t buffer[kRegisterStagingSize] = {};
	std::memcpy(buffer, &value, sizeof(T));

	err = uc_reg_write(uc.get(), static_cast<uc_x86_reg>(registerType), reinterpret_cast<const void*>(buffer));

	if (err != UC_ERR_OK)
		throw UnicornEngineException("Unable to write register: " + std::string(uc_strerror(err)), err);
}

#endif
