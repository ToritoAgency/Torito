#ifndef VIRTUALREGISTRY_HPP
#define VIRTUALREGISTRY_HPP

#include <torito/Core/Common.hpp>

/**
 * @class WindowsSystem
 * @brief Coordinates emulated Windows processes.
 */
class WindowsSystem;

/**
 * @class VirtualRegistry
 * @brief In-memory, JSON-backed registry hive.
 */
class TORITO_API VirtualRegistry {
	friend class WindowsSystem;
	friend class WindowsProcess;

private:
	nlohmann::json hive = nlohmann::json::object();	///< normalized key path -> {"values": {VALUENAME: {"name","type","data"}}}

	/**
	 * @brief Normalizes a registry key path.
	 * @param path The key path.
	 * @return The normalized path.
	 */
	static std::string Normalize(const std::string& path);

	/**
	 * @brief Populates the default registry hive.
	 */
	void SeedDefaultHive();

public:

	/**
	 * @brief Constructs and populates the default hive.
	 */
	VirtualRegistry();

	/**
	 * @brief Recursively copies a key and its subkeys/values to a new path.
	 * @param srcPath The registry key path to copy from.
	 * @param destPath The registry key path to copy to.
	 * @return False if the source key does not exist.
	 */
	bool CopyTree(const std::string& srcPath, const std::string& destPath);

	/**
	 * @brief Creates a key, and any missing parent keys, if it doesn't already exist.
	 * @param path The full registry key path.
	 * @return True (registry key creation cannot fail in this in-memory model).
	 */
	bool CreateKey(const std::string& path);

	/**
	 * @brief Deletes a key.
	 * @param path The registry key path to delete.
	 * @return True if a key was removed.
	 */
	bool DeleteKey(const std::string& path);

	/**
	 * @brief Deletes a key and all of its subkeys, recursively.
	 * @param path The registry key path to delete.
	 * @return True if the key (or any descendant) existed and was removed.
	 */
	bool DeleteTree(const std::string& path);

	/**
	 * @brief Deletes a named value from an existing key.
	 * @param keyPath The registry key path.
	 * @param valueName The name of the value to delete.
	 * @return False if the key or value does not exist.
	 */
	bool DeleteValue(const std::string& keyPath, const std::string& valueName);

	/**
	 * @brief Returns the name of the direct subkey at the given zero-based enumeration index.
	 * @param keyPath The registry key path.
	 * @param index Zero-based subkey index.
	 * @param outName Output parameter for the subkey's own (non-qualified) name.
	 * @return False if the key does not exist or index is out of range.
	 */
	[[nodiscard]] bool EnumKey(const std::string& keyPath, uint32_t index, std::string& outName) const;

	/**
	 * @brief Returns the value at the given zero-based enumeration index.
	 * @param keyPath The registry key path.
	 * @param index Zero-based value index.
	 * @param outName Output parameter for the value's name.
	 * @param outType Output parameter for the registry value type.
	 * @param outData Output parameter for the value data as bytes.
	 * @return False if the key does not exist or index is out of range.
	 */
	[[nodiscard]] bool EnumValue(const std::string& keyPath, uint32_t index, std::string& outName, uint32_t& outType, std::vector<uint8_t>& outData) const;

	/**
	 * @brief Returns the direct subkey names of a key, in enumeration order.
	 * @param keyPath The registry key path.
	 * @return The subkey names, empty if the key does not exist or has none.
	 */
	[[nodiscard]] std::vector<std::string> GetSubKeyNames(const std::string& keyPath) const;

	/**
	 * @brief Returns the value names of a key, in enumeration order.
	 * @param keyPath The registry key path.
	 * @return The value names, empty if the key does not exist or has none.
	 */
	[[nodiscard]] std::vector<std::string> GetValueNames(const std::string& keyPath) const;

	/**
	 * @brief Checks whether a key exists.
	 * @param path The registry key path to check.
	 * @return True if the key exists, otherwise false.
	 */
	[[nodiscard]] bool KeyExists(const std::string& path) const;

	/**
	 * @brief Reads a named value from an existing key.
	 * @param keyPath The registry key path.
	 * @param valueName The name of the value to query.
	 * @param outType Output parameter for the registry value type.
	 * @param outData Output parameter for the value data as bytes.
	 * @return False if the key or value does not exist.
	 */
	[[nodiscard]] bool QueryValue(const std::string& keyPath, const std::string& valueName, uint32_t& outType, std::vector<uint8_t>& outData) const;

	/**
	 * @brief Sets (or overwrites) a named value under an existing key.
	 * @param keyPath The registry key path.
	 * @param valueName The name of the value to set.
	 * @param type The registry value type.
	 * @param data The value data as bytes.
	 * @return False if the key does not exist.
	 */
	bool SetValue(const std::string& keyPath, const std::string& valueName, uint32_t type, const std::vector<uint8_t>& data);
};

#endif
