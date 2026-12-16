#include <torito/System/Vfs/VirtualRegistry.hpp>
#include <algorithm>
#include <cctype>

/**
 * @namespace
 * @brief Contains helpers for encoding and normalizing registry data.
 */
namespace {

	/**
	 * @brief Encodes bytes as lowercase hexadecimal.
	 * @param data Bytes to encode.
	 * @return Hexadecimal representation of the bytes.
	 */
	std::string BytesToHex(const std::vector<uint8_t>& data) {
		static const char* hex = "0123456789abcdef";
		std::string out;
		out.reserve(data.size() * 2);
		for (uint8_t b : data) {
			out += hex[b >> 4];
			out += hex[b & 0xF];
		}
		return out;
	}


	/**
	 * @brief Decodes hexadecimal pairs until an invalid pair is encountered.
	 * @param hex Hexadecimal text to decode.
	 * @return Decoded bytes.
	 */
	std::vector<uint8_t> HexToBytes(const std::string& hex) {
		auto hexVal = [](unsigned char c) -> int {
			if (c >= '0' && c <= '9') return c - '0';
			if (c >= 'a' && c <= 'f') return c - 'a' + 10;
			if (c >= 'A' && c <= 'F') return c - 'A' + 10;
			return -1;
		};

		std::vector<uint8_t> out;
		out.reserve(hex.size() / 2);
		for (size_t i = 0; i + 1 < hex.size(); i += 2) {
			int hi = hexVal(static_cast<unsigned char>(hex[i]));
			int lo = hexVal(static_cast<unsigned char>(hex[i + 1]));
			if (hi < 0 || lo < 0)
				break;
			out.push_back(static_cast<uint8_t>((hi << 4) | lo));
		}
		return out;
	}

	// Registry value names are case-insensitive; key path normalization already
	// uppercases, so value-name lookups get the same treatment

	/**
	 * @brief Converts a registry value name to uppercase for lookup.
	 * @param s Value name to convert.
	 * @return Uppercase value name.
	 */
	std::string ToUpper(const std::string& s) {
		std::string out = s;
		std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
		return out;
	}
}

/**
 * @brief Normalizes registry key separators and letter case.
 * @param path Registry key path.
 * @return Uppercase path with normalized separators.
 */
std::string VirtualRegistry::Normalize(const std::string& path) {
	std::string out;
	out.reserve(path.size());
	bool prevSlash = false;
	for (unsigned char ch : path) {
		char c = (ch == '/') ? '\\' : static_cast<char>(std::toupper(ch));
		if (c == '\\') {
			if (out.empty() || prevSlash)
				continue;
			prevSlash = true;
		} else {
			prevSlash = false;
		}
		out.push_back(c);
	}
	while (!out.empty() && out.back() == '\\') out.pop_back();
	return out;
}

/**
 * @brief Initializes the registry with the default hive.
 */
VirtualRegistry::VirtualRegistry() {
	SeedDefaultHive();
}

/**
 * @brief Creates the standard root keys and Windows version values.
 */
void VirtualRegistry::SeedDefaultHive() {
	CreateKey("HKEY_LOCAL_MACHINE");
	CreateKey("HKEY_CURRENT_USER");
	CreateKey("HKEY_CLASSES_ROOT");
	CreateKey("HKEY_USERS");
	CreateKey("HKEY_CURRENT_CONFIG");
	CreateKey("HKEY_CURRENT_USER\\Software");

	const std::string cv = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
	CreateKey(cv);

	auto setStr = [&](const std::string& valueName, const std::string& value) {
		std::vector<uint8_t> bytes(value.begin(), value.end());
		bytes.push_back(0);
		// Store the string as REG_SZ.
		SetValue(cv, valueName, 1, bytes);
	};
	setStr("ProductName", "Windows 10 Pro");
	setStr("CurrentBuild", "19045");
	setStr("CurrentVersion", "6.3");
}

/**
 * @brief Creates a normalized registry key if it does not exist.
 * @param path Key path to create.
 * @return True if the normalized path is nonempty.
 */
bool VirtualRegistry::CreateKey(const std::string& path) {
	std::string key = Normalize(path);
	if (key.empty()) return false;
	if (!hive.contains(key)) hive[key] = { {"values", nlohmann::json::object()} };
	return true;
}

/**
 * @brief Deletes a single registry key.
 * @param path Key path to delete.
 * @return True if the key existed.
 */
bool VirtualRegistry::DeleteKey(const std::string& path) {
	return hive.erase(Normalize(path)) > 0;
}

/**
 * @brief Checks whether a registry key exists.
 * @param path Key path to look up.
 * @return True if the key exists.
 */
bool VirtualRegistry::KeyExists(const std::string& path) const {
	return hive.contains(Normalize(path));
}

/**
 * @brief Reads a value from a registry key.
 * @param keyPath Path of the containing key.
 * @param valueName Name of the value.
 * @param outType Receives the value type on success.
 * @param outData Receives the decoded value bytes on success.
 * @return True if the value was found.
 */
bool VirtualRegistry::QueryValue(const std::string& keyPath, const std::string& valueName, uint32_t& outType, std::vector<uint8_t>& outData) const {
	std::string key = Normalize(keyPath);
	auto keyIt = hive.find(key);
	if (keyIt == hive.end() || !keyIt->is_object()) return false;

	auto valuesIt = keyIt->find("values");
	if (valuesIt == keyIt->end() || !valuesIt->is_object()) return false;

	std::string upperName = ToUpper(valueName);
	auto valIt = valuesIt->find(upperName);
	if (valIt == valuesIt->end() || !valIt->is_object()) return false;

	outType = valIt->value("type", 0u);
	outData = HexToBytes(valIt->value("data", ""));
	return true;
}

/**
 * @brief Stores a value in an existing registry key.
 * @param keyPath Path of the containing key.
 * @param valueName Name of the value.
 * @param type Registry value type.
 * @param data Value bytes to store.
 * @return True if the key exists and accepts the value.
 */
bool VirtualRegistry::SetValue(const std::string& keyPath, const std::string& valueName, uint32_t type, const std::vector<uint8_t>& data) {
	std::string key = Normalize(keyPath);
	auto keyIt = hive.find(key);
	if (keyIt == hive.end() || !keyIt->is_object()) return false;
	if (!keyIt->contains("values") || !(*keyIt)["values"].is_object())
		(*keyIt)["values"] = nlohmann::json::object();
	(*keyIt)["values"][ToUpper(valueName)] = { {"name", valueName}, {"type", type}, {"data", BytesToHex(data)} };
	return true;
}

/**
 * @brief Deletes a key and all descendant keys.
 * @param path Root key path to delete.
 * @return True if at least one key was removed.
 */
bool VirtualRegistry::DeleteTree(const std::string& path) {
	std::string key = Normalize(path);
	std::string prefix = key + "\\";
	bool removed = hive.erase(key) > 0;

	for (auto it = hive.begin(); it != hive.end();) {
		if (it.key().rfind(prefix, 0) == 0) {
			it = hive.erase(it);
			removed = true;
		} else {
			++it;
		}
	}
	return removed;
}

/**
 * @brief Deletes a value from a registry key.
 * @param keyPath Path of the containing key.
 * @param valueName Name of the value to delete.
 * @return True if the value was removed.
 */
bool VirtualRegistry::DeleteValue(const std::string& keyPath, const std::string& valueName) {
	std::string key = Normalize(keyPath);
	auto keyIt = hive.find(key);
	if (keyIt == hive.end() || !keyIt->is_object()) return false;
	auto valuesIt = keyIt->find("values");
	if (valuesIt == keyIt->end() || !valuesIt->is_object()) return false;
	return valuesIt->erase(ToUpper(valueName)) > 0;
}

/**
 * @brief Lists the immediate subkeys of a registry path.
 * @param keyPath Parent key path.
 * @return Sorted normalized subkey names.
 */
std::vector<std::string> VirtualRegistry::GetSubKeyNames(const std::string& keyPath) const {
	std::string key = Normalize(keyPath);
	std::string prefix = key + "\\";
	std::vector<std::string> names;
	for (auto it = hive.begin(); it != hive.end(); ++it) {
		const std::string& candidate = it.key();
		if (candidate.rfind(prefix, 0) != 0) continue;
		std::string rest = candidate.substr(prefix.size());
		if (rest.find('\\') != std::string::npos) continue;
		names.push_back(rest);
	}
	std::sort(names.begin(), names.end());
	return names;
}

/**
 * @brief Lists value names stored under a registry key.
 * @param keyPath Key path to inspect.
 * @return Sorted value names.
 */
std::vector<std::string> VirtualRegistry::GetValueNames(const std::string& keyPath) const {
	std::string key = Normalize(keyPath);
	auto keyIt = hive.find(key);
	std::vector<std::string> names;
	if (keyIt == hive.end() || !keyIt->is_object()) return names;

	auto valuesIt = keyIt->find("values");
	if (valuesIt == keyIt->end() || !valuesIt->is_object()) return names;
	for (auto it = valuesIt->begin(); it != valuesIt->end(); ++it) {
		names.push_back(it.value().is_object() ? it.value().value("name", it.key()) : it.key());
	}
	std::sort(names.begin(), names.end());
	return names;
}

/**
 * @brief Retrieves a subkey name by its sorted index.
 * @param keyPath Parent key path.
 * @param index Zero-based index into the sorted names.
 * @param outName Receives the subkey name on success.
 * @return True if the index exists.
 */
bool VirtualRegistry::EnumKey(const std::string& keyPath, uint32_t index, std::string& outName) const {
	std::vector<std::string> names = GetSubKeyNames(keyPath);
	if (index >= names.size()) return false;
	outName = names[index];
	return true;
}

/**
 * @brief Retrieves a registry value by its sorted name index.
 * @param keyPath Path of the containing key.
 * @param index Zero-based index into the sorted names.
 * @param outName Receives the value name when the index exists.
 * @param outType Receives the value type on success.
 * @param outData Receives the value bytes on success.
 * @return True if the indexed value was read.
 */
bool VirtualRegistry::EnumValue(const std::string& keyPath, uint32_t index, std::string& outName, uint32_t& outType, std::vector<uint8_t>& outData) const {
	std::vector<std::string> names = GetValueNames(keyPath);
	if (index >= names.size()) return false;
	outName = names[index];
	return QueryValue(keyPath, outName, outType, outData);
}

/**
 * @brief Copies a key, its values, and its descendants to another path.
 * @param srcPath Source key path.
 * @param destPath Destination key path.
 * @return True if the source key exists.
 */
bool VirtualRegistry::CopyTree(const std::string& srcPath, const std::string& destPath) {
	std::string srcKey = Normalize(srcPath);
	std::string destKey = Normalize(destPath);
	if (!hive.contains(srcKey)) return false;

	std::string prefix = srcKey + "\\";

	// Snapshot matching descendants before mutating the hive, since inserting new keys below
	// would invalidate iterators into the container being walked
	std::vector<std::pair<std::string, nlohmann::json>> descendants;
	for (auto it = hive.begin(); it != hive.end(); ++it) {
		const std::string& candidate = it.key();
		if (candidate.rfind(prefix, 0) != 0) continue;
		const auto& values = (it.value().is_object() && it.value().contains("values") && it.value()["values"].is_object())
			? it.value()["values"]
			: nlohmann::json::object();
		descendants.emplace_back(candidate.substr(prefix.size()), values);
	}

	CreateKey(destPath);
	if (hive[srcKey].is_object() && hive[srcKey].contains("values") && hive[srcKey]["values"].is_object())
		hive[destKey]["values"] = hive[srcKey]["values"];

	for (const auto& [relative, values] : descendants) {
		CreateKey(destKey + "\\" + relative);
		hive[destKey + "\\" + relative]["values"] = values;
	}
	return true;
}
