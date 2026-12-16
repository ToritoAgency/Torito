#include <torito/System/Vfs/VirtualFileSystem.hpp>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <random>
#include <stdexcept>
#include <unistd.h>
#include <torito/System/WindowsSystem.hpp>

/**
 * @namespace anonymous
 * @brief Holds VFS root and time helpers with internal linkage.
 */
namespace {
	constexpr const char* kBlockedTraversalPrefix = "blocked_traversal_attempt_";
	constexpr uint64_t kMaxHostSeedFileBytes = 256ULL * 1024 * 1024; ///< 256 MiB cap when seeding a VFS MemoryFile from host disk
	std::atomic<uint64_t> g_tempVfsCounter{ 0 };

	/**
	 * @struct ResolvedVfsRoot
	 * @brief Stores the resolved VFS root and any owned temporary root.
	 */
	struct ResolvedVfsRoot {
		std::filesystem::path basePath; ///< Resolved host root.
		std::filesystem::path ownedTempRoot; ///< Temporary root owned by the instance, if any.
	};

	/**
	 * @brief Validates an explicit VFS root directory or creates an isolated per-instance temporary root.
	 * @param rootPath Explicit host directory for the VFS root (may be empty if useTemporaryRoot is true).
	 * @param useTemporaryRoot Create a unique engine-owned temporary directory when rootPath is empty.
	 * @param createIfMissing Create rootPath (and parents) if it does not yet exist.
	 * @return The resolved basePath and (if created/owned) ownedTempRoot.
	 */
	ResolvedVfsRoot ResolveOrCreateBasePath(
		const std::filesystem::path& rootPath,
		bool useTemporaryRoot,
		bool createIfMissing) {
		if (!rootPath.empty()) {
			std::error_code ec;
			bool exists = std::filesystem::exists(rootPath, ec);
			if (ec) {
				throw std::invalid_argument(
					"VirtualFileSystem: failed to inspect vfsRoot \"" + rootPath.string() + "\": " + ec.message());
			}

			if (!exists) {
				if (!createIfMissing) {
					throw std::invalid_argument(
						"VirtualFileSystem: vfsRoot \"" + rootPath.string() + "\" does not exist.");
				}
				if (!std::filesystem::create_directories(rootPath, ec) && ec) {
					throw std::runtime_error(
						"VirtualFileSystem: failed to create vfsRoot \"" + rootPath.string() + "\": " + ec.message());
				}
			} else if (!std::filesystem::is_directory(rootPath, ec) || ec) {
				throw std::invalid_argument(
					"VirtualFileSystem: vfsRoot \"" + rootPath.string() + "\" is not a directory.");
			}

			std::filesystem::path canonical = std::filesystem::weakly_canonical(rootPath, ec);
			return { ec ? rootPath.lexically_normal() : canonical, {} };
		}

		if (!useTemporaryRoot) {
			throw std::invalid_argument(
				"VirtualFileSystem: vfsRoot must be set when useTemporaryVfsRoot is false.");
		}

		std::error_code ec;
		std::filesystem::path tempParent = std::filesystem::temp_directory_path(ec);
		if (ec || tempParent.empty()) {
			throw std::runtime_error(
				"VirtualFileSystem: failed to resolve host temp directory for temporary VFS root.");
		}

		std::random_device rd;
		std::mt19937_64 rng(rd());
		const long pid = static_cast<long>(::getpid());

		for (int attempt = 0; attempt < 64; ++attempt) {
			const uint64_t seq = g_tempVfsCounter.fetch_add(1, std::memory_order_relaxed);
			const uint64_t randVal = rng();
			std::filesystem::path candidate = tempParent /
				("torito-vfs-" + std::to_string(pid) + "-" + std::to_string(seq) + "-" + std::to_string(randVal));

			ec.clear();
			if (std::filesystem::create_directory(candidate, ec) && !ec) {
				std::filesystem::path canonical = std::filesystem::weakly_canonical(candidate, ec);
				std::filesystem::path resolved = ec ? candidate.lexically_normal() : canonical;
				return { resolved, resolved };
			}
		}

		throw std::runtime_error("VirtualFileSystem: exhausted attempts creating unique temporary VFS root.");
	}

	/**
	 * @brief Current host time as Windows FILETIME ticks (100ns intervals since 1601-01-01).
	 * @return The current tick count.
	 */
	uint64_t NowWindowsTicks() {
		auto duration = std::chrono::system_clock::now().time_since_epoch();
		auto nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(duration).count();
		return static_cast<uint64_t>(nanoseconds / 100) + 116444736000000000ULL;
	}
}

/**
 * @brief Registers every ancestor of a path, up to (but excluding) the VFS root, as a directory in the in-memory model.
 * @param realPath The resolved real path whose ancestors should be registered.
 */
void VirtualFileSystem::EnsureParentDirectories(const std::string& realPath) {
	std::filesystem::path child(NormalizePath(realPath));
	std::filesystem::path parent = child.parent_path();

	while (!parent.empty() && parent != basePath && parent != parent.root_path()) {
		std::string key = NormalizePath(parent.string());

		LiftTombstone(key, NormalizePath(child.string()));
		directories.insert(key);
		child = parent;
		parent = parent.parent_path();
	}
}

/**
 * @brief Checks whether a path is hidden from the guest by a tombstone — its own, or one on any ancestor directory.
 * @param realPath The normalized real path to check.
 * @return True if the path is tombstoned directly or by an ancestor, false otherwise.
 */
bool VirtualFileSystem::IsDeleted(const std::string& realPath) const {
	if (deletedPaths.empty())
		return false;

	std::filesystem::path path(realPath);
	while (!path.empty() && path != basePath && path != path.root_path()) {
		if (deletedPaths.find(NormalizePath(path.string())) != deletedPaths.end())
			return true;

		path = path.parent_path();
	}

	return false;
}

/**
 * @brief Checks if a given path is a relative path in the virtual file system.
 * @param path The path to check.
 * @return True if the path is a relative path, false otherwise.
 */
bool VirtualFileSystem::IsRelativePath(const std::string& path) const {
	// A path is considered relative if it does not start with a drive letter followed by ":\" or ":/"
	if (path.size() < 3)
		return true;

	return (path[1] != ':' || (path[2] != '\\' && path[2] != '/'));
}

/**
 * @brief Lifts the tombstone on a path the guest is creating again, first pushing the state that tombstone stood for down onto the children it was hiding (see TombstoneChildren).
 * @param realPath The resolved real path whose tombstone should be lifted.
 * @param exemptPath A child of realPath that must stay visible (the path currently being created), or an empty string when there is none.
 */
void VirtualFileSystem::LiftTombstone(const std::string& realPath, const std::string& exemptPath) {
	std::string key = NormalizePath(realPath);

	if (deletedPaths.erase(key) == 0)
		return;

	TombstoneChildren(key, exemptPath);
}

/**
 * @brief Normalizes a resolved real path into the exact key form every in-memory store uses: trailing separators stripped, so "…/C/Windows/" and "…/C/Windows" are one entry.
 * @param realPath The resolved real path to normalize.
 * @return The normalized key.
 */
std::string VirtualFileSystem::NormalizePath(const std::string& realPath) const {
	std::string key = realPath;

	while (key.size() > 1 && (key.back() == '/' || key.back() == '\\'))
		key.pop_back();

	return key;
}

/**
 * @brief Creates a reserved path representing rejected input.
 * @param rawInput Input used to derive the reserved path.
 * @return The reserved host path.
 */
std::string VirtualFileSystem::MakeBlockedPath(const std::string& rawInput) const {
	return (basePath / (std::string(kBlockedTraversalPrefix) + std::to_string(std::hash<std::string>{}(rawInput)))).string();
}

/**
 * @brief Checks that a resolved path and its existing symlinks remain inside the VFS root.
 * @param candidate Host path to check.
 * @return True if the path is safe to access.
 */
bool VirtualFileSystem::IsSafeResolvedPath(const std::filesystem::path& candidate) const {
	std::filesystem::path norm = candidate.lexically_normal();
	std::filesystem::path rel = norm.lexically_relative(basePath);
	if (rel.empty() || *rel.begin() == ".." || *rel.begin() == "." || norm == basePath)
		return false;

	std::filesystem::path checkPath = basePath;
	for (const auto& part : rel) {
		const std::string partStr = part.string();
		if (partStr.empty() || partStr == ".." || partStr.find('\0') != std::string::npos)
			return false;
		if (partStr.rfind(kBlockedTraversalPrefix, 0) == 0)
			return false;

		checkPath /= part;
		std::error_code stEc;
		std::filesystem::file_status st = std::filesystem::symlink_status(checkPath, stEc);
		if (stEc) {
			if (stEc == std::errc::no_such_file_or_directory)
				break; // Non-existent tail under an already-verified safe ancestor
			return false;
		}

		if (std::filesystem::is_symlink(st)) {
			std::error_code symEc;
			std::filesystem::path resolved = std::filesystem::weakly_canonical(checkPath, symEc);
			if (symEc)
				return false;

			std::filesystem::path symRel = resolved.lexically_relative(basePath);
			if (symRel.empty() || *symRel.begin() == ".." || *symRel.begin() == "." || resolved == basePath)
				return false;

			checkPath = resolved;
		}
	}

	return true;
}

/**
 * @brief Checks whether a host path is reserved or unsafe.
 * @param realPath Host path to check.
 * @return True if the path is blocked.
 */
bool VirtualFileSystem::IsBlockedPath(const std::string& realPath) const {
	std::string key = NormalizePath(realPath);
	if (key.empty())
		return true;

	std::filesystem::path p(key);
	if (p.filename().string().rfind(kBlockedTraversalPrefix, 0) == 0)
		return true;

	return !IsSafeResolvedPath(p);
}

/**
 * @brief Records an explicit tombstone for every direct child of a directory — the children known to the in-memory model and the real host children behind it — so the subtree stays deleted per path instead of only by inference from an ancestor tombstone that can later be lifted.
 * @param realPath The resolved real path of the directory whose children to tombstone.
 * @param exemptPath A child that must stay visible (the path currently being created), or an empty string when there is none.
 */
void VirtualFileSystem::TombstoneChildren(const std::string& realPath, const std::string& exemptPath) {
	std::string key = NormalizePath(realPath);
	if (IsBlockedPath(key))
		return;
	std::string prefix = key + static_cast<char>(std::filesystem::path::preferred_separator);

	auto tombstone = [&](const std::string& candidate) {
		if (candidate == key || candidate == exemptPath)
			return;
		if (candidate.compare(0, prefix.size(), prefix) != 0)
			return;
		// Direct children only — a deeper descendant is already covered by the tombstone its own
		// parent directory receives here
		if (NormalizePath(std::filesystem::path(candidate).parent_path().string()) != key)
			return;

		deletedPaths.insert(candidate);
	};

	for (auto it = directories.lower_bound(prefix); it != directories.end() && it->compare(0, prefix.size(), prefix) == 0; ++it)
		tombstone(*it);
	for (auto it = memoryFiles.lower_bound(prefix); it != memoryFiles.end() && it->first.compare(0, prefix.size(), prefix) == 0; ++it)
		tombstone(it->first);
	for (auto it = pathAttributes.lower_bound(prefix); it != pathAttributes.end() && it->first.compare(0, prefix.size(), prefix) == 0; ++it)
		tombstone(it->first);

	std::error_code ec;
	std::filesystem::directory_iterator hostChildren(key, ec);
	if (!ec) {
		for (const std::filesystem::directory_entry& hostEntry : hostChildren) {
			if (!IsSafeResolvedPath(hostEntry.path()))
				continue;
			tombstone(NormalizePath(hostEntry.path().string()));
		}
	}
}

/**
 * @brief Constructs the VirtualFileSystem object.
 * @param driveLetter The drive letter to use for the virtual file system (e.g., 'C').
 * @param rootPath Explicit host directory for the VFS root (or empty if useTemporaryRoot is true).
 * @param useTemporaryRoot Create an isolated temporary VFS root owned by this instance when rootPath is empty.
 * @param createIfMissing Create rootPath if it does not yet exist.
 */
VirtualFileSystem::VirtualFileSystem(char driveLetter, const std::filesystem::path& rootPath, bool useTemporaryRoot, bool createIfMissing)
	: currentDirectory(std::string(1, driveLetter) + ":\\"),
	  virtualDriveLetter(driveLetter) {
	ResolvedVfsRoot resolved = ResolveOrCreateBasePath(rootPath, useTemporaryRoot, createIfMissing);
	basePath = std::move(resolved.basePath);
	ownedTempRoot = std::move(resolved.ownedTempRoot);
}

/**
 * @brief Removes the temporary root owned by this instance.
 */
VirtualFileSystem::~VirtualFileSystem() {
	if (!ownedTempRoot.empty()) {
		std::error_code ec;
		std::filesystem::remove_all(ownedTempRoot, ec);
	}
}

/**
 * @brief Moves VFS state and temporary root ownership from another instance.
 * @param other Instance to move from.
 */
VirtualFileSystem::VirtualFileSystem(VirtualFileSystem&& other) noexcept
	: basePath(std::move(other.basePath)),
	  ownedTempRoot(std::move(other.ownedTempRoot)),
	  currentDirectory(std::move(other.currentDirectory)),
	  deletedPaths(std::move(other.deletedPaths)),
	  directories(std::move(other.directories)),
	  listedDirectories(std::move(other.listedDirectories)),
	  memoryFiles(std::move(other.memoryFiles)),
	  pathAttributes(std::move(other.pathAttributes)),
	  pathTimestamps(std::move(other.pathTimestamps)),
	  virtualDriveLetter(other.virtualDriveLetter) {
	other.ownedTempRoot.clear();
}

/**
 * @brief Replaces VFS state and transfers temporary root ownership.
 * @param other Instance to move from.
 * @return This instance.
 */
VirtualFileSystem& VirtualFileSystem::operator=(VirtualFileSystem&& other) noexcept {
	if (this != &other) {
		if (!ownedTempRoot.empty() && ownedTempRoot != other.ownedTempRoot) {
			std::error_code ec;
			std::filesystem::remove_all(ownedTempRoot, ec);
		}
		basePath = std::move(other.basePath);
		ownedTempRoot = std::move(other.ownedTempRoot);
		currentDirectory = std::move(other.currentDirectory);
		deletedPaths = std::move(other.deletedPaths);
		directories = std::move(other.directories);
		listedDirectories = std::move(other.listedDirectories);
		memoryFiles = std::move(other.memoryFiles);
		pathAttributes = std::move(other.pathAttributes);
		pathTimestamps = std::move(other.pathTimestamps);
		virtualDriveLetter = other.virtualDriveLetter;
		other.ownedTempRoot.clear();
	}
	return *this;
}

/**
 * @brief Marks the in-memory record for a path as no longer having an open guest handle.
 * @param realPath The resolved real path identifying the record.
 */
void VirtualFileSystem::CloseMemoryFile(const std::string& realPath) {
	auto it = memoryFiles.find(NormalizePath(realPath));
	if (it == memoryFiles.end())
		return;

	it->second.isOpen = false;
	it->second.position = 0;
}

/**
 * @brief Duplicates a file's in-memory record under a second path (CopyFile semantics).
 * @param sourceRealPath The resolved real path of the file to copy.
 * @param destinationRealPath The resolved real path the copy is created under.
 * @return True if the copy was made, false if the source is not visible to the guest.
 */
bool VirtualFileSystem::CopyFileEntry(const std::string& sourceRealPath, const std::string& destinationRealPath) {
	std::string source = NormalizePath(sourceRealPath);
	std::string destination = NormalizePath(destinationRealPath);

	if (IsBlockedPath(source) || IsBlockedPath(destination))
		return false;

	if (!FileExists(source))
		return false;

	std::vector<uint8_t> content;
	if (MemoryFile* existing = GetMemoryFile(source)) {
		content = existing->content;
	} else {
		content = OpenMemoryFile(source, false).content;
		CloseMemoryFile(source);
	}

	uint32_t sourceAttributes = GetAttributes(source);

	LiftTombstone(destination, std::string());
	EnsureParentDirectories(destination);

	MemoryFile& copy = memoryFiles[destination];
	copy.content = std::move(content);
	copy.isOpen = false;
	copy.position = 0;

	pathAttributes[destination] = sourceAttributes == INVALID_FILE_ATTRIBUTES ? FILE_ATTRIBUTE_NORMAL : sourceAttributes;
	uint64_t now = NowWindowsTicks();
	pathTimestamps[destination] = { now, now, now };

	return true;
}

/**
 * @brief Creates a directory in the in-memory model, clearing any tombstone left by an earlier RemoveDirectory/DeleteFile on the same path.
 * @param realPath The resolved real path of the directory to create.
 * @return True if the directory was created, false if it already existed.
 */
bool VirtualFileSystem::CreateDirectoryEntry(const std::string& realPath) {
	std::string key = NormalizePath(realPath);

	if (IsBlockedPath(key))
		return false;

	if (DirectoryExists(key) || FileExists(key))
		return false;

	LiftTombstone(key, std::string());
	directories.insert(key);
	pathAttributes[key] = FILE_ATTRIBUTE_DIRECTORY;
	uint64_t now = NowWindowsTicks();
	pathTimestamps[key] = { now, now, now };

	listedDirectories.insert(key);

	return true;
}

/**
 * @brief Deletes a file from the in-memory model and tombstones its path, so a later open cannot reseed the record from a real host file that still exists behind it — a guest's delete has to stay deleted even though the host copy is deliberately untouched.
 * @param realPath The resolved real path of the file to delete.
 * @return True if the file was visible to the guest and is now deleted, false otherwise.
 */
bool VirtualFileSystem::DeleteFileEntry(const std::string& realPath) {
	std::string key = NormalizePath(realPath);

	if (!FileExists(key))
		return false;

	memoryFiles.erase(key);
	pathAttributes.erase(key);
	pathTimestamps.erase(key);
	deletedPaths.insert(key);

	return true;
}

/**
 * @brief Checks whether a directory is visible to the guest, either because it exists in the in-memory model or because it exists on host disk and has not been tombstoned.
 * @param realPath The resolved real path to check.
 * @return True if the directory exists from the guest's point of view, false otherwise.
 */
bool VirtualFileSystem::DirectoryExists(const std::string& realPath) const {
	std::string key = NormalizePath(realPath);

	if (IsBlockedPath(key) || IsDeleted(key))
		return false;

	if (directories.find(key) != directories.end())
		return true;

	std::error_code ec;
	return std::filesystem::is_directory(key, ec) && !ec;
}

/**
 * @brief Checks whether a path is visible to the guest, either because it already has an in-memory record or because it exists on host disk and would be seeded from it.
 * @param realPath The resolved real path to check.
 * @return True if the path exists from the guest's point of view, false otherwise.
 */
bool VirtualFileSystem::FileExists(const std::string& realPath) const {
	std::string key = NormalizePath(realPath);

	// A tombstoned or blocked path is gone as far as the guest is concerned
	if (IsBlockedPath(key) || IsDeleted(key))
		return false;

	if (memoryFiles.find(key) != memoryFiles.end())
		return true;

	// A name imported from a host directory listing is known to exist without ever having been
	// opened, so it counts as visible before any content has been read for it
	if (auto it = pathAttributes.find(key); it != pathAttributes.end())
		return (it->second & FILE_ATTRIBUTE_DIRECTORY) == 0;

	std::error_code ec;
	return std::filesystem::is_regular_file(key, ec) && !ec;
}

/**
 * @brief Retrieves the Windows file attributes for a path.
 * @param realPath The resolved real path to query.
 * @return The attribute mask, or 0xFFFFFFFF (INVALID_FILE_ATTRIBUTES) if the path is not visible to the guest.
 */
uint32_t VirtualFileSystem::GetAttributes(const std::string& realPath) const {
	std::string key = NormalizePath(realPath);

	if (IsBlockedPath(key) || IsDeleted(key))
		return INVALID_FILE_ATTRIBUTES;

	if (auto it = pathAttributes.find(key); it != pathAttributes.end())
		return it->second;

	if (directories.find(key) != directories.end())
		return FILE_ATTRIBUTE_DIRECTORY;

	if (memoryFiles.find(key) != memoryFiles.end())
		return FILE_ATTRIBUTE_NORMAL;

	std::error_code ec;
	if (std::filesystem::is_directory(key, ec) && !ec)
		return FILE_ATTRIBUTE_DIRECTORY;

	ec.clear();
	if (std::filesystem::is_regular_file(key, ec) && !ec)
		return FILE_ATTRIBUTE_NORMAL;

	return INVALID_FILE_ATTRIBUTES;
}

/**
 * @brief Retrieves the in-memory record for a path, if one has ever been opened.
 * @param realPath The resolved real path identifying the record.
 * @return A pointer to the record, or nullptr if the path has no in-memory record.
 */
MemoryFile* VirtualFileSystem::GetMemoryFile(const std::string& realPath) {
	auto it = memoryFiles.find(NormalizePath(realPath));
	return it != memoryFiles.end() ? &it->second : nullptr;
}

/**
 * @brief Retrieves the creation/access/write timestamps for a path, lazily materializing them to "now" on first query.
 * @param realPath The resolved real path to query.
 * @return The path's FileTimestamps.
 */
FileTimestamps VirtualFileSystem::GetTimestamps(const std::string& realPath) {
	std::string key = NormalizePath(realPath);

	auto [it, inserted] = pathTimestamps.try_emplace(key);
	if (inserted) {
		uint64_t now = NowWindowsTicks();
		it->second = { now, now, now };
	}

	return it->second;
}

/**
 * @brief Converts a virtual path in the virtual file system to a real file system path.
 * @param virtualPath The virtual path in the virtual file system.
 * @return The corresponding real file system path.
 */
std::string VirtualFileSystem::GetRealPath(const std::string& virtualPath) const {
	for (unsigned char ch : virtualPath) {
		if (ch < 0x20 || ch == 0x7F) {
			return MakeBlockedPath(virtualPath);
		}
	}

	// Reject POSIX host-rooted paths outright so "/etc/passwd" or "<basePath>/..." can never bypass VFS prefixing.
	if (!virtualPath.empty() && virtualPath[0] == '/') {
		return MakeBlockedPath(virtualPath);
	}

	std::string fullPath = virtualPath;

	// Strip extended Win32/NT path prefixes (\\?\ or \??\) only when followed by a valid drive prefix X:\ or X:/
	if (fullPath.size() >= 7 &&
		(fullPath.rfind("\\\\?\\", 0) == 0 || fullPath.rfind("\\??\\", 0) == 0) &&
		std::isalpha(static_cast<unsigned char>(fullPath[4])) &&
		fullPath[5] == ':' &&
		(fullPath[6] == '\\' || fullPath[6] == '/')) {
		fullPath.erase(0, 4);
	} else if (fullPath.rfind("\\\\", 0) == 0 || fullPath.rfind("\\??\\", 0) == 0) {
		// Reject raw UNC / NT device paths from escaping into host namespace
		return MakeBlockedPath(virtualPath);
	}

	// Handle drive-relative paths (e.g. "C:subdir\file.txt" or "C:") vs drive-rooted vs ordinary relative paths
	if (fullPath.size() >= 2 &&
		std::isalpha(static_cast<unsigned char>(fullPath[0])) &&
		fullPath[1] == ':' &&
		(fullPath.size() == 2 || (fullPath[2] != '\\' && fullPath[2] != '/'))) {
		const char driveChar = static_cast<char>(std::toupper(static_cast<unsigned char>(fullPath[0])));
		const std::string rest = fullPath.substr(2);
		if (!currentDirectory.empty() &&
			std::toupper(static_cast<unsigned char>(currentDirectory[0])) == static_cast<unsigned char>(driveChar)) {
			std::string baseDir = currentDirectory;
			if (baseDir.back() != '\\' && baseDir.back() != '/')
				baseDir.push_back('\\');
			fullPath = baseDir + rest;
		} else {
			fullPath = std::string(1, driveChar) + ":\\" + rest;
		}
	} else if (!fullPath.empty() && fullPath[0] == '\\') {
		// Rooted on current drive (e.g. "\Windows\System32\ntdll.dll")
		const char driveChar = (!currentDirectory.empty() && std::isalpha(static_cast<unsigned char>(currentDirectory[0])))
			? currentDirectory[0]
			: virtualDriveLetter;
		fullPath = std::string(1, driveChar) + ":" + fullPath;
	} else if (IsRelativePath(fullPath)) {
		// Concatenate manually with '\' so POSIX std::filesystem::path::operator/ never treats an embedded '/' as root replacement
		std::string baseDir = currentDirectory;
		if (!baseDir.empty() && baseDir.back() != '\\' && baseDir.back() != '/')
			baseDir.push_back('\\');
		fullPath = baseDir + fullPath;
	}

	// Validate drive prefix and reject NTFS Alternate Data Streams (ADS) or stray colons anywhere past index 1
	if (fullPath.size() < 2 || !std::isalpha(static_cast<unsigned char>(fullPath[0])) || fullPath[1] != ':') {
		return MakeBlockedPath(virtualPath);
	}
	if (fullPath.find(':', 2) != std::string::npos) {
		return MakeBlockedPath(virtualPath);
	}

	std::string sanitized = fullPath;
	if (std::toupper(static_cast<unsigned char>(sanitized[0])) ==
		std::toupper(static_cast<unsigned char>(virtualDriveLetter))) {
		sanitized[0] = virtualDriveLetter;
	}
	sanitized.erase(1, 1); // "C:\payload.exe" -> "C\payload.exe"
	for (char& c : sanitized) {
		if (c == '\\') c = std::filesystem::path::preferred_separator;
	}

	const std::filesystem::path candidate = ResolveCase((basePath / sanitized).lexically_normal());
	if (!IsSafeResolvedPath(candidate)) {
		return MakeBlockedPath(fullPath);
	}

	return candidate.string();
}

/**
 * @brief Picks the stored spelling of a child name, compared without regard to ASCII case as Windows does.
 * @param parent The host directory holding the child.
 * @param name The child name as the guest spelled it.
 * @return The exact name if it exists, else the lowest byte-ordered match (in-memory model before host), else name unchanged.
 */
std::string VirtualFileSystem::MatchName(const std::filesystem::path& parent, const std::string& name) const {
	const std::string parentKey = NormalizePath(parent.string());
	const std::string prefix = parentKey + static_cast<char>(std::filesystem::path::preferred_separator);
	const std::string exact = prefix + name;

	std::error_code ec;
	if (memoryFiles.contains(exact) || directories.contains(exact) || pathAttributes.contains(exact) || deletedPaths.contains(exact) ||
		std::filesystem::exists(std::filesystem::symlink_status(exact, ec)))
		return name;

	// Never list a directory the guest is not allowed to reach
	if (parent != basePath && !IsSafeResolvedPath(parent))
		return name;

	std::string best;
	auto consider = [&](const std::string& candidate) {
		const bool same = std::equal(candidate.begin(), candidate.end(), name.begin(), name.end(), [](char a, char b) {
			return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
		});
		if (same && (best.empty() || candidate < best))
			best = candidate;
	};
	auto considerKey = [&](const std::string& key) {
		if (key.compare(0, prefix.size(), prefix) == 0)
			consider(key.substr(prefix.size(), key.find(std::filesystem::path::preferred_separator, prefix.size()) - prefix.size()));
	};

	for (const auto& [key, file] : memoryFiles) considerKey(key);
	for (const auto& [key, attributes] : pathAttributes) considerKey(key);
	for (const std::string& key : directories) considerKey(key);
	for (const std::string& key : deletedPaths) considerKey(key);

	if (best.empty()) {
		for (std::filesystem::directory_iterator it(parent, ec), end; !ec && it != end; it.increment(ec))
			consider(it->path().filename().string());
	}

	return best.empty() ? name : best;
}

/**
 * @brief Rewrites each component of a path under the VFS root to the spelling that already exists.
 * @param candidate A lexically normal host path under the VFS root.
 * @return The path with existing components respelled; unknown components are kept as given.
 */
std::filesystem::path VirtualFileSystem::ResolveCase(const std::filesystem::path& candidate) const {
	const std::filesystem::path relative = candidate.lexically_relative(basePath);
	if (relative.empty() || *relative.begin() == ".." || *relative.begin() == ".")
		return candidate;

	std::filesystem::path resolved = basePath;
	for (const std::filesystem::path& part : relative)
		resolved /= part.empty() ? std::string() : MatchName(resolved, part.string());

	return resolved;
}

/**
 * @brief Converts a real file system path to a virtual path in the virtual file system.
 * @param path The real file system path.
 * @return The corresponding virtual path in the virtual file system.
 */
std::string VirtualFileSystem::GetVirtualPath(const std::string& path) const {
	std::filesystem::path rel = std::filesystem::path(path).lexically_relative(basePath);
	auto it = rel.begin();
	if (it == rel.end() || *it == "..") return path; // Not under the VFS root at all — nothing sane to translate

	std::string virtualPath = it->string() + ":";
	for (++it; it != rel.end(); ++it) {
		virtualPath += "\\" + it->string();
	}
	return virtualPath;
}

/**
 * @brief Enumerates the children of a directory as the guest sees them.
 * @param realPath The resolved real path of the directory to enumerate.
 * @return Every child entry, or an empty vector if the directory is not visible to the guest.
 */
std::vector<VirtualDirectoryEntry> VirtualFileSystem::ListDirectory(const std::string& realPath) {
	std::string key = NormalizePath(realPath);

	if (!DirectoryExists(key))
		return {};

	directories.insert(key);

	// One-time host import. Guarded by listedDirectories so a directory the guest has since written
	// to is never re-listed: after this point the in-memory model is the whole truth for it
	if (listedDirectories.insert(key).second) {
		std::error_code ec;
		std::filesystem::directory_iterator it(key, ec);
		if (!ec) {
			for (const std::filesystem::directory_entry& hostEntry : it) {
				if (!IsSafeResolvedPath(hostEntry.path()))
					continue;
				std::string childKey = NormalizePath(hostEntry.path().string());

				if (IsDeleted(childKey))
					continue;
				if (pathAttributes.find(childKey) != pathAttributes.end())
					continue;

				std::error_code entryEc;
				if (hostEntry.is_directory(entryEc) && !entryEc) {
					directories.insert(childKey);
					pathAttributes[childKey] = FILE_ATTRIBUTE_DIRECTORY;
				} else if (hostEntry.is_regular_file(entryEc) && !entryEc) {
					pathAttributes[childKey] = FILE_ATTRIBUTE_NORMAL;
				}
			}
		}
	}

	std::map<std::string, VirtualDirectoryEntry> entries;

	auto addCandidate = [&](const std::string& candidate) {
		if (IsDeleted(candidate))
			return;

		std::filesystem::path path(candidate);
		if (NormalizePath(path.parent_path().string()) != key)
			return;

		VirtualDirectoryEntry entry;
		entry.attributes = GetAttributes(candidate);
		entry.name = path.filename().string();

		if (entry.attributes == INVALID_FILE_ATTRIBUTES || entry.name.empty())
			return;

		if ((entry.attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
			if (auto file = memoryFiles.find(candidate); file != memoryFiles.end()) {
				entry.size = static_cast<uint64_t>(file->second.content.size());
			} else {
				// Never opened, so the guest-visible size is still whatever the host file holds
				// This reads the size only — the bytes are still only ever read by OpenMemoryFile
				std::error_code ec;
				uintmax_t hostSize = std::filesystem::file_size(candidate, ec);
				entry.size = ec ? 0 : static_cast<uint64_t>(hostSize);
			}
		}

		entries[entry.name] = std::move(entry);
	};

	for (const auto& [path, attributes] : pathAttributes) addCandidate(path);
	for (const std::string& path : directories) addCandidate(path);
	for (const auto& [path, file] : memoryFiles) addCandidate(path);

	std::vector<VirtualDirectoryEntry> results;
	results.reserve(entries.size());
	for (auto& [name, entry] : entries) results.push_back(std::move(entry));

	return results;
}

/**
 * @brief Moves a file's in-memory record to a second path (MoveFile semantics): the destination gains the source's contents and attributes, and the source is deleted and tombstoned.
 * @param sourceRealPath The resolved real path of the file to move.
 * @param destinationRealPath The resolved real path the record is moved to.
 * @return True if the move was made, false if the source is not visible to the guest.
 */
bool VirtualFileSystem::MoveFileEntry(const std::string& sourceRealPath, const std::string& destinationRealPath) {
	std::string source = NormalizePath(sourceRealPath);
	std::string destination = NormalizePath(destinationRealPath);

	if (IsBlockedPath(source) || IsBlockedPath(destination))
		return false;

	if (source == destination)
		return FileExists(source) || DirectoryExists(source);

	if (FileExists(source)) {
		if (!CopyFileEntry(source, destination))
			return false;

		DeleteFileEntry(source);
		return true;
	}

	if (!DirectoryExists(source))
		return false;

	std::vector<std::string> pending{source};
	while (!pending.empty()) {
		std::string directory = pending.back();
		pending.pop_back();

		for (const VirtualDirectoryEntry& entry : ListDirectory(directory)) {
			if ((entry.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
				pending.push_back(NormalizePath((std::filesystem::path(directory) / entry.name).string()));
		}
	}

	std::string prefix = source + static_cast<char>(std::filesystem::path::preferred_separator);
	auto rebase = [&](const std::string& path, std::string& moved) {
		if (path == source) {
			moved = destination;
			return true;
		}
		if (path.compare(0, prefix.size(), prefix) != 0)
			return false;

		moved = destination + path.substr(source.size());
		return true;
	};

	std::set<std::string> movedDirectories;
	std::set<std::string> movedListedDirectories;
	std::map<std::string, uint32_t> movedAttributes;
	std::map<std::string, FileTimestamps> movedTimestamps;
	std::map<std::string, MemoryFile> movedFiles;

	for (auto it = directories.begin(); it != directories.end(); ) {
		std::string moved;
		if (rebase(*it, moved)) { movedDirectories.insert(moved); it = directories.erase(it); }
		else ++it;
	}
	for (auto it = listedDirectories.begin(); it != listedDirectories.end(); ) {
		std::string moved;
		if (rebase(*it, moved)) { movedListedDirectories.insert(moved); it = listedDirectories.erase(it); }
		else ++it;
	}
	for (auto it = pathAttributes.begin(); it != pathAttributes.end(); ) {
		std::string moved;
		if (rebase(it->first, moved)) { movedAttributes[moved] = it->second; it = pathAttributes.erase(it); }
		else ++it;
	}
	for (auto it = memoryFiles.begin(); it != memoryFiles.end(); ) {
		std::string moved;
		if (rebase(it->first, moved)) { movedFiles[moved] = std::move(it->second); it = memoryFiles.erase(it); }
		else ++it;
	}
	for (auto it = pathTimestamps.begin(); it != pathTimestamps.end(); ) {
		std::string moved;
		if (rebase(it->first, moved)) { movedTimestamps[moved] = it->second; it = pathTimestamps.erase(it); }
		else ++it;
	}

	LiftTombstone(destination, std::string());

	directories.insert(movedDirectories.begin(), movedDirectories.end());
	listedDirectories.insert(movedListedDirectories.begin(), movedListedDirectories.end());
	for (auto& [path, attributes] : movedAttributes) pathAttributes[path] = attributes;
	for (auto& [path, timestamps] : movedTimestamps) pathTimestamps[path] = timestamps;
	for (auto& [path, file] : movedFiles) memoryFiles[path] = std::move(file);

	// The whole old subtree is gone from the guest's view; tombstone its root so the real host
	// directory still sitting there can never be re-imported under the old name
	deletedPaths.insert(source);
	EnsureParentDirectories(destination);

	return true;
}

/**
 * @brief Opens (creating on first use) the in-memory record for a path and rewinds it to offset zero.
 * @param realPath The resolved real path identifying the record.
 * @param truncate True to discard any existing contents (CREATE_ALWAYS / TRUNCATE_EXISTING semantics), which also skips the host disk read entirely.
 * @return A reference to the opened record.
 */
MemoryFile& VirtualFileSystem::OpenMemoryFile(const std::string& realPath, bool truncate) {
	std::string key = NormalizePath(realPath);

	// A path the guest deleted is being created again. Lift the tombstone, but remember it was set:
	// seeding from host disk here would resurrect the very bytes the delete was supposed to remove
	bool tombstoned = IsDeleted(key);
	LiftTombstone(key, std::string());

	auto [it, inserted] = memoryFiles.try_emplace(key);
	MemoryFile& file = it->second;

	if (inserted) {
		EnsureParentDirectories(key);
		pathAttributes.emplace(key, FILE_ATTRIBUTE_NORMAL);
		uint64_t now = NowWindowsTicks();
		pathTimestamps.emplace(key, FileTimestamps{ now, now, now });
	}

	if (truncate || IsBlockedPath(key)) {
		file.content.clear();
		pathTimestamps[key].lastWriteTime = NowWindowsTicks();
	} else if (inserted && !tombstoned) {
		std::error_code ec;
		if (std::filesystem::is_regular_file(key, ec) && !ec) {
			std::ifstream in(key, std::ios::binary | std::ios::ate);
			if (in) {
				std::streamsize fileSize = in.tellg();
				if (fileSize > 0 && static_cast<uint64_t>(fileSize) <= kMaxHostSeedFileBytes) {
					in.seekg(0, std::ios::beg);
					file.content.resize(static_cast<size_t>(fileSize));
					in.read(reinterpret_cast<char*>(file.content.data()), fileSize);
					file.content.resize(static_cast<size_t>(in.gcount()));
				}
			}
		}
	}

	file.isOpen = true;
	file.position = 0;

	return file;
}

/**
 * @brief Removes a directory from the in-memory model and tombstones its path, so a real host directory still sitting behind it is not seen again.
 * @param realPath The resolved real path of the directory to remove.
 * @return True if the directory was visible to the guest and is now removed, false otherwise.
 */
bool VirtualFileSystem::RemoveDirectoryEntry(const std::string& realPath) {
	std::string key = NormalizePath(realPath);

	if (!DirectoryExists(key))
		return false;

	TombstoneChildren(key, std::string());

	std::string subtreeBegin = key + static_cast<char>(std::filesystem::path::preferred_separator);
	std::string subtreeEnd = key + static_cast<char>(std::filesystem::path::preferred_separator + 1);

	directories.erase(directories.lower_bound(subtreeBegin), directories.lower_bound(subtreeEnd));
	listedDirectories.erase(listedDirectories.lower_bound(subtreeBegin), listedDirectories.lower_bound(subtreeEnd));
	memoryFiles.erase(memoryFiles.lower_bound(subtreeBegin), memoryFiles.lower_bound(subtreeEnd));
	pathAttributes.erase(pathAttributes.lower_bound(subtreeBegin), pathAttributes.lower_bound(subtreeEnd));
	pathTimestamps.erase(pathTimestamps.lower_bound(subtreeBegin), pathTimestamps.lower_bound(subtreeEnd));

	directories.erase(key);
	pathAttributes.erase(key);
	pathTimestamps.erase(key);
	deletedPaths.insert(key);

	listedDirectories.insert(key);

	return true;
}

/**
 * @brief Discards every in-memory file record.
 */
void VirtualFileSystem::ResetMemoryFiles() {
	memoryFiles.clear();
}

/**
 * @brief Sets the Windows file attributes recorded for a path (SetFileAttributes semantics).
 * @param realPath The resolved real path to set attributes on.
 * @param attributes The attribute mask to record.
 */
void VirtualFileSystem::SetAttributes(const std::string& realPath, uint32_t attributes) {
	pathAttributes[NormalizePath(realPath)] = attributes;
}

/**
 * @brief Sets the current directory in the virtual file system.
 * @param path The virtual path to set as the current directory in the virtual file system.
 */
void VirtualFileSystem::SetCurrentDir(const std::string& path) {
	for (unsigned char ch : path) {
		if (ch < 0x20 || ch == 0x7F)
			return;
	}
	if (path.empty() || path[0] == '/')
		return;

	std::string resolvedReal = GetRealPath(path);
	if (IsBlockedPath(resolvedReal))
		return;

	std::string canonicalVirtual = GetVirtualPath(resolvedReal);
	if (!canonicalVirtual.empty() && canonicalVirtual.back() != '\\')
		canonicalVirtual.push_back('\\');
	currentDirectory = canonicalVirtual;
}

/**
 * @brief Merges the creation/access/write timestamps recorded for a path (SetFileTime semantics — a zero field leaves that timestamp unchanged).
 * @param realPath The resolved real path to set timestamps on.
 * @param timestamps The fields to merge in; a zero field is left untouched.
 */
void VirtualFileSystem::SetTimestamps(const std::string& realPath, const FileTimestamps& timestamps) {
	std::string key = NormalizePath(realPath);
	FileTimestamps& current = pathTimestamps[key];

	if (timestamps.creationTime != 0) current.creationTime = timestamps.creationTime;
	if (timestamps.lastAccessTime != 0) current.lastAccessTime = timestamps.lastAccessTime;
	if (timestamps.lastWriteTime != 0) current.lastWriteTime = timestamps.lastWriteTime;
}
