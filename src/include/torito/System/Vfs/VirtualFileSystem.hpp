#ifndef VIRTUALFILESYSTEM_HPP
#define VIRTUALFILESYSTEM_HPP

#include <torito/Core/Common.hpp>
#include <filesystem>

/**
 * @class WindowsSystem
 * @brief Coordinates emulated Windows processes.
 */
class WindowsSystem;

/**
 * @struct MemoryFile
 * @brief One guest-visible file's contents, held entirely in host RAM.
 */
struct MemoryFile {
	std::vector<uint8_t> content;			///< Full file bytes as the guest currently sees them; grown on write, seeded from host disk on first open
	bool isOpen = false;					///< Is a guest file handle currently open against this record. Cleared by CloseMemoryFile, which keeps `content` so a later reopen observes the guest's own writes
	uint64_t position = 0;					///< Current read/write offset into `content`, advanced by reads/writes and set by SetFilePointer/SetFilePointerEx. May legally exceed content.size(): a seek past the end is valid and the gap is zero-filled on the next write, exactly like a real sparse write
};

/**
 * @struct VirtualDirectoryEntry
 * @brief One child of a virtual directory as VirtualFileSystem::ListDirectory reports it, used to answer FindFirstFile/FindNextFile enumeration.
 */
struct VirtualDirectoryEntry {
	uint32_t attributes = 0;	///< Windows file attributes for the entry (FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, ...)
	std::string name;			///< Base name only (e.g. "kernel32.dll"), never a full path — matches WIN32_FIND_DATA::cFileName
	uint64_t size = 0;			///< File size in bytes as the guest currently sees it; always 0 for a directory
};

/**
 * @struct FileTimestamps
 * @brief One path's creation/access/write timestamps, as FILETIME ticks (100ns intervals since 1601-01-01).
 */
struct FileTimestamps {
	uint64_t creationTime = 0;		///< FILETIME ticks this path was created
	uint64_t lastAccessTime = 0;	///< FILETIME ticks this path was last read
	uint64_t lastWriteTime = 0;	///< FILETIME ticks this path was last written
};

/**
 * @class VirtualFileSystem
 * @brief Represents a virtual file system.
 */
class TORITO_API VirtualFileSystem {
	friend class WindowsSystem;
	friend class WindowsProcess;

private:
	std::filesystem::path basePath;		///< Host directory the whole VFS resolves under, validated/resolved once at construction. Never re-read per call: a base that moves mid-run would silently shift GetRealPath/GetVirtualPath out of sync with each other
	std::filesystem::path ownedTempRoot;	///< Non-empty only when this VirtualFileSystem created and owns an isolated temporary directory, removed in ~VirtualFileSystem()
	std::string currentDirectory;			///< The current directory in the virtual file system
	std::set<std::string> deletedPaths;		///< Tombstones for paths the guest deleted (DeleteFile, MoveFile's source, RemoveDirectory), keyed by the resolved real path. A delete has to stick even when a real host file still exists behind that path, so every existence/attribute/enumeration query consults this first and the host is never consulted again for a tombstoned path
	std::set<std::string> directories;		///< Every directory the guest can see, keyed by the resolved real path. Populated by CreateDirectoryEntry and by importing a real host directory's children the first time it is enumerated; nothing here corresponds to a directory created on host disk
	std::set<std::string> listedDirectories;	///< Real paths of directories whose host children have already been imported into the in-memory model. Marks the model authoritative for that directory, so a guest's later create/delete inside it is never overwritten by re-listing host disk
	std::map<std::string, MemoryFile> memoryFiles;	///< In-memory contents of every file the guest has opened, keyed by the resolved real path. This is the only backing store for guest file I/O; nothing here is ever written back to host disk
	std::map<std::string, uint32_t> pathAttributes;	///< Windows file attributes per resolved real path, as CreateFile/CreateDirectory/SetFileAttributes set them and GetFileAttributes/FindFirstFile read them back. A path missing from here falls back to a single host stat (see GetAttributes); a path present here never consults host disk again
	std::map<std::string, FileTimestamps> pathTimestamps;	///< Creation/access/write FILETIME ticks per resolved real path, as GetFileTime/SetFileTime and the Nt* file-information calls set and read them back. Lazily materialized to "now" on first query, kept in step with pathAttributes at every create/copy/move/delete site
	char virtualDriveLetter;				///< The drive letter for the virtual file system

	/**
	 * @brief Registers every ancestor of a path, up to (but excluding) the VFS root, as a directory in the in-memory model.
	 * @param realPath The resolved real path whose ancestors should be registered.
	 */
	void EnsureParentDirectories(const std::string& realPath);

	/**
	 * @brief Checks whether a path is hidden from the guest by a tombstone — its own, or one on any ancestor directory.
	 * @param realPath The normalized real path to check.
	 * @return True if the path is tombstoned directly or by an ancestor, false otherwise.
	 */
	[[nodiscard]] bool IsDeleted(const std::string& realPath) const;

	/**
	 * @brief Checks if a given path is a relative path in the virtual file system.
	 * @param path The path to check.
	 * @return True if the path is a relative path, false otherwise.
	 */
	[[nodiscard]] bool IsRelativePath(const std::string& path) const;

	/**
	 * @brief Lifts the tombstone on a path the guest is creating again, first pushing the state that tombstone stood for down onto the children it was hiding (see TombstoneChildren).
	 * @param realPath The resolved real path whose tombstone should be lifted.
	 * @param exemptPath A child of realPath that must stay visible (the path currently being created), or an empty string when there is none.
	 */
	void LiftTombstone(const std::string& realPath, const std::string& exemptPath);

	/**
	 * @brief Normalizes a resolved real path into the exact key form every in-memory store uses: trailing separators stripped, so "…/C/Windows/" and "…/C/Windows" are one entry.
	 * @param realPath The resolved real path to normalize.
	 * @return The normalized key.
	 */
	[[nodiscard]] std::string NormalizePath(const std::string& realPath) const;

	/**
	 * @brief Records an explicit tombstone for every direct child of a directory — the children known to the in-memory model and the real host children behind it — so the subtree stays deleted per path instead of only by inference from an ancestor tombstone that can later be lifted.
	 * @param realPath The resolved real path of the directory whose children to tombstone.
	 * @param exemptPath A child that must stay visible (the path currently being created), or an empty string when there is none.
	 */
	void TombstoneChildren(const std::string& realPath, const std::string& exemptPath);

	/**
	 * @brief Returns a deterministic quarantined path under basePath for rejected traversal/escape inputs.
	 * @param rawInput The rejected path.
	 * @return The quarantined path.
	 */
	[[nodiscard]] std::string MakeBlockedPath(const std::string& rawInput) const;

	/**
	 * @brief Picks the stored spelling of a child name, compared without regard to ASCII case as Windows does.
	 * @param parent The host directory holding the child.
	 * @param name The child name as the guest spelled it.
	 * @return The exact name if it exists, else the lowest byte-ordered match (in-memory model before host), else name unchanged.
	 */
	[[nodiscard]] std::string MatchName(const std::filesystem::path& parent, const std::string& name) const;

	/**
	 * @brief Rewrites each component of a path under the VFS root to the spelling that already exists.
	 * @param candidate A lexically normal host path under the VFS root.
	 * @return The path with existing components respelled; unknown components are kept as given.
	 */
	[[nodiscard]] std::filesystem::path ResolveCase(const std::filesystem::path& candidate) const;

	/**
	 * @brief Verifies that a path stays under basePath, including through symlinks.
	 * @param candidate The path to check.
	 * @return True if the path is safe.
	 */
	[[nodiscard]] bool IsSafeResolvedPath(const std::filesystem::path& candidate) const;

public:

	/**
	 * @brief Constructs a VirtualFileSystem rooted at an explicit host directory or an isolated per-instance temporary directory.
	 * @param driveLetter The drive letter to use for the virtual file system (e.g., 'C').
	 * @param rootPath Explicit host directory for the VFS root; must be non-empty unless useTemporaryRoot is true.
	 * @param useTemporaryRoot When true and rootPath is empty, creates a unique per-instance temporary directory owned by this VirtualFileSystem.
	 * @param createIfMissing When true and rootPath is non-empty but does not exist yet, creates it.
	 */
	VirtualFileSystem(char driveLetter, const std::filesystem::path& rootPath, bool useTemporaryRoot = false, bool createIfMissing = false);

	/**
	 * @brief Destroys the VirtualFileSystem and removes any engine-owned temporary root directory.
	 */
	~VirtualFileSystem();

	/**
	 * @brief Disallows copying the file system.
	 * @param other The file system to copy.
	 */
	VirtualFileSystem(const VirtualFileSystem&) = delete;

	/**
	 * @brief Disallows copy assignment.
	 * @param other The file system to copy.
	 * @return This file system.
	 */
	VirtualFileSystem& operator=(const VirtualFileSystem&) = delete;

	/**
	 * @brief Moves ownership from another file system.
	 * @param other The file system to move.
	 */
	VirtualFileSystem(VirtualFileSystem&& other) noexcept;

	/**
	 * @brief Moves ownership from another file system.
	 * @param other The file system to move.
	 * @return This file system.
	 */
	VirtualFileSystem& operator=(VirtualFileSystem&& other) noexcept;

	/**
	 * @brief Returns the resolved host root directory backing this VirtualFileSystem.
	 * @return The host root directory.
	 */
	[[nodiscard]] const std::filesystem::path& GetBasePath() const { return basePath; }

	/**
	 * @brief Checks whether this file system owns its temporary root.
	 * @return True if the temporary root is owned.
	 */
	[[nodiscard]] bool OwnsRootDirectory() const { return !ownedTempRoot.empty(); }

	/**
	 * @brief Checks whether a path is quarantined or resolves outside the root.
	 * @param realPath The resolved path to check.
	 * @return True if the path is blocked.
	 */
	[[nodiscard]] bool IsBlockedPath(const std::string& realPath) const;

	/**
	 * @brief Marks the in-memory record for a path as no longer having an open guest handle.
	 * @param realPath The resolved real path identifying the record.
	 */
	void CloseMemoryFile(const std::string& realPath);

	/**
	 * @brief Duplicates a file's in-memory record under a second path (CopyFile semantics).
	 * @param sourceRealPath The resolved real path of the file to copy.
	 * @param destinationRealPath The resolved real path the copy is created under.
	 * @return True if the copy was made, false if the source is not visible to the guest.
	 */
	bool CopyFileEntry(const std::string& sourceRealPath, const std::string& destinationRealPath);

	/**
	 * @brief Creates a directory in the in-memory model, clearing any tombstone left by an earlier RemoveDirectory/DeleteFile on the same path.
	 * @param realPath The resolved real path of the directory to create.
	 * @return True if the directory was created, false if it already existed.
	 */
	bool CreateDirectoryEntry(const std::string& realPath);

	/**
	 * @brief Deletes a file from the in-memory model and tombstones its path, so a later open cannot reseed the record from a real host file that still exists behind it — a guest's delete has to stay deleted even though the host copy is deliberately untouched.
	 * @param realPath The resolved real path of the file to delete.
	 * @return True if the file was visible to the guest and is now deleted, false otherwise.
	 */
	bool DeleteFileEntry(const std::string& realPath);

	/**
	 * @brief Checks whether a directory is visible to the guest, either because it exists in the in-memory model or because it exists on host disk and has not been tombstoned.
	 * @param realPath The resolved real path to check.
	 * @return True if the directory exists from the guest's point of view, false otherwise.
	 */
	[[nodiscard]] bool DirectoryExists(const std::string& realPath) const;

	/**
	 * @brief Checks whether a path is visible to the guest, either because it already has an in-memory record or because it exists on host disk and would be seeded from it.
	 * @param realPath The resolved real path to check.
	 * @return True if the path exists from the guest's point of view, false otherwise.
	 */
	[[nodiscard]] bool FileExists(const std::string& realPath) const;

	/**
	 * @brief Retrieves the Windows file attributes for a path.
	 * @param realPath The resolved real path to query.
	 * @return The attribute mask, or 0xFFFFFFFF (INVALID_FILE_ATTRIBUTES) if the path is not visible to the guest.
	 */
	[[nodiscard]] uint32_t GetAttributes(const std::string& realPath) const;

	/**
	 * @brief Retrieves the in-memory record for a path, if one has ever been opened.
	 * @param realPath The resolved real path identifying the record.
	 * @return A pointer to the record, or nullptr if the path has no in-memory record.
	 */
	MemoryFile* GetMemoryFile(const std::string& realPath);

	/**
	 * @brief Retrieves the creation/access/write timestamps for a path, lazily materializing them to "now" on first query.
	 * @param realPath The resolved real path to query.
	 * @return The path's FileTimestamps.
	 */
	FileTimestamps GetTimestamps(const std::string& realPath);

	/**
	 * @brief Converts a virtual path in the virtual file system to a real file system path.
	 * @param virtualPath The virtual path in the virtual file system.
	 * @return The corresponding real file system path.
	 */
	[[nodiscard]] std::string GetRealPath(const std::string& virtualPath) const;

	/**
	 * @brief Converts a real file system path to a virtual path in the virtual file system.
	 * @param path The real file system path.
	 * @return The corresponding virtual path in the virtual file system.
	 */
	[[nodiscard]] std::string GetVirtualPath(const std::string& path) const;

	/**
	 * @brief Enumerates the children of a directory as the guest sees them.
	 * @param realPath The resolved real path of the directory to enumerate.
	 * @return Every child entry, or an empty vector if the directory is not visible to the guest.
	 */
	std::vector<VirtualDirectoryEntry> ListDirectory(const std::string& realPath);

	/**
	 * @brief Moves a file's in-memory record to a second path (MoveFile semantics): the destination gains the source's contents and attributes, and the source is deleted and tombstoned.
	 * @param sourceRealPath The resolved real path of the file to move.
	 * @param destinationRealPath The resolved real path the record is moved to.
	 * @return True if the move was made, false if the source is not visible to the guest.
	 */
	bool MoveFileEntry(const std::string& sourceRealPath, const std::string& destinationRealPath);

	/**
	 * @brief Opens (creating on first use) the in-memory record for a path and rewinds it to offset zero.
	 * @param realPath The resolved real path identifying the record.
	 * @param truncate True to discard any existing contents (CREATE_ALWAYS / TRUNCATE_EXISTING semantics), which also skips the host disk read entirely.
	 * @return A reference to the opened record.
	 */
	MemoryFile& OpenMemoryFile(const std::string& realPath, bool truncate);

	/**
	 * @brief Removes a directory from the in-memory model and tombstones its path, so a real host directory still sitting behind it is not seen again.
	 * @param realPath The resolved real path of the directory to remove.
	 * @return True if the directory was visible to the guest and is now removed, false otherwise.
	 */
	bool RemoveDirectoryEntry(const std::string& realPath);

	/**
	 * @brief Discards every in-memory file record.
	 */
	void ResetMemoryFiles();

	/**
	 * @brief Sets the Windows file attributes recorded for a path (SetFileAttributes semantics).
	 * @param realPath The resolved real path to set attributes on.
	 * @param attributes The attribute mask to record.
	 */
	void SetAttributes(const std::string& realPath, uint32_t attributes);

	/**
	 * @brief Sets the current directory in the virtual file system.
	 * @param path The virtual path to set as the current directory in the virtual file system.
	 */
	void SetCurrentDir(const std::string& path);

	/**
	 * @brief Merges the creation/access/write timestamps recorded for a path (SetFileTime semantics — a zero field leaves that timestamp unchanged).
	 * @param realPath The resolved real path to set timestamps on.
	 * @param timestamps The fields to merge in; a zero field is left untouched.
	 */
	void SetTimestamps(const std::string& realPath, const FileTimestamps& timestamps);
};

#endif
