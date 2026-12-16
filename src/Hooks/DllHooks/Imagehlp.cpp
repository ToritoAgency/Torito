#include <torito/Hooks/DllHooks/Imagehlp.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @namespace
 * @brief PE checksum constants and helper.
 */
namespace {
	constexpr uint32_t kChecksumSuccess = 0;
	constexpr uint32_t kChecksumOpenFailure = 2;

	/**
	 * @brief Computes the Microsoft PE checksum algorithm over a byte buffer, treating the header's own checksum field as zero.
	 * @param bytes The full file contents.
	 * @param checksumFieldOffset Byte offset of the 4-byte CheckSum field to skip, or SIZE_MAX if the file is not a valid PE.
	 * @return The computed checksum, including the trailing "+ file size" step.
	 */
	uint32_t ComputePEChecksum(const std::vector<uint8_t>& bytes, size_t checksumFieldOffset) {
		uint64_t sum = 0;
		size_t wordCount = bytes.size() / 2;

		for (size_t i = 0; i < wordCount; ++i) {
			size_t offset = i * 2;
			uint16_t word = (offset == checksumFieldOffset || offset == checksumFieldOffset + 2)
				? 0 : static_cast<uint16_t>(bytes[offset] | (offset + 1 < bytes.size() ? bytes[offset + 1] << 8 : 0));

			sum += word;
			if (sum > 0xFFFFFFFFull) sum = (sum & 0xFFFFFFFFull) + (sum >> 32);
		}

		if (bytes.size() & 1) sum += bytes.back();

		sum = (sum & 0xFFFFu) + (sum >> 16);
		sum += (sum >> 16);
		sum &= 0xFFFFu;
		sum += bytes.size();

		return static_cast<uint32_t>(sum);
	}
}

/**
 * @brief Reports that image decoding is not implemented.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Imagehlp::DecodeImage(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_decodeImage")) return;
	proc.LogProcess(LogLevel::CodeHook, "DecodeImage(...) -> E_NOTIMPL", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), E_NOTIMPL);
}

/**
 * @brief Reports that extended image decoding is not implemented.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Imagehlp::DecodeImageEx(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_decodeImageEx")) return;
	proc.LogProcess(LogLevel::CodeHook, "DecodeImageEx(...) -> E_NOTIMPL", CATEGORY_ANTI_ANALYSIS);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), E_NOTIMPL);
}

/**
 * @brief Reads a virtual file and returns its PE header and computed checksums.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Imagehlp::MapFileAndCheckSumA(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_mapFileAndCheckSumA")) return;

	uint64_t filename = proc.GetFunctionArgument(0);
	uint64_t headerSumOut = proc.GetFunctionArgument(1);
	uint64_t checkSumOut = proc.GetFunctionArgument(2);

	std::string fileName = filename != 0 ? proc.ReadNullTerminatedString(filename) : "";
	VirtualFileSystem& vfs = proc.windowsSystem->systemInfo.vfs;
	std::string realPath = vfs.GetRealPath(fileName);

	uint32_t result = kChecksumOpenFailure;
	uint32_t headerSum = 0, checkSum = 0;

	if (vfs.FileExists(realPath)) {
		MemoryFile& file = vfs.OpenMemoryFile(realPath, false);
		std::vector<uint8_t> bytes = file.content;
		vfs.CloseMemoryFile(realPath);

		size_t checksumFieldOffset = SIZE_MAX;
		if (bytes.size() >= 0x40) {
			uint32_t e_lfanew = static_cast<uint32_t>(bytes[0x3C]) | (static_cast<uint32_t>(bytes[0x3D]) << 8) | (static_cast<uint32_t>(bytes[0x3E]) << 16) | (static_cast<uint32_t>(bytes[0x3F]) << 24);
			size_t candidate = static_cast<size_t>(e_lfanew) + 4 + 20 + 88; // Signature + FILE_HEADER + OptionalHeader.CheckSum offset
			if (bytes[0] == 'M' && bytes[1] == 'Z' && candidate + 4 <= bytes.size()) {
				checksumFieldOffset = candidate;
				headerSum = static_cast<uint32_t>(bytes[candidate]) | (static_cast<uint32_t>(bytes[candidate + 1]) << 8) | (static_cast<uint32_t>(bytes[candidate + 2]) << 16) | (static_cast<uint32_t>(bytes[candidate + 3]) << 24);
			}
		}

		checkSum = ComputePEChecksum(bytes, checksumFieldOffset);
		result = kChecksumSuccess;
	}

	if (headerSumOut != 0) proc.GetEngine()->WriteMemory<uint32_t>(headerSumOut, headerSum);
	if (checkSumOut != 0) proc.GetEngine()->WriteMemory<uint32_t>(checkSumOut, checkSum);

	proc.LogProcess(LogLevel::CodeHook, std::format("MapFileAndCheckSumA(Filename: 0x{:X} (\"{}\")) -> Result: {} (HeaderSum: 0x{:X}, CheckSum: 0x{:X})", filename, fileName, result, headerSum, checkSum), CATEGORY_FILE);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), result);
}
