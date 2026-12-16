#ifndef TORITO_EVENTS_HPP
#define TORITO_EVENTS_HPP

#include <torito/Export.hpp>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

#define MAX_DISASM_LENGTH 128
#define MAX_OPCODE_LENGTH 16

/**
 * @enum LogLevel
 * @brief Severity and stream classification for engine log events.
 */
enum class LogLevel {
    CodeHook,               ///< Code hook log
    Debug,                  ///< Debug log
    Error,                  ///< Emulator crash/fault
    Fatal,                  ///< Unhandled crash/fault
    Info,                   ///< Environment setup/status
    InsnHook,               ///< Instruction hook log
    ProcScheduler,          ///< Process Scheduler
    Stderr,                 ///< Standard Error
    Stdout,                 ///< Standard Output
    SysScheduler,           ///< System Scheduler
    Trace,                  ///< Instruction level
    Warning,                ///< Something suspicious
};

/**
 * @enum Verbosity
 * @brief Console logger verbosity threshold.
 */
enum class Verbosity {
    Quiet,                  ///< Errors, Stderr, Stdout
    Normal,                 ///< Errors, Warnings, and Hooks
    Verbose,                ///< Everything + Environment Info
    Debug                   ///< Everything + Full Instruction Traces
};

/**
 * @brief Checks whether the verbosity permits a log level.
 * @param level Log level to check.
 * @param verbosity Console verbosity threshold.
 * @return True if the level should be emitted.
 */
inline bool ShouldLog(LogLevel level, Verbosity verbosity) {
    switch (verbosity) {
        case Verbosity::Quiet:
            return level == LogLevel::Error || level == LogLevel::Fatal ||
                   level == LogLevel::Stderr || level == LogLevel::Stdout;

        case Verbosity::Normal:
            return level == LogLevel::Error || level == LogLevel::Fatal ||
                   level == LogLevel::Stderr || level == LogLevel::Stdout ||
                   level == LogLevel::Warning || level == LogLevel::CodeHook ||
                   level == LogLevel::InsnHook;

        case Verbosity::Verbose:
            return level != LogLevel::Trace;

        case Verbosity::Debug:
        default:
            return true;
    }
}

/**
 * @brief Converts a log level to its name.
 * @param level Log level to convert.
 * @return The level name, or Unknown if unrecognized.
 */
inline std::string LogLevelToString(LogLevel level) {
    switch (level) {
        case LogLevel::CodeHook:        return "CodeHook";
        case LogLevel::Debug:           return "Debug";
        case LogLevel::Error:           return "Error";
        case LogLevel::Fatal:           return "Fatal";
        case LogLevel::Info:            return "Info";
        case LogLevel::InsnHook:        return "InsnHook";
        case LogLevel::ProcScheduler:   return "ProcScheduler";
        case LogLevel::Stderr:          return "Stderr";
        case LogLevel::Stdout:          return "Stdout";
        case LogLevel::SysScheduler:    return "SysScheduler";
        case LogLevel::Trace:           return "Trace";
        case LogLevel::Warning:         return "Warning";
        default:                        return "Unknown";
    }
}

/**
 * @struct FileData
 * @brief Metadata describing a file tracked in the virtual file system.
 */
struct FileData {
    std::string path;                               ///< Virtual path of the file inside the emulated guest
};

/**
 * @struct HandleData
 * @brief Metadata describing an open handle in the emulated system handle table.
 */
struct HandleData {
    uint64_t handle = 0;                            ///< Numeric handle value exposed to the guest
    std::string name;                               ///< Object or resource name associated with the handle
    std::string type;                               ///< Handle object type (e.g., "File", "Mutex", "Event")
};

/**
 * @struct InstructionData
 * @brief Disassembled instruction metadata returned by Engine::Disassemble().
 */
struct InstructionData {
    uint64_t address = 0;                           ///< Guest virtual address of the instruction
    std::string bytes;                              ///< Hex-encoded instruction bytes
    std::string mnemonic;                           ///< Disassembled instruction mnemonic
    std::string operands;                           ///< Disassembled instruction operands
    std::optional<uint64_t> targetAddress;          ///< Resolved call/jmp target (direct or dereferenced-indirect); unset if not a branch or unresolved
    std::optional<std::string> targetSymbol;        ///< Resolved "module!function" symbol for targetAddress; unset if targetAddress has no known export
};

/**
 * @enum ToritoEventType
 * @brief Event discriminator whose stable numeric values are append-only.
 */
enum ToritoEventType {
    EVENT_API_HOOK = 0,                             ///< Hooked Win32/NT API invocation log entry
    EVENT_BREAKPOINT_HIT = 1,                       ///< Execution paused at a code, API, or TLS callback breakpoint
    EVENT_LOG = 2,                                  ///< Engine status, diagnostic, or redirected guest stdout/stderr log entry
    EVENT_PROCESS_EXIT = 3,                         ///< Emulated process termination event
    EVENT_TELEMETRY = 4,                            ///< Structured behavioral telemetry event with JSON detail payload
    EVENT_UNKNOWN = 5,                              ///< Unclassified event
};

/**
 * @enum ToritoEventCategory
 * @brief Event category whose numeric values are consumed directly and must remain append-only.
 */
enum ToritoEventCategory {
    CATEGORY_NONE = 0,                              ///< Uncategorized / general diagnostic event
    CATEGORY_FILE = 1,                              ///< Filesystem operations and captured file artifacts
    CATEGORY_PROCESS = 2,                           ///< Process lifecycle and process-creation attempts
    CATEGORY_THREAD = 3,                            ///< Thread creation, scheduling, and termination
    CATEGORY_MODULE = 4,                            ///< PE loading, DLL resolution, and base relocations
    CATEGORY_MEMORY = 5,                            ///< Virtual memory allocations, protections, and captured memory dumps
    CATEGORY_HANDLE = 6,                            ///< Handle creation, duplication, and closure
    CATEGORY_REGISTRY = 7,                          ///< Virtual registry key and value operations
    CATEGORY_NETWORK = 8,                           ///< Winsock and network-related API activity
    CATEGORY_SYNC = 9,                              ///< Mutex, event, semaphore, and wait synchronization
    CATEGORY_ANTI_ANALYSIS = 10,                    ///< Debugger, timing, VM, and process-enumeration checks
    CATEGORY_SERVICE = 11,                          ///< Service Control Manager (SCM) operations
    CATEGORY_WINDOW = 12,                           ///< Window registration, creation, and message-loop telemetry (no pixel/GDI rendering)
};

/**
 * @enum ExecPhase
 * @brief Loader or runtime callback phase under which an instruction or API call executed.
 */
enum ExecPhase : uint8_t {
    EXEC_PHASE_NORMAL = 0,                          ///< Ordinary execution outside any loader-driven callback
    EXEC_PHASE_TLS_CALLBACK = 1,                    ///< Running inside a PE TLS callback (main executable or DLL)
    EXEC_PHASE_CRT_INIT = 2,                        ///< Running inside a CRT runtime DLL entry point (DLL_PROCESS_ATTACH/DETACH)
};

/**
 * @struct ToritoEvent
 * @brief Event payload delivered by the engine to consumer EventCallback handlers.
 */
struct ToritoEvent {
    uint64_t address = 0;                           ///< Guest virtual address associated with the event
    char description[256] = {};                     ///< Human-readable summary (UTF-8, null-terminated, truncated if longer)
    LogLevel logLevel = LogLevel::Info;             ///< Severity / stream classification of the event
    uint32_t processId = 0;                         ///< Emulated guest process ID (PID)
    uint32_t threadId = 0;                          ///< Emulated guest thread ID (TID)
    ToritoEventType type = EVENT_UNKNOWN;           ///< Event type discriminator
    ToritoEventCategory category = CATEGORY_NONE;   ///< Behavioral category (populated on EVENT_TELEMETRY and categorized EVENT_API_HOOK events)
    ExecPhase execPhase = EXEC_PHASE_NORMAL;        ///< Loader/callback execution phase when this event occurred
    uint8_t tlsReason = 0;                          ///< DLL_* reason code (meaningful when execPhase == EXEC_PHASE_TLS_CALLBACK)
    std::string detail;                             ///< Structured JSON payload (populated for EVENT_TELEMETRY)
    std::string callerModule;                       ///< Name of the module containing the call site (main EXE, loaded DLL, or "<dynamic>")
};

/**
 * @struct TraceFrame
 * @brief Single executed instruction frame delivered to consumer DisassemblyCallback handlers.
 */
struct TraceFrame {
    uint64_t address = 0;                           ///< Guest virtual address of the executed instruction
    char mnemonic[MAX_DISASM_LENGTH] = {};          ///< Disassembled mnemonic (null-terminated)
    uint32_t opcodeLength = 0;                      ///< Valid byte count in opcodes[] (up to MAX_OPCODE_LENGTH)
    uint8_t opcodes[MAX_OPCODE_LENGTH] = {};        ///< Raw instruction bytes
    char operands[MAX_DISASM_LENGTH] = {};          ///< Disassembled operand string (null-terminated)
    bool hasMemoryAddress = false;                  ///< True if the instruction has a memory operand resolved from pre-instruction state
    uint64_t memoryAddress = 0;                     ///< Resolved effective memory address (valid only when hasMemoryAddress is true)
    uint32_t processId = 0;                         ///< Emulated guest process ID (PID)
    uint32_t threadId = 0;                          ///< Emulated guest thread ID (TID)
    char moduleName[64] = {};                       ///< Name of the module owning `address` (main EXE, loaded DLL, or "<dynamic>")
    ExecPhase execPhase = EXEC_PHASE_NORMAL;        ///< Loader/callback execution phase for this instruction
    uint8_t tlsReason = 0;                          ///< DLL_* reason code (meaningful when execPhase == EXEC_PHASE_TLS_CALLBACK)
};

/**
 * @brief Consumer callback fired when an execution event or telemetry row occurs.
 */
using EventCallback = std::function<void(const ToritoEvent& event)>;

/**
 * @brief Consumer callback fired for instruction-level disassembly tracing.
 */
using DisassemblyCallback = std::function<void(const TraceFrame& frame)>;

/**
 * @brief Consumer callback delivering raw bytes for a captured memory dump.
 */
using DumpCallback = std::function<void(const char* dumpId, uint64_t address, const uint8_t* data, uint64_t size)>;

/**
 * @brief Host-supplied scanner callback (e.g. YARA) for the Lua yara_scan() binding.
 */
using YaraScanCallback = std::function<std::string(const uint8_t* data, uint64_t size)>;

/**
 * @brief Consumer callback delivering raw bytes for a captured file artifact.
 */
using FileCallback = std::function<void(const char* fileId, const char* virtualPath, const uint8_t* data, uint64_t size)>;

/**
 * @brief Alias for EventCallback.
 */
using FnEventCallback = EventCallback;

/**
 * @brief Alias for DisassemblyCallback.
 */
using FnDisassemblyCallback = DisassemblyCallback;

/**
 * @brief Alias for DumpCallback.
 */
using FnDumpCallback = DumpCallback;

/**
 * @brief Alias for YaraScanCallback.
 */
using FnYaraScanCallback = YaraScanCallback;

/**
 * @brief Alias for FileCallback.
 */
using FnFileCallback = FileCallback;

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

/**
 * @brief Alias for LogLevel.
 */
using LogLevel = ::LogLevel;

/**
 * @brief Alias for Verbosity.
 */
using Verbosity = ::Verbosity;

/**
 * @brief Alias for ToritoEvent.
 */
using Event = ::ToritoEvent;

/**
 * @brief Alias for ToritoEventType.
 */
using EventType = ::ToritoEventType;

/**
 * @brief Alias for ToritoEventCategory.
 */
using EventCategory = ::ToritoEventCategory;

/**
 * @brief Alias for ExecPhase.
 */
using ExecPhase = ::ExecPhase;

/**
 * @brief Alias for InstructionData.
 */
using InstructionData = ::InstructionData;

/**
 * @brief Alias for FileData.
 */
using FileData = ::FileData;

/**
 * @brief Alias for HandleData.
 */
using HandleData = ::HandleData;

/**
 * @brief Alias for TraceFrame.
 */
using TraceFrame = ::TraceFrame;

/**
 * @brief Alias for EventCallback.
 */
using EventCallback = ::EventCallback;

/**
 * @brief Alias for DisassemblyCallback.
 */
using DisassemblyCallback = ::DisassemblyCallback;

/**
 * @brief Alias for DumpCallback.
 */
using DumpCallback = ::DumpCallback;

/**
 * @brief Alias for YaraScanCallback.
 */
using YaraScanCallback = ::YaraScanCallback;

/**
 * @brief Alias for FileCallback.
 */
using FileCallback = ::FileCallback;

}

#endif
