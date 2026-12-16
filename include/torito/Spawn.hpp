#ifndef TORITO_SPAWN_HPP
#define TORITO_SPAWN_HPP

#include <torito/Export.hpp>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

/**
 * @struct SpawnRequest
 * @brief CreateProcess metadata reported before the standalone engine fails the request with ERROR_NOT_SUPPORTED.
 */
struct TORITO_API SpawnRequest {
    std::string api;                ///< Win32 API that triggered this request (e.g. "CreateProcessW")
    std::string applicationName;    ///< lpApplicationName passed by the caller, if any
    uint64_t callerRip = 0;         ///< Return address (call site) of the guest caller
    std::string commandLine;        ///< lpCommandLine passed by the caller, if any
    uint32_t creationFlags = 0;     ///< dwCreationFlags passed by the caller (recorded, not honored)
    std::string cwd;                ///< lpCurrentDirectory passed by the caller, if any
    std::vector<std::string> env;   ///< Parsed lpEnvironment block, one "KEY=VALUE" entry per string
    bool inheritHandles = false;    ///< bInheritHandles passed by the caller
    uint64_t timestampNs = 0;       ///< Host wall-clock timestamp when the request occurred, in nanoseconds
};

/**
 * @brief Optional callback invoked with a populated SpawnRequest whenever CreateProcessA/W fires.
 * @param request The captured process-creation request metadata.
 */
using SpawnReporter = std::function<void(const SpawnRequest& request)>;

}

#endif
