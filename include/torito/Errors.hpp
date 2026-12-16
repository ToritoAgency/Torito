#ifndef TORITO_ERRORS_HPP
#define TORITO_ERRORS_HPP

#include <torito/Export.hpp>
#include <stdexcept>
#include <string>

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

/**
 * @enum ErrorCode
 * @brief Standardized error categories surfaced by Torito public SDK operations.
 */
enum class ErrorCode {
    None = 0,               ///< No error
    InvalidConfig,          ///< Invalid or incomplete EngineConfig / resource path
    InvalidArgument,        ///< Invalid parameter passed to a public SDK method
    BinaryLoadFailed,       ///< PE binary could not be opened, parsed, or mapped
    DriverLoadFailed,       ///< Kernel-mode driver (.sys) failed to load or initialize
    InvalidState,           ///< Operation called in an incompatible engine lifecycle state (e.g. snapshot while running)
    ExecutionFailed,        ///< Emulation or IOCTL dispatch failed
    SnapshotFailed,         ///< Snapshot capture or restore failed
    UnsupportedOperation,   ///< Requested operation is unsupported in standalone mode
    InternalError,          ///< Unexpected internal engine failure
};

/**
 * @class Exception
 * @brief Base exception class for Torito SDK errors, deriving from std::runtime_error.
 */
class TORITO_API Exception : public std::runtime_error {
private:
    ErrorCode code_; ///< Error category.

public:

    /**
     * @brief Constructs an exception with an error category and message.
     * @param code Error category.
     * @param message Error description.
     */
    Exception(ErrorCode code, const std::string& message)
        : std::runtime_error(message), code_(code) {}

    /**
     * @brief Retrieves the error category.
     * @return Error category.
     */
    [[nodiscard]] ErrorCode code() const noexcept { return code_; }
};

/**
 * @class ConfigError
 * @brief Thrown when engine configuration or explicit resource paths are invalid.
 * @note Invalid VFS root arguments may also propagate std::invalid_argument directly.
 */
class TORITO_API ConfigError : public Exception {
public:

    /**
     * @brief Constructs an exception with the supplied message.
     * @param message Error description.
     * @param code Error category.
     */
    explicit ConfigError(const std::string& message, ErrorCode code = ErrorCode::InvalidConfig)
        : Exception(code, message) {}
};

/**
 * @class LoadError
 * @brief Thrown when loading a PE executable or kernel driver fails.
 */
class TORITO_API LoadError : public Exception {
public:

    /**
     * @brief Constructs an exception with the supplied message.
     * @param message Error description.
     * @param code Error category.
     */
    explicit LoadError(const std::string& message, ErrorCode code = ErrorCode::BinaryLoadFailed)
        : Exception(code, message) {}
};

/**
 * @class ExecutionError
 * @brief Thrown when execution, stepping, or IOCTL dispatch fails or is called in an invalid state.
 */
class TORITO_API ExecutionError : public Exception {
public:

    /**
     * @brief Constructs an exception with the supplied message.
     * @param message Error description.
     * @param code Error category.
     */
    explicit ExecutionError(const std::string& message, ErrorCode code = ErrorCode::ExecutionFailed)
        : Exception(code, message) {}
};

/**
 * @class SnapshotError
 * @brief Thrown when snapshot capture or restoration fails (e.g. engine not paused).
 */
class TORITO_API SnapshotError : public Exception {
public:

    /**
     * @brief Constructs an exception with the supplied message.
     * @param message Error description.
     * @param code Error category.
     */
    explicit SnapshotError(const std::string& message, ErrorCode code = ErrorCode::SnapshotFailed)
        : Exception(code, message) {}
};

/**
 * @class UnsupportedOperationError
 * @brief Thrown when an operation is explicitly unsupported by the standalone engine.
 */
class TORITO_API UnsupportedOperationError : public Exception {
public:

    /**
     * @brief Constructs an exception with the supplied message.
     * @param message Error description.
     */
    explicit UnsupportedOperationError(const std::string& message)
        : Exception(ErrorCode::UnsupportedOperation, message) {}
};

}

#endif
