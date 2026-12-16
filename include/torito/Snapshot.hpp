#ifndef TORITO_SNAPSHOT_HPP
#define TORITO_SNAPSHOT_HPP

#include <torito/Export.hpp>
#include <memory>

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

/**
 * @class Engine
 * @brief Public emulation engine.
 */
class Engine;

/**
 * @class Snapshot
 * @brief Opaque in-memory handle to captured registers, memory, VFS, handles, registry, and kernel state.
 */
class TORITO_API Snapshot {
public:

    /**
     * @struct Impl
     * @brief Internal state.
     */
    struct Impl;

    /**
     * @brief Creates an empty snapshot.
     */
    Snapshot() = default;

    /**
     * @brief Releases the snapshot handle.
     */
    ~Snapshot() = default;

    /**
     * @brief Copies a snapshot handle.
     * @param other Snapshot to copy.
     */
    Snapshot(const Snapshot&) = default;

    /**
     * @brief Copies a snapshot handle.
     * @param other Snapshot to copy.
     * @return This snapshot.
     */
    Snapshot& operator=(const Snapshot&) = default;

    /**
     * @brief Moves a snapshot handle.
     * @param other Snapshot to move.
     */
    Snapshot(Snapshot&&) noexcept = default;

    /**
     * @brief Moves a snapshot handle.
     * @param other Snapshot to move.
     * @return This snapshot.
     */
    Snapshot& operator=(Snapshot&&) noexcept = default;

    /**
     * @brief Checks whether this snapshot holds captured state.
     * @return True if captured state is present.
     */
    [[nodiscard]] bool IsValid() const noexcept { return static_cast<bool>(impl_); }

private:
    friend /**
 * @class Engine
 * @brief Public emulation engine.
 */
class Engine;

    /**
     * @brief Wraps captured snapshot state.
     * @param impl Captured state to retain.
     */
    explicit Snapshot(std::shared_ptr<const Impl> impl) noexcept : impl_(std::move(impl)) {}

    std::shared_ptr<const Impl> impl_; ///< Captured state, or null for an empty snapshot.
};

}

#endif
