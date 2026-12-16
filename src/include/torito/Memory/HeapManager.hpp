#ifndef HEAPMANAGER_HPP
#define HEAPMANAGER_HPP

#include <torito/Core/Common.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/Memory/HeapPool.hpp>
#include <torito/Memory/MemoryAllocator.hpp>

/**
 * @struct HeapManagerSnapshot
 * @brief Captured heap manager state.
 */
struct HeapManagerSnapshot;

/**
 * @class HeapManager
 * @brief Manages the heap inside the emulator.
 */
class HeapManager {
private:
    std::vector<uint64_t> activeHandles;            ///< Active heap pools
    bool is64;                                      ///< Is the HeapManager x64 or x86
    MemoryAllocator* memoryAllocator;               ///< Allocator used for heap memory
    std::map<uint64_t, HeapPool> pools;             ///< Heap pools
    UnicornEngine* unicornEngine;                   ///< UnicornEngine pointer

public:

    /**
     * @brief the HeapManager constructor.
     * @param engine A pointer to the UnicornEngine.
     * @param allocator A pointer to the MemoryAllocator.
     * @param is64 Whether the HeapManager is x64 or x86.
     */
    HeapManager(UnicornEngine* engine, MemoryAllocator* allocator, bool is64);

    /**
     * @brief Allocate memory on a heap pool.
     * @param heapHandle The address of the heap pool.
     * @param size The size of the memory to allocate.
     * @return The heap address.
     */
    uint64_t Allocate(uint64_t heapHandle, uint64_t size);

    /**
     * @brief Restores every heap pool's metadata from a snapshot taken by CaptureSnapshot().
     * @param snapshot The snapshot to restore from.
     */
    void ApplySnapshot(const HeapManagerSnapshot& snapshot);

    /**
     * @brief Captures every heap pool's metadata (active handles, per-pool allocation maps).
     * @return The captured snapshot.
     */
    [[nodiscard]] HeapManagerSnapshot CaptureSnapshot() const;

    /**
     * @brief Create a heap pool.
     * @param reserveSize The size of the heap pool.
     * @return The heap pool address.
     */
    uint64_t CreateHeap(uint64_t reserveSize);

    /**
     * @brief Destroy a heap pool and release its memory.
     * @param heapHandle The address of the heap pool.
     * @return True if the pool existed.
     */
    bool DestroyHeap(uint64_t heapHandle);

    /**
     * @brief Free memory on a heap pool.
     * @param heapHandle The address of the heap pool.
     * @param address The address of the heap to free.
     * @return True if the heap was freed, false otherwise.
     */
    bool Free(uint64_t heapHandle, uint64_t address);

    /**
     * @brief Look up a live allocation's currently recorded size.
     * @param heapHandle The address of the heap pool.
     * @param address The address of the allocation.
     * @return The allocation's recorded size, or 0 if heapHandle/address isn't a live allocation.
     */
    [[nodiscard]] uint64_t GetAllocationSize(uint64_t heapHandle, uint64_t address) const;

    /**
     * @brief Get the size originally requested for a block.
     * @param heapHandle The address of the heap pool.
     * @param address The block address.
     * @return The requested size, or nothing if the block is unknown.
     */
    [[nodiscard]] std::optional<uint64_t> GetRequestedSize(uint64_t heapHandle, uint64_t address) const;

    /**
     * @brief Check that a handle names a live heap.
     * @param heapHandle The address of the heap pool.
     * @return True if it does.
     */
    [[nodiscard]] bool IsHeap(uint64_t heapHandle) const;
};

#endif
