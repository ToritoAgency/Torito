#ifndef MEMORYALLOCATOR_HPP
#define MEMORYALLOCATOR_HPP

#include <map>
#include <cstdint>
#include <mutex>
#include <algorithm>

/**
 * @struct MemoryAllocatorSnapshot
 * @brief Captured allocator state.
 */
struct MemoryAllocatorSnapshot;

/**
 * @class MemoryAllocator
 * @brief Manages dynamic memory allocation over a specific address range.
 */
class MemoryAllocator {
private:
    std::map<uint64_t, uint64_t> allocatedBlocks;   ///< Key: Address, Value: Size for allocated blocks
    std::mutex allocatorMutex;                      ///< Mutex for thread-safe allocation
    uint64_t baseAddress;                           ///< The base address of the allocator
    std::map<uint64_t, uint64_t> freeBlocks;        ///< Key: Address, Value: Size for free blocks
    uint64_t maxSize;                               ///< The maximum size of the allocator
    uint64_t totalAllocatedBytes = 0;               ///< Current sum of all live allocations in bytes
    uint64_t allocationBudgetBytes = 0;             ///< Optional cumulative byte cap across live allocations (0 = unlimited)

    /**
     * @brief Finds the allocated block that contains an address.
     * @param address The address to look up.
     * @return An iterator into allocatedBlocks, or allocatedBlocks.end() if no block contains it.
     */
    std::map<uint64_t, uint64_t>::iterator FindContainingBlockLocked(uint64_t address);

    /**
     * @brief Inserts a range into freeBlocks, merging it with an immediately adjacent predecessor and/or successor.
     * @param address The base address of the range.
     * @param size The size of the range.
     */
    void InsertFreeBlockLocked(uint64_t address, uint64_t size);

public:

    /**
     * @brief Constructor for MemoryAllocator.
     * @param baseAddress The starting address of the memory range.
     * @param maxSize The total size of the memory range.
     */
    MemoryAllocator(uint64_t baseAddress, uint64_t maxSize);

    /**
     * @brief Allocates the first available block of the requested size.
     * @param size The size of the allocation.
     * @param alignment The alignment requirement (defaults to 0x1000).
     * @return The allocated address, or 0 if out of memory.
     */
    uint64_t Allocate(uint64_t size, uint64_t alignment = 0x1000);
    

    /**
     * @brief Attempts to allocate memory at an exact address.
     * @param address The exact address to allocate at.
     * @param size The size of the allocation.
     * @return The allocated address, or 0 if allocation failed.
     */
    uint64_t AllocateAt(uint64_t address, uint64_t size);

    /**
     * @brief Restores allocatedBlocks/freeBlocks from a snapshot taken by CaptureSnapshot().
     * @param snapshot The snapshot to restore from.
     */
    void ApplySnapshot(const MemoryAllocatorSnapshot& snapshot);

    /**
     * @brief Captures allocatedBlocks/freeBlocks/baseAddress/maxSize.
     * @return The captured snapshot.
     */
    MemoryAllocatorSnapshot CaptureSnapshot();

    /**
     * @brief Frees an allocated memory block.
     * @param address The address to free.
     * @return True if successful, false otherwise.
     */
    bool Free(uint64_t address);

    /**
     * @brief Frees part of an allocated block, splitting it if the freed range is strictly inside it.
     * @param address The base address of the range to free.
     * @param size The size of the range to free.
     * @return True if the range was contained in one allocated block and was freed, false otherwise.
     */
    bool FreeRange(uint64_t address, uint64_t size);

    /**
     * @brief Looks up the allocated block containing an address.
     * @param address The address to look up.
     * @param outBase Receives the base address of the containing block.
     * @param outSize Receives the size of the containing block.
     * @return True if an allocated block contains the address, false otherwise.
     */
    bool GetAllocationInfo(uint64_t address, uint64_t& outBase, uint64_t& outSize);

    /**
     * @brief Validates if an address falls within this allocator's range.
     * @param address The address to check.
     * @return True if in range, false otherwise.
     */
    [[nodiscard]] bool IsInRange(uint64_t address) const;

    /**
     * @brief Sets an optional cumulative live-allocation byte ceiling (0 = unlimited).
     * @param maxBytes Maximum live allocation bytes, or zero for unlimited.
     */
    void SetAllocationBudgetBytes(uint64_t maxBytes);

    /**
     * @brief Returns the current total live bytes allocated from this range.
     * @return Total live allocation bytes.
     */
    [[nodiscard]] uint64_t GetTotalAllocatedBytes();
};

#endif
