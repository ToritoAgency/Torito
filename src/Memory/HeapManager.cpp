#include <torito/Memory/HeapManager.hpp>
#include <torito/Emulation/EngineSnapshot.hpp>

/**
 * @namespace
 * @brief Holds heap manager allocation constants.
 */
namespace {
    constexpr uint64_t kHeapPoolAlignment = 0x10000; ///< 64KB Windows virtual allocation granularity for heap pools
}

/**
 * @brief Initializes the heap manager with its engine and allocator.
 * @param engine A pointer to the UnicornEngine.
 * @param allocator A pointer to the MemoryAllocator.
 * @param is64 Whether the HeapManager is x64 or x86.
 */
HeapManager::HeapManager(UnicornEngine* engine, MemoryAllocator* allocator, bool is64)
    : is64(is64), memoryAllocator(allocator), unicornEngine(engine) {}

/**
 * @brief Allocate memory on a heap pool.
 * @param heapHandle The address of the heap pool.
 * @param size The size of the memory to allocate.
 * @return The heap address.
 */
uint64_t HeapManager::Allocate(uint64_t heapHandle, uint64_t size) {
    auto it = pools.find(heapHandle);
    if (it != pools.end())
        return it->second.Allocate(size);

    // Invalid handle
    return 0;
}

/**
 * @brief Restores every heap pool's metadata from a snapshot taken by CaptureSnapshot().
 * @param snapshot The snapshot to restore from.
 */
void HeapManager::ApplySnapshot(const HeapManagerSnapshot& snapshot) {
    activeHandles = snapshot.activeHandles;

    pools.clear();
    for (auto& [handle, poolSnapshot] : snapshot.pools) {
        HeapPool pool(unicornEngine, poolSnapshot.baseAddress, poolSnapshot.reservedSize, poolSnapshot.is64);
        pool.committedSize = poolSnapshot.committedSize;
        pool.allocations = poolSnapshot.allocations;
        pools[handle] = std::move(pool);
    }
}

/**
 * @brief Captures every heap pool's metadata (active handles, per-pool allocation maps).
 * @return The captured snapshot.
 */
HeapManagerSnapshot HeapManager::CaptureSnapshot() const {
    HeapManagerSnapshot snapshot;
    snapshot.activeHandles = activeHandles;

    for (auto& [handle, pool] : pools) {
        HeapPoolSnapshot poolSnapshot;
        poolSnapshot.allocations = pool.allocations;
        poolSnapshot.baseAddress = pool.baseAddress;
        poolSnapshot.committedSize = pool.committedSize;
        poolSnapshot.is64 = pool.is64;
        poolSnapshot.reservedSize = pool.reservedSize;
        snapshot.pools[handle] = std::move(poolSnapshot);
    }

    return snapshot;
}

/**
 * @brief Create a heap pool.
 * @param reserveSize The size of the heap pool.
 * @return The heap pool address.
 */
uint64_t HeapManager::CreateHeap(uint64_t reserveSize) {
    if (!memoryAllocator || reserveSize == 0)
        return 0;

    // Allocate pool using MemoryAllocator
    uint64_t poolAddr = memoryAllocator->Allocate(reserveSize, kHeapPoolAlignment);
    if (poolAddr == 0) return 0; // OOM

    // Store the new pool
    pools[poolAddr] = HeapPool(unicornEngine, poolAddr, reserveSize, is64);
    activeHandles.push_back(poolAddr);

    return poolAddr;
}

/**
 * @brief Destroy a heap pool and release its memory.
 * @param heapHandle The address of the heap pool.
 * @return True if the pool existed.
 */
bool HeapManager::DestroyHeap(uint64_t heapHandle) {
    auto it = pools.find(heapHandle);
    if (it == pools.end())
        return false;

    if (it->second.committedSize != 0)
        unicornEngine->FreeMemory(heapHandle, it->second.committedSize);
    memoryAllocator->Free(heapHandle);
    pools.erase(it);
    std::erase(activeHandles, heapHandle);

    return true;
}

/**
 * @brief Free memory on a heap pool.
 * @param heapHandle The address of the heap pool.
 * @param address The address of the heap to free.
 * @return True if the heap was freed, false otherwise.
 */
bool HeapManager::Free(uint64_t heapHandle, uint64_t address) {
    auto it = pools.find(heapHandle);
    if (it != pools.end())
        return it->second.Free(address);

    return false;
}

/**
 * @brief Gets the allocated size of a heap block.
 * @param heapHandle The address of the heap pool.
 * @param address The block address.
 * @return The allocated size, or zero if the block is unknown.
 */
uint64_t HeapManager::GetAllocationSize(uint64_t heapHandle, uint64_t address) const {
    auto poolIt = pools.find(heapHandle);
    if (poolIt == pools.end())
        return 0;

    auto allocIt = poolIt->second.allocations.find(address);
    if (allocIt == poolIt->second.allocations.end())
        return 0;

    return allocIt->second.size;
}

/**
 * @brief Get the size originally requested for a block.
 * @param heapHandle The address of the heap pool.
 * @param address The block address.
 * @return The requested size, or nothing if the block is unknown.
 */
std::optional<uint64_t> HeapManager::GetRequestedSize(uint64_t heapHandle, uint64_t address) const {
    auto poolIt = pools.find(heapHandle);
    if (poolIt == pools.end())
        return std::nullopt;

    auto allocIt = poolIt->second.allocations.find(address);
    if (allocIt == poolIt->second.allocations.end())
        return std::nullopt;

    return allocIt->second.requestedSize;
}

/**
 * @brief Check that a handle names a live heap.
 * @param heapHandle The address of the heap pool.
 * @return True if it does.
 */
bool HeapManager::IsHeap(uint64_t heapHandle) const {
    return pools.contains(heapHandle);
}
