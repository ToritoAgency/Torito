#include <torito/Memory/HeapPool.hpp>
#include <torito/Core/Utils.hpp>
#include <limits>

/**
 * @namespace
 * @brief Holds heap pool alignment and sizing constants.
 */
namespace {
    constexpr uint64_t kHeapChunkAlignment = 8;    ///< Standard 8-byte Windows heap chunk alignment
    constexpr uint64_t kMinHeapAllocBytes  = 8;    ///< Minimum block size assigned to 0-byte heap requests
    constexpr uint64_t kHeapPageSize       = 4096; ///< Commit increment granularity
}

/**
 * @brief Initializes an empty heap pool with x64 addressing.
 */
HeapPool::HeapPool() : baseAddress(0), committedSize(0), is64(true), reservedSize(0), unicornEngine(nullptr) {}

/**
 * @brief Initializes a heap pool over a reserved address range.
 * @param engine A pointer to the UnicornEngine.
 * @param heapBase The heap address base.
 * @param heapMaxSize The maximum heap size.
 * @param is64 Whether the HeapPool is x64 or x86.
 */
HeapPool::HeapPool(UnicornEngine* engine, uint64_t heapBase, uint64_t heapMaxSize, bool is64)
    : baseAddress(heapBase), committedSize(0), is64(is64), reservedSize(heapMaxSize), unicornEngine(engine) {}

/**
 * @brief Allocates bytes on a heap pool.
 * @param size The number of bytes requested from the heap pool.
 * @return The address of the allocated bytes.
 */
uint64_t HeapPool::Allocate(uint64_t size) {
    const uint64_t requestedSize = size;
    if (size == 0) size = kMinHeapAllocBytes;

    // Align allocation size to 8 bytes (Windows standard) without overflow
    if (size > std::numeric_limits<uint64_t>::max() - (kHeapChunkAlignment - 1))
        return 0;
    size = (size + (kHeapChunkAlignment - 1)) & ~(kHeapChunkAlignment - 1);

    uint64_t targetAddr = FindAddressForSize(size);
    if (targetAddr == 0) return 0;

    // Check commit limit
    uint64_t endOfRequest = targetAddr + size;
    uint64_t currentLimit = baseAddress + committedSize;

    if (endOfRequest > currentLimit) {
        uint64_t needed = endOfRequest - currentLimit;
        if (needed > std::numeric_limits<uint64_t>::max() - (kHeapPageSize - 1))
            return 0;
        if (!GrowHeap(Utils::AlignUp(needed, kHeapPageSize)))
            return 0;
    }

    // Store allocation
    allocations[targetAddr] = { size, requestedSize };
    return targetAddr;
}

/**
 * @brief Gets the first address that can contain the size.
 * @param size The size the heap must contain.
 * @return The first heap address which can contain the requested size.
 */
uint64_t HeapPool::FindAddressForSize(uint64_t size) {
    if (size > reservedSize)
        return 0;

    if (allocations.empty()) return baseAddress;

    // Check before first allocation
    if (allocations.begin()->first - baseAddress >= size)
        return baseAddress;

    // Check holes between allocations
    for (auto it = allocations.begin(); it != std::prev(allocations.end()); ++it) {
        uint64_t endOfCurrent = it->first + it->second.size;
        uint64_t startOfNext = std::next(it)->first;

        if (startOfNext - endOfCurrent >= size)
            return endOfCurrent;
    }

    // Check after last allocation
    auto last = allocations.rbegin();
    uint64_t endOfLast = last->first + last->second.size;

    // Check against Reserved Limit
    if ((baseAddress + reservedSize) - endOfLast >= size)
        return endOfLast;

    // Heap full
    return 0;
}

/**
 * @brief Free a specific heap address.
 * @param address The address to free.
 * @return True if the heap was freed, false otherwise.
 */
bool HeapPool::Free(uint64_t address) {
    auto it = allocations.find(address);

    // Don't free twice
    if (it == allocations.end())
        return false;

    // Remove the reference in our allocation logic, don't unmap the memory
    allocations.erase(it);
    return true;
}

/**
 * @brief Grow the heap size.
 * @param amount The total amount of bytes the heap needs to grow.
 * @return True if the heap grew successfully, false otherwise.
 */
bool HeapPool::GrowHeap(uint64_t amount) {
    if (!unicornEngine || amount == 0) return false;
    if (committedSize > reservedSize || amount > reservedSize - committedSize) return false;

    uint64_t mapAddress = baseAddress + committedSize;

    // Map the memory in unicorn
    try {
        unicornEngine->AllocateMemory(mapAddress, amount, UC_PROT_READ | UC_PROT_WRITE);
    }
    catch (...) {
        return false;
    }

    committedSize += amount;
    return true;
}
