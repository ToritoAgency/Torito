#ifndef HEAPPOOL_HPP
#define HEAPPOOL_HPP

#include <torito/Core/Common.hpp>
#include <torito/Emulation/UnicornEngine.hpp>

/**
 * @class HeapPool
 * @brief Manages a single heap pool inside the emulator.
 */
class HeapPool {
public:

    /**
     * @struct Allocation
     * @brief Holds the metadata of the current allocation.
     */
    struct Allocation {
        uint64_t size;                          ///< Current allocation size
        uint64_t requestedSize = 0;             ///< Size the guest asked for
    };

    std::map<uint64_t, Allocation> allocations; ///< Key: Address of allocation, Value: Size
    uint64_t baseAddress;                       ///< Heap pool base address
    uint64_t committedSize;                     ///< Actual heap pool size
    bool is64;                                  ///< Is the heap pool x64 or x86
    uint64_t reservedSize;                      ///< Max heap pool size
    UnicornEngine* unicornEngine;               ///< UnicornEngine pointer

    /**
     * @brief HeapPool constructor (zeroes out everything) and defaults to x64.
     */
    HeapPool();

    /**
     * @brief HeapPool constructor.
     * @param engine A pointer to the UnicornEngine.
     * @param heapBase The heap address base.
     * @param heapMaxSize The maximum heap size.
     * @param is64 Whether the HeapPool is x64 or x86.
     */
    HeapPool(UnicornEngine* engine, uint64_t heapBase, uint64_t heapMaxSize, bool is64);

    /**
     * @brief Allocates bytes on a heap pool.
     * @param size The size of the bytes to reverve in the heap pool.
     * @return The address of the allocated bytes.
     */
    uint64_t Allocate(uint64_t size);

    /**
     * @brief Gets the first address that can contain the size.
     * @param size The size the heap must contain.
     * @return The first heap address which can contain the requested size.
     */
    uint64_t FindAddressForSize(uint64_t size);

    /**
     * @brief Free a specific heap address.
     * @param address The address to free.
     * @return True if the heap was freed, false otherwise.
     */
    bool Free(uint64_t address);

    /**
     * @brief Grow the heap size.
     * @param amount The total amount of bytes the heap needs to grow.
     * @return True if the heap grew successfully, false otherwise.
     */
    bool GrowHeap(uint64_t amount);
};

#endif
