#include <torito/Memory/MemoryAllocator.hpp>
#include <torito/Emulation/EngineSnapshot.hpp>
#include <limits>

/**
 * @brief Constructor for MemoryAllocator.
 * @param baseAddress The starting address of the memory range.
 * @param maxSize The total size of the memory range.
 */
MemoryAllocator::MemoryAllocator(uint64_t baseAddress, uint64_t maxSize) 
    : baseAddress(baseAddress), maxSize(maxSize) {
    freeBlocks[baseAddress] = maxSize;
}

/**
 * @brief Allocates the first available block of the requested size.
 * @param size The size of the allocation.
 * @param alignment The alignment requirement.
 * @return The allocated address, or 0 if out of memory.
 */
uint64_t MemoryAllocator::Allocate(uint64_t size, uint64_t alignment) {
    if (size == 0 || alignment == 0 || (alignment & (alignment - 1)) != 0)
        return 0;

    std::lock_guard<std::mutex> lock(allocatorMutex);

    if (allocationBudgetBytes > 0 &&
        (size > allocationBudgetBytes || totalAllocatedBytes > allocationBudgetBytes - size)) {
        return 0;
    }

    for (auto it = freeBlocks.begin(); it != freeBlocks.end(); ++it) {
        uint64_t blockAddr = it->first;
        uint64_t blockSize = it->second;

        // Calculate alignment adjustment without overflowing uint64_t
        if (blockAddr > std::numeric_limits<uint64_t>::max() - (alignment - 1))
            continue;
        uint64_t alignedAddr = (blockAddr + (alignment - 1)) & ~(alignment - 1);
        uint64_t padding = alignedAddr - blockAddr;

        if (padding <= blockSize && size <= blockSize - padding) {
            // Found a suitable block!
            freeBlocks.erase(it);

            // Re-insert leading free space if we padded
            if (padding > 0) {
                freeBlocks[blockAddr] = padding;
            }

            // Re-insert trailing free space if there's leftover
            uint64_t leftover = blockSize - padding - size;
            if (leftover > 0) {
                freeBlocks[alignedAddr + size] = leftover;
            }

            // Register allocation
            allocatedBlocks[alignedAddr] = size;
            totalAllocatedBytes += size;
            return alignedAddr;
        }
    }

    return 0; // OOM
}

/**
 * @brief Attempts to allocate memory at an exact address.
 * @param address The exact address to allocate at.
 * @param size The size of the allocation.
 * @return The allocated address, or 0 if allocation failed.
 */
uint64_t MemoryAllocator::AllocateAt(uint64_t address, uint64_t size) {
    if (size == 0 || size > std::numeric_limits<uint64_t>::max() - address)
        return 0;

    std::lock_guard<std::mutex> lock(allocatorMutex);

    if (!IsInRange(address)) return 0;

    if (allocationBudgetBytes > 0 &&
        (size > allocationBudgetBytes || totalAllocatedBytes > allocationBudgetBytes - size)) {
        return 0;
    }

    for (auto it = freeBlocks.begin(); it != freeBlocks.end(); ++it) {
        uint64_t blockAddr = it->first;
        uint64_t blockSize = it->second;

        if (address >= blockAddr && (address - blockAddr) <= blockSize && size <= blockSize - (address - blockAddr)) {
            freeBlocks.erase(it);

            uint64_t leadingSize = address - blockAddr;
            if (leadingSize > 0) {
                freeBlocks[blockAddr] = leadingSize;
            }

            uint64_t trailingSize = blockSize - leadingSize - size;
            if (trailingSize > 0) {
                freeBlocks[address + size] = trailingSize;
            }

            allocatedBlocks[address] = size;
            totalAllocatedBytes += size;
            return address;
        }
    }

    return 0; // Block not free or overlaps
}

/**
 * @brief Restores allocatedBlocks/freeBlocks from a snapshot taken by CaptureSnapshot().
 * @param snapshot The snapshot to restore from.
 */
void MemoryAllocator::ApplySnapshot(const MemoryAllocatorSnapshot& snapshot) {
    std::lock_guard<std::mutex> lock(allocatorMutex);

    allocatedBlocks = snapshot.allocatedBlocks;
    baseAddress = snapshot.baseAddress;
    freeBlocks = snapshot.freeBlocks;
    maxSize = snapshot.maxSize;
    totalAllocatedBytes = 0;
    for (const auto& [addr, blockSize] : allocatedBlocks) {
        totalAllocatedBytes += blockSize;
    }
}

/**
 * @brief Captures allocatedBlocks/freeBlocks/baseAddress/maxSize.
 * @return The captured snapshot.
 */
MemoryAllocatorSnapshot MemoryAllocator::CaptureSnapshot() {
    std::lock_guard<std::mutex> lock(allocatorMutex);

    MemoryAllocatorSnapshot snapshot;
    snapshot.allocatedBlocks = allocatedBlocks;
    snapshot.baseAddress = baseAddress;
    snapshot.freeBlocks = freeBlocks;
    snapshot.maxSize = maxSize;

    return snapshot;
}

/**
 * @brief Finds the allocated block that contains an address.
 * @param address The address to look up.
 * @return An iterator into allocatedBlocks, or allocatedBlocks.end() if no block contains it.
 */
std::map<uint64_t, uint64_t>::iterator MemoryAllocator::FindContainingBlockLocked(uint64_t address) {
    // allocatedBlocks is ordered and non-overlapping, so the only candidate is the last block
    // whose base is <= address
    auto it = allocatedBlocks.upper_bound(address);
    if (it == allocatedBlocks.begin()) return allocatedBlocks.end();

    --it;
    if (address < it->first + it->second) return it;

    return allocatedBlocks.end();
}

/**
 * @brief Frees an allocated memory block.
 * @param address The address to free.
 * @return True if successful, false otherwise.
 */
bool MemoryAllocator::Free(uint64_t address) {
    std::lock_guard<std::mutex> lock(allocatorMutex);

    auto it = allocatedBlocks.find(address);
    if (it == allocatedBlocks.end()) {
        return false;
    }

    uint64_t size = it->second;
    allocatedBlocks.erase(it);
    totalAllocatedBytes = (totalAllocatedBytes >= size) ? (totalAllocatedBytes - size) : 0;
    InsertFreeBlockLocked(address, size);

    return true;
}

/**
 * @brief Frees part of an allocated block, splitting it if the freed range is strictly inside it.
 * @param address The base address of the range to free.
 * @param size The size of the range to free.
 * @return True if the range was contained in one allocated block and was freed, false otherwise.
 */
bool MemoryAllocator::FreeRange(uint64_t address, uint64_t size) {
    std::lock_guard<std::mutex> lock(allocatorMutex);

    if (size == 0) return false;

    auto it = FindContainingBlockLocked(address);
    if (it == allocatedBlocks.end()) return false;

    uint64_t blockAddress = it->first;
    uint64_t blockEnd = blockAddress + it->second;

    // The range must lie entirely within one allocated block without uint64_t wraparound.
    if (size > blockEnd - address) return false;
    uint64_t rangeEnd = address + size;

    allocatedBlocks.erase(it);

    // Whatever survives on either side of the freed range stays allocated, as its own block
    if (blockAddress < address) allocatedBlocks[blockAddress] = address - blockAddress;
    if (rangeEnd < blockEnd) allocatedBlocks[rangeEnd] = blockEnd - rangeEnd;

    totalAllocatedBytes = (totalAllocatedBytes >= size) ? (totalAllocatedBytes - size) : 0;
    InsertFreeBlockLocked(address, size);

    return true;
}

/**
 * @brief Looks up the allocated block containing an address.
 * @param address The address to look up.
 * @param outBase Receives the base address of the containing block.
 * @param outSize Receives the size of the containing block.
 * @return True if an allocated block contains the address, false otherwise.
 */
bool MemoryAllocator::GetAllocationInfo(uint64_t address, uint64_t& outBase, uint64_t& outSize) {
    std::lock_guard<std::mutex> lock(allocatorMutex);

    auto it = FindContainingBlockLocked(address);
    if (it == allocatedBlocks.end()) return false;

    outBase = it->first;
    outSize = it->second;

    return true;
}

/**
 * @brief Inserts a range into freeBlocks, merging it with any immediately adjacent neighbours.
 * @param address The base address of the range.
 * @param size The size of the range.
 */
void MemoryAllocator::InsertFreeBlockLocked(uint64_t address, uint64_t size) {
    auto curr = freeBlocks.emplace(address, size).first;

    // Merge with the following block if this one now runs right up to it
    auto next = std::next(curr);
    if (next != freeBlocks.end() && curr->first + curr->second == next->first) {
        curr->second += next->second;
        freeBlocks.erase(next);
    }

    // Merge with the preceding block if it runs right up to this one
    if (curr != freeBlocks.begin()) {
        auto prev = std::prev(curr);
        if (prev->first + prev->second == curr->first) {
            prev->second += curr->second;
            freeBlocks.erase(curr);
        }
    }
}

/**
 * @brief Validates if an address falls within this allocator's range.
 * @param address The address to check.
 * @return True if in range, false otherwise.
 */
bool MemoryAllocator::IsInRange(uint64_t address) const {
    return address >= baseAddress && (address - baseAddress) < maxSize;
}

/**
 * @brief Sets the allocation budget in bytes.
 * @param maxBytes Maximum allocated bytes, or zero for no budget.
 */
void MemoryAllocator::SetAllocationBudgetBytes(uint64_t maxBytes) {
    std::lock_guard<std::mutex> lock(allocatorMutex);
    allocationBudgetBytes = maxBytes;
}

/**
 * @brief Reads the total size of allocated blocks.
 * @return The allocated byte count.
 */
uint64_t MemoryAllocator::GetTotalAllocatedBytes() {
    std::lock_guard<std::mutex> lock(allocatorMutex);
    return totalAllocatedBytes;
}
