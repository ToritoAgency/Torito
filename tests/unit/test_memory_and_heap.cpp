#include <gtest/gtest.h>
#include <torito/Emulation/EngineSnapshot.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/Memory/HeapManager.hpp>
#include <torito/Memory/HeapPool.hpp>
#include <torito/Memory/MemoryAllocator.hpp>

#include <limits>

TEST(MemoryAllocatorUnit, RejectsZeroSizeInvalidAlignmentAndOverflow) {
    MemoryAllocator alloc(0x10000, 0x100000);

    EXPECT_EQ(alloc.Allocate(0, 0x1000), 0u);
    EXPECT_EQ(alloc.Allocate(0x1000, 0), 0u);
    EXPECT_EQ(alloc.Allocate(0x1000, 3), 0u); // non-power-of-two
    EXPECT_EQ(alloc.Allocate(std::numeric_limits<uint64_t>::max(), 0x1000), 0u);
    EXPECT_EQ(alloc.Allocate(std::numeric_limits<uint64_t>::max() - 10, 0x1000), 0u);

    EXPECT_EQ(alloc.AllocateAt(0x10000, 0), 0u);
    EXPECT_EQ(alloc.AllocateAt(0x10000, std::numeric_limits<uint64_t>::max()), 0u);
}

TEST(MemoryAllocatorUnit, AllocatesSplitsFreeRangeAndCoalesces) {
    MemoryAllocator alloc(0x10000, 0x10000);

    uint64_t a = alloc.Allocate(0x4000, 0x1000);
    EXPECT_EQ(a, 0x10000u);

    uint64_t infoBase = 0, infoSize = 0;
    EXPECT_TRUE(alloc.GetAllocationInfo(a + 0x100, infoBase, infoSize));
    EXPECT_EQ(infoBase, 0x10000u);
    EXPECT_EQ(infoSize, 0x4000u);

    // Reject FreeRange with overflowing size
    EXPECT_FALSE(alloc.FreeRange(a + 0x1000, std::numeric_limits<uint64_t>::max()));
    EXPECT_TRUE(alloc.FreeRange(a + 0x1000, 0x1000));

    EXPECT_TRUE(alloc.GetAllocationInfo(a, infoBase, infoSize));
    EXPECT_EQ(infoSize, 0x1000u);
    EXPECT_TRUE(alloc.GetAllocationInfo(a + 0x2000, infoBase, infoSize));
    EXPECT_EQ(infoBase, a + 0x2000);
    EXPECT_EQ(infoSize, 0x2000u);

    EXPECT_TRUE(alloc.Free(a));
    EXPECT_TRUE(alloc.Free(a + 0x2000));

    // Coalesced back into a single 0x10000 block
    uint64_t full = alloc.Allocate(0x10000, 0x1000);
    EXPECT_EQ(full, 0x10000u);
    EXPECT_TRUE(alloc.Free(full));
}

TEST(HeapManagerUnit, EnforcesBoundsAndRejectsOverflows) {
    UnicornEngine engine(UC_MODE_64);
    MemoryAllocator alloc(0x10000000ULL, 0x1000000ULL);
    HeapManager heaps(&engine, &alloc, true);

    EXPECT_EQ(heaps.CreateHeap(0), 0u);

    uint64_t hHeap = heaps.CreateHeap(0x10000);
    ASSERT_NE(hHeap, 0u);

    // Oversized allocation exceeding reserved size must fail cleanly (even on empty pool)
    EXPECT_EQ(heaps.Allocate(hHeap, 0x20000), 0u);
    EXPECT_EQ(heaps.Allocate(hHeap, std::numeric_limits<uint64_t>::max()), 0u);

    uint64_t p1 = heaps.Allocate(hHeap, 64);
    uint64_t p2 = heaps.Allocate(hHeap, 0); // Windows HeapAlloc(0) yields valid minimal 8-byte block
    ASSERT_NE(p1, 0u);
    ASSERT_NE(p2, 0u);
    EXPECT_NE(p1, p2);
    EXPECT_EQ(heaps.GetAllocationSize(hHeap, p1), 64u);
    EXPECT_EQ(heaps.GetAllocationSize(hHeap, p2), 8u);

    EXPECT_TRUE(heaps.Free(hHeap, p1));
    EXPECT_FALSE(heaps.Free(hHeap, p1)); // double-free rejected
    EXPECT_EQ(heaps.GetAllocationSize(hHeap, p1), 0u);

    // Snapshot round-trip restores allocation map
    auto snap = heaps.CaptureSnapshot();
    uint64_t p3 = heaps.Allocate(hHeap, 128);
    ASSERT_NE(p3, 0u);
    EXPECT_EQ(heaps.GetAllocationSize(hHeap, p3), 128u);

    heaps.ApplySnapshot(snap);
    EXPECT_EQ(heaps.GetAllocationSize(hHeap, p3), 0u);
    EXPECT_EQ(heaps.GetAllocationSize(hHeap, p2), 8u);
}
