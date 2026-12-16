#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>

TEST(LuaBudget, EachOverrideGetsFreshBudgetAndRecoversAfterLimit) {
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    WindowsProcess process(&system, true, 123, 0, false, R"(
        function hook_small(proc)
            local n = 0
            for i = 1, 4000 do n = n + i end
            return n == 8002000
        end
        function hook_runaway(proc) while true do end end
        function hook_after(proc) return true end
    )");
    for (int i = 0; i < 400; ++i)
        ASSERT_TRUE(process.CheckLuaOverride("hook_small")) << i;
    EXPECT_FALSE(process.CheckLuaOverride("hook_runaway"));
    EXPECT_TRUE(process.CheckLuaOverride("hook_after"));
}

TEST(LuaBudget, ReentrantOverridesCannotResetTheirCaller) {
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    WindowsProcess process(&system, true, 123, 0, false, R"(
        function hook_outer(proc)
            for i = 1, 2000 do proc:telemetry(4, 'nested', {}, 0) end
            return true
        end
        function hook_inner(proc)
            local n = 0
            for i = 1, 1000 do n = n + i end
            return true
        end
        function hook_after(proc) return true end
    )");
    int calls = 0;
    system.eventCallback = [&](const ToritoEvent&) {
        ++calls;
        process.CheckLuaOverride("hook_inner");
    };
    EXPECT_FALSE(process.CheckLuaOverride("hook_outer"));
    EXPECT_GT(calls, 1);
    EXPECT_LT(calls, 2000);
    EXPECT_TRUE(process.CheckLuaOverride("hook_after"));
}
