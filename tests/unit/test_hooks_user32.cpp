#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <cstring>
#include <filesystem>
#include <format>
#include <functional>
#include <string>
#include <vector>

/**
 * @namespace
 * @brief Test helpers and fixtures with internal linkage.
 */
namespace {
constexpr uint64_t kHook = 0x300000;    ///< Hooked export address
constexpr uint64_t kReturn = 0x200000;  ///< Guest return address
constexpr uint64_t kStack = 0x201000;   ///< Stack pointer at entry
constexpr uint64_t kData = 0x202000;    ///< Scratch buffer (0x1000 bytes)

/**
 * @struct Call
 * @brief An emulated API call.
 */
struct Call {
    std::string dll; ///< Module name.
    std::string function; ///< Export name.
    std::vector<uint64_t> args; ///< Call arguments.
    std::string script; ///< Lua override script.
    bool populateScannedStack = true; ///< Whether to register the scanned argument size.
};

/**
 * @struct Outcome
 * @brief Guest-visible state after a call.
 */
struct Outcome {
    uint64_t ax = 0; ///< Return register value.
    uint64_t sp = 0; ///< Stack pointer after the call.
    uint64_t lastError = 0; ///< Last error after the call.
    std::vector<uint8_t> memory; ///< Guest scratch buffer after the call.
    std::vector<std::string> events; ///< Serialized events.
};

/**
 * @brief Write a null-terminated UTF-16 string to guest memory.
 * @param engine Guest memory engine.
 * @param addr Destination address.
 * @param ascii ASCII text to encode.
 */
void WriteWString(UnicornEngine* engine, uint64_t addr, const std::string& ascii) {
    std::vector<uint8_t> buf;
    buf.reserve((ascii.size() + 1) * 2);
    for (unsigned char ch : ascii) {
        buf.push_back(ch);
        buf.push_back(0);
    }
    buf.push_back(0);
    buf.push_back(0);
    engine->WriteMemory(addr, buf);
}

/**
 * @brief Dispatch an API call through the guard-page hook path.
 * @param is64 Whether the guest is 64-bit.
 * @param call Call description.
 * @param setup Optional guest memory preparation.
 * @return Guest state and events after the call.
 */
Outcome Dispatch(bool is64, const Call& call, const std::function<void(WindowsProcess&)>& setup = {}) {
    SystemInfo info('C', {}, {}, true);
    WindowsSystem system(std::move(info));
    WindowsProcess process(&system, is64, 123, 0, false, call.script);
    process.SetupContext(process.processInfo.config.context);
    auto* engine = process.GetEngine();
    engine->AllocateMemory(kReturn, 0x3000, UC_PROT_ALL);
    engine->AllocateMemory(kHook, 0x1000, UC_PROT_READ);
    process.SetupDispatcher();
    auto& hooks = is64 ? process.processInfo.hookInfo64 : process.processInfo.hookInfo32;
    CodeHookCallback builtin;
    if (auto it = system.systemCodeHooks.find(call.dll + "!" + call.function); it != system.systemCodeHooks.end())
        builtin = it->second;
    hooks.fastLookup[kHook] = {builtin, call.dll, call.function};
    if (call.populateScannedStack)
        process.functionStackSizeScanned[call.dll + "!" + call.function] = static_cast<uint32_t>(call.args.size() * 4);
    engine->WriteRegister(process.GetModeRegister(RegId::SP), uint64_t{kStack});
    if (is64) engine->WriteMemory<uint64_t>(kStack, kReturn);
    else engine->WriteMemory<uint32_t>(kStack, static_cast<uint32_t>(kReturn));
    for (size_t i = 0; i < call.args.size(); ++i) process.SetFunctionArgument(static_cast<uint32_t>(i), call.args[i]);
    engine->WriteRegister(process.GetModeRegister(RegId::AX), uint64_t{0xAAAAAAAAAAAAAAAA});
    if (setup) setup(process);
    Outcome outcome;
    system.FlushPendingLogEvents();
    system.eventCallback = [&](const ToritoEvent& event) {
        outcome.events.push_back(std::format("{}|{}|{:X}|{}|{}", static_cast<int>(event.type), static_cast<int>(event.category),
            event.address, event.description, event.detail));
    };
    try { engine->Start(kHook, 0); } catch (const UnicornEngineException&) {}
    system.FlushPendingLogEvents();
    outcome.ax = engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::AX));
    outcome.sp = engine->ReadRegister<uint64_t>(process.GetModeRegister(RegId::SP));
    outcome.lastError = process.lastError;
    outcome.memory = engine->ReadMemory(kData, 1024);
    return outcome;
}

/**
 * @brief Calculate the stack pointer after a call.
 * @param is64 Whether the guest is 64-bit.
 * @param argc Number of arguments.
 * @return Expected stack pointer.
 */
uint64_t ExpectedSp(bool is64, size_t argc) {
    return is64 ? kStack + 8 : kStack + 4 + 4 * argc;
}

/**
 * @brief Serialize an API hook event for comparison.
 * @param category Event category.
 * @param msg Hook message.
 * @return Serialized event.
 */
std::string ApiHookEvent(int category, const std::string& msg) {
    return std::format("{}|{}|{:X}|{}|", static_cast<int>(EVENT_API_HOOK), category, kHook, msg);
}

}

TEST(User32Hooks, SimpleStatelessAndOverrides) {

    /**
     * @struct Case
     * @brief Expected behavior for an API call.
     */
    struct Case {
        const char* name; ///< API name.
        std::vector<uint64_t> args; ///< Call arguments.
        uint64_t result; ///< Expected return value.
        const char* message; ///< Expected hook message.
        const char* overrideName; ///< Lua override name.
        int category; ///< Expected event category.
    };
    const Case cases[] = {
        {"AttachThreadInput", {100, 200, 1}, 1,
            "AttachThreadInput(idAttach: 100, idAttachTo: 200, fAttach: 1) -> Success: 1",
            "hook_attachThreadInput", CATEGORY_WINDOW},
        {"AttachThreadInput", {10, 20, 0}, 1,
            "AttachThreadInput(idAttach: 10, idAttachTo: 20, fAttach: 0) -> Success: 1",
            "hook_attachThreadInput", CATEGORY_WINDOW},
        {"CountClipboardFormats", {}, 0,
            "CountClipboardFormats() -> 0 (no clipboard data)",
            "hook_countClipboardFormats", CATEGORY_WINDOW},
        {"DefWindowProcA", {0x1234, 0x10, 0x55, 0x66}, 0,
            "DefWindowProcA(hWnd: 0x1234, Msg: 0x10, wParam: 0x55, lParam: 0x66) -> Result: 0",
            "hook_defWindowProcA", CATEGORY_WINDOW},
        {"DefWindowProcW", {0x1234, 0x11, 0x77, 0x88}, 0,
            "DefWindowProcW(hWnd: 0x1234, Msg: 0x11, wParam: 0x77, lParam: 0x88) -> Result: 0",
            "hook_defWindowProcW", CATEGORY_WINDOW},
        {"GetAsyncKeyState", {0x41}, 0,
            "GetAsyncKeyState(vKey: 0x41) -> 0 (not pressed)",
            "hook_getAsyncKeyState", CATEGORY_WINDOW},
        {"GetKeyState", {0x1B}, 0,
            "GetKeyState(nVirtKey: 0x1B) -> 0 (not pressed)",
            "hook_getKeyState", CATEGORY_WINDOW},
        {"GetKeyboardLayout", {42}, 0x04090409,
            "GetKeyboardLayout(idThread: 42) -> HKL: 0x4090409",
            "hook_getKeyboardLayout", CATEGORY_WINDOW},
        {"GetRawInputData", {0x2222, 0x10000003, 0, 0, 0}, 0xFFFFFFFFu,
            "GetRawInputData(hRawInput: 0x2222, uiCommand: 0x10000003) -> (UINT)-1 (no raw input)",
            "hook_getRawInputData", CATEGORY_WINDOW},
        {"OpenClipboard", {0x500}, 1,
            "OpenClipboard(hWndNewOwner: 0x500) -> Success: 1",
            "hook_openClipboard", CATEGORY_WINDOW},
    };
    for (bool is64 : {false, true}) {
        for (const auto& c : cases) {
            Call call{"user32", c.name, c.args, ""};
            auto setup = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(1024, 0x5a)); };
            auto r = Dispatch(is64, call, setup);
            EXPECT_EQ(r.ax, c.result) << c.name;
            EXPECT_EQ(r.sp, ExpectedSp(is64, c.args.size())) << c.name;
            EXPECT_EQ(r.memory, std::vector<uint8_t>(1024, 0x5a)) << c.name;
            ASSERT_EQ(r.events.size(), 1u) << c.name;
            EXPECT_EQ(r.events[0], ApiHookEvent(c.category, c.message)) << c.name;

            call.script = std::string("function ") + c.overrideName + "(p) p:set_return(31) return true end";
            auto ov = Dispatch(is64, call, setup);
            EXPECT_EQ(ov.ax, 31u) << c.name;
            EXPECT_TRUE(ov.events.empty()) << c.name;
        }
    }
}

TEST(User32Hooks, GetSystemMetrics) {
    const std::pair<uint32_t, uint64_t> cases[] = {
        {0, 1920},
        {1, 1080},
        {80, 1},
        {0x1000, 0},
        {999, 0},
        {static_cast<uint32_t>(-1), 0},
    };
    for (bool is64 : {false, true}) {
        for (const auto& [idx, expected] : cases) {
            Call call{"user32", "GetSystemMetrics", {idx}, ""};
            auto r = Dispatch(is64, call);
            EXPECT_EQ(r.ax, expected);
            EXPECT_EQ(r.sp, ExpectedSp(is64, 1));
            ASSERT_EQ(r.events.size(), 1u);
            auto msg = std::format("GetSystemMetrics(nIndex: {}) -> {}", static_cast<int32_t>(idx), expected);
            EXPECT_EQ(r.events[0], ApiHookEvent(CATEGORY_WINDOW, msg));
        }
        Call ovCall{"user32", "GetSystemMetrics", {0}, "function hook_getSystemMetrics(p) p:set_return(77) return true end"};
        EXPECT_EQ(Dispatch(is64, ovCall).ax, 77u);
    }
}

TEST(User32Hooks, MapVirtualKey) {
    for (bool is64 : {false, true}) {
        for (const char* name : {"MapVirtualKeyA", "MapVirtualKeyExA"}) {
            const bool isEx = std::string(name) == "MapVirtualKeyExA";
            for (uint32_t mapType : {0u, 1u, 2u, 3u, 4u, 5u, 99u}) {
                std::vector<uint64_t> args = isEx ? std::vector<uint64_t>{0x41, mapType, 0x04090409} : std::vector<uint64_t>{0x41, mapType};
                Call call{"user32", name, args, ""};
                auto r = Dispatch(is64, call);
                const uint64_t expected = mapType <= 4u ? 0x41u : 0u;
                EXPECT_EQ(r.ax, expected) << name;
                EXPECT_EQ(r.sp, ExpectedSp(is64, args.size())) << name;
                ASSERT_EQ(r.events.size(), 1u) << name;
                auto msg = std::format("{}(uCode: 0x41, uMapType: {}) -> Result: 0x{:X}", name, mapType, expected);
                EXPECT_EQ(r.events[0], ApiHookEvent(CATEGORY_WINDOW, msg));
            }
            const char* ovName = isEx ? "hook_mapVirtualKeyExA" : "hook_mapVirtualKeyA";
            std::vector<uint64_t> args = isEx ? std::vector<uint64_t>{0x41, 0, 0} : std::vector<uint64_t>{0x41, 0};
            Call ovCall{"user32", name, args, std::string("function ") + ovName + "(p) p:set_return(31) return true end"};
            EXPECT_EQ(Dispatch(is64, ovCall).ax, 31u);
        }
    }
}

TEST(User32Hooks, DrawTextExA) {
    for (bool is64 : {false, true}) {
        auto setup = [](WindowsProcess& p) {
            const std::string s = "Hi\n\"World\"";
            p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(s.begin(), s.end()));
            p.GetEngine()->WriteMemory(kData + s.size(), std::vector<uint8_t>{0});
        };
        // cchText = -1 (null-terminated)
        Call c1{"user32", "DrawTextExA", {0x100, kData, static_cast<uint32_t>(-1), kData + 64, 0, 0}, ""};
        auto r1 = Dispatch(is64, c1, setup);
        EXPECT_EQ(r1.ax, 16u);
        EXPECT_EQ(r1.sp, ExpectedSp(is64, 6));
        ASSERT_EQ(r1.events.size(), 1u);
        EXPECT_EQ(r1.events[0], ApiHookEvent(CATEGORY_WINDOW, std::format("DrawTextExA(hdc: 0x100, lpchText: \"Hi\\n\\\"World\\\"\", cchText: -1, lprc: 0x{:X}, dwDTFormat: 0x0) -> Result: 16", kData + 64)));

        // cchText = 2 (bounded) with DT_SINGLELINE (0x20)
        Call c2{"user32", "DrawTextExA", {0x100, kData, 2, 0, 0x20, 0}, ""};
        auto r2 = Dispatch(is64, c2, setup);
        EXPECT_EQ(r2.ax, 16u);
        ASSERT_EQ(r2.events.size(), 1u);
        EXPECT_EQ(r2.events[0], ApiHookEvent(CATEGORY_WINDOW, "DrawTextExA(hdc: 0x100, lpchText: \"Hi\", cchText: 2, lprc: 0x0, dwDTFormat: 0x20) -> Result: 16"));

        // lpchText = 0
        Call c3{"user32", "DrawTextExA", {0x100, 0, 0, 0, 0, 0}, ""};
        auto r3 = Dispatch(is64, c3);
        EXPECT_EQ(r3.ax, 16u);
        ASSERT_EQ(r3.events.size(), 1u);
        EXPECT_EQ(r3.events[0], ApiHookEvent(CATEGORY_WINDOW, "DrawTextExA(hdc: 0x100, lpchText: \"\", cchText: 0, lprc: 0x0, dwDTFormat: 0x0) -> Result: 16"));

        c1.script = "function hook_drawTextExA(p) p:set_return(99) return true end";
        EXPECT_EQ(Dispatch(is64, c1, setup).ax, 99u);
    }
}

TEST(User32Hooks, MemoryWritesKeyboardAndDisplay) {
    for (bool is64 : {false, true}) {
        auto fill = [](WindowsProcess& p) { p.GetEngine()->WriteMemory(kData, std::vector<uint8_t>(1024, 0x5a)); };

        // GetKeyboardState non-null
        Call ks1{"user32", "GetKeyboardState", {kData}, ""};
        auto rks1 = Dispatch(is64, ks1, fill);
        EXPECT_EQ(rks1.ax, 1u);
        EXPECT_EQ(rks1.sp, ExpectedSp(is64, 1));
        EXPECT_EQ(std::vector<uint8_t>(rks1.memory.begin(), rks1.memory.begin() + 256), std::vector<uint8_t>(256, 0));
        EXPECT_EQ(rks1.memory[256], 0x5a);
        ASSERT_EQ(rks1.events.size(), 1u);
        EXPECT_EQ(rks1.events[0], ApiHookEvent(CATEGORY_WINDOW, std::format("GetKeyboardState(lpKeyState: 0x{:X}) -> Success: 1", kData)));

        // GetKeyboardState null
        Call ks0{"user32", "GetKeyboardState", {0}, ""};
        auto rks0 = Dispatch(is64, ks0, fill);
        EXPECT_EQ(rks0.ax, 0u);
        EXPECT_EQ(rks0.memory[0], 0x5a);

        // GetKeynameTextA writes NUL when lpString != 0 && cchSize > 0
        Call kn1{"user32", "GetKeynameTextA", {0x1E0001, kData, 32}, ""};
        auto rkn1 = Dispatch(is64, kn1, fill);
        EXPECT_EQ(rkn1.ax, 0u);
        EXPECT_EQ(rkn1.sp, ExpectedSp(is64, 3));
        EXPECT_EQ(rkn1.memory[0], 0);
        EXPECT_EQ(rkn1.memory[1], 0x5a);
        ASSERT_EQ(rkn1.events.size(), 1u);
        EXPECT_EQ(rkn1.events[0], ApiHookEvent(CATEGORY_WINDOW, std::format("GetKeynameTextA(lParam: 0x1E0001, lpString: 0x{:X}, cchSize: 32) -> 0", kData)));

        // GetKeynameTextA does not write when cchSize <= 0
        Call kn0{"user32", "GetKeynameTextA", {0x1E0001, kData, 0}, ""};
        auto rkn0 = Dispatch(is64, kn0, fill);
        EXPECT_EQ(rkn0.memory[0], 0x5a);

        // EnumDisplayDevicesA success & failure
        Call dda{"user32", "EnumDisplayDevicesA", {0, 0, kData, 0}, ""};
        auto rdda = Dispatch(is64, dda, fill);
        EXPECT_EQ(rdda.ax, 1u);
        EXPECT_EQ(rdda.sp, ExpectedSp(is64, 4));
        DISPLAY_DEVICEA expectedA{};
        expectedA.cb = sizeof(DISPLAY_DEVICEA);
        std::memcpy(expectedA.DeviceName, "\\\\.\\DISPLAY1", 13);
        std::memcpy(expectedA.DeviceString, "Virtual Display Adapter", 24);
        expectedA.StateFlags = DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE;
        std::vector<uint8_t> expBytesA(sizeof(DISPLAY_DEVICEA));
        std::memcpy(expBytesA.data(), &expectedA, sizeof(DISPLAY_DEVICEA));
        EXPECT_EQ(std::vector<uint8_t>(rdda.memory.begin(), rdda.memory.begin() + sizeof(DISPLAY_DEVICEA)), expBytesA);
        EXPECT_EQ(rdda.memory[sizeof(DISPLAY_DEVICEA)], 0x5a);
        ASSERT_EQ(rdda.events.size(), 1u);
        EXPECT_EQ(rdda.events[0], ApiHookEvent(CATEGORY_WINDOW, std::format("EnumDisplayDevicesA(lpDevice: 0x0, iDevNum: 0, lpDisplayDevice: 0x{:X}, dwFlags: 0x0) -> Success: 1", kData)));

        Call ddaFail{"user32", "EnumDisplayDevicesA", {0, 1, kData, 0}, ""};
        auto rddaFail = Dispatch(is64, ddaFail, fill);
        EXPECT_EQ(rddaFail.ax, 0u);
        EXPECT_EQ(rddaFail.memory[0], 0x5a);

        // EnumDisplayDevicesW success
        Call ddw{"user32", "EnumDisplayDevicesW", {0, 0, kData, 2}, ""};
        auto rddw = Dispatch(is64, ddw, fill);
        EXPECT_EQ(rddw.ax, 1u);
        EXPECT_EQ(rddw.sp, ExpectedSp(is64, 4));
        DISPLAY_DEVICEW expectedW{};
        expectedW.cb = sizeof(DISPLAY_DEVICEW);
        const char* dn = "\\\\.\\DISPLAY1";
        for (size_t i = 0; dn[i]; ++i) expectedW.DeviceName[i] = static_cast<char16_t>(dn[i]);
        const char* ds = "Virtual Display Adapter";
        for (size_t i = 0; ds[i]; ++i) expectedW.DeviceString[i] = static_cast<char16_t>(ds[i]);
        expectedW.StateFlags = DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE;
        std::vector<uint8_t> expBytesW(sizeof(DISPLAY_DEVICEW));
        std::memcpy(expBytesW.data(), &expectedW, sizeof(DISPLAY_DEVICEW));
        EXPECT_EQ(std::vector<uint8_t>(rddw.memory.begin(), rddw.memory.begin() + sizeof(DISPLAY_DEVICEW)), expBytesW);
        EXPECT_EQ(rddw.memory[sizeof(DISPLAY_DEVICEW)], 0x5a);
        ASSERT_EQ(rddw.events.size(), 1u);
        EXPECT_EQ(rddw.events[0], ApiHookEvent(CATEGORY_WINDOW, std::format("EnumDisplayDevicesW(lpDevice: 0x0, iDevNum: 0, lpDisplayDevice: 0x{:X}, dwFlags: 0x2) -> Success: 1", kData)));

        // Overrides
        ks1.script = "function hook_getKeyboardState(p) p:set_return(31) return true end";
        EXPECT_EQ(Dispatch(is64, ks1, fill).ax, 31u);
        kn1.script = "function hook_getKeynameTextA(p) p:set_return(31) return true end";
        EXPECT_EQ(Dispatch(is64, kn1, fill).ax, 31u);
        dda.script = "function hook_enumDisplayDevicesA(p) p:set_return(31) return true end";
        EXPECT_EQ(Dispatch(is64, dda, fill).ax, 31u);
        ddw.script = "function hook_enumDisplayDevicesW(p) p:set_return(31) return true end";
        EXPECT_EQ(Dispatch(is64, ddw, fill).ax, 31u);
    }
}

TEST(User32Hooks, TelemetryHooks) {
    for (bool is64 : {false, true}) {
        // GetClipboardData
        Call clip{"user32", "GetClipboardData", {13}, ""};
        auto rclip = Dispatch(is64, clip);
        EXPECT_EQ(rclip.ax, 0u);
        EXPECT_EQ(rclip.sp, ExpectedSp(is64, 1));
        ASSERT_EQ(rclip.events.size(), 2u);
        EXPECT_NE(rclip.events[0].find("GetClipboardData(format: 0xD)"), std::string::npos);
        EXPECT_NE(rclip.events[0].find("\"technique\":\"clipboard_theft\""), std::string::npos);
        EXPECT_NE(rclip.events[0].find("\"format\":13"), std::string::npos);
        EXPECT_EQ(rclip.events[1], ApiHookEvent(CATEGORY_WINDOW, "GetClipboardData(uFormat: 0xD) -> NULL (no clipboard data)"));
        clip.script = "function hook_getClipboardData(p) p:set_return(31) return true end";
        EXPECT_EQ(Dispatch(is64, clip).ax, 31u);

        // FindWindowA / W / ExA / ExW
        auto setup = [](WindowsProcess& p) {
            auto* e = p.GetEngine();
            e->WriteMemory(kData, std::vector<uint8_t>{'C', 'l', 's', 0});
            e->WriteMemory(kData + 32, std::vector<uint8_t>{'W', 'i', 'n', 0});
            WriteWString(e, kData + 64, "ClsW");
            WriteWString(e, kData + 96, "WinW");
        };

        /**
         * @struct FwCase
         * @brief Expected window lookup behavior.
         */
        struct FwCase {
            const char* name; ///< API name.
            std::vector<uint64_t> args; ///< Call arguments.
            const char* cls; ///< Expected window class.
            const char* win; ///< Expected window name.
            const char* ov; ///< Lua override name.
        };
        const FwCase fwCases[] = {
            {"FindWindowA", {kData, kData + 32}, "Cls", "Win", "hook_findWindowA"},
            {"FindWindowW", {kData + 64, kData + 96}, "ClsW", "WinW", "hook_findWindowW"},
            {"FindWindowExA", {0, 0, kData, 0}, "Cls", "", "hook_findWindowExA"},
            {"FindWindowExW", {0, 0, kData + 64, kData + 96}, "ClsW", "WinW", "hook_findWindowExW"},
        };
        for (const auto& f : fwCases) {
            Call call{"user32", f.name, f.args, ""};
            auto r = Dispatch(is64, call, setup);
            EXPECT_EQ(r.ax, 0u) << f.name;
            EXPECT_EQ(r.sp, ExpectedSp(is64, f.args.size())) << f.name;
            ASSERT_EQ(r.events.size(), 2u) << f.name;
            const char* target = f.win[0] ? f.win : f.cls;
            EXPECT_NE(r.events[0].find(std::format("{}(\"{}\")", f.name, target)), std::string::npos) << f.name;
            EXPECT_NE(r.events[0].find("\"technique\":\"window_detection\""), std::string::npos) << f.name;
            EXPECT_NE(r.events[0].find(std::format("\"class\":\"{}\"", f.cls)), std::string::npos) << f.name;
            EXPECT_NE(r.events[0].find(std::format("\"window\":\"{}\"", f.win)), std::string::npos) << f.name;
            auto logMsg = std::format("{}(class: \"{}\", window: \"{}\") -> NULL", f.name, f.cls, f.win);
            EXPECT_EQ(r.events[1], ApiHookEvent(CATEGORY_ANTI_ANALYSIS, logMsg)) << f.name;

            call.script = std::string("function ") + f.ov + "(p) p:set_return(31) return true end";
            EXPECT_EQ(Dispatch(is64, call, setup).ax, 31u) << f.name;
        }
    }
}

TEST(User32Hooks, MessageBoxVariants) {

    /**
     * @struct MbCase
     * @brief Expected message box result.
     */
    struct MbCase {
        uint32_t uType; ///< Message box type.
        uint64_t expected; ///< Expected return value.
        const char* name; ///< Expected result name.
    };
    const MbCase types[] = {
        {0, 1, "IDOK"},
        {1, 2, "IDCANCEL"},
        {2, 5, "IDIGNORE"},
        {3, 2, "IDCANCEL"},
        {4, 7, "IDNO"},
        {5, 2, "IDCANCEL"},
        {6, 11, "IDCONTINUE"},
        {0x40, 1, "IDOK"},
    };
    auto setup = [](WindowsProcess& p) {
        WriteWString(p.GetEngine(), kData, "Hello\n\"Msg\"");
        WriteWString(p.GetEngine(), kData + 64, "Cap'1");
    };
    for (bool is64 : {false, true}) {
        for (const auto& t : types) {
            Call mb{"user32", "MessageBoxW", {0x10, kData, kData + 64, t.uType}, ""};
            auto rmb = Dispatch(is64, mb, setup);
            EXPECT_EQ(rmb.ax, t.expected);
            EXPECT_EQ(rmb.sp, ExpectedSp(is64, 4));
            ASSERT_EQ(rmb.events.size(), 1u);
            auto mbMsg = std::format("MessageBoxW(hWnd: 0x10, lpText: 0x{:X} (\"Hello\\n\\\"Msg\\\"\"), lpCaption: 0x{:X} (\"Cap\\'1\"), uType: 0x{:X}) -> Result: {} ({})",
                kData, kData + 64, t.uType, t.name, t.expected);
            EXPECT_EQ(rmb.events[0], ApiHookEvent(CATEGORY_WINDOW, mbMsg));

            Call mbt{"user32", "MessageBoxTimeoutW", {0x10, kData, kData + 64, t.uType, 1033, 5000}, ""};
            auto rmbt = Dispatch(is64, mbt, setup);
            EXPECT_EQ(rmbt.ax, t.expected);
            EXPECT_EQ(rmbt.sp, ExpectedSp(is64, 6));
            ASSERT_EQ(rmbt.events.size(), 1u);
            auto mbtMsg = std::format("MessageBoxTimeoutW(hWnd: 0x10, lpText: \"Hello\\n\\\"Msg\\\"\", lpCaption: \"Cap\\'1\", uType: 0x{:X}, wLanguageId: 1033, dwMilliseconds: 5000) -> Result: {} ({})",
                t.uType, t.expected, t.name);
            EXPECT_EQ(rmbt.events[0], ApiHookEvent(CATEGORY_WINDOW, mbtMsg));
        }
        Call ov1{"user32", "MessageBoxW", {0, 0, 0, 0}, "function hook_messageBoxW(p) p:set_return(31) return true end"};
        EXPECT_EQ(Dispatch(is64, ov1).ax, 31u);
        Call ov2{"user32", "MessageBoxTimeoutW", {0, 0, 0, 0, 0, 0}, "function hook_messageBoxTimeoutW(p) p:set_return(31) return true end"};
        EXPECT_EQ(Dispatch(is64, ov2).ax, 31u);
    }
}

TEST(User32Hooks, LuaRegistrationAndX86Argc) {

    /**
     * @struct Entry
     * @brief Export and argument count.
     */
    struct Entry {
        const char* name; ///< API name.
        size_t argc; ///< Argument count.
    };
    const Entry moved[] = {
        {"AttachThreadInput", 3},
        {"CountClipboardFormats", 0},
        {"DefWindowProcA", 4},
        {"DefWindowProcW", 4},
        {"DrawTextExA", 6},
        {"EnumDisplayDevicesA", 4},
        {"EnumDisplayDevicesW", 4},
        {"FindWindowA", 2},
        {"FindWindowExA", 4},
        {"FindWindowExW", 4},
        {"FindWindowW", 2},
        {"GetAsyncKeyState", 1},
        {"GetClipboardData", 1},
        {"GetKeyState", 1},
        {"GetKeyboardLayout", 1},
        {"GetKeyboardState", 1},
        {"GetKeynameTextA", 3},
        {"GetRawInputData", 5},
        {"GetSystemMetrics", 1},
        {"MapVirtualKeyA", 2},
        {"MapVirtualKeyExA", 3},
        {"MessageBoxTimeoutW", 6},
        {"MessageBoxW", 4},
        {"OpenClipboard", 1},
    };
    WindowsSystem system(SystemInfo('C', {}, {}, true));
    for (const auto& e : moved) {
        EXPECT_EQ(system.systemCodeHooks.count(std::string("user32!") + e.name), 0u) << e.name;
        Call call{"user32", e.name, std::vector<uint64_t>(e.argc, 0), "", false};
        auto r = Dispatch(false, call);
        EXPECT_EQ(r.sp, ExpectedSp(false, e.argc)) << e.name;
    }
    EXPECT_EQ(system.systemCodeHooks.count("user32!GetForegroundWindow"), 1u);
    EXPECT_EQ(system.systemCodeHooks.count("user32!PostQuitMessage"), 1u);
}
