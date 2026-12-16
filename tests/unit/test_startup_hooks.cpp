#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>

/**
 * @namespace
 * @brief Contains the startup hook test helpers.
 */
namespace {
constexpr uint64_t kHook = 0x300000;    ///< Hooked export address
constexpr uint64_t kReturn = 0x200000;  ///< Guest return address
constexpr uint64_t kStack = 0x201000;   ///< Stack pointer at entry
constexpr uint64_t kData = 0x202000;    ///< Scratch buffer

/**
 * @struct Guest
 * @brief One process on which several hooked calls can be made.
 */
struct Guest {
    std::unique_ptr<WindowsSystem> system;    ///< Owning system
    std::unique_ptr<WindowsProcess> process;  ///< Process under test

    /**
     * @brief Sets up a process with heap, shared data and dispatcher.
     * @param is64 Process bitness.
     */
    explicit Guest(bool is64) {
        system = std::make_unique<WindowsSystem>(SystemInfo('C', {}, {}, true));
        process = std::make_unique<WindowsProcess>(system.get(), is64, 123, 0, false, "");
        process->SetupContext(process->processInfo.config.context);
        process->SetupKUserSharedData(KUSER_SHARED_DATA::Windows10_22H2());
        process->SetupHeap(process->processInfo.config.heap);
        process->GetEngine()->AllocateMemory(kReturn, 0x3000, UC_PROT_ALL);
        process->GetEngine()->AllocateMemory(kHook, 0x1000, UC_PROT_READ);
        process->SetupDispatcher();
        // ud2 ends each run as soon as the hook returns
        process->GetEngine()->WriteMemory(kReturn, std::vector<uint8_t>{0x0F, 0x0B});
    }

    /**
     * @brief Calls a hooked export and checks the stack was cleaned up.
     * @param name Name as dll!function.
     * @param args Argument values.
     * @return EAX/RAX after the call.
     */
    uint64_t Call(const std::string& name, const std::vector<uint64_t>& args) {
        const bool is64 = process->Is64Mode();
        auto* engine = process->GetEngine();
        const auto bang = name.find('!');
        CodeHookCallback cpp;
        if (auto it = system->systemCodeHooks.find(name); it != system->systemCodeHooks.end()) cpp = it->second;
        auto& hooks = is64 ? process->processInfo.hookInfo64 : process->processInfo.hookInfo32;
        hooks.fastLookup[kHook] = {cpp, name.substr(0, bang), name.substr(bang + 1)};
        process->functionStackSizeScanned[name] = static_cast<uint32_t>(args.size() * 4);
        engine->WriteRegister(process->GetModeRegister(RegId::SP), uint64_t{kStack});
        if (is64) engine->WriteMemory<uint64_t>(kStack, kReturn);
        else engine->WriteMemory<uint32_t>(kStack, static_cast<uint32_t>(kReturn));
        for (size_t i = 0; i < args.size(); ++i) process->SetFunctionArgument(static_cast<uint32_t>(i), args[i]);
        try { engine->Start(kHook, 0); } catch (const UnicornEngineException&) {}
        EXPECT_EQ(engine->ReadRegister<uint64_t>(process->GetModeRegister(RegId::SP)), is64 ? kStack + 8 : kStack + 4 + 4 * args.size()) << name;
        return engine->ReadRegister<uint64_t>(process->GetModeRegister(RegId::AX));
    }

    /**
     * @brief Reads a guest value.
     * @param address Guest address.
     * @return The value.
     */
    template <typename T> T Read(uint64_t address) { return process->GetEngine()->ReadMemory<T>(address); }

    /**
     * @brief Writes a guest value.
     * @param address Guest address.
     * @param value The value.
     */
    template <typename T> void Write(uint64_t address, const T& value) { process->GetEngine()->WriteMemory<T>(address, value); }
};
}

TEST(StartupHooks, GetVersionExW) {
    for (bool is64 : {false, true}) for (const char* dll : {"kernel32", "kernelbase"}) {
        Guest guest(is64);
        const std::string name = std::string(dll) + "!GetVersionExW";
        guest.Write<uint32_t>(kData, 0x11C);
        EXPECT_EQ(guest.Call(name, {kData}), 1u);
        EXPECT_EQ(guest.Read<uint32_t>(kData + 4), 10u);
        EXPECT_EQ(guest.Read<uint32_t>(kData + 12), 19045u);
        EXPECT_EQ(guest.Read<uint32_t>(kData + 16), 2u);
        EXPECT_EQ(guest.Read<uint8_t>(kData + 0x11A), 1u);
        guest.Write<uint32_t>(kData, 4);
        EXPECT_EQ(guest.Call(name, {kData}), 0u);
        EXPECT_EQ(guest.process->lastError, 122u);
    }
}

TEST(StartupHooks, InitializeCriticalSectionAndSpinCount) {
    for (bool is64 : {false, true}) {
        Guest guest(is64);
        EXPECT_EQ(guest.Call("kernelbase!InitializeCriticalSectionAndSpinCount", {kData, 4000}), 1u);
        EXPECT_EQ(guest.Read<int32_t>(kData + (is64 ? 8 : 4)), -1);
        EXPECT_EQ(guest.Read<uint32_t>(kData + (is64 ? 32 : 20)), 4000u);
        EXPECT_EQ(guest.Call("kernel32!InitializeCriticalSectionAndSpinCount", {0, 0}), 0u);
        EXPECT_EQ(guest.process->lastError, 87u);
    }
}

TEST(StartupHooks, LCMapStringW) {
    for (bool is64 : {false, true}) {
        Guest guest(is64);
        const std::string name = "kernelbase!LCMapStringW";
        const uint64_t out = kData + 32;
        guest.Write(kData, std::array<uint16_t, 4>{'a', 'B', 'c', 0});
        const uint64_t terminated = 0xFFFFFFFF;
        EXPECT_EQ(guest.Call(name, {0, 0x200, kData, terminated, 0, 0}), 4u);
        EXPECT_EQ(guest.Call(name, {0, 0x200, kData, terminated, out, 8}), 4u);
        EXPECT_EQ(guest.Read<uint64_t>(out), 0x0000004300420041ull);
        EXPECT_EQ(guest.Call(name, {0, 0x100, kData, 3, out, 8}), 3u);
        EXPECT_EQ(guest.Read<uint16_t>(out + 2), 'b');
        EXPECT_EQ(guest.Call(name, {0, 0x100, kData, 3, out, 1}), 0u);
        EXPECT_EQ(guest.process->lastError, 122u);
        EXPECT_EQ(guest.Call(name, {0, 0x400, kData, 3, out, 8}), 0u);
        EXPECT_EQ(guest.process->lastError, 1004u);
    }
}

TEST(StartupHooks, Heap) {
    for (bool is64 : {false, true}) {
        Guest guest(is64);
        const uint64_t processHeap = is64 ? guest.process->processInfo.config.heap.address64 : guest.process->processInfo.config.heap.address32;
        const uint64_t unknown = is64 ? UINT64_MAX : UINT32_MAX;
        const uint64_t heap = guest.Call("kernel32!HeapCreate", {0, 0, 0});
        ASSERT_NE(heap, 0u);
        const uint64_t block = guest.Call("kernel32!HeapAlloc", {heap, 0, 13});
        ASSERT_NE(block, 0u);
        EXPECT_EQ(guest.Call("ntdll!RtlSizeHeap", {heap, 0, block}), 13u);
        EXPECT_EQ(guest.Call("ntdll!RtlSizeHeap", {heap, 0, block + 8}), unknown);

        for (const char* dll : {"kernel32", "kernelbase"}) {
            const std::string set = std::string(dll) + "!HeapSetInformation";
            guest.Write<uint32_t>(kData, 2);
            EXPECT_EQ(guest.Call(set, {heap, 0, kData, 4}), 1u);
            EXPECT_EQ(guest.Call(set, {0, 1, 0, 0}), 1u);
            EXPECT_EQ(guest.Call(set, {heap, 0, kData, 2}), 0u);
            EXPECT_EQ(guest.process->lastError, 87u);
            EXPECT_EQ(guest.Call(set, {0x1234, 1, 0, 0}), 0u);
            EXPECT_EQ(guest.process->lastError, 6u);
        }

        EXPECT_EQ(guest.Call("kernelbase!HeapDestroy", {processHeap}), 0u);
        EXPECT_EQ(guest.Call("kernel32!HeapDestroy", {heap}), 1u);
        EXPECT_EQ(guest.Call("kernel32!HeapDestroy", {heap}), 0u);
        EXPECT_EQ(guest.process->lastError, 6u);

        const uint64_t second = guest.Call("kernel32!HeapCreate", {0, 0, 0});
        EXPECT_EQ(guest.Call("ntdll!RtlDestroyHeap", {second}), 0u);
        EXPECT_EQ(guest.Call("ntdll!RtlDestroyHeap", {second}), second);
    }
}

TEST(StartupHooks, CommandLineToArgvW) {

    /**
     * @struct Case
     * @brief Holds a command line and its expected arguments.
     */
    struct Case {
        std::u16string line; ///< Command line to parse.
        std::vector<std::u16string> args; ///< Expected arguments.
    };
    const Case cases[] = {
        {u"a.exe one\ttwo  ", {u"a.exe", u"one", u"two"}},
        {uR"("C:\Program Files\a.exe" "b c" d)", {uR"(C:\Program Files\a.exe)", u"b c", u"d"}},
        {uR"(a.exe "abc" d e)", {u"a.exe", u"abc", u"d", u"e"}},
        {uR"(a.exe a\\\b d"e f"g h)", {u"a.exe", uR"(a\\\b)", u"de fg", u"h"}},
        {uR"(a.exe a\\\"b c d)", {u"a.exe", uR"(a\"b)", u"c", u"d"}},
        {uR"(a.exe a\\\\"b c" d e)", {u"a.exe", uR"(a\\b c)", u"d", u"e"}},
        {uR"(a.exe "" x)", {u"a.exe", u"", u"x"}},
        {uR"(a.exe "a"" b)", {u"a.exe", uR"(a")", u"b"}},
    };
    for (bool is64 : {false, true}) for (const Case& test : cases) {
        Guest guest(is64);
        for (size_t i = 0; i <= test.line.size(); ++i)
            guest.Write<uint16_t>(kData + 2 * i, static_cast<uint16_t>(test.line[i]));
        const uint64_t count = kData + 0x800;
        const uint64_t argv = guest.Call("shell32!CommandLineToArgvW", {kData, count});
        ASSERT_NE(argv, 0u);
        ASSERT_EQ(guest.Read<uint32_t>(count), test.args.size());
        for (size_t i = 0; i < test.args.size(); ++i) {
            const uint64_t pointer = is64 ? guest.Read<uint64_t>(argv + 8 * i) : guest.Read<uint32_t>(argv + 4 * i);
            std::u16string value;
            for (uint64_t at = pointer; uint16_t unit = guest.Read<uint16_t>(at); at += 2) value += static_cast<char16_t>(unit);
            EXPECT_TRUE(value == test.args[i]) << "case " << &test - cases << " argument " << i;
        }
    }
}
