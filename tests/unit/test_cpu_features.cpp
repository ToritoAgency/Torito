#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>

/**
 * @namespace
 * @brief Helpers for CPU feature tests.
 */
namespace {

/**
 * @struct Instruction
 * @brief One encoded instruction and the features that advertise it.
 */
struct Instruction {
    const char* name;           ///< Mnemonic
    std::vector<uint8_t> code;  ///< Machine code
};

constexpr uint64_t kCode = 0x300000; ///< Code page
constexpr uint64_t kData = 0x301000; ///< Operand page

/**
 * @brief Runs one instruction on a configured process.
 * @param process The process to run on.
 * @param code Machine code.
 * @return True if the emulator executed it.
 */
bool Executes(WindowsProcess& process, const std::vector<uint8_t>& code) {
    auto* engine = process.GetEngine();
    engine->WriteRegister(UC_X86_REG_RDI, uint64_t{kData});
    engine->WriteMemory(kCode, code);
    try { engine->Start(kCode, kCode + code.size()); } catch (const UnicornEngineException&) { return false; }
    return true;
}
}

TEST(CpuFeatures, EveryAdvertisedInstructionExecutes) {
    for (const CPUInfo& preset : {CPUInfo::Intel_Core_i7_7700K(), CPUInfo::AMD_Ryzen_3700X(), CPUInfo::KVM_Virtual()}) {
        WindowsSystem system(SystemInfo('C', {}, {}, true));
        WindowsProcess process(&system, true, 123, 0, false, "");
        process.SetupContext(process.processInfo.config.context);
        process.SetupCPU(preset);
        process.GetEngine()->AllocateMemory(kCode, 0x2000, UC_PROT_ALL);
        const CPUInfo& cpu = process.cpuInfo;

        EXPECT_EQ(cpu.leaf1.features & (CPUInfo::AVX | CPUInfo::FMA | CPUInfo::F16C), 0u);
        EXPECT_FALSE(cpu.leaf7.hasAVX2 || cpu.leaf7.hasAVX512F || cpu.leaf7.hasADX || cpu.leaf7.hasRDPID);

        std::vector<Instruction> advertised;
        auto add = [&](bool present, const char* name, std::vector<uint8_t> code) {
            if (present) advertised.push_back({name, std::move(code)});
        };
        const uint64_t leaf1 = cpu.leaf1.features;
        add(leaf1 & CPUInfo::SSE3, "haddps", {0xF2, 0x0F, 0x7C, 0xC1});
        add(leaf1 & CPUInfo::SSSE3, "pshufb", {0x66, 0x0F, 0x38, 0x00, 0xC1});
        add(leaf1 & CPUInfo::SSE4_1, "pmulld", {0x66, 0x0F, 0x38, 0x40, 0xC1});
        add(leaf1 & CPUInfo::SSE4_2, "pcmpgtq", {0x66, 0x0F, 0x38, 0x37, 0xC1});
        add(leaf1 & CPUInfo::POPCNT, "popcnt", {0xF3, 0x0F, 0xB8, 0xC3});
        add(leaf1 & CPUInfo::AES, "aesenc", {0x66, 0x0F, 0x38, 0xDC, 0xC1});
        add(leaf1 & CPUInfo::PCLMULQDQ, "pclmulqdq", {0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x00});
        add(leaf1 & CPUInfo::CMPXCHG16B, "cmpxchg16b", {0x48, 0x0F, 0xC7, 0x0F});
        add(leaf1 & CPUInfo::MOVBE, "movbe", {0x0F, 0x38, 0xF0, 0x07});
        add(leaf1 & CPUInfo::RDRAND, "rdrand", {0x0F, 0xC7, 0xF0});
        add(leaf1 & CPUInfo::OSXSAVE, "xgetbv", {0x0F, 0x01, 0xD0});
        add(cpu.leaf7.hasBMI1, "andn", {0xC4, 0xE2, 0x60, 0xF2, 0xC1});
        add(cpu.leaf7.hasBMI2, "shlx", {0xC4, 0xE2, 0x61, 0xF7, 0xC1});
        add(cpu.leaf7.hasRDSEED, "rdseed", {0x0F, 0xC7, 0xF8});
        add(cpu.leaf7.hasFSGSBASE, "rdfsbase", {0xF3, 0x48, 0x0F, 0xAE, 0xC0});

        for (const Instruction& instruction : advertised)
            EXPECT_TRUE(Executes(process, instruction.code)) << cpu.leaf0.vendorId << " " << instruction.name;
    }
}

TEST(CpuFeatures, SharedDataMatchesProcessorFeatures) {
    for (bool unsupported : {false, true}) {
        WindowsSystem system(SystemInfo('C', {}, {}, true));
        WindowsProcess process(&system, true, 123, 0, false, "");
        process.SetupContext(process.processInfo.config.context);
        CPUInfo cpu = CPUInfo::Intel_Core_i7_7700K();
        cpu.reportUnsupportedFeatures = unsupported;
        process.SetupCPU(cpu);
        process.SetupKUserSharedData(KUSER_SHARED_DATA::Windows10_22H2());
        const auto shared = process.GetEngine()->ReadMemory<KUSER_SHARED_DATA>(process.processInfo.config.context.kuserSharedDataAddress);

        for (uint32_t feature = 0; feature < 64; ++feature)
            EXPECT_EQ(shared.ProcessorFeatures[feature], process.IsCpuFeaturePresent(feature)) << feature;
        EXPECT_TRUE(shared.ProcessorFeatures[10]);
        EXPECT_EQ(shared.ProcessorFeatures[39], unsupported);
        EXPECT_EQ(shared.ProcessorFeatures[40], unsupported);
        EXPECT_FALSE(shared.ProcessorFeatures[41]);
    }
}
