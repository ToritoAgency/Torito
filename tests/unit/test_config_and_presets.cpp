#include <gtest/gtest.h>
#include <torito/Torito.hpp>

#include <stdexcept>

TEST(ConfigAndPresets, DefaultConfigRejectsMissingVfsRoot) {
    torito::EngineConfig cfg = torito::EngineConfig::Default();
    EXPECT_TRUE(cfg.vfsRoot.empty());
    EXPECT_FALSE(cfg.useTemporaryVfsRoot);
    EXPECT_THROW(torito::Engine{cfg}, std::invalid_argument);
}

TEST(ConfigAndPresets, DefaultWithTempVfsInitializesAndCleansUp) {
    torito::EngineConfig cfg = torito::EngineConfig::DefaultWithTempVfs();
    EXPECT_TRUE(cfg.useTemporaryVfsRoot);

    torito::Engine engine(cfg);
    EXPECT_FALSE(engine.IsRunning());
    EXPECT_FALSE(engine.IsPaused());
}

TEST(ConfigAndPresets, InvalidKernelOffsetsPathThrowsConfigError) {
    torito::EngineConfig cfg = torito::EngineConfig::DefaultWithTempVfs();
    cfg.kernelOffsetsJsonPath = "/nonexistent/torito/kernel_offsets_does_not_exist.json";

    EXPECT_THROW({
        try {
            torito::Engine engine(cfg);
        } catch (const torito::ConfigError& e) {
            EXPECT_EQ(e.code(), torito::ErrorCode::InvalidConfig);
            throw;
        }
    }, torito::ConfigError);
}

TEST(ConfigAndPresets, DeterministicCpuDiskAndOsPresetsAreConsistent) {
    const CPUInfo intel = CPUInfo::Intel_Core_i7_7700K();
    const CPUInfo amd = CPUInfo::AMD_Ryzen_3700X();
    const CPUInfo kvm = CPUInfo::KVM_Virtual();
    EXPECT_EQ(intel.leaf0.vendorId, "GenuineIntel");
    EXPECT_EQ(amd.leaf0.vendorId, "AuthenticAMD");
    EXPECT_EQ(kvm.leaf0.vendorId, "GenuineIntel");
    EXPECT_EQ(kvm.leaf40000000.vendorId, std::string("KVMKVMKVM\0\0\0", 12));

    const auto cOnly1 = DiskInfo::Preset_OnlyC_Deterministic();
    const auto cOnly2 = DiskInfo::Preset_OnlyC_Deterministic();
    ASSERT_EQ(cOnly1.size(), 1u);
    ASSERT_EQ(cOnly2.size(), 1u);
    EXPECT_EQ(cOnly1[0].hardwareSerial, cOnly2[0].hardwareSerial);
    EXPECT_EQ(cOnly1[0].volumeSerial, cOnly2[0].volumeSerial);
    EXPECT_EQ(cOnly1[0].mountPoint, "C:\\");

    const auto cd = DiskInfo::Preset_CAndD_Deterministic();
    ASSERT_EQ(cd.size(), 2u);
    EXPECT_EQ(cd[1].mountPoint, "D:\\");

    const auto win10 = KUSER_SHARED_DATA::Windows10_22H2();
    const auto win11 = KUSER_SHARED_DATA::Windows11_23H2();
    const auto srv22 = KUSER_SHARED_DATA::WindowsServer2022();
    EXPECT_EQ(win10.NtBuildNumber, 19045u);
    EXPECT_EQ(win11.NtBuildNumber, 22631u);
    EXPECT_EQ(srv22.NtBuildNumber, 20348u);
}
