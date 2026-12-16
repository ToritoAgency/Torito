#ifndef TORITO_ENVIRONMENTTYPES_HPP
#define TORITO_ENVIRONMENTTYPES_HPP

#include <torito/Export.hpp>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

/**
 * @struct CPUInfo
 * @brief Emulated CPUID / processor feature configuration exposed to guest code.
 */
struct CPUInfo {

    /**
     * @enum ExtendedFeatures
     * @brief Extended Features for Leaf 0x80000001.
     */
    enum ExtendedFeatures : uint64_t {
        // ECX Bits
        LAHF_SAHF   = 1ULL << (32 + 0),     ///< LAHF and SAHF in 64-bit mode
        SVM         = 1ULL << (32 + 2),     ///< Secure Virtual Machine (AMD)

        // EDX Bits
        LM          = 1ULL << 29,           ///< Long Mode (x86-64)
        NX          = 1ULL << 20,           ///< No-Execute Page Protection
        RDTSCP      = 1ULL << 27,           ///< RDTSCP Instruction
        SYSCALL     = 1ULL << 11            ///< SYSCALL/SYSRET Instructions
    };

    /**
     * @enum Features
     * @brief CPU Features for Leaf 0x1.
     */
    enum Features : uint64_t {
        // EDX Bits
        CLFSH       = 1ULL << 19,           ///< CLFLUSH Instruction
        CMOV        = 1ULL << 15,           ///< Conditional Move Instructions
        CX8         = 1ULL << 8,            ///< CMPXCHG8B Instruction
        FPU         = 1ULL << 0,            ///< Floating Point Unit On-Chip
        FXSR        = 1ULL << 24,           ///< FXSAVE/FXRSTOR Instructions
        HTT         = 1ULL << 28,           ///< Hyper-Threading Technology
        MMX         = 1ULL << 23,           ///< MultiMedia Extensions
        SSE         = 1ULL << 25,           ///< Streaming SIMD Extensions
        SSE2        = 1ULL << 26,           ///< Streaming SIMD Extensions 2
        TSC         = 1ULL << 4,            ///< Time Stamp Counter (RDTSC)

        // ECX Bits
        AES         = 1ULL << (32 + 25),    ///< AES Instruction Set
        AVX         = 1ULL << (32 + 28),    ///< Advanced Vector Extensions
        CMPXCHG16B  = 1ULL << (32 + 13),    ///< CMPXCHG16B Instruction
        F16C        = 1ULL << (32 + 29),    ///< 16-bit Floating-Point Conversion
        FMA         = 1ULL << (32 + 12),    ///< Fused Multiply-Add
        HYPERVISOR  = 1ULL << (32 + 31),    ///< Running on a hypervisor
        MONITOR     = 1ULL << (32 + 3),     ///< MONITOR/MWAIT Instructions
        MOVBE       = 1ULL << (32 + 22),    ///< MOVBE Instruction
        OSXSAVE     = 1ULL << (32 + 27),    ///< OS Enabled XSAVE
        PCLMULQDQ   = 1ULL << (32 + 1),     ///< Carry-less Multiplication
        POPCNT      = 1ULL << (32 + 23),    ///< POPCNT Instruction
        RDRAND      = 1ULL << (32 + 30),    ///< RDRAND Instruction
        SSE3        = 1ULL << (32 + 0),     ///< Streaming SIMD Extensions 3
        SSE4_1      = 1ULL << (32 + 19),    ///< Streaming SIMD Extensions 4.1
        SSE4_2      = 1ULL << (32 + 20),    ///< Streaming SIMD Extensions 4.2
        SSSE3       = 1ULL << (32 + 9),     ///< Supplemental Streaming SIMD Extensions 3
        VMX         = 1ULL << (32 + 5)      ///< Virtual Machine Extensions (Intel)
    };

    // Metadata
    uint32_t maxBasicLeaf{};                ///< Max basic leaf
    uint32_t maxExtendedLeaf{};             ///< Max extended leaf

    /**
     * @struct
     * @brief Leaf 0x0: Vendor ID.
     */
    struct {
        std::string vendorId;               ///< Vendor ID
    } leaf0{}; ///< CPUID leaf0 data.

    /**
     * @struct
     * @brief Leaf 0x1: Processor Info and Features.
     */
    struct {
        uint32_t family;                    ///< Family
        uint64_t features;                  ///< Features
        uint32_t model;                     ///< Model
        uint32_t stepping;                  ///< Stepping
    } leaf1{}; ///< CPUID leaf1 data.

    /**
     * @struct
     * @brief Leaf 0x4: Topology.
     */
    struct {
        uint32_t cores;                     ///< Cores
        uint32_t l1_ebx;                    ///< L1 EBX
        uint32_t l1_ecx;                    ///< L1 ECX
        uint32_t l2_ebx;                    ///< L2 EBX
        uint32_t l2_ecx;                    ///< L2 ECX
        uint32_t l3_ebx;                    ///< L3 EBX
        uint32_t l3_ecx;                    ///< L3 ECX
        uint32_t threads;                   ///< Threads
    } leaf4{}; ///< CPUID leaf4 data.

    /**
     * @struct
     * @brief Leaf 0x7: Extended Features.
     */
    struct {
        bool hasADX;                        ///< Has ADX (multi-precision add-carry)
        bool hasAVX2;                       ///< Has AVX2
        bool hasAVX512F;                    ///< Has AVX-512 Foundation
        bool hasBMI1;                       ///< Has BMI1
        bool hasBMI2;                       ///< Has BMI2
        bool hasERMS;                       ///< Has Enhanced REP MOVSB/STOSB
        bool hasFSGSBASE;                   ///< Has RDFSBASE/RDGSBASE/WRFSBASE/WRGSBASE
        bool hasRDPID;                      ///< Has RDPID Instruction
        bool hasRDSEED;                     ///< Has RDSEED Instruction
        bool hasSMAP;                       ///< Has Supervisor Mode Access Prevention
    } leaf7{}; ///< CPUID leaf7 data.

    /**
     * @struct
     * @brief Leaf 0x15: Time Stamp Counter and Clock Info.
     */
    struct {
        uint32_t crystalClockHz;            ///< Crystal Clock Hz
    } leaf15{}; ///< CPUID leaf15 data.

    /**
     * @struct
     * @brief Leaf 0x16: Processor Frequency Info.
     */
    struct {
        uint32_t baseMhz;                   ///< Base MHz
        uint32_t busMhz;                    ///< Bus MHz
        uint32_t maxMhz;                    ///< Max MHz
    } leaf16{}; ///< CPUID leaf16 data.

    /**
     * @struct
     * @brief Leaf 0x40000000: Hypervisor Vendor ID.
     */
    struct {
        std::string vendorId;               ///< Vendor ID
    } leaf40000000{}; ///< CPUID leaf40000000 data.

    /**
     * @struct
     * @brief Leaf 0x80000001: Extended Processor Info.
     */
    struct {
        uint64_t extendedFeatures;          ///< Extended Features
    } leaf80000001{}; ///< CPUID leaf80000001 data.

    /**
     * @struct
     * @brief Leaf 0x80000002 - 0x80000004: Processor Brand String.
     */
    struct {
        std::string brandString;            ///< Brand String
    } leaf80000002_4{}; ///< CPUID leaf80000002_4 data.

    /**
     * @struct
     * @brief Leaf 0x8000001D: Cache Topology (AMD).
     */
    struct {
        uint32_t l1_ebx;                    ///< L1 EBX
        uint32_t l1_ecx;                    ///< L1 ECX
        uint32_t l2_ebx;                    ///< L2 EBX
        uint32_t l2_ecx;                    ///< L2 ECX
        uint32_t l3_ebx;                    ///< L3 EBX
        uint32_t l3_ecx;                    ///< L3 ECX
    } leaf8000001D{}; ///< CPUID leaf8000001D data.

    bool reportUnsupportedFeatures = false; ///< Keep flags the emulator cannot execute (AVX, AVX2, AVX-512F, FMA, F16C, ADX, RDPID)

    /**
     * @brief Clears every feature flag whose instructions the emulator rejects.
     */
    void MaskUnsupportedFeatures() {
        leaf1.features &= ~(static_cast<uint64_t>(AVX) | FMA | F16C);
        leaf7.hasADX = false;
        leaf7.hasAVX2 = false;
        leaf7.hasAVX512F = false;
        leaf7.hasRDPID = false;
    }

    /**
     * @brief Creates a CPUInfo structure for an AMD Ryzen 7 3700X CPU.
     * @return CPU feature and topology profile.
     */
    static CPUInfo AMD_Ryzen_3700X() {
        return {
            .maxBasicLeaf = 0x0D,
            .maxExtendedLeaf = 0x8000001F,
            .leaf0 { .vendorId = "AuthenticAMD" },
            .leaf1 {
                .family = 23,
                .features = FPU | CX8 | CMOV | CLFSH | MMX | FXSR | SSE | SSE2 | HTT | TSC
                    | SSE3 | PCLMULQDQ | SSSE3 | FMA | CMPXCHG16B | SSE4_1 | SSE4_2 | MOVBE
                    | POPCNT | AES | OSXSAVE | AVX | F16C | RDRAND,
                .model = 113,
                .stepping = 0
            },
            .leaf4 {
                .cores = 8,
                .l1_ebx = 0x01C0003F, .l1_ecx = 63,
                .l2_ebx = 0x01C0003F, .l2_ecx = 1023,
                .l3_ebx = 0x03C0003F, .l3_ecx = 32767,
                .threads = 16
            },
            .leaf7 {
                .hasADX = true, .hasAVX2 = true, .hasAVX512F = false,
                .hasBMI1 = true, .hasBMI2 = true, .hasERMS = true,
                .hasFSGSBASE = true, .hasRDPID = true, .hasRDSEED = true, .hasSMAP = true
            },
            .leaf15 { .crystalClockHz = 100000000 },
            .leaf16 { .baseMhz = 3600, .busMhz = 100, .maxMhz = 4400 },
            .leaf80000001 { .extendedFeatures = LAHF_SAHF | SVM | NX | SYSCALL | LM | RDTSCP },
            .leaf80000002_4 { .brandString = "AMD Ryzen 7 3700X 8-Core Processor" },
            .leaf8000001D {
                .l1_ebx = 0x01C0003F, .l1_ecx = 63,
                .l2_ebx = 0x01C0003F, .l2_ecx = 1023,
                .l3_ebx = 0x03C0003F, .l3_ecx = 32767
            }
        };
    }

    /**
     * @brief Encodes the CPUID vendor ID.
     * @param ebx Receives the EBX register value.
     * @param edx Receives the EDX register value.
     * @param ecx Receives the ECX register value.
     */
    void GetLeaf0(uint32_t& ebx, uint32_t& edx, uint32_t& ecx) const {
        char buf[12] = { 0 };
        for (size_t i = 0; i < 12; i++)
            buf[i] = ((i < leaf0.vendorId.length()) ? leaf0.vendorId[i] : ' ');
        std::memcpy(&ebx, &buf[0], 4);
        std::memcpy(&edx, &buf[4], 4);
        std::memcpy(&ecx, &buf[8], 4);
    }

    /**
     * @brief Encodes CPUID family, model, and feature information.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     * @param edx Receives the EDX register value.
     */
    void GetLeaf1(uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) const {
        eax = (leaf1.stepping & 0x0F) | ((leaf1.model & 0x0F) << 4) | ((leaf1.family & 0x0F) << 8)
            | (((leaf1.model >> 4) & 0x0F) << 16) | (((leaf1.family >> 8) & 0xFF) << 20);
        ebx = (leaf4.threads << 16) | (8 << 8);
        edx = static_cast<uint32_t>(leaf1.features & 0xFFFFFFFF);
        ecx = static_cast<uint32_t>(leaf1.features >> 32);
    }

    /**
     * @brief Encodes the CPUID timestamp counter and crystal clock information.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     */
    void GetLeaf15(uint32_t& eax, uint32_t& ebx, uint32_t& ecx) const {
        eax = 2;
        ebx = (leaf16.baseMhz * 2) / (leaf15.crystalClockHz / 1000000);
        ecx = leaf15.crystalClockHz;
    }

    /**
     * @brief Encodes CPUID processor frequency information.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     */
    void GetLeaf16(uint32_t& eax, uint32_t& ebx, uint32_t& ecx) const {
        eax = leaf16.baseMhz;
        ebx = leaf16.maxMhz;
        ecx = leaf16.busMhz;
    }

    /**
     * @brief Encodes deterministic cache parameters for a CPUID subleaf.
     * @param subLeaf CPUID subleaf to encode.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     * @param edx Receives the EDX register value.
     */
    void GetLeaf4(uint32_t subLeaf, uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) const {
        eax = ebx = ecx = edx = 0;
        uint32_t smt = leaf4.threads - 1;
        uint32_t cores = leaf4.cores - 1;
        uint32_t type = (subLeaf == 0) ? 1 : (subLeaf == 1 ? 2 : 3);
        uint32_t level = (subLeaf <= 1) ? 1 : (subLeaf == 2 ? 2 : 3);
        eax = type | (level << 5) | (smt << 14) | (cores << 26);

        switch (subLeaf) {
            case 0:
            case 1:
                ebx = leaf4.l1_ebx; ecx = leaf4.l1_ecx; break;
            case 2:
                ebx = leaf4.l2_ebx; ecx = leaf4.l2_ecx; break;
            case 3:
                ebx = leaf4.l3_ebx; ecx = leaf4.l3_ecx; break;
            default:
                eax = 0; break;
        }
    }

    /**
     * @brief Encodes the CPUID hypervisor vendor ID.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     * @param edx Receives the EDX register value.
     */
    void GetLeaf40000000(uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) const {
        eax = ebx = ecx = edx = 0;
        if (!leaf40000000.vendorId.empty()) {
            eax = 0x40000001;
            char buf[12] = { 0 };
            for (int i = 0; i < 12; i++)
                buf[i] = ((static_cast<size_t>(i) < leaf40000000.vendorId.length()) ? leaf40000000.vendorId[i] : 0);
            std::memcpy(&ebx, &buf[0], 4);
            std::memcpy(&ecx, &buf[4], 4);
            std::memcpy(&edx, &buf[8], 4);
        }
    }

    /**
     * @brief Encodes extended CPUID feature flags.
     * @param subLeaf CPUID subleaf to encode.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     * @param edx Receives the EDX register value.
     */
    void GetLeaf7(uint32_t subLeaf, uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) const {
        eax = ebx = ecx = edx = 0;
        if (subLeaf == 0) {
            if (leaf7.hasFSGSBASE) ebx |= (1 << 0);
            if (leaf7.hasBMI1) ebx |= (1 << 3);
            if (leaf7.hasAVX2) ebx |= (1 << 5);
            if (leaf7.hasBMI2) ebx |= (1 << 8);
            if (leaf7.hasERMS) ebx |= (1 << 9);
            if (leaf7.hasAVX512F) ebx |= (1 << 16);
            if (leaf7.hasRDSEED) ebx |= (1 << 18);
            if (leaf7.hasADX) ebx |= (1 << 19);
            if (leaf7.hasSMAP) ebx |= (1 << 20);
            if (leaf7.hasRDPID) ecx |= (1 << 22);
        }
    }

    /**
     * @brief Encodes extended CPUID processor features.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     * @param edx Receives the EDX register value.
     */
    void GetLeaf80000001(uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) const {
        eax = ebx = ecx = edx = 0;
        edx = static_cast<uint32_t>(leaf80000001.extendedFeatures & 0xFFFFFFFF);
        ecx = static_cast<uint32_t>(leaf80000001.extendedFeatures >> 32);
    }

    /**
     * @brief Encodes part of the CPUID processor brand string.
     * @param leaf CPUID brand string leaf to encode.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     * @param edx Receives the EDX register value.
     */
    void GetLeaf80000002_4(uint32_t leaf, uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) const {
        uint32_t offset = (leaf - 0x80000002) * 16;
        char buf[16] = { 0 };
        const auto& str = leaf80000002_4.brandString;
        for (int i = 0; i < 16; i++)
            buf[i] = ((static_cast<uint64_t>(offset) + i < str.length()) ? str[static_cast<size_t>(offset) + i] : 0);
        std::memcpy(&eax, &buf[0], 4);
        std::memcpy(&ebx, &buf[4], 4);
        std::memcpy(&ecx, &buf[8], 4);
        std::memcpy(&edx, &buf[12], 4);
    }

    /**
     * @brief Encodes extended deterministic cache parameters for a CPUID subleaf.
     * @param subLeaf CPUID subleaf to encode.
     * @param eax Receives the EAX register value.
     * @param ebx Receives the EBX register value.
     * @param ecx Receives the ECX register value.
     * @param edx Receives the EDX register value.
     */
    void GetLeaf8000001D(uint32_t subLeaf, uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) const {
        eax = ebx = ecx = edx = 0;
        uint32_t smt = leaf4.threads - 1;
        uint32_t cores = leaf4.cores - 1;
        uint32_t type = (subLeaf == 0) ? 1 : (subLeaf == 1 ? 2 : 3);
        uint32_t level = (subLeaf <= 1) ? 1 : (subLeaf == 2 ? 2 : 3);
        eax = type | (level << 5) | (smt << 14) | (cores << 26);

        switch (subLeaf) {
            case 0:
            case 1:
                ebx = leaf8000001D.l1_ebx; ecx = leaf8000001D.l1_ecx; break;
            case 2:
                ebx = leaf8000001D.l2_ebx; ecx = leaf8000001D.l2_ecx; break;
            case 3:
                ebx = leaf8000001D.l3_ebx; ecx = leaf8000001D.l3_ecx; break;
            default:
                eax = 0; break;
        }
    }

    /**
     * @brief Creates a CPUInfo structure for an Intel Core i7-7700K CPU.
     * @return CPU feature and topology profile.
     */
    static CPUInfo Intel_Core_i7_7700K() {
        return {
            .maxBasicLeaf = 0x16,
            .maxExtendedLeaf = 0x80000008,
            .leaf0 { .vendorId = "GenuineIntel" },
            .leaf1 {
                .family = 6,
                .features = FPU | CX8 | CMOV | CLFSH | MMX | FXSR | SSE | SSE2 | HTT | TSC
                    | SSE3 | PCLMULQDQ | MONITOR | SSSE3 | FMA | CMPXCHG16B | SSE4_1 | SSE4_2
                    | MOVBE | POPCNT | AES | OSXSAVE | AVX | F16C | RDRAND | VMX,
                .model = 158,
                .stepping = 9
            },
            .leaf4 {
                .cores = 4,
                .l1_ebx = 0x01C0003F, .l1_ecx = 63,
                .l2_ebx = 0x00C0003F, .l2_ecx = 1023,
                .l3_ebx = 0x03C0003F, .l3_ecx = 8191,
                .threads = 8
            },
            .leaf7 {
                .hasADX = true, .hasAVX2 = true, .hasAVX512F = false,
                .hasBMI1 = true, .hasBMI2 = true, .hasERMS = true,
                .hasFSGSBASE = true, .hasRDPID = false, .hasRDSEED = true, .hasSMAP = true
            },
            .leaf15 { .crystalClockHz = 24000000 },
            .leaf16 { .baseMhz = 4200, .busMhz = 100, .maxMhz = 4500 },
            .leaf80000001 { .extendedFeatures = LAHF_SAHF | NX | SYSCALL | LM | RDTSCP },
            .leaf80000002_4 { .brandString = "Intel(R) Core(TM) i7-7700K CPU @ 4.20GHz" }
        };
    }

    /**
     * @brief Creates a CPUInfo structure for a KVM/QEMU guest CPU.
     * @return CPU feature and topology profile.
     */
    static CPUInfo KVM_Virtual() {
        return {
            .maxBasicLeaf = 0x0D,
            .maxExtendedLeaf = 0x80000008,
            .leaf0 { .vendorId = "GenuineIntel" },
            .leaf1 {
                .family = 6,
                .features = FPU | CX8 | CMOV | CLFSH | FXSR | TSC | MMX | SSE | SSE2 | SSE3 | HYPERVISOR,
                .model = 6,
                .stepping = 3
            },
            .leaf4 {
                .cores = 4,
                .l1_ebx = 0x01C0003F, .l1_ecx = 63,
                .l2_ebx = 0x00C0003F, .l2_ecx = 1023,
                .l3_ebx = 0x03C0003F, .l3_ecx = 8191,
                .threads = 4
            },
            .leaf7 {
                .hasADX = false, .hasAVX2 = false, .hasAVX512F = false,
                .hasBMI1 = false, .hasBMI2 = false, .hasERMS = false,
                .hasFSGSBASE = false, .hasRDPID = false, .hasRDSEED = false, .hasSMAP = false
            },
            .leaf40000000 { .vendorId = std::string("KVMKVMKVM\0\0\0", 12) },
            .leaf80000001 { .extendedFeatures = LAHF_SAHF | NX | SYSCALL | LM | RDTSCP },
            .leaf80000002_4 { .brandString = "Common KVM processor" }
        };
    }

    /**
     * @brief Configures a CPU cache level in the basic and extended topology leaves.
     * @param level Cache level (1, 2, or 3).
     * @param sizeKB Cache size in KiB.
     * @param ways Cache associativity.
     */
    void SetCache(int level, uint32_t sizeKB, uint32_t ways) {
        const uint32_t lineSize = 64;
        const uint32_t partitions = 1;
        uint64_t totalBytes = static_cast<uint64_t>(sizeKB) * 1024ULL;
        uint32_t sets = static_cast<uint32_t>(totalBytes / (lineSize * partitions * static_cast<uint64_t>(ways)));
        uint32_t ebx = (((lineSize - 1) & 0xFFF) | (((partitions - 1) & 0x3FF) << 12) | (((ways - 1) & 0x3FF) << 22));
        uint32_t ecx = sets - 1;

        if (level == 1) {
            leaf4.l1_ebx = ebx; leaf4.l1_ecx = ecx;
            leaf8000001D.l1_ebx = ebx; leaf8000001D.l1_ecx = ecx;
        } else if (level == 2) {
            leaf4.l2_ebx = ebx; leaf4.l2_ecx = ecx;
            leaf8000001D.l2_ebx = ebx; leaf8000001D.l2_ecx = ecx;
        } else if (level == 3) {
            leaf4.l3_ebx = ebx; leaf4.l3_ecx = ecx;
            leaf8000001D.l3_ebx = ebx; leaf8000001D.l3_ecx = ecx;
        }
    }
};

/**
 * @enum DiskType
 * @brief Virtual storage device type.
 */
enum class DiskType {
    CDROM,
    Fixed,
    Network,
    Removable
};

/**
 * @class DiskInfo
 * @brief Virtual disk metadata, volume identifiers, and deterministic/randomized presets.
 */
class TORITO_API DiskInfo {
public:
    uint32_t bytesPerSector{ 512 }; ///< Bytes per sector.
    uint32_t deviceIndex{}; ///< Device index.
    std::string diskGuid; ///< Disk GUID.
    std::string fileSystem; ///< File system name.
    uint64_t freeBytes{}; ///< Available bytes.
    uint32_t fsFlags{}; ///< File system capability flags.
    std::string hardwareSerial; ///< Hardware serial number.
    uint32_t maxComponentLength{}; ///< Maximum path component length.
    std::string mountPoint; ///< Guest mount point.
    uint64_t partitionOffsetBytes{ 1024ULL * 1024 }; ///< Partition offset in bytes.
    uint8_t partitionType{ 0x07 }; ///< Partition type code.
    uint64_t sizeBytes{}; ///< Disk size in bytes.
    DiskType type{}; ///< Storage device type.
    std::string volumeName; ///< Volume label.
    uint32_t volumeSerial{}; ///< Volume serial number.

    /**
     * @brief Generates a disk size.
     * @return Disk size in bytes.
     */
    static uint64_t GenerateDiskSize();

    /**
     * @brief Generates available disk space.
     * @param size Disk size in bytes.
     * @return Free space in bytes.
     */
    static uint64_t GenerateFreeSpace(uint64_t size);

    /**
     * @brief Generates a disk GUID.
     * @return Generated GUID.
     */
    static std::string GenerateGUID();

    /**
     * @brief Generates a hardware serial number.
     * @return Generated serial number.
     */
    static std::string GenerateHardwareSerial();

    /**
     * @brief Selects file system capability flags for a disk type.
     * @param type Storage device type.
     * @return Capability flags.
     */
    static uint32_t GetDiskFlags(DiskType type) {
        constexpr uint32_t kCaseSensitiveSearch      = 0x00000001u;
        constexpr uint32_t kCasePreservedNames       = 0x00000002u;
        constexpr uint32_t kUnicodeOnDisk            = 0x00000004u;
        constexpr uint32_t kPersistentAcls           = 0x00000008u;
        constexpr uint32_t kSupportsSparseFiles      = 0x00000040u;
        constexpr uint32_t kSupportsReparsePoints    = 0x00000080u;
        constexpr uint32_t kSupportsObjectIds        = 0x00010000u;
        constexpr uint32_t kSupportsEncryption       = 0x00020000u;
        constexpr uint32_t kNamedStreams             = 0x00040000u;
        constexpr uint32_t kReadOnlyVolume           = 0x00080000u;
        constexpr uint32_t kSupportsHardLinks        = 0x00400000u;
        constexpr uint32_t kSupportsExtendedAttrs    = 0x00800000u;
        constexpr uint32_t kSupportsOpenByFileId     = 0x01000000u;
        constexpr uint32_t kSupportsUsnJournal       = 0x02000000u;

        switch (type) {
            case DiskType::Fixed:
                return kCaseSensitiveSearch | kCasePreservedNames | kUnicodeOnDisk
                     | kPersistentAcls | kSupportsSparseFiles | kSupportsReparsePoints
                     | kSupportsObjectIds | kSupportsEncryption | kNamedStreams
                     | kSupportsHardLinks | kSupportsExtendedAttrs
                     | kSupportsOpenByFileId | kSupportsUsnJournal;
            case DiskType::Removable:
            case DiskType::Network:
                return kCasePreservedNames | kCaseSensitiveSearch
                     | kUnicodeOnDisk | kSupportsSparseFiles;
            case DiskType::CDROM:
                return kReadOnlyVolume | kCasePreservedNames | kUnicodeOnDisk;
            default:
                return 0;
        }
    }

    /**
     * @brief Creates fixed C and D disk presets.
     * @return Deterministic disk metadata.
     */
    static std::vector<DiskInfo> Preset_CAndD_Deterministic() {
        std::vector<DiskInfo> disks = Preset_OnlyC_Deterministic();
        constexpr uint64_t kDiskSize = 512ULL * 1024 * 1024 * 1024;
        constexpr uint64_t kFreeBytes = 384ULL * 1024 * 1024 * 1024;
        disks.push_back({
            .deviceIndex = 1,
            .diskGuid = "A1B2C3D4-E5F6-4789-ABCD-000000000002",
            .fileSystem = "NTFS",
            .freeBytes = kFreeBytes,
            .fsFlags = GetDiskFlags(DiskType::Fixed),
            .hardwareSerial = "TORITO-DISK-00000002",
            .maxComponentLength = 255,
            .mountPoint = "D:\\",
            .sizeBytes = kDiskSize,
            .type = DiskType::Fixed,
            .volumeName = "Data",
            .volumeSerial = 0x2B3C4D5Eu
        });
        return disks;
    }

    /**
     * @brief Creates a fixed C disk preset.
     * @return Deterministic disk metadata.
     */
    static std::vector<DiskInfo> Preset_OnlyC_Deterministic() {
        std::vector<DiskInfo> disks;
        constexpr uint64_t kDiskSize = 512ULL * 1024 * 1024 * 1024;
        constexpr uint64_t kFreeBytes = 256ULL * 1024 * 1024 * 1024;
        disks.push_back({
            .deviceIndex = 0,
            .diskGuid = "A1B2C3D4-E5F6-4789-ABCD-000000000001",
            .fileSystem = "NTFS",
            .freeBytes = kFreeBytes,
            .fsFlags = GetDiskFlags(DiskType::Fixed),
            .hardwareSerial = "TORITO-DISK-00000001",
            .maxComponentLength = 255,
            .mountPoint = "C:\\",
            .sizeBytes = kDiskSize,
            .type = DiskType::Fixed,
            .volumeName = "Windows",
            .volumeSerial = 0x1A2B3C4Du
        });
        return disks;
    }

    /**
     * @brief Creates C and D disk presets.
     * @return Disk metadata.
     */
    static std::vector<DiskInfo> Preset_CAndD();

    /**
     * @brief Creates a C disk preset.
     * @return Disk metadata.
     */
    static std::vector<DiskInfo> Preset_OnlyC();
};

#pragma pack(push, 1)

/**
 * @enum NT_PRODUCT_TYPE
 * @brief Windows product types.
 */
enum NT_PRODUCT_TYPE {
    NtProductWinNt = 1,
    NtProductLanManNt = 2,
    NtProductServer = 3
};

/**
 * @enum ALTERNATIVE_ARCHITECTURE_TYPE
 * @brief Windows alternative architecture types.
 */
enum ALTERNATIVE_ARCHITECTURE_TYPE {
    StandardDesign = 0,
    NEC98x86 = 1,
    EndAlternatives = 2
};

/**
 * @struct KSYSTEM_TIME
 * @brief Split Windows system time.
 */
struct KSYSTEM_TIME {
    uint32_t LowPart; ///< Low time bits.
    int32_t High1Time; ///< First high time value.
    int32_t High2Time; ///< Second high time value.
};

/**
 * @struct KUSER_SHARED_DATA
 * @brief Windows kernel and user shared data.
 */
struct KUSER_SHARED_DATA {
    uint32_t TickCountLowDeprecated;                          ///< 0x000
    uint32_t TickCountMultiplier;                             ///< 0x004
    KSYSTEM_TIME InterruptTime;                               ///< 0x008
    KSYSTEM_TIME SystemTime;                                  ///< 0x014
    KSYSTEM_TIME TimeZoneBias;                                ///< 0x020
    uint16_t ImageNumberLow;                                  ///< 0x02C
    uint16_t ImageNumberHigh;                                 ///< 0x02E
    uint16_t NtSystemRoot[260];                               ///< 0x030
    uint32_t MaxStackTraceDepth;                              ///< 0x238
    uint32_t CryptoExponent;                                  ///< 0x23C
    uint32_t TimeZoneId;                                      ///< 0x240
    uint32_t LargePageMinimum;                                ///< 0x244
    uint32_t AitSamplingValue;                                ///< 0x248
    uint32_t AppCompatFlag;                                   ///< 0x24C
    uint64_t RNGSeedVersion;                                  ///< 0x250
    uint32_t GlobalValidationRunlevel;                        ///< 0x258
    int32_t TimeZoneBiasStamp;                                ///< 0x25C
    uint32_t NtBuildNumber;                                   ///< 0x260
    NT_PRODUCT_TYPE NtProductType;                            ///< 0x264
    bool ProductTypeIsValid;                                  ///< 0x268
    bool Reserved0[1];                                        ///< 0x269
    uint16_t NativeProcessorArchitecture;                     ///< 0x26A
    uint32_t NtMajorVersion;                                  ///< 0x26C
    uint32_t NtMinorVersion;                                  ///< 0x270
    bool ProcessorFeatures[64];                               ///< 0x274
    uint32_t Reserved1;                                       ///< 0x2B4
    uint32_t Reserved3;                                       ///< 0x2B8
    uint32_t TimeSlip;                                        ///< 0x2BC
    ALTERNATIVE_ARCHITECTURE_TYPE AlternativeArchitecture;    ///< 0x2C0
    uint32_t BootId;                                          ///< 0x2C4
    uint64_t SystemExpirationDate;                            ///< 0x2C8
    uint32_t SuiteMask;                                       ///< 0x2D0
    bool KdDebuggerEnabled;                                   ///< 0x2D4
    union {
        uint8_t MitigationPolicies; ///< Mitigation policy flags.

        /**
         * @struct
         * @brief Named view of the shared data fields.
         */
        struct {
            uint8_t NXSupportPolicy : 2; ///< NX support policy.
            uint8_t SEHValidationPolicy : 2; ///< SEH validation policy.
            uint8_t CurDirDevicesSkippedForDlls : 2; ///< Current-directory DLL search policy.
            uint8_t Reserved : 2; ///< Reserved bits.
        } DUMMYSTRUCTNAME5; ///< Named field view.
    } DUMMYUNIONNAME5;                                        ///< 0x2D5
    uint16_t CyclesPerYield;                                  ///< 0x2D6
    uint32_t ActiveConsoleId;                                 ///< 0x2D8
    uint32_t DismountCount;                                   ///< 0x2DC
    uint32_t ComPlusPackage;                                  ///< 0x2E0
    uint32_t LastSystemRITEventTickCount;                     ///< 0x2E4
    uint32_t NumberOfPhysicalPages;                           ///< 0x2E8
    bool SafeBootMode;                                        ///< 0x2EC
    uint8_t VirtualizationFlags;                              ///< 0x2ED
    uint8_t Reserved12[2];                                    ///< 0x2EE
    union {
        uint32_t SharedDataFlags; ///< Shared data flags.

        /**
         * @struct
         * @brief Named view of the shared data fields.
         */
        struct {
            uint32_t DbgErrorPortPresent : 1; ///< Dbg Error Port Present.
            uint32_t DbgElevationEnabled : 1; ///< Dbg Elevation Enabled.
            uint32_t DbgVirtEnabled : 1; ///< Dbg Virt Enabled.
            uint32_t DbgInstallerDetectEnabled : 1; ///< Dbg Installer Detect Enabled.
            uint32_t DbgLkgEnabled : 1; ///< Dbg Lkg Enabled.
            uint32_t DbgDynProcessorEnabled : 1; ///< Dbg Dyn Processor Enabled.
            uint32_t DbgConsoleBrokerEnabled : 1; ///< Dbg Console Broker Enabled.
            uint32_t DbgSecureBootEnabled : 1; ///< Dbg Secure Boot Enabled.
            uint32_t DbgMultiSessionSku : 1; ///< Dbg Multi Session Sku.
            uint32_t DbgMultiUsersInSessionSku : 1; ///< Dbg Multi Users In Session Sku.
            uint32_t DbgStateSeparationEnabled : 1; ///< Dbg State Separation Enabled.
            uint32_t SpareBits : 21; ///< Spare Bits.
        } DUMMYSTRUCTNAME3; ///< Named field view.
    } DUMMYUNIONNAME3;                                        ///< 0x2F0
    uint32_t DataFlagsPad[1];                                 ///< 0x2F4
    uint64_t TestRetInstruction;                              ///< 0x2F8
    int64_t QpcFrequency;                                     ///< 0x300
    uint32_t SystemCall;                                      ///< 0x308
    uint32_t Reserved2;                                       ///< 0x30C
    uint64_t FullNumberOfPhysicalPages;                       ///< 0x310
    uint64_t SystemCallPad[1];                                ///< 0x318
    union {
        KSYSTEM_TIME TickCount; ///< Tick count.
        uint64_t TickCountQuad; ///< Tick count as a 64-bit value.

        /**
         * @struct
         * @brief Named view of the shared data fields.
         */
        struct {
            uint32_t ReservedTickCountOverlay[3]; ///< Reserved tick count overlay.
            uint32_t TickCountPad[1]; ///< Tick count padding.
        } DUMMYSTRUCTNAME4; ///< Named field view.
    } DUMMYUNIONNAME4;                                        ///< 0x320
    uint32_t Cookie;                                          ///< 0x330
    uint32_t CookiePad[1];                                    ///< 0x334
    int64_t ConsoleSessionForegroundProcessId;                ///< 0x338
    uint64_t TimeUpdateLock;                                  ///< 0x340
    uint64_t BaselineSystemTimeQpc;                           ///< 0x348
    uint64_t BaselineInterruptTimeQpc;                        ///< 0x350
    uint64_t QpcSystemTimeIncrement;                          ///< 0x358
    uint64_t QpcInterruptTimeIncrement;                       ///< 0x360
    uint8_t QpcSystemTimeIncrementShift;                      ///< 0x368
    uint8_t QpcInterruptTimeIncrementShift;                   ///< 0x369
    uint16_t UnparkedProcessorCount;                          ///< 0x36A
    uint32_t EnclaveFeatureMask[4];                           ///< 0x36C
    uint32_t TelemetryCoverageRound;                          ///< 0x37C
    uint16_t UserModeGlobalLogger[16];                        ///< 0x380
    uint32_t ImageFileExecutionOptions;                       ///< 0x3A0
    uint32_t LangGenerationCount;                             ///< 0x3A4
    uint64_t Reserved4;                                       ///< 0x3A8
    uint64_t InterruptTimeBias;                               ///< 0x3B0
    uint64_t QpcBias;                                         ///< 0x3B8
    uint32_t ActiveProcessorCount;                            ///< 0x3C0
    uint8_t ActiveGroupCount;                                 ///< 0x3C4
    uint8_t Reserved9;                                        ///< 0x3C5
    union {
        uint16_t QpcData; ///< Performance counter data.

        /**
         * @struct
         * @brief Named view of the shared data fields.
         */
        struct {
            uint8_t QpcBypassEnabled; ///< Performance counter bypass flag.
            uint8_t QpcReserved; ///< Reserved performance counter byte.
        } DUMMYSTRUCTNAME2; ///< Named field view.
    } DUMMYUNIONNAME2;                                        ///< 0x3C6

    /**
     * @brief Creates shared data for Windows 10 version 22H2.
     * @return Initialized shared data.
     */
    static const KUSER_SHARED_DATA Windows10_22H2();

    /**
     * @brief Creates shared data for Windows 11 version 23H2.
     * @return Initialized shared data.
     */
    static const KUSER_SHARED_DATA Windows11_23H2();

    /**
     * @brief Creates shared data for Windows Server 2022.
     * @return Initialized shared data.
     */
    static const KUSER_SHARED_DATA WindowsServer2022();
};

#pragma pack(pop)

/**
 * @brief Creates shared data for Windows 10 version 22H2.
 * @return Initialized shared data.
 */
inline const KUSER_SHARED_DATA KUSER_SHARED_DATA::Windows10_22H2() {
    KUSER_SHARED_DATA kuser;
    std::memset(&kuser, 0, sizeof(kuser));
    kuser.NtMajorVersion = 10;
    kuser.NtMinorVersion = 0;
    kuser.NtBuildNumber = 19045;
    kuser.NtProductType = NtProductWinNt;
    kuser.ProductTypeIsValid = true;
    kuser.SystemExpirationDate = 0;
    kuser.KdDebuggerEnabled = false;
    kuser.SafeBootMode = false;
    kuser.NumberOfPhysicalPages = 0x100000;
    kuser.ActiveProcessorCount = 8;
    return kuser;
}

/**
 * @brief Creates shared data for Windows 11 version 23H2.
 * @return Initialized shared data.
 */
inline const KUSER_SHARED_DATA KUSER_SHARED_DATA::Windows11_23H2() {
    KUSER_SHARED_DATA kuser;
    std::memset(&kuser, 0, sizeof(kuser));
    kuser.NtMajorVersion = 10;
    kuser.NtMinorVersion = 0;
    kuser.NtBuildNumber = 22631;
    kuser.NtProductType = NtProductWinNt;
    kuser.ProductTypeIsValid = true;
    kuser.SystemExpirationDate = 0;
    kuser.KdDebuggerEnabled = false;
    kuser.SafeBootMode = false;
    kuser.NumberOfPhysicalPages = 0x100000;
    kuser.ActiveProcessorCount = 8;
    return kuser;
}

/**
 * @brief Creates shared data for Windows Server 2022.
 * @return Initialized shared data.
 */
inline const KUSER_SHARED_DATA KUSER_SHARED_DATA::WindowsServer2022() {
    KUSER_SHARED_DATA kuser;
    std::memset(&kuser, 0, sizeof(kuser));
    kuser.NtMajorVersion = 10;
    kuser.NtMinorVersion = 0;
    kuser.NtBuildNumber = 20348;
    kuser.NtProductType = NtProductServer;
    kuser.ProductTypeIsValid = true;
    kuser.SystemExpirationDate = 0;
    kuser.KdDebuggerEnabled = false;
    kuser.SafeBootMode = false;
    kuser.NumberOfPhysicalPages = 0x400000;
    kuser.ActiveProcessorCount = 4;
    return kuser;
}

/**
 * @namespace torito
 * @brief Public Torito interfaces and configuration.
 */
namespace torito {

/**
 * @brief Public alias for the global CPUInfo type.
 */
using CPUInfo = ::CPUInfo;

/**
 * @brief Public alias for the global DiskType type.
 */
using DiskType = ::DiskType;

/**
 * @brief Public alias for the global DiskInfo type.
 */
using DiskInfo = ::DiskInfo;

/**
 * @brief Public alias for the global NtProductType type.
 */
using NtProductType = ::NT_PRODUCT_TYPE;

/**
 * @brief Public alias for the global AlternativeArchitectureType type.
 */
using AlternativeArchitectureType = ::ALTERNATIVE_ARCHITECTURE_TYPE;

/**
 * @brief Public alias for the global KSystemTime type.
 */
using KSystemTime = ::KSYSTEM_TIME;

/**
 * @brief Public alias for the global KUserSharedData type.
 */
using KUserSharedData = ::KUSER_SHARED_DATA;

/**
 * @brief Public alias for the global KUSER_SHARED_DATA type.
 */
using KUSER_SHARED_DATA = ::KUSER_SHARED_DATA;

}

#endif
