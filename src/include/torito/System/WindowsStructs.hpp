#ifndef WINDOWSSTRUCTS_HPP
#define WINDOWSSTRUCTS_HPP

#include <torito/Core/Common.hpp>
#include <torito/EnvironmentTypes.hpp>

#define UWOP_PUSH_NONVOL        0  // push reg
#define UWOP_ALLOC_LARGE        1  // sub rsp, imm
#define UWOP_ALLOC_SMALL        2  // sub rsp, (opinfo*8)+8
#define UWOP_SET_FPREG          3  // mov fpreg, rsp
#define UWOP_SAVE_NONVOL        4  // mov [rsp+offset], reg
#define UWOP_SAVE_NONVOL_FAR    5  // mov [rsp+offset], reg (32-bit offset)
#define UWOP_SAVE_XMM128        8  // movdqa [rsp+offset], xmm
#define UWOP_SAVE_XMM128_FAR    9  // movdqa [rsp+offset], xmm (32-bit offset)
#define UWOP_PUSH_MACHFRAME    10

#pragma pack(push, 1)

/**
 * @struct UNICODE_STRING32
 * @brief UNICODE_STRING structure for x86.
 */
struct UNICODE_STRING32 {
    uint16_t Length;                                ///< 0x00
    uint16_t MaximumLength;                         ///< 0x02
    uint32_t Buffer;                                ///< 0x04
};

/**
 * @struct LDR_DATA_TABLE_ENTRY32
 * @brief LDR_DATA_TABLE_ENTRY structure for x86.
 */
struct LDR_DATA_TABLE_ENTRY32 {
    LIST_ENTRY32 InLoadOrderLinks;                  ///< 0x00
    LIST_ENTRY32 InMemoryOrderLinks;                ///< 0x08
    LIST_ENTRY32 InInitializationOrderLinks;        ///< 0x10
    uint32_t DllBase;                               ///< 0x18
    uint32_t EntryPoint;                            ///< 0x1C
    uint32_t SizeOfImage;                           ///< 0x20
    UNICODE_STRING32 FullDllName;                   ///< 0x24
    UNICODE_STRING32 BaseDllName;                   ///< 0x2C
    uint32_t Flags;                                 ///< 0x34
    uint16_t LoadCount;                             ///< 0x38
    uint16_t TlsIndex;                              ///< 0x3A
    LIST_ENTRY32 HashLinks;                         ///< 0x3C
    uint32_t TimeDateStamp;                         ///< 0x44
    uint32_t EntryPointActivationContext;           ///< 0x48
    uint32_t PatchInformation;                      ///< 0x4C
    LIST_ENTRY32 ForwarderLinks;                    ///< 0x50
    LIST_ENTRY32 ServiceTagLinks;                   ///< 0x58
    LIST_ENTRY32 StaticLinks;                       ///< 0x60
    uint32_t ContextInformation;                    ///< 0x68
    uint32_t OriginalBase;                          ///< 0x6C
    LARGE_INTEGER LoadTime;                         ///< 0x70
};

/**
 * @struct PEB_LDR_DATA32
 * @brief PEB_LDR_DATA structure for x86.
 */
struct PEB_LDR_DATA32 {
    uint32_t Length;                                        ///< 0x00
    uint8_t Initialized;                                    ///< 0x04
    uint8_t Padding[3];                                     ///< 0x05
    uint32_t SsHandle;                                      ///< 0x08
    LIST_ENTRY32 InLoadOrderModuleList;                     ///< 0x0C
    LIST_ENTRY32 InMemoryOrderModuleList;                   ///< 0x14
    LIST_ENTRY32 InInitializationOrderModuleList;           ///< 0x1C
};

/**
 * @struct UNICODE_STRING64
 * @brief UNICODE_STRING structure for x64.
 */
struct UNICODE_STRING64 {
    uint16_t Length;                                ///< 0x00
    uint16_t MaximumLength;                         ///< 0x02
    uint32_t Padding;                               ///< 0x04
    uint64_t Buffer;                                ///< 0x08
};

/**
 * @struct LDR_DATA_TABLE_ENTRY64
 * @brief LDR_DATA_TABLE_ENTRY structure for x64.
 */
struct LDR_DATA_TABLE_ENTRY64 {
    LIST_ENTRY64 InLoadOrderLinks;                  ///< 0x00
    LIST_ENTRY64 InMemoryOrderLinks;                ///< 0x10
    LIST_ENTRY64 InInitializationOrderLinks;        ///< 0x20
    uint64_t DllBase;                               ///< 0x30
    uint64_t EntryPoint;                            ///< 0x38
    uint32_t SizeOfImage;                           ///< 0x40
    uint8_t Padding_0[4];                           ///< 0x44
    UNICODE_STRING64 FullDllName;                   ///< 0x48
    UNICODE_STRING64 BaseDllName;                   ///< 0x58
    uint32_t Flags;                                 ///< 0x68
    uint16_t LoadCount;                             ///< 0x6C
    uint16_t TlsIndex;                              ///< 0x6E
    LIST_ENTRY64 HashLinks;                         ///< 0x70
    uint32_t TimeDateStamp;                         ///< 0x80
    uint8_t Padding_1[4];                           ///< 0x84
    uint64_t EntryPointActivationContext;           ///< 0x88
    uint64_t PatchInformation;                      ///< 0x90
    LIST_ENTRY64 ForwarderLinks;                    ///< 0x98
    LIST_ENTRY64 ServiceTagLinks;                   ///< 0xA8
    LIST_ENTRY64 StaticLinks;                       ///< 0xB8
    uint64_t ContextInformation;                    ///< 0xC8
    uint64_t OriginalBase;                          ///< 0xD0
    LARGE_INTEGER LoadTime;                         ///< 0xD8
};

/**
 * @struct PEB_LDR_DATA64
 * @brief PEB_LDR_DATA structure for x64.
 */
struct PEB_LDR_DATA64 {
    uint32_t Length;                                ///< 0x00
    uint8_t Initialized;                            ///< 0x04
    uint8_t Padding[3];                             ///< 0x05
    uint64_t SsHandle;                              ///< 0x08
    LIST_ENTRY64 InLoadOrderModuleList;             ///< 0x10
    LIST_ENTRY64 InMemoryOrderModuleList;           ///< 0x20
    LIST_ENTRY64 InInitializationOrderModuleList;   ///< 0x30
};

/**
 * @struct NT_TIB32_
 * @brief NT_TIB structure for x86.
 */
struct NT_TIB32_ {
    uint32_t ExceptionList;			///< 0x00
    uint32_t StackBase;				///< 0x04
    uint32_t StackLimit;			///< 0x08
    uint32_t SubSystemTib;			///< 0x0C
    uint32_t FiberData;				///< 0x10
    uint32_t ArbitraryUserPointer;	///< 0x14
    uint32_t Self;					///< 0x18
};

/**
 * @struct TEB32
 * @brief TEB structure for x86.
 */
struct TEB32 {
	NT_TIB32_ NtTib;					    ///< 0x00
	uint32_t EnvironmentPointer;		///< 0x1C
	uint32_t ClientId[2];				///< 0x20
	uint32_t ActiveRpcHandle;			///< 0x28
	uint32_t ThreadLocalStoragePointer; ///< 0x2C
	uint32_t ProcessEnvironmentBlock;   ///< 0x30
	uint32_t LastErrorValue;			///< 0x34
	uint32_t OwnedCriticalSections;     ///< 0x38
	uint32_t CSRClientThread;           ///< 0x3C
	uint32_t Win32ThreadInfo;           ///< 0x40
	uint8_t Win32ClientInfo[124]; 		///< 0x44
	uint32_t Wow64FastSysCall;			///< 0xC0
	uint8_t Padding[0x1000 - 0xC4];     ///< 0xC4 (pads the TEB out to a full page)
};

/**
 * @struct CURDIR32
 * @brief CURDIR structure for x86.
 */
struct CURDIR32 {
    UNICODE_STRING32 DosPath;                       ///< 0x00
    uint32_t Handle;                                ///< 0x08
};

/**
 * @struct CURDIR64
 * @brief CURDIR structure for x64.
 */
struct CURDIR64 {
    UNICODE_STRING64 DosPath;                       ///< 0x00
    uint64_t Handle;                                ///< 0x10
};

/**
 * @struct RTL_USER_PROCESS_PARAMETERS32
 * @brief RTL_USER_PROCESS_PARAMETERS structure for x86.
 */
struct RTL_USER_PROCESS_PARAMETERS32 {
    uint32_t MaximumLength = 0x1000;                ///< 0x00
    uint32_t Length = 0x400;                        ///< 0x04
    uint32_t Flags = 1;                             ///< 0x08
    uint32_t DebugFlags = 0;                        ///< 0x0C
    uint32_t ConsoleHandle = 0x10040;               ///< 0x10
    uint32_t ConsoleFlags = 0;                      ///< 0x14
    uint32_t StandardInput = 0x10000;               ///< 0x18
    uint32_t StandardOutput = 0x10040;              ///< 0x1C
    uint32_t StandardError = 0x10080;               ///< 0x20
    CURDIR32 CurrentDirectory;                      ///< 0x24
    UNICODE_STRING32 DllPath;                       ///< 0x30
    UNICODE_STRING32 ImagePathName;                 ///< 0x38
    UNICODE_STRING32 CommandLine;                   ///< 0x40
    uint32_t Environment;                           ///< 0x48
    uint32_t StartingX;                             ///< 0x4C
    uint32_t StartingY;                             ///< 0x50
    uint32_t CountX;                                ///< 0x54
    uint32_t CountY;                                ///< 0x58
    uint32_t CountCharsX;                           ///< 0x5C
    uint32_t CountCharsY;                           ///< 0x60
    uint32_t FillAttribute;                         ///< 0x64
    uint32_t WindowFlags;                           ///< 0x68
    uint32_t ShowWindowFlags;                       ///< 0x6C
    UNICODE_STRING32 WindowTitle;                   ///< 0x70
    UNICODE_STRING32 DesktopInfo;                   ///< 0x78
    UNICODE_STRING32 ShellInfo;                     ///< 0x80
    UNICODE_STRING32 RuntimeData;                   ///< 0x88
};

/**
 * @struct RTL_USER_PROCESS_PARAMETERS64
 * @brief RTL_USER_PROCESS_PARAMETERS structure for x64.
 */
struct RTL_USER_PROCESS_PARAMETERS64 {
    uint32_t MaximumLength = 0x1000;                ///< 0x00
    uint32_t Length = 0x400;                        ///< 0x04
    uint32_t Flags = 1;                             ///< 0x08
    uint32_t DebugFlags = 0;                        ///< 0x0C
    uint64_t ConsoleHandle = 0x10040;               ///< 0x10
    uint32_t ConsoleFlags = 0;                      ///< 0x18
    uint32_t Padding0 = 0;                          ///< 0x1C
    uint64_t StandardInput = 0x10000;               ///< 0x20
    uint64_t StandardOutput = 0x10040;              ///< 0x28
    uint64_t StandardError = 0x10080;               ///< 0x30
    CURDIR64 CurrentDirectory;                      ///< 0x38
    UNICODE_STRING64 DllPath;                       ///< 0x50
    UNICODE_STRING64 ImagePathName;                 ///< 0x60
    UNICODE_STRING64 CommandLine;                   ///< 0x70
    uint64_t Environment;                           ///< 0x80
    uint32_t StartingX;                             ///< 0x88
    uint32_t StartingY;                             ///< 0x8C
    uint32_t CountX;                                ///< 0x90
    uint32_t CountY;                                ///< 0x94
    uint32_t CountCharsX;                           ///< 0x98
    uint32_t CountCharsY;                           ///< 0x9C
    uint32_t FillAttribute;                         ///< 0xA0
    uint32_t WindowFlags;                           ///< 0xA4
    uint32_t ShowWindowFlags;                       ///< 0xA8
    uint32_t Padding1 = 0;                          ///< 0xAC
    UNICODE_STRING64 WindowTitle;                   ///< 0xB0
    UNICODE_STRING64 DesktopInfo;                   ///< 0xC0
    UNICODE_STRING64 ShellInfo;                     ///< 0xD0
    UNICODE_STRING64 RuntimeData;                   ///< 0xE0
};

/**
 * @struct PEB32
 * @brief PEB structure for x86.
 */
struct PEB32 {
	uint8_t InheritedAddressSpace;						///< 0x00
	uint8_t ReadImageFileExecOptions;					///< 0x01
	uint8_t BeingDebugged;								///< 0x02
	uint8_t BitField;									///< 0x03
	uint32_t Mutant;									///< 0x04
	uint32_t ImageBaseAddress;							///< 0x08
	uint32_t Ldr;										///< 0x0C
	uint32_t ProcessParameters;							///< 0x10
	uint32_t SubSystemData;								///< 0x14
	uint32_t ProcessHeap;								///< 0x18
	uint32_t FastPebLock;								///< 0x1C
	uint32_t FastPebLockRoutine;						///< 0x20 (AtlThunkSListPtr on modern builds)
	uint32_t FastPebUnlockRoutine;						///< 0x24 (IFEOKey on modern builds)
	uint32_t EnvironmentUpdateCount;					///< 0x28 (CrossProcessFlags on modern builds)
	uint32_t KernelCallbackTable;						///< 0x2C
	uint32_t SystemReserved;							///< 0x30
	uint32_t AtlThunkSListPtr32;						///< 0x34
	uint32_t ApiSetMap;									///< 0x38
	uint32_t TlsExpansionCounter;						///< 0x3C
	uint32_t TlsBitmap;									///< 0x40
	uint32_t TlsBitmapBits[2];							///< 0x44
	uint32_t ReadReadOnlySharedMemoryBase;				///< 0x4C
	uint32_t SharedData;								///< 0x50
	uint32_t ReadOnlyStaticServerData;					///< 0x54
	uint32_t AnsiCodePageData;							///< 0x58
	uint32_t OemCodePageData;							///< 0x5C
	uint32_t UnicodeCaseTableData;						///< 0x60
	uint32_t NumberOfProcessors;						///< 0x64
	uint32_t NtGlobalFlag;								///< 0x68
	uint8_t Padding0[4];								///< 0x6C (8-byte alignment for CriticalSectionTimeout)
	int64_t CriticalSectionTimeout;						///< 0x70
	uint32_t HeapSegmentReserve;						///< 0x78
	uint32_t HeapSegmentCommit;							///< 0x7C
	uint32_t HeapDeCommitTotalFreeThreshold;			///< 0x80
	uint32_t HeapDeCommitFreeBlockThreshold;			///< 0x84
	uint32_t NumberOfHeaps;								///< 0x88
	uint32_t MaximumNumberOfHeaps;						///< 0x8C
	uint32_t ProcessHeaps;								///< 0x90
	uint32_t GdiSharedHandleTable;						///< 0x94
	uint32_t ProcessStarterHelper;						///< 0x98
	uint32_t GdiDCAttributeList;						///< 0x9C
	uint32_t LoaderLock;								///< 0xA0
	uint32_t OSMajorVersion;							///< 0xA4
	uint32_t OSMinorVersion;							///< 0xA8
	uint16_t OSBuildNumber;								///< 0xAC
	uint16_t OSCSDVersion;								///< 0xAE
	uint32_t OSPlatformId;								///< 0xB0
	uint32_t ImageSubsystem;							///< 0xB4
	uint32_t ImageSubsystemMajorVersion;				///< 0xB8
	uint32_t ImageSubsystemMinorVersion;				///< 0xBC
	uint32_t ActiveProcessAffinityMask;					///< 0xC0
	uint32_t GdiHandleBuffer[34];						///< 0xC4
	uint32_t PostProcessInitRoutine;					///< 0x14C
	uint32_t TlsExpansionBitmap;						///< 0x150
	uint32_t TlsExpansionBitmapBits[32];				///< 0x154
	uint32_t SessionId;									///< 0x1D4
	uint64_t AppCompatFlags;							///< 0x1D8
	uint64_t AppCompatFlagsUser;						///< 0x1E0
	uint32_t pShimData;									///< 0x1E8
	uint32_t AppCompatInfo;								///< 0x1EC
	UNICODE_STRING32 CSDVersion;						///< 0x1F0
	uint32_t ActivationContextData;						///< 0x1F8
	uint32_t ProcessAssemblyStorageMap;					///< 0x1FC
	uint32_t SystemDefaultActivationContextData;		///< 0x200
	uint32_t SystemAssemblyStorageMap;					///< 0x204
	uint32_t MinimumStackCommit;						///< 0x208
	uint32_t FlsCallback;								///< 0x20C
	LIST_ENTRY32 FlsListHead;							///< 0x210
	uint32_t FlsBitmap;									///< 0x218
	uint32_t FlsBitmapBits[4];							///< 0x21C
	uint32_t FlsHighIndex;								///< 0x22C
	uint32_t WerRegistrationData;						///< 0x230
	uint32_t WerShipAssertPtr;							///< 0x234
	uint32_t pUnused;									///< 0x238
	uint32_t pImageHeaderHash;							///< 0x23C
	uint32_t TracingFlags;								///< 0x240
	uint8_t Padding1[4];								///< 0x244 (8-byte alignment for CsrServerReadOnlySharedMemoryBase)
	uint64_t CsrServerReadOnlySharedMemoryBase;			///< 0x248
	uint32_t TppWorkerpListLock;						///< 0x250
	LIST_ENTRY32 TppWorkerpList;						///< 0x254
	uint32_t WaitOnAddressHashTable[128];				///< 0x25C
	uint32_t TelemetryCoverageHeader;					///< 0x45C
	uint32_t CloudFileFlags;							///< 0x460
	uint32_t CloudFileDiagFlags;						///< 0x464
	uint8_t PlaceholderCompatibilityMode;				///< 0x468
	uint8_t PlaceholderCompatibilityModeReserved[7];	///< 0x469
	uint32_t LeapSecondData;							///< 0x470
	uint32_t LeapSecondFlags;							///< 0x474
	uint32_t NtGlobalFlag2;								///< 0x478
	uint8_t Padding[0x1000 - 0x47C];                    ///< 0x47C (pads the PEB out to a full page)
};

/**
 * @struct NT_TIB64_
 * @brief NT_TIB structure for x64.
 */
struct NT_TIB64_ {
    uint64_t ExceptionList;			///< 0x00
    uint64_t StackBase;				///< 0x08
    uint64_t StackLimit;			///< 0x10
    uint64_t SubSystemTib;			///< 0x18
    uint64_t FiberData;				///< 0x20
    uint64_t ArbitraryUserPointer;	///< 0x28
    uint64_t Self;					///< 0x30
};

/**
 * @struct TEB64
 * @brief TEB structure for x64.
 */
struct TEB64 {
	NT_TIB64_ NtTib;					    ///< 0x00
	uint64_t EnvironmentPointer;		///< 0x38
	uint64_t ClientId[2];				///< 0x40
	uint64_t ActiveRpcHandle;			///< 0x50
	uint64_t ThreadLocalStoragePointer; ///< 0x58
	uint64_t ProcessEnvironmentBlock;   ///< 0x60
	uint32_t LastErrorValue;			///< 0x68
	uint8_t Padding[0x1000 - 0x6C];     ///< 0x6C (pads the TEB out to a full page)
};

/**
 * @struct PEB64
 * @brief PEB structure for x64.
 */
struct PEB64 {
	uint8_t InheritedAddressSpace;						///< 0x00
	uint8_t ReadImageFileExecOptions;					///< 0x01
	uint8_t BeingDebugged;								///< 0x02
	uint8_t BitField;									///< 0x03
	uint8_t Padding0[4];								///< 0x04
	uint64_t Mutant;									///< 0x08
	uint64_t ImageBaseAddress;							///< 0x10
	uint64_t Ldr;										///< 0x18
	uint64_t ProcessParameters;							///< 0x20
	uint64_t SubSystemData;								///< 0x28
	uint64_t ProcessHeap;								///< 0x30
	uint64_t FastPebLock;								///< 0x38
	uint64_t FastPebLockRoutine;						///< 0x40 (AtlThunkSListPtr on modern builds)
	uint64_t FastPebUnlockRoutine;						///< 0x48 (IFEOKey on modern builds)
	uint32_t EnvironmentUpdateCount;					///< 0x50 (CrossProcessFlags on modern builds)
	uint8_t Padding1[4];								///< 0x54
	uint64_t KernelCallbackTable;						///< 0x58
	uint32_t SystemReserved;							///< 0x60
	uint32_t AtlThunkSListPtr32;						///< 0x64
	uint64_t ApiSetMap;									///< 0x68
	uint32_t TlsExpansionCounter;						///< 0x70
	uint8_t Padding2[4];								///< 0x74
	uint64_t TlsBitmap;									///< 0x78
	uint32_t TlsBitmapBits[2];							///< 0x80
	uint64_t ReadReadOnlySharedMemoryBase;				///< 0x88
	uint64_t SharedData;								///< 0x90
	uint64_t ReadOnlyStaticServerData;					///< 0x98
	uint64_t AnsiCodePageData;							///< 0xA0
	uint64_t OemCodePageData;							///< 0xA8
	uint64_t UnicodeCaseTableData;						///< 0xB0
	uint32_t NumberOfProcessors;						///< 0xB8
	uint32_t NtGlobalFlag;								///< 0xBC
	int64_t CriticalSectionTimeout;						///< 0xC0
	uint64_t HeapSegmentReserve;						///< 0xC8
	uint64_t HeapSegmentCommit;							///< 0xD0
	uint64_t HeapDeCommitTotalFreeThreshold;			///< 0xD8
	uint64_t HeapDeCommitFreeBlockThreshold;			///< 0xE0
	uint32_t NumberOfHeaps;								///< 0xE8
	uint32_t MaximumNumberOfHeaps;						///< 0xEC
	uint64_t ProcessHeaps;								///< 0xF0
	uint64_t GdiSharedHandleTable;						///< 0xF8
	uint64_t ProcessStarterHelper;						///< 0x100
	uint32_t GdiDCAttributeList;						///< 0x108
	uint8_t Padding3[4];								///< 0x10C
	uint64_t LoaderLock;								///< 0x110
	uint32_t OSMajorVersion;							///< 0x118
	uint32_t OSMinorVersion;							///< 0x11C
	uint16_t OSBuildNumber;								///< 0x120
	uint16_t OSCSDVersion;								///< 0x122
	uint32_t OSPlatformId;								///< 0x124
	uint32_t ImageSubsystem;							///< 0x128
	uint32_t ImageSubsystemMajorVersion;				///< 0x12C
	uint32_t ImageSubsystemMinorVersion;				///< 0x130
	uint8_t Padding4[4];								///< 0x134
	uint64_t ActiveProcessAffinityMask;					///< 0x138
	uint32_t GdiHandleBuffer[60];						///< 0x140
	uint64_t PostProcessInitRoutine;					///< 0x230
	uint64_t TlsExpansionBitmap;						///< 0x238
	uint32_t TlsExpansionBitmapBits[32];				///< 0x240
	uint32_t SessionId;									///< 0x2C0
	uint8_t Padding5[4];								///< 0x2C4
	uint64_t AppCompatFlags;							///< 0x2C8
	uint64_t AppCompatFlagsUser;						///< 0x2D0
	uint64_t pShimData;									///< 0x2D8
	uint64_t AppCompatInfo;								///< 0x2E0
	UNICODE_STRING64 CSDVersion;						///< 0x2E8
	uint64_t ActivationContextData;						///< 0x2F8
	uint64_t ProcessAssemblyStorageMap;					///< 0x300
	uint64_t SystemDefaultActivationContextData;		///< 0x308
	uint64_t SystemAssemblyStorageMap;					///< 0x310
	uint64_t MinimumStackCommit;						///< 0x318
	uint64_t FlsCallback;								///< 0x320
	LIST_ENTRY64 FlsListHead;							///< 0x328
	uint64_t FlsBitmap;									///< 0x338
	uint32_t FlsBitmapBits[4];							///< 0x340
	uint32_t FlsHighIndex;								///< 0x350
	uint8_t Padding6[4];								///< 0x354
	uint64_t WerRegistrationData;						///< 0x358
	uint64_t WerShipAssertPtr;							///< 0x360
	uint64_t pUnused;									///< 0x368
	uint64_t pImageHeaderHash;							///< 0x370
	uint32_t TracingFlags;								///< 0x378
	uint8_t Padding7[4];								///< 0x37C
	uint64_t CsrServerReadOnlySharedMemoryBase;			///< 0x380
	uint64_t TppWorkerpListLock;						///< 0x388
	LIST_ENTRY64 TppWorkerpList;						///< 0x390
	uint64_t WaitOnAddressHashTable[128];				///< 0x3A0
	uint64_t TelemetryCoverageHeader;					///< 0x7A0
	uint32_t CloudFileFlags;							///< 0x7A8
	uint32_t CloudFileDiagFlags;						///< 0x7AC
	uint8_t PlaceholderCompatibilityMode;				///< 0x7B0
	uint8_t PlaceholderCompatibilityModeReserved[7];	///< 0x7B1
	uint64_t LeapSecondData;							///< 0x7B8
	uint32_t LeapSecondFlags;							///< 0x7C0
	uint32_t NtGlobalFlag2;								///< 0x7C4
	uint8_t Padding[0x1000 - 0x7C8];                    ///< 0x7C8 (pads the PEB out to a full page)
};

/**
 * @struct PROCESS_INFORMATION32
 * @brief PROCESS_INFORMATION structure for x86.
 */
struct PROCESS_INFORMATION32 {
    uint32_t hProcess;                              ///< 0x00
    uint32_t hThread;                               ///< 0x04
    uint32_t dwProcessId;                           ///< 0x08
    uint32_t dwThreadId;                            ///< 0x0C
};

/**
 * @struct PROCESS_INFORMATION64
 * @brief PROCESS_INFORMATION structure for x64.
 */
struct PROCESS_INFORMATION64 {
    uint64_t hProcess;                              ///< 0x00
    uint64_t hThread;                               ///< 0x08
    uint32_t dwProcessId;                           ///< 0x10
    uint32_t dwThreadId;                            ///< 0x14
};

/**
 * @struct STARTUPINFOA32
 * @brief STARTUPINFOA structure for x86.
 */
struct STARTUPINFOA32 {
    uint32_t cb;                                    ///< 0x00
    uint32_t lpReserved;                            ///< 0x04
    uint32_t lpDesktop;                             ///< 0x08
    uint32_t lpTitle;                               ///< 0x0C
    uint32_t dwX;                                   ///< 0x10
    uint32_t dwY;                                   ///< 0x14
    uint32_t dwXSize;                               ///< 0x18
    uint32_t dwYSize;                               ///< 0x1C
    uint32_t dwXCountChars;                         ///< 0x20
    uint32_t dwYCountChars;                         ///< 0x24
    uint32_t dwFillAttribute;                       ///< 0x28
    uint32_t dwFlags;                               ///< 0x2C
    uint16_t wShowWindow;                           ///< 0x30
    uint16_t cbReserved2;                           ///< 0x32
    uint32_t lpReserved2;                           ///< 0x34
    uint32_t hStdInput;                             ///< 0x38
    uint32_t hStdOutput;                            ///< 0x3C
    uint32_t hStdError;                             ///< 0x40
};

/**
 * @struct STARTUPINFOA64
 * @brief STARTUPINFOA structure for x64.
 */
struct STARTUPINFOA64 {
    uint32_t cb;                                    ///< 0x00
    uint32_t Padding0;                              ///< 0x04
    uint64_t lpReserved;                            ///< 0x08
    uint64_t lpDesktop;                             ///< 0x10
    uint64_t lpTitle;                               ///< 0x18
    uint32_t dwX;                                   ///< 0x20
    uint32_t dwY;                                   ///< 0x24
    uint32_t dwXSize;                               ///< 0x28
    uint32_t dwYSize;                               ///< 0x2C
    uint32_t dwXCountChars;                         ///< 0x30
    uint32_t dwYCountChars;                         ///< 0x34
    uint32_t dwFillAttribute;                       ///< 0x38
    uint32_t dwFlags;                               ///< 0x3C
    uint16_t wShowWindow;                           ///< 0x40
    uint16_t cbReserved2;                           ///< 0x42
    uint32_t Padding1;                              ///< 0x44 (8-byte alignment for lpReserved2)
    uint64_t lpReserved2;                           ///< 0x48
    uint64_t hStdInput;                             ///< 0x50
    uint64_t hStdOutput;                            ///< 0x58
    uint64_t hStdError;                             ///< 0x60
};

/**
 * @brief STARTUPINFOW structure for x86.
 */
using STARTUPINFOW32 = STARTUPINFOA32;

/**
 * @brief STARTUPINFOW structure for x64.
 */
using STARTUPINFOW64 = STARTUPINFOA64;

/**
 * @struct EXCEPTION_REGISTRATION_RECORD32
 * @brief EXCEPTION_REGISTRATION_RECORD structure for x86.
 */
struct EXCEPTION_REGISTRATION_RECORD32 {
	uint32_t Next;                                  ///< 0x00 Address of the next exception registration record in the chain
	uint32_t Handler;                               ///< 0x04 Address of the exception handler function
};

/**
 * @struct EXCEPTION_RECORD32_
 * @brief EXCEPTION_RECORD structure for x86.
 */
struct EXCEPTION_RECORD32_ {
	uint32_t ExceptionCode;                         ///< 0x00 The exception code
    uint32_t ExceptionFlags;                        ///< 0x04 Exception flags (0 = Continuable, 1 = Non-continuable)
	uint32_t ExceptionRecord;                       ///< 0x08 Address if the associated exception record (for nested exceptions)
	uint32_t ExceptionAddress;                      ///< 0x0C Address where the exception occurred
	uint32_t NumberParameters;                      ///< 0x10 Number of additional exception parameters
    uint32_t ExceptionInformation[EXCEPTION_MAXIMUM_PARAMETERS]; ///< 0x14 ExceptionInformation
};

/**
 * @struct EXCEPTION_POINTERS32
 * @brief EXCEPTION_POINTERS structure for x86, passed to vectored handlers and exception filters.
 */
struct EXCEPTION_POINTERS32 {
    uint32_t ExceptionRecord;                       ///< 0x00 Pointer to an EXCEPTION_RECORD32_
    uint32_t ContextRecord;                         ///< 0x04 Pointer to a CONTEXT32
};

/**
 * @struct FLOATING_SAVE_AREA32
 * @brief Floating-point register state for x86.
 */
struct FLOATING_SAVE_AREA32 {
    uint32_t ControlWord;                           ///< 0x00
    uint32_t StatusWord;                            ///< 0x04
    uint32_t TagWord;                               ///< 0x08
    uint32_t ErrorOffset;                           ///< 0x0C
    uint32_t ErrorSelector;                         ///< 0x10
    uint32_t DataOffset;                            ///< 0x14
    uint32_t DataSelector;                          ///< 0x18
    uint8_t RegisterArea[80];                       ///< 0x1C
    uint32_t Spare0;                                ///< 0x6C
};

/**
 * @struct CONTEXT32
 * @brief CONTEXT structure for x86.
 */
struct CONTEXT32 {
    uint32_t ContextFlags;                          ///< 0x00
    // Set if CONTEXT_DEBUG_REGISTERS is set
    uint32_t Dr0;                                   ///< 0x04
    uint32_t Dr1;                                   ///< 0x08
    uint32_t Dr2;                                   ///< 0x0C
    uint32_t Dr3;                                   ///< 0x10
    uint32_t Dr6;                                   ///< 0x14
    uint32_t Dr7;                                   ///< 0x18
    // Set if CONTEXT_FLOATING_POINT is set
    FLOATING_SAVE_AREA32 FloatSave;                 ///< 0x1C
    // Set if CONTEXT_SEGMENTS is set
    uint32_t SegGs;                                 ///< 0x8C
    uint32_t SegFs;                                 ///< 0x90
    uint32_t SegEs;                                 ///< 0x94
    uint32_t SegDs;                                 ///< 0x98
    // Set if CONTEXT_INTEGER is set
    uint32_t Edi;                                   ///< 0x9C
    uint32_t Esi;                                   ///< 0xA0
    uint32_t Ebx;                                   ///< 0xA4
    uint32_t Edx;                                   ///< 0xA8
    uint32_t Ecx;                                   ///< 0xAC
    uint32_t Eax;                                   ///< 0xB0
    // Set if CONTEXT_CONTROL is set
    uint32_t Ebp;                                   ///< 0xB4
    uint32_t Eip;                                   ///< 0xB8
    uint32_t SegCs;                                 ///< 0xBC
    uint32_t EFlags;                                ///< 0xC0
    uint32_t Esp;                                   ///< 0xC4
    uint32_t SegSs;                                 ///< 0xC8
    // Set if CONTEXT_EXTENDED_REGISTERS is set
    uint8_t ExtendedRegisters[512];                 ///< 0xCC
};

/**
 * @struct RUNTIME_FUNCTION64
 * @brief RUNTIME_FUNCTION structure used in x64 exception handling.
 * @note UNUSED / DEAD CODE: the exception dispatcher uses the SDK's own RUNTIME_FUNCTION from <Windows.h>.
 */
struct RUNTIME_FUNCTION64 {
    uint32_t BeginAddress; ///< BeginAddress
    uint32_t EndAddress; ///< EndAddress
    uint32_t UnwindInfo; ///< UnwindInfo
};

/**
 * @struct UNWIND_CODE
 * @brief UNWIND_CODE structure used in x64 exception handling.
 */
struct UNWIND_CODE {
    uint8_t CodeOffset; ///< CodeOffset
    uint8_t UnwindOp : 4; ///< 4
    uint8_t OpInfo : 4; ///< 4
};

/**
 * @struct UNWIND_INFO
 * @brief UNWIND_INFO structure used in x64 exception handling.
 */
struct UNWIND_INFO {
    uint8_t Version : 3; ///< 3
    uint8_t Flags : 5; ///< 5
    uint8_t SizeOfProlog; ///< SizeOfProlog
    uint8_t CountOfCodes; ///< CountOfCodes
    uint8_t FrameRegister : 4; ///< 4
    uint8_t FrameOffset : 4; ///< 4
    UNWIND_CODE UnwindCode[1]; ///< UnwindCode
};

/**
 * @struct DISPATCHER_CONTEXT64
 * @brief DISPATCHER_CONTEXT structure used in x64 exception handling.
 */
struct DISPATCHER_CONTEXT64 {
    uint64_t ControlPc;                             ///< 0x00
    uint64_t ImageBase;                             ///< 0x08
    uint64_t FunctionEntry;                         ///< 0x10
    uint64_t EstablisherFrame;                      ///< 0x18
    uint64_t TargetIp;                              ///< 0x20
    uint64_t ContextRecord;                         ///< 0x28
    uint64_t LanguageHandler;                       ///< 0x30
    uint64_t HandlerData;                           ///< 0x38
    uint64_t HistoryTable;                          ///< 0x40
    uint32_t ScopeIndex;                            ///< 0x48
    uint32_t Fill0;                                 ///< 0x4C
};

/**
 * @struct __EXCEPTION_RECORD64
 * @brief EXCEPTION_RECORD structure for x64.
 */
struct __EXCEPTION_RECORD64 {
    uint32_t ExceptionCode;                         ///< 0x00
    uint32_t ExceptionFlags;                        ///< 0x04
    uint64_t ExceptionRecord;                       ///< 0x08
    uint64_t ExceptionAddress;                      ///< 0x10
    uint32_t NumberParameters;                      ///< 0x18
    uint32_t __unusedAlignment;                     ///< 0x1C
    uint64_t ExceptionInformation[15];              ///< 0x20
};

/**
 * @struct EXCEPTION_POINTERS64
 * @brief EXCEPTION_POINTERS structure for x64, passed to vectored handlers and exception filters.
 */
struct EXCEPTION_POINTERS64 {
    uint64_t ExceptionRecord;                       ///< 0x00 Pointer to an __EXCEPTION_RECORD64
    uint64_t ContextRecord;                         ///< 0x08 Pointer to a CONTEXT64
};

/**
 * @struct CONTEXT64
 * @brief CONTEXT structure for x64.
 * @note alignas(16) is required by the x64 ABI (CONTEXT must be 16-byte aligned, and the M128A members must land on 16-byte boundaries).
 */
struct alignas(16) CONTEXT64 {
    // Register parameter home addresses
    uint64_t P1Home;                                ///< 0x00
    uint64_t P2Home;                                ///< 0x08
    uint64_t P3Home;                                ///< 0x10
    uint64_t P4Home;                                ///< 0x18
    uint64_t P5Home;                                ///< 0x20
    uint64_t P6Home;                                ///< 0x28
    // Control flags
    uint32_t ContextFlags;                          ///< 0x30
    uint32_t MxCsr;                                 ///< 0x34
    // Set if CONTEXT_SEGMENTS is set
    uint16_t SegCs;                                 ///< 0x38
    uint16_t SegDs;                                 ///< 0x3A
    uint16_t SegEs;                                 ///< 0x3C
    uint16_t SegFs;                                 ///< 0x3E
    uint16_t SegGs;                                 ///< 0x40
    uint16_t SegSs;                                 ///< 0x42
    uint32_t EFlags;                                ///< 0x44
    // Set if CONTEXT_DEBUG_REGISTERS is set
    uint64_t Dr0;                                   ///< 0x48
    uint64_t Dr1;                                   ///< 0x50
    uint64_t Dr2;                                   ///< 0x58
    uint64_t Dr3;                                   ///< 0x60
    uint64_t Dr6;                                   ///< 0x68
    uint64_t Dr7;                                   ///< 0x70
    // Set if CONTEXT_INTEGER is set
    uint64_t Rax;                                   ///< 0x78
    uint64_t Rcx;                                   ///< 0x80
    uint64_t Rdx;                                   ///< 0x88
    uint64_t Rbx;                                   ///< 0x90
    uint64_t Rsp;                                   ///< 0x98
    uint64_t Rbp;                                   ///< 0xA0
    uint64_t Rsi;                                   ///< 0xA8
    uint64_t Rdi;                                   ///< 0xB0
    uint64_t R8;                                    ///< 0xB8
    uint64_t R9;                                    ///< 0xC0
    uint64_t R10;                                   ///< 0xC8
    uint64_t R11;                                   ///< 0xD0
    uint64_t R12;                                   ///< 0xD8
    uint64_t R13;                                   ///< 0xE0
    uint64_t R14;                                   ///< 0xE8
    uint64_t R15;                                   ///< 0xF0
    // Set if CONTEXT_CONTROL is set
    uint64_t Rip;                                   ///< 0xF8
    // Anonymous members expose floating-point registers directly when CONTEXT_FLOATING_POINT is set.
    union {
        uint8_t FltSave[512];                       ///< 0x100

        /**
         * @struct
         * @brief Floating-point and XMM register state.
         */
        struct {
            M128A Header[2];                        ///< 0x100
            M128A Legacy[8];                        ///< 0x120
            M128A Xmm0;                             ///< 0x1A0
            M128A Xmm1;                             ///< 0x1B0
            M128A Xmm2;                             ///< 0x1C0
            M128A Xmm3;                             ///< 0x1D0
            M128A Xmm4;                             ///< 0x1E0
            M128A Xmm5;                             ///< 0x1F0
            M128A Xmm6;                             ///< 0x200
            M128A Xmm7;                             ///< 0x210
            M128A Xmm8;                             ///< 0x220
            M128A Xmm9;                             ///< 0x230
            M128A Xmm10;                            ///< 0x240
            M128A Xmm11;                            ///< 0x250
            M128A Xmm12;                            ///< 0x260
            M128A Xmm13;                            ///< 0x270
            M128A Xmm14;                            ///< 0x280
            M128A Xmm15;                            ///< 0x290
        };
    };
    // Set if CONTEXT_XSTATE is set
    M128A VectorRegister[26];                       ///< 0x300
    uint64_t VectorControl;                         ///< 0x4A0
    // Special debug control registers
    uint64_t DebugControl;                          ///< 0x4A8
    uint64_t LastBranchToRip;                       ///< 0x4B0
    uint64_t LastBranchFromRip;                     ///< 0x4B8
    uint64_t LastExceptionToRip;                    ///< 0x4C0
    uint64_t LastExceptionFromRip;                  ///< 0x4C8
};

/**
 * @struct __iobuf
 * @brief FILE structure for x86.
 */
struct __iobuf {
    uint32_t _ptr;                                  ///< 0x00 (x86 pointer - 4 bytes, not a native char*)
    int32_t _cnt;                                   ///< 0x04
    uint32_t _base;                                 ///< 0x08 (x86 pointer)
    int32_t _flag;                                  ///< 0x0C
    int32_t _file;                                  ///< 0x10
    int32_t _charbuf;                                ///< 0x14
    int32_t _bufsiz;                                 ///< 0x18
    uint32_t _tmpfname;                              ///< 0x1C (x86 pointer)
};

/**
 * @struct CRITICAL_SECTION32
 * @brief CRITICAL_SECTION structure for x86.
 */
struct CRITICAL_SECTION32 {
    uint32_t DebugInfo;                             ///< 0x00
    int32_t LockCount;                              ///< 0x04
    int32_t RecursionCount;                         ///< 0x08
    uint32_t OwningThread;                          ///< 0x0C
    uint32_t LockSemaphore;                         ///< 0x10
    uint32_t SpinCount;                             ///< 0x14
};

/**
 * @struct CRITICAL_SECTION64
 * @brief CRITICAL_SECTION structure for x64.
 */
struct CRITICAL_SECTION64 {
    uint64_t DebugInfo;                             ///< 0x00
    int32_t LockCount;                              ///< 0x08
    int32_t RecursionCount;                         ///< 0x0C
    uint64_t OwningThread;                          ///< 0x10
    uint64_t LockSemaphore;                         ///< 0x18
    uint64_t SpinCount;                             ///< 0x20
};

/**
 * @struct POINT_
 * @brief POINT structure — identical layout on x86 and x64 (both fields are fixed-width LONG, no pointer-sized members), so one definition covers both bitnesses.
 */
struct POINT_ {
    int32_t x;                                      ///< 0x00
    int32_t y;                                       ///< 0x04
};

/**
 * @struct MSG32
 * @brief MSG structure for x86 — hwnd/wParam/lParam are 4-byte HWND/WPARAM/LPARAM here.
 */
struct MSG32 {
    uint32_t hwnd;                                   ///< 0x00
    uint32_t message;                                ///< 0x04
    uint32_t wParam;                                 ///< 0x08
    uint32_t lParam;                                 ///< 0x0C
    uint32_t time;                                   ///< 0x10
    POINT_ pt;                                       ///< 0x14
};

/**
 * @struct MSG64
 * @brief MSG structure for x64 — hwnd/wParam/lParam widen to 8 bytes, which pushes message's natural 8-byte alignment padding in ahead of wParam and time's ahead of pt.
 */
struct MSG64 {
    uint64_t hwnd;                                   ///< 0x00
    uint32_t message;                                ///< 0x08
    uint32_t Padding0;                               ///< 0x0C (8-byte alignment for wParam)
    uint64_t wParam;                                 ///< 0x10
    uint64_t lParam;                                 ///< 0x18
    uint32_t time;                                   ///< 0x20
    uint32_t Padding1;                                ///< 0x24 (8-byte alignment for pt, matching real MSVC layout)
    POINT_ pt;                                       ///< 0x28
};

/**
 * @struct LASTINPUTINFO
 * @brief LASTINPUTINFO structure — identical layout on x86 and x64 (both fields are fixed-width DWORD).
 */
struct LASTINPUTINFO {
    uint32_t cbSize;                                 ///< 0x00
    uint32_t dwTime;                                  ///< 0x04
};

/**
 * @struct DISPLAY_DEVICEA
 * @brief DISPLAY_DEVICEA structure — identical layout on x86 and x64 (no pointer-sized members).
 */
struct DISPLAY_DEVICEA {
    uint32_t cb;                                     ///< 0x00
    char DeviceName[32];                              ///< 0x04
    char DeviceString[128];                            ///< 0x24
    uint32_t StateFlags;                              ///< 0xA4
    char DeviceID[128];                                ///< 0xA8
    char DeviceKey[128];                               ///< 0x128
};

/**
 * @struct DISPLAY_DEVICEW
 * @brief DISPLAY_DEVICEW structure — identical layout on x86 and x64 (no pointer-sized members).
 */
struct DISPLAY_DEVICEW {
    uint32_t cb;                                     ///< 0x00
    char16_t DeviceName[32];                           ///< 0x04
    char16_t DeviceString[128];                        ///< 0x44
    uint32_t StateFlags;                              ///< 0x144
    char16_t DeviceID[128];                            ///< 0x148
    char16_t DeviceKey[128];                           ///< 0x248
};

/**
 * @struct WNDCLASSEXA32
 * @brief WNDCLASSEXA structure for x86.
 */
struct WNDCLASSEXA32 {
    uint32_t cbSize;                                 ///< 0x00
    uint32_t style;                                  ///< 0x04
    uint32_t lpfnWndProc;                             ///< 0x08
    int32_t cbClsExtra;                              ///< 0x0C
    int32_t cbWndExtra;                              ///< 0x10
    uint32_t hInstance;                              ///< 0x14
    uint32_t hIcon;                                  ///< 0x18
    uint32_t hCursor;                                ///< 0x1C
    uint32_t hbrBackground;                          ///< 0x20
    uint32_t lpszMenuName;                           ///< 0x24
    uint32_t lpszClassName;                          ///< 0x28
    uint32_t hIconSm;                                ///< 0x2C
};

/**
 * @brief WNDCLASSEXW structure for x86 — identical layout to WNDCLASSEXA32, the string members just point at UTF-16 instead of ANSI text.
 */
using WNDCLASSEXW32 = WNDCLASSEXA32;

/**
 * @struct WNDCLASSEXA64
 * @brief WNDCLASSEXA structure for x64 — every handle/pointer member widens to 8 bytes, which pushes 4 bytes of alignment padding in after cbWndExtra (ahead of hInstance).
 */
struct WNDCLASSEXA64 {
    uint32_t cbSize;                                 ///< 0x00
    uint32_t style;                                  ///< 0x04
    uint64_t lpfnWndProc;                             ///< 0x08
    int32_t cbClsExtra;                              ///< 0x10
    int32_t cbWndExtra;                              ///< 0x14
    uint64_t hInstance;                              ///< 0x18
    uint64_t hIcon;                                  ///< 0x20
    uint64_t hCursor;                                ///< 0x28
    uint64_t hbrBackground;                          ///< 0x30
    uint64_t lpszMenuName;                           ///< 0x38
    uint64_t lpszClassName;                          ///< 0x40
    uint64_t hIconSm;                                ///< 0x48
};

/**
 * @brief WNDCLASSEXW structure for x64 — identical layout to WNDCLASSEXA64.
 */
using WNDCLASSEXW64 = WNDCLASSEXA64;

/**
 * @struct DISK_GEOMETRY
 * @brief DISK_GEOMETRY structure (winioctl.h), answered by IOCTL_DISK_GET_DRIVE_GEOMETRY.
 */
struct DISK_GEOMETRY {
    int64_t Cylinders;                              ///< 0x00
    uint32_t MediaType;                              ///< 0x08 - MEDIA_TYPE enum; FixedMedia = 12
    uint32_t TracksPerCylinder;                      ///< 0x0C
    uint32_t SectorsPerTrack;                        ///< 0x10
    uint32_t BytesPerSector;                         ///< 0x14
};

/**
 * @struct GET_LENGTH_INFORMATION
 * @brief GET_LENGTH_INFORMATION structure (winioctl.h), answered by IOCTL_DISK_GET_LENGTH_INFO.
 */
struct GET_LENGTH_INFORMATION {
    int64_t Length;                                  ///< 0x00
};

/**
 * @struct STORAGE_DEVICE_NUMBER
 * @brief STORAGE_DEVICE_NUMBER structure (winioctl.h), answered by IOCTL_STORAGE_GET_DEVICE_NUMBER.
 */
struct STORAGE_DEVICE_NUMBER {
    uint32_t DeviceType;                             ///< 0x00 - DEVICE_TYPE enum; FILE_DEVICE_DISK = 0x7
    uint32_t DeviceNumber;                           ///< 0x04
    uint32_t PartitionNumber;                        ///< 0x08 - 0xFFFFFFFF ("not applicable") for a whole-disk PhysicalDriveN handle
};

/**
 * @struct OSVERSIONINFOEXW
 * @brief OSVERSIONINFOEXW structure passed to RtlVerifyVersionInfo and VerifyVersionInfoW.
 */
struct OSVERSIONINFOEXW {
    uint32_t dwOSVersionInfoSize;                     ///< 0x00
    uint32_t dwMajorVersion;                          ///< 0x04
    uint32_t dwMinorVersion;                          ///< 0x08
    uint32_t dwBuildNumber;                           ///< 0x0C
    uint32_t dwPlatformId;                            ///< 0x10
    char16_t szCSDVersion[128];                       ///< 0x14
    uint16_t wServicePackMajor;                       ///< 0x114
    uint16_t wServicePackMinor;                       ///< 0x116
    uint16_t wSuiteMask;                              ///< 0x118
    uint8_t wProductType;                             ///< 0x11A
    uint8_t wReserved;                                ///< 0x11B
};

/**
 * @struct OSVERSIONINFOEXA
 * @brief OSVERSIONINFOEXA structure (winnt.h), answered by GetVersionExA
 */
struct OSVERSIONINFOEXA {
    uint32_t dwOSVersionInfoSize;                     ///< 0x00
    uint32_t dwMajorVersion;                          ///< 0x04
    uint32_t dwMinorVersion;                          ///< 0x08
    uint32_t dwBuildNumber;                           ///< 0x0C
    uint32_t dwPlatformId;                            ///< 0x10
    char szCSDVersion[128];                           ///< 0x14
    uint16_t wServicePackMajor;                       ///< 0x94
    uint16_t wServicePackMinor;                       ///< 0x96
    uint16_t wSuiteMask;                              ///< 0x98
    uint8_t wProductType;                             ///< 0x9A
    uint8_t wReserved;                                ///< 0x9B
};

/**
 * @struct SYSTEM_INFO32
 * @brief SYSTEM_INFO structure (sysinfoapi.h), answered by GetSystemInfo/GetNativeSystemInfo, 32-bit
 */
struct SYSTEM_INFO32 {
    uint32_t dwOemId;                                ///< 0x00 - union { DWORD dwOemId; struct { WORD wProcessorArchitecture; WORD wReserved; }; }
    uint32_t dwPageSize;                              ///< 0x04
    uint32_t lpMinimumApplicationAddress;             ///< 0x08
    uint32_t lpMaximumApplicationAddress;             ///< 0x0C
    uint32_t dwActiveProcessorMask;                   ///< 0x10 - DWORD_PTR, 4 bytes in the 32-bit ABI
    uint32_t dwNumberOfProcessors;                    ///< 0x14
    uint32_t dwProcessorType;                         ///< 0x18
    uint32_t dwAllocationGranularity;                 ///< 0x1C
    uint16_t wProcessorLevel;                         ///< 0x20
    uint16_t wProcessorRevision;                      ///< 0x22
};

/**
 * @struct SYSTEM_INFO64
 * @brief SYSTEM_INFO structure (sysinfoapi.h), answered by GetSystemInfo/GetNativeSystemInfo, 64-bit
 */
struct SYSTEM_INFO64 {
    uint32_t dwOemId;                                ///< 0x00
    uint32_t dwPageSize;                              ///< 0x04
    uint64_t lpMinimumApplicationAddress;             ///< 0x08
    uint64_t lpMaximumApplicationAddress;             ///< 0x10
    uint64_t dwActiveProcessorMask;                   ///< 0x18 - DWORD_PTR, 8 bytes in the 64-bit ABI
    uint32_t dwNumberOfProcessors;                    ///< 0x20
    uint32_t dwProcessorType;                         ///< 0x24
    uint32_t dwAllocationGranularity;                 ///< 0x28
    uint16_t wProcessorLevel;                         ///< 0x2C
    uint16_t wProcessorRevision;                      ///< 0x2E
};

/**
 * @struct SYSTEM_LOGICAL_PROCESSOR_INFORMATION32
 * @brief SYSTEM_LOGICAL_PROCESSOR_INFORMATION structure returned by GetLogicalProcessorInformation.
 */
struct SYSTEM_LOGICAL_PROCESSOR_INFORMATION32 {
    uint32_t ProcessorMask;                           ///< 0x00 - ULONG_PTR, 4 bytes in the 32-bit ABI
    uint32_t Relationship;                            ///< 0x04 - LOGICAL_PROCESSOR_RELATIONSHIP
    uint8_t DUMMYUNIONNAME[16];                       ///< 0x08 - anonymous union: ProcessorCore.Flags (BYTE) / NumaNode.NodeNumber (DWORD) / CACHE_DESCRIPTOR / ULONGLONG Reserved[2]
};

/**
 * @struct SYSTEM_LOGICAL_PROCESSOR_INFORMATION64
 * @brief SYSTEM_LOGICAL_PROCESSOR_INFORMATION structure returned by GetLogicalProcessorInformation.
 */
struct SYSTEM_LOGICAL_PROCESSOR_INFORMATION64 {
    uint64_t ProcessorMask;                           ///< 0x00 - ULONG_PTR, 8 bytes in the 64-bit ABI
    uint32_t Relationship;                            ///< 0x08 - LOGICAL_PROCESSOR_RELATIONSHIP
    uint32_t Padding;                                 ///< 0x0C - alignment padding ahead of the 8-byte-aligned union; not a real named field
    uint8_t DUMMYUNIONNAME[16];                       ///< 0x10 - anonymous union: ProcessorCore.Flags (BYTE) / NumaNode.NodeNumber (DWORD) / CACHE_DESCRIPTOR / ULONGLONG Reserved[2]
};

/**
 * @struct MEMORYSTATUSEX
 * @brief MEMORYSTATUSEX structure (sysinfoapi.h), answered by GlobalMemoryStatusEx.
 */
struct MEMORYSTATUSEX {
    uint32_t dwLength;                                ///< 0x00 - set by the caller to sizeof(MEMORYSTATUSEX) before the call
    uint32_t dwMemoryLoad;                            ///< 0x04 - approximate percentage of physical memory in use
    uint64_t ullTotalPhys;                            ///< 0x08
    uint64_t ullAvailPhys;                            ///< 0x10
    uint64_t ullTotalPageFile;                        ///< 0x18
    uint64_t ullAvailPageFile;                        ///< 0x20
    uint64_t ullTotalVirtual;                         ///< 0x28
    uint64_t ullAvailVirtual;                         ///< 0x30
    uint64_t ullAvailExtendedVirtual;                 ///< 0x38 - always 0, reserved
};

/**
 * @struct MEMORY_BASIC_INFORMATION32
 * @brief MEMORY_BASIC_INFORMATION structure returned by VirtualQuery and VirtualQueryEx.
 */
struct MEMORY_BASIC_INFORMATION32 {
    uint32_t BaseAddress;                             ///< 0x00
    uint32_t AllocationBase;                          ///< 0x04
    uint32_t AllocationProtect;                       ///< 0x08
    uint32_t RegionSize;                              ///< 0x0C - SIZE_T, 4 bytes in the 32-bit ABI
    uint32_t State;                                   ///< 0x10
    uint32_t Protect;                                 ///< 0x14
    uint32_t Type;                                    ///< 0x18
};

/**
 * @struct MEMORY_BASIC_INFORMATION64
 * @brief MEMORY_BASIC_INFORMATION structure returned by VirtualQuery and VirtualQueryEx.
 */
struct MEMORY_BASIC_INFORMATION64 {
    uint64_t BaseAddress;                             ///< 0x00
    uint64_t AllocationBase;                          ///< 0x08
    uint32_t AllocationProtect;                       ///< 0x10
    uint32_t _padding0;                                ///< 0x14 - real compiler-inserted padding before the next 8-byte-aligned field; pack(1) needs it spelled out explicitly
    uint64_t RegionSize;                              ///< 0x18 - SIZE_T, 8 bytes in the 64-bit ABI
    uint32_t State;                                   ///< 0x20
    uint32_t Protect;                                 ///< 0x24
    uint32_t Type;                                    ///< 0x28
    uint32_t _padding1;                                ///< 0x2C - trailing padding rounding the struct up to its natural 8-byte alignment (sizeof 0x30)
};

/**
 * @struct MEM_EXTENDED_PARAMETER_
 * @brief MEM_EXTENDED_PARAMETER structure (winnt.h), one entry of the ExtendedParameters array
 */
struct MEM_EXTENDED_PARAMETER_ {
    uint64_t TypeAndReserved;                         ///< 0x00 - low 8 bits are Type (MEM_EXTENDED_PARAMETER_TYPE), the upper 56 are reserved and must be zero
    uint64_t Value;                                   ///< 0x08 - the union: ULong64 / Pointer / Size / Handle / ULong
};

/**
 * @struct MEM_ADDRESS_REQUIREMENTS32
 * @brief MEM_ADDRESS_REQUIREMENTS structure in the 32-bit guest layout.
 */
struct MEM_ADDRESS_REQUIREMENTS32 {
    uint32_t LowestStartingAddress;                   ///< 0x00 - 0 means "no lower bound"
    uint32_t HighestEndingAddress;                    ///< 0x04 - 0 means "no upper bound"
    uint32_t Alignment;                               ///< 0x08 - 0 means "the system's allocation granularity"
};

/**
 * @struct MEM_ADDRESS_REQUIREMENTS64
 * @brief MEM_ADDRESS_REQUIREMENTS structure (winnt.h), 64-bit guest layout.
 */
struct MEM_ADDRESS_REQUIREMENTS64 {
    uint64_t LowestStartingAddress;                   ///< 0x00 - 0 means "no lower bound"
    uint64_t HighestEndingAddress;                    ///< 0x08 - 0 means "no upper bound"
    uint64_t Alignment;                               ///< 0x10 - 0 means "the system's allocation granularity"
};

#pragma pack(pop)

static_assert(sizeof(UNICODE_STRING32) == 0x08);
static_assert(sizeof(LDR_DATA_TABLE_ENTRY32) == 0x78);
static_assert(sizeof(PEB_LDR_DATA32) == 0x24);
static_assert(sizeof(UNICODE_STRING64) == 0x10);
static_assert(sizeof(LDR_DATA_TABLE_ENTRY64) == 0xE0);
static_assert(sizeof(PEB_LDR_DATA64) == 0x40);
static_assert(sizeof(NT_TIB32_) == 0x1C);
static_assert(sizeof(TEB32) == 0x1000);
static_assert(sizeof(CURDIR32) == 0x0C);
static_assert(sizeof(CURDIR64) == 0x18);
static_assert(sizeof(RTL_USER_PROCESS_PARAMETERS32) == 0x90);
static_assert(sizeof(RTL_USER_PROCESS_PARAMETERS64) == 0xF0);
static_assert(sizeof(PEB32) == 0x1000);
static_assert(sizeof(NT_TIB64_) == 0x38);
static_assert(sizeof(TEB64) == 0x1000);
static_assert(sizeof(PEB64) == 0x1000);
static_assert(sizeof(KSYSTEM_TIME) == 0x0C);
static_assert(sizeof(PROCESS_INFORMATION32) == 0x10);
static_assert(sizeof(PROCESS_INFORMATION64) == 0x18);
static_assert(sizeof(STARTUPINFOA32) == 0x44);
static_assert(sizeof(STARTUPINFOA64) == 0x68);
static_assert(sizeof(EXCEPTION_REGISTRATION_RECORD32) == 0x08);
static_assert(sizeof(EXCEPTION_RECORD32_) == 0x14 + EXCEPTION_MAXIMUM_PARAMETERS * 4);
static_assert(sizeof(EXCEPTION_POINTERS32) == 0x08);
static_assert(sizeof(FLOATING_SAVE_AREA32) == 0x70);
static_assert(sizeof(CONTEXT32) == 0x2CC);
static_assert(sizeof(DISPATCHER_CONTEXT64) == 0x50);
static_assert(sizeof(__EXCEPTION_RECORD64) == 0x98);
static_assert(sizeof(EXCEPTION_POINTERS64) == 0x10);
static_assert(sizeof(CONTEXT64) == 0x4D0);
static_assert(sizeof(__iobuf) == 0x20);
static_assert(sizeof(CRITICAL_SECTION32) == 0x18);
static_assert(sizeof(CRITICAL_SECTION64) == 0x28);
static_assert(sizeof(POINT_) == 0x08);
static_assert(sizeof(MSG32) == 0x1C);
static_assert(sizeof(MSG64) == 0x30);
static_assert(sizeof(WNDCLASSEXA32) == 0x30);
static_assert(sizeof(WNDCLASSEXA64) == 0x50);
static_assert(sizeof(DISK_GEOMETRY) == 0x18);
static_assert(sizeof(GET_LENGTH_INFORMATION) == 0x08);
static_assert(sizeof(STORAGE_DEVICE_NUMBER) == 0x0C);
static_assert(sizeof(SYSTEM_INFO32) == 0x24);
static_assert(sizeof(SYSTEM_INFO64) == 0x30);
static_assert(sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION32) == 0x18);
static_assert(sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION64) == 0x20);
static_assert(sizeof(MEMORYSTATUSEX) == 0x40);
static_assert(sizeof(MEMORY_BASIC_INFORMATION32) == 0x1C);
static_assert(sizeof(MEMORY_BASIC_INFORMATION64) == 0x30);
static_assert(sizeof(MEM_EXTENDED_PARAMETER_) == 0x10);
static_assert(sizeof(MEM_ADDRESS_REQUIREMENTS32) == 0x0C);
static_assert(sizeof(MEM_ADDRESS_REQUIREMENTS64) == 0x18);
static_assert(sizeof(OSVERSIONINFOEXW) == 0x11C);

// WDK I/O request major-function codes index DRIVER_OBJECT::MajorFunction[]
// and identify IRP dispatch operations; the driver ABI is stable across NT 6.x+.
static constexpr uint8_t IRP_MJ_CREATE                   = 0x00;
static constexpr uint8_t IRP_MJ_CREATE_NAMED_PIPE        = 0x01;
static constexpr uint8_t IRP_MJ_CLOSE                    = 0x02;
static constexpr uint8_t IRP_MJ_READ                     = 0x03;
static constexpr uint8_t IRP_MJ_WRITE                    = 0x04;
static constexpr uint8_t IRP_MJ_QUERY_INFORMATION        = 0x05;
static constexpr uint8_t IRP_MJ_SET_INFORMATION          = 0x06;
static constexpr uint8_t IRP_MJ_QUERY_EA                 = 0x07;
static constexpr uint8_t IRP_MJ_SET_EA                   = 0x08;
static constexpr uint8_t IRP_MJ_FLUSH_BUFFERS            = 0x09;
static constexpr uint8_t IRP_MJ_QUERY_VOLUME_INFORMATION = 0x0A;
static constexpr uint8_t IRP_MJ_SET_VOLUME_INFORMATION   = 0x0B;
static constexpr uint8_t IRP_MJ_DIRECTORY_CONTROL        = 0x0C;
static constexpr uint8_t IRP_MJ_FILE_SYSTEM_CONTROL      = 0x0D;
static constexpr uint8_t IRP_MJ_DEVICE_CONTROL           = 0x0E;
static constexpr uint8_t IRP_MJ_INTERNAL_DEVICE_CONTROL  = 0x0F;
static constexpr uint8_t IRP_MJ_SHUTDOWN                 = 0x10;
static constexpr uint8_t IRP_MJ_LOCK_CONTROL             = 0x11;
static constexpr uint8_t IRP_MJ_CLEANUP                  = 0x12;
static constexpr uint8_t IRP_MJ_CREATE_MAILSLOT          = 0x13;
static constexpr uint8_t IRP_MJ_QUERY_SECURITY           = 0x14;
static constexpr uint8_t IRP_MJ_SET_SECURITY             = 0x15;
static constexpr uint8_t IRP_MJ_POWER                    = 0x16;
static constexpr uint8_t IRP_MJ_SYSTEM_CONTROL           = 0x17;
static constexpr uint8_t IRP_MJ_DEVICE_CHANGE            = 0x18;
static constexpr uint8_t IRP_MJ_QUERY_QUOTA              = 0x19;
static constexpr uint8_t IRP_MJ_SET_QUOTA                = 0x1A;
static constexpr uint8_t IRP_MJ_PNP                      = 0x1B;
static constexpr uint8_t IRP_MJ_MAXIMUM_FUNCTION         = 0x1B; ///< Highest valid major function code; MajorFunction[] has IRP_MJ_MAXIMUM_FUNCTION+1 = 28 entries

static_assert(offsetof(TEB32, ProcessEnvironmentBlock) == 0x30);
static_assert(offsetof(TEB32, LastErrorValue) == 0x34);
static_assert(offsetof(TEB64, ProcessEnvironmentBlock) == 0x60);
static_assert(offsetof(TEB64, LastErrorValue) == 0x68);
static_assert(offsetof(PEB32, Ldr) == 0x0C);
static_assert(offsetof(PEB32, ProcessParameters) == 0x10);
static_assert(offsetof(PEB32, BeingDebugged) == 0x02);
static_assert(offsetof(PEB64, Ldr) == 0x18);
static_assert(offsetof(PEB64, ProcessParameters) == 0x20);
static_assert(offsetof(PEB64, BeingDebugged) == 0x02);
static_assert(offsetof(CONTEXT64, Rip) == 0xF8);
static_assert(offsetof(CONTEXT64, Rsp) == 0x98);
static_assert(offsetof(CONTEXT32, Eip) == 0xB8);
static_assert(offsetof(CONTEXT32, Esp) == 0xC4);

/**
 * @struct SYSTEMTIME
 * @brief SYSTEMTIME structure (minwinbase.h), same layout in both the 32-bit and 64-bit ABI.
 */
struct SYSTEMTIME {
    uint16_t wYear;                                   ///< 0x00
    uint16_t wMonth;                                  ///< 0x02
    uint16_t wDayOfWeek;                               ///< 0x04
    uint16_t wDay;                                    ///< 0x06
    uint16_t wHour;                                   ///< 0x08
    uint16_t wMinute;                                 ///< 0x0A
    uint16_t wSecond;                                 ///< 0x0C
    uint16_t wMilliseconds;                            ///< 0x0E
};

#endif
