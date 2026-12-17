#ifndef PORTABLEWINTYPES_HPP
#define PORTABLEWINTYPES_HPP

#include <cctype>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <errno.h>
#include <locale.h>
#include <random>
#include <wctype.h>

// ---------------------------------------------------------------------------
// MSVC "safe CRT" - not standard C++, no glibc equivalent
// ---------------------------------------------------------------------------

#define _TRUNCATE static_cast<size_t>(-1)

/**
 * @brief MSVC "safe CRT" string copy implementation.
 * @param dest Destination buffer.
 * @param destSize Destination buffer size in bytes/characters.
 * @param src Source null-terminated string.
 * @param count Maximum number of characters to copy, or _TRUNCATE.
 * @return 0 on success, or EINVAL (22) if the destination or its size is zero.
 */
inline int strncpy_s(char* dest, size_t destSize, const char* src, size_t count) {
    if (!dest || !destSize) {
        return EINVAL;
    }

    size_t n = (count == _TRUNCATE) ? destSize - 1 : (count < destSize ? count : destSize - 1);
    std::strncpy(dest, src, n);
    dest[n] = '\0';

    return 0;
}

// ---------------------------------------------------------------------------
// Win32 Primitive Type Definitions & Literals
// ---------------------------------------------------------------------------

/**
 * @brief 8-bit unsigned integer.
 */
using BYTE      = uint8_t;

/**
 * @brief 16-bit unsigned integer.
 */
using WORD      = uint16_t;

/**
 * @brief 32-bit unsigned integer (LLP64 / LP64 ABI distinction).
 */
using DWORD     = uint32_t;

/**
 * @brief 32-bit signed integer.
 */
using LONG      = int32_t;

/**
 * @brief 32-bit unsigned integer.
 */
using ULONG     = uint32_t;

/**
 * @brief 64-bit signed integer.
 */
using LONGLONG  = int64_t;

/**
 * @brief 64-bit unsigned integer.
 */
using ULONGLONG = uint64_t;

/**
 * @brief Win32 boolean type.
 */
using BOOL      = int32_t;

/**
 * @brief 32-bit unsigned integer.
 */
using UINT      = uint32_t;

/**
 * @brief Pointer to constant null-terminated 8-bit Windows character string.
 */
using LPCCH     = const char*;

#define TRUE  1                     ///< Win32 TRUE constant
#define FALSE 0                     ///< Win32 FALSE constant

/**
 * @brief 16-bit Unicode character (UTF-16LE).
 */
using WCHAR     = char16_t;

/**
 * @brief Win32 handle type.
 */
using HANDLE    = void*;

/**
 * @brief Win32 registry key handle type.
 */
using HKEY      = void*;

// ---------------------------------------------------------------------------
// Linked List & Fundamental ABI Structures
// ---------------------------------------------------------------------------

/**
 * @struct LIST_ENTRY32
 * @brief Forward and backward links in a 32-bit Windows list entry.
 */
struct LIST_ENTRY32 {
    uint32_t Flink;                         ///< 0x00 Forward link pointer
    uint32_t Blink;                         ///< 0x04 Backward link pointer
};

/**
 * @struct LIST_ENTRY64
 * @brief Forward and backward links in a 64-bit Windows list entry.
 */
struct LIST_ENTRY64 {
    uint64_t Flink;                         ///< 0x00 Forward link pointer
    uint64_t Blink;                         ///< 0x08 Backward link pointer
};

/**
 * @union LARGE_INTEGER
 * @brief 64-bit signed integer representation with 32-bit low/high part access.
 */
union LARGE_INTEGER {

    /**
     * @struct
     * @brief Low and high halves of the integer.
     */
    struct {
        uint32_t LowPart;                   ///< 0x00 Low-order 32 bits
        int32_t  HighPart;                  ///< 0x04 High-order 32 bits
    };
    int64_t      QuadPart;                  ///< 0x00 Full 64-bit signed integer
};

/**
 * @struct M128A
 * @brief 128-bit integer type used for SSE/XMM register storage and ABI contexts.
 */
struct M128A {
    uint64_t Low;                           ///< 0x00 Low 64 bits
    int64_t  High;                          ///< 0x08 High 64 bits
};

/**
 * @struct GUID
 * @brief Globally Unique Identifier (128-bit UUID).
 */
struct GUID {
    uint32_t Data1;                         ///< 0x00 First 32-bit group
    uint16_t Data2;                         ///< 0x04 Next 16-bit group
    uint16_t Data3;                         ///< 0x06 Next 16-bit group
    uint8_t  Data4[8];                      ///< 0x08 Array of 8 8-bit elements
};

// ---------------------------------------------------------------------------
// Predefined Registry Handles (winreg.h)
// ---------------------------------------------------------------------------

#define HKEY_CLASSES_ROOT                   reinterpret_cast<HKEY>(static_cast<uintptr_t>(0x80000000))
#define HKEY_CURRENT_USER                   reinterpret_cast<HKEY>(static_cast<uintptr_t>(0x80000001))
#define HKEY_LOCAL_MACHINE                  reinterpret_cast<HKEY>(static_cast<uintptr_t>(0x80000002))
#define HKEY_USERS                          reinterpret_cast<HKEY>(static_cast<uintptr_t>(0x80000003))
#define HKEY_CURRENT_CONFIG                 reinterpret_cast<HKEY>(static_cast<uintptr_t>(0x80000005))

// ---------------------------------------------------------------------------
// File Access Rights, Sharing, & Creation Dispositions (fileapi.h / winnt.h)
// ---------------------------------------------------------------------------

#define GENERIC_READ                        0x80000000
#define GENERIC_WRITE                       0x40000000

#define FILE_SHARE_READ                     0x00000001
#define FILE_SHARE_WRITE                    0x00000002

#define CREATE_NEW                          0x00000001
#define CREATE_ALWAYS                       0x00000002
#define OPEN_EXISTING                       0x00000003
#define OPEN_ALWAYS                         0x00000004
#define TRUNCATE_EXISTING                   0x00000005

// ---------------------------------------------------------------------------
// File Attributes & Special Flags (fileapi.h / winnt.h)
// ---------------------------------------------------------------------------

#define FILE_ATTRIBUTE_READONLY             0x00000001
#define FILE_ATTRIBUTE_HIDDEN               0x00000002
#define FILE_ATTRIBUTE_SYSTEM               0x00000004
#define FILE_ATTRIBUTE_DIRECTORY            0x00000010
#define FILE_ATTRIBUTE_ARCHIVE              0x00000020
#define FILE_ATTRIBUTE_DEVICE               0x00000040
#define FILE_ATTRIBUTE_NORMAL               0x00000080
#define FILE_ATTRIBUTE_TEMPORARY            0x00000100
#define FILE_ATTRIBUTE_SPARSE_FILE          0x00000200
#define FILE_ATTRIBUTE_REPARSE_POINT        0x00000400
#define FILE_ATTRIBUTE_COMPRESSED           0x00000800
#define FILE_ATTRIBUTE_OFFLINE              0x00001000
#define FILE_ATTRIBUTE_NOT_CONTENT_INDEXED  0x00002000
#define FILE_ATTRIBUTE_ENCRYPTED            0x00004000

#define INVALID_FILE_ATTRIBUTES             static_cast<uint32_t>(-1)
#define INVALID_HANDLE_VALUE                reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1))

// ---------------------------------------------------------------------------
// MoveFile Flags & File Information Levels (winbase.h / fileapi.h)
// ---------------------------------------------------------------------------

#define MOVEFILE_REPLACE_EXISTING           0x00000001
#define MOVEFILE_COPY_ALLOWED               0x00000002
#define MOVEFILE_DELAY_UNTIL_REBOOT         0x00000004
#define MOVEFILE_WRITE_THROUGH              0x00000008
#define MOVEFILE_CREATE_HARDLINK            0x00000010
#define MOVEFILE_FAIL_IF_NOT_TRACKABLE      0x00000020

#define GetFileExInfoStandard               0x00000000
#define GetFileExMaxInfoLevel               0x00000001

// ---------------------------------------------------------------------------
// Code Pages & RPC Status (winnls.h / rpcdce.h)
// ---------------------------------------------------------------------------

#define CP_ACP                              0
#define CP_OEMCP                            1
#define CP_MACCP                            2
#define CP_THREAD_ACP                       3
#define CP_UTF8                             65001

#define RPC_S_OK                            0

// ---------------------------------------------------------------------------
// DLL Entry Point Notifications (winnt.h)
// ---------------------------------------------------------------------------

#define DLL_PROCESS_DETACH                  0
#define DLL_PROCESS_ATTACH                  1
#define DLL_THREAD_ATTACH                   2
#define DLL_THREAD_DETACH                   3

// ---------------------------------------------------------------------------
// Exception & Status Codes (winnt.h / ntstatus.h)
// ---------------------------------------------------------------------------

#define EXCEPTION_MAXIMUM_PARAMETERS        15

#define EXCEPTION_BREAKPOINT                0x80000003
#define EXCEPTION_ACCESS_VIOLATION          0xC0000005
#define EXCEPTION_INT_DIVIDE_BY_ZERO        0xC0000094
#define EXCEPTION_ILLEGAL_INSTRUCTION       0xC000001D
#define EXCEPTION_NONCONTINUABLE_EXCEPTION  0xC0000025

#define STATUS_UNWIND_CONSOLIDATE           0x80000029
#define STATUS_NOT_ALL_ASSIGNED             0x00000106u ///< NtAdjustPrivilegesToken warning: caller lacked some requested privileges
#define STATUS_INVALID_PARAMETER            0xC000000Du
#define STATUS_BUFFER_TOO_SMALL             0xC0000023u

// ---------------------------------------------------------------------------
// File Pointer Positioning (fileapi.h)
// ---------------------------------------------------------------------------

#define FILE_BEGIN                          0
#define FILE_CURRENT                        1
#define FILE_END                            2

#define INVALID_SET_FILE_POINTER            static_cast<uint32_t>(-1)

// ---------------------------------------------------------------------------
// Memory Page Protection Flags (winnt.h)
// ---------------------------------------------------------------------------

#define PAGE_NOACCESS                       0x01
#define PAGE_READONLY                       0x02
#define PAGE_READWRITE                      0x04
#define PAGE_WRITECOPY                      0x08
#define PAGE_EXECUTE                        0x10
#define PAGE_EXECUTE_READ                   0x20
#define PAGE_EXECUTE_READWRITE              0x40
#define PAGE_EXECUTE_WRITECOPY              0x80

// ---------------------------------------------------------------------------
// Memory State & Type Flags (winnt.h) - used by VirtualQuery / VirtualQueryEx
// ---------------------------------------------------------------------------

#define MEM_COMMIT                          0x1000
#define MEM_RESERVE                         0x2000
#define MEM_FREE                            0x10000
#define MEM_PRIVATE                         0x20000
#define MEM_IMAGE                           0x1000000

// ---------------------------------------------------------------------------
// VirtualFree / VirtualFreeEx dwFreeType values (winnt.h)
// MEM_DECOMMIT and MEM_REPLACE_PLACEHOLDER share 0x4000 in separate flag contexts.
// ---------------------------------------------------------------------------

#define MEM_DECOMMIT                        0x4000
#define MEM_RELEASE                         0x8000

// ---------------------------------------------------------------------------
// VirtualAlloc2 / VirtualFree2 placeholder-region allocation-type bits (winnt.h)
// These flags apply to placed mapping APIs, not plain VirtualAlloc.
// ---------------------------------------------------------------------------

#define MEM_COALESCE_PLACEHOLDERS           0x00000001
#define MEM_PRESERVE_PLACEHOLDER            0x00000002
#define MEM_REPLACE_PLACEHOLDER             0x00004000
#define MEM_RESERVE_PLACEHOLDER             0x00040000

// ---------------------------------------------------------------------------
// CPU CONTEXT Flags (winnt.h)
// ---------------------------------------------------------------------------

// x64/native CONTEXT flags: CONTEXT_AMD64 | (CONTROL|INTEGER|SEGMENTS|FLOATING_POINT|DEBUG_REGISTERS)
#define CONTEXT_ALL                         0x10001Fu

// x86/WOW64 CONTEXT flags: WOW64_CONTEXT_i386 | (CONTROL|INTEGER|SEGMENTS|FLOATING_POINT|DEBUG_REGISTERS|EXTENDED_REGISTERS)
#define WOW64_CONTEXT_ALL                   0x1003Fu

// ---------------------------------------------------------------------------
// Volume & File System Capability Flags (winnt.h / fileapi.h)
// ---------------------------------------------------------------------------

#define FILE_CASE_SENSITIVE_SEARCH          0x00000001
#define FILE_CASE_PRESERVED_NAMES           0x00000002
#define FILE_UNICODE_ON_DISK                0x00000004
#define FILE_PERSISTENT_ACLS                0x00000008
#define FILE_FILE_COMPRESSION               0x00000010
#define FILE_VOLUME_QUOTAS                  0x00000020
#define FILE_SUPPORTS_SPARSE_FILES          0x00000040
#define FILE_SUPPORTS_REPARSE_POINTS        0x00000080
#define FILE_SUPPORTS_REMOTE_STORAGE        0x00000100
#define FILE_VOLUME_IS_COMPRESSED           0x00008000
#define FILE_SUPPORTS_OBJECT_IDS            0x00010000
#define FILE_SUPPORTS_ENCRYPTION            0x00020000
#define FILE_NAMED_STREAMS                  0x00040000
#define FILE_READ_ONLY_VOLUME               0x00080000
#define FILE_SEQUENTIAL_WRITE_ONCE          0x00100000
#define FILE_SUPPORTS_TRANSACTIONS          0x00200000
#define FILE_SUPPORTS_HARD_LINKS            0x00400000
#define FILE_SUPPORTS_EXTENDED_ATTRIBUTES   0x00800000
#define FILE_SUPPORTS_OPEN_BY_FILE_ID       0x01000000
#define FILE_SUPPORTS_USN_JOURNAL           0x02000000

// ---------------------------------------------------------------------------
// Exception Unwind Flags (winnt.h)
// ---------------------------------------------------------------------------

#define UNW_FLAG_EHANDLER                   0x1
#define UNW_FLAG_UHANDLER                   0x2
#define UNW_FLAG_CHAININFO                  0x4

// ---------------------------------------------------------------------------
// Windows Sockets (winsock2.h)
// ---------------------------------------------------------------------------

#define AF_INET                             2
#define SOCKET_ERROR                        (-1)
#define WSAENOTSOCK                         10038
#define WSAENOTCONN                          10057

#define SD_RECEIVE                          0x00
#define SD_SEND                             0x01
#define SD_BOTH                             0x02

// ---------------------------------------------------------------------------
// Win32 System Error Codes (winerror.h)
// ---------------------------------------------------------------------------

#define ERROR_SUCCESS                       0
#define ERROR_INVALID_FUNCTION              1
#define ERROR_FILE_NOT_FOUND                2
#define ERROR_PATH_NOT_FOUND                3
#define ERROR_ACCESS_DENIED                 5
#define ERROR_INVALID_HANDLE                6
#define ERROR_NOT_ENOUGH_MEMORY             8
#define ERROR_BAD_NETPATH                   53
#define ERROR_NO_MORE_FILES                 18
#define ERROR_SHARING_VIOLATION             32
#define ERROR_FILE_EXISTS                   80
#define ERROR_INVALID_PARAMETER             87
#define ERROR_BUFFER_OVERFLOW                111
#define ERROR_INSUFFICIENT_BUFFER           122
#define ERROR_INVALID_NAME                  123
#define ERROR_MOD_NOT_FOUND                 126
#define ERROR_PROC_NOT_FOUND                127
#define ERROR_NEGATIVE_SEEK                 131
#define ERROR_DIR_NOT_EMPTY                 145
#define ERROR_ALREADY_EXISTS                183
#define ERROR_ENVVAR_NOT_FOUND              203
#define ERROR_PIPE_NOT_CONNECTED            233
#define ERROR_MORE_DATA                     234
#define ERROR_NO_MORE_ITEMS                 259
#define ERROR_DIRECTORY                     267
#define ERROR_NOT_OWNER                     288
#define ERROR_TOO_MANY_POSTS                298
#define ERROR_INVALID_ADDRESS               487
#define ERROR_PIPE_CONNECTED                535
#define ERROR_PIPE_LISTENING                536
#define ERROR_IO_PENDING                    997
#define ERROR_NOACCESS                      998
#define ERROR_NO_TOKEN                      1008
#define ERROR_MAPPED_ALIGNMENT              1132
#define ERROR_NOT_FOUND                     1168
#define ERROR_NOT_ALL_ASSIGNED              1300
#define ERROR_NO_SUCH_PRIVILEGE             1313
#define ERROR_PRIVILEGE_NOT_HELD            1314
#define ERROR_NONE_MAPPED                   1332
#define ERROR_INVALID_WINDOW_HANDLE         1400
#define ERROR_CLASS_ALREADY_EXISTS          1410
#define ERROR_CLASS_DOES_NOT_EXIST          1411
#define ERROR_INVALID_USER_BUFFER           1784
#define ERROR_RESOURCE_DATA_NOT_FOUND        1812
#define ERROR_RESOURCE_TYPE_NOT_FOUND        1813
#define ERROR_RESOURCE_NAME_NOT_FOUND        1814
#define ERROR_RESOURCE_LANG_NOT_FOUND        1815

// ---------------------------------------------------------------------------
// Thread Local Storage (processthreadsapi.h)
// ---------------------------------------------------------------------------

// TlsAlloc's documented failure value (processthreadsapi.h). Note it is NOT 0 - 0 is a perfectly
// valid TLS index, which is exactly why an unimplemented TlsAlloc returning 0 reads as success
#define TLS_OUT_OF_INDEXES                  0xFFFFFFFFu

// ---------------------------------------------------------------------------
// Service Control Manager (winsvc.h)
// ---------------------------------------------------------------------------

/**
 * @brief Service Control Manager object handle.
 */
using SC_HANDLE = void*;

#define SERVICE_KERNEL_DRIVER               0x00000001
#define SERVICE_FILE_SYSTEM_DRIVER          0x00000002
#define SERVICE_WIN32_OWN_PROCESS           0x00000010
#define SERVICE_WIN32_SHARE_PROCESS         0x00000020

#define SERVICE_BOOT_START                  0
#define SERVICE_SYSTEM_START                1
#define SERVICE_AUTO_START                  2
#define SERVICE_DEMAND_START                3
#define SERVICE_DISABLED                    4

#define SERVICE_ERROR_IGNORE                0
#define SERVICE_ERROR_NORMAL                1
#define SERVICE_ERROR_SEVERE                2
#define SERVICE_ERROR_CRITICAL              3

#define SERVICE_STOPPED                     0x00000001
#define SERVICE_START_PENDING               0x00000002
#define SERVICE_STOP_PENDING                0x00000003
#define SERVICE_RUNNING                     0x00000004
#define SERVICE_CONTINUE_PENDING            0x00000005
#define SERVICE_PAUSE_PENDING               0x00000006
#define SERVICE_PAUSED                      0x00000007

#define SERVICE_CONTROL_STOP                0x00000001
#define SERVICE_CONTROL_PAUSE               0x00000002
#define SERVICE_CONTROL_CONTINUE            0x00000003
#define SERVICE_CONTROL_INTERROGATE         0x00000004

#define SERVICE_CONTROL_STATUS_REASON_INFO  1

#define SERVICE_ACCEPT_STOP                 0x00000001

#define ERROR_SERVICE_DOES_NOT_EXIST        1060
#define ERROR_SERVICE_ALREADY_RUNNING       1056
#define ERROR_SERVICE_EXISTS                1073
#define ERROR_SERVICE_MARKED_FOR_DELETE     1072
#define ERROR_SERVICE_NOT_ACTIVE            1062
#define ERROR_INVALID_SERVICE_CONTROL       1052
#define ERROR_DUPLICATE_SERVICE_NAME        1078
#define ERROR_FAILED_SERVICE_CONTROLLER_CONNECT 1063

#define SC_STATUS_PROCESS_INFO              0

#define EWX_LOGOFF                          0x00000000
#define EWX_SHUTDOWN                        0x00000001
#define EWX_REBOOT                          0x00000002
#define EWX_FORCE                           0x00000004
#define EWX_POWEROFF                        0x00000008
#define EWX_FORCEIFHUNG                     0x00000010
#define EWX_RESTARTAPPS                     0x00000040

#pragma pack(push, 1)

/**
 * @struct SERVICE_STATUS
 * @brief Service status structure reflecting winsvc.h layout.
 */
struct SERVICE_STATUS {
    uint32_t dwServiceType;                 ///< 0x00 Type of service
    uint32_t dwCurrentState;                ///< 0x04 Current state of the service
    uint32_t dwControlsAccepted;            ///< 0x08 Control codes accepted by the service
    uint32_t dwWin32ExitCode;               ///< 0x0C Win32 error code reported on start/stop
    uint32_t dwServiceSpecificExitCode;     ///< 0x10 Service-specific exit error code
    uint32_t dwCheckPoint;                  ///< 0x14 Check point value incremented during pending operations
    uint32_t dwWaitHint;                    ///< 0x18 Estimated wait time in milliseconds
};
#pragma pack(pop)

#pragma pack(push, 1)

/**
 * @struct SERVICE_STATUS_PROCESS
 * @brief Service status and process information for QueryServiceStatusEx.
 */
struct SERVICE_STATUS_PROCESS {
    uint32_t dwServiceType;                 ///< 0x00 Type of service
    uint32_t dwCurrentState;                ///< 0x04 Current state of the service
    uint32_t dwControlsAccepted;            ///< 0x08 Control codes accepted by the service
    uint32_t dwWin32ExitCode;               ///< 0x0C Win32 error code reported on start/stop
    uint32_t dwServiceSpecificExitCode;     ///< 0x10 Service-specific exit error code
    uint32_t dwCheckPoint;                  ///< 0x14 Check point value incremented during pending operations
    uint32_t dwWaitHint;                    ///< 0x18 Estimated wait time in milliseconds
    uint32_t dwProcessId;                   ///< 0x1C Process identifier of the service process
    uint32_t dwServiceFlags;                ///< 0x20 Service flags
};
#pragma pack(pop)

// ---------------------------------------------------------------------------
// File Types & Standard Handles (winbase.h / processenv.h)
// ---------------------------------------------------------------------------

#define FILE_TYPE_UNKNOWN                   0
#define FILE_TYPE_DISK                      1
#define FILE_TYPE_CHAR                      2
#define FILE_TYPE_PIPE                      3

#define STD_INPUT_HANDLE                    static_cast<uint32_t>(-10)
#define STD_OUTPUT_HANDLE                   static_cast<uint32_t>(-11)
#define STD_ERROR_HANDLE                    static_cast<uint32_t>(-12)

// ---------------------------------------------------------------------------
// Module & Heap Flags (libloaderapi.h / heapapi.h)
// ---------------------------------------------------------------------------

#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT 0x00000002
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS        0x00000004

#define HEAP_NO_SERIALIZE                   0x00000001
#define HEAP_GENERATE_EXCEPTIONS            0x00000004
#define HEAP_ZERO_MEMORY                    0x00000008
#define HEAP_CREATE_ENABLE_EXECUTE          0x00040000

// ---------------------------------------------------------------------------
// Handle Duplication & Exception Filters (handleapi.h / winnt.h)
// ---------------------------------------------------------------------------

// DuplicateHandle's dwOptions flags (handleapi.h)
#define DUPLICATE_CLOSE_SOURCE              0x00000001
#define DUPLICATE_SAME_ACCESS               0x00000002

// Exception-filter return values (winnt.h). Returned by UnhandledExceptionFilter and by any
// top-level filter installed through SetUnhandledExceptionFilter
#define EXCEPTION_CONTINUE_EXECUTION        (-1)
#define EXCEPTION_CONTINUE_SEARCH           0
#define EXCEPTION_EXECUTE_HANDLER           1

#define SEM_FAILCRITICALERRORS              0x0001
#define SEM_NOGPFAULTERRORBOX               0x0002
#define SEM_NOALIGNMENTFAULTEXCEPT          0x0004
#define SEM_NOOPENFILEERRORBOX              0x8000

// ---------------------------------------------------------------------------
// Extended Processor State (winnt.h)
// ---------------------------------------------------------------------------

// GetEnabledXStateFeatures' return mask (winnt.h)
#define XSTATE_MASK_LEGACY_FLOATING_POINT   0x0000000000000001ULL
#define XSTATE_MASK_LEGACY_SSE              0x0000000000000002ULL
#define XSTATE_MASK_AVX                     0x0000000000000004ULL
#define XSTATE_MASK_AVX512                  0x00000000000000E0ULL

// LocateXStateFeature's FeatureId values (winnt.h) - the index of an XSAVE state component, which
// is the bit position of its XSTATE_MASK_* counterpart above
#define XSTATE_LEGACY_FLOATING_POINT        0
#define XSTATE_LEGACY_SSE                   1
#define XSTATE_AVX                          2

// ---------------------------------------------------------------------------
// Thread Priority Levels (winbase.h)
// ---------------------------------------------------------------------------

// SetThreadPriority/GetThreadPriority levels (winbase.h). THREAD_PRIORITY_ERROR_RETURN is
// GetThreadPriority's documented failure value, deliberately distinct from every real level
#define THREAD_PRIORITY_IDLE                (-15)
#define THREAD_PRIORITY_LOWEST              (-2)
#define THREAD_PRIORITY_BELOW_NORMAL        (-1)
#define THREAD_PRIORITY_NORMAL              0
#define THREAD_PRIORITY_ABOVE_NORMAL        1
#define THREAD_PRIORITY_HIGHEST             2
#define THREAD_PRIORITY_TIME_CRITICAL       15
#define THREAD_PRIORITY_ERROR_RETURN        0x7FFFFFFF

// ---------------------------------------------------------------------------
// FormatMessage Flags & Errors (winbase.h)
// ---------------------------------------------------------------------------

#define FORMAT_MESSAGE_MAX_WIDTH_MASK       0x000000FF
#define FORMAT_MESSAGE_ALLOCATE_BUFFER      0x00000100
#define FORMAT_MESSAGE_IGNORE_INSERTS       0x00000200
#define FORMAT_MESSAGE_FROM_STRING          0x00000400
#define FORMAT_MESSAGE_FROM_HMODULE         0x00000800
#define FORMAT_MESSAGE_FROM_SYSTEM          0x00001000
#define FORMAT_MESSAGE_ARGUMENT_ARRAY       0x00002000

#define ERROR_MR_MID_NOT_FOUND              317u    ///< FormatMessage's SetLastError value when no message table holds the requested message ID

// ---------------------------------------------------------------------------
// Named Pipe Modes & Limits (winbase.h)
// ---------------------------------------------------------------------------

#define PIPE_ACCESS_INBOUND                 0x00000001
#define PIPE_ACCESS_OUTBOUND                0x00000002
#define PIPE_ACCESS_DUPLEX                  0x00000003
#define PIPE_UNLIMITED_INSTANCES            255

// ---------------------------------------------------------------------------
// System Limits & Registry Value Types (winreg.h / minwindef.h)
// ---------------------------------------------------------------------------

#define MAX_PATH                            260

#define REG_SZ                              1
#define REG_EXPAND_SZ                       2
#define REG_DWORD                           4
#define REG_MULTI_SZ                        7
#define REG_QWORD                           11

// ---------------------------------------------------------------------------
// Synchronization & Wait Objects (synchapi.h / winbase.h)
// ---------------------------------------------------------------------------

#define WAIT_OBJECT_0                       0u
#define WAIT_IO_COMPLETION                  0xC0u
#define WAIT_TIMEOUT                        0x102u
#define WAIT_FAILED                         0xFFFFFFFFu
#define INFINITE                            0xFFFFFFFFu

// ---------------------------------------------------------------------------
// Window Messages & Hooks (winuser.h)
// ---------------------------------------------------------------------------

#define WM_NULL                             0x0000
#define WM_QUIT                             0x0012

#define PM_NOREMOVE                         0x0000
#define PM_REMOVE                           0x0001

#define HC_ACTION                           0

#define WH_GETMESSAGE                       3
#define WH_CALLWNDPROC                      4
#define WH_CALLWNDPROCRET                   12

#define SW_HIDE                             0
#define SW_SHOWNORMAL                       1
#define SW_SHOWMINIMIZED                    2
#define SW_SHOWMAXIMIZED                    3
#define SW_SHOWNOACTIVATE                   4
#define SW_SHOW                             5
#define SW_MINIMIZE                         6
#define SW_SHOWMINNOACTIVE                  7
#define SW_SHOWNA                           8
#define SW_RESTORE                          9
#define SW_SHOWDEFAULT                      10
#define SW_FORCEMINIMIZE                    11

#define GWL_EXSTYLE                         (-20)
#define GWL_STYLE                           (-16)
#define GWLP_WNDPROC                        (-4)
#define GWLP_HINSTANCE                      (-6)
#define GWLP_HWNDPARENT                     (-8)
#define GWLP_USERDATA                       (-21)
#define GWLP_ID                             (-12)

#define MAPVK_VK_TO_VSC                     0
#define MAPVK_VSC_TO_VK                     1
#define MAPVK_VK_TO_CHAR                    2
#define MAPVK_VSC_TO_VK_EX                  3
#define MAPVK_VK_TO_VSC_EX                  4

#define MSGFLT_ADD                          1
#define MSGFLT_REMOVE                       2

#define DISPLAY_DEVICE_ATTACHED_TO_DESKTOP  0x00000001
#define DISPLAY_DEVICE_PRIMARY_DEVICE       0x00000004

// ---------------------------------------------------------------------------
// Storage & Disk IOCTL Definitions (winioctl.h)
// ---------------------------------------------------------------------------

#define IOCTL_DISK_GET_DRIVE_GEOMETRY       0x00070000
#define IOCTL_DISK_GET_LENGTH_INFO          0x0007405C
#define IOCTL_STORAGE_GET_DEVICE_NUMBER     0x002D1080

#define FILE_DEVICE_DISK                    0x7
#define MEDIA_TYPE_FIXED                    12

// ---------------------------------------------------------------------------
// Process Status Codes (minwinbase.h)
// ---------------------------------------------------------------------------

#define STILL_ACTIVE                        259

// ---------------------------------------------------------------------------
// Version Verification (winnt.h)
// ---------------------------------------------------------------------------

#define VER_MINORVERSION                    0x0000001
#define VER_MAJORVERSION                    0x0000002
#define VER_BUILDNUMBER                     0x0000004
#define VER_PLATFORMID                      0x0000008
#define VER_SERVICEPACKMINOR                0x0000010
#define VER_SERVICEPACKMAJOR                0x0000020
#define VER_SUITENAME                       0x0000040
#define VER_PRODUCT_TYPE                    0x0000080

// VerSetConditionMask condition operators (winnt.h) - the 3-bit value packed per VER_* type above
#define VER_EQUAL                           1
#define VER_GREATER                         2
#define VER_GREATER_EQUAL                   3
#define VER_LESS                            4
#define VER_LESS_EQUAL                      5
#define VER_AND                             6
#define VER_OR                              7

#define VER_PLATFORM_WIN32_NT               2       ///< OSVERSIONINFO(EX)::dwPlatformId - the only platform ID this engine (or any NT-family Windows) ever reports; a structural ABI constant, not a version-dependent fact

#define ERROR_OLD_WIN_VERSION               1150u   ///< VerifyVersionInfoW's SetLastError value on a failed match
#define STATUS_REVISION_MISMATCH            0xC0000059u ///< RtlVerifyVersionInfo's return value on a failed match

// ---------------------------------------------------------------------------
// Processor Feature Codes (winnt.h)
// ---------------------------------------------------------------------------

#define PF_FLOATING_POINT_PRECISION_ERRATA  0
#define PF_FLOATING_POINT_EMULATED          1
#define PF_COMPARE_EXCHANGE_DOUBLE          2
#define PF_MMX_INSTRUCTIONS_AVAILABLE       3
#define PF_XMMI_INSTRUCTIONS_AVAILABLE      6
#define PF_3DNOW_INSTRUCTIONS_AVAILABLE     7
#define PF_RDTSC_INSTRUCTION_AVAILABLE      8
#define PF_PAE_ENABLED                      9
#define PF_XMMI64_INSTRUCTIONS_AVAILABLE    10
#define PF_SSE_DAZ_MODE_AVAILABLE           11
#define PF_NX_ENABLED                       12
#define PF_SSE3_INSTRUCTIONS_AVAILABLE      13
#define PF_COMPARE_EXCHANGE128              14
#define PF_COMPARE64_EXCHANGE128            15
#define PF_CHANNELS_ENABLED                 16
#define PF_XSAVE_ENABLED                    17
#define PF_SECOND_LEVEL_ADDRESS_TRANSLATION 20
#define PF_VIRT_FIRMWARE_ENABLED            21
#define PF_RDWRFSGSBASE_AVAILABLE           22
#define PF_FASTFAIL_AVAILABLE               23
#define PF_RDRAND_INSTRUCTION_AVAILABLE     28
#define PF_RDTSCP_INSTRUCTION_AVAILABLE     32
#define PF_RDPID_INSTRUCTION_AVAILABLE      33
#define PF_MONITORX_INSTRUCTION_AVAILABLE   35
#define PF_SSSE3_INSTRUCTIONS_AVAILABLE     36
#define PF_SSE4_1_INSTRUCTIONS_AVAILABLE    37
#define PF_SSE4_2_INSTRUCTIONS_AVAILABLE    38
#define PF_AVX_INSTRUCTIONS_AVAILABLE       39
#define PF_AVX2_INSTRUCTIONS_AVAILABLE      40
#define PF_AVX512F_INSTRUCTIONS_AVAILABLE   41
#define PF_ERMS_AVAILABLE                   42
#define PF_BMI2_INSTRUCTIONS_AVAILABLE      60
#define PF_MOVDIR64B_INSTRUCTION_AVAILABLE  61

// ---------------------------------------------------------------------------
// NLS & Exception Structures (winnls.h / winnt.h)
// ---------------------------------------------------------------------------

/**
 * @struct CPINFO
 * @brief Code page information structure.
 */
struct CPINFO {
    UINT    MaxCharSize;                    ///< Maximum size, in bytes, of a character in the code page
    uint8_t DefaultChar[2];                 ///< Default character used when translating strings to the code page
    uint8_t LeadByte[12];                   ///< Fixed-length array of lead-byte ranges
};

#pragma pack(push, 1)

/**
 * @struct RUNTIME_FUNCTION
 * @brief Table-based exception handling entry representing a function on x64.
 */
struct RUNTIME_FUNCTION {
    uint32_t BeginAddress;                  ///< 0x00 Function start RVA
    uint32_t EndAddress;                    ///< 0x04 Function end RVA
    uint32_t UnwindInfoAddress;             ///< 0x08 Unwind info RVA
};
#pragma pack(pop)

// ---------------------------------------------------------------------------
// Character Types & String Mapping Flags (winnls.h)
// ---------------------------------------------------------------------------

#define CT_CTYPE1                           1
#define C1_UPPER                            0x0001
#define C1_LOWER                            0x0002
#define C1_DIGIT                            0x0004
#define C1_SPACE                            0x0008
#define C1_PUNCT                            0x0010
#define C1_CNTRL                            0x0020
#define C1_BLANK                            0x0040
#define C1_XDIGIT                           0x0080
#define C1_ALPHA                            0x0100

#define LCMAP_LOWERCASE                     0x00000100
#define LCMAP_UPPERCASE                     0x00000200

// ---------------------------------------------------------------------------
// Locale & Error State Support
// ---------------------------------------------------------------------------

/**
 * @brief Lazily creates a UTF-8-aware LC_CTYPE locale.
 * @return First available UTF-8 locale, the C locale fallback, or a null locale on failure.
 */
inline locale_t PortableUtf8Locale() {
    static locale_t loc = []() -> locale_t {
        locale_t l = ::newlocale(LC_CTYPE_MASK, "C.UTF-8", static_cast<locale_t>(0));
        if (!l) {
            l = ::newlocale(LC_CTYPE_MASK, "C.utf8", static_cast<locale_t>(0));
        }
        if (!l) {
            l = ::newlocale(LC_CTYPE_MASK, "C", static_cast<locale_t>(0));
        }
        return l;
    }();
    return loc;
}

/**
 * @namespace PortableWin32Detail
 * @brief Implementation details for portable Windows types.
 */
namespace PortableWin32Detail {
    inline thread_local DWORD g_lastError = 0;
}

/**
 * @brief Sets the calling thread's last-error code.
 * @param dwErrCode Win32 error code to set.
 */
inline void SetLastError(DWORD dwErrCode) {
    PortableWin32Detail::g_lastError = dwErrCode;
}

/**
 * @brief Retrieves the calling thread's last-error code.
 * @return Win32 error code previously set on the calling thread.
 */
inline DWORD GetLastError() {
    return PortableWin32Detail::g_lastError;
}

/**
 * @brief Maps a POSIX errno value to its corresponding Win32 error code.
 * @param e POSIX errno value.
 * @return Corresponding Win32 error code.
 */
inline DWORD ErrnoToWin32(int e) {
    switch (e) {
        case ENOENT: return ERROR_FILE_NOT_FOUND;
        case EACCES: return ERROR_ACCESS_DENIED;
        case ENOMEM: return ERROR_NOT_ENOUGH_MEMORY;
        case EEXIST: return ERROR_ALREADY_EXISTS;
        case EBADF:  return ERROR_INVALID_HANDLE;
        case EINVAL: return ERROR_INVALID_PARAMETER;
        default:     return ERROR_INVALID_PARAMETER;
    }
}

// ---------------------------------------------------------------------------
// Unicode & String Conversion Helpers
// ---------------------------------------------------------------------------

/**
 * @brief Decodes a single UTF-8 code point from a string buffer.
 * @param s Source UTF-8 string buffer.
 * @param len Total length of the buffer in bytes.
 * @param i Byte index in the buffer; incremented by consumed byte count.
 * @return Decoded value, or U+FFFD if the leading byte or available length is unsupported.
 */
inline uint32_t Utf8Decode(const char* s, int len, int& i) {
    auto b = [&](int k) { return static_cast<uint8_t>(s[k]); };
    uint8_t c = b(i);
    if (c < 0x80) {
        i += 1;
        return c;
    }
    if ((c & 0xE0) == 0xC0 && i + 1 < len) {
        uint32_t cp = ((c & 0x1F) << 6) | (b(i + 1) & 0x3F);
        i += 2;
        return cp;
    }
    if ((c & 0xF0) == 0xE0 && i + 2 < len) {
        uint32_t cp = ((c & 0x0F) << 12) | ((b(i + 1) & 0x3F) << 6) | (b(i + 2) & 0x3F);
        i += 3;
        return cp;
    }
    if ((c & 0xF8) == 0xF0 && i + 3 < len) {
        uint32_t cp = ((c & 0x07) << 18) | ((b(i + 1) & 0x3F) << 12) | ((b(i + 2) & 0x3F) << 6) | (b(i + 3) & 0x3F);
        i += 4;
        return cp;
    }
    i += 1;
    return 0xFFFD;
}

constexpr int kCp1252ExtendedCount = 32; ///< Bytes 0x80 to 0x9F, where CP-1252 differs from Latin-1
inline constexpr char16_t kCp1252Extended[kCp1252ExtendedCount] = {
    0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
    0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008d, 0x017d, 0x008f,
    0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
    0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x009d, 0x017e, 0x0178
}; ///< UTF-16 value of each of those bytes

/**
 * @brief Maps a character string to UTF-16 using CP-1252 or UTF-8 semantics.
 * @param codePage Code page identifier.
 * @param dwFlags Conversion flags (ignored).
 * @param lpMultiByteStr Pointer to character string to convert.
 * @param cbMultiByte Size in bytes of source string, or -1 if null-terminated.
 * @param lpWideCharStr Pointer to buffer that receives the converted string.
 * @param cchWideChar Size in characters of destination buffer.
 * @return Number of characters written to destination, or required size if cchWideChar is 0, or 0 on failure.
 */
inline int MultiByteToWideChar(uint32_t codePage, DWORD dwFlags, const char* lpMultiByteStr, int cbMultiByte, char16_t* lpWideCharStr, int cchWideChar) {
    int len = (cbMultiByte < 0) ? static_cast<int>(std::strlen(lpMultiByteStr)) + 1 : cbMultiByte;
    int outCount = 0;

    for (int i = 0; i < len; ) {
        uint32_t cp;
        if (codePage == 1252) {
            uint8_t byte = static_cast<uint8_t>(lpMultiByteStr[i++]);
            cp = byte >= 0x80 && byte <= 0x9f ? kCp1252Extended[byte - 0x80] : byte;
        } else {
            cp = Utf8Decode(lpMultiByteStr, len, i);
        }
        if (cp <= 0xFFFF) {
            if (cchWideChar) {
                if (outCount < cchWideChar) {
                    lpWideCharStr[outCount] = static_cast<char16_t>(cp);
                }
            }
            outCount += 1;
        } else {
            cp -= 0x10000;
            char16_t hi = static_cast<char16_t>(0xD800 + (cp >> 10));
            char16_t lo = static_cast<char16_t>(0xDC00 + (cp & 0x3FF));

            if (cchWideChar) {
                if (outCount < cchWideChar) {
                    lpWideCharStr[outCount] = hi;
                }

                if (outCount + 1 < cchWideChar) {
                    lpWideCharStr[outCount + 1] = lo;
                }
            }

            outCount += 2;
        }
    }
    
    if (cchWideChar != 0 && outCount > cchWideChar) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    return outCount;
}

/**
 * @brief Maps UTF-16 to a character string using CP-1252 or UTF-8 semantics.
 * @param codePage Code page identifier.
 * @param dwFlags Conversion flags (ignored).
 * @param lpWideCharStr Pointer to wide character string to convert.
 * @param cchWideChar Size in characters of source string, or -1 if null-terminated.
 * @param lpMultiByteStr Pointer to buffer that receives the converted string.
 * @param cbMultiByte Size in bytes of destination buffer.
 * @param lpDefaultChar Default character pointer (ignored).
 * @param lpUsedDefaultChar Default-character flag pointer (ignored).
 * @return Number of bytes written to destination, or required size if cbMultiByte is 0, or 0 on failure.
 */
inline int WideCharToMultiByte(uint32_t codePage, DWORD dwFlags, const char16_t* lpWideCharStr, int cchWideChar, char* lpMultiByteStr, int cbMultiByte, const char* lpDefaultChar, BOOL* lpUsedDefaultChar) {
    int len = (cchWideChar < 0) ? [&]{ int n = 0; while (lpWideCharStr[n]) n++; return n; }() + 1 : cchWideChar;
    int outCount = 0;

    /**
     * @brief Append a character to the multi byte string
     * @param c The character to append
     */
    auto put = [&](char c) {
        if (cbMultiByte) {
            if (outCount < cbMultiByte) {
                lpMultiByteStr[outCount] = c;
            }
        }

        outCount += 1;
    };

    for (int i = 0; i < len; ) {
        uint32_t cp = lpWideCharStr[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < len && lpWideCharStr[i + 1] >= 0xDC00 && lpWideCharStr[i + 1] <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lpWideCharStr[i + 1] - 0xDC00);
            i += 2;
        }
        
        else {
            i += 1;
        }

        if (codePage == 1252) {
            int byte = (cp < 0x80 || (cp >= 0xa0 && cp <= 0xff)) ? static_cast<int>(cp) : -1;
            for (int j = 0; byte < 0 && j < kCp1252ExtendedCount; ++j) {
                if (kCp1252Extended[j] == cp) byte = 0x80 + j;
            }
            if (byte < 0) {
                byte = lpDefaultChar ? static_cast<unsigned char>(*lpDefaultChar) : '?';
                if (lpUsedDefaultChar) *lpUsedDefaultChar = TRUE;
            }
            put(static_cast<char>(byte));
        } else if (cp < 0x80) {
            put(static_cast<char>(cp));
        }
        
        else if (cp < 0x800) {
            put(static_cast<char>(0xC0 | (cp >> 6)));
            put(static_cast<char>(0x80 | (cp & 0x3F)));

        }
        
        else if (cp < 0x10000) {
            put(static_cast<char>(0xE0 | (cp >> 12)));
            put(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            put(static_cast<char>(0x80 | (cp & 0x3F)));

        }
        
        else {
            put(static_cast<char>(0xF0 | (cp >> 18)));
            put(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            put(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            put(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    // Same insufficient-buffer semantics as MultiByteToWideChar above
    if (cbMultiByte != 0 && outCount > cbMultiByte) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    return outCount;
}

/**
 * @brief Creates a new unique identifier (UUID / GUID version 4, RFC 4122).
 * @param guid Pointer to GUID structure to receive the created identifier.
 * @return RPC_S_OK (0) on success.
 */
inline int32_t UuidCreate(GUID* guid) {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    uint64_t a = rng(), b = rng();
    guid->Data1 = static_cast<uint32_t>(a);
    guid->Data2 = static_cast<uint16_t>(a >> 32);
    guid->Data3 = static_cast<uint16_t>((a >> 48) & 0x0FFFu) | 0x4000u; // version 4

    for (int i = 0; i < 8; ++i) {
        guid->Data4[i] = static_cast<uint8_t>(b >> (i * 8));
    }

    guid->Data4[0] = (guid->Data4[0] & 0x3F) | 0x80; // RFC 4122 variant

    return RPC_S_OK;
}

// CT_CTYPE1 classification uses the UTF-8 locale; C1_XDIGIT is ASCII-only.

/**
 * @brief Retrieves character type information for characters in the specified source string.
 * @param dwInfoType Character type information to retrieve (CT_CTYPE1).
 * @param lpSrcStr Pointer to Unicode string to analyze.
 * @param cchSrc Size in characters of source string.
 * @param lpCharType Output array of 16-bit type flags.
 * @return TRUE (1) on success, FALSE (0) on failure.
 */
inline BOOL GetStringTypeW(DWORD dwInfoType, const char16_t* lpSrcStr, int cchSrc, uint16_t* lpCharType) {
    if (dwInfoType != CT_CTYPE1) {
        return 0;
    }

    locale_t loc = PortableUtf8Locale();
    for (int i = 0; i < cchSrc; ++i) {
        uint16_t flags = 0;
        wint_t c = static_cast<wint_t>(lpSrcStr[i]);

        if (iswupper_l(c, loc)) {
            flags |= C1_UPPER | C1_ALPHA;
        }

        if (iswlower_l(c, loc)) {
            flags |= C1_LOWER | C1_ALPHA;
        }

        if (iswalpha_l(c, loc) && !(flags & C1_ALPHA)) {
            flags |= C1_ALPHA; // caseless alphabetic scripts
        }

        if (iswdigit_l(c, loc)) {
            flags |= C1_DIGIT;
        }

        if (iswspace_l(c, loc)) {
            flags |= C1_SPACE;
        }

        if (iswblank_l(c, loc)) {
            flags |= C1_BLANK;
        }
        if (iswpunct_l(c, loc)) {
            flags |= C1_PUNCT;
        }

        if (iswcntrl_l(c, loc)) {
            flags |= C1_CNTRL;
        }

        if (c < 128 && std::isxdigit(static_cast<int>(c))) {
            flags |= C1_XDIGIT;
        }

        lpCharType[i] = flags;
    }

    return 1;
}

/**
 * @brief Explicit-locale form of GetStringTypeW.
 * @param locale Locale identifier (accepted and ignored).
 * @param dwInfoType Character type information to retrieve (CT_CTYPE1).
 * @param lpSrcStr Pointer to Unicode string to analyze.
 * @param cchSrc Size in characters of source string.
 * @param lpCharType Output array of 16-bit type flags.
 * @return TRUE (1) on success, FALSE (0) on failure.
 */
inline BOOL GetStringTypeExW(uint32_t locale, DWORD dwInfoType, const char16_t* lpSrcStr, int cchSrc, uint16_t* lpCharType) {
    return GetStringTypeW(dwInfoType, lpSrcStr, cchSrc, lpCharType);
}

/**
 * @brief Maps a character string with locale-sensitive case folding (upper/lower).
 * @param lpLocaleName Pointer to locale name string (ignored).
 * @param dwMapFlags Mapping flags (LCMAP_UPPERCASE, LCMAP_LOWERCASE).
 * @param lpSrcStr Pointer to input wide character string.
 * @param cchSrc Character count of input string.
 * @param lpDestStr Pointer to destination wide character buffer.
 * @param cchDest Character count of destination buffer.
 * @param lpVersionInformation Pointer to version information (unused).
 * @param lpReserved Reserved parameter (unused).
 * @param sortHandle Sort handle (unused).
 * @return Number of characters written to destination, or required size if cchDest is 0.
 */
inline int LCMapStringEx(const char16_t* lpLocaleName, DWORD dwMapFlags, const char16_t* lpSrcStr, int cchSrc, char16_t* lpDestStr, int cchDest, void* lpVersionInformation, void* lpReserved, intptr_t sortHandle) {
    if (!lpDestStr || cchDest == 0) {
        return cchSrc;
    }

    int n = (cchSrc < cchDest) ? cchSrc : cchDest;
    locale_t loc = PortableUtf8Locale();

    for (int i = 0; i < n; ++i) {
        wint_t c = static_cast<wint_t>(lpSrcStr[i]);

        if (dwMapFlags & LCMAP_UPPERCASE) {
            c = towupper_l(c, loc);
        
        } else if (dwMapFlags & LCMAP_LOWERCASE) {
            c = towlower_l(c, loc);
        }

        lpDestStr[i] = static_cast<char16_t>(c);
    }

    return n;
}

/**
 * @brief Writes formatted data to a sized buffer (MSVC safe CRT sprintf_s).
 * @param buffer Storage location for output.
 * @param sizeOfBuffer Maximum number of characters to store.
 * @param format Format-control string.
 * @param ... Optional arguments.
 * @return Number of characters written, or a negative value on error.
 */
inline int sprintf_s(char* buffer, size_t sizeOfBuffer, const char* format, ...) {
    va_list args;
    va_start(args, format);
    int n = vsnprintf(buffer, sizeOfBuffer, format, args);
    va_end(args);

    return n;
}

// Mirrors MSVC's array-size-deduced sprintf_s(char (&buffer)[N], const char* format, ...) overload,
// used at call sites that pass a fixed-size buffer with no explicit size argument

/**
 * @brief Template array overload of sprintf_s deducing fixed-size buffer capacity.
 * @tparam N Size of the fixed buffer in characters.
 * @param buffer Fixed-size character array.
 * @param format Format-control string.
 * @param ... Optional arguments.
 * @return Number of characters written, or a negative value on error.
 */
template <size_t N>
inline int sprintf_s(char (&buffer)[N], const char* format, ...) {
    va_list args;
    va_start(args, format);
    int n = vsnprintf(buffer, N, format, args);
    va_end(args);
    
    return n;
}

// --- Named Windows result and option values ---
constexpr uint32_t COPY_FILE_FAIL_IF_EXISTS = 0x1u; ///< Windows value of COPY_FILE_FAIL_IF_EXISTS.
constexpr uint32_t CREATE_UNICODE_ENVIRONMENT = 0x400u; ///< Windows value of CREATE_UNICODE_ENVIRONMENT.
constexpr uint32_t ERROR_INSTALL_PACKAGE_OPEN_FAILED = 0x658u; ///< Windows value of ERROR_INSTALL_PACKAGE_OPEN_FAILED.
constexpr uint32_t ERROR_NOT_SUPPORTED = 0x32u; ///< Windows value of ERROR_NOT_SUPPORTED.
constexpr uint32_t EXCEPTION_NONCONTINUABLE = 0x1u; ///< Windows value of EXCEPTION_NONCONTINUABLE.
constexpr uint32_t E_NOTIMPL = 0x80004001u; ///< Windows value of E_NOTIMPL.
constexpr uint32_t FILE_CREATE = 0x2u; ///< Windows value of FILE_CREATE.
constexpr uint32_t FILE_OPEN = 0x1u; ///< Windows value of FILE_OPEN.
constexpr uint32_t FILE_OPENED = 0x1u; ///< Windows value of FILE_OPENED.
constexpr uint32_t METHOD_BUFFERED = 0x0u; ///< Windows value of METHOD_BUFFERED.
constexpr uint32_t METHOD_NEITHER = 0x3u; ///< Windows value of METHOD_NEITHER.
constexpr uint32_t REG_CREATED_NEW_KEY = 0x1u; ///< Windows value of REG_CREATED_NEW_KEY.
constexpr uint32_t REG_OPENED_EXISTING_KEY = 0x2u; ///< Windows value of REG_OPENED_EXISTING_KEY.
constexpr uint32_t RPC_S_INVALID_STRING_UUID = 0x8CCu; ///< Windows value of RPC_S_INVALID_STRING_UUID.
constexpr uint32_t RT_VERSION = 0x10u; ///< Windows value of RT_VERSION.
constexpr uint32_t SE_ERR_FNF = 0x2u; ///< Windows value of SE_ERR_FNF.
constexpr uint32_t STATUS_ACCESS_DENIED = 0xC0000022u; ///< Windows value of STATUS_ACCESS_DENIED.
constexpr uint32_t STATUS_BUFFER_OVERFLOW = 0x80000005u; ///< Windows value of STATUS_BUFFER_OVERFLOW.
constexpr uint32_t STATUS_INVALID_HANDLE = 0xC0000008u; ///< Windows value of STATUS_INVALID_HANDLE.
constexpr uint32_t STATUS_MUTANT_NOT_OWNED = 0xC0000046u; ///< Windows value of STATUS_MUTANT_NOT_OWNED.
constexpr uint32_t STATUS_NOT_IMPLEMENTED = 0xC0000002u; ///< Windows value of STATUS_NOT_IMPLEMENTED.
constexpr uint32_t STATUS_NO_MEMORY = 0xC0000017u; ///< Windows value of STATUS_NO_MEMORY.
constexpr uint32_t STATUS_NO_MORE_ENTRIES = 0x8000001Au; ///< Windows value of STATUS_NO_MORE_ENTRIES.
constexpr uint32_t STATUS_NO_YIELD_PERFORMED = 0x40000024u; ///< Windows value of STATUS_NO_YIELD_PERFORMED.
constexpr uint32_t STATUS_OBJECT_NAME_EXISTS = 0x40000002u; ///< Windows value of STATUS_OBJECT_NAME_EXISTS.
constexpr uint32_t STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034u; ///< Windows value of STATUS_OBJECT_NAME_NOT_FOUND.
constexpr uint32_t STATUS_SUCCESS = 0x0u; ///< Windows value of STATUS_SUCCESS.
constexpr uint32_t STATUS_UNSUCCESSFUL = 0xC0000001u; ///< Windows value of STATUS_UNSUCCESSFUL.
constexpr uint32_t S_OK = 0x0u; ///< Windows value of S_OK.

#endif
