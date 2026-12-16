#ifndef APIHOOKS_UCRTBASE_HPP
#define APIHOOKS_UCRTBASE_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Ucrtbase
 * @brief Hooks for Ucrtbase APIs.
 */
namespace Ucrtbase {

/**
 * @brief Hook for Acrt_iob_func.
 * @param proc The WindowsProcess instance.
 */
void Acrt_iob_func(WindowsProcess& proc);

/**
 * @brief Hook for Free.
 * @param proc The WindowsProcess instance.
 */
void Free(WindowsProcess& proc);

/**
 * @brief Hook for _initterm_e.
 * @param proc The WindowsProcess instance.
 */
void Initterm_e(WindowsProcess& proc);

/**
 * @brief Hook for _initterm.
 * @param proc The WindowsProcess instance.
 */
void Intiterm(WindowsProcess& proc);

/**
 * @brief Hook for Malloc.
 * @param proc The WindowsProcess instance.
 */
void Malloc(WindowsProcess& proc);

/**
 * @brief Hook for P_argc.
 * @param proc The WindowsProcess instance.
 */
void P_argc(WindowsProcess& proc);

/**
 * @brief Hook for P_argv.
 * @param proc The WindowsProcess instance.
 */
void P_argv(WindowsProcess& proc);

/**
 * @brief Hook for __p__commode.
 * @param proc The WindowsProcess instance.
 */
void P_commode(WindowsProcess& proc);

/**
 * @brief Hook for __p__fmode.
 * @param proc The WindowsProcess instance.
 */
void P_fmode(WindowsProcess& proc);

/**
 * @brief Hook for Seh_filter_exe.
 * @param proc The WindowsProcess instance.
 */
void Seh_filter_exe(WindowsProcess& proc);

/**
 * @brief Hook for Stdio_common_vfprintf.
 * @param proc The WindowsProcess instance.
 */
void Stdio_common_vfprintf(WindowsProcess& proc);

/**
 * @brief Hook for Stdio_common_vsprintf.
 * @param proc The WindowsProcess instance.
 */
void Stdio_common_vsprintf(WindowsProcess& proc);

/**
 * @brief Hook for Strcpy_s.
 * @param proc The WindowsProcess instance.
 */
void Strcpy_s(WindowsProcess& proc);

/**
 * @brief Hook for Strlen.
 * @param proc The WindowsProcess instance.
 */
void Strlen(WindowsProcess& proc);

/**
 * @brief Hook for Write.
 * @param proc The WindowsProcess instance.
 */
void Write(WindowsProcess& proc);

}
}

#endif
