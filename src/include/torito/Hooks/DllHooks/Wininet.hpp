#ifndef APIHOOKS_WININET_HPP
#define APIHOOKS_WININET_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Wininet
 * @brief Hooks for Wininet APIs.
 */
namespace Wininet {

/**
 * @brief Hook for InternetOpenA.
 * @param proc The WindowsProcess instance.
 */
void InternetOpenA(WindowsProcess& proc);

/**
 * @brief Hook for InternetOpenW.
 * @param proc The WindowsProcess instance.
 */
void InternetOpenW(WindowsProcess& proc);

/**
 * @brief Hook for InternetConnectA.
 * @param proc The WindowsProcess instance.
 */
void InternetConnectA(WindowsProcess& proc);

/**
 * @brief Hook for InternetConnectW.
 * @param proc The WindowsProcess instance.
 */
void InternetConnectW(WindowsProcess& proc);

/**
 * @brief Hook for HttpOpenRequestA.
 * @param proc The WindowsProcess instance.
 */
void HttpOpenRequestA(WindowsProcess& proc);

/**
 * @brief Hook for HttpOpenRequestW.
 * @param proc The WindowsProcess instance.
 */
void HttpOpenRequestW(WindowsProcess& proc);

/**
 * @brief Hook for HttpQueryInfoA / HttpQueryInfoW.
 * @param proc The WindowsProcess instance.
 */
void HttpQueryInfo(WindowsProcess& proc);

/**
 * @brief Hook for InternetOpenUrlA.
 * @param proc The WindowsProcess instance.
 */
void InternetOpenUrlA(WindowsProcess& proc);

/**
 * @brief Hook for InternetOpenUrlW.
 * @param proc The WindowsProcess instance.
 */
void InternetOpenUrlW(WindowsProcess& proc);

}
}

#endif
