#ifndef APIHOOKS_OLE32_HPP
#define APIHOOKS_OLE32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Ole32
 * @brief Hooks for Ole32 APIs.
 */
namespace Ole32 {

/**
 * @brief Hook for CLSIDFromProgID.
 * @param proc The WindowsProcess instance.
 */
void ClsidFromProgID(WindowsProcess& proc);

/**
 * @brief Hook for CLSIDFromProgIDEx.
 * @param proc The WindowsProcess instance.
 */
void ClsidFromProgIDEx(WindowsProcess& proc);

/**
 * @brief Hook for MkParseDisplayName.
 * @param proc The WindowsProcess instance.
 */
void MkParseDisplayName(WindowsProcess& proc);

/**
 * @brief Hook for OleConvertOLESTREAMToIStorage.
 * @param proc The WindowsProcess instance.
 */
void OleConvertOLESTREAMToIStorage(WindowsProcess& proc);

}
}

#endif
