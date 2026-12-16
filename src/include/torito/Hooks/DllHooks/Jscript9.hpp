#ifndef APIHOOKS_JSCRIPT9_HPP
#define APIHOOKS_JSCRIPT9_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Jscript9
 * @brief Hooks for Jscript9 APIs.
 */
namespace APIHooks::Jscript9 {

    /**
     * @brief Hook for JsParseScript.
     * @param proc The WindowsProcess instance.
     */
    void JsParseScript(WindowsProcess& proc);

    /**
     * @brief Hook for JsRunScript.
     * @param proc The WindowsProcess instance.
     */
    void JsRunScript(WindowsProcess& proc);
}

#endif
