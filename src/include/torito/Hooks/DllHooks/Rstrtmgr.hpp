#ifndef APIHOOKS_RSTRTMGR_HPP
#define APIHOOKS_RSTRTMGR_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Rstrtmgr
 * @brief Hooks for Rstrtmgr APIs.
 */
namespace APIHooks::Rstrtmgr {

    /**
     * @brief Hook for RmStartSession.
     * @param proc The WindowsProcess instance.
     */
    void RmStartSession(WindowsProcess& proc);
}

#endif
