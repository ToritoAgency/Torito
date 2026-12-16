#ifndef APIHOOKS_IMAGEHLP_HPP
#define APIHOOKS_IMAGEHLP_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks::Imagehlp
 * @brief Hooks for Imagehlp APIs.
 */
namespace APIHooks::Imagehlp {

    /**
     * @brief Hook for DecodeImage.
     * @param proc The WindowsProcess instance.
     */
    void DecodeImage(WindowsProcess& proc);

    /**
     * @brief Hook for DecodeImageEx.
     * @param proc The WindowsProcess instance.
     */
    void DecodeImageEx(WindowsProcess& proc);

    /**
     * @brief Hook for MapFileAndCheckSumA.
     * @param proc The WindowsProcess instance.
     */
    void MapFileAndCheckSumA(WindowsProcess& proc);
}

#endif
