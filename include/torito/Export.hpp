#ifndef TORITO_EXPORT_HPP
#define TORITO_EXPORT_HPP

#if defined(_WIN32) || defined(__CYGWIN__)
    #ifdef TORITO_EXPORTS
        #define TORITO_API __declspec(dllexport)
    #else
        #define TORITO_API __declspec(dllimport)
    #endif
#else
    #define TORITO_API __attribute__((visibility("default")))
#endif

#endif
