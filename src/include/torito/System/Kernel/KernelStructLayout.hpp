#ifndef KERNELSTRUCTLAYOUT_HPP
#define KERNELSTRUCTLAYOUT_HPP

#include <cstdint>
#include <map>
#include <string>

/**
 * @struct KernelStructLayout
 * @brief Field-name-keyed byte layout of one real NT kernel structure.
 */
struct KernelStructLayout {
    std::map<std::string, uint64_t> fieldOffsets;       ///< Field name (e.g. "ActiveProcessLinks") -> byte offset within the struct
    uint64_t totalSize = 0;                             ///< Total size of the struct, in bytes
};

#endif
