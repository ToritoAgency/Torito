#ifndef PDBEXTRACTOR_HPP
#define PDBEXTRACTOR_HPP

#include <torito/Core/Common.hpp>

/**
 * @class PdbExtractor
 * @brief Invokes the host llvm-pdbutil binary on PDB files.
 */
class TORITO_API PdbExtractor {
private:

    /**
     * @brief Locates an llvm-pdbutil binary on PATH, trying the unversioned name first and then a handful of common Debian/Ubuntu llvm-<N> package version suffixes, since the distro package (llvm-<N>) installs it as llvm-pdbutil-<N> with no unversioned symlink guaranteed to exist.
     * @return The binary name/path to exec (suitable for execlp's file argument).
     * @throws std::runtime_error if no candidate is found on PATH.
     */
    static std::string FindPdbUtilBinary();

public:

    /**
     * @brief Runs llvm-pdbutil dump -types and returns its standard output.
     * @param pdbPath Host filesystem path to the PDB file.
     * @return The tool's raw stdout.
     * @throws std::runtime_error if no llvm-pdbutil binary can be found, the subprocess could not be spawned, or it exited with a non-zero status.
     */
    static std::string DumpTypes(const std::string& pdbPath);
};

#endif
