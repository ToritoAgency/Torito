#include <torito/System/Pdb/PdbExtractor.hpp>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <stdexcept>
#include <string>

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

/**
 * @namespace
 * @brief Holds the PDB dump output size limit.
 */
namespace {
    constexpr size_t kMaxPdbDumpBytes = 64ULL * 1024 * 1024; ///< 64 MiB upper bound on llvm-pdbutil stdout
}

/**
 * @brief Locates an llvm-pdbutil binary on PATH without invoking any shell, trying the unversioned name first and then common Debian/Ubuntu llvm-<N> package version suffixes.
 * @return The resolved absolute path to the executable binary.
 * @throws std::runtime_error if no executable candidate is found on PATH.
 */
std::string PdbExtractor::FindPdbUtilBinary() {
    static const char* const candidates[] = {
        "llvm-pdbutil",
        "llvm-pdbutil-21", "llvm-pdbutil-20", "llvm-pdbutil-19", "llvm-pdbutil-18",
    };

    const char* rawPath = std::getenv("PATH");
    const std::string pathEnv = (rawPath && *rawPath != '\0')
        ? std::string(rawPath)
        : std::string("/usr/local/bin:/usr/bin:/bin");

    for (const char* candidate : candidates) {
        std::istringstream pathStream(pathEnv);
        std::string dirSegment;
        while (std::getline(pathStream, dirSegment, ':')) {
            if (dirSegment.empty())
                continue;

            std::filesystem::path candidatePath = std::filesystem::path(dirSegment) / candidate;
            std::error_code ec;
            if (!std::filesystem::is_regular_file(candidatePath, ec) || ec)
                continue;
            if (::access(candidatePath.c_str(), X_OK) != 0)
                continue;

            std::filesystem::path canonicalBin = std::filesystem::canonical(candidatePath, ec);
            if (!ec && canonicalBin.is_absolute())
                return canonicalBin.string();
            if (candidatePath.is_absolute())
                return candidatePath.lexically_normal().string();
        }
    }

    throw std::runtime_error("PdbExtractor::FindPdbUtilBinary: no llvm-pdbutil binary found on PATH "
                              "(tried llvm-pdbutil, llvm-pdbutil-21/20/19/18). Install the llvm-<N> apt package.");
}

/**
 * @brief Runs `llvm-pdbutil dump -types <pdbPath>` directly via pipe + fork + execvp (no shell) and returns its raw stdout.
 * @param pdbPath Host filesystem path to the .pdb file to dump.
 * @return The tool's raw stdout.
 * @throws std::runtime_error if pdbPath is invalid/unsafe, no llvm-pdbutil binary can be found, the subprocess fails, or output exceeds safety bounds.
 */
std::string PdbExtractor::DumpTypes(const std::string& pdbPath) {
    if (pdbPath.empty())
        throw std::invalid_argument("PdbExtractor::DumpTypes: pdbPath must not be empty.");

    for (unsigned char ch : pdbPath) {
        if (ch < 0x20 || ch == 0x7F)
            throw std::invalid_argument("PdbExtractor::DumpTypes: pdbPath contains disallowed control characters.");
    }
    if (pdbPath[0] == '-' || pdbPath[0] == '@')
        throw std::invalid_argument("PdbExtractor::DumpTypes: pdbPath must not start with '-' or '@'.");

    std::error_code ec;
    std::filesystem::path canonicalPdb = std::filesystem::canonical(std::filesystem::path(pdbPath), ec);
    if (ec || !std::filesystem::is_regular_file(canonicalPdb, ec) || ec)
        throw std::runtime_error("PdbExtractor::DumpTypes: pdbPath does not resolve to an existing regular file.");

    const std::string resolvedPdb = canonicalPdb.string();
    if (resolvedPdb.empty() || !canonicalPdb.is_absolute() || resolvedPdb[0] == '-' || resolvedPdb[0] == '@')
        throw std::runtime_error("PdbExtractor::DumpTypes: canonical pdbPath failed argument validation.");

    const std::string binary = FindPdbUtilBinary();

    int pipeFds[2];
    if (::pipe(pipeFds) != 0)
        throw std::runtime_error("PdbExtractor::DumpTypes: pipe() failed.");

    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipeFds[0]);
        ::close(pipeFds[1]);
        throw std::runtime_error("PdbExtractor::DumpTypes: fork() failed.");
    }

    if (pid == 0) {
        // Child: detach stdin/stderr to /dev/null, route stdout to pipe, and exec directly with argv array (no shell).
        int devNull = ::open("/dev/null", O_RDWR);
        if (devNull >= 0) {
            ::dup2(devNull, STDIN_FILENO);
            ::dup2(devNull, STDERR_FILENO);
            if (devNull > STDERR_FILENO)
                ::close(devNull);
        }
        ::dup2(pipeFds[1], STDOUT_FILENO);
        ::close(pipeFds[0]);
        ::close(pipeFds[1]);

        char* const argv[] = {
            const_cast<char*>(binary.c_str()),
            const_cast<char*>("dump"),
            const_cast<char*>("-types"),
            const_cast<char*>(resolvedPdb.c_str()),
            nullptr
        };
        ::execvp(binary.c_str(), argv);
        ::_exit(127);
    }

    // Parent: drain child stdout with an explicit upper bound so malformed PDB dumps cannot exhaust host memory.
    ::close(pipeFds[1]);
    std::string output;
    std::array<char, 4096> buffer{};
    bool exceededCap = false;

    while (true) {
        ssize_t bytesRead = ::read(pipeFds[0], buffer.data(), buffer.size());
        if (bytesRead < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (bytesRead == 0)
            break;

        if (static_cast<size_t>(bytesRead) > kMaxPdbDumpBytes - output.size()) {
            exceededCap = true;
            break;
        }
        output.append(buffer.data(), static_cast<size_t>(bytesRead));
    }
    ::close(pipeFds[0]);

    if (exceededCap) {
        ::kill(pid, SIGKILL);
    }

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}

    if (exceededCap)
        throw std::runtime_error("PdbExtractor::DumpTypes: llvm-pdbutil output exceeded 64 MiB safety cap.");

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        throw std::runtime_error("PdbExtractor::DumpTypes: llvm-pdbutil exited with non-zero status.");

    return output;
}
