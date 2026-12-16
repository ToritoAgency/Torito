#include <torito/Torito.hpp>

#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

/**
 * @namespace
 * @brief Helpers for the run_file example.
 */
namespace {

constexpr uint32_t kTimeoutSeconds = 30;

/**
 * @brief Prints the command line of the example.
 * @return The usage error exit status.
 */
int Usage() {
    std::cerr << "usage: run_file <vfs-root> <host-exe> [--dir <guest-folder>] [-- args...]\n";
    return 2;
}

}

/**
 * @brief Drops a host program into the guest, runs it and prints its events.
 * @param argc Argument count.
 * @param argv Argument values.
 * @return Process exit status.
 */
int main(int argc, char** argv) {
    if (argc < 3) return Usage();

    std::string folder = "%TEMP%";
    std::vector<std::string> args;
    for (int i = 3; i < argc; ++i) {
        const std::string option = argv[i];
        if (option == "--dir" && i + 1 < argc) {
            folder = argv[++i];
        } else if (option == "--") {
            args.assign(argv + i + 1, argv + argc);
            break;
        } else {
            return Usage();
        }
    }

    try {
        torito::EngineConfig config = torito::EngineConfig::Default();
        config.vfsRoot = argv[1];

        torito::Engine engine(config);
        engine.SetEventCallback([](const torito::Event& event) {
            std::cout << "[" << LogLevelToString(event.logLevel) << "] " << event.description << "\n";
        });

        const std::string guestPath = engine.DropFile(argv[2], folder);
        std::cout << "guest path: " << guestPath << "\n";
        engine.LoadBinary(guestPath, args);
        engine.Start(kTimeoutSeconds);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "run_file error: " << error.what() << "\n";
        return 1;
    }
}
