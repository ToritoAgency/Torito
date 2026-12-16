// Dump the engine's actual default registrations after executing all builtin scripts.
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <nlohmann/json.hpp>
#include <iostream>

int main(int argc, char** argv) {
    try {
        if (argc > 2) throw std::runtime_error("expected at most a hooks directory");
        SystemInfo info('C', {}, {}, true);
        // Without an argument the engine picks its default directory
        if (argc == 2) info.hooksDirectory = argv[1];
        WindowsSystem system(std::move(info));
        WindowsProcess process(&system, true, 123, 0, false, "");
        auto [bases, wraps] = process.GetLuaHookRegistrations();
        nlohmann::json result;
        result["cpp"] = system.registeredSystemCodeHookNames;
        result["bases"] = bases;
        result["wraps"] = nlohmann::json::object();
        for (const auto& [name, source] : wraps) result["wraps"][name].push_back(source);
        std::cout << result.dump() << '\n';
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
