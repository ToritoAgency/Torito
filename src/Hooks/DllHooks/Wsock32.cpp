#include <torito/Hooks/DllHooks/Wsock32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @brief Delegates wsock32 connect to the ws2_32 hook.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Wsock32::Wsock32Connect(WindowsProcess& proc) {
	APIHooks::Ws2_32::Connect(proc);
}

/**
 * @brief Delegates wsock32 recv to the ws2_32 hook.
 * @param proc The emulated process.
 */
void APIHooks::Wsock32::Wsock32Recv(WindowsProcess& proc) {
	APIHooks::Ws2_32::Recv(proc);
}

/**
 * @brief Delegates wsock32 send to the ws2_32 hook.
 * @param proc The emulated process.
 */
void APIHooks::Wsock32::Wsock32Send(WindowsProcess& proc) {
	APIHooks::Ws2_32::Send(proc);
}
