#ifndef APIHOOKS_WS2_32_HPP
#define APIHOOKS_WS2_32_HPP

#include <torito/System/Process/WindowsProcess.hpp>
#include <torito/System/WindowsSystem.hpp>
#include <functional>

/**
 * @namespace APIHooks
 * @brief Hooks for emulated Windows APIs.
 */
namespace APIHooks {

/**
 * @namespace APIHooks::Ws2_32
 * @brief Hooks for Ws2_32 APIs.
 */
namespace Ws2_32 {

/**
 * @brief Hook for closesocket.
 * @param proc The WindowsProcess instance.
 */
void Closesocket(WindowsProcess& proc);

/**
 * @brief Hook for connect.
 * @param proc The WindowsProcess instance.
 */
void Connect(WindowsProcess& proc);

/**
 * @brief Hook for freeaddrinfo.
 * @param proc The WindowsProcess instance.
 */
void Freeaddrinfo(WindowsProcess& proc);

/**
 * @brief Hook for getaddrinfo.
 * @param proc The WindowsProcess instance.
 */
void Getaddrinfo(WindowsProcess& proc);

/**
 * @brief Hook for gethostbyname.
 * @param proc The WindowsProcess instance.
 */
void Gethostbyname(WindowsProcess& proc);

/**
 * @brief Hook for recvfrom.
 * @param proc The WindowsProcess instance.
 */
void Recvfrom(WindowsProcess& proc);

/**
 * @brief Hook for recv.
 * @param proc The WindowsProcess instance.
 */
void Recv(WindowsProcess& proc);

/**
 * @brief Hook for send.
 * @param proc The WindowsProcess instance.
 */
void Send(WindowsProcess& proc);

/**
 * @brief Hook for sendto.
 * @param proc The WindowsProcess instance.
 */
void Sendto(WindowsProcess& proc);

/**
 * @brief Hook for socket.
 * @param proc The WindowsProcess instance.
 */
void Socket(WindowsProcess& proc);

/**
 * @brief Hook for WSAGetLastError.
 * @param proc The WindowsProcess instance.
 */
void WsaGetLastError(WindowsProcess& proc);

/**
 * @brief Hook for shutdown.
 * @param proc The WindowsProcess instance.
 */
void Shutdown(WindowsProcess& proc);

/**
 * @brief Hook for accept / Accept / WSAAccept.
 * @param proc The WindowsProcess instance.
 */
void Accept(WindowsProcess& proc);

/**
 * @brief Hook for GetAddrInfoExW.
 * @param proc The WindowsProcess instance.
 */
void GetAddrInfoExW(WindowsProcess& proc);

/**
 * @brief Hook for GetAddrInfoW.
 * @param proc The WindowsProcess instance.
 */
void GetAddrInfoW(WindowsProcess& proc);

/**
 * @brief Hook for gethostname / Gethostname.
 * @param proc The WindowsProcess instance.
 */
void Gethostname(WindowsProcess& proc);

/**
 * @brief Hook for WSAConnect.
 * @param proc The WindowsProcess instance.
 */
void WSAConnect(WindowsProcess& proc);

/**
 * @brief Hook for WSAConnectByList / WSAConnectByNameW.
 * @param proc The WindowsProcess instance.
 */
void WSAConnectByNameW(WindowsProcess& proc);

/**
 * @brief Hook for WSARecv / WSARecvFrom.
 * @param proc The WindowsProcess instance.
 */
void WSARecv(WindowsProcess& proc);

/**
 * @brief Hook for WSASocketA / WSASocketW.
 * @param proc The WindowsProcess instance.
 */
void WSASocket(WindowsProcess& proc);

}
}

#endif
