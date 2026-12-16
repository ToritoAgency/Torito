#include <torito/Hooks/DllHooks/Ws2_32.hpp>
#include <torito/Hooks/DllHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <format>
#include <fstream>
#include <random>
#include <unordered_map>
#include <torito/System/Process/ExceptionDispatcher.hpp>

/**
 * @namespace
 * @brief Private helpers for simulated Winsock operations.
 */
namespace {

#pragma pack(push, 1)

	/**
	 * @struct GuestSockAddrIn
	 * @brief IPv4 socket address in guest memory.
	 */
	struct GuestSockAddrIn {
		uint16_t sin_family; ///< Address family.
		uint16_t sin_port;		///< Network byte order (big-endian)
		uint32_t sin_addr;		///< Network byte order (big-endian)
		uint8_t sin_zero[8]; ///< Padding bytes.
	};
#pragma pack(pop)

	/**
	 * @brief Formats a network-order IPv4 address.
	 * @param networkOrderAddr IPv4 address in network byte order.
	 * @return Dotted-decimal address.
	 */
	std::string FormatIPv4(uint32_t networkOrderAddr) {
		const uint8_t* b = reinterpret_cast<const uint8_t*>(&networkOrderAddr);
		return std::format("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
	}

	/**
	 * @brief Builds an HTTP response for ports 80 and 8080 or a generic acknowledgement.
	 * @param sock Socket whose remote port selects the response.
	 * @return Response bytes.
	 */
	std::vector<uint8_t> BuildFakeResponse(const SocketState& sock) {
		if (sock.remotePort == 80 || sock.remotePort == 8080) {
			static constexpr char kBody[] = "OK";
			std::string resp = std::format(
				"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
				sizeof(kBody) - 1, kBody);
			return std::vector<uint8_t>(resp.begin(), resp.end());
		}

		// Return a plaintext acknowledgement for other ports.
		static constexpr uint8_t kGenericAck[] = {'O', 'K'};
		return std::vector<uint8_t>(std::begin(kGenericAck), std::end(kGenericAck));
	}
}

/**
 * @brief Hook for closesocket.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Closesocket(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_closesocket")) return;

	uint32_t hSocket = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	SocketState* sock = APIHooks::Common::ResolveSocket(proc, hSocket);

	if (sock) {
		sock->closed = true;
		proc.windowsSystem->CloseHandle(hSocket);
	} else {
		proc.lastError = WSAENOTSOCK;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("closesocket(s: 0x{:X}) -> Return: {}", hSocket, sock ? 0 : SOCKET_ERROR), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("closesocket 0x{:X}", hSocket), nlohmann::json{
		{"api", "closesocket"}, {"socket", hSocket}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), sock ? 0 : static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for connect.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Connect(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_connect")) return;

	uint32_t hSocket = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpSockAddr = proc.GetFunctionArgument(1);
	int namelen = static_cast<int>(proc.GetFunctionArgument(2));

	SocketState* sock = APIHooks::Common::ResolveSocket(proc, hSocket);
	std::string ip;
	uint16_t port = 0;

	if (sock && lpSockAddr != 0) {
		GuestSockAddrIn addr = proc.GetEngine()->ReadMemory<GuestSockAddrIn>(lpSockAddr);
		ip = FormatIPv4(addr.sin_addr);
		port = (static_cast<uint16_t>(addr.sin_port) >> 8) | (static_cast<uint16_t>(addr.sin_port) << 8);
		sock->remoteIp = ip;
		sock->remotePort = port;
		sock->connected = true;
	} else {
		proc.lastError = WSAENOTSOCK;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("connect(s: 0x{:X}, name: 0x{:X} ({}:{}), namelen: {}) -> Return: {}", hSocket, lpSockAddr, ip, port, namelen, sock ? 0 : SOCKET_ERROR), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("connect to {}:{}", ip, port), nlohmann::json{
		{"api", "connect"}, {"socket", hSocket}, {"remoteIp", ip}, {"remotePort", port},
		{"protocol", (sock && sock->protocol != 0) ? "udp" : "tcp"}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), sock ? 0 : static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for freeaddrinfo.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Freeaddrinfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_freeaddrinfo")) return;

	uint64_t pAddrInfo = proc.GetFunctionArgument(0);

	// Backed by heap allocations that get torn down with the process; nothing to free explicitly
	proc.LogProcess(LogLevel::CodeHook, std::format("freeaddrinfo(pAddrInfo: 0x{:X})", pAddrInfo));
}

/**
 * @brief Hook for getaddrinfo.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Getaddrinfo(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_getaddrinfo")) return;

	uint64_t lpNodeName = proc.GetFunctionArgument(0);
	uint64_t lpServiceName = proc.GetFunctionArgument(1);
	uint64_t pHints = proc.GetFunctionArgument(2);
	uint64_t pResult = proc.GetFunctionArgument(3);

	std::string hostname = lpNodeName != 0 ? proc.ReadNullTerminatedString(lpNodeName) : "";
	std::string service = lpServiceName != 0 ? proc.ReadNullTerminatedString(lpServiceName) : "";

	uint32_t hash = 2166136261u;
	for (char c : hostname) hash = (hash ^ static_cast<uint8_t>(c)) * 16777619u;
	uint32_t fakeIp = 0;
	reinterpret_cast<uint8_t*>(&fakeIp)[0] = 192;
	reinterpret_cast<uint8_t*>(&fakeIp)[1] = 0;
	reinterpret_cast<uint8_t*>(&fakeIp)[2] = 2;
	reinterpret_cast<uint8_t*>(&fakeIp)[3] = static_cast<uint8_t>((hash % 254) + 1);
	uint16_t port = static_cast<uint16_t>(std::atoi(service.c_str()));
	uint16_t portBe = (port >> 8) | (port << 8);

	uint64_t heapHandle = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : static_cast<uint64_t>(proc.processInfo.config.heap.address32);
	uint32_t ptrSize = proc.Is64Mode() ? 8 : 4;

	uint64_t sockAddrAddr = proc.Is64Mode() ? proc.heapManager64->Allocate(heapHandle, sizeof(GuestSockAddrIn)) : proc.heapManager32->Allocate(heapHandle, sizeof(GuestSockAddrIn));
	GuestSockAddrIn sockAddr{};
	sockAddr.sin_family = AF_INET;
	sockAddr.sin_port = portBe;
	sockAddr.sin_addr = fakeIp;
	proc.GetEngine()->WriteMemory(sockAddrAddr, sockAddr);

	// addrinfo: int ai_flags(4); int ai_family(4); int ai_socktype(4); int ai_protocol(4);
	// size_t ai_addrlen(ptrSize); char* ai_canonname(ptrSize); sockaddr* ai_addr(ptrSize); addrinfo* ai_next(ptrSize)
	uint64_t addrinfoSize = 4 * 4 + ptrSize * 4;
	uint64_t addrinfoAddr = proc.Is64Mode() ? proc.heapManager64->Allocate(heapHandle, addrinfoSize) : proc.heapManager32->Allocate(heapHandle, addrinfoSize);
	std::vector<uint8_t> zeroed(addrinfoSize, 0);
	proc.GetEngine()->WriteMemory(addrinfoAddr, zeroed);
	proc.GetEngine()->WriteMemory<uint32_t>(addrinfoAddr + 4, AF_INET);
	APIHooks::Common::WritePtr(proc, addrinfoAddr + 16, sizeof(GuestSockAddrIn), ptrSize);        // ai_addrlen
	APIHooks::Common::WritePtr(proc, addrinfoAddr + 16 + ptrSize * 2, sockAddrAddr, ptrSize);     // ai_addr

	APIHooks::Common::WritePtr(proc, pResult, addrinfoAddr, ptrSize);

	std::string fakeIpStr = FormatIPv4(fakeIp);
	proc.LogProcess(LogLevel::CodeHook, std::format("getaddrinfo(pNodeName: 0x{:X} (\"{}\"), pServiceName: 0x{:X} (\"{}\"), pHints: 0x{:X}, ppResult: 0x{:X}) -> Return: 0 ({})", lpNodeName, hostname, lpServiceName, service, pHints, pResult, fakeIpStr), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("DNS query \"{}\" -> {}", hostname, fakeIpStr), nlohmann::json{
		{"api", "getaddrinfo"}, {"hostname", hostname}, {"service", service}, {"resolvedIp", fakeIpStr}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0);
}

/**
 * @brief Hook for gethostbyname.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Gethostbyname(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_gethostbyname")) return;

	uint64_t lpName = proc.GetFunctionArgument(0);
	std::string hostname = lpName != 0 ? proc.ReadNullTerminatedString(lpName) : "";

	// Deterministic fake resolution: hash the hostname into a TEST-NET-1 (RFC 5737, 192.0.2.0/24)
	// address so behavior is stable across runs without ever reaching a real resolver
	uint32_t hash = 2166136261u;
	for (char c : hostname) hash = (hash ^ static_cast<uint8_t>(c)) * 16777619u;
	uint32_t fakeIp = 0;
	reinterpret_cast<uint8_t*>(&fakeIp)[0] = 192;
	reinterpret_cast<uint8_t*>(&fakeIp)[1] = 0;
	reinterpret_cast<uint8_t*>(&fakeIp)[2] = 2;
	reinterpret_cast<uint8_t*>(&fakeIp)[3] = static_cast<uint8_t>((hash % 254) + 1);

	uint64_t heapHandle = proc.Is64Mode() ? proc.processInfo.config.heap.address64 : static_cast<uint64_t>(proc.processInfo.config.heap.address32);
	uint32_t ptrSize = proc.Is64Mode() ? 8 : 4;

	// hostent: char* h_name; char** h_aliases; short h_addrtype; short h_length; char** h_addr_list;
	uint64_t nameAddr = proc.Is64Mode() ? proc.heapManager64->Allocate(heapHandle, hostname.size() + 1) : proc.heapManager32->Allocate(heapHandle, hostname.size() + 1);
	std::vector<uint8_t> nameBytes(hostname.begin(), hostname.end());
	nameBytes.push_back(0);
	proc.GetEngine()->WriteMemory(nameAddr, nameBytes);

	uint64_t addrStorage = proc.Is64Mode() ? proc.heapManager64->Allocate(heapHandle, 4) : proc.heapManager32->Allocate(heapHandle, 4);
	proc.GetEngine()->WriteMemory<uint32_t>(addrStorage, fakeIp);

	uint64_t addrListAddr = proc.Is64Mode() ? proc.heapManager64->Allocate(heapHandle, ptrSize * 2) : proc.heapManager32->Allocate(heapHandle, ptrSize * 2);
	APIHooks::Common::WritePtr(proc, addrListAddr, addrStorage, ptrSize);
	APIHooks::Common::WritePtr(proc, addrListAddr + ptrSize, 0, ptrSize);

	uint64_t hostentSize = ptrSize * 3 + 4;
	uint64_t hostentAddr = proc.Is64Mode() ? proc.heapManager64->Allocate(heapHandle, hostentSize) : proc.heapManager32->Allocate(heapHandle, hostentSize);
	APIHooks::Common::WritePtr(proc, hostentAddr, nameAddr, ptrSize);
	APIHooks::Common::WritePtr(proc, hostentAddr + ptrSize, 0, ptrSize);
	proc.GetEngine()->WriteMemory<uint16_t>(hostentAddr + ptrSize * 2, AF_INET);
	proc.GetEngine()->WriteMemory<uint16_t>(hostentAddr + ptrSize * 2 + 2, 4);
	APIHooks::Common::WritePtr(proc, hostentAddr + ptrSize * 2 + 4, addrListAddr, ptrSize);

	std::string fakeIpStr = FormatIPv4(fakeIp);
	proc.LogProcess(LogLevel::CodeHook, std::format("gethostbyname(name: 0x{:X} (\"{}\")) -> hostent: 0x{:X} ({})", lpName, hostname, hostentAddr, fakeIpStr), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("DNS query \"{}\" -> {}", hostname, fakeIpStr), nlohmann::json{
		{"api", "gethostbyname"}, {"hostname", hostname}, {"resolvedIp", fakeIpStr}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hostentAddr);
}

/**
 * @brief Hook for recvfrom.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Recvfrom(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_recvfrom")) return;

	uint32_t hSocket = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuf = proc.GetFunctionArgument(1);
	int len = static_cast<int>(proc.GetFunctionArgument(2));
	int flags = static_cast<int>(proc.GetFunctionArgument(3));
	uint64_t lpFromAddr = proc.GetFunctionArgument(4);
	uint64_t lpFromLen = proc.GetFunctionArgument(5);

	SocketState* sock = APIHooks::Common::ResolveSocket(proc, hSocket);
	if (!sock) proc.lastError = WSAENOTSOCK;

	int received = 0;
	if (sock && proc.processInfo.config.networkFakeResponsesEnabled) {
		if (sock->pendingResponse.empty() && !sock->fakeResponseServed && sock->connected) {
			sock->pendingResponse = BuildFakeResponse(*sock);
			sock->fakeResponseServed = true;
		}
		if (!sock->pendingResponse.empty() && len > 0) {
			received = std::min<int>(len, static_cast<int>(sock->pendingResponse.size()));
			proc.GetEngine()->WriteMemory(lpBuf, std::vector<uint8_t>(sock->pendingResponse.begin(), sock->pendingResponse.begin() + received));
			sock->pendingResponse.erase(sock->pendingResponse.begin(), sock->pendingResponse.begin() + received);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("recvfrom(s: 0x{:X}, buf: 0x{:X}, len: {}, flags: 0x{:X}, from: 0x{:X}, fromlen: 0x{:X}) -> Received: {}", hSocket, lpBuf, len, flags, lpFromAddr, lpFromLen, received), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("recvfrom -> {} bytes", received), nlohmann::json{
		{"api", "recvfrom"}, {"socket", hSocket}, {"size", received}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), sock ? static_cast<uint64_t>(received) : static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for recv.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Recv(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_recv")) return;

	uint32_t hSocket = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuf = proc.GetFunctionArgument(1);
	int len = static_cast<int>(proc.GetFunctionArgument(2));
	int flags = static_cast<int>(proc.GetFunctionArgument(3));

	SocketState* sock = APIHooks::Common::ResolveSocket(proc, hSocket);
	if (!sock) proc.lastError = WSAENOTSOCK;

	// Drain the synthesized reply when enabled; otherwise report a graceful close.
	int received = 0;
	if (sock && proc.processInfo.config.networkFakeResponsesEnabled) {
		if (sock->pendingResponse.empty() && !sock->fakeResponseServed && sock->connected) {
			sock->pendingResponse = BuildFakeResponse(*sock);
			sock->fakeResponseServed = true;
		}
		if (!sock->pendingResponse.empty() && len > 0) {
			received = std::min<int>(len, static_cast<int>(sock->pendingResponse.size()));
			proc.GetEngine()->WriteMemory(lpBuf, std::vector<uint8_t>(sock->pendingResponse.begin(), sock->pendingResponse.begin() + received));
			sock->pendingResponse.erase(sock->pendingResponse.begin(), sock->pendingResponse.begin() + received);
		}
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("recv(s: 0x{:X}, buf: 0x{:X}, len: {}, flags: 0x{:X}) -> Received: {}", hSocket, lpBuf, len, flags, received), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("recv from {}:{} -> {} bytes", sock ? sock->remoteIp : "", sock ? sock->remotePort : 0, received), nlohmann::json{
		{"api", "recv"}, {"socket", hSocket}, {"remoteIp", sock ? sock->remoteIp : ""}, {"remotePort", sock ? sock->remotePort : 0}, {"size", received}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), sock ? static_cast<uint64_t>(received) : static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for send.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Send(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_send")) return;

	uint32_t hSocket = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuf = proc.GetFunctionArgument(1);
	int len = static_cast<int>(proc.GetFunctionArgument(2));
	int flags = static_cast<int>(proc.GetFunctionArgument(3));

	SocketState* sock = APIHooks::Common::ResolveSocket(proc, hSocket);
	int sent = 0;
	std::string payloadB64;

	if (sock && len > 0) {
		// Cap the captured payload the same way DispatchMemoryDump caps dumps — full send()
		// buffers can be megabytes and don't belong inline in JSON telemetry
		constexpr int kMaxCapturedBytes = 4096;
		int captureLen = (len < kMaxCapturedBytes) ? len : kMaxCapturedBytes;
		std::vector<uint8_t> bytes = proc.GetEngine()->ReadMemory(lpBuf, static_cast<uint64_t>(captureLen));
		payloadB64 = Utils::BytesToHex(bytes);
		sent = len;
	} else {
		proc.lastError = WSAENOTSOCK;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("send(s: 0x{:X}, buf: 0x{:X}, len: {}, flags: 0x{:X}) -> Sent: {}", hSocket, lpBuf, len, flags, sent), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("send {} bytes to {}:{}", sent, sock ? sock->remoteIp : "", sock ? sock->remotePort : 0), nlohmann::json{
		{"api", "send"}, {"socket", hSocket}, {"remoteIp", sock ? sock->remoteIp : ""}, {"remotePort", sock ? sock->remotePort : 0},
		{"size", sent}, {"payload_hex", payloadB64}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), sock ? static_cast<uint64_t>(sent) : static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for sendto.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Sendto(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_sendto")) return;

	uint32_t hSocket = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint64_t lpBuf = proc.GetFunctionArgument(1);
	int len = static_cast<int>(proc.GetFunctionArgument(2));
	int flags = static_cast<int>(proc.GetFunctionArgument(3));
	uint64_t lpSockAddr = proc.GetFunctionArgument(4);
	int tolen = static_cast<int>(proc.GetFunctionArgument(5));

	SocketState* sock = APIHooks::Common::ResolveSocket(proc, hSocket);
	std::string ip;
	uint16_t port = 0;
	int sent = 0;
	std::string payloadB64;

	if (sock && lpSockAddr != 0) {
		GuestSockAddrIn addr = proc.GetEngine()->ReadMemory<GuestSockAddrIn>(lpSockAddr);
		ip = FormatIPv4(addr.sin_addr);
		port = (static_cast<uint16_t>(addr.sin_port) >> 8) | (static_cast<uint16_t>(addr.sin_port) << 8);

		if (len > 0) {
			constexpr int kMaxCapturedBytes = 4096;
			int captureLen = (len < kMaxCapturedBytes) ? len : kMaxCapturedBytes;
			std::vector<uint8_t> bytes = proc.GetEngine()->ReadMemory(lpBuf, static_cast<uint64_t>(captureLen));
			payloadB64 = Utils::BytesToHex(bytes);
		}
		sent = len;
	} else {
		proc.lastError = WSAENOTSOCK;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("sendto(s: 0x{:X}, buf: 0x{:X}, len: {}, flags: 0x{:X}, to: 0x{:X} ({}:{}), tolen: {}) -> Sent: {}", hSocket, lpBuf, len, flags, lpSockAddr, ip, port, tolen, sent), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("sendto {} bytes to {}:{}", sent, ip, port), nlohmann::json{
		{"api", "sendto"}, {"socket", hSocket}, {"remoteIp", ip}, {"remotePort", port}, {"size", sent}, {"payload_hex", payloadB64}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), sock ? static_cast<uint64_t>(sent) : static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for socket.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Socket(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_socket")) return;

	int af = static_cast<int>(proc.GetFunctionArgument(0));
	int type = static_cast<int>(proc.GetFunctionArgument(1));
	int protocol = static_cast<int>(proc.GetFunctionArgument(2));

	uint32_t hSocket = proc.windowsSystem->CreateHandle(Handle::Type::Socket, nullptr);
	SocketState& sock = proc.windowsSystem->sockets[hSocket];
	sock.addressFamily = af;
	sock.socketType = type;
	sock.protocol = protocol;
	proc.windowsSystem->GetHandle(hSocket)->payload = &sock;

	proc.LogProcess(LogLevel::CodeHook, std::format("socket(af: {}, type: {}, protocol: {}) -> Socket: 0x{:X}", af, type, protocol, hSocket), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("socket() af={} type={}", af, type), nlohmann::json{
		{"api", "socket"}, {"family", af}, {"type", type}, {"protocol", protocol}, {"socket", hSocket}
	}.dump());

	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), hSocket);
}

/**
 * @brief Hook for WSAGetLastError.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::WsaGetLastError(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_wsaGetLastError")) return;

	proc.LogProcess(LogLevel::CodeHook, std::format("WSAGetLastError() -> Error code: {}", proc.lastError));
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(proc.lastError));
}

/**
 * @brief Hook for shutdown.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Shutdown(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_shutdown")) return;

	uint32_t hSocket = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	int how = static_cast<int>(proc.GetFunctionArgument(1));

	SocketState* sock = APIHooks::Common::ResolveSocket(proc, hSocket);
	bool success = false;

	if (!sock) {
		proc.lastError = WSAENOTSOCK;
	} else if (!sock->connected) {
		proc.lastError = WSAENOTCONN;
	} else {
		if (how == SD_SEND || how == SD_BOTH) sock->connected = false;
		success = true;
	}

	proc.LogProcess(LogLevel::CodeHook, std::format("shutdown(s: 0x{:X}, how: {}) -> Return: {}", hSocket, how, success ? 0 : SOCKET_ERROR), CATEGORY_NETWORK);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), success ? 0 : static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for accept / Accept / WSAAccept.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Accept(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_accept")) return;

	uint64_t s = proc.GetFunctionArgument(0);
	uint64_t fakeSocket = proc.nextCryptHandle++;
	proc.LogProcess(LogLevel::CodeHook, std::format("accept(s: 0x{:X}) -> NewSocket: 0x{:X}", s, fakeSocket), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, "accept incoming connection", nlohmann::json{
		{"api", "accept"}, {"socket", s}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), fakeSocket);
}

/**
 * @brief Hook for GetAddrInfoExW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::GetAddrInfoExW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_GetAddrInfoExW")) return;

	uint64_t pName = proc.GetFunctionArgument(0);
	std::string name = pName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pName)) : "";
	proc.LogProcess(LogLevel::CodeHook, std::format("GetAddrInfoExW(pName: \"{}\") -> WSAHOST_NOT_FOUND", name), CATEGORY_NETWORK);
	proc.lastError = 11001u; // WSAHOST_NOT_FOUND
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(11001u));
}

/**
 * @brief Hook for GetAddrInfoW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::GetAddrInfoW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_GetAddrInfoW")) return;

	uint64_t pNodeName = proc.GetFunctionArgument(0);
	std::string name = pNodeName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pNodeName)) : "";
	proc.LogProcess(LogLevel::CodeHook, std::format("GetAddrInfoW(pNodeName: \"{}\") -> WSAHOST_NOT_FOUND", name), CATEGORY_NETWORK);
	proc.lastError = 11001u;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(11001u));
}

/**
 * @brief Hook for gethostname / Gethostname.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::Gethostname(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_gethostname")) return;

	uint64_t pName = proc.GetFunctionArgument(0);
	uint32_t namelen = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	const std::string& hostname = proc.windowsSystem ? proc.windowsSystem->systemInfo.computerName : APIHooks::Common::FakeComputerName();
	if (pName != 0 && namelen > 0) {
		size_t copyLen = std::min<size_t>(namelen - 1, hostname.size());
		std::vector<uint8_t> buf(copyLen + 1, 0);
		std::memcpy(buf.data(), hostname.data(), copyLen);
		try { proc.GetEngine()->WriteMemory(pName, buf); } catch (const std::exception&) {}
	}
	proc.LogProcess(LogLevel::CodeHook, std::format("gethostname(pName: 0x{:X}, namelen: {}) -> hostname=\"{}\" success: 0", pName, namelen, hostname), CATEGORY_NETWORK);
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u);
}

/**
 * @brief Hook for WSAConnect.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::WSAConnect(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WSAConnect")) return;

	uint64_t s = proc.GetFunctionArgument(0);
	uint64_t pSockAddr = proc.GetFunctionArgument(1);
	proc.LogProcess(LogLevel::CodeHook, std::format("WSAConnect(s: 0x{:X}, name: 0x{:X}) -> WSAECONNREFUSED", s, pSockAddr), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("WSAConnect socket 0x{:X}", s), nlohmann::json{
		{"api", "WSAConnect"}, {"socket", s}
	}.dump());
	proc.lastError = 10061u; // WSAECONNREFUSED
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for WSAConnectByList / WSAConnectByNameW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::WSAConnectByNameW(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WSAConnectByNameW")) return;

	uint64_t s = proc.GetFunctionArgument(0);
	uint64_t pNodeName = proc.GetFunctionArgument(1);
	std::string name = pNodeName != 0 ? Utils::WStringToString(proc.ReadNullTerminatedWString(pNodeName)) : "";
	proc.LogProcess(LogLevel::CodeHook, std::format("WSAConnectByNameW(s: 0x{:X}, name: \"{}\") -> FALSE (WSAECONNREFUSED)", s, name), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("WSAConnectByNameW \"{}\"", name), nlohmann::json{
		{"api", "WSAConnectByNameW"}, {"host", name}
	}.dump());
	proc.lastError = 10061u;
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), 0u); // FALSE
}

/**
 * @brief Hook for WSARecv / WSARecvFrom.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::WSARecv(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WSARecv")) return;

	uint64_t s = proc.GetFunctionArgument(0);
	proc.LogProcess(LogLevel::CodeHook, std::format("WSARecv(s: 0x{:X}) -> WSAECONNRESET", s), CATEGORY_NETWORK);
	proc.lastError = 10054u; // WSAECONNRESET
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), static_cast<uint64_t>(SOCKET_ERROR));
}

/**
 * @brief Hook for WSASocketA / WSASocketW.
 * @param proc The WindowsProcess instance.
 */
void APIHooks::Ws2_32::WSASocket(WindowsProcess& proc) {
	if (proc.CheckLuaOverride("hook_WSASocketW")) return;

	uint32_t af = static_cast<uint32_t>(proc.GetFunctionArgument(0));
	uint32_t type = static_cast<uint32_t>(proc.GetFunctionArgument(1));
	uint32_t protocol = static_cast<uint32_t>(proc.GetFunctionArgument(2));
	uint64_t fakeSocket = proc.nextCryptHandle++;
	proc.LogProcess(LogLevel::CodeHook, std::format("WSASocket(af: {}, type: {}, protocol: {}) -> Socket: 0x{:X}", af, type, protocol, fakeSocket), CATEGORY_NETWORK);
	proc.DispatchTelemetry(CATEGORY_NETWORK, std::format("WSASocket af={} type={}", af, type), nlohmann::json{
		{"api", "WSASocket"}, {"af", af}, {"type", type}, {"protocol", protocol}
	}.dump());
	proc.GetEngine()->WriteRegister(proc.GetModeRegister(RegId::AX), fakeSocket);
}
