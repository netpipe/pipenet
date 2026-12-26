// miniudp.hpp
//
// Minimal single-file cross-platform UDP socket library for Windows/Linux/macOS.
// C++17. IPv4 only. Unreliable UDP: no ENet-style reliability/channels/ordering.

#pragma once

#if defined(_WIN32)
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif

    #include <winsock2.h>
    #include <ws2tcpip.h>

    #pragma comment(lib, "ws2_32.lib")
#else
    #include <sys/socket.h>
    #include <sys/select.h>
    #include <sys/time.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <unistd.h>
    #include <fcntl.h>
    #include <errno.h>
#endif

#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <system_error>

namespace miniudp {

inline void platform_init() {
    static std::once_flag flag;
    std::call_once(flag, [] {
#if defined(_WIN32)
        WSADATA wsaData;
        WSAStartup(MAKEWORD(2, 2), &wsaData);
#endif
    });
}

inline std::error_code last_error_code() {
#if defined(_WIN32)
    return std::error_code(WSAGetLastError(), std::system_category());
#else
    return std::error_code(errno, std::system_category());
#endif
}

inline bool error_would_block(const std::error_code& ec) {
#if defined(_WIN32)
    return ec.value() == WSAEWOULDBLOCK;
#else
    return ec.value() == EAGAIN || ec.value() == EWOULDBLOCK;
#endif
}

struct Endpoint {
    uint32_t ipv4_be = 0; // IPv4 address in network byte order
    uint16_t port_be = 0; // Port in network byte order

    Endpoint() = default;

    explicit Endpoint(const sockaddr_in& sa)
        : ipv4_be(sa.sin_addr.s_addr), port_be(sa.sin_port) {}

    uint16_t port() const {
        return ntohs(port_be);
    }

    std::string ip_string() const {
        char buf[INET_ADDRSTRLEN] = {};
        in_addr addr;
        addr.s_addr = ipv4_be;

        if (inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == nullptr) {
            return "";
        }

        return buf;
    }

    std::string to_string() const {
        return ip_string() + ":" + std::to_string(port());
    }

    sockaddr_in to_sockaddr() const {
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = ipv4_be;
        sa.sin_port = port_be;
        return sa;
    }

    bool operator==(const Endpoint& other) const {
        return ipv4_be == other.ipv4_be && port_be == other.port_be;
    }

    bool operator!=(const Endpoint& other) const {
        return !(*this == other);
    }
};

inline bool make_endpoint(const char* ip, uint16_t port, Endpoint& out) {
    platform_init();

    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);

    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        return false;
    }

    out = Endpoint(sa);
    return true;
}

inline bool resolve_endpoint(const char* host, uint16_t port, Endpoint& out) {
    platform_init();

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    addrinfo* result = nullptr;
    if (getaddrinfo(host, nullptr, &hints, &result) != 0 || result == nullptr) {
        return false;
    }

    if (result->ai_addrlen < sizeof(sockaddr_in)) {
        freeaddrinfo(result);
        return false;
    }

    sockaddr_in sa{};
    std::memcpy(&sa, result->ai_addr, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);

    out = Endpoint(sa);
    freeaddrinfo(result);
    return true;
}

class Socket {
public:
    enum class ReceiveStatus {
        Packet,
        NoPacket,
        Error,
    };

    Socket() {
        platform_init();
    }

    ~Socket() {
        close();
    }

    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    Socket(Socket&& other) noexcept : fd_(other.fd_) {
        other.fd_ = invalid_handle();
    }

    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            close();
            fd_ = other.fd_;
            other.fd_ = invalid_handle();
        }
        return *this;
    }

    bool is_open() const {
        return fd_ != invalid_handle();
    }

    bool open(uint16_t bind_port = 0, bool nonblocking = true, std::error_code* ec = nullptr) {
        platform_init();
        close();

        fd_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (fd_ == invalid_handle()) {
            if (ec) *ec = last_error_code();
            return false;
        }

        if (nonblocking && !set_nonblocking()) {
            if (ec) *ec = last_error_code();
            close();
            return false;
        }

        if (bind_port != 0) {
            sockaddr_in local{};
            local.sin_family = AF_INET;
            local.sin_addr.s_addr = htonl(INADDR_ANY);
            local.sin_port = htons(bind_port);

            if (::bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
                if (ec) *ec = last_error_code();
                close();
                return false;
            }
        }

        return true;
    }

    void close() {
        if (fd_ == invalid_handle()) {
            return;
        }

#if defined(_WIN32)
        ::closesocket(fd_);
#else
        ::close(fd_);
#endif

        fd_ = invalid_handle();
    }

    bool send(const Endpoint& to, const void* data, size_t length, std::error_code* ec = nullptr) {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return false;
        }

        // Practical max UDP payload size.
        if (length > 65507) {
            if (ec) *ec = std::make_error_code(std::errc::message_size);
            return false;
        }

        sockaddr_in sa = to.to_sockaddr();

        int sent = ::sendto(
            fd_,
            static_cast<const char*>(data),
            static_cast<int>(length),
            0,
            reinterpret_cast<sockaddr*>(&sa),
            sizeof(sa)
        );

        if (sent < 0) {
            if (ec) *ec = last_error_code();
            return false;
        }

        return sent == static_cast<int>(length);
    }

    ReceiveStatus receive(
        Endpoint& from,
        void* buffer,
        size_t capacity,
        int& received_bytes,
        std::error_code* ec = nullptr
    ) {
        received_bytes = 0;

        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return ReceiveStatus::Error;
        }

        if (capacity > 65507) {
            if (ec) *ec = std::make_error_code(std::errc::message_size);
            return ReceiveStatus::Error;
        }

        sockaddr_in sa{};

#if defined(_WIN32)
        int salen = sizeof(sa);
#else
        socklen_t salen = sizeof(sa);
#endif

        int n = ::recvfrom(
            fd_,
            static_cast<char*>(buffer),
            static_cast<int>(capacity),
            0,
            reinterpret_cast<sockaddr*>(&sa),
            &salen
        );

        if (n < 0) {
            std::error_code err = last_error_code();

            if (error_would_block(err)) {
                return ReceiveStatus::NoPacket;
            }

            if (ec) *ec = err;
            return ReceiveStatus::Error;
        }

        from = Endpoint(sa);
        received_bytes = n;
        return ReceiveStatus::Packet;
    }

    bool wait_readable(int timeout_ms = -1, std::error_code* ec = nullptr) const {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return false;
        }

        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(fd_, &readfds);

        timeval tv;
        timeval* tvp = nullptr;

        if (timeout_ms >= 0) {
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            tvp = &tv;
        }

        int nfds = 0;

#if !defined(_WIN32)
        nfds = static_cast<int>(fd_) + 1;
#endif

        int result = ::select(nfds, &readfds, nullptr, nullptr, tvp);

        if (result > 0) {
            return true;
        }

        if (result == 0) {
            return false; // timeout
        }

        if (ec) *ec = last_error_code();
        return false;
    }

    Endpoint local_endpoint(std::error_code* ec = nullptr) const {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return Endpoint{};
        }

        sockaddr_in sa{};

#if defined(_WIN32)
        int salen = sizeof(sa);
#else
        socklen_t salen = sizeof(sa);
#endif

        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&sa), &salen) != 0) {
            if (ec) *ec = last_error_code();
            return Endpoint{};
        }

        return Endpoint(sa);
    }

private:
#if defined(_WIN32)
    using NativeHandle = SOCKET;
#else
    using NativeHandle = int;
#endif

    static NativeHandle invalid_handle() {
#if defined(_WIN32)
        return INVALID_SOCKET;
#else
        return -1;
#endif
    }

    bool set_nonblocking() {
#if defined(_WIN32)
        u_long mode = 1;
        return ::ioctlsocket(fd_, FIONBIO, &mode) == 0;
#else
        int flags = ::fcntl(fd_, F_GETFL, 0);
        if (flags == -1) {
            return false;
        }
        return ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
    }

    NativeHandle fd_ = invalid_handle();
};

} // namespace miniudp