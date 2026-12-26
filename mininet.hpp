// mininet.hpp
//
// Single-file C++17 cross-platform TCP/UDP networking helper.
// Supports Windows/Linux/macOS, IPv4/IPv6, nonblocking sockets,
// TCP message framing, and optional message encryption via libsodium.
//
// This is NOT a full ENet replacement. UDP here is still unreliable.
// For production security, prefer TLS/DTLS or a vetted protocol library.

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
    #include <netinet/tcp.h>
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <unistd.h>
    #include <fcntl.h>
    #include <errno.h>

#endif

#include <cstdint>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>
#include <array>
#include <mutex>
#include <limits>
#include <system_error>

#ifdef MININET_USE_LIBSODIUM
    #include <sodium.h>
#endif

#ifndef AI_NUMERICHOST
    #define AI_NUMERICHOST 0
#endif

namespace mininet {

// ---------------------------------------------------------------------------
// Platform initialization / error helpers
// ---------------------------------------------------------------------------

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

inline bool error_connect_in_progress(const std::error_code& ec) {
#if defined(_WIN32)
    return ec.value() == WSAEWOULDBLOCK ||
           ec.value() == WSAEINPROGRESS ||
           ec.value() == WSAEALREADY;
#else
    return ec.value() == EINPROGRESS ||
           ec.value() == EALREADY;
#endif
}

// ---------------------------------------------------------------------------
// Socket handle type
// ---------------------------------------------------------------------------

#if defined(_WIN32)
using socket_t = SOCKET;
#else
using socket_t = int;
#endif

inline socket_t invalid_socket() {
#if defined(_WIN32)
    return INVALID_SOCKET;
#else
    return -1;
#endif
}

// ---------------------------------------------------------------------------
// Endpoint: IPv4/IPv6 address + port
// ---------------------------------------------------------------------------

struct Endpoint {
    sockaddr_storage storage{};
    socklen_t size = 0;

    bool valid() const {
        return size != 0 && storage.ss_family != AF_UNSPEC;
    }

    int family() const {
        return storage.ss_family;
    }

    uint16_t port() const {
        if (storage.ss_family == AF_INET) {
            const sockaddr_in* sa = reinterpret_cast<const sockaddr_in*>(&storage);
            return ntohs(sa->sin_port);
        }

        if (storage.ss_family == AF_INET6) {
            const sockaddr_in6* sa6 = reinterpret_cast<const sockaddr_in6*>(&storage);
            return ntohs(sa6->sin6_port);
        }

        return 0;
    }

    void set_port(uint16_t port) {
        if (storage.ss_family == AF_INET) {
            sockaddr_in* sa = reinterpret_cast<sockaddr_in*>(&storage);
            sa->sin_port = htons(port);
        } else if (storage.ss_family == AF_INET6) {
            sockaddr_in6* sa6 = reinterpret_cast<sockaddr_in6*>(&storage);
            sa6->sin6_port = htons(port);
        }
    }

    std::string ip_string() const {
        char host[INET6_ADDRSTRLEN] = {};

        if (storage.ss_family == AF_INET) {
            const sockaddr_in* sa = reinterpret_cast<const sockaddr_in*>(&storage);
            if (inet_ntop(AF_INET, &sa->sin_addr, host, sizeof(host))) {
                return host;
            }
        } else if (storage.ss_family == AF_INET6) {
            const sockaddr_in6* sa6 = reinterpret_cast<const sockaddr_in6*>(&storage);
            if (inet_ntop(AF_INET6, &sa6->sin6_addr, host, sizeof(host))) {
                return host;
            }
        }

        return "";
    }

    std::string to_string() const {
        if (storage.ss_family == AF_INET6) {
            return "[" + ip_string() + "]:" + std::to_string(port());
        }

        return ip_string() + ":" + std::to_string(port());
    }

    const sockaddr* sockaddr_ptr() const {
        return reinterpret_cast<const sockaddr*>(&storage);
    }

    sockaddr* sockaddr_ptr() {
        return reinterpret_cast<sockaddr*>(&storage);
    }
};

inline Endpoint endpoint_from_raw(const sockaddr* sa, socklen_t len) {
    Endpoint endpoint;

    if (len <= sizeof(endpoint.storage)) {
        std::memcpy(&endpoint.storage, sa, len);
        endpoint.size = len;
    }

    return endpoint;
}

inline Endpoint make_any_endpoint(int family, uint16_t port) {
    Endpoint endpoint;

    if (family == AF_INET) {
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr.s_addr = htonl(INADDR_ANY);

        std::memcpy(&endpoint.storage, &sa, sizeof(sa));
        endpoint.size = sizeof(sa);
    } else if (family == AF_INET6) {
        sockaddr_in6 sa6{};
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons(port);
        sa6.sin6_addr = in6addr_any;

        std::memcpy(&endpoint.storage, &sa6, sizeof(sa6));
        endpoint.size = sizeof(sa6);
    }

    return endpoint;
}

inline bool resolve_endpoint_ex(
    const char* host,
    uint16_t port,
    Endpoint& out,
    int family,
    int socktype,
    int flags,
    std::error_code* ec = nullptr
) {
    platform_init();

    char service[16];
    std::snprintf(service, sizeof(service), "%u", static_cast<unsigned>(port));

    addrinfo hints{};
    hints.ai_flags = flags;
    hints.ai_family = family;
    hints.ai_socktype = socktype;

    addrinfo* result = nullptr;
    int rc = getaddrinfo(host, service, &hints, &result);

    if (rc != 0 || result == nullptr) {
        if (ec) *ec = std::make_error_code(std::errc::host_unreachable);
        if (result) freeaddrinfo(result);
        return false;
    }

    if (result->ai_addrlen > sizeof(out.storage)) {
        freeaddrinfo(result);
        if (ec) *ec = std::make_error_code(std::errc::message_size);
        return false;
    }

    std::memcpy(&out.storage, result->ai_addr, result->ai_addrlen);
    out.size = static_cast<socklen_t>(result->ai_addrlen);

    freeaddrinfo(result);
    return true;
}

// Resolve hostname. Works for IPv4/IPv6.
// family can be AF_UNSPEC, AF_INET, or AF_INET6.
// socktype can be SOCK_STREAM for TCP or SOCK_DGRAM for UDP.
inline bool resolve_endpoint(
    const char* host,
    uint16_t port,
    Endpoint& out,
    int family = AF_UNSPEC,
    int socktype = 0,
    std::error_code* ec = nullptr
) {
    return resolve_endpoint_ex(host, port, out, family, socktype, 0, ec);
}

// Parse numeric IP only.
// Examples:
//   make_endpoint("127.0.0.1", 4000, endpoint)
//   make_endpoint("::1", 4000, endpoint)
inline bool make_endpoint(
    const char* ip,
    uint16_t port,
    Endpoint& out,
    int family = AF_UNSPEC,
    std::error_code* ec = nullptr
) {
    return resolve_endpoint_ex(ip, port, out, family, SOCK_DGRAM, AI_NUMERICHOST, ec);
}

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

inline bool wait_socket(
    socket_t fd,
    bool readable,
    int timeout_ms = -1,
    std::error_code* ec = nullptr
) {
    if (fd == invalid_socket()) {
        if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
        return false;
    }

    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);

    timeval tv{};
    timeval* tvp = nullptr;

    if (timeout_ms >= 0) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        tvp = &tv;
    }

    int nfds = 0;

#if !defined(_WIN32)
    nfds = static_cast<int>(fd) + 1;
#endif

    int rc = ::select(
        nfds,
        readable ? &fds : nullptr,
        readable ? nullptr : &fds,
        nullptr,
        tvp
    );

    if (rc > 0) {
        return true;
    }

    if (rc == 0) {
        if (ec) *ec = std::make_error_code(std::errc::timed_out);
        return false;
    }

    if (ec) *ec = last_error_code();
    return false;
}

inline bool set_socket_nonblocking(socket_t fd, bool nonblocking, std::error_code* ec = nullptr) {
#if defined(_WIN32)
    u_long mode = nonblocking ? 1 : 0;
    if (::ioctlsocket(fd, FIONBIO, &mode) != 0) {
        if (ec) *ec = last_error_code();
        return false;
    }
    return true;
#else
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags == -1) {
        if (ec) *ec = last_error_code();
        return false;
    }

    int new_flags = nonblocking ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);

    if (::fcntl(fd, F_SETFL, new_flags) == -1) {
        if (ec) *ec = last_error_code();
        return false;
    }

    return true;
#endif
}

inline bool set_ipv6_only(socket_t fd, bool only) {
    int value = only ? 1 : 0;
    return ::setsockopt(
        fd,
        IPPROTO_IPV6,
        IPV6_V6ONLY,
        reinterpret_cast<const char*>(&value),
        sizeof(value)
    ) == 0;
}

inline bool set_reuse_addr(socket_t fd, bool enabled) {
    int value = enabled ? 1 : 0;
    return ::setsockopt(
        fd,
        SOL_SOCKET,
        SO_REUSEADDR,
        reinterpret_cast<const char*>(&value),
        sizeof(value)
    ) == 0;
}

inline bool set_tcp_nodelay(socket_t fd, bool enabled = true) {
    int value = enabled ? 1 : 0;
    return ::setsockopt(
        fd,
        IPPROTO_TCP,
        TCP_NODELAY,
        reinterpret_cast<const char*>(&value),
        sizeof(value)
    ) == 0;
}

inline uint32_t read_u32_be(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, 4);
    return ntohl(v);
}

inline void write_u32_be(uint8_t* p, uint32_t v) {
    v = htonl(v);
    std::memcpy(p, &v, 4);
}

// ---------------------------------------------------------------------------
// Optional message crypto interface
// ---------------------------------------------------------------------------

struct MessageCrypto {
    virtual ~MessageCrypto() = default;

    virtual bool encrypt(
        const uint8_t* in,
        size_t in_length,
        std::vector<uint8_t>& out
    ) = 0;

    virtual bool decrypt(
        const uint8_t* in,
        size_t in_length,
        std::vector<uint8_t>& out
    ) = 0;
};

struct NullCrypto final : public MessageCrypto {
    bool encrypt(
        const uint8_t* in,
        size_t in_length,
        std::vector<uint8_t>& out
    ) override {
        if (in_length == 0) {
            out.clear();
            return true;
        }

        out.assign(in, in + in_length);
        return true;
    }

    bool decrypt(
        const uint8_t* in,
        size_t in_length,
        std::vector<uint8_t>& out
    ) override {
        if (in_length == 0) {
            out.clear();
            return true;
        }

        out.assign(in, in + in_length);
        return true;
    }
};

#ifdef MININET_USE_LIBSODIUM

// Authenticated encryption using libsodium crypto_secretbox.
// This uses XSalsa20-Poly1305 with a random nonce per message.
//
// Wire format:
//   [nonce][ciphertext + MAC]
//
// This requires both sides to already share a 32-byte secret key.
// It does not do handshake, forward secrecy, or replay protection.
class SodiumSecretBox final : public MessageCrypto {
public:
    explicit SodiumSecretBox(const unsigned char* key32) {
        ensure_sodium();

        if (key32) {
            std::memcpy(key_, key32, sizeof(key_));
        } else {
            std::memset(key_, 0, sizeof(key_));
        }
    }

    bool encrypt(
        const uint8_t* in,
        size_t in_length,
        std::vector<uint8_t>& out
    ) override {
        if (!ensure_sodium()) {
            return false;
        }

        out.resize(crypto_secretbox_NONCEBYTES + in_length + crypto_secretbox_MACBYTES);

        unsigned char nonce[crypto_secretbox_NONCEBYTES];
        randombytes_buf(nonce, sizeof(nonce));

        std::memcpy(out.data(), nonce, sizeof(nonce));

        unsigned char empty = 0;
        const unsigned char* message =
            (in_length == 0) ? &empty : reinterpret_cast<const unsigned char*>(in);

        return crypto_secretbox_easy(
            out.data() + crypto_secretbox_NONCEBYTES,
            message,
            in_length,
            nonce,
            key_
        ) == 0;
    }

    bool decrypt(
        const uint8_t* in,
        size_t in_length,
        std::vector<uint8_t>& out
    ) override {
        if (!ensure_sodium()) {
            return false;
        }

        const size_t minimum_size =
            crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES;

        if (in_length < minimum_size) {
            return false;
        }

        const unsigned char* nonce =
            reinterpret_cast<const unsigned char*>(in);

        const unsigned char* cipher =
            nonce + crypto_secretbox_NONCEBYTES;

        size_t cipher_length = in_length - crypto_secretbox_NONCEBYTES;
        size_t plain_length = cipher_length - crypto_secretbox_MACBYTES;

        out.resize(plain_length);

        unsigned char dummy = 0;
        unsigned char* plain =
            (plain_length == 0) ? &dummy : out.data();

        if (crypto_secretbox_open_easy(
                plain,
                cipher,
                cipher_length,
                nonce,
                key_
            ) != 0) {
            return false;
        }

        if (plain_length == 0) {
            out.clear();
        }

        return true;
    }

private:
    static bool ensure_sodium() {
        static bool ready = (sodium_init() >= 0);
        return ready;
    }

    unsigned char key_[crypto_secretbox_KEYBYTES];
};

#endif // MININET_USE_LIBSODIUM

// ---------------------------------------------------------------------------
// UDP socket
// ---------------------------------------------------------------------------

class UdpSocket {
public:
    enum class ReceiveStatus {
        Packet,
        NoPacket,
        Error,
    };

    UdpSocket() = default;

    ~UdpSocket() {
        close();
    }

    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    UdpSocket(UdpSocket&& other) noexcept : fd_(other.fd_) {
        other.fd_ = invalid_socket();
    }

    UdpSocket& operator=(UdpSocket&& other) noexcept {
        if (this != &other) {
            close();
            fd_ = other.fd_;
            other.fd_ = invalid_socket();
        }
        return *this;
    }

    bool is_open() const {
        return fd_ != invalid_socket();
    }

    // family: AF_INET or AF_INET6.
    // bind_port: 0 means do not bind, useful for clients.
    // ipv6_only only matters when family == AF_INET6.
    bool open(
        int family = AF_INET,
        uint16_t bind_port = 0,
        bool nonblocking = true,
        bool ipv6_only = true,
        std::error_code* ec = nullptr
    ) {
        platform_init();
        close();

        fd_ = ::socket(family, SOCK_DGRAM, IPPROTO_UDP);

        if (fd_ == invalid_socket()) {
            if (ec) *ec = last_error_code();
            return false;
        }

        if (family == AF_INET6) {
            set_ipv6_only(fd_, ipv6_only);
        }

        if (nonblocking && !set_socket_nonblocking(fd_, true, ec)) {
            close();
            return false;
        }

        if (bind_port != 0) {
            Endpoint local = make_any_endpoint(family, bind_port);

            if (!bind_endpoint(local, ec)) {
                close();
                return false;
            }
        }

        return true;
    }

    bool bind_endpoint(const Endpoint& local, std::error_code* ec = nullptr) {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return false;
        }

        if (!local.valid()) {
            if (ec) *ec = std::make_error_code(std::errc::invalid_argument);
            return false;
        }

        if (::bind(fd_, local.sockaddr_ptr(), local.size) != 0) {
            if (ec) *ec = last_error_code();
            return false;
        }

        return true;
    }

    void close() {
        if (fd_ == invalid_socket()) {
            return;
        }

#if defined(_WIN32)
        ::closesocket(fd_);
#else
        ::close(fd_);
#endif

        fd_ = invalid_socket();
    }

    bool send(
        const Endpoint& to,
        const void* data,
        size_t length,
        std::error_code* ec = nullptr
    ) {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return false;
        }

        if (!to.valid()) {
            if (ec) *ec = std::make_error_code(std::errc::invalid_argument);
            return false;
        }

        // Safe practical UDP payload limit.
        if (length > 65507) {
            if (ec) *ec = std::make_error_code(std::errc::message_size);
            return false;
        }

        int sent = ::sendto(
            fd_,
            static_cast<const char*>(data),
            static_cast<int>(length),
            0,
            to.sockaddr_ptr(),
            to.size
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

        sockaddr_storage ss{};

#if defined(_WIN32)
        int salen = sizeof(ss);
#else
        socklen_t salen = sizeof(ss);
#endif

        int n = ::recvfrom(
            fd_,
            static_cast<char*>(buffer),
            static_cast<int>(capacity),
            0,
            reinterpret_cast<sockaddr*>(&ss),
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

        from = endpoint_from_raw(
            reinterpret_cast<sockaddr*>(&ss),
            static_cast<socklen_t>(salen)
        );

        received_bytes = n;
        return ReceiveStatus::Packet;
    }

    bool wait_readable(int timeout_ms = -1, std::error_code* ec = nullptr) const {
        return wait_socket(fd_, true, timeout_ms, ec);
    }

    Endpoint local_endpoint(std::error_code* ec = nullptr) const {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return Endpoint{};
        }

        sockaddr_storage ss{};

#if defined(_WIN32)
        int salen = sizeof(ss);
#else
        socklen_t salen = sizeof(ss);
#endif

        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &salen) != 0) {
            if (ec) *ec = last_error_code();
            return Endpoint{};
        }

        return endpoint_from_raw(
            reinterpret_cast<sockaddr*>(&ss),
            static_cast<socklen_t>(salen)
        );
    }

private:
    socket_t fd_ = invalid_socket();
};

// ---------------------------------------------------------------------------
// TCP socket
// ---------------------------------------------------------------------------

class TcpSocket {
public:
    enum class ConnectStatus {
        Connected,
        InProgress,
        Error,
    };

    enum class ReceiveStatus {
        Data,
        Closed,
        NoData,
        Error,
    };

    TcpSocket() = default;

    explicit TcpSocket(socket_t fd) : fd_(fd) {}

    ~TcpSocket() {
        close();
    }

    TcpSocket(const TcpSocket&) = delete;
    TcpSocket& operator=(const TcpSocket&) = delete;

    TcpSocket(TcpSocket&& other) noexcept : fd_(other.fd_) {
        other.fd_ = invalid_socket();
    }

    TcpSocket& operator=(TcpSocket&& other) noexcept {
        if (this != &other) {
            close();
            fd_ = other.fd_;
            other.fd_ = invalid_socket();
        }
        return *this;
    }

    bool is_open() const {
        return fd_ != invalid_socket();
    }

    bool open(
        int family = AF_INET,
        bool nonblocking = true,
        std::error_code* ec = nullptr
    ) {
        platform_init();
        close();

        fd_ = ::socket(family, SOCK_STREAM, IPPROTO_TCP);

        if (fd_ == invalid_socket()) {
            if (ec) *ec = last_error_code();
            return false;
        }

        set_tcp_nodelay(fd_, true);

        if (nonblocking && !set_socket_nonblocking(fd_, true, ec)) {
            close();
            return false;
        }

        return true;
    }

    void close() {
        if (fd_ == invalid_socket()) {
            return;
        }

#if defined(_WIN32)
        ::closesocket(fd_);
#else
        ::close(fd_);
#endif

        fd_ = invalid_socket();
    }

    ConnectStatus connect(
        const Endpoint& remote,
        bool nonblocking = true,
        std::error_code* ec = nullptr
    ) {
        if (!remote.valid()) {
            if (ec) *ec = std::make_error_code(std::errc::invalid_argument);
            return ConnectStatus::Error;
        }

        if (!is_open()) {
            if (!open(remote.family(), nonblocking, ec)) {
                return ConnectStatus::Error;
            }
        }

        int rc = ::connect(fd_, remote.sockaddr_ptr(), remote.size);

        if (rc == 0) {
            return ConnectStatus::Connected;
        }

        std::error_code err = last_error_code();

        if (nonblocking && error_connect_in_progress(err)) {
            if (ec) *ec = err;
            return ConnectStatus::InProgress;
        }

        if (ec) *ec = err;
        return ConnectStatus::Error;
    }

    ConnectStatus finish_connect(std::error_code* ec = nullptr) const {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return ConnectStatus::Error;
        }

        int so_error = 0;

#if defined(_WIN32)
        int len = sizeof(so_error);
#else
        socklen_t len = sizeof(so_error);
#endif

        if (::getsockopt(
                fd_,
                SOL_SOCKET,
                SO_ERROR,
                reinterpret_cast<char*>(&so_error),
                &len
            ) != 0) {
            if (ec) *ec = last_error_code();
            return ConnectStatus::Error;
        }

        if (so_error == 0) {
            return ConnectStatus::Connected;
        }

        std::error_code err = std::error_code(so_error, std::system_category());

        if (error_connect_in_progress(err)) {
            if (ec) *ec = err;
            return ConnectStatus::InProgress;
        }

        if (ec) *ec = err;
        return ConnectStatus::Error;
    }

    bool send_all(
        const void* data,
        size_t length,
        std::error_code* ec = nullptr,
        int timeout_ms = -1
    ) {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return false;
        }

        if (length == 0) {
            return true;
        }

        if (data == nullptr) {
            if (ec) *ec = std::make_error_code(std::errc::invalid_argument);
            return false;
        }

        const char* p = static_cast<const char*>(data);
        size_t remaining = length;

        while (remaining > 0) {
            size_t chunk = remaining > 65536 ? 65536 : remaining;

            int n = ::send(fd_, p, static_cast<int>(chunk), 0);

            if (n > 0) {
                p += n;
                remaining -= static_cast<size_t>(n);
                continue;
            }

            if (n == 0) {
                if (ec) *ec = std::make_error_code(std::errc::io_error);
                return false;
            }

            std::error_code err = last_error_code();

            if (error_would_block(err)) {
                if (!wait_writable(timeout_ms, ec)) {
                    return false;
                }
                continue;
            }

            if (ec) *ec = err;
            return false;
        }

        return true;
    }

    ReceiveStatus receive_raw(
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

        if (capacity == 0) {
            return ReceiveStatus::NoData;
        }

        size_t chunk = capacity > 65536 ? 65536 : capacity;

        int n = ::recv(fd_, static_cast<char*>(buffer), static_cast<int>(chunk), 0);

        if (n == 0) {
            return ReceiveStatus::Closed;
        }

        if (n > 0) {
            received_bytes = n;
            return ReceiveStatus::Data;
        }

        std::error_code err = last_error_code();

        if (error_would_block(err)) {
            return ReceiveStatus::NoData;
        }

        if (ec) *ec = err;
        return ReceiveStatus::Error;
    }

    bool wait_readable(int timeout_ms = -1, std::error_code* ec = nullptr) const {
        return wait_socket(fd_, true, timeout_ms, ec);
    }

    bool wait_writable(int timeout_ms = -1, std::error_code* ec = nullptr) const {
        return wait_socket(fd_, false, timeout_ms, ec);
    }

    Endpoint local_endpoint(std::error_code* ec = nullptr) const {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return Endpoint{};
        }

        sockaddr_storage ss{};

#if defined(_WIN32)
        int salen = sizeof(ss);
#else
        socklen_t salen = sizeof(ss);
#endif

        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &salen) != 0) {
            if (ec) *ec = last_error_code();
            return Endpoint{};
        }

        return endpoint_from_raw(
            reinterpret_cast<sockaddr*>(&ss),
            static_cast<socklen_t>(salen)
        );
    }

    Endpoint remote_endpoint(std::error_code* ec = nullptr) const {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return Endpoint{};
        }

        sockaddr_storage ss{};

#if defined(_WIN32)
        int salen = sizeof(ss);
#else
        socklen_t salen = sizeof(ss);
#endif

        if (::getpeername(fd_, reinterpret_cast<sockaddr*>(&ss), &salen) != 0) {
            if (ec) *ec = last_error_code();
            return Endpoint{};
        }

        return endpoint_from_raw(
            reinterpret_cast<sockaddr*>(&ss),
            static_cast<socklen_t>(salen)
        );
    }

private:
    socket_t fd_ = invalid_socket();
};

// ---------------------------------------------------------------------------
// TCP listener
// ---------------------------------------------------------------------------

class TcpListener {
public:
    TcpListener() = default;

    ~TcpListener() {
        close();
    }

    TcpListener(const TcpListener&) = delete;
    TcpListener& operator=(const TcpListener&) = delete;

    TcpListener(TcpListener&& other) noexcept : fd_(other.fd_) {
        other.fd_ = invalid_socket();
    }

    TcpListener& operator=(TcpListener&& other) noexcept {
        if (this != &other) {
            close();
            fd_ = other.fd_;
            other.fd_ = invalid_socket();
        }
        return *this;
    }

    bool is_open() const {
        return fd_ != invalid_socket();
    }

    bool listen(
        uint16_t port,
        int family = AF_INET,
        int backlog = 64,
        bool nonblocking = true,
        bool ipv6_only = true,
        std::error_code* ec = nullptr
    ) {
        Endpoint local = make_any_endpoint(family, port);
        return listen_endpoint(local, backlog, nonblocking, ipv6_only, ec);
    }

    bool listen_endpoint(
        const Endpoint& local,
        int backlog = 64,
        bool nonblocking = true,
        bool ipv6_only = true,
        std::error_code* ec = nullptr
    ) {
        platform_init();
        close();

        if (!local.valid()) {
            if (ec) *ec = std::make_error_code(std::errc::invalid_argument);
            return false;
        }

        fd_ = ::socket(local.family(), SOCK_STREAM, IPPROTO_TCP);

        if (fd_ == invalid_socket()) {
            if (ec) *ec = last_error_code();
            return false;
        }

        set_reuse_addr(fd_, true);

        if (local.family() == AF_INET6) {
            set_ipv6_only(fd_, ipv6_only);
        }

        if (nonblocking && !set_socket_nonblocking(fd_, true, ec)) {
            close();
            return false;
        }

        if (::bind(fd_, local.sockaddr_ptr(), local.size) != 0) {
            if (ec) *ec = last_error_code();
            close();
            return false;
        }

        if (::listen(fd_, backlog) != 0) {
            if (ec) *ec = last_error_code();
            close();
            return false;
        }

        return true;
    }

    TcpSocket accept(
        Endpoint* remote = nullptr,
        bool nonblocking = true,
        std::error_code* ec = nullptr
    ) {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return TcpSocket{};
        }

        sockaddr_storage ss{};

#if defined(_WIN32)
        int salen = sizeof(ss);
#else
        socklen_t salen = sizeof(ss);
#endif

        socket_t client_fd = ::accept(
            fd_,
            reinterpret_cast<sockaddr*>(&ss),
            &salen
        );

        if (client_fd == invalid_socket()) {
            if (ec) *ec = last_error_code();
            return TcpSocket{};
        }

        if (remote) {
            *remote = endpoint_from_raw(
                reinterpret_cast<sockaddr*>(&ss),
                static_cast<socklen_t>(salen)
            );
        }

        set_tcp_nodelay(client_fd, true);

        if (nonblocking && !set_socket_nonblocking(client_fd, true, ec)) {
#if defined(_WIN32)
            ::closesocket(client_fd);
#else
            ::close(client_fd);
#endif
            return TcpSocket{};
        }

        return TcpSocket{client_fd};
    }

    void close() {
        if (fd_ == invalid_socket()) {
            return;
        }

#if defined(_WIN32)
        ::closesocket(fd_);
#else
        ::close(fd_);
#endif

        fd_ = invalid_socket();
    }

private:
    socket_t fd_ = invalid_socket();
};

// ---------------------------------------------------------------------------
// TCP message framing + optional crypto
// ---------------------------------------------------------------------------

class TcpConnection {
public:
    enum class ReceiveMessageStatus {
        Message,
        NoMessage,
        Closed,
        Error,
    };

    TcpConnection() = default;

    explicit TcpConnection(TcpSocket&& socket) : socket_(std::move(socket)) {}

    TcpSocket& socket() {
        return socket_;
    }

    const TcpSocket& socket() const {
        return socket_;
    }

    bool is_open() const {
        return socket_.is_open();
    }

    void close() {
        socket_.close();
        recv_buffer_.clear();
    }

    // Frame format:
    //   [4-byte big-endian body length][body]
    //
    // If crypto is provided, body is encrypted/authenticated.
    bool send_message(
        const void* data,
        size_t length,
        MessageCrypto* crypto = nullptr,
        std::error_code* ec = nullptr
    ) {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return false;
        }

        if (length > 0 && data == nullptr) {
            if (ec) *ec = std::make_error_code(std::errc::invalid_argument);
            return false;
        }

        const uint8_t* body = static_cast<const uint8_t*>(data);
        size_t body_length = length;

        std::vector<uint8_t> encrypted;

        if (crypto) {
            if (!crypto->encrypt(body, body_length, encrypted)) {
                if (ec) *ec = std::make_error_code(std::errc::bad_message);
                return false;
            }

            body = encrypted.data();
            body_length = encrypted.size();
        }

        const uint32_t max_body = std::numeric_limits<uint32_t>::max();

        if (body_length > static_cast<size_t>(max_body)) {
            if (ec) *ec = std::make_error_code(std::errc::message_size);
            return false;
        }

        uint8_t header[4];
        write_u32_be(header, static_cast<uint32_t>(body_length));

        if (!socket_.send_all(header, sizeof(header), ec)) {
            return false;
        }

        if (body_length > 0) {
            if (!socket_.send_all(body, body_length, ec)) {
                return false;
            }
        }

        return true;
    }

    // Reads currently available TCP data and tries to parse one full message.
    // For nonblocking sockets, returns NoMessage if not enough data yet.
    ReceiveMessageStatus try_receive_message(
        std::vector<uint8_t>& out,
        MessageCrypto* crypto = nullptr,
        uint32_t max_message_size = 16 * 1024 * 1024,
        std::error_code* ec = nullptr
    ) {
        if (!is_open()) {
            if (ec) *ec = std::make_error_code(std::errc::bad_file_descriptor);
            return ReceiveMessageStatus::Error;
        }

        bool closed = false;
        uint8_t temp[8192];

        while (true) {
            int received = 0;
            auto status = socket_.receive_raw(temp, sizeof(temp), received, ec);

            if (status == TcpSocket::ReceiveStatus::Data) {
                recv_buffer_.insert(recv_buffer_.end(), temp, temp + received);
                continue;
            }

            if (status == TcpSocket::ReceiveStatus::NoData) {
                break;
            }

            if (status == TcpSocket::ReceiveStatus::Closed) {
                closed = true;
                break;
            }

            return ReceiveMessageStatus::Error;
        }

        while (true) {
            if (recv_buffer_.size() < 4) {
                break;
            }

            uint32_t body_length = read_u32_be(recv_buffer_.data());

            if (body_length > max_message_size) {
                if (ec) *ec = std::make_error_code(std::errc::message_size);
                return ReceiveMessageStatus::Error;
            }

            size_t total_size = 4 + static_cast<size_t>(body_length);

            if (recv_buffer_.size() < total_size) {
                break;
            }

            std::vector<uint8_t> body(
                recv_buffer_.begin() + 4,
                recv_buffer_.begin() + total_size
            );

            recv_buffer_.erase(
                recv_buffer_.begin(),
                recv_buffer_.begin() + total_size
            );

            if (crypto) {
                if (!crypto->decrypt(body.data(), body.size(), out)) {
                    if (ec) *ec = std::make_error_code(std::errc::bad_message);
                    return ReceiveMessageStatus::Error;
                }
            } else {
                out = std::move(body);
            }

            return ReceiveMessageStatus::Message;
        }

        if (closed) {
            return ReceiveMessageStatus::Closed;
        }

        return ReceiveMessageStatus::NoMessage;
    }

private:
    TcpSocket socket_;
    std::vector<uint8_t> recv_buffer_;
};

// ---------------------------------------------------------------------------
// UDP crypto helpers
// ---------------------------------------------------------------------------

inline bool udp_send_message(
    UdpSocket& socket,
    const Endpoint& to,
    const void* data,
    size_t length,
    MessageCrypto* crypto = nullptr,
    std::error_code* ec = nullptr
) {
    if (!crypto) {
        return socket.send(to, data, length, ec);
    }

    std::vector<uint8_t> packet;

    if (!crypto->encrypt(static_cast<const uint8_t*>(data), length, packet)) {
        if (ec) *ec = std::make_error_code(std::errc::bad_message);
        return false;
    }

    return socket.send(to, packet.data(), packet.size(), ec);
}

inline UdpSocket::ReceiveStatus udp_receive_message(
    UdpSocket& socket,
    Endpoint& from,
    std::vector<uint8_t>& out,
    MessageCrypto* crypto = nullptr,
    size_t max_datagram = 65535,
    std::error_code* ec = nullptr
) {
    if (max_datagram == 0) {
        max_datagram = 65535;
    }

    if (max_datagram > 65535) {
        max_datagram = 65535;
    }

    std::vector<uint8_t> temp(max_datagram);
    int received = 0;

    auto status = socket.receive(from, temp.data(), temp.size(), received, ec);

    if (status != UdpSocket::ReceiveStatus::Packet) {
        return status;
    }

    if (!crypto) {
        out.assign(temp.data(), temp.data() + received);
        return UdpSocket::ReceiveStatus::Packet;
    }

    if (!crypto->decrypt(temp.data(), static_cast<size_t>(received), out)) {
        if (ec) *ec = std::make_error_code(std::errc::bad_message);
        return UdpSocket::ReceiveStatus::Error;
    }

    return UdpSocket::ReceiveStatus::Packet;
}

} // namespace mininet