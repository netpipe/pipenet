#include "mininet.hpp"

#include <iostream>
#include <memory>
#include <cstring>

int main(int argc, char** argv) {
    std::error_code ec;

    // Optional crypto.
    // Without MININET_USE_LIBSODIUM this is just NullCrypto.
    std::unique_ptr<mininet::MessageCrypto> crypto;

#ifdef MININET_USE_LIBSODIUM
    // WARNING:
    // In a real application, do not hardcode keys like this.
    // Use a proper key exchange/handshake or pre-shared key management.
    unsigned char key[32] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B,
        0x1C, 0x1D, 0x1E, 0x1F
    };

    crypto = std::make_unique<mininet::SodiumSecretBox>(key);
#else
    crypto = std::make_unique<mininet::NullCrypto>();
#endif

    bool server_mode = argc > 1 && std::strcmp(argv[1], "server") == 0;

    if (server_mode) {
        mininet::TcpListener listener;

        // IPv4 server on port 4000.
        // For IPv6:
        // listener.listen(4000, AF_INET6, 64, true, false, &ec);
        if (!listener.listen(4000, AF_INET, 64, true, true, &ec)) {
            std::cerr << "Listen failed: " << ec.message() << "\n";
            return 1;
        }

        std::cout << "TCP server listening on port 4000\n";

        while (true) {
            mininet::Endpoint client_endpoint;
            auto sock = listener.accept(&client_endpoint, true, &ec);

            if (!sock.is_open()) {
                if (mininet::error_would_block(ec)) {
                    continue;
                }

                std::cerr << "Accept error: " << ec.message() << "\n";
                break;
            }

            std::cout << "Client connected: " << client_endpoint.to_string() << "\n";

            mininet::TcpConnection connection(std::move(sock));
            std::vector<uint8_t> message;

            // Demo only: handles one client at a time.
            while (true) {
                if (!connection.socket().wait_readable(100, &ec)) {
                    continue;
                }

                auto status = connection.try_receive_message(
                    message,
                    crypto.get(),
                    16 * 1024 * 1024,
                    &ec
                );

                if (status == mininet::TcpConnection::ReceiveMessageStatus::Message) {
                    std::cout << "Received message: "
                              << std::string(message.begin(), message.end())
                              << "\n";

                    // Echo back.
                    if (!connection.send_message(
                            message.data(),
                            message.size(),
                            crypto.get(),
                            &ec
                        )) {
                        std::cerr << "Send failed: " << ec.message() << "\n";
                        break;
                    }
                } else if (status == mininet::TcpConnection::ReceiveMessageStatus::Closed) {
                    std::cout << "Client disconnected\n";
                    break;
                } else if (status == mininet::TcpConnection::ReceiveMessageStatus::Error) {
                    std::cerr << "Connection error: " << ec.message() << "\n";
                    break;
                }
            }
        }

        return 0;
    }

    // Client mode.
    mininet::Endpoint server_endpoint;

    if (!mininet::resolve_endpoint(
            "127.0.0.1",
            4000,
            server_endpoint,
            AF_INET,
            SOCK_STREAM,
            &ec
        )) {
        std::cerr << "Resolve failed: " << ec.message() << "\n";
        return 1;
    }

    mininet::TcpSocket socket;
    auto connect_status = socket.connect(server_endpoint, true, &ec);

    if (connect_status == mininet::TcpSocket::ConnectStatus::InProgress) {
        if (!socket.wait_writable(3000, &ec)) {
            std::cerr << "Connect timeout: " << ec.message() << "\n";
            return 1;
        }

        connect_status = socket.finish_connect(&ec);
    }

    if (connect_status != mininet::TcpSocket::ConnectStatus::Connected) {
        std::cerr << "Connect failed: " << ec.message() << "\n";
        return 1;
    }

    mininet::TcpConnection connection(std::move(socket));

    const char text[] = "hello tcp";

    if (!connection.send_message(text, sizeof(text) - 1, crypto.get(), &ec)) {
        std::cerr << "Send failed: " << ec.message() << "\n";
        return 1;
    }

    std::cout << "Sent: " << text << "\n";

    std::vector<uint8_t> reply;

    for (int i = 0; i < 100; ++i) {
        if (!connection.socket().wait_readable(10, &ec)) {
            continue;
        }

        auto status = connection.try_receive_message(
            reply,
            crypto.get(),
            16 * 1024 * 1024,
            &ec
        );

        if (status == mininet::TcpConnection::ReceiveMessageStatus::Message) {
            std::cout << "Echo received: "
                      << std::string(reply.begin(), reply.end())
                      << "\n";
            return 0;
        }

        if (status == mininet::TcpConnection::ReceiveMessageStatus::Error) {
            std::cerr << "Receive error: " << ec.message() << "\n";
            return 1;
        }

        if (status == mininet::TcpConnection::ReceiveMessageStatus::Closed) {
            std::cerr << "Server closed connection\n";
            return 1;
        }
    }

    std::cerr << "No reply received\n";
    return 1;
}