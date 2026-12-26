#include "miniudp.hpp"

#include <iostream>
#include <cstring>

int main(int argc, char** argv) {
    miniudp::Socket sock;
    std::error_code ec;

    // Run as server:
    // ./demo server
    if (argc > 1 && std::strcmp(argv[1], "server") == 0) {
        if (!sock.open(4000, true, &ec)) {
            std::cerr << "Failed to open server socket: " << ec.message() << "\n";
            return 1;
        }

        auto local = sock.local_endpoint();
        std::cout << "Listening on " << local.to_string() << "\n";

        char buffer[1200];

        while (true) {
            if (!sock.wait_readable(250, &ec)) {
                continue;
            }

            miniudp::Endpoint from;
            int received = 0;

            auto status = sock.receive(from, buffer, sizeof(buffer), received, &ec);

            if (status == miniudp::Socket::ReceiveStatus::Packet) {
                std::cout << "Packet from " << from.to_string() << ": "
                          << std::string(buffer, received) << "\n";

                // Echo back.
                sock.send(from, buffer, received, &ec);
            } else if (status == miniudp::Socket::ReceiveStatus::Error) {
                std::cerr << "Receive error: " << ec.message() << "\n";
            }
        }
    }

    // Run as client:
    // ./demo
    if (!sock.open(0, true, &ec)) {
        std::cerr << "Failed to open client socket: " << ec.message() << "\n";
        return 1;
    }

    miniudp::Endpoint server;

    if (!miniudp::resolve_endpoint("127.0.0.1", 4000, server)) {
        std::cerr << "Failed to resolve server endpoint\n";
        return 1;
    }

    const char message[] = "hello udp";

    if (!sock.send(server, message, sizeof(message) - 1, &ec)) {
        std::cerr << "Send failed: " << ec.message() << "\n";
        return 1;
    }

    std::cout << "Sent: " << message << "\n";

    char buffer[1200];

    for (int i = 0; i < 100; ++i) {
        if (!sock.wait_readable(10)) {
            continue;
        }

        miniudp::Endpoint from;
        int received = 0;

        auto status = sock.receive(from, buffer, sizeof(buffer), received, &ec);

        if (status == miniudp::Socket::ReceiveStatus::Packet) {
            std::cout << "Echo received from " << from.to_string() << ": "
                      << std::string(buffer, received) << "\n";
            return 0;
        }

        if (status == miniudp::Socket::ReceiveStatus::Error) {
            std::cerr << "Receive error: " << ec.message() << "\n";
            return 1;
        }
    }

    std::cerr << "No echo received\n";
    return 1;
}