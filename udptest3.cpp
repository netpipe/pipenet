#include "mininet.hpp"

#include <iostream>
#include <string>
#include <vector>
#include <system_error>

int main(int argc, char** argv) {
    std::error_code ec;
    mininet::UdpSocket udp;

    // Set this to false if IPv6 is not available on your machine/network.
    const bool use_ipv6 = true;

    // ---------------------------------------------------------------
    // Server mode:
    //
    //   ./udptest server
    //
    // ---------------------------------------------------------------
    if (argc > 1 && std::string(argv[1]) == "server") {
        if (use_ipv6) {
            // IPv6 server.
            //
            // ipv6_only = false attempts dual-stack behavior.
            if (!udp.open(AF_INET6, 4000, true, false, &ec)) {
                std::cerr << "Failed to open IPv6 UDP socket: "
                          << ec.message() << "\n";
                return 1;
            }
        } else {
            // IPv4 server.
            if (!udp.open(AF_INET, 4000, true, true, &ec)) {
                std::cerr << "Failed to open IPv4 UDP socket: "
                          << ec.message() << "\n";
                return 1;
            }
        }

        auto local = udp.local_endpoint(&ec);
        std::cout << "UDP server listening on "
                  << local.to_string() << "\n";

        mininet::Endpoint from;
        std::vector<uint8_t> message;

        while (true) {
            auto status = mininet::udp_receive_message(
                udp,
                from,
                message,
                nullptr,   // no crypto
                65535,
                &ec
            );

            if (status == mininet::UdpSocket::ReceiveStatus::Packet) {
                std::cout << "Received "
                          << message.size()
                          << " bytes from "
                          << from.to_string()
                          << ": "
                          << std::string(
                                 reinterpret_cast<const char*>(message.data()),
                                 message.size()
                             )
                          << "\n";

                // Echo it back.
                if (!mininet::udp_send_message(
                        udp,
                        from,
                        message.data(),
                        message.size(),
                        nullptr,
                        &ec
                    )) {
                    std::cerr << "Failed to echo packet: "
                              << ec.message() << "\n";
                }
            } else if (status == mininet::UdpSocket::ReceiveStatus::Error) {
                std::cerr << "UDP receive error: "
                          << ec.message() << "\n";
            }
        }
    }

    // ---------------------------------------------------------------
    // Client mode:
    //
    //   ./udptest
    //
    // ---------------------------------------------------------------

    if (use_ipv6) {
        // IPv6 client.
        if (!udp.open(AF_INET6, 0, true, true, &ec)) {
            std::cerr << "Failed to open IPv6 client UDP socket: "
                      << ec.message() << "\n";
            return 1;
        }
    } else {
        // IPv4 client.
        if (!udp.open(AF_INET, 0, true, true, &ec)) {
            std::cerr << "Failed to open IPv4 client UDP socket: "
                      << ec.message() << "\n";
            return 1;
        }
    }

    mininet::Endpoint server;

    if (use_ipv6) {
        if (!mininet::make_endpoint("::1", 4000, server, AF_INET6, &ec)) {
            std::cerr << "Failed to make IPv6 endpoint: "
                      << ec.message() << "\n";
            return 1;
        }
    } else {
        if (!mininet::make_endpoint("127.0.0.1", 4000, server, AF_INET, &ec)) {
            std::cerr << "Failed to make IPv4 endpoint: "
                      << ec.message() << "\n";
            return 1;
        }
    }

    const std::string text = "hello udp";

    if (!mininet::udp_send_message(
            udp,
            server,
            text.data(),
            text.size(),
            nullptr,
            &ec
        )) {
        std::cerr << "Failed to send UDP packet: "
                  << ec.message() << "\n";
        return 1;
    }

    std::cout << "Sent "
              << text.size()
              << " bytes to "
              << server.to_string()
              << "\n";

    // Wait briefly for echo.
    for (int i = 0; i < 100; ++i) {
        if (!udp.wait_readable(10, &ec)) {
            continue;
        }

        mininet::Endpoint from;
        std::vector<uint8_t> reply;

        auto status = mininet::udp_receive_message(
            udp,
            from,
            reply,
            nullptr,
            65535,
            &ec
        );

        if (status == mininet::UdpSocket::ReceiveStatus::Packet) {
            std::cout << "Echo received from "
                      << from.to_string()
                      << ": "
                      << std::string(
                             reinterpret_cast<const char*>(reply.data()),
                             reply.size()
                         )
                      << "\n";
            return 0;
        }

        if (status == mininet::UdpSocket::ReceiveStatus::Error) {
            std::cerr << "UDP receive error: "
                      << ec.message() << "\n";
            return 1;
        }
    }

    std::cerr << "No echo received.\n";
    return 1;
}