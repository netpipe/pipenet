#include "mininet.hpp"


mininet::UdpSocket udp;

std::error_code ec;

// IPv4:
// udp.open(AF_INET, 4000, true, true, &ec);

// IPv6:
udp.open(AF_INET6, 4000, true, false, &ec);

if (!udp.is_open()) {
    std::cerr << "UDP open failed: " << ec.message() << "\n";
    return 1;
}

mininet::Endpoint from;
std::vector<uint8_t> message;

while (true) {
    auto status = mininet::udp_receive_message(
        udp,
        from,
        message,
        nullptr, // crypto
        65535,
        &ec
    );

    if (status == mininet::UdpSocket::ReceiveStatus::Packet) {
        std::cout << "UDP packet from " << from.to_string() << ": "
                  << std::string(message.begin(), message.end())
                  << "\n";

        // Echo back.
        mininet::udp_send_message(
            udp,
            from,
            message.data(),
            message.size(),
            nullptr,
            &ec
        );
    } else if (status == mininet::UdpSocket::ReceiveStatus::Error) {
        std::cerr << "UDP receive error: " << ec.message() << "\n";
    }
}