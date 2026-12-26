mininet::UdpSocket udp;

std::error_code ec;

// IPv4 client:
// udp.open(AF_INET, 0, true, true, &ec);

// IPv6 client:
udp.open(AF_INET6, 0, true, true, &ec);

mininet::Endpoint server;

// IPv4:
// mininet::resolve_endpoint("127.0.0.1", 4000, server, AF_INET, SOCK_DGRAM, &ec);

// IPv6:
mininet::resolve_endpoint("::1", 4000, server, AF_INET6, SOCK_DGRAM, &ec);

const char text[] = "hello udp";

mininet::udp_send_message(
    udp,
    server,
    text,
    sizeof(text) - 1,
    nullptr,
    &ec
);