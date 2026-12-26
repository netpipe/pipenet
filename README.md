c++ -std=c++17 -O2 -Wall -Wextra main.cpp -DMININET_USE_LIBSODIUM -lsodium -o demo



c++ -std=c++17 main.cpp -DMININET_USE_LIBSODIUM \
    -I/opt/homebrew/include \
    -L/opt/homebrew/lib \
    -lsodium -o demo

TCP;
UDP;
IPv4/IPv6;
nonblocking sockets;
message framing;
optional crypto hook;
simple cross-platform code.


It is good for:
authenticated messages
pre-shared key setups
LAN/private protocols
custom game protocols where both sides already know a secret key
It does not provide:
handshake
key exchange
forward secrecy
connection authentication
replay protection
certificate validation
TLS/DTLS semantics
For production internet security, prefer:
TLS for TCP:
OpenSSL
mbedTLS
Schannel / Secure Transport / platform TLS
DTLS or netcode.io for UDP:
OpenSSL DTLS
mbedTLS DTLS
netcode.io
GameNetworkingSockets


If you later need extremely high UDP throughput, you might optimize with:
larger socket receive buffers;
batched receives;
platform-specific APIs;
dedicated receive thread;
lockfree queues.
