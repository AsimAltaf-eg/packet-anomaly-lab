#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

static uint16_t be16(const uint8_t *p) { return static_cast<uint16_t>((p[0] << 8u) | p[1]); }
static uint32_t be32(const uint8_t *p) { return (static_cast<uint32_t>(p[0]) << 24u) | (static_cast<uint32_t>(p[1]) << 16u) | (static_cast<uint32_t>(p[2]) << 8u) | p[3]; }
static uint32_t le32(const uint8_t *p) { return p[0] | (static_cast<uint32_t>(p[1]) << 8u) | (static_cast<uint32_t>(p[2]) << 16u) | (static_cast<uint32_t>(p[3]) << 24u); }
static uint32_t swapped32(const uint8_t *p) { return be32(p); }
static std::string ip(const uint8_t *p) { std::ostringstream out; out << unsigned(p[0]) << '.' << unsigned(p[1]) << '.' << unsigned(p[2]) << '.' << unsigned(p[3]); return out.str(); }

struct Result {
    uint64_t packets = 0;
    uint64_t tcp_packets = 0;
    uint64_t malformed = 0;
    uint64_t retransmissions = 0;
    std::unordered_map<std::string, std::set<uint16_t>> syn_ports;
};

static void inspect(const std::vector<uint8_t> &packet, Result &result,
                    std::unordered_set<std::string> &segments) {
    if (packet.size() < 14 || be16(packet.data() + 12) != 0x0800) return;
    const uint8_t *network = packet.data() + 14;
    size_t available = packet.size() - 14;
    if (available < 20 || (network[0] >> 4u) != 4) { result.malformed++; return; }
    size_t ip_header = static_cast<size_t>(network[0] & 0x0fu) * 4u;
    if (ip_header < 20 || available < ip_header + 20 || network[9] != 6) { if (network[9] == 6) result.malformed++; return; }
    const uint8_t *tcp = network + ip_header;
    std::string source = ip(network + 12), destination = ip(network + 16);
    uint16_t source_port = be16(tcp), destination_port = be16(tcp + 2);
    uint32_t sequence = be32(tcp + 4);
    uint8_t flags = tcp[13];
    result.tcp_packets++;
    if ((flags & 0x02u) != 0 && (flags & 0x10u) == 0) result.syn_ports[source].insert(destination_port);
    std::string key = source + '|' + destination + '|' + std::to_string(source_port) + '|' + std::to_string(destination_port) + '|' + std::to_string(sequence);
    if (!segments.insert(key).second) result.retransmissions++;
}

