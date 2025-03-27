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

