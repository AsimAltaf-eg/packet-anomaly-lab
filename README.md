# Packet Anomaly Lab

A dependency-free C++20 PCAP analyzer plus a Go traffic-fixture generator. It parses classic Ethernet/IPv4/TCP captures directly, detects SYN port scans and duplicate TCP segments, counts malformed records, and produces machine-readable JSON.

The project avoids `libpcap` deliberately: the parsing and boundary checks are visible code, while the generated fixture makes the result repeatable in CI.

## Run

Requirements: Go 1.24+, a C++20 compiler, and `make`.

```sh
make check
make demo
```

Analyze another classic PCAP file and set the number of unique SYN destination ports that triggers an alert:

```sh
./bin/packet-analyzer capture.pcap 20
```

The output is JSON, so it can feed `jq`, a log pipeline, or a small dashboard.

## Detectors

- **Port scan:** groups initial SYN packets by source and counts unique destination ports.
- **Retransmission signal:** detects a repeated source/destination/port/sequence tuple.
- **Malformed input:** rejects truncated records, oversized captures, invalid IPv4 headers, and truncated TCP headers without reading past buffers.

