# Packet Anomaly Lab

A dependency-free C++20 PCAP analyzer plus a Go traffic-fixture generator. It parses classic Ethernet/IPv4/TCP captures directly, detects SYN port scans and duplicate TCP segments, counts malformed records, and produces machine-readable JSON.

The project avoids `libpcap` deliberately: the parsing and boundary checks are visible code, while the generated fixture makes the result repeatable in CI.

## Run

Requirements: Go 1.24+, a C++20 compiler, and `make`.

```sh
make check
make demo
```

