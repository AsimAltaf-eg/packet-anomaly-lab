#!/usr/bin/env sh
set -eu

go run ./cmd/pcapgen
./bin/packet-analyzer sample/demo.pcap 6
