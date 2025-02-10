CXX ?= c++
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -pedantic -O2

.PHONY: build generate demo test check clean

build:
	mkdir -p bin
	$(CXX) $(CXXFLAGS) analyzer/analyzer.cpp -o bin/packet-analyzer
	go build -o bin/pcapgen ./cmd/pcapgen

generate:
	go run ./cmd/pcapgen

demo: build
	./scripts/demo.sh

test: build
	go test -race ./...
	./bin/pcapgen -out sample/demo.pcap
	./bin/packet-analyzer sample/demo.pcap 6 > bin/report.json
	grep -q '"type":"port_scan"' bin/report.json
	grep -q '"retransmissions": 1' bin/report.json

check: test
	go vet ./...

clean:
	rm -rf bin sample

# Log: Makefile loaded
