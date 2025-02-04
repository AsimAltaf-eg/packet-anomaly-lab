CXX ?= c++
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -pedantic -O2

.PHONY: build generate demo test check clean

build:
	mkdir -p bin
	$(CXX) $(CXXFLAGS) analyzer/analyzer.cpp -o bin/packet-analyzer
	go build -o bin/pcapgen ./cmd/pcapgen

generate:
	go run ./cmd/pcapgen

