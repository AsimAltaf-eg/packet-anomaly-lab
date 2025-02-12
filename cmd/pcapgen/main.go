package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/AsimAltaf-eg/packet-anomaly-lab/internal/capture"
)

func main() {
	path := flag.String("out", "sample/demo.pcap", "output PCAP path")
	flag.Parse()
	attacker := netip.MustParseAddr("10.0.0.9")
	server := netip.MustParseAddr("10.0.0.20")
	client := netip.MustParseAddr("10.0.0.8")
	var packets [][]byte
	add := func(spec capture.TCPPacket) {
		packet, err := capture.EthernetIPv4TCP(spec)
		if err != nil {
			fail(err)
		}
		packets = append(packets, packet)
	}
	for port := uint16(20); port < 28; port++ {
		add(capture.TCPPacket{Source: attacker, Destination: server, SourcePort: 50000 + port, DestinationPort: port, Sequence: 100, Flags: 0x02})
	}
	normal := capture.TCPPacket{Source: client, Destination: server, SourcePort: 41000, DestinationPort: 443, Sequence: 9001, Flags: 0x18, Payload: []byte("request")}
	add(normal)
	add(normal)
	add(capture.TCPPacket{Source: server, Destination: client, SourcePort: 443, DestinationPort: 41000, Sequence: 12000, Flags: 0x18, Payload: []byte("response")})
	if err := os.MkdirAll("sample", 0o750); err != nil {
		fail(err)
	}
	file, err := os.Create(*path)
	if err != nil {
		fail(err)
	}
	if err := capture.WritePCAP(file, packets, time.Date(2026, 7, 17, 8, 0, 0, 0, time.UTC)); err != nil {
		file.Close()
		fail(err)
	}
	if err := file.Close(); err != nil {
		fail(err)
	}
	fmt.Printf("wrote %d packets to %s\n", len(packets), *path)
}
func fail(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
