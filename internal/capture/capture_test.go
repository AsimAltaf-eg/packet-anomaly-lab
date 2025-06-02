// Section: core logic
package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestBuildPacketAndPCAP(t *testing.T) {
	packet, err := EthernetIPv4TCP(TCPPacket{Source: netip.MustParseAddr("10.0.0.1"), Destination: netip.MustParseAddr("10.0.0.2"), SourcePort: 40000, DestinationPort: 443, Sequence: 7, Flags: 0x02})
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) != 54 || binary.BigEndian.Uint16(packet[12:14]) != 0x0800 || packet[47] != 0x02 {
		t.Fatalf("unexpected packet: %x", packet)
	}
	var output bytes.Buffer
	if err := WritePCAP(&output, [][]byte{packet}, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if output.Len() != 24+16+54 {
		t.Fatalf("unexpected capture size %d", output.Len())
	}
}

func TestRejectsIPv6(t *testing.T) {
	_, err := EthernetIPv4TCP(TCPPacket{Source: netip.MustParseAddr("::1"), Destination: netip.MustParseAddr("10.0.0.2")})
	if err == nil {
		t.Fatal("IPv6 accepted by IPv4 encoder")
	}
}
