package capture

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"time"
)

type TCPPacket struct {
	Source, Destination         netip.Addr
	SourcePort, DestinationPort uint16
	Sequence                    uint32
	Flags                       byte
	Payload                     []byte
}

func EthernetIPv4TCP(packet TCPPacket) ([]byte, error) {
	if !packet.Source.Is4() || !packet.Destination.Is4() {
		return nil, errors.New("source and destination must be IPv4")
	}
	result := make([]byte, 14+20+20+len(packet.Payload))
	copy(result[0:6], []byte{0x02, 0, 0, 0, 0, 2})
	copy(result[6:12], []byte{0x02, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(result[12:14], 0x0800)
	ip := result[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(packet.Payload)))
	ip[6] = 0x40
	ip[8] = 64
	ip[9] = 6
	source, destination := packet.Source.As4(), packet.Destination.As4()
	copy(ip[12:16], source[:])
	copy(ip[16:20], destination[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	tcp := result[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], packet.SourcePort)
	binary.BigEndian.PutUint16(tcp[2:4], packet.DestinationPort)
	binary.BigEndian.PutUint32(tcp[4:8], packet.Sequence)
	tcp[12] = 5 << 4
	tcp[13] = packet.Flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(result[54:], packet.Payload)
	pseudo := make([]byte, 12+len(tcp)+len(packet.Payload))
	copy(pseudo[0:4], source[:])
	copy(pseudo[4:8], destination[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)+len(packet.Payload)))
	copy(pseudo[12:], result[34:])
	binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo))
	return result, nil
}

