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

func WritePCAP(writer io.Writer, packets [][]byte, start time.Time) error {
	global := make([]byte, 24)
	binary.LittleEndian.PutUint32(global[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(global[4:6], 2)
	binary.LittleEndian.PutUint16(global[6:8], 4)
	binary.LittleEndian.PutUint32(global[16:20], 65535)
	binary.LittleEndian.PutUint32(global[20:24], 1)
	if _, err := writer.Write(global); err != nil {
		return err
	}
	for index, packet := range packets {
		stamp := start.Add(time.Duration(index) * time.Millisecond)
		header := make([]byte, 16)
		binary.LittleEndian.PutUint32(header[0:4], uint32(stamp.Unix()))
		binary.LittleEndian.PutUint32(header[4:8], uint32(stamp.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(header[8:12], uint32(len(packet)))
		binary.LittleEndian.PutUint32(header[12:16], uint32(len(packet)))
		if _, err := writer.Write(header); err != nil {
			return err
		}
		if _, err := writer.Write(packet); err != nil {
			return err
		}
	}
	return nil
}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

# Log: capture.go loaded
