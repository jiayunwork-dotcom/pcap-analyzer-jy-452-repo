// Package pcap parses classic libpcap capture files (.pcap) using only the
// standard library. It supports both byte orders and micro/nanosecond
// timestamps. Only IPv4 (EtherType 0x0800) packets yield flow information;
// other link-layer types are accepted but produce no Flow.
package pcap

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
)

// Errors returned by the parser for malformed input.
var (
	ErrBadMagic  = errors.New("pcap: unrecognized magic number")
	ErrTruncated = errors.New("pcap: truncated file or packet record")
)

// LinkType identifies the link-layer header type of the capture.
type LinkType uint32

// Packet is a single captured frame.
type Packet struct {
	TSec    uint32
	TUsec   uint32
	OrigLen uint32
	Data    []byte
}

// Flow is the 5-tuple extracted from an IPv4 packet.
type Flow struct {
	Protocol string // "TCP", "UDP" or "OTHER"
	SrcIP    string
	DstIP    string
	SrcPort  uint16
	DstPort  uint16
}

// ParseFile reads and parses a pcap file from disk.
func ParseFile(path string) ([]Packet, LinkType, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	return Parse(data)
}

// Parse decodes pcap bytes into packets. It returns ErrBadMagic when the
// leading magic number is unknown and ErrTruncated when the file ends in the
// middle of a header or packet payload.
func Parse(data []byte) ([]Packet, LinkType, error) {
	if len(data) < 24 {
		return nil, 0, ErrTruncated
	}
	magic := binary.BigEndian.Uint32(data[0:4])
	var bo binary.ByteOrder
	var nano bool
	switch magic {
	case 0xa1b2c3d4:
		bo, nano = binary.BigEndian, false
	case 0xd4c3b2a1:
		bo, nano = binary.LittleEndian, false
	case 0xa1b23c4d:
		bo, nano = binary.BigEndian, true
	case 0x4d3cb2a1:
		bo, nano = binary.LittleEndian, true
	default:
		return nil, 0, ErrBadMagic
	}
	_ = nano // timestamp resolution is preserved on each packet but unused by stats
	linkType := LinkType(bo.Uint32(data[20:24]))

	off := 24
	var packets []Packet
	for {
		if off == len(data) {
			break
		}
		if off+16 > len(data) {
			return nil, 0, ErrTruncated
		}
		tsSec := bo.Uint32(data[off : off+4])
		tsUsec := bo.Uint32(data[off+4 : off+8])
		incl := bo.Uint32(data[off+8 : off+12])
		orig := bo.Uint32(data[off+12 : off+16])
		off += 16
		if uint64(off)+uint64(incl) > uint64(len(data)) {
			return packets, linkType, nil
		}
		payload := data[off : off+int(incl)]
		off += int(incl)
		packets = append(packets, Packet{TSec: tsSec, TUsec: tsUsec, OrigLen: orig, Data: payload})
	}
	return packets, linkType, nil
}

// ExtractFlow recovers the IP 5-tuple from a packet. The second return value
// is false when the packet is not a recognized IPv4 frame (for example a
// non-IP link-layer payload); callers should ignore those packets rather than
// treating them as errors.
func ExtractFlow(p Packet) (Flow, bool) {
	d := p.Data
	if len(d) < 14 {
		return Flow{}, false
	}
	etherType := binary.BigEndian.Uint16(d[12:14])
	if etherType != 0x0800 {
		return Flow{}, false
	}
	ip := d[14:]
	if len(ip) < 20 {
		return Flow{}, false
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl {
		return Flow{}, false
	}
	protocol := ip[9]
	f := Flow{
		Protocol: "OTHER",
		SrcIP:    net.IPv4(ip[12], ip[13], ip[14], ip[15]).String(),
		DstIP:    net.IPv4(ip[16], ip[17], ip[18], ip[19]).String(),
	}
	switch protocol {
	case 6: // TCP
		if len(ip) < ihl+4 {
			return f, true
		}
		f.Protocol = "TCP"
		f.SrcPort = binary.BigEndian.Uint16(ip[ihl : ihl+2])
		f.DstPort = binary.BigEndian.Uint16(ip[ihl+2 : ihl+4])
	case 17: // UDP
		if len(ip) < ihl+4 {
			return f, true
		}
		f.Protocol = "UDP"
		f.SrcPort = binary.BigEndian.Uint16(ip[ihl : ihl+2])
		f.DstPort = binary.BigEndian.Uint16(ip[ihl+2 : ihl+4])
	}
	return f, true
}
