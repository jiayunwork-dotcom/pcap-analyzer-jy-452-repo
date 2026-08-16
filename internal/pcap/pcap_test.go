package pcap

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// buildPcap assembles a classic pcap byte buffer with the supplied link-layer
// payloads (each a full frame such as Ethernet+IPv4+TCP).
func buildPcap(t *testing.T, le bool, payloads [][]byte) []byte {
	t.Helper()
	magic := uint32(0xa1b2c3d4)
	var bo binary.ByteOrder = binary.BigEndian
	if le {
		magic = 0xd4c3b2a1
		bo = binary.LittleEndian
	}
	buf := make([]byte, 0, 64)
	var tmp [4]byte
	var t2 [2]byte
	// magic is always stored big-endian; Parse reads it big-endian to detect
	// byte order, then uses `bo` for everything else.
	binary.BigEndian.PutUint32(tmp[:], magic)
	buf = append(buf, tmp[:]...)
	putU32 := func(v uint32) {
		bo.PutUint32(tmp[:], v)
		buf = append(buf, tmp[:]...)
	}
	putU16 := func(v uint16) {
		bo.PutUint16(t2[:], v)
		buf = append(buf, t2[:]...)
	}
	putU16(2) // version major
	putU16(4) // version minor
	putU32(0) // thiszone
	putU32(0) // sigfigs
	putU32(65535)
	putU32(1) // link type Ethernet
	for _, p := range payloads {
		putU32(0)        // ts_sec
		putU32(0)        // ts_usec
		putU32(uint32(len(p))) // incl_len
		putU32(uint32(len(p))) // orig_len
		buf = append(buf, p...)
	}
	return buf
}

func ethIPv4TCP(srcIP [4]byte, dstIP [4]byte, srcPort, dstPort uint16) []byte {
	frame := make([]byte, 14+20+20)
	// Ethernet
	frame[12] = 0x08
	frame[13] = 0x00
	// IPv4
	frame[14] = 0x45
	binary.BigEndian.PutUint16(frame[16:18], 40) // total length
	frame[23] = 6                                  // protocol TCP
	copy(frame[26:30], srcIP[:])
	copy(frame[30:34], dstIP[:])
	// TCP
	binary.BigEndian.PutUint16(frame[34:36], srcPort)
	binary.BigEndian.PutUint16(frame[36:38], dstPort)
	frame[46] = 0x50 // data offset
	return frame
}

func TestParseFile_BadMagic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.pcap")
	if err := os.WriteFile(p, make([]byte, 24), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := ParseFile(p)
	if err != ErrBadMagic {
		t.Fatalf("expected ErrBadMagic, got %v", err)
	}
}

func TestParseFile_TruncatedPacket(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "trunc.pcap")
	// global header + packet header claiming 10 bytes of payload but only 5 present
	gh := make([]byte, 24)
	binary.BigEndian.PutUint32(gh[0:4], 0xa1b2c3d4)
	ph := make([]byte, 16)
	binary.BigEndian.PutUint32(ph[8:12], 10) // incl_len = 10
	body := append(append([]byte{}, gh...), ph...)
	body = append(body, make([]byte, 5)...)
	if err := os.WriteFile(p, body, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := ParseFile(p)
	if err != ErrTruncated {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
}

func TestParse_ValidLittleEndian(t *testing.T) {
	payload := ethIPv4TCP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 12345, 80)
	data := buildPcap(t, true, [][]byte{payload})
	packets, lt, err := Parse(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if lt != 1 {
		t.Fatalf("expected link type 1, got %d", lt)
	}
	if len(packets) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(packets))
	}
	f, ok := ExtractFlow(packets[0])
	if !ok {
		t.Fatal("expected flow to be extractable")
	}
	if f.Protocol != "TCP" || f.SrcPort != 12345 || f.DstPort != 80 {
		t.Fatalf("unexpected flow: %+v", f)
	}
	if f.SrcIP != "10.0.0.1" || f.DstIP != "10.0.0.2" {
		t.Fatalf("unexpected IPs: %+v", f)
	}
}

func TestExtractFlow_NonIPv4(t *testing.T) {
	// Ethernet frame with EtherType 0x0806 (ARP) instead of IPv4
	frame := make([]byte, 14+20)
	frame[12] = 0x08
	frame[13] = 0x06
	_, ok := ExtractFlow(Packet{Data: frame})
	if ok {
		t.Fatal("expected ok=false for non-IPv4 frame")
	}
}
