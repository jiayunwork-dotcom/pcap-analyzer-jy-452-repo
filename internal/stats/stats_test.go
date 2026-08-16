package stats

import (
	"testing"

	"pcap-analyzer/internal/pcap"
)

func flow(proto, src, dst string, sport, dport uint16) pcap.Flow {
	return pcap.Flow{Protocol: proto, SrcIP: src, DstIP: dst, SrcPort: sport, DstPort: dport}
}

func TestAggregator_AddAndCounts(t *testing.T) {
	a := New()
	a.Add(flow("TCP", "10.0.0.1", "10.0.0.2", 1111, 80), true)
	a.Add(flow("TCP", "10.0.0.1", "10.0.0.2", 2222, 80), true)
	a.Add(flow("UDP", "10.0.0.3", "10.0.0.2", 3333, 53), true)
	a.Add(flow("OTHER", "", "", 0, 0), false)

	if a.Packets() != 4 {
		t.Fatalf("expected 4 packets, got %d", a.Packets())
	}
	if a.ProtocolCounts()["TCP"] != 2 || a.ProtocolCounts()["UDP"] != 1 {
		t.Fatalf("unexpected protocol counts: %v", a.ProtocolCounts())
	}
	top := a.TopSourceIPs(5)
	if len(top) != 2 || top[0].Label != "10.0.0.1" {
		t.Fatalf("unexpected top source IPs: %v", top)
	}
}

func TestAggregator_TopPortsLimit(t *testing.T) {
	a := New()
	for i := 1; i <= 5; i++ {
		a.Add(flow("TCP", "10.0.0.1", "10.0.0.2", uint16(i), uint16(100+i)), true)
	}
	top := a.TopPorts(3)
	if len(top) != 3 {
		t.Fatalf("expected 3 ports, got %d", len(top))
	}
	// sorted descending by count (all equal here, tie-break by label asc)
	if top[0].Count != 1 {
		t.Fatalf("expected count 1, got %d", top[0].Count)
	}
}

func TestAggregator_NonIPPacketIgnored(t *testing.T) {
	a := New()
	a.Add(flow("OTHER", "", "", 0, 0), false)
	if len(a.ProtocolCounts()) != 0 {
		t.Fatalf("non-IP packet should not contribute to protocol counts")
	}
	if a.Packets() != 1 {
		t.Fatalf("non-IP packet still counts toward total")
	}
}
