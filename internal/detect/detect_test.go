package detect

import (
	"testing"

	"pcap-analyzer/internal/pcap"
)

func flow(src, dst string, dport uint16) pcap.Flow {
	return pcap.Flow{Protocol: "TCP", SrcIP: src, DstIP: dst, DstPort: dport}
}

func TestDetectPortScan(t *testing.T) {
	var flows []pcap.Flow
	for p := uint16(1); p <= 11; p++ {
		flows = append(flows, flow("10.0.0.9", "10.0.0.1", p))
	}
	alerts := DetectPortScan(flows, DefaultConfig())
	if len(alerts) != 1 {
		t.Fatalf("expected 1 port-scan alert, got %d", len(alerts))
	}
	if alerts[0].Kind != "port-scan" || alerts[0].Count != 11 {
		t.Fatalf("unexpected alert: %+v", alerts[0])
	}
}

func TestDetectBruteForce(t *testing.T) {
	var flows []pcap.Flow
	for i := 0; i < 25; i++ {
		flows = append(flows, flow("10.0.0.9", "10.0.0.1", 22))
	}
	alerts := DetectBruteForce(flows, DefaultConfig())
	if len(alerts) != 1 {
		t.Fatalf("expected 1 brute-force alert, got %d", len(alerts))
	}
	if alerts[0].DstPort != 22 || alerts[0].Count != 25 {
		t.Fatalf("unexpected alert: %+v", alerts[0])
	}
}

func TestDetectNoFalsePositive(t *testing.T) {
	var flows []pcap.Flow
	flows = append(flows, flow("10.0.0.2", "10.0.0.1", 80))
	flows = append(flows, flow("10.0.0.3", "10.0.0.1", 443))
	flows = append(flows, flow("10.0.0.4", "10.0.0.1", 53))
	if a := DetectPortScan(flows, DefaultConfig()); len(a) != 0 {
		t.Fatalf("expected no port-scan alert, got %v", a)
	}
	if a := DetectBruteForce(flows, DefaultConfig()); len(a) != 0 {
		t.Fatalf("expected no brute-force alert, got %v", a)
	}
}

func TestDetectConfigThreshold(t *testing.T) {
	var flows []pcap.Flow
	for p := uint16(1); p <= 5; p++ {
		flows = append(flows, flow("10.0.0.9", "10.0.0.1", p))
	}
	// raise threshold above 5 -> no alert
	cfg := Config{PortScanPorts: 10}
	if a := DetectPortScan(flows, cfg); len(a) != 0 {
		t.Fatalf("expected no alert with higher threshold, got %v", a)
	}
}
