// Package detect implements lightweight intrusion heuristics over a slice of
// flows: port scanning and credential brute-forcing.
package detect

import "pcap-analyzer/internal/pcap"

// Alert describes a suspected anomaly.
type Alert struct {
	Kind    string // "port-scan" or "brute-force"
	SrcIP   string
	DstIP   string
	DstPort uint16
	Count   int
	Detail  string
}

// Config tunes the detection thresholds.
type Config struct {
	// PortScanPorts: distinct destination ports from one src->dst pair that
	// triggers a port-scan alert.
	PortScanPorts int
	// BruteForceConns: connection count to one dst:port from one src that
	// triggers a brute-force alert.
	BruteForceConns int
}

// DefaultConfig returns sane thresholds for small captures.
func DefaultConfig() Config {
	return Config{PortScanPorts: 10, BruteForceConns: 20}
}

// DetectPortScan flags source IPs that touch many distinct destination ports
// on the same target host. It returns at most one alert per (src,dst) pair.
func DetectPortScan(flows []pcap.Flow, cfg Config) []Alert {
	if cfg.PortScanPorts <= 0 {
		cfg.PortScanPorts = DefaultConfig().PortScanPorts
	}
	type pair struct {
		ports map[uint16]struct{}
	}
	byPair := make(map[string]*pair)
	for _, f := range flows {
		if f.Protocol == "OTHER" {
			continue
		}
		key := f.SrcIP + "->" + f.DstIP
		p, ok := byPair[key]
		if !ok {
			p = &pair{ports: make(map[uint16]struct{})}
			byPair[key] = p
		}
		p.ports[f.DstPort] = struct{}{}
	}
	var alerts []Alert
	for key, p := range byPair {
		if len(p.ports) < cfg.PortScanPorts {
			continue
		}
		var src, dst string
		for i := 0; i < len(key); i++ {
			if key[i:i+2] == "->" {
				src, dst = key[:i], key[i+2:]
				break
			}
		}
		alerts = append(alerts, Alert{
			Kind:   "port-scan",
			SrcIP:  src,
			DstIP:  dst,
			Count:  len(p.ports),
			Detail: "scanned distinct ports",
		})
	}
	return alerts
}

// DetectBruteForce flags source IPs that open many connections to the same
// destination port (e.g. SSH/3389/DB logins).
func DetectBruteForce(flows []pcap.Flow, cfg Config) []Alert {
	if cfg.BruteForceConns <= 0 {
		cfg.BruteForceConns = DefaultConfig().BruteForceConns
	}
	counts := make(map[string]int)
	ports := make(map[string]uint16)
	for _, f := range flows {
		if f.Protocol == "OTHER" {
			continue
		}
		key := f.SrcIP + "->" + f.DstIP + ":" + itoa(int(f.DstPort))
		counts[key]++
		ports[key] = f.DstPort
	}
	var alerts []Alert
	for key, c := range counts {
		if c < cfg.BruteForceConns {
			continue
		}
		var src, dst string
		for i := 0; i < len(key); i++ {
			if key[i:i+2] == "->" {
				src = key[:i]
				rest := key[i+2:]
				for j := 0; j < len(rest); j++ {
					if rest[j] == ':' {
						dst = rest[:j]
						break
					}
				}
				break
			}
		}
		alerts = append(alerts, Alert{
			Kind:    "brute-force",
			SrcIP:   src,
			DstIP:   dst,
			DstPort: ports[key],
			Count:   c,
			Detail:  "repeated connections to same service",
		})
	}
	return alerts
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
