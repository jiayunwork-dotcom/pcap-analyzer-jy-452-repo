// Package stats aggregates flow-level metrics from parsed packets.
package stats

import "sort"

import "pcap-analyzer/internal/pcap"

// Item is a single (label, count) pair used for Top-N rankings.
type Item struct {
	Label string
	Count int
}

// Aggregator accumulates protocol / IP / port distributions.
type Aggregator struct {
	packets int
	proto   map[string]int
	srcIP   map[string]int
	dstIP   map[string]int
	port    map[uint16]int
}

// New returns an empty Aggregator.
func New() *Aggregator {
	return &Aggregator{
		proto: make(map[string]int),
		srcIP: make(map[string]int),
		dstIP: make(map[string]int),
		port:  make(map[uint16]int),
	}
}

// Add folds one flow into the aggregates. Non-IP packets (ok == false) are
// counted as total packets but contribute nothing to the breakdowns.
func (a *Aggregator) Add(f pcap.Flow, ok bool) {
	a.packets++
	if !ok {
		return
	}
	a.proto[f.Protocol]++
	a.srcIP[f.SrcIP]++
	a.dstIP[f.DstIP]++
	if f.Protocol == "TCP" || f.Protocol == "UDP" {
		a.port[f.DstPort]++
	}
}

// Packets returns the total number of frames seen.
func (a *Aggregator) Packets() int { return a.packets }

// ProtocolCounts returns protocol -> packet count.
func (a *Aggregator) ProtocolCounts() map[string]int { return a.proto }

// ProtocolCountsSorted returns protocols ranked by descending count.
func (a *Aggregator) ProtocolCountsSorted() []Item { return topN(a.proto, 0) }

func topN(m map[string]int, n int) []Item {
	items := make([]Item, 0, len(m))
	for k, v := range m {
		items = append(items, Item{Label: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Label < items[j].Label
	})
	if n > 0 && len(items) > n {
		items = items[:n]
	}
	return items
}

func topPorts(m map[uint16]int, n int) []Item {
	items := make([]Item, 0, len(m))
	for k, v := range m {
		items = append(items, Item{Label: itoa(int(k)), Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Label < items[j].Label
	})
	if n > 0 && len(items) > n {
		items = items[:n]
	}
	return items
}

// TopSourceIPs returns the n most active source IPs (n<=0 means all).
func (a *Aggregator) TopSourceIPs(n int) []Item { return topN(a.srcIP, n) }

// TopDestIPs returns the n most targeted destination IPs.
func (a *Aggregator) TopDestIPs(n int) []Item { return topN(a.dstIP, n) }

// TopPorts returns the n most hit destination ports.
func (a *Aggregator) TopPorts(n int) []Item { return topPorts(a.port, n) }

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
