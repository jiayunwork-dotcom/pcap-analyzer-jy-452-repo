// Command pcap-analyzer is an offline network capture analyzer and intrusion
// detector. See README.md for usage.
package main

import (
	"fmt"
	"os"

	"pcap-analyzer/internal/detect"
	"pcap-analyzer/internal/pcap"
	"pcap-analyzer/internal/stats"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: pcap-analyzer <analyze|detect|all> <file.pcap>")
	fmt.Fprintln(os.Stderr, "  analyze  print traffic statistics")
	fmt.Fprintln(os.Stderr, "  detect   print suspected anomalies")
	fmt.Fprintln(os.Stderr, "  all      print both")
}

func main() {
	if len(os.Args) < 3 {
		usage()
		os.Exit(2)
	}
	cmd, path := os.Args[1], os.Args[2]

	packets, _, err := pcap.ParseFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	agg := stats.New()
	var flows []pcap.Flow
	for _, p := range packets {
		f, ok := pcap.ExtractFlow(p)
		agg.Add(f, ok)
		if ok {
			flows = append(flows, f)
		}
	}

	switch cmd {
	case "analyze":
		printStats(agg)
	case "detect":
		printAlerts(flows)
	case "all":
		printStats(agg)
		fmt.Println()
		printAlerts(flows)
	default:
		usage()
		os.Exit(2)
	}
}

func printStats(agg *stats.Aggregator) {
	fmt.Printf("packets: %d\n", agg.Packets())
	fmt.Println("protocols:")
	for _, it := range agg.ProtocolCountsSorted() {
		fmt.Printf("  %-6s %d\n", it.Label, it.Count)
	}
	fmt.Println("top source IPs:")
	for _, it := range agg.TopSourceIPs(5) {
		fmt.Printf("  %-16s %d\n", it.Label, it.Count)
	}
	fmt.Println("top destination ports:")
	for _, it := range agg.TopPorts(5) {
		fmt.Printf("  %-6s %d\n", it.Label, it.Count)
	}
}

func printAlerts(flows []pcap.Flow) {
	cfg := detect.DefaultConfig()
	alerts := append(detect.DetectPortScan(flows, cfg), detect.DetectBruteForce(flows, cfg)...)
	if len(alerts) == 0 {
		fmt.Println("no anomalies detected")
		return
	}
	for _, a := range alerts {
		fmt.Printf("[%s] %s -> %s", a.Kind, a.SrcIP, a.DstIP)
		if a.DstPort != 0 {
			fmt.Printf(":%d", a.DstPort)
		}
		fmt.Printf(" (count=%d, %s)\n", a.Count, a.Detail)
	}
}
