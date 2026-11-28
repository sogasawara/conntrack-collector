package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"conntrack-collector/internal/model"
	"conntrack-collector/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	subcmd := os.Args[1]
	fs := flag.NewFlagSet(subcmd, flag.ExitOnError)

	chAddr := fs.String("ch-addr", envOrDefault("CLICKHOUSE_ADDR", "127.0.0.1:9000"), "ClickHouse native address")
	chDB := fs.String("ch-db", envOrDefault("CLICKHOUSE_DB", "netflow"), "ClickHouse database")
	chUser := fs.String("ch-user", envOrDefault("CLICKHOUSE_USER", "netflow"), "ClickHouse username")
	chPass := fs.String("ch-pass", os.Getenv("CLICKHOUSE_PASSWORD"), "ClickHouse password")

	lastFlag := fs.String("last", "1h", "Relative lookback duration (e.g. 15m, 1h, 24h, 7d)")
	fromFlag := fs.String("from", "", "Start timestamp (RFC3339 or YYYY-MM-DD HH:MM:SS)")
	toFlag := fs.String("to", "", "End timestamp (RFC3339 or YYYY-MM-DD HH:MM:SS)")
	hostFlag := fs.String("host", "", "Filter by exporter host")
	verFlag := fs.String("version", "", "Filter by protocol version (ipfix, nfv9, nfv5)")
	ipFlag := fs.String("ip", "", "Filter by IP or CIDR (matches src, dst, and post-NAT IPs)")
	portFlag := fs.Int("port", 0, "Filter by port (matches src, dst, and post-NAT ports)")
	protoFlag := fs.String("proto", "", "Filter by L4 protocol (tcp, udp, icmp, or number)")
	natFlag := fs.Bool("nat", false, "Only show NAT-translated flows")
	limitFlag := fs.Int("limit", 50, "Maximum rows to display")
	formatFlag := fs.String("format", "table", "Output format: table, json, csv")

	if err := fs.Parse(os.Args[2:]); err != nil {
		os.Exit(1)
	}

	from, to, err := parseTimeWindow(*lastFlag, *fromFlag, *toFlag)
	if err != nil {
		log.Fatalf("Invalid time window: %v", err)
	}
	if *portFlag < 0 || *portFlag > 65535 {
		log.Fatalf("Invalid --port %d (must be 0-65535)", *portFlag)
	}
	switch *formatFlag {
	case "table", "json":
	case "csv":
		if subcmd != "query" && subcmd != "flows" {
			log.Fatalf("--format csv is only available for the query command")
		}
	default:
		log.Fatalf("Invalid --format %q (use table, json or csv)", *formatFlag)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := store.Open(ctx, store.Config{
		Addr:     *chAddr,
		Database: *chDB,
		Username: *chUser,
		Password: *chPass,
	})
	if err != nil {
		log.Fatalf("ClickHouse connection error: %v", err)
	}
	defer db.Close()

	filter := store.QueryFilter{
		From:            from,
		To:              to,
		Host:            *hostFlag,
		ProtocolVersion: *verFlag,
		IP:              *ipFlag,
		Port:            uint16(*portFlag),
		Proto:           *protoFlag,
		NATOnly:         *natFlag,
		Limit:           *limitFlag,
	}

	switch subcmd {
	case "hosts":
		hosts, err := db.ListHosts(ctx, from, to)
		if err != nil {
			log.Fatal(err)
		}
		outputHosts(hosts, *formatFlag)
	case "stats", "top":
		stats, err := db.GetStats(ctx, filter)
		if err != nil {
			log.Fatal(err)
		}
		outputStats(stats, *formatFlag)
	case "query", "flows":
		flows, err := db.QueryFlows(ctx, filter)
		if err != nil {
			log.Fatal(err)
		}
		outputFlows(flows, *formatFlag)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Usage: flowctl <hosts|stats|query> [flags]")
	fmt.Println("Examples:")
	fmt.Println("  flowctl hosts --last 24h")
	fmt.Println("  flowctl stats --host router --last 6h")
	fmt.Println("  flowctl query --ip 192.168.1.0/24 --port 443 --last 1h")
	fmt.Println("  flowctl query --nat --limit 25 --format json")
}

func parseTimeWindow(lastStr, fromStr, toStr string) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	to := now
	if toStr != "" {
		t, err := parseFlexibleTime(toStr)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		to = t
	}
	if fromStr != "" {
		f, err := parseFlexibleTime(fromStr)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		if f.After(to) {
			return time.Time{}, time.Time{}, fmt.Errorf("--from %s is after --to %s", fromStr, to.Format(time.RFC3339))
		}
		return f, to, nil
	}

	d, err := parseExtendedDuration(lastStr)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return to.Add(-d), to, nil
}

func parseFlexibleTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse time %q (use RFC3339 or YYYY-MM-DD HH:MM:SS)", s)
}

func parseExtendedDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

func outputHosts(hosts []store.HostSummary, format string) {
	if format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(hosts)
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "HOST\tEXPORTER IP\tPROTOCOLS\tFLOWS\tPACKETS\tBYTES\tLAST SEEN (LOCAL)")
	for _, h := range hosts {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n",
			h.Host, h.ExporterIP, strings.Join(h.ProtocolVersions, ","),
			h.FlowCount, h.TotalPackets, humanBytes(h.TotalBytes),
			h.LastSeen.Local().Format("2006-01-02 15:04:05"))
	}
	w.Flush()
}

func outputStats(s *store.StatsResponse, format string) {
	if format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(s)
		return
	}
	fmt.Printf("Window: %s -> %s\n", s.From.Local().Format("2006-01-02 15:04:05"), s.To.Local().Format("2006-01-02 15:04:05"))
	fmt.Printf("Totals: flows=%d  nat_flows=%d  packets=%d  bytes=%s\n\n",
		s.TotalFlows, s.NATFlows, s.TotalPackets, humanBytes(s.TotalBytes))

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TOP SRC IP\tFLOWS\tBYTES\t|\tTOP DST IP\tFLOWS\tBYTES\t|\tTOP DST PORT\tFLOWS\tBYTES")
	maxRows := max(len(s.TopSrcIPs), len(s.TopDstIPs), len(s.TopDstPorts))
	for i := 0; i < maxRows; i++ {
		var sIP, sFlows, sBytes string
		var dIP, dFlows, dBytes string
		var pName, pFlows, pBytes string
		if i < len(s.TopSrcIPs) {
			sIP = s.TopSrcIPs[i].IP
			sFlows = strconv.FormatUint(s.TopSrcIPs[i].Flows, 10)
			sBytes = humanBytes(s.TopSrcIPs[i].Bytes)
		}
		if i < len(s.TopDstIPs) {
			dIP = s.TopDstIPs[i].IP
			dFlows = strconv.FormatUint(s.TopDstIPs[i].Flows, 10)
			dBytes = humanBytes(s.TopDstIPs[i].Bytes)
		}
		if i < len(s.TopDstPorts) {
			pName = fmt.Sprintf("%d/%s", s.TopDstPorts[i].Port, s.TopDstPorts[i].Proto)
			pFlows = strconv.FormatUint(s.TopDstPorts[i].Flows, 10)
			pBytes = humanBytes(s.TopDstPorts[i].Bytes)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t|\t%s\t%s\t%s\t|\t%s\t%s\t%s\n",
			sIP, sFlows, sBytes, dIP, dFlows, dBytes, pName, pFlows, pBytes)
	}
	w.Flush()
}

func outputFlows(flows []model.Flow, format string) {
	switch format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(flows)
	case "csv":
		cw := csv.NewWriter(os.Stdout)
		cw.Write([]string{
			"flow_end", "host", "version", "proto", "src_ip", "src_port",
			"dst_ip", "dst_port", "has_nat", "post_nat_src_ip", "post_nat_src_port",
			"post_nat_dst_ip", "post_nat_dst_port", "packets", "bytes",
		})
		for _, f := range flows {
			cw.Write([]string{
				f.FlowEnd.Format(time.RFC3339), f.Host, f.ProtocolVersion, f.ProtoName,
				f.SrcIPStr, strconv.Itoa(int(f.SrcPort)),
				f.DstIPStr, strconv.Itoa(int(f.DstPort)),
				strconv.FormatBool(f.HasNAT),
				f.PostNATSrcIPStr, strconv.Itoa(int(f.PostNATSrcPort)),
				f.PostNATDstIPStr, strconv.Itoa(int(f.PostNATDstPort)),
				strconv.FormatUint(f.Packets, 10), strconv.FormatUint(f.Bytes, 10),
			})
		}
		cw.Flush()
	default:
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "FLOW END (LOCAL)\tHOST\tVER\tPROTO\tSOURCE\tDESTINATION\tNAT\tPKTS\tBYTES")
		for _, f := range flows {
			natCol := "-"
			if f.HasNAT {
				natCol = fmt.Sprintf("%s:%d -> %s:%d",
					f.PostNATSrcIPStr, f.PostNATSrcPort, f.PostNATDstIPStr, f.PostNATDstPort)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s:%d\t%s:%d\t%s\t%d\t%s\n",
				f.FlowEnd.Local().Format("01-02 15:04:05"),
				f.Host, f.ProtocolVersion, f.ProtoName,
				f.SrcIPStr, f.SrcPort,
				f.DstIPStr, f.DstPort,
				natCol, f.Packets, humanBytes(f.Bytes))
		}
		w.Flush()
	}
}

func humanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
