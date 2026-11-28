package store

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"conntrack-collector/internal/model"
)

// These tests need a real ClickHouse server and are skipped unless
// CLICKHOUSE_TEST_ADDR is set (host:port of the native protocol), with
// CLICKHOUSE_TEST_USER / CLICKHOUSE_TEST_PASSWORD for a user allowed to
// create and drop databases. Each test works in its own throwaway database.
func integrationConfig(t *testing.T) Config {
	t.Helper()
	addr := os.Getenv("CLICKHOUSE_TEST_ADDR")
	if addr == "" {
		t.Skip("CLICKHOUSE_TEST_ADDR not set")
	}
	user := os.Getenv("CLICKHOUSE_TEST_USER")
	if user == "" {
		user = "default"
	}
	return Config{
		Addr:     addr,
		Username: user,
		Password: os.Getenv("CLICKHOUSE_TEST_PASSWORD"),
		Database: fmt.Sprintf("cc_test_%d", time.Now().UnixNano()),
	}
}

func openTestStore(t *testing.T) (*Store, context.Context) {
	t.Helper()
	cfg := integrationConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	s, err := OpenAndInit(ctx, cfg)
	if err != nil {
		t.Fatalf("OpenAndInit: %v", err)
	}
	t.Cleanup(func() {
		s.conn.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+cfg.Database+"`")
		s.Close()
	})
	return s, ctx
}

func ip(s string) net.IP { return model.NormalizeIPv6(net.ParseIP(s)) }

// testFlows is a small fixed data set ending at base: three plain IPv4 flows,
// one NAT-translated flow and one IPv6 flow, from two exporters.
func testFlows(base time.Time) []model.Flow {
	mk := func(ago time.Duration, host, ver, src, dst string, sport, dport uint16, proto uint8, pkts, bytes uint64) model.Flow {
		end := base.Add(-ago)
		return model.Flow{
			ReceivedAt: base, FlowStart: end.Add(-time.Second), FlowEnd: end,
			ExporterIP: ip("192.0.2.1"), Host: host, ProtocolVersion: ver, IPVersion: 4,
			SrcIP: ip(src), DstIP: ip(dst), SrcPort: sport, DstPort: dport,
			PostNATSrcIP: net.IPv6zero, PostNATDstIP: net.IPv6zero, NextHop: net.IPv6zero,
			Proto: proto, Packets: pkts, Bytes: bytes,
		}
	}
	flows := []model.Flow{
		mk(10*time.Second, "router", "ipfix", "192.168.1.10", "93.184.216.34", 50001, 443, 6, 10, 1000),
		mk(70*time.Second, "router", "ipfix", "192.168.1.11", "93.184.216.34", 50002, 443, 6, 20, 2000),
		mk(130*time.Second, "router", "nfv9", "192.168.2.5", "8.8.8.8", 50003, 53, 17, 1, 100),
		mk(190*time.Second, "switch", "nfv5", "10.1.1.1", "10.2.2.2", 50004, 22, 6, 5, 500),
		mk(250*time.Second, "switch", "ipfix", "2001:db8:1::5", "2001:db8:2::9", 50005, 443, 6, 4, 400),
	}
	// NAT-translated: 192.168.1.10:50001 leaves as 203.0.113.7:61001.
	flows[0].PostNATSrcIP = ip("203.0.113.7")
	flows[0].PostNATDstIP = ip("93.184.216.34")
	flows[0].PostNATSrcPort = 61001
	flows[0].PostNATDstPort = 443
	flows[0].HasNAT = true
	flows[4].IPVersion = 6
	return flows
}

func TestIntegrationBootstrapCreatesDatabase(t *testing.T) {
	cfg := integrationConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// The database does not exist yet: a plain Open must fail in the way
	// OpenAndInit recognises.
	if _, err := Open(ctx, cfg); !isUnknownDatabase(err) {
		t.Fatalf("Open on a missing database: err = %v, want UNKNOWN_DATABASE", err)
	}

	s, err := OpenAndInit(ctx, cfg)
	if err != nil {
		t.Fatalf("OpenAndInit: %v", err)
	}
	defer func() {
		s.conn.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+cfg.Database+"`")
		s.Close()
	}()

	var tables uint64
	if err := s.conn.QueryRow(ctx, "SELECT count() FROM system.tables WHERE database = ? AND name IN ('flows', 'flows_1m', 'flows_1m_mv')", cfg.Database).Scan(&tables); err != nil || tables != 3 {
		t.Fatalf("expected flows, flows_1m and flows_1m_mv in %s, found %d (err=%v)", cfg.Database, tables, err)
	}

	// Running it again against an initialised database is a no-op.
	s2, err := OpenAndInit(ctx, cfg)
	if err != nil {
		t.Fatalf("second OpenAndInit: %v", err)
	}
	s2.Close()
}

func TestIntegrationQueryFlows(t *testing.T) {
	s, ctx := openTestStore(t)
	base := time.Now().UTC().Truncate(time.Millisecond)
	if err := s.InsertFlows(ctx, testFlows(base)); err != nil {
		t.Fatalf("InsertFlows: %v", err)
	}
	window := QueryFilter{From: base.Add(-time.Hour), To: base.Add(time.Minute)}

	cases := []struct {
		name   string
		mod    func(*QueryFilter)
		wantN  int
		wantIP string // source of the newest match
	}{
		{"no filter", func(f *QueryFilter) {}, 5, "192.168.1.10"},
		{"exact IPv4", func(f *QueryFilter) { f.IP = "192.168.1.11" }, 1, "192.168.1.11"},
		{"IPv4 as destination", func(f *QueryFilter) { f.IP = "93.184.216.34" }, 2, "192.168.1.10"},
		{"IPv4 /24", func(f *QueryFilter) { f.IP = "192.168.1.0/24" }, 2, "192.168.1.10"},
		{"IPv4 /16", func(f *QueryFilter) { f.IP = "192.168.0.0/16" }, 3, "192.168.1.10"},
		{"IPv4 /0 excludes IPv6", func(f *QueryFilter) { f.IP = "0.0.0.0/0" }, 4, "192.168.1.10"},
		{"post-NAT address", func(f *QueryFilter) { f.IP = "203.0.113.7" }, 1, "192.168.1.10"},
		{"post-NAT CIDR", func(f *QueryFilter) { f.IP = "203.0.113.0/24" }, 1, "192.168.1.10"},
		{"exact IPv6", func(f *QueryFilter) { f.IP = "2001:db8:1::5" }, 1, "2001:db8:1::5"},
		{"IPv6 /32", func(f *QueryFilter) { f.IP = "2001:db8::/32" }, 1, "2001:db8:1::5"},
		{"no match", func(f *QueryFilter) { f.IP = "172.16.0.0/12" }, 0, ""},
		{"port", func(f *QueryFilter) { f.Port = 443 }, 3, "192.168.1.10"},
		{"post-NAT port", func(f *QueryFilter) { f.Port = 61001 }, 1, "192.168.1.10"},
		{"proto", func(f *QueryFilter) { f.Proto = "udp" }, 1, "192.168.2.5"},
		{"host", func(f *QueryFilter) { f.Host = "switch" }, 2, "10.1.1.1"},
		{"version", func(f *QueryFilter) { f.ProtocolVersion = "nfv5" }, 1, "10.1.1.1"},
		{"NAT only", func(f *QueryFilter) { f.NATOnly = true }, 1, "192.168.1.10"},
		{"limit", func(f *QueryFilter) { f.Limit = 2 }, 2, "192.168.1.10"},
		{"offset", func(f *QueryFilter) { f.Limit = 2; f.Offset = 4 }, 1, "2001:db8:1::5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := window
			tc.mod(&f)
			got, err := s.QueryFlows(ctx, f)
			if err != nil {
				t.Fatalf("QueryFlows: %v", err)
			}
			if len(got) != tc.wantN {
				t.Fatalf("got %d flows, want %d", len(got), tc.wantN)
			}
			if tc.wantN > 0 && got[0].SrcIPStr != tc.wantIP {
				t.Errorf("newest match is %s, want %s", got[0].SrcIPStr, tc.wantIP)
			}
		})
	}

	// Round trip of one full record.
	got, err := s.QueryFlows(ctx, QueryFilter{From: window.From, To: window.To, NATOnly: true})
	if err != nil || len(got) != 1 {
		t.Fatalf("NAT flow: %d rows, err=%v", len(got), err)
	}
	f := got[0]
	if !f.HasNAT || f.PostNATSrcIPStr != "203.0.113.7" || f.PostNATSrcPort != 61001 || f.DstIPStr != "93.184.216.34" ||
		f.Host != "router" || f.ProtoName != "TCP" || f.Packets != 10 || f.Bytes != 1000 || !f.FlowEnd.Equal(base.Add(-10*time.Second)) {
		t.Errorf("round trip mismatch: %+v", f)
	}
}

func TestIntegrationStats(t *testing.T) {
	s, ctx := openTestStore(t)
	// End on a minute boundary so every test flow falls in a known bucket.
	base := time.Now().UTC().Truncate(time.Minute)
	if err := s.InsertFlows(ctx, testFlows(base)); err != nil {
		t.Fatalf("InsertFlows: %v", err)
	}
	window := QueryFilter{From: base.Add(-time.Hour), To: base.Add(time.Minute)}

	// The same question answered from the rollup (no IP/port filter) and from
	// the raw table (a CIDR that matches everything) must agree.
	rollup, err := s.GetStats(ctx, window)
	if err != nil {
		t.Fatalf("GetStats (rollup): %v", err)
	}
	if !statsSourceFor(window).rollup {
		t.Fatal("unfiltered stats should use the rollup")
	}
	everything := window
	everything.IP = "::/0"
	raw, err := s.GetStats(ctx, everything)
	if err != nil {
		t.Fatalf("GetStats (raw): %v", err)
	}

	for name, st := range map[string]*StatsResponse{"rollup": rollup, "raw": raw} {
		if st.TotalFlows != 5 || st.TotalPackets != 40 || st.TotalBytes != 4000 || st.NATFlows != 1 {
			t.Errorf("%s totals: flows=%d packets=%d bytes=%d nat=%d", name, st.TotalFlows, st.TotalPackets, st.TotalBytes, st.NATFlows)
		}
		if len(st.ByVersion) != 3 || st.ByVersion[0].Name != "ipfix" || st.ByVersion[0].Flows != 3 || st.ByVersion[0].Bytes != 3400 {
			t.Errorf("%s by_version: %+v", name, st.ByVersion)
		}
		if len(st.ByProto) != 2 || st.ByProto[0].Name != "TCP" || st.ByProto[0].Flows != 4 || st.ByProto[1].Name != "UDP" {
			t.Errorf("%s by_proto: %+v", name, st.ByProto)
		}
		if len(st.TopSrcIPs) != 5 || st.TopSrcIPs[0].IP != "192.168.1.11" || st.TopSrcIPs[0].Bytes != 2000 {
			t.Errorf("%s top_src_ips: %+v", name, st.TopSrcIPs)
		}
		if len(st.TopDstIPs) != 4 || st.TopDstIPs[0].IP != "93.184.216.34" || st.TopDstIPs[0].Flows != 2 || st.TopDstIPs[0].Bytes != 3000 {
			t.Errorf("%s top_dst_ips: %+v", name, st.TopDstIPs)
		}
		if len(st.TopDstPorts) != 3 || st.TopDstPorts[0].Port != 443 || st.TopDstPorts[0].Flows != 3 || st.TopDstPorts[0].Bytes != 3400 {
			t.Errorf("%s top_dst_ports: %+v", name, st.TopDstPorts)
		}

		// One bucket per minute for the whole window, gaps included, and the
		// buckets ClickHouse returned must line up with the ones filled here.
		if st.BucketSeconds != 60 || len(st.TimeSeries) != 62 {
			t.Fatalf("%s time series: %d buckets of %ds, want 62 of 60s", name, len(st.TimeSeries), st.BucketSeconds)
		}
		var flows, bytes uint64
		nonEmpty := 0
		for i, b := range st.TimeSeries {
			if want := window.From.Add(time.Duration(i) * time.Minute); !b.Timestamp.Equal(want) {
				t.Fatalf("%s bucket %d starts at %s, want %s", name, i, b.Timestamp, want)
			}
			flows += b.Flows
			bytes += b.Bytes
			if b.Flows > 0 {
				nonEmpty++
			}
		}
		if flows != 5 || bytes != 4000 || nonEmpty != 5 {
			t.Errorf("%s time series sums: flows=%d bytes=%d in %d buckets", name, flows, bytes, nonEmpty)
		}
	}

	// Filters the rollup can answer.
	st, err := s.GetStats(ctx, QueryFilter{From: window.From, To: window.To, Host: "switch", Proto: "tcp"})
	if err != nil || st.TotalFlows != 2 || st.TotalBytes != 900 {
		t.Errorf("host+proto stats: %+v err=%v", st, err)
	}
	st, err = s.GetStats(ctx, QueryFilter{From: window.From, To: window.To, NATOnly: true, ProtocolVersion: "ipfix"})
	if err != nil || st.TotalFlows != 1 || st.NATFlows != 1 {
		t.Errorf("NAT stats: %+v err=%v", st, err)
	}
	// Filters only the raw table can answer.
	st, err = s.GetStats(ctx, QueryFilter{From: window.From, To: window.To, Port: 61001})
	if err != nil || st.TotalFlows != 1 || st.TotalBytes != 1000 {
		t.Errorf("post-NAT port stats: %+v err=%v", st, err)
	}
	// An empty window still answers, with a zero-filled series.
	st, err = s.GetStats(ctx, QueryFilter{From: base.Add(-48 * time.Hour), To: base.Add(-47 * time.Hour)})
	if err != nil || st.TotalFlows != 0 || len(st.TimeSeries) != 61 {
		t.Errorf("empty window: %+v err=%v", st, err)
	}
}

// statsFingerprint reduces a StatsResponse to the parts that must be identical
// whichever source answered, ignoring the order of equal-ranked top entries.
func statsFingerprint(st *StatsResponse) string {
	set := func(items []string) string {
		sort.Strings(items)
		return strings.Join(items, ",")
	}
	var versions, protos, srcs, dsts, ports, series []string
	for _, v := range st.ByVersion {
		versions = append(versions, fmt.Sprintf("%s:%d:%d", v.Name, v.Flows, v.Bytes))
	}
	for _, v := range st.ByProto {
		protos = append(protos, fmt.Sprintf("%s:%d:%d", v.Name, v.Flows, v.Bytes))
	}
	for _, v := range st.TopSrcIPs {
		srcs = append(srcs, fmt.Sprintf("%s:%d:%d", v.IP, v.Flows, v.Bytes))
	}
	for _, v := range st.TopDstIPs {
		dsts = append(dsts, fmt.Sprintf("%s:%d:%d", v.IP, v.Flows, v.Bytes))
	}
	for _, v := range st.TopDstPorts {
		ports = append(ports, fmt.Sprintf("%d/%s:%d:%d", v.Port, v.Proto, v.Flows, v.Bytes))
	}
	for _, b := range st.TimeSeries {
		series = append(series, fmt.Sprintf("%d:%d:%d:%d", b.Timestamp.Unix(), b.Flows, b.Packets, b.Bytes))
	}
	return fmt.Sprintf("flows=%d packets=%d bytes=%d nat=%d\nversions=%s\nprotos=%s\nsrc=%s\ndst=%s\nports=%s\nseries=%s",
		st.TotalFlows, st.TotalPackets, st.TotalBytes, st.NATFlows,
		set(versions), set(protos), set(srcs), set(dsts), set(ports), strings.Join(series, ","))
}

// Windows that start or end mid-minute must count exactly the flows inside
// them, and the rollup-backed answer must match the raw table's for the same
// window. testFlows end 10s, 70s, 130s, 190s and 250s before base.
func TestIntegrationStatsUnalignedWindows(t *testing.T) {
	s, ctx := openTestStore(t)
	base := time.Now().UTC().Truncate(time.Minute)
	flows := testFlows(base)
	// One more flow ending exactly on a minute boundary.
	boundary := flows[1]
	boundary.FlowEnd = base.Add(-60 * time.Second)
	boundary.FlowStart = boundary.FlowEnd.Add(-time.Second)
	boundary.SrcIP = ip("192.168.1.12")
	boundary.Packets, boundary.Bytes = 3, 300
	flows = append(flows, boundary)
	if err := s.InsertFlows(ctx, flows); err != nil {
		t.Fatalf("InsertFlows: %v", err)
	}

	ago := func(d time.Duration) time.Time { return base.Add(-d) }
	for _, tc := range []struct {
		name      string
		from, to  time.Time
		wantFlows uint64
		wantBytes uint64
	}{
		// The start is mid-minute: the 70s flow shares that minute but ended
		// before the window opened.
		{"start mid-minute excludes earlier flow in that minute", ago(65 * time.Second), ago(5 * time.Second), 2, 1300},
		// The end is mid-minute: the 10s flow shares that minute but ended
		// after the window closed.
		{"end mid-minute excludes later flow in that minute", ago(125 * time.Second), ago(15 * time.Second), 2, 2300},
		{"both edges mid-minute across whole minutes", ago(200 * time.Second), ago(5 * time.Second), 5, 3900},
		{"mid-minute start, aligned end includes boundary flow", ago(200 * time.Second), ago(60 * time.Second), 4, 2900},
		{"aligned start includes boundary flow, mid-minute end", ago(60 * time.Second), ago(5 * time.Second), 2, 1300},
		{"aligned on both sides", ago(120 * time.Second), ago(60 * time.Second), 2, 2300},
		{"inside a single minute", ago(12 * time.Second), ago(8 * time.Second), 1, 1000},
		{"inside a single minute, nothing there", ago(50 * time.Second), ago(40 * time.Second), 0, 0},
		{"single instant on a boundary", ago(60 * time.Second), ago(60 * time.Second), 1, 300},
	} {
		t.Run(tc.name, func(t *testing.T) {
			window := QueryFilter{From: tc.from, To: tc.to}
			if !statsSourceFor(window).rollup {
				t.Fatal("unfiltered stats should use the rollup")
			}
			rollup, err := s.GetStats(ctx, window)
			if err != nil {
				t.Fatalf("GetStats (rollup): %v", err)
			}
			everything := window
			everything.IP = "::/0"
			raw, err := s.GetStats(ctx, everything)
			if err != nil {
				t.Fatalf("GetStats (raw): %v", err)
			}
			if rollup.TotalFlows != tc.wantFlows || rollup.TotalBytes != tc.wantBytes {
				t.Errorf("rollup: flows=%d bytes=%d, want %d and %d", rollup.TotalFlows, rollup.TotalBytes, tc.wantFlows, tc.wantBytes)
			}
			if raw.TotalFlows != tc.wantFlows || raw.TotalBytes != tc.wantBytes {
				t.Errorf("raw: flows=%d bytes=%d, want %d and %d", raw.TotalFlows, raw.TotalBytes, tc.wantFlows, tc.wantBytes)
			}
			if a, b := statsFingerprint(rollup), statsFingerprint(raw); a != b {
				t.Errorf("rollup and raw disagree over the same window:\nrollup:\n%s\nraw:\n%s", a, b)
			}
			var seriesFlows uint64
			for _, b := range rollup.TimeSeries {
				seriesFlows += b.Flows
			}
			if seriesFlows != tc.wantFlows {
				t.Errorf("time series sums to %d flows, want %d", seriesFlows, tc.wantFlows)
			}
		})
	}

	// Filters the rollup can answer apply to its raw edge minutes as well.
	st, err := s.GetStats(ctx, QueryFilter{From: ago(200 * time.Second), To: ago(5 * time.Second), Host: "switch"})
	if err != nil || st.TotalFlows != 1 || st.TotalBytes != 500 {
		t.Errorf("host filter over an unaligned window: %+v err=%v", st, err)
	}
	st, err = s.GetStats(ctx, QueryFilter{From: ago(65 * time.Second), To: ago(5 * time.Second), NATOnly: true})
	if err != nil || st.TotalFlows != 1 || st.NATFlows != 1 || st.TotalBytes != 1000 {
		t.Errorf("NAT filter over an unaligned window: %+v err=%v", st, err)
	}
}

// Wider windows use 6-hour and 1-day buckets; check ClickHouse aligns them
// the way fillTimeSeries assumes.
func TestIntegrationBucketAlignment(t *testing.T) {
	s, ctx := openTestStore(t)
	base := time.Now().UTC().Truncate(time.Minute)
	if err := s.InsertFlows(ctx, testFlows(base)); err != nil {
		t.Fatalf("InsertFlows: %v", err)
	}
	for _, span := range []time.Duration{6 * time.Hour, 36 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour, 200 * 24 * time.Hour} {
		for _, ipFilter := range []string{"", "::/0"} {
			st, err := s.GetStats(ctx, QueryFilter{From: base.Add(-span), To: base.Add(time.Minute), IP: ipFilter})
			if err != nil {
				t.Fatalf("span %v: %v", span, err)
			}
			var flows uint64
			for _, b := range st.TimeSeries {
				flows += b.Flows
			}
			if flows != 5 {
				t.Errorf("span %v (ip=%q, %ds buckets): series holds %d of 5 flows, so buckets are misaligned", span, ipFilter, st.BucketSeconds, flows)
			}
		}
	}
}

func TestIntegrationListHosts(t *testing.T) {
	s, ctx := openTestStore(t)
	base := time.Now().UTC().Truncate(time.Millisecond)
	if err := s.InsertFlows(ctx, testFlows(base)); err != nil {
		t.Fatalf("InsertFlows: %v", err)
	}
	hosts, err := s.ListHosts(ctx, base.Add(-time.Hour), base.Add(time.Minute))
	if err != nil {
		t.Fatalf("ListHosts: %v", err)
	}
	if len(hosts) != 2 || hosts[0].Host != "router" || hosts[0].FlowCount != 3 || hosts[0].TotalBytes != 3100 ||
		hosts[0].ExporterIP != "192.0.2.1" || len(hosts[0].ProtocolVersions) != 2 || hosts[1].Host != "switch" {
		t.Errorf("unexpected hosts: %+v", hosts)
	}
}

// ClickHouse refuses an insert that touches too many partitions. The decoder
// keeps timestamps in a narrow window so this cannot happen in normal
// operation; this checks the refusal is recognised as a server rejection.
func TestIntegrationInsertRejectionIsClassified(t *testing.T) {
	s, ctx := openTestStore(t)
	base := time.Now().UTC().Truncate(time.Hour)

	flows := make([]model.Flow, 0, 150)
	for i := 0; i < 150; i++ {
		f := testFlows(base)[1]
		f.FlowEnd = base.Add(-time.Duration(i) * 24 * time.Hour)
		f.FlowStart = f.FlowEnd
		flows = append(flows, f)
	}
	err := s.InsertFlows(ctx, flows)
	if err == nil {
		t.Skip("server accepted 150 partitions in one insert (max_partitions_per_insert_block raised)")
	}
	if !IsServerRejection(err) {
		t.Errorf("err = %v, not recognised as a server rejection", err)
	}

	// The connection pool must still be usable afterwards.
	if err := s.InsertFlows(ctx, testFlows(base)); err != nil {
		t.Errorf("insert after a rejected batch failed: %v", err)
	}
}
