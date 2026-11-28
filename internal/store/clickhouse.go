package store

import (
	"context"
	_ "embed"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"conntrack-collector/internal/model"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

//go:embed schema.sql
var schemaSQL string

// Config configures the ClickHouse connection.
type Config struct {
	Addr     string
	Database string
	Username string
	Password string
}

// Store wraps ClickHouse ingestion and analytical queries.
type Store struct {
	conn driver.Conn
	cfg  Config
}

// QueryFilter filters flow queries across the CLI and Web UI.
type QueryFilter struct {
	From            time.Time
	To              time.Time
	Host            string
	ProtocolVersion string // ipfix, nfv9, nfv5
	IP              string // IP or CIDR, matches src/dst/post_nat_src/post_nat_dst
	Port            uint16 // matches src_port/dst_port/post_nat_src_port/post_nat_dst_port
	Proto           string // tcp, udp, icmp, or numeric
	NATOnly         bool
	Limit           int
	Offset          int
}

// HostSummary summarizes recorded traffic per exporter host.
type HostSummary struct {
	Host             string    `json:"host"`
	ExporterIP       string    `json:"exporter_ip"`
	FlowCount        uint64    `json:"flow_count"`
	TotalPackets     uint64    `json:"total_packets"`
	TotalBytes       uint64    `json:"total_bytes"`
	LastSeen         time.Time `json:"last_seen"`
	ProtocolVersions []string  `json:"protocol_versions"`
}

// TimeBucket holds time-series traffic counts for charts.
type TimeBucket struct {
	Timestamp time.Time `json:"timestamp"`
	Flows     uint64    `json:"flows"`
	Packets   uint64    `json:"packets"`
	Bytes     uint64    `json:"bytes"`
}

// TopIP holds top talker aggregates.
type TopIP struct {
	IP    string `json:"ip"`
	Flows uint64 `json:"flows"`
	Bytes uint64 `json:"bytes"`
}

// TopPort holds top destination port aggregates.
type TopPort struct {
	Port  uint16 `json:"port"`
	Proto string `json:"proto"`
	Flows uint64 `json:"flows"`
	Bytes uint64 `json:"bytes"`
}

// ProtoCount holds protocol/version breakdown counts.
type ProtoCount struct {
	Name  string `json:"name"`
	Flows uint64 `json:"flows"`
	Bytes uint64 `json:"bytes"`
}

// StatsResponse aggregates dashboard and CLI summary data.
type StatsResponse struct {
	From          time.Time    `json:"from"`
	To            time.Time    `json:"to"`
	TotalFlows    uint64       `json:"total_flows"`
	TotalPackets  uint64       `json:"total_packets"`
	TotalBytes    uint64       `json:"total_bytes"`
	NATFlows      uint64       `json:"nat_flows"`
	ByVersion     []ProtoCount `json:"by_version"`
	ByProto       []ProtoCount `json:"by_proto"`
	TopSrcIPs     []TopIP      `json:"top_src_ips"`
	TopDstIPs     []TopIP      `json:"top_dst_ips"`
	TopDstPorts   []TopPort    `json:"top_dst_ports"`
	TimeSeries    []TimeBucket `json:"time_series"`
	BucketSeconds int          `json:"bucket_seconds"`
}

// Open connects to ClickHouse using the native TCP protocol with LZ4 compression.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:9000"
	}
	if cfg.Database == "" {
		cfg.Database = "netflow"
	}
	if cfg.Username == "" {
		cfg.Username = "netflow"
	}

	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{cfg.Addr},
		Auth: clickhouse.Auth{
			Database: cfg.Database,
			Username: cfg.Username,
			Password: cfg.Password,
		},
		Compression: &clickhouse.Compression{
			Method: clickhouse.CompressionLZ4,
		},
		DialTimeout:     5 * time.Second,
		MaxOpenConns:    10,
		MaxIdleConns:    5,
		ConnMaxLifetime: 30 * time.Minute,
	})
	if err != nil {
		return nil, fmt.Errorf("clickhouse open failed: %w", err)
	}

	if err := conn.Ping(ctx); err != nil {
		return nil, fmt.Errorf("clickhouse ping %s failed: %w", cfg.Addr, err)
	}

	return &Store{conn: conn, cfg: cfg}, nil
}

// Close closes the underlying ClickHouse connection pool.
func (s *Store) Close() error {
	return s.conn.Close()
}

// EnsureSchema runs embedded DDL statements so tables/MVs exist before ingestion.
func (s *Store) EnsureSchema(ctx context.Context) error {
	for _, stmt := range strings.Split(schemaSQL, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if err := s.conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("schema exec failed (%s): %w", firstLine(stmt), err)
		}
	}
	return nil
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

// InsertFlows writes a batch of normalized flow records into netflow.flows.
func (s *Store) InsertFlows(ctx context.Context, flows []model.Flow) error {
	if len(flows) == 0 {
		return nil
	}

	batch, err := s.conn.PrepareBatch(ctx, `
		INSERT INTO netflow.flows (
			received_at, flow_start, flow_end, exporter_ip, host,
			protocol_version, observation_domain, ip_version,
			src_ip, dst_ip, src_port, dst_port,
			post_nat_src_ip, post_nat_dst_ip, post_nat_src_port, post_nat_dst_port, has_nat,
			proto, tcp_flags, packets, bytes,
			ingress_ifindex, egress_ifindex, tos, src_as, dst_as, next_hop, sampler_id
		)
	`)
	if err != nil {
		return fmt.Errorf("prepare batch failed: %w", err)
	}

	for _, f := range flows {
		var hasNAT uint8
		if f.HasNAT {
			hasNAT = 1
		}
		err := batch.Append(
			f.ReceivedAt.UTC(),
			f.FlowStart.UTC(),
			f.FlowEnd.UTC(),
			model.NormalizeIPv6(f.ExporterIP),
			f.Host,
			f.ProtocolVersion,
			f.ObservationDomain,
			f.IPVersion,
			model.NormalizeIPv6(f.SrcIP),
			model.NormalizeIPv6(f.DstIP),
			f.SrcPort,
			f.DstPort,
			model.NormalizeIPv6(f.PostNATSrcIP),
			model.NormalizeIPv6(f.PostNATDstIP),
			f.PostNATSrcPort,
			f.PostNATDstPort,
			hasNAT,
			f.Proto,
			f.TCPFlags,
			f.Packets,
			f.Bytes,
			f.IngressIfIndex,
			f.EgressIfIndex,
			f.ToS,
			f.SrcAS,
			f.DstAS,
			model.NormalizeIPv6(f.NextHop),
			f.SamplerID,
		)
		if err != nil {
			return fmt.Errorf("batch append failed: %w", err)
		}
	}

	return batch.Send()
}

// ListHosts returns active exporter hosts seen within [from, to].
func (s *Store) ListHosts(ctx context.Context, from, to time.Time) ([]HostSummary, error) {
	from, to = normalizeWindow(from, to)
	rows, err := s.conn.Query(ctx, `
		SELECT
			host,
			any(exporter_ip) AS exp_ip,
			count() AS flow_count,
			sum(packets) AS total_packets,
			sum(bytes) AS total_bytes,
			max(flow_end) AS last_seen,
			groupUniqArray(protocol_version) AS protos
		FROM netflow.flows
		WHERE flow_end >= ? AND flow_end <= ?
		GROUP BY host
		ORDER BY total_bytes DESC
	`, from.UTC(), to.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []HostSummary
	for rows.Next() {
		var h HostSummary
		var expIP net.IP
		if err := rows.Scan(&h.Host, &expIP, &h.FlowCount, &h.TotalPackets, &h.TotalBytes, &h.LastSeen, &h.ProtocolVersions); err != nil {
			return nil, err
		}
		h.ExporterIP = model.DisplayIP(expIP)
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

// QueryFlows returns matching raw flow records ordered newest-first.
func (s *Store) QueryFlows(ctx context.Context, f QueryFilter) ([]model.Flow, error) {
	whereSQL, args, err := buildFlowWhere(f)
	if err != nil {
		return nil, err
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 2000 {
		limit = 2000
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	args = append(args, limit, offset)
	query := fmt.Sprintf(`
		SELECT
			received_at, flow_start, flow_end, exporter_ip, host,
			protocol_version, observation_domain, ip_version,
			src_ip, dst_ip, src_port, dst_port,
			post_nat_src_ip, post_nat_dst_ip, post_nat_src_port, post_nat_dst_port, has_nat,
			proto, tcp_flags, packets, bytes,
			ingress_ifindex, egress_ifindex, tos, src_as, dst_as, next_hop, sampler_id
		FROM netflow.flows
		WHERE %s
		ORDER BY flow_end DESC
		LIMIT ? OFFSET ?
	`, whereSQL)

	rows, err := s.conn.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	flows := make([]model.Flow, 0, limit)
	for rows.Next() {
		var item model.Flow
		var hasNAT uint8
		if err := rows.Scan(
			&item.ReceivedAt, &item.FlowStart, &item.FlowEnd, &item.ExporterIP, &item.Host,
			&item.ProtocolVersion, &item.ObservationDomain, &item.IPVersion,
			&item.SrcIP, &item.DstIP, &item.SrcPort, &item.DstPort,
			&item.PostNATSrcIP, &item.PostNATDstIP, &item.PostNATSrcPort, &item.PostNATDstPort, &hasNAT,
			&item.Proto, &item.TCPFlags, &item.Packets, &item.Bytes,
			&item.IngressIfIndex, &item.EgressIfIndex, &item.ToS, &item.SrcAS, &item.DstAS, &item.NextHop, &item.SamplerID,
		); err != nil {
			return nil, err
		}
		item.HasNAT = hasNAT == 1
		item.ExporterIPStr = model.DisplayIP(item.ExporterIP)
		item.SrcIPStr = model.DisplayIP(item.SrcIP)
		item.DstIPStr = model.DisplayIP(item.DstIP)
		item.PostNATSrcIPStr = model.DisplayIP(item.PostNATSrcIP)
		item.PostNATDstIPStr = model.DisplayIP(item.PostNATDstIP)
		item.NextHopStr = model.DisplayIP(item.NextHop)
		item.ProtoName = model.ProtoName(item.Proto)
		item.TCPFlagsStr = model.FormatTCPFlags(item.TCPFlags)
		flows = append(flows, item)
	}
	return flows, rows.Err()
}

// GetStats computes summary totals, top talkers, top ports, protocol splits, and time-series buckets.
func (s *Store) GetStats(ctx context.Context, f QueryFilter) (*StatsResponse, error) {
	from, to := normalizeWindow(f.From, f.To)
	f.From, f.To = from, to

	whereSQL, args, err := buildFlowWhere(f)
	if err != nil {
		return nil, err
	}

	resp := &StatsResponse{
		From:          from,
		To:            to,
		BucketSeconds: chooseBucketSeconds(from, to),
	}

	// 1. Totals
	totalsQuery := fmt.Sprintf(`
		SELECT
			count() AS total_flows,
			sum(packets) AS total_packets,
			sum(bytes) AS total_bytes,
			countIf(has_nat = 1) AS nat_flows
		FROM netflow.flows
		WHERE %s
	`, whereSQL)
	if err := s.conn.QueryRow(ctx, totalsQuery, args...).Scan(&resp.TotalFlows, &resp.TotalPackets, &resp.TotalBytes, &resp.NATFlows); err != nil {
		return nil, err
	}

	// 2. Protocol version split
	verRows, err := s.conn.Query(ctx, fmt.Sprintf(`
		SELECT protocol_version, count() AS c, sum(bytes) AS b
		FROM netflow.flows WHERE %s
		GROUP BY protocol_version ORDER BY b DESC
	`, whereSQL), args...)
	if err != nil {
		return nil, err
	}
	for verRows.Next() {
		var pc ProtoCount
		if err := verRows.Scan(&pc.Name, &pc.Flows, &pc.Bytes); err != nil {
			verRows.Close()
			return nil, err
		}
		resp.ByVersion = append(resp.ByVersion, pc)
	}
	verRows.Close()

	// 3. L4 Protocol split
	protoRows, err := s.conn.Query(ctx, fmt.Sprintf(`
		SELECT proto, count() AS c, sum(bytes) AS b
		FROM netflow.flows WHERE %s
		GROUP BY proto ORDER BY b DESC LIMIT 10
	`, whereSQL), args...)
	if err != nil {
		return nil, err
	}
	for protoRows.Next() {
		var p uint8
		var pc ProtoCount
		if err := protoRows.Scan(&p, &pc.Flows, &pc.Bytes); err != nil {
			protoRows.Close()
			return nil, err
		}
		pc.Name = model.ProtoName(p)
		resp.ByProto = append(resp.ByProto, pc)
	}
	protoRows.Close()

	// 4. Top source IPs
	srcRows, err := s.conn.Query(ctx, fmt.Sprintf(`
		SELECT src_ip, count() AS c, sum(bytes) AS b
		FROM netflow.flows WHERE %s
		GROUP BY src_ip ORDER BY b DESC LIMIT 12
	`, whereSQL), args...)
	if err != nil {
		return nil, err
	}
	for srcRows.Next() {
		var ip net.IP
		var item TopIP
		if err := srcRows.Scan(&ip, &item.Flows, &item.Bytes); err != nil {
			srcRows.Close()
			return nil, err
		}
		item.IP = model.DisplayIP(ip)
		resp.TopSrcIPs = append(resp.TopSrcIPs, item)
	}
	srcRows.Close()

	// 5. Top destination IPs
	dstRows, err := s.conn.Query(ctx, fmt.Sprintf(`
		SELECT dst_ip, count() AS c, sum(bytes) AS b
		FROM netflow.flows WHERE %s
		GROUP BY dst_ip ORDER BY b DESC LIMIT 12
	`, whereSQL), args...)
	if err != nil {
		return nil, err
	}
	for dstRows.Next() {
		var ip net.IP
		var item TopIP
		if err := dstRows.Scan(&ip, &item.Flows, &item.Bytes); err != nil {
			dstRows.Close()
			return nil, err
		}
		item.IP = model.DisplayIP(ip)
		resp.TopDstIPs = append(resp.TopDstIPs, item)
	}
	dstRows.Close()

	// 6. Top destination ports
	portRows, err := s.conn.Query(ctx, fmt.Sprintf(`
		SELECT dst_port, proto, count() AS c, sum(bytes) AS b
		FROM netflow.flows WHERE %s AND dst_port > 0
		GROUP BY dst_port, proto ORDER BY b DESC LIMIT 12
	`, whereSQL), args...)
	if err != nil {
		return nil, err
	}
	for portRows.Next() {
		var p uint8
		var item TopPort
		if err := portRows.Scan(&item.Port, &p, &item.Flows, &item.Bytes); err != nil {
			portRows.Close()
			return nil, err
		}
		item.Proto = model.ProtoName(p)
		resp.TopDstPorts = append(resp.TopDstPorts, item)
	}
	portRows.Close()

	// 7. Time-series buckets
	tsArgs := append([]any{resp.BucketSeconds}, args...)
	tsRows, err := s.conn.Query(ctx, fmt.Sprintf(`
		SELECT
			toStartOfInterval(flow_end, INTERVAL ? SECOND) AS bucket,
			count() AS flows,
			sum(packets) AS packets,
			sum(bytes) AS bytes
		FROM netflow.flows
		WHERE %s
		GROUP BY bucket
		ORDER BY bucket ASC
	`, whereSQL), tsArgs...)
	if err != nil {
		return nil, err
	}
	for tsRows.Next() {
		var b TimeBucket
		if err := tsRows.Scan(&b.Timestamp, &b.Flows, &b.Packets, &b.Bytes); err != nil {
			tsRows.Close()
			return nil, err
		}
		resp.TimeSeries = append(resp.TimeSeries, b)
	}
	tsRows.Close()

	return resp, nil
}

func normalizeWindow(from, to time.Time) (time.Time, time.Time) {
	now := time.Now().UTC()
	if to.IsZero() {
		to = now
	}
	if from.IsZero() {
		from = to.Add(-1 * time.Hour)
	}
	if from.After(to) {
		from, to = to, from
	}
	return from.UTC(), to.UTC()
}

func chooseBucketSeconds(from, to time.Time) int {
	d := to.Sub(from)
	switch {
	case d <= 2*time.Hour:
		return 60 // 1 min
	case d <= 12*time.Hour:
		return 300 // 5 min
	case d <= 48*time.Hour:
		return 900 // 15 min
	case d <= 14*24*time.Hour:
		return 3600 // 1 hour
	default:
		return 21600 // 6 hours
	}
}

func buildFlowWhere(f QueryFilter) (string, []any, error) {
	from, to := normalizeWindow(f.From, f.To)
	clauses := []string{"flow_end >= ?", "flow_end <= ?"}
	args := []any{from, to}

	if host := strings.TrimSpace(f.Host); host != "" {
		clauses = append(clauses, "host = ?")
		args = append(args, host)
	}
	if pv := strings.ToLower(strings.TrimSpace(f.ProtocolVersion)); pv != "" {
		clauses = append(clauses, "protocol_version = ?")
		args = append(args, pv)
	}
	if f.NATOnly {
		clauses = append(clauses, "has_nat = 1")
	}
	if f.Port > 0 {
		clauses = append(clauses, "(src_port = ? OR dst_port = ? OR post_nat_src_port = ? OR post_nat_dst_port = ?)")
		args = append(args, f.Port, f.Port, f.Port, f.Port)
	}
	if pStr := strings.TrimSpace(f.Proto); pStr != "" {
		pNum, err := parseProtoFilter(pStr)
		if err != nil {
			return "", nil, err
		}
		clauses = append(clauses, "proto = ?")
		args = append(args, pNum)
	}
	if ipFilter := strings.TrimSpace(f.IP); ipFilter != "" {
		startIP, endIP, isRange, err := parseIPOrCIDRRange(ipFilter)
		if err != nil {
			return "", nil, err
		}
		if isRange {
			clauses = append(clauses, "((src_ip >= ? AND src_ip <= ?) OR (dst_ip >= ? AND dst_ip <= ?) OR (post_nat_src_ip >= ? AND post_nat_src_ip <= ?) OR (post_nat_dst_ip >= ? AND post_nat_dst_ip <= ?))")
			args = append(args, startIP, endIP, startIP, endIP, startIP, endIP, startIP, endIP)
		} else {
			clauses = append(clauses, "(src_ip = ? OR dst_ip = ? OR post_nat_src_ip = ? OR post_nat_dst_ip = ?)")
			args = append(args, startIP, startIP, startIP, startIP)
		}
	}

	return strings.Join(clauses, " AND "), args, nil
}

func parseProtoFilter(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "icmp":
		return 1, nil
	case "igmp":
		return 2, nil
	case "ipip":
		return 4, nil
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	case "ipv6":
		return 41, nil
	case "gre":
		return 47, nil
	case "esp":
		return 50, nil
	case "icmpv6":
		return 58, nil
	default:
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 255 {
			return 0, fmt.Errorf("invalid protocol %q", s)
		}
		return uint8(n), nil
	}
}

// parseIPOrCIDRRange converts an IP or CIDR string into 16-byte IPv6 start/end bounds matching ClickHouse IPv6 storage.
func parseIPOrCIDRRange(input string) (net.IP, net.IP, bool, error) {
	input = strings.TrimSpace(input)
	if !strings.Contains(input, "/") {
		ip := net.ParseIP(input)
		if ip == nil {
			return nil, nil, false, fmt.Errorf("invalid IP address %q", input)
		}
		norm := model.NormalizeIPv6(ip)
		return norm, norm, false, nil
	}

	_, ipNet, err := net.ParseCIDR(input)
	if err != nil {
		return nil, nil, false, fmt.Errorf("invalid CIDR %q: %w", input, err)
	}

	if v4 := ipNet.IP.To4(); v4 != nil && len(ipNet.Mask) == 4 {
		start := make(net.IP, 16)
		end := make(net.IP, 16)
		copy(start, model.NormalizeIPv6(v4))
		copy(end, start)
		for i := 0; i < 4; i++ {
			end[12+i] = start[12+i] | ^ipNet.Mask[i]
		}
		return start, end, true, nil
	}

	start := make(net.IP, 16)
	end := make(net.IP, 16)
	copy(start, ipNet.IP.To16())
	for i := 0; i < 16; i++ {
		end[i] = start[i] | ^ipNet.Mask[i]
	}
	return start, end, true, nil
}
