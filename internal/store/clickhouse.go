package store

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"conntrack-collector/internal/model"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

//go:embed schema.sql
var schemaSQL string

var (
	// ErrInvalidFilter marks a query filter the caller got wrong (bad IP,
	// CIDR or protocol), as opposed to a failure talking to ClickHouse.
	ErrInvalidFilter = errors.New("invalid filter")

	// ErrInvalidBatch marks an insert that failed while converting rows on
	// the client. Retrying the same rows cannot succeed.
	ErrInvalidBatch = errors.New("invalid batch")

	databaseNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// codeUnknownDatabase is ClickHouse's UNKNOWN_DATABASE error code.
const codeUnknownDatabase = 81

// statsConcurrency bounds how many of one stats request's queries run at once.
const statsConcurrency = 4

// maxFilledBuckets bounds how many time-series points a response may carry.
const maxFilledBuckets = 2000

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

// withDefaults fills unset connection settings and validates the database name.
func (cfg Config) withDefaults() (Config, error) {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:9000"
	}
	if cfg.Database == "" {
		cfg.Database = "netflow"
	}
	if cfg.Username == "" {
		cfg.Username = "netflow"
	}
	if !databaseNameRE.MatchString(cfg.Database) {
		return cfg, fmt.Errorf("invalid ClickHouse database name %q", cfg.Database)
	}
	return cfg, nil
}

func connect(ctx context.Context, cfg Config, database string) (driver.Conn, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{cfg.Addr},
		Auth: clickhouse.Auth{
			Database: database,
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
		conn.Close()
		return nil, fmt.Errorf("clickhouse ping %s failed: %w", cfg.Addr, err)
	}
	return conn, nil
}

// Open connects to ClickHouse using the native TCP protocol with LZ4
// compression. All tables are addressed relative to cfg.Database.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	conn, err := connect(ctx, cfg, cfg.Database)
	if err != nil {
		return nil, err
	}
	return &Store{conn: conn, cfg: cfg}, nil
}

// OpenAndInit opens the store for writing: it creates the database if it does
// not exist yet and makes sure the tables and materialized view are present.
func OpenAndInit(ctx context.Context, cfg Config) (*Store, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}

	s, err := Open(ctx, cfg)
	if isUnknownDatabase(err) {
		// A connection cannot select a database that does not exist, so it
		// has to be created over a connection to the server default.
		if err := createDatabase(ctx, cfg); err != nil {
			return nil, err
		}
		s, err = Open(ctx, cfg)
	}
	if err != nil {
		return nil, err
	}
	if err := s.EnsureSchema(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func createDatabase(ctx context.Context, cfg Config) error {
	conn, err := connect(ctx, cfg, "")
	if err != nil {
		return err
	}
	defer conn.Close()
	// The name is validated by withDefaults, so it is safe to interpolate.
	if err := conn.Exec(ctx, "CREATE DATABASE IF NOT EXISTS `"+cfg.Database+"`"); err != nil {
		return fmt.Errorf("create database %s failed: %w", cfg.Database, err)
	}
	return nil
}

func isUnknownDatabase(err error) bool {
	var ex *clickhouse.Exception
	return errors.As(err, &ex) && ex.Code == codeUnknownDatabase
}

// IsServerRejection reports whether ClickHouse itself answered with an error,
// as opposed to the server being unreachable.
func IsServerRejection(err error) bool {
	var ex *clickhouse.Exception
	return errors.As(err, &ex)
}

// Ping checks whether ClickHouse is reachable.
func (s *Store) Ping(ctx context.Context) error {
	return s.conn.Ping(ctx)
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

// InsertFlows writes a batch of normalized flow records into the flows table.
// An error wrapping ErrInvalidBatch means the rows themselves were refused
// and a retry cannot help.
func (s *Store) InsertFlows(ctx context.Context, flows []model.Flow) error {
	if len(flows) == 0 {
		return nil
	}

	batch, err := s.conn.PrepareBatch(ctx, `
		INSERT INTO flows (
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
			_ = batch.Abort()
			return fmt.Errorf("%w: append failed: %w", ErrInvalidBatch, err)
		}
	}

	return batch.Send()
}

// queryEach runs a query and calls scan for every row. Unlike a bare
// rows.Next loop it reports errors that end the result early, such as a
// timeout, so a truncated result is never mistaken for a complete one.
func (s *Store) queryEach(ctx context.Context, query string, args []any, scan func(driver.Rows) error) error {
	rows, err := s.conn.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ListHosts returns active exporter hosts seen within [from, to].
func (s *Store) ListHosts(ctx context.Context, from, to time.Time) ([]HostSummary, error) {
	from, to = normalizeWindow(from, to)
	var hosts []HostSummary
	err := s.queryEach(ctx, `
		SELECT
			host,
			any(exporter_ip) AS exp_ip,
			count() AS flow_count,
			sum(packets) AS total_packets,
			sum(bytes) AS total_bytes,
			max(flow_end) AS last_seen,
			groupUniqArray(protocol_version) AS protos
		FROM flows
		WHERE flow_end >= ? AND flow_end <= ?
		GROUP BY host
		ORDER BY total_bytes DESC
	`, []any{from, to}, func(rows driver.Rows) error {
		var h HostSummary
		var expIP net.IP
		if err := rows.Scan(&h.Host, &expIP, &h.FlowCount, &h.TotalPackets, &h.TotalBytes, &h.LastSeen, &h.ProtocolVersions); err != nil {
			return err
		}
		h.ExporterIP = model.DisplayIP(expIP)
		hosts = append(hosts, h)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return hosts, nil
}

// QueryFlows returns matching raw flow records ordered newest-first.
func (s *Store) QueryFlows(ctx context.Context, f QueryFilter) ([]model.Flow, error) {
	whereSQL, args, err := buildFlowWhere(f, rawSource)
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
		FROM flows
		WHERE %s
		ORDER BY flow_end DESC
		LIMIT ? OFFSET ?
	`, whereSQL)

	flows := make([]model.Flow, 0, limit)
	err = s.queryEach(ctx, query, args, func(rows driver.Rows) error {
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
			return err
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
		return nil
	})
	if err != nil {
		return nil, err
	}
	return flows, nil
}

// statsSource describes a table that aggregate queries can read from.
type statsSource struct {
	table    string
	timeCol  string
	flows    string // expression counting flows
	natFlows string // expression counting NAT-translated flows
	rollup   bool
}

var (
	rawSource = statsSource{
		table:    "flows",
		timeCol:  "flow_end",
		flows:    "count()",
		natFlows: "countIf(has_nat = 1)",
	}
	// rollupSource is the per-minute SummingMergeTree fed by flows_1m_mv. It
	// has no ports other than dst_port and no post-NAT addresses.
	rollupSource = statsSource{
		table:    "flows_1m",
		timeCol:  "minute",
		flows:    "sum(flow_count)",
		natFlows: "sumIf(flow_count, has_nat = 1)",
		rollup:   true,
	}
)

// statsSourceFor reports whether the filter can be answered from the rollup.
// IP and port filters match post-NAT addresses and source ports, which only the
// raw table holds. When eligible, GetStats still combines the rollup's whole
// minutes with the raw table's partial edge minutes (see buildRollupUnion), so
// the answer covers exactly the requested window.
func statsSourceFor(f QueryFilter) statsSource {
	if strings.TrimSpace(f.IP) == "" && f.Port == 0 {
		return rollupSource
	}
	return rawSource
}

// GetStats computes summary totals, top talkers, top ports, protocol splits, and time-series buckets.
func (s *Store) GetStats(ctx context.Context, f QueryFilter) (*StatsResponse, error) {
	from, to := normalizeWindow(f.From, f.To)
	f.From, f.To = from, to

	src := statsSourceFor(f)
	var (
		whereSQL string
		args     []any
	)
	if src.rollup {
		// Answer the window exactly: whole minutes from flows_1m, partial
		// edge minutes from the raw table.
		unionExpr, unionArgs, err := buildRollupUnion(f, from, to)
		if err != nil {
			return nil, err
		}
		src = statsSource{
			table:    unionExpr,
			timeCol:  "t",
			flows:    "sum(flow_count)",
			natFlows: "sumIf(flow_count, has_nat = 1)",
			rollup:   true,
		}
		whereSQL, args = "1", unionArgs
	} else {
		var err error
		whereSQL, args, err = buildFlowWhere(f, src)
		if err != nil {
			return nil, err
		}
	}

	resp := &StatsResponse{
		From:          from,
		To:            to,
		BucketSeconds: chooseBucketSeconds(from, to),
	}

	// Each task fills its own fields of resp, so they can run concurrently.
	totals := func(ctx context.Context) error {
		return s.conn.QueryRow(ctx, fmt.Sprintf(`
			SELECT %s AS total_flows, sum(packets) AS total_packets, sum(bytes) AS total_bytes, %s AS nat_flows
			FROM %s WHERE %s
		`, src.flows, src.natFlows, src.table, whereSQL), args...).
			Scan(&resp.TotalFlows, &resp.TotalPackets, &resp.TotalBytes, &resp.NATFlows)
	}

	byVersion := func(ctx context.Context) error {
		return s.queryEach(ctx, fmt.Sprintf(`
			SELECT protocol_version, %s AS c, sum(bytes) AS b
			FROM %s WHERE %s
			GROUP BY protocol_version ORDER BY b DESC
		`, src.flows, src.table, whereSQL), args, func(rows driver.Rows) error {
			var pc ProtoCount
			if err := rows.Scan(&pc.Name, &pc.Flows, &pc.Bytes); err != nil {
				return err
			}
			resp.ByVersion = append(resp.ByVersion, pc)
			return nil
		})
	}

	byProto := func(ctx context.Context) error {
		return s.queryEach(ctx, fmt.Sprintf(`
			SELECT proto, %s AS c, sum(bytes) AS b
			FROM %s WHERE %s
			GROUP BY proto ORDER BY b DESC LIMIT 10
		`, src.flows, src.table, whereSQL), args, func(rows driver.Rows) error {
			var p uint8
			var pc ProtoCount
			if err := rows.Scan(&p, &pc.Flows, &pc.Bytes); err != nil {
				return err
			}
			pc.Name = model.ProtoName(p)
			resp.ByProto = append(resp.ByProto, pc)
			return nil
		})
	}

	topIPs := func(column string, dst *[]TopIP) func(context.Context) error {
		return func(ctx context.Context) error {
			return s.queryEach(ctx, fmt.Sprintf(`
				SELECT %s, %s AS c, sum(bytes) AS b
				FROM %s WHERE %s
				GROUP BY %s ORDER BY b DESC LIMIT 12
			`, column, src.flows, src.table, whereSQL, column), args, func(rows driver.Rows) error {
				var ip net.IP
				var item TopIP
				if err := rows.Scan(&ip, &item.Flows, &item.Bytes); err != nil {
					return err
				}
				item.IP = model.DisplayIP(ip)
				*dst = append(*dst, item)
				return nil
			})
		}
	}

	topPorts := func(ctx context.Context) error {
		return s.queryEach(ctx, fmt.Sprintf(`
			SELECT dst_port, proto, %s AS c, sum(bytes) AS b
			FROM %s WHERE %s AND dst_port > 0
			GROUP BY dst_port, proto ORDER BY b DESC LIMIT 12
		`, src.flows, src.table, whereSQL), args, func(rows driver.Rows) error {
			var p uint8
			var item TopPort
			if err := rows.Scan(&item.Port, &p, &item.Flows, &item.Bytes); err != nil {
				return err
			}
			item.Proto = model.ProtoName(p)
			resp.TopDstPorts = append(resp.TopDstPorts, item)
			return nil
		})
	}

	timeSeries := func(ctx context.Context) error {
		tsArgs := append([]any{resp.BucketSeconds}, args...)
		var buckets []TimeBucket
		err := s.queryEach(ctx, fmt.Sprintf(`
			SELECT
				toStartOfInterval(%s, INTERVAL ? SECOND) AS bucket,
				%s AS flows,
				sum(packets) AS packets,
				sum(bytes) AS bytes
			FROM %s
			WHERE %s
			GROUP BY bucket
			ORDER BY bucket ASC
		`, src.timeCol, src.flows, src.table, whereSQL), tsArgs, func(rows driver.Rows) error {
			var b TimeBucket
			if err := rows.Scan(&b.Timestamp, &b.Flows, &b.Packets, &b.Bytes); err != nil {
				return err
			}
			buckets = append(buckets, b)
			return nil
		})
		if err != nil {
			return err
		}
		resp.TimeSeries = fillTimeSeries(buckets, from, to, resp.BucketSeconds)
		return nil
	}

	if err := runLimited(ctx, statsConcurrency,
		totals, byVersion, byProto,
		topIPs("src_ip", &resp.TopSrcIPs), topIPs("dst_ip", &resp.TopDstIPs),
		topPorts, timeSeries,
	); err != nil {
		return nil, err
	}
	return resp, nil
}

// runLimited runs tasks with at most limit in flight and returns the first
// error, cancelling the rest.
func runLimited(ctx context.Context, limit int, tasks ...func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		once     sync.Once
		firstErr error
		slots    = make(chan struct{}, limit)
	)
	fail := func(err error) {
		once.Do(func() {
			firstErr = err
			cancel()
		})
	}

	for _, task := range tasks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				fail(ctx.Err())
				return
			}
			if err := task(ctx); err != nil {
				fail(err)
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// fillTimeSeries returns one bucket per interval across [from, to], with
// zeroes where no flows were recorded, so a chart shows gaps in traffic as
// gaps. Buckets are aligned to multiples of the interval since the Unix
// epoch, matching toStartOfInterval on a UTC column.
func fillTimeSeries(rows []TimeBucket, from, to time.Time, bucketSeconds int) []TimeBucket {
	step := int64(bucketSeconds)
	if step <= 0 {
		return rows
	}
	start := from.Unix() - floorMod(from.Unix(), step)
	end := to.Unix() - floorMod(to.Unix(), step)
	n := (end-start)/step + 1
	if n <= 0 || n > maxFilledBuckets {
		return rows
	}

	byStart := make(map[int64]TimeBucket, len(rows))
	for _, r := range rows {
		byStart[r.Timestamp.Unix()] = r
	}
	filled := make([]TimeBucket, 0, n)
	for ts := start; ts <= end; ts += step {
		b, ok := byStart[ts]
		if !ok {
			b = TimeBucket{Timestamp: time.Unix(ts, 0).UTC()}
		}
		filled = append(filled, b)
	}
	return filled
}

func floorMod(a, b int64) int64 {
	m := a % b
	if m < 0 {
		m += b
	}
	return m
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
	case d <= 90*24*time.Hour:
		return 21600 // 6 hours
	default:
		return 86400 // 1 day
	}
}

// buildFlowWhere renders the time window plus filters as a WHERE clause for a
// plain table source (the raw flows table). Rollup-backed statistics use
// buildRollupUnion instead. Filter mistakes are reported as errors wrapping
// ErrInvalidFilter.
func buildFlowWhere(f QueryFilter, src statsSource) (string, []any, error) {
	from, to := normalizeWindow(f.From, f.To)
	filters, fargs, err := filterClauses(f, src)
	if err != nil {
		return "", nil, err
	}
	clauses := append([]string{src.timeCol + " >= ?", src.timeCol + " <= ?"}, filters...)
	args := append([]any{from, to}, fargs...)
	return strings.Join(clauses, " AND "), args, nil
}

// filterClauses renders everything except the time window. src is consulted
// only to reject filters a source cannot answer.
func filterClauses(f QueryFilter, src statsSource) ([]string, []any, error) {
	var clauses []string
	var args []any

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
		if src.rollup {
			return nil, nil, errors.New("port filter is not available on the rollup table")
		}
		clauses = append(clauses, "(src_port = ? OR dst_port = ? OR post_nat_src_port = ? OR post_nat_dst_port = ?)")
		args = append(args, f.Port, f.Port, f.Port, f.Port)
	}
	if pStr := strings.TrimSpace(f.Proto); pStr != "" {
		pNum, err := parseProtoFilter(pStr)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidFilter, err)
		}
		clauses = append(clauses, "proto = ?")
		args = append(args, pNum)
	}
	if ipFilter := strings.TrimSpace(f.IP); ipFilter != "" {
		if src.rollup {
			return nil, nil, errors.New("IP filter is not available on the rollup table")
		}
		startIP, endIP, isRange, err := parseIPOrCIDRRange(ipFilter)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidFilter, err)
		}
		if isRange {
			clauses = append(clauses, "((src_ip >= ? AND src_ip <= ?) OR (dst_ip >= ? AND dst_ip <= ?) OR (post_nat_src_ip >= ? AND post_nat_src_ip <= ?) OR (post_nat_dst_ip >= ? AND post_nat_dst_ip <= ?))")
			args = append(args, startIP, endIP, startIP, endIP, startIP, endIP, startIP, endIP)
		} else {
			clauses = append(clauses, "(src_ip = ? OR dst_ip = ? OR post_nat_src_ip = ? OR post_nat_dst_ip = ?)")
			args = append(args, startIP, startIP, startIP, startIP)
		}
	}

	return clauses, args, nil
}

// Columns exposed by each branch of the rollup union. Both branches present the
// same names and types so the rollup aggregate expressions (sum(flow_count),
// sum(packets), ...) run unchanged over the combined source.
const (
	rollupBranchCols = "minute AS t, protocol_version, proto, src_ip, dst_ip, dst_port, has_nat, packets, bytes, flow_count"
	rawBranchCols    = "toDateTime(toStartOfMinute(flow_end)) AS t, protocol_version, proto, src_ip, dst_ip, dst_port, has_nat, packets, bytes, toUInt64(1) AS flow_count"
)

// ceilMinute rounds t up to the next whole minute (a no-op when already aligned).
func ceilMinute(t time.Time) time.Time {
	trunc := t.Truncate(time.Minute)
	if trunc.Before(t) {
		return trunc.Add(time.Minute)
	}
	return trunc
}

// buildRollupUnion builds a FROM expression that answers a time window exactly
// while still using the rollup: whole minutes inside the window are read from
// flows_1m, and the partial first minute and everything from the last whole
// minute up to and including to are read from the raw flows table. Without this, the rollup could include flows up to a minute outside
// [from, to] and disagree with the raw table over the same window.
//
// The returned args are positional and must be passed in the order the
// placeholders appear in the expression (the branches are joined in order).
func buildRollupUnion(f QueryFilter, from, to time.Time) (string, []any, error) {
	filters, fargs, err := filterClauses(f, rollupSource)
	if err != nil {
		return "", nil, err
	}
	filterSQL := ""
	if len(filters) > 0 {
		filterSQL = " AND " + strings.Join(filters, " AND ")
	}

	fromS := ceilMinute(from)
	toS := to.Truncate(time.Minute)

	var branches []string
	var args []any
	if fromS.Before(toS) {
		branches = append(branches, "SELECT "+rollupBranchCols+" FROM flows_1m WHERE minute >= ? AND minute < ?"+filterSQL)
		args = append(args, fromS, toS)
		args = append(args, fargs...)
		if from.Before(fromS) {
			branches = append(branches, "SELECT "+rawBranchCols+" FROM flows WHERE flow_end >= ? AND flow_end < ?"+filterSQL)
			args = append(args, from, fromS)
			args = append(args, fargs...)
		}
		// Always present, even when to is minute-aligned: the window is
		// closed at to, so flows ending exactly then still belong to it.
		branches = append(branches, "SELECT "+rawBranchCols+" FROM flows WHERE flow_end >= ? AND flow_end <= ?"+filterSQL)
		args = append(args, toS, to)
		args = append(args, fargs...)
	} else {
		// The window contains no whole minute (it spans at most one), so the
		// raw table answers all of it.
		branches = append(branches, "SELECT "+rawBranchCols+" FROM flows WHERE flow_end >= ? AND flow_end <= ?"+filterSQL)
		args = append(args, from, to)
		args = append(args, fargs...)
	}
	return "(" + strings.Join(branches, " UNION ALL ") + ") AS src", args, nil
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
