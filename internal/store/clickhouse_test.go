package store

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseIPOrCIDRRange(t *testing.T) {
	s, e, isRange, err := parseIPOrCIDRRange("192.168.1.5")
	if err != nil || isRange {
		t.Fatalf("unexpected single IP result: isRange=%v err=%v", isRange, err)
	}
	if s.String() != "192.168.1.5" || !s.Equal(e) {
		t.Fatalf("unexpected single IP bounds: %s .. %s", s, e)
	}

	s4, e4, isRange4, err := parseIPOrCIDRRange("192.168.1.0/24")
	if err != nil || !isRange4 {
		t.Fatalf("unexpected IPv4 CIDR result: isRange=%v err=%v", isRange4, err)
	}
	if s4.String() != "192.168.1.0" || e4.String() != "192.168.1.255" {
		t.Fatalf("expected 192.168.1.0..192.168.1.255, got %s..%s", s4, e4)
	}

	s6, e6, isRange6, err := parseIPOrCIDRRange("2001:db8::/32")
	if err != nil || !isRange6 {
		t.Fatalf("unexpected IPv6 CIDR result: isRange=%v err=%v", isRange6, err)
	}
	if s6.String() != "2001:db8::" || e6.String() != "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff" {
		t.Fatalf("unexpected IPv6 range: %s..%s", s6, e6)
	}
}

func TestBuildFlowWhere(t *testing.T) {
	from := time.Date(2026, 1, 2, 3, 4, 45, 0, time.UTC)
	to := from.Add(time.Hour)

	where, args, err := buildFlowWhere(QueryFilter{From: from, To: to, Host: " router ", ProtocolVersion: "IPFIX", Proto: "tcp", NATOnly: true, Port: 443, IP: "10.0.0.0/8"}, rawSource)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"flow_end >= ?", "flow_end <= ?", "host = ?", "protocol_version = ?", "has_nat = 1", "src_port = ?", "proto = ?", "post_nat_dst_ip <= ?"} {
		if !strings.Contains(where, want) {
			t.Errorf("WHERE is missing %q: %s", want, where)
		}
	}
	if got := strings.Count(where, "?"); got != len(args) {
		t.Errorf("%d placeholders but %d args", got, len(args))
	}
	if args[0] != from || args[2] != "router" || args[3] != "ipfix" {
		t.Errorf("unexpected args: %v", args[:4])
	}

	// buildFlowWhere is time-exact for any source; rollup-backed windows are
	// built separately by buildRollupUnion.
	where, args, err = buildFlowWhere(QueryFilter{From: from, To: to, Host: "router"}, rollupSource)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(where, "minute >= ? AND minute <= ?") {
		t.Errorf("rollup WHERE = %s", where)
	}
	if got := args[0].(time.Time); !got.Equal(from) {
		t.Errorf("time window was altered: %s", got)
	}
}

func TestBuildRollupUnion(t *testing.T) {
	aligned := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	mid := aligned.Add(45 * time.Second)

	cases := []struct {
		name       string
		from, to   time.Time
		wantRollup int
		wantRaw    int
	}{
		// The closing edge always comes from the raw table, because the window
		// includes flows ending exactly at to.
		{"minute aligned", aligned, aligned.Add(time.Hour), 1, 1},
		{"partial both edges", mid, aligned.Add(time.Hour + 30*time.Second), 1, 2},
		{"aligned start partial end", aligned, aligned.Add(10*time.Minute + 20*time.Second), 1, 1},
		{"partial start aligned end", mid, aligned.Add(10 * time.Minute), 1, 2},
		{"within one minute", mid, mid.Add(10 * time.Second), 0, 1},
		{"one aligned minute", aligned, aligned.Add(time.Minute), 1, 1},
		{"empty", aligned, aligned, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expr, args, err := buildRollupUnion(QueryFilter{From: tc.from, To: tc.to}, tc.from, tc.to)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(expr, "FROM flows_1m"); got != tc.wantRollup {
				t.Errorf("rollup branches = %d, want %d: %s", got, tc.wantRollup, expr)
			}
			if got := strings.Count(expr, "FROM flows "); got != tc.wantRaw {
				t.Errorf("raw branches = %d, want %d: %s", got, tc.wantRaw, expr)
			}
			if got := strings.Count(expr, "?"); got != len(args) {
				t.Errorf("%d placeholders but %d args: %s", got, len(args), expr)
			}
		})
	}

	// Filters apply to every branch, and each branch carries their args.
	expr, args, err := buildRollupUnion(QueryFilter{Host: "router", Proto: "tcp", NATOnly: true}, mid, aligned.Add(2*time.Hour+5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(expr, "host = ?"); got != 3 {
		t.Errorf("host filter on %d branches, want 3: %s", got, expr)
	}
	if got := strings.Count(expr, "?"); got != len(args) {
		t.Errorf("%d placeholders but %d args: %s", got, len(args), expr)
	}

	// The rollup path must reject filters only the raw table can answer.
	if _, _, err := buildRollupUnion(QueryFilter{Port: 443}, mid, mid.Add(time.Hour)); err == nil {
		t.Error("port filter accepted for the rollup union")
	}

	if got := ceilMinute(mid); !got.Equal(aligned.Add(time.Minute)) {
		t.Errorf("ceilMinute(%s) = %s", mid, got)
	}
	if got := ceilMinute(aligned); !got.Equal(aligned) {
		t.Errorf("ceilMinute(aligned minute) = %s", got)
	}
}

func TestInvalidFiltersAreMarked(t *testing.T) {
	for _, f := range []QueryFilter{
		{IP: "not-an-ip"},
		{IP: "10.0.0.0/99"},
		{Proto: "nonsense"},
		{Proto: "300"},
	} {
		_, _, err := buildFlowWhere(f, rawSource)
		if !errors.Is(err, ErrInvalidFilter) {
			t.Errorf("%+v: err = %v, want ErrInvalidFilter", f, err)
		}
	}
}

func TestStatsSourceSelection(t *testing.T) {
	if src := statsSourceFor(QueryFilter{Host: "router", Proto: "tcp", NATOnly: true, ProtocolVersion: "nfv9"}); !src.rollup {
		t.Error("host/proto/version/NAT filters should be answered from the rollup")
	}
	for _, f := range []QueryFilter{{IP: "10.0.0.1"}, {Port: 443}} {
		if src := statsSourceFor(f); src.rollup {
			t.Errorf("%+v needs columns only the raw table has", f)
		}
		// Asking the rollup for them anyway must fail loudly, not match nothing.
		if _, _, err := buildFlowWhere(f, rollupSource); err == nil {
			t.Errorf("%+v was accepted for the rollup", f)
		}
	}
}

func TestFillTimeSeries(t *testing.T) {
	from := time.Date(2026, 1, 2, 3, 0, 30, 0, time.UTC)
	to := from.Add(4 * time.Minute)
	at := func(min int) time.Time { return time.Date(2026, 1, 2, 3, min, 0, 0, time.UTC) }

	got := fillTimeSeries([]TimeBucket{
		{Timestamp: at(1), Flows: 3, Bytes: 300},
		{Timestamp: at(4), Flows: 1, Bytes: 50},
	}, from, to, 60)

	if len(got) != 5 {
		t.Fatalf("got %d buckets, want 5 (03:00..03:04)", len(got))
	}
	wantFlows := []uint64{0, 3, 0, 0, 1}
	for i, b := range got {
		if !b.Timestamp.Equal(at(i)) || b.Flows != wantFlows[i] {
			t.Errorf("bucket %d = %s flows=%d", i, b.Timestamp, b.Flows)
		}
	}

	if got := fillTimeSeries(nil, from, to, 60); len(got) != 5 {
		t.Errorf("an empty result should still yield 5 zero buckets, got %d", len(got))
	}

	// A range with too many buckets is returned as-is rather than exploded.
	rows := []TimeBucket{{Timestamp: at(1), Flows: 3}}
	if got := fillTimeSeries(rows, from, from.Add(10*365*24*time.Hour), 60); len(got) != 1 {
		t.Errorf("oversized range was filled to %d buckets", len(got))
	}
}

func TestBucketCountStaysBounded(t *testing.T) {
	for _, d := range []time.Duration{15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour, 90 * 24 * time.Hour, 366 * 24 * time.Hour} {
		from := time.Unix(1700000000, 0)
		n := int(d.Seconds()) / chooseBucketSeconds(from, from.Add(d))
		if n > 400 {
			t.Errorf("window %v produces %d buckets", d, n)
		}
	}
}

func TestRunLimited(t *testing.T) {
	var running, peak, done atomic.Int32
	task := func(ctx context.Context) error {
		n := running.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(5 * time.Millisecond)
		running.Add(-1)
		done.Add(1)
		return nil
	}
	tasks := make([]func(context.Context) error, 12)
	for i := range tasks {
		tasks[i] = task
	}
	if err := runLimited(context.Background(), 3, tasks...); err != nil {
		t.Fatal(err)
	}
	if done.Load() != 12 || peak.Load() > 3 {
		t.Errorf("done=%d peak=%d", done.Load(), peak.Load())
	}

	// The first failure is returned and cancels tasks still waiting or running.
	boom := errors.New("boom")
	var cancelled atomic.Int32
	err := runLimited(context.Background(), 2,
		func(ctx context.Context) error { return boom },
		func(ctx context.Context) error { <-ctx.Done(); cancelled.Add(1); return ctx.Err() },
		func(ctx context.Context) error { <-ctx.Done(); cancelled.Add(1); return ctx.Err() },
	)
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}
}

func TestDatabaseNameIsValidated(t *testing.T) {
	for _, name := range []string{"netflow", "flows_prod", "_x1"} {
		if _, err := (Config{Database: name}).withDefaults(); err != nil {
			t.Errorf("%q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"net`flow", "a b", "1abc", "x;DROP DATABASE y", "a.b"} {
		if _, err := (Config{Database: name}).withDefaults(); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
	cfg, _ := (Config{}).withDefaults()
	if cfg.Database != "netflow" || cfg.Username != "netflow" || cfg.Addr != "127.0.0.1:9000" {
		t.Errorf("defaults = %+v", cfg)
	}
}
