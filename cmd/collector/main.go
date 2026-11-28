package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"conntrack-collector/internal/decoder"
	"conntrack-collector/internal/model"
	"conntrack-collector/internal/store"
)

const (
	insertTimeout = 15 * time.Second
	// maxServerRejections is how often a batch that ClickHouse itself refuses
	// is retried before it is given up on. An unreachable server is retried
	// for as long as the buffer has room.
	maxServerRejections = 5
	maxRetryBackoff     = 30 * time.Second
)

type counters struct {
	packetsRx     atomic.Uint64
	decodeErrors  atomic.Uint64
	flowsDecoded  atomic.Uint64
	flowsInserted atomic.Uint64
	flowsDropped  atomic.Uint64 // queue or retry buffer was full
	flowsLost     atomic.Uint64 // insert failed for good
}

func main() {
	listenFlag := flag.String("listen", ":9995", "UDP address:port to listen for NetFlow v5/v9/IPFIX")
	rcvBufFlag := flag.Int("rcvbuf", 8*1024*1024, "UDP socket receive buffer size in bytes")
	chAddrFlag := flag.String("ch-addr", envOrDefault("CLICKHOUSE_ADDR", "127.0.0.1:9000"), "ClickHouse native address (host:port)")
	chDBFlag := flag.String("ch-db", envOrDefault("CLICKHOUSE_DB", "netflow"), "ClickHouse database name")
	chUserFlag := flag.String("ch-user", envOrDefault("CLICKHOUSE_USER", "netflow"), "ClickHouse username")
	chPassFlag := flag.String("ch-pass", os.Getenv("CLICKHOUSE_PASSWORD"), "ClickHouse password (or CLICKHOUSE_PASSWORD env)")
	hostsFlag := flag.String("hosts", "", "Comma-separated exporter IP=hostname overrides (e.g. 192.168.1.1=router)")
	hostsFileFlag := flag.String("hosts-file", "", "Optional hosts file mapping exporter IPs to names")
	rdnsFlag := flag.Bool("rdns", true, "Enable cached reverse DNS lookup for unmapped exporter IPs")
	batchSizeFlag := flag.Int("batch-size", 2000, "Max flow records buffered before flushing to ClickHouse")
	flushIntervalFlag := flag.Duration("flush-interval", 2*time.Second, "Max time between ClickHouse batch flushes")
	maxPendingFlag := flag.Int("max-pending", 100000, "Max flow records held for retry while ClickHouse is unavailable")
	maxFlowAgeFlag := flag.Duration("max-flow-age", decoder.DefaultMaxFlowAge, "Flow end times older than this are treated as exporter clock skew and moved to the receive time")
	maxFutureSkewFlag := flag.Duration("max-future-skew", decoder.DefaultMaxFutureSkew, "Flow end times further ahead than this are treated as exporter clock skew and moved to the receive time")
	applySamplingFlag := flag.Bool("apply-sampling", true, "Scale packet and byte counters by the exporter's sampling rate")
	flag.Parse()

	switch {
	case *batchSizeFlag < 1:
		log.Fatalf("-batch-size must be at least 1")
	case *flushIntervalFlag <= 0:
		log.Fatalf("-flush-interval must be positive")
	case *maxPendingFlag < *batchSizeFlag:
		log.Fatalf("-max-pending must be at least -batch-size")
	case *maxFlowAgeFlag <= 0 || *maxFutureSkewFlag <= 0:
		log.Fatalf("-max-flow-age and -max-future-skew must be positive")
	case *rcvBufFlag <= 0:
		log.Fatalf("-rcvbuf must be positive")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	resolver, err := model.NewHostResolver(*hostsFlag, *hostsFileFlag, *rdnsFlag)
	if err != nil {
		log.Fatalf("Failed to initialize host resolver: %v", err)
	}

	db, err := store.OpenAndInit(ctx, store.Config{
		Addr:     *chAddrFlag,
		Database: *chDBFlag,
		Username: *chUserFlag,
		Password: *chPassFlag,
	})
	if err != nil {
		log.Fatalf("Failed to set up ClickHouse: %v", err)
	}
	defer db.Close()

	udpAddr, err := net.ResolveUDPAddr("udp", *listenFlag)
	if err != nil {
		log.Fatalf("Invalid listen address %q: %v", *listenFlag, err)
	}

	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Fatalf("Failed to listen UDP %s: %v", *listenFlag, err)
	}
	defer conn.Close()

	if err := conn.SetReadBuffer(*rcvBufFlag); err != nil {
		log.Printf("[WARN] Could not set UDP receive buffer to %d: %v", *rcvBufFlag, err)
	}
	// The kernel silently caps the request at net.core.rmem_max, so check
	// what was actually granted.
	if actual, ok := readBufferSize(conn); ok && actual < *rcvBufFlag {
		log.Printf("[WARN] UDP receive buffer is %d bytes, not the requested %d; raise it with: sysctl -w net.core.rmem_max=%d",
			actual, *rcvBufFlag, *rcvBufFlag)
	}

	dec := decoder.NewWithOptions(resolver, decoder.Options{
		MaxFlowAge:     *maxFlowAgeFlag,
		MaxFutureSkew:  *maxFutureSkewFlag,
		IgnoreSampling: !*applySamplingFlag,
	})
	flowCh := make(chan model.Flow, 32768)

	var stats counters
	var wg sync.WaitGroup

	// Background ClickHouse batch writer
	wg.Add(1)
	go func() {
		defer wg.Done()
		w := &batchWriter{
			db:         db,
			resolver:   resolver,
			stats:      &stats,
			batchSize:  *batchSizeFlag,
			maxPending: *maxPendingFlag,
			pending:    make([]model.Flow, 0, *batchSizeFlag),
		}
		w.run(flowCh, *flushIntervalFlag)
	}()

	// Periodic stats logger
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				logStats("[STATS]", &stats, dec)
			}
		}
	}()

	log.Printf("conntrack-collector listening on UDP %s (v5/v9/IPFIX) -> ClickHouse %s/%s", *listenFlag, *chAddrFlag, *chDBFlag)

	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	decodeLog := newLogLimiter(5, 10*time.Second)
	buf := make([]byte, 65535)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			log.Printf("[WARN] UDP read error: %v", err)
			continue
		}

		stats.packetsRx.Add(1)

		// The decoder does not keep a reference to the packet.
		flows, err := dec.DecodePacket(remoteAddr, buf[:n], time.Now().UTC())
		if err != nil {
			stats.decodeErrors.Add(1)
			decodeLog.Printf("[WARN] Decode error from %s: %v", remoteAddr.IP, err)
			continue
		}

		stats.flowsDecoded.Add(uint64(len(flows)))
		for _, f := range flows {
			select {
			case flowCh <- f:
			default:
				stats.flowsDropped.Add(1)
			}
		}
	}

	log.Printf("Shutting down collector, flushing remaining flows...")
	close(flowCh)
	wg.Wait()
	logStats("Final totals:", &stats, dec)
}

func logStats(prefix string, c *counters, dec *decoder.Decoder) {
	ds := dec.Stats()
	log.Printf("%s packets_rx=%d decode_errors=%d flows_decoded=%d flows_inserted=%d dropped=%d lost=%d templates=%d templates_rejected=%d missing_template=%d timestamps_clamped=%d",
		prefix,
		c.packetsRx.Load(), c.decodeErrors.Load(), c.flowsDecoded.Load(), c.flowsInserted.Load(),
		c.flowsDropped.Load(), c.flowsLost.Load(),
		ds.Templates, ds.TemplatesRejected, ds.MissingTemplate, ds.TimestampsClamped)
}

// flowInserter is the part of the store the writer needs.
type flowInserter interface {
	InsertFlows(ctx context.Context, flows []model.Flow) error
}

// batchWriter buffers flows and inserts them in batches. A failed insert
// keeps its rows and is retried with backoff, so a ClickHouse restart does
// not lose what was in flight. The buffer is bounded by maxPending; beyond
// that new flows are dropped and counted.
type batchWriter struct {
	db         flowInserter
	resolver   *model.HostResolver
	stats      *counters
	batchSize  int
	maxPending int

	pending  []model.Flow
	failures int
	retryAt  time.Time
}

func (w *batchWriter) run(flowCh <-chan model.Flow, flushInterval time.Duration) {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		select {
		case f, ok := <-flowCh:
			if !ok {
				w.flush(true)
				return
			}
			if len(w.pending) >= w.maxPending {
				w.stats.flowsDropped.Add(1)
				continue
			}
			w.pending = append(w.pending, f)
			if len(w.pending) >= w.batchSize {
				w.flush(false)
			}
		case <-ticker.C:
			w.flush(false)
		}
	}
}

// flush tries to insert everything pending. With final set it is the last
// attempt before shutdown, so it ignores the retry backoff and gives up on
// failure.
func (w *batchWriter) flush(final bool) {
	if len(w.pending) == 0 {
		return
	}
	if !final && time.Now().Before(w.retryAt) {
		return
	}

	// Reverse DNS completes in the background, so pick up names that have
	// arrived since these flows were decoded.
	if w.resolver != nil {
		for i := range w.pending {
			w.pending[i].Host = w.resolver.Resolve(w.pending[i].ExporterIP)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), insertTimeout)
	err := w.db.InsertFlows(ctx, w.pending)
	cancel()

	if err == nil {
		w.stats.flowsInserted.Add(uint64(len(w.pending)))
		w.reset()
		return
	}

	w.failures++
	giveUp := final ||
		errors.Is(err, store.ErrInvalidBatch) ||
		(store.IsServerRejection(err) && w.failures >= maxServerRejections)
	if giveUp {
		log.Printf("[ERROR] ClickHouse insert failed, discarding %d flows after %d attempt(s): %v", len(w.pending), w.failures, err)
		w.stats.flowsLost.Add(uint64(len(w.pending)))
		w.reset()
		return
	}

	backoff := retryBackoff(w.failures)
	w.retryAt = time.Now().Add(backoff)
	log.Printf("[WARN] ClickHouse insert failed (%d flows held, attempt %d, retrying in %s): %v", len(w.pending), w.failures, backoff, err)
}

func (w *batchWriter) reset() {
	// Do not keep a buffer that grew during an outage alive forever.
	if cap(w.pending) > 4*w.batchSize {
		w.pending = make([]model.Flow, 0, w.batchSize)
	} else {
		w.pending = w.pending[:0]
	}
	w.failures = 0
	w.retryAt = time.Time{}
}

// retryBackoff doubles from one second up to maxRetryBackoff.
func retryBackoff(failures int) time.Duration {
	d := time.Second
	for i := 1; i < failures && d < maxRetryBackoff; i++ {
		d *= 2
	}
	if d > maxRetryBackoff {
		d = maxRetryBackoff
	}
	return d
}

// logLimiter passes at most burst messages per window and reports how many
// it held back, so a stream of bad packets cannot flood the log.
type logLimiter struct {
	burst       int
	window      time.Duration
	windowStart time.Time
	count       int
	suppressed  int
}

func newLogLimiter(burst int, window time.Duration) *logLimiter {
	return &logLimiter{burst: burst, window: window}
}

func (l *logLimiter) Printf(format string, args ...any) {
	now := time.Now()
	if now.Sub(l.windowStart) >= l.window {
		if l.suppressed > 0 {
			log.Printf("[WARN] %d similar messages suppressed in the last %s", l.suppressed, l.window)
		}
		l.windowStart = now
		l.count = 0
		l.suppressed = 0
	}
	if l.count >= l.burst {
		l.suppressed++
		return
	}
	l.count++
	log.Printf(format, args...)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
