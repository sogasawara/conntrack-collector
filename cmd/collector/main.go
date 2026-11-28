package main

import (
	"context"
	"flag"
	"fmt"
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
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	resolver, err := model.NewHostResolver(*hostsFlag, *hostsFileFlag, *rdnsFlag)
	if err != nil {
		log.Fatalf("Failed to initialize host resolver: %v", err)
	}

	db, err := store.Open(ctx, store.Config{
		Addr:     *chAddrFlag,
		Database: *chDBFlag,
		Username: *chUserFlag,
		Password: *chPassFlag,
	})
	if err != nil {
		log.Fatalf("Failed to connect to ClickHouse: %v", err)
	}
	defer db.Close()

	if err := db.EnsureSchema(ctx); err != nil {
		log.Fatalf("Failed to ensure ClickHouse schema: %v", err)
	}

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

	dec := decoder.New(resolver)
	flowCh := make(chan model.Flow, 32768)

	var packetsRx atomic.Uint64
	var flowsDecoded atomic.Uint64
	var flowsDropped atomic.Uint64
	var flowsInserted atomic.Uint64

	var wg sync.WaitGroup

	// Background ClickHouse batch writer
	wg.Add(1)
	go func() {
		defer wg.Done()
		batch := make([]model.Flow, 0, *batchSizeFlag)
		ticker := time.NewTicker(*flushIntervalFlag)
		defer ticker.Stop()

		flush := func() {
			if len(batch) == 0 {
				return
			}
			writeCtx, writeCancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := db.InsertFlows(writeCtx, batch); err != nil {
				log.Printf("[WARN] ClickHouse batch insert failed (%d flows): %v", len(batch), err)
			} else {
				flowsInserted.Add(uint64(len(batch)))
			}
			writeCancel()
			batch = batch[:0]
		}

		for {
			select {
			case f, ok := <-flowCh:
				if !ok {
					flush()
					return
				}
				batch = append(batch, f)
				if len(batch) >= *batchSizeFlag {
					flush()
				}
			case <-ticker.C:
				flush()
			}
		}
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
				log.Printf("[STATS] packets_rx=%d flows_decoded=%d flows_inserted=%d dropped=%d",
					packetsRx.Load(), flowsDecoded.Load(), flowsInserted.Load(), flowsDropped.Load())
			}
		}
	}()

	log.Printf("conntrack-collector listening on UDP %s (v5/v9/IPFIX) -> ClickHouse %s/%s", *listenFlag, *chAddrFlag, *chDBFlag)

	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("[WARN] UDP read error: %v", err)
			continue
		}

		packetsRx.Add(1)
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		flows, err := dec.DecodePacket(remoteAddr.IP, pkt, time.Now().UTC())
		if err != nil {
			log.Printf("[WARN] Decode error from %s: %v", remoteAddr.IP, err)
			continue
		}

		flowsDecoded.Add(uint64(len(flows)))
		for _, f := range flows {
			select {
			case flowCh <- f:
			default:
				flowsDropped.Add(1)
			}
		}
	}

	fmt.Println("Shutting down collector, flushing remaining flows...")
	close(flowCh)
	wg.Wait()
	fmt.Printf("Final totals: packets=%d decoded=%d inserted=%d dropped=%d\n",
		packetsRx.Load(), flowsDecoded.Load(), flowsInserted.Load(), flowsDropped.Load())
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
