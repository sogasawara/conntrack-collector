package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"conntrack-collector/internal/store"
)

//go:embed static/*
var staticFS embed.FS

type webServer struct {
	db *store.Store
}

func main() {
	listenFlag := flag.String("listen", ":8090", "HTTP listen address:port")
	chAddrFlag := flag.String("ch-addr", envOrDefault("CLICKHOUSE_ADDR", "127.0.0.1:9000"), "ClickHouse native address (host:port)")
	chDBFlag := flag.String("ch-db", envOrDefault("CLICKHOUSE_DB", "netflow"), "ClickHouse database")
	chUserFlag := flag.String("ch-user", envOrDefault("CLICKHOUSE_USER", "netflow"), "ClickHouse username")
	chPassFlag := flag.String("ch-pass", os.Getenv("CLICKHOUSE_PASSWORD"), "ClickHouse password (or CLICKHOUSE_PASSWORD env)")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	db, err := store.Open(ctx, store.Config{
		Addr:     *chAddrFlag,
		Database: *chDBFlag,
		Username: *chUserFlag,
		Password: *chPassFlag,
	})
	cancel()
	if err != nil {
		log.Fatalf("Failed to connect to ClickHouse at %s: %v", *chAddrFlag, err)
	}
	defer db.Close()

	srv := &webServer{db: db}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", srv.handleHealth)
	mux.HandleFunc("/api/hosts", srv.handleHosts)
	mux.HandleFunc("/api/stats", srv.handleStats)
	mux.HandleFunc("/api/flows", srv.handleFlows)

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("Failed to mount embedded static FS: %v", err)
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))

	log.Printf("conntrack-collector-web listening on http://%s (ClickHouse: %s/%s)", *listenFlag, *chAddrFlag, *chDBFlag)
	log.Fatal(http.ListenAndServe(*listenFlag, mux))
}

func (s *webServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	hosts, err := s.db.ListHosts(ctx, time.Now().Add(-5*time.Minute), time.Now())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"active_hosts": len(hosts),
	})
}

func (s *webServer) handleHosts(w http.ResponseWriter, r *http.Request) {
	from, to, err := parseQueryWindow(r, 24*time.Hour)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	hosts, err := s.db.ListHosts(ctx, from, to)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, hosts)
}

func (s *webServer) handleStats(w http.ResponseWriter, r *http.Request) {
	filter, err := parseQueryFilter(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	stats, err := s.db.GetStats(ctx, filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *webServer) handleFlows(w http.ResponseWriter, r *http.Request) {
	filter, err := parseQueryFilter(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	flows, err := s.db.QueryFlows(ctx, filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, flows)
}

func parseQueryFilter(r *http.Request) (store.QueryFilter, error) {
	q := r.URL.Query()
	from, to, err := parseQueryWindow(r, 1*time.Hour)
	if err != nil {
		return store.QueryFilter{}, err
	}

	var port uint16
	if pStr := strings.TrimSpace(q.Get("port")); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 0 || p > 65535 {
			return store.QueryFilter{}, fmt.Errorf("invalid port %q", pStr)
		}
		port = uint16(p)
	}

	limit := 150
	if lStr := strings.TrimSpace(q.Get("limit")); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 {
			limit = l
		}
	}

	offset := 0
	if oStr := strings.TrimSpace(q.Get("offset")); oStr != "" {
		if o, err := strconv.Atoi(oStr); err == nil && o >= 0 {
			offset = o
		}
	}

	natOnly := strings.EqualFold(q.Get("nat"), "true") || q.Get("nat") == "1"

	return store.QueryFilter{
		From:            from,
		To:              to,
		Host:            strings.TrimSpace(q.Get("host")),
		ProtocolVersion: strings.TrimSpace(q.Get("version")),
		IP:              strings.TrimSpace(q.Get("ip")),
		Port:            port,
		Proto:           strings.TrimSpace(q.Get("proto")),
		NATOnly:         natOnly,
		Limit:           limit,
		Offset:          offset,
	}, nil
}

func parseQueryWindow(r *http.Request, defaultLast time.Duration) (time.Time, time.Time, error) {
	q := r.URL.Query()
	now := time.Now().UTC()
	to := now
	if toStr := strings.TrimSpace(q.Get("to")); toStr != "" {
		t, err := time.Parse(time.RFC3339, toStr)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid 'to' timestamp: %w", err)
		}
		to = t.UTC()
	}

	if fromStr := strings.TrimSpace(q.Get("from")); fromStr != "" {
		f, err := time.Parse(time.RFC3339, fromStr)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid 'from' timestamp: %w", err)
		}
		return f.UTC(), to, nil
	}

	lastStr := strings.TrimSpace(q.Get("last"))
	if lastStr == "" {
		return to.Add(-defaultLast), to, nil
	}
	if strings.HasSuffix(lastStr, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(lastStr, "d"))
		if err != nil || days <= 0 {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid 'last' duration %q", lastStr)
		}
		return to.Add(-time.Duration(days) * 24 * time.Hour), to, nil
	}
	d, err := time.ParseDuration(lastStr)
	if err != nil || d <= 0 {
		return time.Time{}, time.Time{}, fmt.Errorf("invalid 'last' duration %q", lastStr)
	}
	return to.Add(-d), to, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
