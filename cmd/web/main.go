package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"conntrack-collector/internal/auth"
	"conntrack-collector/internal/model"
	"conntrack-collector/internal/store"
)

//go:embed static/*
var staticFS embed.FS

// maxQueryWindow bounds how far back one request may look. Data is kept for
// 365 days, so nothing older exists.
const maxQueryWindow = 366 * 24 * time.Hour

// flowStore is the part of the store the HTTP handlers need.
type flowStore interface {
	Ping(ctx context.Context) error
	ListHosts(ctx context.Context, from, to time.Time) ([]store.HostSummary, error)
	GetStats(ctx context.Context, f store.QueryFilter) (*store.StatsResponse, error)
	QueryFlows(ctx context.Context, f store.QueryFilter) ([]model.Flow, error)
}

type webServer struct {
	db flowStore
}

// exitConfig is the exit status for a configuration the server refuses to run
// with (EX_CONFIG in sysexits.h). The shipped systemd unit does not restart on
// it, because retrying cannot help until the config file is edited.
const exitConfig = 78

func fatalConfig(format string, args ...any) {
	log.Printf(format, args...)
	os.Exit(exitConfig)
}

func main() {
	configFlag := flag.String("config", DefaultConfigPath, "Path to JSON config file (listen address, TLS certificate, authentication)")
	hashPasswordFlag := flag.Bool("hash-password", false, "Read password from stdin, print PBKDF2-SHA256 hash, and exit")
	listenFlag := flag.String("listen", ":8090", "HTTP listen address:port (overrides config)")
	tlsCertFlag := flag.String("tls-cert", "", "Path to HAProxy-style combined PEM file (certificate chain + private key); overrides config")
	tlsReloadFlag := flag.Duration("tls-reload-interval", 30*time.Second, "How often to check tls-cert for changes on disk (overrides config)")
	authUserFlag := flag.String("auth-user", "", "Override web UI username from config")
	chAddrFlag := flag.String("ch-addr", envOrDefault("CLICKHOUSE_ADDR", "127.0.0.1:9000"), "ClickHouse native address (host:port)")
	chDBFlag := flag.String("ch-db", envOrDefault("CLICKHOUSE_DB", "netflow"), "ClickHouse database")
	chUserFlag := flag.String("ch-user", envOrDefault("CLICKHOUSE_USER", "netflow"), "ClickHouse username")
	chPassFlag := flag.String("ch-pass", os.Getenv("CLICKHOUSE_PASSWORD"), "ClickHouse password (or CLICKHOUSE_PASSWORD env)")
	flag.Parse()

	if *hashPasswordFlag {
		pw, err := auth.ReadPasswordFromInput(os.Stdin, os.Stderr)
		if err != nil {
			log.Fatalf("Failed to read password: %v", err)
		}
		hash, err := auth.HashPassword(pw)
		if err != nil {
			log.Fatalf("Failed to hash password: %v", err)
		}
		fmt.Println(hash)
		return
	}

	// SIGHUP's default action terminates the process, and systemd counts that
	// as a clean exit, so "systemctl reload" would silently stop a server that
	// has no TLS certificate to reload. Ignore it here; the certificate watcher
	// re-registers for SIGHUP when TLS is enabled.
	signal.Ignore(syscall.SIGHUP)

	explicitFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	cfg, err := LoadConfig(*configFlag, explicitFlags["config"])
	if err != nil {
		fatalConfig("Failed to load config: %v", err)
	}
	if explicitFlags["listen"] {
		cfg.Listen = *listenFlag
	}
	if explicitFlags["tls-cert"] {
		cfg.TLSCert = *tlsCertFlag
	}
	if explicitFlags["tls-reload-interval"] {
		cfg.TLSReloadInterval = tlsReloadFlag.String()
	}
	if explicitFlags["auth-user"] && *authUserFlag != "" {
		cfg.Auth.Username = *authUserFlag
	}

	tlsReloadInterval, err := ParseDurationField("tls_reload_interval", cfg.TLSReloadInterval)
	if err != nil {
		fatalConfig("%v", err)
	}

	// Check the authentication setup before anything else, so a server that
	// would be open by mistake never gets as far as listening.
	loginHTML, err := staticFS.ReadFile("static/login.html")
	if err != nil {
		log.Fatalf("Failed to load embedded login page: %v", err)
	}
	tlsEnabled := cfg.TLSCert != ""
	authMgr, err := auth.NewManager(cfg.Auth, tlsEnabled, loginHTML)
	if err != nil {
		fatalConfig("Authentication configuration error: %v", err)
	}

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

	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.routes(authMgr),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-sigCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		httpServer.Shutdown(shutdownCtx)
	}()

	var serveErr error
	if tlsEnabled {
		reloader, err := NewCertReloader(cfg.TLSCert)
		if err != nil {
			db.Close()
			log.Fatalf("Failed to initialize TLS certificate %s: %v", cfg.TLSCert, err)
		}
		reloader.StartWatcher(tlsReloadInterval)
		defer reloader.Stop()

		httpServer.TLSConfig = reloader.TLSConfig()
		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			db.Close()
			log.Fatalf("Failed to listen on %s: %v", cfg.Listen, err)
		}
		log.Printf("conntrack-collector-web listening on https://%s (ClickHouse: %s/%s, auto-reloading %s every %s)", cfg.Listen, *chAddrFlag, *chDBFlag, cfg.TLSCert, tlsReloadInterval)
		serveErr = httpServer.ServeTLS(ln, "", "")
	} else {
		if authMgr.Enabled() {
			log.Printf("[WARN] Web UI is serving over plain HTTP without TLS; consider configuring tls_cert for encrypted login and Secure cookies")
		}
		log.Printf("conntrack-collector-web listening on http://%s (ClickHouse: %s/%s)", cfg.Listen, *chAddrFlag, *chDBFlag)
		serveErr = httpServer.ListenAndServe()
	}
	if !errors.Is(serveErr, http.ErrServerClosed) {
		db.Close()
		log.Fatalf("HTTP server failed: %v", serveErr)
	}
	// Serve returns as soon as shutdown starts; wait for in-flight requests
	// to finish.
	<-drained
}

// routes builds the HTTP handler. The API and the static UI sit behind
// authMgr; the login, logout and SSO endpoints are served by it directly.
func (s *webServer) routes(authMgr *auth.Manager) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/hosts", s.handleHosts)
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/flows", s.handleFlows)

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("Failed to mount embedded static FS: %v", err)
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))

	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", s.handleHealthz)
	root.Handle("/", authMgr.Handler(mux))
	return root
}

func (s *webServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if err := s.db.Ping(ctx); err != nil {
		log.Printf("[WARN] healthz check failed: %v", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("unavailable\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

// writeQueryError answers a failed store call. Filter mistakes are the
// caller's and are reported as such; anything else is logged here and
// answered generically, so database details are not sent to clients.
func writeQueryError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrInvalidFilter):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
		// The client went away; nobody is listening for an answer.
	case errors.Is(err, context.DeadlineExceeded):
		log.Printf("[WARN] %s %s: query timed out", r.Method, r.URL.Path)
		writeJSONError(w, http.StatusGatewayTimeout, "query timed out; try a shorter time range")
	default:
		log.Printf("[ERROR] %s %s: %v", r.Method, r.URL.Path, err)
		writeJSONError(w, http.StatusInternalServerError, "query failed")
	}
}

func (s *webServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	hosts, err := s.db.ListHosts(ctx, time.Now().Add(-5*time.Minute), time.Now())
	if err != nil {
		log.Printf("[WARN] health check failed: %v", err)
		writeJSONError(w, http.StatusServiceUnavailable, "clickhouse unavailable")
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
		writeQueryError(w, r, err)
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
		writeQueryError(w, r, err)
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
		writeQueryError(w, r, err)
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
		from := f.UTC()
		if from.After(to) {
			return time.Time{}, time.Time{}, fmt.Errorf("'from' is after 'to'")
		}
		if to.Sub(from) > maxQueryWindow {
			return time.Time{}, time.Time{}, fmt.Errorf("time range exceeds %d days", int(maxQueryWindow.Hours()/24))
		}
		return from, to, nil
	}

	last := defaultLast
	if lastStr := strings.TrimSpace(q.Get("last")); lastStr != "" {
		d, err := parseLast(lastStr)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		last = d
	}
	return to.Add(-last), to, nil
}

// parseLast parses a lookback such as 15m, 6h or 7d.
func parseLast(s string) (time.Duration, error) {
	var d time.Duration
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		// Bound days before multiplying so the duration cannot overflow.
		if err != nil || days <= 0 || days > int(maxQueryWindow.Hours()/24) {
			return 0, fmt.Errorf("invalid 'last' duration %q", s)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		d, err = time.ParseDuration(s)
		if err != nil || d <= 0 {
			return 0, fmt.Errorf("invalid 'last' duration %q", s)
		}
	}
	if d > maxQueryWindow {
		return 0, fmt.Errorf("'last' exceeds %d days", int(maxQueryWindow.Hours()/24))
	}
	return d, nil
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
