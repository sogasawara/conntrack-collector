package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"conntrack-collector/internal/auth"
)

func generateCombinedPEM(t *testing.T, cn string, serial int64) []byte {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	keyBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		t.Fatalf("encode cert pem: %v", err)
	}
	if err := pem.Encode(&buf, &pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}); err != nil {
		t.Fatalf("encode key pem: %v", err)
	}
	return buf.Bytes()
}

func TestConfigDefaultsAndLoading(t *testing.T) {
	def := DefaultConfig()
	if def.Listen != ":8090" || def.Auth.Username != "admin" || def.Auth.SessionTTL != "24h" {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	// With no login method configured the server must refuse to start.
	if _, err := auth.NewManager(def.Auth, false, nil); err == nil {
		t.Fatalf("default config must not yield a working (open) auth setup")
	}

	missingPath := filepath.Join(t.TempDir(), "missing.json")
	cfg, err := LoadConfig(missingPath, false)
	if err != nil {
		t.Fatalf("expected non-explicit missing config to succeed, got %v", err)
	}
	if cfg.Listen != ":8090" || cfg.Auth.Username != "admin" {
		t.Fatalf("unexpected default config values: %+v", cfg)
	}
	if _, err := LoadConfig(missingPath, true); err == nil {
		t.Fatalf("expected explicit missing config to fail")
	}

	cfgPath := filepath.Join(t.TempDir(), "web.json")
	raw := `{
		"listen": "127.0.0.1:8443",
		"tls_cert": "/tmp/cert.pem",
		"auth": {
			"username": "flowadmin",
			"password_hash": "$pbkdf2-sha256$i=310000$c2FsdA$aGFzaA"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	loaded, err := LoadConfig(cfgPath, true)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if loaded.Listen != "127.0.0.1:8443" || loaded.TLSCert != "/tmp/cert.pem" || loaded.Auth.Username != "flowadmin" ||
		loaded.TLSReloadInterval != "30s" || loaded.Auth.SessionTTL != "24h" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
}

func TestConfigRejectsUnknownFields(t *testing.T) {
	// A misspelled key must stop startup instead of being silently dropped
	// (here "tls_certs" would otherwise leave the login page on plain HTTP).
	cfgPath := filepath.Join(t.TempDir(), "web.json")
	raw := `{"listen": "127.0.0.1:8443", "tls_certs": "/etc/conntrack-collector/server.pem"}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := LoadConfig(cfgPath, true); err == nil || !strings.Contains(err.Error(), "tls_certs") {
		t.Fatalf("expected unknown field error naming tls_certs, got %v", err)
	}

	// The shipped example must keep loading.
	if _, err := LoadConfig("../../deploy/web.example.json", true); err != nil {
		t.Fatalf("deploy/web.example.json failed to load: %v", err)
	}
}

// The whole server with sign-in required: nothing but the login endpoints is
// reachable without a session, and everything is with one.
func TestAPIAndUIRequireLogin(t *testing.T) {
	hash, err := auth.HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	loginHTML, err := staticFS.ReadFile("static/login.html")
	if err != nil {
		t.Fatalf("read login.html: %v", err)
	}
	mgr, err := auth.NewManager(auth.Config{Username: "admin", PasswordHash: hash, SessionTTL: "1h"}, true, loginHTML)
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}

	fs := &fakeStore{}
	ts := httptest.NewTLSServer((&webServer{db: fs}).routes(mgr))
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	get := func(path string) *http.Response {
		t.Helper()
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		return resp
	}

	// Without a session: every API route is refused before reaching the store.
	for _, path := range []string{"/api/stats?host=router", "/api/flows", "/api/hosts", "/api/health"} {
		if resp := get(path); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s without a session: %d, want 401", path, resp.StatusCode)
		}
	}
	if fs.filter.Host != "" {
		t.Fatalf("an unauthenticated request reached the store")
	}
	// The UI itself, and the raw login page file, redirect to the login route.
	for _, path := range []string{"/", "/index.html", "/login.html"} {
		if resp := get(path); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
			t.Errorf("GET %s without a session: %d -> %q, want 302 -> /login", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	// The login page, its config, and minimal /healthz probe are public.
	if resp := get("/healthz"); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz: %d", resp.StatusCode)
	}
	if resp := get("/login"); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login: %d", resp.StatusCode)
	}
	if resp := get("/auth/config"); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/config: %d", resp.StatusCode)
	}

	login := func(password string) *http.Response {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"username": "admin", "password": password})
		resp, err := client.Post(ts.URL+"/login", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("POST /login: %v", err)
		}
		resp.Body.Close()
		return resp
	}
	if resp := login("wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad password: %d, want 401", resp.StatusCode)
	}
	if resp := login("correct-horse-battery"); resp.StatusCode != http.StatusOK {
		t.Fatalf("good password: %d, want 200", resp.StatusCode)
	}

	// With a session: the API answers and says sign-in is in force.
	resp := get("/api/stats?host=router")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Auth-Enabled") != "true" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("authed /api/stats: %d (X-Auth-Enabled=%q, Cache-Control=%q)", resp.StatusCode, resp.Header.Get("X-Auth-Enabled"), resp.Header.Get("Cache-Control"))
	}
	if fs.filter.Host != "router" {
		t.Fatalf("authenticated request did not reach the store")
	}
	if resp := get("/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("authed GET /: %d", resp.StatusCode)
	}

	// Signing out ends it.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/logout", nil)
	req.Header.Set("Accept", "application/json")
	out, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /logout: %v", err)
	}
	out.Body.Close()
	if resp := get("/api/stats"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after logout: %d, want 401", resp.StatusCode)
	}
}

func TestCombinedPEMCertAutoReload(t *testing.T) {
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "server.pem")

	if err := os.WriteFile(pemPath, generateCombinedPEM(t, "cert-v1", 101), 0o600); err != nil {
		t.Fatalf("write initial pem: %v", err)
	}

	reloader, err := NewCertReloader(pemPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	reloader.StartWatcher(25 * time.Millisecond)
	defer reloader.Stop()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
		TLSConfig: reloader.TLSConfig(),
	}
	go func() {
		_ = srv.ServeTLS(ln, "", "")
	}()
	defer srv.Close()

	fetchSerial := func() *big.Int {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer conn.Close()
		certs := conn.ConnectionState().PeerCertificates
		if len(certs) == 0 {
			t.Fatalf("no peer certificates returned")
		}
		return certs[0].SerialNumber
	}

	if got := fetchSerial(); got.Int64() != 101 {
		t.Fatalf("expected initial cert serial 101, got %d", got.Int64())
	}

	// Atomically replace the combined PEM file with serial 202 (ensure distinct mtime)
	tmpPath := filepath.Join(dir, "server.pem.tmp")
	if err := os.WriteFile(tmpPath, generateCombinedPEM(t, "cert-v2", 202), 0o600); err != nil {
		t.Fatalf("write new pem: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(tmpPath, future, future)
	if err := os.Rename(tmpPath, pemPath); err != nil {
		t.Fatalf("rename pem: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var gotSerial int64
	for time.Now().Before(deadline) {
		gotSerial = fetchSerial().Int64()
		if gotSerial == 202 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if gotSerial != 202 {
		t.Fatalf("expected auto-reloaded cert serial 202, got %d", gotSerial)
	}

	// Corrupt the file on disk and ensure reload fails gracefully while keeping cert 202 active.
	if err := os.WriteFile(pemPath, []byte("not-a-valid-pem"), 0o600); err != nil {
		t.Fatalf("write corrupt pem: %v", err)
	}
	_ = os.Chtimes(pemPath, future.Add(2*time.Second), future.Add(2*time.Second))
	if _, err := reloader.ReloadIfChanged(); err == nil {
		t.Fatalf("expected error reloading corrupt pem")
	}
	if got := fetchSerial(); got.Int64() != 202 {
		t.Fatalf("expected last valid cert 202 to stay active on reload failure, got %d", got.Int64())
	}
}
