package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testStats struct {
	TotalFlows int `json:"total_flows"`
}

// testProtectedHandler stands in for the application behind the login.
func testProtectedHandler(totalFlows int) http.Handler {
	mux := http.NewServeMux()
	api := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(testStats{TotalFlows: totalFlows})
	}
	mux.HandleFunc("/api/stats", api)
	mux.HandleFunc("/api/flows", api)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("dashboard"))
	})
	return mux
}

func TestSessionSecretMinimumLength(t *testing.T) {
	base := Config{Username: "admin", Password: "pw", SessionTTL: "1h"}

	short := base
	short.SessionSecret = "hunter2"
	if _, err := NewManager(short, false, []byte("login")); err == nil {
		t.Fatalf("expected short session_secret to be rejected")
	}

	long := base
	long.SessionSecret = strings.Repeat("k", minSessionSecret)
	if _, err := NewManager(long, false, []byte("login")); err != nil {
		t.Fatalf("expected %d-char session_secret to be accepted: %v", minSessionSecret, err)
	}
}

func TestLoginRateLimiterIsAtomicUnderConcurrency(t *testing.T) {
	// Concurrent attempts must not all slip through before any is counted.
	l := newLoginRateLimiter()
	const attempts = 200
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.allow("203.0.113.7") {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != loginMaxFailures {
		t.Fatalf("expected exactly %d of %d concurrent attempts allowed, got %d", loginMaxFailures, attempts, got)
	}
	if !l.allow("203.0.113.8") {
		t.Fatalf("expected a different client IP to be unaffected")
	}

	// The window slides: once it has passed, the client may try again.
	base := time.Now()
	l.now = func() time.Time { return base.Add(loginFailureWindow + time.Second) }
	if !l.allow("203.0.113.7") {
		t.Fatalf("expected attempts to be allowed again after the window elapsed")
	}
}

func TestPasswordHashAndAuthFailClosed(t *testing.T) {
	hash, err := HashPassword("s3cr3t-pass!")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if !strings.HasPrefix(hash, "$pbkdf2-sha256$i=310000$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}

	ok, err := VerifyPasswordHash("s3cr3t-pass!", hash)
	if err != nil || !ok {
		t.Fatalf("expected password verification to succeed, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPasswordHash("wrong-pass", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}

	// Fail closed when neither password_hash nor password is configured.
	if _, err := NewManager(Config{Username: "admin", SessionTTL: "1h"}, false, []byte("login")); err == nil {
		t.Fatalf("expected NewManager to fail closed when no password is set")
	}

	// Explicit allow_insecure_no_auth permits unauthenticated mode.
	noAuth, err := NewManager(Config{AllowInsecureNoAuth: true}, false, []byte("login"))
	if err != nil {
		t.Fatalf("expected allow_insecure_no_auth to succeed: %v", err)
	}
	if noAuth.enabled {
		t.Fatalf("expected auth to be disabled when allow_insecure_no_auth=true")
	}
}

func TestAuthHTTPFlowAndRateLimiting(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}

	authMgr, err := NewManager(Config{
		Username:     "admin",
		PasswordHash: hash,
		SessionTTL:   "1h",
	}, true, []byte("<html>login page</html>"))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	ts := httptest.NewTLSServer(authMgr.Handler(testProtectedHandler(42)))
	defer ts.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// 1. Unauthenticated / redirects to /login
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("expected 302 -> /login, got %d (%s)", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 2. Unauthenticated /api/stats returns 401
	resp, err = client.Get(ts.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/stats, got %d", resp.StatusCode)
	}

	// 3. GET /login returns 200
	resp, err = client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /login, got %d", resp.StatusCode)
	}

	// 4. Invalid login returns 401
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "wrong"})
	resp, err = client.Post(ts.URL+"/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("POST /login invalid: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad password, got %d", resp.StatusCode)
	}

	// 5. Valid login sets HttpOnly + Secure cookie
	loginBody, _ = json.Marshal(map[string]string{"username": "admin", "password": "correct-horse-battery"})
	resp, err = client.Post(ts.URL+"/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("POST /login valid: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", resp.StatusCode)
	}
	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || !sessionCookie.Secure {
		t.Fatalf("expected HttpOnly+Secure session cookie, got %+v", sessionCookie)
	}

	// 6. Authenticated /api/stats succeeds
	resp, err = client.Get(ts.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats authed: %v", err)
	}
	var stats testStats
	if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || stats.TotalFlows != 42 {
		t.Fatalf("expected 200 and TotalFlows=42, got %d and %+v", resp.StatusCode, stats)
	}

	// 7. Tampered cookie is rejected
	tamperReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/flows", nil)
	tamperReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie.Value + "x"})
	noJarClient := ts.Client()
	resp, err = noJarClient.Do(tamperReq)
	if err != nil {
		t.Fatalf("tampered request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected tampered cookie to return 401, got %d", resp.StatusCode)
	}

	// 8. Logout clears session
	logoutReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/logout", nil)
	logoutReq.Header.Set("Accept", "application/json")
	resp, err = client.Do(logoutReq)
	if err != nil {
		t.Fatalf("POST /logout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", resp.StatusCode)
	}
	resp, err = client.Get(ts.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats post-logout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", resp.StatusCode)
	}

	// 9. Rate limiter triggers 429 after loginMaxFailures
	for i := 0; i < loginMaxFailures; i++ {
		badBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "nope"})
		resp, err = noJarClient.Post(ts.URL+"/login", "application/json", bytes.NewReader(badBody))
		if err != nil {
			t.Fatalf("rate limit attempt %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on attempt %d, got %d", i, resp.StatusCode)
		}
	}
	badBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "nope"})
	resp, err = noJarClient.Post(ts.URL+"/login", "application/json", bytes.NewReader(badBody))
	if err != nil {
		t.Fatalf("rate limit excess attempt: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d failed attempts, got %d", loginMaxFailures, resp.StatusCode)
	}
}

func TestLimiterKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"::ffff:203.0.113.7":   "203.0.113.7",
		"2001:db8:1:2::5":      "2001:db8:1:2::/64",
		"2001:db8:1:2:a:b:c:d": "2001:db8:1:2::/64",
		"2001:db8:1:3::5":      "2001:db8:1:3::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not-an-ip":            "not-an-ip",
	} {
		if got := limiterKey(in); got != want {
			t.Errorf("limiterKey(%q) = %q, want %q", in, got, want)
		}
	}

	// Addresses in one IPv6 /64 share a budget; they are one host's to mint.
	l := newLoginRateLimiter()
	for i := 0; i < loginMaxFailures; i++ {
		if !l.allow(limiterKey("2001:db8:1:2::" + strconv.FormatInt(int64(i+1), 16))) {
			t.Fatalf("attempt %d should be allowed", i)
		}
	}
	if l.allow(limiterKey("2001:db8:1:2::ffff")) {
		t.Fatalf("a fresh address in the same /64 escaped the limit")
	}
	if !l.allow(limiterKey("2001:db8:1:3::1")) {
		t.Fatalf("a different /64 should be unaffected")
	}
}

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	mgr, err := NewManager(Config{Username: "admin", Password: "pw", SessionTTL: "1h"}, false, []byte("login"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func TestSignedBlobsAreBoundToTheirPurpose(t *testing.T) {
	mgr := newTestManager(t)

	session := mgr.signToken("admin", time.Now().Add(time.Hour))
	if !mgr.verifyToken(session) {
		t.Fatalf("a freshly signed session should verify")
	}
	if _, ok := mgr.verifyBlob(purposeOIDCTx, session); ok {
		t.Fatalf("a session token was accepted as an OIDC transaction")
	}

	// Anything signed for the OIDC transaction, even a payload shaped like a
	// session, must not be usable as one.
	forged := mgr.signBlob(purposeOIDCTx, []byte("admin|99999999999999999999"))
	if mgr.verifyToken(forged) {
		t.Fatalf("an OIDC transaction blob was accepted as a session")
	}

	// A different key does not verify.
	other := newTestManager(t)
	if other.verifyToken(session) {
		t.Fatalf("a session signed with another secret was accepted")
	}
}

func TestSessionExpires(t *testing.T) {
	mgr := newTestManager(t)
	base := time.Now()
	mgr.now = func() time.Time { return base }

	rec := httptest.NewRecorder()
	mgr.setSessionCookie(rec, httptest.NewRequest("GET", "/", nil))
	cookie := rec.Result().Cookies()[0]

	req := httptest.NewRequest("GET", "/api/stats", nil)
	req.AddCookie(cookie)
	if !mgr.isAuthenticated(req) {
		t.Fatalf("fresh session should be accepted")
	}
	mgr.now = func() time.Time { return base.Add(time.Hour + time.Second) }
	if mgr.isAuthenticated(req) {
		t.Fatalf("session was accepted after its TTL")
	}
}

func TestDisabledAuthPassesThrough(t *testing.T) {
	mgr, err := NewManager(Config{AllowInsecureNoAuth: true}, false, []byte("login"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h := mgr.Handler(testProtectedHandler(5))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/stats", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Auth-Enabled") != "false" {
		t.Fatalf("expected open access, got %d (X-Auth-Enabled=%q)", rec.Code, rec.Header().Get("X-Auth-Enabled"))
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/login", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("expected /login to redirect home when auth is off, got %d", rec.Code)
	}
}

func TestDefaultsApplied(t *testing.T) {
	// Only a password: username and session TTL fall back to their defaults.
	mgr, err := NewManager(Config{Password: "pw"}, false, []byte("login"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if mgr.username != "admin" || mgr.sessionTTL != 24*time.Hour {
		t.Fatalf("defaults not applied: user=%q ttl=%v", mgr.username, mgr.sessionTTL)
	}
	if !mgr.verifyCredentials("admin", "pw") || mgr.verifyCredentials("admin", "nope") || mgr.verifyCredentials("root", "pw") {
		t.Fatalf("credential check is wrong")
	}
	if _, err := NewManager(Config{Password: "pw", SessionTTL: "-5m"}, false, nil); err == nil {
		t.Fatalf("negative session_ttl should be rejected")
	}
	if _, err := NewManager(Config{PasswordHash: "not-a-hash"}, false, nil); err == nil {
		t.Fatalf("malformed password_hash should be rejected")
	}
}
