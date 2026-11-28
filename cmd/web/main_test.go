package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"conntrack-collector/internal/auth"
	"conntrack-collector/internal/model"
	"conntrack-collector/internal/store"
)

type fakeStore struct {
	err    error
	filter store.QueryFilter
}

func (f *fakeStore) Ping(ctx context.Context) error {
	return f.err
}

func (f *fakeStore) ListHosts(ctx context.Context, from, to time.Time) ([]store.HostSummary, error) {
	return []store.HostSummary{{Host: "router"}}, f.err
}

func (f *fakeStore) GetStats(ctx context.Context, q store.QueryFilter) (*store.StatsResponse, error) {
	f.filter = q
	if f.err != nil {
		return nil, f.err
	}
	return &store.StatsResponse{TotalFlows: 7}, nil
}

func (f *fakeStore) QueryFlows(ctx context.Context, q store.QueryFilter) ([]model.Flow, error) {
	f.filter = q
	return nil, f.err
}

// openAuth is an auth manager with authentication explicitly switched off,
// for tests that are about the API rather than about signing in.
func openAuth(t *testing.T) *auth.Manager {
	t.Helper()
	mgr, err := auth.NewManager(auth.Config{AllowInsecureNoAuth: true}, false, nil)
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	return mgr
}

func do(t *testing.T, fs *fakeStore, method, target string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	(&webServer{db: fs}).routes(openAuth(t)).ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	var body map[string]any
	json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func TestStatsOK(t *testing.T) {
	fs := &fakeStore{}
	code, body := do(t, fs, "GET", "/api/stats?last=6h&host=router&port=443&proto=tcp&nat=1&ip=10.0.0.0/8")
	if code != http.StatusOK || body["total_flows"] != float64(7) {
		t.Fatalf("code=%d body=%v", code, body)
	}
	f := fs.filter
	if f.Host != "router" || f.Port != 443 || f.Proto != "tcp" || !f.NATOnly || f.IP != "10.0.0.0/8" {
		t.Errorf("filter not passed through: %+v", f)
	}
	if got := f.To.Sub(f.From); got != 6*time.Hour {
		t.Errorf("window = %v, want 6h", got)
	}
}

func TestErrorMapping(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantMsg  string
	}{
		{"filter mistake is the caller's", fmt.Errorf("%w: invalid IP address \"nope\"", store.ErrInvalidFilter), http.StatusBadRequest, "invalid IP address"},
		{"timeout", fmt.Errorf("read: %w", context.DeadlineExceeded), http.StatusGatewayTimeout, "timed out"},
		{"database detail is not leaked", errors.New("code: 516, netflow: Authentication failed at 10.1.2.3:9000"), http.StatusInternalServerError, "query failed"},
	}
	for _, tc := range cases {
		for _, path := range []string{"/api/stats", "/api/flows", "/api/hosts"} {
			code, body := do(t, &fakeStore{err: tc.err}, "GET", path)
			msg, _ := body["error"].(string)
			if code != tc.wantCode || !strings.Contains(msg, tc.wantMsg) {
				t.Errorf("%s %s: code=%d error=%q", tc.name, path, code, msg)
			}
			if strings.Contains(msg, "10.1.2.3") {
				t.Errorf("%s %s: leaked database error: %q", tc.name, path, msg)
			}
		}
	}

	code, body := do(t, &fakeStore{err: errors.New("dial tcp 10.1.2.3:9000: refused")}, "GET", "/api/health")
	if code != http.StatusServiceUnavailable || body["error"] != "clickhouse unavailable" {
		t.Errorf("health: code=%d body=%v", code, body)
	}
}

func TestBadRequests(t *testing.T) {
	for _, target := range []string{
		"/api/stats?port=70000",
		"/api/stats?port=abc",
		"/api/stats?last=bogus",
		"/api/stats?last=-1h",
		"/api/stats?last=0d",
		"/api/stats?last=100000d",   // would overflow time.Duration
		"/api/stats?last=99999999h", // beyond retention
		"/api/flows?from=yesterday",
		"/api/flows?from=2020-01-01T00:00:00Z&to=2024-01-01T00:00:00Z",
		"/api/flows?from=2024-01-02T00:00:00Z&to=2024-01-01T00:00:00Z",
		"/api/hosts?to=nope",
	} {
		if code, body := do(t, &fakeStore{}, "GET", target); code != http.StatusBadRequest || body["error"] == nil {
			t.Errorf("%s: code=%d body=%v, want 400 with an error", target, code, body)
		}
	}
}

func TestOnlyGETReachesTheAPI(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		fs := &fakeStore{}
		code, _ := do(t, fs, method, "/api/stats?host=router")
		if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/stats: code=%d, want 404 or 405", method, code)
		}
		if fs.filter.Host != "" {
			t.Errorf("%s /api/stats reached the store", method)
		}
	}
}

func TestStaticUIIsServed(t *testing.T) {
	rec := httptest.NewRecorder()
	(&webServer{db: &fakeStore{}}).routes(openAuth(t)).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>") {
		t.Errorf("index not served: code=%d", rec.Code)
	}
}

func TestParseLast(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"15m":  15 * time.Minute,
		"6h":   6 * time.Hour,
		"7d":   7 * 24 * time.Hour,
		"366d": 366 * 24 * time.Hour,
	} {
		if got, err := parseLast(in); err != nil || got != want {
			t.Errorf("parseLast(%q) = %v, %v", in, got, err)
		}
	}
}

func TestHealthz(t *testing.T) {
	rec := httptest.NewRecorder()
	(&webServer{db: &fakeStore{}}).routes(openAuth(t)).ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("healthy /healthz: code=%d body=%q", rec.Code, rec.Body.String())
	}

	recErr := httptest.NewRecorder()
	(&webServer{db: &fakeStore{err: errors.New("secret-db-host:9000 down")}}).routes(openAuth(t)).ServeHTTP(recErr, httptest.NewRequest("GET", "/healthz", nil))
	if recErr.Code != http.StatusServiceUnavailable || recErr.Body.String() != "unavailable\n" {
		t.Fatalf("unhealthy /healthz: code=%d body=%q", recErr.Code, recErr.Body.String())
	}
}
