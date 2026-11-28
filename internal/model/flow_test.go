package model

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// waitFor polls until cond holds or the deadline passes.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(time.Millisecond)
	}
}

func expire(hr *HostResolver, ipStr string) {
	hr.mu.Lock()
	e := hr.cache[ipStr]
	e.expiresAt = time.Now().Add(-time.Second)
	hr.cache[ipStr] = e
	hr.mu.Unlock()
}

func TestResolveOverrides(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts.conf")
	if err := os.WriteFile(hostsFile, []byte("# comment\n192.168.1.20 core-switch\n2001:db8::1 v6-router\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hr, err := NewHostResolver("192.168.1.1=router", hostsFile, false)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"192.168.1.1":  "router",
		"192.168.1.20": "core-switch",
		"2001:db8::1":  "v6-router",
		"10.9.9.9":     "10.9.9.9", // unmapped, rDNS off
	} {
		if got := hr.Resolve(net.ParseIP(ip)); got != want {
			t.Errorf("Resolve(%s) = %q, want %q", ip, got, want)
		}
	}

	if _, err := NewHostResolver("not-a-pair", "", false); err == nil {
		t.Error("malformed inline mapping should be an error")
	}
	var nilResolver *HostResolver
	if got := nilResolver.Resolve(net.ParseIP("10.0.0.1")); got != "10.0.0.1" {
		t.Errorf("nil resolver returned %q", got)
	}
}

func TestHostMappingsMustBeValid(t *testing.T) {
	// A key that is not an IP address would never match an exporter, so it is
	// reported instead of being stored as a dead entry.
	for _, inline := range []string{
		"router.example.com=router",
		"192.168.1=router",
		"192.168.1.1/24=router",
		"=router",
		"192.168.1.1=",
		"192.168.1.1=router,bogus=switch",
	} {
		if _, err := NewHostResolver(inline, "", false); err == nil {
			t.Errorf("inline mapping %q was accepted", inline)
		}
	}

	hostsFile := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hostsFile, []byte("# comment\n10.0.0.1 core\nnot-an-ip edge\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewHostResolver("", hostsFile, false)
	if err == nil || !strings.Contains(err.Error(), "not-an-ip") {
		t.Errorf("hosts file with an invalid address: err = %v", err)
	}

	// Every spelling of an address maps to the same exporter.
	hr, err := NewHostResolver("::ffff:192.168.1.1=router, 2001:DB8::1 = v6gw", "", false)
	if err != nil {
		t.Fatalf("valid mappings rejected: %v", err)
	}
	if got := hr.Resolve(net.ParseIP("192.168.1.1")); got != "router" {
		t.Errorf("IPv4-mapped key: Resolve = %q, want router", got)
	}
	if got := hr.Resolve(net.ParseIP("2001:db8::1")); got != "v6gw" {
		t.Errorf("IPv6 key: Resolve = %q, want v6gw", got)
	}
}

// The example file shipped as /etc/conntrack-collector/hosts.conf must load.
func TestShippedHostsExampleLoads(t *testing.T) {
	if _, err := NewHostResolver("", "../../deploy/hosts.example.conf", false); err != nil {
		t.Errorf("deploy/hosts.example.conf: %v", err)
	}
}

func TestResolveDoesNotBlockOnDNS(t *testing.T) {
	hr, _ := NewHostResolver("", "", true)
	release := make(chan struct{})
	hr.lookup = func(ctx context.Context, addr string) ([]string, error) {
		<-release
		return []string{"edge.example.net."}, nil
	}
	ip := net.ParseIP("10.0.0.1")

	start := time.Now()
	if got := hr.Resolve(ip); got != "10.0.0.1" {
		t.Fatalf("first Resolve = %q, want the IP while the lookup runs", got)
	}
	if got := hr.Resolve(ip); got != "10.0.0.1" {
		t.Fatalf("Resolve during lookup = %q", got)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("Resolve blocked for %v", d)
	}

	close(release)
	waitFor(t, func() bool { return hr.Resolve(ip) == "edge.example.net" })
}

func TestResolvedNameIsSticky(t *testing.T) {
	hr, _ := NewHostResolver("", "", true)
	var fail atomic.Bool
	var calls atomic.Int32
	hr.lookup = func(ctx context.Context, addr string) ([]string, error) {
		calls.Add(1)
		if fail.Load() {
			return nil, errors.New("dns down")
		}
		return []string{"edge.example.net."}, nil
	}
	ip := net.ParseIP("10.0.0.1")

	hr.Resolve(ip)
	waitFor(t, func() bool { return hr.Resolve(ip) == "edge.example.net" })

	// The entry expires while DNS is failing: the name must not revert to the IP.
	fail.Store(true)
	expire(hr, "10.0.0.1")
	if got := hr.Resolve(ip); got != "edge.example.net" {
		t.Fatalf("Resolve during refresh = %q", got)
	}
	waitFor(t, func() bool { return calls.Load() == 2 })
	waitFor(t, func() bool {
		hr.mu.RLock()
		defer hr.mu.RUnlock()
		return !hr.cache["10.0.0.1"].pending
	})
	if got := hr.Resolve(ip); got != "edge.example.net" {
		t.Fatalf("name was lost after a failed refresh: %q", got)
	}
}

func TestResolveBoundsCacheAndLookups(t *testing.T) {
	hr, _ := NewHostResolver("", "", true)
	block := make(chan struct{})
	var running atomic.Int32
	var peak atomic.Int32
	hr.lookup = func(ctx context.Context, addr string) ([]string, error) {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-block
		running.Add(-1)
		return nil, errors.New("no PTR")
	}

	// Far more distinct sources than the cache may hold.
	for i := 0; i < rdnsMaxEntries*2; i++ {
		ip := net.IPv4(10, byte(i>>16), byte(i>>8), byte(i))
		if got := hr.Resolve(ip); got != ip.String() {
			t.Fatalf("Resolve(%s) = %q", ip, got)
		}
	}
	close(block)

	if p := peak.Load(); p > rdnsMaxInFlight {
		t.Errorf("%d lookups ran at once, limit is %d", p, rdnsMaxInFlight)
	}
	hr.mu.RLock()
	size := len(hr.cache)
	hr.mu.RUnlock()
	if size > rdnsMaxEntries {
		t.Errorf("cache grew to %d entries, limit is %d", size, rdnsMaxEntries)
	}
}

func TestDisplayHelpers(t *testing.T) {
	for ip, want := range map[string]string{
		"::ffff:192.168.1.5": "192.168.1.5",
		"2001:db8::1":        "2001:db8::1",
		"::":                 "",
		"0.0.0.0":            "",
	} {
		if got := DisplayIP(net.ParseIP(ip)); got != want {
			t.Errorf("DisplayIP(%s) = %q, want %q", ip, got, want)
		}
	}
	if got := DisplayIP(nil); got != "" {
		t.Errorf("DisplayIP(nil) = %q", got)
	}
	if got := FormatTCPFlags(0x12); got != "SYN|ACK" {
		t.Errorf("FormatTCPFlags(0x12) = %q", got)
	}
	// Flags are listed in header bit order, lowest bit first.
	if got := FormatTCPFlags(0x3f); got != "FIN|SYN|RST|PSH|ACK|URG" {
		t.Errorf("FormatTCPFlags(0x3f) = %q", got)
	}
	if got := FormatTCPFlags(0x19); got != "FIN|PSH|ACK" {
		t.Errorf("FormatTCPFlags(0x19) = %q", got)
	}
	if got := ProtoName(6) + "/" + ProtoName(200); got != "TCP/PROTO-200" {
		t.Errorf("ProtoName = %q", got)
	}
}
