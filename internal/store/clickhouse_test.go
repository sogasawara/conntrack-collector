package store

import (
	"testing"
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
