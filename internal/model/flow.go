package model

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Flow represents a normalized NetFlow v5 / NetFlow v9 / IPFIX record stored in ClickHouse.
type Flow struct {
	ReceivedAt        time.Time `json:"received_at"`
	FlowStart         time.Time `json:"flow_start"`
	FlowEnd           time.Time `json:"flow_end"`
	ExporterIP        net.IP    `json:"-"`
	ExporterIPStr     string    `json:"exporter_ip"`
	Host              string    `json:"host"`
	ProtocolVersion   string    `json:"protocol_version"` // ipfix, nfv9, nfv5
	ObservationDomain uint32    `json:"observation_domain"`
	IPVersion         uint8     `json:"ip_version"` // 4 or 6
	SrcIP             net.IP    `json:"-"`
	DstIP             net.IP    `json:"-"`
	SrcIPStr          string    `json:"src_ip"`
	DstIPStr          string    `json:"dst_ip"`
	SrcPort           uint16    `json:"src_port"`
	DstPort           uint16    `json:"dst_port"`
	PostNATSrcIP      net.IP    `json:"-"`
	PostNATDstIP      net.IP    `json:"-"`
	PostNATSrcIPStr   string    `json:"post_nat_src_ip,omitempty"`
	PostNATDstIPStr   string    `json:"post_nat_dst_ip,omitempty"`
	PostNATSrcPort    uint16    `json:"post_nat_src_port,omitempty"`
	PostNATDstPort    uint16    `json:"post_nat_dst_port,omitempty"`
	HasNAT            bool      `json:"has_nat"`
	Proto             uint8     `json:"proto"`
	ProtoName         string    `json:"proto_name"`
	TCPFlags          uint8     `json:"tcp_flags"`
	TCPFlagsStr       string    `json:"tcp_flags_str,omitempty"`
	Packets           uint64    `json:"packets"`
	Bytes             uint64    `json:"bytes"`
	IngressIfIndex    uint32    `json:"ingress_ifindex,omitempty"`
	EgressIfIndex     uint32    `json:"egress_ifindex,omitempty"`
	ToS               uint8     `json:"tos,omitempty"`
	SrcAS             uint32    `json:"src_as,omitempty"`
	DstAS             uint32    `json:"dst_as,omitempty"`
	NextHop           net.IP    `json:"-"`
	NextHopStr        string    `json:"next_hop,omitempty"`
	SamplerID         uint32    `json:"sampler_id,omitempty"`
}

// NormalizeIPv6 ensures a net.IP is a valid 16-byte address suitable for ClickHouse IPv6 columns.
func NormalizeIPv6(ip net.IP) net.IP {
	if ip == nil {
		return net.IPv6zero
	}
	v6 := ip.To16()
	if v6 == nil {
		return net.IPv6zero
	}
	return v6
}

// DisplayIP formats an IP cleanly (IPv4-mapped IPv6 as dotted quad, IPv6 RFC 5952 compressed).
func DisplayIP(ip net.IP) string {
	if ip == nil || ip.Equal(net.IPv6zero) || ip.Equal(net.IPv4zero) {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// ProtoName maps IANA IP protocol numbers to short names.
func ProtoName(p uint8) string {
	switch p {
	case 1:
		return "ICMP"
	case 2:
		return "IGMP"
	case 4:
		return "IPIP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 41:
		return "IPv6"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 51:
		return "AH"
	case 58:
		return "ICMPv6"
	case 89:
		return "OSPF"
	case 132:
		return "SCTP"
	default:
		return fmt.Sprintf("PROTO-%d", p)
	}
}

// FormatTCPFlags formats a TCP control-bits byte into standard flag letters.
func FormatTCPFlags(flags uint8) string {
	if flags == 0 {
		return ""
	}
	var parts []string
	if flags&0x01 != 0 {
		parts = append(parts, "FIN")
	}
	if flags&0x02 != 0 {
		parts = append(parts, "SYN")
	}
	if flags&0x04 != 0 {
		parts = append(parts, "RST")
	}
	if flags&0x08 != 0 {
		parts = append(parts, "PSH")
	}
	if flags&0x10 != 0 {
		parts = append(parts, "ACK")
	}
	if flags&0x20 != 0 {
		parts = append(parts, "URG")
	}
	return strings.Join(parts, "|")
}

const (
	rdnsPositiveTTL   = 15 * time.Minute
	rdnsNegativeTTL   = time.Minute
	rdnsLookupTimeout = 3 * time.Second
	rdnsMaxEntries    = 4096
	rdnsMaxInFlight   = 4
)

// HostResolver maps exporter IP addresses to human-readable host identifiers.
//
// Resolve never blocks: reverse DNS runs in the background with bounded
// concurrency and a bounded cache, so an unknown or spoofed source address
// cannot stall the caller.
type HostResolver struct {
	mu        sync.RWMutex
	overrides map[string]string
	rdns      bool
	cache     map[string]cachedHost
	inFlight  chan struct{}
	lookup    func(ctx context.Context, addr string) ([]string, error)
}

type cachedHost struct {
	name      string // empty until a PTR lookup has succeeded
	expiresAt time.Time
	pending   bool
}

func (c cachedHost) display(ipStr string) string {
	if c.name != "" {
		return c.name
	}
	return ipStr
}

// NewHostResolver creates a HostResolver from comma-separated ip=name overrides and an optional hosts file.
func NewHostResolver(inlineMap string, hostsFile string, enableRDNS bool) (*HostResolver, error) {
	hr := &HostResolver{
		overrides: make(map[string]string),
		rdns:      enableRDNS,
		cache:     make(map[string]cachedHost),
		inFlight:  make(chan struct{}, rdnsMaxInFlight),
		lookup:    net.DefaultResolver.LookupAddr,
	}

	if inlineMap != "" {
		for _, pair := range strings.Split(inlineMap, ",") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) != 2 {
				return nil, fmt.Errorf("invalid host mapping %q (expected ip=name)", pair)
			}
			ipKey, err := hostMapKey(kv[0])
			if err != nil {
				return nil, fmt.Errorf("invalid host mapping %q: %w", pair, err)
			}
			name := strings.TrimSpace(kv[1])
			if name == "" {
				return nil, fmt.Errorf("invalid host mapping %q: empty hostname", pair)
			}
			hr.overrides[ipKey] = name
		}
	}

	if hostsFile != "" {
		f, err := os.Open(hostsFile)
		if err != nil {
			return nil, fmt.Errorf("failed to open hosts file %s: %w", hostsFile, err)
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			ipKey, err := hostMapKey(fields[0])
			if err != nil {
				return nil, fmt.Errorf("hosts file %s: line %q: %w", hostsFile, line, err)
			}
			hr.overrides[ipKey] = fields[1]
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("error reading hosts file %s: %w", hostsFile, err)
		}
	}

	return hr, nil
}

// hostMapKey validates an exporter address used as a hosts-file key and
// returns the canonical form the resolver looks up by.
func hostMapKey(raw string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return "", fmt.Errorf("invalid IP address %q", raw)
	}
	key := DisplayIP(ip)
	if key == "" {
		return "", fmt.Errorf("IP address %q cannot be used as an exporter key", raw)
	}
	return key, nil
}

// Resolve returns the mapped hostname for an exporter IP, falling back to a
// cached reverse DNS name (if enabled) or the IP string. It returns
// immediately: on a cache miss it starts a background lookup and answers with
// the IP until the name is known. Once a name has been learned it is kept even
// if a later refresh fails, so an exporter does not flip between labels.
func (hr *HostResolver) Resolve(ip net.IP) string {
	ipStr := DisplayIP(ip)
	if ipStr == "" && ip != nil {
		ipStr = ip.String()
	}
	if hr == nil {
		return ipStr
	}

	hr.mu.RLock()
	name, overridden := hr.overrides[ipStr]
	entry, cached := hr.cache[ipStr]
	hr.mu.RUnlock()

	if overridden {
		return name
	}
	if !hr.rdns || ipStr == "" {
		return ipStr
	}

	now := time.Now()
	if cached && (entry.pending || now.Before(entry.expiresAt)) {
		return entry.display(ipStr)
	}
	return hr.refresh(ipStr, now)
}

// refresh starts a background PTR lookup for ipStr unless one is already
// running, the cache is full, or too many lookups are in flight.
func (hr *HostResolver) refresh(ipStr string, now time.Time) string {
	hr.mu.Lock()
	entry, cached := hr.cache[ipStr]
	if cached && (entry.pending || now.Before(entry.expiresAt)) {
		hr.mu.Unlock()
		return entry.display(ipStr)
	}
	if !cached && len(hr.cache) >= rdnsMaxEntries {
		hr.evictExpiredLocked(now)
		if len(hr.cache) >= rdnsMaxEntries {
			hr.mu.Unlock()
			return ipStr
		}
	}
	select {
	case hr.inFlight <- struct{}{}:
	default:
		// Lookup slots are busy; a later packet will try again.
		hr.mu.Unlock()
		return entry.display(ipStr)
	}
	entry.pending = true
	hr.cache[ipStr] = entry
	hr.mu.Unlock()

	go hr.lookupAsync(ipStr)
	return entry.display(ipStr)
}

func (hr *HostResolver) lookupAsync(ipStr string) {
	defer func() { <-hr.inFlight }()

	ctx, cancel := context.WithTimeout(context.Background(), rdnsLookupTimeout)
	names, err := hr.lookup(ctx, ipStr)
	cancel()

	resolved := ""
	if err == nil && len(names) > 0 {
		resolved = strings.TrimSuffix(names[0], ".")
	}

	hr.mu.Lock()
	entry := hr.cache[ipStr]
	entry.pending = false
	if resolved != "" {
		entry.name = resolved
		entry.expiresAt = time.Now().Add(rdnsPositiveTTL)
	} else {
		// Keep any previously learned name and retry sooner.
		entry.expiresAt = time.Now().Add(rdnsNegativeTTL)
	}
	hr.cache[ipStr] = entry
	hr.mu.Unlock()
}

// evictExpiredLocked frees cache slots, dropping expired entries that never
// resolved before expired entries that hold a name.
func (hr *HostResolver) evictExpiredLocked(now time.Time) {
	for _, namedToo := range []bool{false, true} {
		for k, e := range hr.cache {
			if e.pending || now.Before(e.expiresAt) {
				continue
			}
			if e.name == "" || namedToo {
				delete(hr.cache, k)
			}
		}
		if len(hr.cache) < rdnsMaxEntries {
			return
		}
	}
}
