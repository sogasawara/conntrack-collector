package decoder

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

var testNow = time.Unix(1700000000, 0).UTC()

func put(buf *bytes.Buffer, vs ...any) {
	for _, v := range vs {
		binary.Write(buf, binary.BigEndian, v)
	}
}

func udp(ip string, port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP(ip), Port: port}
}

// ipfixMsg wraps sets in an IPFIX message header with the length filled in.
func ipfixMsg(domain uint32, sets ...[]byte) []byte {
	b := new(bytes.Buffer)
	put(b, uint16(10), uint16(0), uint32(testNow.Unix()), uint32(0), domain)
	for _, s := range sets {
		b.Write(s)
	}
	p := b.Bytes()
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	return p
}

// v9Msg wraps flowsets in a NetFlow v9 header.
func v9Msg(sourceID uint32, sets ...[]byte) []byte {
	b := new(bytes.Buffer)
	put(b, uint16(9), uint16(len(sets)), uint32(5000), uint32(testNow.Unix()), uint32(1), sourceID)
	for _, s := range sets {
		b.Write(s)
	}
	return b.Bytes()
}

// set builds a set / flowset with its 4-byte header.
func set(id uint16, body ...any) []byte {
	inner := new(bytes.Buffer)
	put(inner, body...)
	b := new(bytes.Buffer)
	put(b, id, uint16(4+inner.Len()))
	b.Write(inner.Bytes())
	return b.Bytes()
}

// tmpl builds one template record from {type, length} pairs.
func tmpl(id uint16, fields ...[2]uint16) []byte {
	b := new(bytes.Buffer)
	put(b, id, uint16(len(fields)))
	for _, f := range fields {
		put(b, f[0], f[1])
	}
	return b.Bytes()
}

func TestCounterChoiceIgnoresFieldOrder(t *testing.T) {
	for _, order := range [][2]uint16{{85, 1}, {1, 85}} {
		dec := New(nil)
		src := udp("10.0.0.1", 2055)
		pkt := ipfixMsg(1,
			set(2, tmpl(256, [2]uint16{order[0], 8}, [2]uint16{order[1], 8})),
			set(256, uint64(1000), uint64(1000)),
		)
		flows, err := dec.DecodePacket(src, pkt, testNow)
		if err != nil || len(flows) != 1 {
			t.Fatalf("order %v: flows=%d err=%v", order, len(flows), err)
		}
		if flows[0].Bytes != 1000 {
			t.Errorf("order %v: expected 1000 bytes, got %d", order, flows[0].Bytes)
		}
	}
}

func TestTotalCounterUsedWhenNoDelta(t *testing.T) {
	dec := New(nil)
	pkt := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{85, 8}, [2]uint16{86, 8})),
		set(256, uint64(4096), uint64(7)),
	)
	flows, _ := dec.DecodePacket(udp("10.0.0.1", 2055), pkt, testNow)
	if len(flows) != 1 || flows[0].Bytes != 4096 || flows[0].Packets != 7 {
		t.Fatalf("unexpected flows: %+v", flows)
	}
}

func TestTimestampsOutsideWindowAreClamped(t *testing.T) {
	dec := New(nil)
	src := udp("10.0.0.1", 2055)
	nowMs := uint64(testNow.UnixMilli())

	pkt := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{152, 8}, [2]uint16{153, 8})),
		set(256,
			// microseconds sent in a milliseconds field: year ~55840
			nowMs*1000-4000, nowMs*1000,
			// absurd value
			uint64(1)<<62, uint64(1)<<62,
			// a week old
			nowMs-7*86400000-3000, nowMs-7*86400000,
			// valid: ended 2s ago, lasted 10s
			nowMs-12000, nowMs-2000,
			// valid: slightly ahead of the collector clock
			nowMs-1000, nowMs+30000,
		),
	)
	flows, err := dec.DecodePacket(src, pkt, testNow)
	if err != nil || len(flows) != 5 {
		t.Fatalf("flows=%d err=%v", len(flows), err)
	}

	wantDur := []time.Duration{4 * time.Second, 0, 3 * time.Second}
	for i, want := range wantDur {
		f := flows[i]
		if !f.FlowEnd.Equal(testNow) {
			t.Errorf("record %d: flow_end %s not clamped to receive time", i, f.FlowEnd)
		}
		if got := f.FlowEnd.Sub(f.FlowStart); got != want {
			t.Errorf("record %d: duration %v, want %v", i, got, want)
		}
	}
	if got := flows[3].FlowEnd; !got.Equal(testNow.Add(-2 * time.Second)) {
		t.Errorf("valid past timestamp was altered: %s", got)
	}
	if got := flows[4].FlowEnd; !got.Equal(testNow.Add(30 * time.Second)) {
		t.Errorf("valid near-future timestamp was altered: %s", got)
	}
	if got := dec.Stats().TimestampsClamped; got != 3 {
		t.Errorf("TimestampsClamped = %d, want 3", got)
	}
}

func TestV5TimestampsClamped(t *testing.T) {
	dec := New(nil)
	pkt := make([]byte, 24+48)
	binary.BigEndian.PutUint16(pkt[0:2], 5)
	binary.BigEndian.PutUint16(pkt[2:4], 1)
	binary.BigEndian.PutUint32(pkt[4:8], 10000)      // sysUptime
	binary.BigEndian.PutUint32(pkt[8:12], 86400*365) // exporter thinks it is 1971
	binary.BigEndian.PutUint32(pkt[24+24:], 8000)    // first
	binary.BigEndian.PutUint32(pkt[24+28:], 9500)    // last
	flows, err := dec.DecodePacket(udp("10.0.0.1", 2055), pkt, testNow)
	if err != nil || len(flows) != 1 {
		t.Fatalf("flows=%d err=%v", len(flows), err)
	}
	if !flows[0].FlowEnd.Equal(testNow) || flows[0].FlowEnd.Sub(flows[0].FlowStart) != 1500*time.Millisecond {
		t.Errorf("unexpected times: %s .. %s", flows[0].FlowStart, flows[0].FlowEnd)
	}
}

func TestTemplateLimits(t *testing.T) {
	dec := New(nil)
	src := udp("10.0.0.1", 2055)

	// One datagram announcing far more templates than an exporter may hold.
	body := new(bytes.Buffer)
	for id := 256; id < 256+3000; id++ {
		body.Write(tmpl(uint16(id), [2]uint16{1, 4}))
	}
	dec.DecodePacket(src, ipfixMsg(1, set(2, body.Bytes())), testNow)

	st := dec.Stats()
	if st.Templates != maxTemplatesPerExporter {
		t.Errorf("cached %d templates, want cap %d", st.Templates, maxTemplatesPerExporter)
	}
	if st.TemplatesRejected != 3000-maxTemplatesPerExporter {
		t.Errorf("rejected %d templates", st.TemplatesRejected)
	}

	// A known template can still be redefined at the cap.
	dec.DecodePacket(src, ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{1, 8})),
		set(256, uint64(77)),
	), testNow)
	flows, _ := dec.DecodePacket(src, ipfixMsg(1, set(256, uint64(77))), testNow)
	if len(flows) != 1 || flows[0].Bytes != 77 {
		t.Errorf("template update at cap failed: %+v", flows)
	}

	// Another exporter is unaffected by the first one's quota.
	other := udp("10.0.0.2", 2055)
	dec.DecodePacket(other, ipfixMsg(1, set(2, tmpl(256, [2]uint16{1, 4}))), testNow)
	if got := dec.Stats().Templates; got != maxTemplatesPerExporter+1 {
		t.Errorf("second exporter's template not stored: %d", got)
	}
}

func TestOversizedTemplateRejected(t *testing.T) {
	dec := New(nil)
	src := udp("10.0.0.1", 2055)

	fields := make([][2]uint16, maxTemplateFields+1)
	for i := range fields {
		fields[i] = [2]uint16{1, 1}
	}
	// The oversized template is skipped; the one after it is still parsed.
	body := append(tmpl(256, fields...), tmpl(257, [2]uint16{1, 4})...)

	for name, pkt := range map[string][]byte{
		"ipfix": ipfixMsg(1, set(2, body)),
		"nfv9":  v9Msg(1, set(0, body)),
	} {
		dec.DecodePacket(src, pkt, testNow)
		_ = name
	}
	st := dec.Stats()
	if st.Templates != 2 || st.TemplatesRejected != 2 {
		t.Errorf("templates=%d rejected=%d, want 2 and 2", st.Templates, st.TemplatesRejected)
	}
}

func TestTemplateExpiry(t *testing.T) {
	dec := NewWithOptions(nil, Options{TemplateTTL: 10 * time.Minute})
	src := udp("10.0.0.1", 2055)

	dec.DecodePacket(src, ipfixMsg(1, set(2, append(tmpl(256, [2]uint16{1, 4}), tmpl(257, [2]uint16{1, 4})...))), testNow)

	// Template 256 keeps being used by data; 257 goes idle.
	later := testNow
	for i := 0; i < 4; i++ {
		later = later.Add(5 * time.Minute)
		flows, _ := dec.DecodePacket(src, ipfixMsg(1, set(256, uint32(9))), later)
		if len(flows) != 1 {
			t.Fatalf("template in use was lost after %v", later.Sub(testNow))
		}
		// Announcing any template gives the sweep a chance to run.
		dec.DecodePacket(udp("10.0.0.9", 2055), ipfixMsg(1, set(2, tmpl(300, [2]uint16{1, 4}))), later)
	}

	if flows, _ := dec.DecodePacket(src, ipfixMsg(1, set(257, uint32(9))), later); len(flows) != 0 {
		t.Errorf("idle template was not expired")
	}
	if got := dec.Stats().MissingTemplate; got != 1 {
		t.Errorf("MissingTemplate = %d, want 1", got)
	}
}

func TestTemplatesScopedBySourcePort(t *testing.T) {
	dec := New(nil)
	a := udp("10.0.0.1", 40000)
	b := udp("10.0.0.1", 40001)

	// Two exporter processes on one host reuse template ID 256 differently.
	dec.DecodePacket(a, ipfixMsg(1, set(2, tmpl(256, [2]uint16{1, 4}, [2]uint16{2, 4}))), testNow)
	dec.DecodePacket(b, ipfixMsg(1, set(2, tmpl(256, [2]uint16{2, 4}, [2]uint16{1, 4}))), testNow)

	data := ipfixMsg(1, set(256, uint32(1500), uint32(3)))
	fa, _ := dec.DecodePacket(a, data, testNow)
	fb, _ := dec.DecodePacket(b, data, testNow)
	if len(fa) != 1 || fa[0].Bytes != 1500 || fa[0].Packets != 3 {
		t.Errorf("session a decoded with wrong template: %+v", fa)
	}
	if len(fb) != 1 || fb[0].Bytes != 3 || fb[0].Packets != 1500 {
		t.Errorf("session b decoded with wrong template: %+v", fb)
	}
}

func TestRecordWithoutAddressesHasNoIPVersion(t *testing.T) {
	dec := New(nil)
	pkt := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{1, 4})),
		set(256, uint32(10)),
	)
	flows, _ := dec.DecodePacket(udp("10.0.0.1", 2055), pkt, testNow)
	if len(flows) != 1 || flows[0].IPVersion != 0 {
		t.Fatalf("expected ip_version 0, got %+v", flows)
	}
}

func v5Packet(sampling uint16) []byte {
	pkt := make([]byte, 24+48)
	binary.BigEndian.PutUint16(pkt[0:2], 5)
	binary.BigEndian.PutUint16(pkt[2:4], 1)
	binary.BigEndian.PutUint32(pkt[4:8], 10000)
	binary.BigEndian.PutUint32(pkt[8:12], uint32(testNow.Unix()))
	binary.BigEndian.PutUint16(pkt[22:24], sampling)
	binary.BigEndian.PutUint32(pkt[24+16:], 10)   // packets
	binary.BigEndian.PutUint32(pkt[24+20:], 1500) // octets
	return pkt
}

func TestV5Sampling(t *testing.T) {
	src := udp("10.0.0.1", 2055)
	// mode 1 (packet interval) in the top two bits, interval 100 below.
	sampled := v5Packet(1<<14 | 100)

	flows, _ := New(nil).DecodePacket(src, sampled, testNow)
	if flows[0].Packets != 1000 || flows[0].Bytes != 150000 {
		t.Errorf("sampled v5 not scaled: pkts=%d bytes=%d", flows[0].Packets, flows[0].Bytes)
	}

	flows, _ = NewWithOptions(nil, Options{IgnoreSampling: true}).DecodePacket(src, sampled, testNow)
	if flows[0].Packets != 10 || flows[0].Bytes != 1500 {
		t.Errorf("IgnoreSampling still scaled: pkts=%d bytes=%d", flows[0].Packets, flows[0].Bytes)
	}

	for _, unsampled := range []uint16{0, 1} {
		flows, _ = New(nil).DecodePacket(src, v5Packet(unsampled), testNow)
		if flows[0].Packets != 10 || flows[0].Bytes != 1500 {
			t.Errorf("interval %d scaled an unsampled flow", unsampled)
		}
	}
}

func TestV9OptionsSampling(t *testing.T) {
	dec := New(nil)
	src := udp("10.0.0.1", 2055)

	// Options template 300: scope System(1), then FLOW_SAMPLER_ID(48) and
	// FLOW_SAMPLER_RANDOM_INTERVAL(50). Scope type 1 collides with IN_BYTES
	// and must not be read as one.
	optTmpl := new(bytes.Buffer)
	put(optTmpl, uint16(300), uint16(4), uint16(8), uint16(1), uint16(4), uint16(48), uint16(1), uint16(50), uint16(4))
	flowTmpl := tmpl(256, [2]uint16{1, 4}, [2]uint16{2, 4}, [2]uint16{48, 1})

	dec.DecodePacket(src, v9Msg(7, set(1, optTmpl.Bytes()), set(0, flowTmpl)), testNow)

	flows, _ := dec.DecodePacket(src, v9Msg(7,
		set(300, uint32(0), uint8(5), uint32(64), []byte{0, 0, 0}),
		set(256, uint32(1000), uint32(2), uint8(5), uint32(1000), uint32(2), uint8(9), []byte{0, 0}),
	), testNow)
	if len(flows) != 2 {
		t.Fatalf("expected 2 flow records (options data is not a flow), got %d", len(flows))
	}
	if flows[0].Bytes != 64000 || flows[0].Packets != 128 {
		t.Errorf("sampler 5 not applied: %+v", flows[0])
	}
	if flows[1].Bytes != 1000 || flows[1].Packets != 2 {
		t.Errorf("unknown sampler 9 should be unscaled: %+v", flows[1])
	}

	// A different observation domain has no sampler state.
	dec.DecodePacket(src, v9Msg(8, set(0, flowTmpl)), testNow)
	flows, _ = dec.DecodePacket(src, v9Msg(8, set(256, uint32(1000), uint32(2), uint8(5), []byte{0, 0, 0})), testNow)
	if len(flows) != 1 || flows[0].Bytes != 1000 {
		t.Errorf("sampling leaked across domains: %+v", flows)
	}
}

func TestIPFIXOptionsSampling(t *testing.T) {
	dec := New(nil)
	src := udp("10.0.0.1", 2055)

	// Options template 300: 2 fields, 1 scope: selectorId(302) scope,
	// samplingPacketInterval(305)=1 and samplingPacketSpace(306)=9 => 1 in 10.
	optTmpl := new(bytes.Buffer)
	put(optTmpl, uint16(300), uint16(3), uint16(1), uint16(302), uint16(4), uint16(305), uint16(4), uint16(306), uint16(4))

	dec.DecodePacket(src, ipfixMsg(1,
		set(3, optTmpl.Bytes()),
		set(2, tmpl(256, [2]uint16{1, 4}, [2]uint16{2, 4})),
		set(300, uint32(0), uint32(1), uint32(9)),
	), testNow)

	flows, _ := dec.DecodePacket(src, ipfixMsg(1, set(256, uint32(500), uint32(4))), testNow)
	if len(flows) != 1 || flows[0].Bytes != 5000 || flows[0].Packets != 40 {
		t.Errorf("session-wide sampling rate not applied: %+v", flows)
	}
}

func TestInlineSamplingInterval(t *testing.T) {
	dec := New(nil)
	pkt := v9Msg(1,
		set(0, tmpl(256, [2]uint16{1, 4}, [2]uint16{34, 4})),
		set(256, uint32(100), uint32(8)),
	)
	flows, _ := dec.DecodePacket(udp("10.0.0.1", 2055), pkt, testNow)
	if len(flows) != 1 || flows[0].Bytes != 800 {
		t.Errorf("inline SAMPLING_INTERVAL not applied: %+v", flows)
	}
}

func TestMalformedPackets(t *testing.T) {
	good := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{8, 4}, [2]uint16{1, 0xffff})),
		set(256, []byte{1, 2, 3, 4}, uint8(2), uint16(9)),
	)
	v9 := v9Msg(1,
		set(0, tmpl(256, [2]uint16{8, 4}, [2]uint16{1, 4})),
		set(256, []byte{1, 2, 3, 4}, uint32(9)),
	)
	v5 := v5Packet(0)

	cases := map[string][]byte{
		"empty":                {},
		"one byte":             {0},
		"unknown version":      {0, 7, 0, 0},
		"v5 header only":       v5[:24],
		"v5 count too large":   append([]byte{0, 5, 0xff, 0xff}, make([]byte, 20)...),
		"v9 short header":      v9[:10],
		"ipfix short header":   good[:10],
		"zero-length set":      ipfixMsg(1, []byte{1, 0, 0, 0}),
		"set longer than msg":  ipfixMsg(1, []byte{1, 0, 0xff, 0xff}),
		"template no fields":   ipfixMsg(1, set(2, uint16(256), uint16(50))),
		"zero-length fields":   ipfixMsg(1, set(2, tmpl(256, [2]uint16{1, 0})), set(256, make([]byte, 64))),
		"varlen overruns":      ipfixMsg(1, set(2, tmpl(256, [2]uint16{1, 0xffff})), set(256, uint8(200), uint8(1))),
		"varlen ext truncated": ipfixMsg(1, set(2, tmpl(256, [2]uint16{1, 0xffff})), set(256, uint8(255), uint8(1))),
		"options no scope":     ipfixMsg(1, set(3, uint16(300), uint16(2), uint16(0), uint16(34), uint16(4))),
		"v9 options odd len":   v9Msg(1, set(1, uint16(300), uint16(3), uint16(4), make([]byte, 8))),
		"v9 options overrun":   v9Msg(1, set(1, uint16(300), uint16(400), uint16(400))),
	}
	for i := 0; i < len(good); i++ {
		cases["ipfix truncated "+string(rune('a'+i%26))+string(rune('0'+i/26))] = good[:i]
	}
	for i := 0; i < len(v9); i++ {
		cases["v9 truncated "+string(rune('a'+i%26))+string(rune('0'+i/26))] = v9[:i]
	}

	for name, pkt := range cases {
		t.Run(name, func(t *testing.T) {
			dec := New(nil)
			// Must not panic; an error or an empty result are both fine.
			dec.DecodePacket(udp("10.0.0.1", 2055), pkt, testNow)
		})
	}

	if _, err := New(nil).DecodePacket(nil, good, testNow); err == nil {
		t.Errorf("nil source address should be an error")
	}
}

func FuzzDecodePacket(f *testing.F) {
	f.Add(ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{8, 4}, [2]uint16{1, 0xffff}, [2]uint16{153, 8})),
		set(256, []byte{1, 2, 3, 4}, uint8(1), uint8(9), uint64(testNow.UnixMilli())),
	))
	optTmpl := new(bytes.Buffer)
	put(optTmpl, uint16(300), uint16(4), uint16(8), uint16(1), uint16(4), uint16(48), uint16(1), uint16(50), uint16(4))
	f.Add(v9Msg(7,
		set(1, optTmpl.Bytes()),
		set(0, tmpl(256, [2]uint16{1, 4}, [2]uint16{21, 4}, [2]uint16{48, 1})),
		set(300, uint32(0), uint8(5), uint32(64), []byte{0, 0, 0}),
		set(256, uint32(1000), uint32(4000), uint8(5), []byte{0, 0, 0}),
	))
	f.Add(v5Packet(1<<14 | 100))

	// One decoder across inputs, so templates from one input shape how the
	// next is decoded.
	dec := New(nil)
	src := udp("10.0.0.1", 2055)
	f.Fuzz(func(t *testing.T, data []byte) {
		flows, _ := dec.DecodePacket(src, data, testNow)
		lo, hi := testNow.Add(-DefaultMaxFlowAge), testNow.Add(DefaultMaxFutureSkew)
		for _, fl := range flows {
			if fl.FlowEnd.Before(lo) || fl.FlowEnd.After(hi) {
				t.Fatalf("flow_end %s escaped the accepted window", fl.FlowEnd)
			}
			if fl.FlowStart.After(fl.FlowEnd) {
				t.Fatalf("flow_start %s after flow_end %s", fl.FlowStart, fl.FlowEnd)
			}
		}
	})
}

func TestPostNATPortsDoNotImplyNATWithoutPreNATPorts(t *testing.T) {
	src := udp("10.0.0.1", 2055)

	// Post-NAT port present but the pre-NAT port IE absent (e.g. ICMP or a
	// partial conntrack export): this must not be reported as NAT.
	pkt := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{8, 4}, [2]uint16{12, 4}, [2]uint16{227, 2})),
		set(256, []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2}, uint16(12345)),
	)
	flows, err := New(nil).DecodePacket(src, pkt, testNow)
	if err != nil || len(flows) != 1 {
		t.Fatalf("flows=%d err=%v", len(flows), err)
	}
	if flows[0].HasNAT {
		t.Errorf("post-NAT port without a pre-NAT port must not imply NAT: %+v", flows[0])
	}

	// Both ports present and differing is a real PAT translation.
	pkt2 := ipfixMsg(1,
		set(2, tmpl(257, [2]uint16{8, 4}, [2]uint16{12, 4}, [2]uint16{7, 2}, [2]uint16{227, 2})),
		set(257, []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2}, uint16(50000), uint16(61000)),
	)
	flows, err = New(nil).DecodePacket(src, pkt2, testNow)
	if err != nil || len(flows) != 1 {
		t.Fatalf("flows=%d err=%v", len(flows), err)
	}
	if !flows[0].HasNAT {
		t.Errorf("differing pre/post-NAT ports should be NAT: %+v", flows[0])
	}
}

func TestIPVersionComesFromAddressesNotFieldOrder(t *testing.T) {
	v6 := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	v4 := []byte{192, 168, 1, 1}

	check := func(name string, pkt []byte, want uint8) {
		t.Helper()
		flows, err := New(nil).DecodePacket(udp("10.0.0.1", 2055), pkt, testNow)
		if err != nil || len(flows) != 1 {
			t.Fatalf("%s: flows=%d err=%v", name, len(flows), err)
		}
		if flows[0].IPVersion != want {
			t.Errorf("%s: ip_version=%d, want %d", name, flows[0].IPVersion, want)
		}
	}

	// An address IE wins over a contradictory ipVersion IE, whatever the order.
	check("v6 addr then ipVersion=4",
		ipfixMsg(1, set(2, tmpl(256, [2]uint16{27, 16}, [2]uint16{60, 1})), set(256, v6, uint8(4))), 6)
	check("ipVersion=6 then v4 addr",
		ipfixMsg(1, set(2, tmpl(256, [2]uint16{60, 1}, [2]uint16{8, 4})), set(256, uint8(6), v4)), 4)
	check("v4 addr then ipVersion=0",
		ipfixMsg(1, set(2, tmpl(256, [2]uint16{8, 4}, [2]uint16{60, 1})), set(256, v4, uint8(0))), 4)

	// With no address, the declared version is used; a non-4/6 value is ignored.
	check("ipVersion only",
		ipfixMsg(1, set(2, tmpl(256, [2]uint16{60, 1})), set(256, uint8(6))), 6)
	check("bogus ipVersion only",
		ipfixMsg(1, set(2, tmpl(256, [2]uint16{60, 1})), set(256, uint8(7))), 0)
}

func TestCompliantSetPaddingIsIgnored(t *testing.T) {
	src := udp("10.0.0.1", 2055)

	// RFC 7011/3954 require padding to be shorter than the smallest record, so
	// a 4-byte record set with 3 trailing pad bytes is one record.
	pkt4 := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{1, 4})),
		set(256, uint32(1000), []byte{0, 0, 0}),
	)
	flows, _ := New(nil).DecodePacket(src, pkt4, testNow)
	if len(flows) != 1 {
		t.Fatalf("4-byte record + 3 pad: got %d flows, want 1", len(flows))
	}

	// A 2-byte record with 1 trailing pad byte is likewise one record.
	pkt2 := ipfixMsg(1,
		set(2, tmpl(257, [2]uint16{7, 2})),
		set(257, uint16(443), uint8(0)),
	)
	flows, _ = New(nil).DecodePacket(src, pkt2, testNow)
	if len(flows) != 1 {
		t.Fatalf("2-byte record + 1 pad: got %d flows, want 1", len(flows))
	}
}

func TestOverlongSetPaddingIsNotDecodedAsRecords(t *testing.T) {
	src := udp("10.0.0.1", 2055)

	// A non-compliant sender pads past its own record length: a 1-byte record
	// with 3 pad bytes must stay one flow, not one real flow plus three
	// all-zero ones.
	ipfix := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{4, 1})),
		set(256, uint8(6), []byte{0, 0, 0}),
	)
	flows, _ := New(nil).DecodePacket(src, ipfix, testNow)
	if len(flows) != 1 || flows[0].Proto != 6 {
		t.Fatalf("IPFIX 1-byte record + 3 pad: got %d flows (%+v), want 1", len(flows), flows)
	}

	// The same for NetFlow v9: a 2-byte record padded to a 4-byte boundary.
	v9 := v9Msg(1,
		set(0, tmpl(256, [2]uint16{7, 2})),
		set(256, uint16(443), []byte{0, 0}),
	)
	flows, _ = New(nil).DecodePacket(src, v9, testNow)
	if len(flows) != 1 || flows[0].SrcPort != 443 {
		t.Fatalf("v9 2-byte record + 2 pad: got %d flows (%+v), want 1", len(flows), flows)
	}

	// Non-zero trailing records are data, not padding, and are all kept.
	data := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{4, 1})),
		set(256, uint8(6), uint8(17), uint8(1), uint8(6)),
	)
	flows, _ = New(nil).DecodePacket(src, data, testNow)
	if len(flows) != 4 {
		t.Fatalf("four 1-byte records: got %d flows, want 4", len(flows))
	}

	// Only the tail is examined: an all-zero record followed by real data is
	// still a record.
	mid := ipfixMsg(1,
		set(2, tmpl(256, [2]uint16{1, 4})),
		set(256, uint32(1000), uint32(0), uint32(5)),
	)
	flows, _ = New(nil).DecodePacket(src, mid, testNow)
	if len(flows) != 3 {
		t.Fatalf("zero record between two real ones: got %d flows, want 3", len(flows))
	}
}

func TestIdleTemplateExpiresOnDataAlone(t *testing.T) {
	dec := NewWithOptions(nil, Options{TemplateTTL: 10 * time.Minute})
	src := udp("10.0.0.1", 2055)

	dec.DecodePacket(src, ipfixMsg(1, set(2, append(tmpl(256, [2]uint16{1, 4}), tmpl(257, [2]uint16{1, 4})...))), testNow)

	// Only data for template 256 arrives; no exporter announces a template
	// again, so the data path has to do the sweeping.
	later := testNow
	for i := 0; i < 4; i++ {
		later = later.Add(5 * time.Minute)
		if flows, _ := dec.DecodePacket(src, ipfixMsg(1, set(256, uint32(9))), later); len(flows) != 1 {
			t.Fatalf("template in use was lost after %v", later.Sub(testNow))
		}
	}
	if got := dec.Stats().Templates; got != 1 {
		t.Errorf("Templates = %d after the idle one's TTL, want 1", got)
	}
}
