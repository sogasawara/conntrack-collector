package decoder

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"conntrack-collector/internal/model"
)

func TestDecodeNetFlowV5(t *testing.T) {
	resolver, err := model.NewHostResolver("192.168.1.20=core-switch", "", false)
	if err != nil {
		t.Fatal(err)
	}
	dec := New(resolver)

	buf := new(bytes.Buffer)
	// Header: version=5, count=1, sysUptime=10000ms, unixSecs=1700000000, unixNsecs=0, seq=1, engType=0, engID=0, sampling=0
	binary.Write(buf, binary.BigEndian, uint16(5))
	binary.Write(buf, binary.BigEndian, uint16(1))
	binary.Write(buf, binary.BigEndian, uint32(10000))
	binary.Write(buf, binary.BigEndian, uint32(1700000000))
	binary.Write(buf, binary.BigEndian, uint32(0))
	binary.Write(buf, binary.BigEndian, uint32(1))
	binary.Write(buf, binary.BigEndian, uint16(0))
	binary.Write(buf, binary.BigEndian, uint16(0))

	// Record (48 bytes)
	buf.Write([]byte{192, 168, 1, 50})                 // src
	buf.Write([]byte{93, 184, 216, 34})                // dst
	buf.Write([]byte{192, 168, 1, 1})                  // nexthop
	binary.Write(buf, binary.BigEndian, uint16(12))    // input ifindex
	binary.Write(buf, binary.BigEndian, uint16(24))    // output ifindex
	binary.Write(buf, binary.BigEndian, uint32(42))    // packets
	binary.Write(buf, binary.BigEndian, uint32(12345)) // octets
	binary.Write(buf, binary.BigEndian, uint32(8000))  // first (2s before sysUptime)
	binary.Write(buf, binary.BigEndian, uint32(9500))  // last (0.5s before sysUptime)
	binary.Write(buf, binary.BigEndian, uint16(51234)) // srcport
	binary.Write(buf, binary.BigEndian, uint16(443))   // dstport
	buf.WriteByte(0)                                   // pad1
	buf.WriteByte(0x18)                                // tcp_flags (PSH+ACK)
	buf.WriteByte(6)                                   // proto TCP
	buf.WriteByte(0)                                   // tos
	binary.Write(buf, binary.BigEndian, uint16(65001)) // src_as
	binary.Write(buf, binary.BigEndian, uint16(15133)) // dst_as
	buf.Write([]byte{24, 24, 0, 0})                    // masks + pad2

	now := time.Unix(1700000001, 0).UTC()
	flows, err := dec.DecodePacket(&net.UDPAddr{IP: net.ParseIP("192.168.1.20"), Port: 2055}, buf.Bytes(), now)
	if err != nil {
		t.Fatalf("DecodePacket v5 error: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	f := flows[0]
	if f.Host != "core-switch" || f.ProtocolVersion != "nfv5" {
		t.Errorf("unexpected host/proto: %s / %s", f.Host, f.ProtocolVersion)
	}
	if model.DisplayIP(f.SrcIP) != "192.168.1.50" || model.DisplayIP(f.DstIP) != "93.184.216.34" {
		t.Errorf("unexpected IPs: %s -> %s", model.DisplayIP(f.SrcIP), model.DisplayIP(f.DstIP))
	}
	if f.IngressIfIndex != 12 || f.EgressIfIndex != 24 || f.SrcAS != 65001 || f.DstAS != 15133 {
		t.Errorf("unexpected switch metadata: in=%d out=%d srcAS=%d dstAS=%d", f.IngressIfIndex, f.EgressIfIndex, f.SrcAS, f.DstAS)
	}
	if f.Packets != 42 || f.Bytes != 12345 || f.DstPort != 443 || f.TCPFlags != 0x18 {
		t.Errorf("unexpected counters/ports: pkts=%d bytes=%d dport=%d flags=0x%x", f.Packets, f.Bytes, f.DstPort, f.TCPFlags)
	}
	if f.FlowEnd.Sub(f.FlowStart) != 1500*time.Millisecond {
		t.Errorf("expected 1.5s duration, got %v", f.FlowEnd.Sub(f.FlowStart))
	}
}

func TestDecodeNetFlowV9(t *testing.T) {
	dec := New(nil)
	exporter := &net.UDPAddr{IP: net.ParseIP("192.168.1.2"), Port: 2055}
	now := time.Unix(1700000000, 0).UTC()

	// Packet 1: Template FlowSet (ID 0), Template 256 (5 fields)
	tBuf := new(bytes.Buffer)
	binary.Write(tBuf, binary.BigEndian, uint16(9))          // version
	binary.Write(tBuf, binary.BigEndian, uint16(1))          // count
	binary.Write(tBuf, binary.BigEndian, uint32(5000))       // sysUptime
	binary.Write(tBuf, binary.BigEndian, uint32(1700000000)) // unixSecs
	binary.Write(tBuf, binary.BigEndian, uint32(1))          // seq
	binary.Write(tBuf, binary.BigEndian, uint32(10))         // sourceID

	// FlowSet ID 0, length = 4 + 4 + 5*4 = 28
	binary.Write(tBuf, binary.BigEndian, uint16(0))
	binary.Write(tBuf, binary.BigEndian, uint16(28))
	binary.Write(tBuf, binary.BigEndian, uint16(256)) // templateID
	binary.Write(tBuf, binary.BigEndian, uint16(5))   // fieldCount
	// IPV4_SRC_ADDR(8,4), IPV4_DST_ADDR(12,4), PROTOCOL(4,1), IN_BYTES(1,4), IN_PKTS(2,4)
	for _, fld := range [][2]uint16{{8, 4}, {12, 4}, {4, 1}, {1, 4}, {2, 4}} {
		binary.Write(tBuf, binary.BigEndian, fld[0])
		binary.Write(tBuf, binary.BigEndian, fld[1])
	}

	if flows, err := dec.DecodePacket(exporter, tBuf.Bytes(), now); err != nil || len(flows) != 0 {
		t.Fatalf("expected 0 flows from template packet, got %d (err=%v)", len(flows), err)
	}

	// Packet 2: Data FlowSet (ID 256), 1 record (17 bytes) + 3 bytes padding = 24 bytes total FlowSet
	dBuf := new(bytes.Buffer)
	binary.Write(dBuf, binary.BigEndian, uint16(9))
	binary.Write(dBuf, binary.BigEndian, uint16(1))
	binary.Write(dBuf, binary.BigEndian, uint32(6000))
	binary.Write(dBuf, binary.BigEndian, uint32(1700000001))
	binary.Write(dBuf, binary.BigEndian, uint32(2))
	binary.Write(dBuf, binary.BigEndian, uint32(10))
	binary.Write(dBuf, binary.BigEndian, uint16(256))
	binary.Write(dBuf, binary.BigEndian, uint16(24))
	dBuf.Write([]byte{10, 0, 0, 5})
	dBuf.Write([]byte{10, 0, 0, 9})
	dBuf.WriteByte(17) // UDP
	binary.Write(dBuf, binary.BigEndian, uint32(4096))
	binary.Write(dBuf, binary.BigEndian, uint32(16))
	dBuf.Write([]byte{0, 0, 0}) // padding

	flows, err := dec.DecodePacket(exporter, dBuf.Bytes(), now)
	if err != nil {
		t.Fatalf("DecodePacket v9 data error: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	if flows[0].Proto != 17 || flows[0].Bytes != 4096 || flows[0].Packets != 16 {
		t.Errorf("unexpected v9 flow fields: %+v", flows[0])
	}
}

func TestDecodeIPFIXWithNAT(t *testing.T) {
	resolver, _ := model.NewHostResolver("192.168.1.1=edge-router", "", false)
	dec := New(resolver)
	exporter := &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 2055}
	now := time.Unix(1700000000, 0).UTC()

	// Template 256 matching conntrack-netflow IPv4 NAT layout (14 fields)
	tBuf := new(bytes.Buffer)
	binary.Write(tBuf, binary.BigEndian, uint16(10)) // IPFIX
	binary.Write(tBuf, binary.BigEndian, uint16(16+4+4+14*4))
	binary.Write(tBuf, binary.BigEndian, uint32(1700000000))
	binary.Write(tBuf, binary.BigEndian, uint32(0))
	binary.Write(tBuf, binary.BigEndian, uint32(1)) // domainID

	binary.Write(tBuf, binary.BigEndian, uint16(2))
	binary.Write(tBuf, binary.BigEndian, uint16(4+4+14*4))
	binary.Write(tBuf, binary.BigEndian, uint16(256))
	binary.Write(tBuf, binary.BigEndian, uint16(14))
	fields := [][2]uint16{
		{8, 4}, {12, 4}, {7, 2}, {11, 2},
		{225, 4}, {226, 4}, {227, 2}, {228, 2},
		{4, 1}, {6, 1}, {2, 8}, {1, 8}, {152, 8}, {153, 8},
	}
	for _, fld := range fields {
		binary.Write(tBuf, binary.BigEndian, fld[0])
		binary.Write(tBuf, binary.BigEndian, fld[1])
	}

	if flows, err := dec.DecodePacket(exporter, tBuf.Bytes(), now); err != nil || len(flows) != 0 {
		t.Fatalf("unexpected template parse result: flows=%d err=%v", len(flows), err)
	}

	// Data packet with SNAT record (58 bytes + 2 padding = 60 payload, setLen=64)
	dBuf := new(bytes.Buffer)
	binary.Write(dBuf, binary.BigEndian, uint16(10))
	binary.Write(dBuf, binary.BigEndian, uint16(16+64))
	binary.Write(dBuf, binary.BigEndian, uint32(1700000005))
	binary.Write(dBuf, binary.BigEndian, uint32(0))
	binary.Write(dBuf, binary.BigEndian, uint32(1))
	binary.Write(dBuf, binary.BigEndian, uint16(256))
	binary.Write(dBuf, binary.BigEndian, uint16(64))

	dBuf.Write([]byte{192, 168, 1, 100}) // pre-NAT src
	dBuf.Write([]byte{1, 1, 1, 1})       // pre-NAT dst
	binary.Write(dBuf, binary.BigEndian, uint16(54000))
	binary.Write(dBuf, binary.BigEndian, uint16(443))
	dBuf.Write([]byte{203, 0, 113, 10}) // post-NAT src
	dBuf.Write([]byte{1, 1, 1, 1})      // post-NAT dst
	binary.Write(dBuf, binary.BigEndian, uint16(61001))
	binary.Write(dBuf, binary.BigEndian, uint16(443))
	dBuf.WriteByte(6)    // TCP
	dBuf.WriteByte(0x18) // PSH+ACK
	binary.Write(dBuf, binary.BigEndian, uint64(15))
	binary.Write(dBuf, binary.BigEndian, uint64(9000))
	binary.Write(dBuf, binary.BigEndian, uint64(1700000001000))
	binary.Write(dBuf, binary.BigEndian, uint64(1700000005000))
	dBuf.Write([]byte{0, 0}) // 4-byte padding

	flows, err := dec.DecodePacket(exporter, dBuf.Bytes(), now)
	if err != nil {
		t.Fatalf("DecodePacket IPFIX error: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	f := flows[0]
	if !f.HasNAT || f.Host != "edge-router" {
		t.Fatalf("expected HasNAT=true and Host=edge-router, got HasNAT=%v Host=%s", f.HasNAT, f.Host)
	}
	if model.DisplayIP(f.PostNATSrcIP) != "203.0.113.10" || f.PostNATSrcPort != 61001 {
		t.Errorf("unexpected post-NAT src: %s:%d", model.DisplayIP(f.PostNATSrcIP), f.PostNATSrcPort)
	}
	if f.FlowEnd.Sub(f.FlowStart) != 4*time.Second {
		t.Errorf("expected 4s duration, got %v", f.FlowEnd.Sub(f.FlowStart))
	}

	// Verify 0.0.0.0 in post-NAT IPv4 IEs does NOT trigger HasNAT=true
	dBuf2 := new(bytes.Buffer)
	binary.Write(dBuf2, binary.BigEndian, uint16(10))
	binary.Write(dBuf2, binary.BigEndian, uint16(16+64))
	binary.Write(dBuf2, binary.BigEndian, uint32(1700000006))
	binary.Write(dBuf2, binary.BigEndian, uint32(1))
	binary.Write(dBuf2, binary.BigEndian, uint32(1))
	binary.Write(dBuf2, binary.BigEndian, uint16(256))
	binary.Write(dBuf2, binary.BigEndian, uint16(64))
	dBuf2.Write([]byte{192, 168, 1, 100})
	dBuf2.Write([]byte{1, 1, 1, 1})
	binary.Write(dBuf2, binary.BigEndian, uint16(54000))
	binary.Write(dBuf2, binary.BigEndian, uint16(443))
	dBuf2.Write([]byte{0, 0, 0, 0})
	dBuf2.Write([]byte{0, 0, 0, 0})
	binary.Write(dBuf2, binary.BigEndian, uint16(0))
	binary.Write(dBuf2, binary.BigEndian, uint16(0))
	dBuf2.WriteByte(6)
	dBuf2.WriteByte(0x10)
	binary.Write(dBuf2, binary.BigEndian, uint64(2))
	binary.Write(dBuf2, binary.BigEndian, uint64(200))
	binary.Write(dBuf2, binary.BigEndian, uint64(1700000002000))
	binary.Write(dBuf2, binary.BigEndian, uint64(1700000006000))
	dBuf2.Write([]byte{0, 0})
	flows2, err := dec.DecodePacket(exporter, dBuf2.Bytes(), now)
	if err != nil || len(flows2) != 1 {
		t.Fatalf("DecodePacket zero-NAT error: flows=%d err=%v", len(flows2), err)
	}
	if flows2[0].HasNAT {
		t.Errorf("expected HasNAT=false when postNAT IPv4 is 0.0.0.0, got HasNAT=true (%+v)", flows2[0])
	}
}
