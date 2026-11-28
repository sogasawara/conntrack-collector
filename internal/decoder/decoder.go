package decoder

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"conntrack-collector/internal/model"
)

type templateKey struct {
	exporterIP string
	protoVer   string
	domainID   uint32
	templateID uint16
}

type templateField struct {
	enterprise uint32
	fieldType  uint16
	length     uint16
}

type templateDef struct {
	fields    []templateField
	minLen    int
	updatedAt time.Time
}

// Decoder decodes NetFlow v5, NetFlow v9, and IPFIX (v10) UDP packets while caching templates per exporter.
type Decoder struct {
	resolver  *model.HostResolver
	mu        sync.RWMutex
	templates map[templateKey]templateDef
}

// New creates a new multi-protocol NetFlow/IPFIX Decoder.
func New(resolver *model.HostResolver) *Decoder {
	return &Decoder{
		resolver:  resolver,
		templates: make(map[templateKey]templateDef),
	}
}

// DecodePacket inspects the version header and parses all flow records inside a UDP datagram.
func (d *Decoder) DecodePacket(exporterIP net.IP, pkt []byte, receivedAt time.Time) ([]model.Flow, error) {
	if len(pkt) < 2 {
		return nil, fmt.Errorf("packet too short (%d bytes)", len(pkt))
	}

	normExporter := model.NormalizeIPv6(exporterIP)
	host := d.resolver.Resolve(normExporter)
	version := binary.BigEndian.Uint16(pkt[0:2])

	switch version {
	case 5:
		return d.decodeNetFlowV5(normExporter, host, pkt, receivedAt)
	case 9:
		return d.decodeNetFlowV9(normExporter, host, pkt, receivedAt)
	case 10:
		return d.decodeIPFIX(normExporter, host, pkt, receivedAt)
	default:
		return nil, fmt.Errorf("unsupported NetFlow/IPFIX version: %d", version)
	}
}

// decodeNetFlowV5 parses a NetFlow v5 header (24 bytes) and N x 48-byte flow records.
func (d *Decoder) decodeNetFlowV5(exporterIP net.IP, host string, pkt []byte, receivedAt time.Time) ([]model.Flow, error) {
	if len(pkt) < 24 {
		return nil, fmt.Errorf("nfv5 header too short: %d", len(pkt))
	}
	count := int(binary.BigEndian.Uint16(pkt[2:4]))
	sysUptimeMs := binary.BigEndian.Uint32(pkt[4:8])
	unixSecs := binary.BigEndian.Uint32(pkt[8:12])
	unixNsecs := binary.BigEndian.Uint32(pkt[12:16])

	expectedLen := 24 + count*48
	if len(pkt) < expectedLen {
		return nil, fmt.Errorf("nfv5 truncated: expected %d bytes for %d records, got %d", expectedLen, count, len(pkt))
	}

	headerTime := time.Unix(int64(unixSecs), int64(unixNsecs)).UTC()
	if unixSecs == 0 {
		headerTime = receivedAt.UTC()
	}

	flows := make([]model.Flow, 0, count)
	for i := 0; i < count; i++ {
		off := 24 + i*48
		rec := pkt[off : off+48]

		srcIP := model.NormalizeIPv6(net.IPv4(rec[0], rec[1], rec[2], rec[3]))
		dstIP := model.NormalizeIPv6(net.IPv4(rec[4], rec[5], rec[6], rec[7]))
		nextHop := model.NormalizeIPv6(net.IPv4(rec[8], rec[9], rec[10], rec[11]))

		inIf := uint32(binary.BigEndian.Uint16(rec[12:14]))
		outIf := uint32(binary.BigEndian.Uint16(rec[14:16]))
		pkts := uint64(binary.BigEndian.Uint32(rec[16:20]))
		octets := uint64(binary.BigEndian.Uint32(rec[20:24]))
		firstMs := binary.BigEndian.Uint32(rec[24:28])
		lastMs := binary.BigEndian.Uint32(rec[28:32])
		srcPort := binary.BigEndian.Uint16(rec[32:34])
		dstPort := binary.BigEndian.Uint16(rec[34:36])
		tcpFlags := rec[37]
		proto := rec[38]
		tos := rec[39]
		srcAS := uint32(binary.BigEndian.Uint16(rec[40:42]))
		dstAS := uint32(binary.BigEndian.Uint16(rec[42:44]))

		flowStart := uptimeToTime(headerTime, sysUptimeMs, firstMs)
		flowEnd := uptimeToTime(headerTime, sysUptimeMs, lastMs)
		if flowEnd.Before(flowStart) {
			flowEnd = flowStart
		}

		flows = append(flows, model.Flow{
			ReceivedAt:      receivedAt.UTC(),
			FlowStart:       flowStart,
			FlowEnd:         flowEnd,
			ExporterIP:      exporterIP,
			Host:            host,
			ProtocolVersion: "nfv5",
			IPVersion:       4,
			SrcIP:           srcIP,
			DstIP:           dstIP,
			SrcPort:         srcPort,
			DstPort:         dstPort,
			PostNATSrcIP:    net.IPv6zero,
			PostNATDstIP:    net.IPv6zero,
			Proto:           proto,
			TCPFlags:        tcpFlags,
			Packets:         pkts,
			Bytes:           octets,
			IngressIfIndex:  inIf,
			EgressIfIndex:   outIf,
			ToS:             tos,
			SrcAS:           srcAS,
			DstAS:           dstAS,
			NextHop:         nextHop,
		})
	}

	return flows, nil
}

// decodeNetFlowV9 parses NetFlow v9 FlowSets (Template FlowSet 0, Options Template 1, Data FlowSets >= 256).
func (d *Decoder) decodeNetFlowV9(exporterIP net.IP, host string, pkt []byte, receivedAt time.Time) ([]model.Flow, error) {
	if len(pkt) < 20 {
		return nil, fmt.Errorf("nfv9 header too short: %d", len(pkt))
	}
	sysUptimeMs := binary.BigEndian.Uint32(pkt[4:8])
	unixSecs := binary.BigEndian.Uint32(pkt[8:12])
	sourceID := binary.BigEndian.Uint32(pkt[16:20])

	headerTime := time.Unix(int64(unixSecs), 0).UTC()
	if unixSecs == 0 {
		headerTime = receivedAt.UTC()
	}

	exporterStr := exporterIP.String()
	var flows []model.Flow

	offset := 20
	for offset+4 <= len(pkt) {
		flowSetID := binary.BigEndian.Uint16(pkt[offset : offset+2])
		flowSetLen := int(binary.BigEndian.Uint16(pkt[offset+2 : offset+4]))
		if flowSetLen < 4 || offset+flowSetLen > len(pkt) {
			break
		}
		payload := pkt[offset+4 : offset+flowSetLen]

		switch {
		case flowSetID == 0:
			d.parseV9Templates(exporterStr, sourceID, payload, receivedAt)
		case flowSetID == 1:
			// Options template FlowSet: skip cleanly for flow collection
		case flowSetID >= 256:
			tmpl, ok := d.getTemplate(exporterStr, "nfv9", sourceID, flowSetID)
			if ok && tmpl.minLen > 0 {
				recOff := 0
				for recOff+tmpl.minLen <= len(payload) {
					f, nextOff, err := decodeTemplateRecord(tmpl, payload, recOff, false, exporterIP, host, "nfv9", sourceID, headerTime, sysUptimeMs, receivedAt)
					if err != nil {
						break
					}
					flows = append(flows, f)
					recOff = nextOff
				}
			}
		}

		offset += flowSetLen
	}

	return flows, nil
}

// decodeIPFIX parses IPFIX (NetFlow v10) Sets (Template Set 2, Options Template Set 3, Data Sets >= 256).
func (d *Decoder) decodeIPFIX(exporterIP net.IP, host string, pkt []byte, receivedAt time.Time) ([]model.Flow, error) {
	if len(pkt) < 16 {
		return nil, fmt.Errorf("ipfix header too short: %d", len(pkt))
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	exportTime := binary.BigEndian.Uint32(pkt[4:8])
	domainID := binary.BigEndian.Uint32(pkt[12:16])

	if msgLen > len(pkt) {
		msgLen = len(pkt)
	}

	headerTime := time.Unix(int64(exportTime), 0).UTC()
	if exportTime == 0 {
		headerTime = receivedAt.UTC()
	}

	exporterStr := exporterIP.String()
	var flows []model.Flow

	offset := 16
	for offset+4 <= msgLen {
		setID := binary.BigEndian.Uint16(pkt[offset : offset+2])
		setLen := int(binary.BigEndian.Uint16(pkt[offset+2 : offset+4]))
		if setLen < 4 || offset+setLen > msgLen {
			break
		}
		payload := pkt[offset+4 : offset+setLen]

		switch {
		case setID == 2:
			d.parseIPFIXTemplates(exporterStr, domainID, payload, receivedAt)
		case setID == 3:
			// Options template set: skip cleanly
		case setID >= 256:
			tmpl, ok := d.getTemplate(exporterStr, "ipfix", domainID, setID)
			if ok && tmpl.minLen > 0 {
				recOff := 0
				for recOff+tmpl.minLen <= len(payload) {
					f, nextOff, err := decodeTemplateRecord(tmpl, payload, recOff, true, exporterIP, host, "ipfix", domainID, headerTime, 0, receivedAt)
					if err != nil {
						break
					}
					flows = append(flows, f)
					recOff = nextOff
				}
			}
		}

		offset += setLen
	}

	return flows, nil
}

func (d *Decoder) parseV9Templates(exporterStr string, sourceID uint32, payload []byte, now time.Time) {
	off := 0
	for off+4 <= len(payload) {
		templateID := binary.BigEndian.Uint16(payload[off : off+2])
		fieldCount := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
		off += 4

		if fieldCount == 0 || off+fieldCount*4 > len(payload) {
			break
		}
		fields := make([]templateField, 0, fieldCount)
		minLen := 0
		for i := 0; i < fieldCount; i++ {
			ft := binary.BigEndian.Uint16(payload[off : off+2])
			fl := binary.BigEndian.Uint16(payload[off+2 : off+4])
			off += 4
			fields = append(fields, templateField{fieldType: ft, length: fl})
			minLen += int(fl)
		}

		d.setTemplate(exporterStr, "nfv9", sourceID, templateID, templateDef{
			fields:    fields,
			minLen:    minLen,
			updatedAt: now,
		})
	}
}

func (d *Decoder) parseIPFIXTemplates(exporterStr string, domainID uint32, payload []byte, now time.Time) {
	off := 0
	for off+4 <= len(payload) {
		templateID := binary.BigEndian.Uint16(payload[off : off+2])
		fieldCount := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
		off += 4

		// RFC 7011: fieldCount == 0 indicates template withdrawal
		if fieldCount == 0 {
			d.deleteTemplate(exporterStr, "ipfix", domainID, templateID)
			continue
		}

		fields := make([]templateField, 0, fieldCount)
		minLen := 0
		valid := true
		for i := 0; i < fieldCount; i++ {
			if off+4 > len(payload) {
				valid = false
				break
			}
			rawType := binary.BigEndian.Uint16(payload[off : off+2])
			fl := binary.BigEndian.Uint16(payload[off+2 : off+4])
			off += 4

			var enterprise uint32
			ft := rawType
			if rawType&0x8000 != 0 {
				ft = rawType & 0x7fff
				if off+4 > len(payload) {
					valid = false
					break
				}
				enterprise = binary.BigEndian.Uint32(payload[off : off+4])
				off += 4
			}

			fields = append(fields, templateField{
				enterprise: enterprise,
				fieldType:  ft,
				length:     fl,
			})
			if fl == 0xffff {
				minLen += 1
			} else {
				minLen += int(fl)
			}
		}

		if !valid {
			break
		}

		d.setTemplate(exporterStr, "ipfix", domainID, templateID, templateDef{
			fields:    fields,
			minLen:    minLen,
			updatedAt: now,
		})
	}
}

func (d *Decoder) setTemplate(exporterStr, protoVer string, domainID uint32, templateID uint16, def templateDef) {
	d.mu.Lock()
	d.templates[templateKey{
		exporterIP: exporterStr,
		protoVer:   protoVer,
		domainID:   domainID,
		templateID: templateID,
	}] = def
	d.mu.Unlock()
}

func (d *Decoder) deleteTemplate(exporterStr, protoVer string, domainID uint32, templateID uint16) {
	d.mu.Lock()
	delete(d.templates, templateKey{
		exporterIP: exporterStr,
		protoVer:   protoVer,
		domainID:   domainID,
		templateID: templateID,
	})
	d.mu.Unlock()
}

func (d *Decoder) getTemplate(exporterStr, protoVer string, domainID uint32, templateID uint16) (templateDef, bool) {
	d.mu.RLock()
	def, ok := d.templates[templateKey{
		exporterIP: exporterStr,
		protoVer:   protoVer,
		domainID:   domainID,
		templateID: templateID,
	}]
	d.mu.RUnlock()
	return def, ok
}

func decodeTemplateRecord(
	tmpl templateDef,
	payload []byte,
	offset int,
	isIPFIX bool,
	exporterIP net.IP,
	host string,
	protoVer string,
	domainID uint32,
	headerTime time.Time,
	sysUptimeMs uint32,
	receivedAt time.Time,
) (model.Flow, int, error) {
	f := model.Flow{
		ReceivedAt:        receivedAt.UTC(),
		ExporterIP:        exporterIP,
		Host:              host,
		ProtocolVersion:   protoVer,
		ObservationDomain: domainID,
		SrcIP:             net.IPv6zero,
		DstIP:             net.IPv6zero,
		PostNATSrcIP:      net.IPv6zero,
		PostNATDstIP:      net.IPv6zero,
		NextHop:           net.IPv6zero,
	}

	var hasStart, hasEnd bool
	var firstSwitchedMs, lastSwitchedMs uint32
	var hasFirstSwitched, hasLastSwitched bool
	var postNATSrcSeen, postNATDstSeen bool

	for _, tf := range tmpl.fields {
		var val []byte
		if isIPFIX && tf.length == 0xffff {
			if offset >= len(payload) {
				return f, offset, fmt.Errorf("truncated varlen field")
			}
			l := int(payload[offset])
			offset++
			if l == 255 {
				if offset+2 > len(payload) {
					return f, offset, fmt.Errorf("truncated varlen extended length")
				}
				l = int(binary.BigEndian.Uint16(payload[offset : offset+2]))
				offset += 2
			}
			if offset+l > len(payload) {
				return f, offset, fmt.Errorf("truncated varlen payload")
			}
			val = payload[offset : offset+l]
			offset += l
		} else {
			l := int(tf.length)
			if offset+l > len(payload) {
				return f, offset, fmt.Errorf("truncated field")
			}
			val = payload[offset : offset+l]
			offset += l
		}

		// Enterprise IEs are preserved without breaking standard field parsing
		if tf.enterprise != 0 {
			continue
		}

		switch tf.fieldType {
		case 1: // IN_BYTES / octetDeltaCount
			f.Bytes += readUint(val)
		case 2: // IN_PKTS / packetDeltaCount
			f.Packets += readUint(val)
		case 4: // PROTOCOL / protocolIdentifier
			f.Proto = uint8(readUint(val))
		case 5: // SRC_TOS / ipClassOfService
			f.ToS = uint8(readUint(val))
		case 6: // TCP_FLAGS / tcpControlBits
			f.TCPFlags = uint8(readUint(val))
		case 7: // L4_SRC_PORT / sourceTransportPort
			f.SrcPort = uint16(readUint(val))
		case 8: // IPV4_SRC_ADDR / sourceIPv4Address
			if len(val) == 4 {
				f.SrcIP = model.NormalizeIPv6(net.IPv4(val[0], val[1], val[2], val[3]))
				if f.IPVersion == 0 {
					f.IPVersion = 4
				}
			}
		case 10: // INPUT_SNMP / ingressInterface
			f.IngressIfIndex = uint32(readUint(val))
		case 11: // L4_DST_PORT / destinationTransportPort
			f.DstPort = uint16(readUint(val))
		case 12: // IPV4_DST_ADDR / destinationIPv4Address
			if len(val) == 4 {
				f.DstIP = model.NormalizeIPv6(net.IPv4(val[0], val[1], val[2], val[3]))
				if f.IPVersion == 0 {
					f.IPVersion = 4
				}
			}
		case 14: // OUTPUT_SNMP / egressInterface
			f.EgressIfIndex = uint32(readUint(val))
		case 15: // IPV4_NEXT_HOP / ipNextHopIPv4Address
			if len(val) == 4 {
				f.NextHop = model.NormalizeIPv6(net.IPv4(val[0], val[1], val[2], val[3]))
			}
		case 16: // SRC_AS / bgpSourceAsNumber
			f.SrcAS = uint32(readUint(val))
		case 17: // DST_AS / bgpDestinationAsNumber
			f.DstAS = uint32(readUint(val))
		case 21: // LAST_SWITCHED / flowEndSysUpTime (ms since exporter boot)
			lastSwitchedMs = uint32(readUint(val))
			hasLastSwitched = true
		case 22: // FIRST_SWITCHED / flowStartSysUpTime (ms since exporter boot)
			firstSwitchedMs = uint32(readUint(val))
			hasFirstSwitched = true
		case 23: // OUT_BYTES (nfv9)
			if f.Bytes == 0 {
				f.Bytes = readUint(val)
			}
		case 24: // OUT_PKTS (nfv9)
			if f.Packets == 0 {
				f.Packets = readUint(val)
			}
		case 27: // IPV6_SRC_ADDR / sourceIPv6Address
			if len(val) == 16 {
				ip := make(net.IP, 16)
				copy(ip, val)
				f.SrcIP = ip
				f.IPVersion = 6
			}
		case 28: // IPV6_DST_ADDR / destinationIPv6Address
			if len(val) == 16 {
				ip := make(net.IP, 16)
				copy(ip, val)
				f.DstIP = ip
				f.IPVersion = 6
			}
		case 48: // FLOW_SAMPLER_ID / samplerId
			f.SamplerID = uint32(readUint(val))
		case 60: // IP_PROTOCOL_VERSION / ipVersion
			f.IPVersion = uint8(readUint(val))
		case 62: // IPV6_NEXT_HOP / ipNextHopIPv6Address
			if len(val) == 16 {
				ip := make(net.IP, 16)
				copy(ip, val)
				f.NextHop = ip
			}
		case 85: // octetTotalCount
			if f.Bytes == 0 {
				f.Bytes = readUint(val)
			}
		case 86: // packetTotalCount
			if f.Packets == 0 {
				f.Packets = readUint(val)
			}
		case 150: // flowStartSeconds
			sec := int64(readUint(val))
			if sec > 0 {
				f.FlowStart = time.Unix(sec, 0).UTC()
				hasStart = true
			}
		case 151: // flowEndSeconds
			sec := int64(readUint(val))
			if sec > 0 {
				f.FlowEnd = time.Unix(sec, 0).UTC()
				hasEnd = true
			}
		case 152: // flowStartMilliseconds
			ms := int64(readUint(val))
			if ms > 0 {
				f.FlowStart = time.UnixMilli(ms).UTC()
				hasStart = true
			}
		case 153: // flowEndMilliseconds
			ms := int64(readUint(val))
			if ms > 0 {
				f.FlowEnd = time.UnixMilli(ms).UTC()
				hasEnd = true
			}
		case 225: // postNATSourceIPv4Address
			if len(val) == 4 {
				f.PostNATSrcIP = model.NormalizeIPv6(net.IPv4(val[0], val[1], val[2], val[3]))
				postNATSrcSeen = true
			}
		case 226: // postNATDestinationIPv4Address
			if len(val) == 4 {
				f.PostNATDstIP = model.NormalizeIPv6(net.IPv4(val[0], val[1], val[2], val[3]))
				postNATDstSeen = true
			}
		case 227: // postNAPTSourceTransportPort
			f.PostNATSrcPort = uint16(readUint(val))
		case 228: // postNAPTDestinationTransportPort
			f.PostNATDstPort = uint16(readUint(val))
		case 281: // postNATSourceIPv6Address
			if len(val) == 16 {
				ip := make(net.IP, 16)
				copy(ip, val)
				f.PostNATSrcIP = ip
				postNATSrcSeen = true
			}
		case 282: // postNATDestinationIPv6Address
			if len(val) == 16 {
				ip := make(net.IP, 16)
				copy(ip, val)
				f.PostNATDstIP = ip
				postNATDstSeen = true
			}
		}
	}

	if f.IPVersion == 0 {
		if f.SrcIP.To4() != nil {
			f.IPVersion = 4
		} else {
			f.IPVersion = 6
		}
	}

	if !hasStart {
		if hasFirstSwitched && sysUptimeMs > 0 {
			f.FlowStart = uptimeToTime(headerTime, sysUptimeMs, firstSwitchedMs)
		} else {
			f.FlowStart = headerTime
		}
	}
	if !hasEnd {
		if hasLastSwitched && sysUptimeMs > 0 {
			f.FlowEnd = uptimeToTime(headerTime, sysUptimeMs, lastSwitchedMs)
		} else {
			f.FlowEnd = headerTime
		}
	}
	if f.FlowEnd.Before(f.FlowStart) {
		f.FlowEnd = f.FlowStart
	}

	// Determine whether actual NAT translation occurred
	if postNATSrcSeen && !f.PostNATSrcIP.Equal(net.IPv6zero) && !f.PostNATSrcIP.Equal(f.SrcIP) {
		f.HasNAT = true
	}
	if postNATDstSeen && !f.PostNATDstIP.Equal(net.IPv6zero) && !f.PostNATDstIP.Equal(f.DstIP) {
		f.HasNAT = true
	}
	if f.PostNATSrcPort != 0 && f.PostNATSrcPort != f.SrcPort {
		f.HasNAT = true
	}
	if f.PostNATDstPort != 0 && f.PostNATDstPort != f.DstPort {
		f.HasNAT = true
	}

	return f, offset, nil
}

func uptimeToTime(headerTime time.Time, sysUptimeMs, eventUptimeMs uint32) time.Time {
	// Handles uint32 wraparound cleanly via signed int32 difference
	deltaMs := int32(eventUptimeMs - sysUptimeMs)
	return headerTime.Add(time.Duration(deltaMs) * time.Millisecond).UTC()
}

func readUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}
