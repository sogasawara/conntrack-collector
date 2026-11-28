package decoder

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"conntrack-collector/internal/model"
)

const (
	// DefaultMaxFlowAge is how far in the past an exporter's flow end time may
	// be, relative to when the packet was received, before it is treated as
	// clock skew.
	DefaultMaxFlowAge = 24 * time.Hour
	// DefaultMaxFutureSkew is how far in the future a flow end time may be.
	DefaultMaxFutureSkew = 5 * time.Minute
	// DefaultTemplateTTL is how long a template survives without being
	// announced again or used by a data record.
	DefaultTemplateTTL = time.Hour

	maxTemplateFields       = 256
	maxTemplatesPerExporter = 1024
	maxTemplatesTotal       = 16384
	maxSamplersTotal        = 8192
	maxSamplingRate         = 1 << 20
	maxFlowDuration         = 10 * 365 * 24 * time.Hour
	sweepInterval           = time.Minute
)

// Options tunes how the decoder treats exporter-supplied data.
type Options struct {
	MaxFlowAge     time.Duration // zero means DefaultMaxFlowAge
	MaxFutureSkew  time.Duration // zero means DefaultMaxFutureSkew
	TemplateTTL    time.Duration // zero means DefaultTemplateTTL
	IgnoreSampling bool          // leave packet/byte counters unscaled
}

// Stats is a snapshot of decoder counters.
type Stats struct {
	Templates         int    // templates currently cached
	TemplatesRejected uint64 // templates refused by size or count limits
	MissingTemplate   uint64 // data sets skipped because no template was known
	TimestampsClamped uint64 // flows whose times were outside the accepted window
}

// sessionKey scopes templates and sampler state to one transport session and
// observation domain, as RFC 7011 requires.
type sessionKey struct {
	exporterIP   string
	exporterPort uint16
	protoVer     string
	domainID     uint32
}

type templateKey struct {
	session    sessionKey
	templateID uint16
}

type templateField struct {
	enterprise uint32
	fieldType  uint16
	length     uint16
	scope      bool // scope field of an options template
}

type templateDef struct {
	fields   []templateField
	minLen   int
	options  bool
	lastSeen time.Time
}

type samplerKey struct {
	session   sessionKey
	samplerID uint32
}

type samplerState struct {
	rate     uint64
	lastSeen time.Time
}

// Decoder decodes NetFlow v5, NetFlow v9, and IPFIX (v10) UDP packets while caching templates per exporter.
type Decoder struct {
	resolver *model.HostResolver
	opts     Options

	mu          sync.Mutex
	templates   map[templateKey]templateDef
	perExporter map[string]int
	samplers    map[samplerKey]samplerState
	lastSweep   time.Time

	templatesRejected atomic.Uint64
	missingTemplate   atomic.Uint64
	timestampsClamped atomic.Uint64
}

// New creates a new multi-protocol NetFlow/IPFIX Decoder with default options.
func New(resolver *model.HostResolver) *Decoder {
	return NewWithOptions(resolver, Options{})
}

// NewWithOptions creates a Decoder with explicit options.
func NewWithOptions(resolver *model.HostResolver, opts Options) *Decoder {
	if opts.MaxFlowAge <= 0 {
		opts.MaxFlowAge = DefaultMaxFlowAge
	}
	if opts.MaxFutureSkew <= 0 {
		opts.MaxFutureSkew = DefaultMaxFutureSkew
	}
	if opts.TemplateTTL <= 0 {
		opts.TemplateTTL = DefaultTemplateTTL
	}
	return &Decoder{
		resolver:    resolver,
		opts:        opts,
		templates:   make(map[templateKey]templateDef),
		perExporter: make(map[string]int),
		samplers:    make(map[samplerKey]samplerState),
	}
}

// Stats returns a snapshot of decoder counters.
func (d *Decoder) Stats() Stats {
	d.mu.Lock()
	n := len(d.templates)
	d.mu.Unlock()
	return Stats{
		Templates:         n,
		TemplatesRejected: d.templatesRejected.Load(),
		MissingTemplate:   d.missingTemplate.Load(),
		TimestampsClamped: d.timestampsClamped.Load(),
	}
}

// DecodePacket inspects the version header and parses all flow records inside a UDP datagram.
// It does not retain pkt.
func (d *Decoder) DecodePacket(src *net.UDPAddr, pkt []byte, receivedAt time.Time) ([]model.Flow, error) {
	if src == nil {
		return nil, fmt.Errorf("missing source address")
	}
	if len(pkt) < 2 {
		return nil, fmt.Errorf("packet too short (%d bytes)", len(pkt))
	}

	receivedAt = receivedAt.UTC()
	exporterIP := model.NormalizeIPv6(src.IP)
	session := sessionKey{
		exporterIP:   exporterIP.String(),
		exporterPort: uint16(src.Port),
	}

	var flows []model.Flow
	var err error
	switch version := binary.BigEndian.Uint16(pkt[0:2]); version {
	case 5:
		session.protoVer = "nfv5"
		flows, err = d.decodeNetFlowV5(exporterIP, pkt, receivedAt)
	case 9:
		session.protoVer = "nfv9"
		flows, err = d.decodeNetFlowV9(exporterIP, session, pkt, receivedAt)
	case 10:
		session.protoVer = "ipfix"
		flows, err = d.decodeIPFIX(exporterIP, session, pkt, receivedAt)
	default:
		return nil, fmt.Errorf("unsupported NetFlow/IPFIX version: %d", version)
	}
	if err != nil {
		return nil, err
	}

	// Resolve the host only for packets that produced flows, so junk
	// datagrams cannot trigger name lookups.
	if len(flows) > 0 {
		host := d.resolver.Resolve(exporterIP)
		for i := range flows {
			flows[i].Host = host
		}
	}
	return flows, nil
}

// decodeNetFlowV5 parses a NetFlow v5 header (24 bytes) and N x 48-byte flow records.
func (d *Decoder) decodeNetFlowV5(exporterIP net.IP, pkt []byte, receivedAt time.Time) ([]model.Flow, error) {
	if len(pkt) < 24 {
		return nil, fmt.Errorf("nfv5 header too short: %d", len(pkt))
	}
	count := int(binary.BigEndian.Uint16(pkt[2:4]))
	sysUptimeMs := binary.BigEndian.Uint32(pkt[4:8])
	unixSecs := binary.BigEndian.Uint32(pkt[8:12])
	unixNsecs := binary.BigEndian.Uint32(pkt[12:16])
	// Low 14 bits of the last header word are the sampling interval.
	samplingRate := uint64(binary.BigEndian.Uint16(pkt[22:24]) & 0x3fff)

	expectedLen := 24 + count*48
	if len(pkt) < expectedLen {
		return nil, fmt.Errorf("nfv5 truncated: expected %d bytes for %d records, got %d", expectedLen, count, len(pkt))
	}

	headerTime := time.Unix(int64(unixSecs), int64(unixNsecs)).UTC()
	if unixSecs == 0 {
		headerTime = receivedAt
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

		f := model.Flow{
			ReceivedAt:      receivedAt,
			FlowStart:       uptimeToTime(headerTime, sysUptimeMs, firstMs),
			FlowEnd:         uptimeToTime(headerTime, sysUptimeMs, lastMs),
			ExporterIP:      exporterIP,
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
		}
		d.applySampling(&f, samplingRate)
		d.normalizeTimes(&f, receivedAt)
		flows = append(flows, f)
	}

	return flows, nil
}

// decodeNetFlowV9 parses NetFlow v9 FlowSets (Template FlowSet 0, Options Template 1, Data FlowSets >= 256).
func (d *Decoder) decodeNetFlowV9(exporterIP net.IP, session sessionKey, pkt []byte, receivedAt time.Time) ([]model.Flow, error) {
	if len(pkt) < 20 {
		return nil, fmt.Errorf("nfv9 header too short: %d", len(pkt))
	}
	sysUptimeMs := binary.BigEndian.Uint32(pkt[4:8])
	unixSecs := binary.BigEndian.Uint32(pkt[8:12])
	session.domainID = binary.BigEndian.Uint32(pkt[16:20])

	headerTime := time.Unix(int64(unixSecs), 0).UTC()
	if unixSecs == 0 {
		headerTime = receivedAt
	}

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
			d.parseV9Templates(session, payload, receivedAt)
		case flowSetID == 1:
			d.parseV9OptionsTemplates(session, payload, receivedAt)
		case flowSetID >= 256:
			flows = d.decodeDataSet(flows, session, flowSetID, payload, false, exporterIP, headerTime, sysUptimeMs, receivedAt)
		}

		offset += flowSetLen
	}

	return flows, nil
}

// decodeIPFIX parses IPFIX (NetFlow v10) Sets (Template Set 2, Options Template Set 3, Data Sets >= 256).
func (d *Decoder) decodeIPFIX(exporterIP net.IP, session sessionKey, pkt []byte, receivedAt time.Time) ([]model.Flow, error) {
	if len(pkt) < 16 {
		return nil, fmt.Errorf("ipfix header too short: %d", len(pkt))
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	exportTime := binary.BigEndian.Uint32(pkt[4:8])
	session.domainID = binary.BigEndian.Uint32(pkt[12:16])

	if msgLen > len(pkt) {
		msgLen = len(pkt)
	}

	headerTime := time.Unix(int64(exportTime), 0).UTC()
	if exportTime == 0 {
		headerTime = receivedAt
	}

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
			d.parseIPFIXTemplates(session, payload, false, receivedAt)
		case setID == 3:
			d.parseIPFIXTemplates(session, payload, true, receivedAt)
		case setID >= 256:
			flows = d.decodeDataSet(flows, session, setID, payload, true, exporterIP, headerTime, 0, receivedAt)
		}

		offset += setLen
	}

	return flows, nil
}

// decodeDataSet decodes every record of one data set, appending flow records
// to flows and applying options records to the sampler table.
func (d *Decoder) decodeDataSet(
	flows []model.Flow,
	session sessionKey,
	templateID uint16,
	payload []byte,
	isIPFIX bool,
	exporterIP net.IP,
	headerTime time.Time,
	sysUptimeMs uint32,
	receivedAt time.Time,
) []model.Flow {
	tmpl, ok := d.getTemplate(templateKey{session: session, templateID: templateID}, receivedAt)
	if !ok {
		d.missingTemplate.Add(1)
		return flows
	}
	if tmpl.minLen <= 0 {
		return flows
	}

	// payload includes any set padding (RFC 7011 section 3.3.1 / RFC 3954
	// section 5.3). Both specs require padding to be shorter than the smallest
	// allowable record, so for a compliant sender the loop condition alone
	// never decodes padding. A sender whose records are shorter than its
	// padding breaks that rule, so a short all-zero tail is treated as padding
	// too rather than decoded into phantom all-zero records.
	recOff := 0
	for recOff+tmpl.minLen <= len(payload) {
		if isSetPadding(payload[recOff:]) {
			break
		}
		if tmpl.options {
			nextOff, err := d.decodeOptionsRecord(tmpl, payload, recOff, isIPFIX, session, receivedAt)
			if err != nil {
				break
			}
			recOff = nextOff
			continue
		}

		f, inlineRate, nextOff, err := decodeTemplateRecord(tmpl, payload, recOff, isIPFIX, exporterIP, session.protoVer, session.domainID, headerTime, sysUptimeMs, receivedAt)
		if err != nil {
			break
		}
		rate := inlineRate
		if rate == 0 {
			rate = d.samplingRate(session, f.SamplerID)
		}
		d.applySampling(&f, rate)
		d.normalizeTimes(&f, receivedAt)
		flows = append(flows, f)
		recOff = nextOff
	}
	return flows
}

// maxSetPadding is the longest padding a set can carry: sets are aligned to a
// 4- or 8-octet boundary, so at most 7 octets are ever added.
const maxSetPadding = 7

// isSetPadding reports whether rest, the undecoded tail of a data set, is
// alignment padding: no longer than an alignment gap and all zero octets. A
// genuine record that matches would have every field zero and carry no
// information, so nothing useful is lost by dropping it.
func isSetPadding(rest []byte) bool {
	if len(rest) > maxSetPadding {
		return false
	}
	for _, b := range rest {
		if b != 0 {
			return false
		}
	}
	return true
}

func (d *Decoder) parseV9Templates(session sessionKey, payload []byte, now time.Time) {
	off := 0
	for off+4 <= len(payload) {
		templateID := binary.BigEndian.Uint16(payload[off : off+2])
		fieldCount := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
		off += 4

		if templateID < 256 || fieldCount == 0 || off+fieldCount*4 > len(payload) {
			break
		}
		if fieldCount > maxTemplateFields {
			d.templatesRejected.Add(1)
			off += fieldCount * 4
			continue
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

		d.setTemplate(templateKey{session: session, templateID: templateID}, templateDef{
			fields: fields,
			minLen: minLen,
		}, now)
	}
}

// parseV9OptionsTemplates parses a NetFlow v9 Options Template FlowSet. Scope
// fields use their own type numbering, so they are marked and never
// interpreted as information elements.
func (d *Decoder) parseV9OptionsTemplates(session sessionKey, payload []byte, now time.Time) {
	off := 0
	for off+6 <= len(payload) {
		templateID := binary.BigEndian.Uint16(payload[off : off+2])
		scopeLen := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
		optionLen := int(binary.BigEndian.Uint16(payload[off+4 : off+6]))
		off += 6

		if templateID < 256 || scopeLen%4 != 0 || optionLen%4 != 0 || off+scopeLen+optionLen > len(payload) {
			break
		}
		scopeCount := scopeLen / 4
		fieldCount := scopeCount + optionLen/4
		if fieldCount == 0 {
			break
		}
		if fieldCount > maxTemplateFields {
			d.templatesRejected.Add(1)
			off += scopeLen + optionLen
			continue
		}
		fields := make([]templateField, 0, fieldCount)
		minLen := 0
		for i := 0; i < fieldCount; i++ {
			ft := binary.BigEndian.Uint16(payload[off : off+2])
			fl := binary.BigEndian.Uint16(payload[off+2 : off+4])
			off += 4
			fields = append(fields, templateField{fieldType: ft, length: fl, scope: i < scopeCount})
			minLen += int(fl)
		}

		d.setTemplate(templateKey{session: session, templateID: templateID}, templateDef{
			fields:  fields,
			minLen:  minLen,
			options: true,
		}, now)
	}
}

// parseIPFIXTemplates parses an IPFIX Template Set (ID 2) or Options Template Set (ID 3).
func (d *Decoder) parseIPFIXTemplates(session sessionKey, payload []byte, options bool, now time.Time) {
	off := 0
	for off+4 <= len(payload) {
		templateID := binary.BigEndian.Uint16(payload[off : off+2])
		fieldCount := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
		off += 4

		// RFC 7011: fieldCount == 0 indicates template withdrawal
		if fieldCount == 0 {
			d.deleteTemplate(templateKey{session: session, templateID: templateID})
			continue
		}
		if templateID < 256 {
			break
		}

		scopeCount := 0
		if options {
			if off+2 > len(payload) {
				break
			}
			scopeCount = int(binary.BigEndian.Uint16(payload[off : off+2]))
			off += 2
			if scopeCount == 0 || scopeCount > fieldCount {
				break
			}
		}

		// Walk the specifiers even when the template is too large to keep, so
		// that later templates in the set are still found.
		keep := fieldCount <= maxTemplateFields
		var fields []templateField
		if keep {
			fields = make([]templateField, 0, fieldCount)
		}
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

			if keep {
				fields = append(fields, templateField{
					enterprise: enterprise,
					fieldType:  ft,
					length:     fl,
					scope:      i < scopeCount,
				})
			}
			if fl == 0xffff {
				minLen += 1
			} else {
				minLen += int(fl)
			}
		}

		if !valid {
			break
		}
		if !keep {
			d.templatesRejected.Add(1)
			continue
		}

		d.setTemplate(templateKey{session: session, templateID: templateID}, templateDef{
			fields:  fields,
			minLen:  minLen,
			options: options,
		}, now)
	}
}

// setTemplate stores a template. Replacing a known template always succeeds;
// a new one is refused once the per-exporter or global limit is reached.
func (d *Decoder) setTemplate(key templateKey, def templateDef, now time.Time) {
	def.lastSeen = now

	d.mu.Lock()
	defer d.mu.Unlock()

	d.sweepLocked(now)
	if _, exists := d.templates[key]; !exists {
		if d.perExporter[key.session.exporterIP] >= maxTemplatesPerExporter || len(d.templates) >= maxTemplatesTotal {
			d.templatesRejected.Add(1)
			return
		}
		d.perExporter[key.session.exporterIP]++
	}
	d.templates[key] = def
}

func (d *Decoder) deleteTemplate(key templateKey) {
	d.mu.Lock()
	d.removeTemplateLocked(key)
	d.mu.Unlock()
}

func (d *Decoder) removeTemplateLocked(key templateKey) {
	if _, exists := d.templates[key]; !exists {
		return
	}
	delete(d.templates, key)
	ip := key.session.exporterIP
	if d.perExporter[ip] <= 1 {
		delete(d.perExporter, ip)
	} else {
		d.perExporter[ip]--
	}
}

// getTemplate returns a cached template and marks it as in use, so templates
// that still describe live data are not expired.
func (d *Decoder) getTemplate(key templateKey, now time.Time) (templateDef, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	// Sweep from here as well, so templates whose exporter went quiet still
	// expire without waiting for some other exporter to announce a template.
	d.sweepLocked(now)

	def, ok := d.templates[key]
	if ok && now.After(def.lastSeen) {
		def.lastSeen = now
		d.templates[key] = def
	}
	return def, ok
}

// sweepLocked drops templates and sampler state idle for longer than the TTL.
// It runs at most once per sweepInterval.
func (d *Decoder) sweepLocked(now time.Time) {
	if now.Sub(d.lastSweep) < sweepInterval {
		return
	}
	d.lastSweep = now
	for key, def := range d.templates {
		if now.Sub(def.lastSeen) > d.opts.TemplateTTL {
			d.removeTemplateLocked(key)
		}
	}
	for key, s := range d.samplers {
		if now.Sub(s.lastSeen) > d.opts.TemplateTTL {
			delete(d.samplers, key)
		}
	}
}

func (d *Decoder) setSampler(session sessionKey, samplerID uint32, rate uint64, now time.Time) {
	key := samplerKey{session: session, samplerID: samplerID}

	d.mu.Lock()
	defer d.mu.Unlock()

	d.sweepLocked(now)
	if _, exists := d.samplers[key]; !exists && len(d.samplers) >= maxSamplersTotal {
		return
	}
	d.samplers[key] = samplerState{rate: rate, lastSeen: now}
}

// samplingRate returns the rate announced for a sampler ID, falling back to
// the session-wide rate (sampler ID 0). Zero means unknown.
func (d *Decoder) samplingRate(session sessionKey, samplerID uint32) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(d.samplers) == 0 {
		return 0
	}
	if s, ok := d.samplers[samplerKey{session: session, samplerID: samplerID}]; ok {
		return s.rate
	}
	if samplerID != 0 {
		if s, ok := d.samplers[samplerKey{session: session}]; ok {
			return s.rate
		}
	}
	return 0
}

// applySampling scales counters of a 1-in-N sampled flow up to an estimate of
// the real traffic.
func (d *Decoder) applySampling(f *model.Flow, rate uint64) {
	if d.opts.IgnoreSampling || rate <= 1 || rate > maxSamplingRate {
		return
	}
	f.Packets *= rate
	f.Bytes *= rate
}

// normalizeTimes keeps exporter-supplied timestamps inside a window around
// the receive time. flow_end is the partition key and the column every query
// filters on, so an exporter with a wrong clock must not be able to scatter
// rows across arbitrary partitions or hide its flows from recent views.
// A flow outside the window is moved to end at the receive time, keeping its
// duration.
func (d *Decoder) normalizeTimes(f *model.Flow, receivedAt time.Time) {
	if f.FlowEnd.Before(f.FlowStart) {
		f.FlowEnd = f.FlowStart
	}
	if f.FlowEnd.Before(receivedAt.Add(-d.opts.MaxFlowAge)) || f.FlowEnd.After(receivedAt.Add(d.opts.MaxFutureSkew)) {
		duration := f.FlowEnd.Sub(f.FlowStart)
		f.FlowEnd = receivedAt
		f.FlowStart = receivedAt.Add(-duration)
		d.timestampsClamped.Add(1)
	}
	if f.FlowEnd.Sub(f.FlowStart) > maxFlowDuration {
		f.FlowStart = f.FlowEnd
	}
}

// readField returns the bytes of the next field of a record and the offset
// that follows it.
func readField(tf templateField, payload []byte, offset int, isIPFIX bool) ([]byte, int, error) {
	if isIPFIX && tf.length == 0xffff {
		if offset >= len(payload) {
			return nil, offset, fmt.Errorf("truncated varlen field")
		}
		l := int(payload[offset])
		offset++
		if l == 255 {
			if offset+2 > len(payload) {
				return nil, offset, fmt.Errorf("truncated varlen extended length")
			}
			l = int(binary.BigEndian.Uint16(payload[offset : offset+2]))
			offset += 2
		}
		if offset+l > len(payload) {
			return nil, offset, fmt.Errorf("truncated varlen payload")
		}
		return payload[offset : offset+l], offset + l, nil
	}

	l := int(tf.length)
	if offset+l > len(payload) {
		return nil, offset, fmt.Errorf("truncated field")
	}
	return payload[offset : offset+l], offset + l, nil
}

// decodeOptionsRecord reads one options data record and records any sampling
// rate it announces.
func (d *Decoder) decodeOptionsRecord(tmpl templateDef, payload []byte, offset int, isIPFIX bool, session sessionKey, now time.Time) (int, error) {
	var samplerID uint32
	var interval, packetInterval, packetSpace uint64

	for _, tf := range tmpl.fields {
		val, next, err := readField(tf, payload, offset, isIPFIX)
		if err != nil {
			return offset, err
		}
		offset = next

		// NetFlow v9 scope fields are not information elements.
		if tf.enterprise != 0 || (tf.scope && !isIPFIX) {
			continue
		}

		switch tf.fieldType {
		case 34, 50: // samplingInterval, samplerRandomInterval
			if v := readUint(val); v > 0 {
				interval = v
			}
		case 48, 302: // samplerId, selectorId
			samplerID = uint32(readUint(val))
		case 305: // samplingPacketInterval
			packetInterval = readUint(val)
		case 306: // samplingPacketSpace
			packetSpace = readUint(val)
		}
	}

	rate := interval
	if rate == 0 && packetInterval > 0 {
		rate = (packetInterval + packetSpace) / packetInterval
	}
	if rate >= 1 && rate <= maxSamplingRate {
		d.setSampler(session, samplerID, rate, now)
	}
	return offset, nil
}

// decodeTemplateRecord decodes one flow record. It also returns the sampling
// rate carried in the record itself, or zero if there is none.
func decodeTemplateRecord(
	tmpl templateDef,
	payload []byte,
	offset int,
	isIPFIX bool,
	exporterIP net.IP,
	protoVer string,
	domainID uint32,
	headerTime time.Time,
	sysUptimeMs uint32,
	receivedAt time.Time,
) (model.Flow, uint64, int, error) {
	f := model.Flow{
		ReceivedAt:        receivedAt,
		ExporterIP:        exporterIP,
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
	// Address-family detection is recorded separately from any ipVersion IE so
	// the result does not depend on field order and never contradicts the
	// addresses actually present.
	var hasV4Addr, hasV6Addr, hasDeclaredVer bool
	var declaredVer uint8
	var inlineRate uint64

	// Delta, egress and running-total counters can all be present in one
	// record. They are collected separately and one is chosen afterwards, so
	// the result does not depend on field order.
	var deltaBytes, outBytes, totalBytes uint64
	var deltaPackets, outPackets, totalPackets uint64

	for _, tf := range tmpl.fields {
		val, next, err := readField(tf, payload, offset, isIPFIX)
		if err != nil {
			return f, 0, offset, err
		}
		offset = next

		// Enterprise IEs are skipped without breaking standard field parsing
		if tf.enterprise != 0 {
			continue
		}

		switch tf.fieldType {
		case 1: // IN_BYTES / octetDeltaCount
			deltaBytes += readUint(val)
		case 2: // IN_PKTS / packetDeltaCount
			deltaPackets += readUint(val)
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
				hasV4Addr = true
			}
		case 10: // INPUT_SNMP / ingressInterface
			f.IngressIfIndex = uint32(readUint(val))
		case 11: // L4_DST_PORT / destinationTransportPort
			f.DstPort = uint16(readUint(val))
		case 12: // IPV4_DST_ADDR / destinationIPv4Address
			if len(val) == 4 {
				f.DstIP = model.NormalizeIPv6(net.IPv4(val[0], val[1], val[2], val[3]))
				hasV4Addr = true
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
			outBytes += readUint(val)
		case 24: // OUT_PKTS (nfv9)
			outPackets += readUint(val)
		case 27: // IPV6_SRC_ADDR / sourceIPv6Address
			if len(val) == 16 {
				ip := make(net.IP, 16)
				copy(ip, val)
				f.SrcIP = ip
				hasV6Addr = true
			}
		case 28: // IPV6_DST_ADDR / destinationIPv6Address
			if len(val) == 16 {
				ip := make(net.IP, 16)
				copy(ip, val)
				f.DstIP = ip
				hasV6Addr = true
			}
		case 34, 50: // SAMPLING_INTERVAL / samplerRandomInterval carried in the record
			if v := readUint(val); v > 0 {
				inlineRate = v
			}
		case 48: // FLOW_SAMPLER_ID / samplerId
			f.SamplerID = uint32(readUint(val))
		case 60: // IP_PROTOCOL_VERSION / ipVersion
			if v := uint8(readUint(val)); v == 4 || v == 6 {
				declaredVer = v
				hasDeclaredVer = true
			}
		case 62: // IPV6_NEXT_HOP / ipNextHopIPv6Address
			if len(val) == 16 {
				ip := make(net.IP, 16)
				copy(ip, val)
				f.NextHop = ip
			}
		case 85: // octetTotalCount
			totalBytes = readUint(val)
		case 86: // packetTotalCount
			totalPackets = readUint(val)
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

	// Addresses are authoritative for the IP version; an exporter-supplied
	// ipVersion IE is only used when the record carries no address at all.
	// IPVersion stays 0 for records with neither, rather than guessing.
	switch {
	case hasV6Addr:
		f.IPVersion = 6
	case hasV4Addr:
		f.IPVersion = 4
	case hasDeclaredVer:
		f.IPVersion = declaredVer
	}

	f.Bytes = firstNonZero(deltaBytes, outBytes, totalBytes)
	f.Packets = firstNonZero(deltaPackets, outPackets, totalPackets)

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

	// Determine whether actual NAT translation occurred (ignore 0.0.0.0 / :: placeholders)
	if isZeroIP(f.PostNATSrcIP) {
		f.PostNATSrcIP = net.IPv6zero
	}
	if isZeroIP(f.PostNATDstIP) {
		f.PostNATDstIP = net.IPv6zero
	}
	if postNATSrcSeen && !isZeroIP(f.PostNATSrcIP) && !isZeroIP(f.SrcIP) && !f.PostNATSrcIP.Equal(f.SrcIP) {
		f.HasNAT = true
	}
	if postNATDstSeen && !isZeroIP(f.PostNATDstIP) && !isZeroIP(f.DstIP) && !f.PostNATDstIP.Equal(f.DstIP) {
		f.HasNAT = true
	}
	// A port difference only means PAT when both the pre- and post-NAT port
	// were actually exported; otherwise SrcPort/DstPort defaults to 0 and
	// every flow carrying a post-NAT port IE would look translated.
	if f.PostNATSrcPort != 0 && f.SrcPort != 0 && f.PostNATSrcPort != f.SrcPort {
		f.HasNAT = true
	}
	if f.PostNATDstPort != 0 && f.DstPort != 0 && f.PostNATDstPort != f.DstPort {
		f.HasNAT = true
	}

	return f, inlineRate, offset, nil
}

func isZeroIP(ip net.IP) bool {
	return ip == nil || ip.Equal(net.IPv6zero) || ip.Equal(net.IPv4zero)
}

// firstNonZero picks a counter in order of preference: the per-record delta,
// then the egress delta, then the running total.
func firstNonZero(vals ...uint64) uint64 {
	for _, v := range vals {
		if v != 0 {
			return v
		}
	}
	return 0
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
