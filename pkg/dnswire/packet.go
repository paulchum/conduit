package dnswire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

const (
	QTypeA    uint16 = 1
	QTypeNS   uint16 = 2
	QTypeSOA  uint16 = 6
	QTypeTXT  uint16 = 16
	QTypeAAAA uint16 = 28
	QTypeOPT  uint16 = 41
	QClassIN  uint16 = 1

	RCodeNoError  uint16 = 0
	RCodeFormErr  uint16 = 1
	RCodeServFail uint16 = 2
	RCodeNXDomain uint16 = 3
	RCodeRefused  uint16 = 5
	RCodeBADVERS  uint16 = 16

	FlagQR uint16 = 1 << 15
	FlagAA uint16 = 1 << 10
	FlagTC uint16 = 1 << 9
	FlagRD uint16 = 1 << 8

	MaxUDPMessageBytes = 512
	MaxEDNSUDPBytes    = 1232
	maxNameBytes       = 253
	maxPointerJumps    = 16
)

var (
	ErrMalformedDNS = errors.New("malformed dns packet")
	ErrPacketTooBig = errors.New("dns packet exceeds limit")
)

type Query struct {
	ID          uint16
	Flags       uint16
	QName       string // lowercase, no trailing dot
	QType       uint16
	QClass      uint16
	RawQSec     []byte // exact question bytes for verbatim echo (preserves 0x20 case randomization)
	HasEDNS     bool
	EDNSVersion uint8
	EDNSUDPSize uint16
}

// RR represents one DNS Resource Record in Answer, Authority, or Additional sections.
type RR struct {
	Name       string // empty + UseQNamePtr=true emits 0xC00C compression pointer to Question QNAME
	UseQPtr    bool
	Type       uint16
	Class      uint16
	TTL        uint32
	RData      []byte
	IsOPT      bool // When true, Name encodes as root (0x00) and Class/TTL hold EDNS0 fields
}

type Response struct {
	ID        uint16
	Flags     uint16
	RCode     uint16
	Truncated bool
	AA        bool
	QName     string
	TXT       []byte
	Answers   []RR
	Authority []RR
	Additional []RR
}

// EffectiveUDPSize returns the RFC 6891 clamped UDP response ceiling for this query.
func (q Query) EffectiveUDPSize() int {
	if !q.HasEDNS {
		return MaxUDPMessageBytes
	}
	sz := int(q.EDNSUDPSize)
	if sz < MaxUDPMessageBytes {
		return MaxUDPMessageBytes
	}
	if sz > MaxEDNSUDPBytes {
		return MaxEDNSUDPBytes
	}
	return sz
}

// ParseQuery strictly validates and decodes a single-question RFC 1035 DNS query,
// including optional RFC 6891 EDNS0 OPT records in the Additional section.
func ParseQuery(pkt []byte) (Query, error) {
	var q Query
	if len(pkt) < 12 {
		return q, fmt.Errorf("%w: shorter than 12-byte header", ErrMalformedDNS)
	}
	q.ID = binary.BigEndian.Uint16(pkt[0:2])
	q.Flags = binary.BigEndian.Uint16(pkt[2:4])
	if (q.Flags & FlagQR) != 0 {
		return q, fmt.Errorf("%w: expected query (QR=0)", ErrMalformedDNS)
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))
	if qdCount != 1 {
		return q, fmt.Errorf("%w: expected QDCOUNT=1, got %d", ErrMalformedDNS, qdCount)
	}
	if anCount > 16 || nsCount > 16 || arCount > 16 {
		return q, fmt.Errorf("%w: excessive section RR counts", ErrMalformedDNS)
	}

	name, nextOff, err := decodeName(pkt, 12)
	if err != nil {
		return q, err
	}
	if nextOff+4 > len(pkt) {
		return q, fmt.Errorf("%w: truncated question footer", ErrMalformedDNS)
	}
	q.QName = strings.ToLower(name)
	q.QType = binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
	q.QClass = binary.BigEndian.Uint16(pkt[nextOff+2 : nextOff+4])
	q.RawQSec = make([]byte, (nextOff+4)-12)
	copy(q.RawQSec, pkt[12:nextOff+4])

	off := nextOff + 4
	// Safely validate any Answer/Authority RRs (should be 0 in normal queries)
	for i := 0; i < anCount+nsCount; i++ {
		_, rrEnd, err := skipRR(pkt, off)
		if err != nil {
			return q, err
		}
		off = rrEnd
	}
	// Parse Additional section to detect RFC 6891 EDNS0 OPT record
	for i := 0; i < arCount; i++ {
		rName, hdrOff, err := decodeName(pkt, off)
		if err != nil {
			return q, err
		}
		if hdrOff+10 > len(pkt) {
			return q, fmt.Errorf("%w: truncated additional RR header", ErrMalformedDNS)
		}
		rrType := binary.BigEndian.Uint16(pkt[hdrOff : hdrOff+2])
		rrClass := binary.BigEndian.Uint16(pkt[hdrOff+2 : hdrOff+4])
		rrTTL := binary.BigEndian.Uint32(pkt[hdrOff+4 : hdrOff+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[hdrOff+8 : hdrOff+10]))
		off = hdrOff + 10
		if off+rdLen > len(pkt) {
			return q, fmt.Errorf("%w: truncated additional RDATA", ErrMalformedDNS)
		}
		if rrType == QTypeOPT {
			if rName != "" || q.HasEDNS {
				return q, fmt.Errorf("%w: invalid or duplicate EDNS0 OPT record", ErrMalformedDNS)
			}
			q.HasEDNS = true
			q.EDNSUDPSize = rrClass
			q.EDNSVersion = uint8((rrTTL >> 16) & 0xFF)
		}
		off += rdLen
	}
	return q, nil
}

func skipRR(pkt []byte, off int) (RR, int, error) {
	var rr RR
	name, hdrOff, err := decodeName(pkt, off)
	if err != nil {
		return rr, 0, err
	}
	if hdrOff+10 > len(pkt) {
		return rr, 0, fmt.Errorf("%w: truncated RR header", ErrMalformedDNS)
	}
	rr.Name = strings.ToLower(name)
	rr.Type = binary.BigEndian.Uint16(pkt[hdrOff : hdrOff+2])
	rr.Class = binary.BigEndian.Uint16(pkt[hdrOff+2 : hdrOff+4])
	rr.TTL = binary.BigEndian.Uint32(pkt[hdrOff+4 : hdrOff+8])
	rdLen := int(binary.BigEndian.Uint16(pkt[hdrOff+8 : hdrOff+10]))
	dataOff := hdrOff + 10
	if dataOff+rdLen > len(pkt) {
		return rr, 0, fmt.Errorf("%w: truncated RR RDATA", ErrMalformedDNS)
	}
	rr.RData = make([]byte, rdLen)
	copy(rr.RData, pkt[dataOff:dataOff+rdLen])
	return rr, dataOff + rdLen, nil
}

// BuildQuery constructs an RFC 1035 DNS query packet (optionally with EDNS0 OPT if udpSize > 0).
func BuildQuery(id uint16, qname string, qtype uint16) ([]byte, error) {
	return BuildQueryEDNS(id, qname, qtype, 0)
}

func BuildQueryEDNS(id uint16, qname string, qtype uint16, ednsUDPSize uint16) ([]byte, error) {
	encName, err := encodeName(qname)
	if err != nil {
		return nil, err
	}
	arCount := uint16(0)
	var optBytes []byte
	if ednsUDPSize > 0 {
		arCount = 1
		optBytes = encodeRR(MakeOPTRR(ednsUDPSize, 0))
	}
	pkt := make([]byte, 12+len(encName)+4+len(optBytes))
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], FlagRD)
	binary.BigEndian.PutUint16(pkt[4:6], 1) // QDCOUNT=1
	binary.BigEndian.PutUint16(pkt[10:12], arCount)
	copy(pkt[12:], encName)
	off := 12 + len(encName)
	binary.BigEndian.PutUint16(pkt[off:off+2], qtype)
	binary.BigEndian.PutUint16(pkt[off+2:off+4], QClassIN)
	copy(pkt[off+4:], optBytes)
	return pkt, nil
}

// RR Constructors

func MakeTXTRR(data []byte, ttl uint32) (RR, error) {
	rdata := encodeTXTRData(data)
	if len(rdata) > 65535 {
		return RR{}, fmt.Errorf("%w: TXT rdata exceeds 65535 bytes", ErrPacketTooBig)
	}
	return RR{UseQPtr: true, Type: QTypeTXT, Class: QClassIN, TTL: ttl, RData: rdata}, nil
}

func MakeNSRR(owner, target string, ttl uint32) (RR, error) {
	rdata, err := encodeName(target)
	if err != nil {
		return RR{}, err
	}
	return RR{Name: owner, Type: QTypeNS, Class: QClassIN, TTL: ttl, RData: rdata}, nil
}

func MakeSOARR(owner, mname, rname string, serial, refresh, retry, expire, minimum, ttl uint32) (RR, error) {
	mEnc, err := encodeName(mname)
	if err != nil {
		return RR{}, err
	}
	rEnc, err := encodeName(rname)
	if err != nil {
		return RR{}, err
	}
	rdata := make([]byte, len(mEnc)+len(rEnc)+20)
	off := 0
	copy(rdata[off:], mEnc)
	off += len(mEnc)
	copy(rdata[off:], rEnc)
	off += len(rEnc)
	binary.BigEndian.PutUint32(rdata[off:off+4], serial)
	binary.BigEndian.PutUint32(rdata[off+4:off+8], refresh)
	binary.BigEndian.PutUint32(rdata[off+8:off+12], retry)
	binary.BigEndian.PutUint32(rdata[off+12:off+16], expire)
	binary.BigEndian.PutUint32(rdata[off+16:off+20], minimum)
	return RR{Name: owner, Type: QTypeSOA, Class: QClassIN, TTL: ttl, RData: rdata}, nil
}

func MakeARR(owner string, ip netip.Addr, ttl uint32) (RR, error) {
	ip = ip.Unmap()
	if !ip.Is4() {
		return RR{}, fmt.Errorf("%w: MakeARR requires IPv4", ErrMalformedDNS)
	}
	a4 := ip.As4()
	return RR{Name: owner, Type: QTypeA, Class: QClassIN, TTL: ttl, RData: a4[:]}, nil
}

func MakeAAAARR(owner string, ip netip.Addr, ttl uint32) (RR, error) {
	ip = ip.Unmap()
	if !ip.Is6() {
		return RR{}, fmt.Errorf("%w: MakeAAAARR requires IPv6", ErrMalformedDNS)
	}
	a16 := ip.As16()
	return RR{Name: owner, Type: QTypeAAAA, Class: QClassIN, TTL: ttl, RData: a16[:]}, nil
}

func MakeOPTRR(udpPayload uint16, extRCode uint8) RR {
	if udpPayload < MaxUDPMessageBytes {
		udpPayload = MaxUDPMessageBytes
	}
	ttl := uint32(extRCode) << 24 // version=0, flags=0
	return RR{IsOPT: true, Type: QTypeOPT, Class: udpPayload, TTL: ttl}
}

func encodeRR(rr RR) []byte {
	var nameBytes []byte
	switch {
	case rr.IsOPT:
		nameBytes = []byte{0x00}
	case rr.UseQPtr:
		nameBytes = []byte{0xC0, 0x0C}
	default:
		var err error
		nameBytes, err = encodeName(rr.Name)
		if err != nil {
			nameBytes = []byte{0x00}
		}
	}
	out := make([]byte, len(nameBytes)+10+len(rr.RData))
	copy(out, nameBytes)
	off := len(nameBytes)
	binary.BigEndian.PutUint16(out[off:off+2], rr.Type)
	binary.BigEndian.PutUint16(out[off+2:off+4], rr.Class)
	binary.BigEndian.PutUint32(out[off+4:off+8], rr.TTL)
	binary.BigEndian.PutUint16(out[off+8:off+10], uint16(len(rr.RData)))
	copy(out[off+10:], rr.RData)
	return out
}

// BuildResponse constructs a complete RFC 1035/2308/6891 authoritative DNS response.
// If maxUDPBytes > 0 and the serialized response exceeds maxUDPBytes, sets TC=1 and strips
// Answer/Authority sections so clients/resolvers retry cleanly over DNS TCP.
func BuildResponse(q Query, rcode uint16, answers, authority, additional []RR, maxUDPBytes int) ([]byte, bool, error) {
	qsec := q.RawQSec
	if len(qsec) == 0 {
		encName, err := encodeName(q.QName)
		if err != nil {
			return nil, false, err
		}
		qsec = make([]byte, len(encName)+4)
		copy(qsec, encName)
		binary.BigEndian.PutUint16(qsec[len(encName):], q.QType)
		binary.BigEndian.PutUint16(qsec[len(encName)+2:], q.QClass)
	}

	extRCode := uint8(rcode >> 4)
	lowRCode := rcode & 0x0F
	baseFlags := FlagQR | FlagAA | (q.Flags & FlagRD) | lowRCode

	addl := append([]RR(nil), additional...)
	hasOPT := false
	for _, rr := range addl {
		if rr.IsOPT || rr.Type == QTypeOPT {
			hasOPT = true
			break
		}
	}
	if (q.HasEDNS || extRCode > 0) && !hasOPT {
		addl = append(addl, MakeOPTRR(MaxEDNSUDPBytes, extRCode))
	}

	var ansBytes, authBytes, addlBytes []byte
	for _, rr := range answers {
		ansBytes = append(ansBytes, encodeRR(rr)...)
	}
	for _, rr := range authority {
		authBytes = append(authBytes, encodeRR(rr)...)
	}
	for _, rr := range addl {
		addlBytes = append(addlBytes, encodeRR(rr)...)
	}

	totalLen := 12 + len(qsec) + len(ansBytes) + len(authBytes) + len(addlBytes)
	if maxUDPBytes > 0 && totalLen > maxUDPBytes {
		// Truncated response: set TC=1, drop Answer/Authority (preserve EDNS0 OPT if present)
		var optOnly []byte
		optCount := uint16(0)
		if q.HasEDNS || extRCode > 0 {
			optOnly = encodeRR(MakeOPTRR(MaxEDNSUDPBytes, extRCode))
			optCount = 1
		}
		pkt := make([]byte, 12+len(qsec)+len(optOnly))
		binary.BigEndian.PutUint16(pkt[0:2], q.ID)
		binary.BigEndian.PutUint16(pkt[2:4], baseFlags|FlagTC)
		binary.BigEndian.PutUint16(pkt[4:6], 1)
		binary.BigEndian.PutUint16(pkt[10:12], optCount)
		copy(pkt[12:], qsec)
		copy(pkt[12+len(qsec):], optOnly)
		return pkt, true, nil
	}

	pkt := make([]byte, totalLen)
	binary.BigEndian.PutUint16(pkt[0:2], q.ID)
	binary.BigEndian.PutUint16(pkt[2:4], baseFlags)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	binary.BigEndian.PutUint16(pkt[6:8], uint16(len(answers)))
	binary.BigEndian.PutUint16(pkt[8:10], uint16(len(authority)))
	binary.BigEndian.PutUint16(pkt[10:12], uint16(len(addl)))
	off := 12
	copy(pkt[off:], qsec)
	off += len(qsec)
	copy(pkt[off:], ansBytes)
	off += len(ansBytes)
	copy(pkt[off:], authBytes)
	off += len(authBytes)
	copy(pkt[off:], addlBytes)
	return pkt, false, nil
}

// BuildTXTResponse is a convenience wrapper around BuildResponse for TXT responses.
func BuildTXTResponse(q Query, txtData []byte, rcode uint16, maxUDPBytes int) ([]byte, bool, error) {
	if rcode != RCodeNoError || len(txtData) == 0 {
		return BuildResponse(q, rcode, nil, nil, nil, maxUDPBytes)
	}
	txtRR, err := MakeTXTRR(txtData, 0)
	if err != nil {
		return nil, false, err
	}
	return BuildResponse(q, rcode, []RR{txtRR}, nil, nil, maxUDPBytes)
}

// ParseTXTResponse strictly decodes an RFC 1035 DNS response including Answer, Authority, and Additional RRs.
func ParseTXTResponse(pkt []byte) (Response, error) {
	var r Response
	if len(pkt) < 12 {
		return r, fmt.Errorf("%w: response shorter than 12 bytes", ErrMalformedDNS)
	}
	r.ID = binary.BigEndian.Uint16(pkt[0:2])
	r.Flags = binary.BigEndian.Uint16(pkt[2:4])
	if (r.Flags & FlagQR) == 0 {
		return r, fmt.Errorf("%w: expected response (QR=1)", ErrMalformedDNS)
	}
	r.RCode = r.Flags & 0x0F
	r.Truncated = (r.Flags & FlagTC) != 0
	r.AA = (r.Flags & FlagAA) != 0
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))
	if qdCount > 16 || anCount > 64 || nsCount > 64 || arCount > 64 {
		return r, fmt.Errorf("%w: excessive response RR counts", ErrMalformedDNS)
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		name, nextOff, err := decodeName(pkt, off)
		if err != nil {
			return r, err
		}
		if i == 0 {
			r.QName = strings.ToLower(name)
		}
		if nextOff+4 > len(pkt) {
			return r, fmt.Errorf("%w: truncated question in response", ErrMalformedDNS)
		}
		off = nextOff + 4
	}

	var txtBuf []byte
	for i := 0; i < anCount; i++ {
		rr, nextOff, err := skipRR(pkt, off)
		if err != nil {
			return r, err
		}
		off = nextOff
		r.Answers = append(r.Answers, rr)
		if rr.Type == QTypeTXT {
			decoded, err := decodeTXTRData(rr.RData)
			if err != nil {
				return r, err
			}
			txtBuf = append(txtBuf, decoded...)
		}
	}
	for i := 0; i < nsCount; i++ {
		rr, nextOff, err := skipRR(pkt, off)
		if err != nil {
			return r, err
		}
		off = nextOff
		r.Authority = append(r.Authority, rr)
	}
	for i := 0; i < arCount; i++ {
		rr, nextOff, err := skipRR(pkt, off)
		if err != nil {
			return r, err
		}
		off = nextOff
		if rr.Type == QTypeOPT {
			ext := uint16(rr.TTL>>24) << 4
			r.RCode |= ext
		}
		r.Additional = append(r.Additional, rr)
	}
	r.TXT = txtBuf
	return r, nil
}

func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return []byte{0}, nil
	}
	if len(name) > maxNameBytes {
		return nil, fmt.Errorf("%w: name exceeds %d bytes", ErrMalformedDNS, maxNameBytes)
	}
	labels := strings.Split(name, ".")
	out := make([]byte, 0, len(name)+2)
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("%w: invalid label length %d", ErrMalformedDNS, len(lbl))
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	out = append(out, 0)
	return out, nil
}

func decodeName(pkt []byte, start int) (string, int, error) {
	if start < 0 || start >= len(pkt) {
		return "", 0, fmt.Errorf("%w: name offset out of range", ErrMalformedDNS)
	}
	var b strings.Builder
	off := start
	nextOff := -1
	jumps := 0

	for {
		if off >= len(pkt) {
			return "", 0, fmt.Errorf("%w: unexpected EOF reading name", ErrMalformedDNS)
		}
		l := pkt[off]
		if l == 0 {
			if nextOff == -1 {
				nextOff = off + 1
			}
			break
		}
		switch l & 0xC0 {
		case 0xC0:
			if off+1 >= len(pkt) {
				return "", 0, fmt.Errorf("%w: truncated compression pointer", ErrMalformedDNS)
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3FFF)
			if ptr >= len(pkt) || ptr == off {
				return "", 0, fmt.Errorf("%w: invalid compression pointer", ErrMalformedDNS)
			}
			jumps++
			if jumps > maxPointerJumps {
				return "", 0, fmt.Errorf("%w: compression pointer loop", ErrMalformedDNS)
			}
			if nextOff == -1 {
				nextOff = off + 2
			}
			off = ptr
		case 0x00:
			lblLen := int(l)
			off++
			if off+lblLen > len(pkt) {
				return "", 0, fmt.Errorf("%w: label overflows packet", ErrMalformedDNS)
			}
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			if b.Len()+lblLen > maxNameBytes {
				return "", 0, fmt.Errorf("%w: decoded name exceeds 253 bytes", ErrMalformedDNS)
			}
			b.Write(pkt[off : off+lblLen])
			off += lblLen
		default:
			return "", 0, fmt.Errorf("%w: invalid label type bits 0x%02x", ErrMalformedDNS, l&0xC0)
		}
	}
	return b.String(), nextOff, nil
}

func encodeTXTRData(data []byte) []byte {
	if len(data) == 0 {
		return []byte{0}
	}
	out := make([]byte, 0, len(data)+(len(data)/255)+1)
	for len(data) > 0 {
		n := len(data)
		if n > 255 {
			n = 255
		}
		out = append(out, byte(n))
		out = append(out, data[:n]...)
		data = data[n:]
	}
	return out
}

func decodeTXTRData(rdata []byte) ([]byte, error) {
	var out []byte
	off := 0
	for off < len(rdata) {
		n := int(rdata[off])
		off++
		if off+n > len(rdata) {
			return nil, fmt.Errorf("%w: truncated TXT character-string", ErrMalformedDNS)
		}
		out = append(out, rdata[off:off+n]...)
		off += n
	}
	return out, nil
}

// ReadTCPDNS reads a 2-byte length-prefixed RFC 1035 §4.2.2 DNS message over TCP,
// enforcing maxPacketBytes BEFORE allocating.
func ReadTCPDNS(r io.Reader, maxPacketBytes int) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < 12 {
		return nil, fmt.Errorf("%w: tcp dns length %d < 12", ErrMalformedDNS, n)
	}
	if maxPacketBytes > 0 && n > maxPacketBytes {
		return nil, fmt.Errorf("%w: tcp dns length %d > %d", ErrPacketTooBig, n, maxPacketBytes)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteTCPDNS writes a 2-byte length-prefixed DNS message over TCP.
func WriteTCPDNS(w io.Writer, pkt []byte) error {
	if len(pkt) > 65535 {
		return fmt.Errorf("%w: tcp dns packet exceeds 65535 bytes", ErrPacketTooBig)
	}
	buf := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(pkt)))
	copy(buf[2:], pkt)
	_, err := w.Write(buf)
	return err
}
