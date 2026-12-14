package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/model"
)

const (
	UDPFragMagic0       byte   = 'C'
	UDPFragMagic1       byte   = 'F'
	UDPFragHeaderSize   int    = 14 // "CF"(2) + MsgID(4) + FragIdx(2) + TotalFrags(2) + TotalLen(4)
	MaxUDPFrags         uint16 = 128
	UDPSackMagic0       byte   = 'C'
	UDPSackMagic1       byte   = 'A'
	UDPSelectiveAckSize int    = 24 // "CA"(2) + MsgID(4) + TotalFrags(2) + ReceivedMask(16 = 128 bits)
)

type UDPFragment struct {
	MsgID      uint32
	FragIdx    uint16
	TotalFrags uint16
	TotalLen   uint32
	Data       []byte
}

// UDPSelectiveAck is a fixed 24-byte CF/2 selective-ACK bitmap covering up to 128 fragments.
type UDPSelectiveAck struct {
	MsgID      uint32
	TotalFrags uint16
	Mask       [16]byte
}

func IsUDPFragment(pkt []byte) bool {
	return len(pkt) >= UDPFragHeaderSize && pkt[0] == UDPFragMagic0 && pkt[1] == UDPFragMagic1
}

func IsUDPSelectiveAck(pkt []byte) bool {
	return len(pkt) == UDPSelectiveAckSize && pkt[0] == UDPSackMagic0 && pkt[1] == UDPSackMagic1
}

func (a *UDPSelectiveAck) Set(idx uint16) {
	if idx < MaxUDPFrags {
		a.Mask[idx/8] |= 1 << (idx % 8)
	}
}

func (a UDPSelectiveAck) Has(idx uint16) bool {
	if idx >= MaxUDPFrags {
		return false
	}
	return (a.Mask[idx/8] & (1 << (idx % 8))) != 0
}

func (a UDPSelectiveAck) MissingIndices() []uint16 {
	var missing []uint16
	for i := uint16(0); i < a.TotalFrags && i < MaxUDPFrags; i++ {
		if !a.Has(i) {
			missing = append(missing, i)
		}
	}
	return missing
}

func (a UDPSelectiveAck) Complete() bool {
	if a.TotalFrags == 0 || a.TotalFrags > MaxUDPFrags {
		return false
	}
	for i := uint16(0); i < a.TotalFrags; i++ {
		if !a.Has(i) {
			return false
		}
	}
	return true
}

func EncodeUDPSelectiveAck(a UDPSelectiveAck) []byte {
	buf := make([]byte, UDPSelectiveAckSize)
	buf[0] = UDPSackMagic0
	buf[1] = UDPSackMagic1
	binary.BigEndian.PutUint32(buf[2:6], a.MsgID)
	binary.BigEndian.PutUint16(buf[6:8], a.TotalFrags)
	copy(buf[8:24], a.Mask[:])
	return buf
}

func DecodeUDPSelectiveAck(pkt []byte) (UDPSelectiveAck, error) {
	var a UDPSelectiveAck
	if len(pkt) != UDPSelectiveAckSize || pkt[0] != UDPSackMagic0 || pkt[1] != UDPSackMagic1 {
		return a, fmt.Errorf("%w: invalid UDP selective ack", model.ErrProtocolViolation)
	}
	a.MsgID = binary.BigEndian.Uint32(pkt[2:6])
	a.TotalFrags = binary.BigEndian.Uint16(pkt[6:8])
	if a.MsgID == 0 || a.TotalFrags == 0 || a.TotalFrags > MaxUDPFrags {
		return a, fmt.Errorf("%w: invalid UDP selective ack header", model.ErrProtocolViolation)
	}
	copy(a.Mask[:], pkt[8:24])
	return a, nil
}

// FragmentForUDP splits a serialized CWP/2 frame into 1..N MTU-bounded UDP datagrams.
// If raw fits within maxPacketBytes, returns [][]byte{raw} with zero fragmentation overhead.
func FragmentForUDP(raw []byte, maxPacketBytes int) ([][]byte, error) {
	if maxPacketBytes <= UDPFragHeaderSize+16 {
		return nil, fmt.Errorf("%w: maxPacketBytes too small for UDP fragmentation", model.ErrInvalidArgument)
	}
	if len(raw) <= maxPacketBytes {
		cp := make([]byte, len(raw))
		copy(cp, raw)
		return [][]byte{cp}, nil
	}
	chunkCap := maxPacketBytes - UDPFragHeaderSize
	totalFrags := (len(raw) + chunkCap - 1) / chunkCap
	if totalFrags > int(MaxUDPFrags) {
		return nil, fmt.Errorf("%w: frame requires %d UDP fragments (max %d)", model.ErrPayloadTooLarge, totalFrags, MaxUDPFrags)
	}
	var idBytes [4]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, err
	}
	msgID := binary.BigEndian.Uint32(idBytes[:])
	if msgID == 0 {
		msgID = 1
	}

	out := make([][]byte, 0, totalFrags)
	for i := 0; i < totalFrags; i++ {
		start := i * chunkCap
		end := start + chunkCap
		if end > len(raw) {
			end = len(raw)
		}
		dgram := make([]byte, UDPFragHeaderSize+(end-start))
		dgram[0] = UDPFragMagic0
		dgram[1] = UDPFragMagic1
		binary.BigEndian.PutUint32(dgram[2:6], msgID)
		binary.BigEndian.PutUint16(dgram[6:8], uint16(i))
		binary.BigEndian.PutUint16(dgram[8:10], uint16(totalFrags))
		binary.BigEndian.PutUint32(dgram[10:14], uint32(len(raw)))
		copy(dgram[UDPFragHeaderSize:], raw[start:end])
		out = append(out, dgram)
	}
	return out, nil
}

// UDPFragmentMsgID extracts the MsgID from a fragmented datagram (0 if unfragmented).
func UDPFragmentMsgID(pkt []byte) uint32 {
	if !IsUDPFragment(pkt) {
		return 0
	}
	return binary.BigEndian.Uint32(pkt[2:6])
}

func DecodeUDPFragment(pkt []byte, maxTotalBytes int) (UDPFragment, error) {
	var f UDPFragment
	if len(pkt) < UDPFragHeaderSize || pkt[0] != UDPFragMagic0 || pkt[1] != UDPFragMagic1 {
		return f, fmt.Errorf("%w: invalid UDP fragment magic/length", model.ErrProtocolViolation)
	}
	f.MsgID = binary.BigEndian.Uint32(pkt[2:6])
	f.FragIdx = binary.BigEndian.Uint16(pkt[6:8])
	f.TotalFrags = binary.BigEndian.Uint16(pkt[8:10])
	f.TotalLen = binary.BigEndian.Uint32(pkt[10:14])
	if f.TotalFrags == 0 || f.TotalFrags > MaxUDPFrags || f.FragIdx >= f.TotalFrags {
		return f, fmt.Errorf("%w: invalid UDP fragment index %d/%d", model.ErrProtocolViolation, f.FragIdx, f.TotalFrags)
	}
	if maxTotalBytes > 0 && int(f.TotalLen) > maxTotalBytes {
		return f, fmt.Errorf("%w: UDP reassembled length %d exceeds %d", model.ErrPayloadTooLarge, f.TotalLen, maxTotalBytes)
	}
	if f.TotalLen == 0 || len(pkt) == UDPFragHeaderSize {
		return f, fmt.Errorf("%w: empty UDP fragment", model.ErrProtocolViolation)
	}
	f.Data = make([]byte, len(pkt)-UDPFragHeaderSize)
	copy(f.Data, pkt[UDPFragHeaderSize:])
	return f, nil
}

// UDPReassembler bounds memory, entries, and lifetimes for multi-fragment UDP frames,
// scoped per sourceKey (e.g. listenerID|remoteIP) for tenant isolation, with CF/2 SACK bitmaps.
type UDPReassembler struct {
	mu              sync.Mutex
	maxEntries      int
	maxBytes        int64
	maxMessageBytes int
	ttl             time.Duration
	nowFunc         func() time.Time
	entries         map[string]*udpFragEntry
	curBytes        int64
}

type udpFragEntry struct {
	sourceKey   string
	msgID       uint32
	totalFrags  int
	totalLen    int
	received    int
	curLen      int
	frags       [][]byte
	mask        [16]byte
	sinceLastCA int
	expiresAt   time.Time
}

func NewUDPReassembler(maxEntries int, maxBytes int64, maxMessageBytes int, ttl time.Duration, nowFunc func() time.Time) *UDPReassembler {
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	if maxMessageBytes <= 0 {
		maxMessageBytes = 64 << 10
	}
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &UDPReassembler{
		maxEntries:      maxEntries,
		maxBytes:        maxBytes,
		maxMessageBytes: maxMessageBytes,
		ttl:             ttl,
		nowFunc:         nowFunc,
		entries:         make(map[string]*udpFragEntry),
	}
}

func (r *UDPReassembler) evictExpiredLocked(now time.Time) {
	for k, e := range r.entries {
		if !now.Before(e.expiresAt) {
			r.curBytes -= int64(e.curLen)
			delete(r.entries, k)
		}
	}
	if r.curBytes < 0 {
		r.curBytes = 0
	}
}

func (r *UDPReassembler) Add(sourceKey string, frag UDPFragment) ([]byte, bool, error) {
	full, complete, _, err := r.AddWithAck(sourceKey, frag)
	return full, complete, err
}

// AddWithAck ingests one fragment and optionally returns a 24-byte selective-ACK bitmap
// whenever end-of-burst or a fragment gap is observed (at most once per 4 fragments or on final index).
func (r *UDPReassembler) AddWithAck(sourceKey string, frag UDPFragment) ([]byte, bool, *UDPSelectiveAck, error) {
	if int(frag.TotalLen) > r.maxMessageBytes {
		return nil, false, nil, model.ErrPayloadTooLarge
	}
	if frag.TotalFrags == 1 {
		if len(frag.Data) != int(frag.TotalLen) {
			return nil, false, nil, model.ErrProtocolViolation
		}
		return frag.Data, true, nil, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFunc()
	r.evictExpiredLocked(now)

	key := fmt.Sprintf("%s:%08x", sourceKey, frag.MsgID)
	e, ok := r.entries[key]
	if !ok {
		if len(r.entries) >= r.maxEntries || r.curBytes+int64(len(frag.Data)) > r.maxBytes {
			return nil, false, nil, model.ErrBackpressure
		}
		e = &udpFragEntry{
			sourceKey:  sourceKey,
			msgID:      frag.MsgID,
			totalFrags: int(frag.TotalFrags),
			totalLen:   int(frag.TotalLen),
			frags:      make([][]byte, frag.TotalFrags),
			expiresAt:  now.Add(r.ttl),
		}
		r.entries[key] = e
	}
	if e.totalFrags != int(frag.TotalFrags) || e.totalLen != int(frag.TotalLen) {
		r.curBytes -= int64(e.curLen)
		delete(r.entries, key)
		return nil, false, nil, model.ErrProtocolViolation
	}
	if e.frags[frag.FragIdx] == nil {
		if e.curLen+len(frag.Data) > e.totalLen || r.curBytes+int64(len(frag.Data)) > r.maxBytes {
			r.curBytes -= int64(e.curLen)
			delete(r.entries, key)
			return nil, false, nil, model.ErrBackpressure
		}
		e.frags[frag.FragIdx] = frag.Data
		e.curLen += len(frag.Data)
		r.curBytes += int64(len(frag.Data))
		e.received++
		e.mask[frag.FragIdx/8] |= 1 << (frag.FragIdx % 8)
	}
	e.expiresAt = now.Add(r.ttl)
	e.sinceLastCA++

	if e.received < e.totalFrags {
		// Emit a tiny 24-byte selective ACK at end-of-burst or periodically when gaps exist.
		atEnd := int(frag.FragIdx) == e.totalFrags-1
		gapDetected := int(frag.FragIdx) >= e.received && e.sinceLastCA >= 4
		if atEnd || gapDetected {
			e.sinceLastCA = 0
			ack := UDPSelectiveAck{
				MsgID:      e.msgID,
				TotalFrags: uint16(e.totalFrags),
				Mask:       e.mask,
			}
			return nil, false, &ack, nil
		}
		return nil, false, nil, nil
	}

	r.curBytes -= int64(e.curLen)
	delete(r.entries, key)
	if e.curLen != e.totalLen {
		return nil, false, nil, model.ErrProtocolViolation
	}
	full := make([]byte, 0, e.totalLen)
	for _, ch := range e.frags {
		full = append(full, ch...)
	}
	return full, true, nil, nil
}

// PendingAcks returns selective-ACK bitmaps for any incomplete multi-fragment messages
// currently buffered for sourceKey (used on read timeout to pull missing fragments selectively).
func (r *UDPReassembler) PendingAcks(sourceKey string) []UDPSelectiveAck {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evictExpiredLocked(r.nowFunc())
	var out []UDPSelectiveAck
	for _, e := range r.entries {
		if e.sourceKey == sourceKey && e.received < e.totalFrags {
			out = append(out, UDPSelectiveAck{
				MsgID:      e.msgID,
				TotalFrags: uint16(e.totalFrags),
				Mask:       e.mask,
			})
		}
	}
	return out
}

func (r *UDPReassembler) Stats() (entries int, bytes int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evictExpiredLocked(r.nowFunc())
	return len(r.entries), r.curBytes
}
