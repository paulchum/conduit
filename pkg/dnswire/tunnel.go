package dnswire

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	ChunkKindClientData byte = 0x01
	ChunkKindPullResp   byte = 0x02

	TXTStatusAckChunk  byte = 0x00
	TXTStatusRespChunk byte = 0x01
	TXTStatusEmpty     byte = 0x02
	TXTStatusError     byte = 0x03

	queryHeaderBytes = 10 // [Kind:1][MsgID:4][ChunkIdx:2][TotalChunks:2][DataLabels:1]
	txtHeaderBytes   = 9  // [Status:1][RespID:4][ChunkIdx:2][TotalChunks:2]
	maxDataLabelLen  = 56
	MaxChunksPerMsg  = 1024
)

var (
	ErrReassemblyFull  = errors.New("dns reassembly memory or entry limit exceeded")
	ErrInvalidChunk    = errors.New("invalid dns tunnel chunk")
	b32Hex             = base32.HexEncoding.WithPadding(base32.NoPadding)
)

type QueryChunk struct {
	Kind        byte
	MsgID       uint32
	ChunkIdx    uint16
	TotalChunks uint16
	Data        []byte
}

type TXTEnvelope struct {
	Status      byte
	RespID      uint32
	ChunkIdx    uint16
	TotalChunks uint16
	Data        []byte
}

// MaxQueryChunkPayload computes the maximum raw client payload bytes that safely fit
// in one DNS QNAME under the configured zone (keeping QNAME <= 250 bytes).
func MaxQueryChunkPayload(zone string) int {
	zone = strings.TrimSuffix(strings.TrimSpace(zone), ".")
	// Overhead: 16-char header label + dot + zone + dots between data labels
	avail := 248 - 17 - len(zone)
	if avail <= 16 {
		return 16
	}
	// Account for 1 dot per 56 chars
	numLabels := avail / (maxDataLabelLen + 1)
	rem := avail % (maxDataLabelLen + 1)
	chars := numLabels * maxDataLabelLen
	if rem > 1 {
		chars += rem - 1
	}
	// base32hex encodes 5 bytes into 8 chars
	raw := (chars * 5) / 8
	if raw > 100 {
		raw = 100
	}
	if raw < 16 {
		raw = 16
	}
	return raw
}

// EncodeQueryChunk encodes a client chunk (or server response pull) into a valid DNS QNAME.
func EncodeQueryChunk(c QueryChunk, zone string) (string, error) {
	zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if zone == "" || zone == "*" {
		zone = "conduit.local"
	}
	var dataLabels []string
	if len(c.Data) > 0 {
		enc := strings.ToLower(b32Hex.EncodeToString(c.Data))
		for len(enc) > 0 {
			n := len(enc)
			if n > maxDataLabelLen {
				n = maxDataLabelLen
			}
			dataLabels = append(dataLabels, enc[:n])
			enc = enc[n:]
		}
	}
	if len(dataLabels) > 8 {
		return "", fmt.Errorf("%w: too many data labels (%d)", ErrInvalidChunk, len(dataLabels))
	}

	var hdr [queryHeaderBytes]byte
	hdr[0] = c.Kind
	binary.BigEndian.PutUint32(hdr[1:5], c.MsgID)
	binary.BigEndian.PutUint16(hdr[5:7], c.ChunkIdx)
	binary.BigEndian.PutUint16(hdr[7:9], c.TotalChunks)
	hdr[9] = byte(len(dataLabels))

	hdrLabel := strings.ToLower(b32Hex.EncodeToString(hdr[:]))
	parts := make([]string, 0, 1+len(dataLabels)+1)
	parts = append(parts, hdrLabel)
	parts = append(parts, dataLabels...)
	parts = append(parts, zone)
	qname := strings.Join(parts, ".")
	if len(qname) > maxNameBytes {
		return "", fmt.Errorf("%w: qname length %d exceeds 253", ErrInvalidChunk, len(qname))
	}
	return qname, nil
}

// DecodeQueryChunk decodes a DNS QNAME back into a QueryChunk.
func DecodeQueryChunk(qname string) (QueryChunk, error) {
	var c QueryChunk
	q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	labels := strings.Split(q, ".")
	if len(labels) < 2 {
		return c, fmt.Errorf("%w: too few labels", ErrInvalidChunk)
	}
	hdrBytes, err := b32Hex.DecodeString(strings.ToUpper(labels[0]))
	if err != nil || len(hdrBytes) != queryHeaderBytes {
		return c, fmt.Errorf("%w: invalid chunk header label", ErrInvalidChunk)
	}
	c.Kind = hdrBytes[0]
	if c.Kind != ChunkKindClientData && c.Kind != ChunkKindPullResp {
		return c, fmt.Errorf("%w: unknown chunk kind 0x%02x", ErrInvalidChunk, c.Kind)
	}
	c.MsgID = binary.BigEndian.Uint32(hdrBytes[1:5])
	c.ChunkIdx = binary.BigEndian.Uint16(hdrBytes[5:7])
	c.TotalChunks = binary.BigEndian.Uint16(hdrBytes[7:9])
	dataLabelCount := int(hdrBytes[9])
	if c.Kind == ChunkKindClientData {
		if c.TotalChunks == 0 || c.TotalChunks > MaxChunksPerMsg || c.ChunkIdx >= c.TotalChunks {
			return c, fmt.Errorf("%w: invalid chunk index %d/%d", ErrInvalidChunk, c.ChunkIdx, c.TotalChunks)
		}
	}
	if 1+dataLabelCount >= len(labels) {
		return c, fmt.Errorf("%w: data label count exceeds QNAME", ErrInvalidChunk)
	}
	if dataLabelCount > 0 {
		joined := strings.ToUpper(strings.Join(labels[1:1+dataLabelCount], ""))
		data, err := b32Hex.DecodeString(joined)
		if err != nil {
			return c, fmt.Errorf("%w: invalid base32hex data", ErrInvalidChunk)
		}
		c.Data = data
	}
	return c, nil
}

// EncodeTXTEnvelope encodes a server response envelope into printable base64url bytes for TXT RDATA.
func EncodeTXTEnvelope(env TXTEnvelope) []byte {
	raw := make([]byte, txtHeaderBytes+len(env.Data))
	raw[0] = env.Status
	binary.BigEndian.PutUint32(raw[1:5], env.RespID)
	binary.BigEndian.PutUint16(raw[5:7], env.ChunkIdx)
	binary.BigEndian.PutUint16(raw[7:9], env.TotalChunks)
	copy(raw[txtHeaderBytes:], env.Data)
	out := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	base64.RawURLEncoding.Encode(out, raw)
	return out
}

// DecodeTXTEnvelope decodes TXT RDATA back into a TXTEnvelope.
func DecodeTXTEnvelope(txt []byte) (TXTEnvelope, error) {
	var env TXTEnvelope
	raw := make([]byte, base64.RawURLEncoding.DecodedLen(len(txt)))
	n, err := base64.RawURLEncoding.Decode(raw, txt)
	if err != nil || n < txtHeaderBytes {
		return env, fmt.Errorf("%w: invalid TXT envelope", ErrInvalidChunk)
	}
	raw = raw[:n]
	env.Status = raw[0]
	env.RespID = binary.BigEndian.Uint32(raw[1:5])
	env.ChunkIdx = binary.BigEndian.Uint16(raw[5:7])
	env.TotalChunks = binary.BigEndian.Uint16(raw[7:9])
	if len(raw) > txtHeaderBytes {
		env.Data = append([]byte(nil), raw[txtHeaderBytes:]...)
	}
	return env, nil
}

// SplitBytes divides data into slices of at most chunkSize bytes.
func SplitBytes(data []byte, chunkSize int) [][]byte {
	if chunkSize <= 0 {
		chunkSize = 180
	}
	if len(data) == 0 {
		return [][]byte{nil}
	}
	chunks := make([][]byte, 0, (len(data)+chunkSize-1)/chunkSize)
	for off := 0; off < len(data); off += chunkSize {
		end := off + chunkSize
		if end > len(data) {
			end = len(data)
		}
		c := make([]byte, end-off)
		copy(c, data[off:end])
		chunks = append(chunks, c)
	}
	return chunks
}

// Reassembler bounds memory, entry counts, and lifetimes for in-flight DNS incoming chunks
// and short-lived server outbound response chunks.
type Reassembler struct {
	mu              sync.Mutex
	maxEntries      int
	maxBytes        int64
	maxMessageBytes int
	ttl             time.Duration
	nowFunc         func() time.Time

	inFlight       map[string]*inFlightMsg
	outCache       map[string]*outRespEntry
	completedCache map[string]*completedReplyEntry
	curBytes       int64
}

type completedReplyEntry struct {
	txt       []byte
	bytes     int64
	expiresAt time.Time
}

type inFlightMsg struct {
	total     int
	received  int
	bytes     int64
	chunks    [][]byte
	expiresAt time.Time
}

type outRespEntry struct {
	chunks    [][]byte
	bytes     int64
	expiresAt time.Time
}

func NewReassembler(maxEntries int, maxBytes int64, maxMessageBytes int, ttl time.Duration, nowFunc func() time.Time) *Reassembler {
	if nowFunc == nil {
		nowFunc = time.Now
	}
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
		ttl = 15 * time.Second
	}
	return &Reassembler{
		maxEntries:      maxEntries,
		maxBytes:        maxBytes,
		maxMessageBytes: maxMessageBytes,
		ttl:             ttl,
		nowFunc:         nowFunc,
		inFlight:        make(map[string]*inFlightMsg),
		outCache:        make(map[string]*outRespEntry),
		completedCache:  make(map[string]*completedReplyEntry),
	}
}

func (r *Reassembler) evictExpiredLocked(now time.Time) {
	for k, v := range r.inFlight {
		if !now.Before(v.expiresAt) {
			r.curBytes -= v.bytes
			delete(r.inFlight, k)
		}
	}
	for k, v := range r.outCache {
		if !now.Before(v.expiresAt) {
			r.curBytes -= v.bytes
			delete(r.outCache, k)
		}
	}
	for k, v := range r.completedCache {
		if !now.Before(v.expiresAt) {
			r.curBytes -= v.bytes
			delete(r.completedCache, k)
		}
	}
	if r.curBytes < 0 {
		r.curBytes = 0
	}
}

func (r *Reassembler) totalEntriesLocked() int {
	return len(r.inFlight) + len(r.outCache) + len(r.completedCache)
}

// AddClientChunk records one client chunk and returns (completeMsg, complete, err).
// On completion, the entry is removed immediately and its memory freed.
func (r *Reassembler) AddClientChunk(sourceKey string, msgID uint32, idx, total uint16, data []byte) ([]byte, bool, error) {
	if total == 0 || total > MaxChunksPerMsg || idx >= total {
		return nil, false, ErrInvalidChunk
	}
	if total == 1 {
		if len(data) > r.maxMessageBytes {
			return nil, false, ErrReassemblyFull
		}
		out := make([]byte, len(data))
		copy(out, data)
		return out, true, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFunc()
	r.evictExpiredLocked(now)

	key := fmt.Sprintf("%s:%08x", sourceKey, msgID)
	entry, ok := r.inFlight[key]
	if !ok {
		if r.totalEntriesLocked() >= r.maxEntries || r.curBytes+int64(len(data)) > r.maxBytes {
			return nil, false, ErrReassemblyFull
		}
		entry = &inFlightMsg{
			total:     int(total),
			chunks:    make([][]byte, total),
			expiresAt: now.Add(r.ttl),
		}
		r.inFlight[key] = entry
	}
	if entry.total != int(total) {
		return nil, false, ErrInvalidChunk
	}
	if entry.chunks[idx] == nil {
		if entry.bytes+int64(len(data)) > int64(r.maxMessageBytes) || r.curBytes+int64(len(data)) > r.maxBytes {
			// Evict offending incomplete message
			r.curBytes -= entry.bytes
			delete(r.inFlight, key)
			return nil, false, ErrReassemblyFull
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		entry.chunks[idx] = cp
		entry.bytes += int64(len(cp))
		r.curBytes += int64(len(cp))
		entry.received++
	}
	entry.expiresAt = now.Add(r.ttl)

	if entry.received < entry.total {
		return nil, false, nil
	}

	// Reassemble and immediately free entry.
	full := make([]byte, 0, entry.bytes)
	for _, ch := range entry.chunks {
		full = append(full, ch...)
	}
	r.curBytes -= entry.bytes
	delete(r.inFlight, key)
	return full, true, nil
}

// StoreResponse caches chunked outbound response data for pull queries (chunk 1..N-1).
func (r *Reassembler) StoreResponse(sourceKey string, respID uint32, chunks [][]byte) error {
	var totalBytes int64
	for _, c := range chunks {
		totalBytes += int64(len(c))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFunc()
	r.evictExpiredLocked(now)

	key := fmt.Sprintf("%s:%08x", sourceKey, respID)
	if old, ok := r.outCache[key]; ok {
		r.curBytes -= old.bytes
		delete(r.outCache, key)
	}
	if r.totalEntriesLocked() >= r.maxEntries || r.curBytes+totalBytes > r.maxBytes {
		return ErrReassemblyFull
	}
	r.outCache[key] = &outRespEntry{
		chunks:    chunks,
		bytes:     totalBytes,
		expiresAt: now.Add(r.ttl),
	}
	r.curBytes += totalBytes
	return nil
}

// GetResponseChunk fetches a cached outbound response chunk by index.
func (r *Reassembler) GetResponseChunk(sourceKey string, respID uint32, idx uint16) ([]byte, uint16, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFunc()
	r.evictExpiredLocked(now)

	key := fmt.Sprintf("%s:%08x", sourceKey, respID)
	entry, ok := r.outCache[key]
	if !ok || int(idx) >= len(entry.chunks) {
		return nil, 0, false
	}
	total := uint16(len(entry.chunks))
	chunk := make([]byte, len(entry.chunks[idx]))
	copy(chunk, entry.chunks[idx])
	// Keep the final chunk briefly (<= 2s) so TC=1 -> TCP or UDP retries of the final pull succeed idempotently.
	if int(idx) == len(entry.chunks)-1 {
		shortTTL := min(r.ttl, 2*time.Second)
		if exp := now.Add(shortTTL); exp.Before(entry.expiresAt) {
			entry.expiresAt = exp
		}
	}
	return chunk, total, true
}

// StoreCompletedReply briefly caches the initial TXT reply for a completed client msgID
// so TC=1 -> TCP or UDP retransmissions of the final chunk are answered idempotently.
func (r *Reassembler) StoreCompletedReply(sourceKey string, msgID uint32, txt []byte) {
	if len(txt) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFunc()
	r.evictExpiredLocked(now)

	key := fmt.Sprintf("%s:%08x", sourceKey, msgID)
	if old, ok := r.completedCache[key]; ok {
		r.curBytes -= old.bytes
		delete(r.completedCache, key)
	}
	sz := int64(len(txt))
	if r.totalEntriesLocked() >= r.maxEntries || r.curBytes+sz > r.maxBytes {
		return
	}
	cp := make([]byte, len(txt))
	copy(cp, txt)
	shortTTL := min(r.ttl, 3*time.Second)
	r.completedCache[key] = &completedReplyEntry{
		txt:       cp,
		bytes:     sz,
		expiresAt: now.Add(shortTTL),
	}
	r.curBytes += sz
}

// GetCompletedReply returns a cached initial TXT reply for a recently completed client msgID.
func (r *Reassembler) GetCompletedReply(sourceKey string, msgID uint32) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFunc()
	r.evictExpiredLocked(now)

	key := fmt.Sprintf("%s:%08x", sourceKey, msgID)
	entry, ok := r.completedCache[key]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(entry.txt))
	copy(cp, entry.txt)
	return cp, true
}

func (r *Reassembler) Stats() (entries int, bytes int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evictExpiredLocked(r.nowFunc())
	return r.totalEntriesLocked(), r.curBytes
}
