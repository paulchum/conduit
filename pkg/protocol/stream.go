package protocol

import (
	"encoding/binary"
	"fmt"

	"github.com/paulchum/conduit/pkg/model"
)

type StreamKind uint8

const (
	StreamKindEphemeral    StreamKind = 1 // Interactive PTY, TCP forward, SOCKS, etc.
	StreamKindBlobUpload   StreamKind = 2 // Resumable client -> server blob transfer
	StreamKindBlobDownload StreamKind = 3 // Resumable server -> client blob transfer

	StreamFlagFIN    uint8 = 0x01
	MaxStreamNameLen int   = 256
)

func (k StreamKind) Valid() bool {
	return k == StreamKindEphemeral || k == StreamKindBlobUpload || k == StreamKindBlobDownload
}

// StreamOpenPayload opens a credit-flow-controlled multiplexed stream inside a CWP/2 session.
type StreamOpenPayload struct {
	StreamID      uint32
	Kind          StreamKind
	InitialWindow uint32
	Offset        uint64
	TotalLen      uint64
	Name          string
	SHA384        []byte // Optional 0 or 48 bytes
}

func (m StreamOpenPayload) Encode() []byte {
	name := []byte(m.Name)
	if len(name) > MaxStreamNameLen {
		name = name[:MaxStreamNameLen]
	}
	sha := m.SHA384
	if len(sha) != DigestSize {
		sha = nil
	}
	buf := make([]byte, 4+1+4+8+8+2+len(name)+1+len(sha))
	off := 0
	binary.BigEndian.PutUint32(buf[off:off+4], m.StreamID)
	off += 4
	buf[off] = byte(m.Kind)
	off++
	binary.BigEndian.PutUint32(buf[off:off+4], m.InitialWindow)
	off += 4
	binary.BigEndian.PutUint64(buf[off:off+8], m.Offset)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], m.TotalLen)
	off += 8
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(name)))
	off += 2
	copy(buf[off:off+len(name)], name)
	off += len(name)
	buf[off] = byte(len(sha))
	off++
	copy(buf[off:], sha)
	return buf
}

func DecodeStreamOpenPayload(b []byte) (StreamOpenPayload, error) {
	var m StreamOpenPayload
	if len(b) < 28 {
		return m, fmt.Errorf("%w: truncated StreamOpen", model.ErrProtocolViolation)
	}
	off := 0
	m.StreamID = binary.BigEndian.Uint32(b[off : off+4])
	off += 4
	if m.StreamID == 0 {
		return m, fmt.Errorf("%w: stream_id must be >= 1", model.ErrProtocolViolation)
	}
	m.Kind = StreamKind(b[off])
	off++
	if !m.Kind.Valid() {
		return m, fmt.Errorf("%w: invalid stream kind %d", model.ErrProtocolViolation, m.Kind)
	}
	m.InitialWindow = binary.BigEndian.Uint32(b[off : off+4])
	off += 4
	if m.InitialWindow == 0 {
		return m, fmt.Errorf("%w: initial_window must be > 0", model.ErrProtocolViolation)
	}
	m.Offset = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	m.TotalLen = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	nLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if nLen > MaxStreamNameLen || off+nLen+1 > len(b) {
		return m, fmt.Errorf("%w: invalid StreamOpen name length", model.ErrProtocolViolation)
	}
	m.Name = string(b[off : off+nLen])
	off += nLen
	sLen := int(b[off])
	off++
	if (sLen != 0 && sLen != DigestSize) || off+sLen != len(b) {
		return m, fmt.Errorf("%w: invalid StreamOpen sha384 length %d", model.ErrProtocolViolation, sLen)
	}
	if sLen > 0 {
		m.SHA384 = append([]byte(nil), b[off:off+sLen]...)
	}
	return m, nil
}

type StreamDataPayload struct {
	StreamID uint32
	Flags    uint8
	Data     []byte
}

func (m StreamDataPayload) Encode() []byte {
	buf := make([]byte, 9+len(m.Data))
	binary.BigEndian.PutUint32(buf[0:4], m.StreamID)
	buf[4] = m.Flags
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(m.Data)))
	copy(buf[9:], m.Data)
	return buf
}

func DecodeStreamDataPayload(b []byte, maxChunk int) (StreamDataPayload, error) {
	var m StreamDataPayload
	if len(b) < 9 {
		return m, fmt.Errorf("%w: truncated StreamData", model.ErrProtocolViolation)
	}
	m.StreamID = binary.BigEndian.Uint32(b[0:4])
	if m.StreamID == 0 {
		return m, fmt.Errorf("%w: stream_id must be >= 1", model.ErrProtocolViolation)
	}
	m.Flags = b[4]
	dLen := int(binary.BigEndian.Uint32(b[5:9]))
	if maxChunk > 0 && dLen > maxChunk {
		return m, fmt.Errorf("%w: StreamData chunk %d exceeds %d", model.ErrPayloadTooLarge, dLen, maxChunk)
	}
	if 9+dLen != len(b) {
		return m, fmt.Errorf("%w: StreamData length mismatch", model.ErrProtocolViolation)
	}
	if dLen > 0 {
		m.Data = make([]byte, dLen)
		copy(m.Data, b[9:])
	}
	return m, nil
}

type StreamWindowPayload struct {
	StreamID    uint32
	CreditDelta uint32
}

func (m StreamWindowPayload) Encode() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], m.StreamID)
	binary.BigEndian.PutUint32(buf[4:8], m.CreditDelta)
	return buf
}

func DecodeStreamWindowPayload(b []byte) (StreamWindowPayload, error) {
	var m StreamWindowPayload
	if len(b) != 8 {
		return m, fmt.Errorf("%w: invalid StreamWindow length %d", model.ErrProtocolViolation, len(b))
	}
	m.StreamID = binary.BigEndian.Uint32(b[0:4])
	m.CreditDelta = binary.BigEndian.Uint32(b[4:8])
	if m.StreamID == 0 || m.CreditDelta == 0 {
		return m, fmt.Errorf("%w: invalid StreamWindow values", model.ErrProtocolViolation)
	}
	return m, nil
}

type StreamResetPayload struct {
	StreamID uint32
	Code     uint16
	Reason   string
}

func (m StreamResetPayload) Encode() []byte {
	r := []byte(m.Reason)
	if len(r) > MaxErrorMsgLen {
		r = r[:MaxErrorMsgLen]
	}
	buf := make([]byte, 8+len(r))
	binary.BigEndian.PutUint32(buf[0:4], m.StreamID)
	binary.BigEndian.PutUint16(buf[4:6], m.Code)
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(r)))
	copy(buf[8:], r)
	return buf
}

func DecodeStreamResetPayload(b []byte) (StreamResetPayload, error) {
	var m StreamResetPayload
	if len(b) < 8 {
		return m, fmt.Errorf("%w: truncated StreamReset", model.ErrProtocolViolation)
	}
	m.StreamID = binary.BigEndian.Uint32(b[0:4])
	if m.StreamID == 0 {
		return m, fmt.Errorf("%w: stream_id must be >= 1", model.ErrProtocolViolation)
	}
	m.Code = binary.BigEndian.Uint16(b[4:6])
	rLen := int(binary.BigEndian.Uint16(b[6:8]))
	if rLen > MaxErrorMsgLen || 8+rLen != len(b) {
		return m, fmt.Errorf("%w: invalid StreamReset length", model.ErrProtocolViolation)
	}
	m.Reason = string(b[8 : 8+rLen])
	return m, nil
}
