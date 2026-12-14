package protocol

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/paulchum/conduit/pkg/model"
)

const (
	FrameMagic0    byte   = 'C'
	FrameMagic1    byte   = 'W'
	ProtocolVer2   uint8  = 2 // CWP/2: Hybrid Post-Quantum (ML-KEM-1024 + P-384, ML-DSA-87 + Ed25519, HKDF-SHA384)
	HeaderSize     int    = 38
	FlagEncrypted  uint16 = 0x0001
	FlagCapStreams uint16 = 0x0002
	FlagKeyHint    uint16 = 0x0004
	GCMTagSize     int    = 16
	MaxErrorMsgLen int    = 256
	MaxTaskIDLen   int    = 128
)

type MsgType uint8

const (
	// Unencrypted handshake / control error frames
	MsgHelloInit       MsgType = 0x01
	MsgHelloChallenge  MsgType = 0x02
	MsgHelloFinish     MsgType = 0x03
	MsgResumeInit      MsgType = 0x04
	MsgResumeChallenge MsgType = 0x05
	MsgResumeFinish    MsgType = 0x06
	MsgError           MsgType = 0x0F

	// Encrypted session stream frames (FlagEncrypted MUST be set)
	MsgSessionReady MsgType = 0x10
	MsgTaskPush     MsgType = 0x11
	MsgTaskResult   MsgType = 0x12
	MsgAck          MsgType = 0x13
	MsgHeartbeat    MsgType = 0x14
	MsgClose        MsgType = 0x15
	MsgKeyUpdate    MsgType = 0x16

	// Encrypted ephemeral multiplexed stream frames (bypass WAL persistence)
	MsgStreamOpen   MsgType = 0x20
	MsgStreamData   MsgType = 0x21
	MsgStreamWindow MsgType = 0x22
	MsgStreamReset  MsgType = 0x23
)

func (m MsgType) RequiresEncryption() bool {
	switch m {
	case MsgSessionReady, MsgTaskPush, MsgTaskResult, MsgAck, MsgHeartbeat, MsgClose, MsgKeyUpdate,
		MsgStreamOpen, MsgStreamData, MsgStreamWindow, MsgStreamReset:
		return true
	default:
		return false
	}
}

func (m MsgType) Valid() bool {
	switch m {
	case MsgHelloInit, MsgHelloChallenge, MsgHelloFinish,
		MsgResumeInit, MsgResumeChallenge, MsgResumeFinish, MsgError,
		MsgSessionReady, MsgTaskPush, MsgTaskResult, MsgAck, MsgHeartbeat, MsgClose, MsgKeyUpdate,
		MsgStreamOpen, MsgStreamData, MsgStreamWindow, MsgStreamReset:
		return true
	default:
		return false
	}
}

// Protocol error codes for MsgError / MsgClose
const (
	ErrCodeMalformed      uint16 = 1
	ErrCodeAuthFailed     uint16 = 2
	ErrCodeReplay         uint16 = 3
	ErrCodeExpired        uint16 = 4
	ErrCodeRateLimited    uint16 = 5
	ErrCodeBackpressure   uint16 = 6
	ErrCodeSessionClosed  uint16 = 7
	ErrCodeEpochSuperseded uint16 = 8
	ErrCodeServerShutdown uint16 = 9
)

// FrameHeader is the 38-byte network-order frame header, also used verbatim as AES-GCM AAD.
type FrameHeader struct {
	Version   uint8
	Type      MsgType
	Flags     uint16
	SessionID [16]byte
	Epoch     uint32
	Seq       uint64
	BodyLen   uint32
}

// Frame is a parsed wire frame (Body is plaintext for handshake/error, ciphertext+tag for encrypted).
type Frame struct {
	Header FrameHeader
	Body   []byte
}

func (h FrameHeader) Encode() [HeaderSize]byte {
	var buf [HeaderSize]byte
	buf[0] = FrameMagic0
	buf[1] = FrameMagic1
	buf[2] = h.Version
	buf[3] = byte(h.Type)
	binary.BigEndian.PutUint16(buf[4:6], h.Flags)
	copy(buf[6:22], h.SessionID[:])
	binary.BigEndian.PutUint32(buf[22:26], h.Epoch)
	binary.BigEndian.PutUint64(buf[26:34], h.Seq)
	binary.BigEndian.PutUint32(buf[34:38], h.BodyLen)
	return buf
}

func DecodeHeader(buf []byte, maxBodyBytes int) (FrameHeader, error) {
	var h FrameHeader
	if len(buf) < HeaderSize {
		return h, fmt.Errorf("%w: truncated frame header", model.ErrProtocolViolation)
	}
	if buf[0] != FrameMagic0 || buf[1] != FrameMagic1 {
		return h, fmt.Errorf("%w: invalid frame magic", model.ErrProtocolViolation)
	}
	h.Version = buf[2]
	if h.Version != ProtocolVer2 {
		return h, fmt.Errorf("%w: unsupported protocol version %d (require CWP/%d)", model.ErrProtocolViolation, h.Version, ProtocolVer2)
	}
	h.Type = MsgType(buf[3])
	if !h.Type.Valid() {
		return h, fmt.Errorf("%w: unknown message type 0x%02x", model.ErrProtocolViolation, buf[3])
	}
	h.Flags = binary.BigEndian.Uint16(buf[4:6])
	if h.Type.RequiresEncryption() && (h.Flags&FlagEncrypted) == 0 {
		return h, fmt.Errorf("%w: message type 0x%02x requires encryption", model.ErrProtocolViolation, h.Type)
	}
	if !h.Type.RequiresEncryption() && (h.Flags&FlagEncrypted) != 0 {
		return h, fmt.Errorf("%w: message type 0x%02x must not set encrypted flag", model.ErrProtocolViolation, h.Type)
	}
	copy(h.SessionID[:], buf[6:22])
	h.Epoch = binary.BigEndian.Uint32(buf[22:26])
	h.Seq = binary.BigEndian.Uint64(buf[26:34])
	h.BodyLen = binary.BigEndian.Uint32(buf[34:38])
	if maxBodyBytes > 0 && int(h.BodyLen) > maxBodyBytes {
		return h, fmt.Errorf("%w: frame body %d exceeds limit %d", model.ErrPayloadTooLarge, h.BodyLen, maxBodyBytes)
	}
	if (h.Flags&FlagEncrypted) != 0 && int(h.BodyLen) < GCMTagSize {
		return h, fmt.Errorf("%w: encrypted frame shorter than AEAD tag", model.ErrProtocolViolation)
	}
	return h, nil
}

// EncodeFrame serializes a Frame to a single contiguous byte slice.
func EncodeFrame(f Frame) []byte {
	f.Header.Version = ProtocolVer2
	f.Header.BodyLen = uint32(len(f.Body))
	hdr := f.Header.Encode()
	out := make([]byte, HeaderSize+len(f.Body))
	copy(out[:HeaderSize], hdr[:])
	copy(out[HeaderSize:], f.Body)
	return out
}

// DecodeFrame decodes a complete single frame from a byte slice (e.g., UDP datagram or reassembled DNS message).
func DecodeFrame(raw []byte, maxBodyBytes int) (Frame, error) {
	h, err := DecodeHeader(raw, maxBodyBytes)
	if err != nil {
		return Frame{}, err
	}
	expected := HeaderSize + int(h.BodyLen)
	if len(raw) != expected {
		return Frame{}, fmt.Errorf("%w: frame length mismatch (got %d, expected %d)", model.ErrProtocolViolation, len(raw), expected)
	}
	body := make([]byte, int(h.BodyLen))
	copy(body, raw[HeaderSize:])
	return Frame{Header: h, Body: body}, nil
}

// ReadFrame reads a single length-prefixed frame from a stream (TCP or HTTP body),
// validating header and size limits BEFORE allocating the body buffer.
func ReadFrame(r io.Reader, maxBodyBytes int) (Frame, error) {
	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return Frame{}, err
	}
	h, err := DecodeHeader(hdrBuf[:], maxBodyBytes)
	if err != nil {
		return Frame{}, err
	}
	body := make([]byte, int(h.BodyLen))
	if h.BodyLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return Frame{}, err
		}
	}
	return Frame{Header: h, Body: body}, nil
}

// WriteFrame writes a complete frame to an io.Writer.
func WriteFrame(w io.Writer, f Frame) error {
	raw := EncodeFrame(f)
	_, err := w.Write(raw)
	return err
}

// ReadFrameBatch reads 0..maxFrames sequential frames from a bounded byte slice (used by HTTPS exchange).
func DecodeFrameBatch(raw []byte, maxBodyBytes int, maxFrames int) ([]Frame, error) {
	if maxFrames <= 0 {
		maxFrames = 64
	}
	var frames []Frame
	off := 0
	for off < len(raw) {
		if len(frames) >= maxFrames {
			return nil, fmt.Errorf("%w: too many frames in batch", model.ErrProtocolViolation)
		}
		h, err := DecodeHeader(raw[off:], maxBodyBytes)
		if err != nil {
			return nil, err
		}
		end := off + HeaderSize + int(h.BodyLen)
		if end > len(raw) || end < off {
			return nil, fmt.Errorf("%w: truncated frame in batch", model.ErrProtocolViolation)
		}
		body := make([]byte, int(h.BodyLen))
		copy(body, raw[off+HeaderSize:end])
		frames = append(frames, Frame{Header: h, Body: body})
		off = end
	}
	return frames, nil
}

func EncodeFrameBatch(frames []Frame) []byte {
	total := 0
	for _, f := range frames {
		total += HeaderSize + len(f.Body)
	}
	out := make([]byte, 0, total)
	for _, f := range frames {
		out = append(out, EncodeFrame(f)...)
	}
	return out
}
