package protocol

import (
	"encoding/binary"
	"fmt"

	"github.com/paulchum/conduit/pkg/model"
)

const (
	helloInitLen  = 16 + P384PubKeySize + MLKEM1024EKSize + NonceSize + 8     // 1721 bytes
	resumeInitLen = 16 + P384PubKeySize + MLKEM1024EKSize + NonceSize + 8 + 8 // 1729 bytes
)

type HelloInit struct {
	ClientID             [16]byte
	ClientP384Pub        [P384PubKeySize]byte
	ClientMLKEMEK        [MLKEM1024EKSize]byte
	ClientNonce          [NonceSize]byte
	ClientTimestamp      int64
	HasPreferredKeyID    bool
	PreferredServerKeyID [KeyIDSize]byte
}

func (m HelloInit) Encode() []byte {
	n := helloInitLen
	if m.HasPreferredKeyID {
		n += KeyIDSize
	}
	buf := make([]byte, n)
	off := 0
	copy(buf[off:off+16], m.ClientID[:])
	off += 16
	copy(buf[off:off+P384PubKeySize], m.ClientP384Pub[:])
	off += P384PubKeySize
	copy(buf[off:off+MLKEM1024EKSize], m.ClientMLKEMEK[:])
	off += MLKEM1024EKSize
	copy(buf[off:off+NonceSize], m.ClientNonce[:])
	off += NonceSize
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.ClientTimestamp))
	off += 8
	if m.HasPreferredKeyID {
		copy(buf[off:off+KeyIDSize], m.PreferredServerKeyID[:])
	}
	return buf
}

func DecodeHelloInit(b []byte) (HelloInit, error) {
	var m HelloInit
	if len(b) != helloInitLen && len(b) != helloInitLen+KeyIDSize {
		return m, fmt.Errorf("%w: invalid HelloInit length %d (want %d)", model.ErrProtocolViolation, len(b), helloInitLen)
	}
	off := 0
	copy(m.ClientID[:], b[off:off+16])
	off += 16
	copy(m.ClientP384Pub[:], b[off:off+P384PubKeySize])
	off += P384PubKeySize
	copy(m.ClientMLKEMEK[:], b[off:off+MLKEM1024EKSize])
	off += MLKEM1024EKSize
	copy(m.ClientNonce[:], b[off:off+NonceSize])
	off += NonceSize
	m.ClientTimestamp = int64(binary.BigEndian.Uint64(b[off : off+8]))
	off += 8
	if len(b) == helloInitLen+KeyIDSize {
		m.HasPreferredKeyID = true
		copy(m.PreferredServerKeyID[:], b[off:off+KeyIDSize])
	}
	return m, nil
}

type HelloChallenge struct {
	ServerP384Pub [P384PubKeySize]byte
	ServerMLKEMCT [MLKEM1024CTSize]byte
	ServerNonce   [NonceSize]byte
	ServerKeyID   [KeyIDSize]byte
	ListenerID    string
	TenantID      string
	ServerSig     [CompositeSigSize]byte
}

func (m HelloChallenge) Encode() []byte {
	lid := []byte(m.ListenerID)
	tid := []byte(m.TenantID)
	buf := make([]byte, P384PubKeySize+MLKEM1024CTSize+NonceSize+KeyIDSize+2+len(lid)+2+len(tid)+CompositeSigSize)
	off := 0
	copy(buf[off:off+P384PubKeySize], m.ServerP384Pub[:])
	off += P384PubKeySize
	copy(buf[off:off+MLKEM1024CTSize], m.ServerMLKEMCT[:])
	off += MLKEM1024CTSize
	copy(buf[off:off+NonceSize], m.ServerNonce[:])
	off += NonceSize
	copy(buf[off:off+KeyIDSize], m.ServerKeyID[:])
	off += KeyIDSize
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(lid)))
	off += 2
	copy(buf[off:off+len(lid)], lid)
	off += len(lid)
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(tid)))
	off += 2
	copy(buf[off:off+len(tid)], tid)
	off += len(tid)
	copy(buf[off:off+CompositeSigSize], m.ServerSig[:])
	return buf
}

func DecodeHelloChallenge(b []byte) (HelloChallenge, error) {
	var m HelloChallenge
	minLen := P384PubKeySize + MLKEM1024CTSize + NonceSize + KeyIDSize + 2 + 2 + CompositeSigSize
	if len(b) < minLen {
		return m, fmt.Errorf("%w: truncated HelloChallenge", model.ErrProtocolViolation)
	}
	off := 0
	copy(m.ServerP384Pub[:], b[off:off+P384PubKeySize])
	off += P384PubKeySize
	copy(m.ServerMLKEMCT[:], b[off:off+MLKEM1024CTSize])
	off += MLKEM1024CTSize
	copy(m.ServerNonce[:], b[off:off+NonceSize])
	off += NonceSize
	copy(m.ServerKeyID[:], b[off:off+KeyIDSize])
	off += KeyIDSize
	lLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if lLen > 128 || off+lLen+2+CompositeSigSize > len(b) {
		return m, fmt.Errorf("%w: invalid HelloChallenge listener id length", model.ErrProtocolViolation)
	}
	m.ListenerID = string(b[off : off+lLen])
	off += lLen
	tLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if tLen > 128 || off+tLen+CompositeSigSize != len(b) {
		return m, fmt.Errorf("%w: invalid HelloChallenge tenant id length", model.ErrProtocolViolation)
	}
	m.TenantID = string(b[off : off+tLen])
	off += tLen
	copy(m.ServerSig[:], b[off:off+CompositeSigSize])
	return m, nil
}

type HelloFinish struct {
	ClientSig [CompositeSigSize]byte
}

func (m HelloFinish) Encode() []byte {
	buf := make([]byte, CompositeSigSize)
	copy(buf, m.ClientSig[:])
	return buf
}

func DecodeHelloFinish(b []byte) (HelloFinish, error) {
	var m HelloFinish
	if len(b) != CompositeSigSize {
		return m, fmt.Errorf("%w: invalid HelloFinish length %d", model.ErrProtocolViolation, len(b))
	}
	copy(m.ClientSig[:], b)
	return m, nil
}

type ResumeInit struct {
	ClientID             [16]byte
	ClientP384Pub        [P384PubKeySize]byte
	ClientMLKEMEK        [MLKEM1024EKSize]byte
	ClientNonce          [NonceSize]byte
	ClientTimestamp      int64
	LastTaskSeq          uint64
	HasPreferredKeyID    bool
	PreferredServerKeyID [KeyIDSize]byte
}

func (m ResumeInit) Encode() []byte {
	n := resumeInitLen
	if m.HasPreferredKeyID {
		n += KeyIDSize
	}
	buf := make([]byte, n)
	off := 0
	copy(buf[off:off+16], m.ClientID[:])
	off += 16
	copy(buf[off:off+P384PubKeySize], m.ClientP384Pub[:])
	off += P384PubKeySize
	copy(buf[off:off+MLKEM1024EKSize], m.ClientMLKEMEK[:])
	off += MLKEM1024EKSize
	copy(buf[off:off+NonceSize], m.ClientNonce[:])
	off += NonceSize
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.ClientTimestamp))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], m.LastTaskSeq)
	off += 8
	if m.HasPreferredKeyID {
		copy(buf[off:off+KeyIDSize], m.PreferredServerKeyID[:])
	}
	return buf
}

func DecodeResumeInit(b []byte) (ResumeInit, error) {
	var m ResumeInit
	if len(b) != resumeInitLen && len(b) != resumeInitLen+KeyIDSize {
		return m, fmt.Errorf("%w: invalid ResumeInit length %d (want %d)", model.ErrProtocolViolation, len(b), resumeInitLen)
	}
	off := 0
	copy(m.ClientID[:], b[off:off+16])
	off += 16
	copy(m.ClientP384Pub[:], b[off:off+P384PubKeySize])
	off += P384PubKeySize
	copy(m.ClientMLKEMEK[:], b[off:off+MLKEM1024EKSize])
	off += MLKEM1024EKSize
	copy(m.ClientNonce[:], b[off:off+NonceSize])
	off += NonceSize
	m.ClientTimestamp = int64(binary.BigEndian.Uint64(b[off : off+8]))
	off += 8
	m.LastTaskSeq = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	if len(b) == resumeInitLen+KeyIDSize {
		m.HasPreferredKeyID = true
		copy(m.PreferredServerKeyID[:], b[off:off+KeyIDSize])
	}
	return m, nil
}

type ResumeChallenge struct {
	ServerP384Pub [P384PubKeySize]byte
	ServerMLKEMCT [MLKEM1024CTSize]byte
	ServerNonce   [NonceSize]byte
	ServerKeyID   [KeyIDSize]byte
	LastResultSeq uint64
	ListenerID    string
	TenantID      string
	ServerSig     [CompositeSigSize]byte
}

func (m ResumeChallenge) Encode() []byte {
	lid := []byte(m.ListenerID)
	tid := []byte(m.TenantID)
	buf := make([]byte, P384PubKeySize+MLKEM1024CTSize+NonceSize+KeyIDSize+8+2+len(lid)+2+len(tid)+CompositeSigSize)
	off := 0
	copy(buf[off:off+P384PubKeySize], m.ServerP384Pub[:])
	off += P384PubKeySize
	copy(buf[off:off+MLKEM1024CTSize], m.ServerMLKEMCT[:])
	off += MLKEM1024CTSize
	copy(buf[off:off+NonceSize], m.ServerNonce[:])
	off += NonceSize
	copy(buf[off:off+KeyIDSize], m.ServerKeyID[:])
	off += KeyIDSize
	binary.BigEndian.PutUint64(buf[off:off+8], m.LastResultSeq)
	off += 8
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(lid)))
	off += 2
	copy(buf[off:off+len(lid)], lid)
	off += len(lid)
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(tid)))
	off += 2
	copy(buf[off:off+len(tid)], tid)
	off += len(tid)
	copy(buf[off:off+CompositeSigSize], m.ServerSig[:])
	return buf
}

func DecodeResumeChallenge(b []byte) (ResumeChallenge, error) {
	var m ResumeChallenge
	minLen := P384PubKeySize + MLKEM1024CTSize + NonceSize + KeyIDSize + 8 + 2 + 2 + CompositeSigSize
	if len(b) < minLen {
		return m, fmt.Errorf("%w: truncated ResumeChallenge", model.ErrProtocolViolation)
	}
	off := 0
	copy(m.ServerP384Pub[:], b[off:off+P384PubKeySize])
	off += P384PubKeySize
	copy(m.ServerMLKEMCT[:], b[off:off+MLKEM1024CTSize])
	off += MLKEM1024CTSize
	copy(m.ServerNonce[:], b[off:off+NonceSize])
	off += NonceSize
	copy(m.ServerKeyID[:], b[off:off+KeyIDSize])
	off += KeyIDSize
	m.LastResultSeq = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	lLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if lLen > 128 || off+lLen+2+CompositeSigSize > len(b) {
		return m, fmt.Errorf("%w: invalid ResumeChallenge listener id", model.ErrProtocolViolation)
	}
	m.ListenerID = string(b[off : off+lLen])
	off += lLen
	tLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if tLen > 128 || off+tLen+CompositeSigSize != len(b) {
		return m, fmt.Errorf("%w: invalid ResumeChallenge tenant id", model.ErrProtocolViolation)
	}
	m.TenantID = string(b[off : off+tLen])
	off += tLen
	copy(m.ServerSig[:], b[off:off+CompositeSigSize])
	return m, nil
}

type ResumeFinish struct {
	ClientSig [CompositeSigSize]byte
}

func (m ResumeFinish) Encode() []byte {
	buf := make([]byte, CompositeSigSize)
	copy(buf, m.ClientSig[:])
	return buf
}

func DecodeResumeFinish(b []byte) (ResumeFinish, error) {
	var m ResumeFinish
	if len(b) != CompositeSigSize {
		return m, fmt.Errorf("%w: invalid ResumeFinish length %d", model.ErrProtocolViolation, len(b))
	}
	copy(m.ClientSig[:], b)
	return m, nil
}

type ErrorPayload struct {
	Code    uint16
	Message string
}

func (m ErrorPayload) Encode() []byte {
	msg := []byte(m.Message)
	if len(msg) > MaxErrorMsgLen {
		msg = msg[:MaxErrorMsgLen]
	}
	buf := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint16(buf[0:2], m.Code)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(msg)))
	copy(buf[4:], msg)
	return buf
}

func DecodeErrorPayload(b []byte) (ErrorPayload, error) {
	var m ErrorPayload
	if len(b) < 4 {
		return m, fmt.Errorf("%w: truncated ErrorPayload", model.ErrProtocolViolation)
	}
	m.Code = binary.BigEndian.Uint16(b[0:2])
	mLen := int(binary.BigEndian.Uint16(b[2:4]))
	if mLen > MaxErrorMsgLen || 4+mLen != len(b) {
		return m, fmt.Errorf("%w: invalid ErrorPayload length", model.ErrProtocolViolation)
	}
	m.Message = string(b[4 : 4+mLen])
	return m, nil
}

type SessionReadyPayload struct {
	AckedTaskSeq     uint64
	AckedResultSeq   uint64
	LeaseExpiresUnix int64
}

func (m SessionReadyPayload) Encode() []byte {
	buf := make([]byte, 24)
	binary.BigEndian.PutUint64(buf[0:8], m.AckedTaskSeq)
	binary.BigEndian.PutUint64(buf[8:16], m.AckedResultSeq)
	binary.BigEndian.PutUint64(buf[16:24], uint64(m.LeaseExpiresUnix))
	return buf
}

func DecodeSessionReadyPayload(b []byte) (SessionReadyPayload, error) {
	var m SessionReadyPayload
	if len(b) != 24 {
		return m, fmt.Errorf("%w: invalid SessionReady length", model.ErrProtocolViolation)
	}
	m.AckedTaskSeq = binary.BigEndian.Uint64(b[0:8])
	m.AckedResultSeq = binary.BigEndian.Uint64(b[8:16])
	m.LeaseExpiresUnix = int64(binary.BigEndian.Uint64(b[16:24]))
	return m, nil
}

type TaskPushPayload struct {
	TaskSeq uint64
	TaskID  string
	Payload []byte
}

func (m TaskPushPayload) Encode() []byte {
	tid := []byte(m.TaskID)
	buf := make([]byte, 8+2+len(tid)+4+len(m.Payload))
	off := 0
	binary.BigEndian.PutUint64(buf[off:off+8], m.TaskSeq)
	off += 8
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(tid)))
	off += 2
	copy(buf[off:off+len(tid)], tid)
	off += len(tid)
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(m.Payload)))
	off += 4
	copy(buf[off:], m.Payload)
	return buf
}

func DecodeTaskPushPayload(b []byte, maxPayload int) (TaskPushPayload, error) {
	var m TaskPushPayload
	if len(b) < 14 {
		return m, fmt.Errorf("%w: truncated TaskPush", model.ErrProtocolViolation)
	}
	off := 0
	m.TaskSeq = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	idLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if idLen == 0 || idLen > MaxTaskIDLen || off+idLen+4 > len(b) {
		return m, fmt.Errorf("%w: invalid TaskPush task_id", model.ErrProtocolViolation)
	}
	m.TaskID = string(b[off : off+idLen])
	off += idLen
	pLen := int(binary.BigEndian.Uint32(b[off : off+4]))
	off += 4
	if maxPayload > 0 && pLen > maxPayload {
		return m, fmt.Errorf("%w: TaskPush payload %d exceeds %d", model.ErrPayloadTooLarge, pLen, maxPayload)
	}
	if off+pLen != len(b) {
		return m, fmt.Errorf("%w: invalid TaskPush payload length", model.ErrProtocolViolation)
	}
	m.Payload = make([]byte, pLen)
	copy(m.Payload, b[off:])
	return m, nil
}

type TaskResultPayload struct {
	ResultSeq  uint64
	TaskSeq    uint64
	ResultCode int32
	TaskID     string
	Payload    []byte
}

func (m TaskResultPayload) Encode() []byte {
	tid := []byte(m.TaskID)
	buf := make([]byte, 8+8+4+2+len(tid)+4+len(m.Payload))
	off := 0
	binary.BigEndian.PutUint64(buf[off:off+8], m.ResultSeq)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], m.TaskSeq)
	off += 8
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(m.ResultCode))
	off += 4
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(tid)))
	off += 2
	copy(buf[off:off+len(tid)], tid)
	off += len(tid)
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(m.Payload)))
	off += 4
	copy(buf[off:], m.Payload)
	return buf
}

func DecodeTaskResultPayload(b []byte, maxPayload int) (TaskResultPayload, error) {
	var m TaskResultPayload
	if len(b) < 26 {
		return m, fmt.Errorf("%w: truncated TaskResult", model.ErrProtocolViolation)
	}
	off := 0
	m.ResultSeq = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	m.TaskSeq = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	m.ResultCode = int32(binary.BigEndian.Uint32(b[off : off+4]))
	off += 4
	idLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if idLen == 0 || idLen > MaxTaskIDLen || off+idLen+4 > len(b) {
		return m, fmt.Errorf("%w: invalid TaskResult task_id", model.ErrProtocolViolation)
	}
	m.TaskID = string(b[off : off+idLen])
	off += idLen
	pLen := int(binary.BigEndian.Uint32(b[off : off+4]))
	off += 4
	if maxPayload > 0 && pLen > maxPayload {
		return m, fmt.Errorf("%w: TaskResult payload %d exceeds %d", model.ErrPayloadTooLarge, pLen, maxPayload)
	}
	if off+pLen != len(b) {
		return m, fmt.Errorf("%w: invalid TaskResult payload length", model.ErrProtocolViolation)
	}
	m.Payload = make([]byte, pLen)
	copy(m.Payload, b[off:])
	return m, nil
}

type AckPayload struct {
	AckTaskSeq   uint64
	AckResultSeq uint64
}

func (m AckPayload) Encode() []byte {
	buf := make([]byte, 16)
	binary.BigEndian.PutUint64(buf[0:8], m.AckTaskSeq)
	binary.BigEndian.PutUint64(buf[8:16], m.AckResultSeq)
	return buf
}

func DecodeAckPayload(b []byte) (AckPayload, error) {
	var m AckPayload
	if len(b) != 16 {
		return m, fmt.Errorf("%w: invalid Ack length", model.ErrProtocolViolation)
	}
	m.AckTaskSeq = binary.BigEndian.Uint64(b[0:8])
	m.AckResultSeq = binary.BigEndian.Uint64(b[8:16])
	return m, nil
}

type HeartbeatPayload struct {
	AckTaskSeq        uint64
	AckResultSeq      uint64
	TimestampUnixNano int64
}

func (m HeartbeatPayload) Encode() []byte {
	buf := make([]byte, 24)
	binary.BigEndian.PutUint64(buf[0:8], m.AckTaskSeq)
	binary.BigEndian.PutUint64(buf[8:16], m.AckResultSeq)
	binary.BigEndian.PutUint64(buf[16:24], uint64(m.TimestampUnixNano))
	return buf
}

func DecodeHeartbeatPayload(b []byte) (HeartbeatPayload, error) {
	var m HeartbeatPayload
	if len(b) != 24 {
		return m, fmt.Errorf("%w: invalid Heartbeat length", model.ErrProtocolViolation)
	}
	m.AckTaskSeq = binary.BigEndian.Uint64(b[0:8])
	m.AckResultSeq = binary.BigEndian.Uint64(b[8:16])
	m.TimestampUnixNano = int64(binary.BigEndian.Uint64(b[16:24]))
	return m, nil
}

type ClosePayload struct {
	Code   uint16
	Reason string
}

func (m ClosePayload) Encode() []byte {
	r := []byte(m.Reason)
	if len(r) > MaxErrorMsgLen {
		r = r[:MaxErrorMsgLen]
	}
	buf := make([]byte, 4+len(r))
	binary.BigEndian.PutUint16(buf[0:2], m.Code)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(r)))
	copy(buf[4:], r)
	return buf
}

func DecodeClosePayload(b []byte) (ClosePayload, error) {
	var m ClosePayload
	if len(b) < 4 {
		return m, fmt.Errorf("%w: truncated ClosePayload", model.ErrProtocolViolation)
	}
	m.Code = binary.BigEndian.Uint16(b[0:2])
	rLen := int(binary.BigEndian.Uint16(b[2:4]))
	if rLen > MaxErrorMsgLen || 4+rLen != len(b) {
		return m, fmt.Errorf("%w: invalid ClosePayload length", model.ErrProtocolViolation)
	}
	m.Reason = string(b[4 : 4+rLen])
	return m, nil
}

const (
	keyTransitionContext = "conduit-key-rotate-v2"
	keyTransitionLen     = KeyIDSize + KeyIDSize + CompositePubKeySize + 8 + CompositeSigSize
)

// KeyTransitionPayload is an in-band composite-PQ-signed attestation delivered over an
// encrypted MsgKeyUpdate frame so clients can pin a staged/promoted server key without downtime.
type KeyTransitionPayload struct {
	OldKeyID      [KeyIDSize]byte
	NewKeyID      [KeyIDSize]byte
	NewPubKey     [CompositePubKeySize]byte
	ValidFromUnix int64
	Signature     [CompositeSigSize]byte
}

func keyTransitionSignMsg(oldKeyID, newKeyID [KeyIDSize]byte, newPub []byte, validFrom int64) []byte {
	msg := make([]byte, 3+KeyIDSize+KeyIDSize+len(newPub)+8)
	copy(msg[0:3], "v2|")
	off := 3
	copy(msg[off:off+KeyIDSize], oldKeyID[:])
	off += KeyIDSize
	copy(msg[off:off+KeyIDSize], newKeyID[:])
	off += KeyIDSize
	copy(msg[off:off+len(newPub)], newPub)
	off += len(newPub)
	binary.BigEndian.PutUint64(msg[off:off+8], uint64(validFrom))
	return msg
}

func SignKeyTransition(oldPriv IdentityPrivateKey, newPub IdentityPublicKey, validFromUnix int64) (KeyTransitionPayload, error) {
	oldID := ServerKeyID(oldPriv.Public())
	newID := ServerKeyID(newPub)
	newPubBytes := newPub.Bytes()
	sig, err := SignComposite(oldPriv, keyTransitionContext, keyTransitionSignMsg(oldID, newID, newPubBytes, validFromUnix))
	if err != nil {
		return KeyTransitionPayload{}, err
	}
	var out KeyTransitionPayload
	out.OldKeyID = oldID
	out.NewKeyID = newID
	copy(out.NewPubKey[:], newPubBytes)
	out.ValidFromUnix = validFromUnix
	copy(out.Signature[:], sig)
	return out, nil
}

func VerifyKeyTransition(oldPub IdentityPublicKey, kt KeyTransitionPayload) (IdentityPublicKey, error) {
	if ServerKeyID(oldPub) != kt.OldKeyID {
		return IdentityPublicKey{}, fmt.Errorf("%w: key transition old_key_id mismatch", model.ErrUnauthorized)
	}
	newPub, err := ParseIdentityPublicKey(kt.NewPubKey[:])
	if err != nil {
		return IdentityPublicKey{}, err
	}
	if ServerKeyID(newPub) != kt.NewKeyID {
		return IdentityPublicKey{}, fmt.Errorf("%w: key transition new_key_id mismatch", model.ErrProtocolViolation)
	}
	if !VerifyComposite(oldPub, keyTransitionContext, keyTransitionSignMsg(kt.OldKeyID, kt.NewKeyID, kt.NewPubKey[:], kt.ValidFromUnix), kt.Signature[:]) {
		return IdentityPublicKey{}, fmt.Errorf("%w: key transition composite PQ signature invalid", model.ErrUnauthorized)
	}
	return newPub, nil
}

func (m KeyTransitionPayload) Encode() []byte {
	buf := make([]byte, keyTransitionLen)
	off := 0
	copy(buf[off:off+KeyIDSize], m.OldKeyID[:])
	off += KeyIDSize
	copy(buf[off:off+KeyIDSize], m.NewKeyID[:])
	off += KeyIDSize
	copy(buf[off:off+CompositePubKeySize], m.NewPubKey[:])
	off += CompositePubKeySize
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.ValidFromUnix))
	off += 8
	copy(buf[off:off+CompositeSigSize], m.Signature[:])
	return buf
}

func DecodeKeyTransitionPayload(b []byte) (KeyTransitionPayload, error) {
	var m KeyTransitionPayload
	if len(b) != keyTransitionLen {
		return m, fmt.Errorf("%w: invalid KeyTransition length %d (want %d)", model.ErrProtocolViolation, len(b), keyTransitionLen)
	}
	off := 0
	copy(m.OldKeyID[:], b[off:off+KeyIDSize])
	off += KeyIDSize
	copy(m.NewKeyID[:], b[off:off+KeyIDSize])
	off += KeyIDSize
	copy(m.NewPubKey[:], b[off:off+CompositePubKeySize])
	off += CompositePubKeySize
	m.ValidFromUnix = int64(binary.BigEndian.Uint64(b[off : off+8]))
	off += 8
	copy(m.Signature[:], b[off:off+CompositeSigSize])
	return m, nil
}
