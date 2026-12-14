package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math"
	"sync"

	"github.com/paulchum/conduit/pkg/model"
)

const (
	KeySize          = 32 // AES-256
	IVSize           = 12 // 96-bit GCM nonce
	NonceSize        = 32
	KeyIDSize        = 8
	DigestSize       = 48                           // SHA-384
	ResumePSKSize    = 48                           // 384-bit PQ PSK
	P384PubKeySize   = 97                           // Uncompressed SEC1 P-384 point
	MLKEM1024EKSize  = mlkem.EncapsulationKeySize1024 // 1568 bytes (FIPS 203)
	MLKEM1024CTSize  = mlkem.CiphertextSize1024       // 1568 bytes (FIPS 203)
	MLKEMSharedBytes = mlkem.SharedKeySize            // 32 bytes
)

// GenerateP384 generates a fresh ephemeral ECDH P-384 key pair using CSPRNG.
func GenerateP384() (*ecdh.PrivateKey, error) {
	return ecdh.P384().GenerateKey(rand.Reader)
}

// ParseP384Public validates and parses a 97-byte uncompressed P-384 public key.
func ParseP384Public(raw []byte) (*ecdh.PublicKey, error) {
	if len(raw) != P384PubKeySize {
		return nil, fmt.Errorf("%w: invalid P-384 public key length %d", model.ErrProtocolViolation, len(raw))
	}
	return ecdh.P384().NewPublicKey(raw)
}

// GenerateMLKEM1024 generates a fresh ephemeral FIPS 203 ML-KEM-1024 decapsulation key.
func GenerateMLKEM1024() (*mlkem.DecapsulationKey1024, error) {
	return mlkem.GenerateKey1024()
}

// ParseMLKEM1024EK validates and parses a 1568-byte FIPS 203 ML-KEM-1024 encapsulation key.
func ParseMLKEM1024EK(raw []byte) (*mlkem.EncapsulationKey1024, error) {
	if len(raw) != MLKEM1024EKSize {
		return nil, fmt.Errorf("%w: invalid ML-KEM-1024 encapsulation key length %d", model.ErrProtocolViolation, len(raw))
	}
	ek, err := mlkem.NewEncapsulationKey1024(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ML-KEM-1024 encapsulation key: %v", model.ErrProtocolViolation, err)
	}
	return ek, nil
}

// RandomBytes fills a new byte slice from crypto/rand.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// TrafficKeys holds directional AES-256-GCM keys and IVs, next-epoch 384-bit ResumePSK,
// and a 384-bit key-confirmation token derived via HKDF-SHA384.
type TrafficKeys struct {
	C2SKey        [KeySize]byte
	C2SIV         [IVSize]byte
	S2CKey        [KeySize]byte
	S2CIV         [IVSize]byte
	ResumePSK     [ResumePSKSize]byte
	ResumeConfirm [ResumePSKSize]byte
}

// DeriveInitialKeys uses HKDF-SHA384 (RFC 5869 + FIPS 180-4) over the hybrid
// (ML-KEM-1024 shared secret || P-384 ECDH shared secret) and SHA-384 transcript hash H1.
func DeriveInitialKeys(ssPQ, ssClassical []byte, transcriptH1 [DigestSize]byte) (TrafficKeys, error) {
	if len(ssPQ) != MLKEMSharedBytes || len(ssClassical) == 0 {
		return TrafficKeys{}, fmt.Errorf("%w: invalid hybrid shared secret lengths", model.ErrProtocolViolation)
	}
	ikm := make([]byte, 0, len(ssPQ)+len(ssClassical))
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, ssClassical...)
	return deriveTrafficKeys(ikm, transcriptH1[:])
}

// DeriveResumeKeys uses HKDF-SHA384 over (ML-KEM-1024 SS || P-384 SS || prior ResumePSK) and HR1.
func DeriveResumeKeys(ssPQ, ssClassical, priorResumePSK []byte, transcriptHR1 [DigestSize]byte) (TrafficKeys, error) {
	if len(ssPQ) != MLKEMSharedBytes || len(ssClassical) == 0 {
		return TrafficKeys{}, fmt.Errorf("%w: invalid hybrid shared secret lengths", model.ErrProtocolViolation)
	}
	if len(priorResumePSK) != ResumePSKSize {
		return TrafficKeys{}, fmt.Errorf("%w: invalid resume PSK length %d", model.ErrProtocolViolation, len(priorResumePSK))
	}
	ikm := make([]byte, 0, len(ssPQ)+len(ssClassical)+len(priorResumePSK))
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, ssClassical...)
	ikm = append(ikm, priorResumePSK...)
	return deriveTrafficKeys(ikm, transcriptHR1[:])
}

func deriveTrafficKeys(ikm, salt []byte) (TrafficKeys, error) {
	var tk TrafficKeys
	prk, err := hkdf.Extract(sha512.New384, ikm, salt)
	if err != nil {
		return tk, err
	}
	expand := func(info string, dst []byte) error {
		out, err := hkdf.Expand(sha512.New384, prk, info, len(dst))
		if err != nil {
			return err
		}
		copy(dst, out)
		return nil
	}
	if err := expand("conduit-cwp-v2-c2s-key", tk.C2SKey[:]); err != nil {
		return tk, err
	}
	if err := expand("conduit-cwp-v2-c2s-iv", tk.C2SIV[:]); err != nil {
		return tk, err
	}
	if err := expand("conduit-cwp-v2-s2c-key", tk.S2CKey[:]); err != nil {
		return tk, err
	}
	if err := expand("conduit-cwp-v2-s2c-iv", tk.S2CIV[:]); err != nil {
		return tk, err
	}
	if err := expand("conduit-cwp-v2-resume-psk", tk.ResumePSK[:]); err != nil {
		return tk, err
	}
	if err := expand("conduit-cwp-v2-resume-confirm", tk.ResumeConfirm[:]); err != nil {
		return tk, err
	}
	return tk, nil
}

// CipherState manages authenticated encryption/decryption for one direction of an epoch.
// Nonce construction follows TLS 1.3 (RFC 8446 §5.3): baseIV XOR zero-padded 64-bit seq.
type CipherState struct {
	mu      sync.Mutex
	aead    cipher.AEAD
	baseIV  [IVSize]byte
	nextSeq uint64
}

func NewCipherState(key [KeySize]byte, baseIV [IVSize]byte) (*CipherState, error) {
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &CipherState{
		aead:    aead,
		baseIV:  baseIV,
		nextSeq: 1,
	}, nil
}

func (c *CipherState) nonceForSeq(seq uint64) [IVSize]byte {
	var nonce [IVSize]byte
	copy(nonce[:], c.baseIV[:])
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 8; i++ {
		nonce[IVSize-8+i] ^= seqBytes[i]
	}
	return nonce
}

// Seal constructs an encrypted Frame with a freshly incremented monotonic sequence number.
func (c *CipherState) Seal(msgType MsgType, sessionID [16]byte, epoch uint32, plaintext []byte) (Frame, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !msgType.RequiresEncryption() {
		return Frame{}, fmt.Errorf("%w: Seal called with unencrypted message type", model.ErrProtocolViolation)
	}
	if c.nextSeq == math.MaxUint64 {
		return Frame{}, fmt.Errorf("%w: sequence space exhausted; rekey required", model.ErrProtocolViolation)
	}
	seq := c.nextSeq
	c.nextSeq++

	hdr := FrameHeader{
		Version:   ProtocolVer2,
		Type:      msgType,
		Flags:     FlagEncrypted,
		SessionID: sessionID,
		Epoch:     epoch,
		Seq:       seq,
		BodyLen:   uint32(len(plaintext) + c.aead.Overhead()),
	}
	aad := hdr.Encode()
	nonce := c.nonceForSeq(seq)
	ct := c.aead.Seal(nil, nonce[:], plaintext, aad[:])
	return Frame{Header: hdr, Body: ct}, nil
}

// Open verifies and decrypts an encrypted Frame using its 38-byte header as AAD.
func (c *CipherState) Open(f Frame) ([]byte, error) {
	if (f.Header.Flags & FlagEncrypted) == 0 {
		return nil, fmt.Errorf("%w: frame missing encrypted flag", model.ErrProtocolViolation)
	}
	if f.Header.Seq == 0 {
		return nil, fmt.Errorf("%w: encrypted frame seq must be >= 1", model.ErrProtocolViolation)
	}
	aad := f.Header.Encode()
	nonce := c.nonceForSeq(f.Header.Seq)
	pt, err := c.aead.Open(nil, nonce[:], f.Body, aad[:])
	if err != nil {
		return nil, fmt.Errorf("%w: aead authentication failed", model.ErrUnauthorized)
	}
	return pt, nil
}

// SHA-384 transcript helpers with explicit domain separation and length framing.

func writeLenBytes(h interface{ Write([]byte) (int, error) }, b []byte) {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
	_, _ = h.Write(lb[:])
	_, _ = h.Write(b)
}

func ComputeInitialH1(
	listenerID, tenantID string,
	clientID [16]byte,
	clientP384Pub, clientMLKEMEK, clientNonce []byte,
	clientTS int64,
	serverP384Pub, serverMLKEMCT, serverNonce []byte,
	sessionID [16]byte,
) [DigestSize]byte {
	h := sha512.New384()
	_, _ = h.Write([]byte("conduit-cwp-v2-init-h1"))
	writeLenBytes(h, []byte(listenerID))
	writeLenBytes(h, []byte(tenantID))
	_, _ = h.Write(clientID[:])
	writeLenBytes(h, clientP384Pub)
	writeLenBytes(h, clientMLKEMEK)
	_, _ = h.Write(clientNonce)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(clientTS))
	_, _ = h.Write(ts[:])
	writeLenBytes(h, serverP384Pub)
	writeLenBytes(h, serverMLKEMCT)
	_, _ = h.Write(serverNonce)
	_, _ = h.Write(sessionID[:])
	var out [DigestSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

func ComputeInitialH2(h1 [DigestSize]byte, serverSig []byte, resumeConfirm [ResumePSKSize]byte) [DigestSize]byte {
	h := sha512.New384()
	_, _ = h.Write([]byte("conduit-cwp-v2-init-h2"))
	_, _ = h.Write(h1[:])
	writeLenBytes(h, serverSig)
	_, _ = h.Write(resumeConfirm[:])
	var out [DigestSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

func ComputeResumeHR1(
	listenerID, tenantID string,
	clientID, sessionID [16]byte,
	nextEpoch uint32,
	clientP384Pub, clientMLKEMEK, clientNonce []byte,
	clientTS int64,
	lastTaskSeq uint64,
	serverP384Pub, serverMLKEMCT, serverNonce []byte,
	lastResultSeq uint64,
) [DigestSize]byte {
	h := sha512.New384()
	_, _ = h.Write([]byte("conduit-cwp-v2-resume-h1"))
	writeLenBytes(h, []byte(listenerID))
	writeLenBytes(h, []byte(tenantID))
	_, _ = h.Write(clientID[:])
	_, _ = h.Write(sessionID[:])
	var ep [4]byte
	binary.BigEndian.PutUint32(ep[:], nextEpoch)
	_, _ = h.Write(ep[:])
	writeLenBytes(h, clientP384Pub)
	writeLenBytes(h, clientMLKEMEK)
	_, _ = h.Write(clientNonce)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], uint64(clientTS))
	_, _ = h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], lastTaskSeq)
	_, _ = h.Write(u64[:])
	writeLenBytes(h, serverP384Pub)
	writeLenBytes(h, serverMLKEMCT)
	_, _ = h.Write(serverNonce)
	binary.BigEndian.PutUint64(u64[:], lastResultSeq)
	_, _ = h.Write(u64[:])
	var out [DigestSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

func ComputeResumeHR2(hr1 [DigestSize]byte, serverSig []byte, resumeConfirm [ResumePSKSize]byte) [DigestSize]byte {
	h := sha512.New384()
	_, _ = h.Write([]byte("conduit-cwp-v2-resume-h2"))
	_, _ = h.Write(hr1[:])
	writeLenBytes(h, serverSig)
	_, _ = h.Write(resumeConfirm[:])
	var out [DigestSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

func SignServerTranscript(priv IdentityPrivateKey, digest [DigestSize]byte) ([]byte, error) {
	return SignComposite(priv, "conduit-cwp-v2-server-sig", digest[:])
}

func VerifyServerTranscript(pub IdentityPublicKey, digest [DigestSize]byte, sig []byte) bool {
	return VerifyComposite(pub, "conduit-cwp-v2-server-sig", digest[:], sig)
}

func SignClientTranscript(priv IdentityPrivateKey, digest [DigestSize]byte) ([]byte, error) {
	return SignComposite(priv, "conduit-cwp-v2-client-sig", digest[:])
}

func VerifyClientTranscript(pub IdentityPublicKey, digest [DigestSize]byte, sig []byte) bool {
	return VerifyComposite(pub, "conduit-cwp-v2-client-sig", digest[:], sig)
}
