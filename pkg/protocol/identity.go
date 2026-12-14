package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"github.com/paulchum/conduit/pkg/model"
)

const (
	MLDSA87PubKeySize  = mldsa87.PublicKeySize  // 2592 bytes (NIST FIPS 204)
	MLDSA87PrivKeySize = mldsa87.PrivateKeySize // 4896 bytes (NIST FIPS 204)
	MLDSA87SigSize     = mldsa87.SignatureSize  // 4627 bytes (NIST FIPS 204)

	CompositePubKeySize  = MLDSA87PubKeySize + ed25519.PublicKeySize   // 2624 bytes
	CompositePrivKeySize = MLDSA87PrivKeySize + ed25519.PrivateKeySize // 4960 bytes
	CompositeSigSize     = MLDSA87SigSize + ed25519.SignatureSize      // 4691 bytes
)

// IdentityPublicKey is a hybrid composite post-quantum + classical public key:
// ML-DSA-87 (NIST FIPS 204) || Ed25519 (RFC 8032). Both components must verify.
type IdentityPublicKey struct {
	MLDSA   *mldsa87.PublicKey
	Ed25519 ed25519.PublicKey
	raw     []byte
}

// IdentityPrivateKey is a hybrid composite private key:
// ML-DSA-87 (NIST FIPS 204) || Ed25519 (RFC 8032).
type IdentityPrivateKey struct {
	MLDSA   *mldsa87.PrivateKey
	Ed25519 ed25519.PrivateKey
	raw     []byte
}

func GenerateIdentityKey() (IdentityPublicKey, IdentityPrivateKey, error) {
	pqPub, pqPriv, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return IdentityPublicKey{}, IdentityPrivateKey{}, err
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return IdentityPublicKey{}, IdentityPrivateKey{}, err
	}
	pqPubRaw, err := pqPub.MarshalBinary()
	if err != nil {
		return IdentityPublicKey{}, IdentityPrivateKey{}, err
	}
	pqPrivRaw, err := pqPriv.MarshalBinary()
	if err != nil {
		return IdentityPublicKey{}, IdentityPrivateKey{}, err
	}
	pubRaw := make([]byte, CompositePubKeySize)
	copy(pubRaw[:MLDSA87PubKeySize], pqPubRaw)
	copy(pubRaw[MLDSA87PubKeySize:], edPub)

	privRaw := make([]byte, CompositePrivKeySize)
	copy(privRaw[:MLDSA87PrivKeySize], pqPrivRaw)
	copy(privRaw[MLDSA87PrivKeySize:], edPriv)

	return IdentityPublicKey{MLDSA: pqPub, Ed25519: edPub, raw: pubRaw},
		IdentityPrivateKey{MLDSA: pqPriv, Ed25519: edPriv, raw: privRaw}, nil
}

func ParseIdentityPublicKey(raw []byte) (IdentityPublicKey, error) {
	if len(raw) != CompositePubKeySize {
		return IdentityPublicKey{}, fmt.Errorf("%w: composite public key must be %d bytes (got %d)", model.ErrInvalidArgument, CompositePubKeySize, len(raw))
	}
	var pq mldsa87.PublicKey
	if err := pq.UnmarshalBinary(raw[:MLDSA87PubKeySize]); err != nil {
		return IdentityPublicKey{}, fmt.Errorf("%w: invalid ML-DSA-87 public key: %v", model.ErrInvalidArgument, err)
	}
	cp := make([]byte, CompositePubKeySize)
	copy(cp, raw)
	edPub := ed25519.PublicKey(cp[MLDSA87PubKeySize:])
	return IdentityPublicKey{MLDSA: &pq, Ed25519: edPub, raw: cp}, nil
}

func ParseIdentityPrivateKey(raw []byte) (IdentityPrivateKey, error) {
	if len(raw) != CompositePrivKeySize {
		return IdentityPrivateKey{}, fmt.Errorf("%w: composite private key must be %d bytes (got %d)", model.ErrInvalidArgument, CompositePrivKeySize, len(raw))
	}
	var pq mldsa87.PrivateKey
	if err := pq.UnmarshalBinary(raw[:MLDSA87PrivKeySize]); err != nil {
		return IdentityPrivateKey{}, fmt.Errorf("%w: invalid ML-DSA-87 private key: %v", model.ErrInvalidArgument, err)
	}
	cp := make([]byte, CompositePrivKeySize)
	copy(cp, raw)
	edPriv := ed25519.PrivateKey(cp[MLDSA87PrivKeySize:])
	return IdentityPrivateKey{MLDSA: &pq, Ed25519: edPriv, raw: cp}, nil
}

func (k IdentityPublicKey) Bytes() []byte {
	return append([]byte(nil), k.raw...)
}

func (k IdentityPrivateKey) Bytes() []byte {
	return append([]byte(nil), k.raw...)
}

func (k IdentityPrivateKey) Public() IdentityPublicKey {
	pqPub := k.MLDSA.Public().(*mldsa87.PublicKey)
	pqRaw, _ := pqPub.MarshalBinary()
	edPub := k.Ed25519.Public().(ed25519.PublicKey)
	raw := make([]byte, CompositePubKeySize)
	copy(raw[:MLDSA87PubKeySize], pqRaw)
	copy(raw[MLDSA87PubKeySize:], edPub)
	return IdentityPublicKey{MLDSA: pqPub, Ed25519: edPub, raw: raw}
}

// Zero clears raw key material held in the IdentityPrivateKey buffer.
func (k *IdentityPrivateKey) Zero() {
	for i := range k.raw {
		k.raw[i] = 0
	}
	for i := range k.Ed25519 {
		k.Ed25519[i] = 0
	}
}

// SignComposite produces a 4691-byte hybrid signature (ML-DSA-87 || Ed25519) with explicit context domain separation.
func SignComposite(priv IdentityPrivateKey, ctxLabel string, msg []byte) ([]byte, error) {
	if priv.MLDSA == nil || len(priv.Ed25519) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: uninitialized composite private key", model.ErrInvalidArgument)
	}
	sig := make([]byte, CompositeSigSize)
	if err := mldsa87.SignTo(priv.MLDSA, msg, []byte(ctxLabel), false, sig[:MLDSA87SigSize]); err != nil {
		return nil, err
	}
	edMsg := make([]byte, 0, len(ctxLabel)+1+len(msg))
	edMsg = append(edMsg, ctxLabel...)
	edMsg = append(edMsg, ':')
	edMsg = append(edMsg, msg...)
	edSig := ed25519.Sign(priv.Ed25519, edMsg)
	copy(sig[MLDSA87SigSize:], edSig)
	return sig, nil
}

// VerifyComposite returns true ONLY when BOTH ML-DSA-87 AND Ed25519 signatures verify cleanly.
func VerifyComposite(pub IdentityPublicKey, ctxLabel string, msg []byte, sig []byte) bool {
	if pub.MLDSA == nil || len(pub.Ed25519) != ed25519.PublicKeySize || len(sig) != CompositeSigSize {
		return false
	}
	pqOK := mldsa87.Verify(pub.MLDSA, msg, []byte(ctxLabel), sig[:MLDSA87SigSize])
	edMsg := make([]byte, 0, len(ctxLabel)+1+len(msg))
	edMsg = append(edMsg, ctxLabel...)
	edMsg = append(edMsg, ':')
	edMsg = append(edMsg, msg...)
	edOK := ed25519.Verify(pub.Ed25519, edMsg, sig[MLDSA87SigSize:])
	return pqOK && edOK
}

// ServerKeyID returns the first 8 bytes of SHA-384(serverCompositePub).
func ServerKeyID(pub IdentityPublicKey) [KeyIDSize]byte {
	sum := sha512.Sum384(pub.raw)
	var out [KeyIDSize]byte
	copy(out[:], sum[:KeyIDSize])
	return out
}
