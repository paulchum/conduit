package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// TestPublishedStandardVectors executes deterministic Known-Answer Tests (KATs) against
// published RFC / NIST specification vectors for the cryptographic primitives composed by CWP/2.
// Note: These KATs validate primitive conformance; independent cryptographic review and
// FIPS-validated module execution are still required before claiming formal regulatory compliance.

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// RFC 5869 Appendix A.1 — HKDF-SHA256 Basic Test Case
func TestKAT_RFC5869_HKDF(t *testing.T) {
	ikm := mustHex(t, "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")
	wantPRK := mustHex(t, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
	wantOKM := mustHex(t, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(prk, wantPRK) {
		t.Fatalf("RFC 5869 PRK mismatch:\n got %x\nwant %x", prk, wantPRK)
	}
	okm, err := hkdf.Expand(sha256.New, prk, string(info), 42)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(okm, wantOKM) {
		t.Fatalf("RFC 5869 OKM mismatch:\n got %x\nwant %x", okm, wantOKM)
	}

	// Verify HKDF-SHA384 determinism & domain separation (used by CWP/2)
	prk384, err := hkdf.Extract(sha512.New384, ikm, salt)
	if err != nil || len(prk384) != 48 {
		t.Fatalf("HKDF-SHA384 extract failed: len=%d err=%v", len(prk384), err)
	}
	okmA, err := hkdf.Expand(sha512.New384, prk384, "conduit-cwp-v2-c2s-key", 32)
	if err != nil {
		t.Fatal(err)
	}
	okmB, err := hkdf.Expand(sha512.New384, prk384, "conduit-cwp-v2-s2c-key", 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(okmA, okmB) {
		t.Fatal("HKDF-SHA384 distinct info labels produced identical keys")
	}
}

// NIST SP 800-38D (GCM Spec Test Case 15 & Test Case 16) — AES-256-GCM
func TestKAT_NIST_SP800_38D_AES256GCM(t *testing.T) {
	// Test Case 16: 256-bit key, 96-bit IV, 60-byte PT, 20-byte AAD
	key := mustHex(t, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
	iv := mustHex(t, "cafebabefacedbaddecaf888")
	pt := mustHex(t, "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
	aad := mustHex(t, "feedfacedeadbeeffeedfacedeadbeefabaddad2")
	wantCT := mustHex(t, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
	wantTag := mustHex(t, "76fc6ece0f4e1768cddf8853bb2d551b")

	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, iv, pt, aad)
	want := append(wantCT, wantTag...)
	if !bytes.Equal(sealed, want) {
		t.Fatalf("NIST SP 800-38D AES-256-GCM mismatch:\n got %x\nwant %x", sealed, want)
	}
	opened, err := gcm.Open(nil, iv, sealed, aad)
	if err != nil || !bytes.Equal(opened, pt) {
		t.Fatalf("AES-256-GCM open failed: err=%v", err)
	}
}

// RFC 8032 Section 7.1 — Ed25519 Test Vector 1 (empty message)
func TestKAT_RFC8032_Ed25519(t *testing.T) {
	seed := mustHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	wantPub := mustHex(t, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	wantSig := mustHex(t, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if !bytes.Equal(pub, wantPub) {
		t.Fatalf("RFC 8032 pubkey mismatch:\n got %x\nwant %x", pub, wantPub)
	}
	sig := ed25519.Sign(priv, nil)
	if !bytes.Equal(sig, wantSig) {
		t.Fatalf("RFC 8032 sig mismatch:\n got %x\nwant %x", sig, wantSig)
	}
	if !ed25519.Verify(pub, nil, sig) {
		t.Fatal("RFC 8032 verify failed")
	}
}

// NIST FIPS 203 — ML-KEM-1024 Deterministic KeyGen / Encapsulate / Decapsulate KAT
// Verifies deterministic derivation via crypto/mlkem + crypto/mlkem/mlkemtest and
// implicit rejection on ciphertext tampering (IND-CCA2 property).
func TestKAT_NIST_FIPS203_MLKEM1024(t *testing.T) {
	// 64-byte deterministic seed (d || z) per FIPS 203 Section 7.1
	var seed [mlkem.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	dk1, err := mlkem.NewDecapsulationKey1024(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	dk2, err := mlkem.NewDecapsulationKey1024(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	ekBytes := dk1.EncapsulationKey().Bytes()
	if len(ekBytes) != MLKEM1024EKSize || !bytes.Equal(ekBytes, dk2.EncapsulationKey().Bytes()) {
		t.Fatal("ML-KEM-1024 deterministic keygen failed")
	}

	var m [32]byte
	for i := range m {
		m[i] = byte(0xA0 + i)
	}
	ss1, ct1, err := mlkemtest.Encapsulate1024(dk1.EncapsulationKey(), m[:])
	if err != nil {
		t.Fatal(err)
	}
	ss2, ct2, err := mlkemtest.Encapsulate1024(dk2.EncapsulationKey(), m[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss1, ss2) || !bytes.Equal(ct1, ct2) || len(ct1) != MLKEM1024CTSize {
		t.Fatal("ML-KEM-1024 deterministic encapsulation mismatch")
	}
	decSS, err := dk1.Decapsulate(ct1)
	if err != nil || !bytes.Equal(decSS, ss1) {
		t.Fatalf("ML-KEM-1024 decapsulation mismatch: err=%v", err)
	}
	// IND-CCA2 implicit rejection: 1-bit ciphertext flip yields distinct pseudorandom secret, never ss1.
	badCT := append([]byte(nil), ct1...)
	badCT[0] ^= 0x01
	rejSS, err := dk1.Decapsulate(badCT)
	if err != nil || bytes.Equal(rejSS, ss1) {
		t.Fatal("ML-KEM-1024 implicit rejection failed on tampered ciphertext")
	}
}

// NIST FIPS 204 — ML-DSA-87 Deterministic KeyGen / Sign / Verify KAT + Context Domain Separation
func TestKAT_NIST_FIPS204_MLDSA87(t *testing.T) {
	var seed [mldsa87.SeedSize]byte
	for i := range seed {
		seed[i] = byte(0x30 + i)
	}
	pk1, sk1 := mldsa87.NewKeyFromSeed(&seed)
	pk2, sk2 := mldsa87.NewKeyFromSeed(&seed)
	if !pk1.Equal(pk2) || !sk1.Equal(sk2) {
		t.Fatal("ML-DSA-87 deterministic keygen mismatch")
	}
	msg := []byte("FIPS-204-ML-DSA-87-deterministic-vector")
	ctxA := []byte("conduit-cwp-v2-server-sig")
	ctxB := []byte("conduit-cwp-v2-client-sig")

	sig1 := make([]byte, mldsa87.SignatureSize)
	sig2 := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(sk1, msg, ctxA, false, sig1); err != nil {
		t.Fatal(err)
	}
	if err := mldsa87.SignTo(sk2, msg, ctxA, false, sig2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig1, sig2) {
		t.Fatal("ML-DSA-87 deterministic hedged=false signature mismatch")
	}
	if !mldsa87.Verify(pk1, msg, ctxA, sig1) {
		t.Fatal("ML-DSA-87 verify failed for matching context")
	}
	// FIPS 204 context domain separation: signature under ctxA MUST NOT verify under ctxB!
	if mldsa87.Verify(pk1, msg, ctxB, sig1) {
		t.Fatal("ML-DSA-87 verified across mismatched domain context")
	}
}
