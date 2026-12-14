package storage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/model"
)

var (
	secretBoxMagicV1 = [5]byte{'C', 'E', 'N', 'C', 0x01} // Direct KEK-encrypted blob (legacy read-compatible)
	secretBoxMagicV2 = [5]byte{'C', 'E', 'N', 'C', 0x02} // Envelope KEK->DEK encrypted blob (magic(5)||dekID(4)||nonce(12)||ct||tag(16))
)

const (
	secretBoxNonceSize = 12
	secretBoxTagSize   = 16
	secretBoxV1MinSize = len(secretBoxMagicV1) + secretBoxNonceSize + secretBoxTagSize
	secretBoxV2MinSize = len(secretBoxMagicV2) + 4 + secretBoxNonceSize + secretBoxTagSize
)

type wrappedDEKRecord struct {
	ID         uint32    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	WrappedKey []byte    `json:"wrapped_key"` // CENC v1 blob wrapped under KEK (StorageMasterKey)
}

type dekRingDisk struct {
	Version   int                `json:"version"`
	ActiveDEK uint32             `json:"active_dek"`
	DEKs      []wrappedDEKRecord `json:"deks"`
}

type dekEntry struct {
	id        uint32
	createdAt time.Time
	rawKey    []byte
	aead      cipher.AEAD
}

// SecretBox provides optional AES-256-GCM envelope encryption at rest (KEK -> DEK) for
// sensitive persisted material (server keys, session ResumePSK, listener TLS private keys).
//
// Blobs written use CENC v2 envelope framing so rotating the operator's master key (KEK)
// only re-wraps the small dek.ring file in O(1) time without rewriting WAL/snapshots,
// while full DEK rotation re-seals all records cleanly during atomic compaction.
// Legacy CENC v1 blobs remain seamlessly readable. When disabled (nil), Open still fails
// closed with model.ErrKeyRequired on any encrypted blob or existing dek.ring.
type SecretBox struct {
	mu           sync.RWMutex
	ringPath     string
	disableFSync bool
	kekRaw       []byte
	kekAEAD      cipher.AEAD
	activeDEK    uint32
	deks         map[uint32]*dekEntry
}

// NewSecretBox constructs a standalone in-memory SecretBox (for tests or direct callers
// without a data directory). Use OpenSecretBox for persistent dek.ring envelope storage.
func NewSecretBox(masterKey []byte) (*SecretBox, error) {
	return OpenSecretBox("", masterKey, true)
}

// OpenSecretBox loads or initializes persistent envelope encryption (dek.ring) in dataDir.
func OpenSecretBox(dataDir string, masterKey []byte, disableFSync bool) (*SecretBox, error) {
	ringPath := ""
	if dataDir != "" {
		ringPath = filepath.Join(dataDir, "dek.ring")
	}

	if len(masterKey) == 0 {
		// Fail closed if dek.ring already exists on disk!
		if ringPath != "" {
			if _, err := os.Stat(ringPath); err == nil {
				return nil, fmt.Errorf("%w: encrypted dek.ring present; StorageMasterKey is required", model.ErrKeyRequired)
			}
		}
		return nil, nil
	}
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("%w: storage master key must be exactly 32 bytes (got %d)", model.ErrInvalidArgument, len(masterKey))
	}

	kekCopy := append([]byte(nil), masterKey...)
	kekAEAD, err := newAESGCM(kekCopy)
	if err != nil {
		ZeroBytes(kekCopy)
		return nil, err
	}

	box := &SecretBox{
		ringPath:     ringPath,
		disableFSync: disableFSync,
		kekRaw:       kekCopy,
		kekAEAD:      kekAEAD,
		deks:         make(map[uint32]*dekEntry),
	}

	if ringPath != "" {
		raw, err := os.ReadFile(ringPath)
		if err == nil {
			var disk dekRingDisk
			if uErr := json.Unmarshal(raw, &disk); uErr != nil {
				box.Close()
				return nil, fmt.Errorf("%w: corrupt dek.ring: %v", model.ErrCorruptStorage, uErr)
			}
			if len(disk.DEKs) == 0 || disk.ActiveDEK == 0 {
				box.Close()
				return nil, fmt.Errorf("%w: empty dek.ring", model.ErrCorruptStorage)
			}
			for _, rec := range disk.DEKs {
				dekPlain, oErr := openV1(kekAEAD, kekAAD(rec.ID), rec.WrappedKey)
				if oErr != nil || len(dekPlain) != 32 {
					ZeroBytes(dekPlain)
					box.Close()
					return nil, fmt.Errorf("%w: failed unwrapping DEK %d (wrong StorageMasterKey or tampered)", model.ErrKeyRequired, rec.ID)
				}
				aead, aErr := newAESGCM(dekPlain)
				if aErr != nil {
					ZeroBytes(dekPlain)
					box.Close()
					return nil, aErr
				}
				box.deks[rec.ID] = &dekEntry{
					id:        rec.ID,
					createdAt: rec.CreatedAt,
					rawKey:    dekPlain,
					aead:      aead,
				}
			}
			if _, ok := box.deks[disk.ActiveDEK]; !ok {
				box.Close()
				return nil, fmt.Errorf("%w: active DEK %d missing from dek.ring", model.ErrCorruptStorage, disk.ActiveDEK)
			}
			box.activeDEK = disk.ActiveDEK
			return box, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			box.Close()
			return nil, err
		}
	}

	// Initialize fresh DEK #1.
	if _, err := box.addDEKLocked(); err != nil {
		box.Close()
		return nil, err
	}
	return box, nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func kekAAD(dekID uint32) []byte {
	return []byte(fmt.Sprintf("conduit-kek-v2|%d", dekID))
}

func secretBoxV1AAD(purpose, objectID string) []byte {
	return []byte("conduit-at-rest-v2|" + purpose + "|" + objectID)
}

func secretBoxV2AAD(purpose, objectID string, dekID uint32) []byte {
	return []byte(fmt.Sprintf("conduit-at-rest-v2|%s|%s|%d", purpose, objectID, dekID))
}

func sealV1(aead cipher.AEAD, aad, plaintext []byte) ([]byte, error) {
	var nonce [secretBoxNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(secretBoxMagicV1)+secretBoxNonceSize+len(plaintext)+secretBoxTagSize)
	out = append(out, secretBoxMagicV1[:]...)
	out = append(out, nonce[:]...)
	out = aead.Seal(out, nonce[:], plaintext, aad)
	return out, nil
}

func openV1(aead cipher.AEAD, aad, blob []byte) ([]byte, error) {
	if len(blob) < secretBoxV1MinSize || !bytes.Equal(blob[:len(secretBoxMagicV1)], secretBoxMagicV1[:]) {
		return nil, model.ErrCorruptStorage
	}
	nonce := blob[len(secretBoxMagicV1) : len(secretBoxMagicV1)+secretBoxNonceSize]
	ct := blob[len(secretBoxMagicV1)+secretBoxNonceSize:]
	return aead.Open(nil, nonce, ct, aad)
}

func (b *SecretBox) persistRingLocked() error {
	if b.ringPath == "" {
		return nil
	}
	ids := make([]uint32, 0, len(b.deks))
	for id := range b.deks {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	disk := dekRingDisk{
		Version:   2,
		ActiveDEK: b.activeDEK,
		DEKs:      make([]wrappedDEKRecord, 0, len(ids)),
	}
	for _, id := range ids {
		e := b.deks[id]
		wrapped, err := sealV1(b.kekAEAD, kekAAD(id), e.rawKey)
		if err != nil {
			return err
		}
		disk.DEKs = append(disk.DEKs, wrappedDEKRecord{
			ID:         id,
			CreatedAt:  e.createdAt,
			WrappedKey: wrapped,
		})
	}
	raw, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(b.ringPath, raw, b.disableFSync)
}

func (b *SecretBox) addDEKLocked() (uint32, error) {
	var maxID uint32
	for id := range b.deks {
		if id > maxID {
			maxID = id
		}
	}
	nextID := maxID + 1
	rawKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, rawKey); err != nil {
		return 0, err
	}
	aead, err := newAESGCM(rawKey)
	if err != nil {
		ZeroBytes(rawKey)
		return 0, err
	}
	b.deks[nextID] = &dekEntry{
		id:        nextID,
		createdAt: time.Now().UTC(),
		rawKey:    rawKey,
		aead:      aead,
	}
	prevActive := b.activeDEK
	b.activeDEK = nextID
	if err := b.persistRingLocked(); err != nil {
		ZeroBytes(rawKey)
		delete(b.deks, nextID)
		b.activeDEK = prevActive
		return 0, err
	}
	return nextID, nil
}

// ActiveDEKID returns the currently active DEK generation (0 if encryption is disabled).
func (b *SecretBox) ActiveDEKID() uint32 {
	if b == nil {
		return 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.activeDEK
}

// RotateKEK atomically re-wraps all DEKs in dek.ring under a new 32-byte master key (O(1)).
func (b *SecretBox) RotateKEK(newMasterKey []byte) error {
	if b == nil {
		return fmt.Errorf("%w: storage encryption is not enabled", model.ErrInvalidArgument)
	}
	if len(newMasterKey) != 32 {
		return fmt.Errorf("%w: new master key must be exactly 32 bytes", model.ErrInvalidArgument)
	}
	newCopy := append([]byte(nil), newMasterKey...)
	newAEAD, err := newAESGCM(newCopy)
	if err != nil {
		ZeroBytes(newCopy)
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	oldRaw := b.kekRaw
	oldAEAD := b.kekAEAD
	b.kekRaw = newCopy
	b.kekAEAD = newAEAD
	if err := b.persistRingLocked(); err != nil {
		b.kekRaw = oldRaw
		b.kekAEAD = oldAEAD
		ZeroBytes(newCopy)
		return err
	}
	ZeroBytes(oldRaw)
	return nil
}

// AddDEK generates and persists a new active DEK generation while keeping older DEKs
// available for decrypting pre-compaction data until PruneOldDEKs is called.
func (b *SecretBox) AddDEK() (uint32, error) {
	if b == nil {
		return 0, fmt.Errorf("%w: storage encryption is not enabled", model.ErrInvalidArgument)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.addDEKLocked()
}

// PruneOldDEKs zeroes and removes all DEKs except the currently active generation.
func (b *SecretBox) PruneOldDEKs() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var dropped []*dekEntry
	for id, e := range b.deks {
		if id != b.activeDEK {
			dropped = append(dropped, e)
			delete(b.deks, id)
		}
	}
	if len(dropped) == 0 {
		return nil
	}
	if err := b.persistRingLocked(); err != nil {
		for _, e := range dropped {
			b.deks[e.id] = e
		}
		return err
	}
	for _, e := range dropped {
		ZeroBytes(e.rawKey)
	}
	return nil
}

func (b *SecretBox) Enabled() bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.activeDEK != 0 && b.deks[b.activeDEK] != nil
}

func (b *SecretBox) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ZeroBytes(b.kekRaw)
	b.kekRaw = nil
	b.kekAEAD = nil
	for id, e := range b.deks {
		ZeroBytes(e.rawKey)
		delete(b.deks, id)
	}
	b.activeDEK = 0
}

func IsEncryptedBlob(blob []byte) bool {
	if len(blob) >= secretBoxV2MinSize && bytes.Equal(blob[:len(secretBoxMagicV2)], secretBoxMagicV2[:]) {
		return true
	}
	return len(blob) >= secretBoxV1MinSize && bytes.Equal(blob[:len(secretBoxMagicV1)], secretBoxMagicV1[:])
}

// Seal encrypts plaintext under the active DEK using CENC v2 envelope framing.
// If b is nil (encryption disabled), returns a defensive copy of plaintext.
func (b *SecretBox) Seal(purpose, objectID string, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, nil
	}
	if b == nil {
		return append([]byte(nil), plaintext...), nil
	}
	b.mu.RLock()
	dekID := b.activeDEK
	entry := b.deks[dekID]
	b.mu.RUnlock()
	if entry == nil || entry.aead == nil {
		return append([]byte(nil), plaintext...), nil
	}

	var nonce [secretBoxNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, len(secretBoxMagicV2)+4+secretBoxNonceSize, len(secretBoxMagicV2)+4+secretBoxNonceSize+len(plaintext)+secretBoxTagSize)
	copy(out[:len(secretBoxMagicV2)], secretBoxMagicV2[:])
	binary.BigEndian.PutUint32(out[len(secretBoxMagicV2):len(secretBoxMagicV2)+4], dekID)
	copy(out[len(secretBoxMagicV2)+4:], nonce[:])
	out = entry.aead.Seal(out, nonce[:], plaintext, secretBoxV2AAD(purpose, objectID, dekID))
	return out, nil
}

// Open decrypts a CENC v2 or legacy CENC v1 blob. Fails closed with model.ErrKeyRequired
// when the blob is encrypted and b is nil or lacks the matching key.
func (b *SecretBox) Open(purpose, objectID string, blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	if !IsEncryptedBlob(blob) {
		return append([]byte(nil), blob...), nil
	}
	if b == nil {
		return nil, fmt.Errorf("%w: encrypted %s (%s) requires StorageMasterKey", model.ErrKeyRequired, purpose, objectID)
	}

	// CENC v2 envelope blob
	if len(blob) >= secretBoxV2MinSize && bytes.Equal(blob[:len(secretBoxMagicV2)], secretBoxMagicV2[:]) {
		dekID := binary.BigEndian.Uint32(blob[len(secretBoxMagicV2) : len(secretBoxMagicV2)+4])
		nonce := blob[len(secretBoxMagicV2)+4 : len(secretBoxMagicV2)+4+secretBoxNonceSize]
		ct := blob[len(secretBoxMagicV2)+4+secretBoxNonceSize:]
		b.mu.RLock()
		entry := b.deks[dekID]
		b.mu.RUnlock()
		if entry == nil || entry.aead == nil {
			return nil, fmt.Errorf("%w: DEK %d unavailable for %s (%s)", model.ErrKeyRequired, dekID, purpose, objectID)
		}
		plain, err := entry.aead.Open(nil, nonce, ct, secretBoxV2AAD(purpose, objectID, dekID))
		if err != nil {
			return nil, fmt.Errorf("%w: decrypting %s (%s) failed (wrong key or tampered)", model.ErrKeyRequired, purpose, objectID)
		}
		return plain, nil
	}

	// Legacy CENC v1 direct-KEK blob
	b.mu.RLock()
	kekAEAD := b.kekAEAD
	b.mu.RUnlock()
	if kekAEAD == nil {
		return nil, fmt.Errorf("%w: encrypted %s (%s) requires StorageMasterKey", model.ErrKeyRequired, purpose, objectID)
	}
	plain, err := openV1(kekAEAD, secretBoxV1AAD(purpose, objectID), blob)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypting legacy %s (%s) failed (wrong key or tampered)", model.ErrKeyRequired, purpose, objectID)
	}
	return plain, nil
}

// ZeroBytes overwrites a byte slice with zeroes on a best-effort basis.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
