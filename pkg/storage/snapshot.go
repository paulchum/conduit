package storage

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

var snapshotMagic = [8]byte{'C', 'S', 'N', 'P', 0x00, 0x02, 0x00, 0x00}

const (
	snapshotHeaderSize = 20 // magic(8) + lastLSN(8) + payloadLen(4)
	snapshotDigestSize = 48 // SHA-384
)

type SnapshotData struct {
	Tenants           []model.Tenant        `json:"tenants"`
	Clients           []model.ClientRecord  `json:"clients"`
	Listeners         []model.ListenerGrant `json:"listeners"`
	Sessions          []model.SessionRecord `json:"sessions"`
	Tasks             []model.TaskRecord    `json:"tasks"`
	PrunedTasks       map[string]string     `json:"pruned_tasks,omitempty"` // taskID -> sessionID
	ReplayEntries     []model.ReplayEntry   `json:"replay_entries"`
	AuditRecords      []model.AuditRecord   `json:"audit_records"`
	AuditBaseSeq      uint64                `json:"audit_base_seq"`
	AuditBasePrevHash string                `json:"audit_base_prev_hash"`
	AuditLastSeq      uint64                `json:"audit_last_seq"`
	AuditLastHash     string                `json:"audit_last_hash"`
}

// WriteSnapshot atomically persists a SHA-384 verified snapshot file via tmp + fsync + rename + dir sync.
func WriteSnapshot(path string, lastLSN uint64, data SnapshotData, disableFSync bool) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var hdr [snapshotHeaderSize]byte
	copy(hdr[0:8], snapshotMagic[:])
	binary.BigEndian.PutUint64(hdr[8:16], lastLSN)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(payload)))

	h := sha512.New384()
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(payload)
	digest := h.Sum(nil)

	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(hdr[:]); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := f.Write(digest); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if !disableFSync {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if !disableFSync {
		_ = syncDir(filepath.Dir(path))
	}
	return nil
}

// LoadSnapshot loads and verifies a v2 SHA-384 snapshot if present; returns (0, empty, false, nil) if absent.
func LoadSnapshot(path string) (uint64, SnapshotData, bool, error) {
	var data SnapshotData
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, data, false, nil
		}
		return 0, data, false, err
	}
	if len(raw) < snapshotHeaderSize+snapshotDigestSize {
		return 0, data, false, fmt.Errorf("%w: truncated snapshot", model.ErrCorruptStorage)
	}
	if !bytes.Equal(raw[0:8], snapshotMagic[:]) {
		return 0, data, false, fmt.Errorf("%w: invalid snapshot magic/version", model.ErrCorruptStorage)
	}
	lastLSN := binary.BigEndian.Uint64(raw[8:16])
	pLen := binary.BigEndian.Uint32(raw[16:20])
	if int(pLen)+snapshotHeaderSize+snapshotDigestSize != len(raw) {
		return 0, data, false, fmt.Errorf("%w: snapshot length mismatch", model.ErrCorruptStorage)
	}
	payload := raw[snapshotHeaderSize : snapshotHeaderSize+int(pLen)]
	wantDigest := raw[snapshotHeaderSize+int(pLen):]
	h := sha512.New384()
	_, _ = h.Write(raw[:snapshotHeaderSize+int(pLen)])
	gotDigest := h.Sum(nil)
	if !bytes.Equal(gotDigest, wantDigest) {
		return 0, data, false, fmt.Errorf("%w: snapshot SHA-384 digest mismatch", model.ErrCorruptStorage)
	}
	if err := json.Unmarshal(payload, &data); err != nil {
		return 0, data, false, fmt.Errorf("%w: decoding snapshot JSON: %v", model.ErrCorruptStorage, err)
	}
	return lastLSN, data, true, nil
}

// LoadOrCreateServerKey loads the server's durable composite ML-DSA-87 + Ed25519 identity
// keypair (decrypting via SecretBox if encrypted) or generates and atomically persists one.
func LoadOrCreateServerKey(path string, box *SecretBox, disableFSync bool) (protocol.IdentityPublicKey, protocol.IdentityPrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		plain, decErr := box.Open("server_key", "primary", raw)
		if decErr != nil {
			return protocol.IdentityPublicKey{}, protocol.IdentityPrivateKey{}, decErr
		}
		priv, parseErr := protocol.ParseIdentityPrivateKey(plain)
		ZeroBytes(plain)
		if parseErr != nil {
			return protocol.IdentityPublicKey{}, protocol.IdentityPrivateKey{}, fmt.Errorf("%w: invalid server identity key: %v", model.ErrCorruptStorage, parseErr)
		}
		return priv.Public(), priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return protocol.IdentityPublicKey{}, protocol.IdentityPrivateKey{}, err
	}

	pub, priv, err := protocol.GenerateIdentityKey()
	if err != nil {
		return protocol.IdentityPublicKey{}, protocol.IdentityPrivateKey{}, err
	}
	privBytes := priv.Bytes()
	diskBytes, err := box.Seal("server_key", "primary", privBytes)
	ZeroBytes(privBytes)
	if err != nil {
		return protocol.IdentityPublicKey{}, protocol.IdentityPrivateKey{}, err
	}
	if err := atomicWriteFile(path, diskBytes, disableFSync); err != nil {
		return protocol.IdentityPublicKey{}, protocol.IdentityPrivateKey{}, err
	}
	return pub, priv, nil
}

func atomicWriteFile(path string, data []byte, disableFSync bool) error {
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if !disableFSync {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if !disableFSync {
		_ = syncDir(filepath.Dir(path))
	}
	return nil
}
