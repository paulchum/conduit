package storage

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

type keyringEntryDisk struct {
	KeyID       string               `json:"key_id"`
	State       model.ServerKeyState `json:"state"`
	CreatedAt   time.Time            `json:"created_at"`
	ActivatedAt *time.Time           `json:"activated_at,omitempty"`
	RetiredAt   *time.Time           `json:"retired_at,omitempty"`
	PublicKey   []byte               `json:"public_key"`
	PrivateKey  []byte               `json:"private_key,omitempty"` // SecretBox-sealed when enabled
}

type keyringDisk struct {
	Version    int                `json:"version"`
	ActiveID   string             `json:"active_id"`
	Keys       []keyringEntryDisk `json:"keys"`
	Transition []byte             `json:"transition,omitempty"` // Encoded protocol.KeyTransitionPayload
}

type keyringEntry struct {
	KeyID       string
	KeyIDBin    [protocol.KeyIDSize]byte
	State       model.ServerKeyState
	CreatedAt   time.Time
	ActivatedAt *time.Time
	RetiredAt   *time.Time
	Pub         protocol.IdentityPublicKey
	Priv        *protocol.IdentityPrivateKey // nil when state == ServerKeyPublicOnly
}

type serverKeyring struct {
	path         string
	disableFSync bool
	activeID     string
	entries      map[string]*keyringEntry
	order        []string
	transition   *protocol.KeyTransitionPayload
}

func openOrCreateKeyring(dataDir string, box *SecretBox, now time.Time, disableFSync bool) (*serverKeyring, error) {
	ringPath := filepath.Join(dataDir, "keys.ring")
	kr := &serverKeyring{
		path:         ringPath,
		disableFSync: disableFSync,
		entries:      make(map[string]*keyringEntry),
	}

	raw, err := os.ReadFile(ringPath)
	if err == nil {
		var disk keyringDisk
		if uErr := json.Unmarshal(raw, &disk); uErr != nil {
			return nil, fmt.Errorf("%w: corrupt keys.ring: %v", model.ErrCorruptStorage, uErr)
		}
		for _, rec := range disk.Keys {
			pub, pErr := protocol.ParseIdentityPublicKey(rec.PublicKey)
			if pErr != nil {
				return nil, fmt.Errorf("%w: invalid public key in keys.ring (%s): %v", model.ErrCorruptStorage, rec.KeyID, pErr)
			}
			idBin := protocol.ServerKeyID(pub)
			idHex := hex.EncodeToString(idBin[:])
			if rec.KeyID != idHex {
				return nil, fmt.Errorf("%w: key_id mismatch in keys.ring (%s != %s)", model.ErrCorruptStorage, rec.KeyID, idHex)
			}
			entry := &keyringEntry{
				KeyID:       idHex,
				KeyIDBin:    idBin,
				State:       rec.State,
				CreatedAt:   rec.CreatedAt,
				ActivatedAt: rec.ActivatedAt,
				RetiredAt:   rec.RetiredAt,
				Pub:         pub,
			}
			if len(rec.PrivateKey) > 0 {
				plain, decErr := box.Open("server_key", idHex, rec.PrivateKey)
				if decErr != nil {
					kr.Zero()
					return nil, decErr
				}
				priv, parseErr := protocol.ParseIdentityPrivateKey(plain)
				ZeroBytes(plain)
				if parseErr != nil {
					kr.Zero()
					return nil, fmt.Errorf("%w: invalid private key in keys.ring (%s): %v", model.ErrCorruptStorage, idHex, parseErr)
				}
				entry.Priv = &priv
			}
			kr.entries[idHex] = entry
			kr.order = append(kr.order, idHex)
		}
		if len(disk.Transition) > 0 {
			kt, tErr := protocol.DecodeKeyTransitionPayload(disk.Transition)
			if tErr != nil {
				kr.Zero()
				return nil, fmt.Errorf("%w: corrupt key transition in keys.ring: %v", model.ErrCorruptStorage, tErr)
			}
			kr.transition = &kt
		}
		active := kr.entries[disk.ActiveID]
		if active == nil || active.Priv == nil || active.State != model.ServerKeyActive {
			kr.Zero()
			return nil, fmt.Errorf("%w: keys.ring missing active signing key %q", model.ErrCorruptStorage, disk.ActiveID)
		}
		kr.activeID = disk.ActiveID
		return kr, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// Migrate legacy server.key seamlessly if present, or generate fresh initial key #1.
	legacyPath := filepath.Join(dataDir, "server.key")
	pub, priv, err := LoadOrCreateServerKey(legacyPath, box, disableFSync)
	if err != nil {
		return nil, err
	}
	idBin := protocol.ServerKeyID(pub)
	idHex := hex.EncodeToString(idBin[:])
	actAt := now.UTC()
	privCopy := priv
	kr.entries[idHex] = &keyringEntry{
		KeyID:       idHex,
		KeyIDBin:    idBin,
		State:       model.ServerKeyActive,
		CreatedAt:   actAt,
		ActivatedAt: &actAt,
		Pub:         pub,
		Priv:        &privCopy,
	}
	kr.order = []string{idHex}
	kr.activeID = idHex
	if err := kr.persist(box); err != nil {
		kr.Zero()
		return nil, err
	}
	return kr, nil
}

func (kr *serverKeyring) persist(box *SecretBox) error {
	disk := keyringDisk{
		Version:  2,
		ActiveID: kr.activeID,
		Keys:     make([]keyringEntryDisk, 0, len(kr.order)),
	}
	for _, id := range kr.order {
		e := kr.entries[id]
		if e == nil {
			continue
		}
		rec := keyringEntryDisk{
			KeyID:       e.KeyID,
			State:       e.State,
			CreatedAt:   e.CreatedAt,
			ActivatedAt: e.ActivatedAt,
			RetiredAt:   e.RetiredAt,
			PublicKey:   e.Pub.Bytes(),
		}
		if e.Priv != nil && e.State != model.ServerKeyPublicOnly {
			privBytes := e.Priv.Bytes()
			sealed, err := box.Seal("server_key", e.KeyID, privBytes)
			ZeroBytes(privBytes)
			if err != nil {
				return err
			}
			rec.PrivateKey = sealed
		}
		disk.Keys = append(disk.Keys, rec)
	}
	if kr.transition != nil {
		disk.Transition = kr.transition.Encode()
	}
	raw, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(kr.path, raw, kr.disableFSync)
}

func (kr *serverKeyring) Zero() {
	if kr == nil {
		return
	}
	for _, e := range kr.entries {
		if e.Priv != nil {
			e.Priv.Zero()
		}
	}
}

func (kr *serverKeyring) Active() (protocol.IdentityPublicKey, protocol.IdentityPrivateKey, [protocol.KeyIDSize]byte) {
	e := kr.entries[kr.activeID]
	return e.Pub, *e.Priv, e.KeyIDBin
}

func (kr *serverKeyring) SigningKey(preferred *[protocol.KeyIDSize]byte) (protocol.IdentityPublicKey, protocol.IdentityPrivateKey, [protocol.KeyIDSize]byte) {
	if preferred != nil {
		idHex := hex.EncodeToString(preferred[:])
		if e := kr.entries[idHex]; e != nil && e.Priv != nil && (e.State == model.ServerKeyActive || e.State == model.ServerKeyVerifyOnly) {
			return e.Pub, *e.Priv, e.KeyIDBin
		}
	}
	return kr.Active()
}

func (kr *serverKeyring) PublicKeyByID(keyIDHex string) (protocol.IdentityPublicKey, bool) {
	e := kr.entries[keyIDHex]
	if e == nil {
		return protocol.IdentityPublicKey{}, false
	}
	return e.Pub, true
}

func (kr *serverKeyring) Transition() (*protocol.KeyTransitionPayload, bool) {
	if kr == nil || kr.transition == nil {
		return nil, false
	}
	cp := *kr.transition
	return &cp, true
}

func (e *keyringEntry) view() model.ServerKeyView {
	return model.ServerKeyView{
		KeyID:           e.KeyID,
		State:           e.State,
		PublicKeyBase64: base64.StdEncoding.EncodeToString(e.Pub.Bytes()),
		HasPrivateKey:   e.Priv != nil && e.State != model.ServerKeyPublicOnly,
		CreatedAt:       e.CreatedAt,
		ActivatedAt:     e.ActivatedAt,
		RetiredAt:       e.RetiredAt,
	}
}

func (kr *serverKeyring) List() []model.ServerKeyView {
	out := make([]model.ServerKeyView, 0, len(kr.order))
	for _, id := range kr.order {
		if e := kr.entries[id]; e != nil {
			out = append(out, e.view())
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// --- Store Keyring & Storage Rekey Methods ---

func (s *Store) ServerPublicKey() protocol.IdentityPublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pub, _, _ := s.keyring.Active()
	return pub
}

func (s *Store) ServerPrivateKey() protocol.IdentityPrivateKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, priv, _ := s.keyring.Active()
	return priv
}

func (s *Store) ServerSigningKey(preferred *[protocol.KeyIDSize]byte) (protocol.IdentityPublicKey, protocol.IdentityPrivateKey, [protocol.KeyIDSize]byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyring.SigningKey(preferred)
}

func (s *Store) ServerPublicKeyByID(keyIDHex string) (protocol.IdentityPublicKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyring.PublicKeyByID(keyIDHex)
}

func (s *Store) ActiveKeyTransition() (*protocol.KeyTransitionPayload, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyring.Transition()
}

func (s *Store) ListServerKeys() []model.ServerKeyView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyring.List()
}

// StageServerKey generates a new composite PQ key in pending state and signs an in-band
// KeyTransition attestation with the current active server key so connected clients can pre-pin it.
func (s *Store) StageServerKey(actor string) (model.ServerKeyView, error) {
	pub, priv, err := protocol.GenerateIdentityKey()
	if err != nil {
		return model.ServerKeyView{}, err
	}
	idBin := protocol.ServerKeyID(pub)
	idHex := hex.EncodeToString(idBin[:])

	s.mu.Lock()
	now := s.nowFunc().UTC()
	_, activePriv, oldIDBin := s.keyring.Active()
	kt, err := protocol.SignKeyTransition(activePriv, pub, now.Unix())
	if err != nil {
		priv.Zero()
		s.mu.Unlock()
		return model.ServerKeyView{}, err
	}
	privCopy := priv
	entry := &keyringEntry{
		KeyID:     idHex,
		KeyIDBin:  idBin,
		State:     model.ServerKeyPending,
		CreatedAt: now,
		Pub:       pub,
		Priv:      &privCopy,
	}
	prevTransition := s.keyring.transition
	s.keyring.entries[idHex] = entry
	s.keyring.order = append(s.keyring.order, idHex)
	s.keyring.transition = &kt
	if err := s.keyring.persist(s.secretBox); err != nil {
		delete(s.keyring.entries, idHex)
		s.keyring.order = s.keyring.order[:len(s.keyring.order)-1]
		s.keyring.transition = prevTransition
		privCopy.Zero()
		s.mu.Unlock()
		return model.ServerKeyView{}, err
	}
	view := entry.view()
	_, cp := s.appendAuditLocked("", actor, "server.key.stage", "server_key", idHex, "ok", "", "", map[string]string{
		"old_key_id": hex.EncodeToString(oldIDBin[:]),
		"new_key_id": idHex,
	})
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return view, nil
}

// PromoteServerKey promotes a pending server key to active, demotes the prior active key to
// verify_only (grace window), persists keys.ring atomically, and emits a cross-signed audit
// bridge checkpoint so historical audit anchors verify seamlessly across the rotation boundary.
func (s *Store) PromoteServerKey(keyID, actor string) (model.ServerKeyView, *model.AuditCheckpoint, error) {
	s.mu.Lock()
	target := s.keyring.entries[keyID]
	if target == nil {
		s.mu.Unlock()
		return model.ServerKeyView{}, nil, fmt.Errorf("%w: server key %q", model.ErrNotFound, keyID)
	}
	if target.State == model.ServerKeyActive {
		view := target.view()
		s.mu.Unlock()
		return view, nil, nil
	}
	if target.State != model.ServerKeyPending || target.Priv == nil {
		s.mu.Unlock()
		return model.ServerKeyView{}, nil, fmt.Errorf("%w: server key %q is %s (must be pending)", model.ErrInvalidArgument, keyID, target.State)
	}

	oldEntry := s.keyring.entries[s.keyring.activeID]
	now := s.nowFunc().UTC()

	// Ensure a valid KeyTransition signed by oldEntry -> target exists for grace-window clients.
	kt, err := protocol.SignKeyTransition(*oldEntry.Priv, target.Pub, now.Unix())
	if err != nil {
		s.mu.Unlock()
		return model.ServerKeyView{}, nil, err
	}

	// 1. Append promotion audit record and sign bridge checkpoint under old active key first.
	_, _ = s.appendAuditLocked("", actor, "server.key.promote", "server_key", keyID, "ok", "", "", map[string]string{
		"old_key_id": oldEntry.KeyID,
		"new_key_id": target.KeyID,
	})
	oldBridgeCP, err := s.writeAuditAnchorLocked()
	if err != nil {
		s.mu.Unlock()
		return model.ServerKeyView{}, nil, err
	}

	// 2. Flip active -> verify_only and pending -> active, persist keys.ring atomically.
	oldEntry.State = model.ServerKeyVerifyOnly
	target.State = model.ServerKeyActive
	actAt := now
	target.ActivatedAt = &actAt
	prevActive := s.keyring.activeID
	prevTransition := s.keyring.transition
	s.keyring.activeID = target.KeyID
	s.keyring.transition = &kt
	if err := s.keyring.persist(s.secretBox); err != nil {
		oldEntry.State = model.ServerKeyActive
		target.State = model.ServerKeyPending
		target.ActivatedAt = nil
		s.keyring.activeID = prevActive
		s.keyring.transition = prevTransition
		s.mu.Unlock()
		return model.ServerKeyView{}, nil, err
	}

	// 3. Sign new chain-head checkpoint under the newly active key.
	newCP, err := s.writeAuditAnchorLocked()
	view := target.view()
	s.mu.Unlock()

	s.dispatchAnchor(&oldBridgeCP)
	if err != nil {
		return view, nil, err
	}
	s.dispatchAnchor(&newCP)
	return view, &newCP, nil
}

// RetireServerKey zeroes and deletes the private key material of a non-active key while
// retaining its public key in keys.ring (public_only) so historical audit anchors verify forever.
func (s *Store) RetireServerKey(keyID, actor string) (model.ServerKeyView, error) {
	s.mu.Lock()
	target := s.keyring.entries[keyID]
	if target == nil {
		s.mu.Unlock()
		return model.ServerKeyView{}, fmt.Errorf("%w: server key %q", model.ErrNotFound, keyID)
	}
	if target.State == model.ServerKeyActive {
		s.mu.Unlock()
		return model.ServerKeyView{}, fmt.Errorf("%w: cannot retire currently active server key %q", model.ErrForbidden, keyID)
	}
	now := s.nowFunc().UTC()
	prevState := target.State
	prevPriv := target.Priv
	prevRetired := target.RetiredAt
	target.State = model.ServerKeyPublicOnly
	target.RetiredAt = &now
	target.Priv = nil
	if err := s.keyring.persist(s.secretBox); err != nil {
		target.State = prevState
		target.Priv = prevPriv
		target.RetiredAt = prevRetired
		s.mu.Unlock()
		return model.ServerKeyView{}, err
	}
	if prevPriv != nil {
		prevPriv.Zero()
	}
	view := target.view()
	_, cp := s.appendAuditLocked("", actor, "server.key.retire", "server_key", keyID, "ok", "", "", nil)
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return view, nil
}

// RekeyStorage rotates the KEK (StorageMasterKey) in O(1) by re-wrapping dek.ring and/or
// adds a new DEK generation, re-sealing keys.ring, snapshot.dat, and rotating wal.log atomically.
func (s *Store) RekeyStorage(newMasterKey []byte, rotateDEK bool, actor string) error {
	s.mu.Lock()
	if s.secretBox == nil || !s.secretBox.Enabled() {
		if len(newMasterKey) != 32 {
			s.mu.Unlock()
			return fmt.Errorf("%w: storage encryption is disabled; provide a 32-byte newMasterKey to enable", model.ErrInvalidArgument)
		}
		box, err := OpenSecretBox(s.dataDir, newMasterKey, s.disableFSync)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		s.secretBox = box
		rotateDEK = true // Must re-seal existing plaintext secrets under the newly enabled DEK.
	} else if len(newMasterKey) > 0 {
		if err := s.secretBox.RotateKEK(newMasterKey); err != nil {
			s.mu.Unlock()
			return err
		}
	}

	if rotateDEK {
		if _, err := s.secretBox.AddDEK(); err != nil {
			s.mu.Unlock()
			return err
		}
		if err := s.keyring.persist(s.secretBox); err != nil {
			s.mu.Unlock()
			return err
		}
		// Remove legacy plaintext/old-sealed server.key if still sitting around after keyring migration.
		_ = os.Remove(filepath.Join(s.dataDir, "server.key"))
		cp, err := s.compactLocked()
		if err != nil {
			s.mu.Unlock()
			return err
		}
		if err := s.secretBox.PruneOldDEKs(); err != nil {
			s.mu.Unlock()
			return err
		}
		_, auditCP := s.appendAuditLocked("", actor, "storage.rekey", "storage", "dek.ring", "ok", "", "", map[string]string{
			"active_dek": fmt.Sprintf("%d", s.secretBox.ActiveDEKID()),
			"kek_rotated": fmt.Sprintf("%v", len(newMasterKey) == 32),
		})
		s.mu.Unlock()
		s.dispatchAnchor(cp)
		s.dispatchAnchor(auditCP)
		return nil
	}

	_, cp := s.appendAuditLocked("", actor, "storage.rekey", "storage", "dek.ring", "ok", "", "", map[string]string{
		"active_dek":  fmt.Sprintf("%d", s.secretBox.ActiveDEKID()),
		"kek_rotated": fmt.Sprintf("%v", len(newMasterKey) == 32),
	})
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return nil
}
