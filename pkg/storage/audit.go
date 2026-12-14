package storage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

// genesisAuditHash is 48 zero bytes (96 hex chars) for SHA-384 audit chaining.
const (
	genesisAuditHash   = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	auditAnchorContext = "conduit-audit-anchor-v2"
)

// ComputeAuditHash computes the SHA-384 hash-chain link for one audit record.
func ComputeAuditHash(rec model.AuditRecord) string {
	h := sha512.New384()
	_, _ = fmt.Fprintf(h, "%s|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		rec.PrevHash,
		rec.Seq,
		rec.Timestamp.UTC().Format(time.RFC3339Nano),
		rec.TenantID,
		rec.Actor,
		rec.Action,
		rec.TargetType,
		rec.TargetID,
		rec.Outcome,
		rec.Reason,
		rec.RemoteAddr,
	)
	if len(rec.Metadata) > 0 {
		keys := make([]string, 0, len(rec.Metadata))
		for k := range rec.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, _ = fmt.Fprintf(h, "|%s=%s", k, rec.Metadata[k])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func auditCheckpointSignPayload(cp model.AuditCheckpoint) []byte {
	return []byte(fmt.Sprintf("v2|%s|%d|%s|%s",
		cp.ServerKeyID,
		cp.Seq,
		cp.Hash,
		cp.Timestamp.UTC().Format(time.RFC3339Nano),
	))
}

func serverKeyIDHex(pub protocol.IdentityPublicKey) string {
	id := protocol.ServerKeyID(pub)
	return hex.EncodeToString(id[:])
}

// VerifyAuditCheckpoint verifies a composite ML-DSA-87 + Ed25519 signature over an audit chain-head checkpoint.
func VerifyAuditCheckpoint(pub protocol.IdentityPublicKey, cp model.AuditCheckpoint) error {
	if cp.ServerKeyID != serverKeyIDHex(pub) {
		return fmt.Errorf("%w: audit checkpoint server_key_id mismatch", model.ErrCorruptStorage)
	}
	if cp.Seq == 0 && cp.Hash != genesisAuditHash {
		return fmt.Errorf("%w: audit checkpoint seq=0 must have genesis hash", model.ErrCorruptStorage)
	}
	if !protocol.VerifyComposite(pub, auditAnchorContext, auditCheckpointSignPayload(cp), cp.Signature) {
		return fmt.Errorf("%w: audit checkpoint composite PQ signature verification failed", model.ErrCorruptStorage)
	}
	return nil
}

type auditSegmentInfo struct {
	Path     string
	FirstSeq uint64
	LastSeq  uint64
}

func listAuditArchiveSegments(dataDir string) ([]auditSegmentInfo, error) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return nil, err
	}
	var segs []auditSegmentInfo
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "audit.") || !strings.HasSuffix(name, ".log") || name == "audit.log" {
			continue
		}
		mid := strings.TrimSuffix(strings.TrimPrefix(name, "audit."), ".log")
		parts := strings.Split(mid, "-")
		if len(parts) != 2 {
			continue
		}
		first, err1 := strconv.ParseUint(parts[0], 10, 64)
		last, err2 := strconv.ParseUint(parts[1], 10, 64)
		if err1 != nil || err2 != nil || first == 0 || last < first {
			continue
		}
		segs = append(segs, auditSegmentInfo{
			Path:     filepath.Join(dataDir, name),
			FirstSeq: first,
			LastSeq:  last,
		})
	}
	sort.Slice(segs, func(i, j int) bool {
		if segs[i].FirstSeq != segs[j].FirstSeq {
			return segs[i].FirstSeq < segs[j].FirstSeq
		}
		return segs[i].LastSeq < segs[j].LastSeq
	})
	return segs, nil
}

// RecoverTornAuditTail scans an NDJSON audit file, truncates an incomplete or corrupted
// trailing line (crash torn-write recovery) without modifying mid-file lines, and returns
// the valid file byte length, first seq, last seq, whether a tail truncation occurred, and any I/O error.
func RecoverTornAuditTail(path string, maxLineBytes int, disableFSync bool) (validBytes int64, firstSeq uint64, lastSeq uint64, truncated bool, err error) {
	if maxLineBytes <= 0 {
		maxLineBytes = 4 << 20
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, 0, false, nil
		}
		return 0, 0, 0, false, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return 0, 0, 0, false, err
	}
	fileSize := info.Size()
	if fileSize == 0 {
		return 0, 0, 0, false, nil
	}

	r := bufio.NewReaderSize(f, 64<<10)
	var offset int64
	for offset < fileSize {
		line, readErr := readBoundedLine(r, maxLineBytes)
		lineLen := int64(len(line))
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			// Oversized trailing garbage with no newline -> truncate tail if at EOF; if mid-file, leave untouched for verify.
			if offset+lineLen >= fileSize {
				if tErr := f.Truncate(offset); tErr != nil {
					return 0, 0, 0, false, tErr
				}
				if !disableFSync {
					_ = f.Sync()
				}
				return offset, firstSeq, lastSeq, true, nil
			}
			return fileSize, firstSeq, lastSeq, false, nil
		}

		trimmed := bytes.TrimRight(line, "\r\n")
		endsWithNewline := len(line) > 0 && line[len(line)-1] == '\n'
		isAtEOF := offset+lineLen >= fileSize || errors.Is(readErr, io.EOF)

		if len(bytes.TrimSpace(trimmed)) == 0 {
			if isAtEOF && !endsWithNewline {
				if tErr := f.Truncate(offset); tErr != nil {
					return 0, 0, 0, false, tErr
				}
				if !disableFSync {
					_ = f.Sync()
				}
				return offset, firstSeq, lastSeq, true, nil
			}
			offset += lineLen
			continue
		}

		var rec model.AuditRecord
		uErr := json.Unmarshal(trimmed, &rec)
		if uErr != nil || rec.Seq == 0 || (!endsWithNewline && isAtEOF) {
			if isAtEOF {
				if tErr := f.Truncate(offset); tErr != nil {
					return 0, 0, 0, false, tErr
				}
				if !disableFSync {
					_ = f.Sync()
				}
				return offset, firstSeq, lastSeq, true, nil
			}
			// Mid-file corruption: do NOT silently rewrite; let VerifyAuditChain detect it.
			return fileSize, firstSeq, lastSeq, false, nil
		}

		if firstSeq == 0 {
			firstSeq = rec.Seq
		}
		lastSeq = rec.Seq
		offset += lineLen
	}
	return offset, firstSeq, lastSeq, false, nil
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		out = append(out, frag...)
		if len(out) > maxBytes {
			return out, model.ErrPayloadTooLarge
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return out, err
		}
	}
}

func (s *Store) pushAuditInMemoryLocked(rec model.AuditRecord) {
	limit := s.limits.MaxInMemoryAuditRecords
	if limit <= 0 {
		s.auditLog = append(s.auditLog, rec)
		s.auditCount = len(s.auditLog)
		s.metrics.AuditInMemoryRecords.Store(int64(s.auditCount))
		return
	}
	if len(s.auditLog) < limit {
		s.auditLog = append(s.auditLog, rec)
		s.auditCount = len(s.auditLog)
		s.metrics.AuditInMemoryRecords.Store(int64(s.auditCount))
		return
	}
	evicted := s.auditLog[s.auditHead]
	s.auditBaseSeq = evicted.Seq
	s.auditBasePrevHash = evicted.Hash
	s.auditLog[s.auditHead] = rec
	s.auditHead = (s.auditHead + 1) % limit
	s.auditCount = limit
	s.metrics.AuditInMemoryRecords.Store(int64(s.auditCount))
}

func (s *Store) loadAuditRingLocked(records []model.AuditRecord) {
	limit := s.limits.MaxInMemoryAuditRecords
	if limit > 0 && len(records) > limit {
		drop := len(records) - limit
		lastDropped := records[drop-1]
		s.auditBaseSeq = lastDropped.Seq
		s.auditBasePrevHash = lastDropped.Hash
		records = records[drop:]
	}
	s.auditLog = append([]model.AuditRecord(nil), records...)
	s.auditHead = 0
	s.auditCount = len(s.auditLog)
	s.metrics.AuditInMemoryRecords.Store(int64(s.auditCount))
}

func (s *Store) auditAtLocked(i int) model.AuditRecord {
	return s.auditLog[(s.auditHead+i)%len(s.auditLog)]
}

func (s *Store) lastAuditInMemoryLocked() (model.AuditRecord, bool) {
	if s.auditCount == 0 {
		return model.AuditRecord{}, false
	}
	return s.auditAtLocked(s.auditCount - 1), true
}

func (s *Store) exportAuditRingLocked() []model.AuditRecord {
	if s.auditCount == 0 {
		return nil
	}
	out := make([]model.AuditRecord, s.auditCount)
	for i := 0; i < s.auditCount; i++ {
		out[i] = s.auditAtLocked(i)
	}
	return out
}

func (s *Store) trimAuditRingLocked() {
	limit := s.limits.MaxInMemoryAuditRecords
	if limit <= 0 || s.auditCount <= limit {
		s.metrics.AuditInMemoryRecords.Store(int64(s.auditCount))
		return
	}
	s.loadAuditRingLocked(s.exportAuditRingLocked())
}

func (s *Store) reconcileAuditLogLocked(walReplayedLastAuditSeq uint64) error {
	segs, err := listAuditArchiveSegments(s.dataDir)
	if err != nil {
		return err
	}
	var archivedLastSeq uint64
	if len(segs) > 0 {
		archivedLastSeq = segs[len(segs)-1].LastSeq
	}

	auditPath := filepath.Join(s.dataDir, "audit.log")
	_, statErr := os.Stat(auditPath)
	auditExisted := statErr == nil

	validBytes, firstSeq, lastSeq, truncated, err := RecoverTornAuditTail(auditPath, s.limits.MaxWALRecordBytes, s.disableFSync)
	if err != nil {
		return err
	}
	if truncated {
		s.metrics.WALTruncations.Add(1)
	}

	af, err := os.OpenFile(auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.auditFile = af
	s.auditFileBytes = validBytes
	s.auditFileFirstSeq = firstSeq
	s.auditFileLastSeq = lastSeq

	// Load existing signed chain-head anchor first so we know whether audit.log was already
	// committed & anchored (never silently heal a deliberate truncation below a signed anchor!).
	anchorPath := filepath.Join(s.dataDir, "audit.anchor")
	if raw, err := os.ReadFile(anchorPath); err == nil {
		var cp model.AuditCheckpoint
		if uErr := json.Unmarshal(raw, &cp); uErr == nil {
			s.latestAnchor = &cp
		}
	}

	// Only heal the single contiguous crash-window record committed in WAL immediately
	// before power loss when it has NOT yet been anchored (never silently heal truncation).
	highestDiskSeq := archivedLastSeq
	if lastSeq > highestDiskSeq {
		highestDiskSeq = lastSeq
	}
	alreadyAnchored := s.latestAnchor != nil && s.latestAnchor.Seq >= s.auditLastSeq
	if lastRec, ok := s.lastAuditInMemoryLocked(); !alreadyAnchored &&
		(auditExisted || highestDiskSeq > 0 || s.auditLastSeq == 1) &&
		walReplayedLastAuditSeq > 0 &&
		s.auditLastSeq == highestDiskSeq+1 &&
		walReplayedLastAuditSeq == s.auditLastSeq &&
		ok &&
		lastRec.Seq == s.auditLastSeq {
		if err := s.writeAuditLineLocked(lastRec); err != nil {
			return err
		}
	}

	s.trimAuditRingLocked()
	return nil
}

func (s *Store) writeAuditLineLocked(rec model.AuditRecord) error {
	if s.auditFile == nil {
		return nil
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	n, err := s.auditFile.Write(line)
	if err != nil {
		return err
	}
	if !s.disableFSync {
		if err := s.auditFile.Sync(); err != nil {
			return err
		}
	}
	if s.auditFileFirstSeq == 0 {
		s.auditFileFirstSeq = rec.Seq
	}
	s.auditFileLastSeq = rec.Seq
	s.auditFileBytes += int64(n)
	return nil
}

func (s *Store) writeAuditAnchorLocked() (model.AuditCheckpoint, error) {
	pub, priv, _ := s.keyring.Active()
	cp := model.AuditCheckpoint{
		Seq:         s.auditLastSeq,
		Hash:        s.auditLastHash,
		Timestamp:   s.nowFunc().UTC(),
		ServerKeyID: serverKeyIDHex(pub),
	}
	sig, err := protocol.SignComposite(priv, auditAnchorContext, auditCheckpointSignPayload(cp))
	if err != nil {
		return model.AuditCheckpoint{}, err
	}
	cp.Signature = sig
	raw, err := json.Marshal(cp)
	if err != nil {
		return model.AuditCheckpoint{}, err
	}
	anchorPath := filepath.Join(s.dataDir, "audit.anchor")
	if err := atomicWriteFile(anchorPath, raw, s.disableFSync); err != nil {
		return model.AuditCheckpoint{}, err
	}
	cpCopy := cp
	cpCopy.Signature = append([]byte(nil), cp.Signature...)
	s.latestAnchor = &cpCopy
	s.metrics.AuditCheckpoints.Add(1)
	return cp, nil
}

func (s *Store) rotateAuditLocked() (string, *model.AuditCheckpoint, error) {
	if s.auditFile == nil || s.auditFileFirstSeq == 0 || s.auditFileLastSeq == 0 {
		return "", nil, nil
	}
	if !s.disableFSync {
		if err := s.auditFile.Sync(); err != nil {
			return "", nil, err
		}
	}
	if err := s.auditFile.Close(); err != nil {
		return "", nil, err
	}
	s.auditFile = nil

	activePath := filepath.Join(s.dataDir, "audit.log")
	archiveName := fmt.Sprintf("audit.%d-%d.log", s.auditFileFirstSeq, s.auditFileLastSeq)
	archivePath := filepath.Join(s.dataDir, archiveName)
	if err := os.Rename(activePath, archivePath); err != nil {
		// Reopen active path before failing so store stays operational.
		s.auditFile, _ = os.OpenFile(activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		return "", nil, err
	}
	if !s.disableFSync {
		_ = syncDir(s.dataDir)
	}

	nf, err := os.OpenFile(activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return "", nil, err
	}
	s.auditFile = nf
	s.auditFileBytes = 0
	s.auditFileFirstSeq = 0
	s.auditFileLastSeq = 0
	s.metrics.AuditRotations.Add(1)

	cp, err := s.writeAuditAnchorLocked()
	if err != nil {
		return archiveName, nil, err
	}
	return archiveName, &cp, nil
}

func (s *Store) dispatchAnchor(cp *model.AuditCheckpoint) {
	if cp != nil && s.auditAnchorSink != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.auditAnchorSink(ctx, *cp)
	}
}

// RotateAuditLog rotates the active audit.log into an immutable archive segment and
// signs a fresh chain-head anchor checkpoint.
func (s *Store) RotateAuditLog() (string, *model.AuditCheckpoint, error) {
	s.mu.Lock()
	name, cp, err := s.rotateAuditLocked()
	s.mu.Unlock()
	if err == nil {
		s.dispatchAnchor(cp)
	}
	return name, cp, err
}

// CreateAuditCheckpoint signs and persists a fresh PQ-anchored audit chain-head checkpoint
// and dispatches it to Config.AuditAnchorSink if configured.
func (s *Store) CreateAuditCheckpoint() (model.AuditCheckpoint, error) {
	s.mu.Lock()
	cp, err := s.writeAuditAnchorLocked()
	s.mu.Unlock()
	if err == nil {
		s.dispatchAnchor(&cp)
	}
	return cp, err
}

// LatestAuditCheckpoint returns the most recently persisted signed audit chain-head checkpoint.
func (s *Store) LatestAuditCheckpoint() (model.AuditCheckpoint, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.latestAnchor == nil {
		return model.AuditCheckpoint{}, false
	}
	cp := *s.latestAnchor
	cp.Signature = append([]byte(nil), s.latestAnchor.Signature...)
	return cp, true
}

func (s *Store) AppendAudit(tenantID, actor, action, targetType, targetID, outcome, reason, remoteAddr string, metadata map[string]string) model.AuditRecord {
	s.mu.Lock()
	rec, rotatedCP := s.appendAuditLocked(tenantID, actor, action, targetType, targetID, outcome, reason, remoteAddr, metadata)
	s.mu.Unlock()
	s.dispatchAnchor(rotatedCP)
	return rec
}

func (s *Store) appendAuditLocked(tenantID, actor, action, targetType, targetID, outcome, reason, remoteAddr string, metadata map[string]string) (model.AuditRecord, *model.AuditCheckpoint) {
	var metaCopy map[string]string
	if len(metadata) > 0 {
		metaCopy = make(map[string]string, len(metadata))
		for k, v := range metadata {
			metaCopy[k] = v
		}
	}
	rec := model.AuditRecord{
		Seq:        s.auditLastSeq + 1,
		Timestamp:  s.nowFunc().UTC(),
		TenantID:   tenantID,
		Actor:      actor,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Outcome:    outcome,
		Reason:     reason,
		RemoteAddr: remoteAddr,
		Metadata:   metaCopy,
		PrevHash:   s.auditLastHash,
	}
	rec.Hash = ComputeAuditHash(rec)

	var rotatedCP *model.AuditCheckpoint
	if err := s.commitLocked(RecAuditPut, rec); err == nil {
		s.auditLastSeq = rec.Seq
		s.auditLastHash = rec.Hash
		s.pushAuditInMemoryLocked(rec)
		s.metrics.AuditRecords.Add(1)
		if err := s.writeAuditLineLocked(rec); err == nil {
			if s.limits.MaxAuditSegmentBytes > 0 && s.auditFileBytes >= s.limits.MaxAuditSegmentBytes && s.auditFileFirstSeq > 0 {
				if _, cp, rErr := s.rotateAuditLocked(); rErr == nil {
					rotatedCP = cp
				}
			}
		}
		if compactCP := s.maybeAutoCompactLocked(); compactCP != nil {
			rotatedCP = compactCP
		}
	}
	return rec, rotatedCP
}

func (s *Store) ListAudit(tenantID string, action string, afterSeq uint64, limit int) []model.AuditRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	// Fast path: all requested records are in the bounded in-memory ring.
	if afterSeq >= s.auditBaseSeq || s.auditBaseSeq == 0 {
		out := make([]model.AuditRecord, 0, min(limit, s.auditCount))
		for i := 0; i < s.auditCount; i++ {
			r := s.auditAtLocked(i)
			if r.Seq <= afterSeq {
				continue
			}
			if tenantID != "" && r.TenantID != tenantID {
				continue
			}
			if action != "" && r.Action != action {
				continue
			}
			out = append(out, r)
			if len(out) >= limit {
				break
			}
		}
		return out
	}

	// Historical path: stream from rotated archive segments + active audit.log.
	out := make([]model.AuditRecord, 0, limit)
	files := s.auditFilePathsLocked()
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		r := bufio.NewReaderSize(f, 64<<10)
		for {
			line, readErr := readBoundedLine(r, s.limits.MaxWALRecordBytes)
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var rec model.AuditRecord
				if json.Unmarshal(trimmed, &rec) == nil {
					if rec.Seq > afterSeq && (tenantID == "" || rec.TenantID == tenantID) && (action == "" || rec.Action == action) {
						out = append(out, rec)
						if len(out) >= limit {
							_ = f.Close()
							return out
						}
					}
				}
			}
			if readErr != nil {
				break
			}
		}
		_ = f.Close()
	}
	return out
}

func (s *Store) auditFilePathsLocked() []string {
	segs, _ := listAuditArchiveSegments(s.dataDir)
	paths := make([]string, 0, len(segs)+1)
	for _, seg := range segs {
		paths = append(paths, seg.Path)
	}
	activePath := filepath.Join(s.dataDir, "audit.log")
	if _, err := os.Stat(activePath); err == nil {
		paths = append(paths, activePath)
	}
	return paths
}

// VerifyAuditChain streams all archived and active audit log segments from disk in O(1) RAM,
// verifies strict contiguous SHA-384 hash chaining from genesis seq=1, validates the in-memory
// ring and local signed audit.anchor, and (when pinnedAnchor != nil) detects truncation,
// rollback, or history forking relative to the externally pinned checkpoint.
func (s *Store) VerifyAuditChain(pinnedAnchor *model.AuditCheckpoint) (model.AuditVerifyReport, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var report model.AuditVerifyReport

	// 1. Validate externally pinned anchor signature upfront if provided (resolving any historical keyring pubkey).
	if pinnedAnchor != nil {
		pub, ok := s.keyring.PublicKeyByID(pinnedAnchor.ServerKeyID)
		if !ok {
			return report, fmt.Errorf("invalid pinned audit anchor: %w: unknown server_key_id %q", model.ErrCorruptStorage, pinnedAnchor.ServerKeyID)
		}
		if err := VerifyAuditCheckpoint(pub, *pinnedAnchor); err != nil {
			return report, fmt.Errorf("invalid pinned audit anchor: %w", err)
		}
	}

	// 2. Load and validate local audit.anchor from disk if present.
	var localAnchor *model.AuditCheckpoint
	anchorPath := filepath.Join(s.dataDir, "audit.anchor")
	if raw, err := os.ReadFile(anchorPath); err == nil {
		var cp model.AuditCheckpoint
		if uErr := json.Unmarshal(raw, &cp); uErr != nil {
			return report, fmt.Errorf("%w: corrupt audit.anchor JSON: %v", model.ErrCorruptStorage, uErr)
		}
		pub, ok := s.keyring.PublicKeyByID(cp.ServerKeyID)
		if !ok {
			return report, fmt.Errorf("local audit.anchor invalid: %w: unknown server_key_id %q", model.ErrCorruptStorage, cp.ServerKeyID)
		}
		if vErr := VerifyAuditCheckpoint(pub, cp); vErr != nil {
			return report, fmt.Errorf("local audit.anchor invalid: %w", vErr)
		}
		localAnchor = &cp
		report.AnchorVerified = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return report, err
	}

	// 3. Stream all archive segments + active audit.log in O(1) memory.
	segs, err := listAuditArchiveSegments(s.dataDir)
	if err != nil {
		return report, err
	}
	paths := make([]string, 0, len(segs)+1)
	for _, seg := range segs {
		paths = append(paths, seg.Path)
	}
	activePath := filepath.Join(s.dataDir, "audit.log")
	if _, err := os.Stat(activePath); err == nil {
		paths = append(paths, activePath)
	}

	prevHash := genesisAuditHash
	var prevSeq uint64
	var localAnchorMatched bool
	var pinnedAnchorMatched bool
	if localAnchor != nil && localAnchor.Seq == 0 {
		localAnchorMatched = true
	}
	if pinnedAnchor != nil && pinnedAnchor.Seq == 0 {
		pinnedAnchorMatched = true
	}

	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return report, err
		}
		report.SegmentsChecked++
		r := bufio.NewReaderSize(f, 64<<10)
		for {
			line, readErr := readBoundedLine(r, s.limits.MaxWALRecordBytes)
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				_ = f.Close()
				return report, fmt.Errorf("%w: audit line read error in %s: %v", model.ErrCorruptStorage, filepath.Base(p), readErr)
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var rec model.AuditRecord
				if uErr := json.Unmarshal(trimmed, &rec); uErr != nil {
					_ = f.Close()
					return report, fmt.Errorf("%w: corrupt audit record in %s: %v", model.ErrCorruptStorage, filepath.Base(p), uErr)
				}
				if rec.Seq != prevSeq+1 {
					_ = f.Close()
					return report, fmt.Errorf("%w: audit seq gap %d -> %d in %s", model.ErrCorruptStorage, prevSeq, rec.Seq, filepath.Base(p))
				}
				if rec.PrevHash != prevHash {
					_ = f.Close()
					return report, fmt.Errorf("%w: audit prev_hash mismatch at seq %d", model.ErrCorruptStorage, rec.Seq)
				}
				want := ComputeAuditHash(rec)
				if rec.Hash != want {
					_ = f.Close()
					return report, fmt.Errorf("%w: audit hash mismatch at seq %d", model.ErrCorruptStorage, rec.Seq)
				}
				prevSeq = rec.Seq
				prevHash = rec.Hash
				if report.FirstSeq == 0 {
					report.FirstSeq = rec.Seq
				}
				report.VerifiedRecords++

				if localAnchor != nil && rec.Seq == localAnchor.Seq {
					if rec.Hash != localAnchor.Hash {
						_ = f.Close()
						return report, fmt.Errorf("%w: audit history diverges from local anchor at seq %d", model.ErrCorruptStorage, rec.Seq)
					}
					localAnchorMatched = true
				}
				if pinnedAnchor != nil && rec.Seq == pinnedAnchor.Seq {
					if rec.Hash != pinnedAnchor.Hash {
						_ = f.Close()
						return report, fmt.Errorf("%w: audit history diverges from pinned anchor at seq %d", model.ErrCorruptStorage, rec.Seq)
					}
					pinnedAnchorMatched = true
				}
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
		}
		_ = f.Close()
	}

	report.LastSeq = prevSeq
	report.LastHash = prevHash

	// 4. Verify disk chain matches in-memory WAL/snapshot head (catches audit.log truncation/deletion).
	if prevSeq != s.auditLastSeq || prevHash != s.auditLastHash {
		return report, fmt.Errorf("%w: disk audit chain head (seq=%d) disagrees with store state (seq=%d)", model.ErrCorruptStorage, prevSeq, s.auditLastSeq)
	}

	// 5. Verify in-memory ring consistency.
	ringPrev := s.auditBasePrevHash
	if ringPrev == "" {
		ringPrev = genesisAuditHash
	}
	ringSeq := s.auditBaseSeq
	for i := 0; i < s.auditCount; i++ {
		r := s.auditAtLocked(i)
		if r.Seq != ringSeq+1 {
			return report, fmt.Errorf("%w: in-memory audit ring seq gap %d -> %d", model.ErrCorruptStorage, ringSeq, r.Seq)
		}
		if r.PrevHash != ringPrev {
			return report, fmt.Errorf("%w: in-memory audit ring prev_hash mismatch at seq %d", model.ErrCorruptStorage, r.Seq)
		}
		if ComputeAuditHash(r) != r.Hash {
			return report, fmt.Errorf("%w: in-memory audit ring hash mismatch at seq %d", model.ErrCorruptStorage, r.Seq)
		}
		ringSeq = r.Seq
		ringPrev = r.Hash
	}

	// 6. Verify anchors were reached (catches rollback or truncation below anchor).
	if localAnchor != nil && (!localAnchorMatched || prevSeq < localAnchor.Seq) {
		return report, fmt.Errorf("%w: audit log truncated or rolled back below local anchor seq %d (have %d)", model.ErrCorruptStorage, localAnchor.Seq, prevSeq)
	}
	if pinnedAnchor != nil {
		if !pinnedAnchorMatched || prevSeq < pinnedAnchor.Seq {
			return report, fmt.Errorf("%w: audit log truncated or rolled back below pinned anchor seq %d (have %d)", model.ErrCorruptStorage, pinnedAnchor.Seq, prevSeq)
		}
		report.AnchorVerified = true
	}

	return report, nil
}
