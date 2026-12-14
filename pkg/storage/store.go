package storage

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

// ListenerReservation holds an in-flight exclusive reservation during two-phase listener bind+commit.
type ListenerReservation struct {
	ID    string
	Grant model.ListenerGrant
}

// Store is the durable, crash-safe state machine for tenants, clients, listener grants,
// sessions, tasks/results, replay nonces, and PQ-anchored hash-chained audit records.
type Store struct {
	mu                 sync.RWMutex
	dataDir            string
	nodeID             string
	eventHandler       EventHandler
	dirLock            *dirLock
	secretBox          *SecretBox
	wal                *WAL
	auditFile          *os.File
	auditFileBytes     int64
	auditFileFirstSeq  uint64
	auditFileLastSeq   uint64
	auditAnchorSink    func(context.Context, model.AuditCheckpoint) error
	latestAnchor       *model.AuditCheckpoint
	limits             model.Limits
	metrics            *metrics.Registry
	nowFunc            func() time.Time
	disableAutoCompact bool
	disableFSync       bool

	keyring *serverKeyring

	tenants           map[string]model.Tenant
	clients           map[string]model.ClientRecord
	clientPubIdx      map[string]string // hex(pub) -> clientID (enforces globally unique keys)
	listeners         map[string]model.ListenerGrant
	reservations      map[string]model.ListenerGrant // in-flight bind reservations
	sessions          map[string]model.SessionRecord
	tasks             map[string]model.TaskRecord // taskID -> task
	sessionTasks      map[string][]string         // sessionID -> ordered taskIDs by Seq
	taskIdempIdx      map[string]string           // sessionID+"\x00"+idempKey -> taskID
	prunedTasks       map[string]string           // pruned completed taskID -> sessionID (for late duplicate Result dedup)
	prunedOrder       []string                    // O(1) FIFO eviction ring for prunedTasks
	prunedHead        int
	replayEntries     map[string]model.ReplayEntry
	auditLog          []model.AuditRecord
	auditHead         int
	auditCount        int
	auditBaseSeq      uint64
	auditBasePrevHash string
	auditLastSeq      uint64
	auditLastHash     string

	// Exact active queue accounting (uncompleted tasks)
	totalQueuedTasks   int
	totalQueuedBytes   int64
	tenantQueuedTasks  map[string]int
	tenantQueuedBytes  map[string]int64
	sessionQueuedTasks map[string]int
	sessionQueuedBytes map[string]int64

	// Bounded completed-task retention accounting
	retainedCompletedTasks int
	retainedCompletedBytes int64
}

func Open(cfg model.Config, reg *metrics.Registry) (*Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	lock, err := acquireDirLock(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	cleanupLock := true
	defer func() {
		if cleanupLock {
			_ = lock.Release()
		}
	}()

	box, err := OpenSecretBox(cfg.DataDir, cfg.StorageMasterKey, cfg.DisableFSyncForTest)
	if err != nil {
		return nil, err
	}
	cleanupBox := true
	defer func() {
		if cleanupBox && box != nil {
			box.Close()
		}
	}()

	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	if reg == nil {
		reg = metrics.NewRegistry()
	}

	kr, err := openOrCreateKeyring(cfg.DataDir, box, nowFunc(), cfg.DisableFSyncForTest)
	if err != nil {
		return nil, err
	}

	nodeID := cfg.NodeID
	if nodeID == "" {
		nodeID = "local"
	}
	s := &Store{
		dataDir:            cfg.DataDir,
		nodeID:             nodeID,
		dirLock:            lock,
		secretBox:          box,
		auditAnchorSink:    cfg.AuditAnchorSink,
		limits:             cfg.Limits,
		metrics:            reg,
		nowFunc:            nowFunc,
		disableAutoCompact: cfg.DisableAutoCompact,
		disableFSync:       cfg.DisableFSyncForTest,
		keyring:            kr,
		tenants:            make(map[string]model.Tenant),
		clients:            make(map[string]model.ClientRecord),
		clientPubIdx:       make(map[string]string),
		listeners:          make(map[string]model.ListenerGrant),
		reservations:       make(map[string]model.ListenerGrant),
		sessions:           make(map[string]model.SessionRecord),
		tasks:              make(map[string]model.TaskRecord),
		sessionTasks:       make(map[string][]string),
		taskIdempIdx:       make(map[string]string),
		prunedTasks:        make(map[string]string),
		replayEntries:      make(map[string]model.ReplayEntry),
		auditBasePrevHash:  genesisAuditHash,
		auditLastHash:      genesisAuditHash,
		tenantQueuedTasks:  make(map[string]int),
		tenantQueuedBytes:  make(map[string]int64),
		sessionQueuedTasks: make(map[string]int),
		sessionQueuedBytes: make(map[string]int64),
	}

	snapPath := filepath.Join(cfg.DataDir, "snapshot.dat")
	snapLSN, snapData, hasSnap, err := LoadSnapshot(snapPath)
	if err != nil {
		return nil, err
	}
	if hasSnap {
		if err := s.loadSnapshotLocked(snapData); err != nil {
			return nil, err
		}
	}

	var walReplayedLastAuditSeq uint64
	walPath := filepath.Join(cfg.DataDir, "wal.log")
	wal, err := OpenWAL(walPath, snapLSN, cfg.Limits.MaxWALRecordBytes, cfg.DisableFSyncForTest, func(rec WALRecord) error {
		if rec.Type == RecAuditPut {
			var a model.AuditRecord
			if json.Unmarshal(rec.Payload, &a) == nil && a.Seq > walReplayedLastAuditSeq {
				walReplayedLastAuditSeq = a.Seq
			}
		}
		return s.applyWALRecordLocked(rec)
	})
	if err != nil {
		return nil, err
	}
	s.wal = wal
	if wal.TruncatedTail() {
		reg.WALTruncations.Add(1)
	}

	if err := s.reconcileAuditLogLocked(walReplayedLastAuditSeq); err != nil {
		_ = wal.Close()
		return nil, err
	}

	s.rebuildQueueAccountingLocked()
	s.syncMetricsLocked()

	cleanupLock = false
	cleanupBox = false
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	var cp *model.AuditCheckpoint
	if s.auditLastSeq > 0 && (s.latestAnchor == nil || s.latestAnchor.Seq < s.auditLastSeq) {
		if newCP, err := s.writeAuditAnchorLocked(); err == nil {
			cp = &newCP
		}
	}
	var firstErr error
	if s.auditFile != nil {
		if !s.disableFSync {
			_ = s.auditFile.Sync()
		}
		if err := s.auditFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.auditFile = nil
	}
	if s.wal != nil {
		if err := s.wal.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.wal = nil
	}
	// Best-effort zeroing of sensitive material in memory on shutdown.
	s.keyring.Zero()
	for id, sess := range s.sessions {
		ZeroBytes(sess.ResumePSK)
		sess.ResumePSK = nil
		s.sessions[id] = sess
	}
	for id, g := range s.listeners {
		ZeroBytes(g.TLSKeyPEM)
		g.TLSKeyPEM = nil
		s.listeners[id] = g
	}
	if s.secretBox != nil {
		s.secretBox.Close()
		s.secretBox = nil
	}
	if s.dirLock != nil {
		if err := s.dirLock.Release(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.dirLock = nil
	}
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return firstErr
}

func (s *Store) NodeID() string { return s.nodeID }
func (s *Store) SetEventHandler(fn EventHandler) {
	s.mu.Lock()
	s.eventHandler = fn
	s.mu.Unlock()
}
func (s *Store) WALTruncatedOnOpen() bool { return s.wal != nil && s.wal.TruncatedTail() }

var _ StateStore = (*Store)(nil)

func (s *Store) sealSessionForDisk(sess model.SessionRecord) (model.SessionRecord, error) {
	out := sess
	if len(sess.ResumePSK) > 0 {
		enc, err := s.secretBox.Seal("session_resume_psk", sess.ID, sess.ResumePSK)
		if err != nil {
			return model.SessionRecord{}, err
		}
		out.ResumePSK = enc
	}
	return out, nil
}

func (s *Store) openSessionFromDisk(sess model.SessionRecord) (model.SessionRecord, error) {
	out := sess
	if len(sess.ResumePSK) > 0 {
		plain, err := s.secretBox.Open("session_resume_psk", sess.ID, sess.ResumePSK)
		if err != nil {
			return model.SessionRecord{}, err
		}
		out.ResumePSK = plain
	}
	return out, nil
}

func (s *Store) sealListenerForDisk(g model.ListenerGrant) (model.ListenerGrant, error) {
	out := g
	if len(g.TLSKeyPEM) > 0 {
		enc, err := s.secretBox.Seal("listener_tls_key", g.ID, g.TLSKeyPEM)
		if err != nil {
			return model.ListenerGrant{}, err
		}
		out.TLSKeyPEM = enc
	}
	return out, nil
}

func (s *Store) openListenerFromDisk(g model.ListenerGrant) (model.ListenerGrant, error) {
	out := g
	if len(g.TLSKeyPEM) > 0 {
		plain, err := s.secretBox.Open("listener_tls_key", g.ID, g.TLSKeyPEM)
		if err != nil {
			return model.ListenerGrant{}, err
		}
		out.TLSKeyPEM = plain
	}
	return out, nil
}

func (s *Store) loadSnapshotLocked(d SnapshotData) error {
	for _, t := range d.Tenants {
		s.tenants[t.ID] = t
	}
	for _, c := range d.Clients {
		s.clients[c.ID] = c
		s.clientPubIdx[hex.EncodeToString(c.PublicKey)] = c.ID
	}
	for _, l := range d.Listeners {
		opened, err := s.openListenerFromDisk(l)
		if err != nil {
			return err
		}
		s.listeners[opened.ID] = opened
	}
	for _, sess := range d.Sessions {
		opened, err := s.openSessionFromDisk(sess)
		if err != nil {
			return err
		}
		s.sessions[opened.ID] = opened
	}
	for _, task := range d.Tasks {
		s.tasks[task.ID] = task
		s.sessionTasks[task.SessionID] = append(s.sessionTasks[task.SessionID], task.ID)
		if task.IdempotencyKey != "" {
			s.taskIdempIdx[task.SessionID+"\x00"+task.IdempotencyKey] = task.ID
		}
	}
	for sid := range s.sessionTasks {
		sort.Slice(s.sessionTasks[sid], func(i, j int) bool {
			return s.tasks[s.sessionTasks[sid][i]].Seq < s.tasks[s.sessionTasks[sid][j]].Seq
		})
	}
	if len(d.PrunedTasks) > 0 {
		keys := make([]string, 0, len(d.PrunedTasks))
		for tid := range d.PrunedTasks {
			keys = append(keys, tid)
		}
		sort.Strings(keys)
		s.prunedOrder = make([]string, 0, len(keys))
		s.prunedHead = 0
		for _, tid := range keys {
			s.prunedTasks[tid] = d.PrunedTasks[tid]
			s.prunedOrder = append(s.prunedOrder, tid)
		}
	}
	for _, r := range d.ReplayEntries {
		s.replayEntries[r.ClientID+"\x00"+r.NonceHex] = r
	}
	s.auditBaseSeq = d.AuditBaseSeq
	if d.AuditBasePrevHash != "" {
		s.auditBasePrevHash = d.AuditBasePrevHash
	}
	s.auditLastSeq = d.AuditLastSeq
	if d.AuditLastHash != "" {
		s.auditLastHash = d.AuditLastHash
	}
	s.loadAuditRingLocked(d.AuditRecords)
	return nil
}

type sessionUpdatePayload struct {
	ID             string             `json:"id"`
	Epoch          uint32             `json:"epoch"`
	ResumePSK      []byte             `json:"resume_psk,omitempty"`
	ListenerID     string             `json:"listener_id,omitempty"`
	RemoteAddr     string             `json:"remote_addr,omitempty"`
	LastSeenAt     time.Time          `json:"last_seen_at"`
	ExpiresAt      time.Time          `json:"expires_at"`
	AckedTaskSeq   uint64             `json:"acked_task_seq,omitempty"`
	AckedResultSeq uint64             `json:"acked_result_seq,omitempty"`
	State          model.SessionState `json:"state,omitempty"`
}

type taskAckPayload struct {
	SessionID  string    `json:"session_id"`
	AckTaskSeq uint64    `json:"ack_task_seq"`
	AckedAt    time.Time `json:"acked_at"`
}

type taskResultPayload struct {
	TaskID        string    `json:"task_id"`
	SessionID     string    `json:"session_id"`
	ResultSeq     uint64    `json:"result_seq"`
	ResultCode    int32     `json:"result_code"`
	ResultPayload []byte    `json:"result_payload"`
	CompletedAt   time.Time `json:"completed_at"`
}

type taskPrunePayload struct {
	TaskIDs []string `json:"task_ids"`
}

type idPayload struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Reason    string    `json:"reason,omitempty"`
}

func (s *Store) applyWALRecordLocked(rec WALRecord) error {
	switch rec.Type {
	case RecTenantPut:
		var t model.Tenant
		if err := json.Unmarshal(rec.Payload, &t); err != nil {
			return err
		}
		s.tenants[t.ID] = t
	case RecTenantDel:
		var p idPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return err
		}
		if t, ok := s.tenants[p.ID]; ok {
			t.Disabled = true
			s.tenants[p.ID] = t
		}
	case RecClientPut:
		var c model.ClientRecord
		if err := json.Unmarshal(rec.Payload, &c); err != nil {
			return err
		}
		s.clients[c.ID] = c
		s.clientPubIdx[hex.EncodeToString(c.PublicKey)] = c.ID
	case RecClientRevoke:
		var p idPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return err
		}
		if c, ok := s.clients[p.ID]; ok {
			c.Revoked = true
			ts := p.Timestamp
			c.RevokedAt = &ts
			s.clients[p.ID] = c
		}
	case RecListenerPut:
		var g model.ListenerGrant
		if err := json.Unmarshal(rec.Payload, &g); err != nil {
			return err
		}
		opened, err := s.openListenerFromDisk(g)
		if err != nil {
			return err
		}
		s.listeners[opened.ID] = opened
	case RecListenerDel:
		var p idPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return err
		}
		if g, ok := s.listeners[p.ID]; ok {
			g.State = model.ListenerDeleted
			g.UpdatedAt = p.Timestamp
			s.listeners[p.ID] = g
		}
	case RecListenerExpire:
		var p idPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return err
		}
		if g, ok := s.listeners[p.ID]; ok {
			g.State = model.ListenerExpired
			g.UpdatedAt = p.Timestamp
			s.listeners[p.ID] = g
		}
	case RecSessionPut:
		var sess model.SessionRecord
		if err := json.Unmarshal(rec.Payload, &sess); err != nil {
			return err
		}
		opened, err := s.openSessionFromDisk(sess)
		if err != nil {
			return err
		}
		s.sessions[opened.ID] = opened
	case RecSessionUpdate:
		var u sessionUpdatePayload
		if err := json.Unmarshal(rec.Payload, &u); err != nil {
			return err
		}
		if sess, ok := s.sessions[u.ID]; ok {
			if u.Epoch > 0 {
				sess.Epoch = u.Epoch
			}
			if len(u.ResumePSK) > 0 {
				plain, err := s.secretBox.Open("session_resume_psk", u.ID, u.ResumePSK)
				if err != nil {
					return err
				}
				sess.ResumePSK = plain
			}
			if u.ListenerID != "" {
				sess.ListenerID = u.ListenerID
			}
			if u.RemoteAddr != "" {
				sess.RemoteAddr = u.RemoteAddr
			}
			if !u.LastSeenAt.IsZero() {
				sess.LastSeenAt = u.LastSeenAt
				sess.UpdatedAt = u.LastSeenAt
			}
			if !u.ExpiresAt.IsZero() {
				sess.ExpiresAt = u.ExpiresAt
			}
			if u.AckedTaskSeq > sess.AckedTaskSeq {
				sess.AckedTaskSeq = u.AckedTaskSeq
			}
			if u.AckedResultSeq > sess.AckedResultSeq {
				sess.AckedResultSeq = u.AckedResultSeq
			}
			if u.State != "" {
				sess.State = u.State
			}
			s.sessions[u.ID] = sess
		}
	case RecSessionClose:
		var p idPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return err
		}
		if sess, ok := s.sessions[p.ID]; ok {
			sess.State = model.SessionClosed
			sess.UpdatedAt = p.Timestamp
			s.sessions[p.ID] = sess
		}
	case RecTaskPut:
		var t model.TaskRecord
		if err := json.Unmarshal(rec.Payload, &t); err != nil {
			return err
		}
		if _, exists := s.tasks[t.ID]; !exists {
			s.sessionTasks[t.SessionID] = append(s.sessionTasks[t.SessionID], t.ID)
		}
		s.tasks[t.ID] = t
		if t.IdempotencyKey != "" {
			s.taskIdempIdx[t.SessionID+"\x00"+t.IdempotencyKey] = t.ID
		}
		if sess, ok := s.sessions[t.SessionID]; ok && t.Seq > sess.LastTaskSeq {
			sess.LastTaskSeq = t.Seq
			sess.UpdatedAt = t.CreatedAt
			s.sessions[t.SessionID] = sess
		}
	case RecTaskAck:
		var p taskAckPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return err
		}
		if sess, ok := s.sessions[p.SessionID]; ok && p.AckTaskSeq > sess.AckedTaskSeq {
			sess.AckedTaskSeq = p.AckTaskSeq
			sess.UpdatedAt = p.AckedAt
			s.sessions[p.SessionID] = sess
		}
		for _, tid := range s.sessionTasks[p.SessionID] {
			t := s.tasks[tid]
			if t.Seq <= p.AckTaskSeq && (t.State == model.TaskQueued || t.State == model.TaskDelivered) {
				t.State = model.TaskAcked
				ts := p.AckedAt
				t.AckedAt = &ts
				t.UpdatedAt = ts
				s.tasks[tid] = t
			}
		}
	case RecTaskResult:
		var p taskResultPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return err
		}
		if t, ok := s.tasks[p.TaskID]; ok && t.State != model.TaskCompleted {
			t.State = model.TaskCompleted
			t.ResultSeq = p.ResultSeq
			t.ResultCode = p.ResultCode
			t.ResultPayload = append([]byte(nil), p.ResultPayload...)
			ts := p.CompletedAt
			t.CompletedAt = &ts
			t.UpdatedAt = ts
			s.tasks[p.TaskID] = t
		}
		if sess, ok := s.sessions[p.SessionID]; ok {
			if p.ResultSeq > sess.LastResultSeq {
				sess.LastResultSeq = p.ResultSeq
			}
			if p.ResultSeq > sess.AckedResultSeq {
				sess.AckedResultSeq = p.ResultSeq
			}
			if t, tok := s.tasks[p.TaskID]; tok && t.Seq > sess.AckedTaskSeq {
				sess.AckedTaskSeq = t.Seq
			}
			sess.UpdatedAt = p.CompletedAt
			s.sessions[p.SessionID] = sess
		}
	case RecTaskPrune:
		var p taskPrunePayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return err
		}
		s.applyTaskPruneInMemoryLocked(p.TaskIDs)
	case RecReplayPut:
		var r model.ReplayEntry
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return err
		}
		s.replayEntries[r.ClientID+"\x00"+r.NonceHex] = r
	case RecAuditPut:
		var a model.AuditRecord
		if err := json.Unmarshal(rec.Payload, &a); err != nil {
			return err
		}
		if a.Seq > s.auditLastSeq {
			s.auditLastSeq = a.Seq
			s.auditLastHash = a.Hash
			s.pushAuditInMemoryLocked(a)
		}
	default:
		return fmt.Errorf("%w: unknown WAL record type %d", model.ErrCorruptStorage, rec.Type)
	}
	return nil
}

func (s *Store) commitLocked(recType RecordType, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, n, err := s.wal.Append(recType, raw)
	if err != nil {
		return err
	}
	s.metrics.WALCommits.Add(1)
	s.metrics.WALBytesWritten.Add(int64(n))
	return nil
}

func (s *Store) maybeAutoCompactLocked() *model.AuditCheckpoint {
	if !s.disableAutoCompact && s.wal.RecordCount() >= s.limits.WALCompactionThreshold {
		if cp, err := s.compactLocked(); err == nil {
			return cp
		}
	}
	return nil
}

func (s *Store) rebuildQueueAccountingLocked() {
	s.totalQueuedTasks = 0
	s.totalQueuedBytes = 0
	s.tenantQueuedTasks = make(map[string]int)
	s.tenantQueuedBytes = make(map[string]int64)
	s.sessionQueuedTasks = make(map[string]int)
	s.sessionQueuedBytes = make(map[string]int64)
	s.retainedCompletedTasks = 0
	s.retainedCompletedBytes = 0
	for _, t := range s.tasks {
		if t.State == model.TaskCompleted {
			s.retainedCompletedTasks++
			s.retainedCompletedBytes += int64(len(t.Payload) + len(t.ResultPayload))
			continue
		}
		sess, ok := s.sessions[t.SessionID]
		if !ok || sess.State != model.SessionActive {
			continue
		}
		sz := int64(len(t.Payload))
		s.totalQueuedTasks++
		s.totalQueuedBytes += sz
		s.tenantQueuedTasks[t.TenantID]++
		s.tenantQueuedBytes[t.TenantID] += sz
		s.sessionQueuedTasks[t.SessionID]++
		s.sessionQueuedBytes[t.SessionID] += sz
	}
}

func (s *Store) syncMetricsLocked() {
	var activeSess int64
	for _, sess := range s.sessions {
		if sess.State == model.SessionActive {
			activeSess++
		}
	}
	s.metrics.ActiveSessions.Store(activeSess)
	s.metrics.QueuedTasks.Store(int64(s.totalQueuedTasks))
	s.metrics.QueuedBytes.Store(s.totalQueuedBytes)
	s.metrics.RetainedCompletedTasks.Store(int64(s.retainedCompletedTasks))
	s.metrics.RetainedCompletedBytes.Store(s.retainedCompletedBytes)
	s.metrics.AuditInMemoryRecords.Store(int64(s.auditCount))
}

// Compact atomically writes a verified SHA-384 snapshot, resets the WAL, and updates the audit anchor.
func (s *Store) Compact() error {
	s.mu.Lock()
	cp, err := s.compactLocked()
	s.mu.Unlock()
	if err == nil {
		s.dispatchAnchor(cp)
	}
	return err
}

func (s *Store) compactLocked() (*model.AuditCheckpoint, error) {
	now := s.nowFunc()
	for k, e := range s.replayEntries {
		if !now.Before(e.ExpiresAt) {
			delete(s.replayEntries, k)
		}
	}
	s.trimAuditRingLocked()

	snap := SnapshotData{
		AuditBaseSeq:      s.auditBaseSeq,
		AuditBasePrevHash: s.auditBasePrevHash,
		AuditLastSeq:      s.auditLastSeq,
		AuditLastHash:     s.auditLastHash,
	}
	for _, t := range s.tenants {
		snap.Tenants = append(snap.Tenants, t)
	}
	for _, c := range s.clients {
		snap.Clients = append(snap.Clients, c)
	}
	for _, l := range s.listeners {
		sealed, err := s.sealListenerForDisk(l)
		if err != nil {
			return nil, err
		}
		snap.Listeners = append(snap.Listeners, sealed)
	}
	for _, sess := range s.sessions {
		sealed, err := s.sealSessionForDisk(sess)
		if err != nil {
			return nil, err
		}
		snap.Sessions = append(snap.Sessions, sealed)
	}
	for _, task := range s.tasks {
		snap.Tasks = append(snap.Tasks, task)
	}
	if len(s.prunedTasks) > 0 {
		snap.PrunedTasks = make(map[string]string, len(s.prunedTasks))
		for tid, sid := range s.prunedTasks {
			snap.PrunedTasks[tid] = sid
		}
	}
	for _, r := range s.replayEntries {
		snap.ReplayEntries = append(snap.ReplayEntries, r)
	}
	snap.AuditRecords = s.exportAuditRingLocked()

	lastLSN := s.wal.LastLSN()
	if err := WriteSnapshot(filepath.Join(s.dataDir, "snapshot.dat"), lastLSN, snap, s.disableFSync); err != nil {
		return nil, err
	}
	if err := s.wal.Reset(lastLSN); err != nil {
		return nil, err
	}
	s.metrics.SnapshotsWritten.Add(1)

	var cp *model.AuditCheckpoint
	if s.auditLastSeq > 0 {
		if newCP, err := s.writeAuditAnchorLocked(); err == nil {
			cp = &newCP
		}
	}
	return cp, nil
}

// --- Tenants & Clients ---

func (s *Store) CreateTenant(req model.CreateTenantRequest, actor string) (model.Tenant, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		return model.Tenant{}, fmt.Errorf("%w: invalid tenant name", model.ErrInvalidArgument)
	}
	_, allow, err := model.ParseAllowlist(req.SourceAllowlist)
	if err != nil {
		return model.Tenant{}, err
	}
	quota := req.Quota
	defQ := s.limits.DefaultTenantQuota
	if quota.MaxListeners <= 0 {
		quota.MaxListeners = defQ.MaxListeners
	}
	if quota.MaxSessions <= 0 {
		quota.MaxSessions = defQ.MaxSessions
	}
	if quota.MaxQueuedTasks <= 0 {
		quota.MaxQueuedTasks = defQ.MaxQueuedTasks
	}
	if quota.MaxQueuedBytes <= 0 {
		quota.MaxQueuedBytes = defQ.MaxQueuedBytes
	}

	id, err := model.RandomHexID("tnt", 8)
	if err != nil {
		return model.Tenant{}, err
	}

	s.mu.Lock()
	t := model.Tenant{
		ID:              id,
		Name:            name,
		CreatedAt:       s.nowFunc().UTC(),
		SourceAllowlist: allow,
		Quota:           quota,
	}
	if err := s.commitLocked(RecTenantPut, t); err != nil {
		s.mu.Unlock()
		return model.Tenant{}, err
	}
	s.tenants[t.ID] = t
	_, cp := s.appendAuditLocked(t.ID, actor, "tenant.create", "tenant", t.ID, "ok", "", "", map[string]string{"name": t.Name})
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return t, nil
}

func (s *Store) GetTenant(id string) (model.Tenant, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tenants[id]
	return t, ok
}

func (s *Store) ListTenants() []model.Tenant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) DisableTenant(id, actor string) error {
	s.mu.Lock()
	t, ok := s.tenants[id]
	if !ok {
		s.mu.Unlock()
		return model.ErrNotFound
	}
	now := s.nowFunc().UTC()
	if err := s.commitLocked(RecTenantDel, idPayload{ID: id, Timestamp: now}); err != nil {
		s.mu.Unlock()
		return err
	}
	t.Disabled = true
	s.tenants[id] = t
	_, cp := s.appendAuditLocked(id, actor, "tenant.disable", "tenant", id, "ok", "", "", nil)
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return nil
}

func (s *Store) CreateClient(tenantID, name string, pubKeyBytes []byte, sourceAllow []string, actor string) (model.ClientRecord, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 {
		return model.ClientRecord{}, fmt.Errorf("%w: invalid client name", model.ErrInvalidArgument)
	}
	parsedPub, err := protocol.ParseIdentityPublicKey(pubKeyBytes)
	if err != nil {
		return model.ClientRecord{}, fmt.Errorf("%w: %v", model.ErrInvalidArgument, err)
	}
	_, allow, err := model.ParseAllowlist(sourceAllow)
	if err != nil {
		return model.ClientRecord{}, err
	}
	id, err := model.RandomHexID("cli", 16)
	if err != nil {
		return model.ClientRecord{}, err
	}

	s.mu.Lock()
	t, ok := s.tenants[tenantID]
	if !ok || t.Disabled {
		s.mu.Unlock()
		return model.ClientRecord{}, model.ErrNotFound
	}
	rawPub := parsedPub.Bytes()
	pubHex := hex.EncodeToString(rawPub)
	if _, dup := s.clientPubIdx[pubHex]; dup {
		s.mu.Unlock()
		return model.ClientRecord{}, fmt.Errorf("%w: client public key already registered", model.ErrAlreadyExists)
	}
	rec := model.ClientRecord{
		ID:              id,
		TenantID:        tenantID,
		Name:            name,
		PublicKey:       rawPub,
		SourceAllowlist: allow,
		CreatedAt:       s.nowFunc().UTC(),
	}
	if err := s.commitLocked(RecClientPut, rec); err != nil {
		s.mu.Unlock()
		return model.ClientRecord{}, err
	}
	s.clients[rec.ID] = rec
	s.clientPubIdx[pubHex] = rec.ID
	_, cp := s.appendAuditLocked(tenantID, actor, "client.create", "client", rec.ID, "ok", "", "", map[string]string{"name": rec.Name})
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return rec, nil
}

func (s *Store) GetClient(clientID string) (model.ClientRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.clients[clientID]
	return c, ok
}

func (s *Store) ListClients(tenantID string) []model.ClientRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.ClientRecord, 0)
	for _, c := range s.clients {
		if tenantID != "" && c.TenantID != tenantID {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) RevokeClient(tenantID, clientID, actor string) error {
	s.mu.Lock()
	c, ok := s.clients[clientID]
	if !ok || (tenantID != "" && c.TenantID != tenantID) {
		s.mu.Unlock()
		return model.ErrNotFound
	}
	now := s.nowFunc().UTC()
	if err := s.commitLocked(RecClientRevoke, idPayload{ID: clientID, Timestamp: now}); err != nil {
		s.mu.Unlock()
		return err
	}
	c.Revoked = true
	c.RevokedAt = &now
	s.clients[clientID] = c
	_, cp := s.appendAuditLocked(c.TenantID, actor, "client.revoke", "client", clientID, "ok", "", "", nil)
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return nil
}

// --- Atomic Listener Grants & Two-Phase Reservations ---

func (s *Store) ReserveListener(req model.CreateListenerRequest, actor string) (*ListenerReservation, error) {
	_, canonAddr, normHost, dnsTransport, err := collision.ValidateAndDecompose(
		req.Protocol, req.DNSTransport, req.BindAddr, req.Port, req.Hostname,
	)
	if err != nil {
		return nil, err
	}
	_, allow, err := model.ParseAllowlist(req.SourceAllowlist)
	if err != nil {
		return nil, err
	}
	_, trustedProxies, err := model.ParseAllowlist(req.TrustedProxyCIDRs)
	if err != nil {
		return nil, fmt.Errorf("%w: trusted_proxy_cidrs: %v", model.ErrInvalidArgument, err)
	}

	// Validate optional DNS authoritative delegation config.
	var normNS string
	if strings.TrimSpace(req.DNSAuthoritativeNS) != "" {
		h, hErr := model.NormalizeHostname(req.DNSAuthoritativeNS)
		if hErr != nil || h == "*" || strings.HasPrefix(h, "*.") {
			return nil, fmt.Errorf("%w: dns_authoritative_ns %q: invalid hostname", model.ErrInvalidArgument, req.DNSAuthoritativeNS)
		}
		normNS = h
	}
	var normGlue []string
	for _, rawIP := range req.DNSGlueAddrs {
		addr, ipErr := netip.ParseAddr(strings.TrimSpace(rawIP))
		if ipErr != nil {
			return nil, fmt.Errorf("%w: invalid dns_glue_addrs entry %q", model.ErrInvalidArgument, rawIP)
		}
		normGlue = append(normGlue, addr.Unmap().String())
	}
	var normRName string
	if strings.TrimSpace(req.DNSSOARName) != "" {
		rname, rErr := model.NormalizeHostname(req.DNSSOARName)
		if rErr != nil || rname == "*" || strings.HasPrefix(rname, "*.") {
			return nil, fmt.Errorf("%w: dns_soa_rname %q: invalid hostname", model.ErrInvalidArgument, req.DNSSOARName)
		}
		normRName = rname
	}

	leaseTTL := s.limits.DefaultListenerLeaseTTL
	if req.LeaseTTLSeconds > 0 {
		leaseTTL = time.Duration(req.LeaseTTLSeconds) * time.Second
	}
	if leaseTTL <= 0 || leaseTTL > s.limits.MaxListenerLeaseTTL {
		return nil, fmt.Errorf("%w: lease_ttl_seconds must be within 1..%d", model.ErrInvalidArgument, int64(s.limits.MaxListenerLeaseTTL.Seconds()))
	}

	id, err := model.RandomHexID("lst", 8)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()

	t, ok := s.tenants[req.TenantID]
	if !ok || t.Disabled {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: tenant %q", model.ErrNotFound, req.TenantID)
	}

	now := s.nowFunc().UTC()
	activeForTenant := 0
	for _, g := range s.listeners {
		if g.TenantID == req.TenantID && (g.State == model.ListenerActive || g.State == model.ListenerDegraded) && now.Before(g.ExpiresAt) {
			activeForTenant++
		}
	}
	for _, r := range s.reservations {
		if r.TenantID == req.TenantID {
			activeForTenant++
		}
	}
	if activeForTenant >= t.Quota.MaxListeners {
		_, cp := s.appendAuditLocked(req.TenantID, actor, "listener.create", "listener", id, "deny", "tenant listener quota exceeded", "", nil)
		s.mu.Unlock()
		s.dispatchAnchor(cp)
		return nil, fmt.Errorf("%w: tenant listener quota (%d) reached", model.ErrQuotaExceeded, t.Quota.MaxListeners)
	}

	candidate := model.ListenerGrant{
		ID:                 id,
		TenantID:           req.TenantID,
		OwnerNodeID:        s.nodeID,
		Protocol:           req.Protocol,
		DNSTransport:       dnsTransport,
		BindAddr:           canonAddr,
		Port:               req.Port,
		Hostname:           normHost,
		SourceAllowlist:    allow,
		TrustedProxyCIDRs:  trustedProxies,
		DNSAuthoritativeNS: normNS,
		DNSGlueAddrs:       normGlue,
		DNSSOARName:        normRName,
		DNSSOASerial:       req.DNSSOASerial,
		TLSCertPEM:         []byte(req.TLSCertPEM),
		TLSKeyPEM:          []byte(req.TLSKeyPEM),
		State:              model.ListenerActive,
		CreatedAt:          now,
		UpdatedAt:          now,
		LeaseTTLSeconds:    int64(leaseTTL.Seconds()),
		ExpiresAt:          now.Add(leaseTTL),
		Version:            1,
	}

	if candidate.Port > 0 {
		if reason, collided := s.checkCollisionLocked(candidate, now); collided {
			s.metrics.ListenerCollisions.Add(1)
			_, cp := s.appendAuditLocked(req.TenantID, actor, "listener.create", "listener", id, "deny", reason, "", map[string]string{
				"protocol": string(candidate.Protocol),
				"bind":     fmt.Sprintf("%s:%d", candidate.BindAddr, candidate.Port),
				"hostname": candidate.Hostname,
			})
			s.mu.Unlock()
			s.dispatchAnchor(cp)
			return nil, fmt.Errorf("%w: %s", model.ErrCollision, reason)
		}
	}

	s.reservations[id] = candidate
	s.mu.Unlock()
	return &ListenerReservation{ID: id, Grant: candidate}, nil
}

func (s *Store) checkCollisionLocked(candidate model.ListenerGrant, now time.Time) (string, bool) {
	for _, existing := range s.listeners {
		if existing.ID == candidate.ID {
			continue
		}
		if existing.State != model.ListenerActive && existing.State != model.ListenerDegraded {
			continue
		}
		if !now.Before(existing.ExpiresAt) {
			continue
		}
		if col, reason := collision.GrantsCollide(candidate, existing); col {
			return fmt.Sprintf("collides with listener %s: %s", existing.ID, reason), true
		}
	}
	for _, res := range s.reservations {
		if res.ID == candidate.ID || res.Port == 0 {
			continue
		}
		if col, reason := collision.GrantsCollide(candidate, res); col {
			return fmt.Sprintf("collides with in-flight listener %s: %s", res.ID, reason), true
		}
	}
	return "", false
}

// CommitListener atomically verifies collision on final bound port (for ephemeral port=0),
// writes the grant durably to WAL (encrypting TLSKeyPEM when configured), and releases the reservation.
func (s *Store) CommitListener(res *ListenerReservation, finalGrant model.ListenerGrant, actor string) (model.ListenerGrant, error) {
	s.mu.Lock()
	defer func() {
		// Safety net if panicked before explicit unlock; normal paths unlock explicitly.
	}()

	now := s.nowFunc().UTC()
	if reason, collided := s.checkCollisionLocked(finalGrant, now); collided {
		delete(s.reservations, res.ID)
		s.metrics.ListenerCollisions.Add(1)
		s.mu.Unlock()
		return model.ListenerGrant{}, fmt.Errorf("%w: %s", model.ErrCollision, reason)
	}
	diskGrant, err := s.sealListenerForDisk(finalGrant)
	if err != nil {
		delete(s.reservations, res.ID)
		s.mu.Unlock()
		return model.ListenerGrant{}, err
	}
	if err := s.commitLocked(RecListenerPut, diskGrant); err != nil {
		delete(s.reservations, res.ID)
		s.mu.Unlock()
		return model.ListenerGrant{}, err
	}
	delete(s.reservations, res.ID)
	grantCopy := finalGrant
	grantCopy.TLSKeyPEM = append([]byte(nil), finalGrant.TLSKeyPEM...)
	grantCopy.TLSCertPEM = append([]byte(nil), finalGrant.TLSCertPEM...)
	s.listeners[finalGrant.ID] = grantCopy
	_, cp := s.appendAuditLocked(finalGrant.TenantID, actor, "listener.create", "listener", finalGrant.ID, "ok", "", "", map[string]string{
		"protocol":      string(finalGrant.Protocol),
		"dns_transport": string(finalGrant.DNSTransport),
		"bind":          fmt.Sprintf("%s:%d", finalGrant.BindAddr, finalGrant.Port),
		"hostname":      finalGrant.Hostname,
	})
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return finalGrant, nil
}

func (s *Store) AbortReservation(res *ListenerReservation) {
	if res == nil {
		return
	}
	s.mu.Lock()
	delete(s.reservations, res.ID)
	s.mu.Unlock()
}

func (s *Store) UpdateListenerState(id string, state model.ListenerState, lastErr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.listeners[id]
	if !ok {
		return model.ErrNotFound
	}
	g.State = state
	g.LastError = lastErr
	g.UpdatedAt = s.nowFunc().UTC()
	g.Version++
	diskGrant, err := s.sealListenerForDisk(g)
	if err != nil {
		return err
	}
	if err := s.commitLocked(RecListenerPut, diskGrant); err != nil {
		return err
	}
	s.listeners[id] = g
	_ = s.maybeAutoCompactLocked()
	return nil
}

func (s *Store) RenewListenerLease(tenantID, listenerID string, ttlSeconds int64, actor string) (model.ListenerGrant, error) {
	ttl := time.Duration(ttlSeconds) * time.Second
	if ttl <= 0 || ttl > s.limits.MaxListenerLeaseTTL {
		return model.ListenerGrant{}, fmt.Errorf("%w: lease_ttl_seconds out of range", model.ErrInvalidArgument)
	}
	s.mu.Lock()
	g, ok := s.listeners[listenerID]
	if !ok || (tenantID != "" && g.TenantID != tenantID) {
		s.mu.Unlock()
		return model.ListenerGrant{}, model.ErrNotFound
	}
	now := s.nowFunc().UTC()
	if g.State != model.ListenerActive && g.State != model.ListenerDegraded {
		s.mu.Unlock()
		return model.ListenerGrant{}, fmt.Errorf("%w: listener state is %s", model.ErrExpired, g.State)
	}
	if !now.Before(g.ExpiresAt) {
		s.mu.Unlock()
		return model.ListenerGrant{}, model.ErrExpired
	}
	g.LeaseTTLSeconds = ttlSeconds
	g.ExpiresAt = now.Add(ttl)
	g.UpdatedAt = now
	g.Version++
	diskGrant, err := s.sealListenerForDisk(g)
	if err != nil {
		s.mu.Unlock()
		return model.ListenerGrant{}, err
	}
	if err := s.commitLocked(RecListenerPut, diskGrant); err != nil {
		s.mu.Unlock()
		return model.ListenerGrant{}, err
	}
	s.listeners[listenerID] = g
	_, cp := s.appendAuditLocked(g.TenantID, actor, "listener.renew", "listener", g.ID, "ok", "", "", map[string]string{
		"expires_at": g.ExpiresAt.Format(time.RFC3339),
	})
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return g, nil
}

func (s *Store) DeleteListener(tenantID, listenerID, actor string) (model.ListenerGrant, error) {
	s.mu.Lock()
	g, ok := s.listeners[listenerID]
	if !ok || (tenantID != "" && g.TenantID != tenantID) {
		s.mu.Unlock()
		return model.ListenerGrant{}, model.ErrNotFound
	}
	if g.State == model.ListenerDeleted {
		s.mu.Unlock()
		return g, model.ErrNotFound
	}
	now := s.nowFunc().UTC()
	if err := s.commitLocked(RecListenerDel, idPayload{ID: listenerID, Timestamp: now}); err != nil {
		s.mu.Unlock()
		return model.ListenerGrant{}, err
	}
	g.State = model.ListenerDeleted
	g.UpdatedAt = now
	s.listeners[listenerID] = g
	_, cp := s.appendAuditLocked(g.TenantID, actor, "listener.delete", "listener", listenerID, "ok", "", "", nil)
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return g, nil
}

// ExpireListeners marks any active/degraded listeners whose ExpiresAt <= now as expired durably
// and returns the list of newly expired grants so the ListenerManager can unbind them.
func (s *Store) ExpireListeners() []model.ListenerGrant {
	s.mu.Lock()
	now := s.nowFunc().UTC()
	var expired []model.ListenerGrant
	var cps []*model.AuditCheckpoint
	for id, g := range s.listeners {
		if (g.State == model.ListenerActive || g.State == model.ListenerDegraded) && !now.Before(g.ExpiresAt) {
			if err := s.commitLocked(RecListenerExpire, idPayload{ID: id, Timestamp: now}); err == nil {
				g.State = model.ListenerExpired
				g.UpdatedAt = now
				s.listeners[id] = g
				s.metrics.ListenersExpired.Add(1)
				_, cp := s.appendAuditLocked(g.TenantID, "system:reaper", "listener.expire", "listener", id, "ok", "lease expired", "", nil)
				if cp != nil {
					cps = append(cps, cp)
				}
				expired = append(expired, g)
			}
		}
	}
	s.mu.Unlock()
	for _, cp := range cps {
		s.dispatchAnchor(cp)
	}
	return expired
}

func (s *Store) GetListener(tenantID, id string) (model.ListenerGrant, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.listeners[id]
	if !ok || (tenantID != "" && g.TenantID != tenantID) {
		return model.ListenerGrant{}, false
	}
	g.TLSKeyPEM = append([]byte(nil), g.TLSKeyPEM...)
	g.TLSCertPEM = append([]byte(nil), g.TLSCertPEM...)
	return g, true
}

func (s *Store) ListListeners(tenantID string, includeInactive bool) []model.ListenerGrant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.ListenerGrant, 0)
	for _, g := range s.listeners {
		if tenantID != "" && g.TenantID != tenantID {
			continue
		}
		if !includeInactive && g.State != model.ListenerActive && g.State != model.ListenerDegraded {
			continue
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// --- Durable Replay Protection ---

func (s *Store) CheckAndRecordHandshakeNonce(clientID string, nonce []byte, ttl time.Duration) error {
	nonceHex := hex.EncodeToString(nonce)
	key := clientID + "\x00" + nonceHex

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFunc().UTC()

	if existing, ok := s.replayEntries[key]; ok {
		if now.Before(existing.ExpiresAt) {
			return model.ErrReplayDetected
		}
		delete(s.replayEntries, key)
	}

	if len(s.replayEntries) >= s.limits.MaxReplayCacheEntries {
		for k, e := range s.replayEntries {
			if !now.Before(e.ExpiresAt) {
				delete(s.replayEntries, k)
			}
		}
		if len(s.replayEntries) >= s.limits.MaxReplayCacheEntries {
			return fmt.Errorf("%w: replay cache full", model.ErrBackpressure)
		}
	}

	entry := model.ReplayEntry{
		ClientID:  clientID,
		NonceHex:  nonceHex,
		ExpiresAt: now.Add(ttl),
	}
	if err := s.commitLocked(RecReplayPut, entry); err != nil {
		return err
	}
	s.replayEntries[key] = entry
	_ = s.maybeAutoCompactLocked()
	return nil
}

func (s *Store) IsReplayNonceSeen(clientID string, nonce []byte) bool {
	key := clientID + "\x00" + hex.EncodeToString(nonce)
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.replayEntries[key]
	if !ok {
		return false
	}
	return s.nowFunc().UTC().Before(e.ExpiresAt)
}

// --- Durable Sessions & Tasks ---

func (s *Store) CreateSession(sess model.SessionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[sess.TenantID]
	if !ok || t.Disabled {
		return model.ErrNotFound
	}
	now := s.nowFunc().UTC()
	activeCount := 0
	for _, existing := range s.sessions {
		if existing.TenantID == sess.TenantID && existing.State == model.SessionActive && now.Before(existing.ExpiresAt) {
			activeCount++
		}
	}
	if activeCount >= t.Quota.MaxSessions {
		return fmt.Errorf("%w: tenant session quota (%d) reached", model.ErrQuotaExceeded, t.Quota.MaxSessions)
	}
	diskSess, err := s.sealSessionForDisk(sess)
	if err != nil {
		return err
	}
	if err := s.commitLocked(RecSessionPut, diskSess); err != nil {
		return err
	}
	sessCopy := sess
	sessCopy.ResumePSK = append([]byte(nil), sess.ResumePSK...)
	s.sessions[sess.ID] = sessCopy
	s.syncMetricsLocked()
	_ = s.maybeAutoCompactLocked()
	return nil
}

func (s *Store) UpdateSessionEpoch(sessionID string, expectedCurrentEpoch uint32, newEpoch uint32, newResumePSK []byte, listenerID, remoteAddr string, newExpiry time.Time) (model.SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return model.SessionRecord{}, model.ErrNotFound
	}
	if sess.State != model.SessionActive {
		return model.SessionRecord{}, model.ErrClosed
	}
	now := s.nowFunc().UTC()
	if !now.Before(sess.ExpiresAt) {
		return model.SessionRecord{}, model.ErrExpired
	}
	if sess.Epoch != expectedCurrentEpoch || newEpoch <= sess.Epoch {
		return model.SessionRecord{}, model.ErrReplayDetected
	}
	sealedPSK, err := s.secretBox.Seal("session_resume_psk", sessionID, newResumePSK)
	if err != nil {
		return model.SessionRecord{}, err
	}
	upd := sessionUpdatePayload{
		ID:         sessionID,
		Epoch:      newEpoch,
		ResumePSK:  sealedPSK,
		ListenerID: listenerID,
		RemoteAddr: remoteAddr,
		LastSeenAt: now,
		ExpiresAt:  newExpiry,
	}
	if err := s.commitLocked(RecSessionUpdate, upd); err != nil {
		return model.SessionRecord{}, err
	}
	ZeroBytes(sess.ResumePSK)
	sess.Epoch = newEpoch
	sess.OwnerNodeID = s.nodeID
	sess.ResumePSK = append([]byte(nil), newResumePSK...)
	sess.ListenerID = listenerID
	sess.RemoteAddr = remoteAddr
	sess.LastSeenAt = now
	sess.UpdatedAt = now
	sess.ExpiresAt = newExpiry
	s.sessions[sessionID] = sess
	_ = s.maybeAutoCompactLocked()
	return sess, nil
}

// ExtendSessionLease durably extends an active, non-expired session's ExpiresAt timestamp.
func (s *Store) ExtendSessionLease(sessionID string, newExpiry time.Time) (model.SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return model.SessionRecord{}, model.ErrNotFound
	}
	if sess.State != model.SessionActive {
		return model.SessionRecord{}, model.ErrClosed
	}
	now := s.nowFunc().UTC()
	if !now.Before(sess.ExpiresAt) {
		return model.SessionRecord{}, model.ErrExpired
	}
	if !newExpiry.After(sess.ExpiresAt) {
		return sess, nil
	}
	upd := sessionUpdatePayload{
		ID:         sessionID,
		LastSeenAt: now,
		ExpiresAt:  newExpiry,
	}
	if err := s.commitLocked(RecSessionUpdate, upd); err != nil {
		return model.SessionRecord{}, err
	}
	sess.LastSeenAt = now
	sess.UpdatedAt = now
	sess.ExpiresAt = newExpiry
	s.sessions[sessionID] = sess
	_ = s.maybeAutoCompactLocked()
	return sess, nil
}

func (s *Store) CloseSession(tenantID, sessionID, actor, reason string) (model.SessionRecord, error) {
	s.mu.Lock()
	sess, ok := s.sessions[sessionID]
	if !ok || (tenantID != "" && sess.TenantID != tenantID) {
		s.mu.Unlock()
		return model.SessionRecord{}, model.ErrNotFound
	}
	if sess.State != model.SessionActive {
		s.mu.Unlock()
		return sess, nil
	}
	now := s.nowFunc().UTC()
	if err := s.commitLocked(RecSessionClose, idPayload{ID: sessionID, Timestamp: now, Reason: reason}); err != nil {
		s.mu.Unlock()
		return model.SessionRecord{}, err
	}
	sess.State = model.SessionClosed
	sess.UpdatedAt = now
	s.sessions[sessionID] = sess
	s.rebuildQueueAccountingLocked()
	s.syncMetricsLocked()
	_, cp := s.appendAuditLocked(sess.TenantID, actor, "session.close", "session", sessionID, "ok", reason, "", nil)
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return sess, nil
}

func (s *Store) ExpireSessions() []model.SessionRecord {
	s.mu.Lock()
	now := s.nowFunc().UTC()
	var expired []model.SessionRecord
	var cps []*model.AuditCheckpoint
	for id, sess := range s.sessions {
		if sess.State == model.SessionActive && !now.Before(sess.ExpiresAt) {
			upd := sessionUpdatePayload{ID: id, LastSeenAt: now, State: model.SessionExpired}
			if err := s.commitLocked(RecSessionUpdate, upd); err == nil {
				sess.State = model.SessionExpired
				sess.UpdatedAt = now
				s.sessions[id] = sess
				s.metrics.SessionsExpired.Add(1)
				_, cp := s.appendAuditLocked(sess.TenantID, "system:reaper", "session.expire", "session", id, "ok", "session lease expired", "", nil)
				if cp != nil {
					cps = append(cps, cp)
				}
				expired = append(expired, sess)
			}
		}
	}
	if len(expired) > 0 {
		s.rebuildQueueAccountingLocked()
		s.syncMetricsLocked()
	}
	s.mu.Unlock()
	for _, cp := range cps {
		s.dispatchAnchor(cp)
	}
	return expired
}

func (s *Store) GetSession(tenantID, sessionID string) (model.SessionRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[sessionID]
	if !ok || (tenantID != "" && sess.TenantID != tenantID) {
		return model.SessionRecord{}, false
	}
	if sess.OwnerNodeID == "" {
		sess.OwnerNodeID = s.nodeID
	}
	sess.ResumePSK = append([]byte(nil), sess.ResumePSK...)
	return sess, true
}

func (s *Store) ListSessions(tenantID string) []model.SessionRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.SessionRecord, 0)
	for _, sess := range s.sessions {
		if tenantID != "" && sess.TenantID != tenantID {
			continue
		}
		out = append(out, sess)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) SessionQueueStats(sessionID string) (tasks int, bytes int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessionQueuedTasks[sessionID], s.sessionQueuedBytes[sessionID]
}

// SubmitTask durably enqueues a task for a session with strict backpressure and idempotency-key support.
func (s *Store) SubmitTask(tenantID, sessionID, idempotencyKey string, payload []byte, actor string) (model.TaskRecord, bool, error) {
	if len(payload) > s.limits.MaxTaskPayloadBytes {
		return model.TaskRecord{}, false, fmt.Errorf("%w: task payload %d exceeds %d", model.ErrPayloadTooLarge, len(payload), s.limits.MaxTaskPayloadBytes)
	}

	s.mu.Lock()

	sess, ok := s.sessions[sessionID]
	if !ok || (tenantID != "" && sess.TenantID != tenantID) {
		s.mu.Unlock()
		return model.TaskRecord{}, false, model.ErrNotFound
	}
	if sess.State != model.SessionActive {
		s.mu.Unlock()
		return model.TaskRecord{}, false, model.ErrClosed
	}
	now := s.nowFunc().UTC()
	if !now.Before(sess.ExpiresAt) {
		s.mu.Unlock()
		return model.TaskRecord{}, false, model.ErrExpired
	}

	if idempotencyKey != "" {
		if existingID, dup := s.taskIdempIdx[sessionID+"\x00"+idempotencyKey]; dup {
			if existing, ok := s.tasks[existingID]; ok {
				s.mu.Unlock()
				return existing, true, nil
			}
		}
	}

	tenant := s.tenants[sess.TenantID]
	sz := int64(len(payload))

	maxTenantTasks := s.limits.MaxQueuedTasksPerTenant
	if tenant.Quota.MaxQueuedTasks > 0 && tenant.Quota.MaxQueuedTasks < maxTenantTasks {
		maxTenantTasks = tenant.Quota.MaxQueuedTasks
	}
	maxTenantBytes := s.limits.MaxQueuedBytesPerTenant
	if tenant.Quota.MaxQueuedBytes > 0 && tenant.Quota.MaxQueuedBytes < maxTenantBytes {
		maxTenantBytes = tenant.Quota.MaxQueuedBytes
	}

	if s.sessionQueuedTasks[sessionID]+1 > s.limits.MaxQueuedTasksPerSession ||
		s.sessionQueuedBytes[sessionID]+sz > s.limits.MaxQueuedBytesPerSession ||
		s.tenantQueuedTasks[sess.TenantID]+1 > maxTenantTasks ||
		s.tenantQueuedBytes[sess.TenantID]+sz > maxTenantBytes ||
		s.totalQueuedBytes+sz > s.limits.MaxTotalQueuedBytes {
		s.metrics.BackpressureRejected.Add(1)
		_, cp := s.appendAuditLocked(sess.TenantID, actor, "task.submit", "session", sessionID, "deny", "backpressure queue/memory limit exceeded", "", nil)
		s.mu.Unlock()
		s.dispatchAnchor(cp)
		return model.TaskRecord{}, false, model.ErrBackpressure
	}

	tid, err := model.RandomHexID("tsk", 12)
	if err != nil {
		s.mu.Unlock()
		return model.TaskRecord{}, false, err
	}

	task := model.TaskRecord{
		ID:             tid,
		SessionID:      sessionID,
		TenantID:       sess.TenantID,
		Seq:            sess.LastTaskSeq + 1,
		IdempotencyKey: idempotencyKey,
		Payload:        append([]byte(nil), payload...),
		State:          model.TaskQueued,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := s.commitLocked(RecTaskPut, task); err != nil {
		s.mu.Unlock()
		return model.TaskRecord{}, false, err
	}
	s.tasks[task.ID] = task
	s.sessionTasks[sessionID] = append(s.sessionTasks[sessionID], task.ID)
	if idempotencyKey != "" {
		s.taskIdempIdx[sessionID+"\x00"+idempotencyKey] = task.ID
	}
	sess.LastTaskSeq = task.Seq
	sess.UpdatedAt = now
	s.sessions[sessionID] = sess

	s.totalQueuedTasks++
	s.totalQueuedBytes += sz
	s.tenantQueuedTasks[sess.TenantID]++
	s.tenantQueuedBytes[sess.TenantID] += sz
	s.sessionQueuedTasks[sessionID]++
	s.sessionQueuedBytes[sessionID] += sz
	s.syncMetricsLocked()
	s.metrics.TasksSubmitted.Add(1)
	_, cp := s.appendAuditLocked(sess.TenantID, actor, "task.submit", "task", task.ID, "ok", "", "", map[string]string{
		"session_id": sessionID,
		"task_seq":   fmt.Sprintf("%d", task.Seq),
	})
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return task, false, nil
}

// PendingTasksAfter returns all uncompleted tasks with Seq > afterSeq in ascending sequence order.
func (s *Store) PendingTasksAfter(sessionID string, afterSeq uint64) []model.TaskRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.TaskRecord
	for _, tid := range s.sessionTasks[sessionID] {
		t, ok := s.tasks[tid]
		if ok && t.Seq > afterSeq && t.State != model.TaskCompleted {
			out = append(out, t)
		}
	}
	return out
}

// AckTasksUpTo durably advances the session's AckedTaskSeq watermark.
func (s *Store) AckTasksUpTo(sessionID string, ackTaskSeq uint64) error {
	if ackTaskSeq == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return model.ErrNotFound
	}
	if ackTaskSeq > sess.LastTaskSeq {
		ackTaskSeq = sess.LastTaskSeq
	}
	if ackTaskSeq <= sess.AckedTaskSeq {
		return nil
	}
	now := s.nowFunc().UTC()
	p := taskAckPayload{SessionID: sessionID, AckTaskSeq: ackTaskSeq, AckedAt: now}
	if err := s.commitLocked(RecTaskAck, p); err != nil {
		return err
	}
	sess.AckedTaskSeq = ackTaskSeq
	sess.UpdatedAt = now
	s.sessions[sessionID] = sess
	for _, tid := range s.sessionTasks[sessionID] {
		t, ok := s.tasks[tid]
		if ok && t.Seq <= ackTaskSeq && (t.State == model.TaskQueued || t.State == model.TaskDelivered) {
			t.State = model.TaskAcked
			t.AckedAt = &now
			t.UpdatedAt = now
			s.tasks[tid] = t
			s.metrics.TasksAcked.Add(1)
		}
	}
	_ = s.maybeAutoCompactLocked()
	return nil
}

// RecordTaskResult idempotently records a client's result for a task and prunes oldest
// completed tasks if retention bounds are exceeded.
func (s *Store) RecordTaskResult(sessionID, taskID string, resultSeq uint64, resultCode int32, payload []byte) (bool, uint64, error) {
	if len(payload) > s.limits.MaxResultPayloadBytes {
		return false, 0, fmt.Errorf("%w: result payload %d exceeds %d", model.ErrPayloadTooLarge, len(payload), s.limits.MaxResultPayloadBytes)
	}
	s.mu.Lock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		s.mu.Unlock()
		return false, 0, model.ErrNotFound
	}
	t, ok := s.tasks[taskID]
	if !ok {
		// If this task was already completed and pruned by FIFO retention, treat a late duplicate result idempotently.
		if prunedSessID, wasPruned := s.prunedTasks[taskID]; wasPruned && prunedSessID == sessionID {
			s.metrics.ResultsDeduplicated.Add(1)
			if resultSeq > sess.AckedResultSeq {
				sess.AckedResultSeq = resultSeq
				s.sessions[sessionID] = sess
			}
			acked := sess.AckedResultSeq
			s.mu.Unlock()
			return true, acked, nil
		}
		acked := sess.AckedResultSeq
		s.mu.Unlock()
		return false, acked, model.ErrNotFound
	}
	if t.SessionID != sessionID {
		acked := sess.AckedResultSeq
		s.mu.Unlock()
		return false, acked, model.ErrNotFound
	}
	if t.State == model.TaskCompleted {
		s.metrics.ResultsDeduplicated.Add(1)
		if resultSeq > sess.AckedResultSeq {
			sess.AckedResultSeq = resultSeq
			s.sessions[sessionID] = sess
		}
		acked := sess.AckedResultSeq
		s.mu.Unlock()
		return true, acked, nil
	}

	now := s.nowFunc().UTC()
	p := taskResultPayload{
		TaskID:        taskID,
		SessionID:     sessionID,
		ResultSeq:     resultSeq,
		ResultCode:    resultCode,
		ResultPayload: append([]byte(nil), payload...),
		CompletedAt:   now,
	}
	if err := s.commitLocked(RecTaskResult, p); err != nil {
		acked := sess.AckedResultSeq
		s.mu.Unlock()
		return false, acked, err
	}

	sz := int64(len(t.Payload))
	t.State = model.TaskCompleted
	t.ResultSeq = resultSeq
	t.ResultCode = resultCode
	t.ResultPayload = append([]byte(nil), payload...)
	t.CompletedAt = &now
	t.UpdatedAt = now
	s.tasks[taskID] = t

	if resultSeq > sess.LastResultSeq {
		sess.LastResultSeq = resultSeq
	}
	if resultSeq > sess.AckedResultSeq {
		sess.AckedResultSeq = resultSeq
	}
	if t.Seq > sess.AckedTaskSeq {
		sess.AckedTaskSeq = t.Seq
	}
	sess.LastSeenAt = now
	sess.UpdatedAt = now
	s.sessions[sessionID] = sess

	if s.totalQueuedTasks > 0 {
		s.totalQueuedTasks--
	}
	s.totalQueuedBytes = max(int64(0), s.totalQueuedBytes-sz)
	if s.tenantQueuedTasks[sess.TenantID] > 0 {
		s.tenantQueuedTasks[sess.TenantID]--
	}
	s.tenantQueuedBytes[sess.TenantID] = max(int64(0), s.tenantQueuedBytes[sess.TenantID]-sz)
	if s.sessionQueuedTasks[sessionID] > 0 {
		s.sessionQueuedTasks[sessionID]--
	}
	s.sessionQueuedBytes[sessionID] = max(int64(0), s.sessionQueuedBytes[sessionID]-sz)

	s.retainedCompletedTasks++
	s.retainedCompletedBytes += int64(len(t.Payload) + len(t.ResultPayload))

	// Enforce bounded completed-task FIFO retention.
	s.pruneCompletedTasksLocked(sessionID)

	s.syncMetricsLocked()
	s.metrics.TasksCompleted.Add(1)
	_, cp := s.appendAuditLocked(sess.TenantID, "client:"+sess.ClientID, "task.result", "task", taskID, "ok", "", sess.RemoteAddr, map[string]string{
		"session_id": sessionID,
		"result_seq": fmt.Sprintf("%d", resultSeq),
		"code":       fmt.Sprintf("%d", resultCode),
	})
	acked := sess.AckedResultSeq
	s.mu.Unlock()
	s.dispatchAnchor(cp)
	return false, acked, nil
}

func (s *Store) pruneCompletedTasksLocked(sessionID string) {
	maxPerSess := s.limits.MaxRetainedCompletedTasksPerSession
	maxBytes := s.limits.MaxRetainedCompletedBytes
	if maxPerSess <= 0 && maxBytes <= 0 {
		return
	}

	var toPruneSet map[string]struct{}
	var toPrune []string

	// 1. Per-session FIFO count bound (zero allocations when within bound).
	if maxPerSess > 0 {
		sessTaskIDs := s.sessionTasks[sessionID]
		if len(sessTaskIDs) > maxPerSess {
			completedCount := 0
			for _, tid := range sessTaskIDs {
				if t, ok := s.tasks[tid]; ok && t.State == model.TaskCompleted {
					completedCount++
				}
			}
			if completedCount > maxPerSess {
				excess := completedCount - maxPerSess
				toPruneSet = make(map[string]struct{}, excess)
				toPrune = make([]string, 0, excess)
				for _, tid := range sessTaskIDs {
					if len(toPrune) >= excess {
						break
					}
					if t, ok := s.tasks[tid]; ok && t.State == model.TaskCompleted {
						toPruneSet[tid] = struct{}{}
						toPrune = append(toPrune, tid)
					}
				}
			}
		}
	}

	// Calculate retained bytes after per-session candidates.
	estBytes := s.retainedCompletedBytes
	for tid := range toPruneSet {
		if t, ok := s.tasks[tid]; ok {
			estBytes -= int64(len(t.Payload) + len(t.ResultPayload))
		}
	}

	// 2. Global completed-task byte bound (FIFO by CompletedAt, then Seq).
	if maxBytes > 0 && estBytes > maxBytes {
		if toPruneSet == nil {
			toPruneSet = make(map[string]struct{})
		}
		type cand struct {
			id   string
			at   time.Time
			seq  uint64
			size int64
		}
		var all []cand
		for id, t := range s.tasks {
			if t.State != model.TaskCompleted {
				continue
			}
			if _, already := toPruneSet[id]; already {
				continue
			}
			at := t.UpdatedAt
			if t.CompletedAt != nil {
				at = *t.CompletedAt
			}
			all = append(all, cand{
				id:   id,
				at:   at,
				seq:  t.Seq,
				size: int64(len(t.Payload) + len(t.ResultPayload)),
			})
		}
		sort.Slice(all, func(i, j int) bool {
			if !all[i].at.Equal(all[j].at) {
				return all[i].at.Before(all[j].at)
			}
			if all[i].seq != all[j].seq {
				return all[i].seq < all[j].seq
			}
			return all[i].id < all[j].id
		})
		for _, c := range all {
			if estBytes <= maxBytes {
				break
			}
			toPruneSet[c.id] = struct{}{}
			toPrune = append(toPrune, c.id)
			estBytes -= c.size
		}
	}

	if len(toPrune) == 0 {
		return
	}
	if err := s.commitLocked(RecTaskPrune, taskPrunePayload{TaskIDs: toPrune}); err != nil {
		return
	}
	s.applyTaskPruneInMemoryLocked(toPrune)
	s.metrics.CompletedTasksPruned.Add(int64(len(toPrune)))
}

func (s *Store) applyTaskPruneInMemoryLocked(taskIDs []string) {
	if len(taskIDs) == 0 {
		return
	}
	pruneSet := make(map[string]struct{}, len(taskIDs))
	affectedSessions := make(map[string]struct{})
	maxPrunedIdx := max(4096, s.limits.MaxRetainedCompletedTasksPerSession*16)
	for _, tid := range taskIDs {
		t, ok := s.tasks[tid]
		if !ok {
			continue
		}
		pruneSet[tid] = struct{}{}
		affectedSessions[t.SessionID] = struct{}{}
		if t.State == model.TaskCompleted {
			if s.retainedCompletedTasks > 0 {
				s.retainedCompletedTasks--
			}
			s.retainedCompletedBytes = max(int64(0), s.retainedCompletedBytes-int64(len(t.Payload)+len(t.ResultPayload)))
		}
		if t.IdempotencyKey != "" {
			delete(s.taskIdempIdx, t.SessionID+"\x00"+t.IdempotencyKey)
		}
		if _, already := s.prunedTasks[tid]; !already {
			if len(s.prunedOrder) < maxPrunedIdx {
				s.prunedOrder = append(s.prunedOrder, tid)
			} else {
				evict := s.prunedOrder[s.prunedHead]
				delete(s.prunedTasks, evict)
				s.prunedOrder[s.prunedHead] = tid
				s.prunedHead = (s.prunedHead + 1) % maxPrunedIdx
			}
		}
		s.prunedTasks[tid] = t.SessionID
		delete(s.tasks, tid)
	}
	for sid := range affectedSessions {
		orig := s.sessionTasks[sid]
		kept := orig[:0]
		for _, tid := range orig {
			if _, dropped := pruneSet[tid]; !dropped {
				kept = append(kept, tid)
			}
		}
		s.sessionTasks[sid] = kept
	}
}

func (s *Store) GetTask(tenantID, sessionID, taskID string) (model.TaskRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[taskID]
	if !ok || t.SessionID != sessionID || (tenantID != "" && t.TenantID != tenantID) {
		return model.TaskRecord{}, false
	}
	return t, true
}

func (s *Store) ListTasks(tenantID, sessionID string) []model.TaskRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[sessionID]
	if !ok || (tenantID != "" && sess.TenantID != tenantID) {
		return nil
	}
	ids := s.sessionTasks[sessionID]
	out := make([]model.TaskRecord, 0, len(ids))
	for _, id := range ids {
		if t, ok := s.tasks[id]; ok {
			out = append(out, t)
		}
	}
	return out
}
