package cluster

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"

	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/storage"
)

type cmdType string

const (
	cmdInitKeyring        cmdType = "init_keyring"
	cmdStageKey           cmdType = "stage_key"
	cmdPromoteKey         cmdType = "promote_key"
	cmdRetireKey          cmdType = "retire_key"
	cmdCreateTenant       cmdType = "create_tenant"
	cmdDisableTenant      cmdType = "disable_tenant"
	cmdCreateClient       cmdType = "create_client"
	cmdRevokeClient       cmdType = "revoke_client"
	cmdReserveListener    cmdType = "reserve_listener"
	cmdCommitListener     cmdType = "commit_listener"
	cmdAbortReservation   cmdType = "abort_reservation"
	cmdUpdateListenerSt   cmdType = "update_listener_state"
	cmdRenewListener      cmdType = "renew_listener"
	cmdDeleteListener     cmdType = "delete_listener"
	cmdExpireListeners    cmdType = "expire_listeners"
	cmdCheckRecordNonce   cmdType = "check_record_nonce"
	cmdCreateSession      cmdType = "create_session"
	cmdUpdateSessionEpoch cmdType = "update_session_epoch"
	cmdExtendSessionLease cmdType = "extend_session_lease"
	cmdCloseSession       cmdType = "close_session"
	cmdExpireSessions     cmdType = "expire_sessions"
	cmdSubmitTask         cmdType = "submit_task"
	cmdAckTasks           cmdType = "ack_tasks"
	cmdRecordTaskResult   cmdType = "record_task_result"
)

type raftCmd struct {
	Type    cmdType         `json:"type"`
	NodeID  string          `json:"node_id"`
	Actor   string          `json:"actor,omitempty"`
	NowUnix int64           `json:"now_unix_nano"`
	Payload json.RawMessage `json:"payload"`
}

type fsmResp struct {
	Data     json.RawMessage `json:"data,omitempty"`
	ErrCode  string          `json:"err_code,omitempty"`
	ErrMsg   string          `json:"err_msg,omitempty"`
	LogIndex uint64          `json:"log_index"`
}

func errToCode(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	switch {
	case errors.Is(err, model.ErrNotFound):
		return "not_found", err.Error()
	case errors.Is(err, model.ErrAlreadyExists):
		return "already_exists", err.Error()
	case errors.Is(err, model.ErrCollision):
		return "collision", err.Error()
	case errors.Is(err, model.ErrReplayDetected):
		return "replay", err.Error()
	case errors.Is(err, model.ErrQuotaExceeded):
		return "quota", err.Error()
	case errors.Is(err, model.ErrBackpressure):
		return "backpressure", err.Error()
	case errors.Is(err, model.ErrExpired):
		return "expired", err.Error()
	case errors.Is(err, model.ErrClosed):
		return "closed", err.Error()
	case errors.Is(err, model.ErrForbidden):
		return "forbidden", err.Error()
	case errors.Is(err, model.ErrInvalidArgument):
		return "invalid", err.Error()
	default:
		return "internal", err.Error()
	}
}

func codeToErr(code, msg string) error {
	if code == "" {
		return nil
	}
	var base error
	switch code {
	case "not_found":
		base = model.ErrNotFound
	case "already_exists":
		base = model.ErrAlreadyExists
	case "collision":
		base = model.ErrCollision
	case "replay":
		base = model.ErrReplayDetected
	case "quota":
		base = model.ErrQuotaExceeded
	case "backpressure":
		base = model.ErrBackpressure
	case "expired":
		base = model.ErrExpired
	case "closed":
		base = model.ErrClosed
	case "forbidden":
		base = model.ErrForbidden
	case "invalid":
		base = model.ErrInvalidArgument
	default:
		return errors.New(msg)
	}
	return fmt.Errorf("%w: %s", base, msg)
}

type clusterKeyRecord struct {
	KeyID       string               `json:"key_id"`
	State       model.ServerKeyState `json:"state"`
	CreatedAt   time.Time            `json:"created_at"`
	ActivatedAt *time.Time           `json:"activated_at,omitempty"`
	RetiredAt   *time.Time           `json:"retired_at,omitempty"`
	PublicKey   []byte               `json:"public_key"`
	PrivateKey  []byte               `json:"private_key,omitempty"`
}

type clusterKeyState struct {
	ActiveID   string                        `json:"active_id"`
	Keys       map[string]*clusterKeyRecord  `json:"keys"`
	Order      []string                      `json:"order"`
	Transition []byte                        `json:"transition,omitempty"`
}

type fsmSnapshotPayload struct {
	Keyring       clusterKeyState               `json:"keyring"`
	Tenants       []model.Tenant                `json:"tenants"`
	Clients       []model.ClientRecord          `json:"clients"`
	Listeners     []model.ListenerGrant         `json:"listeners"`
	Sessions      []model.SessionRecord         `json:"sessions"`
	Tasks         []model.TaskRecord            `json:"tasks"`
	PrunedTasks   map[string]string             `json:"pruned_tasks,omitempty"`
	ReplayEntries []model.ReplayEntry           `json:"replay_entries"`
}

// conduitFSM is the deterministic replicated state machine executed by every Raft node.
type conduitFSM struct {
	mu        sync.RWMutex
	limits    model.Limits
	secretBox *storage.SecretBox
	metrics   *metrics.Registry

	keyring       clusterKeyState
	parsedPubs    map[string]protocol.IdentityPublicKey
	parsedPrivs   map[string]protocol.IdentityPrivateKey
	tenants       map[string]model.Tenant
	clients       map[string]model.ClientRecord
	clientPubIdx  map[string]string
	listeners     map[string]model.ListenerGrant
	reservations  map[string]model.ListenerGrant
	sessions      map[string]model.SessionRecord
	tasks         map[string]model.TaskRecord
	sessionTasks  map[string][]string
	taskIdempIdx  map[string]string
	prunedTasks   map[string]string
	prunedOrder   []string
	prunedHead    int
	replayEntries map[string]model.ReplayEntry

	totalQueuedTasks       int
	totalQueuedBytes       int64
	tenantQueuedTasks      map[string]int
	tenantQueuedBytes      map[string]int64
	sessionQueuedTasks     map[string]int
	sessionQueuedBytes     map[string]int64
	retainedCompletedTasks int
	retainedCompletedBytes int64

	appliedIndex atomic.Uint64
	applyCondMu  sync.Mutex
	applyCondCh  chan struct{}

	eventMu      sync.RWMutex
	eventHandler storage.EventHandler
}

func newConduitFSM(lim model.Limits, box *storage.SecretBox, reg *metrics.Registry) *conduitFSM {
	return &conduitFSM{
		limits:    lim,
		secretBox: box,
		metrics:   reg,
		keyring: clusterKeyState{
			Keys: make(map[string]*clusterKeyRecord),
		},
		parsedPubs:         make(map[string]protocol.IdentityPublicKey),
		parsedPrivs:        make(map[string]protocol.IdentityPrivateKey),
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
		tenantQueuedTasks:  make(map[string]int),
		tenantQueuedBytes:  make(map[string]int64),
		sessionQueuedTasks: make(map[string]int),
		sessionQueuedBytes: make(map[string]int64),
		applyCondCh:        make(chan struct{}),
	}
}

func (f *conduitFSM) setEventHandler(fn storage.EventHandler) {
	f.eventMu.Lock()
	f.eventHandler = fn
	f.eventMu.Unlock()
}

func (f *conduitFSM) emitEvent(ev storage.ClusterEvent) {
	f.eventMu.RLock()
	fn := f.eventHandler
	f.eventMu.RUnlock()
	if fn != nil {
		// Dispatch asynchronously so Raft Apply is never blocked by socket teardown/IO!
		go fn(ev)
	}
}

func (f *conduitFSM) markApplied(index uint64) {
	f.appliedIndex.Store(index)
	f.applyCondMu.Lock()
	close(f.applyCondCh)
	f.applyCondCh = make(chan struct{})
	f.applyCondMu.Unlock()
}

func (f *conduitFSM) waitApplied(target uint64, timeout time.Duration) {
	if target == 0 || f.appliedIndex.Load() >= target {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		f.applyCondMu.Lock()
		ch := f.applyCondCh
		f.applyCondMu.Unlock()
		if f.appliedIndex.Load() >= target {
			return
		}
		select {
		case <-ch:
		case <-timer.C:
			return
		}
	}
}

func (f *conduitFSM) rebuildKeyCachesLocked() {
	f.parsedPubs = make(map[string]protocol.IdentityPublicKey, len(f.keyring.Keys))
	f.parsedPrivs = make(map[string]protocol.IdentityPrivateKey, len(f.keyring.Keys))
	for id, rec := range f.keyring.Keys {
		if pub, err := protocol.ParseIdentityPublicKey(rec.PublicKey); err == nil {
			f.parsedPubs[id] = pub
		}
		if len(rec.PrivateKey) > 0 && rec.State != model.ServerKeyPublicOnly {
			if priv, err := protocol.ParseIdentityPrivateKey(rec.PrivateKey); err == nil {
				f.parsedPrivs[id] = priv
			}
		}
	}
}

func (f *conduitFSM) rebuildAccountingLocked() {
	f.totalQueuedTasks = 0
	f.totalQueuedBytes = 0
	f.tenantQueuedTasks = make(map[string]int)
	f.tenantQueuedBytes = make(map[string]int64)
	f.sessionQueuedTasks = make(map[string]int)
	f.sessionQueuedBytes = make(map[string]int64)
	f.retainedCompletedTasks = 0
	f.retainedCompletedBytes = 0
	for _, t := range f.tasks {
		if t.State == model.TaskCompleted {
			f.retainedCompletedTasks++
			f.retainedCompletedBytes += int64(len(t.Payload) + len(t.ResultPayload))
			continue
		}
		sess, ok := f.sessions[t.SessionID]
		if !ok || sess.State != model.SessionActive {
			continue
		}
		sz := int64(len(t.Payload))
		f.totalQueuedTasks++
		f.totalQueuedBytes += sz
		f.tenantQueuedTasks[t.TenantID]++
		f.tenantQueuedBytes[t.TenantID] += sz
		f.sessionQueuedTasks[t.SessionID]++
		f.sessionQueuedBytes[t.SessionID] += sz
	}
	f.syncMetricsLocked()
}

func (f *conduitFSM) syncMetricsLocked() {
	if f.metrics == nil {
		return
	}
	var activeSess int64
	for _, s := range f.sessions {
		if s.State == model.SessionActive {
			activeSess++
		}
	}
	f.metrics.ActiveSessions.Store(activeSess)
	f.metrics.QueuedTasks.Store(int64(f.totalQueuedTasks))
	f.metrics.QueuedBytes.Store(f.totalQueuedBytes)
	f.metrics.RetainedCompletedTasks.Store(int64(f.retainedCompletedTasks))
	f.metrics.RetainedCompletedBytes.Store(f.retainedCompletedBytes)
}

func okResp(v any, idx uint64) fsmResp {
	var data json.RawMessage
	if v != nil {
		data, _ = json.Marshal(v)
	}
	return fsmResp{Data: data, LogIndex: idx}
}

func errResp(err error, idx uint64) fsmResp {
	code, msg := errToCode(err)
	return fsmResp{ErrCode: code, ErrMsg: msg, LogIndex: idx}
}

// --- Command payload DTOs ---

type initKeyringCmd struct {
	KeyID     string `json:"key_id"`
	PublicKey []byte `json:"public_key"`
	PrivKey   []byte `json:"priv_key"`
}

type stageKeyCmd struct {
	KeyID      string `json:"key_id"`
	PublicKey  []byte `json:"public_key"`
	PrivKey    []byte `json:"priv_key"`
	Transition []byte `json:"transition"`
}

type promoteKeyCmd struct {
	KeyID      string `json:"key_id"`
	Transition []byte `json:"transition"`
}

type retireKeyCmd struct {
	KeyID string `json:"key_id"`
}

type idArg struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type updateListenerStateCmd struct {
	ID      string              `json:"id"`
	State   model.ListenerState `json:"state"`
	LastErr string              `json:"last_err"`
}

type renewListenerCmd struct {
	TenantID   string `json:"tenant_id"`
	ListenerID string `json:"listener_id"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

type nonceCmd struct {
	ClientID  string    `json:"client_id"`
	NonceHex  string    `json:"nonce_hex"`
	ExpiresAt time.Time `json:"expires_at"`
}

type updateEpochCmd struct {
	SessionID     string    `json:"session_id"`
	ExpectedEpoch uint32    `json:"expected_epoch"`
	NewEpoch      uint32    `json:"new_epoch"`
	NewResumePSK  []byte    `json:"new_resume_psk"`
	ListenerID    string    `json:"listener_id"`
	RemoteAddr    string    `json:"remote_addr"`
	NewExpiry     time.Time `json:"new_expiry"`
}

type extendLeaseCmd struct {
	SessionID string    `json:"session_id"`
	NewExpiry time.Time `json:"new_expiry"`
}

type submitTaskCmd struct {
	TaskID         string `json:"task_id"`
	TenantID       string `json:"tenant_id"`
	SessionID      string `json:"session_id"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	Payload        []byte `json:"payload"`
}

type submitTaskResp struct {
	Task         model.TaskRecord `json:"task"`
	Deduplicated bool             `json:"deduplicated"`
}

type ackTasksCmd struct {
	SessionID  string `json:"session_id"`
	AckTaskSeq uint64 `json:"ack_task_seq"`
}

type recordResultCmd struct {
	SessionID  string `json:"session_id"`
	TaskID     string `json:"task_id"`
	ResultSeq  uint64 `json:"result_seq"`
	ResultCode int32  `json:"result_code"`
	Payload    []byte `json:"payload"`
}

type recordResultResp struct {
	Duplicate      bool   `json:"duplicate"`
	AckedResultSeq uint64 `json:"acked_result_seq"`
}

// Apply executes one committed Raft log entry deterministically.
func (f *conduitFSM) Apply(l *raft.Log) any {
	defer f.markApplied(l.Index)
	var cmd raftCmd
	if err := json.Unmarshal(l.Data, &cmd); err != nil {
		return errResp(err, l.Index)
	}
	now := time.Unix(0, cmd.NowUnix).UTC()

	f.mu.Lock()
	var events []storage.ClusterEvent
	resp := f.applyLocked(cmd, now, l.Index, &events)
	f.mu.Unlock()

	for _, ev := range events {
		f.emitEvent(ev)
	}
	return resp
}

func (f *conduitFSM) applyLocked(cmd raftCmd, now time.Time, idx uint64, events *[]storage.ClusterEvent) fsmResp {
	switch cmd.Type {
	case cmdInitKeyring:
		if f.keyring.ActiveID != "" {
			return okResp(nil, idx) // Idempotent: already initialized by an earlier bootstrap.
		}
		var p initKeyringCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		actAt := now
		f.keyring.Keys[p.KeyID] = &clusterKeyRecord{
			KeyID: p.KeyID, State: model.ServerKeyActive, CreatedAt: now, ActivatedAt: &actAt,
			PublicKey: append([]byte(nil), p.PublicKey...), PrivateKey: append([]byte(nil), p.PrivKey...),
		}
		f.keyring.Order = []string{p.KeyID}
		f.keyring.ActiveID = p.KeyID
		f.rebuildKeyCachesLocked()
		return okResp(nil, idx)

	case cmdStageKey:
		var p stageKeyCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		rec := &clusterKeyRecord{
			KeyID: p.KeyID, State: model.ServerKeyPending, CreatedAt: now,
			PublicKey: append([]byte(nil), p.PublicKey...), PrivateKey: append([]byte(nil), p.PrivKey...),
		}
		f.keyring.Keys[p.KeyID] = rec
		f.keyring.Order = append(f.keyring.Order, p.KeyID)
		f.keyring.Transition = append([]byte(nil), p.Transition...)
		f.rebuildKeyCachesLocked()
		*events = append(*events, storage.ClusterEvent{Kind: storage.EventKeyTransition})
		return okResp(clusterKeyView(rec), idx)

	case cmdPromoteKey:
		var p promoteKeyCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		target := f.keyring.Keys[p.KeyID]
		if target == nil {
			return errResp(fmt.Errorf("%w: server key %q", model.ErrNotFound, p.KeyID), idx)
		}
		if target.State == model.ServerKeyActive {
			return okResp(clusterKeyView(target), idx)
		}
		if target.State != model.ServerKeyPending {
			return errResp(fmt.Errorf("%w: key %q not pending", model.ErrInvalidArgument, p.KeyID), idx)
		}
		if old := f.keyring.Keys[f.keyring.ActiveID]; old != nil {
			old.State = model.ServerKeyVerifyOnly
		}
		actAt := now
		target.State = model.ServerKeyActive
		target.ActivatedAt = &actAt
		f.keyring.ActiveID = target.KeyID
		if len(p.Transition) > 0 {
			f.keyring.Transition = append([]byte(nil), p.Transition...)
		}
		f.rebuildKeyCachesLocked()
		*events = append(*events, storage.ClusterEvent{Kind: storage.EventKeyTransition})
		return okResp(clusterKeyView(target), idx)

	case cmdRetireKey:
		var p retireKeyCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		target := f.keyring.Keys[p.KeyID]
		if target == nil {
			return errResp(fmt.Errorf("%w: server key %q", model.ErrNotFound, p.KeyID), idx)
		}
		if target.State == model.ServerKeyActive {
			return errResp(fmt.Errorf("%w: cannot retire active key", model.ErrForbidden), idx)
		}
		storage.ZeroBytes(target.PrivateKey)
		target.PrivateKey = nil
		target.State = model.ServerKeyPublicOnly
		retAt := now
		target.RetiredAt = &retAt
		f.rebuildKeyCachesLocked()
		return okResp(clusterKeyView(target), idx)

	case cmdCreateTenant:
		var t model.Tenant
		if err := json.Unmarshal(cmd.Payload, &t); err != nil {
			return errResp(err, idx)
		}
		f.tenants[t.ID] = t
		return okResp(t, idx)

	case cmdDisableTenant:
		var p idArg
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		t, ok := f.tenants[p.ID]
		if !ok {
			return errResp(model.ErrNotFound, idx)
		}
		t.Disabled = true
		f.tenants[p.ID] = t
		*events = append(*events, storage.ClusterEvent{Kind: storage.EventTenantDisabled, TenantID: p.ID})
		return okResp(nil, idx)

	case cmdCreateClient:
		var c model.ClientRecord
		if err := json.Unmarshal(cmd.Payload, &c); err != nil {
			return errResp(err, idx)
		}
		t, ok := f.tenants[c.TenantID]
		if !ok || t.Disabled {
			return errResp(fmt.Errorf("%w: tenant %q", model.ErrNotFound, c.TenantID), idx)
		}
		pubHex := hex.EncodeToString(c.PublicKey)
		if existing, dup := f.clientPubIdx[pubHex]; dup {
			return errResp(fmt.Errorf("%w: public key already registered to %s", model.ErrAlreadyExists, existing), idx)
		}
		f.clients[c.ID] = c
		f.clientPubIdx[pubHex] = c.ID
		return okResp(c, idx)

	case cmdRevokeClient:
		var p idArg
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		c, ok := f.clients[p.ID]
		if !ok || (p.TenantID != "" && c.TenantID != p.TenantID) {
			return errResp(model.ErrNotFound, idx)
		}
		c.Revoked = true
		revAt := now
		c.RevokedAt = &revAt
		f.clients[p.ID] = c
		*events = append(*events, storage.ClusterEvent{Kind: storage.EventClientRevoked, TenantID: c.TenantID, ClientID: c.ID})
		return okResp(nil, idx)

	case cmdReserveListener:
		var cand model.ListenerGrant
		if err := json.Unmarshal(cmd.Payload, &cand); err != nil {
			return errResp(err, idx)
		}
		t, ok := f.tenants[cand.TenantID]
		if !ok || t.Disabled {
			return errResp(fmt.Errorf("%w: tenant %q", model.ErrNotFound, cand.TenantID), idx)
		}
		activeCnt := 0
		for _, g := range f.listeners {
			if g.TenantID == cand.TenantID && (g.State == model.ListenerActive || g.State == model.ListenerDegraded) && now.Before(g.ExpiresAt) {
				activeCnt++
			}
		}
		for _, r := range f.reservations {
			if r.TenantID == cand.TenantID {
				activeCnt++
			}
		}
		if activeCnt >= t.Quota.MaxListeners {
			return errResp(fmt.Errorf("%w: tenant listener quota (%d) reached", model.ErrQuotaExceeded, t.Quota.MaxListeners), idx)
		}
		if cand.Port > 0 {
			if reason, col := f.checkCollisionLocked(cand, now); col {
				if f.metrics != nil {
					f.metrics.ListenerCollisions.Add(1)
				}
				return errResp(fmt.Errorf("%w: %s", model.ErrCollision, reason), idx)
			}
		}
		f.reservations[cand.ID] = cand
		return okResp(cand, idx)

	case cmdCommitListener:
		var finalGrant model.ListenerGrant
		if err := json.Unmarshal(cmd.Payload, &finalGrant); err != nil {
			return errResp(err, idx)
		}
		delete(f.reservations, finalGrant.ID)
		if reason, col := f.checkCollisionLocked(finalGrant, now); col {
			return errResp(fmt.Errorf("%w: %s", model.ErrCollision, reason), idx)
		}
		finalGrant.UpdatedAt = now
		cp := finalGrant
		cp.TLSKeyPEM = append([]byte(nil), finalGrant.TLSKeyPEM...)
		cp.TLSCertPEM = append([]byte(nil), finalGrant.TLSCertPEM...)
		f.listeners[cp.ID] = cp
		return okResp(cp, idx)

	case cmdAbortReservation:
		var p idArg
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		delete(f.reservations, p.ID)
		return okResp(nil, idx)

	case cmdUpdateListenerSt:
		var p updateListenerStateCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		g, ok := f.listeners[p.ID]
		if !ok {
			return errResp(model.ErrNotFound, idx)
		}
		g.State = p.State
		g.LastError = p.LastErr
		g.UpdatedAt = now
		g.Version++
		f.listeners[p.ID] = g
		return okResp(nil, idx)

	case cmdRenewListener:
		var p renewListenerCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		g, ok := f.listeners[p.ListenerID]
		if !ok || (p.TenantID != "" && g.TenantID != p.TenantID) {
			return errResp(model.ErrNotFound, idx)
		}
		if g.State != model.ListenerActive || !now.Before(g.ExpiresAt) {
			return errResp(model.ErrExpired, idx)
		}
		g.LeaseTTLSeconds = p.TTLSeconds
		g.ExpiresAt = now.Add(time.Duration(p.TTLSeconds) * time.Second)
		g.UpdatedAt = now
		g.Version++
		f.listeners[g.ID] = g
		return okResp(g, idx)

	case cmdDeleteListener:
		var p idArg
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		g, ok := f.listeners[p.ID]
		if !ok || (p.TenantID != "" && g.TenantID != p.TenantID) {
			return errResp(model.ErrNotFound, idx)
		}
		g.State = model.ListenerDeleted
		g.UpdatedAt = now
		g.Version++
		f.listeners[g.ID] = g
		*events = append(*events, storage.ClusterEvent{
			Kind: storage.EventListenerStopped, ListenerID: g.ID, TenantID: g.TenantID, OwnerNodeID: g.OwnerNodeID,
		})
		return okResp(g, idx)

	case cmdExpireListeners:
		var expired []model.ListenerGrant
		for id, g := range f.listeners {
			if (g.State == model.ListenerActive || g.State == model.ListenerDegraded) && !now.Before(g.ExpiresAt) {
				g.State = model.ListenerExpired
				g.UpdatedAt = now
				g.Version++
				f.listeners[id] = g
				expired = append(expired, g)
				*events = append(*events, storage.ClusterEvent{
					Kind: storage.EventListenerStopped, ListenerID: g.ID, TenantID: g.TenantID, OwnerNodeID: g.OwnerNodeID,
				})
			}
		}
		return okResp(expired, idx)

	case cmdCheckRecordNonce:
		var p nonceCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		for k, e := range f.replayEntries {
			if !now.Before(e.ExpiresAt) {
				delete(f.replayEntries, k)
			}
		}
		key := p.ClientID + "\x00" + p.NonceHex
		if existing, ok := f.replayEntries[key]; ok && now.Before(existing.ExpiresAt) {
			return errResp(model.ErrReplayDetected, idx)
		}
		if len(f.replayEntries) >= f.limits.MaxReplayCacheEntries {
			return errResp(model.ErrBackpressure, idx)
		}
		f.replayEntries[key] = model.ReplayEntry{
			ClientID: p.ClientID, NonceHex: p.NonceHex, ExpiresAt: p.ExpiresAt,
		}
		return okResp(nil, idx)

	case cmdCreateSession:
		var sess model.SessionRecord
		if err := json.Unmarshal(cmd.Payload, &sess); err != nil {
			return errResp(err, idx)
		}
		t, ok := f.tenants[sess.TenantID]
		if !ok || t.Disabled {
			return errResp(model.ErrNotFound, idx)
		}
		activeCount := 0
		for _, s := range f.sessions {
			if s.TenantID == sess.TenantID && s.State == model.SessionActive {
				activeCount++
			}
		}
		if activeCount >= t.Quota.MaxSessions {
			return errResp(fmt.Errorf("%w: tenant max sessions (%d) reached", model.ErrQuotaExceeded, t.Quota.MaxSessions), idx)
		}
		cp := sess
		cp.ResumePSK = append([]byte(nil), sess.ResumePSK...)
		f.sessions[cp.ID] = cp
		f.syncMetricsLocked()
		return okResp(nil, idx)

	case cmdUpdateSessionEpoch:
		var p updateEpochCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		sess, ok := f.sessions[p.SessionID]
		if !ok {
			return errResp(model.ErrNotFound, idx)
		}
		if sess.State != model.SessionActive {
			return errResp(model.ErrClosed, idx)
		}
		if !now.Before(sess.ExpiresAt) {
			return errResp(model.ErrExpired, idx)
		}
		if sess.Epoch != p.ExpectedEpoch || p.NewEpoch <= sess.Epoch {
			return errResp(model.ErrReplayDetected, idx)
		}
		storage.ZeroBytes(sess.ResumePSK)
		sess.Epoch = p.NewEpoch
		sess.OwnerNodeID = cmd.NodeID
		sess.ResumePSK = append([]byte(nil), p.NewResumePSK...)
		sess.ListenerID = p.ListenerID
		sess.RemoteAddr = p.RemoteAddr
		sess.LastSeenAt = now
		sess.UpdatedAt = now
		sess.ExpiresAt = p.NewExpiry
		f.sessions[p.SessionID] = sess
		*events = append(*events, storage.ClusterEvent{
			Kind: storage.EventEpochSuperseded, SessionID: p.SessionID, Epoch: p.NewEpoch, OwnerNodeID: cmd.NodeID,
		})
		return okResp(sess, idx)

	case cmdExtendSessionLease:
		var p extendLeaseCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		sess, ok := f.sessions[p.SessionID]
		if !ok {
			return errResp(model.ErrNotFound, idx)
		}
		if sess.State != model.SessionActive {
			return errResp(model.ErrClosed, idx)
		}
		if !now.Before(sess.ExpiresAt) {
			return errResp(model.ErrExpired, idx)
		}
		if p.NewExpiry.After(sess.ExpiresAt) {
			sess.ExpiresAt = p.NewExpiry
		}
		sess.LastSeenAt = now
		sess.UpdatedAt = now
		f.sessions[p.SessionID] = sess
		return okResp(sess, idx)

	case cmdCloseSession:
		var p idArg
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		sess, ok := f.sessions[p.ID]
		if !ok || (p.TenantID != "" && sess.TenantID != p.TenantID) {
			return errResp(model.ErrNotFound, idx)
		}
		sess.State = model.SessionClosed
		sess.UpdatedAt = now
		f.sessions[p.ID] = sess
		f.rebuildAccountingLocked()
		*events = append(*events, storage.ClusterEvent{Kind: storage.EventSessionEvicted, SessionID: p.ID})
		return okResp(sess, idx)

	case cmdExpireSessions:
		var expired []model.SessionRecord
		for id, sess := range f.sessions {
			if sess.State == model.SessionActive && !now.Before(sess.ExpiresAt) {
				sess.State = model.SessionExpired
				sess.UpdatedAt = now
				f.sessions[id] = sess
				expired = append(expired, sess)
				*events = append(*events, storage.ClusterEvent{Kind: storage.EventSessionEvicted, SessionID: id})
			}
		}
		if len(expired) > 0 {
			f.rebuildAccountingLocked()
		}
		return okResp(expired, idx)

	case cmdSubmitTask:
		var p submitTaskCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		sess, ok := f.sessions[p.SessionID]
		if !ok || (p.TenantID != "" && sess.TenantID != p.TenantID) {
			return errResp(model.ErrNotFound, idx)
		}
		if sess.State != model.SessionActive {
			return errResp(model.ErrClosed, idx)
		}
		if !now.Before(sess.ExpiresAt) {
			return errResp(model.ErrExpired, idx)
		}
		if p.IdempotencyKey != "" {
			if existingID, dup := f.taskIdempIdx[p.SessionID+"\x00"+p.IdempotencyKey]; dup {
				if existing, found := f.tasks[existingID]; found {
					return okResp(submitTaskResp{Task: existing, Deduplicated: true}, idx)
				}
			}
		}
		tnt := f.tenants[sess.TenantID]
		sz := int64(len(p.Payload))
		if f.totalQueuedBytes+sz > f.limits.MaxTotalQueuedBytes ||
			f.tenantQueuedBytes[sess.TenantID]+sz > min(f.limits.MaxQueuedBytesPerTenant, tnt.Quota.MaxQueuedBytes) ||
			f.sessionQueuedBytes[p.SessionID]+sz > f.limits.MaxQueuedBytesPerSession ||
			f.sessionQueuedTasks[p.SessionID]+1 > f.limits.MaxQueuedTasksPerSession ||
			f.tenantQueuedTasks[sess.TenantID]+1 > min(f.limits.MaxQueuedTasksPerTenant, tnt.Quota.MaxQueuedTasks) {
			if f.metrics != nil {
				f.metrics.BackpressureRejected.Add(1)
			}
			return errResp(model.ErrBackpressure, idx)
		}
		sess.LastTaskSeq++
		sess.UpdatedAt = now
		task := model.TaskRecord{
			ID:             p.TaskID,
			SessionID:      p.SessionID,
			TenantID:       sess.TenantID,
			Seq:            sess.LastTaskSeq,
			IdempotencyKey: p.IdempotencyKey,
			Payload:        append([]byte(nil), p.Payload...),
			State:          model.TaskQueued,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		f.sessions[p.SessionID] = sess
		f.tasks[task.ID] = task
		f.sessionTasks[p.SessionID] = append(f.sessionTasks[p.SessionID], task.ID)
		if p.IdempotencyKey != "" {
			f.taskIdempIdx[p.SessionID+"\x00"+p.IdempotencyKey] = task.ID
		}
		f.totalQueuedTasks++
		f.totalQueuedBytes += sz
		f.tenantQueuedTasks[sess.TenantID]++
		f.tenantQueuedBytes[sess.TenantID] += sz
		f.sessionQueuedTasks[p.SessionID]++
		f.sessionQueuedBytes[p.SessionID] += sz
		f.syncMetricsLocked()
		*events = append(*events, storage.ClusterEvent{Kind: storage.EventTaskEnqueued, SessionID: p.SessionID})
		return okResp(submitTaskResp{Task: task, Deduplicated: false}, idx)

	case cmdAckTasks:
		var p ackTasksCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		sess, ok := f.sessions[p.SessionID]
		if !ok {
			return errResp(model.ErrNotFound, idx)
		}
		if p.AckTaskSeq > sess.AckedTaskSeq {
			sess.AckedTaskSeq = p.AckTaskSeq
			sess.LastSeenAt = now
			sess.UpdatedAt = now
			f.sessions[p.SessionID] = sess
		}
		for _, tid := range f.sessionTasks[p.SessionID] {
			t := f.tasks[tid]
			if t.Seq <= p.AckTaskSeq && (t.State == model.TaskQueued || t.State == model.TaskDelivered) {
				t.State = model.TaskAcked
				ts := now
				t.AckedAt = &ts
				t.UpdatedAt = ts
				f.tasks[tid] = t
			}
		}
		return okResp(nil, idx)

	case cmdRecordTaskResult:
		var p recordResultCmd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return errResp(err, idx)
		}
		sess, ok := f.sessions[p.SessionID]
		if !ok {
			return errResp(model.ErrNotFound, idx)
		}
		t, found := f.tasks[p.TaskID]
		if !found {
			if prunedSID, wasPruned := f.prunedTasks[p.TaskID]; wasPruned && prunedSID == p.SessionID {
				return okResp(recordResultResp{Duplicate: true, AckedResultSeq: sess.AckedResultSeq}, idx)
			}
			return errResp(model.ErrNotFound, idx)
		}
		if t.SessionID != p.SessionID {
			return errResp(model.ErrNotFound, idx)
		}
		if t.State == model.TaskCompleted {
			return okResp(recordResultResp{Duplicate: true, AckedResultSeq: sess.AckedResultSeq}, idx)
		}
		sz := int64(len(t.Payload))
		t.State = model.TaskCompleted
		t.ResultSeq = p.ResultSeq
		t.ResultCode = p.ResultCode
		t.ResultPayload = append([]byte(nil), p.Payload...)
		ts := now
		t.CompletedAt = &ts
		t.UpdatedAt = ts
		f.tasks[t.ID] = t

		if p.ResultSeq > sess.LastResultSeq {
			sess.LastResultSeq = p.ResultSeq
		}
		if p.ResultSeq > sess.AckedResultSeq {
			sess.AckedResultSeq = p.ResultSeq
		}
		if t.Seq > sess.AckedTaskSeq {
			sess.AckedTaskSeq = t.Seq
		}
		sess.LastSeenAt = now
		sess.UpdatedAt = now
		f.sessions[p.SessionID] = sess

		f.totalQueuedTasks = max(0, f.totalQueuedTasks-1)
		f.totalQueuedBytes = max(int64(0), f.totalQueuedBytes-sz)
		f.tenantQueuedTasks[t.TenantID] = max(0, f.tenantQueuedTasks[t.TenantID]-1)
		f.tenantQueuedBytes[t.TenantID] = max(int64(0), f.tenantQueuedBytes[t.TenantID]-sz)
		f.sessionQueuedTasks[p.SessionID] = max(0, f.sessionQueuedTasks[p.SessionID]-1)
		f.sessionQueuedBytes[p.SessionID] = max(int64(0), f.sessionQueuedBytes[p.SessionID]-sz)
		f.retainedCompletedTasks++
		f.retainedCompletedBytes += sz + int64(len(t.ResultPayload))
		f.pruneCompletedLocked(p.SessionID)
		f.syncMetricsLocked()
		*events = append(*events, storage.ClusterEvent{Kind: storage.EventTaskCompleted, SessionID: p.SessionID})
		return okResp(recordResultResp{Duplicate: false, AckedResultSeq: sess.AckedResultSeq}, idx)

	default:
		return errResp(fmt.Errorf("%w: unknown raft command %q", model.ErrInvalidArgument, cmd.Type), idx)
	}
}

func (f *conduitFSM) checkCollisionLocked(candidate model.ListenerGrant, now time.Time) (string, bool) {
	for _, g := range f.listeners {
		if g.ID == candidate.ID {
			continue
		}
		if g.State != model.ListenerActive && g.State != model.ListenerDegraded {
			continue
		}
		if !now.Before(g.ExpiresAt) {
			continue
		}
		if col, reason := collision.GrantsCollide(candidate, g); col {
			return reason, true
		}
	}
	for _, g := range f.reservations {
		if g.ID == candidate.ID {
			continue
		}
		if col, reason := collision.GrantsCollide(candidate, g); col {
			return reason, true
		}
	}
	return "", false
}

func (f *conduitFSM) pruneCompletedLocked(sessionID string) {
	maxPerSess := f.limits.MaxRetainedCompletedTasksPerSession
	if maxPerSess <= 0 {
		return
	}
	ids := f.sessionTasks[sessionID]
	if len(ids) <= maxPerSess {
		return
	}
	completed := 0
	for _, tid := range ids {
		if t, ok := f.tasks[tid]; ok && t.State == model.TaskCompleted {
			completed++
		}
	}
	if completed <= maxPerSess {
		return
	}
	excess := completed - maxPerSess
	dropSet := make(map[string]struct{}, excess)
	maxPrunedIdx := max(4096, maxPerSess*16)
	for _, tid := range ids {
		if len(dropSet) >= excess {
			break
		}
		t, ok := f.tasks[tid]
		if !ok || t.State != model.TaskCompleted {
			continue
		}
		dropSet[tid] = struct{}{}
		f.retainedCompletedTasks = max(0, f.retainedCompletedTasks-1)
		f.retainedCompletedBytes = max(int64(0), f.retainedCompletedBytes-int64(len(t.Payload)+len(t.ResultPayload)))
		if t.IdempotencyKey != "" {
			delete(f.taskIdempIdx, t.SessionID+"\x00"+t.IdempotencyKey)
		}
		if _, exists := f.prunedTasks[tid]; !exists {
			if len(f.prunedOrder) < maxPrunedIdx {
				f.prunedOrder = append(f.prunedOrder, tid)
			} else {
				evict := f.prunedOrder[f.prunedHead]
				delete(f.prunedTasks, evict)
				f.prunedOrder[f.prunedHead] = tid
				f.prunedHead = (f.prunedHead + 1) % maxPrunedIdx
			}
		}
		f.prunedTasks[tid] = t.SessionID
		delete(f.tasks, tid)
	}
	kept := ids[:0]
	for _, tid := range ids {
		if _, dropped := dropSet[tid]; !dropped {
			kept = append(kept, tid)
		}
	}
	f.sessionTasks[sessionID] = kept
}

func clusterKeyView(rec *clusterKeyRecord) model.ServerKeyView {
	return model.ServerKeyView{
		KeyID:           rec.KeyID,
		State:           rec.State,
		PublicKeyBase64: base64.StdEncoding.EncodeToString(rec.PublicKey),
		HasPrivateKey:   len(rec.PrivateKey) > 0 && rec.State != model.ServerKeyPublicOnly,
		CreatedAt:       rec.CreatedAt,
		ActivatedAt:     rec.ActivatedAt,
		RetiredAt:       rec.RetiredAt,
	}
}

// --- Raft Snapshot & Restore (SecretBox-sealed for sensitive fields) ---

type conduitFSMSnapshot struct {
	data []byte
}

func (s *conduitFSMSnapshot) Persist(sink raft.SnapshotSink) error {
	if _, err := sink.Write(s.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (s *conduitFSMSnapshot) Release() {}

func (f *conduitFSM) Snapshot() (raft.FSMSnapshot, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	snap := fsmSnapshotPayload{
		Keyring: clusterKeyState{
			ActiveID:   f.keyring.ActiveID,
			Keys:       make(map[string]*clusterKeyRecord, len(f.keyring.Keys)),
			Order:      append([]string(nil), f.keyring.Order...),
			Transition: append([]byte(nil), f.keyring.Transition...),
		},
	}
	for id, k := range f.keyring.Keys {
		cp := *k
		cp.PublicKey = append([]byte(nil), k.PublicKey...)
		if len(k.PrivateKey) > 0 {
			sealed, err := f.secretBox.Seal("cluster_server_key", id, k.PrivateKey)
			if err != nil {
				return nil, err
			}
			cp.PrivateKey = sealed
		}
		snap.Keyring.Keys[id] = &cp
	}
	for _, t := range f.tenants {
		snap.Tenants = append(snap.Tenants, t)
	}
	for _, c := range f.clients {
		snap.Clients = append(snap.Clients, c)
	}
	for _, l := range f.listeners {
		cp := l
		if len(l.TLSKeyPEM) > 0 {
			sealed, err := f.secretBox.Seal("listener_tls_key", l.ID, l.TLSKeyPEM)
			if err != nil {
				return nil, err
			}
			cp.TLSKeyPEM = sealed
		}
		snap.Listeners = append(snap.Listeners, cp)
	}
	for _, s := range f.sessions {
		cp := s
		if len(s.ResumePSK) > 0 {
			sealed, err := f.secretBox.Seal("session_resume_psk", s.ID, s.ResumePSK)
			if err != nil {
				return nil, err
			}
			cp.ResumePSK = sealed
		}
		snap.Sessions = append(snap.Sessions, cp)
	}
	for _, t := range f.tasks {
		snap.Tasks = append(snap.Tasks, t)
	}
	if len(f.prunedTasks) > 0 {
		snap.PrunedTasks = make(map[string]string, len(f.prunedTasks))
		for k, v := range f.prunedTasks {
			snap.PrunedTasks[k] = v
		}
	}
	for _, r := range f.replayEntries {
		snap.ReplayEntries = append(snap.ReplayEntries, r)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	return &conduitFSMSnapshot{data: raw}, nil
}

func (f *conduitFSM) Restore(rc io.ReadCloser) error {
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	var snap fsmSnapshotPayload
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.keyring = clusterKeyState{
		ActiveID:   snap.Keyring.ActiveID,
		Keys:       make(map[string]*clusterKeyRecord, len(snap.Keyring.Keys)),
		Order:      append([]string(nil), snap.Keyring.Order...),
		Transition: append([]byte(nil), snap.Keyring.Transition...),
	}
	for id, k := range snap.Keyring.Keys {
		cp := *k
		if len(k.PrivateKey) > 0 {
			plain, err := f.secretBox.Open("cluster_server_key", id, k.PrivateKey)
			if err != nil {
				return err
			}
			cp.PrivateKey = plain
		}
		f.keyring.Keys[id] = &cp
	}
	f.rebuildKeyCachesLocked()

	f.tenants = make(map[string]model.Tenant, len(snap.Tenants))
	for _, t := range snap.Tenants {
		f.tenants[t.ID] = t
	}
	f.clients = make(map[string]model.ClientRecord, len(snap.Clients))
	f.clientPubIdx = make(map[string]string, len(snap.Clients))
	for _, c := range snap.Clients {
		f.clients[c.ID] = c
		f.clientPubIdx[hex.EncodeToString(c.PublicKey)] = c.ID
	}
	f.listeners = make(map[string]model.ListenerGrant, len(snap.Listeners))
	f.reservations = make(map[string]model.ListenerGrant)
	for _, l := range snap.Listeners {
		cp := l
		if len(l.TLSKeyPEM) > 0 {
			plain, err := f.secretBox.Open("listener_tls_key", l.ID, l.TLSKeyPEM)
			if err != nil {
				return err
			}
			cp.TLSKeyPEM = plain
		}
		f.listeners[cp.ID] = cp
	}
	f.sessions = make(map[string]model.SessionRecord, len(snap.Sessions))
	for _, s := range snap.Sessions {
		cp := s
		if len(s.ResumePSK) > 0 {
			plain, err := f.secretBox.Open("session_resume_psk", s.ID, s.ResumePSK)
			if err != nil {
				return err
			}
			cp.ResumePSK = plain
		}
		f.sessions[cp.ID] = cp
	}
	f.tasks = make(map[string]model.TaskRecord, len(snap.Tasks))
	f.sessionTasks = make(map[string][]string)
	f.taskIdempIdx = make(map[string]string)
	for _, t := range snap.Tasks {
		f.tasks[t.ID] = t
		f.sessionTasks[t.SessionID] = append(f.sessionTasks[t.SessionID], t.ID)
		if t.IdempotencyKey != "" {
			f.taskIdempIdx[t.SessionID+"\x00"+t.IdempotencyKey] = t.ID
		}
	}
	for sid := range f.sessionTasks {
		sort.Slice(f.sessionTasks[sid], func(i, j int) bool {
			return f.tasks[f.sessionTasks[sid][i]].Seq < f.tasks[f.sessionTasks[sid][j]].Seq
		})
	}
	f.prunedTasks = make(map[string]string, len(snap.PrunedTasks))
	f.prunedOrder = nil
	f.prunedHead = 0
	for k, v := range snap.PrunedTasks {
		f.prunedTasks[k] = v
		f.prunedOrder = append(f.prunedOrder, k)
	}
	f.replayEntries = make(map[string]model.ReplayEntry, len(snap.ReplayEntries))
	for _, r := range snap.ReplayEntries {
		f.replayEntries[r.ClientID+"\x00"+r.NonceHex] = r
	}
	f.rebuildAccountingLocked()
	return nil
}
