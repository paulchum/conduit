package backend

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/control"
	"github.com/paulchum/conduit/pkg/listener"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/session"
	"github.com/paulchum/conduit/pkg/storage"
	"github.com/paulchum/conduit/pkg/storage/cluster"
	"github.com/paulchum/conduit/pkg/stream"
)

// Backend is the top-level embeddable session and listener engine.
// Hosts may embed it directly in-process via Go methods, expose its authenticated
// local control HTTP API, or run it via cmd/conduitd.
type Backend struct {
	cfg       model.Config
	logger    *slog.Logger
	metrics   *metrics.Registry
	store     storage.StateStore
	sessions  *session.Manager
	listeners *listener.Manager
	ctrl      *control.Server

	mu         sync.Mutex
	started    bool
	stopped    bool
	reaperStop chan struct{}
	reaperDone chan struct{}
}

func New(cfg model.Config) (*Backend, error) {
	return NewWithStore(cfg, nil)
}

// NewWithStore constructs a Backend using a custom storage.StateStore implementation
// (e.g. cluster.RaftStore for multi-node HA); when customStore is nil, uses local WAL+snapshot storage.
func NewWithStore(cfg model.Config, customStore storage.StateStore) (*Backend, error) {
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	reg := metrics.NewRegistry()

	var store storage.StateStore
	var err error
	if customStore != nil {
		store = customStore
	} else if cfg.Cluster != nil {
		store, err = cluster.OpenRaftStore(cfg, reg)
		if err != nil {
			return nil, err
		}
	} else {
		store, err = storage.Open(cfg, reg)
		if err != nil {
			return nil, err
		}
	}
	sessMgr, err := session.NewManager(store, cfg, reg, logger)
	if err != nil {
		if customStore == nil {
			_ = store.Close()
		}
		return nil, err
	}
	lstMgr := listener.NewManager(store, sessMgr, cfg, reg, logger)

	localNode := store.NodeID()
	store.SetEventHandler(func(ev storage.ClusterEvent) {
		switch ev.Kind {
		case storage.EventEpochSuperseded:
			if ev.OwnerNodeID != localNode {
				sessMgr.EvictSupersededEpoch(ev.SessionID, ev.Epoch)
			}
		case storage.EventTaskEnqueued:
			sessMgr.NotifyTaskQueued(ev.SessionID)
		case storage.EventTaskCompleted:
			sessMgr.NotifyTaskDone()
		case storage.EventSessionEvicted:
			sessMgr.EvictSupersededEpoch(ev.SessionID, 0)
		case storage.EventListenerStopped:
			lstMgr.UnbindListenerLocal(ev.ListenerID)
		case storage.EventClientRevoked:
			sessMgr.DisconnectClientSessions(ev.ClientID)
		case storage.EventTenantDisabled:
			lstMgr.DisableTenantListeners(ev.TenantID)
			sessMgr.DisconnectTenantSessions(ev.TenantID)
		case storage.EventKeyTransition:
			sessMgr.BroadcastKeyTransition()
		}
	})

	return &Backend{
		cfg:       cfg,
		logger:    logger.With("component", "backend", "node_id", localNode),
		metrics:   reg,
		store:     store,
		sessions:  sessMgr,
		listeners: lstMgr,
	}, nil
}

// Start recovers durable listener grants (expiring stale leases first), starts the lease reaper,
// and optionally starts the authenticated local control API server.
func (b *Backend) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started {
		return nil
	}
	if b.stopped {
		return model.ErrClosed
	}

	recovered, degraded := b.listeners.RecoverActiveListeners()
	b.store.AppendAudit("", "system:backend", "server.start", "backend", "self", "ok", "", "", map[string]string{
		"recovered_listeners": fmt.Sprintf("%d", recovered),
		"degraded_listeners":  fmt.Sprintf("%d", degraded),
		"wal_truncated":       fmt.Sprintf("%v", b.store.WALTruncatedOnOpen()),
	})
	b.logger.Info("backend started",
		"recovered_listeners", recovered,
		"degraded_listeners", degraded,
		"wal_truncated", b.store.WALTruncatedOnOpen(),
	)

	if b.cfg.ControlListenAddr != "" {
		ctrl, err := control.NewServer(b.cfg, b.store, b.sessions, b.listeners, b.metrics, b.logger)
		if err != nil {
			b.listeners.Shutdown(ctx)
			return err
		}
		b.ctrl = ctrl
		b.logger.Info("control api listening", "addr", ctrl.Addr())
	}

	b.reaperStop = make(chan struct{})
	b.reaperDone = make(chan struct{})
	go b.reaperLoop()
	b.started = true
	return nil
}

func (b *Backend) reaperLoop() {
	defer close(b.reaperDone)
	ticker := time.NewTicker(b.cfg.Limits.LeaseReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-b.reaperStop:
			return
		case <-ticker.C:
			b.listeners.ReapExpiredListeners()
			b.sessions.ReapExpiredSessions()
		}
	}
}

// Shutdown performs a clean, bounded graceful shutdown:
// 1) Stop control API, 2) Stop lease reaper, 3) Politely close active sessions,
// 4) Close all public callback listeners, 5) Record audit event and flush/anchor/close durable storage.
func (b *Backend) Shutdown(ctx context.Context) error {
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return nil
	}
	b.stopped = true
	started := b.started
	ctrl := b.ctrl
	reaperStop := b.reaperStop
	reaperDone := b.reaperDone
	b.mu.Unlock()

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, b.cfg.Limits.ShutdownTimeout)
		defer cancel()
	}

	var firstErr error
	if ctrl != nil {
		if err := ctrl.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if started && reaperStop != nil {
		close(reaperStop)
		<-reaperDone
	}

	b.sessions.GracefulShutdown()
	b.listeners.Shutdown(ctx)
	b.store.AppendAudit("", "system:backend", "server.shutdown", "backend", "self", "ok", "graceful shutdown", "", nil)
	if err := b.store.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	b.logger.Info("backend shut down cleanly")
	return firstErr
}

// --- Direct Embeddable Go API ---

func (b *Backend) NodeID() string { return b.store.NodeID() }

// WaitForClusterReady waits for Raft leader election and shared composite PQ keyring
// initialization in clustered mode (no-op in single-node mode).
func (b *Backend) WaitForClusterReady(ctx context.Context) error {
	rs, ok := b.store.(*cluster.RaftStore)
	if !ok {
		return nil
	}
	if err := rs.WaitForReady(ctx); err != nil {
		return err
	}
	b.mu.Lock()
	started := b.started
	b.mu.Unlock()
	if started {
		b.listeners.RecoverActiveListeners()
	}
	return nil
}

func (b *Backend) IsClusterLeader() bool {
	if rs, ok := b.store.(*cluster.RaftStore); ok {
		return rs.IsLeader()
	}
	return true
}

func (b *Backend) ClusterLeaderID() string {
	if rs, ok := b.store.(*cluster.RaftStore); ok {
		return rs.LeaderID()
	}
	return b.store.NodeID()
}

func (b *Backend) ServerPublicKey() protocol.IdentityPublicKey { return b.store.ServerPublicKey() }
func (b *Backend) ListServerKeys() []model.ServerKeyView       { return b.store.ListServerKeys() }
func (b *Backend) StageServerKey(actor string) (model.ServerKeyView, error) {
	view, err := b.store.StageServerKey(actor)
	if err == nil {
		b.sessions.BroadcastKeyTransition()
	}
	return view, err
}
func (b *Backend) PromoteServerKey(keyID, actor string) (model.ServerKeyView, *model.AuditCheckpoint, error) {
	view, cp, err := b.store.PromoteServerKey(keyID, actor)
	if err == nil {
		b.sessions.BroadcastKeyTransition()
	}
	return view, cp, err
}
func (b *Backend) RetireServerKey(keyID, actor string) (model.ServerKeyView, error) {
	return b.store.RetireServerKey(keyID, actor)
}
func (b *Backend) RekeyStorage(newMasterKey []byte, rotateDEK bool, actor string) error {
	return b.store.RekeyStorage(newMasterKey, rotateDEK, actor)
}
func (b *Backend) ControlAddr() string {
	if b.ctrl == nil {
		return ""
	}
	return b.ctrl.Addr()
}
func (b *Backend) AddControlToken(t model.ControlToken) {
	if b.ctrl != nil {
		b.ctrl.AddToken(t)
	}
}
func (b *Backend) RevokeControlToken(name string) int {
	if b.ctrl == nil {
		return 0
	}
	return b.ctrl.RevokeToken(name)
}
func (b *Backend) Metrics() *metrics.Registry        { return b.metrics }
func (b *Backend) MetricsSnapshot() metrics.Snapshot { return b.metrics.Snapshot() }
func (b *Backend) WALTruncatedOnOpen() bool          { return b.store.WALTruncatedOnOpen() }
func (b *Backend) Compact() error                    { return b.store.Compact() }
func (b *Backend) VerifyAuditChain(pinned *model.AuditCheckpoint) (model.AuditVerifyReport, error) {
	return b.store.VerifyAuditChain(pinned)
}
func (b *Backend) RotateAuditLog() (string, *model.AuditCheckpoint, error) {
	return b.store.RotateAuditLog()
}
func (b *Backend) CreateAuditCheckpoint() (model.AuditCheckpoint, error) {
	return b.store.CreateAuditCheckpoint()
}
func (b *Backend) LatestAuditCheckpoint() (model.AuditCheckpoint, bool) {
	return b.store.LatestAuditCheckpoint()
}
func (b *Backend) ReapNow() int {
	n := b.listeners.ReapExpiredListeners()
	b.sessions.ReapExpiredSessions()
	return n
}
func (b *Backend) ReapSessionsNow() int {
	return b.sessions.ReapExpiredSessions()
}

func (b *Backend) CreateTenant(req model.CreateTenantRequest, actor string) (model.Tenant, error) {
	return b.store.CreateTenant(req, actor)
}
func (b *Backend) GetTenant(id string) (model.Tenant, bool) { return b.store.GetTenant(id) }
func (b *Backend) ListTenants() []model.Tenant              { return b.store.ListTenants() }
func (b *Backend) DisableTenant(id, actor string) error {
	if err := b.store.DisableTenant(id, actor); err != nil {
		return err
	}
	b.listeners.DisableTenantListeners(id)
	b.sessions.DisconnectTenantSessions(id)
	return nil
}

func (b *Backend) CreateClient(tenantID, name string, pub []byte, allow []string, actor string) (model.ClientRecord, error) {
	return b.store.CreateClient(tenantID, name, pub, allow, actor)
}
func (b *Backend) ListClients(tenantID string) []model.ClientRecord {
	return b.store.ListClients(tenantID)
}
func (b *Backend) RevokeClient(tenantID, clientID, actor string) error {
	if err := b.store.RevokeClient(tenantID, clientID, actor); err != nil {
		return err
	}
	b.sessions.DisconnectClientSessions(clientID)
	return nil
}

func (b *Backend) CreateListener(req model.CreateListenerRequest, actor string) (model.ListenerGrant, error) {
	return b.listeners.CreateListener(req, actor)
}
func (b *Backend) GetListener(tenantID, id string) (model.ListenerGrant, bool) {
	return b.store.GetListener(tenantID, id)
}
func (b *Backend) ListListeners(tenantID string, includeInactive bool) []model.ListenerGrant {
	return b.store.ListListeners(tenantID, includeInactive)
}
func (b *Backend) RenewListenerLease(tenantID, id string, ttlSeconds int64, actor string) (model.ListenerGrant, error) {
	return b.store.RenewListenerLease(tenantID, id, ttlSeconds, actor)
}
func (b *Backend) RecoverDegradedListener(tenantID, id, actor string) (model.ListenerGrant, error) {
	return b.listeners.RecoverDegradedListener(tenantID, id, actor)
}
func (b *Backend) DeleteListener(tenantID, id, actor string) error {
	return b.listeners.DeleteListener(tenantID, id, actor)
}
func (b *Backend) EmbedHTTPHandler(listenerID string) (http.Handler, error) {
	return b.listeners.EmbedHTTPHandler(listenerID)
}

func (b *Backend) GetSession(tenantID, id string) (model.SessionView, bool) {
	sess, ok := b.store.GetSession(tenantID, id)
	if !ok {
		return model.SessionView{}, false
	}
	qt, qb := b.store.SessionQueueStats(id)
	return sess.View(qt, qb, b.sessions.IsConnected(id)), true
}
func (b *Backend) ListSessions(tenantID string) []model.SessionView {
	list := b.store.ListSessions(tenantID)
	out := make([]model.SessionView, 0, len(list))
	for _, sess := range list {
		qt, qb := b.store.SessionQueueStats(sess.ID)
		out = append(out, sess.View(qt, qb, b.sessions.IsConnected(sess.ID)))
	}
	return out
}
func (b *Backend) CloseSession(tenantID, id, actor, reason string) (model.SessionRecord, error) {
	return b.sessions.CloseSession(tenantID, id, actor, reason)
}
func (b *Backend) OpenStream(ctx context.Context, tenantID, sessionID string, kind protocol.StreamKind, name string, offset, totalLen uint64, sha384 []byte) (*stream.Stream, error) {
	return b.sessions.OpenStream(ctx, tenantID, sessionID, kind, name, offset, totalLen, sha384)
}
func (b *Backend) AcceptStream(ctx context.Context, tenantID, sessionID string) (*stream.Stream, error) {
	return b.sessions.AcceptStream(ctx, tenantID, sessionID)
}

func (b *Backend) SubmitTask(tenantID, sessionID, idempotencyKey string, payload []byte, actor string) (model.TaskRecord, bool, error) {
	task, dup, err := b.store.SubmitTask(tenantID, sessionID, idempotencyKey, payload, actor)
	if err != nil {
		return task, dup, err
	}
	if !dup {
		b.sessions.NotifyTaskQueued(sessionID)
	}
	return task, dup, nil
}
func (b *Backend) GetTask(tenantID, sessionID, taskID string) (model.TaskRecord, bool) {
	return b.store.GetTask(tenantID, sessionID, taskID)
}

// WaitTask blocks until the specified task reaches TaskCompleted or ctx is cancelled.
func (b *Backend) WaitTask(ctx context.Context, tenantID, sessionID, taskID string) (model.TaskRecord, error) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		sig := b.sessions.TaskDoneSignal()
		t, ok := b.store.GetTask(tenantID, sessionID, taskID)
		if !ok {
			return model.TaskRecord{}, model.ErrNotFound
		}
		if t.State == model.TaskCompleted {
			return t, nil
		}
		select {
		case <-ctx.Done():
			return t, ctx.Err()
		case <-sig:
		case <-ticker.C:
		}
	}
}
func (b *Backend) ListTasks(tenantID, sessionID string) []model.TaskRecord {
	return b.store.ListTasks(tenantID, sessionID)
}
func (b *Backend) ListAudit(tenantID, action string, afterSeq uint64, limit int) []model.AuditRecord {
	return b.store.ListAudit(tenantID, action, afterSeq, limit)
}
