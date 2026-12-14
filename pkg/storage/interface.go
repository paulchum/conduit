package storage

import (
	"time"

	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

type ClusterEventKind string

const (
	EventEpochSuperseded ClusterEventKind = "epoch_superseded"
	EventTaskEnqueued    ClusterEventKind = "task_enqueued"
	EventTaskCompleted   ClusterEventKind = "task_completed"
	EventSessionEvicted  ClusterEventKind = "session_evicted"
	EventListenerStopped ClusterEventKind = "listener_stopped"
	EventClientRevoked   ClusterEventKind = "client_revoked"
	EventTenantDisabled  ClusterEventKind = "tenant_disabled"
	EventKeyTransition   ClusterEventKind = "key_transition"
)

// ClusterEvent delivers cross-node invalidation/wakeup hints from a replicated StateStore
// to local edge managers. Correctness never relies solely on event delivery (Epoch CAS
// fences all stale mutations), while delivery ensures sub-millisecond push & eviction.
type ClusterEvent struct {
	Kind        ClusterEventKind
	SessionID   string
	ListenerID  string
	TenantID    string
	ClientID    string
	Epoch       uint32
	OwnerNodeID string
}

type EventHandler func(ClusterEvent)

// StateStore abstracts Conduit's durable metadata, replay, keyring, task queue, and audit
// storage. Single-node deployments use *storage.Store (local WAL + CSNP v2 snapshot);
// multi-node HA deployments plug in cluster.RaftStore (or any linearizable implementation).
type StateStore interface {
	NodeID() string
	SetEventHandler(fn EventHandler)
	Close() error
	WALTruncatedOnOpen() bool
	Compact() error

	// Server composite PQ keyring & storage encryption lifecycle
	ServerPublicKey() protocol.IdentityPublicKey
	ServerPrivateKey() protocol.IdentityPrivateKey
	ServerSigningKey(preferred *[protocol.KeyIDSize]byte) (protocol.IdentityPublicKey, protocol.IdentityPrivateKey, [protocol.KeyIDSize]byte)
	ServerPublicKeyByID(keyIDHex string) (protocol.IdentityPublicKey, bool)
	ActiveKeyTransition() (*protocol.KeyTransitionPayload, bool)
	ListServerKeys() []model.ServerKeyView
	StageServerKey(actor string) (model.ServerKeyView, error)
	PromoteServerKey(keyID, actor string) (model.ServerKeyView, *model.AuditCheckpoint, error)
	RetireServerKey(keyID, actor string) (model.ServerKeyView, error)
	RekeyStorage(newMasterKey []byte, rotateDEK bool, actor string) error

	// Tenants & Clients
	CreateTenant(req model.CreateTenantRequest, actor string) (model.Tenant, error)
	GetTenant(id string) (model.Tenant, bool)
	ListTenants() []model.Tenant
	DisableTenant(id, actor string) error
	CreateClient(tenantID, name string, pubKeyBytes []byte, sourceAllow []string, actor string) (model.ClientRecord, error)
	GetClient(clientID string) (model.ClientRecord, bool)
	ListClients(tenantID string) []model.ClientRecord
	RevokeClient(tenantID, clientID, actor string) error

	// Listeners (two-phase reservation + commit)
	ReserveListener(req model.CreateListenerRequest, actor string) (*ListenerReservation, error)
	CommitListener(res *ListenerReservation, finalGrant model.ListenerGrant, actor string) (model.ListenerGrant, error)
	AbortReservation(res *ListenerReservation)
	UpdateListenerState(id string, state model.ListenerState, lastErr string) error
	RenewListenerLease(tenantID, listenerID string, ttlSeconds int64, actor string) (model.ListenerGrant, error)
	DeleteListener(tenantID, listenerID, actor string) (model.ListenerGrant, error)
	ExpireListeners() []model.ListenerGrant
	GetListener(tenantID, id string) (model.ListenerGrant, bool)
	ListListeners(tenantID string, includeInactive bool) []model.ListenerGrant

	// Replay & Sessions
	CheckAndRecordHandshakeNonce(clientID string, nonce []byte, ttl time.Duration) error
	IsReplayNonceSeen(clientID string, nonce []byte) bool
	CreateSession(sess model.SessionRecord) error
	UpdateSessionEpoch(sessionID string, expectedCurrentEpoch uint32, newEpoch uint32, newResumePSK []byte, listenerID, remoteAddr string, newExpiry time.Time) (model.SessionRecord, error)
	ExtendSessionLease(sessionID string, newExpiry time.Time) (model.SessionRecord, error)
	CloseSession(tenantID, sessionID, actor, reason string) (model.SessionRecord, error)
	ExpireSessions() []model.SessionRecord
	GetSession(tenantID, sessionID string) (model.SessionRecord, bool)
	ListSessions(tenantID string) []model.SessionRecord
	SessionQueueStats(sessionID string) (tasks int, bytes int64)

	// Tasks
	SubmitTask(tenantID, sessionID, idempotencyKey string, payload []byte, actor string) (model.TaskRecord, bool, error)
	PendingTasksAfter(sessionID string, afterSeq uint64) []model.TaskRecord
	AckTasksUpTo(sessionID string, ackTaskSeq uint64) error
	RecordTaskResult(sessionID, taskID string, resultSeq uint64, resultCode int32, payload []byte) (bool, uint64, error)
	GetTask(tenantID, sessionID, taskID string) (model.TaskRecord, bool)
	ListTasks(tenantID, sessionID string) []model.TaskRecord

	// Tamper-evident PQ-anchored Audit Log
	RotateAuditLog() (string, *model.AuditCheckpoint, error)
	CreateAuditCheckpoint() (model.AuditCheckpoint, error)
	LatestAuditCheckpoint() (model.AuditCheckpoint, bool)
	AppendAudit(tenantID, actor, action, targetType, targetID, outcome, reason, remoteAddr string, metadata map[string]string) model.AuditRecord
	ListAudit(tenantID string, action string, afterSeq uint64, limit int) []model.AuditRecord
	VerifyAuditChain(pinnedAnchor *model.AuditCheckpoint) (model.AuditVerifyReport, error)
}
