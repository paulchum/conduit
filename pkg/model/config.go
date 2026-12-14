package model

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"time"
)

const (
	AuditTrafficLifecycle = "lifecycle"
	AuditTrafficVerbose   = "verbose"
)

// ControlToken configures a bearer credential for the local control API.
type ControlToken struct {
	Name     string // Human-readable actor name for audit logs
	Token    string // Raw secret token (hashed with SHA-384 on load, never logged)
	Role     string // "admin" or "tenant"
	TenantID string // Required when Role == "tenant"
}

// Limits defines hard bounds on connections, memory, queues, message sizes, and rates.
type Limits struct {
	// Connection bounds
	MaxTotalConnections              int
	MaxConnectionsPerListener        int
	MaxConnectionsPerTenant          int
	MaxPendingHandshakes             int
	MaxConcurrentHTTPSPollsTotal     int
	MaxConcurrentHTTPSPollsPerTenant int

	// Memory & queue bounds
	MaxTotalQueuedBytes                 int64
	MaxQueuedBytesPerTenant             int64
	MaxQueuedBytesPerSession            int64
	MaxQueuedTasksPerSession            int
	MaxQueuedTasksPerTenant             int
	MaxOutboundFramesPerConn            int
	MaxRetainedCompletedTasksPerSession int
	MaxRetainedCompletedBytes           int64
	MaxInMemoryAuditRecords             int
	MaxAuditSegmentBytes                int64
	MaxDNSReassemblyBytes               int64
	MaxDNSReassemblyEntries             int
	MaxUDPReassemblyBytes               int64
	MaxUDPReassemblyEntries             int
	MaxReplayCacheEntries               int
	MaxStreamsPerSession                int
	MaxStreamWindowBytes                int
	MaxStreamChunkBytes                 int
	MaxStreamBufferBytesPerSession      int

	// Message size bounds
	MaxFrameBytes         int
	MaxTaskPayloadBytes   int
	MaxResultPayloadBytes int
	MaxControlBodyBytes   int64
	MaxUDPPacketBytes     int
	MaxDNSPacketBytes     int
	MaxWALRecordBytes     int

	// Rate limits
	PerIPRatePerSec        float64
	PerIPBurst             int
	MaxTrackedSourceIPs    int
	ControlRatePerSec      float64
	ControlBurst           int
	HandshakeRatePerSec    float64
	HandshakeBurst         int
	SessionFrameRatePerSec float64
	SessionFrameBurst      int

	// Timeouts & leases
	HandshakeTimeout        time.Duration
	ReadTimeout             time.Duration
	WriteTimeout            time.Duration
	IdleConnTimeout         time.Duration
	HTTPSPollWait           time.Duration
	DNSReassemblyTTL        time.Duration
	UDPReassemblyTTL        time.Duration
	MaxClockSkew            time.Duration
	DefaultListenerLeaseTTL time.Duration
	MaxListenerLeaseTTL     time.Duration
	DefaultSessionLeaseTTL  time.Duration
	LeaseReapInterval       time.Duration
	ShutdownTimeout         time.Duration

	// Default tenant quotas when unspecified
	DefaultTenantQuota TenantQuota

	// Storage compaction threshold (number of WAL records before auto-compaction)
	WALCompactionThreshold int
}

// ClusterPeer identifies a peer node in a multi-node Conduit HA Raft cluster.
type ClusterPeer struct {
	NodeID   string `json:"node_id"`
	RaftAddr string `json:"raft_addr"`
	RPCAddr  string `json:"rpc_addr"`
}

// ClusterConfig configures optional multi-node HA state replication via embedded Raft
// secured by mutual TLS 1.3 with hybrid post-quantum key exchange (SecP384r1MLKEM1024).
type ClusterConfig struct {
	NodeID           string        `json:"node_id"`
	RaftBindAddr     string        `json:"raft_bind_addr"`
	RPCBindAddr      string        `json:"rpc_bind_addr"`
	Bootstrap        bool          `json:"bootstrap"`
	Peers            []ClusterPeer `json:"peers"`
	ClusterCAPEM     []byte        `json:"-"` // ECDSA P-384 cluster root CA certificate PEM
	NodeCertPEM      []byte        `json:"-"` // Per-node ECDSA P-384 mTLS leaf certificate PEM
	NodeKeyPEM       []byte        `json:"-"` // Per-node ECDSA P-384 mTLS private key PEM
	HeartbeatTimeout time.Duration `json:"heartbeat_timeout,omitempty"`
	ElectionTimeout  time.Duration `json:"election_timeout,omitempty"`
}

// Config configures the embeddable backend.
type Config struct {
	DataDir string
	NodeID  string // Optional logical node ID (defaults to Cluster.NodeID or "local")

	// Optional multi-node HA Raft cluster configuration. When nil, single-node local WAL+snapshot store is used.
	Cluster *ClusterConfig

	// Optional 32-byte AES-256 master key for encryption-at-rest of server.key, ResumePSK, and TLSKeyPEM.
	StorageMasterKey []byte

	// Control plane binding (local only: "unix:///path/to.sock" or "127.0.0.1:8080" or "[::1]:8080").
	// If empty, the HTTP control server is not started (pure Go embedded mode).
	ControlListenAddr string
	AllowNonLocalCtrl bool // Must be explicitly set true to bind non-loopback control addresses
	ControlTokens     []ControlToken
	GlobalSourceAllow []string

	// Audit traffic mode: "lifecycle" (default) or "verbose" (also audits accepted encrypted Heartbeat/Ack).
	AuditTrafficMode string

	// Optional external sink invoked whenever a signed AuditCheckpoint anchor is created.
	AuditAnchorSink func(ctx context.Context, cp AuditCheckpoint) error

	// Optional callback admission audit hook invoked by public callback listeners (for embedding hosts).
	CallbackAuditHook func(grant ListenerGrant, verifiedPeerIP string, accepted bool) error

	// Optional external TLS GetCertificate hook (e.g. host ACME / pre-provisioned certs) consulted for HTTPS listeners.
	ExternalGetCertificate func(hello *tls.ClientHelloInfo) (*tls.Certificate, error)

	// When true, active session traffic does NOT extend session ExpiresAt (strict fixed lease).
	DisableSessionSlidingRenewal bool

	Limits              Limits
	Logger              *slog.Logger
	NowFunc             func() time.Time // Optional injectable clock for deterministic tests
	DisableAutoCompact  bool
	DisableFSyncForTest bool // Always false in production; only for high-throughput microbenchmarks if opted in
}

func DefaultLimits() Limits {
	return Limits{
		MaxTotalConnections:              4096,
		MaxConnectionsPerListener:        1024,
		MaxConnectionsPerTenant:          1024,
		MaxPendingHandshakes:             512,
		MaxConcurrentHTTPSPollsTotal:     1024,
		MaxConcurrentHTTPSPollsPerTenant: 128,

		MaxTotalQueuedBytes:                 64 << 20, // 64 MiB
		MaxQueuedBytesPerTenant:             16 << 20, // 16 MiB
		MaxQueuedBytesPerSession:            4 << 20,  // 4 MiB
		MaxQueuedTasksPerSession:            256,
		MaxQueuedTasksPerTenant:             4096,
		MaxOutboundFramesPerConn:            64,
		MaxRetainedCompletedTasksPerSession: 512,
		MaxRetainedCompletedBytes:           32 << 20, // 32 MiB
		MaxInMemoryAuditRecords:             4096,
		MaxAuditSegmentBytes:                16 << 20, // 16 MiB
		MaxDNSReassemblyBytes:               4 << 20,  // 4 MiB
		MaxDNSReassemblyEntries:             1024,
		MaxUDPReassemblyBytes:               4 << 20, // 4 MiB
		MaxUDPReassemblyEntries:             1024,
		MaxReplayCacheEntries:               65536,
		MaxStreamsPerSession:                16,
		MaxStreamWindowBytes:                256 << 10, // 256 KiB per-stream credit window
		MaxStreamChunkBytes:                 32 << 10,  // 32 KiB max chunk payload
		MaxStreamBufferBytesPerSession:      2 << 20,   // 2 MiB aggregate buffered stream bytes/session

		MaxFrameBytes:         64 << 10, // 64 KiB
		MaxTaskPayloadBytes:   48 << 10, // 48 KiB
		MaxResultPayloadBytes: 48 << 10, // 48 KiB
		MaxControlBodyBytes:   1 << 20,  // 1 MiB
		MaxUDPPacketBytes:     1400,
		MaxDNSPacketBytes:     4096,
		MaxWALRecordBytes:     4 << 20, // 4 MiB

		PerIPRatePerSec:        200,
		PerIPBurst:             600,
		MaxTrackedSourceIPs:    16384,
		ControlRatePerSec:      200,
		ControlBurst:           400,
		HandshakeRatePerSec:    200,
		HandshakeBurst:         400,
		SessionFrameRatePerSec: 500,
		SessionFrameBurst:      1000,

		HandshakeTimeout:        15 * time.Second,
		ReadTimeout:             30 * time.Second,
		WriteTimeout:            10 * time.Second,
		IdleConnTimeout:         60 * time.Second,
		HTTPSPollWait:           2 * time.Second,
		DNSReassemblyTTL:        15 * time.Second,
		UDPReassemblyTTL:        10 * time.Second,
		MaxClockSkew:            5 * time.Minute,
		DefaultListenerLeaseTTL: 1 * time.Hour,
		MaxListenerLeaseTTL:     24 * time.Hour,
		DefaultSessionLeaseTTL:  24 * time.Hour,
		LeaseReapInterval:       1 * time.Second,
		ShutdownTimeout:         10 * time.Second,

		DefaultTenantQuota: TenantQuota{
			MaxListeners:   64,
			MaxSessions:    256,
			MaxQueuedTasks: 1024,
			MaxQueuedBytes: 16 << 20,
		},

		WALCompactionThreshold: 2000,
	}
}

func DefaultConfig(dataDir string) Config {
	return Config{
		DataDir:          dataDir,
		AuditTrafficMode: AuditTrafficLifecycle,
		Limits:           DefaultLimits(),
	}
}

func (c *Config) ApplyDefaults() {
	if c.NodeID == "" {
		if c.Cluster != nil && c.Cluster.NodeID != "" {
			c.NodeID = c.Cluster.NodeID
		} else {
			c.NodeID = "local"
		}
	}
	if c.AuditTrafficMode == "" {
		c.AuditTrafficMode = AuditTrafficLifecycle
	}
	def := DefaultLimits()
	l := &c.Limits
	if l.MaxTotalConnections <= 0 {
		l.MaxTotalConnections = def.MaxTotalConnections
	}
	if l.MaxConnectionsPerListener <= 0 {
		l.MaxConnectionsPerListener = def.MaxConnectionsPerListener
	}
	if l.MaxConnectionsPerTenant <= 0 {
		l.MaxConnectionsPerTenant = def.MaxConnectionsPerTenant
	}
	if l.MaxPendingHandshakes <= 0 {
		l.MaxPendingHandshakes = def.MaxPendingHandshakes
	}
	if l.MaxConcurrentHTTPSPollsTotal <= 0 {
		l.MaxConcurrentHTTPSPollsTotal = def.MaxConcurrentHTTPSPollsTotal
	}
	if l.MaxConcurrentHTTPSPollsPerTenant <= 0 {
		l.MaxConcurrentHTTPSPollsPerTenant = def.MaxConcurrentHTTPSPollsPerTenant
	}
	if l.MaxTotalQueuedBytes <= 0 {
		l.MaxTotalQueuedBytes = def.MaxTotalQueuedBytes
	}
	if l.MaxQueuedBytesPerTenant <= 0 {
		l.MaxQueuedBytesPerTenant = def.MaxQueuedBytesPerTenant
	}
	if l.MaxQueuedBytesPerSession <= 0 {
		l.MaxQueuedBytesPerSession = def.MaxQueuedBytesPerSession
	}
	if l.MaxQueuedTasksPerSession <= 0 {
		l.MaxQueuedTasksPerSession = def.MaxQueuedTasksPerSession
	}
	if l.MaxQueuedTasksPerTenant <= 0 {
		l.MaxQueuedTasksPerTenant = def.MaxQueuedTasksPerTenant
	}
	if l.MaxOutboundFramesPerConn <= 0 {
		l.MaxOutboundFramesPerConn = def.MaxOutboundFramesPerConn
	}
	if l.MaxRetainedCompletedTasksPerSession <= 0 {
		l.MaxRetainedCompletedTasksPerSession = def.MaxRetainedCompletedTasksPerSession
	}
	if l.MaxRetainedCompletedBytes <= 0 {
		l.MaxRetainedCompletedBytes = def.MaxRetainedCompletedBytes
	}
	if l.MaxInMemoryAuditRecords <= 0 {
		l.MaxInMemoryAuditRecords = def.MaxInMemoryAuditRecords
	}
	if l.MaxAuditSegmentBytes <= 0 {
		l.MaxAuditSegmentBytes = def.MaxAuditSegmentBytes
	}
	if l.MaxDNSReassemblyBytes <= 0 {
		l.MaxDNSReassemblyBytes = def.MaxDNSReassemblyBytes
	}
	if l.MaxDNSReassemblyEntries <= 0 {
		l.MaxDNSReassemblyEntries = def.MaxDNSReassemblyEntries
	}
	if l.MaxUDPReassemblyBytes <= 0 {
		l.MaxUDPReassemblyBytes = def.MaxUDPReassemblyBytes
	}
	if l.MaxUDPReassemblyEntries <= 0 {
		l.MaxUDPReassemblyEntries = def.MaxUDPReassemblyEntries
	}
	if l.MaxReplayCacheEntries <= 0 {
		l.MaxReplayCacheEntries = def.MaxReplayCacheEntries
	}
	if l.MaxStreamsPerSession <= 0 {
		l.MaxStreamsPerSession = def.MaxStreamsPerSession
	}
	if l.MaxStreamWindowBytes <= 0 {
		l.MaxStreamWindowBytes = def.MaxStreamWindowBytes
	}
	if l.MaxStreamChunkBytes <= 0 {
		l.MaxStreamChunkBytes = def.MaxStreamChunkBytes
	}
	if l.MaxStreamBufferBytesPerSession <= 0 {
		l.MaxStreamBufferBytesPerSession = def.MaxStreamBufferBytesPerSession
	}
	if l.MaxFrameBytes <= 0 {
		l.MaxFrameBytes = def.MaxFrameBytes
	}
	if l.MaxTaskPayloadBytes <= 0 {
		l.MaxTaskPayloadBytes = def.MaxTaskPayloadBytes
	}
	if l.MaxResultPayloadBytes <= 0 {
		l.MaxResultPayloadBytes = def.MaxResultPayloadBytes
	}
	if l.MaxControlBodyBytes <= 0 {
		l.MaxControlBodyBytes = def.MaxControlBodyBytes
	}
	if l.MaxUDPPacketBytes <= 0 {
		l.MaxUDPPacketBytes = def.MaxUDPPacketBytes
	}
	if l.MaxDNSPacketBytes <= 0 {
		l.MaxDNSPacketBytes = def.MaxDNSPacketBytes
	}
	if l.MaxWALRecordBytes <= 0 {
		l.MaxWALRecordBytes = def.MaxWALRecordBytes
	}
	if l.PerIPRatePerSec <= 0 {
		l.PerIPRatePerSec = def.PerIPRatePerSec
	}
	if l.PerIPBurst <= 0 {
		l.PerIPBurst = def.PerIPBurst
	}
	if l.MaxTrackedSourceIPs <= 0 {
		l.MaxTrackedSourceIPs = def.MaxTrackedSourceIPs
	}
	if l.ControlRatePerSec <= 0 {
		l.ControlRatePerSec = def.ControlRatePerSec
	}
	if l.ControlBurst <= 0 {
		l.ControlBurst = def.ControlBurst
	}
	if l.HandshakeRatePerSec <= 0 {
		l.HandshakeRatePerSec = def.HandshakeRatePerSec
	}
	if l.HandshakeBurst <= 0 {
		l.HandshakeBurst = def.HandshakeBurst
	}
	if l.SessionFrameRatePerSec <= 0 {
		l.SessionFrameRatePerSec = def.SessionFrameRatePerSec
	}
	if l.SessionFrameBurst <= 0 {
		l.SessionFrameBurst = def.SessionFrameBurst
	}
	if l.HandshakeTimeout <= 0 {
		l.HandshakeTimeout = def.HandshakeTimeout
	}
	if l.ReadTimeout <= 0 {
		l.ReadTimeout = def.ReadTimeout
	}
	if l.WriteTimeout <= 0 {
		l.WriteTimeout = def.WriteTimeout
	}
	if l.IdleConnTimeout <= 0 {
		l.IdleConnTimeout = def.IdleConnTimeout
	}
	if l.HTTPSPollWait <= 0 {
		l.HTTPSPollWait = def.HTTPSPollWait
	}
	if l.DNSReassemblyTTL <= 0 {
		l.DNSReassemblyTTL = def.DNSReassemblyTTL
	}
	if l.UDPReassemblyTTL <= 0 {
		l.UDPReassemblyTTL = def.UDPReassemblyTTL
	}
	if l.MaxClockSkew <= 0 {
		l.MaxClockSkew = def.MaxClockSkew
	}
	if l.DefaultListenerLeaseTTL <= 0 {
		l.DefaultListenerLeaseTTL = def.DefaultListenerLeaseTTL
	}
	if l.MaxListenerLeaseTTL <= 0 {
		l.MaxListenerLeaseTTL = def.MaxListenerLeaseTTL
	}
	if l.DefaultSessionLeaseTTL <= 0 {
		l.DefaultSessionLeaseTTL = def.DefaultSessionLeaseTTL
	}
	if l.LeaseReapInterval <= 0 {
		l.LeaseReapInterval = def.LeaseReapInterval
	}
	if l.ShutdownTimeout <= 0 {
		l.ShutdownTimeout = def.ShutdownTimeout
	}
	if l.DefaultTenantQuota.MaxListeners <= 0 {
		l.DefaultTenantQuota.MaxListeners = def.DefaultTenantQuota.MaxListeners
	}
	if l.DefaultTenantQuota.MaxSessions <= 0 {
		l.DefaultTenantQuota.MaxSessions = def.DefaultTenantQuota.MaxSessions
	}
	if l.DefaultTenantQuota.MaxQueuedTasks <= 0 {
		l.DefaultTenantQuota.MaxQueuedTasks = def.DefaultTenantQuota.MaxQueuedTasks
	}
	if l.DefaultTenantQuota.MaxQueuedBytes <= 0 {
		l.DefaultTenantQuota.MaxQueuedBytes = def.DefaultTenantQuota.MaxQueuedBytes
	}
	if l.WALCompactionThreshold <= 0 {
		l.WALCompactionThreshold = def.WALCompactionThreshold
	}
}

func (c *Config) Validate() error {
	if c.DataDir == "" {
		return fmt.Errorf("%w: DataDir is required", ErrInvalidArgument)
	}
	// Fail-closed validation of GlobalSourceAllow: invalid IP/CIDR must refuse startup, never fail open.
	if _, _, err := ParseAllowlist(c.GlobalSourceAllow); err != nil {
		return fmt.Errorf("%w: GlobalSourceAllow: %v", ErrInvalidArgument, err)
	}
	if len(c.StorageMasterKey) != 0 && len(c.StorageMasterKey) != 32 {
		return fmt.Errorf("%w: StorageMasterKey must be 0 or 32 bytes (AES-256)", ErrInvalidArgument)
	}
	if c.AuditTrafficMode != "" && c.AuditTrafficMode != AuditTrafficLifecycle && c.AuditTrafficMode != AuditTrafficVerbose {
		return fmt.Errorf("%w: invalid AuditTrafficMode %q", ErrInvalidArgument, c.AuditTrafficMode)
	}
	if c.Limits.MaxTaskPayloadBytes > c.Limits.MaxFrameBytes {
		return fmt.Errorf("%w: MaxTaskPayloadBytes cannot exceed MaxFrameBytes", ErrInvalidArgument)
	}
	if c.Limits.MaxResultPayloadBytes > c.Limits.MaxFrameBytes {
		return fmt.Errorf("%w: MaxResultPayloadBytes cannot exceed MaxFrameBytes", ErrInvalidArgument)
	}
	for _, t := range c.ControlTokens {
		if t.Token == "" {
			return fmt.Errorf("%w: empty control token", ErrInvalidArgument)
		}
		if t.Role != "admin" && t.Role != "tenant" {
			return fmt.Errorf("%w: invalid control token role %q", ErrInvalidArgument, t.Role)
		}
		if t.Role == "tenant" && t.TenantID == "" {
			return fmt.Errorf("%w: tenant-scoped token requires TenantID", ErrInvalidArgument)
		}
	}
	return nil
}
