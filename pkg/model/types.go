package model

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type Protocol string

const (
	ProtocolTCP   Protocol = "tcp"
	ProtocolUDP   Protocol = "udp"
	ProtocolHTTPS Protocol = "https"
	ProtocolHTTP  Protocol = "http" // Strictly loopback-only + requires TrustedProxyCIDRs
	ProtocolDNS   Protocol = "dns"
	ProtocolQUIC  Protocol = "quic" // RFC 9000 QUIC over UDP with hybrid-PQ TLS 1.3 + SNI multiplexing
)

func (p Protocol) Valid() bool {
	switch p {
	case ProtocolTCP, ProtocolUDP, ProtocolHTTPS, ProtocolHTTP, ProtocolDNS, ProtocolQUIC:
		return true
	default:
		return false
	}
}

type DNSTransport string

const (
	DNSTransportBoth DNSTransport = "both"
	DNSTransportUDP  DNSTransport = "udp"
	DNSTransportTCP  DNSTransport = "tcp"
)

func (d DNSTransport) Valid() bool {
	switch d {
	case DNSTransportBoth, DNSTransportUDP, DNSTransportTCP:
		return true
	default:
		return false
	}
}

type ListenerState string

const (
	ListenerActive   ListenerState = "active"
	ListenerDegraded ListenerState = "degraded"
	ListenerExpired  ListenerState = "expired"
	ListenerDeleted  ListenerState = "deleted"
)

type SessionState string

const (
	SessionActive  SessionState = "active"
	SessionClosed  SessionState = "closed"
	SessionExpired SessionState = "expired"
)

type TaskState string

const (
	TaskQueued    TaskState = "queued"
	TaskDelivered TaskState = "delivered"
	TaskAcked     TaskState = "acked"
	TaskCompleted TaskState = "completed"
)

// RandomHexID generates a prefixed server-assigned identifier using CSPRNG.
func RandomHexID(prefix string, numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("csprng failure: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(b), nil
}

// ParseBinaryID parses a prefixed 16-byte ID such as cli_<32hex> or ses_<32hex>.
func ParseBinaryID(id, expectedPrefix string) ([16]byte, error) {
	var out [16]byte
	pfx := expectedPrefix + "_"
	if !strings.HasPrefix(id, pfx) {
		return out, fmt.Errorf("%w: invalid id prefix", ErrInvalidArgument)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(id, pfx))
	if err != nil || len(raw) != 16 {
		return out, fmt.Errorf("%w: invalid binary id length", ErrInvalidArgument)
	}
	copy(out[:], raw)
	return out, nil
}

// FormatBinaryID formats a 16-byte ID with a canonical prefix.
func FormatBinaryID(prefix string, raw [16]byte) string {
	return prefix + "_" + hex.EncodeToString(raw[:])
}

// NormalizeAddr parses and canonicalizes an IP address string, unmapping IPv4-in-IPv6.
func NormalizeAddr(addr string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: invalid bind address %q", ErrInvalidArgument, addr)
	}
	return ip.Unmap(), nil
}

// ParseAllowlist validates and normalizes CIDR prefixes (also accepting bare IPs as /32 or /128).
func ParseAllowlist(cidrs []string) ([]netip.Prefix, []string, error) {
	if len(cidrs) == 0 {
		return nil, nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	canon := make([]string, 0, len(cidrs))
	seen := make(map[string]struct{}, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(s, "/") {
			var err error
			p, err = netip.ParsePrefix(s)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: invalid CIDR %q", ErrInvalidArgument, raw)
			}
			p = p.Masked()
		} else {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: invalid IP/CIDR %q", ErrInvalidArgument, raw)
			}
			ip = ip.Unmap()
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		// Unmap IPv4-mapped IPv6 prefixes if single-host or v4 range
		if p.Addr().Is4In6() {
			unmapped := p.Addr().Unmap()
			bits := p.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			p = netip.PrefixFrom(unmapped, bits).Masked()
		}
		key := p.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		prefixes = append(prefixes, p)
		canon = append(canon, key)
	}
	return prefixes, canon, nil
}

// IPAllowed checks whether remoteIP satisfies an allowlist (empty allowlist allows all).
func IPAllowed(remoteIP netip.Addr, allowlist []string) bool {
	if len(allowlist) == 0 {
		return true
	}
	ip := remoteIP.Unmap()
	for _, raw := range allowlist {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// NormalizeHostname validates and canonicalizes a hostname/zone or wildcard (* or *.domain).
func NormalizeHostname(h string) (string, error) {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", nil
	}
	if h == "*" {
		return "*", nil
	}
	wildcard := false
	check := h
	if strings.HasPrefix(h, "*.") {
		wildcard = true
		check = strings.TrimPrefix(h, "*.")
		if check == "" {
			return "", fmt.Errorf("%w: invalid wildcard hostname %q", ErrInvalidArgument, h)
		}
	}
	if len(check) > 253 {
		return "", fmt.Errorf("%w: hostname exceeds 253 bytes", ErrInvalidArgument)
	}
	labels := strings.Split(check, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("%w: invalid hostname label in %q", ErrInvalidArgument, h)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("%w: invalid label boundary in %q", ErrInvalidArgument, h)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !valid {
				return "", fmt.Errorf("%w: invalid character %q in hostname %q", ErrInvalidArgument, c, h)
			}
		}
	}
	if wildcard {
		return "*." + check, nil
	}
	return check, nil
}

type TenantQuota struct {
	MaxListeners   int   `json:"max_listeners"`
	MaxSessions    int   `json:"max_sessions"`
	MaxQueuedTasks int   `json:"max_queued_tasks"`
	MaxQueuedBytes int64 `json:"max_queued_bytes"`
}

type Tenant struct {
	ID              string      `json:"id"`
	Name            string      `json:"name"`
	CreatedAt       time.Time   `json:"created_at"`
	Disabled        bool        `json:"disabled"`
	SourceAllowlist []string    `json:"source_allowlist,omitempty"`
	Quota           TenantQuota `json:"quota"`
}

type ClientRecord struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	Name            string     `json:"name"`
	PublicKey       []byte     `json:"public_key"` // Composite PQ public key: ML-DSA-87 (2592B) || Ed25519 (32B) = 2624B
	SourceAllowlist []string   `json:"source_allowlist,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	Revoked         bool       `json:"revoked"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
}

type ListenerGrant struct {
	ID                 string        `json:"id"`
	TenantID           string        `json:"tenant_id"`
	OwnerNodeID        string        `json:"owner_node_id,omitempty"`
	Protocol           Protocol      `json:"protocol"`
	DNSTransport       DNSTransport  `json:"dns_transport,omitempty"`
	BindAddr           string        `json:"bind_addr"`
	Port               uint16        `json:"port"`
	Hostname           string        `json:"hostname,omitempty"`
	SourceAllowlist    []string      `json:"source_allowlist,omitempty"`
	TrustedProxyCIDRs  []string      `json:"trusted_proxy_cidrs,omitempty"`
	DNSAuthoritativeNS string        `json:"dns_authoritative_ns,omitempty"`
	DNSGlueAddrs       []string      `json:"dns_glue_addrs,omitempty"`
	DNSSOARName        string        `json:"dns_soa_rname,omitempty"`
	DNSSOASerial       uint32        `json:"dns_soa_serial,omitempty"`
	TLSCertPEM         []byte        `json:"tls_cert_pem,omitempty"`
	TLSKeyPEM          []byte        `json:"tls_key_pem,omitempty"`
	State              ListenerState `json:"state"`
	LastError          string        `json:"last_error,omitempty"`
	CreatedAt          time.Time     `json:"created_at"`
	UpdatedAt          time.Time     `json:"updated_at"`
	LeaseTTLSeconds    int64         `json:"lease_ttl_seconds"`
	ExpiresAt          time.Time     `json:"expires_at"`
	Version            uint64        `json:"version"`
}

// ListenerView redacts private TLS key material for API responses.
type ListenerView struct {
	ID                 string        `json:"id"`
	TenantID           string        `json:"tenant_id"`
	OwnerNodeID        string        `json:"owner_node_id,omitempty"`
	Protocol           Protocol      `json:"protocol"`
	DNSTransport       DNSTransport  `json:"dns_transport,omitempty"`
	BindAddr           string        `json:"bind_addr"`
	Port               uint16        `json:"port"`
	Hostname           string        `json:"hostname,omitempty"`
	SourceAllowlist    []string      `json:"source_allowlist,omitempty"`
	TrustedProxyCIDRs  []string      `json:"trusted_proxy_cidrs,omitempty"`
	DNSAuthoritativeNS string        `json:"dns_authoritative_ns,omitempty"`
	DNSGlueAddrs       []string      `json:"dns_glue_addrs,omitempty"`
	DNSSOARName        string        `json:"dns_soa_rname,omitempty"`
	DNSSOASerial       uint32        `json:"dns_soa_serial,omitempty"`
	TLSCertPEM         string        `json:"tls_cert_pem,omitempty"`
	State              ListenerState `json:"state"`
	LastError          string        `json:"last_error,omitempty"`
	CreatedAt          time.Time     `json:"created_at"`
	UpdatedAt          time.Time     `json:"updated_at"`
	LeaseTTLSeconds    int64         `json:"lease_ttl_seconds"`
	ExpiresAt          time.Time     `json:"expires_at"`
	Version            uint64        `json:"version"`
}

func (g ListenerGrant) View() ListenerView {
	return ListenerView{
		ID:                 g.ID,
		TenantID:           g.TenantID,
		OwnerNodeID:        g.OwnerNodeID,
		Protocol:           g.Protocol,
		DNSTransport:       g.DNSTransport,
		BindAddr:           g.BindAddr,
		Port:               g.Port,
		Hostname:           g.Hostname,
		SourceAllowlist:    append([]string(nil), g.SourceAllowlist...),
		TrustedProxyCIDRs:  append([]string(nil), g.TrustedProxyCIDRs...),
		DNSAuthoritativeNS: g.DNSAuthoritativeNS,
		DNSGlueAddrs:       append([]string(nil), g.DNSGlueAddrs...),
		DNSSOARName:        g.DNSSOARName,
		DNSSOASerial:       g.DNSSOASerial,
		TLSCertPEM:         string(g.TLSCertPEM),
		State:              g.State,
		LastError:          g.LastError,
		CreatedAt:          g.CreatedAt,
		UpdatedAt:          g.UpdatedAt,
		LeaseTTLSeconds:    g.LeaseTTLSeconds,
		ExpiresAt:          g.ExpiresAt,
		Version:            g.Version,
	}
}

type SessionRecord struct {
	ID             string       `json:"id"`
	TenantID       string       `json:"tenant_id"`
	ClientID       string       `json:"client_id"`
	ListenerID     string       `json:"listener_id"`
	OwnerNodeID    string       `json:"owner_node_id,omitempty"`
	State          SessionState `json:"state"`
	Epoch          uint32       `json:"epoch"`
	ResumePSK      []byte       `json:"resume_psk"` // Durable secret; redacted in SessionView
	CreatedAt      time.Time    `json:"created_at"`
	UpdatedAt      time.Time    `json:"updated_at"`
	LastSeenAt     time.Time    `json:"last_seen_at"`
	ExpiresAt      time.Time    `json:"expires_at"`
	RemoteAddr     string       `json:"remote_addr"`
	LastTaskSeq    uint64       `json:"last_task_seq"`
	AckedTaskSeq   uint64       `json:"acked_task_seq"`
	LastResultSeq  uint64       `json:"last_result_seq"`
	AckedResultSeq uint64       `json:"acked_result_seq"`
}

type SessionView struct {
	ID              string       `json:"id"`
	TenantID        string       `json:"tenant_id"`
	ClientID        string       `json:"client_id"`
	ListenerID      string       `json:"listener_id"`
	OwnerNodeID     string       `json:"owner_node_id,omitempty"`
	State           SessionState `json:"state"`
	Epoch           uint32       `json:"epoch"`
	CreatedAt       time.Time    `json:"created_at"`
	UpdatedAt       time.Time    `json:"updated_at"`
	LastSeenAt      time.Time    `json:"last_seen_at"`
	ExpiresAt       time.Time    `json:"expires_at"`
	RemoteAddr      string       `json:"remote_addr"`
	LastTaskSeq     uint64       `json:"last_task_seq"`
	AckedTaskSeq    uint64       `json:"acked_task_seq"`
	LastResultSeq   uint64       `json:"last_result_seq"`
	AckedResultSeq  uint64       `json:"acked_result_seq"`
	QueuedTaskCount int          `json:"queued_task_count"`
	QueuedBytes     int64        `json:"queued_bytes"`
	Connected       bool         `json:"connected"`
}

func (s SessionRecord) View(queuedTasks int, queuedBytes int64, connected bool) SessionView {
	return SessionView{
		ID:              s.ID,
		TenantID:        s.TenantID,
		ClientID:        s.ClientID,
		ListenerID:      s.ListenerID,
		OwnerNodeID:     s.OwnerNodeID,
		State:           s.State,
		Epoch:           s.Epoch,
		CreatedAt:       s.CreatedAt,
		UpdatedAt:       s.UpdatedAt,
		LastSeenAt:      s.LastSeenAt,
		ExpiresAt:       s.ExpiresAt,
		RemoteAddr:      s.RemoteAddr,
		LastTaskSeq:     s.LastTaskSeq,
		AckedTaskSeq:    s.AckedTaskSeq,
		LastResultSeq:   s.LastResultSeq,
		AckedResultSeq:  s.AckedResultSeq,
		QueuedTaskCount: queuedTasks,
		QueuedBytes:     queuedBytes,
		Connected:       connected,
	}
}

type TaskRecord struct {
	ID             string     `json:"id"`
	SessionID      string     `json:"session_id"`
	TenantID       string     `json:"tenant_id"`
	Seq            uint64     `json:"seq"`
	IdempotencyKey string     `json:"idempotency_key,omitempty"`
	Payload        []byte     `json:"payload"`
	State          TaskState  `json:"state"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	AckedAt        *time.Time `json:"acked_at,omitempty"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
	ResultSeq      uint64     `json:"result_seq,omitempty"`
	ResultPayload  []byte     `json:"result_payload,omitempty"`
	ResultCode     int32      `json:"result_code,omitempty"`
}

type ReplayEntry struct {
	ClientID  string    `json:"client_id"`
	NonceHex  string    `json:"nonce_hex"`
	ExpiresAt time.Time `json:"expires_at"`
}

type AuditRecord struct {
	Seq        uint64            `json:"seq"`
	Timestamp  time.Time         `json:"timestamp"`
	TenantID   string            `json:"tenant_id,omitempty"`
	Actor      string            `json:"actor"`
	Action     string            `json:"action"`
	TargetType string            `json:"target_type,omitempty"`
	TargetID   string            `json:"target_id,omitempty"`
	Outcome    string            `json:"outcome"`
	Reason     string            `json:"reason,omitempty"`
	RemoteAddr string            `json:"remote_addr,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	PrevHash   string            `json:"prev_hash"`
	Hash       string            `json:"hash"`
}

type AuditCheckpoint struct {
	Seq         uint64    `json:"seq"`
	Hash        string    `json:"hash"`
	Timestamp   time.Time `json:"timestamp"`
	ServerKeyID string    `json:"server_key_id"`
	Signature   []byte    `json:"signature"` // Composite ML-DSA-87 + Ed25519 signature
}

type AuditVerifyReport struct {
	VerifiedRecords uint64 `json:"verified_records"`
	SegmentsChecked int    `json:"segments_checked"`
	FirstSeq        uint64 `json:"first_seq"`
	LastSeq         uint64 `json:"last_seq"`
	LastHash        string `json:"last_hash"`
	AnchorVerified  bool   `json:"anchor_verified"`
}

// CreateListenerRequest is the typed request for creating a runtime listener.
type CreateListenerRequest struct {
	TenantID           string       `json:"tenant_id"`
	Protocol           Protocol     `json:"protocol"`
	DNSTransport       DNSTransport `json:"dns_transport,omitempty"`
	BindAddr           string       `json:"bind_addr"`
	Port               uint16       `json:"port"`
	Hostname           string       `json:"hostname,omitempty"`
	SourceAllowlist    []string     `json:"source_allowlist,omitempty"`
	TrustedProxyCIDRs  []string     `json:"trusted_proxy_cidrs,omitempty"`
	DNSAuthoritativeNS string       `json:"dns_authoritative_ns,omitempty"`
	DNSGlueAddrs       []string     `json:"dns_glue_addrs,omitempty"`
	DNSSOARName        string       `json:"dns_soa_rname,omitempty"`
	DNSSOASerial       uint32       `json:"dns_soa_serial,omitempty"`
	TLSCertPEM         string       `json:"tls_cert_pem,omitempty"`
	TLSKeyPEM          string       `json:"tls_key_pem,omitempty"`
	LeaseTTLSeconds    int64        `json:"lease_ttl_seconds,omitempty"`
}

type CreateTenantRequest struct {
	Name            string      `json:"name"`
	SourceAllowlist []string    `json:"source_allowlist,omitempty"`
	Quota           TenantQuota `json:"quota,omitempty"`
}

type CreateClientRequest struct {
	Name            string   `json:"name"`
	PublicKeyBase64 string   `json:"public_key_base64"`
	SourceAllowlist []string `json:"source_allowlist,omitempty"`
}

type SubmitTaskRequest struct {
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	PayloadBase64  string `json:"payload_base64"`
}

type RenewLeaseRequest struct {
	LeaseTTLSeconds int64 `json:"lease_ttl_seconds"`
}

type ServerKeyState string

const (
	ServerKeyPending    ServerKeyState = "pending"
	ServerKeyActive     ServerKeyState = "active"
	ServerKeyVerifyOnly ServerKeyState = "verify_only"
	ServerKeyPublicOnly ServerKeyState = "public_only"
)

type ServerKeyView struct {
	KeyID           string         `json:"key_id"`
	State           ServerKeyState `json:"state"`
	PublicKeyBase64 string         `json:"public_key_base64"`
	HasPrivateKey   bool           `json:"has_private_key"`
	CreatedAt       time.Time      `json:"created_at"`
	ActivatedAt     *time.Time     `json:"activated_at,omitempty"`
	RetiredAt       *time.Time     `json:"retired_at,omitempty"`
}

type StorageRekeyRequest struct {
	NewMasterKeyBase64 string `json:"new_master_key_base64,omitempty"`
	RotateDEK          bool   `json:"rotate_dek"`
}
