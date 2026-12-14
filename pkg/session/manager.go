package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/limits"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/storage"
	"github.com/paulchum/conduit/pkg/stream"
)

// TransportSink represents a live push-capable connection (e.g., TCP) attached to an active session epoch.
type TransportSink interface {
	Send(frame protocol.Frame) error
	Close(reason string)
}

// newSessionReplayWindow builds the client-to-server anti-replay window. Stream
// transports (TCP/QUIC) use a wide sliding window because their sinks may schedule
// control/task frames ahead of bulk stream frames; non-push transports keep the
// compact 64-entry sliding window.
func newSessionReplayWindow(streamTransport bool) *protocol.ReplayWindow {
	if streamTransport {
		return protocol.NewReplayWindowBits(false, protocol.StreamReplayWindowBits)
	}
	return protocol.NewReplayWindow(false)
}

type pendingHandshake struct {
	isResume          bool
	sessionID         [16]byte
	sessionIDStr      string
	baseEpoch         uint32
	nextEpoch         uint32
	client            model.ClientRecord
	clientPub         protocol.IdentityPublicKey
	listener          model.ListenerGrant
	clientNonce       [32]byte
	clientLastTaskSeq uint64
	fixedSessExpiry   time.Time
	h2                [protocol.DigestSize]byte
	keys              protocol.TrafficKeys
	remoteAddr        string
	expiresAt         time.Time
}

type activeSession struct {
	mu                 sync.Mutex
	id                 string
	idBin              [16]byte
	tenantID           string
	clientID           string
	listenerID         string
	epoch              uint32
	expiresAt          time.Time
	c2sCipher          *protocol.CipherState
	s2cCipher          *protocol.CipherState
	c2sReplay          *protocol.ReplayWindow
	frameLimiter       *limits.TokenBucket
	sink               TransportSink
	lastPushedTaskSeq  uint64
	ordered            bool
	taskNotifyCh       chan struct{}
	deliveredKeyUpdate [protocol.KeyIDSize]byte
	streams            *stream.Mux
}

// Manager implements CWP/2 hybrid post-quantum authentication, replay defense, tenant isolation,
// epoch rotation, hot-path lease enforcement, and resumable bidirectional task/result streaming.
type Manager struct {
	store                        storage.StateStore
	limits                       model.Limits
	globalSourceAllow            []string
	auditTrafficMode             string
	disableSessionSlidingRenewal bool
	metrics                      *metrics.Registry
	logger                       *slog.Logger
	nowFunc                      func() time.Time
	handshakeLimiter             *limits.TokenBucket

	mu             sync.RWMutex
	pending        map[string]*pendingHandshake   // key: "init:<sidHex>"
	pendingResumes map[string][]*pendingHandshake // key: "res:<sidHex>:<nextEpoch>"
	active         map[string]*activeSession      // key: sessionIDStr

	taskDoneMu sync.Mutex
	taskDoneCh chan struct{}
}

func NewManager(store storage.StateStore, cfg model.Config, reg *metrics.Registry, logger *slog.Logger) (*Manager, error) {
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	_, globalAllow, err := model.ParseAllowlist(cfg.GlobalSourceAllow)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid global_source_allowlist: %v", model.ErrInvalidArgument, err)
	}
	trafficMode := cfg.AuditTrafficMode
	if trafficMode == "" {
		trafficMode = "lifecycle"
	}
	return &Manager{
		store:                        store,
		limits:                       cfg.Limits,
		globalSourceAllow:            globalAllow,
		auditTrafficMode:             trafficMode,
		disableSessionSlidingRenewal: cfg.DisableSessionSlidingRenewal,
		metrics:                      reg,
		logger:                       logger.With("component", "session"),
		nowFunc:                      nowFunc,
		handshakeLimiter:             limits.NewTokenBucket(cfg.Limits.HandshakeRatePerSec, cfg.Limits.HandshakeBurst, nowFunc),
		pending:                      make(map[string]*pendingHandshake),
		pendingResumes:               make(map[string][]*pendingHandshake),
		active:                       make(map[string]*activeSession),
		taskDoneCh:                   make(chan struct{}),
	}, nil
}

// TaskDoneSignal returns a broadcast channel closed whenever any task completes or a session closes.
func (m *Manager) TaskDoneSignal() <-chan struct{} {
	m.taskDoneMu.Lock()
	ch := m.taskDoneCh
	m.taskDoneMu.Unlock()
	return ch
}

// BroadcastKeyTransition proactively pushes a signed MsgKeyUpdate frame to all currently
// connected push-capable sessions so online clients pre-pin staged/promoted keys immediately.
func (m *Manager) BroadcastKeyTransition() {
	kt, ok := m.store.ActiveKeyTransition()
	if !ok {
		return
	}
	body := kt.Encode()
	m.mu.RLock()
	sessions := make([]*activeSession, 0, len(m.active))
	for _, act := range m.active {
		sessions = append(sessions, act)
	}
	m.mu.RUnlock()

	for _, act := range sessions {
		act.mu.Lock()
		if act.sink != nil && act.s2cCipher != nil && act.deliveredKeyUpdate != kt.NewKeyID {
			if f, err := act.s2cCipher.Seal(protocol.MsgKeyUpdate, act.idBin, act.epoch, body); err == nil {
				if act.sink.Send(f) == nil {
					act.deliveredKeyUpdate = kt.NewKeyID
				}
			}
		}
		act.mu.Unlock()
	}
}

// NotifyTaskDone wakes all callers currently waiting in Backend.WaitTask.
func (m *Manager) NotifyTaskDone() {
	m.taskDoneMu.Lock()
	close(m.taskDoneCh)
	m.taskDoneCh = make(chan struct{})
	m.taskDoneMu.Unlock()
}

// CheckSourceAllowed enforces global, tenant, listener, and (optionally) client IP allowlists.
func (m *Manager) CheckSourceAllowed(remoteIP netip.Addr, listener model.ListenerGrant, client *model.ClientRecord) bool {
	if !model.IPAllowed(remoteIP, m.globalSourceAllow) {
		return false
	}
	if !model.IPAllowed(remoteIP, listener.SourceAllowlist) {
		return false
	}
	if tenant, ok := m.store.GetTenant(listener.TenantID); ok {
		if tenant.Disabled || !model.IPAllowed(remoteIP, tenant.SourceAllowlist) {
			return false
		}
	} else {
		return false
	}
	if client != nil && !model.IPAllowed(remoteIP, client.SourceAllowlist) {
		return false
	}
	return true
}

// CheckListenerLive verifies the listener grant is active and its lease has not expired.
func (m *Manager) CheckListenerLive(listener model.ListenerGrant) (model.ListenerGrant, bool) {
	live, ok := m.store.GetListener("", listener.ID)
	if !ok {
		return model.ListenerGrant{}, false
	}
	if live.State != model.ListenerActive {
		return live, false
	}
	if !m.nowFunc().UTC().Before(live.ExpiresAt) {
		return live, false
	}
	return live, true
}

// ProcessResult is returned by ProcessFrame for every incoming frame.
type ProcessResult struct {
	Replies     []protocol.Frame
	SessionID   string
	Epoch       uint32
	CloseConn   bool
	AuthSuccess bool
}

// ProcessFrame handles one incoming CWP/2 frame from any transport (TCP, UDP, HTTPS, HTTP, DNS).
func (m *Manager) ProcessFrame(
	ctx context.Context,
	listener model.ListenerGrant,
	remoteIP netip.Addr,
	remoteAddr string,
	ordered bool,
	sink TransportSink,
	maxTasksPerPoll int,
	frame protocol.Frame,
) (ProcessResult, error) {
	m.metrics.FramesReceived.Add(1)

	if frame.Header.Version != protocol.ProtocolVer2 {
		m.metrics.MalformedInputs.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "unsupported protocol version")},
			CloseConn: true,
		}, model.ErrProtocolViolation
	}

	liveGrant, live := m.CheckListenerLive(listener)
	if !live {
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeExpired, "listener expired or inactive")},
			CloseConn: true,
		}, model.ErrExpired
	}
	listener = liveGrant

	if !m.CheckSourceAllowed(remoteIP, listener, nil) {
		m.metrics.SourceRejected.Add(1)
		m.store.AppendAudit(listener.TenantID, "remote:"+remoteIP.String(), "frame.reject", "listener", listener.ID, "deny", "source ip restricted", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "forbidden")},
			CloseConn: true,
		}, model.ErrSourceRestricted
	}

	switch frame.Header.Type {
	case protocol.MsgHelloInit:
		return m.handleHelloInit(listener, remoteIP, remoteAddr, frame)
	case protocol.MsgHelloFinish:
		return m.handleHelloFinish(listener, remoteIP, remoteAddr, ordered, sink, frame)
	case protocol.MsgResumeInit:
		return m.handleResumeInit(listener, remoteIP, remoteAddr, frame)
	case protocol.MsgResumeFinish:
		return m.handleResumeFinish(listener, remoteIP, remoteAddr, ordered, sink, maxTasksPerPoll, frame)
	case protocol.MsgTaskResult, protocol.MsgAck, protocol.MsgHeartbeat, protocol.MsgClose,
		protocol.MsgStreamOpen, protocol.MsgStreamData, protocol.MsgStreamWindow, protocol.MsgStreamReset:
		return m.handleEncryptedFrame(listener, remoteIP, remoteAddr, maxTasksPerPoll, frame)
	default:
		m.metrics.MalformedInputs.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "unexpected message type")},
			CloseConn: true,
		}, model.ErrProtocolViolation
	}
}

func makeErrorFrame(sessionID [16]byte, code uint16, msg string) protocol.Frame {
	body := protocol.ErrorPayload{Code: code, Message: msg}.Encode()
	return protocol.Frame{
		Header: protocol.FrameHeader{
			Version:   protocol.ProtocolVer2,
			Type:      protocol.MsgError,
			SessionID: sessionID,
			BodyLen:   uint32(len(body)),
		},
		Body: body,
	}
}

func (m *Manager) pendingCountLocked() int {
	n := len(m.pending)
	for _, list := range m.pendingResumes {
		n += len(list)
	}
	return n
}

func (m *Manager) evictExpiredPendingLocked(now time.Time) {
	for k, p := range m.pending {
		if !now.Before(p.expiresAt) {
			delete(m.pending, k)
		}
	}
	for k, list := range m.pendingResumes {
		kept := list[:0]
		for _, p := range list {
			if now.Before(p.expiresAt) {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			delete(m.pendingResumes, k)
		} else {
			m.pendingResumes[k] = kept
		}
	}
	m.metrics.PendingHandshakes.Store(int64(m.pendingCountLocked()))
}

func (m *Manager) checkClockSkew(clientTS int64) bool {
	now := m.nowFunc().UTC().Unix()
	diff := now - clientTS
	if diff < 0 {
		diff = -diff
	}
	return time.Duration(diff)*time.Second <= m.limits.MaxClockSkew
}

func (m *Manager) handleHelloInit(listener model.ListenerGrant, remoteIP netip.Addr, remoteAddr string, frame protocol.Frame) (ProcessResult, error) {
	if !m.handshakeLimiter.Allow() {
		m.metrics.RateLimited.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeRateLimited, "rate limited")},
			CloseConn: true,
		}, model.ErrRateLimited
	}

	initMsg, err := protocol.DecodeHelloInit(frame.Body)
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "malformed hello")},
			CloseConn: true,
		}, err
	}

	if !m.checkClockSkew(initMsg.ClientTimestamp) {
		m.metrics.ReplayRejected.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "remote:"+remoteIP.String(), "session.handshake", "listener", listener.ID, "deny", "timestamp outside skew window", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "timestamp skew")},
			CloseConn: true,
		}, model.ErrReplayDetected
	}

	clientIDStr := model.FormatBinaryID("cli", initMsg.ClientID)
	client, ok := m.store.GetClient(clientIDStr)
	if !ok || client.Revoked {
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+clientIDStr, "session.handshake", "listener", listener.ID, "deny", "unknown or revoked client", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "authentication failed")},
			CloseConn: true,
		}, model.ErrUnauthorized
	}

	// Enforce strict tenant isolation on callback plane.
	if client.TenantID != listener.TenantID {
		m.metrics.TenantMismatchRejected.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+client.ID, "session.handshake", "listener", listener.ID, "deny", "cross-tenant client rejected", remoteAddr, map[string]string{
			"client_tenant": client.TenantID,
		})
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "authentication failed")},
			CloseConn: true,
		}, model.ErrForbidden
	}

	if !m.CheckSourceAllowed(remoteIP, listener, &client) {
		m.metrics.SourceRejected.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+client.ID, "session.handshake", "listener", listener.ID, "deny", "client source ip restricted", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "forbidden")},
			CloseConn: true,
		}, model.ErrSourceRestricted
	}

	if m.store.IsReplayNonceSeen(client.ID, initMsg.ClientNonce[:]) {
		m.metrics.ReplayRejected.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+client.ID, "session.handshake", "listener", listener.ID, "deny", "replayed hello nonce", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "replay detected")},
			CloseConn: true,
		}, model.ErrReplayDetected
	}

	clientPub, err := protocol.ParseIdentityPublicKey(client.PublicKey)
	if err != nil {
		m.metrics.HandshakesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "invalid client key")},
			CloseConn: true,
		}, model.ErrUnauthorized
	}

	cP384Pub, err := protocol.ParseP384Public(initMsg.ClientP384Pub[:])
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "invalid P-384 key")},
			CloseConn: true,
		}, err
	}
	cMLKEMEK, err := protocol.ParseMLKEM1024EK(initMsg.ClientMLKEMEK[:])
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "invalid ML-KEM-1024 key")},
			CloseConn: true,
		}, err
	}

	sP384Priv, err := protocol.GenerateP384()
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	ssClassical, err := sP384Priv.ECDH(cP384Pub)
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "ecdh failure")},
			CloseConn: true,
		}, model.ErrProtocolViolation
	}
	ssPQ, ctPQ := cMLKEMEK.Encapsulate()

	var sessionIDBin [16]byte
	if _, err := rand.Read(sessionIDBin[:]); err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	var serverNonce [32]byte
	if _, err := rand.Read(serverNonce[:]); err != nil {
		return ProcessResult{CloseConn: true}, err
	}

	sP384PubBytes := sP384Priv.PublicKey().Bytes()
	h1 := protocol.ComputeInitialH1(
		listener.ID, listener.TenantID, initMsg.ClientID,
		initMsg.ClientP384Pub[:], initMsg.ClientMLKEMEK[:], initMsg.ClientNonce[:], initMsg.ClientTimestamp,
		sP384PubBytes, ctPQ, serverNonce[:], sessionIDBin,
	)
	var prefKeyID *[protocol.KeyIDSize]byte
	if initMsg.HasPreferredKeyID {
		k := initMsg.PreferredServerKeyID
		prefKeyID = &k
	}
	_, srvPriv, srvKeyID := m.store.ServerSigningKey(prefKeyID)
	srvSig, err := protocol.SignServerTranscript(srvPriv, h1)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	keys, err := protocol.DeriveInitialKeys(ssPQ, ssClassical, h1)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	h2 := protocol.ComputeInitialH2(h1, srvSig, keys.ResumeConfirm)

	sessionIDStr := model.FormatBinaryID("ses", sessionIDBin)
	now := m.nowFunc().UTC()

	m.mu.Lock()
	m.evictExpiredPendingLocked(now)
	if m.pendingCountLocked() >= m.limits.MaxPendingHandshakes {
		m.mu.Unlock()
		m.metrics.BackpressureRejected.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(sessionIDBin, protocol.ErrCodeBackpressure, "handshake queue full")},
			CloseConn: true,
		}, model.ErrBackpressure
	}
	pendKey := "init:" + hex.EncodeToString(sessionIDBin[:])
	m.pending[pendKey] = &pendingHandshake{
		isResume:     false,
		sessionID:    sessionIDBin,
		sessionIDStr: sessionIDStr,
		nextEpoch:    1,
		client:       client,
		clientPub:    clientPub,
		listener:     listener,
		clientNonce:  initMsg.ClientNonce,
		h2:           h2,
		keys:         keys,
		remoteAddr:   remoteAddr,
		expiresAt:    now.Add(m.limits.HandshakeTimeout),
	}
	m.metrics.PendingHandshakes.Store(int64(m.pendingCountLocked()))
	m.mu.Unlock()

	var chal protocol.HelloChallenge
	copy(chal.ServerP384Pub[:], sP384PubBytes)
	copy(chal.ServerMLKEMCT[:], ctPQ)
	chal.ServerNonce = serverNonce
	chal.ServerKeyID = srvKeyID
	chal.ListenerID = listener.ID
	chal.TenantID = listener.TenantID
	copy(chal.ServerSig[:], srvSig)

	body := chal.Encode()
	reply := protocol.Frame{
		Header: protocol.FrameHeader{
			Version:   protocol.ProtocolVer2,
			Type:      protocol.MsgHelloChallenge,
			SessionID: sessionIDBin,
			Epoch:     0,
			Seq:       0,
			BodyLen:   uint32(len(body)),
		},
		Body: body,
	}
	return ProcessResult{Replies: []protocol.Frame{reply}, SessionID: sessionIDStr}, nil
}

func (m *Manager) handleHelloFinish(listener model.ListenerGrant, remoteIP netip.Addr, remoteAddr string, ordered bool, sink TransportSink, frame protocol.Frame) (ProcessResult, error) {
	fin, err := protocol.DecodeHelloFinish(frame.Body)
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "malformed hello finish")},
			CloseConn: true,
		}, err
	}

	pendKey := "init:" + hex.EncodeToString(frame.Header.SessionID[:])
	m.mu.Lock()
	pend, ok := m.pending[pendKey]
	if ok {
		delete(m.pending, pendKey) // single-use consumption prevents HelloFinish replay
		m.metrics.PendingHandshakes.Store(int64(m.pendingCountLocked()))
	}
	m.mu.Unlock()

	now := m.nowFunc().UTC()
	if !ok || pend.isResume || !now.Before(pend.expiresAt) || pend.listener.ID != listener.ID {
		m.metrics.ReplayRejected.Add(1)
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "remote:"+remoteIP.String(), "session.handshake", "listener", listener.ID, "deny", "missing/expired/replayed handshake state", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "invalid handshake state")},
			CloseConn: true,
		}, model.ErrReplayDetected
	}

	if !protocol.VerifyClientTranscript(pend.clientPub, pend.h2, fin.ClientSig[:]) {
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+pend.client.ID, "session.handshake", "listener", listener.ID, "deny", "client signature verification failed", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "authentication failed")},
			CloseConn: true,
		}, model.ErrUnauthorized
	}

	if err := m.store.CheckAndRecordHandshakeNonce(pend.client.ID, pend.clientNonce[:], 2*m.limits.MaxClockSkew); err != nil {
		if errors.Is(err, model.ErrReplayDetected) {
			m.metrics.ReplayRejected.Add(1)
		}
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+pend.client.ID, "session.handshake", "listener", listener.ID, "deny", "nonce replay or cache full", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "replay detected")},
			CloseConn: true,
		}, err
	}

	c2s, err := protocol.NewCipherState(pend.keys.C2SKey, pend.keys.C2SIV)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	s2c, err := protocol.NewCipherState(pend.keys.S2CKey, pend.keys.S2CIV)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}

	expiry := now.Add(m.limits.DefaultSessionLeaseTTL)
	sessRec := model.SessionRecord{
		ID:         pend.sessionIDStr,
		TenantID:   pend.listener.TenantID,
		ClientID:   pend.client.ID,
		ListenerID: pend.listener.ID,
		State:      model.SessionActive,
		Epoch:      1,
		ResumePSK:  append([]byte(nil), pend.keys.ResumePSK[:]...),
		CreatedAt:  now,
		UpdatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  expiry,
		RemoteAddr: remoteAddr,
	}
	if err := m.store.CreateSession(sessRec); err != nil {
		m.metrics.HandshakesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+pend.client.ID, "session.establish", "session", sessRec.ID, "deny", err.Error(), remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeBackpressure, "session quota exceeded")},
			CloseConn: true,
		}, err
	}

	act := &activeSession{
		id:           sessRec.ID,
		idBin:        pend.sessionID,
		tenantID:     sessRec.TenantID,
		clientID:     sessRec.ClientID,
		listenerID:   sessRec.ListenerID,
		epoch:        1,
		expiresAt:    expiry,
		c2sCipher:    c2s,
		s2cCipher:    s2c,
		c2sReplay:    newSessionReplayWindow(ordered),
		frameLimiter: limits.NewTokenBucket(m.limits.SessionFrameRatePerSec, m.limits.SessionFrameBurst, m.nowFunc),
		sink:         sink,
		ordered:      ordered,
		taskNotifyCh: make(chan struct{}, 1),
	}
	if sink != nil {
		act.streams = m.newServerStreamMux(pend.sessionID, 1, s2c, sink)
	}

	readyPlain := protocol.SessionReadyPayload{
		AckedTaskSeq:     0,
		AckedResultSeq:   0,
		LeaseExpiresUnix: expiry.Unix(),
	}.Encode()
	readyFrame, err := s2c.Seal(protocol.MsgSessionReady, pend.sessionID, 1, readyPlain)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}

	m.mu.Lock()
	m.active[sessRec.ID] = act
	m.mu.Unlock()

	m.metrics.HandshakesOK.Add(1)
	m.store.AppendAudit(sessRec.TenantID, "client:"+sessRec.ClientID, "session.establish", "session", sessRec.ID, "ok", "", remoteAddr, map[string]string{
		"listener_id": listener.ID,
		"protocol":    string(listener.Protocol),
		"crypto":      "mlkem1024+p384/mldsa87+ed25519",
	})

	var replies []protocol.Frame
	initialOut := []protocol.Frame{readyFrame}
	if kt, ok := m.store.ActiveKeyTransition(); ok {
		if kf, kErr := s2c.Seal(protocol.MsgKeyUpdate, pend.sessionID, 1, kt.Encode()); kErr == nil {
			initialOut = append(initialOut, kf)
			act.deliveredKeyUpdate = kt.NewKeyID
		}
	}
	if sink != nil {
		for _, rf := range initialOut {
			if err := sink.Send(rf); err != nil {
				m.evictActiveSession(sessRec.ID, 1)
				sink.Close("outbound queue full")
				return ProcessResult{CloseConn: true}, err
			}
		}
	} else {
		replies = initialOut
	}

	return ProcessResult{
		Replies:     replies,
		SessionID:   sessRec.ID,
		Epoch:       1,
		AuthSuccess: true,
	}, nil
}

func (m *Manager) handleResumeInit(listener model.ListenerGrant, remoteIP netip.Addr, remoteAddr string, frame protocol.Frame) (ProcessResult, error) {
	if !m.handshakeLimiter.Allow() {
		m.metrics.RateLimited.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeRateLimited, "rate limited")},
			CloseConn: true,
		}, model.ErrRateLimited
	}

	initMsg, err := protocol.DecodeResumeInit(frame.Body)
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "malformed resume")},
			CloseConn: true,
		}, err
	}

	if !m.checkClockSkew(initMsg.ClientTimestamp) {
		m.metrics.ReplayRejected.Add(1)
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "timestamp skew")},
			CloseConn: true,
		}, model.ErrReplayDetected
	}

	sessionIDStr := model.FormatBinaryID("ses", frame.Header.SessionID)
	clientIDStr := model.FormatBinaryID("cli", initMsg.ClientID)
	sessRec, ok := m.store.GetSession("", sessionIDStr)
	if !ok || sessRec.State != model.SessionActive {
		m.metrics.ResumesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+clientIDStr, "session.resume", "session", sessionIDStr, "deny", "session not found or closed", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeSessionClosed, "session unavailable")},
			CloseConn: true,
		}, model.ErrNotFound
	}
	if !m.nowFunc().UTC().Before(sessRec.ExpiresAt) {
		m.metrics.ResumesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+clientIDStr, "session.resume", "session", sessionIDStr, "deny", "session lease expired", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeExpired, "session expired")},
			CloseConn: true,
		}, model.ErrExpired
	}
	if frame.Header.Epoch != sessRec.Epoch {
		m.metrics.ReplayRejected.Add(1)
		m.metrics.ResumesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+clientIDStr, "session.resume", "session", sessionIDStr, "deny", "stale resume epoch", remoteAddr, map[string]string{
			"got_epoch":     fmt.Sprintf("%d", frame.Header.Epoch),
			"current_epoch": fmt.Sprintf("%d", sessRec.Epoch),
		})
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeEpochSuperseded, "stale resume epoch")},
			CloseConn: true,
		}, model.ErrReplayDetected
	}
	if sessRec.TenantID != listener.TenantID || sessRec.ClientID != clientIDStr {
		if sessRec.TenantID != listener.TenantID {
			m.metrics.TenantMismatchRejected.Add(1)
		}
		m.metrics.ResumesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+clientIDStr, "session.resume", "session", sessionIDStr, "deny", "cross-tenant or client mismatch", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "authentication failed")},
			CloseConn: true,
		}, model.ErrForbidden
	}

	client, ok := m.store.GetClient(clientIDStr)
	if !ok || client.Revoked {
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "client revoked")},
			CloseConn: true,
		}, model.ErrUnauthorized
	}

	if !m.CheckSourceAllowed(remoteIP, listener, &client) {
		m.metrics.SourceRejected.Add(1)
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "forbidden")},
			CloseConn: true,
		}, model.ErrSourceRestricted
	}

	if m.store.IsReplayNonceSeen(client.ID, initMsg.ClientNonce[:]) {
		m.metrics.ReplayRejected.Add(1)
		m.metrics.ResumesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+client.ID, "session.resume", "session", sessionIDStr, "deny", "replayed resume nonce", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "replay detected")},
			CloseConn: true,
		}, model.ErrReplayDetected
	}

	clientPub, err := protocol.ParseIdentityPublicKey(client.PublicKey)
	if err != nil {
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "invalid client key")},
			CloseConn: true,
		}, model.ErrUnauthorized
	}

	cP384Pub, err := protocol.ParseP384Public(initMsg.ClientP384Pub[:])
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "invalid P-384 key")},
			CloseConn: true,
		}, err
	}
	cMLKEMEK, err := protocol.ParseMLKEM1024EK(initMsg.ClientMLKEMEK[:])
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "invalid ML-KEM-1024 key")},
			CloseConn: true,
		}, err
	}

	sP384Priv, err := protocol.GenerateP384()
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	ssClassical, err := sP384Priv.ECDH(cP384Pub)
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "ecdh failure")},
			CloseConn: true,
		}, model.ErrProtocolViolation
	}
	ssPQ, ctPQ := cMLKEMEK.Encapsulate()

	var serverNonce [32]byte
	if _, err := rand.Read(serverNonce[:]); err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	nextEpoch := sessRec.Epoch + 1
	sP384PubBytes := sP384Priv.PublicKey().Bytes()

	hr1 := protocol.ComputeResumeHR1(
		listener.ID, listener.TenantID, initMsg.ClientID, frame.Header.SessionID, nextEpoch,
		initMsg.ClientP384Pub[:], initMsg.ClientMLKEMEK[:], initMsg.ClientNonce[:], initMsg.ClientTimestamp, initMsg.LastTaskSeq,
		sP384PubBytes, ctPQ, serverNonce[:], sessRec.AckedResultSeq,
	)
	var prefKeyID *[protocol.KeyIDSize]byte
	if initMsg.HasPreferredKeyID {
		k := initMsg.PreferredServerKeyID
		prefKeyID = &k
	}
	_, srvPriv, srvKeyID := m.store.ServerSigningKey(prefKeyID)
	srvSig, err := protocol.SignServerTranscript(srvPriv, hr1)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	keys, err := protocol.DeriveResumeKeys(ssPQ, ssClassical, sessRec.ResumePSK, hr1)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	hr2 := protocol.ComputeResumeHR2(hr1, srvSig, keys.ResumeConfirm)

	now := m.nowFunc().UTC()
	m.mu.Lock()
	m.evictExpiredPendingLocked(now)
	if m.pendingCountLocked() >= m.limits.MaxPendingHandshakes {
		m.mu.Unlock()
		m.metrics.BackpressureRejected.Add(1)
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeBackpressure, "handshake queue full")},
			CloseConn: true,
		}, model.ErrBackpressure
	}
	directKey := fmt.Sprintf("res:%s:%d", hex.EncodeToString(frame.Header.SessionID[:]), nextEpoch)
	list := m.pendingResumes[directKey]
	if len(list) >= 16 {
		list = list[1:]
	}
	list = append(list, &pendingHandshake{
		isResume:          true,
		sessionID:         frame.Header.SessionID,
		sessionIDStr:      sessionIDStr,
		baseEpoch:         sessRec.Epoch,
		nextEpoch:         nextEpoch,
		client:            client,
		clientPub:         clientPub,
		listener:          listener,
		clientNonce:       initMsg.ClientNonce,
		clientLastTaskSeq: initMsg.LastTaskSeq,
		fixedSessExpiry:   sessRec.ExpiresAt,
		h2:                hr2,
		keys:              keys,
		remoteAddr:        remoteAddr,
		expiresAt:         now.Add(m.limits.HandshakeTimeout),
	})
	m.pendingResumes[directKey] = list
	m.metrics.PendingHandshakes.Store(int64(m.pendingCountLocked()))
	m.mu.Unlock()

	var chal protocol.ResumeChallenge
	copy(chal.ServerP384Pub[:], sP384PubBytes)
	copy(chal.ServerMLKEMCT[:], ctPQ)
	chal.ServerNonce = serverNonce
	chal.ServerKeyID = srvKeyID
	chal.LastResultSeq = sessRec.AckedResultSeq
	chal.ListenerID = listener.ID
	chal.TenantID = listener.TenantID
	copy(chal.ServerSig[:], srvSig)

	body := chal.Encode()
	reply := protocol.Frame{
		Header: protocol.FrameHeader{
			Version:   protocol.ProtocolVer2,
			Type:      protocol.MsgResumeChallenge,
			SessionID: frame.Header.SessionID,
			Epoch:     nextEpoch,
			Seq:       0,
			BodyLen:   uint32(len(body)),
		},
		Body: body,
	}
	return ProcessResult{Replies: []protocol.Frame{reply}, SessionID: sessionIDStr, Epoch: nextEpoch}, nil
}

func (m *Manager) handleResumeFinish(listener model.ListenerGrant, remoteIP netip.Addr, remoteAddr string, ordered bool, sink TransportSink, maxTasksPerPoll int, frame protocol.Frame) (ProcessResult, error) {
	fin, err := protocol.DecodeResumeFinish(frame.Body)
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeMalformed, "malformed resume finish")},
			CloseConn: true,
		}, err
	}

	directKey := fmt.Sprintf("res:%s:%d", hex.EncodeToString(frame.Header.SessionID[:]), frame.Header.Epoch)
	now := m.nowFunc().UTC()

	m.mu.Lock()
	candidates := m.pendingResumes[directKey]
	var pend *pendingHandshake
	matchIdx := -1
	for i, c := range candidates {
		if c.isResume && now.Before(c.expiresAt) && c.listener.ID == listener.ID &&
			protocol.VerifyClientTranscript(c.clientPub, c.h2, fin.ClientSig[:]) {
			pend = c
			matchIdx = i
			break
		}
	}
	if matchIdx >= 0 {
		candidates = append(candidates[:matchIdx], candidates[matchIdx+1:]...)
		if len(candidates) == 0 {
			delete(m.pendingResumes, directKey)
		} else {
			m.pendingResumes[directKey] = candidates
		}
		m.metrics.PendingHandshakes.Store(int64(m.pendingCountLocked()))
	}
	m.mu.Unlock()

	if pend == nil {
		if len(candidates) == 0 {
			m.metrics.ReplayRejected.Add(1)
		}
		m.metrics.ResumesFailed.Add(1)
		m.store.AppendAudit(listener.TenantID, "remote:"+remoteIP.String(), "session.resume", "listener", listener.ID, "deny", "invalid or replayed resume finish", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "invalid resume state")},
			CloseConn: true,
		}, model.ErrReplayDetected
	}

	if err := m.store.CheckAndRecordHandshakeNonce(pend.client.ID, pend.clientNonce[:], 2*m.limits.MaxClockSkew); err != nil {
		if errors.Is(err, model.ErrReplayDetected) {
			m.metrics.ReplayRejected.Add(1)
		}
		m.metrics.ResumesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "replay detected")},
			CloseConn: true,
		}, err
	}

	expiry := now.Add(m.limits.DefaultSessionLeaseTTL)
	if m.disableSessionSlidingRenewal && !pend.fixedSessExpiry.IsZero() {
		expiry = pend.fixedSessExpiry
	}
	updatedSess, err := m.store.UpdateSessionEpoch(
		pend.sessionIDStr, pend.baseEpoch, pend.nextEpoch,
		pend.keys.ResumePSK[:], listener.ID, remoteAddr, expiry,
	)
	if err != nil {
		m.metrics.ResumesFailed.Add(1)
		code := protocol.ErrCodeEpochSuperseded
		msg := "epoch conflict"
		if errors.Is(err, model.ErrExpired) {
			code = protocol.ErrCodeExpired
			msg = "session expired"
		}
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, code, msg)},
			CloseConn: true,
		}, err
	}

	if pend.clientLastTaskSeq > 0 {
		_ = m.store.AckTasksUpTo(pend.sessionIDStr, pend.clientLastTaskSeq)
		if refreshed, ok := m.store.GetSession("", pend.sessionIDStr); ok {
			updatedSess = refreshed
		}
	}

	c2s, err := protocol.NewCipherState(pend.keys.C2SKey, pend.keys.C2SIV)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}
	s2c, err := protocol.NewCipherState(pend.keys.S2CKey, pend.keys.S2CIV)
	if err != nil {
		return ProcessResult{CloseConn: true}, err
	}

	var supersededSink TransportSink
	m.mu.Lock()
	act, exists := m.active[pend.sessionIDStr]
	if !exists {
		act = &activeSession{
			id:           pend.sessionIDStr,
			idBin:        pend.sessionID,
			tenantID:     updatedSess.TenantID,
			clientID:     updatedSess.ClientID,
			taskNotifyCh: make(chan struct{}, 1),
		}
		m.active[pend.sessionIDStr] = act
	}
	m.mu.Unlock()

	act.mu.Lock()
	supersededSink = act.sink
	oldStreams := act.streams
	act.listenerID = listener.ID
	act.epoch = updatedSess.Epoch
	act.expiresAt = updatedSess.ExpiresAt
	act.c2sCipher = c2s
	act.s2cCipher = s2c
	act.c2sReplay = newSessionReplayWindow(ordered)
	act.frameLimiter = limits.NewTokenBucket(m.limits.SessionFrameRatePerSec, m.limits.SessionFrameBurst, m.nowFunc)
	act.sink = sink
	act.ordered = ordered
	act.lastPushedTaskSeq = pend.clientLastTaskSeq
	if sink != nil {
		act.streams = m.newServerStreamMux(act.idBin, updatedSess.Epoch, s2c, sink)
	} else {
		act.streams = nil
	}
	if oldStreams != nil {
		go oldStreams.CloseAll("epoch superseded")
	}

	readyPlain := protocol.SessionReadyPayload{
		AckedTaskSeq:     updatedSess.AckedTaskSeq,
		AckedResultSeq:   updatedSess.AckedResultSeq,
		LeaseExpiresUnix: updatedSess.ExpiresAt.Unix(),
	}.Encode()
	readyFrame, err := act.s2cCipher.Seal(protocol.MsgSessionReady, act.idBin, act.epoch, readyPlain)
	if err != nil {
		act.mu.Unlock()
		return ProcessResult{CloseConn: true}, err
	}
	pendingReplies := []protocol.Frame{readyFrame}
	if kt, ok := m.store.ActiveKeyTransition(); ok {
		if kf, kErr := act.s2cCipher.Seal(protocol.MsgKeyUpdate, act.idBin, act.epoch, kt.Encode()); kErr == nil {
			pendingReplies = append(pendingReplies, kf)
			act.deliveredKeyUpdate = kt.NewKeyID
		}
	}

	pendingTasks := m.store.PendingTasksAfter(pend.sessionIDStr, pend.clientLastTaskSeq)
	limit := len(pendingTasks)
	if sink != nil {
		resumeCap := m.limits.MaxOutboundFramesPerConn - 1
		if resumeCap < 1 {
			resumeCap = 1
		}
		if limit > resumeCap {
			limit = resumeCap
		}
	} else if maxTasksPerPoll > 0 && limit > maxTasksPerPoll {
		limit = maxTasksPerPoll
	}
	for i := 0; i < limit; i++ {
		t := pendingTasks[i]
		tp := protocol.TaskPushPayload{
			TaskSeq: t.Seq,
			TaskID:  t.ID,
			Payload: t.Payload,
		}.Encode()
		f, sErr := act.s2cCipher.Seal(protocol.MsgTaskPush, act.idBin, act.epoch, tp)
		if sErr == nil {
			pendingReplies = append(pendingReplies, f)
			if ordered && t.Seq > act.lastPushedTaskSeq {
				act.lastPushedTaskSeq = t.Seq
			}
			m.metrics.TasksDelivered.Add(1)
		}
	}

	var replies []protocol.Frame
	if sink != nil {
		for _, rf := range pendingReplies {
			if sErr := sink.Send(rf); sErr != nil {
				act.sink = nil
				act.mu.Unlock()
				sink.Close("outbound queue full")
				return ProcessResult{CloseConn: true}, sErr
			}
		}
	} else {
		replies = pendingReplies
	}
	act.mu.Unlock()

	m.mu.Lock()
	delete(m.pendingResumes, directKey)
	m.metrics.PendingHandshakes.Store(int64(m.pendingCountLocked()))
	m.mu.Unlock()

	if supersededSink != nil && supersededSink != sink {
		supersededSink.Close("superseded by newer epoch")
	}

	m.metrics.ResumesOK.Add(1)
	m.store.AppendAudit(updatedSess.TenantID, "client:"+updatedSess.ClientID, "session.resume", "session", updatedSess.ID, "ok", "", remoteAddr, map[string]string{
		"epoch":       fmt.Sprintf("%d", updatedSess.Epoch),
		"listener_id": listener.ID,
	})

	return ProcessResult{
		Replies:     replies,
		SessionID:   updatedSess.ID,
		Epoch:       updatedSess.Epoch,
		AuthSuccess: true,
	}, nil
}

func (m *Manager) handleEncryptedFrame(listener model.ListenerGrant, remoteIP netip.Addr, remoteAddr string, maxTasksPerPoll int, frame protocol.Frame) (ProcessResult, error) {
	sessionIDStr := model.FormatBinaryID("ses", frame.Header.SessionID)
	m.mu.RLock()
	act, ok := m.active[sessionIDStr]
	m.mu.RUnlock()
	if !ok {
		m.metrics.HandshakesFailed.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeSessionClosed, "session inactive; resume required")},
			CloseConn: true,
		}, model.ErrNotFound
	}

	if act.tenantID != listener.TenantID {
		m.metrics.TenantMismatchRejected.Add(1)
		m.store.AppendAudit(listener.TenantID, "client:"+act.clientID, "frame.reject", "session", sessionIDStr, "deny", "cross-tenant data frame", remoteAddr, nil)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "forbidden")},
			CloseConn: true,
		}, model.ErrForbidden
	}

	client, ok := m.store.GetClient(act.clientID)
	if !ok || client.Revoked || !m.CheckSourceAllowed(remoteIP, listener, &client) {
		m.metrics.SourceRejected.Add(1)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeAuthFailed, "forbidden")},
			CloseConn: true,
		}, model.ErrSourceRestricted
	}

	act.mu.Lock()
	defer act.mu.Unlock()

	// Hot-path session lease expiry enforcement (runs immediately even before periodic reaper).
	now := m.nowFunc().UTC()
	if !now.Before(act.expiresAt) {
		m.store.AppendAudit(act.tenantID, "client:"+act.clientID, "session.expire", "session", sessionIDStr, "deny", "session lease expired on traffic", remoteAddr, nil)
		ep := act.epoch
		go m.evictActiveSessionMode(sessionIDStr, ep, false)
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeExpired, "session expired")},
			SessionID: sessionIDStr,
			Epoch:     ep,
			CloseConn: true,
		}, model.ErrExpired
	}

	if !act.frameLimiter.Allow() {
		m.metrics.RateLimited.Add(1)
		return ProcessResult{SessionID: sessionIDStr, Epoch: act.epoch}, model.ErrRateLimited
	}

	if frame.Header.Epoch != act.epoch {
		m.metrics.ReplayRejected.Add(1)
		m.store.AppendAudit(act.tenantID, "client:"+act.clientID, "frame.replay", "session", sessionIDStr, "deny", "stale epoch frame", remoteAddr, map[string]string{
			"got_epoch":    fmt.Sprintf("%d", frame.Header.Epoch),
			"active_epoch": fmt.Sprintf("%d", act.epoch),
		})
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeEpochSuperseded, "stale epoch")},
			CloseConn: true,
		}, model.ErrReplayDetected
	}

	if !act.c2sReplay.Check(frame.Header.Seq) {
		m.metrics.ReplayRejected.Add(1)
		m.store.AppendAudit(act.tenantID, "client:"+act.clientID, "frame.replay", "session", sessionIDStr, "deny", "replayed sequence number", remoteAddr, map[string]string{
			"seq": fmt.Sprintf("%d", frame.Header.Seq),
		})
		return ProcessResult{
			Replies:   []protocol.Frame{makeErrorFrame(frame.Header.SessionID, protocol.ErrCodeReplay, "replay detected")},
			CloseConn: act.ordered,
		}, model.ErrReplayDetected
	}

	pt, err := act.c2sCipher.Open(frame)
	if err != nil {
		m.metrics.MalformedInputs.Add(1)
		m.store.AppendAudit(act.tenantID, "client:"+act.clientID, "frame.decrypt", "session", sessionIDStr, "deny", "aead authentication failed", remoteAddr, nil)
		return ProcessResult{CloseConn: act.ordered}, err
	}

	if !act.c2sReplay.Mark(frame.Header.Seq) {
		m.metrics.ReplayRejected.Add(1)
		return ProcessResult{CloseConn: act.ordered}, model.ErrReplayDetected
	}

	// Sliding lease renewal on verified activity when remaining TTL < 50% (unless fixed-lease mode enabled).
	if !m.disableSessionSlidingRenewal && m.limits.DefaultSessionLeaseTTL > 0 && frame.Header.Type != protocol.MsgClose {
		if act.expiresAt.Sub(now) < m.limits.DefaultSessionLeaseTTL/2 {
			newExpiry := now.Add(m.limits.DefaultSessionLeaseTTL)
			if updated, extErr := m.store.ExtendSessionLease(sessionIDStr, newExpiry); extErr == nil {
				act.expiresAt = updated.ExpiresAt
			}
		}
	}

	var replies []protocol.Frame
	switch frame.Header.Type {
	case protocol.MsgTaskResult:
		res, err := protocol.DecodeTaskResultPayload(pt, m.limits.MaxResultPayloadBytes)
		if err != nil {
			m.metrics.MalformedInputs.Add(1)
			return ProcessResult{CloseConn: act.ordered}, err
		}
		_, ackResSeq, err := m.store.RecordTaskResult(sessionIDStr, res.TaskID, res.ResultSeq, res.ResultCode, res.Payload)
		if err != nil && !errors.Is(err, model.ErrNotFound) {
			return ProcessResult{CloseConn: false}, err
		}
		m.NotifyTaskDone()
		sessRec, _ := m.store.GetSession("", sessionIDStr)
		ackPlain := protocol.AckPayload{
			AckTaskSeq:   sessRec.AckedTaskSeq,
			AckResultSeq: ackResSeq,
		}.Encode()
		if ackFrame, sErr := act.s2cCipher.Seal(protocol.MsgAck, act.idBin, act.epoch, ackPlain); sErr == nil {
			replies = append(replies, ackFrame)
		}
		if !act.ordered {
			replies = append(replies, m.buildPendingTaskFramesLocked(act, sessRec.AckedTaskSeq, maxTasksPerPoll)...)
		} else if act.sink != nil {
			replies = append(replies, m.topUpOrderedTasksLocked(act, sessRec.AckedTaskSeq)...)
		}

	case protocol.MsgAck:
		ack, err := protocol.DecodeAckPayload(pt)
		if err != nil {
			m.metrics.MalformedInputs.Add(1)
			return ProcessResult{CloseConn: act.ordered}, err
		}
		_ = m.store.AckTasksUpTo(sessionIDStr, ack.AckTaskSeq)
		if m.auditTrafficMode == "verbose" {
			m.store.AppendAudit(act.tenantID, "client:"+act.clientID, "session.traffic", "session", sessionIDStr, "ok", "", remoteAddr, map[string]string{
				"msg_type":    "ack",
				"seq":         fmt.Sprintf("%d", frame.Header.Seq),
				"listener_id": listener.ID,
			})
		}
		sessRec, _ := m.store.GetSession("", sessionIDStr)
		if !act.ordered {
			replies = append(replies, m.buildPendingTaskFramesLocked(act, sessRec.AckedTaskSeq, maxTasksPerPoll)...)
		} else if act.sink != nil {
			replies = append(replies, m.topUpOrderedTasksLocked(act, sessRec.AckedTaskSeq)...)
		}

	case protocol.MsgHeartbeat:
		hb, err := protocol.DecodeHeartbeatPayload(pt)
		if err != nil {
			m.metrics.MalformedInputs.Add(1)
			return ProcessResult{CloseConn: act.ordered}, err
		}
		_ = m.store.AckTasksUpTo(sessionIDStr, hb.AckTaskSeq)
		if m.auditTrafficMode == "verbose" {
			m.store.AppendAudit(act.tenantID, "client:"+act.clientID, "session.traffic", "session", sessionIDStr, "ok", "", remoteAddr, map[string]string{
				"msg_type":    "heartbeat",
				"seq":         fmt.Sprintf("%d", frame.Header.Seq),
				"listener_id": listener.ID,
			})
		}
		sessRec, _ := m.store.GetSession("", sessionIDStr)
		ackPlain := protocol.AckPayload{
			AckTaskSeq:   sessRec.AckedTaskSeq,
			AckResultSeq: sessRec.AckedResultSeq,
		}.Encode()
		if ackFrame, sErr := act.s2cCipher.Seal(protocol.MsgAck, act.idBin, act.epoch, ackPlain); sErr == nil {
			replies = append(replies, ackFrame)
		}
		if !act.ordered {
			replies = append(replies, m.buildPendingTaskFramesLocked(act, sessRec.AckedTaskSeq, maxTasksPerPoll)...)
		} else if act.sink != nil {
			replies = append(replies, m.topUpOrderedTasksLocked(act, sessRec.AckedTaskSeq)...)
		}

	case protocol.MsgStreamOpen, protocol.MsgStreamData, protocol.MsgStreamWindow, protocol.MsgStreamReset:
		// Ephemeral multiplexed streams bypass WAL persistence completely.
		if listener.Protocol == model.ProtocolDNS || act.streams == nil {
			if errFrame, sErr := act.s2cCipher.Seal(protocol.MsgStreamReset, act.idBin, act.epoch,
				protocol.StreamResetPayload{StreamID: 1, Code: protocol.ErrCodeMalformed, Reason: "streams unsupported on transport"}.Encode()); sErr == nil {
				replies = append(replies, errFrame)
			}
		} else {
			if sErr := act.streams.HandleFrame(frame.Header.Type, pt); sErr != nil {
				m.metrics.MalformedInputs.Add(1)
				return ProcessResult{CloseConn: act.ordered}, sErr
			}
		}

	case protocol.MsgClose:
		cp, err := protocol.DecodeClosePayload(pt)
		if err != nil {
			m.metrics.MalformedInputs.Add(1)
			return ProcessResult{CloseConn: true}, err
		}
		_, _ = m.store.CloseSession("", sessionIDStr, "client:"+act.clientID, cp.Reason)
		closeFrame, _ := act.s2cCipher.Seal(protocol.MsgClose, act.idBin, act.epoch, protocol.ClosePayload{Code: protocol.ErrCodeSessionClosed, Reason: "closed"}.Encode())
		if act.sink != nil {
			_ = act.sink.Send(closeFrame)
		} else {
			replies = append(replies, closeFrame)
		}
		go m.evictActiveSessionMode(sessionIDStr, act.epoch, false)
		return ProcessResult{Replies: replies, SessionID: sessionIDStr, Epoch: act.epoch, CloseConn: true}, nil
	}

	if act.sink != nil && len(replies) > 0 {
		for _, rf := range replies {
			if sErr := act.sink.Send(rf); sErr != nil {
				m.metrics.SlowClientDrops.Add(1)
				s := act.sink
				act.sink = nil
				go s.Close("slow client backpressure")
				return ProcessResult{SessionID: sessionIDStr, Epoch: act.epoch, CloseConn: true}, nil
			}
		}
		return ProcessResult{SessionID: sessionIDStr, Epoch: act.epoch}, nil
	}

	return ProcessResult{Replies: replies, SessionID: sessionIDStr, Epoch: act.epoch}, nil
}

func (m *Manager) topUpOrderedTasksLocked(act *activeSession, ackedTaskSeq uint64) []protocol.Frame {
	maxWindow := max(1, m.limits.MaxOutboundFramesPerConn/2)
	inFlight := int(act.lastPushedTaskSeq - ackedTaskSeq)
	if act.lastPushedTaskSeq < ackedTaskSeq {
		inFlight = 0
	}
	avail := maxWindow - inFlight
	if avail <= 0 {
		return nil
	}
	tasks := m.store.PendingTasksAfter(act.id, act.lastPushedTaskSeq)
	if len(tasks) == 0 {
		return nil
	}
	limit := min(len(tasks), avail)
	out := make([]protocol.Frame, 0, limit)
	for i := 0; i < limit; i++ {
		t := tasks[i]
		tp := protocol.TaskPushPayload{
			TaskSeq: t.Seq,
			TaskID:  t.ID,
			Payload: t.Payload,
		}.Encode()
		f, err := act.s2cCipher.Seal(protocol.MsgTaskPush, act.idBin, act.epoch, tp)
		if err == nil {
			out = append(out, f)
			if t.Seq > act.lastPushedTaskSeq {
				act.lastPushedTaskSeq = t.Seq
			}
			m.metrics.TasksDelivered.Add(1)
		}
	}
	return out
}

func (m *Manager) buildPendingTaskFramesLocked(act *activeSession, afterSeq uint64, maxTasks int) []protocol.Frame {
	tasks := m.store.PendingTasksAfter(act.id, afterSeq)
	if len(tasks) == 0 {
		return nil
	}
	limit := len(tasks)
	if maxTasks > 0 && limit > maxTasks {
		limit = maxTasks
	}
	out := make([]protocol.Frame, 0, limit)
	for i := 0; i < limit; i++ {
		t := tasks[i]
		tp := protocol.TaskPushPayload{
			TaskSeq: t.Seq,
			TaskID:  t.ID,
			Payload: t.Payload,
		}.Encode()
		f, err := act.s2cCipher.Seal(protocol.MsgTaskPush, act.idBin, act.epoch, tp)
		if err == nil {
			out = append(out, f)
			m.metrics.TasksDelivered.Add(1)
		}
	}
	return out
}

func (m *Manager) NotifyTaskQueued(sessionID string) {
	m.mu.RLock()
	act, ok := m.active[sessionID]
	m.mu.RUnlock()
	if !ok {
		return
	}

	select {
	case act.taskNotifyCh <- struct{}{}:
	default:
	}

	act.mu.Lock()
	if act.sink == nil {
		act.mu.Unlock()
		return
	}
	if !m.nowFunc().UTC().Before(act.expiresAt) {
		sink := act.sink
		act.sink = nil
		act.mu.Unlock()
		sink.Close("session expired")
		return
	}
	sink := act.sink
	tasks := m.store.PendingTasksAfter(sessionID, act.lastPushedTaskSeq)
	var drop bool
	var dropErr error
	for _, t := range tasks {
		tp := protocol.TaskPushPayload{
			TaskSeq: t.Seq,
			TaskID:  t.ID,
			Payload: t.Payload,
		}.Encode()
		f, err := act.s2cCipher.Seal(protocol.MsgTaskPush, act.idBin, act.epoch, tp)
		if err == nil {
			if err := sink.Send(f); err != nil {
				drop = true
				dropErr = err
				act.sink = nil
				break
			}
			if t.Seq > act.lastPushedTaskSeq {
				act.lastPushedTaskSeq = t.Seq
			}
			m.metrics.TasksDelivered.Add(1)
		}
	}
	act.mu.Unlock()

	if drop {
		m.metrics.SlowClientDrops.Add(1)
		m.logger.Warn("slow client dropped due to outbound backpressure", "session_id", sessionID, "err", dropErr)
		sink.Close("slow client backpressure")
	}
}

func (m *Manager) WaitAndDrainPendingTasks(ctx context.Context, sessionID string, maxTasks int, wait time.Duration) []protocol.Frame {
	m.mu.RLock()
	act, ok := m.active[sessionID]
	m.mu.RUnlock()
	if !ok {
		return nil
	}

	pull := func() []protocol.Frame {
		sessRec, ok := m.store.GetSession("", sessionID)
		if !ok || sessRec.State != model.SessionActive || !m.nowFunc().UTC().Before(sessRec.ExpiresAt) {
			return nil
		}
		act.mu.Lock()
		defer act.mu.Unlock()
		return m.buildPendingTaskFramesLocked(act, sessRec.AckedTaskSeq, maxTasks)
	}

	if frames := pull(); len(frames) > 0 {
		return frames
	}
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-act.taskNotifyCh:
		return pull()
	case <-timer.C:
		return pull()
	case <-ctx.Done():
		return nil
	}
}

func (m *Manager) DetachSink(sessionID string, sink TransportSink) {
	if sessionID == "" || sink == nil {
		return
	}
	m.mu.RLock()
	act, ok := m.active[sessionID]
	m.mu.RUnlock()
	if !ok {
		return
	}
	act.mu.Lock()
	var oldStreams *stream.Mux
	if act.sink == sink {
		act.sink = nil
		oldStreams = act.streams
		act.streams = nil
	}
	act.mu.Unlock()
	if oldStreams != nil {
		oldStreams.CloseAll("transport detached")
	}
}

func (m *Manager) newServerStreamMux(sessionIDBin [16]byte, epoch uint32, s2c *protocol.CipherState, sink TransportSink) *stream.Mux {
	return stream.NewMux(stream.Config{
		IsServer:              true,
		MaxStreams:            m.limits.MaxStreamsPerSession,
		MaxWindowBytes:        m.limits.MaxStreamWindowBytes,
		MaxChunkBytes:         m.limits.MaxStreamChunkBytes,
		MaxSessionBufferBytes: m.limits.MaxStreamBufferBytesPerSession,
		SendFrame: func(msgType protocol.MsgType, body []byte) error {
			f, err := s2c.Seal(msgType, sessionIDBin, epoch, body)
			if err != nil {
				return err
			}
			return sink.Send(f)
		},
		Hooks: stream.Hooks{
			OnOpened: func() {
				m.metrics.StreamsOpened.Add(1)
				m.metrics.ActiveStreams.Add(1)
			},
			OnClosed: func(wasReset bool) {
				m.metrics.ActiveStreams.Add(-1)
				if wasReset {
					m.metrics.StreamsReset.Add(1)
				}
			},
			OnRx: func(n int64) { m.metrics.StreamBytesRx.Add(n) },
			OnTx: func(n int64) { m.metrics.StreamBytesTx.Add(n) },
		},
	})
}

func (m *Manager) streamMuxForSession(tenantID, sessionID string) (*stream.Mux, error) {
	if _, ok := m.store.GetSession(tenantID, sessionID); !ok {
		return nil, model.ErrNotFound
	}
	m.mu.RLock()
	act, ok := m.active[sessionID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: session %s is not currently connected", model.ErrClosed, sessionID)
	}
	act.mu.Lock()
	mux := act.streams
	act.mu.Unlock()
	if mux == nil {
		return nil, fmt.Errorf("%w: session %s transport does not support multiplexed streams", model.ErrInvalidArgument, sessionID)
	}
	return mux, nil
}

// OpenStream opens a server-initiated multiplexed flow-controlled stream on a connected session.
func (m *Manager) OpenStream(ctx context.Context, tenantID, sessionID string, kind protocol.StreamKind, name string, offset, totalLen uint64, sha384 []byte) (*stream.Stream, error) {
	mux, err := m.streamMuxForSession(tenantID, sessionID)
	if err != nil {
		return nil, err
	}
	return mux.OpenStream(ctx, kind, name, offset, totalLen, sha384)
}

// AcceptStream waits for and returns the next client-initiated multiplexed stream on a connected session.
func (m *Manager) AcceptStream(ctx context.Context, tenantID, sessionID string) (*stream.Stream, error) {
	mux, err := m.streamMuxForSession(tenantID, sessionID)
	if err != nil {
		return nil, err
	}
	return mux.AcceptStream(ctx)
}

func (m *Manager) IsConnected(sessionID string) bool {
	m.mu.RLock()
	act, ok := m.active[sessionID]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	act.mu.Lock()
	defer act.mu.Unlock()
	return (act.sink != nil || !act.ordered) && m.nowFunc().UTC().Before(act.expiresAt)
}

// EvictSupersededEpoch immediately disconnects any local active session whose epoch is older
// than newEpoch (or any epoch when newEpoch == 0), used for cross-node Raft epoch fencing.
func (m *Manager) EvictSupersededEpoch(sessionID string, newEpoch uint32) {
	m.mu.Lock()
	act, ok := m.active[sessionID]
	var oldSink TransportSink
	var oldStreams *stream.Mux
	if ok {
		act.mu.Lock()
		if newEpoch == 0 || act.epoch < newEpoch {
			delete(m.active, sessionID)
			oldSink = act.sink
			act.sink = nil
			oldStreams = act.streams
			act.streams = nil
		}
		act.mu.Unlock()
	}
	m.mu.Unlock()
	if oldStreams != nil {
		oldStreams.CloseAll("epoch superseded on peer edge")
	}
	if oldSink != nil {
		oldSink.Close("epoch superseded on peer edge")
	}
}

func (m *Manager) evictActiveSession(sessionID string, epoch uint32) {
	m.evictActiveSessionMode(sessionID, epoch, true)
}

// evictActiveSessionMode removes a session from the active map. When closeSink is
// false the connection loop keeps ownership of the sink so it can flush the final
// reply before closing; this avoids racing the reply with an immediate socket close.
func (m *Manager) evictActiveSessionMode(sessionID string, epoch uint32, closeSink bool) {
	m.mu.Lock()
	act, ok := m.active[sessionID]
	var oldStreams *stream.Mux
	if ok {
		act.mu.Lock()
		if epoch == 0 || act.epoch == epoch {
			delete(m.active, sessionID)
			if act.sink != nil {
				if closeSink {
					act.sink.Close("session closed")
				}
				act.sink = nil
			}
			oldStreams = act.streams
			act.streams = nil
		}
		act.mu.Unlock()
	}
	m.mu.Unlock()
	if oldStreams != nil {
		oldStreams.CloseAll("session evicted")
	}
}

func (m *Manager) CloseSession(tenantID, sessionID, actor, reason string) (model.SessionRecord, error) {
	rec, err := m.store.CloseSession(tenantID, sessionID, actor, reason)
	if err != nil {
		return rec, err
	}
	m.mu.Lock()
	act, ok := m.active[sessionID]
	delete(m.active, sessionID)
	m.mu.Unlock()
	if ok {
		act.mu.Lock()
		oldStreams := act.streams
		act.streams = nil
		if act.sink != nil {
			if closeFrame, sErr := act.s2cCipher.Seal(protocol.MsgClose, act.idBin, act.epoch, protocol.ClosePayload{Code: protocol.ErrCodeSessionClosed, Reason: reason}.Encode()); sErr == nil {
				_ = act.sink.Send(closeFrame)
			}
			act.sink.Close(reason)
			act.sink = nil
		}
		act.mu.Unlock()
		if oldStreams != nil {
			oldStreams.CloseAll(reason)
		}
	}
	return rec, nil
}

// DisconnectListenerSessions disconnects live connections bound to a deleted/expired listener
// without deleting the durable sessions (clients may resume on another listener of the same tenant).
func (m *Manager) DisconnectListenerSessions(listenerID string) {
	m.mu.RLock()
	var targets []*activeSession
	for _, act := range m.active {
		act.mu.Lock()
		if act.listenerID == listenerID {
			targets = append(targets, act)
		}
		act.mu.Unlock()
	}
	m.mu.RUnlock()

	for _, act := range targets {
		act.mu.Lock()
		if act.sink != nil {
			act.sink.Close("listener stopped")
			act.sink = nil
		}
		act.mu.Unlock()
	}
}

// DisconnectClientSessions immediately evicts and tears down all active sessions for a revoked client.
func (m *Manager) DisconnectClientSessions(clientID string) {
	m.mu.Lock()
	var targets []*activeSession
	for id, act := range m.active {
		if act.clientID == clientID {
			targets = append(targets, act)
			delete(m.active, id)
		}
	}
	m.mu.Unlock()

	for _, act := range targets {
		act.mu.Lock()
		if act.sink != nil {
			if cf, err := act.s2cCipher.Seal(protocol.MsgClose, act.idBin, act.epoch, protocol.ClosePayload{
				Code:   protocol.ErrCodeAuthFailed,
				Reason: "client revoked",
			}.Encode()); err == nil {
				_ = act.sink.Send(cf)
			}
			act.sink.Close("client revoked")
			act.sink = nil
		}
		act.mu.Unlock()
	}
}

// DisconnectTenantSessions immediately evicts and tears down all active sessions for a disabled tenant.
func (m *Manager) DisconnectTenantSessions(tenantID string) {
	m.mu.Lock()
	var targets []*activeSession
	for id, act := range m.active {
		if act.tenantID == tenantID {
			targets = append(targets, act)
			delete(m.active, id)
		}
	}
	m.mu.Unlock()

	for _, act := range targets {
		act.mu.Lock()
		if act.sink != nil {
			if cf, err := act.s2cCipher.Seal(protocol.MsgClose, act.idBin, act.epoch, protocol.ClosePayload{
				Code:   protocol.ErrCodeAuthFailed,
				Reason: "tenant disabled",
			}.Encode()); err == nil {
				_ = act.sink.Send(cf)
			}
			act.sink.Close("tenant disabled")
			act.sink = nil
		}
		act.mu.Unlock()
	}
}

// ReapExpiredSessions durably expires sessions whose lease passed and immediately closes/evicts live state.
func (m *Manager) ReapExpiredSessions() int {
	expired := m.store.ExpireSessions()
	for _, sess := range expired {
		m.mu.Lock()
		act, ok := m.active[sess.ID]
		delete(m.active, sess.ID)
		m.mu.Unlock()
		if ok {
			act.mu.Lock()
			if act.sink != nil {
				if cf, err := act.s2cCipher.Seal(protocol.MsgClose, act.idBin, act.epoch, protocol.ClosePayload{
					Code:   protocol.ErrCodeExpired,
					Reason: "session expired",
				}.Encode()); err == nil {
					_ = act.sink.Send(cf)
				}
				act.sink.Close("session expired")
				act.sink = nil
			}
			act.mu.Unlock()
		}
	}
	return len(expired)
}

// GracefulShutdown sends polite CLOSE notifications on all active streaming connections.
func (m *Manager) GracefulShutdown() {
	m.mu.Lock()
	all := make([]*activeSession, 0, len(m.active))
	for _, act := range m.active {
		all = append(all, act)
	}
	m.active = make(map[string]*activeSession)
	m.pending = make(map[string]*pendingHandshake)
	m.pendingResumes = make(map[string][]*pendingHandshake)
	m.metrics.PendingHandshakes.Store(0)
	m.mu.Unlock()

	for _, act := range all {
		act.mu.Lock()
		if act.sink != nil {
			if cf, err := act.s2cCipher.Seal(protocol.MsgClose, act.idBin, act.epoch, protocol.ClosePayload{
				Code:   protocol.ErrCodeServerShutdown,
				Reason: "server shutdown",
			}.Encode()); err == nil {
				_ = act.sink.Send(cf)
			}
			act.sink.Close("server shutdown")
			act.sink = nil
		}
		act.mu.Unlock()
	}
}
