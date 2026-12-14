package client

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/stream"
)

// Transport abstracts real-socket frame delivery across TCP, UDP, HTTPS, HTTP, QUIC, DNS-UDP, and DNS-TCP.
type Transport interface {
	SendAndRecv(ctx context.Context, frame protocol.Frame, pollWait time.Duration) ([]protocol.Frame, error)
	Recv(ctx context.Context) (protocol.Frame, error)
	SupportsPush() bool
	Close() error
}

// PushSender is optionally implemented by push transports (TCP, QUIC) to transmit a frame
// without blocking on Recv while a background readPump owns incoming reads.
type PushSender interface {
	SendOnly(ctx context.Context, frame protocol.Frame) error
}

// Config configures a CWP/2 hybrid post-quantum client instance.
type Config struct {
	ClientID          string
	ClientPrivKey     protocol.IdentityPrivateKey
	ServerPubKey      protocol.IdentityPublicKey
	MaxFrameBytes     int
	StreamWindowBytes int
	StreamChunkBytes  int
	MaxStreams        int
	Timeout           time.Duration
	NowFunc           func() time.Time
	StateFilePath     string                                 // Optional path for atomic 0600 JSON persistence of ResumableState
	OnStateChanged    func(state ResumableState)             // Optional hook invoked on connect/resume/post-exec/post-ack
	OnRawFrameSent    func(frame protocol.Frame, raw []byte) // Optional capture hook for replay tests
}

// CachedResult holds an idempotent task execution result so restarts neither re-execute
// a task nor lose an unacknowledged result.
type CachedResult struct {
	ResultSeq uint64 `json:"result_seq"`
	TaskSeq   uint64 `json:"task_seq"`
	TaskID    string `json:"task_id"`
	Code      int32  `json:"code"`
	Payload   []byte `json:"payload"`
}

// ResumableState captures ALL durable client-side state needed to resume a session across
// reconnects AND process restarts without re-executing tasks or losing unacked results.
type ResumableState struct {
	SessionID         [16]byte                     `json:"session_id"`
	SessionIDStr      string                       `json:"session_id_str"`
	TenantID          string                       `json:"tenant_id"`
	ListenerID        string                       `json:"listener_id"`
	Epoch             uint32                       `json:"epoch"`
	ResumePSK         [protocol.ResumePSKSize]byte `json:"resume_psk"`
	LastTaskSeq       uint64                       `json:"last_task_seq"`
	NextResultSeq     uint64                       `json:"next_result_seq"`
	AckedResultSeq    uint64                       `json:"acked_result_seq"`
	ExecutedTasks     []CachedResult               `json:"executed_tasks,omitempty"`
	PendingResults    []CachedResult               `json:"pending_results,omitempty"`
	TrustedServerKeys [][]byte                     `json:"trusted_server_keys,omitempty"` // Pinned + rotated composite PQ server pubkeys
}

// SaveStateFile atomically writes ResumableState to path with 0600 permissions (tmp + fsync + rename).
func SaveStateFile(path string, st ResumableState) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

// LoadStateFile reads a previously persisted ResumableState from disk.
func LoadStateFile(path string) (ResumableState, error) {
	var st ResumableState
	raw, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, err
	}
	return st, nil
}

// Client implements CWP/2 hybrid post-quantum mutual authentication, session resumption,
// and restart-safe idempotent task execution.
type Client struct {
	cfg       Config
	clientID  [16]byte
	transport Transport

	mu                sync.Mutex
	state             ResumableState
	c2sCipher         *protocol.CipherState
	s2cCipher         *protocol.CipherState
	s2cReplay         *protocol.ReplayWindow
	executedTasks     map[uint64]CachedResult // taskSeq -> cached execution result (idempotency)
	pendingResults    map[uint64]CachedResult // resultSeq -> unacked result to resend on resume
	trustedServerKeys map[[protocol.KeyIDSize]byte]protocol.IdentityPublicKey
	trustedKeyOrder   [][protocol.KeyIDSize]byte
	queuedTasks       []protocol.TaskPushPayload
	streams           *stream.Mux
	pumpRunning       bool
	pumpCancel        context.CancelFunc
	pumpDone          chan struct{}
	pumpErr           error
	taskNotifyCh      chan struct{}
	ackNotifyCh       chan struct{}
}

func New(cfg Config, transport Transport) (*Client, error) {
	cid, err := model.ParseBinaryID(cfg.ClientID, "cli")
	if err != nil {
		return nil, err
	}
	if cfg.ClientPrivKey.MLDSA == nil || len(cfg.ClientPrivKey.Ed25519) == 0 {
		return nil, fmt.Errorf("%w: invalid composite client private key", model.ErrInvalidArgument)
	}
	if cfg.ServerPubKey.MLDSA == nil || len(cfg.ServerPubKey.Ed25519) == 0 {
		return nil, fmt.Errorf("%w: invalid composite server public key", model.ErrInvalidArgument)
	}
	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = 64 << 10
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	initialKeyID := protocol.ServerKeyID(cfg.ServerPubKey)
	return &Client{
		cfg:            cfg,
		clientID:       cid,
		transport:      transport,
		executedTasks:  make(map[uint64]CachedResult),
		pendingResults: make(map[uint64]CachedResult),
		trustedServerKeys: map[[protocol.KeyIDSize]byte]protocol.IdentityPublicKey{
			initialKeyID: cfg.ServerPubKey,
		},
		trustedKeyOrder: [][protocol.KeyIDSize]byte{initialKeyID},
		taskNotifyCh:    make(chan struct{}, 1),
		ackNotifyCh:     make(chan struct{}, 1),
	}, nil
}

func (c *Client) initStreamMuxLocked() {
	if c.streams != nil {
		old := c.streams
		c.streams = nil
		go old.CloseAll("epoch reset")
	}
	if !c.transport.SupportsPush() {
		return
	}
	sessID := c.state.SessionID
	epoch := c.state.Epoch
	c2s := c.c2sCipher
	tr := c.transport
	c.streams = stream.NewMux(stream.Config{
		IsServer:              false,
		MaxStreams:            c.cfg.MaxStreams,
		MaxWindowBytes:        c.cfg.StreamWindowBytes,
		MaxChunkBytes:         c.cfg.StreamChunkBytes,
		MaxSessionBufferBytes: max(2<<20, c.cfg.StreamWindowBytes*4),
		SendFrame: func(msgType protocol.MsgType, body []byte) error {
			f, err := c2s.Seal(msgType, sessID, epoch, body)
			if err != nil {
				return err
			}
			c.emitSent(f)
			if ps, ok := tr.(PushSender); ok {
				return ps.SendOnly(context.Background(), f)
			}
			_, err = tr.SendAndRecv(context.Background(), f, 0)
			return err
		},
	})
}

func (c *Client) stopPump() {
	c.mu.Lock()
	cancel := c.pumpCancel
	done := c.pumpDone
	oldStreams := c.streams
	c.pumpRunning = false
	c.pumpCancel = nil
	c.pumpDone = nil
	c.streams = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if oldStreams != nil {
		oldStreams.CloseAll("transport closed")
	}
	if done != nil {
		<-done
	}
}

// newClientReplayWindow builds the server-to-client anti-replay window. Push-capable
// stream transports use a wide sliding window because their sinks intentionally
// schedule control/task frames ahead of bulk stream frames; strict monotonic
// ordering would reject legitimate traffic.
func newClientReplayWindow(tr Transport) *protocol.ReplayWindow {
	if tr.SupportsPush() {
		return protocol.NewReplayWindowBits(false, protocol.StreamReplayWindowBits)
	}
	return protocol.NewReplayWindow(false)
}

// EnableStreams starts the single background receive pump for concurrent tasks + multiplexed
// streams on push-capable transports (TCP, QUIC). Safe to call multiple times.
func (c *Client) EnableStreams(ctx context.Context) error {
	c.mu.Lock()
	if !c.transport.SupportsPush() {
		c.mu.Unlock()
		return fmt.Errorf("%w: multiplexed streams require push transport (tcp or quic)", model.ErrInvalidArgument)
	}
	if c.streams == nil {
		c.initStreamMuxLocked()
	}
	if c.pumpRunning {
		c.mu.Unlock()
		return nil
	}
	pCtx, pCancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	tr := c.transport
	c.pumpRunning = true
	c.pumpCancel = pCancel
	c.pumpDone = done
	c.pumpErr = nil
	c.mu.Unlock()

	go func() {
		defer close(done)
		for {
			f, err := tr.Recv(pCtx)
			if err != nil {
				c.mu.Lock()
				if c.pumpErr == nil {
					c.pumpErr = err
				}
				c.pumpRunning = false
				mux := c.streams
				c.mu.Unlock()
				if mux != nil {
					mux.CloseAll(err.Error())
				}
				select {
				case c.taskNotifyCh <- struct{}{}:
				default:
				}
				select {
				case c.ackNotifyCh <- struct{}{}:
				default:
				}
				return
			}
			if iErr := c.ingestServerFrame(f); iErr != nil {
				c.mu.Lock()
				if c.pumpErr == nil {
					c.pumpErr = iErr
				}
				c.pumpRunning = false
				mux := c.streams
				c.mu.Unlock()
				if mux != nil {
					mux.CloseAll(iErr.Error())
				}
				select {
				case c.taskNotifyCh <- struct{}{}:
				default:
				}
				select {
				case c.ackNotifyCh <- struct{}{}:
				default:
				}
				return
			}
		}
	}()
	_ = ctx
	return nil
}

// OpenStream opens a client-initiated multiplexed flow-controlled stream over the active session.
func (c *Client) OpenStream(ctx context.Context, kind protocol.StreamKind, name string, offset, totalLen uint64, sha384 []byte) (*stream.Stream, error) {
	if err := c.EnableStreams(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	mux := c.streams
	c.mu.Unlock()
	if mux == nil {
		return nil, model.ErrClosed
	}
	return mux.OpenStream(ctx, kind, name, offset, totalLen, sha384)
}

// AcceptStream waits for a server-initiated multiplexed stream over the active session.
func (c *Client) AcceptStream(ctx context.Context) (*stream.Stream, error) {
	if err := c.EnableStreams(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	mux := c.streams
	c.mu.Unlock()
	if mux == nil {
		return nil, model.ErrClosed
	}
	return mux.AcceptStream(ctx)
}

func (c *Client) addTrustedServerKeyLocked(pub protocol.IdentityPublicKey) bool {
	id := protocol.ServerKeyID(pub)
	if _, exists := c.trustedServerKeys[id]; exists {
		return false
	}
	c.trustedServerKeys[id] = pub
	c.trustedKeyOrder = append(c.trustedKeyOrder, id)
	return true
}

func (c *Client) lookupTrustedServerKey(keyID [protocol.KeyIDSize]byte) (protocol.IdentityPublicKey, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pub, ok := c.trustedServerKeys[keyID]
	return pub, ok
}

func (c *Client) preferredServerKeyID() [protocol.KeyIDSize]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.trustedKeyOrder) > 0 {
		return c.trustedKeyOrder[len(c.trustedKeyOrder)-1]
	}
	return protocol.ServerKeyID(c.cfg.ServerPubKey)
}

// TrustedServerKeys returns all currently pinned composite PQ server public keys (initial + rotated).
func (c *Client) TrustedServerKeys() []protocol.IdentityPublicKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]protocol.IdentityPublicKey, 0, len(c.trustedKeyOrder))
	for _, id := range c.trustedKeyOrder {
		if pub, ok := c.trustedServerKeys[id]; ok {
			out = append(out, pub)
		}
	}
	return out
}

// AttachTransport swaps in a newly dialed transport before calling Resume().
func (c *Client) AttachTransport(tr Transport) {
	c.mu.Lock()
	old := c.transport
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	c.stopPump()
	c.mu.Lock()
	c.transport = tr
	c.mu.Unlock()
}

func cloneCachedResult(cr CachedResult) CachedResult {
	cr.Payload = append([]byte(nil), cr.Payload...)
	return cr
}

func (c *Client) snapshotStateLocked() ResumableState {
	st := c.state
	if len(c.executedTasks) > 0 {
		st.ExecutedTasks = make([]CachedResult, 0, len(c.executedTasks))
		for _, cr := range c.executedTasks {
			st.ExecutedTasks = append(st.ExecutedTasks, cloneCachedResult(cr))
		}
		sort.Slice(st.ExecutedTasks, func(i, j int) bool {
			return st.ExecutedTasks[i].TaskSeq < st.ExecutedTasks[j].TaskSeq
		})
	} else {
		st.ExecutedTasks = nil
	}
	if len(c.pendingResults) > 0 {
		st.PendingResults = make([]CachedResult, 0, len(c.pendingResults))
		for _, cr := range c.pendingResults {
			st.PendingResults = append(st.PendingResults, cloneCachedResult(cr))
		}
		sort.Slice(st.PendingResults, func(i, j int) bool {
			return st.PendingResults[i].ResultSeq < st.PendingResults[j].ResultSeq
		})
	} else {
		st.PendingResults = nil
	}
	if len(c.trustedKeyOrder) > 0 {
		st.TrustedServerKeys = make([][]byte, 0, len(c.trustedKeyOrder))
		for _, id := range c.trustedKeyOrder {
			if pub, ok := c.trustedServerKeys[id]; ok {
				st.TrustedServerKeys = append(st.TrustedServerKeys, pub.Bytes())
			}
		}
	}
	return st
}

func (c *Client) needsPersist() bool {
	return c.cfg.StateFilePath != "" || c.cfg.OnStateChanged != nil
}

func (c *Client) persistSnapshot(st ResumableState) {
	if c.cfg.StateFilePath != "" {
		_ = SaveStateFile(c.cfg.StateFilePath, st)
	}
	if c.cfg.OnStateChanged != nil {
		c.cfg.OnStateChanged(st)
	}
}

// State exports a complete, restart-safe snapshot including ExecutedTasks and PendingResults.
func (c *Client) State() ResumableState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotStateLocked()
}

// RestoreState restores full session state, ExecutedTasks cache, and PendingResults queue.
func (c *Client) RestoreState(st ResumableState) {
	c.mu.Lock()
	c.state = st
	c.state.ExecutedTasks = nil
	c.state.PendingResults = nil
	c.executedTasks = make(map[uint64]CachedResult, len(st.ExecutedTasks))
	for _, cr := range st.ExecutedTasks {
		c.executedTasks[cr.TaskSeq] = cloneCachedResult(cr)
	}
	c.pendingResults = make(map[uint64]CachedResult, len(st.PendingResults))
	for _, cr := range st.PendingResults {
		c.pendingResults[cr.ResultSeq] = cloneCachedResult(cr)
	}
	for _, rawPub := range st.TrustedServerKeys {
		if pub, err := protocol.ParseIdentityPublicKey(rawPub); err == nil {
			c.addTrustedServerKeyLocked(pub)
		}
	}
	c.mu.Unlock()
}

func (c *Client) CloseTransport() error {
	c.mu.Lock()
	tr := c.transport
	c.mu.Unlock()
	var err error
	if tr != nil {
		err = tr.Close()
	}
	c.stopPump()
	return err
}

func (c *Client) emitSent(f protocol.Frame) {
	if c.cfg.OnRawFrameSent != nil {
		c.cfg.OnRawFrameSent(f, protocol.EncodeFrame(f))
	}
}

// Connect performs a full mutually authenticated CWP/2 hybrid PQ initial handshake
// (ML-KEM-1024 + ECDH P-384 + composite ML-DSA-87 + Ed25519 + HKDF-SHA384).
func (c *Client) Connect(ctx context.Context) error {
	ephP384, err := protocol.GenerateP384()
	if err != nil {
		return err
	}
	ephMLKEM, err := protocol.GenerateMLKEM1024()
	if err != nil {
		return err
	}
	var cNonce [32]byte
	if _, err := rand.Read(cNonce[:]); err != nil {
		return err
	}
	ts := c.cfg.NowFunc().UTC().Unix()

	var initMsg protocol.HelloInit
	initMsg.ClientID = c.clientID
	copy(initMsg.ClientP384Pub[:], ephP384.PublicKey().Bytes())
	copy(initMsg.ClientMLKEMEK[:], ephMLKEM.EncapsulationKey().Bytes())
	initMsg.ClientNonce = cNonce
	initMsg.ClientTimestamp = ts
	initMsg.HasPreferredKeyID = true
	initMsg.PreferredServerKeyID = c.preferredServerKeyID()

	initBody := initMsg.Encode()
	initFrame := protocol.Frame{
		Header: protocol.FrameHeader{
			Version: protocol.ProtocolVer2,
			Type:    protocol.MsgHelloInit,
			BodyLen: uint32(len(initBody)),
		},
		Body: initBody,
	}
	c.emitSent(initFrame)
	replies, err := c.transport.SendAndRecv(ctx, initFrame, 0)
	if err != nil {
		return fmt.Errorf("hello_init exchange: %w", err)
	}
	if len(replies) == 0 {
		return errors.New("empty response to hello_init")
	}
	chalFrame := replies[0]
	if chalFrame.Header.Type == protocol.MsgError {
		ep, _ := protocol.DecodeErrorPayload(chalFrame.Body)
		return fmt.Errorf("server rejected hello_init (code=%d): %s", ep.Code, ep.Message)
	}
	if chalFrame.Header.Type != protocol.MsgHelloChallenge {
		return fmt.Errorf("unexpected response type 0x%02x", chalFrame.Header.Type)
	}

	chal, err := protocol.DecodeHelloChallenge(chalFrame.Body)
	if err != nil {
		return err
	}
	srvPub, ok := c.lookupTrustedServerKey(chal.ServerKeyID)
	if !ok {
		return fmt.Errorf("%w: server key id mismatch", model.ErrUnauthorized)
	}
	h1 := protocol.ComputeInitialH1(
		chal.ListenerID, chal.TenantID, c.clientID,
		initMsg.ClientP384Pub[:], initMsg.ClientMLKEMEK[:], cNonce[:], ts,
		chal.ServerP384Pub[:], chal.ServerMLKEMCT[:], chal.ServerNonce[:], chalFrame.Header.SessionID,
	)
	if !protocol.VerifyServerTranscript(srvPub, h1, chal.ServerSig[:]) {
		return fmt.Errorf("%w: server composite PQ transcript signature verification failed", model.ErrUnauthorized)
	}

	sP384Pub, err := protocol.ParseP384Public(chal.ServerP384Pub[:])
	if err != nil {
		return err
	}
	ssClassical, err := ephP384.ECDH(sP384Pub)
	if err != nil {
		return err
	}
	ssPQ, err := ephMLKEM.Decapsulate(chal.ServerMLKEMCT[:])
	if err != nil {
		return fmt.Errorf("ML-KEM-1024 decapsulation: %w", err)
	}
	keys, err := protocol.DeriveInitialKeys(ssPQ, ssClassical, h1)
	if err != nil {
		return err
	}
	h2 := protocol.ComputeInitialH2(h1, chal.ServerSig[:], keys.ResumeConfirm)
	cliSig, err := protocol.SignClientTranscript(c.cfg.ClientPrivKey, h2)
	if err != nil {
		return err
	}

	var fin protocol.HelloFinish
	copy(fin.ClientSig[:], cliSig)
	finBody := fin.Encode()
	finFrame := protocol.Frame{
		Header: protocol.FrameHeader{
			Version:   protocol.ProtocolVer2,
			Type:      protocol.MsgHelloFinish,
			SessionID: chalFrame.Header.SessionID,
			BodyLen:   uint32(len(finBody)),
		},
		Body: finBody,
	}
	c.emitSent(finFrame)
	finReplies, err := c.transport.SendAndRecv(ctx, finFrame, 0)
	if err != nil {
		return fmt.Errorf("hello_finish exchange: %w", err)
	}
	if len(finReplies) == 0 {
		return errors.New("empty response to hello_finish")
	}
	readyFrame := finReplies[0]
	if readyFrame.Header.Type == protocol.MsgError {
		ep, _ := protocol.DecodeErrorPayload(readyFrame.Body)
		return fmt.Errorf("server rejected hello_finish (code=%d): %s", ep.Code, ep.Message)
	}
	if readyFrame.Header.Type != protocol.MsgSessionReady {
		return fmt.Errorf("expected MsgSessionReady, got 0x%02x", readyFrame.Header.Type)
	}

	c2s, err := protocol.NewCipherState(keys.C2SKey, keys.C2SIV)
	if err != nil {
		return err
	}
	s2c, err := protocol.NewCipherState(keys.S2CKey, keys.S2CIV)
	if err != nil {
		return err
	}
	pt, err := s2c.Open(readyFrame)
	if err != nil {
		return fmt.Errorf("decrypting SessionReady: %w", err)
	}
	ready, err := protocol.DecodeSessionReadyPayload(pt)
	if err != nil {
		return err
	}

	c.mu.Lock()
	c.c2sCipher = c2s
	c.s2cCipher = s2c
	c.s2cReplay = newClientReplayWindow(c.transport)
	c.s2cReplay.Mark(readyFrame.Header.Seq)
	c.state = ResumableState{
		SessionID:      chalFrame.Header.SessionID,
		SessionIDStr:   model.FormatBinaryID("ses", chalFrame.Header.SessionID),
		TenantID:       chal.TenantID,
		ListenerID:     chal.ListenerID,
		Epoch:          1,
		ResumePSK:      keys.ResumePSK,
		LastTaskSeq:    ready.AckedTaskSeq,
		NextResultSeq:  ready.AckedResultSeq + 1,
		AckedResultSeq: ready.AckedResultSeq,
	}
	c.initStreamMuxLocked()
	snap := c.snapshotStateLocked()
	c.mu.Unlock()
	c.persistSnapshot(snap)
	for _, extra := range finReplies[1:] {
		_ = c.ingestServerFrame(extra)
	}
	return nil
}

// Resume performs a mutually authenticated CWP/2 hybrid PQ resumption handshake with fresh
// ephemeral ML-KEM-1024 + P-384 forward secrecy and prior 384-bit ResumePSK binding,
// seamlessly resending any unacknowledged pending results (including across process restarts).
func (c *Client) Resume(ctx context.Context) error {
	c.mu.Lock()
	st := c.state
	c.mu.Unlock()
	if st.SessionIDStr == "" {
		return errors.New("no session state to resume")
	}

	ephP384, err := protocol.GenerateP384()
	if err != nil {
		return err
	}
	ephMLKEM, err := protocol.GenerateMLKEM1024()
	if err != nil {
		return err
	}
	var cNonce [32]byte
	if _, err := rand.Read(cNonce[:]); err != nil {
		return err
	}
	ts := c.cfg.NowFunc().UTC().Unix()

	var initMsg protocol.ResumeInit
	initMsg.ClientID = c.clientID
	copy(initMsg.ClientP384Pub[:], ephP384.PublicKey().Bytes())
	copy(initMsg.ClientMLKEMEK[:], ephMLKEM.EncapsulationKey().Bytes())
	initMsg.ClientNonce = cNonce
	initMsg.ClientTimestamp = ts
	initMsg.LastTaskSeq = st.LastTaskSeq
	initMsg.HasPreferredKeyID = true
	initMsg.PreferredServerKeyID = c.preferredServerKeyID()

	initBody := initMsg.Encode()
	initFrame := protocol.Frame{
		Header: protocol.FrameHeader{
			Version:   protocol.ProtocolVer2,
			Type:      protocol.MsgResumeInit,
			SessionID: st.SessionID,
			Epoch:     st.Epoch,
			BodyLen:   uint32(len(initBody)),
		},
		Body: initBody,
	}
	c.emitSent(initFrame)
	replies, err := c.transport.SendAndRecv(ctx, initFrame, 0)
	if err != nil {
		return fmt.Errorf("resume_init exchange: %w", err)
	}
	if len(replies) == 0 {
		return errors.New("empty response to resume_init")
	}
	chalFrame := replies[0]
	if chalFrame.Header.Type == protocol.MsgError {
		ep, _ := protocol.DecodeErrorPayload(chalFrame.Body)
		return fmt.Errorf("server rejected resume_init (code=%d): %s", ep.Code, ep.Message)
	}
	if chalFrame.Header.Type != protocol.MsgResumeChallenge {
		return fmt.Errorf("expected MsgResumeChallenge, got 0x%02x", chalFrame.Header.Type)
	}
	chal, err := protocol.DecodeResumeChallenge(chalFrame.Body)
	if err != nil {
		return err
	}
	srvPub, ok := c.lookupTrustedServerKey(chal.ServerKeyID)
	if !ok {
		return fmt.Errorf("%w: server key id mismatch", model.ErrUnauthorized)
	}
	nextEpoch := chalFrame.Header.Epoch
	if nextEpoch != st.Epoch+1 {
		return fmt.Errorf("%w: unexpected resume epoch %d (want %d)", model.ErrReplayDetected, nextEpoch, st.Epoch+1)
	}
	hr1 := protocol.ComputeResumeHR1(
		chal.ListenerID, chal.TenantID, c.clientID, st.SessionID, nextEpoch,
		initMsg.ClientP384Pub[:], initMsg.ClientMLKEMEK[:], cNonce[:], ts, st.LastTaskSeq,
		chal.ServerP384Pub[:], chal.ServerMLKEMCT[:], chal.ServerNonce[:], chal.LastResultSeq,
	)
	if !protocol.VerifyServerTranscript(srvPub, hr1, chal.ServerSig[:]) {
		return fmt.Errorf("%w: server resume composite PQ transcript signature invalid", model.ErrUnauthorized)
	}

	sP384Pub, err := protocol.ParseP384Public(chal.ServerP384Pub[:])
	if err != nil {
		return err
	}
	ssClassical, err := ephP384.ECDH(sP384Pub)
	if err != nil {
		return err
	}
	ssPQ, err := ephMLKEM.Decapsulate(chal.ServerMLKEMCT[:])
	if err != nil {
		return fmt.Errorf("ML-KEM-1024 decapsulation: %w", err)
	}
	keys, err := protocol.DeriveResumeKeys(ssPQ, ssClassical, st.ResumePSK[:], hr1)
	if err != nil {
		return err
	}
	hr2 := protocol.ComputeResumeHR2(hr1, chal.ServerSig[:], keys.ResumeConfirm)
	cliSig, err := protocol.SignClientTranscript(c.cfg.ClientPrivKey, hr2)
	if err != nil {
		return err
	}

	var fin protocol.ResumeFinish
	copy(fin.ClientSig[:], cliSig)
	finBody := fin.Encode()
	finFrame := protocol.Frame{
		Header: protocol.FrameHeader{
			Version:   protocol.ProtocolVer2,
			Type:      protocol.MsgResumeFinish,
			SessionID: st.SessionID,
			Epoch:     nextEpoch,
			BodyLen:   uint32(len(finBody)),
		},
		Body: finBody,
	}
	c.emitSent(finFrame)
	finReplies, err := c.transport.SendAndRecv(ctx, finFrame, 0)
	if err != nil {
		return fmt.Errorf("resume_finish exchange: %w", err)
	}
	if len(finReplies) == 0 {
		return errors.New("empty response to resume_finish")
	}
	readyFrame := finReplies[0]
	if readyFrame.Header.Type == protocol.MsgError {
		ep, _ := protocol.DecodeErrorPayload(readyFrame.Body)
		return fmt.Errorf("server rejected resume_finish (code=%d): %s", ep.Code, ep.Message)
	}
	if readyFrame.Header.Type != protocol.MsgSessionReady {
		return fmt.Errorf("expected MsgSessionReady, got 0x%02x", readyFrame.Header.Type)
	}

	c2s, err := protocol.NewCipherState(keys.C2SKey, keys.C2SIV)
	if err != nil {
		return err
	}
	s2c, err := protocol.NewCipherState(keys.S2CKey, keys.S2CIV)
	if err != nil {
		return err
	}
	pt, err := s2c.Open(readyFrame)
	if err != nil {
		return fmt.Errorf("decrypting resume SessionReady: %w", err)
	}
	ready, err := protocol.DecodeSessionReadyPayload(pt)
	if err != nil {
		return err
	}

	c.mu.Lock()
	c.c2sCipher = c2s
	c.s2cCipher = s2c
	c.s2cReplay = newClientReplayWindow(c.transport)
	c.s2cReplay.Mark(readyFrame.Header.Seq)
	c.state.Epoch = nextEpoch
	c.state.ResumePSK = keys.ResumePSK
	c.state.ListenerID = chal.ListenerID
	c.state.AckedResultSeq = ready.AckedResultSeq
	for rseq := range c.pendingResults {
		if rseq <= ready.AckedResultSeq {
			delete(c.pendingResults, rseq)
		}
	}
	var toResend []CachedResult
	for _, cr := range c.pendingResults {
		toResend = append(toResend, cloneCachedResult(cr))
	}
	sort.Slice(toResend, func(i, j int) bool { return toResend[i].ResultSeq < toResend[j].ResultSeq })
	c.initStreamMuxLocked()
	snap := c.snapshotStateLocked()
	c.mu.Unlock()
	c.persistSnapshot(snap)

	for _, extra := range finReplies[1:] {
		_ = c.ingestServerFrame(extra)
	}

	for _, cr := range toResend {
		if err := c.sendCachedResult(ctx, cr); err != nil {
			return fmt.Errorf("resending pending result seq=%d: %w", cr.ResultSeq, err)
		}
	}
	return nil
}

func (c *Client) ingestServerFrame(f protocol.Frame) error {
	if f.Header.Type == protocol.MsgError {
		ep, _ := protocol.DecodeErrorPayload(f.Body)
		if ep.Code == protocol.ErrCodeExpired {
			return fmt.Errorf("%w: %s", model.ErrExpired, ep.Message)
		}
		if ep.Code == protocol.ErrCodeReplay {
			return fmt.Errorf("%w: %s", model.ErrReplayDetected, ep.Message)
		}
		return fmt.Errorf("server error (code=%d): %s", ep.Code, ep.Message)
	}
	c.mu.Lock()
	if f.Header.Epoch != c.state.Epoch {
		c.mu.Unlock()
		return model.ErrReplayDetected
	}
	if !c.s2cReplay.Check(f.Header.Seq) {
		c.mu.Unlock()
		return model.ErrReplayDetected
	}
	pt, err := c.s2cCipher.Open(f)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	if !c.s2cReplay.Mark(f.Header.Seq) {
		c.mu.Unlock()
		return model.ErrReplayDetected
	}

	var shouldPersist bool
	var snap ResumableState

	switch f.Header.Type {
	case protocol.MsgTaskPush:
		tp, err := protocol.DecodeTaskPushPayload(pt, c.cfg.MaxFrameBytes)
		if err != nil {
			c.mu.Unlock()
			return err
		}
		c.queuedTasks = append(c.queuedTasks, tp)
		select {
		case c.taskNotifyCh <- struct{}{}:
		default:
		}
	case protocol.MsgAck:
		ack, err := protocol.DecodeAckPayload(pt)
		if err != nil {
			c.mu.Unlock()
			return err
		}
		if ack.AckResultSeq > c.state.AckedResultSeq {
			c.state.AckedResultSeq = ack.AckResultSeq
			for rseq := range c.pendingResults {
				if rseq <= ack.AckResultSeq {
					delete(c.pendingResults, rseq)
				}
			}
			if c.needsPersist() {
				snap = c.snapshotStateLocked()
				shouldPersist = true
			}
			select {
			case c.ackNotifyCh <- struct{}{}:
			default:
			}
		}
	case protocol.MsgStreamOpen, protocol.MsgStreamData, protocol.MsgStreamWindow, protocol.MsgStreamReset:
		mux := c.streams
		c.mu.Unlock()
		if mux != nil {
			return mux.HandleFrame(f.Header.Type, pt)
		}
		return nil
	case protocol.MsgKeyUpdate:
		kt, err := protocol.DecodeKeyTransitionPayload(pt)
		if err != nil {
			c.mu.Unlock()
			return err
		}
		oldPub, ok := c.trustedServerKeys[kt.OldKeyID]
		if !ok {
			c.mu.Unlock()
			return fmt.Errorf("%w: key update signed by unknown server key", model.ErrUnauthorized)
		}
		newPub, err := protocol.VerifyKeyTransition(oldPub, kt)
		if err != nil {
			c.mu.Unlock()
			return err
		}
		if c.addTrustedServerKeyLocked(newPub) {
			snap = c.snapshotStateLocked()
			shouldPersist = true
		}
	case protocol.MsgClose:
		c.mu.Unlock()
		return model.ErrClosed
	}
	c.mu.Unlock()
	if shouldPersist {
		c.persistSnapshot(snap)
	}
	return nil
}

// SendHeartbeat sends an encrypted heartbeat with current ack watermarks and ingests any returned tasks.
func (c *Client) SendHeartbeat(ctx context.Context, pollWait time.Duration) error {
	c.mu.Lock()
	hb := protocol.HeartbeatPayload{
		AckTaskSeq:        c.state.LastTaskSeq,
		AckResultSeq:      c.state.AckedResultSeq,
		TimestampUnixNano: c.cfg.NowFunc().UTC().UnixNano(),
	}.Encode()
	f, err := c.c2sCipher.Seal(protocol.MsgHeartbeat, c.state.SessionID, c.state.Epoch, hb)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	c.emitSent(f)
	replies, err := c.transport.SendAndRecv(ctx, f, pollWait)
	if err != nil {
		return err
	}
	for _, rf := range replies {
		if err := c.ingestServerFrame(rf); err != nil {
			return err
		}
	}
	return nil
}

// NextTask waits for and returns the next task pushed by the server (over TCP push or poll transports).
func (c *Client) NextTask(ctx context.Context) (protocol.TaskPushPayload, error) {
	for {
		c.mu.Lock()
		if len(c.queuedTasks) > 0 {
			t := c.queuedTasks[0]
			c.queuedTasks = c.queuedTasks[1:]
			c.mu.Unlock()
			return t, nil
		}
		pumpOn := c.pumpRunning
		pumpDone := c.pumpDone
		pumpErr := c.pumpErr
		c.mu.Unlock()

		if pumpOn {
			select {
			case <-c.taskNotifyCh:
				continue
			case <-pumpDone:
				c.mu.Lock()
				if len(c.queuedTasks) > 0 {
					t := c.queuedTasks[0]
					c.queuedTasks = c.queuedTasks[1:]
					c.mu.Unlock()
					return t, nil
				}
				err := c.pumpErr
				c.mu.Unlock()
				if err == nil {
					err = model.ErrClosed
				}
				return protocol.TaskPushPayload{}, err
			case <-ctx.Done():
				return protocol.TaskPushPayload{}, ctx.Err()
			}
		}
		if pumpErr != nil {
			return protocol.TaskPushPayload{}, pumpErr
		}

		if c.transport.SupportsPush() {
			f, err := c.transport.Recv(ctx)
			if err != nil {
				return protocol.TaskPushPayload{}, err
			}
			if err := c.ingestServerFrame(f); err != nil {
				return protocol.TaskPushPayload{}, err
			}
		} else {
			err := c.SendHeartbeat(ctx, 250*time.Millisecond)
			if err != nil {
				// On unreliable poll transports (e.g. lossy UDP), a dropped reply causes a replay error or
				// timeout on retransmit; retry cleanly with a fresh Heartbeat sequence until ctx expires.
				if ctx.Err() == nil && (errors.Is(err, model.ErrReplayDetected) || isTimeoutError(err)) {
					continue
				}
				return protocol.TaskPushPayload{}, err
			}
			c.mu.Lock()
			has := len(c.queuedTasks) > 0
			c.mu.Unlock()
			if !has {
				select {
				case <-ctx.Done():
					return protocol.TaskPushPayload{}, ctx.Err()
				case <-time.After(30 * time.Millisecond):
				}
			}
		}
	}
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var te interface{ Timeout() bool }
	return errors.As(err, &te) && te.Timeout()
}

// ExecuteTaskLocalOnly executes handler AT MOST ONCE per TaskSeq, caches the result in both
// executedTasks and pendingResults, persists state durably, and returns the cached result
// WITHOUT sending it yet (useful for simulating crashes between execution and ACK).
func (c *Client) ExecuteTaskLocalOnly(task protocol.TaskPushPayload, handler func(protocol.TaskPushPayload) (int32, []byte)) CachedResult {
	c.mu.Lock()
	existing, already := c.executedTasks[task.TaskSeq]
	if !already {
		c.mu.Unlock()
		code, resPayload := handler(task)
		c.mu.Lock()
		rseq := c.state.NextResultSeq
		if rseq == 0 {
			rseq = 1
		}
		c.state.NextResultSeq = rseq + 1
		existing = CachedResult{
			ResultSeq: rseq,
			TaskSeq:   task.TaskSeq,
			TaskID:    task.TaskID,
			Code:      code,
			Payload:   append([]byte(nil), resPayload...),
		}
		c.executedTasks[task.TaskSeq] = existing
		c.pendingResults[rseq] = existing
		if task.TaskSeq > c.state.LastTaskSeq {
			c.state.LastTaskSeq = task.TaskSeq
		}
	} else {
		if task.TaskSeq > c.state.LastTaskSeq {
			c.state.LastTaskSeq = task.TaskSeq
		}
	}
	var snap ResumableState
	persist := c.needsPersist()
	if persist {
		snap = c.snapshotStateLocked()
	}
	c.mu.Unlock()
	if persist {
		c.persistSnapshot(snap)
	}
	return existing
}

// ProcessTaskIdempotent executes handler AT MOST ONCE per TaskSeq, durably caches and persists
// the result BEFORE sending, updates LastTaskSeq, and transmits TaskResult to the server.
func (c *Client) ProcessTaskIdempotent(ctx context.Context, task protocol.TaskPushPayload, handler func(protocol.TaskPushPayload) (int32, []byte)) error {
	existing := c.ExecuteTaskLocalOnly(task, handler)
	return c.sendCachedResult(ctx, existing)
}

func (c *Client) sendCachedResult(ctx context.Context, cr CachedResult) error {
	maxAttempts := 1
	if !c.transport.SupportsPush() {
		maxAttempts = 4
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		c.mu.Lock()
		body := protocol.TaskResultPayload{
			ResultSeq:  cr.ResultSeq,
			TaskSeq:    cr.TaskSeq,
			ResultCode: cr.Code,
			TaskID:     cr.TaskID,
			Payload:    cr.Payload,
		}.Encode()
		f, err := c.c2sCipher.Seal(protocol.MsgTaskResult, c.state.SessionID, c.state.Epoch, body)
		pumpOn := c.pumpRunning
		pumpDone := c.pumpDone
		c.mu.Unlock()
		if err != nil {
			return err
		}
		c.emitSent(f)
		if pumpOn {
			if ps, ok := c.transport.(PushSender); ok {
				if err := ps.SendOnly(ctx, f); err != nil {
					return err
				}
				for {
					c.mu.Lock()
					acked := c.state.AckedResultSeq >= cr.ResultSeq
					pErr := c.pumpErr
					c.mu.Unlock()
					if acked {
						return nil
					}
					if pErr != nil {
						return pErr
					}
					select {
					case <-c.ackNotifyCh:
					case <-pumpDone:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
			}
		}
		replies, err := c.transport.SendAndRecv(ctx, f, 0)
		if err != nil {
			lastErr = err
			if !c.transport.SupportsPush() && ctx.Err() == nil && isTimeoutError(err) {
				continue
			}
			return err
		}
		var ingestErr error
		for _, rf := range replies {
			if iErr := c.ingestServerFrame(rf); iErr != nil {
				ingestErr = iErr
				break
			}
		}
		if ingestErr != nil {
			lastErr = ingestErr
			if !c.transport.SupportsPush() && ctx.Err() == nil && errors.Is(ingestErr, model.ErrReplayDetected) {
				// Prior attempt reached server and reply was lost; fresh Seq+1 will deduplicate idempotently.
				continue
			}
			return ingestErr
		}
		if c.transport.SupportsPush() {
			for {
				c.mu.Lock()
				acked := c.state.AckedResultSeq >= cr.ResultSeq
				c.mu.Unlock()
				if acked {
					return nil
				}
				rf, err := c.transport.Recv(ctx)
				if err != nil {
					return err
				}
				if err := c.ingestServerFrame(rf); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return lastErr
}

// SendAck explicitly sends an encrypted ACK frame for received tasks.
func (c *Client) SendAck(ctx context.Context) error {
	c.mu.Lock()
	body := protocol.AckPayload{
		AckTaskSeq:   c.state.LastTaskSeq,
		AckResultSeq: c.state.AckedResultSeq,
	}.Encode()
	f, err := c.c2sCipher.Seal(protocol.MsgAck, c.state.SessionID, c.state.Epoch, body)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	c.emitSent(f)
	replies, err := c.transport.SendAndRecv(ctx, f, 0)
	if err != nil {
		return err
	}
	for _, rf := range replies {
		_ = c.ingestServerFrame(rf)
	}
	return nil
}

// Close gracefully closes the session on the server and closes the transport.
func (c *Client) Close(ctx context.Context, reason string) error {
	c.mu.Lock()
	c2s := c.c2sCipher
	st := c.state
	c.mu.Unlock()
	if c2s != nil {
		body := protocol.ClosePayload{Code: protocol.ErrCodeSessionClosed, Reason: reason}.Encode()
		if f, err := c2s.Seal(protocol.MsgClose, st.SessionID, st.Epoch, body); err == nil {
			c.emitSent(f)
			_, _ = c.transport.SendAndRecv(ctx, f, 0)
		}
	}
	return c.CloseTransport()
}
