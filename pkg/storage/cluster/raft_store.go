package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"

	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/storage"
)

// RaftStore implements storage.StateStore using embedded HashiCorp Raft over mutual TLS 1.3
// hybrid post-quantum transport (SecP384r1MLKEM1024), with transparent follower->leader
// write forwarding, read-your-writes applied-index barriers, Epoch-fenced OwnerNodeID
// failover, and per-node PQ-anchored local audit trails.
type RaftStore struct {
	nodeID      string
	raftAddr    string
	rpcAddr     string
	peerRPCByID map[string]string
	limits      model.Limits
	nowFunc     func() time.Time
	metrics     *metrics.Registry

	secretBox   *storage.SecretBox
	auditStore  *storage.Store // Node-local tamper-evident SHA-384 audit log + PQ anchor
	fsm         *conduitFSM
	raft        *raft.Raft
	boltStore   *raftboltdb.BoltStore
	transport   *raft.NetworkTransport
	streamLayer *mtlsStreamLayer
	rpcServer   *http.Server
	rpcClient   *http.Client

	closeOnce sync.Once
}

func OpenRaftStore(cfg model.Config, reg *metrics.Registry) (*RaftStore, error) {
	if cfg.Cluster == nil {
		return nil, fmt.Errorf("%w: ClusterConfig is required for OpenRaftStore", model.ErrInvalidArgument)
	}
	cc := cfg.Cluster
	if cc.NodeID == "" || cc.RaftBindAddr == "" || cc.RPCBindAddr == "" {
		return nil, fmt.Errorf("%w: ClusterConfig requires NodeID, RaftBindAddr, and RPCBindAddr", model.ErrInvalidArgument)
	}
	if reg == nil {
		reg = metrics.NewRegistry()
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}

	raftDir := filepath.Join(cfg.DataDir, "raft")
	auditDir := filepath.Join(cfg.DataDir, "node-audit")
	if err := os.MkdirAll(raftDir, 0o700); err != nil {
		return nil, err
	}

	serverTLS, clientTLS, err := buildClusterMTLS(cc.ClusterCAPEM, cc.NodeCertPEM, cc.NodeKeyPEM)
	if err != nil {
		return nil, err
	}

	box, err := storage.OpenSecretBox(cfg.DataDir, cfg.StorageMasterKey, cfg.DisableFSyncForTest)
	if err != nil {
		return nil, err
	}

	// Open node-local audit store (each edge signs its own fast local SHA-384 audit chain).
	auditCfg := cfg
	auditCfg.DataDir = auditDir
	auditCfg.Cluster = nil
	auditCfg.NodeID = cc.NodeID
	auditStore, err := storage.Open(auditCfg, reg)
	if err != nil {
		if box != nil {
			box.Close()
		}
		return nil, err
	}

	fsm := newConduitFSM(cfg.Limits, box, reg)

	layer, err := newMTLSStreamLayer(cc.RaftBindAddr, serverTLS, clientTLS)
	if err != nil {
		_ = auditStore.Close()
		if box != nil {
			box.Close()
		}
		return nil, err
	}

	raftLog := hclog.New(&hclog.LoggerOptions{Name: "conduit-raft-" + cc.NodeID, Level: hclog.Error, Output: io.Discard})
	transport := raft.NewNetworkTransportWithLogger(layer, 6, 5*time.Second, raftLog)

	boltStore, err := raftboltdb.NewBoltStore(filepath.Join(raftDir, "raft.db"))
	if err != nil {
		_ = transport.Close()
		_ = auditStore.Close()
		if box != nil {
			box.Close()
		}
		return nil, err
	}
	snapStore, err := raft.NewFileSnapshotStoreWithLogger(raftDir, 2, raftLog)
	if err != nil {
		_ = boltStore.Close()
		_ = transport.Close()
		_ = auditStore.Close()
		if box != nil {
			box.Close()
		}
		return nil, err
	}

	rcfg := raft.DefaultConfig()
	rcfg.LocalID = raft.ServerID(cc.NodeID)
	rcfg.Logger = raftLog
	if cc.HeartbeatTimeout > 0 {
		rcfg.HeartbeatTimeout = cc.HeartbeatTimeout
	} else {
		rcfg.HeartbeatTimeout = 200 * time.Millisecond
	}
	if cc.ElectionTimeout > 0 {
		rcfg.ElectionTimeout = cc.ElectionTimeout
	} else {
		rcfg.ElectionTimeout = 250 * time.Millisecond
	}
	rcfg.LeaderLeaseTimeout = rcfg.HeartbeatTimeout

	r, err := raft.NewRaft(rcfg, fsm, boltStore, boltStore, snapStore, transport)
	if err != nil {
		_ = boltStore.Close()
		_ = transport.Close()
		_ = auditStore.Close()
		if box != nil {
			box.Close()
		}
		return nil, err
	}

	peerRPC := make(map[string]string, len(cc.Peers)+1)
	peerRPC[cc.NodeID] = cc.RPCBindAddr
	for _, p := range cc.Peers {
		peerRPC[p.NodeID] = p.RPCAddr
	}

	if cc.Bootstrap {
		hasState, _ := raft.HasExistingState(boltStore, boltStore, snapStore)
		if !hasState {
			servers := make([]raft.Server, 0, len(cc.Peers))
			for _, p := range cc.Peers {
				servers = append(servers, raft.Server{
					ID:      raft.ServerID(p.NodeID),
					Address: raft.ServerAddress(p.RaftAddr),
				})
			}
			if len(servers) == 0 {
				servers = append(servers, raft.Server{
					ID:      raft.ServerID(cc.NodeID),
					Address: raft.ServerAddress(layer.Addr().String()),
				})
			}
			_ = r.BootstrapCluster(raft.Configuration{Servers: servers}).Error()
		}
	}

	rs := &RaftStore{
		nodeID:      cc.NodeID,
		raftAddr:    layer.Addr().String(),
		rpcAddr:     cc.RPCBindAddr,
		peerRPCByID: peerRPC,
		limits:      cfg.Limits,
		nowFunc:     nowFunc,
		metrics:     reg,
		secretBox:   box,
		auditStore:  auditStore,
		fsm:         fsm,
		raft:        r,
		boltStore:   boltStore,
		transport:   transport,
		streamLayer: layer,
		rpcClient: &http.Client{
			Timeout: 6 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: clientTLS,
			},
		},
	}

	// Start hybrid-PQ mTLS internal RPC server for follower->leader write forwarding.
	rpcRawLn, err := net.Listen("tcp", cc.RPCBindAddr)
	if err != nil {
		_ = rs.Close()
		return nil, err
	}
	rs.rpcAddr = rpcRawLn.Addr().String()
	rs.peerRPCByID[cc.NodeID] = rs.rpcAddr

	mux := http.NewServeMux()
	mux.HandleFunc("POST /cluster/v1/apply", rs.handleRPCApply)
	mux.HandleFunc("GET /cluster/v1/leader-index", rs.handleRPCLeaderIndex)
	mux.HandleFunc("GET /cluster/v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	rs.rpcServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	go func() {
		_ = rs.rpcServer.Serve(tls.NewListener(rpcRawLn, serverTLS))
	}()

	return rs, nil
}

// WaitForReady waits for a Raft leader to be elected and ensures the shared cluster
// composite PQ server keyring is initialized across the quorum.
func (r *RaftStore) WaitForReady(ctx context.Context) error {
	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	}
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, leaderID := r.raft.LeaderWithID()
		if leaderID != "" {
			if err := r.ensureKeyringInitialized(); err == nil {
				return nil
			}
		}
		time.Sleep(35 * time.Millisecond)
	}
	return fmt.Errorf("cluster raft store did not elect leader/initialize keyring before deadline")
}

func (r *RaftStore) ensureKeyringInitialized() error {
	r.fsm.mu.RLock()
	hasActive := r.fsm.keyring.ActiveID != ""
	r.fsm.mu.RUnlock()
	if hasActive {
		return nil
	}
	pub, priv, err := protocol.GenerateIdentityKey()
	if err != nil {
		return err
	}
	defer priv.Zero()
	idBin := protocol.ServerKeyID(pub)
	_, err = r.propose(cmdInitKeyring, "system:cluster", initKeyringCmd{
		KeyID:     hex.EncodeToString(idBin[:]),
		PublicKey: pub.Bytes(),
		PrivKey:   priv.Bytes(),
	})
	return err
}

func (r *RaftStore) IsLeader() bool { return r.raft.State() == raft.Leader }
func (r *RaftStore) LeaderID() string {
	_, id := r.raft.LeaderWithID()
	return string(id)
}

func (r *RaftStore) handleRPCApply(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(io.LimitReader(req.Body, int64(r.limits.MaxWALRecordBytes)))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if r.raft.State() != raft.Leader {
		http.Error(w, "not leader", http.StatusServiceUnavailable)
		return
	}
	f := r.raft.Apply(body, 5*time.Second)
	if err := f.Error(); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	resp, ok := f.Response().(fsmResp)
	if !ok {
		http.Error(w, "unexpected fsm response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (r *RaftStore) handleRPCLeaderIndex(w http.ResponseWriter, _ *http.Request) {
	if r.raft.State() != raft.Leader {
		http.Error(w, "not leader", http.StatusServiceUnavailable)
		return
	}
	if err := r.raft.Barrier(2 * time.Second).Error(); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		AppliedIndex uint64 `json:"applied_index"`
	}{AppliedIndex: r.raft.AppliedIndex()})
}

// syncWithLeader brings a lagging follower's local FSM up to the leader's current
// committed applied index (linearizable catch-up barrier triggered on read misses).
func (r *RaftStore) syncWithLeader(timeout time.Duration) {
	if r.raft.State() == raft.Leader {
		_ = r.raft.Barrier(timeout).Error()
		return
	}
	_, leaderID := r.raft.LeaderWithID()
	rpcAddr := r.peerRPCByID[string(leaderID)]
	if rpcAddr == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+rpcAddr+"/cluster/v1/leader-index", nil)
	if err != nil {
		return
	}
	resp, err := r.rpcClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var payload struct {
		AppliedIndex uint64 `json:"applied_index"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return
	}
	if payload.AppliedIndex > 0 {
		r.fsm.waitApplied(payload.AppliedIndex, timeout)
	}
}

func (r *RaftStore) propose(typ cmdType, actor string, payload any) (json.RawMessage, error) {
	var rawPayload json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		rawPayload = b
	}
	cmd := raftCmd{
		Type:    typ,
		NodeID:  r.nodeID,
		Actor:   actor,
		NowUnix: r.nowFunc().UTC().UnixNano(),
		Payload: rawPayload,
	}
	cmdBytes, err := json.Marshal(cmd)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for attempt := 0; attempt < 25; attempt++ {
		if r.raft.State() == raft.Leader {
			fut := r.raft.Apply(cmdBytes, 5*time.Second)
			if err := fut.Error(); err != nil {
				lastErr = err
				time.Sleep(40 * time.Millisecond)
				continue
			}
			resp := fut.Response().(fsmResp)
			if resp.ErrCode != "" {
				return nil, codeToErr(resp.ErrCode, resp.ErrMsg)
			}
			return resp.Data, nil
		}

		// Follower path: forward transparently to current Raft leader over hybrid-PQ mTLS!
		_, leaderID := r.raft.LeaderWithID()
		rpcAddr := r.peerRPCByID[string(leaderID)]
		if rpcAddr == "" {
			lastErr = errors.New("no raft leader elected")
			time.Sleep(50 * time.Millisecond)
			continue
		}
		httpReq, err := http.NewRequest(http.MethodPost, "https://"+rpcAddr+"/cluster/v1/apply", bytes.NewReader(cmdBytes))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpResp, err := r.rpcClient.Do(httpReq)
		if err != nil {
			lastErr = err
			time.Sleep(50 * time.Millisecond)
			continue
		}
		respBody, readErr := io.ReadAll(io.LimitReader(httpResp.Body, int64(r.limits.MaxWALRecordBytes)))
		_ = httpResp.Body.Close()
		if readErr != nil || httpResp.StatusCode == http.StatusServiceUnavailable {
			lastErr = fmt.Errorf("leader forwarding retry (status=%d)", httpResp.StatusCode)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if httpResp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("cluster apply failed (%d): %s", httpResp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		var resp fsmResp
		if err := json.Unmarshal(respBody, &resp); err != nil {
			return nil, err
		}
		// Wait for local FSM to apply up to leader's LogIndex (read-your-writes consistency!).
		r.fsm.waitApplied(resp.LogIndex, 2*time.Second)
		if resp.ErrCode != "" {
			return nil, codeToErr(resp.ErrCode, resp.ErrMsg)
		}
		return resp.Data, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("raft propose timed out")
}

// --- storage.StateStore Implementation ---

func (r *RaftStore) NodeID() string { return r.nodeID }
func (r *RaftStore) SetEventHandler(fn storage.EventHandler) {
	r.fsm.setEventHandler(fn)
}
func (r *RaftStore) WALTruncatedOnOpen() bool { return false }

func (r *RaftStore) Compact() error {
	return r.raft.Snapshot().Error()
}

func (r *RaftStore) Close() error {
	var firstErr error
	r.closeOnce.Do(func() {
		if r.rpcServer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = r.rpcServer.Shutdown(ctx)
			cancel()
		}
		if r.raft != nil {
			if err := r.raft.Shutdown().Error(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if r.transport != nil {
			_ = r.transport.Close()
		}
		if r.boltStore != nil {
			_ = r.boltStore.Close()
		}
		if r.auditStore != nil {
			if err := r.auditStore.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if r.secretBox != nil {
			r.secretBox.Close()
		}
	})
	return firstErr
}

// --- Keyring ---

func (r *RaftStore) ServerPublicKey() protocol.IdentityPublicKey {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	return r.fsm.parsedPubs[r.fsm.keyring.ActiveID]
}

func (r *RaftStore) ServerPrivateKey() protocol.IdentityPrivateKey {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	return r.fsm.parsedPrivs[r.fsm.keyring.ActiveID]
}

func (r *RaftStore) ServerSigningKey(preferred *[protocol.KeyIDSize]byte) (protocol.IdentityPublicKey, protocol.IdentityPrivateKey, [protocol.KeyIDSize]byte) {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	if preferred != nil {
		idHex := hex.EncodeToString(preferred[:])
		if rec := r.fsm.keyring.Keys[idHex]; rec != nil && (rec.State == model.ServerKeyActive || rec.State == model.ServerKeyVerifyOnly) {
			if priv, ok := r.fsm.parsedPrivs[idHex]; ok {
				pub := r.fsm.parsedPubs[idHex]
				return pub, priv, protocol.ServerKeyID(pub)
			}
		}
	}
	pub := r.fsm.parsedPubs[r.fsm.keyring.ActiveID]
	priv := r.fsm.parsedPrivs[r.fsm.keyring.ActiveID]
	return pub, priv, protocol.ServerKeyID(pub)
}

func (r *RaftStore) ServerPublicKeyByID(keyIDHex string) (protocol.IdentityPublicKey, bool) {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	pub, ok := r.fsm.parsedPubs[keyIDHex]
	return pub, ok
}

func (r *RaftStore) ActiveKeyTransition() (*protocol.KeyTransitionPayload, bool) {
	r.fsm.mu.RLock()
	raw := append([]byte(nil), r.fsm.keyring.Transition...)
	r.fsm.mu.RUnlock()
	if len(raw) == 0 {
		return nil, false
	}
	kt, err := protocol.DecodeKeyTransitionPayload(raw)
	if err != nil {
		return nil, false
	}
	return &kt, true
}

func (r *RaftStore) ListServerKeys() []model.ServerKeyView {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	out := make([]model.ServerKeyView, 0, len(r.fsm.keyring.Order))
	for _, id := range r.fsm.keyring.Order {
		if rec := r.fsm.keyring.Keys[id]; rec != nil {
			out = append(out, clusterKeyView(rec))
		}
	}
	return out
}

func (r *RaftStore) StageServerKey(actor string) (model.ServerKeyView, error) {
	pub, priv, err := protocol.GenerateIdentityKey()
	if err != nil {
		return model.ServerKeyView{}, err
	}
	defer priv.Zero()
	kt, err := protocol.SignKeyTransition(r.ServerPrivateKey(), pub, r.nowFunc().UTC().Unix())
	if err != nil {
		return model.ServerKeyView{}, err
	}
	idBin := protocol.ServerKeyID(pub)
	raw, err := r.propose(cmdStageKey, actor, stageKeyCmd{
		KeyID:      hex.EncodeToString(idBin[:]),
		PublicKey:  pub.Bytes(),
		PrivKey:    priv.Bytes(),
		Transition: kt.Encode(),
	})
	if err != nil {
		return model.ServerKeyView{}, err
	}
	var view model.ServerKeyView
	_ = json.Unmarshal(raw, &view)
	return view, nil
}

func (r *RaftStore) PromoteServerKey(keyID, actor string) (model.ServerKeyView, *model.AuditCheckpoint, error) {
	pub, ok := r.ServerPublicKeyByID(keyID)
	if !ok {
		return model.ServerKeyView{}, nil, fmt.Errorf("%w: server key %q", model.ErrNotFound, keyID)
	}
	kt, err := protocol.SignKeyTransition(r.ServerPrivateKey(), pub, r.nowFunc().UTC().Unix())
	if err != nil {
		return model.ServerKeyView{}, nil, err
	}
	raw, err := r.propose(cmdPromoteKey, actor, promoteKeyCmd{KeyID: keyID, Transition: kt.Encode()})
	if err != nil {
		return model.ServerKeyView{}, nil, err
	}
	var view model.ServerKeyView
	_ = json.Unmarshal(raw, &view)
	cp, _ := r.auditStore.CreateAuditCheckpoint()
	return view, &cp, nil
}

func (r *RaftStore) RetireServerKey(keyID, actor string) (model.ServerKeyView, error) {
	raw, err := r.propose(cmdRetireKey, actor, retireKeyCmd{KeyID: keyID})
	if err != nil {
		return model.ServerKeyView{}, err
	}
	var view model.ServerKeyView
	_ = json.Unmarshal(raw, &view)
	return view, nil
}

func (r *RaftStore) RekeyStorage(newMasterKey []byte, rotateDEK bool, actor string) error {
	if r.secretBox == nil {
		return fmt.Errorf("%w: storage encryption is disabled", model.ErrInvalidArgument)
	}
	if len(newMasterKey) > 0 {
		if err := r.secretBox.RotateKEK(newMasterKey); err != nil {
			return err
		}
	}
	if rotateDEK {
		if _, err := r.secretBox.AddDEK(); err != nil {
			return err
		}
		if err := r.Compact(); err != nil {
			return err
		}
		if err := r.secretBox.PruneOldDEKs(); err != nil {
			return err
		}
	}
	r.auditStore.AppendAudit("", actor, "storage.rekey", "storage", "cluster-dek.ring", "ok", "", "", nil)
	return nil
}

// --- Tenants & Clients ---

func (r *RaftStore) CreateTenant(req model.CreateTenantRequest, actor string) (model.Tenant, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		return model.Tenant{}, fmt.Errorf("%w: invalid tenant name", model.ErrInvalidArgument)
	}
	_, allow, err := model.ParseAllowlist(req.SourceAllowlist)
	if err != nil {
		return model.Tenant{}, err
	}
	q := req.Quota
	defQ := r.limits.DefaultTenantQuota
	if q.MaxListeners <= 0 {
		q.MaxListeners = defQ.MaxListeners
	}
	if q.MaxSessions <= 0 {
		q.MaxSessions = defQ.MaxSessions
	}
	if q.MaxQueuedTasks <= 0 {
		q.MaxQueuedTasks = defQ.MaxQueuedTasks
	}
	if q.MaxQueuedBytes <= 0 {
		q.MaxQueuedBytes = defQ.MaxQueuedBytes
	}
	id, err := model.RandomHexID("tnt", 8)
	if err != nil {
		return model.Tenant{}, err
	}
	t := model.Tenant{ID: id, Name: name, CreatedAt: r.nowFunc().UTC(), SourceAllowlist: allow, Quota: q}
	raw, err := r.propose(cmdCreateTenant, actor, t)
	if err != nil {
		return model.Tenant{}, err
	}
	var out model.Tenant
	_ = json.Unmarshal(raw, &out)
	r.auditStore.AppendAudit(out.ID, actor, "tenant.create", "tenant", out.ID, "ok", "", "", map[string]string{"name": out.Name})
	return out, nil
}

func (r *RaftStore) GetTenant(id string) (model.Tenant, bool) {
	r.fsm.mu.RLock()
	t, ok := r.fsm.tenants[id]
	r.fsm.mu.RUnlock()
	if ok {
		return t, true
	}
	r.syncWithLeader(1500 * time.Millisecond)
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	t, ok = r.fsm.tenants[id]
	return t, ok
}

func (r *RaftStore) ListTenants() []model.Tenant {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	out := make([]model.Tenant, 0, len(r.fsm.tenants))
	for _, t := range r.fsm.tenants {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (r *RaftStore) DisableTenant(id, actor string) error {
	_, err := r.propose(cmdDisableTenant, actor, idArg{ID: id})
	if err == nil {
		r.auditStore.AppendAudit(id, actor, "tenant.disable", "tenant", id, "ok", "", "", nil)
	}
	return err
}

func (r *RaftStore) CreateClient(tenantID, name string, pubKeyBytes []byte, sourceAllow []string, actor string) (model.ClientRecord, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 {
		return model.ClientRecord{}, fmt.Errorf("%w: invalid client name", model.ErrInvalidArgument)
	}
	if _, err := protocol.ParseIdentityPublicKey(pubKeyBytes); err != nil {
		return model.ClientRecord{}, err
	}
	_, allow, err := model.ParseAllowlist(sourceAllow)
	if err != nil {
		return model.ClientRecord{}, err
	}
	id, err := model.RandomHexID("cli", 16)
	if err != nil {
		return model.ClientRecord{}, err
	}
	c := model.ClientRecord{
		ID: id, TenantID: tenantID, Name: name, PublicKey: append([]byte(nil), pubKeyBytes...),
		SourceAllowlist: allow, CreatedAt: r.nowFunc().UTC(),
	}
	raw, err := r.propose(cmdCreateClient, actor, c)
	if err != nil {
		return model.ClientRecord{}, err
	}
	var out model.ClientRecord
	_ = json.Unmarshal(raw, &out)
	r.auditStore.AppendAudit(tenantID, actor, "client.create", "client", out.ID, "ok", "", "", map[string]string{"name": name})
	return out, nil
}

func (r *RaftStore) GetClient(clientID string) (model.ClientRecord, bool) {
	r.fsm.mu.RLock()
	c, ok := r.fsm.clients[clientID]
	r.fsm.mu.RUnlock()
	if ok {
		return c, true
	}
	r.syncWithLeader(1500 * time.Millisecond)
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	c, ok = r.fsm.clients[clientID]
	return c, ok
}

func (r *RaftStore) ListClients(tenantID string) []model.ClientRecord {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	out := make([]model.ClientRecord, 0)
	for _, c := range r.fsm.clients {
		if tenantID == "" || c.TenantID == tenantID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (r *RaftStore) RevokeClient(tenantID, clientID, actor string) error {
	_, err := r.propose(cmdRevokeClient, actor, idArg{ID: clientID, TenantID: tenantID})
	if err == nil {
		r.auditStore.AppendAudit(tenantID, actor, "client.revoke", "client", clientID, "ok", "", "", nil)
	}
	return err
}

// --- Listeners ---

func (r *RaftStore) ReserveListener(req model.CreateListenerRequest, actor string) (*storage.ListenerReservation, error) {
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
		return nil, err
	}
	var normNS string
	if strings.TrimSpace(req.DNSAuthoritativeNS) != "" {
		h, hErr := model.NormalizeHostname(req.DNSAuthoritativeNS)
		if hErr != nil || h == "*" || strings.HasPrefix(h, "*.") {
			return nil, fmt.Errorf("%w: invalid dns_authoritative_ns", model.ErrInvalidArgument)
		}
		normNS = h
	}
	var normGlue []string
	for _, rawIP := range req.DNSGlueAddrs {
		addr, ipErr := netip.ParseAddr(strings.TrimSpace(rawIP))
		if ipErr != nil {
			return nil, fmt.Errorf("%w: invalid dns_glue_addrs", model.ErrInvalidArgument)
		}
		normGlue = append(normGlue, addr.Unmap().String())
	}
	leaseTTL := r.limits.DefaultListenerLeaseTTL
	if req.LeaseTTLSeconds > 0 {
		leaseTTL = time.Duration(req.LeaseTTLSeconds) * time.Second
	}
	if leaseTTL <= 0 || leaseTTL > r.limits.MaxListenerLeaseTTL {
		return nil, fmt.Errorf("%w: invalid lease_ttl_seconds", model.ErrInvalidArgument)
	}
	id, err := model.RandomHexID("lst", 8)
	if err != nil {
		return nil, err
	}
	now := r.nowFunc().UTC()
	cand := model.ListenerGrant{
		ID: id, TenantID: req.TenantID, OwnerNodeID: r.nodeID,
		Protocol: req.Protocol, DNSTransport: dnsTransport,
		BindAddr: canonAddr, Port: req.Port, Hostname: normHost,
		SourceAllowlist: allow, TrustedProxyCIDRs: trustedProxies,
		DNSAuthoritativeNS: normNS, DNSGlueAddrs: normGlue,
		DNSSOARName: req.DNSSOARName, DNSSOASerial: req.DNSSOASerial,
		TLSCertPEM: []byte(req.TLSCertPEM), TLSKeyPEM: []byte(req.TLSKeyPEM),
		State: model.ListenerActive, CreatedAt: now, UpdatedAt: now,
		LeaseTTLSeconds: int64(leaseTTL.Seconds()), ExpiresAt: now.Add(leaseTTL), Version: 1,
	}
	raw, err := r.propose(cmdReserveListener, actor, cand)
	if err != nil {
		return nil, err
	}
	var out model.ListenerGrant
	_ = json.Unmarshal(raw, &out)
	return &storage.ListenerReservation{Grant: out}, nil
}

func (r *RaftStore) CommitListener(res *storage.ListenerReservation, finalGrant model.ListenerGrant, actor string) (model.ListenerGrant, error) {
	if res == nil {
		return model.ListenerGrant{}, model.ErrInvalidArgument
	}
	finalGrant.OwnerNodeID = r.nodeID
	raw, err := r.propose(cmdCommitListener, actor, finalGrant)
	if err != nil {
		return model.ListenerGrant{}, err
	}
	var out model.ListenerGrant
	_ = json.Unmarshal(raw, &out)
	r.auditStore.AppendAudit(out.TenantID, actor, "listener.create", "listener", out.ID, "ok", "", "", map[string]string{
		"protocol": string(out.Protocol), "owner_node": r.nodeID,
	})
	return out, nil
}

func (r *RaftStore) AbortReservation(res *storage.ListenerReservation) {
	if res == nil {
		return
	}
	_, _ = r.propose(cmdAbortReservation, "system:abort", idArg{ID: res.Grant.ID})
}

func (r *RaftStore) UpdateListenerState(id string, state model.ListenerState, lastErr string) error {
	_, err := r.propose(cmdUpdateListenerSt, "system:listener", updateListenerStateCmd{ID: id, State: state, LastErr: lastErr})
	return err
}

func (r *RaftStore) RenewListenerLease(tenantID, listenerID string, ttlSeconds int64, actor string) (model.ListenerGrant, error) {
	raw, err := r.propose(cmdRenewListener, actor, renewListenerCmd{TenantID: tenantID, ListenerID: listenerID, TTLSeconds: ttlSeconds})
	if err != nil {
		return model.ListenerGrant{}, err
	}
	var out model.ListenerGrant
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (r *RaftStore) DeleteListener(tenantID, listenerID, actor string) (model.ListenerGrant, error) {
	raw, err := r.propose(cmdDeleteListener, actor, idArg{ID: listenerID, TenantID: tenantID})
	if err != nil {
		return model.ListenerGrant{}, err
	}
	var out model.ListenerGrant
	_ = json.Unmarshal(raw, &out)
	r.auditStore.AppendAudit(out.TenantID, actor, "listener.delete", "listener", out.ID, "ok", "", "", nil)
	return out, nil
}

func (r *RaftStore) ExpireListeners() []model.ListenerGrant {
	if !r.IsLeader() {
		return nil // Leader drives cluster-wide expiration cleanly without duplicate proposals.
	}
	raw, err := r.propose(cmdExpireListeners, "system:reaper", nil)
	if err != nil {
		return nil
	}
	var out []model.ListenerGrant
	_ = json.Unmarshal(raw, &out)
	return out
}

func (r *RaftStore) GetListener(tenantID, id string) (model.ListenerGrant, bool) {
	read := func() (model.ListenerGrant, bool) {
		r.fsm.mu.RLock()
		defer r.fsm.mu.RUnlock()
		g, ok := r.fsm.listeners[id]
		if !ok || (tenantID != "" && g.TenantID != tenantID) {
			return model.ListenerGrant{}, false
		}
		cp := g
		cp.TLSKeyPEM = append([]byte(nil), g.TLSKeyPEM...)
		cp.TLSCertPEM = append([]byte(nil), g.TLSCertPEM...)
		return cp, true
	}
	if g, ok := read(); ok {
		return g, true
	}
	r.syncWithLeader(1500 * time.Millisecond)
	return read()
}

func (r *RaftStore) ListListeners(tenantID string, includeInactive bool) []model.ListenerGrant {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	out := make([]model.ListenerGrant, 0)
	for _, g := range r.fsm.listeners {
		if tenantID != "" && g.TenantID != tenantID {
			continue
		}
		if !includeInactive && g.State != model.ListenerActive && g.State != model.ListenerDegraded {
			continue
		}
		cp := g
		cp.TLSKeyPEM = append([]byte(nil), g.TLSKeyPEM...)
		cp.TLSCertPEM = append([]byte(nil), g.TLSCertPEM...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// --- Replay & Sessions ---

func (r *RaftStore) CheckAndRecordHandshakeNonce(clientID string, nonce []byte, ttl time.Duration) error {
	_, err := r.propose(cmdCheckRecordNonce, "system:handshake", nonceCmd{
		ClientID: clientID, NonceHex: hex.EncodeToString(nonce), ExpiresAt: r.nowFunc().UTC().Add(ttl),
	})
	return err
}

func (r *RaftStore) IsReplayNonceSeen(clientID string, nonce []byte) bool {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	e, ok := r.fsm.replayEntries[clientID+"\x00"+hex.EncodeToString(nonce)]
	return ok && r.nowFunc().UTC().Before(e.ExpiresAt)
}

func (r *RaftStore) CreateSession(sess model.SessionRecord) error {
	sess.OwnerNodeID = r.nodeID
	_, err := r.propose(cmdCreateSession, "system:session", sess)
	return err
}

func (r *RaftStore) UpdateSessionEpoch(sessionID string, expectedCurrentEpoch uint32, newEpoch uint32, newResumePSK []byte, listenerID, remoteAddr string, newExpiry time.Time) (model.SessionRecord, error) {
	raw, err := r.propose(cmdUpdateSessionEpoch, "system:session", updateEpochCmd{
		SessionID: sessionID, ExpectedEpoch: expectedCurrentEpoch, NewEpoch: newEpoch,
		NewResumePSK: append([]byte(nil), newResumePSK...), ListenerID: listenerID, RemoteAddr: remoteAddr, NewExpiry: newExpiry,
	})
	if err != nil {
		return model.SessionRecord{}, err
	}
	var out model.SessionRecord
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (r *RaftStore) ExtendSessionLease(sessionID string, newExpiry time.Time) (model.SessionRecord, error) {
	raw, err := r.propose(cmdExtendSessionLease, "system:session", extendLeaseCmd{SessionID: sessionID, NewExpiry: newExpiry})
	if err != nil {
		return model.SessionRecord{}, err
	}
	var out model.SessionRecord
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (r *RaftStore) CloseSession(tenantID, sessionID, actor, reason string) (model.SessionRecord, error) {
	raw, err := r.propose(cmdCloseSession, actor, idArg{ID: sessionID, TenantID: tenantID, Reason: reason})
	if err != nil {
		return model.SessionRecord{}, err
	}
	var out model.SessionRecord
	_ = json.Unmarshal(raw, &out)
	r.auditStore.AppendAudit(out.TenantID, actor, "session.close", "session", sessionID, "ok", reason, "", nil)
	return out, nil
}

func (r *RaftStore) ExpireSessions() []model.SessionRecord {
	if !r.IsLeader() {
		return nil
	}
	raw, err := r.propose(cmdExpireSessions, "system:reaper", nil)
	if err != nil {
		return nil
	}
	var out []model.SessionRecord
	_ = json.Unmarshal(raw, &out)
	return out
}

func (r *RaftStore) GetSession(tenantID, sessionID string) (model.SessionRecord, bool) {
	read := func() (model.SessionRecord, bool) {
		r.fsm.mu.RLock()
		defer r.fsm.mu.RUnlock()
		sess, ok := r.fsm.sessions[sessionID]
		if !ok || (tenantID != "" && sess.TenantID != tenantID) {
			return model.SessionRecord{}, false
		}
		cp := sess
		cp.ResumePSK = append([]byte(nil), sess.ResumePSK...)
		return cp, true
	}
	if sess, ok := read(); ok {
		return sess, true
	}
	r.syncWithLeader(1500 * time.Millisecond)
	return read()
}

func (r *RaftStore) ListSessions(tenantID string) []model.SessionRecord {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	out := make([]model.SessionRecord, 0)
	for _, s := range r.fsm.sessions {
		if tenantID == "" || s.TenantID == tenantID {
			cp := s
			cp.ResumePSK = append([]byte(nil), s.ResumePSK...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (r *RaftStore) SessionQueueStats(sessionID string) (int, int64) {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	return r.fsm.sessionQueuedTasks[sessionID], r.fsm.sessionQueuedBytes[sessionID]
}

// --- Tasks ---

func (r *RaftStore) SubmitTask(tenantID, sessionID, idempotencyKey string, payload []byte, actor string) (model.TaskRecord, bool, error) {
	if len(payload) > r.limits.MaxTaskPayloadBytes {
		return model.TaskRecord{}, false, fmt.Errorf("%w: task payload exceeds %d bytes", model.ErrPayloadTooLarge, r.limits.MaxTaskPayloadBytes)
	}
	tid, err := model.RandomHexID("tsk", 12)
	if err != nil {
		return model.TaskRecord{}, false, err
	}
	raw, err := r.propose(cmdSubmitTask, actor, submitTaskCmd{
		TaskID: tid, TenantID: tenantID, SessionID: sessionID, IdempotencyKey: idempotencyKey, Payload: payload,
	})
	if err != nil {
		return model.TaskRecord{}, false, err
	}
	var out submitTaskResp
	_ = json.Unmarshal(raw, &out)
	if !out.Deduplicated {
		r.auditStore.AppendAudit(out.Task.TenantID, actor, "task.submit", "task", out.Task.ID, "ok", "", "", map[string]string{"session_id": sessionID})
	}
	return out.Task, out.Deduplicated, nil
}

func (r *RaftStore) PendingTasksAfter(sessionID string, afterSeq uint64) []model.TaskRecord {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	ids := r.fsm.sessionTasks[sessionID]
	var out []model.TaskRecord
	for _, tid := range ids {
		t := r.fsm.tasks[tid]
		if t.Seq > afterSeq && t.State != model.TaskCompleted {
			out = append(out, t)
		}
	}
	return out
}

func (r *RaftStore) AckTasksUpTo(sessionID string, ackTaskSeq uint64) error {
	_, err := r.propose(cmdAckTasks, "system:session", ackTasksCmd{SessionID: sessionID, AckTaskSeq: ackTaskSeq})
	return err
}

func (r *RaftStore) RecordTaskResult(sessionID, taskID string, resultSeq uint64, resultCode int32, payload []byte) (bool, uint64, error) {
	if len(payload) > r.limits.MaxResultPayloadBytes {
		return false, 0, fmt.Errorf("%w: result payload exceeds %d bytes", model.ErrPayloadTooLarge, r.limits.MaxResultPayloadBytes)
	}
	raw, err := r.propose(cmdRecordTaskResult, "system:session", recordResultCmd{
		SessionID: sessionID, TaskID: taskID, ResultSeq: resultSeq, ResultCode: resultCode, Payload: payload,
	})
	if err != nil {
		return false, 0, err
	}
	var out recordResultResp
	_ = json.Unmarshal(raw, &out)
	return out.Duplicate, out.AckedResultSeq, nil
}

func (r *RaftStore) GetTask(tenantID, sessionID, taskID string) (model.TaskRecord, bool) {
	read := func() (model.TaskRecord, bool) {
		r.fsm.mu.RLock()
		defer r.fsm.mu.RUnlock()
		t, ok := r.fsm.tasks[taskID]
		if !ok || t.SessionID != sessionID || (tenantID != "" && t.TenantID != tenantID) {
			return model.TaskRecord{}, false
		}
		return t, true
	}
	if t, ok := read(); ok {
		return t, true
	}
	r.syncWithLeader(1500 * time.Millisecond)
	return read()
}

func (r *RaftStore) ListTasks(tenantID, sessionID string) []model.TaskRecord {
	r.fsm.mu.RLock()
	defer r.fsm.mu.RUnlock()
	ids := r.fsm.sessionTasks[sessionID]
	out := make([]model.TaskRecord, 0, len(ids))
	for _, tid := range ids {
		t := r.fsm.tasks[tid]
		if tenantID == "" || t.TenantID == tenantID {
			out = append(out, t)
		}
	}
	return out
}

// --- Node-local Tamper-Evident PQ-Anchored Audit Trail ---

func (r *RaftStore) RotateAuditLog() (string, *model.AuditCheckpoint, error) {
	return r.auditStore.RotateAuditLog()
}
func (r *RaftStore) CreateAuditCheckpoint() (model.AuditCheckpoint, error) {
	return r.auditStore.CreateAuditCheckpoint()
}
func (r *RaftStore) LatestAuditCheckpoint() (model.AuditCheckpoint, bool) {
	return r.auditStore.LatestAuditCheckpoint()
}
func (r *RaftStore) AppendAudit(tenantID, actor, action, targetType, targetID, outcome, reason, remoteAddr string, metadata map[string]string) model.AuditRecord {
	return r.auditStore.AppendAudit(tenantID, actor, action, targetType, targetID, outcome, reason, remoteAddr, metadata)
}
func (r *RaftStore) ListAudit(tenantID string, action string, afterSeq uint64, limit int) []model.AuditRecord {
	return r.auditStore.ListAudit(tenantID, action, afterSeq, limit)
}
func (r *RaftStore) VerifyAuditChain(pinnedAnchor *model.AuditCheckpoint) (model.AuditVerifyReport, error) {
	return r.auditStore.VerifyAuditChain(pinnedAnchor)
}

var _ storage.StateStore = (*RaftStore)(nil)
