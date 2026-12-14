package control

import (
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/limits"
	"github.com/paulchum/conduit/pkg/listener"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/session"
	"github.com/paulchum/conduit/pkg/storage"
)

type hashedToken struct {
	name     string
	hash     [48]byte // SHA-384
	role     string
	tenantID string
}

type authPrincipal struct {
	actor    string
	role     string
	tenantID string
}

// Server serves the authenticated local-only control HTTP API.
type Server struct {
	store     storage.StateStore
	sessions  *session.Manager
	listeners *listener.Manager
	metrics   *metrics.Registry
	limits    model.Limits
	logger    *slog.Logger
	limiter   *limits.KeyedLimiter

	mu         sync.RWMutex
	tokens     []hashedToken
	listenAddr string
	unixPath   string
	ln         net.Listener
	httpSrv    *http.Server
	doneCh     chan struct{}
}

func NewServer(
	cfg model.Config,
	store storage.StateStore,
	sessions *session.Manager,
	listeners *listener.Manager,
	reg *metrics.Registry,
	logger *slog.Logger,
) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		store:     store,
		sessions:  sessions,
		listeners: listeners,
		metrics:   reg,
		limits:    cfg.Limits,
		logger:    logger.With("component", "control_api"),
		limiter:   limits.NewKeyedLimiter(cfg.Limits.ControlRatePerSec, cfg.Limits.ControlBurst, 1024, cfg.NowFunc),
		doneCh:    make(chan struct{}),
	}
	for _, t := range cfg.ControlTokens {
		s.AddToken(t)
	}

	ln, actualAddr, unixPath, err := listenControl(cfg.ControlListenAddr, cfg.AllowNonLocalCtrl)
	if err != nil {
		return nil, err
	}
	s.ln = ln
	s.listenAddr = actualAddr
	s.unixPath = unixPath

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/healthz", s.wrapAuth(s.handleHealthz))
	mux.HandleFunc("GET /v1/metrics", s.wrapAuth(s.handleMetrics))
	mux.HandleFunc("POST /v1/admin/compact", s.wrapAuth(s.handleCompact))
	mux.HandleFunc("GET /v1/admin/keys", s.wrapAuth(s.handleListServerKeys))
	mux.HandleFunc("POST /v1/admin/keys/stage", s.wrapAuth(s.handleStageServerKey))
	mux.HandleFunc("POST /v1/admin/keys/promote", s.wrapAuth(s.handlePromoteServerKey))
	mux.HandleFunc("POST /v1/admin/keys/retire", s.wrapAuth(s.handleRetireServerKey))
	mux.HandleFunc("POST /v1/admin/storage/rekey", s.wrapAuth(s.handleRekeyStorage))

	mux.HandleFunc("POST /v1/tenants", s.wrapAuth(s.handleCreateTenant))
	mux.HandleFunc("GET /v1/tenants", s.wrapAuth(s.handleListTenants))
	mux.HandleFunc("DELETE /v1/tenants/{id}", s.wrapAuth(s.handleDisableTenant))

	mux.HandleFunc("POST /v1/tenants/{id}/clients", s.wrapAuth(s.handleCreateClient))
	mux.HandleFunc("GET /v1/tenants/{id}/clients", s.wrapAuth(s.handleListClients))
	mux.HandleFunc("DELETE /v1/tenants/{id}/clients/{client_id}", s.wrapAuth(s.handleRevokeClient))

	mux.HandleFunc("POST /v1/listeners", s.wrapAuth(s.handleCreateListener))
	mux.HandleFunc("GET /v1/listeners", s.wrapAuth(s.handleListListeners))
	mux.HandleFunc("GET /v1/listeners/{id}", s.wrapAuth(s.handleGetListener))
	mux.HandleFunc("POST /v1/listeners/{id}/renew", s.wrapAuth(s.handleRenewListener))
	mux.HandleFunc("POST /v1/listeners/{id}/recover", s.wrapAuth(s.handleRecoverListener))
	mux.HandleFunc("DELETE /v1/listeners/{id}", s.wrapAuth(s.handleDeleteListener))

	mux.HandleFunc("GET /v1/sessions", s.wrapAuth(s.handleListSessions))
	mux.HandleFunc("GET /v1/sessions/{id}", s.wrapAuth(s.handleGetSession))
	mux.HandleFunc("POST /v1/sessions/{id}/tasks", s.wrapAuth(s.handleSubmitTask))
	mux.HandleFunc("GET /v1/sessions/{id}/tasks", s.wrapAuth(s.handleListTasks))
	mux.HandleFunc("GET /v1/sessions/{id}/tasks/{task_id}", s.wrapAuth(s.handleGetTask))
	mux.HandleFunc("POST /v1/sessions/{id}/close", s.wrapAuth(s.handleCloseSession))

	mux.HandleFunc("GET /v1/audit", s.wrapAuth(s.handleListAudit))
	mux.HandleFunc("GET /v1/audit/verify", s.wrapAuth(s.handleVerifyAudit))
	mux.HandleFunc("POST /v1/audit/rotate", s.wrapAuth(s.handleRotateAudit))
	mux.HandleFunc("GET /v1/audit/checkpoint", s.wrapAuth(s.handleAuditCheckpoint))

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	go func() {
		defer close(s.doneCh)
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			s.logger.Error("control server exited", "err", err)
		}
	}()

	return s, nil
}

func listenControl(addr string, allowNonLocal bool) (net.Listener, string, string, error) {
	if strings.HasPrefix(addr, "unix://") {
		sockPath := strings.TrimPrefix(addr, "unix://")
		if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
			return nil, "", "", err
		}
		_ = os.Remove(sockPath)
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			return nil, "", "", err
		}
		if err := os.Chmod(sockPath, 0o600); err != nil {
			_ = ln.Close()
			_ = os.Remove(sockPath)
			return nil, "", "", err
		}
		return ln, "unix://" + sockPath, sockPath, nil
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: invalid control listen address %q", model.ErrInvalidArgument, addr)
	}
	if !allowNonLocal {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsLoopback() {
			return nil, "", "", fmt.Errorf("%w: control API must bind to unix:// or loopback address (got %q)", model.ErrForbidden, addr)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", "", err
	}
	return ln, ln.Addr().String(), "", nil
}

func (s *Server) AddToken(t model.ControlToken) {
	sum := sha512.Sum384([]byte(t.Token))
	s.mu.Lock()
	s.tokens = append(s.tokens, hashedToken{
		name:     t.Name,
		hash:     sum,
		role:     t.Role,
		tenantID: t.TenantID,
	})
	s.mu.Unlock()
}

func (s *Server) RevokeToken(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.tokens[:0]
	removed := 0
	for _, tok := range s.tokens {
		if tok.name == name {
			removed++
			continue
		}
		kept = append(kept, tok)
	}
	s.tokens = kept
	return removed
}

func (s *Server) Addr() string { return s.listenAddr }

func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpSrv.Shutdown(ctx)
	<-s.doneCh
	if s.unixPath != "" {
		_ = os.Remove(s.unixPath)
	}
	return err
}

func (s *Server) authenticate(r *http.Request) (authPrincipal, bool) {
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, "Bearer ") {
		return authPrincipal{}, false
	}
	rawTok := strings.TrimPrefix(hdr, "Bearer ")
	if rawTok == "" {
		return authPrincipal{}, false
	}
	sum := sha512.Sum384([]byte(rawTok))

	s.mu.RLock()
	defer s.mu.RUnlock()
	matched := -1
	for i := range s.tokens {
		if subtle.ConstantTimeCompare(sum[:], s.tokens[i].hash[:]) == 1 {
			matched = i
		}
	}
	if matched < 0 {
		return authPrincipal{}, false
	}
	tok := s.tokens[matched]
	actor := "token:" + tok.name
	if tok.name == "" {
		actor = "token:" + tok.role
	}
	return authPrincipal{actor: actor, role: tok.role, tenantID: tok.tenantID}, true
}

func (s *Server) wrapAuth(next func(http.ResponseWriter, *http.Request, authPrincipal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.metrics.ControlRequests.Add(1)
		principal, ok := s.authenticate(r)
		if !ok {
			s.metrics.ControlAuthFailed.Add(1)
			s.store.AppendAudit("", "unauthenticated", "control.auth", "endpoint", r.URL.Path, "deny", "invalid or missing bearer token", r.RemoteAddr, nil)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !s.limiter.Allow(principal.actor) {
			s.metrics.ControlRateLimited.Add(1)
			writeError(w, http.StatusTooManyRequests, "control rate limit exceeded")
			return
		}
		next(w, r, principal)
	}
}

func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, s.limits.MaxControlBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return err
	}
	// Reject trailing garbage after the first JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid JSON: unexpected trailing data")
		return model.ErrInvalidArgument
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, model.ErrInvalidArgument):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, model.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, model.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, model.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, model.ErrCollision), errors.Is(err, model.ErrAlreadyExists):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, model.ErrPayloadTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, model.ErrBackpressure), errors.Is(err, model.ErrRateLimited), errors.Is(err, model.ErrQuotaExceeded):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, model.ErrExpired), errors.Is(err, model.ErrClosed):
		writeError(w, http.StatusGone, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                   "ok",
		"protocol":                 "cwp/2-hybrid-pq",
		"role":                     p.role,
		"tenant_id":                p.tenantID,
		"server_public_key_base64": base64.StdEncoding.EncodeToString(s.store.ServerPublicKey().Bytes()),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required for global metrics")
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, s.metrics.Snapshot())
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, s.metrics.RenderPrometheus())
}

func (s *Server) handleCompact(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	if err := s.store.Compact(); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "compacted"})
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	var req model.CreateTenantRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		return
	}
	t, err := s.store.CreateTenant(req, p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role == "tenant" {
		if t, ok := s.store.GetTenant(p.tenantID); ok {
			writeJSON(w, http.StatusOK, []model.Tenant{t})
			return
		}
		writeJSON(w, http.StatusOK, []model.Tenant{})
		return
	}
	writeJSON(w, http.StatusOK, s.store.ListTenants())
}

func (s *Server) handleDisableTenant(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	id := r.PathValue("id")
	if err := s.store.DisableTenant(id, p.actor); err != nil {
		writeDomainError(w, err)
		return
	}
	// Immediately tear down all live listeners and active sessions for the disabled tenant.
	s.listeners.DisableTenantListeners(id)
	s.sessions.DisconnectTenantSessions(id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled", "id": id})
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	tenantID := r.PathValue("id")
	if p.role == "tenant" && p.tenantID != tenantID {
		s.store.AppendAudit(p.tenantID, p.actor, "client.create", "tenant", tenantID, "deny", "cross-tenant control access", r.RemoteAddr, nil)
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	var req model.CreateClientRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		return
	}
	pubRaw, err := base64.StdEncoding.DecodeString(req.PublicKeyBase64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid base64 public_key_base64")
		return
	}
	if _, err := protocol.ParseIdentityPublicKey(pubRaw); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("public_key_base64 must decode to %d-byte composite ML-DSA-87+Ed25519 public key: %v", protocol.CompositePubKeySize, err))
		return
	}
	rec, err := s.store.CreateClient(tenantID, req.Name, pubRaw, req.SourceAllowlist, p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	tenantID := r.PathValue("id")
	if p.role == "tenant" && p.tenantID != tenantID {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	writeJSON(w, http.StatusOK, s.store.ListClients(tenantID))
}

func (s *Server) handleRevokeClient(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	tenantID := r.PathValue("id")
	clientID := r.PathValue("client_id")
	if p.role == "tenant" && p.tenantID != tenantID {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := s.store.RevokeClient(tenantID, clientID, p.actor); err != nil {
		writeDomainError(w, err)
		return
	}
	// Immediately evict and close all active sessions belonging to the revoked client.
	s.sessions.DisconnectClientSessions(clientID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "id": clientID})
}

func (s *Server) handleCreateListener(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	var req model.CreateListenerRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		return
	}
	if p.role == "tenant" {
		if req.TenantID != "" && req.TenantID != p.tenantID {
			s.store.AppendAudit(p.tenantID, p.actor, "listener.create", "tenant", req.TenantID, "deny", "cross-tenant listener create", r.RemoteAddr, nil)
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		req.TenantID = p.tenantID
	}
	grant, err := s.listeners.CreateListener(req, p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, grant.View())
}

func (s *Server) handleListListeners(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	scopeTenant := p.tenantID
	if p.role == "admin" {
		scopeTenant = r.URL.Query().Get("tenant_id")
	}
	includeInactive := r.URL.Query().Get("include_inactive") == "true"
	grants := s.store.ListListeners(scopeTenant, includeInactive)
	views := make([]model.ListenerView, 0, len(grants))
	for _, g := range grants {
		views = append(views, g.View())
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *Server) handleGetListener(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	g, ok := s.store.GetListener(p.tenantID, id)
	if !ok {
		writeError(w, http.StatusNotFound, "listener not found")
		return
	}
	writeJSON(w, http.StatusOK, g.View())
}

func (s *Server) handleRenewListener(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	var req model.RenewLeaseRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		return
	}
	g, err := s.store.RenewListenerLease(p.tenantID, id, req.LeaseTTLSeconds, p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g.View())
}

func (s *Server) handleRecoverListener(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	g, err := s.listeners.RecoverDegradedListener(p.tenantID, id, p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g.View())
}

func (s *Server) handleDeleteListener(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	if err := s.listeners.DeleteListener(p.tenantID, id, p.actor); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	scopeTenant := p.tenantID
	if p.role == "admin" {
		scopeTenant = r.URL.Query().Get("tenant_id")
	}
	list := s.store.ListSessions(scopeTenant)
	views := make([]model.SessionView, 0, len(list))
	for _, sess := range list {
		qt, qb := s.store.SessionQueueStats(sess.ID)
		views = append(views, sess.View(qt, qb, s.sessions.IsConnected(sess.ID)))
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	sess, ok := s.store.GetSession(p.tenantID, id)
	if !ok {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	qt, qb := s.store.SessionQueueStats(sess.ID)
	writeJSON(w, http.StatusOK, sess.View(qt, qb, s.sessions.IsConnected(sess.ID)))
}

func (s *Server) handleSubmitTask(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	var req model.SubmitTaskRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		return
	}
	payload, err := base64.StdEncoding.DecodeString(req.PayloadBase64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid base64 payload")
		return
	}
	task, dup, err := s.store.SubmitTask(p.tenantID, id, req.IdempotencyKey, payload, p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if !dup {
		s.sessions.NotifyTaskQueued(id)
	}
	status := http.StatusCreated
	if dup {
		status = http.StatusOK
	}
	writeJSON(w, status, task)
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	if _, ok := s.store.GetSession(p.tenantID, id); !ok {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, s.store.ListTasks(p.tenantID, id))
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	taskID := r.PathValue("task_id")
	task, ok := s.store.GetTask(p.tenantID, id, taskID)
	if !ok {
		writeError(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) handleCloseSession(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	id := r.PathValue("id")
	sess, err := s.sessions.CloseSession(p.tenantID, id, p.actor, "closed via control api")
	if err != nil {
		writeDomainError(w, err)
		return
	}
	qt, qb := s.store.SessionQueueStats(sess.ID)
	writeJSON(w, http.StatusOK, sess.View(qt, qb, false))
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	scopeTenant := p.tenantID
	if p.role == "admin" {
		scopeTenant = r.URL.Query().Get("tenant_id")
	}
	action := r.URL.Query().Get("action")
	var afterSeq uint64
	if raw := r.URL.Query().Get("after_seq"); raw != "" {
		afterSeq, _ = strconv.ParseUint(raw, 10, 64)
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, s.store.ListAudit(scopeTenant, action, afterSeq, limit))
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	rep, err := s.store.VerifyAuditChain(nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "verified",
		"report": rep,
	})
}

func (s *Server) handleRotateAudit(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	archive, cp, err := s.store.RotateAuditLog()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "rotated",
		"archive":    archive,
		"checkpoint": cp,
	})
}

func (s *Server) handleAuditCheckpoint(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	if r.URL.Query().Get("create") == "false" {
		cp, ok := s.store.LatestAuditCheckpoint()
		if !ok {
			writeError(w, http.StatusNotFound, "no audit checkpoint exists yet")
			return
		}
		writeJSON(w, http.StatusOK, cp)
		return
	}
	cp, err := s.store.CreateAuditCheckpoint()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cp)
}

func (s *Server) handleListServerKeys(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	writeJSON(w, http.StatusOK, s.store.ListServerKeys())
}

func (s *Server) handleStageServerKey(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	view, err := s.store.StageServerKey(p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.sessions.BroadcastKeyTransition()
	writeJSON(w, http.StatusCreated, view)
}

func (s *Server) handlePromoteServerKey(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	var req struct {
		KeyID string `json:"key_id"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, cp, err := s.store.PromoteServerKey(req.KeyID, p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.sessions.BroadcastKeyTransition()
	writeJSON(w, http.StatusOK, map[string]any{"key": view, "checkpoint": cp})
}

func (s *Server) handleRetireServerKey(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	var req struct {
		KeyID string `json:"key_id"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, err := s.store.RetireServerKey(req.KeyID, p.actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleRekeyStorage(w http.ResponseWriter, r *http.Request, p authPrincipal) {
	if p.role != "admin" {
		writeError(w, http.StatusForbidden, "admin role required")
		return
	}
	var req model.StorageRekeyRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var newKey []byte
	if strings.TrimSpace(req.NewMasterKeyBase64) != "" {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.NewMasterKeyBase64))
		if err != nil || len(raw) != 32 {
			writeError(w, http.StatusBadRequest, "new_master_key_base64 must decode to 32 bytes")
			return
		}
		newKey = raw
	}
	if err := s.store.RekeyStorage(newKey, req.RotateDEK, p.actor); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "rekeyed"})
}
