package listener

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/limits"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/session"
)

type verifiedPeerIPKey struct{}
type trackedConnCtxKey struct{}

// WithVerifiedPeerIP attaches an embedding host's verified client IP address to the HTTP
// request context (used when embedding Conduit's HTTP callback handler in-process behind a host TLS terminator).
func WithVerifiedPeerIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, verifiedPeerIPKey{}, ip.Unmap())
}

// HybridPQCurvePreferences enforces hybrid post-quantum key exchange for TLS 1.3
// with no classical-only fallback: X25519MLKEM768 + SecP384r1MLKEM1024 (SecP384r1MLKEM1024 preferred).
var HybridPQCurvePreferences = []tls.CurveID{
	tls.SecP384r1MLKEM1024,
	tls.X25519MLKEM768,
}

type httpsPollTracker struct {
	mu           sync.Mutex
	maxTotal     int
	maxPerTenant int
	total        int
	perTenant    map[string]int
	metrics      *metrics.Registry
}

func newHTTPSPollTracker(maxTotal, maxPerTenant int, reg *metrics.Registry) *httpsPollTracker {
	return &httpsPollTracker{
		maxTotal:     maxTotal,
		maxPerTenant: maxPerTenant,
		perTenant:    make(map[string]int),
		metrics:      reg,
	}
}

func (p *httpsPollTracker) Acquire(tenantID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.maxTotal > 0 && p.total >= p.maxTotal {
		return false
	}
	if p.maxPerTenant > 0 && tenantID != "" && p.perTenant[tenantID] >= p.maxPerTenant {
		return false
	}
	p.total++
	if tenantID != "" {
		p.perTenant[tenantID]++
	}
	p.metrics.HTTPSPollsActive.Store(int64(p.total))
	return true
}

func (p *httpsPollTracker) Release(tenantID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.total > 0 {
		p.total--
	}
	if tenantID != "" {
		if c := p.perTenant[tenantID]; c <= 1 {
			delete(p.perTenant, tenantID)
		} else {
			p.perTenant[tenantID] = c - 1
		}
	}
	p.metrics.HTTPSPollsActive.Store(int64(p.total))
}

type httpsRoute struct {
	grant           model.ListenerGrant
	cert            tls.Certificate
	useExternalCert bool
}

// httpsMux shares a single OS TCP+TLS 1.3 (hybrid PQ) socket across multiple disjoint-hostname HTTPS listeners.
type httpsMux struct {
	key          collision.SocketKey
	rawLn        net.Listener
	server       *http.Server
	sessions     *session.Manager
	connTrack    *limits.ConnTracker
	ipLimiter    *limits.KeyedLimiter
	polls        *httpsPollTracker
	externalCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	auditHook    func(model.ListenerGrant, string, bool) error
	lim          model.Limits
	metrics      *metrics.Registry
	logger       *slog.Logger

	mu     sync.RWMutex
	routes map[string]*httpsRoute // listenerID -> route

	doneCh chan struct{}
}

// httpMux shares a single loopback-only HTTP/1.1 socket across multiple disjoint-hostname ProtocolHTTP listeners
// behind a trusted local reverse proxy (honoring X-Real-Ip ONLY when immediate TCP peer matches TrustedProxyCIDRs).
type httpMux struct {
	key       collision.SocketKey
	rawLn     net.Listener
	server    *http.Server
	sessions  *session.Manager
	connTrack *limits.ConnTracker
	ipLimiter *limits.KeyedLimiter
	polls     *httpsPollTracker
	auditHook func(model.ListenerGrant, string, bool) error
	lim       model.Limits
	metrics   *metrics.Registry
	logger    *slog.Logger

	mu     sync.RWMutex
	routes map[string]model.ListenerGrant

	doneCh chan struct{}
}

func generateSelfSignedCert(hostname, bindAddr string) ([]byte, []byte, error) {
	// CNSA 2.0-aligned ECDSA P-384 key for self-signed TLS 1.3 certificates.
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hostname},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if hostname != "" && hostname != "*" {
		tmpl.DNSNames = append(tmpl.DNSNames, hostname)
	} else {
		tmpl.DNSNames = append(tmpl.DNSNames, "localhost")
	}
	if ip, err := netip.ParseAddr(bindAddr); err == nil && !ip.IsUnspecified() {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(ip.AsSlice()))
	} else {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"), net.ParseIP("::1"))
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func loadOrGenerateCert(grant *model.ListenerGrant, hasExternalCert bool) (tls.Certificate, bool, error) {
	if len(grant.TLSCertPEM) == 0 || len(grant.TLSKeyPEM) == 0 {
		if hasExternalCert {
			return tls.Certificate{}, true, nil
		}
		certPEM, keyPEM, err := generateSelfSignedCert(grant.Hostname, grant.BindAddr)
		if err != nil {
			return tls.Certificate{}, false, err
		}
		grant.TLSCertPEM = certPEM
		grant.TLSKeyPEM = keyPEM
	}
	cert, err := tls.X509KeyPair(grant.TLSCertPEM, grant.TLSKeyPEM)
	return cert, false, err
}

// trackedConn enforces two-stage connection accounting on shared sockets:
// Stage 1 (Accept): AcquireGlobal()
// Stage 2 (SNI/Host route resolution): BindScope(listenerID, tenantID) -> AcquireScoped()
// Close(): releases scoped (if bound) + global cleanly once.
type trackedConn struct {
	net.Conn
	connTrack *limits.ConnTracker
	metrics   *metrics.Registry

	mu              sync.Mutex
	closed          bool
	boundListenerID string
	boundTenantID   string
}

func (c *trackedConn) BindScope(listenerID, tenantID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	if c.boundListenerID == listenerID && c.boundTenantID == tenantID && listenerID != "" {
		return true
	}
	// If switching routes on a keep-alive connection, release previous scope first.
	if c.boundListenerID != "" || c.boundTenantID != "" {
		c.connTrack.ReleaseScoped(c.boundListenerID, c.boundTenantID)
		c.boundListenerID = ""
		c.boundTenantID = ""
	}
	if !c.connTrack.AcquireScoped(listenerID, tenantID) {
		return false
	}
	c.boundListenerID = listenerID
	c.boundTenantID = tenantID
	return true
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		if c.boundListenerID != "" || c.boundTenantID != "" {
			c.connTrack.ReleaseScoped(c.boundListenerID, c.boundTenantID)
			c.boundListenerID = ""
			c.boundTenantID = ""
		}
		c.connTrack.ReleaseGlobal()
		c.metrics.ConnectionsActive.Add(-1)
	}
	c.mu.Unlock()
	return err
}

func unwrapTrackedConn(c net.Conn) *trackedConn {
	for c != nil {
		if tc, ok := c.(*trackedConn); ok {
			return tc
		}
		if u, ok := c.(interface{ NetConn() net.Conn }); ok {
			c = u.NetConn()
			continue
		}
		break
	}
	return nil
}

type rateLimitedListener struct {
	net.Listener
	ipLimiter *limits.KeyedLimiter
	connTrack *limits.ConnTracker
	metrics   *metrics.Registry
}

func (rl *rateLimitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := rl.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := remoteAddrIP(conn.RemoteAddr())
		if !rl.ipLimiter.AllowIP(ip) {
			rl.metrics.RateLimited.Add(1)
			rl.metrics.ConnectionsRejected.Add(1)
			_ = conn.Close()
			continue
		}
		if !rl.connTrack.AcquireGlobal() {
			rl.metrics.ConnectionsRejected.Add(1)
			_ = conn.Close()
			continue
		}
		rl.metrics.ConnectionsAccepted.Add(1)
		rl.metrics.ConnectionsActive.Add(1)
		return &trackedConn{
			Conn:      conn,
			connTrack: rl.connTrack,
			metrics:   rl.metrics,
		}, nil
	}
}

func newHTTPSMux(
	key collision.SocketKey,
	rawLn net.Listener,
	sessions *session.Manager,
	connTrack *limits.ConnTracker,
	ipLimiter *limits.KeyedLimiter,
	polls *httpsPollTracker,
	externalCert func(*tls.ClientHelloInfo) (*tls.Certificate, error),
	auditHook func(model.ListenerGrant, string, bool) error,
	lim model.Limits,
	reg *metrics.Registry,
	logger *slog.Logger,
) *httpsMux {
	m := &httpsMux{
		key:          key,
		rawLn:        rawLn,
		sessions:     sessions,
		connTrack:    connTrack,
		ipLimiter:    ipLimiter,
		polls:        polls,
		externalCert: externalCert,
		auditHook:    auditHook,
		lim:          lim,
		metrics:      reg,
		logger:       logger.With("component", "https_mux", "bind", fmt.Sprintf("%s:%d", key.BindAddr, key.Port)),
		routes:       make(map[string]*httpsRoute),
		doneCh:       make(chan struct{}),
	}

	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: append([]tls.CurveID(nil), HybridPQCurvePreferences...),
		NextProtos:       []string{"h2", "http/1.1"},
		GetCertificate:   m.getCertificate,
	}

	rlLn := &rateLimitedListener{
		Listener:  rawLn,
		ipLimiter: ipLimiter,
		connTrack: connTrack,
		metrics:   reg,
	}
	tlsLn := tls.NewListener(rlLn, tlsCfg)

	mux := http.NewServeMux()
	mux.HandleFunc("/cwp/v2/exchange", m.handleExchange)
	mux.HandleFunc("/cwp/v1/exchange", m.handleExchange) // route to CWP/2 handler which rejects v1 frames cleanly

	m.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: lim.HandshakeTimeout,
		ReadTimeout:       lim.ReadTimeout,
		WriteTimeout:      lim.WriteTimeout + lim.HTTPSPollWait,
		IdleTimeout:       lim.IdleConnTimeout,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc := unwrapTrackedConn(c); tc != nil {
				return context.WithValue(ctx, trackedConnCtxKey{}, tc)
			}
			return ctx
		},
	}

	go func() {
		defer close(m.doneCh)
		if err := m.server.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			m.logger.Warn("https mux exited", "err", err)
		}
	}()
	return m
}

func (m *httpsMux) AddRoute(grant model.ListenerGrant, cert tls.Certificate, useExternal bool) {
	m.mu.Lock()
	m.routes[grant.ID] = &httpsRoute{grant: grant, cert: cert, useExternalCert: useExternal}
	m.mu.Unlock()
}

func (m *httpsMux) RemoveRoute(listenerID string) int {
	m.mu.Lock()
	delete(m.routes, listenerID)
	rem := len(m.routes)
	m.mu.Unlock()
	return rem
}

func (m *httpsMux) matchRoute(host string) (*httpsRoute, bool) {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")

	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.routes {
		if collision.MatchHTTPSHostname(r.grant.Hostname, host) {
			return r, true
		}
	}
	return nil, false
}

func (m *httpsMux) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	route, ok := m.matchRoute(hello.ServerName)
	if !ok {
		return nil, fmt.Errorf("no https listener configured for sni %q", hello.ServerName)
	}
	// Enforce per-listener and per-tenant connection limits BEFORE completing TLS handshake!
	if tc := unwrapTrackedConn(hello.Conn); tc != nil {
		if !tc.BindScope(route.grant.ID, route.grant.TenantID) {
			m.metrics.ConnectionsRejected.Add(1)
			return nil, fmt.Errorf("connection limit exceeded for listener %s", route.grant.ID)
		}
	}
	if route.useExternalCert && m.externalCert != nil {
		return m.externalCert(hello)
	}
	return &route.cert, nil
}

func (m *httpsMux) handleExchange(w http.ResponseWriter, r *http.Request) {
	hostRoute, ok := m.matchRoute(r.Host)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// Prevent domain fronting / cross-tenant virtual host confusion between TLS SNI and HTTP Host.
	if r.TLS != nil && r.TLS.ServerName != "" {
		sniRoute, sniOK := m.matchRoute(r.TLS.ServerName)
		if !sniOK || sniRoute.grant.ID != hostRoute.grant.ID {
			m.metrics.TenantMismatchRejected.Add(1)
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
	}
	// Ensure per-listener/per-tenant scope is bound (handles non-SNI or fallback cases).
	if tc, ok := r.Context().Value(trackedConnCtxKey{}).(*trackedConn); ok && tc != nil {
		if !tc.BindScope(hostRoute.grant.ID, hostRoute.grant.TenantID) {
			m.metrics.ConnectionsRejected.Add(1)
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
	}

	serveHTTPExchange(w, r, hostRoute.grant, m.sessions, m.ipLimiter, m.polls, m.auditHook, m.lim, m.metrics)
}

func (m *httpsMux) Stop(ctx context.Context) {
	shutCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = m.server.Shutdown(shutCtx)
	<-m.doneCh
}

func newHTTPMux(
	key collision.SocketKey,
	rawLn net.Listener,
	sessions *session.Manager,
	connTrack *limits.ConnTracker,
	ipLimiter *limits.KeyedLimiter,
	polls *httpsPollTracker,
	auditHook func(model.ListenerGrant, string, bool) error,
	lim model.Limits,
	reg *metrics.Registry,
	logger *slog.Logger,
) *httpMux {
	m := &httpMux{
		key:       key,
		rawLn:     rawLn,
		sessions:  sessions,
		connTrack: connTrack,
		ipLimiter: ipLimiter,
		polls:     polls,
		auditHook: auditHook,
		lim:       lim,
		metrics:   reg,
		logger:    logger.With("component", "http_mux", "bind", fmt.Sprintf("%s:%d", key.BindAddr, key.Port)),
		routes:    make(map[string]model.ListenerGrant),
		doneCh:    make(chan struct{}),
	}

	rlLn := &rateLimitedListener{
		Listener:  rawLn,
		ipLimiter: ipLimiter,
		connTrack: connTrack,
		metrics:   reg,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/cwp/v2/exchange", m.handleExchange)
	mux.HandleFunc("/cwp/v1/exchange", m.handleExchange)

	m.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: lim.HandshakeTimeout,
		ReadTimeout:       lim.ReadTimeout,
		WriteTimeout:      lim.WriteTimeout + lim.HTTPSPollWait,
		IdleTimeout:       lim.IdleConnTimeout,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc := unwrapTrackedConn(c); tc != nil {
				return context.WithValue(ctx, trackedConnCtxKey{}, tc)
			}
			return ctx
		},
	}

	go func() {
		defer close(m.doneCh)
		if err := m.server.Serve(rlLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			m.logger.Warn("http mux exited", "err", err)
		}
	}()
	return m
}

func (m *httpMux) AddRoute(grant model.ListenerGrant) {
	m.mu.Lock()
	m.routes[grant.ID] = grant
	m.mu.Unlock()
}

func (m *httpMux) RemoveRoute(listenerID string) int {
	m.mu.Lock()
	delete(m.routes, listenerID)
	rem := len(m.routes)
	m.mu.Unlock()
	return rem
}

func (m *httpMux) matchRoute(host string) (model.ListenerGrant, bool) {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")

	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, g := range m.routes {
		if collision.MatchHTTPSHostname(g.Hostname, host) {
			return g, true
		}
	}
	return model.ListenerGrant{}, false
}

func (m *httpMux) handleExchange(w http.ResponseWriter, r *http.Request) {
	grant, ok := m.matchRoute(r.Host)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if tc, ok := r.Context().Value(trackedConnCtxKey{}).(*trackedConn); ok && tc != nil {
		if !tc.BindScope(grant.ID, grant.TenantID) {
			m.metrics.ConnectionsRejected.Add(1)
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	serveHTTPExchange(w, r, grant, m.sessions, m.ipLimiter, m.polls, m.auditHook, m.lim, m.metrics)
}

func (m *httpMux) Stop(ctx context.Context) {
	shutCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = m.server.Shutdown(shutCtx)
	<-m.doneCh
}

// resolveVerifiedPeerIP extracts the authoritative caller IP:
//  1. In-process verified peer IP set via WithVerifiedPeerIP(ctx, ip)
//  2. X-Real-Ip header ONLY if immediate TCP peer matches grant.TrustedProxyCIDRs
//  3. Otherwise immediate TCP peer IP from r.RemoteAddr (fail-closed against header spoofing)
func resolveVerifiedPeerIP(r *http.Request, grant model.ListenerGrant) (netip.Addr, string) {
	if v, ok := r.Context().Value(verifiedPeerIPKey{}).(netip.Addr); ok && v.IsValid() {
		return v.Unmap(), v.Unmap().String()
	}
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	tcpIP, _ := netip.ParseAddr(strings.TrimSpace(remoteHost))
	tcpIP = tcpIP.Unmap()

	if len(grant.TrustedProxyCIDRs) > 0 && tcpIP.IsValid() && model.IPAllowed(tcpIP, grant.TrustedProxyCIDRs) {
		if realIPRaw := strings.TrimSpace(r.Header.Get("X-Real-Ip")); realIPRaw != "" {
			if host, _, sErr := net.SplitHostPort(realIPRaw); sErr == nil {
				realIPRaw = host
			}
			if parsed, pErr := netip.ParseAddr(realIPRaw); pErr == nil {
				u := parsed.Unmap()
				return u, u.String()
			}
		}
	}
	return tcpIP, r.RemoteAddr
}

func serveHTTPExchange(
	w http.ResponseWriter,
	r *http.Request,
	grant model.ListenerGrant,
	sessions *session.Manager,
	ipLimiter *limits.KeyedLimiter,
	polls *httpsPollTracker,
	auditHook func(model.ListenerGrant, string, bool) error,
	lim model.Limits,
	reg *metrics.Registry,
) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	liveGrant, live := sessions.CheckListenerLive(grant)
	if !live {
		http.Error(w, "listener expired or inactive", http.StatusGone)
		return
	}

	remoteIP, remoteAddr := resolveVerifiedPeerIP(r, liveGrant)
	if !ipLimiter.AllowIP(remoteIP) {
		reg.RateLimited.Add(1)
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	if !sessions.CheckSourceAllowed(remoteIP, liveGrant, nil) {
		if auditHook != nil {
			_ = auditHook(liveGrant, remoteIP.String(), false)
		}
		reg.SourceRejected.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if auditHook != nil {
		if err := auditHook(liveGrant, remoteIP.String(), true); err != nil {
			http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
			return
		}
	}

	maxBody := int64(lim.MaxFrameBytes)*4 + 1024
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		reg.MalformedInputs.Add(1)
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	if int64(len(rawBody)) > maxBody {
		reg.MalformedInputs.Add(1)
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}

	frames, err := protocol.DecodeFrameBatch(rawBody, lim.MaxFrameBytes, 32)
	if err != nil || len(frames) == 0 {
		reg.MalformedInputs.Add(1)
		http.Error(w, "malformed frame batch", http.StatusBadRequest)
		return
	}

	var allReplies []protocol.Frame
	var pollSessionID string
	var hadTaskPush bool
	var sawHeartbeat bool

	for _, f := range frames {
		if f.Header.Type == protocol.MsgHeartbeat {
			sawHeartbeat = true
		}
		res, pErr := sessions.ProcessFrame(r.Context(), liveGrant, remoteIP, remoteAddr, false, nil, 8, f)
		if res.SessionID != "" {
			pollSessionID = res.SessionID
		}
		for _, rf := range res.Replies {
			if rf.Header.Type == protocol.MsgTaskPush {
				hadTaskPush = true
			}
			allReplies = append(allReplies, rf)
		}
		if pErr != nil && res.CloseConn {
			break
		}
	}

	// Bounded long-poll with strict global and per-tenant concurrency caps.
	if sawHeartbeat && !hadTaskPush && pollSessionID != "" {
		if waitStr := r.URL.Query().Get("wait_ms"); waitStr != "" {
			if ms, err := strconv.Atoi(waitStr); err == nil && ms > 0 {
				wait := time.Duration(ms) * time.Millisecond
				if wait > lim.HTTPSPollWait {
					wait = lim.HTTPSPollWait
				}
				if polls.Acquire(liveGrant.TenantID) {
					extra := sessions.WaitAndDrainPendingTasks(r.Context(), pollSessionID, 8, wait)
					polls.Release(liveGrant.TenantID)
					allReplies = append(allReplies, extra...)
				} else {
					reg.BackpressureRejected.Add(1)
				}
			}
		}
	}

	respBytes := protocol.EncodeFrameBatch(allReplies)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(respBytes); err == nil {
		reg.FramesSent.Add(int64(len(allReplies)))
	}
}
