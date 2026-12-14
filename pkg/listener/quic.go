package listener

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/limits"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/session"
)

const quicALPN = "cwp/2"

type quicRoute struct {
	grant           model.ListenerGrant
	cert            tls.Certificate
	useExternalCert bool
}

// quicMux shares a single UDP socket across multiple SNI-multiplexed RFC 9000 QUIC listeners
// enforcing hybrid-PQ-only TLS 1.3 (SecP384r1MLKEM1024 / X25519MLKEM768), two-stage
// connection accounting (global + per-listener/per-tenant), and CWP/2 stream framing.
type quicMux struct {
	key          collision.SocketKey
	pc           net.PacketConn
	tr           *quic.Transport
	ln           *quic.Listener
	sessions     *session.Manager
	connTrack    *limits.ConnTracker
	ipLimiter    *limits.KeyedLimiter
	externalCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	auditHook    func(model.ListenerGrant, string, bool) error
	lim          model.Limits
	metrics      *metrics.Registry
	logger       *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu          sync.RWMutex
	routes      map[string]*quicRoute
	activeConns map[*quic.Conn]struct{}
}

func newQUICMux(
	parentCtx context.Context,
	key collision.SocketKey,
	pc net.PacketConn,
	sessions *session.Manager,
	connTrack *limits.ConnTracker,
	ipLimiter *limits.KeyedLimiter,
	externalCert func(*tls.ClientHelloInfo) (*tls.Certificate, error),
	auditHook func(model.ListenerGrant, string, bool) error,
	lim model.Limits,
	reg *metrics.Registry,
	logger *slog.Logger,
) (*quicMux, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	q := &quicMux{
		key:          key,
		pc:           pc,
		sessions:     sessions,
		connTrack:    connTrack,
		ipLimiter:    ipLimiter,
		externalCert: externalCert,
		auditHook:    auditHook,
		lim:          lim,
		metrics:      reg,
		logger:       logger.With("component", "quic_mux", "bind", fmt.Sprintf("%s:%d", key.BindAddr, key.Port)),
		ctx:          ctx,
		cancel:       cancel,
		routes:       make(map[string]*quicRoute),
		activeConns:  make(map[*quic.Conn]struct{}),
	}

	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: HybridPQCurvePreferences,
		NextProtos:       []string{quicALPN},
		GetCertificate:   q.getCertificate,
	}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout:  lim.HandshakeTimeout,
		MaxIdleTimeout:        lim.IdleConnTimeout,
		MaxIncomingStreams:    64,
		MaxIncomingUniStreams: 0,
		KeepAlivePeriod:       15 * time.Second,
	}

	tr := &quic.Transport{Conn: pc}
	ln, err := tr.Listen(tlsCfg, quicCfg)
	if err != nil {
		cancel()
		_ = tr.Close()
		return nil, err
	}
	q.tr = tr
	q.ln = ln

	q.wg.Add(1)
	go q.acceptLoop()
	return q, nil
}

func (q *quicMux) AddRoute(g model.ListenerGrant, cert tls.Certificate, useExt bool) {
	q.mu.Lock()
	q.routes[g.ID] = &quicRoute{grant: g, cert: cert, useExternalCert: useExt}
	q.mu.Unlock()
}

func (q *quicMux) RemoveRoute(listenerID string) int {
	q.mu.Lock()
	delete(q.routes, listenerID)
	rem := len(q.routes)
	q.mu.Unlock()
	return rem
}

func (q *quicMux) matchHost(sni string) (*quicRoute, bool) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	var catchAll *quicRoute
	for _, r := range q.routes {
		if r.grant.Hostname == "*" {
			catchAll = r
			continue
		}
		if collision.MatchHTTPSHostname(r.grant.Hostname, sni) {
			return r, true
		}
	}
	if catchAll != nil {
		return catchAll, true
	}
	return nil, false
}

func (q *quicMux) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	route, ok := q.matchHost(hello.ServerName)
	if !ok {
		return nil, fmt.Errorf("no QUIC listener registered for SNI %q", hello.ServerName)
	}
	if _, live := q.sessions.CheckListenerLive(route.grant); !live {
		return nil, fmt.Errorf("QUIC listener %s expired", route.grant.ID)
	}
	if route.useExternalCert && q.externalCert != nil {
		if c, err := q.externalCert(hello); err == nil && c != nil {
			return c, nil
		}
	}
	c := route.cert
	return &c, nil
}

func (q *quicMux) acceptLoop() {
	defer q.wg.Done()
	for {
		conn, err := q.ln.Accept(q.ctx)
		if err != nil {
			select {
			case <-q.ctx.Done():
				return
			default:
			}
			if errors.Is(err, quic.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}

		remoteIP := remoteAddrIP(conn.RemoteAddr())
		if !q.ipLimiter.AllowIP(remoteIP) {
			q.metrics.RateLimited.Add(1)
			q.metrics.ConnectionsRejected.Add(1)
			_ = conn.CloseWithError(0x05, "rate limited")
			continue
		}

		// Stage 1 global connection accounting.
		if !q.connTrack.AcquireGlobal() {
			q.metrics.ConnectionsRejected.Add(1)
			_ = conn.CloseWithError(0x06, "global connection limit reached")
			continue
		}

		sni := conn.ConnectionState().TLS.ServerName
		route, ok := q.matchHost(sni)
		if !ok {
			q.connTrack.ReleaseGlobal()
			q.metrics.ConnectionsRejected.Add(1)
			_ = conn.CloseWithError(0x02, "unknown route")
			continue
		}
		liveGrant, live := q.sessions.CheckListenerLive(route.grant)
		if !live {
			q.connTrack.ReleaseGlobal()
			q.metrics.ConnectionsRejected.Add(1)
			_ = conn.CloseWithError(0x04, "listener expired")
			continue
		}
		if !q.sessions.CheckSourceAllowed(remoteIP, liveGrant, nil) {
			q.connTrack.ReleaseGlobal()
			if q.auditHook != nil {
				_ = q.auditHook(liveGrant, remoteIP.String(), false)
			}
			q.metrics.SourceRejected.Add(1)
			q.metrics.ConnectionsRejected.Add(1)
			_ = conn.CloseWithError(0x02, "source restricted")
			continue
		}
		if q.auditHook != nil {
			if err := q.auditHook(liveGrant, remoteIP.String(), true); err != nil {
				q.connTrack.ReleaseGlobal()
				q.metrics.ConnectionsRejected.Add(1)
				_ = conn.CloseWithError(0x02, "audit rejected")
				continue
			}
		}

		// Stage 2 per-listener and per-tenant connection accounting on the shared UDP/QUIC socket!
		if !q.connTrack.AcquireScoped(liveGrant.ID, liveGrant.TenantID) {
			q.connTrack.ReleaseGlobal()
			q.metrics.ConnectionsRejected.Add(1)
			_ = conn.CloseWithError(0x06, "scoped connection limit reached")
			continue
		}

		q.metrics.ConnectionsAccepted.Add(1)
		q.metrics.ConnectionsActive.Add(1)
		q.mu.Lock()
		q.activeConns[conn] = struct{}{}
		q.mu.Unlock()

		q.wg.Add(1)
		go q.handleConn(conn, liveGrant)
	}
}

type quicStreamSink struct {
	conn         *quic.Conn
	stream       *quic.Stream
	highCh       chan protocol.Frame
	lowCh        chan protocol.Frame
	writeTimeout time.Duration
	metrics      *metrics.Registry
	closeOnce    sync.Once
	closedCh     chan struct{}
}

func newQUICStreamSink(conn *quic.Conn, stream *quic.Stream, maxQueue int, writeTimeout time.Duration, reg *metrics.Registry) *quicStreamSink {
	s := &quicStreamSink{
		conn:         conn,
		stream:       stream,
		highCh:       make(chan protocol.Frame, maxQueue),
		lowCh:        make(chan protocol.Frame, maxQueue),
		writeTimeout: writeTimeout,
		metrics:      reg,
		closedCh:     make(chan struct{}),
	}
	go s.writeLoop()
	return s
}

func (s *quicStreamSink) writeLoop() {
	writeOne := func(f protocol.Frame) bool {
		_ = s.stream.SetWriteDeadline(time.Now().Add(s.writeTimeout))
		if err := protocol.WriteFrame(s.stream, f); err != nil {
			s.metrics.SlowClientDrops.Add(1)
			s.Close("write error/timeout")
			return false
		}
		s.metrics.FramesSent.Add(1)
		return true
	}
	for {
		// Strict priority: always drain control/task frames before bulk stream data!
		select {
		case f := <-s.highCh:
			if !writeOne(f) {
				return
			}
			continue
		default:
		}
		select {
		case f := <-s.highCh:
			if !writeOne(f) {
				return
			}
		case f := <-s.lowCh:
			if !writeOne(f) {
				return
			}
		case <-s.closedCh:
			select {
			case f := <-s.highCh:
				_ = s.stream.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				_ = protocol.WriteFrame(s.stream, f)
			default:
			}
			return
		}
	}
}

func (s *quicStreamSink) Send(f protocol.Frame) error {
	select {
	case <-s.closedCh:
		return model.ErrClosed
	default:
	}
	target := s.highCh
	if f.Header.Type == 0x21 { // MsgStreamData (bulk) gets normal priority behind control/tasks
		target = s.lowCh
	}
	select {
	case target <- f:
		return nil
	case <-s.closedCh:
		return model.ErrClosed
	default:
		return model.ErrBackpressure
	}
}

func (s *quicStreamSink) Close(reason string) {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		_ = s.stream.Close()
		_ = s.conn.CloseWithError(0, reason)
	})
}

func (q *quicMux) handleConn(conn *quic.Conn, grant model.ListenerGrant) {
	defer q.wg.Done()
	defer func() {
		q.mu.Lock()
		delete(q.activeConns, conn)
		q.mu.Unlock()
		q.connTrack.Release(grant.ID, grant.TenantID)
		q.metrics.ConnectionsActive.Add(-1)
	}()

	acceptCtx, cancel := context.WithTimeout(q.ctx, q.lim.HandshakeTimeout)
	stream, err := conn.AcceptStream(acceptCtx)
	cancel()
	if err != nil {
		_ = conn.CloseWithError(0x01, "stream accept timeout")
		return
	}

	sink := newQUICStreamSink(conn, stream, q.lim.MaxOutboundFramesPerConn, q.lim.WriteTimeout, q.metrics)
	var boundSessionID string
	defer func() {
		if boundSessionID != "" {
			q.sessions.DetachSink(boundSessionID, sink)
		}
		sink.Close("conn exit")
	}()

	remoteIP := remoteAddrIP(conn.RemoteAddr())
	remoteAddr := conn.RemoteAddr().String()
	authenticated := false

	for {
		select {
		case <-q.ctx.Done():
			return
		default:
		}
		timeout := q.lim.HandshakeTimeout
		if authenticated {
			timeout = q.lim.IdleConnTimeout
		}
		_ = stream.SetReadDeadline(time.Now().Add(timeout))
		frame, err := protocol.ReadFrame(stream, q.lim.MaxFrameBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				if errors.Is(err, model.ErrProtocolViolation) || errors.Is(err, model.ErrPayloadTooLarge) {
					q.metrics.MalformedInputs.Add(1)
				}
			}
			return
		}

		res, pErr := q.sessions.ProcessFrame(q.ctx, grant, remoteIP, remoteAddr, true, sink, 0, frame)
		if res.AuthSuccess && res.SessionID != "" {
			authenticated = true
			boundSessionID = res.SessionID
		}
		for _, rf := range res.Replies {
			if sErr := sink.Send(rf); sErr != nil {
				q.metrics.SlowClientDrops.Add(1)
				return
			}
		}
		if res.CloseConn || (pErr != nil && !authenticated) {
			time.Sleep(15 * time.Millisecond)
			return
		}
	}
}

func (q *quicMux) Stop() {
	q.cancel()
	_ = q.ln.Close()
	q.mu.Lock()
	for c := range q.activeConns {
		_ = c.CloseWithError(0, "shutdown")
	}
	q.mu.Unlock()
	_ = q.tr.Close()
	_ = q.pc.Close()
	q.wg.Wait()
}
