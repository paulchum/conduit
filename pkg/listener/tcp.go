package listener

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/limits"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/session"
)

type tcpListener struct {
	grant     model.ListenerGrant
	ln        net.Listener
	sessions  *session.Manager
	connTrack *limits.ConnTracker
	ipLimiter *limits.KeyedLimiter
	auditHook func(model.ListenerGrant, string, bool) error
	lim       model.Limits
	metrics   *metrics.Registry
	logger    *slog.Logger

	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	connsMu    sync.Mutex
	activeConn map[net.Conn]struct{}
}

func newTCPListener(
	parentCtx context.Context,
	grant model.ListenerGrant,
	ln net.Listener,
	sessions *session.Manager,
	connTrack *limits.ConnTracker,
	ipLimiter *limits.KeyedLimiter,
	auditHook func(model.ListenerGrant, string, bool) error,
	lim model.Limits,
	reg *metrics.Registry,
	logger *slog.Logger,
) *tcpListener {
	ctx, cancel := context.WithCancel(parentCtx)
	t := &tcpListener{
		grant:      grant,
		ln:         ln,
		sessions:   sessions,
		connTrack:  connTrack,
		ipLimiter:  ipLimiter,
		auditHook:  auditHook,
		lim:        lim,
		metrics:    reg,
		logger:     logger.With("listener_id", grant.ID, "protocol", "tcp"),
		ctx:        ctx,
		cancel:     cancel,
		activeConn: make(map[net.Conn]struct{}),
	}
	t.wg.Add(1)
	go t.acceptLoop()
	return t
}

func (t *tcpListener) acceptLoop() {
	defer t.wg.Done()
	for {
		conn, err := t.ln.Accept()
		if err != nil {
			select {
			case <-t.ctx.Done():
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}

		remoteIP := remoteAddrIP(conn.RemoteAddr())
		if !t.ipLimiter.AllowIP(remoteIP) {
			t.metrics.RateLimited.Add(1)
			t.metrics.ConnectionsRejected.Add(1)
			_ = conn.Close()
			continue
		}
		liveGrant, live := t.sessions.CheckListenerLive(t.grant)
		if !live {
			t.metrics.ConnectionsRejected.Add(1)
			_ = conn.Close()
			continue
		}
		if !t.sessions.CheckSourceAllowed(remoteIP, liveGrant, nil) {
			if t.auditHook != nil {
				_ = t.auditHook(liveGrant, remoteIP.String(), false)
			}
			t.metrics.SourceRejected.Add(1)
			t.metrics.ConnectionsRejected.Add(1)
			_ = conn.Close()
			continue
		}
		if t.auditHook != nil {
			if err := t.auditHook(liveGrant, remoteIP.String(), true); err != nil {
				t.metrics.ConnectionsRejected.Add(1)
				_ = conn.Close()
				continue
			}
		}
		if !t.connTrack.Acquire(liveGrant.ID, liveGrant.TenantID) {
			t.metrics.ConnectionsRejected.Add(1)
			_ = conn.Close()
			continue
		}

		t.metrics.ConnectionsAccepted.Add(1)
		t.metrics.ConnectionsActive.Add(1)
		t.connsMu.Lock()
		t.activeConn[conn] = struct{}{}
		t.connsMu.Unlock()

		t.wg.Add(1)
		go t.handleConn(conn)
	}
}

type tcpSink struct {
	conn         net.Conn
	highCh       chan protocol.Frame
	lowCh        chan protocol.Frame
	writeTimeout time.Duration
	metrics      *metrics.Registry
	closeOnce    sync.Once
	closedCh     chan struct{}
}

func newTCPSink(conn net.Conn, maxQueue int, writeTimeout time.Duration, reg *metrics.Registry) *tcpSink {
	s := &tcpSink{
		conn:         conn,
		highCh:       make(chan protocol.Frame, maxQueue),
		lowCh:        make(chan protocol.Frame, maxQueue),
		writeTimeout: writeTimeout,
		metrics:      reg,
		closedCh:     make(chan struct{}),
	}
	go s.writeLoop()
	return s
}

func (s *tcpSink) writeLoop() {
	writeOne := func(f protocol.Frame) bool {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
		if err := protocol.WriteFrame(s.conn, f); err != nil {
			s.metrics.SlowClientDrops.Add(1)
			s.Close("write error/timeout")
			return false
		}
		s.metrics.FramesSent.Add(1)
		return true
	}
	for {
		// Strict two-tier priority: control, acks, tasks, and stream-control frames ALWAYS
		// drain ahead of bulk MsgStreamData frames so bulk transfers never starve tasks!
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
				_ = s.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				_ = protocol.WriteFrame(s.conn, f)
			default:
			}
			return
		}
	}
}

func (s *tcpSink) Send(f protocol.Frame) error {
	select {
	case <-s.closedCh:
		return model.ErrClosed
	default:
	}
	target := s.highCh
	if f.Header.Type == protocol.MsgStreamData {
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

func (s *tcpSink) Close(_ string) {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		_ = s.conn.Close()
	})
}

func (t *tcpListener) handleConn(conn net.Conn) {
	defer t.wg.Done()
	sink := newTCPSink(conn, t.lim.MaxOutboundFramesPerConn, t.lim.WriteTimeout, t.metrics)
	var boundSessionID string

	defer func() {
		if boundSessionID != "" {
			t.sessions.DetachSink(boundSessionID, sink)
		}
		sink.Close("conn exit")
		t.connsMu.Lock()
		delete(t.activeConn, conn)
		t.connsMu.Unlock()
		t.connTrack.Release(t.grant.ID, t.grant.TenantID)
		t.metrics.ConnectionsActive.Add(-1)
	}()

	remoteIP := remoteAddrIP(conn.RemoteAddr())
	remoteAddr := conn.RemoteAddr().String()
	authenticated := false

	for {
		select {
		case <-t.ctx.Done():
			return
		default:
		}
		timeout := t.lim.HandshakeTimeout
		if authenticated {
			timeout = t.lim.IdleConnTimeout
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		frame, err := protocol.ReadFrame(conn, t.lim.MaxFrameBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				if errors.Is(err, model.ErrProtocolViolation) || errors.Is(err, model.ErrPayloadTooLarge) {
					t.metrics.MalformedInputs.Add(1)
				}
			}
			return
		}

		res, pErr := t.sessions.ProcessFrame(t.ctx, t.grant, remoteIP, remoteAddr, true, sink, 0, frame)
		if res.AuthSuccess && res.SessionID != "" {
			authenticated = true
			boundSessionID = res.SessionID
		}
		for _, rf := range res.Replies {
			if sErr := sink.Send(rf); sErr != nil {
				t.metrics.SlowClientDrops.Add(1)
				return
			}
		}
		if res.CloseConn || (pErr != nil && !authenticated) {
			time.Sleep(15 * time.Millisecond)
			return
		}
	}
}

func (t *tcpListener) Stop() {
	t.cancel()
	_ = t.ln.Close()
	t.connsMu.Lock()
	for c := range t.activeConn {
		_ = c.Close()
	}
	t.connsMu.Unlock()
	t.wg.Wait()
}
