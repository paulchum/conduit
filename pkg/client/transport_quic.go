package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/paulchum/conduit/pkg/protocol"
)

// QUICTransport speaks CWP/2 over RFC 9000 QUIC with hybrid-PQ-only TLS 1.3
// (SecP384r1MLKEM1024) and push-capable bidirectional stream framing.
type QUICTransport struct {
	conn          *quic.Conn
	stream        *quic.Stream
	maxFrameBytes int
	timeout       time.Duration
	writeMu       sync.Mutex
	readMu        sync.Mutex
}

func DialQUIC(ctx context.Context, addr, serverName string, certPEM []byte, maxFrameBytes int, timeout time.Duration) (*QUICTransport, error) {
	return dialQUICWithCurves(ctx, addr, serverName, certPEM, []tls.CurveID{tls.SecP384r1MLKEM1024}, maxFrameBytes, timeout)
}

func dialQUICWithCurves(ctx context.Context, addr, serverName string, certPEM []byte, curves []tls.CurveID, maxFrameBytes int, timeout time.Duration) (*QUICTransport, error) {
	if maxFrameBytes <= 0 {
		maxFrameBytes = 64 << 10
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	pool := x509.NewCertPool()
	if len(certPEM) > 0 {
		if !pool.AppendCertsFromPEM(certPEM) {
			return nil, fmt.Errorf("failed to parse pinned QUIC TLS certificate PEM")
		}
	}
	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
		NextProtos:       []string{"cwp/2"},
		ServerName:       serverName,
		RootCAs:          pool,
	}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout: timeout,
		MaxIdleTimeout:       60 * time.Second,
		KeepAlivePeriod:      15 * time.Second,
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := quic.DialAddr(dialCtx, addr, tlsCfg, quicCfg)
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamSync(dialCtx)
	if err != nil {
		_ = conn.CloseWithError(0, "stream open failed")
		return nil, err
	}
	return &QUICTransport{
		conn:          conn,
		stream:        stream,
		maxFrameBytes: maxFrameBytes,
		timeout:       timeout,
	}, nil
}

func (q *QUICTransport) SupportsPush() bool { return true }

// NegotiatedCurveID returns the TLS 1.3 key-exchange curve negotiated on the QUIC connection.
func (q *QUICTransport) NegotiatedCurveID() tls.CurveID {
	return q.conn.ConnectionState().TLS.CurveID
}

func (q *QUICTransport) SendOnly(ctx context.Context, frame protocol.Frame) error {
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	dl := time.Now().Add(q.timeout)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = q.stream.SetWriteDeadline(dl)
	return protocol.WriteFrame(q.stream, frame)
}

func (q *QUICTransport) SendAndRecv(ctx context.Context, frame protocol.Frame, _ time.Duration) ([]protocol.Frame, error) {
	if err := q.SendOnly(ctx, frame); err != nil {
		return nil, err
	}
	switch frame.Header.Type {
	case protocol.MsgTaskResult, protocol.MsgAck, protocol.MsgClose,
		protocol.MsgStreamOpen, protocol.MsgStreamData, protocol.MsgStreamWindow, protocol.MsgStreamReset:
		return nil, nil
	}
	reply, err := q.Recv(ctx)
	if err != nil {
		return nil, err
	}
	return []protocol.Frame{reply}, nil
}

func (q *QUICTransport) Recv(ctx context.Context) (protocol.Frame, error) {
	q.readMu.Lock()
	defer q.readMu.Unlock()

	dl := time.Now().Add(q.timeout)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = q.stream.SetReadDeadline(dl)

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = q.stream.SetReadDeadline(time.Now())
		case <-done:
		}
	}()
	f, err := protocol.ReadFrame(q.stream, q.maxFrameBytes)
	close(done)
	if err != nil && ctx.Err() != nil {
		return protocol.Frame{}, ctx.Err()
	}
	return f, err
}

func (q *QUICTransport) Close() error {
	_ = q.stream.Close()
	return q.conn.CloseWithError(0, "client close")
}
