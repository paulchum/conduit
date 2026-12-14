package client

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/protocol"
)

// TCPTransport speaks CWP/1 over a real streaming TCP socket.
type TCPTransport struct {
	conn          net.Conn
	maxFrameBytes int
	timeout       time.Duration
	writeMu       sync.Mutex
	readMu        sync.Mutex
}

func DialTCP(ctx context.Context, addr string, maxFrameBytes int, timeout time.Duration) (*TCPTransport, error) {
	if maxFrameBytes <= 0 {
		maxFrameBytes = 64 << 10
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var d net.Dialer
	d.Timeout = timeout
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &TCPTransport{
		conn:          conn,
		maxFrameBytes: maxFrameBytes,
		timeout:       timeout,
	}, nil
}

func (t *TCPTransport) SupportsPush() bool { return true }

func (t *TCPTransport) deadline(ctx context.Context) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return time.Now().Add(t.timeout)
}

func (t *TCPTransport) SendOnly(ctx context.Context, frame protocol.Frame) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_ = t.conn.SetWriteDeadline(t.deadline(ctx))
	return protocol.WriteFrame(t.conn, frame)
}

func (t *TCPTransport) SendAndRecv(ctx context.Context, frame protocol.Frame, _ time.Duration) ([]protocol.Frame, error) {
	if err := t.SendOnly(ctx, frame); err != nil {
		return nil, err
	}

	// For handshake/finish/heartbeat/task_result/close we expect at least one immediate response frame.
	// MsgAck and multiplexed stream frames are write-only on push streams.
	switch frame.Header.Type {
	case protocol.MsgAck, protocol.MsgStreamOpen, protocol.MsgStreamData, protocol.MsgStreamWindow, protocol.MsgStreamReset:
		return nil, nil
	}
	f, err := t.Recv(ctx)
	if err != nil {
		return nil, err
	}
	return []protocol.Frame{f}, nil
}

func (t *TCPTransport) Recv(ctx context.Context) (protocol.Frame, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	_ = t.conn.SetReadDeadline(t.deadline(ctx))
	return protocol.ReadFrame(t.conn, t.maxFrameBytes)
}

func (t *TCPTransport) RawConn() net.Conn { return t.conn }

func (t *TCPTransport) Close() error { return t.conn.Close() }
