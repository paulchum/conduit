package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paulchum/conduit/pkg/protocol"
)

// UDPTransport speaks CWP/2 over a real UDP socket with CF/2 multi-fragment MTU framing,
// 128-bit selective-ACK/NACK ("CA") recovery, and bounded retransmission under heavy packet loss.
type UDPTransport struct {
	conn               *net.UDPConn
	maxPacket          int
	maxFrameBytes      int
	timeout            time.Duration
	maxRetries         int
	mu                 sync.Mutex
	reasm              *protocol.UDPReassembler
	selectiveResends   atomic.Int64
	fullBurstResends   atomic.Int64
}

func DialUDP(addr string, maxPacket int, timeout time.Duration) (*UDPTransport, error) {
	if maxPacket <= 0 {
		maxPacket = 1400
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}
	maxFrame := 64 << 10
	return &UDPTransport{
		conn:          conn,
		maxPacket:     maxPacket,
		maxFrameBytes: maxFrame,
		timeout:       timeout,
		maxRetries:    12,
		reasm:         protocol.NewUDPReassembler(128, 2<<20, maxFrame, 15*time.Second, nil),
	}, nil
}

func (u *UDPTransport) SupportsPush() bool { return false }

// SelectiveRetransmits returns how many individual fragments were selectively retransmitted via CF/2 SACK.
func (u *UDPTransport) SelectiveRetransmits() int64 { return u.selectiveResends.Load() }

func (u *UDPTransport) decodeIncoming(pkt []byte, outMsgID uint32, outAcked *protocol.UDPSelectiveAck, haveOutAck *bool) (protocol.Frame, bool, *protocol.UDPSelectiveAck, error) {
	if protocol.IsUDPSelectiveAck(pkt) {
		ack, err := protocol.DecodeUDPSelectiveAck(pkt)
		if err == nil && outMsgID != 0 && ack.MsgID == outMsgID {
			if !*haveOutAck {
				*outAcked = ack
				*haveOutAck = true
			} else {
				for i := range ack.Mask {
					outAcked.Mask[i] |= ack.Mask[i]
				}
			}
		}
		return protocol.Frame{}, false, nil, nil
	}
	if protocol.IsUDPFragment(pkt) {
		frag, err := protocol.DecodeUDPFragment(pkt, u.maxFrameBytes)
		if err != nil {
			return protocol.Frame{}, false, nil, err
		}
		full, complete, ack, err := u.reasm.AddWithAck("srv", frag)
		if err != nil || !complete {
			return protocol.Frame{}, false, ack, err
		}
		f, err := protocol.DecodeFrame(full, u.maxFrameBytes)
		return f, err == nil, nil, err
	}
	f, err := protocol.DecodeFrame(pkt, u.maxFrameBytes)
	return f, err == nil, nil, err
}

func (u *UDPTransport) SendAndRecv(ctx context.Context, frame protocol.Frame, _ time.Duration) ([]protocol.Frame, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	raw := protocol.EncodeFrame(frame)
	dgrams, err := protocol.FragmentForUDP(raw, u.maxPacket)
	if err != nil {
		return nil, err
	}
	outMsgID := uint32(0)
	if len(dgrams) > 1 {
		outMsgID = protocol.UDPFragmentMsgID(dgrams[0])
	}

	overallDL := time.Now().Add(u.timeout)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(overallDL) {
		overallDL = cdl
	}

	buf := make([]byte, u.maxPacket+1)
	attemptWait := 160 * time.Millisecond
	if u.timeout < attemptWait*2 {
		attemptWait = max(50*time.Millisecond, u.timeout/3)
	}

	var outAcked protocol.UDPSelectiveAck
	var haveOutAck bool
	var lastErr error

	for attempt := 0; attempt <= u.maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().After(overallDL) {
			break
		}

		// Check if we already have partial reply fragments waiting from the server: if so,
		// send 24-byte CF/2 selective-ACK(s) to pull only missing reply fragments instead of
		// needlessly resending the request!
		pendingReplyAcks := u.reasm.PendingAcks("srv")
		if len(pendingReplyAcks) > 0 && attempt > 0 {
			for _, pa := range pendingReplyAcks {
				_ = u.conn.SetWriteDeadline(overallDL)
				_, _ = u.conn.Write(protocol.EncodeUDPSelectiveAck(pa))
			}
		} else if haveOutAck && len(dgrams) > 1 {
			// Selectively retransmit ONLY fragments the server has not yet acknowledged!
			missing := outAcked.MissingIndices()
			for _, idx := range missing {
				if int(idx) < len(dgrams) {
					_ = u.conn.SetWriteDeadline(overallDL)
					if _, wErr := u.conn.Write(dgrams[idx]); wErr != nil {
						return nil, wErr
					}
					u.selectiveResends.Add(1)
				}
			}
		} else {
			if attempt > 0 {
				u.fullBurstResends.Add(1)
			}
			for _, dg := range dgrams {
				_ = u.conn.SetWriteDeadline(overallDL)
				if _, wErr := u.conn.Write(dg); wErr != nil {
					return nil, wErr
				}
			}
		}

		readStop := time.Now().Add(attemptWait)
		if readStop.After(overallDL) {
			readStop = overallDL
		}

		var replies []protocol.Frame
		for {
			_ = u.conn.SetReadDeadline(readStop)
			n, rErr := u.conn.Read(buf)
			if rErr != nil {
				lastErr = rErr
				var ne net.Error
				if errors.As(rErr, &ne) && ne.Timeout() {
					break
				}
				return nil, rErr
			}
			prevHaveAck := haveOutAck
			f, complete, replyAck, dErr := u.decodeIncoming(buf[:n], outMsgID, &outAcked, &haveOutAck)
			if dErr != nil {
				continue
			}
			if replyAck != nil {
				// Immediately nudge the server with missing reply fragment bits.
				_ = u.conn.SetWriteDeadline(overallDL)
				_, _ = u.conn.Write(protocol.EncodeUDPSelectiveAck(*replyAck))
			}
			// If we just received a CF/2 SACK for our outgoing multi-fragment message, immediately
			// retransmit only the missing fragments without waiting for the read timeout!
			if len(dgrams) > 1 && haveOutAck && (!prevHaveAck || protocol.IsUDPSelectiveAck(buf[:n])) && !outAcked.Complete() {
				for _, idx := range outAcked.MissingIndices() {
					if int(idx) < len(dgrams) {
						_ = u.conn.SetWriteDeadline(overallDL)
						_, _ = u.conn.Write(dgrams[idx])
						u.selectiveResends.Add(1)
					}
				}
				ext := time.Now().Add(150 * time.Millisecond)
				if ext.After(readStop) && !ext.After(overallDL) {
					readStop = ext
				}
				continue
			}
			if complete {
				replies = append(replies, f)
				burstDL := time.Now().Add(50 * time.Millisecond)
				if burstDL.After(overallDL) {
					burstDL = overallDL
				}
				for i := 0; i < 64; i++ {
					_ = u.conn.SetReadDeadline(burstDL)
					n2, rErr2 := u.conn.Read(buf)
					if rErr2 != nil {
						break
					}
					if f2, comp2, ack2, dErr2 := u.decodeIncoming(buf[:n2], outMsgID, &outAcked, &haveOutAck); dErr2 == nil {
						if ack2 != nil {
							_ = u.conn.SetWriteDeadline(overallDL)
							_, _ = u.conn.Write(protocol.EncodeUDPSelectiveAck(*ack2))
						}
						if comp2 {
							replies = append(replies, f2)
						}
					}
				}
				return replies, nil
			}
			ext := time.Now().Add(120 * time.Millisecond)
			if ext.After(readStop) && !ext.After(overallDL) {
				readStop = ext
			}
		}

		attemptWait = min(attemptWait*4/3, 600*time.Millisecond)
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, context.DeadlineExceeded
}

func (u *UDPTransport) Recv(_ context.Context) (protocol.Frame, error) {
	return protocol.Frame{}, errors.New("udp transport is poll-driven")
}

func (u *UDPTransport) Close() error { return u.conn.Close() }
