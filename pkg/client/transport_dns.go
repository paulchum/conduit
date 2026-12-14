package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paulchum/conduit/pkg/dnswire"
	"github.com/paulchum/conduit/pkg/protocol"
)

// DNSTransport speaks CWP/2 encapsulated inside RFC 1035 / RFC 6891 DNS TXT queries over real UDP or TCP sockets.
// When useTCP=false (UDP mode), receiving a TC=1 truncated DNS response automatically retries over DNS TCP.
type DNSTransport struct {
	addr          string
	zone          string
	useTCP        bool
	DisableEDNS   bool // Optional: send classic 512B non-EDNS UDP queries (e.g. to test TC=1 fallback)
	maxFrameBytes int
	timeout       time.Duration
	mu            sync.Mutex
	msgIDSeq      atomic.Uint32
	queryIDSeq    atomic.Uint32
}

func NewDNSTransport(addr, zone string, useTCP bool, maxFrameBytes int, timeout time.Duration) *DNSTransport {
	if maxFrameBytes <= 0 {
		maxFrameBytes = 64 << 10
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	t := &DNSTransport{
		addr:          addr,
		zone:          zone,
		useTCP:        useTCP,
		maxFrameBytes: maxFrameBytes,
		timeout:       timeout,
	}
	var seed [4]byte
	_, _ = rand.Read(seed[:])
	t.msgIDSeq.Store(binary.BigEndian.Uint32(seed[:]))
	t.queryIDSeq.Store(uint32(seed[0])<<8 | uint32(seed[1]))
	return t
}

func (d *DNSTransport) SupportsPush() bool { return false }

func (d *DNSTransport) queryOnce(ctx context.Context, qname string, useTCP bool) (dnswire.Response, error) {
	qid := uint16(d.queryIDSeq.Add(1))
	var ednsSize uint16
	if !d.DisableEDNS {
		ednsSize = dnswire.MaxEDNSUDPBytes
	}
	pkt, err := dnswire.BuildQueryEDNS(qid, qname, dnswire.QTypeTXT, ednsSize)
	if err != nil {
		return dnswire.Response{}, err
	}

	dl := time.Now().Add(d.timeout)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}

	if !useTCP {
		raddr, err := net.ResolveUDPAddr("udp", d.addr)
		if err != nil {
			return dnswire.Response{}, err
		}
		conn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			return dnswire.Response{}, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(dl)
		if _, err := conn.Write(pkt); err != nil {
			return dnswire.Response{}, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return dnswire.Response{}, err
		}
		resp, err := dnswire.ParseTXTResponse(buf[:n])
		if err != nil {
			return dnswire.Response{}, err
		}
		if resp.ID != qid {
			return dnswire.Response{}, errors.New("dns response id mismatch")
		}
		if resp.Truncated {
			// RFC 1035 §4.2.2 fallback to TCP when TC=1
			return d.queryOnce(ctx, qname, true)
		}
		return resp, nil
	}

	var dialer net.Dialer
	dialer.Deadline = dl
	conn, err := dialer.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return dnswire.Response{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(dl)
	if err := dnswire.WriteTCPDNS(conn, pkt); err != nil {
		return dnswire.Response{}, err
	}
	respRaw, err := dnswire.ReadTCPDNS(conn, 8192)
	if err != nil {
		return dnswire.Response{}, err
	}
	resp, err := dnswire.ParseTXTResponse(respRaw)
	if err != nil {
		return dnswire.Response{}, err
	}
	if resp.ID != qid {
		return dnswire.Response{}, errors.New("dns tcp response id mismatch")
	}
	return resp, nil
}

func (d *DNSTransport) SendAndRecv(ctx context.Context, frame protocol.Frame, _ time.Duration) ([]protocol.Frame, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	raw := protocol.EncodeFrame(frame)
	chunkCap := dnswire.MaxQueryChunkPayload(d.zone)
	chunks := dnswire.SplitBytes(raw, chunkCap)
	msgID := d.msgIDSeq.Add(1)
	if msgID == 0 {
		msgID = d.msgIDSeq.Add(1)
	}

	var finalEnv dnswire.TXTEnvelope
	for i, ch := range chunks {
		qname, err := dnswire.EncodeQueryChunk(dnswire.QueryChunk{
			Kind:        dnswire.ChunkKindClientData,
			MsgID:       msgID,
			ChunkIdx:    uint16(i),
			TotalChunks: uint16(len(chunks)),
			Data:        ch,
		}, d.zone)
		if err != nil {
			return nil, err
		}
		resp, err := d.queryOnce(ctx, qname, d.useTCP)
		if err != nil {
			return nil, err
		}
		if resp.RCode != dnswire.RCodeNoError {
			return nil, fmt.Errorf("dns error rcode=%d", resp.RCode)
		}
		env, err := dnswire.DecodeTXTEnvelope(resp.TXT)
		if err != nil {
			return nil, err
		}
		if env.Status == dnswire.TXTStatusError {
			return nil, errors.New("dns server reported tunnel error")
		}
		if i == len(chunks)-1 {
			finalEnv = env
		}
	}

	if finalEnv.Status == dnswire.TXTStatusEmpty {
		return nil, nil
	}
	if finalEnv.Status != dnswire.TXTStatusRespChunk {
		return nil, fmt.Errorf("unexpected dns TXT status 0x%02x", finalEnv.Status)
	}

	respBuf := make([]byte, 0, len(finalEnv.Data)*int(max(uint16(1), finalEnv.TotalChunks)))
	respBuf = append(respBuf, finalEnv.Data...)

	for idx := uint16(1); idx < finalEnv.TotalChunks; idx++ {
		qname, err := dnswire.EncodeQueryChunk(dnswire.QueryChunk{
			Kind:        dnswire.ChunkKindPullResp,
			MsgID:       finalEnv.RespID,
			ChunkIdx:    idx,
			TotalChunks: finalEnv.TotalChunks,
		}, d.zone)
		if err != nil {
			return nil, err
		}
		resp, err := d.queryOnce(ctx, qname, d.useTCP)
		if err != nil {
			return nil, err
		}
		if resp.RCode != dnswire.RCodeNoError {
			return nil, fmt.Errorf("dns pull error rcode=%d", resp.RCode)
		}
		env, err := dnswire.DecodeTXTEnvelope(resp.TXT)
		if err != nil {
			return nil, err
		}
		if env.Status != dnswire.TXTStatusRespChunk {
			return nil, fmt.Errorf("unexpected pull status 0x%02x", env.Status)
		}
		respBuf = append(respBuf, env.Data...)
	}

	return protocol.DecodeFrameBatch(respBuf, d.maxFrameBytes, 32)
}

func (d *DNSTransport) Recv(_ context.Context) (protocol.Frame, error) {
	return protocol.Frame{}, errors.New("dns transport is poll-driven")
}

func (d *DNSTransport) Close() error { return nil }
