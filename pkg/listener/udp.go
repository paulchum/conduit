package listener

import (
	"context"
	"errors"
	"fmt"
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

type udpOutEntry struct {
	dgrams    [][]byte
	bytes     int64
	expiresAt time.Time
}

// udpOutboundCache retains recently sent multi-fragment reply datagrams briefly (bounded by
// entries, bytes, and TTL) so CF/2 "CA" selective-ACKs from peers retransmit ONLY missing fragments.
type udpOutboundCache struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int64
	ttl        time.Duration
	entries    map[string]*udpOutEntry
	curBytes   int64
}

func newUDPOutboundCache(maxEntries int, maxBytes int64, ttl time.Duration) *udpOutboundCache {
	if maxEntries <= 0 {
		maxEntries = 256
	}
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	return &udpOutboundCache{
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		ttl:        ttl,
		entries:    make(map[string]*udpOutEntry),
	}
}

func (c *udpOutboundCache) evictLocked(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			c.curBytes -= e.bytes
			delete(c.entries, k)
		}
	}
	if c.curBytes < 0 {
		c.curBytes = 0
	}
}

func (c *udpOutboundCache) Put(peerAddr string, msgID uint32, dgrams [][]byte) {
	if msgID == 0 || len(dgrams) <= 1 {
		return
	}
	var sz int64
	cp := make([][]byte, len(dgrams))
	for i, d := range dgrams {
		sz += int64(len(d))
		cp[i] = append([]byte(nil), d...)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.evictLocked(now)
	if len(c.entries) >= c.maxEntries || c.curBytes+sz > c.maxBytes {
		return
	}
	key := fmt.Sprintf("%s:%08x", peerAddr, msgID)
	if prev, ok := c.entries[key]; ok {
		c.curBytes -= prev.bytes
	}
	c.entries[key] = &udpOutEntry{dgrams: cp, bytes: sz, expiresAt: now.Add(c.ttl)}
	c.curBytes += sz
}

func (c *udpOutboundCache) MissingForAck(peerAddr string, ack protocol.UDPSelectiveAck) [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.evictLocked(now)
	key := fmt.Sprintf("%s:%08x", peerAddr, ack.MsgID)
	e, ok := c.entries[key]
	if !ok || int(ack.TotalFrags) != len(e.dgrams) {
		return nil
	}
	if ack.Complete() {
		c.curBytes -= e.bytes
		delete(c.entries, key)
		return nil
	}
	missing := ack.MissingIndices()
	out := make([][]byte, 0, len(missing))
	for _, idx := range missing {
		if int(idx) < len(e.dgrams) {
			out = append(out, e.dgrams[idx])
		}
	}
	return out
}

type udpListener struct {
	grant     model.ListenerGrant
	pc        net.PacketConn
	sessions  *session.Manager
	ipLimiter *limits.KeyedLimiter
	reasm     *protocol.UDPReassembler
	outCache  *udpOutboundCache
	auditHook func(model.ListenerGrant, string, bool) error
	lim       model.Limits
	metrics   *metrics.Registry
	logger    *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newUDPListener(
	parentCtx context.Context,
	grant model.ListenerGrant,
	pc net.PacketConn,
	sessions *session.Manager,
	ipLimiter *limits.KeyedLimiter,
	reasm *protocol.UDPReassembler,
	auditHook func(model.ListenerGrant, string, bool) error,
	lim model.Limits,
	reg *metrics.Registry,
	logger *slog.Logger,
) *udpListener {
	ctx, cancel := context.WithCancel(parentCtx)
	u := &udpListener{
		grant:     grant,
		pc:        pc,
		sessions:  sessions,
		ipLimiter: ipLimiter,
		reasm:     reasm,
		outCache:  newUDPOutboundCache(lim.MaxUDPReassemblyEntries, lim.MaxUDPReassemblyBytes, lim.UDPReassemblyTTL),
		auditHook: auditHook,
		lim:       lim,
		metrics:   reg,
		logger:    logger.With("listener_id", grant.ID, "protocol", "udp"),
		ctx:       ctx,
		cancel:    cancel,
	}
	u.wg.Add(1)
	go u.readLoop()
	return u
}

func (u *udpListener) readLoop() {
	defer u.wg.Done()
	// Allocate one byte larger than MaxUDPPacketBytes to detect and reject oversized datagrams cleanly.
	buf := make([]byte, u.lim.MaxUDPPacketBytes+1)
	for {
		n, addr, err := u.pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-u.ctx.Done():
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}

		remoteIP := remoteAddrIP(addr)
		if !u.ipLimiter.AllowIP(remoteIP) {
			u.metrics.RateLimited.Add(1)
			continue
		}
		liveGrant, live := u.sessions.CheckListenerLive(u.grant)
		if !live {
			continue
		}
		if !u.sessions.CheckSourceAllowed(remoteIP, liveGrant, nil) {
			if u.auditHook != nil {
				_ = u.auditHook(liveGrant, remoteIP.String(), false)
			}
			u.metrics.SourceRejected.Add(1)
			continue
		}
		if n > u.lim.MaxUDPPacketBytes {
			u.metrics.MalformedInputs.Add(1)
			continue
		}

		rawFrame := buf[:n]

		// CF/2 Selective-ACK from peer: retransmit ONLY missing fragments of a cached reply
		// sent to THIS exact peerAddr+MsgID (zero-amplification: unknown peer/MsgID is ignored silently).
		if protocol.IsUDPSelectiveAck(rawFrame) {
			ack, aErr := protocol.DecodeUDPSelectiveAck(rawFrame)
			if aErr != nil {
				u.metrics.MalformedInputs.Add(1)
				continue
			}
			missing := u.outCache.MissingForAck(addr.String(), ack)
			for _, dg := range missing {
				_ = u.pc.SetWriteDeadline(time.Now().Add(u.lim.WriteTimeout))
				_, _ = u.pc.WriteTo(dg, addr)
			}
			continue
		}

		if protocol.IsUDPFragment(rawFrame) {
			frag, fErr := protocol.DecodeUDPFragment(rawFrame, u.lim.MaxFrameBytes)
			if fErr != nil {
				u.metrics.MalformedInputs.Add(1)
				continue
			}
			// Scope reassembly per (listenerID, remoteIP) for strict tenant isolation.
			srcKey := liveGrant.ID + "|" + remoteIP.String()
			full, complete, ack, aErr := u.reasm.AddWithAck(srcKey, frag)
			entries, b := u.reasm.Stats()
			u.metrics.UDPReassemblyEntries.Store(int64(entries))
			u.metrics.UDPReassemblyBytes.Store(b)
			if aErr != nil {
				if errors.Is(aErr, model.ErrBackpressure) {
					u.metrics.UDPReassemblyDropped.Add(1)
					u.metrics.BackpressureRejected.Add(1)
				} else {
					u.metrics.MalformedInputs.Add(1)
				}
				continue
			}
			if !complete {
				// Emit 24-byte CF/2 selective ACK bitmap only on valid multi-fragment bursts
				// (amplification factor << 1: 24B reply per multi-fragment burst).
				if ack != nil {
					_ = u.pc.SetWriteDeadline(time.Now().Add(u.lim.WriteTimeout))
					_, _ = u.pc.WriteTo(protocol.EncodeUDPSelectiveAck(*ack), addr)
				}
				continue
			}
			rawFrame = full
		}

		if u.auditHook != nil {
			if err := u.auditHook(liveGrant, remoteIP.String(), true); err != nil {
				continue
			}
		}

		frame, err := protocol.DecodeFrame(rawFrame, u.lim.MaxFrameBytes)
		if err != nil {
			u.metrics.MalformedInputs.Add(1)
			continue
		}

		res, _ := u.sessions.ProcessFrame(u.ctx, liveGrant, remoteIP, addr.String(), false, nil, 1, frame)
		for _, rf := range res.Replies {
			raw := protocol.EncodeFrame(rf)
			dgrams, fragErr := protocol.FragmentForUDP(raw, u.lim.MaxUDPPacketBytes)
			if fragErr != nil {
				u.logger.Warn("udp reply fragmentation failed", "bytes", len(raw), "err", fragErr)
				continue
			}
			if len(dgrams) > 1 {
				u.outCache.Put(addr.String(), protocol.UDPFragmentMsgID(dgrams[0]), dgrams)
			}
			sentAll := true
			for _, dg := range dgrams {
				_ = u.pc.SetWriteDeadline(time.Now().Add(u.lim.WriteTimeout))
				if _, wErr := u.pc.WriteTo(dg, addr); wErr != nil {
					sentAll = false
					break
				}
			}
			if sentAll {
				u.metrics.FramesSent.Add(1)
			}
		}
	}
}

func (u *udpListener) Stop() {
	u.cancel()
	_ = u.pc.Close()
	u.wg.Wait()
}
