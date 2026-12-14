package listener

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/dnswire"
	"github.com/paulchum/conduit/pkg/limits"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/session"
)

const (
	dnsUDPChunkBytes  = 150  // base64url(9+150)=212B; fits in RFC 1035 512B UDP DNS even with 250B QNAME
	dnsEDNSChunkBytes = 540  // base64url(9+540)=732B; fits cleanly inside RFC 6891 1232B EDNS0 UDP
	dnsTCPChunkBytes  = 2200 // comfortably fits inside MaxDNSPacketBytes over RFC 1035 TCP DNS
)

type dnsZoneTable struct {
	mu     sync.RWMutex
	routes map[string]model.ListenerGrant // listenerID -> grant
}

func newDNSZoneTable() *dnsZoneTable {
	return &dnsZoneTable{routes: make(map[string]model.ListenerGrant)}
}

func (t *dnsZoneTable) Add(g model.ListenerGrant) {
	t.mu.Lock()
	t.routes[g.ID] = g
	t.mu.Unlock()
}

func (t *dnsZoneTable) Remove(id string) int {
	t.mu.Lock()
	delete(t.routes, id)
	rem := len(t.routes)
	t.mu.Unlock()
	return rem
}

func (t *dnsZoneTable) Match(qname string) (model.ListenerGrant, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, g := range t.routes {
		if collision.MatchDNSZone(g.Hostname, qname) {
			return g, true
		}
	}
	return model.ListenerGrant{}, false
}

// dnsHandler processes authoritative RFC 1035 / RFC 2308 / RFC 6891 DNS queries
// (NS, SOA, glue A/AAAA, negative SOA, EDNS0, 0x20 casing, and CWP/2 TXT tunneling)
// across multiplexed zones on UDP and TCP sockets.
type dnsHandler struct {
	zones     *dnsZoneTable
	reasm     *dnswire.Reassembler
	sessions  *session.Manager
	ipLimiter *limits.KeyedLimiter
	auditHook func(model.ListenerGrant, string, bool) error
	lim       model.Limits
	metrics   *metrics.Registry
	logger    *slog.Logger
}

func randomRespID() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint32(b[:])
	if v == 0 {
		return 1
	}
	return v
}

func authoritativeZoneParams(grant model.ListenerGrant) (zone, nsName, rname string, serial uint32, glue []netip.Addr) {
	zone = strings.ToLower(strings.TrimSuffix(grant.Hostname, "."))
	nsName = strings.ToLower(strings.TrimSuffix(grant.DNSAuthoritativeNS, "."))
	if nsName == "" {
		nsName = "ns1." + zone
	}
	rname = strings.ToLower(strings.TrimSuffix(grant.DNSSOARName, "."))
	if rname == "" {
		rname = "hostmaster." + zone
	}
	serial = grant.DNSSOASerial
	if serial == 0 {
		serial = 1
	}
	for _, raw := range grant.DNSGlueAddrs {
		if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			glue = append(glue, ip.Unmap())
		}
	}
	if len(glue) == 0 {
		if ip, err := netip.ParseAddr(grant.BindAddr); err == nil && !ip.IsUnspecified() {
			glue = append(glue, ip.Unmap())
		}
	}
	return zone, nsName, rname, serial, glue
}

func buildAuthoritativeSOA(zone, nsName, rname string, serial, ttl uint32) []dnswire.RR {
	// MINIMUM=0 prevents recursive resolvers (Unbound/BIND) from negatively caching transient lookups.
	rr, err := dnswire.MakeSOARR(zone, nsName, rname, serial, 300, 60, 86400, 0, ttl)
	if err != nil {
		return nil
	}
	return []dnswire.RR{rr}
}

func buildGlueRRs(nsName string, glue []netip.Addr, qtype uint16) []dnswire.RR {
	var out []dnswire.RR
	for _, ip := range glue {
		if (qtype == 0 || qtype == dnswire.QTypeA) && ip.Is4() {
			if rr, err := dnswire.MakeARR(nsName, ip, 300); err == nil {
				out = append(out, rr)
			}
		}
		if (qtype == 0 || qtype == dnswire.QTypeAAAA) && ip.Is6() {
			if rr, err := dnswire.MakeAAAARR(nsName, ip, 300); err == nil {
				out = append(out, rr)
			}
		}
	}
	return out
}

func (h *dnsHandler) handlePacket(
	ctx context.Context,
	pkt []byte,
	remoteIP netip.Addr,
	remoteAddr string,
	isTCP bool,
	onZoneMatch func(grant model.ListenerGrant) bool,
) ([]byte, bool) {
	if !h.ipLimiter.AllowIP(remoteIP) {
		h.metrics.RateLimited.Add(1)
		return nil, false
	}
	if len(pkt) > h.lim.MaxDNSPacketBytes {
		h.metrics.MalformedInputs.Add(1)
		return nil, false
	}

	q, err := dnswire.ParseQuery(pkt)
	if err != nil {
		h.metrics.MalformedInputs.Add(1)
		return nil, false
	}

	maxUDP := 0
	if !isTCP {
		maxUDP = q.EffectiveUDPSize()
		if maxUDP > h.lim.MaxDNSPacketBytes {
			maxUDP = h.lim.MaxDNSPacketBytes
		}
	}

	// RFC 6891 §6.1.3: unsupported EDNS version must return BADVERS (extended RCODE 16).
	if q.HasEDNS && q.EDNSVersion != 0 {
		resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeBADVERS, nil, nil, nil, maxUDP)
		return resp, len(resp) > 0
	}

	grant, ok := h.zones.Match(q.QName)
	if !ok {
		// Unhosted zone: return REFUSED (standard authoritative behavior).
		resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeRefused, nil, nil, nil, maxUDP)
		return resp, len(resp) > 0
	}

	liveGrant, live := h.sessions.CheckListenerLive(grant)
	if !live {
		resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeRefused, nil, nil, nil, maxUDP)
		return resp, len(resp) > 0
	}
	grant = liveGrant

	if onZoneMatch != nil && !onZoneMatch(grant) {
		resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeRefused, nil, nil, nil, maxUDP)
		return resp, len(resp) > 0
	}

	if !h.sessions.CheckSourceAllowed(remoteIP, grant, nil) {
		if h.auditHook != nil {
			_ = h.auditHook(grant, remoteIP.String(), false)
		}
		h.metrics.SourceRejected.Add(1)
		resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeRefused, nil, nil, nil, maxUDP)
		return resp, len(resp) > 0
	}
	if h.auditHook != nil {
		if err := h.auditHook(grant, remoteIP.String(), true); err != nil {
			resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeServFail, nil, nil, nil, maxUDP)
			return resp, len(resp) > 0
		}
	}

	zone, nsName, rname, serial, glue := authoritativeZoneParams(grant)
	negSOA := buildAuthoritativeSOA(zone, nsName, rname, serial, 0)

	// 1. Authoritative Zone Apex Queries (SOA, NS, and NODATA for other qtypes like A/AAAA/DS/DNSKEY).
	if q.QName == zone {
		switch q.QType {
		case dnswire.QTypeSOA:
			posSOA := buildAuthoritativeSOA(zone, nsName, rname, serial, 60)
			resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeNoError, posSOA, nil, nil, maxUDP)
			return resp, len(resp) > 0
		case dnswire.QTypeNS:
			nsRR, err := dnswire.MakeNSRR(zone, nsName, 300)
			if err != nil {
				return nil, false
			}
			var addl []dnswire.RR
			if collision.MatchDNSZone(zone, nsName) {
				addl = buildGlueRRs(nsName, glue, 0)
			}
			resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeNoError, []dnswire.RR{nsRR}, nil, addl, maxUDP)
			return resp, len(resp) > 0
		default:
			// RFC 2308 NODATA with Authority SOA (MINIMUM=0).
			resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeNoError, nil, negSOA, nil, maxUDP)
			return resp, len(resp) > 0
		}
	}

	// 2. Authoritative Nameserver Host Glue Queries (e.g. ns1.<zone> A/AAAA).
	if q.QName == nsName {
		if q.QType == dnswire.QTypeA || q.QType == dnswire.QTypeAAAA {
			ans := buildGlueRRs(nsName, glue, q.QType)
			if len(ans) > 0 {
				resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeNoError, ans, nil, nil, maxUDP)
				return resp, len(resp) > 0
			}
		}
		resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeNoError, nil, negSOA, nil, maxUDP)
		return resp, len(resp) > 0
	}

	// 3. Non-TXT Subdomain Queries inside the zone (e.g. Unbound/BIND RFC 9156 QNAME minimisation A/NS probes).
	// Return NOERROR (Empty Non-Terminal / NODATA) + Authority SOA with MINIMUM=0 so resolvers never trigger
	// RFC 8020 NXDOMAIN subtree cuts on intermediate CWP labels like d.<zone> or <hdr>.d.<zone>.
	if q.QType != dnswire.QTypeTXT {
		resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeNoError, nil, negSOA, nil, maxUDP)
		return resp, len(resp) > 0
	}

	// 4. TXT Queries inside the zone: decode CWP/2 chunk labels or return NXDOMAIN + Authority SOA.
	chunk, err := dnswire.DecodeQueryChunk(q.QName)
	if err != nil {
		resp, _, _ := dnswire.BuildResponse(q, dnswire.RCodeNXDomain, nil, negSOA, nil, maxUDP)
		return resp, len(resp) > 0
	}

	chunkSize := dnsUDPChunkBytes
	if isTCP {
		chunkSize = dnsTCPChunkBytes
	} else if maxUDP >= 1200 {
		chunkSize = dnsEDNSChunkBytes
	}

	srcKey := grant.ID + "|" + remoteIP.String()

	defer func() {
		entries, b := h.reasm.Stats()
		h.metrics.DNSReassemblyEntries.Store(int64(entries))
		h.metrics.DNSReassemblyBytes.Store(b)
	}()

	if chunk.Kind == dnswire.ChunkKindPullResp {
		data, total, found := h.reasm.GetResponseChunk(srcKey, chunk.MsgID, chunk.ChunkIdx)
		var env dnswire.TXTEnvelope
		if !found {
			env = dnswire.TXTEnvelope{Status: dnswire.TXTStatusEmpty, RespID: chunk.MsgID}
		} else {
			env = dnswire.TXTEnvelope{
				Status:      dnswire.TXTStatusRespChunk,
				RespID:      chunk.MsgID,
				ChunkIdx:    chunk.ChunkIdx,
				TotalChunks: total,
				Data:        data,
			}
		}
		txt := dnswire.EncodeTXTEnvelope(env)
		resp, _, err := dnswire.BuildTXTResponse(q, txt, dnswire.RCodeNoError, maxUDP)
		if err != nil {
			return nil, false
		}
		return resp, true
	}

	// Idempotent replay of the final chunk (e.g. RFC 1035 TC=1 -> TCP fallback or UDP retry).
	if chunk.ChunkIdx == chunk.TotalChunks-1 {
		if cachedTXT, hit := h.reasm.GetCompletedReply(srcKey, chunk.MsgID); hit {
			resp, _, err := dnswire.BuildTXTResponse(q, cachedTXT, dnswire.RCodeNoError, maxUDP)
			if err != nil {
				return nil, false
			}
			return resp, true
		}
	}

	fullRaw, complete, err := h.reasm.AddClientChunk(srcKey, chunk.MsgID, chunk.ChunkIdx, chunk.TotalChunks, chunk.Data)
	if err != nil {
		if errors.Is(err, dnswire.ErrReassemblyFull) {
			h.metrics.DNSReassemblyDropped.Add(1)
			h.metrics.BackpressureRejected.Add(1)
		} else {
			h.metrics.MalformedInputs.Add(1)
		}
		env := dnswire.TXTEnvelope{Status: dnswire.TXTStatusError}
		resp, _, _ := dnswire.BuildTXTResponse(q, dnswire.EncodeTXTEnvelope(env), dnswire.RCodeNoError, maxUDP)
		return resp, len(resp) > 0
	}

	if !complete {
		env := dnswire.TXTEnvelope{
			Status:      dnswire.TXTStatusAckChunk,
			RespID:      chunk.MsgID,
			ChunkIdx:    chunk.ChunkIdx,
			TotalChunks: chunk.TotalChunks,
		}
		resp, _, _ := dnswire.BuildTXTResponse(q, dnswire.EncodeTXTEnvelope(env), dnswire.RCodeNoError, maxUDP)
		return resp, len(resp) > 0
	}

	frame, err := protocol.DecodeFrame(fullRaw, h.lim.MaxFrameBytes)
	if err != nil {
		h.metrics.MalformedInputs.Add(1)
		env := dnswire.TXTEnvelope{Status: dnswire.TXTStatusError}
		resp, _, _ := dnswire.BuildTXTResponse(q, dnswire.EncodeTXTEnvelope(env), dnswire.RCodeNoError, maxUDP)
		return resp, len(resp) > 0
	}

	res, _ := h.sessions.ProcessFrame(ctx, grant, remoteIP, remoteAddr, false, nil, 1, frame)
	if len(res.Replies) == 0 {
		env := dnswire.TXTEnvelope{Status: dnswire.TXTStatusEmpty}
		resp, _, _ := dnswire.BuildTXTResponse(q, dnswire.EncodeTXTEnvelope(env), dnswire.RCodeNoError, maxUDP)
		return resp, len(resp) > 0
	}

	replyBatch := protocol.EncodeFrameBatch(res.Replies)
	respChunks := dnswire.SplitBytes(replyBatch, chunkSize)
	respID := randomRespID()
	if len(respChunks) > 1 {
		if err := h.reasm.StoreResponse(srcKey, respID, respChunks); err != nil {
			h.metrics.DNSReassemblyDropped.Add(1)
			env := dnswire.TXTEnvelope{Status: dnswire.TXTStatusError}
			resp, _, _ := dnswire.BuildTXTResponse(q, dnswire.EncodeTXTEnvelope(env), dnswire.RCodeNoError, maxUDP)
			return resp, len(resp) > 0
		}
	}

	env := dnswire.TXTEnvelope{
		Status:      dnswire.TXTStatusRespChunk,
		RespID:      respID,
		ChunkIdx:    0,
		TotalChunks: uint16(len(respChunks)),
		Data:        respChunks[0],
	}
	encodedTXT := dnswire.EncodeTXTEnvelope(env)
	h.reasm.StoreCompletedReply(srcKey, chunk.MsgID, encodedTXT)
	resp, _, err := dnswire.BuildTXTResponse(q, encodedTXT, dnswire.RCodeNoError, maxUDP)
	if err != nil {
		return nil, false
	}
	h.metrics.FramesSent.Add(int64(len(res.Replies)))
	return resp, true
}

// dnsUDPMux serves multiplexed DNS-over-UDP listeners on a single OS UDP socket (e.g. port 53).
type dnsUDPMux struct {
	key     collision.SocketKey
	pc      net.PacketConn
	handler *dnsHandler
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func newDNSUDPMux(
	parentCtx context.Context,
	key collision.SocketKey,
	pc net.PacketConn,
	reasm *dnswire.Reassembler,
	sessions *session.Manager,
	ipLimiter *limits.KeyedLimiter,
	auditHook func(model.ListenerGrant, string, bool) error,
	lim model.Limits,
	reg *metrics.Registry,
	logger *slog.Logger,
) *dnsUDPMux {
	ctx, cancel := context.WithCancel(parentCtx)
	m := &dnsUDPMux{
		key: key,
		pc:  pc,
		handler: &dnsHandler{
			zones:     newDNSZoneTable(),
			reasm:     reasm,
			sessions:  sessions,
			ipLimiter: ipLimiter,
			auditHook: auditHook,
			lim:       lim,
			metrics:   reg,
			logger:    logger.With("component", "dns_udp_mux", "bind", fmt.Sprintf("%s:%d", key.BindAddr, key.Port)),
		},
		ctx:    ctx,
		cancel: cancel,
	}
	m.wg.Add(1)
	go m.readLoop()
	return m
}

func (m *dnsUDPMux) readLoop() {
	defer m.wg.Done()
	buf := make([]byte, m.handler.lim.MaxDNSPacketBytes+1)
	for {
		n, addr, err := m.pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-m.ctx.Done():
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
		resp, ok := m.handler.handlePacket(m.ctx, buf[:n], remoteIP, addr.String(), false, nil)
		if ok && len(resp) > 0 {
			_ = m.pc.SetWriteDeadline(time.Now().Add(m.handler.lim.WriteTimeout))
			_, _ = m.pc.WriteTo(resp, addr)
		}
	}
}

func (m *dnsUDPMux) Stop() {
	m.cancel()
	_ = m.pc.Close()
	m.wg.Wait()
}

// dnsTCPMux serves multiplexed DNS-over-TCP listeners (RFC 1035 §4.2.2) on a single OS TCP socket (e.g. port 53)
// with two-stage global + per-listener/per-tenant connection quota enforcement.
type dnsTCPMux struct {
	key       collision.SocketKey
	ln        net.Listener
	handler   *dnsHandler
	connTrack *limits.ConnTracker
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	connsMu   sync.Mutex
	conns     map[net.Conn]struct{}
}

func newDNSTCPMux(
	parentCtx context.Context,
	key collision.SocketKey,
	ln net.Listener,
	reasm *dnswire.Reassembler,
	sessions *session.Manager,
	connTrack *limits.ConnTracker,
	ipLimiter *limits.KeyedLimiter,
	auditHook func(model.ListenerGrant, string, bool) error,
	lim model.Limits,
	reg *metrics.Registry,
	logger *slog.Logger,
) *dnsTCPMux {
	ctx, cancel := context.WithCancel(parentCtx)
	m := &dnsTCPMux{
		key: key,
		ln:  ln,
		handler: &dnsHandler{
			zones:     newDNSZoneTable(),
			reasm:     reasm,
			sessions:  sessions,
			ipLimiter: ipLimiter,
			auditHook: auditHook,
			lim:       lim,
			metrics:   reg,
			logger:    logger.With("component", "dns_tcp_mux", "bind", fmt.Sprintf("%s:%d", key.BindAddr, key.Port)),
		},
		connTrack: connTrack,
		ctx:       ctx,
		cancel:    cancel,
		conns:     make(map[net.Conn]struct{}),
	}
	m.wg.Add(1)
	go m.acceptLoop()
	return m
}

func (m *dnsTCPMux) acceptLoop() {
	defer m.wg.Done()
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			select {
			case <-m.ctx.Done():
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
		if !m.handler.ipLimiter.AllowIP(remoteIP) {
			m.handler.metrics.RateLimited.Add(1)
			m.handler.metrics.ConnectionsRejected.Add(1)
			_ = conn.Close()
			continue
		}
		if !m.connTrack.AcquireGlobal() {
			m.handler.metrics.ConnectionsRejected.Add(1)
			_ = conn.Close()
			continue
		}
		m.handler.metrics.ConnectionsAccepted.Add(1)
		m.handler.metrics.ConnectionsActive.Add(1)
		m.connsMu.Lock()
		m.conns[conn] = struct{}{}
		m.connsMu.Unlock()

		m.wg.Add(1)
		go m.handleConn(conn)
	}
}

func (m *dnsTCPMux) handleConn(conn net.Conn) {
	defer m.wg.Done()
	var boundListenerID, boundTenantID string
	defer func() {
		_ = conn.Close()
		m.connsMu.Lock()
		delete(m.conns, conn)
		m.connsMu.Unlock()
		if boundListenerID != "" || boundTenantID != "" {
			m.connTrack.ReleaseScoped(boundListenerID, boundTenantID)
		}
		m.connTrack.ReleaseGlobal()
		m.handler.metrics.ConnectionsActive.Add(-1)
	}()

	remoteIP := remoteAddrIP(conn.RemoteAddr())
	remoteAddr := conn.RemoteAddr().String()

	for {
		select {
		case <-m.ctx.Done():
			return
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(m.handler.lim.ReadTimeout))
		pkt, err := dnswire.ReadTCPDNS(conn, m.handler.lim.MaxDNSPacketBytes)
		if err != nil {
			if errors.Is(err, dnswire.ErrMalformedDNS) || errors.Is(err, dnswire.ErrPacketTooBig) {
				m.handler.metrics.MalformedInputs.Add(1)
			}
			return
		}
		quotaDenied := false
		resp, ok := m.handler.handlePacket(m.ctx, pkt, remoteIP, remoteAddr, true, func(grant model.ListenerGrant) bool {
			if boundListenerID == grant.ID && boundTenantID == grant.TenantID {
				return true
			}
			if boundListenerID != "" || boundTenantID != "" {
				m.connTrack.ReleaseScoped(boundListenerID, boundTenantID)
				boundListenerID = ""
				boundTenantID = ""
			}
			if !m.connTrack.AcquireScoped(grant.ID, grant.TenantID) {
				m.handler.metrics.ConnectionsRejected.Add(1)
				quotaDenied = true
				return false
			}
			boundListenerID = grant.ID
			boundTenantID = grant.TenantID
			return true
		})
		if ok && len(resp) > 0 {
			_ = conn.SetWriteDeadline(time.Now().Add(m.handler.lim.WriteTimeout))
			if err := dnswire.WriteTCPDNS(conn, resp); err != nil {
				return
			}
		}
		if quotaDenied {
			return
		}
	}
}

func (m *dnsTCPMux) Stop() {
	m.cancel()
	_ = m.ln.Close()
	m.connsMu.Lock()
	for c := range m.conns {
		_ = c.Close()
	}
	m.connsMu.Unlock()
	m.wg.Wait()
}
