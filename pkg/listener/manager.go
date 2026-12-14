package listener

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"

	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/dnswire"
	"github.com/paulchum/conduit/pkg/limits"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/session"
	"github.com/paulchum/conduit/pkg/storage"
)

// Manager owns all live callback listeners (TCP, UDP, HTTPS muxes, loopback HTTP muxes, DNS UDP/TCP muxes)
// and guarantees zero disruption to unrelated listeners during runtime create/delete/expiry/recovery.
type Manager struct {
	store        storage.StateStore
	sessions     *session.Manager
	connTrack    *limits.ConnTracker
	ipLimiter    *limits.KeyedLimiter
	polls        *httpsPollTracker
	dnsReasm     *dnswire.Reassembler
	udpReasm     *protocol.UDPReassembler
	externalCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	auditHook    func(model.ListenerGrant, string, bool) error
	lim          model.Limits
	metrics      *metrics.Registry
	logger       *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.Mutex
	tcpActive   map[string]*tcpListener
	udpActive   map[string]*udpListener
	httpsMuxes  map[collision.SocketKey]*httpsMux
	httpMuxes   map[collision.SocketKey]*httpMux
	dnsUDPMuxes map[collision.SocketKey]*dnsUDPMux
	dnsTCPMuxes map[collision.SocketKey]*dnsTCPMux
	quicMuxes   map[collision.SocketKey]*quicMux
	boundGrants map[string]model.ListenerGrant
}

func NewManager(
	store storage.StateStore,
	sessions *session.Manager,
	cfg model.Config,
	reg *metrics.Registry,
	logger *slog.Logger,
) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	lim := cfg.Limits
	return &Manager{
		store:        store,
		sessions:     sessions,
		connTrack:    limits.NewConnTracker(lim.MaxTotalConnections, lim.MaxConnectionsPerListener, lim.MaxConnectionsPerTenant),
		ipLimiter:    limits.NewKeyedLimiter(lim.PerIPRatePerSec, lim.PerIPBurst, lim.MaxTrackedSourceIPs, cfg.NowFunc),
		polls:        newHTTPSPollTracker(lim.MaxConcurrentHTTPSPollsTotal, lim.MaxConcurrentHTTPSPollsPerTenant, reg),
		dnsReasm:     dnswire.NewReassembler(lim.MaxDNSReassemblyEntries, lim.MaxDNSReassemblyBytes, lim.MaxFrameBytes, lim.DNSReassemblyTTL, cfg.NowFunc),
		udpReasm:     protocol.NewUDPReassembler(lim.MaxUDPReassemblyEntries, lim.MaxUDPReassemblyBytes, lim.MaxFrameBytes, lim.UDPReassemblyTTL, cfg.NowFunc),
		externalCert: cfg.ExternalGetCertificate,
		auditHook:    cfg.CallbackAuditHook,
		lim:          lim,
		metrics:      reg,
		logger:       logger.With("component", "listener_mgr"),
		ctx:          ctx,
		cancel:       cancel,
		tcpActive:    make(map[string]*tcpListener),
		udpActive:    make(map[string]*udpListener),
		httpsMuxes:   make(map[collision.SocketKey]*httpsMux),
		httpMuxes:    make(map[collision.SocketKey]*httpMux),
		dnsUDPMuxes:  make(map[collision.SocketKey]*dnsUDPMux),
		dnsTCPMuxes:  make(map[collision.SocketKey]*dnsTCPMux),
		quicMuxes:    make(map[collision.SocketKey]*quicMux),
		boundGrants:  make(map[string]model.ListenerGrant),
	}
}

// CreateListener atomically validates, reserves, binds/attaches real OS socket(s),
// and durably commits a listener grant without disrupting any unrelated listeners or sessions.
func (m *Manager) CreateListener(req model.CreateListenerRequest, actor string) (model.ListenerGrant, error) {
	res, err := m.store.ReserveListener(req, actor)
	if err != nil {
		return model.ListenerGrant{}, err
	}
	grant := res.Grant

	var tlsCert tls.Certificate
	var useExtCert bool
	if grant.Protocol == model.ProtocolHTTPS || grant.Protocol == model.ProtocolQUIC {
		tlsCert, useExtCert, err = loadOrGenerateCert(&grant, m.externalCert != nil)
		if err != nil {
			m.store.AbortReservation(res)
			return model.ListenerGrant{}, fmt.Errorf("%w: tls certificate: %v", model.ErrInvalidArgument, err)
		}
	}

	if err := m.bindGrant(&grant, tlsCert, useExtCert); err != nil {
		m.store.AbortReservation(res)
		m.metrics.ListenerBindErrors.Add(1)
		m.store.AppendAudit(grant.TenantID, actor, "listener.bind", "listener", grant.ID, "error", err.Error(), "", map[string]string{
			"protocol": string(grant.Protocol),
			"bind":     fmt.Sprintf("%s:%d", grant.BindAddr, grant.Port),
		})
		return model.ListenerGrant{}, fmt.Errorf("%w: %v", model.ErrBindFailed, err)
	}

	committed, err := m.store.CommitListener(res, grant, actor)
	if err != nil {
		m.unbindGrant(grant)
		return model.ListenerGrant{}, err
	}

	m.metrics.ListenersCreated.Add(1)
	m.updateActiveGauges()
	m.logger.Info("listener created",
		"listener_id", committed.ID,
		"tenant_id", committed.TenantID,
		"protocol", committed.Protocol,
		"dns_transport", committed.DNSTransport,
		"bind", fmt.Sprintf("%s:%d", committed.BindAddr, committed.Port),
		"hostname", committed.Hostname,
	)
	return committed, nil
}

// DeleteListener durably deletes a listener, unbinds its route/socket cleanly, and disconnects
// live connections bound to it while leaving all unrelated listeners and sibling virtual hosts intact.
func (m *Manager) DeleteListener(tenantID, listenerID, actor string) error {
	grant, err := m.store.DeleteListener(tenantID, listenerID, actor)
	if err != nil {
		return err
	}
	m.unbindGrant(grant)
	m.sessions.DisconnectListenerSessions(listenerID)
	m.metrics.ListenersDeleted.Add(1)
	m.updateActiveGauges()
	m.logger.Info("listener deleted", "listener_id", listenerID, "tenant_id", grant.TenantID)
	return nil
}

// UnbindListenerLocal unbinds a locally bound listener and disconnects its local sessions
// when notified of a remote delete or lease expiry in a clustered deployment.
func (m *Manager) UnbindListenerLocal(listenerID string) {
	m.mu.Lock()
	g, ok := m.boundGrants[listenerID]
	m.mu.Unlock()
	if !ok {
		return
	}
	m.unbindGrant(g)
	m.sessions.DisconnectListenerSessions(listenerID)
	m.updateActiveGauges()
}

// DisableTenantListeners unbinds all active listeners belonging to a disabled tenant.
func (m *Manager) DisableTenantListeners(tenantID string) {
	grants := m.store.ListListeners(tenantID, false)
	for _, g := range grants {
		m.unbindGrant(g)
		m.sessions.DisconnectListenerSessions(g.ID)
	}
	m.updateActiveGauges()
}

// ReapExpiredListeners expires leased listeners whose deadline passed and unbinds them cleanly.
func (m *Manager) ReapExpiredListeners() int {
	expired := m.store.ExpireListeners()
	for _, g := range expired {
		m.unbindGrant(g)
		m.sessions.DisconnectListenerSessions(g.ID)
		m.logger.Info("listener lease expired", "listener_id", g.ID, "tenant_id", g.TenantID)
	}
	if len(expired) > 0 {
		m.updateActiveGauges()
	}
	return len(expired)
}

// RecoverDegradedListener attempts to re-bind a degraded listener at runtime without restarting the server.
func (m *Manager) RecoverDegradedListener(tenantID, listenerID, actor string) (model.ListenerGrant, error) {
	g, ok := m.store.GetListener(tenantID, listenerID)
	if !ok {
		return model.ListenerGrant{}, model.ErrNotFound
	}
	if g.State != model.ListenerDegraded {
		if g.State == model.ListenerActive {
			return g, nil
		}
		return model.ListenerGrant{}, fmt.Errorf("%w: listener state is %s", model.ErrInvalidArgument, g.State)
	}
	var tlsCert tls.Certificate
	var useExtCert bool
	var err error
	if g.Protocol == model.ProtocolHTTPS || g.Protocol == model.ProtocolQUIC {
		tlsCert, useExtCert, err = loadOrGenerateCert(&g, m.externalCert != nil)
	}
	if err == nil {
		err = m.bindGrant(&g, tlsCert, useExtCert)
	}
	if err != nil {
		m.metrics.ListenerBindErrors.Add(1)
		_ = m.store.UpdateListenerState(g.ID, model.ListenerDegraded, err.Error())
		m.store.AppendAudit(g.TenantID, actor, "listener.recover", "listener", g.ID, "error", err.Error(), "", nil)
		return model.ListenerGrant{}, fmt.Errorf("%w: %v", model.ErrBindFailed, err)
	}
	if err := m.store.UpdateListenerState(g.ID, model.ListenerActive, ""); err != nil {
		m.unbindGrant(g)
		return model.ListenerGrant{}, err
	}
	m.metrics.DegradedListenersRecovered.Add(1)
	m.updateActiveGauges()
	m.store.AppendAudit(g.TenantID, actor, "listener.recover", "listener", g.ID, "ok", "", "", nil)
	updated, _ := m.store.GetListener(tenantID, listenerID)
	return updated, nil
}

// EmbedHTTPHandler returns an in-process http.Handler that dispatches CWP/2 exchanges for a specific
// listener (HTTPS or HTTP), honoring WithVerifiedPeerIP(ctx, ip) or TrustedProxyCIDRs.
func (m *Manager) EmbedHTTPHandler(listenerID string) (http.Handler, error) {
	g, ok := m.store.GetListener("", listenerID)
	if !ok {
		return nil, model.ErrNotFound
	}
	if g.Protocol != model.ProtocolHTTPS && g.Protocol != model.ProtocolHTTP {
		return nil, fmt.Errorf("%w: EmbedHTTPHandler requires https or http listener", model.ErrInvalidArgument)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		live, exists := m.store.GetListener("", listenerID)
		if !exists {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		serveHTTPExchange(w, r, live, m.sessions, m.ipLimiter, m.polls, m.auditHook, m.lim, m.metrics)
	}), nil
}

// RecoverActiveListeners re-binds all active durable listener grants after a server restart.
// Individual bind failures degrade only that listener without disrupting healthy listeners.
func (m *Manager) RecoverActiveListeners() (recovered int, degraded int) {
	_ = m.store.ExpireListeners()

	grants := m.store.ListListeners("", false)
	localNode := m.store.NodeID()
	for _, g := range grants {
		if g.OwnerNodeID != "" && localNode != "" && g.OwnerNodeID != localNode {
			continue
		}
		m.mu.Lock()
		_, alreadyBound := m.boundGrants[g.ID]
		m.mu.Unlock()
		if alreadyBound {
			continue
		}
		if tenant, ok := m.store.GetTenant(g.TenantID); !ok || tenant.Disabled {
			continue
		}
		var tlsCert tls.Certificate
		var useExtCert bool
		var err error
		if g.Protocol == model.ProtocolHTTPS || g.Protocol == model.ProtocolQUIC {
			tlsCert, useExtCert, err = loadOrGenerateCert(&g, m.externalCert != nil)
		}
		if err == nil {
			err = m.bindGrant(&g, tlsCert, useExtCert)
		}
		if err != nil {
			degraded++
			m.metrics.ListenerBindErrors.Add(1)
			_ = m.store.UpdateListenerState(g.ID, model.ListenerDegraded, err.Error())
			m.store.AppendAudit(g.TenantID, "system:recovery", "listener.recover", "listener", g.ID, "error", err.Error(), "", nil)
			m.logger.Error("listener recovery bind failed; marked degraded", "listener_id", g.ID, "err", err)
			continue
		}
		if g.State == model.ListenerDegraded {
			_ = m.store.UpdateListenerState(g.ID, model.ListenerActive, "")
		}
		recovered++
	}
	m.updateActiveGauges()
	return recovered, degraded
}

func (m *Manager) bindGrant(grant *model.ListenerGrant, tlsCert tls.Certificate, useExtCert bool) error {
	ip, err := netip.ParseAddr(grant.BindAddr)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	switch grant.Protocol {
	case model.ProtocolTCP:
		ln, port, err := listenTCP(m.ctx, ip, grant.Port)
		if err != nil {
			return err
		}
		grant.Port = port
		m.tcpActive[grant.ID] = newTCPListener(m.ctx, *grant, ln, m.sessions, m.connTrack, m.ipLimiter, m.auditHook, m.lim, m.metrics, m.logger)
		m.boundGrants[grant.ID] = *grant
		return nil

	case model.ProtocolUDP:
		pc, port, err := listenUDP(m.ctx, ip, grant.Port)
		if err != nil {
			return err
		}
		grant.Port = port
		m.udpActive[grant.ID] = newUDPListener(m.ctx, *grant, pc, m.sessions, m.ipLimiter, m.udpReasm, m.auditHook, m.lim, m.metrics, m.logger)
		m.boundGrants[grant.ID] = *grant
		return nil

	case model.ProtocolHTTPS:
		if grant.Port > 0 {
			skey := collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceHTTPS, BindAddr: grant.BindAddr, Port: grant.Port}
			if mux, exists := m.httpsMuxes[skey]; exists {
				mux.AddRoute(*grant, tlsCert, useExtCert)
				m.boundGrants[grant.ID] = *grant
				return nil
			}
		}
		ln, port, err := listenTCP(m.ctx, ip, grant.Port)
		if err != nil {
			return err
		}
		grant.Port = port
		skey := collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceHTTPS, BindAddr: grant.BindAddr, Port: port}
		mux := newHTTPSMux(skey, ln, m.sessions, m.connTrack, m.ipLimiter, m.polls, m.externalCert, m.auditHook, m.lim, m.metrics, m.logger)
		mux.AddRoute(*grant, tlsCert, useExtCert)
		m.httpsMuxes[skey] = mux
		m.boundGrants[grant.ID] = *grant
		return nil

	case model.ProtocolHTTP:
		if !ip.IsLoopback() {
			return fmt.Errorf("%w: protocol http must bind loopback only", model.ErrForbidden)
		}
		if grant.Port > 0 {
			skey := collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceHTTP, BindAddr: grant.BindAddr, Port: grant.Port}
			if mux, exists := m.httpMuxes[skey]; exists {
				mux.AddRoute(*grant)
				m.boundGrants[grant.ID] = *grant
				return nil
			}
		}
		ln, port, err := listenTCP(m.ctx, ip, grant.Port)
		if err != nil {
			return err
		}
		grant.Port = port
		skey := collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceHTTP, BindAddr: grant.BindAddr, Port: port}
		mux := newHTTPMux(skey, ln, m.sessions, m.connTrack, m.ipLimiter, m.polls, m.auditHook, m.lim, m.metrics, m.logger)
		mux.AddRoute(*grant)
		m.httpMuxes[skey] = mux
		m.boundGrants[grant.ID] = *grant
		return nil

	case model.ProtocolQUIC:
		if grant.Port > 0 {
			skey := collision.SocketKey{L4: collision.L4UDP, Service: collision.ServiceQUIC, BindAddr: grant.BindAddr, Port: grant.Port}
			if mux, exists := m.quicMuxes[skey]; exists {
				mux.AddRoute(*grant, tlsCert, useExtCert)
				m.boundGrants[grant.ID] = *grant
				return nil
			}
		}
		pc, port, err := listenUDP(m.ctx, ip, grant.Port)
		if err != nil {
			return err
		}
		grant.Port = port
		skey := collision.SocketKey{L4: collision.L4UDP, Service: collision.ServiceQUIC, BindAddr: grant.BindAddr, Port: port}
		mux, err := newQUICMux(m.ctx, skey, pc, m.sessions, m.connTrack, m.ipLimiter, m.externalCert, m.auditHook, m.lim, m.metrics, m.logger)
		if err != nil {
			_ = pc.Close()
			return err
		}
		mux.AddRoute(*grant, tlsCert, useExtCert)
		m.quicMuxes[skey] = mux
		m.boundGrants[grant.ID] = *grant
		return nil

	case model.ProtocolDNS:
		return m.bindDNSLocked(grant, ip)

	default:
		return fmt.Errorf("%w: unsupported protocol %q", model.ErrInvalidArgument, grant.Protocol)
	}
}

func (m *Manager) bindDNSLocked(grant *model.ListenerGrant, ip netip.Addr) error {
	wantUDP := grant.DNSTransport == model.DNSTransportUDP || grant.DNSTransport == model.DNSTransportBoth
	wantTCP := grant.DNSTransport == model.DNSTransportTCP || grant.DNSTransport == model.DNSTransportBoth

	var createdUDP *dnsUDPMux
	var createdTCP *dnsTCPMux
	var udpKey, tcpKey collision.SocketKey

	if grant.Port == 0 && wantUDP && wantTCP {
		var boundPC net.PacketConn
		var boundLN net.Listener
		var chosenPort uint16
		var lastErr error
		for attempt := 0; attempt < 8; attempt++ {
			pc, p, err := listenUDP(m.ctx, ip, 0)
			if err != nil {
				return err
			}
			ln, _, err := listenTCP(m.ctx, ip, p)
			if err == nil {
				boundPC = pc
				boundLN = ln
				chosenPort = p
				break
			}
			_ = pc.Close()
			lastErr = err
		}
		if boundPC == nil || boundLN == nil {
			return fmt.Errorf("failed to allocate paired UDP+TCP ephemeral port: %w", lastErr)
		}
		grant.Port = chosenPort
		udpKey = collision.SocketKey{L4: collision.L4UDP, Service: collision.ServiceDNS, BindAddr: grant.BindAddr, Port: chosenPort}
		tcpKey = collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceDNS, BindAddr: grant.BindAddr, Port: chosenPort}
		createdUDP = newDNSUDPMux(m.ctx, udpKey, boundPC, m.dnsReasm, m.sessions, m.ipLimiter, m.auditHook, m.lim, m.metrics, m.logger)
		createdTCP = newDNSTCPMux(m.ctx, tcpKey, boundLN, m.dnsReasm, m.sessions, m.connTrack, m.ipLimiter, m.auditHook, m.lim, m.metrics, m.logger)
		createdUDP.handler.zones.Add(*grant)
		createdTCP.handler.zones.Add(*grant)
		m.dnsUDPMuxes[udpKey] = createdUDP
		m.dnsTCPMuxes[tcpKey] = createdTCP
		m.boundGrants[grant.ID] = *grant
		return nil
	}

	var attachedUDP *dnsUDPMux
	var attachedTCP *dnsTCPMux

	if wantUDP {
		udpKey = collision.SocketKey{L4: collision.L4UDP, Service: collision.ServiceDNS, BindAddr: grant.BindAddr, Port: grant.Port}
		if grant.Port > 0 {
			if existing, ok := m.dnsUDPMuxes[udpKey]; ok {
				attachedUDP = existing
			}
		}
		if attachedUDP == nil {
			pc, port, err := listenUDP(m.ctx, ip, grant.Port)
			if err != nil {
				return err
			}
			grant.Port = port
			udpKey.Port = port
			createdUDP = newDNSUDPMux(m.ctx, udpKey, pc, m.dnsReasm, m.sessions, m.ipLimiter, m.auditHook, m.lim, m.metrics, m.logger)
			attachedUDP = createdUDP
		}
	}

	if wantTCP {
		tcpKey = collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceDNS, BindAddr: grant.BindAddr, Port: grant.Port}
		if grant.Port > 0 {
			if existing, ok := m.dnsTCPMuxes[tcpKey]; ok {
				attachedTCP = existing
			}
		}
		if attachedTCP == nil {
			ln, port, err := listenTCP(m.ctx, ip, grant.Port)
			if err != nil {
				if createdUDP != nil {
					createdUDP.Stop()
				}
				return err
			}
			grant.Port = port
			tcpKey.Port = port
			createdTCP = newDNSTCPMux(m.ctx, tcpKey, ln, m.dnsReasm, m.sessions, m.connTrack, m.ipLimiter, m.auditHook, m.lim, m.metrics, m.logger)
			attachedTCP = createdTCP
		}
	}

	if attachedUDP != nil {
		attachedUDP.handler.zones.Add(*grant)
		if createdUDP != nil {
			m.dnsUDPMuxes[udpKey] = createdUDP
		}
	}
	if attachedTCP != nil {
		attachedTCP.handler.zones.Add(*grant)
		if createdTCP != nil {
			m.dnsTCPMuxes[tcpKey] = createdTCP
		}
	}
	m.boundGrants[grant.ID] = *grant
	return nil
}

func (m *Manager) unbindGrant(grant model.ListenerGrant) {
	var stopTCP *tcpListener
	var stopUDP *udpListener
	var stopHTTPS *httpsMux
	var stopHTTP *httpMux
	var stopDNSUDP *dnsUDPMux
	var stopDNSTCP *dnsTCPMux
	var stopQUIC *quicMux

	m.mu.Lock()
	bound, ok := m.boundGrants[grant.ID]
	if ok {
		grant = bound
		delete(m.boundGrants, grant.ID)
	}
	switch grant.Protocol {
	case model.ProtocolTCP:
		if t, exists := m.tcpActive[grant.ID]; exists {
			delete(m.tcpActive, grant.ID)
			stopTCP = t
		}
	case model.ProtocolUDP:
		if u, exists := m.udpActive[grant.ID]; exists {
			delete(m.udpActive, grant.ID)
			stopUDP = u
		}
	case model.ProtocolHTTPS:
		skey := collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceHTTPS, BindAddr: grant.BindAddr, Port: grant.Port}
		if mux, exists := m.httpsMuxes[skey]; exists {
			if mux.RemoveRoute(grant.ID) == 0 {
				delete(m.httpsMuxes, skey)
				stopHTTPS = mux
			}
		}
	case model.ProtocolHTTP:
		skey := collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceHTTP, BindAddr: grant.BindAddr, Port: grant.Port}
		if mux, exists := m.httpMuxes[skey]; exists {
			if mux.RemoveRoute(grant.ID) == 0 {
				delete(m.httpMuxes, skey)
				stopHTTP = mux
			}
		}
	case model.ProtocolQUIC:
		skey := collision.SocketKey{L4: collision.L4UDP, Service: collision.ServiceQUIC, BindAddr: grant.BindAddr, Port: grant.Port}
		if mux, exists := m.quicMuxes[skey]; exists {
			if mux.RemoveRoute(grant.ID) == 0 {
				delete(m.quicMuxes, skey)
				stopQUIC = mux
			}
		}
	case model.ProtocolDNS:
		udpKey := collision.SocketKey{L4: collision.L4UDP, Service: collision.ServiceDNS, BindAddr: grant.BindAddr, Port: grant.Port}
		if mux, exists := m.dnsUDPMuxes[udpKey]; exists {
			if mux.handler.zones.Remove(grant.ID) == 0 {
				delete(m.dnsUDPMuxes, udpKey)
				stopDNSUDP = mux
			}
		}
		tcpKey := collision.SocketKey{L4: collision.L4TCP, Service: collision.ServiceDNS, BindAddr: grant.BindAddr, Port: grant.Port}
		if mux, exists := m.dnsTCPMuxes[tcpKey]; exists {
			if mux.handler.zones.Remove(grant.ID) == 0 {
				delete(m.dnsTCPMuxes, tcpKey)
				stopDNSTCP = mux
			}
		}
	}
	m.mu.Unlock()

	if stopTCP != nil {
		stopTCP.Stop()
	}
	if stopUDP != nil {
		stopUDP.Stop()
	}
	if stopHTTPS != nil {
		stopHTTPS.Stop(context.Background())
	}
	if stopHTTP != nil {
		stopHTTP.Stop(context.Background())
	}
	if stopDNSUDP != nil {
		stopDNSUDP.Stop()
	}
	if stopDNSTCP != nil {
		stopDNSTCP.Stop()
	}
	if stopQUIC != nil {
		stopQUIC.Stop()
	}
}

func (m *Manager) updateActiveGauges() {
	m.mu.Lock()
	var nTCP, nUDP, nHTTPS, nHTTP, nDNS, nQUIC int64
	for _, g := range m.boundGrants {
		switch g.Protocol {
		case model.ProtocolTCP:
			nTCP++
		case model.ProtocolUDP:
			nUDP++
		case model.ProtocolHTTPS:
			nHTTPS++
		case model.ProtocolHTTP:
			nHTTP++
		case model.ProtocolDNS:
			nDNS++
		case model.ProtocolQUIC:
			nQUIC++
		}
	}
	m.mu.Unlock()
	m.metrics.ActiveListenersTCP.Store(nTCP)
	m.metrics.ActiveListenersUDP.Store(nUDP)
	m.metrics.ActiveListenersHTTP.Store(nHTTPS)
	m.metrics.ActiveListenersHTTPPlain.Store(nHTTP)
	m.metrics.ActiveListenersDNS.Store(nDNS)
	m.metrics.ActiveListenersQUIC.Store(nQUIC)
}

func (m *Manager) Shutdown(ctx context.Context) {
	m.cancel()
	m.mu.Lock()
	tcps := make([]*tcpListener, 0, len(m.tcpActive))
	for _, v := range m.tcpActive {
		tcps = append(tcps, v)
	}
	udps := make([]*udpListener, 0, len(m.udpActive))
	for _, v := range m.udpActive {
		udps = append(udps, v)
	}
	httpsList := make([]*httpsMux, 0, len(m.httpsMuxes))
	for _, v := range m.httpsMuxes {
		httpsList = append(httpsList, v)
	}
	httpList := make([]*httpMux, 0, len(m.httpMuxes))
	for _, v := range m.httpMuxes {
		httpList = append(httpList, v)
	}
	dnsUDPs := make([]*dnsUDPMux, 0, len(m.dnsUDPMuxes))
	for _, v := range m.dnsUDPMuxes {
		dnsUDPs = append(dnsUDPs, v)
	}
	dnsTCPs := make([]*dnsTCPMux, 0, len(m.dnsTCPMuxes))
	for _, v := range m.dnsTCPMuxes {
		dnsTCPs = append(dnsTCPs, v)
	}
	quics := make([]*quicMux, 0, len(m.quicMuxes))
	for _, v := range m.quicMuxes {
		quics = append(quics, v)
	}
	m.tcpActive = make(map[string]*tcpListener)
	m.udpActive = make(map[string]*udpListener)
	m.httpsMuxes = make(map[collision.SocketKey]*httpsMux)
	m.httpMuxes = make(map[collision.SocketKey]*httpMux)
	m.dnsUDPMuxes = make(map[collision.SocketKey]*dnsUDPMux)
	m.dnsTCPMuxes = make(map[collision.SocketKey]*dnsTCPMux)
	m.quicMuxes = make(map[collision.SocketKey]*quicMux)
	m.boundGrants = make(map[string]model.ListenerGrant)
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, v := range tcps {
		wg.Add(1)
		go func(x *tcpListener) { defer wg.Done(); x.Stop() }(v)
	}
	for _, v := range udps {
		wg.Add(1)
		go func(x *udpListener) { defer wg.Done(); x.Stop() }(v)
	}
	for _, v := range httpsList {
		wg.Add(1)
		go func(x *httpsMux) { defer wg.Done(); x.Stop(ctx) }(v)
	}
	for _, v := range httpList {
		wg.Add(1)
		go func(x *httpMux) { defer wg.Done(); x.Stop(ctx) }(v)
	}
	for _, v := range dnsUDPs {
		wg.Add(1)
		go func(x *dnsUDPMux) { defer wg.Done(); x.Stop() }(v)
	}
	for _, v := range dnsTCPs {
		wg.Add(1)
		go func(x *dnsTCPMux) { defer wg.Done(); x.Stop() }(v)
	}
	for _, v := range quics {
		wg.Add(1)
		go func(x *quicMux) { defer wg.Done(); x.Stop() }(v)
	}
	wg.Wait()
	m.updateActiveGauges()
}
