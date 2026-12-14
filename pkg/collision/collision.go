package collision

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/paulchum/conduit/pkg/model"
)

type L4Proto string

const (
	L4TCP L4Proto = "tcp"
	L4UDP L4Proto = "udp"
)

type ServiceKind string

const (
	ServiceRawTCP ServiceKind = "raw_tcp"
	ServiceRawUDP ServiceKind = "raw_udp"
	ServiceHTTPS  ServiceKind = "https"
	ServiceHTTP   ServiceKind = "http"
	ServiceDNS    ServiceKind = "dns"
	ServiceQUIC   ServiceKind = "quic"
)

// Endpoint represents one concrete L4 socket reservation derived from a ListenerGrant.
// A dual-transport DNS listener produces two Endpoints (one UDP, one TCP).
type Endpoint struct {
	L4       L4Proto
	Service  ServiceKind
	Addr     netip.Addr
	Port     uint16
	Hostname string // Normalized hostname/zone, "*" for catch-all, "" for raw TCP/UDP
}

// SocketKey uniquely identifies an OS listening socket that may be multiplexed across
// compatible virtual-host listeners (HTTPS hostnames or DNS zones).
type SocketKey struct {
	L4       L4Proto
	Service  ServiceKind
	BindAddr string
	Port     uint16
}

func (e Endpoint) SocketKey() SocketKey {
	return SocketKey{
		L4:       e.L4,
		Service:  e.Service,
		BindAddr: e.Addr.String(),
		Port:     e.Port,
	}
}

// ValidateAndDecompose validates a grant's protocol/bind/port/hostname fields and returns
// the canonical L4 endpoints it claims.
func ValidateAndDecompose(proto model.Protocol, dnsTransport model.DNSTransport, bindAddr string, port uint16, hostname string) ([]Endpoint, string, string, model.DNSTransport, error) {
	if !proto.Valid() {
		return nil, "", "", "", fmt.Errorf("%w: unsupported protocol %q", model.ErrInvalidArgument, proto)
	}
	ip, err := model.NormalizeAddr(bindAddr)
	if err != nil {
		return nil, "", "", "", err
	}
	normHost, err := model.NormalizeHostname(hostname)
	if err != nil {
		return nil, "", "", "", err
	}

	switch proto {
	case model.ProtocolTCP:
		if normHost != "" {
			return nil, "", "", "", fmt.Errorf("%w: raw tcp listener cannot specify hostname", model.ErrInvalidArgument)
		}
		return []Endpoint{{L4: L4TCP, Service: ServiceRawTCP, Addr: ip, Port: port}}, ip.String(), "", "", nil

	case model.ProtocolUDP:
		if normHost != "" {
			return nil, "", "", "", fmt.Errorf("%w: raw udp listener cannot specify hostname", model.ErrInvalidArgument)
		}
		return []Endpoint{{L4: L4UDP, Service: ServiceRawUDP, Addr: ip, Port: port}}, ip.String(), "", "", nil

	case model.ProtocolHTTPS:
		if normHost == "" {
			normHost = "*"
		}
		return []Endpoint{{L4: L4TCP, Service: ServiceHTTPS, Addr: ip, Port: port, Hostname: normHost}}, ip.String(), normHost, "", nil

	case model.ProtocolHTTP:
		if !ip.IsLoopback() {
			return nil, "", "", "", fmt.Errorf("%w: plaintext http listener must bind loopback only (got %s)", model.ErrForbidden, ip.String())
		}
		if normHost == "" {
			normHost = "*"
		}
		return []Endpoint{{L4: L4TCP, Service: ServiceHTTP, Addr: ip, Port: port, Hostname: normHost}}, ip.String(), normHost, "", nil

	case model.ProtocolQUIC:
		if normHost == "" {
			normHost = "*"
		}
		return []Endpoint{{L4: L4UDP, Service: ServiceQUIC, Addr: ip, Port: port, Hostname: normHost}}, ip.String(), normHost, "", nil

	case model.ProtocolDNS:
		if dnsTransport == "" {
			dnsTransport = model.DNSTransportBoth
		}
		if !dnsTransport.Valid() {
			return nil, "", "", "", fmt.Errorf("%w: invalid dns_transport %q", model.ErrInvalidArgument, dnsTransport)
		}
		if normHost == "" {
			normHost = "*"
		}
		var eps []Endpoint
		if dnsTransport == model.DNSTransportUDP || dnsTransport == model.DNSTransportBoth {
			eps = append(eps, Endpoint{L4: L4UDP, Service: ServiceDNS, Addr: ip, Port: port, Hostname: normHost})
		}
		if dnsTransport == model.DNSTransportTCP || dnsTransport == model.DNSTransportBoth {
			eps = append(eps, Endpoint{L4: L4TCP, Service: ServiceDNS, Addr: ip, Port: port, Hostname: normHost})
		}
		return eps, ip.String(), normHost, dnsTransport, nil
	default:
		return nil, "", "", "", fmt.Errorf("%w: unsupported protocol %q", model.ErrInvalidArgument, proto)
	}
}

// DecomposeGrant derives endpoints from an already-validated ListenerGrant.
func DecomposeGrant(g model.ListenerGrant) ([]Endpoint, error) {
	eps, _, _, _, err := ValidateAndDecompose(g.Protocol, g.DNSTransport, g.BindAddr, g.Port, g.Hostname)
	return eps, err
}

// AddrsOverlap reports whether two canonical bind addresses conflict on the same L4 port.
// IPv6 sockets use IPV6_V6ONLY=1 so IPv4 (0.0.0.0) and IPv6 (::) wildcards govern their
// respective address families cleanly and deterministically across macOS and Linux.
func AddrsOverlap(a, b netip.Addr) bool {
	a = a.Unmap()
	b = b.Unmap()
	if a.Is4() != b.Is4() {
		return false
	}
	if a == b {
		return true
	}
	return a.IsUnspecified() || b.IsUnspecified()
}

// HTTPSHostnamesCollide reports whether two normalized HTTPS hostname patterns have a
// non-empty intersection under RFC 6125 single-label wildcard semantics.
// Catch-all "*" collides with every hostname to prevent tenant shadowing.
func HTTPSHostnamesCollide(a, b string) bool {
	if a == "" {
		a = "*"
	}
	if b == "" {
		b = "*"
	}
	if a == "*" || b == "*" {
		return true
	}
	if a == b {
		return true
	}
	aWild := strings.HasPrefix(a, "*.")
	bWild := strings.HasPrefix(b, "*.")
	if aWild && bWild {
		// *.example.test vs *.example.test already matched by a == b.
		return false
	}
	if aWild {
		return matchSingleLabelWildcard(a, b)
	}
	if bWild {
		return matchSingleLabelWildcard(b, a)
	}
	return false
}

// MatchHTTPSHostname reports whether a concrete SNI/Host value matches a listener pattern.
func MatchHTTPSHostname(pattern, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if pattern == "" || pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		return matchSingleLabelWildcard(pattern, host)
	}
	return pattern == host
}

func matchSingleLabelWildcard(pattern, host string) bool {
	// pattern is "*.suffix"
	suffix := pattern[1:] // ".suffix"
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	prefix := host[:len(host)-len(suffix)]
	return len(prefix) > 0 && !strings.Contains(prefix, ".")
}

// DNSZonesCollide reports whether two DNS zones overlap in the DNS hierarchy.
// Because a DNS listener owns its zone apex and all descendant query labels,
// any ancestor/descendant relationship or wildcard catch-all collides.
func DNSZonesCollide(a, b string) bool {
	if a == "" || a == "*" || b == "" || b == "*" {
		return true
	}
	za := strings.TrimPrefix(a, "*.")
	zb := strings.TrimPrefix(b, "*.")
	if za == zb {
		return true
	}
	if strings.HasSuffix(za, "."+zb) || strings.HasSuffix(zb, "."+za) {
		return true
	}
	return false
}

// MatchDNSZone reports whether a queried QNAME belongs to a listener's DNS zone pattern.
func MatchDNSZone(zonePattern, qname string) bool {
	q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if zonePattern == "" || zonePattern == "*" {
		return true
	}
	if strings.HasPrefix(zonePattern, "*.") {
		base := zonePattern[2:]
		return strings.HasSuffix(q, "."+base)
	}
	return q == zonePattern || strings.HasSuffix(q, "."+zonePattern)
}

// EndpointsCollide defines the exact symmetric collision relation between two L4 endpoints.
func EndpointsCollide(a, b Endpoint) bool {
	if a.L4 != b.L4 {
		return false
	}
	if a.Port != b.Port {
		return false
	}
	if !AddrsOverlap(a.Addr, b.Addr) {
		return false
	}
	// If bind addresses overlap but are NOT identical (e.g., 0.0.0.0 vs 127.0.0.1),
	// two distinct OS sockets cannot coexist on the same (L4, Port) regardless of service/hostname.
	if a.Addr != b.Addr {
		return true
	}
	// Identical (L4, Addr, Port): multiplexing is only possible when both use the SAME
	// multiplexable service kind (HTTPS or DNS) AND their hostnames/zones are disjoint.
	if a.Service != b.Service {
		return true
	}
	switch a.Service {
	case ServiceRawTCP, ServiceRawUDP:
		return true
	case ServiceHTTPS, ServiceHTTP, ServiceQUIC:
		return HTTPSHostnamesCollide(a.Hostname, b.Hostname)
	case ServiceDNS:
		return DNSZonesCollide(a.Hostname, b.Hostname)
	default:
		return true
	}
}

// GrantsCollide reports whether two ListenerGrants collide on any L4 endpoint.
// In multi-node HA clusters, grants owned by distinct non-empty OwnerNodeIDs reside on
// separate physical/network nodes and do not collide across hosts.
func GrantsCollide(a, b model.ListenerGrant) (bool, string) {
	if a.OwnerNodeID != "" && b.OwnerNodeID != "" && a.OwnerNodeID != b.OwnerNodeID {
		return false, ""
	}
	epsA, errA := DecomposeGrant(a)
	epsB, errB := DecomposeGrant(b)
	if errA != nil || errB != nil {
		return true, "invalid listener grant specification"
	}
	for _, ea := range epsA {
		for _, eb := range epsB {
			if EndpointsCollide(ea, eb) {
				return true, fmt.Sprintf("conflict on %s %s:%d (service=%s host=%q vs %s:%d service=%s host=%q)",
					ea.L4, ea.Addr, ea.Port, ea.Service, ea.Hostname,
					eb.Addr, eb.Port, eb.Service, eb.Hostname)
			}
		}
	}
	return false, ""
}
