package collision

import (
	"testing"

	"github.com/paulchum/conduit/pkg/model"
)

func TestCollisionMatrix(t *testing.T) {
	cases := []struct {
		name    string
		a       model.ListenerGrant
		b       model.ListenerGrant
		collide bool
	}{
		{
			name:    "identical tcp",
			a:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 9000},
			b:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 9000},
			collide: true,
		},
		{
			name:    "tcp vs udp same port 53 allowed",
			a:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 53},
			b:       model.ListenerGrant{Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 53},
			collide: false,
		},
		{
			name:    "wildcard v4 vs specific v4 collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "0.0.0.0", Port: 9000},
			b:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 9000},
			collide: true,
		},
		{
			name:    "wildcard v6 vs specific v6 collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "::", Port: 9000},
			b:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "::1", Port: 9000},
			collide: true,
		},
		{
			name:    "v4 wildcard vs v6 wildcard disjoint under IPV6_V6ONLY",
			a:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "0.0.0.0", Port: 9000},
			b:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "::", Port: 9000},
			collide: false,
		},
		{
			name:    "https disjoint hostnames same addr/port allowed",
			a:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "alpha.example.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "beta.example.test"},
			collide: false,
		},
		{
			name:    "https disjoint hostnames wildcard bind vs specific bind collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "0.0.0.0", Port: 8443, Hostname: "alpha.example.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "beta.example.test"},
			collide: true,
		},
		{
			name:    "https wildcard vs matching host collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "*.example.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "api.example.test"},
			collide: true,
		},
		{
			name:    "https wildcard vs multi-level host allowed per RFC 6125",
			a:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "*.example.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "a.b.example.test"},
			collide: false,
		},
		{
			name:    "https catch-all collides with exact",
			a:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "*"},
			b:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "api.example.test"},
			collide: true,
		},
		{
			name:    "https vs raw tcp collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 8443, Hostname: "api.example.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 8443},
			collide: true,
		},
		{
			name:    "dns udp vs dns tcp on port 53 allowed",
			a:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportUDP, BindAddr: "127.0.0.1", Port: 53, Hostname: "zone.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportTCP, BindAddr: "127.0.0.1", Port: 53, Hostname: "zone.test"},
			collide: false,
		},
		{
			name:    "dns both vs raw tcp on port 53 collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 53, Hostname: "zone.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 53},
			collide: true,
		},
		{
			name:    "dns both vs raw udp on port 53 collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 53, Hostname: "zone.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 53},
			collide: true,
		},
		{
			name:    "dns disjoint zones on port 53 allowed",
			a:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 53, Hostname: "t1.example.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 53, Hostname: "t2.example.test"},
			collide: false,
		},
		{
			name:    "dns ancestor vs descendant zone collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 53, Hostname: "example.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 53, Hostname: "sub.example.test"},
			collide: true,
		},
		{
			name:    "dns wildcard vs descendant zone collides",
			a:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 53, Hostname: "*.example.test"},
			b:       model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 53, Hostname: "a.b.example.test"},
			collide: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ab, reasonAB := GrantsCollide(tc.a, tc.b)
			ba, reasonBA := GrantsCollide(tc.b, tc.a)
			if ab != ba {
				t.Fatalf("asymmetric collision: A vs B = %v (%s), B vs A = %v (%s)", ab, reasonAB, ba, reasonBA)
			}
			if ab != tc.collide {
				t.Fatalf("expected collide=%v, got %v (reason=%q)", tc.collide, ab, reasonAB)
			}
		})
	}
}
