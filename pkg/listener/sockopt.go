package listener

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

func listenConfigForIP(ip netip.Addr) net.ListenConfig {
	isV6 := ip.Is6() && !ip.Is4In6()
	return net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			ctrlErr := c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				if isV6 {
					// Enforce IPV6_V6ONLY=1 so :: and 0.0.0.0 govern IPv6 and IPv4 cleanly across OSes.
					if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); err != nil {
						sockErr = err
					}
				}
			})
			if ctrlErr != nil {
				return ctrlErr
			}
			return sockErr
		},
	}
}

func listenTCP(ctx context.Context, ip netip.Addr, port uint16) (net.Listener, uint16, error) {
	network := "tcp4"
	if ip.Is6() && !ip.Is4In6() {
		network = "tcp6"
	}
	addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
	lc := listenConfigForIP(ip)
	ln, err := lc.Listen(ctx, network, addr)
	if err != nil {
		return nil, 0, err
	}
	boundPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	return ln, boundPort, nil
}

func listenUDP(ctx context.Context, ip netip.Addr, port uint16) (net.PacketConn, uint16, error) {
	network := "udp4"
	if ip.Is6() && !ip.Is4In6() {
		network = "udp6"
	}
	addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
	lc := listenConfigForIP(ip)
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, 0, err
	}
	boundPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	return pc, boundPort, nil
}

func remoteAddrIP(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	switch v := addr.(type) {
	case *net.TCPAddr:
		if ap, ok := netip.AddrFromSlice(v.IP); ok {
			return ap.Unmap()
		}
	case *net.UDPAddr:
		if ap, ok := netip.AddrFromSlice(v.IP); ok {
			return ap.Unmap()
		}
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err == nil {
			if ip, err := netip.ParseAddr(host); err == nil {
				return ip.Unmap()
			}
		}
	}
	return netip.Addr{}
}
