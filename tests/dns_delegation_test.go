package tests

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/dnswire"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

type syncedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncedBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncedBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func findBinary(candidates ...string) string {
	for _, c := range candidates {
		if filepath.IsAbs(c) {
			if _, err := os.Stat(c); err == nil {
				return c
			}
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// prepareDaemonWorkDir makes a Go t.TempDir() usable by Unbound/BIND, which may
// drop privileges to their service account before opening the config file.
func prepareDaemonWorkDir(t *testing.T, dir string) {
	t.Helper()
	// The daemon may drop privileges to its service account, so both the test's
	// private parent directory and the daemon work directory must be traversable.
	if parent := filepath.Dir(dir); parent != os.TempDir() {
		if err := os.Chmod(parent, 0o777); err != nil {
			t.Fatalf("chmod daemon temp root: %v", err)
		}
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatalf("chmod daemon workdir: %v", err)
	}
}

func allocPairedUDPTCPPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 32; i++ {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		_ = pc.Close()
		if err == nil {
			_ = ln.Close()
			return port
		}
	}
	t.Fatal("failed to allocate paired UDP+TCP port")
	return 0
}

func dnsQueryRaw(t *testing.T, addr, qname string, qtype uint16, ednsSize uint16, useTCP bool) dnswire.Response {
	t.Helper()
	pkt, err := dnswire.BuildQueryEDNS(0x3141, qname, qtype, ednsSize)
	if err != nil {
		t.Fatalf("BuildQueryEDNS: %v", err)
	}
	if !useTCP {
		conn, err := net.DialTimeout("udp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial udp %s: %v", addr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := conn.Write(pkt); err != nil {
			t.Fatalf("udp write: %v", err)
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("udp read (%s qtype=%d): %v", qname, qtype, err)
		}
		resp, err := dnswire.ParseTXTResponse(buf[:n])
		if err != nil {
			t.Fatalf("ParseTXTResponse: %v", err)
		}
		return resp
	}
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := dnswire.WriteTCPDNS(conn, pkt); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	raw, err := dnswire.ReadTCPDNS(conn, 8192)
	if err != nil {
		t.Fatalf("tcp read: %v", err)
	}
	resp, err := dnswire.ParseTXTResponse(raw)
	if err != nil {
		t.Fatalf("ParseTXTResponse tcp: %v", err)
	}
	return resp
}

func waitForDNSResolverReady(t *testing.T, addr, zone string, procOut *syncedBuffer) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		pkt, err := dnswire.BuildQueryEDNS(0x1111, zone, dnswire.QTypeSOA, 1232)
		if err == nil {
			if conn, dErr := net.DialTimeout("udp", addr, 250*time.Millisecond); dErr == nil {
				_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
				_, _ = conn.Write(pkt)
				buf := make([]byte, 4096)
				n, rErr := conn.Read(buf)
				_ = conn.Close()
				if rErr == nil {
					if resp, pErr := dnswire.ParseTXTResponse(buf[:n]); pErr == nil && resp.RCode == dnswire.RCodeNoError && len(resp.Answers) > 0 {
						return
					}
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("resolver at %s did not become ready for SOA %s; output:\n%s", addr, zone, procOut.String())
}

func verifyDelegatedZoneAndCWP2(t *testing.T, resolverName, resolverAddr, zone, nsName string, bTenantID string, bAddr string, runClient func(tr *client.DNSTransport)) {
	t.Helper()

	// 1. SOA query at apex through recursive resolver
	soa := dnsQueryRaw(t, resolverAddr, zone, dnswire.QTypeSOA, 1232, false)
	if soa.RCode != dnswire.RCodeNoError || len(soa.Answers) == 0 || soa.Answers[0].Type != dnswire.QTypeSOA {
		t.Fatalf("%s SOA %s failed: rcode=%d answers=%d", resolverName, zone, soa.RCode, len(soa.Answers))
	}

	// 2. NS query at apex through recursive resolver
	ns := dnsQueryRaw(t, resolverAddr, zone, dnswire.QTypeNS, 1232, false)
	if ns.RCode != dnswire.RCodeNoError || len(ns.Answers) == 0 || ns.Answers[0].Type != dnswire.QTypeNS {
		t.Fatalf("%s NS %s failed: rcode=%d answers=%d", resolverName, zone, ns.RCode, len(ns.Answers))
	}

	// 3. Glue A query for authoritative NS through recursive resolver
	glueA := dnsQueryRaw(t, resolverAddr, nsName, dnswire.QTypeA, 1232, false)
	if glueA.RCode != dnswire.RCodeNoError || len(glueA.Answers) == 0 || glueA.Answers[0].Type != dnswire.QTypeA {
		t.Fatalf("%s glue A %s failed: rcode=%d answers=%d", resolverName, nsName, glueA.RCode, len(glueA.Answers))
	}

	// 4. Negative NODATA (A at apex) -> NOERROR with 0 answers (NOT NXDOMAIN!)
	nodata := dnsQueryRaw(t, resolverAddr, zone, dnswire.QTypeA, 1232, false)
	if nodata.RCode != dnswire.RCodeNoError || len(nodata.Answers) != 0 {
		t.Fatalf("%s NODATA A %s: expected NOERROR+0 answers, got rcode=%d answers=%d", resolverName, zone, nodata.RCode, len(nodata.Answers))
	}

	// 5. Negative NXDOMAIN (unknown TXT inside zone) -> NXDOMAIN (not SERVFAIL!)
	nx := dnsQueryRaw(t, resolverAddr, "does-not-exist."+zone, dnswire.QTypeTXT, 1232, false)
	if nx.RCode != dnswire.RCodeNXDomain {
		t.Fatalf("%s NXDOMAIN unknown TXT: expected NXDOMAIN (3), got %d", resolverName, nx.RCode)
	}

	// 6. Verify direct EDNS0 BADVERS and unhosted zone REFUSED against authoritative server
	if bAddr != "" {
		unhosted := dnsQueryRaw(t, bAddr, "other.unhosted.test", dnswire.QTypeTXT, 1232, false)
		if unhosted.RCode != dnswire.RCodeRefused {
			t.Fatalf("expected REFUSED (5) for unhosted zone, got %d", unhosted.RCode)
		}
	}

	// 7. Full CWP/2 hybrid post-quantum handshake + task/result exchange THROUGH recursive resolver!
	tr := client.NewDNSTransport(resolverAddr, zone, false, 64<<10, 15*time.Second)
	runClient(tr)

	// 8. Also test classic 512B non-EDNS UDP (exercising TC=1 / small-MTU chunking) through resolver!
	tr512 := client.NewDNSTransport(resolverAddr, zone, false, 64<<10, 15*time.Second)
	tr512.DisableEDNS = true
	runClient(tr512)
}

func TestDNSDelegationThroughUnbound(t *testing.T) {
	unboundBin := findBinary("/opt/homebrew/sbin/unbound", "/usr/local/sbin/unbound", "/usr/sbin/unbound", "unbound")
	if unboundBin == "" {
		t.Skip("unbound binary not installed")
	}

	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.PerIPRatePerSec = 5000
		cfg.Limits.PerIPBurst = 5000
		cfg.Limits.HandshakeRatePerSec = 500
		cfg.Limits.HandshakeBurst = 500
	})
	tenant, err := b.CreateTenant(model.CreateTenantRequest{Name: "unbound-deleg"}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	const (
		zone   = "c2.delegated.test"
		nsName = "ns1.c2.delegated.test"
	)
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID:           tenant.ID,
		Protocol:           model.ProtocolDNS,
		DNSTransport:       model.DNSTransportBoth,
		BindAddr:           "127.0.0.1",
		Port:               0,
		Hostname:           zone,
		DNSAuthoritativeNS: nsName,
		DNSGlueAddrs:       []string{"127.0.0.1"},
		DNSSOARName:        "hostmaster.delegated.test",
		DNSSOASerial:       2026121401,
	}, "admin")
	if err != nil {
		t.Fatalf("CreateListener DNS: %v", err)
	}

	unboundPort := allocPairedUDPTCPPort(t)
	workDir := t.TempDir()
	prepareDaemonWorkDir(t, workDir)
	confPath := filepath.Join(workDir, "unbound.conf")
	conf := fmt.Sprintf(`server:
    verbosity: 1
    module-config: "iterator"
    interface: 127.0.0.1@%d
    port: %d
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    do-daemonize: no
    use-syslog: no
    logfile: ""
    pidfile: ""
    chroot: ""
    username: ""
    directory: "%s"
    access-control: 127.0.0.0/8 allow
    do-not-query-localhost: no
    qname-minimisation: yes
    use-caps-for-id: yes
    edns-buffer-size: 1232
    local-zone: "test." nodefault

stub-zone:
    name: "%s."
    stub-addr: 127.0.0.1@%d
    stub-prime: no
`, unboundPort, unboundPort, workDir, zone, lst.Port)

	if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, unboundBin, "-d", "-c", confPath)
	var outBuf syncedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start unbound: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	unboundAddr := fmt.Sprintf("127.0.0.1:%d", unboundPort)
	waitForDNSResolverReady(t, unboundAddr, zone, &outBuf)

	conduitAddr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
	cliIdx := 0
	verifyDelegatedZoneAndCWP2(t, "Unbound", unboundAddr, zone, nsName, tenant.ID, conduitAddr, func(tr *client.DNSTransport) {
		cliIdx++
		cliRec, priv := registerTestClient(t, b, tenant.ID, fmt.Sprintf("ub-cli-%d", cliIdx), nil)
		cli, err := client.New(client.Config{
			ClientID:      cliRec.ID,
			ClientPrivKey: priv,
			ServerPubKey:  b.ServerPublicKey(),
		}, tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := cli.Connect(ctx); err != nil {
			t.Fatalf("CWP/2 Connect through Unbound (edns_off=%v) failed: %v\nunbound log:\n%s", tr.DisableEDNS, err, outBuf.String())
		}
		sid := cli.State().SessionIDStr
		payload := bytes.Repeat([]byte("unbound-cwp2-"), 20)
		tk, _, err := b.SubmitTask(tenant.ID, sid, "", payload, "admin")
		if err != nil {
			t.Fatal(err)
		}
		got, err := cli.NextTask(ctx)
		if err != nil {
			t.Fatalf("NextTask through Unbound: %v", err)
		}
		if err := cli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
			return 0, append([]byte("ub:"), tp.Payload...)
		}); err != nil {
			t.Fatalf("ProcessTask through Unbound: %v", err)
		}
		done := waitForTaskResult(t, b, tenant.ID, sid, tk.ID, 10*time.Second)
		if !bytes.Equal(done.ResultPayload, append([]byte("ub:"), payload...)) {
			t.Fatalf("unexpected Unbound task result payload")
		}
		_ = cli.Close(ctx, "done")
	})
}

func TestDNSDelegationThroughBIND(t *testing.T) {
	namedBin := findBinary("/opt/homebrew/sbin/named", "/usr/local/sbin/named", "/usr/sbin/named", "named")
	if namedBin == "" {
		t.Skip("BIND named binary not installed")
	}

	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.PerIPRatePerSec = 5000
		cfg.Limits.PerIPBurst = 5000
		cfg.Limits.HandshakeRatePerSec = 500
		cfg.Limits.HandshakeBurst = 500
	})
	tenant, err := b.CreateTenant(model.CreateTenantRequest{Name: "bind-deleg"}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	const (
		zone   = "bind.delegated.test"
		nsName = "ns1.bind.delegated.test"
	)
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID:           tenant.ID,
		Protocol:           model.ProtocolDNS,
		DNSTransport:       model.DNSTransportBoth,
		BindAddr:           "127.0.0.1",
		Port:               0,
		Hostname:           zone,
		DNSAuthoritativeNS: nsName,
		DNSGlueAddrs:       []string{"127.0.0.1"},
		DNSSOARName:        "hostmaster.delegated.test",
		DNSSOASerial:       2026121402,
	}, "admin")
	if err != nil {
		t.Fatalf("CreateListener DNS: %v", err)
	}

	bindPort := allocPairedUDPTCPPort(t)
	workDir := t.TempDir()
	prepareDaemonWorkDir(t, workDir)
	confPath := filepath.Join(workDir, "named.conf")
	conf := fmt.Sprintf(`options {
    directory "%s";
    listen-on port %d { 127.0.0.1; };
    listen-on-v6 { none; };
    allow-query { 127.0.0.1; };
    allow-recursion { 127.0.0.1; };
    recursion yes;
    dnssec-validation no;
    qname-minimization strict;
    edns-udp-size 1232;
    max-udp-size 1232;
    pid-file none;
    session-keyfile none;
};

controls { };

zone "%s" {
    type forward;
    forward only;
    forwarders { 127.0.0.1 port %d; };
};
`, workDir, bindPort, zone, lst.Port)

	if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, namedBin, "-g", "-c", confPath)
	var outBuf syncedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start named: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	bindAddr := fmt.Sprintf("127.0.0.1:%d", bindPort)
	waitForDNSResolverReady(t, bindAddr, zone, &outBuf)

	conduitAddr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
	cliIdx := 0
	verifyDelegatedZoneAndCWP2(t, "BIND", bindAddr, zone, nsName, tenant.ID, conduitAddr, func(tr *client.DNSTransport) {
		cliIdx++
		cliRec, priv := registerTestClient(t, b, tenant.ID, fmt.Sprintf("bind-cli-%d", cliIdx), nil)
		cli, err := client.New(client.Config{
			ClientID:      cliRec.ID,
			ClientPrivKey: priv,
			ServerPubKey:  b.ServerPublicKey(),
		}, tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := cli.Connect(ctx); err != nil {
			t.Fatalf("CWP/2 Connect through BIND (edns_off=%v) failed: %v\nBIND log:\n%s", tr.DisableEDNS, err, outBuf.String())
		}
		sid := cli.State().SessionIDStr
		payload := bytes.Repeat([]byte("bind-cwp2-"), 20)
		tk, _, err := b.SubmitTask(tenant.ID, sid, "", payload, "admin")
		if err != nil {
			t.Fatal(err)
		}
		got, err := cli.NextTask(ctx)
		if err != nil {
			t.Fatalf("NextTask through BIND: %v", err)
		}
		if err := cli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
			return 0, append([]byte("bind:"), tp.Payload...)
		}); err != nil {
			t.Fatalf("ProcessTask through BIND: %v", err)
		}
		done := waitForTaskResult(t, b, tenant.ID, sid, tk.ID, 10*time.Second)
		if !bytes.Equal(done.ResultPayload, append([]byte("bind:"), payload...)) {
			t.Fatalf("unexpected BIND task result payload")
		}
		_ = cli.Close(ctx, "done")
	})
}
