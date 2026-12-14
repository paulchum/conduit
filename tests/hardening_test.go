package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/backend"
	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/dnswire"
	"github.com/paulchum/conduit/pkg/listener"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

func TestHybridPostQuantumEnforcement(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "pq-enforce"}, "admin")

	httpsLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "pq.example.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tcpLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	httpsAddr := fmt.Sprintf("127.0.0.1:%d", httpsLst.Port)
	tcpAddr := fmt.Sprintf("127.0.0.1:%d", tcpLst.Port)

	// 1. Verify HTTPS client negotiates hybrid PQ TLS 1.3 (SecP384r1MLKEM1024).
	cliRec, priv := registerTestClient(t, b, tenant.ID, "pq-cli", nil)
	trPQ, err := client.NewHTTPSTransport(httpsAddr, "pq.example.test", httpsLst.TLSCertPEM, 64<<10, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer trPQ.Close()
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, trPQ)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("hybrid PQ HTTPS connect failed: %v", err)
	}
	if curve := trPQ.NegotiatedCurveID(); curve != tls.SecP384r1MLKEM1024 {
		t.Fatalf("expected SecP384r1MLKEM1024, got %v", curve)
	}

	// 2. Classical-only TLS 1.3 client (X25519 / P-256 only, NO hybrid PQ group) MUST fail handshake!
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(httpsLst.TLSCertPEM)
	classicalConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", httpsAddr, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       "pq.example.test",
		RootCAs:          pool,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
	})
	if err == nil {
		_ = classicalConn.Close()
		t.Fatal("classical-only TLS 1.3 client succeeded against hybrid-PQ-only HTTPS listener!")
	}

	// 3. CWP/1 wire version downgrade MUST be rejected!
	rawConn, err := net.DialTimeout("tcp", tcpAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
	v1Frame := protocol.Frame{
		Header: protocol.FrameHeader{Version: 1, Type: protocol.MsgHelloInit, BodyLen: 4},
		Body:   []byte{1, 2, 3, 4},
	}
	_, _ = rawConn.Write(protocol.EncodeFrame(v1Frame))
	resp, rErr := protocol.ReadFrame(rawConn, 64<<10)
	if rErr == nil && resp.Header.Type != protocol.MsgError {
		t.Fatalf("CWP/1 downgrade frame was not rejected: type=0x%02x", resp.Header.Type)
	}

	// 4. Composite signature tamper test: flipping 1 bit in ML-DSA-87 half OR Ed25519 half MUST fail verification.
	sig, err := protocol.SignComposite(priv, "test-ctx", []byte("hybrid-pq-msg"))
	if err != nil {
		t.Fatal(err)
	}
	if !protocol.VerifyComposite(priv.Public(), "test-ctx", []byte("hybrid-pq-msg"), sig) {
		t.Fatal("valid composite signature failed verification")
	}
	tamperPQ := append([]byte(nil), sig...)
	tamperPQ[10] ^= 0x01
	if protocol.VerifyComposite(priv.Public(), "test-ctx", []byte("hybrid-pq-msg"), tamperPQ) {
		t.Fatal("tampered ML-DSA-87 half passed composite verification!")
	}
	tamperEd := append([]byte(nil), sig...)
	tamperEd[len(tamperEd)-1] ^= 0x01
	if protocol.VerifyComposite(priv.Public(), "test-ctx", []byte("hybrid-pq-msg"), tamperEd) {
		t.Fatal("tampered Ed25519 half passed composite verification!")
	}
}

func TestSharedSocketPerListenerAndPerTenantLimits(t *testing.T) {
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.MaxTotalConnections = 20
		cfg.Limits.MaxConnectionsPerListener = 2
		cfg.Limits.MaxConnectionsPerTenant = 3
		cfg.Limits.MaxConcurrentHTTPSPollsTotal = 4
		cfg.Limits.MaxConcurrentHTTPSPollsPerTenant = 1
		cfg.Limits.HTTPSPollWait = 500 * time.Millisecond
		cfg.Limits.PerIPRatePerSec = 5000
		cfg.Limits.PerIPBurst = 5000
	})
	tA, _ := b.CreateTenant(model.CreateTenantRequest{Name: "quota-A"}, "admin")
	tB, _ := b.CreateTenant(model.CreateTenantRequest{Name: "quota-B"}, "admin")

	// 1. Shared HTTPS socket: a1 & a2 belong to Tenant A; b1 belongs to Tenant B — ALL share ONE OS port!
	hA1, err := b.CreateListener(model.CreateListenerRequest{TenantID: tA.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "a1.q.test"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	hA2, err := b.CreateListener(model.CreateListenerRequest{TenantID: tA.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: hA1.Port, Hostname: "a2.q.test"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	hB1, err := b.CreateListener(model.CreateListenerRequest{TenantID: tB.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: hA1.Port, Hostname: "b1.q.test"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	httpsAddr := fmt.Sprintf("127.0.0.1:%d", hA1.Port)

	dialHTTPS := func(sni string, certPEM []byte) (*tls.Conn, error) {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(certPEM)
		return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", httpsAddr, &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768},
			ServerName:       sni,
			RootCAs:          pool,
		})
	}

	cA1_1, err := dialHTTPS("a1.q.test", hA1.TLSCertPEM)
	if err != nil {
		t.Fatalf("a1 conn 1: %v", err)
	}
	defer cA1_1.Close()
	cA1_2, err := dialHTTPS("a1.q.test", hA1.TLSCertPEM)
	if err != nil {
		t.Fatalf("a1 conn 2: %v", err)
	}
	defer cA1_2.Close()

	// 3rd connection to a1.q.test MUST be rejected by MaxConnectionsPerListener=2!
	if cA1_3, err := dialHTTPS("a1.q.test", hA1.TLSCertPEM); err == nil {
		_ = cA1_3.Close()
		t.Fatal("3rd shared-socket HTTPS connection to a1.q.test bypassed MaxConnectionsPerListener=2!")
	}

	// 1st connection to a2.q.test succeeds (Tenant A total = 2 + 1 = 3 == MaxConnectionsPerTenant).
	cA2_1, err := dialHTTPS("a2.q.test", hA2.TLSCertPEM)
	if err != nil {
		t.Fatalf("a2 conn 1: %v", err)
	}
	defer cA2_1.Close()

	// 2nd connection to a2.q.test MUST be rejected by MaxConnectionsPerTenant=3!
	if cA2_2, err := dialHTTPS("a2.q.test", hA2.TLSCertPEM); err == nil {
		_ = cA2_2.Close()
		t.Fatal("4th Tenant A shared-socket HTTPS connection bypassed MaxConnectionsPerTenant=3!")
	}

	// Tenant B on the EXACT SAME shared socket MUST STILL succeed!
	cB1_1, err := dialHTTPS("b1.q.test", hB1.TLSCertPEM)
	if err != nil {
		t.Fatalf("Tenant B on shared HTTPS socket blocked by Tenant A quota: %v", err)
	}
	_ = cB1_1.Close()
	_ = cA1_1.Close()
	_ = cA1_2.Close()
	_ = cA2_1.Close()
	time.Sleep(50 * time.Millisecond)

	// 2. Shared DNS-TCP socket: enforce MaxConnectionsPerListener=2 across zones on the SAME TCP port!
	dA, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tA.ID, Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportTCP, BindAddr: "127.0.0.1", Port: 0, Hostname: "da.q.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	dB, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tB.ID, Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportTCP, BindAddr: "127.0.0.1", Port: dA.Port, Hostname: "db.q.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", dA.Port)
	openDNSTCP := func(zone string) (net.Conn, dnswire.Response, error) {
		c, err := net.DialTimeout("tcp", dnsAddr, 2*time.Second)
		if err != nil {
			return nil, dnswire.Response{}, err
		}
		pkt, _ := dnswire.BuildQueryEDNS(0x1234, zone, dnswire.QTypeSOA, 1232)
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if err := dnswire.WriteTCPDNS(c, pkt); err != nil {
			_ = c.Close()
			return nil, dnswire.Response{}, err
		}
		raw, err := dnswire.ReadTCPDNS(c, 4096)
		if err != nil {
			_ = c.Close()
			return nil, dnswire.Response{}, err
		}
		resp, err := dnswire.ParseTXTResponse(raw)
		return c, resp, err
	}

	dc1, r1, err := openDNSTCP("da.q.test")
	if err != nil || r1.RCode != dnswire.RCodeNoError {
		t.Fatalf("dns tcp 1: r=%+v err=%v", r1, err)
	}
	defer dc1.Close()
	dc2, r2, err := openDNSTCP("da.q.test")
	if err != nil || r2.RCode != dnswire.RCodeNoError {
		t.Fatalf("dns tcp 2: r=%+v err=%v", r2, err)
	}
	defer dc2.Close()

	// 3rd DNS-TCP connection for da.q.test MUST be refused (RCodeRefused) by MaxConnectionsPerListener=2!
	dc3, r3, err := openDNSTCP("da.q.test")
	if dc3 != nil {
		_ = dc3.Close()
	}
	if err == nil && r3.RCode != dnswire.RCodeRefused {
		t.Fatalf("3rd shared-socket DNS-TCP connection bypassed MaxConnectionsPerListener=2: rcode=%d", r3.RCode)
	}
	// Tenant B on db.q.test on the SAME shared DNS-TCP socket MUST still succeed!
	dcB, rB, err := openDNSTCP(dB.Hostname)
	if err != nil || rB.RCode != dnswire.RCodeNoError {
		t.Fatalf("Tenant B on shared DNS-TCP socket failed: r=%+v err=%v", rB, err)
	}
	_ = dcB.Close()
	_ = dc1.Close()
	_ = dc2.Close()
	time.Sleep(50 * time.Millisecond)

	// 3. Per-tenant HTTPS long-poll cap (MaxConcurrentHTTPSPollsPerTenant = 1):
	cliA1, privA1 := registerTestClient(t, b, tA.ID, "poll-a1", nil)
	cliA2, privA2 := registerTestClient(t, b, tA.ID, "poll-a2", nil)
	trPA1, _ := client.NewHTTPSTransport(httpsAddr, "a1.q.test", hA1.TLSCertPEM, 64<<10, 5*time.Second)
	trPA2, _ := client.NewHTTPSTransport(httpsAddr, "a2.q.test", hA2.TLSCertPEM, 64<<10, 5*time.Second)
	defer trPA1.Close()
	defer trPA2.Close()
	cPA1, _ := client.New(client.Config{ClientID: cliA1.ID, ClientPrivKey: privA1, ServerPubKey: b.ServerPublicKey()}, trPA1)
	cPA2, _ := client.New(client.Config{ClientID: cliA2.ID, ClientPrivKey: privA2, ServerPubKey: b.ServerPublicKey()}, trPA2)
	ctx := context.Background()
	if err := cPA1.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cPA2.Connect(ctx); err != nil {
		t.Fatal(err)
	}

	beforeBP := b.MetricsSnapshot().BackpressureRejected
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = cPA1.SendHeartbeat(ctx, 400*time.Millisecond)
	}()
	time.Sleep(80 * time.Millisecond)
	startSecond := time.Now()
	_ = cPA2.SendHeartbeat(ctx, 400*time.Millisecond)
	elapsedSecond := time.Since(startSecond)
	wg.Wait()

	if b.MetricsSnapshot().BackpressureRejected <= beforeBP {
		t.Fatal("expected second concurrent HTTPS long-poll for Tenant A to hit per-tenant poll cap")
	}
	if elapsedSecond >= 300*time.Millisecond {
		t.Fatalf("expected capped second poll to return immediately without blocking, took %v", elapsedSecond)
	}
}

func TestClientRestartPreservesIdempotencyAndUnackedResults(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "cli-restart"}, "admin")
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
	cliRec, priv := registerTestClient(t, b, tenant.ID, "restart-agent", nil)
	statePath := filepath.Join(t.TempDir(), "client-state.json")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Process 1: Connect, receive Task 1, execute it locally (persisting state BEFORE ACK), then CRASH!
	tr1, err := client.DialTCP(ctx, addr, 64<<10, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli1, err := client.New(client.Config{
		ClientID:      cliRec.ID,
		ClientPrivKey: priv,
		ServerPubKey:  b.ServerPublicKey(),
		StateFilePath: statePath,
	}, tr1)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli1.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sid := cli1.State().SessionIDStr

	execCount := make(map[string]int)
	handler := func(tp protocol.TaskPushPayload) (int32, []byte) {
		execCount[tp.TaskID]++
		return 0, append([]byte("done:"), tp.Payload...)
	}

	t1, _, err := b.SubmitTask(tenant.ID, sid, "k1", []byte("once-only"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	got1, err := cli1.NextTask(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Execute locally & atomically save ExecutedTasks + PendingResults to statePath, then abruptly drop!
	cli1.ExecuteTaskLocalOnly(got1, handler)
	_ = cli1.CloseTransport()

	// Verify server has NOT yet received t1's result before Process 2 restarts.
	if pre, _ := b.GetTask(tenant.ID, sid, t1.ID); pre.State == model.TaskCompleted {
		t.Fatal("task unexpectedly completed before result transmission")
	}

	// Process 2: Brand-new Client instance loads statePath from disk and calls Resume()!
	loadedState, err := client.LoadStateFile(statePath)
	if err != nil {
		t.Fatalf("LoadStateFile: %v", err)
	}
	if len(loadedState.ExecutedTasks) != 1 || len(loadedState.PendingResults) != 1 {
		t.Fatalf("expected 1 executed & 1 pending result persisted on disk, got exec=%d pend=%d",
			len(loadedState.ExecutedTasks), len(loadedState.PendingResults))
	}

	tr2, err := client.DialTCP(ctx, addr, 64<<10, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli2, err := client.New(client.Config{
		ClientID:      cliRec.ID,
		ClientPrivKey: priv,
		ServerPubKey:  b.ServerPublicKey(),
		StateFilePath: statePath,
	}, tr2)
	if err != nil {
		t.Fatal(err)
	}
	defer cli2.CloseTransport()
	cli2.RestoreState(loadedState)
	if err := cli2.Resume(ctx); err != nil {
		t.Fatalf("Process 2 Resume: %v", err)
	}

	// Server MUST now receive the unacked result for t1 automatically on Resume!
	res1 := waitForTaskResult(t, b, tenant.ID, sid, t1.ID, 5*time.Second)
	if string(res1.ResultPayload) != "done:once-only" {
		t.Fatalf("unexpected resumed result for t1: %q", res1.ResultPayload)
	}

	// Even if Task 1 were somehow re-fed to Process 2, Restored ExecutedTasks prevents re-execution!
	if err := cli2.ProcessTaskIdempotent(ctx, got1, handler); err != nil {
		t.Fatalf("idempotent replay of t1 failed: %v", err)
	}
	if execCount[t1.ID] != 1 {
		t.Fatalf("Task 1 executed %d times across process restart (want EXACTLY 1)", execCount[t1.ID])
	}
	// PendingResults should now be pruned after server ACK!
	if postState := cli2.State(); len(postState.PendingResults) != 0 {
		t.Fatalf("expected PendingResults pruned after ACK, still have %d", len(postState.PendingResults))
	}
}

func TestCLIClientProcessRestartResume(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "conduit-client")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/conduit-client")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build conduit-client: %v\n%s", err, out)
	}

	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "cli-restart-proc"}, "admin")
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	cliRec, priv := registerTestClient(t, b, tenant.ID, "proc-bin", nil)
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "state.json")
	execLog := filepath.Join(tmpDir, "exec.log")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Launch Process 1 with -exit-before-ack: executes Task 1, logs to exec.log, saves state.json, exits before ACK!
	p1 := exec.CommandContext(ctx, binPath,
		"-proto", "tcp",
		"-addr", fmt.Sprintf("127.0.0.1:%d", lst.Port),
		"-client-id", cliRec.ID,
		"-client-priv-b64", base64.StdEncoding.EncodeToString(priv.Bytes()),
		"-server-pub-b64", base64.StdEncoding.EncodeToString(b.ServerPublicKey().Bytes()),
		"-state-file", stateFile,
		"-exec-log", execLog,
		"-exit-before-ack",
		"-echo-prefix", "proc:",
	)
	var out1 bytes.Buffer
	p1.Stdout = &out1
	p1.Stderr = &out1
	if err := p1.Start(); err != nil {
		t.Fatal(err)
	}

	var sessID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ss := b.ListSessions(tenant.ID); len(ss) == 1 {
			sessID = ss[0].ID
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sessID == "" {
		_ = p1.Process.Kill()
		t.Fatalf("Process 1 never connected; output:\n%s", out1.String())
	}

	t1, _, err := b.SubmitTask(tenant.ID, sessID, "p-1", []byte("first"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := p1.Wait(); err != nil {
		t.Fatalf("Process 1 error: %v\noutput:\n%s", err, out1.String())
	}

	// Queue Task 2 while client process is completely dead!
	t2, _, err := b.SubmitTask(tenant.ID, sessID, "p-2", []byte("second"), "admin")
	if err != nil {
		t.Fatal(err)
	}

	// Launch Process 2 with the SAME -state-file: must resume, deliver cached t1 result WITHOUT re-executing t1,
	// execute t2 once, and exit cleanly!
	p2 := exec.CommandContext(ctx, binPath,
		"-proto", "tcp",
		"-addr", fmt.Sprintf("127.0.0.1:%d", lst.Port),
		"-client-id", cliRec.ID,
		"-client-priv-b64", base64.StdEncoding.EncodeToString(priv.Bytes()),
		"-server-pub-b64", base64.StdEncoding.EncodeToString(b.ServerPublicKey().Bytes()),
		"-state-file", stateFile,
		"-exec-log", execLog,
		"-echo-prefix", "proc:",
		"-max-tasks", "1",
	)
	var out2 bytes.Buffer
	p2.Stdout = &out2
	p2.Stderr = &out2
	if err := p2.Run(); err != nil {
		t.Fatalf("Process 2 error: %v\noutput:\n%s", err, out2.String())
	}

	r1 := waitForTaskResult(t, b, tenant.ID, sessID, t1.ID, 5*time.Second)
	r2 := waitForTaskResult(t, b, tenant.ID, sessID, t2.ID, 5*time.Second)
	if string(r1.ResultPayload) != "proc:first" || string(r2.ResultPayload) != "proc:second" {
		t.Fatalf("unexpected results: r1=%q r2=%q", r1.ResultPayload, r2.ResultPayload)
	}

	logBytes, err := os.ReadFile(execLog)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 2 || lines[0] != t1.ID || lines[1] != t2.ID {
		t.Fatalf("expected exact-once execution log [%s %s], got %v", t1.ID, t2.ID, lines)
	}
}

func TestLeaseBoundariesActiveSessionsAndListeners(t *testing.T) {
	t.Run("HotPathListenerExpiryAndSiblingSessionResume", func(t *testing.T) {
		base := time.Now().UTC()
		var clockNanos atomic.Int64
		clockNanos.Store(base.UnixNano())
		clock := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

		b, _ := newTestBackend(t, func(cfg *model.Config) {
			cfg.NowFunc = clock
			cfg.Limits.LeaseReapInterval = time.Hour // keep background reaper idle to test hot-path!
		})
		tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "lease-lst"}, "admin")
		l1, err := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0, LeaseTTLSeconds: 5,
		}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		l2, err := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0, LeaseTTLSeconds: 60,
		}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		cliRec, priv := registerTestClient(t, b, tenant.ID, "lease-cli", nil)
		tr1, _ := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", l1.Port), 64<<10, 3*time.Second)
		cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey(), NowFunc: clock}, tr1)
		defer cli.CloseTransport()
		if err := cli.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}

		// Advance clock past L1's 5s lease WITHOUT calling ReapNow(): hot path MUST reject immediately!
		clockNanos.Store(base.Add(6 * time.Second).UnixNano())
		if err := cli.SendHeartbeat(context.Background(), 0); !errors.Is(err, model.ErrExpired) && err == nil {
			t.Fatalf("expected expired listener to reject traffic on hot path, got %v", err)
		}
		_ = cli.CloseTransport()

		// Now reap expired listener L1 -> durable session MUST still resume on healthy sibling L2!
		if reaped := b.ReapNow(); reaped != 1 {
			t.Fatalf("expected 1 reaped listener, got %d", reaped)
		}
		tr2, err := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", l2.Port), 64<<10, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		cli.AttachTransport(tr2)
		if err := cli.Resume(context.Background()); err != nil {
			t.Fatalf("durable session failed to resume on sibling listener after L1 expiry: %v", err)
		}
	})

	t.Run("HotPathSessionExpiryFixedLeaseBeforeReaper", func(t *testing.T) {
		base := time.Now().UTC()
		var clockNanos atomic.Int64
		clockNanos.Store(base.UnixNano())
		clock := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

		b, _ := newTestBackend(t, func(cfg *model.Config) {
			cfg.NowFunc = clock
			cfg.DisableSessionSlidingRenewal = true
			cfg.Limits.DefaultSessionLeaseTTL = 5 * time.Second
			cfg.Limits.LeaseReapInterval = time.Hour
		})
		tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "fixed-sess"}, "admin")
		lst, _ := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0, LeaseTTLSeconds: 60,
		}, "admin")
		cliRec, priv := registerTestClient(t, b, tenant.ID, "fixed-cli", nil)
		tr, _ := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 64<<10, 3*time.Second)
		cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey(), NowFunc: clock}, tr)
		defer cli.CloseTransport()
		if err := cli.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		sid := cli.State().SessionIDStr

		// Advance clock past 5s session TTL WITHOUT running reaper!
		clockNanos.Store(base.Add(6 * time.Second).UnixNano())
		if err := cli.SendHeartbeat(context.Background(), 0); !errors.Is(err, model.ErrExpired) {
			t.Fatalf("expected ErrExpired on hot-path encrypted frame after session lease boundary, got %v", err)
		}
		if _, _, err := b.SubmitTask(tenant.ID, sid, "", []byte("late"), "admin"); !errors.Is(err, model.ErrExpired) {
			t.Fatalf("expected ErrExpired on SubmitTask after session expiry, got %v", err)
		}
		_ = cli.CloseTransport()
		tr2, _ := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 64<<10, 3*time.Second)
		cli.AttachTransport(tr2)
		if err := cli.Resume(context.Background()); err == nil {
			t.Fatal("expired session resumed unexpectedly")
		}
	})

	t.Run("SlidingSessionRenewalExtendsActiveSession", func(t *testing.T) {
		base := time.Now().UTC()
		var clockNanos atomic.Int64
		clockNanos.Store(base.UnixNano())
		clock := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

		b, _ := newTestBackend(t, func(cfg *model.Config) {
			cfg.NowFunc = clock
			cfg.DisableSessionSlidingRenewal = false
			cfg.Limits.DefaultSessionLeaseTTL = 10 * time.Second
			cfg.Limits.LeaseReapInterval = time.Hour
		})
		tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "sliding-sess"}, "admin")
		lst, _ := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0, LeaseTTLSeconds: 60,
		}, "admin")
		cliRec, priv := registerTestClient(t, b, tenant.ID, "sliding-cli", nil)
		tr, _ := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 64<<10, 3*time.Second)
		cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey(), NowFunc: clock}, tr)
		defer cli.CloseTransport()
		if err := cli.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		sid := cli.State().SessionIDStr

		// At t+7s (remaining 3s < 50% of 10s), authenticated heartbeat triggers sliding renewal to t+17s!
		clockNanos.Store(base.Add(7 * time.Second).UnixNano())
		if err := cli.SendHeartbeat(context.Background(), 0); err != nil {
			t.Fatalf("heartbeat at t+7s failed: %v", err)
		}
		// Advance to t+12s (PAST original 10s lease!) -> session MUST remain alive!
		clockNanos.Store(base.Add(12 * time.Second).UnixNano())
		if err := cli.SendHeartbeat(context.Background(), 0); err != nil {
			t.Fatalf("sliding session expired despite activity renewal: %v", err)
		}
		if sv, ok := b.GetSession(tenant.ID, sid); !ok || !sv.ExpiresAt.After(base.Add(15*time.Second)) {
			t.Fatalf("expected extended ExpiresAt > t+15s, got %+v", sv)
		}
	})
}

func TestInvalidGlobalSourceAllowRefusesStartup(t *testing.T) {
	cfg := model.DefaultConfig(t.TempDir())
	cfg.GlobalSourceAllow = []string{"127.0.0.1/32", "definitely-not-a-cidr"}
	if _, err := backend.New(cfg); !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("expected backend.New to refuse invalid GlobalSourceAllow with ErrInvalidArgument, got %v", err)
	}
}

func TestAuditTrafficModesAnchorAndTruncationDetection(t *testing.T) {
	dir := t.TempDir()
	var sinkCount atomic.Int32
	cfg := model.DefaultConfig(dir)
	cfg.AuditTrafficMode = model.AuditTrafficVerbose
	cfg.DisableAutoCompact = true
	cfg.Limits.MaxInMemoryAuditRecords = 10
	cfg.Limits.MaxAuditSegmentBytes = 2048
	cfg.AuditAnchorSink = func(_ context.Context, cp model.AuditCheckpoint) error {
		sinkCount.Add(1)
		return nil
	}

	b, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "audit-verbose"}, "admin")
	lst, _ := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	cliRec, priv := registerTestClient(t, b, tenant.ID, "audit-cli", nil)
	tr, _ := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 64<<10, 3*time.Second)
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr)
	if err := cli.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if err := cli.SendHeartbeat(context.Background(), 0); err != nil {
			t.Fatal(err)
		}
	}
	_ = cli.Close(context.Background(), "done")

	// Verify verbose traffic records exist AND in-memory audit ring stayed bounded <= 10.
	verboseRecs := b.ListAudit(tenant.ID, "session.traffic", 0, 50)
	if len(verboseRecs) < 6 {
		t.Fatalf("expected >= 6 verbose session.traffic audit records, got %d", len(verboseRecs))
	}
	if inMem := b.MetricsSnapshot().AuditInMemoryRecords; inMem > 10 {
		t.Fatalf("in-memory audit ring exceeded bound 10: got %d", inMem)
	}

	pinned, err := b.CreateAuditCheckpoint()
	if err != nil {
		t.Fatalf("CreateAuditCheckpoint: %v", err)
	}
	if sinkCount.Load() < 1 {
		t.Fatal("AuditAnchorSink was never invoked")
	}
	if rep, err := b.VerifyAuditChain(&pinned); err != nil || !rep.AnchorVerified {
		t.Fatalf("VerifyAuditChain failed: rep=%+v err=%v", rep, err)
	}
	// Take a pre-rollback backup snapshot of the whole DataDir at pinned.Seq, then append one more event
	// and create a newer pinned checkpoint so we can prove FULL-DIRECTORY ROLLBACK detection!
	_ = b.Shutdown(context.Background())

	backupDir := t.TempDir()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() || e.Name() == "LOCK" {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rErr == nil {
			_ = os.WriteFile(filepath.Join(backupDir, e.Name()), raw, 0o600)
		}
	}

	// Reopen, write more audit events, anchor newer checkpoint pinned2!
	bNext, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := bNext.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, _ = bNext.CreateTenant(model.CreateTenantRequest{Name: "after-backup"}, "admin")
	pinned2, err := bNext.CreateAuditCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	if pinned2.Seq <= pinned.Seq {
		t.Fatalf("expected pinned2.Seq > pinned.Seq (%d <= %d)", pinned2.Seq, pinned.Seq)
	}
	_ = bNext.Shutdown(context.Background())

	// 1. Truncate active audit.log (or delete newest non-empty segment if active audit.log was freshly rotated)
	// and prove VerifyAuditChain(&pinned2) fails with ErrCorruptStorage!
	truncDir := t.TempDir()
	entries2, _ := os.ReadDir(dir)
	for _, e := range entries2 {
		if e.IsDir() || e.Name() == "LOCK" {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rErr == nil {
			_ = os.WriteFile(filepath.Join(truncDir, e.Name()), raw, 0o600)
		}
	}
	activeInfo, _ := os.Stat(filepath.Join(truncDir, "audit.log"))
	if activeInfo != nil && activeInfo.Size() > 0 {
		_ = os.WriteFile(filepath.Join(truncDir, "audit.log"), nil, 0o600)
	} else {
		// Active audit.log was freshly rotated to 0 bytes; delete the newest archive segment to truncate!
		matches, _ := filepath.Glob(filepath.Join(truncDir, "audit.*-*.log"))
		if len(matches) == 0 {
			t.Fatal("expected rotated audit segments on disk")
		}
		_ = os.Remove(matches[len(matches)-1])
	}
	truncCfg := cfg
	truncCfg.DataDir = truncDir
	bTrunc, err := backend.New(truncCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bTrunc.VerifyAuditChain(&pinned2); !errors.Is(err, model.ErrCorruptStorage) {
		_ = bTrunc.Shutdown(context.Background())
		t.Fatalf("expected ErrCorruptStorage after audit truncation, got %v", err)
	}
	_ = bTrunc.Shutdown(context.Background())

	// 2. Full-directory rollback to backupDir (internally consistent older WAL + snapshot + audit.log + audit.anchor):
	// VerifyAuditChain(&pinned2) MUST detect rollback below externally pinned anchor pinned2!
	rbCfg := cfg
	rbCfg.DataDir = backupDir
	bRB, err := backend.New(rbCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer bRB.Shutdown(context.Background())
	if _, err := bRB.VerifyAuditChain(&pinned2); !errors.Is(err, model.ErrCorruptStorage) {
		t.Fatalf("expected ErrCorruptStorage on full-directory rollback below pinned anchor, got %v", err)
	}
}

func TestEncryptionAtRestAndExclusiveDataDirLock(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	cfg := model.DefaultConfig(dir)
	cfg.StorageMasterKey = key
	b1, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b1.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Second concurrent backend on same DataDir MUST fail with ErrAlreadyLocked!
	if _, err := backend.New(cfg); !errors.Is(err, model.ErrAlreadyLocked) {
		t.Fatalf("expected ErrAlreadyLocked for concurrent backend on same DataDir, got %v", err)
	}

	tenant, _ := b1.CreateTenant(model.CreateTenantRequest{Name: "enc-be"}, "admin")
	lst, _ := b1.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	cliRec, priv := registerTestClient(t, b1, tenant.ID, "enc-cli", nil)
	tr1, _ := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 64<<10, 3*time.Second)
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b1.ServerPublicKey()}, tr1)
	if err := cli.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = cli.CloseTransport()
	_ = b1.Shutdown(context.Background())

	// Reopening without StorageMasterKey MUST fail closed with ErrKeyRequired!
	noKeyCfg := cfg
	noKeyCfg.StorageMasterKey = nil
	if _, err := backend.New(noKeyCfg); !errors.Is(err, model.ErrKeyRequired) {
		t.Fatalf("expected ErrKeyRequired without master key, got %v", err)
	}

	// Reopening with right key resumes session cleanly!
	b2, err := backend.New(cfg)
	if err != nil {
		t.Fatalf("reopen encrypted backend: %v", err)
	}
	if err := b2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer b2.Shutdown(context.Background())

	tr2, _ := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 64<<10, 3*time.Second)
	cli.AttachTransport(tr2)
	if err := cli.Resume(context.Background()); err != nil {
		t.Fatalf("Resume after encrypted backend restart failed: %v", err)
	}
	_ = cli.Close(context.Background(), "done")
}

func TestCompletedTaskBoundedRetentionAndIdempotency(t *testing.T) {
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.MaxRetainedCompletedTasksPerSession = 5
		cfg.Limits.MaxRetainedCompletedBytes = 10 << 20
	})
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "retain"}, "admin")
	lst, _ := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	cliRec, priv := registerTestClient(t, b, tenant.ID, "ret-cli", nil)
	tr, _ := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 64<<10, 5*time.Second)
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr)
	defer cli.CloseTransport()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sid := cli.State().SessionIDStr

	var firstTask protocol.TaskPushPayload
	for i := 0; i < 12; i++ {
		if _, _, err := b.SubmitTask(tenant.ID, sid, fmt.Sprintf("k-%d", i), []byte("work"), "admin"); err != nil {
			t.Fatal(err)
		}
		got, err := cli.NextTask(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstTask = got
		}
		if err := cli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
			return 0, []byte("res")
		}); err != nil {
			t.Fatal(err)
		}
	}

	snap := b.MetricsSnapshot()
	if snap.RetainedCompletedTasks != 5 || snap.CompletedTasksPruned != 7 {
		t.Fatalf("expected retained=5 pruned=7, got retained=%d pruned=%d", snap.RetainedCompletedTasks, snap.CompletedTasksPruned)
	}
	// Late duplicate result for pruned firstTask must deduplicate cleanly!
	beforeDedup := b.MetricsSnapshot().ResultsDeduplicated
	if err := cli.ProcessTaskIdempotent(ctx, firstTask, func(tp protocol.TaskPushPayload) (int32, []byte) {
		t.Fatal("handler should never re-run for already-executed task")
		return 0, nil
	}); err != nil {
		t.Fatalf("late duplicate send for pruned task failed: %v", err)
	}
	if b.MetricsSnapshot().ResultsDeduplicated <= beforeDedup {
		t.Fatal("expected late duplicate for pruned task to increment ResultsDeduplicated")
	}
}

func TestUDPMultiFragmentLargePayloadAndPacketLoss(t *testing.T) {
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.PerIPRatePerSec = 5000
		cfg.Limits.PerIPBurst = 5000
		cfg.Limits.HandshakeRatePerSec = 500
		cfg.Limits.HandshakeBurst = 500
	})
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "udp-loss"}, "admin")
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	// Spin up a real local UDP packet-loss proxy dropping ~20% of datagrams in BOTH directions!
	proxyPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyPC.Close()
	srvAddr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", lst.Port))
	upConn, err := net.DialUDP("udp4", nil, srvAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()

	var clientAddrMu sync.Mutex
	var lastClientAddr net.Addr
	rng := mrand.New(mrand.NewSource(20261214))
	var rngMu sync.Mutex
	shouldDrop := func() bool {
		rngMu.Lock()
		defer rngMu.Unlock()
		return rng.Intn(100) < 20
	}
	var droppedCount atomic.Int64

	stopProxy := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := proxyPC.ReadFrom(buf)
			if err != nil {
				return
			}
			clientAddrMu.Lock()
			lastClientAddr = from
			clientAddrMu.Unlock()
			if shouldDrop() {
				droppedCount.Add(1)
				continue
			}
			_, _ = upConn.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := upConn.Read(buf)
			if err != nil {
				return
			}
			select {
			case <-stopProxy:
				return
			default:
			}
			if shouldDrop() {
				droppedCount.Add(1)
				continue
			}
			clientAddrMu.Lock()
			dst := lastClientAddr
			clientAddrMu.Unlock()
			if dst != nil {
				_, _ = proxyPC.WriteTo(buf[:n], dst)
			}
		}
	}()
	defer close(stopProxy)

	cliRec, priv := registerTestClient(t, b, tenant.ID, "udp-frag-cli", nil)
	tr, err := client.DialUDP(proxyPC.LocalAddr().String(), 1400, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var connErr error
	for attempt := 0; attempt < 5; attempt++ {
		if connErr = cli.Connect(ctx); connErr == nil {
			break
		}
	}
	if connErr != nil {
		t.Fatalf("multi-fragment CWP/2 UDP Connect under 20%% loss failed: %v", connErr)
	}
	sid := cli.State().SessionIDStr

	// Send 16 KiB task payload (~12 UDP fragments each way!) under 20% packet loss!
	bigPayload := bytes.Repeat([]byte("UDP-PQ-FRAG-DATA"), 1024) // 16 KiB
	tk, _, err := b.SubmitTask(tenant.ID, sid, "big-udp", bigPayload, "admin")
	if err != nil {
		t.Fatal(err)
	}
	got, err := cli.NextTask(ctx)
	if err != nil {
		t.Fatalf("NextTask 16KiB UDP under loss: %v", err)
	}
	if !bytes.Equal(got.Payload, bigPayload) {
		t.Fatalf("16KiB UDP task payload mismatch: got %dB want %dB", len(got.Payload), len(bigPayload))
	}
	if err := cli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, append([]byte("ack:"), tp.Payload...)
	}); err != nil {
		t.Fatalf("ProcessTask 16KiB UDP under loss: %v", err)
	}
	res := waitForTaskResult(t, b, tenant.ID, sid, tk.ID, 10*time.Second)
	if !bytes.Equal(res.ResultPayload, append([]byte("ack:"), bigPayload...)) {
		t.Fatalf("16KiB UDP result mismatch")
	}
	t.Logf("16KiB multi-fragment UDP CWP/2 exchange succeeded with %d dropped datagrams", droppedCount.Load())
}

func TestLiveRevocationTenantDisableAndSessionExpiryEviction(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "live-evict"}, "admin")
	lst, _ := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)

	c1Rec, c1Priv := registerTestClient(t, b, tenant.ID, "c1", nil)
	c2Rec, c2Priv := registerTestClient(t, b, tenant.ID, "c2", nil)

	tr1, _ := client.DialTCP(context.Background(), addr, 64<<10, 3*time.Second)
	c1, _ := client.New(client.Config{ClientID: c1Rec.ID, ClientPrivKey: c1Priv, ServerPubKey: b.ServerPublicKey()}, tr1)
	defer c1.CloseTransport()
	if err := c1.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	tr2, _ := client.DialTCP(context.Background(), addr, 64<<10, 3*time.Second)
	c2, _ := client.New(client.Config{ClientID: c2Rec.ID, ClientPrivKey: c2Priv, ServerPubKey: b.ServerPublicKey()}, tr2)
	defer c2.CloseTransport()
	if err := c2.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Revoke Client 1 -> live session MUST be evicted immediately while Client 2 stays healthy!
	if err := b.RevokeClient(tenant.ID, c1Rec.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if sv, _ := b.GetSession(tenant.ID, c1.State().SessionIDStr); sv.Connected {
		t.Fatal("revoked client 1 still marked connected")
	}
	if err := c1.SendHeartbeat(context.Background(), 0); err == nil {
		t.Fatal("revoked client 1 heartbeat succeeded!")
	}
	if err := c2.SendHeartbeat(context.Background(), 0); err != nil {
		t.Fatalf("healthy client 2 disrupted by client 1 revocation: %v", err)
	}

	// Disable Tenant -> Client 2 MUST be evicted immediately AND listener port closes!
	if err := b.DisableTenant(tenant.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := c2.SendHeartbeat(context.Background(), 0); err == nil {
		t.Fatal("disabled tenant client 2 heartbeat succeeded!")
	}
	if _, err := net.DialTimeout("tcp", addr, 250*time.Millisecond); err == nil {
		t.Fatal("disabled tenant listener still accepting connections")
	}
}

func TestDegradedListenerRuntimeRecovery(t *testing.T) {
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)
	b1, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b1.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	tenant, _ := b1.CreateTenant(model.CreateTenantRequest{Name: "rec-deg"}, "admin")
	lst, err := b1.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	cliRec, priv := registerTestClient(t, b1, tenant.ID, "deg-cli", nil)
	_ = b1.Shutdown(context.Background())

	// Block listener port before restart -> listener enters ListenerDegraded.
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", lst.Port))
	if err != nil {
		t.Fatal(err)
	}
	b2, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer b2.Shutdown(context.Background())

	if g, _ := b2.GetListener(tenant.ID, lst.ID); g.State != model.ListenerDegraded {
		t.Fatalf("expected degraded state while port blocked, got %s", g.State)
	}

	// Free port and recover at runtime WITHOUT restarting backend!
	_ = blocker.Close()
	recovered, err := b2.RecoverDegradedListener(tenant.ID, lst.ID, "admin")
	if err != nil || recovered.State != model.ListenerActive {
		t.Fatalf("RecoverDegradedListener failed: state=%s err=%v", recovered.State, err)
	}
	if b2.MetricsSnapshot().DegradedListenersRecovered != 1 {
		t.Fatalf("expected DegradedListenersRecovered=1, got %d", b2.MetricsSnapshot().DegradedListenersRecovered)
	}

	tr, err := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 64<<10, 3*time.Second)
	if err != nil {
		t.Fatalf("dial recovered listener: %v", err)
	}
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b2.ServerPublicKey()}, tr)
	defer cli.CloseTransport()
	if err := cli.Connect(context.Background()); err != nil {
		t.Fatalf("CWP/2 Connect on runtime-recovered listener failed: %v", err)
	}
}

func TestEmbeddableHTTPHandlerAndTrustedProxyPeerIP(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "http-proxy"}, "admin")
	cliRec, priv := registerTestClient(t, b, tenant.ID, "http-cli", nil)

	// 1. Non-loopback ProtocolHTTP MUST be refused with ErrForbidden!
	if _, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTP, BindAddr: "0.0.0.0", Port: 0, Hostname: "bad.http.test",
	}, "admin"); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-loopback ProtocolHTTP, got %v", err)
	}

	// 2. TrustedProxyCIDRs = ["127.0.0.1/32"], SourceAllowlist = ["198.51.100.0/24"]:
	trustedLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID:          tenant.ID,
		Protocol:          model.ProtocolHTTP,
		BindAddr:          "127.0.0.1",
		Port:              0,
		Hostname:          "trusted.http.test",
		SourceAllowlist:   []string{"198.51.100.0/24"},
		TrustedProxyCIDRs: []string{"127.0.0.1/32"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", trustedLst.Port)

	// Allowed X-Real-Ip from trusted proxy 127.0.0.1 succeeds!
	trOK := client.NewHTTPTransport(addr, "trusted.http.test", map[string]string{"X-Real-Ip": "198.51.100.42"}, 64<<10, 5*time.Second)
	defer trOK.Close()
	cliOK, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, trOK)
	if err := cliOK.Connect(context.Background()); err != nil {
		t.Fatalf("trusted proxy X-Real-Ip failed: %v", err)
	}

	// Disallowed X-Real-Ip from trusted proxy 127.0.0.1 fails with 403!
	trDenied := client.NewHTTPTransport(addr, "trusted.http.test", map[string]string{"X-Real-Ip": "203.0.113.9"}, 64<<10, 5*time.Second)
	defer trDenied.Close()
	cliDenied, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, trDenied)
	if err := cliDenied.Connect(context.Background()); err == nil {
		t.Fatal("disallowed X-Real-Ip bypassed SourceAllowlist")
	}

	// 3. Empty TrustedProxyCIDRs MUST ignore spoofed X-Real-Ip (fail-closed against spoofing)!
	untrustedLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID:        tenant.ID,
		Protocol:        model.ProtocolHTTP,
		BindAddr:        "127.0.0.1",
		Port:            0,
		Hostname:        "untrusted.http.test",
		SourceAllowlist: []string{"198.51.100.0/24"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	trSpoof := client.NewHTTPTransport(fmt.Sprintf("127.0.0.1:%d", untrustedLst.Port), "untrusted.http.test",
		map[string]string{"X-Real-Ip": "198.51.100.42"}, 64<<10, 5*time.Second)
	defer trSpoof.Close()
	cliSpoof, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, trSpoof)
	if err := cliSpoof.Connect(context.Background()); err == nil {
		t.Fatal("spoofed X-Real-Ip bypassed SourceAllowlist when TrustedProxyCIDRs was empty!")
	}

	// 4. In-process EmbedHTTPHandler + WithVerifiedPeerIP:
	handler, err := b.EmbedHTTPHandler(untrustedLst.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Verify denied IP -> 403, allowed verified IP -> passes source check (reaches frame decode -> 400 on bad body).
	recDeny := httptest.NewRecorder()
	reqDeny := httptest.NewRequest(http.MethodPost, "/cwp/v2/exchange", bytes.NewReader([]byte("x")))
	reqDeny = reqDeny.WithContext(listener.WithVerifiedPeerIP(reqDeny.Context(), netip.MustParseAddr("203.0.113.5")))
	handler.ServeHTTP(recDeny, reqDeny)
	if recDeny.Code != http.StatusForbidden {
		t.Fatalf("EmbedHTTPHandler denied IP: expected 403, got %d", recDeny.Code)
	}

	recAllow := httptest.NewRecorder()
	reqAllow := httptest.NewRequest(http.MethodPost, "/cwp/v2/exchange", bytes.NewReader([]byte("x")))
	reqAllow = reqAllow.WithContext(listener.WithVerifiedPeerIP(reqAllow.Context(), netip.MustParseAddr("198.51.100.55")))
	handler.ServeHTTP(recAllow, reqAllow)
	if recAllow.Code != http.StatusBadRequest {
		t.Fatalf("EmbedHTTPHandler allowed IP: expected 400 (past source check), got %d", recAllow.Code)
	}
}
