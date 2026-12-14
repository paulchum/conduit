package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/backend"
	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/dnswire"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

func TestMalformedInputSafetyAllTransports(t *testing.T) {
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.PerIPRatePerSec = 5000
		cfg.Limits.PerIPBurst = 5000
	})
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "malformed"}, "admin")
	tcpLst, _ := b.CreateListener(model.CreateListenerRequest{TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0}, "admin")
	udpLst, _ := b.CreateListener(model.CreateListenerRequest{TenantID: tenant.ID, Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 0}, "admin")
	httpsLst, _ := b.CreateListener(model.CreateListenerRequest{TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "mal.example.test"}, "admin")
	dnsLst, _ := b.CreateListener(model.CreateListenerRequest{TenantID: tenant.ID, Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 0, Hostname: "mal.dns.test"}, "admin")

	// 1. Blast malformed TCP payloads (bad magic, 0xFFFFFFFF length prefix attempting OOM, truncated body, unencrypted TaskPush)
	oversizedHdr := make([]byte, protocol.HeaderSize)
	oversizedHdr[0], oversizedHdr[1], oversizedHdr[2], oversizedHdr[3] = 'C', 'W', 1, byte(protocol.MsgHelloInit)
	binary.BigEndian.PutUint32(oversizedHdr[34:38], 0xFFFFFFFF)

	tcpInputs := [][]byte{
		[]byte("NOT_A_VALID_FRAME"),
		oversizedHdr,
		[]byte{'C', 'W', 99, 1, 0, 0},
		bytes.Repeat([]byte{0xAA}, 512),
	}
	for _, raw := range tcpInputs {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpLst.Port), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write(raw)
		buf := make([]byte, 128)
		_, _ = conn.Read(buf)
		_ = conn.Close()
	}

	// 2. Blast malformed UDP datagrams (random garbage + oversized datagram)
	uconn, _ := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udpLst.Port))
	_, _ = uconn.Write([]byte("garbage"))
	_, _ = uconn.Write(oversizedHdr)
	_, _ = uconn.Write(make([]byte, 1450))
	_ = uconn.Close()

	// 3. Blast malformed DNS UDP & TCP packets (compression loop 0xC0 0x0C, bad base32, oversized TCP DNS length)
	loopPkt := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 16, 0, 1}
	du, _ := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", dnsLst.Port))
	_, _ = du.Write(loopPkt)
	_, _ = du.Write([]byte{0x01, 0x02})
	badQ, _ := dnswire.BuildQuery(1, "notbase32!.mal.dns.test", dnswire.QTypeTXT)
	_, _ = du.Write(badQ)
	_ = du.Close()

	dt, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", dnsLst.Port), 2*time.Second)
	if err == nil {
		// Claim 60000-byte TCP DNS packet (exceeds MaxDNSPacketBytes=4096 -> rejected BEFORE allocation!)
		_, _ = dt.Write([]byte{0xEA, 0x60, 0, 0})
		_ = dt.Close()
	}

	// 4. Blast malformed HTTPS body
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(httpsLst.TLSCertPEM)
	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768},
				ServerName:       "mal.example.test",
				RootCAs:          pool,
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", httpsLst.Port))
			},
		},
		Timeout: 3 * time.Second,
	}
	resp, err := hc.Post("https://mal.example.test/cwp/v2/exchange", "application/octet-stream", bytes.NewReader(oversizedHdr))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed HTTPS frame, got %d", resp.StatusCode)
	}

	// Wait briefly for UDP/DNS handlers to process
	time.Sleep(100 * time.Millisecond)
	if b.MetricsSnapshot().MalformedInputs < 5 {
		t.Fatalf("expected MalformedInputs >= 5, got %d", b.MetricsSnapshot().MalformedInputs)
	}

	// 5. Verify a legitimate client STILL connects & completes work cleanly!
	cliRec, priv := registerTestClient(t, b, tenant.ID, "good-after-mal", nil)
	tr, err := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", tcpLst.Port), 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr)
	defer cli.CloseTransport()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("healthy client failed after malformed input blast: %v", err)
	}
}

func TestSlowClientBackpressureAndRecovery(t *testing.T) {
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.MaxOutboundFramesPerConn = 2
		cfg.Limits.WriteTimeout = 200 * time.Millisecond
		cfg.Limits.MaxQueuedTasksPerSession = 200
		cfg.Limits.MaxQueuedBytesPerSession = 16 << 20
		cfg.Limits.MaxQueuedBytesPerTenant = 16 << 20
		cfg.Limits.DefaultTenantQuota.MaxQueuedBytes = 16 << 20
		cfg.Limits.DefaultTenantQuota.MaxQueuedTasks = 256
	})
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "slow-clients"}, "admin")
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)

	// Connect Slow Client and Healthy Sibling Client on the SAME TCP listener.
	slowRec, slowPriv := registerTestClient(t, b, tenant.ID, "slow", nil)
	fastRec, fastPriv := registerTestClient(t, b, tenant.ID, "fast", nil)

	trSlow, err := client.DialTCP(context.Background(), addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Shrink OS receive buffer on slow client to trigger backpressure quickly.
	if tc, ok := trSlow.RawConn().(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}
	slowCli, _ := client.New(client.Config{ClientID: slowRec.ID, ClientPrivKey: slowPriv, ServerPubKey: b.ServerPublicKey()}, trSlow)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := slowCli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	slowSID := slowCli.State().SessionIDStr

	trFast, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fastCli, _ := client.New(client.Config{ClientID: fastRec.ID, ClientPrivKey: fastPriv, ServerPubKey: b.ServerPublicKey()}, trFast)
	defer fastCli.CloseTransport()
	if err := fastCli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	fastSID := fastCli.State().SessionIDStr

	// Slow client NEVER calls Read() while we blast 80 tasks (44 KiB each = ~3.5 MiB >> loopback buffer + sendCh(2)).
	const slowTasks = 80
	payload := bytes.Repeat([]byte("S"), 44<<10)
	submittedIDs := make([]string, 0, slowTasks)
	for i := 0; i < slowTasks; i++ {
		tk, _, err := b.SubmitTask(tenant.ID, slowSID, "", payload, "admin")
		if err != nil {
			t.Fatalf("submit slow task %d: %v", i, err)
		}
		submittedIDs = append(submittedIDs, tk.ID)
	}

	// Prove healthy sibling client is COMPLETELY unaffected and fast!
	tkFast, _, err := b.SubmitTask(tenant.ID, fastSID, "", []byte("fast-ping"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	gotFast, err := fastCli.NextTask(ctx)
	if err != nil {
		t.Fatalf("healthy sibling impacted by slow client: %v", err)
	}
	if err := fastCli.ProcessTaskIdempotent(ctx, gotFast, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, append([]byte("fast:"), tp.Payload...)
	}); err != nil {
		t.Fatal(err)
	}
	waitForTaskResult(t, b, tenant.ID, fastSID, tkFast.ID, 3*time.Second)

	// Wait for slow client backpressure drop metric to fire!
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b.MetricsSnapshot().SlowClientDrops >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if b.MetricsSnapshot().SlowClientDrops < 1 {
		t.Fatalf("expected SlowClientDrops >= 1, got %d", b.MetricsSnapshot().SlowClientDrops)
	}
	_ = slowCli.CloseTransport()

	// Now slow client wakes up, reconnects, and resumes: ALL persisted tasks MUST be delivered cleanly!
	trSlow2, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	slowCli.AttachTransport(trSlow2)
	if err := slowCli.Resume(ctx); err != nil {
		t.Fatalf("slow client resume failed: %v", err)
	}
	for i := 0; i < slowTasks; i++ {
		got, err := slowCli.NextTask(ctx)
		if err != nil {
			t.Fatalf("resumed slow client NextTask %d: %v", i, err)
		}
		if err := slowCli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
			return 0, []byte("ok")
		}); err != nil {
			t.Fatalf("resumed slow client result %d: %v", i, err)
		}
	}
	waitForTaskResult(t, b, tenant.ID, slowSID, submittedIDs[len(submittedIDs)-1], 5*time.Second)
	if qb := b.MetricsSnapshot().QueuedBytes; qb != 0 {
		t.Fatalf("expected QueuedBytes to return to 0 after completion, got %d", qb)
	}
}

func TestBoundedResourceLimits(t *testing.T) {
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.MaxTotalConnections = 3
		cfg.Limits.MaxConnectionsPerListener = 2
		cfg.Limits.MaxPendingHandshakes = 3
		cfg.Limits.HandshakeTimeout = 250 * time.Millisecond
		cfg.Limits.MaxQueuedTasksPerSession = 3
		cfg.Limits.MaxQueuedBytesPerSession = 512
		cfg.Limits.PerIPRatePerSec = 500
		cfg.Limits.PerIPBurst = 500
	})
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "limits"}, "admin")
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)

	// 1. Connection hard limit (MaxConnectionsPerListener = 2): hold 2 raw sockets open, 3rd must be rejected!
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 16)
		_, rErr := c3.Read(buf)
		_ = c3.Close()
		if rErr == nil {
			t.Fatal("expected 3rd connection above MaxConnectionsPerListener=2 to be closed")
		}
	}
	if b.MetricsSnapshot().ConnectionsRejected < 1 {
		t.Fatalf("expected ConnectionsRejected >= 1, got %d", b.MetricsSnapshot().ConnectionsRejected)
	}
	_ = c1.Close()
	_ = c2.Close()
	time.Sleep(50 * time.Millisecond)

	// 2. Unauthenticated pending handshake flood cap (MaxPendingHandshakes = 3) over UDP!
	udpLst, _ := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	cliRec, priv := registerTestClient(t, b, tenant.ID, "lim-cli", nil)
	cidBin, _ := model.ParseBinaryID(cliRec.ID, "cli")

	uconn, _ := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udpLst.Port))
	for i := 0; i < 8; i++ {
		ephP384, _ := protocol.GenerateP384()
		ephKEM, _ := protocol.GenerateMLKEM1024()
		var nonce [32]byte
		_, _ = rand.Read(nonce[:])
		var hi protocol.HelloInit
		hi.ClientID = cidBin
		copy(hi.ClientP384Pub[:], ephP384.PublicKey().Bytes())
		copy(hi.ClientMLKEMEK[:], ephKEM.EncapsulationKey().Bytes())
		hi.ClientNonce = nonce
		hi.ClientTimestamp = time.Now().UTC().Unix()
		body := hi.Encode()
		f := protocol.Frame{
			Header: protocol.FrameHeader{Version: protocol.ProtocolVer2, Type: protocol.MsgHelloInit, BodyLen: uint32(len(body))},
			Body:   body,
		}
		dgrams, _ := protocol.FragmentForUDP(protocol.EncodeFrame(f), 1400)
		for _, dg := range dgrams {
			_, _ = uconn.Write(dg)
		}
	}
	_ = uconn.Close()
	time.Sleep(100 * time.Millisecond)
	if ph := b.MetricsSnapshot().PendingHandshakes; ph > 3 {
		t.Fatalf("PendingHandshakes exceeded hard limit 3: got %d", ph)
	}
	if b.MetricsSnapshot().BackpressureRejected < 1 {
		t.Fatalf("expected BackpressureRejected >= 1 from pending handshake cap")
	}
	// Wait for HandshakeTimeout (250ms) so unauthenticated pending entries expire cleanly!
	time.Sleep(300 * time.Millisecond)

	// 3. Task queue count & byte memory backpressure limits (MaxQueuedTasksPerSession=3, MaxQueuedBytesPerSession=512)
	tr, _ := client.DialTCP(context.Background(), addr, 65536, 5*time.Second)
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr)
	defer cli.CloseTransport()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	sid := cli.State().SessionIDStr

	// 2 x 200B = 400B OK; 3rd 200B -> 600B > 512B -> ErrBackpressure!
	if _, _, err := b.SubmitTask(tenant.ID, sid, "", make([]byte, 200), "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.SubmitTask(tenant.ID, sid, "", make([]byte, 200), "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.SubmitTask(tenant.ID, sid, "", make([]byte, 200), "admin"); !errors.Is(err, model.ErrBackpressure) {
		t.Fatalf("expected ErrBackpressure on byte budget overflow, got %v", err)
	}
	// Smaller 50B task fits in 512B (count=3) -> 4th 10B task exceeds task count=3 -> ErrBackpressure!
	if _, _, err := b.SubmitTask(tenant.ID, sid, "", make([]byte, 50), "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.SubmitTask(tenant.ID, sid, "", make([]byte, 10), "admin"); !errors.Is(err, model.ErrBackpressure) {
		t.Fatalf("expected ErrBackpressure on task count overflow, got %v", err)
	}
	if b.MetricsSnapshot().QueuedBytes != 450 {
		t.Fatalf("expected exact QueuedBytes=450, got %d", b.MetricsSnapshot().QueuedBytes)
	}
}

func TestReconnectStorm(t *testing.T) {
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.PerIPRatePerSec = 5000
		cfg.Limits.PerIPBurst = 5000
		cfg.Limits.HandshakeRatePerSec = 5000
		cfg.Limits.HandshakeBurst = 5000
	})
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "storm"}, "admin")
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
	cliRec, priv := registerTestClient(t, b, tenant.ID, "storm-cli", nil)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Initial session establish
	tr0, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	baseCli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr0)
	if err := baseCli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	baseState := baseCli.State()
	_ = baseCli.CloseTransport()

	startGoroutines := runtime.NumGoroutine()

	// Phase 1: 20 goroutines simultaneously storming Resume() for the exact same session epoch!
	const stormN = 20
	var wins atomic.Int32
	var winningState client.ResumableState
	var winMu sync.Mutex
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < stormN; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			tr, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
			if err != nil {
				return
			}
			c, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr)
			c.RestoreState(baseState)
			if err := c.Resume(ctx); err == nil {
				wins.Add(1)
				winMu.Lock()
				winningState = c.State()
				winMu.Unlock()
			}
			_ = c.CloseTransport()
		}()
	}
	close(gate)
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("expected EXACTLY 1 winner in simultaneous epoch resume storm, got %d", wins.Load())
	}

	// Phase 2: Rapid sequential reconnect storm + task execution
	baseCli.RestoreState(winningState)
	const taskCount = 10
	taskIDs := make([]string, 0, taskCount)
	for i := 0; i < taskCount; i++ {
		tk, _, err := b.SubmitTask(tenant.ID, baseState.SessionIDStr, "", []byte(fmt.Sprintf("storm-%d", i)), "admin")
		if err != nil {
			t.Fatal(err)
		}
		taskIDs = append(taskIDs, tk.ID)
	}

	// Reconnect 10 times, completing 1 task per reconnect!
	for i := 0; i < taskCount; i++ {
		tr, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		baseCli.AttachTransport(tr)
		if err := baseCli.Resume(ctx); err != nil {
			t.Fatalf("sequential resume %d: %v", i, err)
		}
		got, err := baseCli.NextTask(ctx)
		if err != nil {
			t.Fatalf("NextTask %d: %v", i, err)
		}
		if err := baseCli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
			return 0, append([]byte("ok:"), tp.Payload...)
		}); err != nil {
			t.Fatalf("ProcessTask %d: %v", i, err)
		}
		_ = baseCli.CloseTransport()
	}

	for _, tid := range taskIDs {
		waitForTaskResult(t, b, tenant.ID, baseState.SessionIDStr, tid, 5*time.Second)
	}

	time.Sleep(150 * time.Millisecond)
	endGoroutines := runtime.NumGoroutine()
	if endGoroutines > startGoroutines+30 {
		t.Fatalf("possible goroutine leak after reconnect storm: start=%d end=%d", startGoroutines, endGoroutines)
	}
}

func TestPartialFailureRecoveryDegradedListener(t *testing.T) {
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)
	b1, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b1.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	tenant, _ := b1.CreateTenant(model.CreateTenantRequest{Name: "partial"}, "admin")
	l1, err := b1.CreateListener(model.CreateListenerRequest{TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	l2, err := b1.CreateListener(model.CreateListenerRequest{TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	cliRec, priv := registerTestClient(t, b1, tenant.ID, "p-cli", nil)
	if err := b1.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Externally occupy l2's port before restarting backend!
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", l2.Port))
	if err != nil {
		t.Fatalf("occupy l2 port: %v", err)
	}
	defer blocker.Close()

	b2, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b2.Start(context.Background()); err != nil {
		t.Fatalf("partial bind failure must not prevent startup: %v", err)
	}
	defer b2.Shutdown(context.Background())

	got1, _ := b2.GetListener(tenant.ID, l1.ID)
	got2, _ := b2.GetListener(tenant.ID, l2.ID)
	if got1.State != model.ListenerActive {
		t.Fatalf("expected healthy l1 active, got %s", got1.State)
	}
	if got2.State != model.ListenerDegraded || got2.LastError == "" {
		t.Fatalf("expected blocked l2 degraded with error, got state=%s err=%q", got2.State, got2.LastError)
	}

	// Prove l1 STILL serves live authenticated traffic despite l2's partial bind failure!
	tr, err := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", l1.Port), 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b2.ServerPublicKey()}, tr)
	defer cli.CloseTransport()
	if err := cli.Connect(context.Background()); err != nil {
		t.Fatalf("healthy l1 connect failed: %v", err)
	}
}
