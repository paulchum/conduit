package tests

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/backend"
	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/storage"
)

func TestTenantIsolationControlAndCallbackPlane(t *testing.T) {
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.ControlListenAddr = "127.0.0.1:0"
		cfg.ControlTokens = []model.ControlToken{
			{Name: "admin", Token: "tok-admin", Role: "admin"},
		}
	})

	// Create two isolated tenants with tight quotas on Tenant A to also prove quota isolation.
	tA, err := b.CreateTenant(model.CreateTenantRequest{
		Name: "tenant-A",
		Quota: model.TenantQuota{
			MaxListeners:   8,
			MaxSessions:    8,
			MaxQueuedTasks: 2,
			MaxQueuedBytes: 1024,
		},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tB, err := b.CreateTenant(model.CreateTenantRequest{
		Name: "tenant-B",
		Quota: model.TenantQuota{
			MaxListeners:   8,
			MaxSessions:    8,
			MaxQueuedTasks: 8,
			MaxQueuedBytes: 8192,
		},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	b.AddControlToken(model.ControlToken{Name: "tokA", Token: "secret-tenant-A", Role: "tenant", TenantID: tA.ID})
	b.AddControlToken(model.ControlToken{Name: "tokB", Token: "secret-tenant-B", Role: "tenant", TenantID: tB.ID})

	cliA, privA := registerTestClient(t, b, tA.ID, "agentA", nil)
	cliB, privB := registerTestClient(t, b, tB.ID, "agentB", nil)

	// Cross-tenant key reuse MUST be rejected!
	if _, err := b.CreateClient(tB.ID, "dup-key", cliA.PublicKey, nil, "admin"); !errors.Is(err, model.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists on duplicate client pubkey across tenants, got %v", err)
	}

	// Create listeners for A and B (including shared-port HTTPS SNI virtual hosts!).
	tcpA, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tA.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tcpB, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tB.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	httpsA, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tA.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "a.iso.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	httpsB, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tB.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: httpsA.Port, Hostname: "b.iso.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Callback-plane isolation: Client A MUST fail connecting to Tenant B's TCP listener!
	trBad, err := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", tcpB.Port), 65536, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	badCli, _ := client.New(client.Config{ClientID: cliA.ID, ClientPrivKey: privA, ServerPubKey: b.ServerPublicKey()}, trBad)
	if err := badCli.Connect(ctx); err == nil {
		t.Fatal("cross-tenant callback handshake MUST fail")
	}
	_ = badCli.CloseTransport()

	// 2. Callback-plane session establishment on own listeners succeeds.
	trA, _ := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", tcpA.Port), 65536, 3*time.Second)
	cA, _ := client.New(client.Config{ClientID: cliA.ID, ClientPrivKey: privA, ServerPubKey: b.ServerPublicKey()}, trA)
	defer cA.CloseTransport()
	if err := cA.Connect(ctx); err != nil {
		t.Fatalf("tenant A connect: %v", err)
	}

	trB, _ := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", tcpB.Port), 65536, 3*time.Second)
	cB, _ := client.New(client.Config{ClientID: cliB.ID, ClientPrivKey: privB, ServerPubKey: b.ServerPublicKey()}, trB)
	defer cB.CloseTransport()
	if err := cB.Connect(ctx); err != nil {
		t.Fatalf("tenant B connect: %v", err)
	}

	// 3. Cross-tenant session RESUME MUST fail!
	_ = cA.CloseTransport()
	trCrossResume, _ := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", tcpB.Port), 65536, 3*time.Second)
	cA.AttachTransport(trCrossResume)
	if err := cA.Resume(ctx); err == nil {
		t.Fatal("cross-tenant session resume MUST fail")
	}
	_ = cA.CloseTransport()

	// Re-attach A to its own listener (proves legitimate resume still works).
	trA2, _ := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", tcpA.Port), 65536, 3*time.Second)
	cA.AttachTransport(trA2)
	if err := cA.Resume(ctx); err != nil {
		t.Fatalf("same-tenant resume failed: %v", err)
	}

	// 4. HTTPS domain-fronting isolation: TLS SNI=a.iso.test + HTTP Host=b.iso.test MUST return 421!
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(httpsA.TLSCertPEM)
	dfClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768},
				ServerName:       "a.iso.test",
				RootCAs:          pool,
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", httpsB.Port))
			},
		},
		Timeout: 3 * time.Second,
	}
	req, _ := http.NewRequest("POST", "https://a.iso.test/cwp/v2/exchange", bytes.NewReader([]byte("test")))
	req.Host = "b.iso.test"
	resp, err := dfClient.Do(req)
	if err != nil {
		t.Fatalf("domain fronting test request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 Misdirected Request for SNI/Host tenant mismatch, got %d", resp.StatusCode)
	}

	// 5. Control-plane isolation: Tenant A token CANNOT inspect, delete, or submit tasks to Tenant B!
	ctrlBase := "http://" + b.ControlAddr()
	doCtrl := func(method, path, tok string, body any) int {
		var r io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			r = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, ctrlBase+path, r)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}

	if code := doCtrl("GET", "/v1/listeners/"+tcpB.ID, "secret-tenant-A", nil); code != http.StatusNotFound {
		t.Fatalf("tenant A inspecting tenant B listener: want 404, got %d", code)
	}
	if code := doCtrl("DELETE", "/v1/listeners/"+tcpB.ID, "secret-tenant-A", nil); code != http.StatusNotFound {
		t.Fatalf("tenant A deleting tenant B listener: want 404, got %d", code)
	}
	if code := doCtrl("GET", "/v1/sessions/"+cB.State().SessionIDStr, "secret-tenant-A", nil); code != http.StatusNotFound {
		t.Fatalf("tenant A inspecting tenant B session: want 404, got %d", code)
	}
	if code := doCtrl("POST", "/v1/sessions/"+cB.State().SessionIDStr+"/tasks", "secret-tenant-A", model.SubmitTaskRequest{
		PayloadBase64: base64.StdEncoding.EncodeToString([]byte("evil")),
	}); code != http.StatusNotFound {
		t.Fatalf("tenant A submitting task to tenant B session: want 404, got %d", code)
	}
	if code := doCtrl("POST", "/v1/listeners", "secret-tenant-A", model.CreateListenerRequest{
		TenantID: tB.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}); code != http.StatusForbidden {
		t.Fatalf("tenant A creating listener for tenant B: want 403, got %d", code)
	}

	// 6. Quota isolation: exhaust Tenant A's queued task quota (2 tasks) and verify Tenant B is unaffected!
	if _, _, err := b.SubmitTask(tA.ID, cA.State().SessionIDStr, "", []byte("a1"), "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.SubmitTask(tA.ID, cA.State().SessionIDStr, "", []byte("a2"), "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.SubmitTask(tA.ID, cA.State().SessionIDStr, "", []byte("a3"), "admin"); !errors.Is(err, model.ErrBackpressure) {
		t.Fatalf("expected ErrBackpressure when tenant A exceeds quota, got %v", err)
	}
	// Tenant B MUST still submit & complete tasks cleanly!
	tkB, _, err := b.SubmitTask(tB.ID, cB.State().SessionIDStr, "", []byte("b-ok"), "admin")
	if err != nil {
		t.Fatalf("tenant B affected by tenant A quota exhaustion: %v", err)
	}
	gotB, err := cB.NextTask(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := cB.ProcessTaskIdempotent(ctx, gotB, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, tp.Payload
	}); err != nil {
		t.Fatal(err)
	}
	waitForTaskResult(t, b, tB.ID, cB.State().SessionIDStr, tkB.ID, 5*time.Second)

	if b.MetricsSnapshot().TenantMismatchRejected < 3 {
		t.Fatalf("expected TenantMismatchRejected >= 3, got %d", b.MetricsSnapshot().TenantMismatchRejected)
	}
}

func TestReplayRejectionAllLayers(t *testing.T) {
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)
	b, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "replay"}, "admin")
	tcpLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	udpLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	cliRec, priv := registerTestClient(t, b, tenant.ID, "replay-cli", nil)

	var capturedMu sync.Mutex
	captured := make(map[protocol.MsgType][]byte)
	captureHook := func(f protocol.Frame, raw []byte) {
		capturedMu.Lock()
		if _, exists := captured[f.Header.Type]; !exists {
			captured[f.Header.Type] = append([]byte(nil), raw...)
		}
		capturedMu.Unlock()
	}

	tcpAddr := fmt.Sprintf("127.0.0.1:%d", tcpLst.Port)
	trTCP, _ := client.DialTCP(context.Background(), tcpAddr, 65536, 5*time.Second)
	cli, _ := client.New(client.Config{
		ClientID:       cliRec.ID,
		ClientPrivKey:  priv,
		ServerPubKey:   b.ServerPublicKey(),
		OnRawFrameSent: captureHook,
	}, trTCP)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendHeartbeat(ctx, 0); err != nil {
		t.Fatal(err)
	}

	// Helper to send a raw captured frame over a fresh TCP connection and verify server rejects it with MsgError!
	replayRawTCP := func(label string, raw []byte) {
		t.Helper()
		before := b.MetricsSnapshot().ReplayRejected
		conn, err := net.DialTimeout("tcp", tcpAddr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write(raw); err != nil {
			t.Fatal(err)
		}
		resp, err := protocol.ReadFrame(conn, 65536)
		if err == nil && resp.Header.Type != protocol.MsgError {
			t.Fatalf("%s replay unexpectedly accepted: frame type 0x%02x", label, resp.Header.Type)
		}
		if b.MetricsSnapshot().ReplayRejected <= before {
			t.Fatalf("%s replay did not increment ReplayRejected (before=%d after=%d)", label, before, b.MetricsSnapshot().ReplayRejected)
		}
	}

	// 1. Replay captured HELLO_INIT
	replayRawTCP("HELLO_INIT", captured[protocol.MsgHelloInit])
	// 2. Replay captured HELLO_FINISH
	replayRawTCP("HELLO_FINISH", captured[protocol.MsgHelloFinish])
	// 3. Replay captured encrypted Heartbeat (same seq on active epoch 1!)
	replayRawTCP("EncryptedHeartbeat_Epoch1", captured[protocol.MsgHeartbeat])

	// 4. Resume session to Epoch 2, capture RESUME_INIT/RESUME_FINISH, and replay Epoch 1 frame + RESUME frames!
	_ = cli.CloseTransport()
	trTCP2, _ := client.DialTCP(ctx, tcpAddr, 65536, 5*time.Second)
	cli.AttachTransport(trTCP2)
	if err := cli.Resume(ctx); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	replayRawTCP("StaleEpoch1Frame_AfterResume", captured[protocol.MsgHeartbeat])
	replayRawTCP("RESUME_INIT", captured[protocol.MsgResumeInit])
	replayRawTCP("RESUME_FINISH", captured[protocol.MsgResumeFinish])

	// 5. Expired timestamp outside clock skew window MUST be rejected!
	trSkew, _ := client.DialTCP(ctx, tcpAddr, 65536, 3*time.Second)
	skewCli, _ := client.New(client.Config{
		ClientID:      cliRec.ID,
		ClientPrivKey: priv,
		ServerPubKey:  b.ServerPublicKey(),
		NowFunc:       func() time.Time { return time.Now().Add(-30 * time.Minute) },
	}, trSkew)
	if err := skewCli.Connect(ctx); err == nil {
		t.Fatal("stale timestamp handshake MUST be rejected")
	}
	_ = skewCli.CloseTransport()

	// 6. UDP encrypted frame replay MUST be rejected!
	var udpHB []byte
	trUDP, _ := client.DialUDP(fmt.Sprintf("127.0.0.1:%d", udpLst.Port), 1400, 3*time.Second)
	cliUDP, _ := client.New(client.Config{
		ClientID:      cliRec.ID,
		ClientPrivKey: priv,
		ServerPubKey:  b.ServerPublicKey(),
		OnRawFrameSent: func(f protocol.Frame, raw []byte) {
			if f.Header.Type == protocol.MsgHeartbeat && udpHB == nil {
				udpHB = append([]byte(nil), raw...)
			}
		},
	}, trUDP)
	if err := cliUDP.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cliUDP.SendHeartbeat(ctx, 0); err != nil {
		t.Fatal(err)
	}
	beforeUDP := b.MetricsSnapshot().ReplayRejected
	rawUDP, _ := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udpLst.Port))
	_ = rawUDP.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = rawUDP.Write(udpHB)
	rbuf := make([]byte, 1400)
	n, err := rawUDP.Read(rbuf)
	_ = rawUDP.Close()
	if err == nil {
		if rf, dErr := protocol.DecodeFrame(rbuf[:n], 1400); dErr == nil && rf.Header.Type != protocol.MsgError {
			t.Fatalf("UDP replay accepted! type=0x%02x", rf.Header.Type)
		}
	}
	if b.MetricsSnapshot().ReplayRejected <= beforeUDP {
		t.Fatalf("UDP replay did not increment ReplayRejected")
	}
	_ = cliUDP.CloseTransport()
	_ = cli.CloseTransport()

	// 7. Full backend RESTART -> replaying pre-restart HELLO_INIT MUST STILL be rejected!
	if err := b.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	b2, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer b2.Shutdown(context.Background())

	conn, err := net.DialTimeout("tcp", tcpAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial recovered listener after restart: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write(captured[protocol.MsgHelloInit])
	resp, err := protocol.ReadFrame(conn, 65536)
	if err == nil && resp.Header.Type != protocol.MsgError {
		t.Fatalf("pre-restart HELLO_INIT replay accepted after restart!")
	}
	if b2.MetricsSnapshot().ReplayRejected < 1 {
		t.Fatalf("expected ReplayRejected >= 1 after restart, got %d", b2.MetricsSnapshot().ReplayRejected)
	}
}

func TestAtomicCollisionSafetyConcurrent(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{
		Name:  "collision-race",
		Quota: model.TenantQuota{MaxListeners: 100, MaxSessions: 100, MaxQueuedTasks: 100, MaxQueuedBytes: 1 << 20},
	}, "admin")

	// Allocate a free ephemeral port via temp probe so we know it's currently free.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(probe.Addr().(*net.TCPAddr).Port)
	_ = probe.Close()

	// Race 32 goroutines trying to create colliding TCP listeners on 0.0.0.0:port and 127.0.0.1:port!
	const racers = 32
	var wins atomic.Int32
	var collisions atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < racers; i++ {
		wg.Add(1)
		addr := "127.0.0.1"
		if i%2 == 0 {
			addr = "0.0.0.0"
		}
		go func(bindAddr string) {
			defer wg.Done()
			<-start
			_, err := b.CreateListener(model.CreateListenerRequest{
				TenantID: tenant.ID,
				Protocol: model.ProtocolTCP,
				BindAddr: bindAddr,
				Port:     port,
			}, "racer")
			if err == nil {
				wins.Add(1)
			} else if errors.Is(err, model.ErrCollision) {
				collisions.Add(1)
			} else {
				t.Errorf("unexpected non-collision error for %s:%d: %v", bindAddr, port, err)
			}
		}(addr)
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("expected EXACTLY 1 winner in concurrent wildcard/specific collision race, got %d", wins.Load())
	}
	if collisions.Load() != racers-1 {
		t.Fatalf("expected %d ErrCollision results, got %d", racers-1, collisions.Load())
	}

	// Race 16 goroutines trying to claim colliding HTTPS wildcard "*.race.test" vs "api.race.test" on same port!
	httpsBase, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "other.race.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	var hWins atomic.Int32
	var hCols atomic.Int32
	start2 := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		host := "api.race.test"
		if i%2 == 0 {
			host = "*.race.test"
		}
		go func(h string) {
			defer wg.Done()
			<-start2
			_, err := b.CreateListener(model.CreateListenerRequest{
				TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: httpsBase.Port, Hostname: h,
			}, "racer")
			if err == nil {
				hWins.Add(1)
			} else if errors.Is(err, model.ErrCollision) {
				hCols.Add(1)
			} else {
				t.Errorf("unexpected error on HTTPS host race: %v", err)
			}
		}(host)
	}
	close(start2)
	wg.Wait()

	if hWins.Load() != 1 || hCols.Load() != 15 {
		t.Fatalf("HTTPS wildcard race: expected 1 win & 15 collisions, got wins=%d cols=%d", hWins.Load(), hCols.Load())
	}
}

func TestSourceIPRestrictions(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "src-acl"}, "admin")

	// 1. Listener restricted to 198.51.100.0/24 MUST reject loopback 127.0.0.1!
	blockedTCP, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
		SourceAllowlist: []string{"198.51.100.0/24"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	blockedDNS, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 0,
		Hostname: "acl.example.test", SourceAllowlist: []string{"198.51.100.0/24"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	allowedTCP, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
		SourceAllowlist: []string{"127.0.0.1/32"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	cliAllowed, privAllowed := registerTestClient(t, b, tenant.ID, "cli-ok", []string{"127.0.0.1/32"})
	cliBlocked, privBlocked := registerTestClient(t, b, tenant.ID, "cli-blocked", []string{"198.51.100.5/32"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Listener ACL blocks TCP
	tr1, err := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", blockedTCP.Port), 65536, 2*time.Second)
	if err == nil {
		c1, _ := client.New(client.Config{ClientID: cliAllowed.ID, ClientPrivKey: privAllowed, ServerPubKey: b.ServerPublicKey()}, tr1)
		if cErr := c1.Connect(ctx); cErr == nil {
			t.Fatal("expected listener source allowlist to reject 127.0.0.1 over TCP")
		}
		_ = c1.CloseTransport()
	}

	// Listener ACL blocks DNS with REFUSED
	trDNS := client.NewDNSTransport(fmt.Sprintf("127.0.0.1:%d", blockedDNS.Port), "acl.example.test", false, 65536, 2*time.Second)
	cDNS, _ := client.New(client.Config{ClientID: cliAllowed.ID, ClientPrivKey: privAllowed, ServerPubKey: b.ServerPublicKey()}, trDNS)
	if err := cDNS.Connect(ctx); err == nil {
		t.Fatal("expected listener source allowlist to reject 127.0.0.1 over DNS")
	}

	// Client ACL blocks even on listener allowing 127.0.0.1
	tr2, _ := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", allowedTCP.Port), 65536, 2*time.Second)
	c2, _ := client.New(client.Config{ClientID: cliBlocked.ID, ClientPrivKey: privBlocked, ServerPubKey: b.ServerPublicKey()}, tr2)
	if err := c2.Connect(ctx); err == nil {
		t.Fatal("expected client source allowlist to reject 127.0.0.1")
	}
	_ = c2.CloseTransport()

	// Matching allowlist succeeds!
	tr3, _ := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", allowedTCP.Port), 65536, 2*time.Second)
	c3, _ := client.New(client.Config{ClientID: cliAllowed.ID, ClientPrivKey: privAllowed, ServerPubKey: b.ServerPublicKey()}, tr3)
	if err := c3.Connect(ctx); err != nil {
		t.Fatalf("expected allowed source to succeed, got %v", err)
	}
	_ = c3.Close(ctx, "ok")

	if b.MetricsSnapshot().SourceRejected < 3 {
		t.Fatalf("expected SourceRejected >= 3, got %d", b.MetricsSnapshot().SourceRejected)
	}
}

func TestAuditHashChainTamperDetection(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "audit-chain"}, "admin")
	_, _ = b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")

	if rep, err := b.VerifyAuditChain(nil); err != nil || rep.VerifiedRecords == 0 {
		t.Fatalf("VerifyAuditChain failed on intact log: rep=%+v err=%v", rep, err)
	}
	recs := b.ListAudit("", "", 0, 100)
	if len(recs) < 2 {
		t.Fatalf("expected audit records, got %d", len(recs))
	}
	// Prove tampering with any field invalidates ComputeAuditHash
	tampered := recs[len(recs)-1]
	tampered.Outcome = "tampered"
	if storage.ComputeAuditHash(tampered) == tampered.Hash {
		t.Fatal("audit hash failed to detect tampered record")
	}
}
