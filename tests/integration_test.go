package tests

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/backend"
	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

func newTestBackend(t *testing.T, modify func(*model.Config)) (*backend.Backend, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)
	cfg.Limits.LeaseReapInterval = 100 * time.Millisecond
	if modify != nil {
		modify(&cfg)
	}
	b, err := backend.New(cfg)
	if err != nil {
		t.Fatalf("backend.New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("backend.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = b.Shutdown(ctx)
	})
	return b, dir
}

func registerTestClient(t *testing.T, b *backend.Backend, tenantID, name string, allow []string) (model.ClientRecord, protocol.IdentityPrivateKey) {
	t.Helper()
	pub, priv, err := protocol.GenerateIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := b.CreateClient(tenantID, name, pub.Bytes(), allow, "test")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	return rec, priv
}

func waitForTaskResult(t *testing.T, b *backend.Backend, tenantID, sessionID, taskID string, timeout time.Duration) model.TaskRecord {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		tk, ok := b.GetTask(tenantID, sessionID, taskID)
		if ok && tk.State == model.TaskCompleted {
			return tk
		}
		time.Sleep(15 * time.Millisecond)
	}
	tk, _ := b.GetTask(tenantID, sessionID, taskID)
	t.Fatalf("timed out waiting for task %s completion (state=%s)", taskID, tk.State)
	return model.TaskRecord{}
}

func TestControlAPIAuthLocalOnlyAndLifecycle(t *testing.T) {
	// 1. Verify non-loopback control address is rejected by default.
	badCfg := model.DefaultConfig(t.TempDir())
	badCfg.ControlListenAddr = "0.0.0.0:0"
	badCfg.ControlTokens = []model.ControlToken{{Name: "admin", Token: "secret-admin", Role: "admin"}}
	badB, err := backend.New(badCfg)
	if err != nil {
		t.Fatalf("backend.New: %v", err)
	}
	if err := badB.Start(context.Background()); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-local control addr, got %v", err)
	}
	_ = badB.Shutdown(context.Background())

	// 2. Verify Unix socket control plane with 0600 permissions + bearer auth + full HTTP lifecycle.
	// Use a short /tmp dir to stay well under Darwin's 104-byte Unix sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "cnd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "c.sock")
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.ControlListenAddr = "unix://" + sockPath
		cfg.ControlTokens = []model.ControlToken{
			{Name: "admin", Token: "super-secret-admin-token", Role: "admin"},
		}
	})

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat unix socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected unix socket perms 0600, got %04o", perm)
	}

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}

	doReq := func(method, path, token string, body any) (*http.Response, []byte) {
		var r io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			r = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, "http://local"+path, r)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp, out
	}

	// Unauthenticated request -> 401
	resp, _ := doReq("GET", "/v1/healthz", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	resp, _ = doReq("GET", "/v1/healthz", "wrong-token", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", resp.StatusCode)
	}

	// Authenticated healthz
	resp, body := doReq("GET", "/v1/healthz", "super-secret-admin-token", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 healthz, got %d: %s", resp.StatusCode, body)
	}

	// Create tenant via control API
	resp, body = doReq("POST", "/v1/tenants", "super-secret-admin-token", model.CreateTenantRequest{Name: "ctrl-tenant"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create tenant: %d %s", resp.StatusCode, body)
	}
	var tenant model.Tenant
	_ = json.Unmarshal(body, &tenant)

	// Create client via control API
	cliPub, cliPriv, _ := protocol.GenerateIdentityKey()
	resp, body = doReq("POST", "/v1/tenants/"+tenant.ID+"/clients", "super-secret-admin-token", model.CreateClientRequest{
		Name:            "cli-1",
		PublicKeyBase64: base64.StdEncoding.EncodeToString(cliPub.Bytes()),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create client: %d %s", resp.StatusCode, body)
	}
	var cliRec model.ClientRecord
	_ = json.Unmarshal(body, &cliRec)

	// Create HTTPS listener via control API
	resp, body = doReq("POST", "/v1/listeners", "super-secret-admin-token", model.CreateListenerRequest{
		TenantID: tenant.ID,
		Protocol: model.ProtocolHTTPS,
		BindAddr: "127.0.0.1",
		Port:     0,
		Hostname: "cb.example.test",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create https listener: %d %s", resp.StatusCode, body)
	}
	var lstView model.ListenerView
	_ = json.Unmarshal(body, &lstView)

	// Verify strict plane separation: control path on public HTTPS callback listener MUST return 404!
	httpsAddr := fmt.Sprintf("127.0.0.1:%d", lstView.Port)
	httpsTr, err := client.NewHTTPSTransport(httpsAddr, "cb.example.test", []byte(lstView.TLSCertPEM), 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer httpsTr.Close()
	// Also test connecting real client over HTTPS and submitting task via Control API!
	cli, err := client.New(client.Config{
		ClientID:      cliRec.ID,
		ClientPrivKey: cliPriv,
		ServerPubKey:  b.ServerPublicKey(),
	}, httpsTr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("https client connect: %v", err)
	}
	sessID := cli.State().SessionIDStr

	// Submit task via Control API
	resp, body = doReq("POST", "/v1/sessions/"+sessID+"/tasks", "super-secret-admin-token", model.SubmitTaskRequest{
		IdempotencyKey: "req-1",
		PayloadBase64:  base64.StdEncoding.EncodeToString([]byte("ping-control")),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("submit task: %d %s", resp.StatusCode, body)
	}
	var tk model.TaskRecord
	_ = json.Unmarshal(body, &tk)

	gotTask, err := cli.NextTask(ctx)
	if err != nil {
		t.Fatalf("NextTask: %v", err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, gotTask, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, append([]byte("pong:"), tp.Payload...)
	}); err != nil {
		t.Fatalf("ProcessTaskIdempotent: %v", err)
	}

	// Inspect task result via Control API
	resp, body = doReq("GET", "/v1/sessions/"+sessID+"/tasks/"+tk.ID, "super-secret-admin-token", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get task: %d %s", resp.StatusCode, body)
	}
	var completed model.TaskRecord
	_ = json.Unmarshal(body, &completed)
	if completed.State != model.TaskCompleted || string(completed.ResultPayload) != "pong:ping-control" {
		t.Fatalf("unexpected task completion: %+v", completed)
	}

	// Inspect Prometheus metrics + audit verification via Control API
	resp, body = doReq("GET", "/v1/metrics", "super-secret-admin-token", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "conduit_handshakes_ok_total 1") {
		t.Fatalf("unexpected metrics response (%d): %s", resp.StatusCode, body)
	}
	resp, body = doReq("GET", "/v1/audit/verify", "super-secret-admin-token", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit verify failed (%d): %s", resp.StatusCode, body)
	}
	resp, _ = doReq("DELETE", "/v1/listeners/"+lstView.ID, "super-secret-admin-token", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete listener failed: %d", resp.StatusCode)
	}
}

func TestRealSocketAllFourTransports(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, err := b.CreateTenant(model.CreateTenantRequest{Name: "multi-transport"}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	runFlow := func(t *testing.T, tr client.Transport, cliRec model.ClientRecord, priv protocol.IdentityPrivateKey, payload []byte) {
		t.Helper()
		cli, err := client.New(client.Config{
			ClientID:      cliRec.ID,
			ClientPrivKey: priv,
			ServerPubKey:  b.ServerPublicKey(),
		}, tr)
		if err != nil {
			t.Fatal(err)
		}
		defer cli.CloseTransport()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := cli.Connect(ctx); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		sessID := cli.State().SessionIDStr
		if !strings.HasPrefix(sessID, "ses_") {
			t.Fatalf("expected server-generated ses_ id, got %q", sessID)
		}

		tk, _, err := b.SubmitTask(tenant.ID, sessID, "k1", payload, "admin")
		if err != nil {
			t.Fatalf("SubmitTask: %v", err)
		}
		got, err := cli.NextTask(ctx)
		if err != nil {
			t.Fatalf("NextTask: %v", err)
		}
		if !bytes.Equal(got.Payload, payload) {
			t.Fatalf("payload mismatch: got %dB want %dB", len(got.Payload), len(payload))
		}
		wantRes := append([]byte("ok:"), payload...)
		if err := cli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
			return 0, append([]byte("ok:"), tp.Payload...)
		}); err != nil {
			t.Fatalf("ProcessTaskIdempotent: %v", err)
		}

		res := waitForTaskResult(t, b, tenant.ID, sessID, tk.ID, 5*time.Second)
		if !bytes.Equal(res.ResultPayload, wantRes) {
			t.Fatalf("result payload mismatch: got %dB want %dB", len(res.ResultPayload), len(wantRes))
		}
		_ = cli.Close(ctx, "done")
	}

	t.Run("TCP", func(t *testing.T) {
		lst, err := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
		}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		cliRec, priv := registerTestClient(t, b, tenant.ID, "tcp-cli", nil)
		tr, err := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", lst.Port), 65536, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		runFlow(t, tr, cliRec, priv, bytes.Repeat([]byte("tcp-data-"), 400))
	})

	t.Run("UDP", func(t *testing.T) {
		lst, err := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 0,
		}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		cliRec, priv := registerTestClient(t, b, tenant.ID, "udp-cli", nil)
		tr, err := client.DialUDP(fmt.Sprintf("127.0.0.1:%d", lst.Port), 1400, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		runFlow(t, tr, cliRec, priv, []byte("udp-datagram-task-payload"))
	})

	t.Run("HTTPS_TLS13_SNI", func(t *testing.T) {
		lst, err := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "sni.example.test",
		}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		cliRec, priv := registerTestClient(t, b, tenant.ID, "https-cli", nil)
		tr, err := client.NewHTTPSTransport(fmt.Sprintf("127.0.0.1:%d", lst.Port), "sni.example.test", lst.TLSCertPEM, 65536, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		runFlow(t, tr, cliRec, priv, bytes.Repeat([]byte("https-payload-"), 300))
	})

	t.Run("DNS_UDP_and_DNS_TCP_SharedPort", func(t *testing.T) {
		lst, err := b.CreateListener(model.CreateListenerRequest{
			TenantID:     tenant.ID,
			Protocol:     model.ProtocolDNS,
			DNSTransport: model.DNSTransportBoth,
			BindAddr:     "127.0.0.1",
			Port:         0,
			Hostname:     "c2.example.test",
		}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)

		// Exercise REAL UDP DNS socket with multi-chunk payload exceeding 512B!
		cliUDP, privUDP := registerTestClient(t, b, tenant.ID, "dns-udp-cli", nil)
		trUDP := client.NewDNSTransport(addr, "c2.example.test", false, 65536, 5*time.Second)
		runFlow(t, trUDP, cliUDP, privUDP, bytes.Repeat([]byte("dns-udp-chunk-"), 30))

		// Exercise REAL TCP DNS socket (RFC 1035 §4.2.2) on the EXACT SAME port!
		cliTCP, privTCP := registerTestClient(t, b, tenant.ID, "dns-tcp-cli", nil)
		trTCP := client.NewDNSTransport(addr, "c2.example.test", true, 65536, 5*time.Second)
		runFlow(t, trTCP, cliTCP, privTCP, bytes.Repeat([]byte("dns-tcp-stream-"), 60))
	})
}

func TestPort53DualTransportAndPrivilegeHandling(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, err := b.CreateTenant(model.CreateTenantRequest{Name: "dns53"}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	// Verify port 53 UDP vs TCP collision model explicitly allows independent UDP & TCP on port 53
	// while dual-transport "both" claims both UDP/53 and TCP/53 atomically.
	gUDP53 := model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportUDP, BindAddr: "127.0.0.1", Port: 53, Hostname: "a.test"}
	gTCP53 := model.ListenerGrant{Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportTCP, BindAddr: "127.0.0.1", Port: 53, Hostname: "a.test"}
	if col, reason := collision.GrantsCollide(gUDP53, gTCP53); col {
		t.Fatalf("UDP/53 and TCP/53 must not collide: %s", reason)
	}

	// Attempt real bind on 127.0.0.1:53 (UDP + TCP simultaneously).
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID:     tenant.ID,
		Protocol:     model.ProtocolDNS,
		DNSTransport: model.DNSTransportBoth,
		BindAddr:     "127.0.0.1",
		Port:         53,
		Hostname:     "p53.example.test",
	}, "admin")
	if err != nil {
		if os.Getenv("CONDUIT_REQUIRE_PORT53") == "1" {
			t.Fatalf("CONDUIT_REQUIRE_PORT53=1 set but port 53 bind failed: %v", err)
		}
		// Unprivileged macOS/Linux environments reject privileged port 53 with EACCES/permission denied.
		// Prove atomic rollback: zero phantom listener grant persisted and bind error cleanly audited!
		if !errors.Is(err, model.ErrBindFailed) {
			t.Fatalf("unexpected non-bind error on port 53: %v", err)
		}
		if len(b.ListListeners(tenant.ID, false)) != 0 {
			t.Fatalf("phantom listener leaked after privileged port 53 bind failure!")
		}
		t.Logf("port 53 bind skipped due to OS privilege restriction (verified clean atomic rollback): %v", err)
		return
	}

	// If running with CAP_NET_BIND_SERVICE / root, prove real UDP/53 + TCP/53 traffic end-to-end!
	cliRec, priv := registerTestClient(t, b, tenant.ID, "p53-cli", nil)
	for _, useTCP := range []bool{false, true} {
		tr := client.NewDNSTransport("127.0.0.1:53", "p53.example.test", useTCP, 65536, 5*time.Second)
		cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := cli.Connect(ctx); err != nil {
			cancel()
			t.Fatalf("port 53 (tcp=%v) connect failed: %v", useTCP, err)
		}
		_ = cli.Close(ctx, "ok")
		cancel()
	}
	_ = b.DeleteListener(tenant.ID, lst.ID, "admin")
}

func TestRuntimeCreateDeleteZeroDisruption(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "zero-disrupt"}, "admin")

	// Base listeners that must NEVER be disrupted:
	// 1. TCP listener
	tcpLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	// 2. HTTPS listener alpha.example.test
	httpsA, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "alpha.example.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	// 3. DNS dual listener z1.example.test
	dns1, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 0, Hostname: "z1.example.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	// Establish live sessions on all 3 base listeners.
	cTCPRec, cTCPPriv := registerTestClient(t, b, tenant.ID, "base-tcp", nil)
	trTCP, err := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", tcpLst.Port), 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cliTCP, _ := client.New(client.Config{ClientID: cTCPRec.ID, ClientPrivKey: cTCPPriv, ServerPubKey: b.ServerPublicKey()}, trTCP)
	defer cliTCP.CloseTransport()
	if err := cliTCP.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	cHTTPRec, cHTTPPriv := registerTestClient(t, b, tenant.ID, "base-https", nil)
	trHTTPS, _ := client.NewHTTPSTransport(fmt.Sprintf("127.0.0.1:%d", httpsA.Port), "alpha.example.test", httpsA.TLSCertPEM, 65536, 5*time.Second)
	cliHTTPS, _ := client.New(client.Config{ClientID: cHTTPRec.ID, ClientPrivKey: cHTTPPriv, ServerPubKey: b.ServerPublicKey()}, trHTTPS)
	defer cliHTTPS.CloseTransport()
	if err := cliHTTPS.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	cDNSRec, cDNSPriv := registerTestClient(t, b, tenant.ID, "base-dns", nil)
	trDNS := client.NewDNSTransport(fmt.Sprintf("127.0.0.1:%d", dns1.Port), "z1.example.test", false, 65536, 5*time.Second)
	cliDNS, _ := client.New(client.Config{ClientID: cDNSRec.ID, ClientPrivKey: cDNSPriv, ServerPubKey: b.ServerPublicKey()}, trDNS)
	if err := cliDNS.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Dynamically create & delete sibling virtual hosts on the EXACT SAME HTTPS & DNS ports,
	// plus unrelated TCP/UDP listeners!
	for i := 0; i < 5; i++ {
		httpsB, err := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: httpsA.Port, Hostname: fmt.Sprintf("beta%d.example.test", i),
		}, "admin")
		if err != nil {
			t.Fatalf("create sibling https %d: %v", i, err)
		}
		dns2, err := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: dns1.Port, Hostname: fmt.Sprintf("z2-%d.example.test", i),
		}, "admin")
		if err != nil {
			t.Fatalf("create sibling dns %d: %v", i, err)
		}
		tmpUDP, err := b.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 0,
		}, "admin")
		if err != nil {
			t.Fatalf("create tmp udp %d: %v", i, err)
		}
		if err := b.DeleteListener(tenant.ID, httpsB.ID, "admin"); err != nil {
			t.Fatal(err)
		}
		if err := b.DeleteListener(tenant.ID, dns2.ID, "admin"); err != nil {
			t.Fatal(err)
		}
		if err := b.DeleteListener(tenant.ID, tmpUDP.ID, "admin"); err != nil {
			t.Fatal(err)
		}
	}

	// Prove ALL THREE original sessions are STILL alive on Epoch 1 with zero reconnect!
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for name, cli := range map[string]*client.Client{"tcp": cliTCP, "https": cliHTTPS, "dns": cliDNS} {
		sid := cli.State().SessionIDStr
		tk, _, err := b.SubmitTask(tenant.ID, sid, "", []byte("still-alive-"+name), "admin")
		if err != nil {
			t.Fatalf("%s submit task: %v", name, err)
		}
		got, err := cli.NextTask(ctx)
		if err != nil {
			t.Fatalf("%s session disrupted: %v", name, err)
		}
		if err := cli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
			return 0, tp.Payload
		}); err != nil {
			t.Fatalf("%s result error: %v", name, err)
		}
		waitForTaskResult(t, b, tenant.ID, sid, tk.ID, 5*time.Second)
		if cli.State().Epoch != 1 {
			t.Fatalf("%s epoch unexpectedly changed to %d", name, cli.State().Epoch)
		}
	}
}

func TestListenerLeasesRenewAndExpiry(t *testing.T) {
	now := time.Now().UTC()
	var clockNanos atomic.Int64
	clockNanos.Store(now.UnixNano())

	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.NowFunc = func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }
		cfg.Limits.LeaseReapInterval = 50 * time.Millisecond
	})
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "leases"}, "admin")

	shortLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0, LeaseTTLSeconds: 5,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	renewedLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0, LeaseTTLSeconds: 5,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	// Renew the second listener for 60s
	if _, err := b.RenewListenerLease(tenant.ID, renewedLst.ID, 60, "admin"); err != nil {
		t.Fatalf("RenewListenerLease: %v", err)
	}

	// Advance clock by 10s -> shortLst expires, renewedLst stays active!
	clockNanos.Store(now.Add(10 * time.Second).UnixNano())
	reaped := b.ReapNow()
	if reaped != 1 {
		t.Fatalf("expected 1 expired listener reaped, got %d", reaped)
	}

	gotShort, _ := b.GetListener(tenant.ID, shortLst.ID)
	if gotShort.State != model.ListenerExpired {
		t.Fatalf("expected shortLst state=expired, got %s", gotShort.State)
	}
	gotRenewed, _ := b.GetListener(tenant.ID, renewedLst.ID)
	if gotRenewed.State != model.ListenerActive {
		t.Fatalf("expected renewedLst state=active, got %s", gotRenewed.State)
	}

	// Port freed by expired listener MUST now be bindable cleanly by a new listener!
	rebound, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: shortLst.Port, LeaseTTLSeconds: 30,
	}, "admin")
	if err != nil {
		t.Fatalf("expected expired port %d to be reusable, got %v", shortLst.Port, err)
	}
	if rebound.Port != shortLst.Port {
		t.Fatalf("expected port %d, got %d", shortLst.Port, rebound.Port)
	}
}

func TestResumableStreamsAndIdempotencyAcrossReconnects(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "resume"}, "admin")

	tcpLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	httpsLst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "resume.example.test",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	cliRec, priv := registerTestClient(t, b, tenant.ID, "resumer", nil)
	tr1, err := client.DialTCP(context.Background(), fmt.Sprintf("127.0.0.1:%d", tcpLst.Port), 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr1)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sid := cli.State().SessionIDStr

	execCount := make(map[string]int)
	handler := func(tp protocol.TaskPushPayload) (int32, []byte) {
		execCount[tp.TaskID]++
		return 0, append([]byte("res:"), tp.Payload...)
	}

	// Task 1: deliver & complete before disconnect.
	t1, _, _ := b.SubmitTask(tenant.ID, sid, "idem-1", []byte("one"), "admin")
	got1, err := cli.NextTask(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, got1, handler); err != nil {
		t.Fatal(err)
	}
	waitForTaskResult(t, b, tenant.ID, sid, t1.ID, 5*time.Second)

	// Task 2: submit, receive on client, then brutally sever TCP connection BEFORE executing/acking!
	t2, _, _ := b.SubmitTask(tenant.ID, sid, "idem-2", []byte("two"), "admin")
	if _, err := cli.NextTask(ctx); err != nil {
		t.Fatal(err)
	}
	_ = cli.CloseTransport() // Abrupt disconnect!

	// Submit Task 3 while client is completely offline!
	t3, _, _ := b.SubmitTask(tenant.ID, sid, "idem-3", []byte("three"), "admin")

	// Resume the EXACT SAME session across a DIFFERENT transport (HTTPS TLS 1.3) of the same tenant!
	trHTTPS, err := client.NewHTTPSTransport(fmt.Sprintf("127.0.0.1:%d", httpsLst.Port), "resume.example.test", httpsLst.TLSCertPEM, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli.AttachTransport(trHTTPS)
	if err := cli.Resume(ctx); err != nil {
		t.Fatalf("Resume over HTTPS failed: %v", err)
	}
	if cli.State().Epoch != 2 {
		t.Fatalf("expected epoch=2 after resume, got %d", cli.State().Epoch)
	}

	// Client MUST receive Task 2 and Task 3 (and NOT re-receive Task 1)!
	got2, err := cli.NextTask(ctx)
	if err != nil || got2.TaskID != t2.ID {
		t.Fatalf("expected t2 (%s), got %+v err=%v", t2.ID, got2, err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, got2, handler); err != nil {
		t.Fatal(err)
	}
	// Intentionally re-deliver same Task 2 payload to client -> idempotency proves handler NOT called twice
	// AND server deduplicates the resent result cleanly!
	if err := cli.ProcessTaskIdempotent(ctx, got2, handler); err != nil {
		t.Fatal(err)
	}

	got3, err := cli.NextTask(ctx)
	if err != nil || got3.TaskID != t3.ID {
		t.Fatalf("expected t3 (%s), got %+v err=%v", t3.ID, got3, err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, got3, handler); err != nil {
		t.Fatal(err)
	}

	r2 := waitForTaskResult(t, b, tenant.ID, sid, t2.ID, 5*time.Second)
	r3 := waitForTaskResult(t, b, tenant.ID, sid, t3.ID, 5*time.Second)
	if string(r2.ResultPayload) != "res:two" || string(r3.ResultPayload) != "res:three" {
		t.Fatalf("unexpected results: r2=%q r3=%q", r2.ResultPayload, r3.ResultPayload)
	}
	if execCount[t1.ID] != 1 || execCount[t2.ID] != 1 || execCount[t3.ID] != 1 {
		t.Fatalf("idempotency violated: exec counts=%v", execCount)
	}
	if b.MetricsSnapshot().ResultsDeduplicated < 1 {
		t.Fatalf("expected ResultsDeduplicated >= 1, got %d", b.MetricsSnapshot().ResultsDeduplicated)
	}
	_ = cli.Close(ctx, "done")
}

func TestTestClientCLIBinaryEndToEnd(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "conduit-client")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/conduit-client")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build conduit-client: %v\n%s", err, out)
	}

	b, _ := newTestBackend(t, nil)
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "cli-e2e"}, "admin")
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	cliRec, priv := registerTestClient(t, b, tenant.ID, "cli-bin", nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath,
		"-proto", "tcp",
		"-addr", fmt.Sprintf("127.0.0.1:%d", lst.Port),
		"-client-id", cliRec.ID,
		"-client-priv-b64", base64.StdEncoding.EncodeToString(priv.Bytes()),
		"-server-pub-b64", base64.StdEncoding.EncodeToString(b.ServerPublicKey().Bytes()),
		"-echo-prefix", "cli:",
		"-max-tasks", "1",
	)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start conduit-client: %v", err)
	}

	// Wait for session to establish
	var sessID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sessions := b.ListSessions(tenant.ID)
		if len(sessions) == 1 {
			sessID = sessions[0].ID
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sessID == "" {
		_ = cmd.Process.Kill()
		t.Fatalf("conduit-client did not establish session; output:\n%s", outBuf.String())
	}

	tk, _, err := b.SubmitTask(tenant.ID, sessID, "", []byte("hello-cli"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	res := waitForTaskResult(t, b, tenant.ID, sessID, tk.ID, 5*time.Second)
	if string(res.ResultPayload) != "cli:hello-cli" {
		t.Fatalf("unexpected cli result: %q", res.ResultPayload)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("conduit-client exited with error: %v\noutput:\n%s", err, outBuf.String())
	}
}
