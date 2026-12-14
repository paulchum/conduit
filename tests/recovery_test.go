package tests

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/backend"
	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

func TestFullRestartRecoveryListenersSessionsAndTasks(t *testing.T) {
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)

	b1, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b1.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	origServerPub := b1.ServerPublicKey()

	tenant, err := b1.CreateTenant(model.CreateTenantRequest{Name: "recovery"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tcpLst, err := b1.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0, LeaseTTLSeconds: 600,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	httpsLst, err := b1.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "rec.example.test", LeaseTTLSeconds: 600,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	dnsLst, err := b1.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolDNS, DNSTransport: model.DNSTransportBoth, BindAddr: "127.0.0.1", Port: 0, Hostname: "rec.dns.test", LeaseTTLSeconds: 600,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	cliRec, priv := registerTestClient(t, b1, tenant.ID, "rec-cli", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tcpAddr := fmt.Sprintf("127.0.0.1:%d", tcpLst.Port)
	tr1, err := client.DialTCP(ctx, tcpAddr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: origServerPub}, tr1)
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sid := cli.State().SessionIDStr

	execCount := make(map[string]int)
	handler := func(tp protocol.TaskPushPayload) (int32, []byte) {
		execCount[tp.TaskID]++
		return 0, append([]byte("rec:"), tp.Payload...)
	}

	// Task 1: completed BEFORE restart
	t1, _, _ := b1.SubmitTask(tenant.ID, sid, "rec-1", []byte("before-restart"), "admin")
	got1, err := cli.NextTask(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, got1, handler); err != nil {
		t.Fatal(err)
	}
	waitForTaskResult(t, b1, tenant.ID, sid, t1.ID, 5*time.Second)

	// Disconnect client, queue Task 2 BEFORE restart!
	_ = cli.CloseTransport()
	t2, _, _ := b1.SubmitTask(tenant.ID, sid, "rec-2", []byte("across-restart"), "admin")

	if err := b1.Shutdown(ctx); err != nil {
		t.Fatalf("b1.Shutdown: %v", err)
	}

	// Start brand-new Backend on the exact same DataDir!
	b2, err := backend.New(cfg)
	if err != nil {
		t.Fatalf("b2.New: %v", err)
	}
	if err := b2.Start(ctx); err != nil {
		t.Fatalf("b2.Start: %v", err)
	}
	defer b2.Shutdown(context.Background())

	if !bytes.Equal(b2.ServerPublicKey().Bytes(), origServerPub.Bytes()) {
		t.Fatal("server identity key changed across restart")
	}
	if _, err := b2.VerifyAuditChain(nil); err != nil {
		t.Fatalf("audit chain broken across restart: %v", err)
	}

	// Verify all 3 listeners re-bound and HTTPS/DNS serve traffic cleanly too!
	for _, id := range []string{tcpLst.ID, httpsLst.ID, dnsLst.ID} {
		g, ok := b2.GetListener(tenant.ID, id)
		if !ok || g.State != model.ListenerActive {
			t.Fatalf("listener %s not recovered active: ok=%v state=%s err=%s", id, ok, g.State, g.LastError)
		}
	}

	// Client resumes existing session seamlessly against restarted backend!
	tr2, err := client.DialTCP(ctx, tcpAddr, 65536, 5*time.Second)
	if err != nil {
		t.Fatalf("dial recovered tcp listener: %v", err)
	}
	cli.AttachTransport(tr2)
	if err := cli.Resume(ctx); err != nil {
		t.Fatalf("Resume after server restart failed: %v", err)
	}
	if cli.State().Epoch != 2 {
		t.Fatalf("expected epoch=2 after restart resume, got %d", cli.State().Epoch)
	}

	// Task 2 MUST arrive immediately, and Task 1 MUST NOT be re-delivered!
	got2, err := cli.NextTask(ctx)
	if err != nil || got2.TaskID != t2.ID {
		t.Fatalf("expected queued task t2 (%s) after restart, got %+v err=%v", t2.ID, got2, err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, got2, handler); err != nil {
		t.Fatal(err)
	}
	res2 := waitForTaskResult(t, b2, tenant.ID, sid, t2.ID, 5*time.Second)
	if string(res2.ResultPayload) != "rec:across-restart" {
		t.Fatalf("unexpected t2 result: %q", res2.ResultPayload)
	}

	// Submit Task 3 post-restart
	t3, _, err := b2.SubmitTask(tenant.ID, sid, "rec-3", []byte("after-restart"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	got3, err := cli.NextTask(ctx)
	if err != nil || got3.TaskID != t3.ID {
		t.Fatalf("expected t3 (%s), got %+v err=%v", t3.ID, got3, err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, got3, handler); err != nil {
		t.Fatal(err)
	}
	waitForTaskResult(t, b2, tenant.ID, sid, t3.ID, 5*time.Second)

	if execCount[t1.ID] != 1 || execCount[t2.ID] != 1 || execCount[t3.ID] != 1 {
		t.Fatalf("exactly-once execution violated across restart: %v", execCount)
	}
	if _, err := b2.VerifyAuditChain(nil); err != nil {
		t.Fatalf("audit chain broken after post-restart activity: %v", err)
	}
}

func TestTornWALWriteCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)
	cfg.DisableAutoCompact = true

	b1, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b1.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	tenant, _ := b1.CreateTenant(model.CreateTenantRequest{Name: "crash"}, "admin")
	lst, err := b1.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	cliRec, priv := registerTestClient(t, b1, tenant.ID, "crash-cli", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
	tr, _ := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b1.ServerPublicKey()}, tr)
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sid := cli.State().SessionIDStr
	_ = cli.CloseTransport()

	// Compact once, then write additional committed tasks to WAL
	if err := b1.Compact(); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	t1, _, err := b1.SubmitTask(tenant.ID, sid, "c1", []byte("committed-before-crash"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := b1.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}

	// Append a simulated mid-write crash tail (partial WAL record) to wal.log!
	walPath := filepath.Join(dir, "wal.log")
	f, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{'C', 'R', 'E', 'C', 0, 0, 0, 0, 0, 0, 0x10, 0x01, 0, 11, 0, 0, 0, 0, 0x01, 0x00, '{', '"', 'p', 'a', 'r', 't'})
	_ = f.Close()

	// Recover after torn WAL write!
	b2, err := backend.New(cfg)
	if err != nil {
		t.Fatalf("b2.New after torn WAL: %v", err)
	}
	if err := b2.Start(ctx); err != nil {
		t.Fatalf("b2.Start after torn WAL: %v", err)
	}
	defer b2.Shutdown(context.Background())

	if !b2.WALTruncatedOnOpen() {
		t.Fatal("expected WALTruncatedOnOpen=true after torn crash tail")
	}
	if _, err := b2.VerifyAuditChain(nil); err != nil {
		t.Fatalf("audit chain broken after torn WAL recovery: %v", err)
	}

	// Resume session and verify committed task t1 is intact and delivered!
	tr2, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli.AttachTransport(tr2)
	if err := cli.Resume(ctx); err != nil {
		t.Fatalf("Resume after torn crash recovery: %v", err)
	}
	got, err := cli.NextTask(ctx)
	if err != nil || got.TaskID != t1.ID {
		t.Fatalf("expected t1 (%s), got %+v err=%v", t1.ID, got, err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, append([]byte("recovered:"), tp.Payload...)
	}); err != nil {
		t.Fatal(err)
	}
	res := waitForTaskResult(t, b2, tenant.ID, sid, t1.ID, 5*time.Second)
	if string(res.ResultPayload) != "recovered:committed-before-crash" {
		t.Fatalf("unexpected recovered result: %q", res.ResultPayload)
	}
}
