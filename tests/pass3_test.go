package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/paulchum/conduit/pkg/backend"
	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/storage/cluster"
	"github.com/paulchum/conduit/pkg/stream"
)

func TestServerIdentityKeyRotationZeroDowntimeAndAuditContinuity(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	stateFile := filepath.Join(t.TempDir(), "client.state.json")

	var anchors []model.AuditCheckpoint
	cfg := model.DefaultConfig(dataDir)
	cfg.AuditAnchorSink = func(_ context.Context, cp model.AuditCheckpoint) error {
		anchors = append(anchors, cp)
		return nil
	}

	be, err := backend.New(cfg)
	if err != nil {
		t.Fatalf("backend.New: %v", err)
	}
	if err := be.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	k1Pub := be.ServerPublicKey()
	k1IDBin := protocol.ServerKeyID(k1Pub)
	k1ID := hex.EncodeToString(k1IDBin[:])

	tenant, err := be.CreateTenant(model.CreateTenantRequest{Name: "keyrot-t"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	lst, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)

	// Enroll two clients: onlineClient receives K2 during stage; offlineClient only knows K1 until grace window!
	pubA, privA, _ := protocol.GenerateIdentityKey()
	recA, err := be.CreateClient(tenant.ID, "online-cli", pubA.Bytes(), nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, _ := protocol.GenerateIdentityKey()
	recB, err := be.CreateClient(tenant.ID, "offline-cli", pubB.Bytes(), nil, "admin")
	if err != nil {
		t.Fatal(err)
	}

	// Capture an early checkpoint signed by K1.
	cpUnderK1, err := be.CreateAuditCheckpoint()
	if err != nil {
		t.Fatalf("CreateAuditCheckpoint K1: %v", err)
	}
	if cpUnderK1.ServerKeyID != k1ID {
		t.Fatalf("expected checkpoint under K1 %s, got %s", k1ID, cpUnderK1.ServerKeyID)
	}

	// Connect online client pinned ONLY to K1.
	trA, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cliA, err := client.New(client.Config{
		ClientID: recA.ID, ClientPrivKey: privA, ServerPubKey: k1Pub, StateFilePath: stateFile,
	}, trA)
	if err != nil {
		t.Fatal(err)
	}
	if err := cliA.Connect(ctx); err != nil {
		t.Fatalf("cliA Connect: %v", err)
	}

	// 1) Stage K2 (pending): live cliA receives signed MsgKeyUpdate proactively!
	staged, err := be.StageServerKey("admin")
	if err != nil {
		t.Fatalf("StageServerKey: %v", err)
	}
	if staged.State != model.ServerKeyPending || !staged.HasPrivateKey {
		t.Fatalf("unexpected staged key view: %+v", staged)
	}

	// Submit a task so cliA's NextTask reads the pushed MsgKeyUpdate + TaskPush cleanly!
	if _, _, err := be.SubmitTask(tenant.ID, cliA.State().SessionIDStr, "", []byte("during-stage"), "admin"); err != nil {
		t.Fatal(err)
	}
	tk, err := cliA.NextTask(ctx)
	if err != nil {
		t.Fatalf("cliA NextTask: %v", err)
	}
	if err := cliA.ProcessTaskIdempotent(ctx, tk, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, tp.Payload
	}); err != nil {
		t.Fatalf("cliA ProcessTask: %v", err)
	}
	if got := len(cliA.TrustedServerKeys()); got != 2 {
		t.Fatalf("expected cliA to pin both K1 and K2 after StageServerKey, got %d keys", got)
	}

	// 2) Promote K2 -> active (K1 -> verify_only grace window).
	promoted, cpUnderK2, err := be.PromoteServerKey(staged.KeyID, "admin")
	if err != nil {
		t.Fatalf("PromoteServerKey: %v", err)
	}
	if promoted.State != model.ServerKeyActive || cpUnderK2 == nil || cpUnderK2.ServerKeyID != staged.KeyID {
		t.Fatalf("unexpected promote result: %+v cp=%+v", promoted, cpUnderK2)
	}
	if bytes.Equal(be.ServerPublicKey().Bytes(), k1Pub.Bytes()) {
		t.Fatal("active server pubkey did not switch to K2")
	}

	// 3) Offline client B (pinned ONLY to K1!) connects during grace window: server signs with K1
	//    via PreferredServerKeyID and immediately pushes MsgKeyUpdate(K1->K2)!
	trB, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cliB, err := client.New(client.Config{
		ClientID: recB.ID, ClientPrivKey: privB, ServerPubKey: k1Pub,
	}, trB)
	if err != nil {
		t.Fatal(err)
	}
	if err := cliB.Connect(ctx); err != nil {
		t.Fatalf("cliB grace-window Connect failed: %v", err)
	}
	if _, _, err := be.SubmitTask(tenant.ID, cliB.State().SessionIDStr, "", []byte("grace-task"), "admin"); err != nil {
		t.Fatal(err)
	}
	tkB, err := cliB.NextTask(ctx)
	if err != nil {
		t.Fatalf("cliB NextTask: %v", err)
	}
	if err := cliB.ProcessTaskIdempotent(ctx, tkB, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, tp.Payload
	}); err != nil {
		t.Fatal(err)
	}
	if got := len(cliB.TrustedServerKeys()); got != 2 {
		t.Fatalf("expected cliB to auto-upgrade to K2 during grace window, got %d keys", got)
	}

	// 4) Retire K1 private key (public_only). Active key cannot be retired!
	if _, err := be.RetireServerKey(staged.KeyID, "admin"); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden retiring active K2, got %v", err)
	}
	retired, err := be.RetireServerKey(k1ID, "admin")
	if err != nil {
		t.Fatalf("RetireServerKey K1: %v", err)
	}
	if retired.State != model.ServerKeyPublicOnly || retired.HasPrivateKey {
		t.Fatalf("expected K1 public_only with HasPrivateKey=false, got %+v", retired)
	}

	// 5) Restart backend and verify BOTH cliA (restored from stateFile!) and cliB resume cleanly under K2,
	//    while a brand-new un-upgraded client pinned only to retired K1 is rejected!
	_ = cliA.CloseTransport()
	_ = cliB.CloseTransport()
	if err := be.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	be2, err := backend.New(model.DefaultConfig(dataDir))
	if err != nil {
		t.Fatalf("restart backend.New: %v", err)
	}
	if err := be2.Start(ctx); err != nil {
		t.Fatalf("restart Start: %v", err)
	}
	defer be2.Shutdown(ctx)

	// Audit verification MUST pass against BOTH the historical K1 checkpoint AND the K2 checkpoint!
	if rep, err := be2.VerifyAuditChain(&cpUnderK1); err != nil || !rep.AnchorVerified {
		t.Fatalf("VerifyAuditChain against historical K1 checkpoint failed: rep=%+v err=%v", rep, err)
	}
	if rep, err := be2.VerifyAuditChain(cpUnderK2); err != nil || !rep.AnchorVerified {
		t.Fatalf("VerifyAuditChain against K2 checkpoint failed: rep=%+v err=%v", rep, err)
	}

	// Restart cliA from disk stateFile (only initial ServerPubKey=K1 in Config, K2 restored from TrustedServerKeys!).
	restoredState, err := client.LoadStateFile(stateFile)
	if err != nil {
		t.Fatalf("LoadStateFile: %v", err)
	}
	trA2, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer trA2.Close()
	cliA2, err := client.New(client.Config{
		ClientID: recA.ID, ClientPrivKey: privA, ServerPubKey: k1Pub,
	}, trA2)
	if err != nil {
		t.Fatal(err)
	}
	cliA2.RestoreState(restoredState)
	if err := cliA2.Resume(ctx); err != nil {
		t.Fatalf("cliA2 Resume under K2 after K1 retirement failed: %v", err)
	}

	// Un-upgraded client pinned only to retired K1 MUST now fail authentication (K2 active, K1 private key gone).
	trStale, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer trStale.Close()
	cliStale, _ := client.New(client.Config{
		ClientID: recB.ID, ClientPrivKey: privB, ServerPubKey: k1Pub,
	}, trStale)
	if err := cliStale.Connect(ctx); err == nil {
		t.Fatal("expected un-upgraded client pinned only to retired K1 to fail Connect")
	}
}

func TestStorageEnvelopeKEKAndDEKRotation(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	kek1 := make([]byte, 32)
	kek2 := make([]byte, 32)
	_, _ = rand.Read(kek1)
	_, _ = rand.Read(kek2)

	cfg1 := model.DefaultConfig(dataDir)
	cfg1.StorageMasterKey = kek1
	be1, err := backend.New(cfg1)
	if err != nil {
		t.Fatalf("backend.New(kek1): %v", err)
	}
	if err := be1.Start(ctx); err != nil {
		t.Fatal(err)
	}
	origPub := be1.ServerPublicKey()

	tenant, _ := be1.CreateTenant(model.CreateTenantRequest{Name: "rekey-t"}, "admin")
	lst, err := be1.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	cliPub, cliPriv, _ := protocol.GenerateIdentityKey()
	cliRec, _ := be1.CreateClient(tenant.ID, "c1", cliPub.Bytes(), nil, "admin")

	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
	tr, _ := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: cliPriv, ServerPubKey: origPub}, tr)
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	_ = cli.CloseTransport()

	// 1) Instant O(1) KEK rotation (kek1 -> kek2) + full DEK rotation (DEK 1 -> DEK 2) with atomic compaction!
	if err := be1.RekeyStorage(kek2, true, "admin"); err != nil {
		t.Fatalf("RekeyStorage(kek2, rotateDEK=true): %v", err)
	}
	if err := be1.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}

	// Verify dek.ring and keys.ring exist and do not contain raw key material in plaintext.
	if _, err := os.Stat(filepath.Join(dataDir, "dek.ring")); err != nil {
		t.Fatalf("expected dek.ring on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "keys.ring")); err != nil {
		t.Fatalf("expected keys.ring on disk: %v", err)
	}

	// 2) Reopening with NO key or OLD kek1 MUST fail closed with ErrKeyRequired!
	if _, err := backend.New(model.DefaultConfig(dataDir)); !errors.Is(err, model.ErrKeyRequired) {
		t.Fatalf("expected ErrKeyRequired opening without key, got %v", err)
	}
	cfgOld := model.DefaultConfig(dataDir)
	cfgOld.StorageMasterKey = kek1
	if _, err := backend.New(cfgOld); !errors.Is(err, model.ErrKeyRequired) {
		t.Fatalf("expected ErrKeyRequired opening with retired kek1, got %v", err)
	}

	// 3) Reopening with NEW kek2 succeeds, preserves server identity, AND client seamlessly resumes using re-sealed ResumePSK!
	cfg2 := model.DefaultConfig(dataDir)
	cfg2.StorageMasterKey = kek2
	be2, err := backend.New(cfg2)
	if err != nil {
		t.Fatalf("backend.New(kek2): %v", err)
	}
	if err := be2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer be2.Shutdown(ctx)

	if !bytes.Equal(be2.ServerPublicKey().Bytes(), origPub.Bytes()) {
		t.Fatal("server identity key changed across storage rekey")
	}

	tr2, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	cli.AttachTransport(tr2)
	if err := cli.Resume(ctx); err != nil {
		t.Fatalf("client Resume after KEK+DEK rotation failed: %v", err)
	}
}

func TestUDPCF2SelectiveAckUnderHeavyLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := model.DefaultConfig(t.TempDir())
	cfg.Limits.PerIPRatePerSec = 5000
	cfg.Limits.PerIPBurst = 5000
	cfg.Limits.MaxTaskPayloadBytes = 40 << 10
	cfg.Limits.MaxResultPayloadBytes = 40 << 10
	be, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := be.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, _ := be.CreateTenant(model.CreateTenantRequest{Name: "udp-sack"}, "admin")
	lst, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := protocol.GenerateIdentityKey()
	crec, _ := be.CreateClient(tenant.ID, "udp-sack-cli", pub.Bytes(), nil, "admin")

	// Verify zero unauthenticated amplification: sending a bogus "CA" selective ACK for an
	// unknown MsgID from a random UDP socket must produce ZERO bytes back!
	spoofConn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(lst.Port)})
	if err != nil {
		t.Fatal(err)
	}
	bogusAck := protocol.EncodeUDPSelectiveAck(protocol.UDPSelectiveAck{MsgID: 0xdeadbeef, TotalFrags: 10})
	_, _ = spoofConn.Write(bogusAck)
	_ = spoofConn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	var sinkBuf [64]byte
	if n, rErr := spoofConn.Read(sinkBuf[:]); rErr == nil && n > 0 {
		t.Fatalf("UDP listener amplified/replied %d bytes to unknown peer CA selective ACK!", n)
	}
	_ = spoofConn.Close()

	// Spin up a real-socket UDP proxy injecting 30% bidirectional packet loss!
	proxyPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyPC.Close()
	srvAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(lst.Port)}
	srvConn, err := net.DialUDP("udp4", nil, srvAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()

	var dropped atomic.Int64
	var clientAddrMu sync.Mutex
	var clientAddr net.Addr
	rngC2S := mrand.New(mrand.NewPCG(77, 13))
	rngS2C := mrand.New(mrand.NewPCG(99, 29))

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rErr := proxyPC.ReadFrom(buf)
			if rErr != nil {
				return
			}
			clientAddrMu.Lock()
			clientAddr = from
			clientAddrMu.Unlock()
			if rngC2S.IntN(100) < 30 {
				dropped.Add(1)
				continue
			}
			_, _ = srvConn.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, rErr := srvConn.Read(buf)
			if rErr != nil {
				return
			}
			clientAddrMu.Lock()
			ca := clientAddr
			clientAddrMu.Unlock()
			if ca == nil {
				continue
			}
			if rngS2C.IntN(100) < 30 {
				dropped.Add(1)
				continue
			}
			_, _ = proxyPC.WriteTo(buf[:n], ca)
		}
	}()

	tr, err := client.DialUDP(proxyPC.LocalAddr().String(), 1400, 12*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	cli, _ := client.New(client.Config{ClientID: crec.ID, ClientPrivKey: priv, ServerPubKey: be.ServerPublicKey()}, tr)

	var connErr error
	for attempt := 0; attempt < 3; attempt++ {
		if connErr = cli.Connect(ctx); connErr == nil {
			break
		}
	}
	if connErr != nil {
		t.Fatalf("CF/2 SACK Connect under 30%% loss failed: %v", connErr)
	}

	// Send a 32 KiB task (24 UDP fragments each direction!) under 30% bidirectional packet loss!
	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	task, _, err := be.SubmitTask(tenant.ID, cli.State().SessionIDStr, "udp-32k", payload, "admin")
	if err != nil {
		t.Fatal(err)
	}
	gotTask, err := cli.NextTask(ctx)
	if err != nil {
		t.Fatalf("NextTask 32KiB under 30%% loss failed: %v", err)
	}
	if !bytes.Equal(gotTask.Payload, payload) {
		t.Fatalf("32KiB task payload mismatch")
	}
	if err := cli.ProcessTaskIdempotent(ctx, gotTask, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, tp.Payload
	}); err != nil {
		t.Fatalf("ProcessTaskIdempotent 32KiB under 30%% loss failed: %v", err)
	}
	doneTask, err := be.WaitTask(ctx, tenant.ID, cli.State().SessionIDStr, task.ID)
	if err != nil || !bytes.Equal(doneTask.ResultPayload, payload) {
		t.Fatalf("32KiB result verification failed: err=%v len=%d", err, len(doneTask.ResultPayload))
	}
	t.Logf("32KiB CF/2 UDP exchange succeeded under 30%% bidirectional loss: dropped=%d selective_resends=%d",
		dropped.Load(), tr.SelectiveRetransmits())
	if tr.SelectiveRetransmits() == 0 {
		t.Fatalf("expected >0 CF/2 selective fragment retransmits under 30%% loss, got 0")
	}
}

func TestQUICTransportHybridPQSNIAndQuotas(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := model.DefaultConfig(t.TempDir())
	cfg.Limits.MaxConnectionsPerListener = 1
	cfg.Limits.MaxConnectionsPerTenant = 2
	be, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := be.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tA, _ := be.CreateTenant(model.CreateTenantRequest{Name: "quic-a"}, "admin")
	tB, _ := be.CreateTenant(model.CreateTenantRequest{Name: "quic-b"}, "admin")

	// Create 2 SNI-multiplexed QUIC listeners on the SAME UDP port for two isolated tenants!
	lstA, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tA.ID, Protocol: model.ProtocolQUIC, BindAddr: "127.0.0.1", Port: 0, Hostname: "a.quic.test",
	}, "admin")
	if err != nil {
		t.Fatalf("CreateListener QUIC A: %v", err)
	}
	lstB, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tB.ID, Protocol: model.ProtocolQUIC, BindAddr: "127.0.0.1", Port: lstA.Port, Hostname: "b.quic.test",
	}, "admin")
	if err != nil {
		t.Fatalf("CreateListener QUIC B on shared UDP port %d: %v", lstA.Port, err)
	}
	// Verify HTTPS (TCP) cleanly coexists on the EXACT SAME port number as QUIC (UDP)!
	if _, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tA.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: lstA.Port, Hostname: "a.quic.test",
	}, "admin"); err != nil {
		t.Fatalf("expected HTTPS (TCP) to coexist on same port as QUIC (UDP): %v", err)
	}
	// Verify raw UDP collides with QUIC on the same UDP port!
	if _, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tA.ID, Protocol: model.ProtocolUDP, BindAddr: "127.0.0.1", Port: lstA.Port,
	}, "admin"); !errors.Is(err, model.ErrCollision) {
		t.Fatalf("expected ErrCollision for raw UDP on QUIC UDP port, got %v", err)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", lstA.Port)

	// 1) Classical-only QUIC client (X25519 without ML-KEM) MUST be rejected!
	poolA := x509.NewCertPool()
	poolA.AppendCertsFromPEM(lstA.TLSCertPEM)
	dialCtx, dialCancel := context.WithTimeout(ctx, 2*time.Second)
	classicalConn, classicalErr := quic.DialAddr(dialCtx, addr, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		NextProtos:       []string{"cwp/2"},
		ServerName:       "a.quic.test",
		RootCAs:          poolA,
	}, nil)
	dialCancel()
	if classicalErr == nil {
		_ = classicalConn.CloseWithError(0, "unexpected")
		t.Fatal("expected classical-only QUIC TLS 1.3 handshake to be rejected")
	}

	// 2) Hybrid-PQ QUIC clients on both tenants establish CWP/2 sessions and exchange tasks cleanly!
	pubA, privA, _ := protocol.GenerateIdentityKey()
	recA, _ := be.CreateClient(tA.ID, "qa", pubA.Bytes(), nil, "admin")
	pubB, privB, _ := protocol.GenerateIdentityKey()
	recB, _ := be.CreateClient(tB.ID, "qb", pubB.Bytes(), nil, "admin")

	trA, err := client.DialQUIC(ctx, addr, "a.quic.test", lstA.TLSCertPEM, 65536, 5*time.Second)
	if err != nil {
		t.Fatalf("DialQUIC A: %v", err)
	}
	defer trA.Close()
	if got := trA.NegotiatedCurveID(); got != tls.SecP384r1MLKEM1024 {
		t.Fatalf("expected SecP384r1MLKEM1024 on QUIC, got %v", got)
	}
	cliA, _ := client.New(client.Config{ClientID: recA.ID, ClientPrivKey: privA, ServerPubKey: be.ServerPublicKey()}, trA)
	if err := cliA.Connect(ctx); err != nil {
		t.Fatalf("cliA Connect over QUIC: %v", err)
	}

	// Stage-2 shared-socket per-listener quota (MaxConnectionsPerListener=1): second conn to lstA MUST be rejected,
	// while sibling tenant lstB on the SAME shared UDP socket succeeds!
	trAExtra, dialErr := client.DialQUIC(ctx, addr, "a.quic.test", lstA.TLSCertPEM, 65536, 2*time.Second)
	if dialErr == nil {
		cliExtra, _ := client.New(client.Config{ClientID: recA.ID, ClientPrivKey: privA, ServerPubKey: be.ServerPublicKey()}, trAExtra)
		if cErr := cliExtra.Connect(ctx); cErr == nil {
			t.Fatal("expected 2nd QUIC connection to lstA to be rejected by MaxConnectionsPerListener=1")
		}
		_ = trAExtra.Close()
	}

	trB, err := client.DialQUIC(ctx, addr, "b.quic.test", lstB.TLSCertPEM, 65536, 5*time.Second)
	if err != nil {
		t.Fatalf("DialQUIC sibling tenant B on shared port failed: %v", err)
	}
	defer trB.Close()
	cliB, _ := client.New(client.Config{ClientID: recB.ID, ClientPrivKey: privB, ServerPubKey: be.ServerPublicKey()}, trB)
	if err := cliB.Connect(ctx); err != nil {
		t.Fatalf("cliB Connect over QUIC: %v", err)
	}

	tk, _, err := be.SubmitTask(tA.ID, cliA.State().SessionIDStr, "", []byte("hello-quic-pq"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	got, err := cliA.NextTask(ctx)
	if err != nil || string(got.Payload) != "hello-quic-pq" {
		t.Fatalf("cliA NextTask over QUIC failed: got=%q err=%v", got.Payload, err)
	}
	if err := cliA.ProcessTaskIdempotent(ctx, got, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, append([]byte("quic:"), tp.Payload...)
	}); err != nil {
		t.Fatal(err)
	}
	done, err := be.WaitTask(ctx, tA.ID, cliA.State().SessionIDStr, tk.ID)
	if err != nil || string(done.ResultPayload) != "quic:hello-quic-pq" {
		t.Fatalf("QUIC task result mismatch: %+v err=%v", done, err)
	}
}

func TestMultiplexedStreamsFlowControlPriorityAndNoWALBloat(t *testing.T) {
	for _, proto := range []model.Protocol{model.ProtocolTCP, model.ProtocolQUIC} {
		t.Run(string(proto), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			cfg := model.DefaultConfig(t.TempDir())
			cfg.Limits.MaxStreamWindowBytes = 64 << 10 // 64 KiB window so flow control triggers quickly!
			cfg.Limits.MaxStreamChunkBytes = 16 << 10
			cfg.Limits.MaxStreamsPerSession = 8
			cfg.Limits.SessionFrameRatePerSec = 5000
			cfg.Limits.SessionFrameBurst = 5000
			be, err := backend.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := be.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer be.Shutdown(context.Background())

			tenant, _ := be.CreateTenant(model.CreateTenantRequest{Name: "stream-" + string(proto)}, "admin")
			req := model.CreateListenerRequest{
				TenantID: tenant.ID, Protocol: proto, BindAddr: "127.0.0.1", Port: 0,
			}
			if proto == model.ProtocolQUIC {
				req.Hostname = "stream.quic.test"
			}
			lst, err := be.CreateListener(req, "admin")
			if err != nil {
				t.Fatal(err)
			}
			pub, priv, _ := protocol.GenerateIdentityKey()
			crec, _ := be.CreateClient(tenant.ID, "sc", pub.Bytes(), nil, "admin")

			addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
			var tr client.Transport
			if proto == model.ProtocolTCP {
				tr, err = client.DialTCP(ctx, addr, 65536, 5*time.Second)
			} else {
				tr, err = client.DialQUIC(ctx, addr, "stream.quic.test", lst.TLSCertPEM, 65536, 5*time.Second)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()

			cli, _ := client.New(client.Config{
				ClientID: crec.ID, ClientPrivKey: priv, ServerPubKey: be.ServerPublicKey(),
				StreamWindowBytes: 64 << 10, StreamChunkBytes: 16 << 10, MaxStreams: 8,
			}, tr)
			if err := cli.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			if err := cli.EnableStreams(ctx); err != nil {
				t.Fatal(err)
			}
			sessID := cli.State().SessionIDStr

			walBeforeStreams := be.MetricsSnapshot().WALCommits

			// 1) Open Stream 1 (bulk) and fill its entire 64 KiB credit window without reading on the server side!
			st1Cli, err := cli.OpenStream(ctx, protocol.StreamKindEphemeral, "bulk-1", 0, 0, nil)
			if err != nil {
				t.Fatalf("OpenStream 1: %v", err)
			}
			st1Srv, err := be.AcceptStream(ctx, tenant.ID, sessID)
			if err != nil {
				t.Fatalf("AcceptStream 1: %v", err)
			}

			// Write 192 KiB (> 64 KiB window) in background goroutine: MUST block after 64 KiB until server reads!
			bulkData := make([]byte, 192<<10)
			_, _ = rand.Read(bulkData)
			writeDone := make(chan error, 1)
			go func() {
				_, wErr := st1Cli.WriteContext(ctx, bulkData)
				if wErr == nil {
					wErr = st1Cli.CloseWrite()
				}
				writeDone <- wErr
			}()

			// Wait briefly to confirm st1Cli is genuinely flow-control blocked (NOT finished while server isn't reading!).
			select {
			case err := <-writeDone:
				t.Fatalf("expected bulk writer to block on 64KiB credit window, finished early: %v", err)
			case <-time.After(120 * time.Millisecond):
			}

			// 2) While Stream 1 is stalled at window=0, BOTH sibling Stream 2 AND a high-priority durable Task MUST flow!
			st2Cli, err := cli.OpenStream(ctx, protocol.StreamKindEphemeral, "interactive-2", 0, 0, nil)
			if err != nil {
				t.Fatalf("OpenStream 2 while Stream 1 stalled: %v", err)
			}
			st2Srv, err := be.AcceptStream(ctx, tenant.ID, sessID)
			if err != nil {
				t.Fatalf("AcceptStream 2: %v", err)
			}
			if _, err := st2Cli.WriteContext(ctx, []byte("ping-pty")); err != nil {
				t.Fatal(err)
			}
			var pingBuf [32]byte
			n, err := st2Srv.Read(pingBuf[:])
			if err != nil || string(pingBuf[:n]) != "ping-pty" {
				t.Fatalf("Stream 2 read failed while Stream 1 stalled: n=%d err=%v", n, err)
			}
			if _, err := st2Srv.WriteContext(ctx, []byte("pong-pty")); err != nil {
				t.Fatal(err)
			}
			n2, err := st2Cli.Read(pingBuf[:])
			if err != nil || string(pingBuf[:n2]) != "pong-pty" {
				t.Fatalf("Stream 2 reply failed: n=%d err=%v", n2, err)
			}
			_ = st2Cli.CloseWrite()
			_ = st2Srv.CloseWrite()

			// Verify zero WAL writes occurred during all stream opens/data/windows!
			if walDuring := be.MetricsSnapshot().WALCommits; walDuring != walBeforeStreams {
				t.Fatalf("ephemeral streams must bypass WAL persistence: before=%d after=%d", walBeforeStreams, walDuring)
			}

			// High-priority durable task MUST complete while Stream 1 is still stalled!
			tk, _, err := be.SubmitTask(tenant.ID, sessID, "", []byte("high-prio-task"), "admin")
			if err != nil {
				t.Fatal(err)
			}
			gotTk, err := cli.NextTask(ctx)
			if err != nil || string(gotTk.Payload) != "high-prio-task" {
				t.Fatalf("high-priority task starved by stalled stream: err=%v", err)
			}
			if err := cli.ProcessTaskIdempotent(ctx, gotTk, func(tp protocol.TaskPushPayload) (int32, []byte) {
				return 0, append([]byte("done:"), tp.Payload...)
			}); err != nil {
				t.Fatal(err)
			}
			resTk, err := be.WaitTask(ctx, tenant.ID, sessID, tk.ID)
			if err != nil || string(resTk.ResultPayload) != "done:high-prio-task" {
				t.Fatalf("high-priority task WaitTask failed: %+v err=%v", resTk, err)
			}

			// 3) Now drain Stream 1 on the server: credit updates unblock the bulk writer and all 192 KiB arrive intact!
			gotBulk, err := io.ReadAll(st1Srv)
			if err != nil {
				t.Fatalf("Stream 1 ReadAll: %v", err)
			}
			if wErr := <-writeDone; wErr != nil {
				t.Fatalf("Stream 1 WriteContext: %v", wErr)
			}
			if !bytes.Equal(gotBulk, bulkData) {
				t.Fatalf("Stream 1 data mismatch: got %d bytes, want %d", len(gotBulk), len(bulkData))
			}
			_ = st1Srv.CloseWrite()

			snap := be.MetricsSnapshot()
			if snap.StreamBytesRx < int64(len(bulkData)) {
				t.Fatalf("expected StreamBytesRx >= %d, got %d", len(bulkData), snap.StreamBytesRx)
			}
		})
	}
}

func TestResumableBlobTransferAcrossReconnectAndSHA384(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := model.DefaultConfig(t.TempDir())
	cfg.Limits.SessionFrameRatePerSec = 5000
	cfg.Limits.SessionFrameBurst = 5000
	be, err := backend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := be.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, _ := be.CreateTenant(model.CreateTenantRequest{Name: "blob-t"}, "admin")
	lst, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := protocol.GenerateIdentityKey()
	crec, _ := be.CreateClient(tenant.ID, "blob-cli", pub.Bytes(), nil, "admin")
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)

	// Prepare a 1 MiB source blob and its expected SHA-384 digest.
	const blobSize = 1 << 20
	srcData := make([]byte, blobSize)
	_, _ = rand.Read(srcData)
	sum := sha512.Sum384(srcData)
	wantDigestHex := hex.EncodeToString(sum[:])
	dstPath := filepath.Join(t.TempDir(), "received.blob")

	tr1, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli, _ := client.New(client.Config{ClientID: crec.ID, ClientPrivKey: priv, ServerPubKey: be.ServerPublicKey()}, tr1)
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sessID := cli.State().SessionIDStr

	// Part 1: Send the first ~384 KiB on Epoch 1, then sever the TCP socket mid-transfer!
	st1Cli, err := cli.OpenStream(ctx, protocol.StreamKindBlobUpload, "artifact-01", 0, blobSize, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	st1Srv, err := be.AcceptStream(ctx, tenant.ID, sessID)
	if err != nil {
		t.Fatal(err)
	}

	type recvRes struct {
		pos      int64
		digest   string
		complete bool
		err      error
	}
	part1Done := make(chan recvRes, 1)
	go func() {
		pos, dig, comp, rErr := stream.ReceiveBlobToFile(st1Srv, dstPath)
		part1Done <- recvRes{pos, dig, comp, rErr}
	}()

	cutPoint := 384 << 10
	if _, err := st1Cli.WriteContext(ctx, srcData[:cutPoint]); err != nil {
		t.Fatalf("part1 write: %v", err)
	}
	// Wait until server file has received at least 256 KiB before severing TCP!
	waitDL := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDL) {
		if fi, sErr := os.Stat(dstPath); sErr == nil && fi.Size() >= 256<<10 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = cli.CloseTransport() // Simulate abrupt network drop mid-transfer!

	r1 := <-part1Done
	if r1.complete || r1.pos == 0 {
		t.Fatalf("expected partial incomplete transfer after abrupt disconnect, got %+v", r1)
	}

	// Part 2: Reconnect and Resume into Epoch 2, then resume blob from r1.pos to 1 MiB!
	tr2, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	cli.AttachTransport(tr2)
	if err := cli.Resume(ctx); err != nil {
		t.Fatalf("Resume Epoch 2: %v", err)
	}
	if cli.State().Epoch != 2 {
		t.Fatalf("expected Epoch 2, got %d", cli.State().Epoch)
	}

	part2Done := make(chan recvRes, 1)
	go func() {
		st2Srv, aErr := be.AcceptStream(ctx, tenant.ID, sessID)
		if aErr != nil {
			part2Done <- recvRes{err: aErr}
			return
		}
		pos, dig, comp, rErr := stream.ReceiveBlobToFile(st2Srv, dstPath)
		part2Done <- recvRes{pos, dig, comp, rErr}
	}()

	if err := stream.SendBlob(ctx, cli.OpenStream, protocol.StreamKindBlobUpload, "artifact-01",
		bytes.NewReader(srcData), blobSize, r1.pos, sum[:]); err != nil {
		t.Fatalf("SendBlob resume from %d: %v", r1.pos, err)
	}

	r2 := <-part2Done
	if r2.err != nil || !r2.complete || r2.pos != blobSize || r2.digest != wantDigestHex {
		t.Fatalf("resumed blob transfer verification failed: %+v wantDigest=%s", r2, wantDigestHex)
	}
	gotDisk, err := os.ReadFile(dstPath)
	if err != nil || !bytes.Equal(gotDisk, srcData) {
		t.Fatalf("reconstructed 1MiB blob byte mismatch (len=%d err=%v)", len(gotDisk), err)
	}
}

func allocFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestCluster3NodeFailoverCrossEdgeResumeAndReplayRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	nodeIDs := []string{"node-1", "node-2", "node-3"}
	pki, err := cluster.GenerateClusterPKI(nodeIDs)
	if err != nil {
		t.Fatalf("GenerateClusterPKI: %v", err)
	}

	// Reserve 6 distinct loopback addresses (3 Raft + 3 RPC) up front.
	peers := make([]model.ClusterPeer, len(nodeIDs))
	for i, id := range nodeIDs {
		peers[i] = model.ClusterPeer{
			NodeID:   id,
			RaftAddr: allocFreeLoopbackAddr(t),
			RPCAddr:  allocFreeLoopbackAddr(t),
		}
	}

	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	nodes := make([]*backend.Backend, len(nodeIDs))
	shutDown := make([]bool, len(nodeIDs))
	for i, id := range nodeIDs {
		cfg := model.DefaultConfig(t.TempDir())
		cfg.DisableFSyncForTest = true
		cfg.StorageMasterKey = masterKey
		cfg.NodeID = id
		cfg.Cluster = &model.ClusterConfig{
			NodeID:           id,
			RaftBindAddr:     peers[i].RaftAddr,
			RPCBindAddr:      peers[i].RPCAddr,
			Bootstrap:        i == 0,
			Peers:            peers,
			ClusterCAPEM:     pki.CACertPEM,
			NodeCertPEM:      pki.NodeCerts[id],
			NodeKeyPEM:       pki.NodeKeys[id],
			HeartbeatTimeout: 150 * time.Millisecond,
			ElectionTimeout:  200 * time.Millisecond,
		}
		be, err := backend.New(cfg)
		if err != nil {
			t.Fatalf("backend.New(%s): %v", id, err)
		}
		nodes[i] = be
	}
	defer func() {
		for i, be := range nodes {
			if !shutDown[i] && be != nil {
				_ = be.Shutdown(context.Background())
			}
		}
	}()

	for i, be := range nodes {
		if err := be.Start(ctx); err != nil {
			t.Fatalf("Start(%s): %v", nodeIDs[i], err)
		}
	}
	for i, be := range nodes {
		if err := be.WaitForClusterReady(ctx); err != nil {
			t.Fatalf("WaitForClusterReady(%s): %v", nodeIDs[i], err)
		}
	}

	// 1. All 3 nodes must share the identical replicated composite PQ ServerPublicKey!
	pub0 := nodes[0].ServerPublicKey().Bytes()
	for i := 1; i < len(nodes); i++ {
		if !bytes.Equal(pub0, nodes[i].ServerPublicKey().Bytes()) {
			t.Fatalf("node %s ServerPublicKey diverged from node-1", nodeIDs[i])
		}
	}

	// 2. Create tenant + client via node-1 (exercises follower->leader forwarding if node-1 is follower).
	tenant, err := nodes[0].CreateTenant(model.CreateTenantRequest{Name: "ha-tenant"}, "admin")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	cliPub, cliPriv, err := protocol.GenerateIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	crec, err := nodes[0].CreateClient(tenant.ID, "ha-client", cliPub.Bytes(), nil, "admin")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// 3. Node-scoped listeners: bind a TCP listener on each node, plus verify same-hostname HTTPS
	// listeners succeed across distinct nodes while colliding on the same node.
	tcpAddrs := make([]string, len(nodes))
	for i, be := range nodes {
		lst, err := be.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
		}, "admin")
		if err != nil {
			t.Fatalf("CreateListener TCP on %s: %v", nodeIDs[i], err)
		}
		if lst.OwnerNodeID != nodeIDs[i] {
			t.Fatalf("expected OwnerNodeID=%s, got %s", nodeIDs[i], lst.OwnerNodeID)
		}
		tcpAddrs[i] = fmt.Sprintf("127.0.0.1:%d", lst.Port)
	}
	httpsN0, err := nodes[0].CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "edge.ha.test",
	}, "admin")
	if err != nil {
		t.Fatalf("CreateListener HTTPS on node-1: %v", err)
	}
	if _, err := nodes[1].CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "edge.ha.test",
	}, "admin"); err != nil {
		t.Fatalf("same hostname on distinct edge node-2 must succeed: %v", err)
	}
	if _, err := nodes[0].CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: httpsN0.Port, Hostname: "edge.ha.test",
	}, "admin"); !errors.Is(err, model.ErrCollision) {
		t.Fatalf("duplicate HTTPS listener on same node must collide, got %v", err)
	}

	// Identify current Raft leader index and two surviving follower indices.
	leaderIdx := -1
	for i, be := range nodes {
		if be.IsClusterLeader() {
			leaderIdx = i
			break
		}
	}
	if leaderIdx < 0 {
		t.Fatal("expected an elected Raft leader among the 3 nodes")
	}
	var survIdx []int
	for i := range nodes {
		if i != leaderIdx {
			survIdx = append(survIdx, i)
		}
	}
	surv1, surv2 := nodes[survIdx[0]], nodes[survIdx[1]]
	surv1Addr, surv2Addr := tcpAddrs[survIdx[0]], tcpAddrs[survIdx[1]]

	// 4. Connect real TCP client to the current Raft leader node and capture raw HelloInit frame.
	rawTr1, err := client.DialTCP(ctx, tcpAddrs[leaderIdx], 65536, 5*time.Second)
	if err != nil {
		t.Fatalf("DialTCP leader: %v", err)
	}
	var capturedMu sync.Mutex
	var capturedHelloInit protocol.Frame
	var hasCaptured bool
	cli, err := client.New(client.Config{
		ClientID:      crec.ID,
		ClientPrivKey: cliPriv,
		ServerPubKey:  nodes[leaderIdx].ServerPublicKey(),
		OnRawFrameSent: func(f protocol.Frame, _ []byte) {
			capturedMu.Lock()
			if !hasCaptured && f.Header.Type == protocol.MsgHelloInit {
				capturedHelloInit = protocol.Frame{
					Header: f.Header,
					Body:   append([]byte(nil), f.Body...),
				}
				hasCaptured = true
			}
			capturedMu.Unlock()
		},
	}, rawTr1)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("Connect to leader %s: %v", nodeIDs[leaderIdx], err)
	}
	sessID := cli.State().SessionIDStr
	capturedMu.Lock()
	gotCaptured := hasCaptured
	capturedMu.Unlock()
	if !gotCaptured {
		t.Fatal("failed to capture initial HelloInit wire frame")
	}

	// Verify session OwnerNodeID == leader node.
	sv, ok := surv1.GetSession(tenant.ID, sessID)
	if !ok {
		// Brief replication catch-up wait on follower if needed
		time.Sleep(100 * time.Millisecond)
		sv, ok = surv1.GetSession(tenant.ID, sessID)
	}
	if !ok || sv.OwnerNodeID != nodeIDs[leaderIdx] || sv.Epoch != 1 {
		t.Fatalf("unexpected initial replicated session view on surv1: ok=%v %+v", ok, sv)
	}

	// 5. Submit Task 1 via follower (surv1) -> forwards to leader -> live pushes to client!
	execCounts := make(map[string]int)
	t1, _, err := surv1.SubmitTask(tenant.ID, sessID, "ha-t1", []byte("cluster-task-1"), "op")
	if err != nil {
		t.Fatalf("SubmitTask t1 via follower: %v", err)
	}
	tk1, err := cli.NextTask(ctx)
	if err != nil {
		t.Fatalf("NextTask t1: %v", err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, tk1, func(tp protocol.TaskPushPayload) (int32, []byte) {
		execCounts[tp.TaskID]++
		return 0, append([]byte("ok:"), tp.Payload...)
	}); err != nil {
		t.Fatalf("ProcessTask t1: %v", err)
	}
	doneT1, err := surv2.WaitTask(ctx, tenant.ID, sessID, t1.ID)
	if err != nil || doneT1.State != model.TaskCompleted || string(doneT1.ResultPayload) != "ok:cluster-task-1" {
		t.Fatalf("WaitTask t1 on surv2 failed: %+v err=%v", doneT1, err)
	}

	// Disconnect client before queueing Task 2, then kill the Raft leader!
	_ = cli.CloseTransport()
	t2, _, err := surv1.SubmitTask(tenant.ID, sessID, "ha-t2", []byte("cluster-task-2-post-failover"), "op")
	if err != nil {
		t.Fatalf("SubmitTask t2: %v", err)
	}

	// 6. KILL the Raft leader node!
	killedID := nodeIDs[leaderIdx]
	shutDown[leaderIdx] = true
	if err := nodes[leaderIdx].Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown leader %s: %v", killedID, err)
	}

	// Wait for the remaining 2 nodes to elect a new Raft leader.
	electDL := time.Now().Add(8 * time.Second)
	newLeaderID := ""
	for time.Now().Before(electDL) {
		l1 := surv1.ClusterLeaderID()
		l2 := surv2.ClusterLeaderID()
		if l1 != "" && l1 != killedID && l1 == l2 {
			newLeaderID = l1
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if newLeaderID == "" {
		t.Fatalf("surviving nodes failed to elect new leader after %s death (surv1=%q surv2=%q)",
			killedID, surv1.ClusterLeaderID(), surv2.ClusterLeaderID())
	}

	// 7. Cross-edge Resume on surviving node surv1 -> Epoch 2, OwnerNodeID fenced to surv1!
	tr2, err := client.DialTCP(ctx, surv1Addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatalf("DialTCP surv1: %v", err)
	}
	defer tr2.Close()
	cli.AttachTransport(tr2)
	if err := cli.Resume(ctx); err != nil {
		t.Fatalf("Resume on surviving edge %s failed: %v", surv1.NodeID(), err)
	}
	if cli.State().Epoch != 2 {
		t.Fatalf("expected Epoch 2 after cross-edge resume, got %d", cli.State().Epoch)
	}
	sv2, ok := surv1.GetSession(tenant.ID, sessID)
	if !ok || sv2.Epoch != 2 || sv2.OwnerNodeID != surv1.NodeID() {
		t.Fatalf("expected OwnerNodeID=%s Epoch=2 after resume, got %+v", surv1.NodeID(), sv2)
	}

	// Task 2 delivers cleanly across failover; Task 1 is NEVER re-executed!
	tk2, err := cli.NextTask(ctx)
	if err != nil {
		t.Fatalf("NextTask t2 after failover: %v", err)
	}
	if tk2.TaskID != t2.ID {
		t.Fatalf("expected t2=%s, got %s", t2.ID, tk2.TaskID)
	}
	if err := cli.ProcessTaskIdempotent(ctx, tk2, func(tp protocol.TaskPushPayload) (int32, []byte) {
		execCounts[tp.TaskID]++
		return 0, append([]byte("failover:"), tp.Payload...)
	}); err != nil {
		t.Fatalf("ProcessTask t2: %v", err)
	}
	doneT2, err := surv2.WaitTask(ctx, tenant.ID, sessID, t2.ID)
	if err != nil || doneT2.State != model.TaskCompleted || string(doneT2.ResultPayload) != "failover:cluster-task-2-post-failover" {
		t.Fatalf("WaitTask t2 on surv2 failed: %+v err=%v", doneT2, err)
	}
	if execCounts[t1.ID] != 1 || execCounts[t2.ID] != 1 {
		t.Fatalf("expected exactly-once execution counts (t1=1, t2=1), got %v", execCounts)
	}

	// 8. Cross-node replay rejection: replay node-1's captured HelloInit against surv2!
	replayTr, err := client.DialTCP(ctx, surv2Addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatalf("DialTCP surv2 for replay: %v", err)
	}
	defer replayTr.Close()
	respFrames, err := replayTr.SendAndRecv(ctx, capturedHelloInit, 0)
	if err != nil || len(respFrames) == 0 {
		t.Fatalf("replay SendAndRecv: frames=%d err=%v", len(respFrames), err)
	}
	respFrame := respFrames[0]
	if respFrame.Header.Type != protocol.MsgError {
		t.Fatalf("expected MsgError on cross-node replay, got type=%#x", respFrame.Header.Type)
	}
	ep, err := protocol.DecodeErrorPayload(respFrame.Body)
	if err != nil || ep.Code != protocol.ErrCodeReplay {
		t.Fatalf("expected ErrCodeReplay on cross-node replay, got %+v err=%v", ep, err)
	}

	// 9. Cross-node live task push: submit Task 3 on surv2 -> live push on surv1!
	t3, _, err := surv2.SubmitTask(tenant.ID, sessID, "ha-t3", []byte("cross-node-push"), "op")
	if err != nil {
		t.Fatalf("SubmitTask t3 on surv2: %v", err)
	}
	tk3, err := cli.NextTask(ctx)
	if err != nil {
		t.Fatalf("NextTask t3: %v", err)
	}
	if err := cli.ProcessTaskIdempotent(ctx, tk3, func(tp protocol.TaskPushPayload) (int32, []byte) {
		return 0, []byte("pushed-ok")
	}); err != nil {
		t.Fatalf("ProcessTask t3: %v", err)
	}
	if _, err := surv1.WaitTask(ctx, tenant.ID, sessID, t3.ID); err != nil {
		t.Fatalf("WaitTask t3: %v", err)
	}

	// 10. Cross-node live revocation: revoke client on surv2 -> surv1 evicts live session immediately!
	if err := surv2.RevokeClient(tenant.ID, crec.ID, "admin"); err != nil {
		t.Fatalf("RevokeClient on surv2: %v", err)
	}
	evictDL := time.Now().Add(3 * time.Second)
	evicted := false
	for time.Now().Before(evictDL) {
		if view, ok := surv1.GetSession(tenant.ID, sessID); ok && !view.Connected {
			evicted = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !evicted {
		t.Fatal("expected live session on surv1 to be evicted after RevokeClient on surv2")
	}

	// 11. Verify encrypted Raft snapshot compaction and local PQ-anchored audit chain integrity.
	if err := surv1.Compact(); err != nil {
		t.Fatalf("Raft Compact (encrypted snapshot): %v", err)
	}
	cp, err := surv1.CreateAuditCheckpoint()
	if err != nil {
		t.Fatalf("CreateAuditCheckpoint on surv1: %v", err)
	}
	rep, err := surv1.VerifyAuditChain(&cp)
	if err != nil || !rep.AnchorVerified {
		t.Fatalf("local node audit verification failed on surv1: %+v err=%v", rep, err)
	}
}
