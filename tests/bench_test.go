package tests

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/backend"
	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

func BenchmarkListenerChurnTCP(b *testing.B) {
	cfg := model.DefaultConfig(b.TempDir())
	cfg.DisableFSyncForTest = true
	cfg.DisableAutoCompact = true
	cfg.Limits.DefaultTenantQuota.MaxListeners = 10000
	be, err := backend.New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	if err := be.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, err := be.CreateTenant(model.CreateTenantRequest{Name: "bench-churn"}, "bench")
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lst, err := be.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID,
			Protocol: model.ProtocolTCP,
			BindAddr: "127.0.0.1",
			Port:     0,
		}, "bench")
		if err != nil {
			b.Fatalf("CreateListener: %v", err)
		}
		if _, ok := be.GetListener(tenant.ID, lst.ID); !ok {
			b.Fatal("GetListener missing")
		}
		if err := be.DeleteListener(tenant.ID, lst.ID, "bench"); err != nil {
			b.Fatalf("DeleteListener: %v", err)
		}
	}
}

func BenchmarkListenerChurnTCPDurableFSync(b *testing.B) {
	cfg := model.DefaultConfig(b.TempDir())
	cfg.DisableAutoCompact = true
	cfg.Limits.DefaultTenantQuota.MaxListeners = 10000
	be, err := backend.New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	if err := be.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, err := be.CreateTenant(model.CreateTenantRequest{Name: "bench-fsync"}, "bench")
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lst, err := be.CreateListener(model.CreateListenerRequest{
			TenantID: tenant.ID,
			Protocol: model.ProtocolTCP,
			BindAddr: "127.0.0.1",
			Port:     0,
		}, "bench")
		if err != nil {
			b.Fatalf("CreateListener: %v", err)
		}
		if err := be.DeleteListener(tenant.ID, lst.ID, "bench"); err != nil {
			b.Fatalf("DeleteListener: %v", err)
		}
	}
}

func BenchmarkListenerChurnSharedHTTPS(b *testing.B) {
	cfg := model.DefaultConfig(b.TempDir())
	cfg.DisableFSyncForTest = true
	cfg.DisableAutoCompact = true
	cfg.Limits.DefaultTenantQuota.MaxListeners = 10000
	be, err := backend.New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	if err := be.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, err := be.CreateTenant(model.CreateTenantRequest{Name: "bench-https"}, "bench")
	if err != nil {
		b.Fatal(err)
	}
	anchor, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolHTTPS, BindAddr: "127.0.0.1", Port: 0, Hostname: "anchor.bench.test",
	}, "bench")
	if err != nil {
		b.Fatal(err)
	}

	// Pre-use anchor's PEM cert to measure pure virtual-host route churn rather than ECDSA cert generation!
	certPEM := string(anchor.TLSCertPEM)
	keyPEM := string(anchor.TLSKeyPEM)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lst, err := be.CreateListener(model.CreateListenerRequest{
			TenantID:   tenant.ID,
			Protocol:   model.ProtocolHTTPS,
			BindAddr:   "127.0.0.1",
			Port:       anchor.Port,
			Hostname:   fmt.Sprintf("vh-%d.bench.test", i),
			TLSCertPEM: certPEM,
			TLSKeyPEM:  keyPEM,
		}, "bench")
		if err != nil {
			b.Fatalf("CreateListener: %v", err)
		}
		if err := be.DeleteListener(tenant.ID, lst.ID, "bench"); err != nil {
			b.Fatalf("DeleteListener: %v", err)
		}
	}
}

func BenchmarkConcurrentSessionsTaskThroughput(b *testing.B) {
	const numSessions = 16

	cfg := model.DefaultConfig(b.TempDir())
	cfg.DisableFSyncForTest = true
	cfg.DisableAutoCompact = true
	cfg.Limits.PerIPRatePerSec = 100000
	cfg.Limits.PerIPBurst = 100000
	cfg.Limits.HandshakeRatePerSec = 100000
	cfg.Limits.HandshakeBurst = 100000
	cfg.Limits.SessionFrameRatePerSec = 100000
	cfg.Limits.SessionFrameBurst = 100000
	be, err := backend.New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	if err := be.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, _ := be.CreateTenant(model.CreateTenantRequest{Name: "bench-sess"}, "bench")
	lst, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "bench")
	if err != nil {
		b.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)

	type worker struct {
		cli    *client.Client
		sessID string
	}
	workers := make([]*worker, numSessions)
	ctx := context.Background()

	for i := 0; i < numSessions; i++ {
		pub, priv, _ := protocol.GenerateIdentityKey()
		crec, err := be.CreateClient(tenant.ID, fmt.Sprintf("w-%d", i), pub.Bytes(), nil, "bench")
		if err != nil {
			b.Fatal(err)
		}
		tr, err := client.DialTCP(ctx, addr, 65536, 10*time.Second)
		if err != nil {
			b.Fatal(err)
		}
		c, _ := client.New(client.Config{ClientID: crec.ID, ClientPrivKey: priv, ServerPubKey: be.ServerPublicKey()}, tr)
		if err := c.Connect(ctx); err != nil {
			b.Fatal(err)
		}
		workers[i] = &worker{cli: c, sessID: c.State().SessionIDStr}
		defer c.CloseTransport()
	}

	payload := []byte("benchmark-task-payload-0123456789abcdef")

	b.ResetTimer()
	var wg sync.WaitGroup
	perWorker := max(1, b.N/numSessions)
	rem := b.N - perWorker*numSessions
	for idx, w := range workers {
		iters := perWorker
		if idx < rem {
			iters++
		}
		if iters == 0 {
			continue
		}
		wg.Add(1)
		go func(w *worker, count int) {
			defer wg.Done()
			for j := 0; j < count; j++ {
				if _, _, err := be.SubmitTask(tenant.ID, w.sessID, "", payload, "bench"); err != nil {
					b.Errorf("SubmitTask: %v", err)
					return
				}
				tk, err := w.cli.NextTask(ctx)
				if err != nil {
					b.Errorf("NextTask: %v", err)
					return
				}
				if err := w.cli.ProcessTaskIdempotent(ctx, tk, func(tp protocol.TaskPushPayload) (int32, []byte) {
					return 0, tp.Payload
				}); err != nil {
					b.Errorf("ProcessTask: %v", err)
					return
				}
			}
		}(w, iters)
	}
	wg.Wait()
	b.StopTimer()
}

func BenchmarkCWP2HybridPQHandshakeTCP(b *testing.B) {
	cfg := model.DefaultConfig(b.TempDir())
	cfg.DisableFSyncForTest = true
	cfg.DisableAutoCompact = true
	cfg.Limits.PerIPRatePerSec = 100000
	cfg.Limits.PerIPBurst = 100000
	cfg.Limits.HandshakeRatePerSec = 100000
	cfg.Limits.HandshakeBurst = 100000
	cfg.Limits.DefaultTenantQuota.MaxSessions = 100000
	be, err := backend.New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	if err := be.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, _ := be.CreateTenant(model.CreateTenantRequest{Name: "bench-pq"}, "bench")
	lst, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "bench")
	if err != nil {
		b.Fatal(err)
	}
	pub, priv, _ := protocol.GenerateIdentityKey()
	crec, err := be.CreateClient(tenant.ID, "pq-cli", pub.Bytes(), nil, "bench")
	if err != nil {
		b.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
	srvPub := be.ServerPublicKey()
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tr, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
		if err != nil {
			b.Fatal(err)
		}
		c, _ := client.New(client.Config{ClientID: crec.ID, ClientPrivKey: priv, ServerPubKey: srvPub}, tr)
		if err := c.Connect(ctx); err != nil {
			b.Fatal(err)
		}
		_ = c.Close(ctx, "bench")
	}
	b.StopTimer()
}

func BenchmarkQUICTaskThroughput(b *testing.B) {
	cfg := model.DefaultConfig(b.TempDir())
	cfg.DisableFSyncForTest = true
	cfg.DisableAutoCompact = true
	cfg.Limits.PerIPRatePerSec = 100000
	cfg.Limits.PerIPBurst = 100000
	cfg.Limits.HandshakeRatePerSec = 100000
	cfg.Limits.HandshakeBurst = 100000
	cfg.Limits.SessionFrameRatePerSec = 100000
	cfg.Limits.SessionFrameBurst = 100000
	be, err := backend.New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	if err := be.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, _ := be.CreateTenant(model.CreateTenantRequest{Name: "bench-quic"}, "bench")
	lst, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolQUIC, BindAddr: "127.0.0.1", Port: 0, Hostname: "quic.bench.test",
	}, "bench")
	if err != nil {
		b.Fatal(err)
	}
	pub, priv, _ := protocol.GenerateIdentityKey()
	crec, err := be.CreateClient(tenant.ID, "quic-cli", pub.Bytes(), nil, "bench")
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	tr, err := client.DialQUIC(ctx, fmt.Sprintf("127.0.0.1:%d", lst.Port), "quic.bench.test", lst.TLSCertPEM, 65536, 10*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()
	c, _ := client.New(client.Config{ClientID: crec.ID, ClientPrivKey: priv, ServerPubKey: be.ServerPublicKey()}, tr)
	if err := c.Connect(ctx); err != nil {
		b.Fatal(err)
	}
	sessID := c.State().SessionIDStr
	payload := []byte("benchmark-quic-task-payload-0123456789abcdef")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := be.SubmitTask(tenant.ID, sessID, "", payload, "bench"); err != nil {
			b.Fatalf("SubmitTask: %v", err)
		}
		tk, err := c.NextTask(ctx)
		if err != nil {
			b.Fatalf("NextTask: %v", err)
		}
		if err := c.ProcessTaskIdempotent(ctx, tk, func(tp protocol.TaskPushPayload) (int32, []byte) {
			return 0, tp.Payload
		}); err != nil {
			b.Fatalf("ProcessTask: %v", err)
		}
	}
	b.StopTimer()
}

func BenchmarkMultiplexedStreamThroughput(b *testing.B) {
	const transferBytes = 256 << 10 // 256 KiB per iteration
	cfg := model.DefaultConfig(b.TempDir())
	cfg.DisableFSyncForTest = true
	cfg.DisableAutoCompact = true
	cfg.Limits.PerIPRatePerSec = 100000
	cfg.Limits.PerIPBurst = 100000
	cfg.Limits.SessionFrameRatePerSec = 100000
	cfg.Limits.SessionFrameBurst = 100000
	be, err := backend.New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	if err := be.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer be.Shutdown(context.Background())

	tenant, _ := be.CreateTenant(model.CreateTenantRequest{Name: "bench-stream"}, "bench")
	lst, err := be.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "bench")
	if err != nil {
		b.Fatal(err)
	}
	pub, priv, _ := protocol.GenerateIdentityKey()
	crec, err := be.CreateClient(tenant.ID, "stream-cli", pub.Bytes(), nil, "bench")
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	tr, err := client.DialTCP(ctx, fmt.Sprintf("127.0.0.1:%d", lst.Port), 65536, 10*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()
	c, _ := client.New(client.Config{ClientID: crec.ID, ClientPrivKey: priv, ServerPubKey: be.ServerPublicKey()}, tr)
	if err := c.Connect(ctx); err != nil {
		b.Fatal(err)
	}
	sessID := c.State().SessionIDStr
	data := make([]byte, transferBytes)
	_, _ = rand.Read(data)

	b.SetBytes(transferBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		stCli, err := c.OpenStream(ctx, protocol.StreamKindBlobUpload, "bench", 0, transferBytes, nil)
		if err != nil {
			b.Fatalf("OpenStream: %v", err)
		}
		stSrv, err := be.AcceptStream(ctx, tenant.ID, sessID)
		if err != nil {
			b.Fatalf("AcceptStream: %v", err)
		}
		errCh := make(chan error, 1)
		go func() {
			_, rErr := io.Copy(io.Discard, stSrv)
			_ = stSrv.Close()
			errCh <- rErr
		}()
		if _, err := stCli.WriteContext(ctx, data); err != nil {
			b.Fatalf("WriteContext: %v", err)
		}
		_ = stCli.CloseWrite()
		if rErr := <-errCh; rErr != nil {
			b.Fatalf("server read: %v", rErr)
		}
		_ = stCli.Close()
	}
	b.StopTimer()
}
