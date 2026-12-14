package tests

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/collision"
	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
	"github.com/paulchum/conduit/pkg/storage"
)

func TestCollisionRelationProperties(t *testing.T) {
	rng := rand.New(rand.NewSource(42))

	protos := []model.Protocol{model.ProtocolTCP, model.ProtocolUDP, model.ProtocolHTTPS, model.ProtocolDNS}
	dnsTrans := []model.DNSTransport{model.DNSTransportBoth, model.DNSTransportUDP, model.DNSTransportTCP}
	addrs := []string{"127.0.0.1", "0.0.0.0", "10.0.0.1", "::1", "::"}
	ports := []uint16{53, 443, 8443, 9000}
	hosts := []string{"*", "a.example.test", "b.example.test", "*.example.test", "sub.a.example.test", "example.test"}

	randGrant := func() model.ListenerGrant {
		p := protos[rng.Intn(len(protos))]
		g := model.ListenerGrant{
			Protocol: p,
			BindAddr: addrs[rng.Intn(len(addrs))],
			Port:     ports[rng.Intn(len(ports))],
		}
		if p == model.ProtocolDNS {
			g.DNSTransport = dnsTrans[rng.Intn(len(dnsTrans))]
			g.Hostname = hosts[rng.Intn(len(hosts))]
		} else if p == model.ProtocolHTTPS {
			g.Hostname = hosts[rng.Intn(len(hosts))]
		}
		return g
	}

	// Property 1 & 2: Symmetry and Reflexivity across 5,000 random grant pairs!
	for i := 0; i < 5000; i++ {
		a := randGrant()
		b := randGrant()

		ab, _ := collision.GrantsCollide(a, b)
		ba, _ := collision.GrantsCollide(b, a)
		if ab != ba {
			t.Fatalf("symmetry violation: A=%+v B=%+v ab=%v ba=%v", a, b, ab, ba)
		}
		aa, _ := collision.GrantsCollide(a, a)
		if !aa {
			t.Fatalf("reflexivity violation: grant does not collide with itself: %+v", a)
		}

		// Property 3: Pure TCP vs pure UDP NEVER collide even on identical addr & port 53!
		if a.Protocol == model.ProtocolTCP && b.Protocol == model.ProtocolUDP && ab {
			t.Fatalf("TCP and UDP unexpectedly collided: A=%+v B=%+v", a, b)
		}
		// Property 4: Wildcard "*" hostname collides with any grant sharing exact (proto, addr, port).
		if a.Protocol == model.ProtocolHTTPS && b.Protocol == model.ProtocolHTTPS &&
			a.BindAddr == b.BindAddr && a.Port == b.Port && (a.Hostname == "*" || b.Hostname == "*") && !ab {
			t.Fatalf("HTTPS catch-all wildcard failed to collide: A=%+v B=%+v", a, b)
		}
	}

	// Property 5: Store state-machine invariant across 250 random Reserve/Commit/Delete operations:
	// NO two active grants in the store may EVER collide!
	cfg := model.DefaultConfig(t.TempDir())
	cfg.DisableFSyncForTest = true
	cfg.Limits.DefaultTenantQuota.MaxListeners = 500
	st, err := storage.Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tenant, _ := st.CreateTenant(model.CreateTenantRequest{Name: "prop"}, "prop")

	var activeIDs []string
	for step := 0; step < 250; step++ {
		if len(activeIDs) > 0 && rng.Intn(3) == 0 {
			idx := rng.Intn(len(activeIDs))
			id := activeIDs[idx]
			_, _ = st.DeleteListener(tenant.ID, id, "prop")
			activeIDs = append(activeIDs[:idx], activeIDs[idx+1:]...)
		} else {
			g := randGrant()
			res, err := st.ReserveListener(model.CreateListenerRequest{
				TenantID:     tenant.ID,
				Protocol:     g.Protocol,
				DNSTransport: g.DNSTransport,
				BindAddr:     g.BindAddr,
				Port:         g.Port,
				Hostname:     g.Hostname,
			}, "prop")
			if err == nil {
				committed, cErr := st.CommitListener(res, res.Grant, "prop")
				if cErr != nil {
					t.Fatalf("commit after reserve failed unexpectedly: %v", cErr)
				}
				activeIDs = append(activeIDs, committed.ID)
			} else if !errors.Is(err, model.ErrCollision) {
				t.Fatalf("unexpected error in random reserve: %v", err)
			}
		}

		// Assert invariant: pairwise disjoint across ALL active listeners in store!
		all := st.ListListeners("", false)
		for i := 0; i < len(all); i++ {
			for j := i + 1; j < len(all); j++ {
				if col, reason := collision.GrantsCollide(all[i], all[j]); col {
					t.Fatalf("INVARIANT VIOLATED at step %d: active listeners %s and %s collide: %s", step, all[i].ID, all[j].ID, reason)
				}
			}
		}
	}
}

func TestStreamIdempotencyAndResumptionProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	b, _ := newTestBackend(t, func(cfg *model.Config) {
		cfg.Limits.PerIPRatePerSec = 5000
		cfg.Limits.PerIPBurst = 5000
		cfg.Limits.HandshakeRatePerSec = 5000
		cfg.Limits.HandshakeBurst = 5000
	})
	tenant, _ := b.CreateTenant(model.CreateTenantRequest{Name: "stream-prop"}, "admin")
	lst, err := b.CreateListener(model.CreateListenerRequest{
		TenantID: tenant.ID, Protocol: model.ProtocolTCP, BindAddr: "127.0.0.1", Port: 0,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", lst.Port)
	cliRec, priv := registerTestClient(t, b, tenant.ID, "prop-cli", nil)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tr, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cli, _ := client.New(client.Config{ClientID: cliRec.ID, ClientPrivKey: priv, ServerPubKey: b.ServerPublicKey()}, tr)
	defer cli.CloseTransport()
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sid := cli.State().SessionIDStr

	const uniqueTasks = 25
	expectedPayloads := make(map[string]string)
	execCounts := make(map[string]int)

	// Submit unique tasks interleaved with random idempotency-key duplicates and random transport drops/resumes!
	submitted := make([]string, 0, uniqueTasks)
	for i := 0; i < uniqueTasks; i++ {
		idemKey := fmt.Sprintf("key-%d", i)
		payload := fmt.Sprintf("job-%d", i)
		tk, dup, err := b.SubmitTask(tenant.ID, sid, idemKey, []byte(payload), "admin")
		if err != nil || dup {
			t.Fatalf("submit %d: err=%v dup=%v", i, err, dup)
		}
		submitted = append(submitted, tk.ID)
		expectedPayloads[tk.ID] = "exec:" + payload

		// 50% chance of duplicate control API submission with identical idempotency key!
		if rng.Intn(2) == 0 {
			tk2, dup2, err := b.SubmitTask(tenant.ID, sid, idemKey, []byte(payload), "admin")
			if err != nil || !dup2 || tk2.ID != tk.ID {
				t.Fatalf("idempotency duplicate failed: id=%s want=%s dup=%v err=%v", tk2.ID, tk.ID, dup2, err)
			}
		}
	}

	completed := 0
	for completed < uniqueTasks {
		// Randomly drop & resume TCP connection mid-stream (35% probability per task)
		if rng.Intn(100) < 35 {
			_ = cli.CloseTransport()
			trNew, err := client.DialTCP(ctx, addr, 65536, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			cli.AttachTransport(trNew)
			if err := cli.Resume(ctx); err != nil {
				t.Fatalf("chaos resume failed: %v", err)
			}
		}

		got, err := cli.NextTask(ctx)
		if err != nil {
			t.Fatalf("NextTask at completed=%d: %v", completed, err)
		}
		handler := func(tp protocol.TaskPushPayload) (int32, []byte) {
			execCounts[tp.TaskID]++
			return 0, append([]byte("exec:"), tp.Payload...)
		}
		if err := cli.ProcessTaskIdempotent(ctx, got, handler); err != nil {
			// If transport dropped mid-send, retry loop will resume and finish cleanly!
			continue
		}
		// 30% chance of re-sending duplicate result for already-executed task
		if rng.Intn(100) < 30 {
			_ = cli.ProcessTaskIdempotent(ctx, got, handler)
		}
		completed++
	}

	// Prove EXACTLY-ONCE execution and EXACTLY-ONCE durable result for every unique task!
	for _, tid := range submitted {
		tk := waitForTaskResult(t, b, tenant.ID, sid, tid, 5*time.Second)
		if string(tk.ResultPayload) != expectedPayloads[tid] {
			t.Fatalf("task %s payload mismatch: got %q want %q", tid, tk.ResultPayload, expectedPayloads[tid])
		}
		if execCounts[tid] != 1 {
			t.Fatalf("task %s executed %d times (want exactly 1)", tid, execCounts[tid])
		}
	}
	if len(b.ListTasks(tenant.ID, sid)) != uniqueTasks {
		t.Fatalf("expected exactly %d tasks stored, got %d", uniqueTasks, len(b.ListTasks(tenant.ID, sid)))
	}
}
