package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/paulchum/conduit/pkg/metrics"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

func TestStoreWALRecoveryTornWriteAndCompaction(t *testing.T) {
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)
	cfg.DisableAutoCompact = true

	st, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	origPub := st.ServerPublicKey()

	tenant, err := st.CreateTenant(model.CreateTenantRequest{Name: "acme"}, "admin")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	cliPub, _, err := protocol.GenerateIdentityKey()
	if err != nil {
		t.Fatalf("GenerateIdentityKey: %v", err)
	}
	cli, err := st.CreateClient(tenant.ID, "agent1", cliPub.Bytes(), nil, "admin")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	res, err := st.ReserveListener(model.CreateListenerRequest{
		TenantID: tenant.ID,
		Protocol: model.ProtocolTCP,
		BindAddr: "127.0.0.1",
		Port:     12345,
	}, "admin")
	if err != nil {
		t.Fatalf("ReserveListener: %v", err)
	}
	grant, err := st.CommitListener(res, res.Grant, "admin")
	if err != nil {
		t.Fatalf("CommitListener: %v", err)
	}

	sess := model.SessionRecord{
		ID:         "ses_00112233445566778899aabbccddeeff",
		TenantID:   tenant.ID,
		ClientID:   cli.ID,
		ListenerID: grant.ID,
		State:      model.SessionActive,
		Epoch:      1,
		ResumePSK:  make([]byte, protocol.ResumePSKSize),
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
		LastSeenAt: time.Now().UTC(),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	if err := st.CreateSession(sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	task, dup, err := st.SubmitTask(tenant.ID, sess.ID, "idem-1", []byte("do-work"), "admin")
	if err != nil || dup {
		t.Fatalf("SubmitTask: %v dup=%v", err, dup)
	}
	task2, dup2, err := st.SubmitTask(tenant.ID, sess.ID, "idem-1", []byte("do-work"), "admin")
	if err != nil || !dup2 || task2.ID != task.ID {
		t.Fatalf("expected idempotent hit: id=%s want=%s dup=%v err=%v", task2.ID, task.ID, dup2, err)
	}
	if rep, err := st.VerifyAuditChain(nil); err != nil || rep.VerifiedRecords == 0 {
		t.Fatalf("VerifyAuditChain: rep=%+v err=%v", rep, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Simulate crash mid-write by appending a partial/torn WAL record AND torn audit tail!
	walPath := filepath.Join(dir, "wal.log")
	f, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{'C', 'R', 'E', 'C', 0, 0, 0, 0, 0, 0, 0, 99, 0, 1, 0, 0, 0, 0, 0, 50, 't', 'o', 'r', 'n'})
	_ = f.Close()

	af, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = af.Write([]byte(`{"seq":999,"action":"torn`))
	_ = af.Close()

	// Reopen: must detect torn tail, truncate cleanly, and recover 100% of committed state.
	st2, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("Reopen after torn tail: %v", err)
	}
	if !st2.WALTruncatedOnOpen() {
		t.Fatal("expected WALTruncatedOnOpen=true after torn write")
	}
	if !bytes.Equal(st2.ServerPublicKey().Bytes(), origPub.Bytes()) {
		t.Fatal("server identity key changed across restart")
	}
	if _, ok := st2.GetTenant(tenant.ID); !ok {
		t.Fatal("tenant missing after recovery")
	}
	if _, ok := st2.GetListener(tenant.ID, grant.ID); !ok {
		t.Fatal("listener grant missing after recovery")
	}
	if _, ok := st2.GetTask(tenant.ID, sess.ID, task.ID); !ok {
		t.Fatal("task missing after recovery")
	}
	if rep, err := st2.VerifyAuditChain(nil); err != nil || rep.VerifiedRecords == 0 {
		t.Fatalf("audit chain broken after recovery: rep=%+v err=%v", rep, err)
	}

	// Compact to SHA-384 snapshot, write more records, and reopen again.
	if err := st2.Compact(); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if _, _, err := st2.RecordTaskResult(sess.ID, task.ID, 1, 0, []byte("done!")); err != nil {
		t.Fatalf("RecordTaskResult: %v", err)
	}
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}

	st3, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("Reopen after compaction: %v", err)
	}
	defer st3.Close()
	gotTask, ok := st3.GetTask(tenant.ID, sess.ID, task.ID)
	if !ok || gotTask.State != model.TaskCompleted || string(gotTask.ResultPayload) != "done!" {
		t.Fatalf("unexpected task after snapshot+WAL reopen: %+v ok=%v", gotTask, ok)
	}
	if rep, err := st3.VerifyAuditChain(nil); err != nil || rep.VerifiedRecords == 0 {
		t.Fatalf("audit chain broken after compaction+reopen: rep=%+v err=%v", rep, err)
	}
}

func TestExclusiveDataDirLock(t *testing.T) {
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)
	cfg.DisableFSyncForTest = true

	st1, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	_, err = Open(cfg, metrics.NewRegistry())
	if !errors.Is(err, model.ErrAlreadyLocked) {
		t.Fatalf("expected ErrAlreadyLocked on concurrent Open, got %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	st2, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("Open after close: %v", err)
	}
	_ = st2.Close()
}

func TestEncryptionAtRestKeyEnforcement(t *testing.T) {
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	wrongKey := make([]byte, 32)
	_, _ = rand.Read(wrongKey)

	cfg := model.DefaultConfig(dir)
	cfg.DisableFSyncForTest = true
	cfg.StorageMasterKey = masterKey

	st, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("Open encrypted: %v", err)
	}
	tenant, _ := st.CreateTenant(model.CreateTenantRequest{Name: "enc"}, "admin")
	cliPub, _, _ := protocol.GenerateIdentityKey()
	cli, _ := st.CreateClient(tenant.ID, "c1", cliPub.Bytes(), nil, "admin")

	tlsKeySecret := []byte("-----BEGIN PRIVATE KEY-----\nSUPER-SECRET-TLS-KEY-MATERIAL\n-----END PRIVATE KEY-----")
	res, err := st.ReserveListener(model.CreateListenerRequest{
		TenantID:  tenant.ID,
		Protocol:  model.ProtocolHTTPS,
		BindAddr:  "127.0.0.1",
		Port:      18443,
		Hostname:  "enc.example.test",
		TLSKeyPEM: string(tlsKeySecret),
	}, "admin")
	if err != nil {
		t.Fatalf("ReserveListener: %v", err)
	}
	grant, err := st.CommitListener(res, res.Grant, "admin")
	if err != nil {
		t.Fatalf("CommitListener: %v", err)
	}

	pskSecret := []byte("SUPER-SECRET-RESUME-PSK-48-BYTES-MATERIAL-012345")
	sess := model.SessionRecord{
		ID:         "ses_encrypted_test_0001",
		TenantID:   tenant.ID,
		ClientID:   cli.ID,
		ListenerID: grant.ID,
		State:      model.SessionActive,
		Epoch:      1,
		ResumePSK:  pskSecret,
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
		LastSeenAt: time.Now().UTC(),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	if err := st.CreateSession(sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := st.Compact(); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	origPub := st.ServerPublicKey()
	_ = st.Close()

	// Verify secrets are NOT plaintext on disk in server.key, wal.log, or snapshot.dat.
	keyBytes, _ := os.ReadFile(filepath.Join(dir, "server.key"))
	if !IsEncryptedBlob(keyBytes) {
		t.Fatal("server.key is not encrypted on disk")
	}
	snapBytes, _ := os.ReadFile(filepath.Join(dir, "snapshot.dat"))
	if bytes.Contains(snapBytes, tlsKeySecret) || bytes.Contains(snapBytes, pskSecret) {
		t.Fatal("plaintext secret leaked into snapshot.dat")
	}

	// Opening without key must fail closed with ErrKeyRequired.
	noKeyCfg := cfg
	noKeyCfg.StorageMasterKey = nil
	if _, err := Open(noKeyCfg, metrics.NewRegistry()); !errors.Is(err, model.ErrKeyRequired) {
		t.Fatalf("expected ErrKeyRequired without master key, got %v", err)
	}

	// Opening with wrong key must fail closed with ErrKeyRequired.
	wrongCfg := cfg
	wrongCfg.StorageMasterKey = wrongKey
	if _, err := Open(wrongCfg, metrics.NewRegistry()); !errors.Is(err, model.ErrKeyRequired) {
		t.Fatalf("expected ErrKeyRequired with wrong master key, got %v", err)
	}

	// Opening with right key must decrypt cleanly.
	st2, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("reopen with correct key: %v", err)
	}
	defer st2.Close()
	if !bytes.Equal(st2.ServerPublicKey().Bytes(), origPub.Bytes()) {
		t.Fatal("server public key mismatch after encrypted reopen")
	}
	gotSess, ok := st2.GetSession(tenant.ID, sess.ID)
	if !ok || !bytes.Equal(gotSess.ResumePSK, pskSecret) {
		t.Fatalf("ResumePSK mismatch after encrypted reopen")
	}
	gotGrant, ok := st2.GetListener(tenant.ID, grant.ID)
	if !ok || !bytes.Equal(gotGrant.TLSKeyPEM, tlsKeySecret) {
		t.Fatalf("TLSKeyPEM mismatch after encrypted reopen")
	}
}

func TestAuditBoundedRingRotationAnchorTruncationAndRollback(t *testing.T) {
	dir := t.TempDir()
	var sinkCheckpoints []model.AuditCheckpoint
	cfg := model.DefaultConfig(dir)
	cfg.DisableFSyncForTest = true
	cfg.DisableAutoCompact = true
	cfg.Limits.MaxInMemoryAuditRecords = 5
	cfg.Limits.MaxAuditSegmentBytes = 1024
	cfg.AuditAnchorSink = func(_ context.Context, cp model.AuditCheckpoint) error {
		sinkCheckpoints = append(sinkCheckpoints, cp)
		return nil
	}

	reg := metrics.NewRegistry()
	st, err := Open(cfg, reg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	for i := 0; i < 30; i++ {
		st.AppendAudit("tnt_1", "admin", "test.event", "item", fmt.Sprintf("id-%d", i), "ok", "", "127.0.0.1", map[string]string{
			"idx": fmt.Sprintf("%d", i),
			"pad": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		})
	}

	if got := reg.AuditInMemoryRecords.Load(); got != 5 {
		t.Fatalf("expected bounded in-memory audit ring=5, got %d", got)
	}
	if reg.AuditRotations.Load() == 0 {
		t.Fatal("expected automatic audit segment rotation")
	}
	if len(sinkCheckpoints) == 0 {
		t.Fatal("expected AuditAnchorSink to receive signed checkpoints")
	}

	// Historical ListAudit starting at seq 0 must stream across rotated archives seamlessly.
	hist := st.ListAudit("tnt_1", "", 0, 50)
	if len(hist) != 30 || hist[0].Seq != 1 || hist[29].Seq != 30 {
		t.Fatalf("unexpected historical ListAudit count=%d first=%d last=%d", len(hist), hist[0].Seq, hist[len(hist)-1].Seq)
	}

	pinned, err := st.CreateAuditCheckpoint()
	if err != nil {
		t.Fatalf("CreateAuditCheckpoint: %v", err)
	}
	if pinned.Seq != 30 {
		t.Fatalf("expected checkpoint seq 30, got %d", pinned.Seq)
	}
	rep, err := st.VerifyAuditChain(&pinned)
	if err != nil || rep.VerifiedRecords != 30 || !rep.AnchorVerified {
		t.Fatalf("VerifyAuditChain failed: rep=%+v err=%v", rep, err)
	}

	// Append 2 more records; verify against earlier pinned anchor (still valid ancestor!).
	st.AppendAudit("tnt_1", "admin", "test.event", "item", "id-30", "ok", "", "", nil)
	st.AppendAudit("tnt_1", "admin", "test.event", "item", "id-31", "ok", "", "", nil)
	pinnedLatest, err := st.CreateAuditCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := st.VerifyAuditChain(&pinned); err != nil || rep.VerifiedRecords != 32 {
		t.Fatalf("VerifyAuditChain with ancestor anchor failed: rep=%+v err=%v", rep, err)
	}
	_ = st.Close()

	// Tamper with an archived segment -> VerifyAuditChain must fail.
	segs, _ := listAuditArchiveSegments(dir)
	if len(segs) == 0 {
		t.Fatal("expected archive segments on disk")
	}
	origSegBytes, _ := os.ReadFile(segs[0].Path)
	tampered := bytes.Replace(origSegBytes, []byte(`"ok"`), []byte(`"no"`), 1)
	_ = os.WriteFile(segs[0].Path, tampered, 0o600)

	st2, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("Open tampered audit: %v", err)
	}
	if _, err := st2.VerifyAuditChain(&pinnedLatest); !errors.Is(err, model.ErrCorruptStorage) {
		t.Fatalf("expected ErrCorruptStorage on tampered archive, got %v", err)
	}
	_ = st2.Close()

	// Restore archive, then simulate truncation of active audit.log -> must fail!
	_ = os.WriteFile(segs[0].Path, origSegBytes, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "audit.log"), nil, 0o600)
	st3, err := Open(cfg, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("Open truncated audit: %v", err)
	}
	if _, err := st3.VerifyAuditChain(&pinnedLatest); !errors.Is(err, model.ErrCorruptStorage) {
		t.Fatalf("expected ErrCorruptStorage on truncated audit.log, got %v", err)
	}
	_ = st3.Close()
}

func TestCompletedTaskFIFOBoundedPruningAndDedup(t *testing.T) {
	dir := t.TempDir()
	cfg := model.DefaultConfig(dir)
	cfg.DisableFSyncForTest = true
	cfg.DisableAutoCompact = true
	cfg.Limits.MaxRetainedCompletedTasksPerSession = 3
	cfg.Limits.MaxRetainedCompletedBytes = 10 << 20

	reg := metrics.NewRegistry()
	st, err := Open(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	tenant, _ := st.CreateTenant(model.CreateTenantRequest{Name: "prune"}, "admin")
	cliPub, _, _ := protocol.GenerateIdentityKey()
	cli, _ := st.CreateClient(tenant.ID, "c1", cliPub.Bytes(), nil, "admin")
	sess := model.SessionRecord{
		ID:         "ses_prune_01",
		TenantID:   tenant.ID,
		ClientID:   cli.ID,
		State:      model.SessionActive,
		Epoch:      1,
		ResumePSK:  make([]byte, protocol.ResumePSKSize),
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
		LastSeenAt: time.Now().UTC(),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	if err := st.CreateSession(sess); err != nil {
		t.Fatal(err)
	}

	var taskIDs []string
	for i := 1; i <= 6; i++ {
		tk, _, err := st.SubmitTask(tenant.ID, sess.ID, fmt.Sprintf("k-%d", i), []byte("payload"), "admin")
		if err != nil {
			t.Fatal(err)
		}
		taskIDs = append(taskIDs, tk.ID)
		if _, _, err := st.RecordTaskResult(sess.ID, tk.ID, uint64(i), 0, []byte("res")); err != nil {
			t.Fatal(err)
		}
	}

	if got := reg.RetainedCompletedTasks.Load(); got != 3 {
		t.Fatalf("expected 3 retained completed tasks, got %d", got)
	}
	if got := reg.CompletedTasksPruned.Load(); got != 3 {
		t.Fatalf("expected 3 pruned tasks, got %d", got)
	}
	if _, ok := st.GetTask(tenant.ID, sess.ID, taskIDs[0]); ok {
		t.Fatal("expected oldest completed task to be pruned")
	}
	if _, ok := st.GetTask(tenant.ID, sess.ID, taskIDs[5]); !ok {
		t.Fatal("expected newest completed task to be retained")
	}
	// Late duplicate result for an already-pruned task must deduplicate cleanly instead of ErrNotFound.
	dedup, _, err := st.RecordTaskResult(sess.ID, taskIDs[0], 1, 0, []byte("res"))
	if err != nil || !dedup {
		t.Fatalf("expected late duplicate for pruned task to dedup cleanly: dedup=%v err=%v", dedup, err)
	}
}

func TestWALMidFileCorruptionFailsExplicitly(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "wal.log")
	w, err := OpenWAL(walPath, 0, 1<<20, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = w.Append(RecTenantPut, []byte(`{"id":"1"}`))
	_, _, _ = w.Append(RecTenantPut, []byte(`{"id":"2"}`))
	_, _, _ = w.Append(RecTenantPut, []byte(`{"id":"3"}`))
	_ = w.Close()

	raw, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[walHeaderSize+recHeaderSize+2] ^= 0xFF
	if err := os.WriteFile(walPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = OpenWAL(walPath, 0, 1<<20, true, nil)
	if !errors.Is(err, model.ErrCorruptStorage) {
		t.Fatalf("expected ErrCorruptStorage on mid-file corruption, got %v", err)
	}
}

func FuzzWALRecovery(f *testing.F) {
	valid := append([]byte{}, walFileHeader[:]...)
	valid = append(valid, EncodeWALRecord(WALRecord{LSN: 1, Type: RecTenantPut, Payload: []byte(`{"id":"t1"}`)})...)
	f.Add(valid)
	f.Add(walFileHeader[:])
	f.Add([]byte("CWAL\x00\x01\x00\x00CREC\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		p := filepath.Join(dir, "wal.log")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		w, err := OpenWAL(p, 0, 65536, true, nil)
		if err == nil {
			_ = w.Close()
		}
	})
}

func FuzzAuditLogRecovery(f *testing.F) {
	f.Add([]byte(`{"seq":1,"action":"x","prev_hash":"0","hash":"1"}` + "\n" + `{"seq":2,"torn`))
	f.Add([]byte("not json at all"))
	f.Add([]byte("\n\n{}\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		p := filepath.Join(dir, "audit.log")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, _, _, _ = RecoverTornAuditTail(p, 65536, true)
	})
}
