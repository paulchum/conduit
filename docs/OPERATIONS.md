# Conduit Operations Guide

This guide covers building, embedding, deploying, configuring encryption at rest, operating authoritative DNS zones behind recursive resolvers, monitoring, backing up, and troubleshooting Conduit (`CWP/2`).

---

## 1. Deployment Modes

### 1.1 Standalone Daemon (`cmd/conduitd`)

Build the binaries (requires Go 1.26+):

```bash
go build -o bin/conduitd ./cmd/conduitd
go build -o bin/conduit-client ./cmd/conduit-client
```

Run with a local Unix domain socket control plane (`0600`), AES-256-GCM encryption at rest, and JSON structured logging:

```bash
export CONDUIT_ADMIN_TOKEN="$(openssl rand -hex 32)"
export CONDUIT_STORAGE_KEY_BASE64="$(openssl rand -base64 32)"

./bin/conduitd \
  -data-dir /var/lib/conduit \
  -control-listen unix:///var/run/conduit/control.sock \
  -audit-traffic-mode lifecycle \
  -max-conns 4096 \
  -max-queued-bytes 67108864 \
  -shutdown-timeout 15s
```

Available `conduitd` flags:

| Flag | Env Var | Default | Description |
|---|---|---|---|
| `-data-dir` | — | `./conduit-data` | Durable WAL/snapshot/audit directory (exclusively locked via `LOCK`) |
| `-control-listen` | — | `127.0.0.1:8080` | Local control API address (`unix:///path` or loopback `host:port`) |
| `-admin-token` | `CONDUIT_ADMIN_TOKEN` | *(required)* | Admin Bearer token for local control API |
| `-storage-key-b64` | `CONDUIT_STORAGE_KEY_BASE64` | *(empty)* | Optional base64 32-byte AES-256 master key for encryption at rest |
| `-audit-traffic-mode` | — | `lifecycle` | Callback audit granularity: `lifecycle` or `verbose` |
| `-global-source-allow` | — | *(empty)* | Comma-separated global IP/CIDR allowlist (validated fail-closed at startup) |
| `-max-conns` | — | `4096` | Global hard connection limit |
| `-max-queued-bytes` | — | `67108864` | Global hard queued task memory limit (64 MiB) |
| `-shutdown-timeout` | — | `10s` | Graceful shutdown timeout |
| `-node-id` | — | *(empty)* | Logical node ID (required for cluster mode; defaults to `local`) |
| `-cluster-raft-addr` | — | *(empty)* | Raft mTLS bind address; setting it enables multi-node HA mode |
| `-cluster-rpc-addr` | — | *(empty)* | Follower→leader write-forwarding mTLS RPC bind address (required with Raft) |
| `-cluster-peers` | — | *(empty)* | Comma-separated `nodeID=raft:port\|rpc:port` peer list |
| `-cluster-bootstrap` | — | `false` | Bootstrap the initial Raft cluster configuration on this node |
| `-cluster-ca-cert` | — | *(empty)* | Path to cluster root CA certificate PEM (ECDSA P-384) |
| `-cluster-node-cert` / `-cluster-node-key` | — | *(empty)* | This node's mTLS leaf certificate/key PEM |

> **Security notes**:
> - Binding `-control-listen` to a non-loopback address is rejected by default (`ErrForbidden`).
> - Invalid IP/CIDR entries in `-global-source-allow` cause startup to fail closed (`ErrInvalidArgument`).
> - Starting a second instance against the same `-data-dir` fails immediately with `ErrAlreadyLocked`.

### 1.2 Embedded Go Library (`pkg/backend`)

```go
cfg := model.DefaultConfig("/var/lib/myapp/conduit")
cfg.ControlListenAddr = "" // Pure embedded mode (no HTTP control server), or unix:///...
cfg.StorageMasterKey = masterKey32Bytes
cfg.AuditTrafficMode = model.AuditTrafficLifecycle
cfg.AuditAnchorSink = func(ctx context.Context, cp model.AuditCheckpoint) error {
    return shipCheckpointToWORM(ctx, cp)
}
cfg.ExternalGetCertificate = acmeManager.GetCertificate
cfg.Logger = slog.New(slog.NewJSONHandler(os.Stdout, nil))

b, err := backend.New(cfg)
if err != nil {
    return err
}
if err := b.Start(ctx); err != nil {
    return err
}
defer b.Shutdown(context.Background())
```

To embed Conduit HTTP/HTTPS callback routing inside an existing reverse-proxy or TLS-terminating Go server without spoofing headers, attach the verified peer IP to the request context and invoke `b.HTTPHandler()`:

```go
req = req.WithContext(listener.WithVerifiedPeerIP(req.Context(), verifiedPeerIP))
b.HTTPHandler().ServeHTTP(w, req)
```

### 1.3 Binding Privileged Ports (Port 53 / 443)

- **Linux (recommended)**: Grant `CAP_NET_BIND_SERVICE` without running as root:
  ```bash
  sudo setcap 'cap_net_bind_service=+ep' ./bin/conduitd
  ```
- **macOS**: Run with elevated privilege for ports `< 1024` or redirect via `pf` rules.
- Creating a `dns` listener with `"dns_transport": "both"` on port 53 atomically reserves and binds both `UDP/53` and `TCP/53`. If either bind fails (e.g. `EACCES` or conflict), the other socket is closed immediately and no grant is committed.
- If a previously persisted listener fails to bind on restart due to a transient port conflict, it starts in `degraded` state without blocking unrelated listeners and can be re-bound at runtime via `POST /v1/listeners/{id}/recover` once the port is free.

---

## 2. Authoritative DNS Zone Delegation (Unbound & BIND 9)

When creating a DNS listener (`POST /v1/listeners`), supply `dns_authoritative_ns` and `dns_glue_ips` so recursive resolvers can validate delegation, perform QNAME minimization, and resolve `SOA`/`NS`/glue cleanly:

```json
{
  "tenant_id": "tnt_...",
  "protocol": "dns",
  "bind_addr": "0.0.0.0",
  "port": 53,
  "hostname": "c2.example.test",
  "dns_transport": "both",
  "dns_authoritative_ns": "ns1.c2.example.test",
  "dns_glue_ips": ["203.0.113.10"],
  "lease_ttl_seconds": 3600
}
```

In the parent zone (`example.test`), publish standard delegation + glue records:

```zone
c2.example.test.       300 IN NS ns1.c2.example.test.
ns1.c2.example.test.   300 IN A  203.0.113.10
```

### Unbound Stub/Forward Testing Example

```conf
server:
    interface: 127.0.0.1
    port: 5353
    access-control: 127.0.0.0/8 allow
    qname-minimisation: yes
    use-caps-for-id: yes
    module-config: "iterator"

stub-zone:
    name: "c2.example.test"
    stub-addr: 203.0.113.10@53
    stub-prime: yes
```

*(For non-53 loopback test ports, set `stub-prime: no` so Unbound preserves the custom `@port` while still exercising `qname-minimisation` and `use-caps-for-id`.)*

### BIND 9 Forward/Delegation Example

```conf
options {
    listen-on port 5354 { 127.0.0.1; };
    recursion yes;
    dnssec-validation no;
    qname-minimization strict;
};

zone "c2.example.test" {
    type forward;
    forward only;
    forwarders { 203.0.113.10 port 53; };
};
```

Verify delegation with `dig`:

```bash
dig @127.0.0.1 -p 5353 c2.example.test SOA
dig @127.0.0.1 -p 5353 c2.example.test NS
dig @127.0.0.1 -p 5353 ns1.c2.example.test A
```

---

## 3. Control API Reference

All endpoints require `Authorization: Bearer <token>` (compared in constant time over SHA-384 digests).

| Method & Path | Role | Description |
|---|---|---|
| `GET /v1/healthz` | `admin`, `tenant` | Health status & server composite `ML-DSA-87 + Ed25519` public key (base64, 2,624B) |
| `GET /v1/metrics` | `admin` | Prometheus exposition format (`Accept: application/json` for JSON snapshot) |
| `POST /v1/admin/compact` | `admin` | Trigger immediate atomic SHA-384 snapshot compaction, WAL rotation, and PQ audit anchor |
| `GET /v1/admin/keys` | `admin` | List server keyring records (`pending`/`active`/`verify_only`/`public_only`) |
| `POST /v1/admin/keys/stage` | `admin` | Generate pending `K2` and signed `KeyTransition` without changing the active key |
| `POST /v1/admin/keys/promote` | `admin` | Promote a staged key to active, move prior key to `verify_only`, and emit cross-signed audit bridge |
| `POST /v1/admin/keys/retire` | `admin` | Zero/remove a `verify_only` key's private half while retaining its public key for historical verification |
| `POST /v1/admin/storage/rekey` | `admin` | Rotate the KEK (`new_master_key_base64`) and/or create a fresh DEK generation with atomic compaction re-seal |
| `POST /v1/tenants` | `admin` | Create tenant with optional source allowlist and quotas |
| `GET /v1/tenants` | `admin`, `tenant` | List tenants (tenant token sees only itself) |
| `DELETE /v1/tenants/{id}` | `admin` | Disable tenant and immediately evict all live tenant sessions |
| `POST /v1/tenants/{id}/clients` | `admin`, `tenant` | Register composite `ML-DSA-87 + Ed25519` client public key (base64); returns `cli_...` |
| `GET /v1/tenants/{id}/clients` | `admin`, `tenant` | List clients for tenant |
| `DELETE /v1/tenants/{id}/clients/{client_id}` | `admin`, `tenant` | Revoke client credential and immediately evict live sessions |
| `POST /v1/listeners` | `admin`, `tenant` | Create runtime listener (`tcp`, `udp`, `quic`, `https`, `http`, `dns`) with lease TTL |
| `GET /v1/listeners` | `admin`, `tenant` | List active listeners (`?include_inactive=true` for expired/deleted/degraded) |
| `GET /v1/listeners/{id}` | `admin`, `tenant` | Inspect listener grant (TLS private key always redacted) |
| `POST /v1/listeners/{id}/renew` | `admin`, `tenant` | Renew active listener lease (`{"lease_ttl_seconds": 3600}`) |
| `POST /v1/listeners/{id}/recover` | `admin`, `tenant` | Re-bind a `degraded` listener at runtime once its port conflict clears |
| `DELETE /v1/listeners/{id}` | `admin`, `tenant` | Delete listener & unbind without disturbing unrelated listeners/sessions |
| `GET /v1/sessions` | `admin`, `tenant` | List sessions with live connection status and queue stats |
| `GET /v1/sessions/{id}` | `admin`, `tenant` | Inspect single session |
| `POST /v1/sessions/{id}/tasks` | `admin`, `tenant` | Enqueue idempotent task (`payload_base64`, optional `idempotency_key`) |
| `GET /v1/sessions/{id}/tasks` | `admin`, `tenant` | List session tasks and results |
| `GET /v1/sessions/{id}/tasks/{task_id}` | `admin`, `tenant` | Inspect single task & result |
| `POST /v1/sessions/{id}/close` | `admin`, `tenant` | Gracefully close and revoke session |
| `GET /v1/audit` | `admin`, `tenant` | Query recent audit records (`?action=...&after_seq=N&limit=200`) |
| `GET /v1/audit/verify` | `admin` | Stream-verify entire on-disk SHA-384 audit chain from genesis against PQ-signed `audit.anchor` |
| `POST /v1/audit/rotate` | `admin` | Rotate active `audit.log` to `audit.<first>-<last>.log` and emit fresh PQ-signed checkpoint |
| `GET /v1/audit/checkpoint` | `admin` | Return latest composite PQ-signed `AuditCheckpoint` for external pinning |

---

## 4. Running the Reference Test Client (`cmd/conduit-client`)

1. Generate a composite `ML-DSA-87 + Ed25519` client keypair:
   ```bash
   ./bin/conduit-client -keygen
   ```
2. Register `public_key_base64` via `POST /v1/tenants/{tenant_id}/clients` to obtain `cli_...`.
3. Obtain the server's pinned `server_public_key_base64` from `GET /v1/healthz` or startup logs.
4. Connect over any transport (`tcp`, `udp`, `quic`, `https`, `http`, `dns-udp`, `dns-tcp`), optionally persisting restart-safe session & task-idempotency state via `-state-file`:
   ```bash
   # TCP with persistent restart state
   ./bin/conduit-client -proto tcp -addr 127.0.0.1:9000 \
     -state-file /var/lib/conduit-client/state.json \
     -client-id cli_... -client-priv-b64 ... -server-pub-b64 ...

   # HTTPS (TLS 1.3 hybrid PQ SecP384r1MLKEM1024 + pinned cert + SNI)
   ./bin/conduit-client -proto https -addr 127.0.0.1:8443 -host alpha.example.test \
     -tls-cert ./alpha.crt -client-id cli_... -client-priv-b64 ... -server-pub-b64 ...

   # QUIC (RFC 9000 + TLS 1.3 hybrid PQ SecP384r1MLKEM1024 + SNI)
   ./bin/conduit-client -proto quic -addr 127.0.0.1:8443 -host alpha.example.test \
     -tls-cert ./alpha.crt -client-id cli_... -client-priv-b64 ... -server-pub-b64 ...

   # DNS over UDP or TCP (e.g. port 53 or through Unbound/BIND)
   ./bin/conduit-client -proto dns-udp -addr 127.0.0.1:53 -host c2.example.test \
     -client-id cli_... -client-priv-b64 ... -server-pub-b64 ...
   ./bin/conduit-client -proto dns-tcp -addr 127.0.0.1:53 -host c2.example.test \
     -client-id cli_... -client-priv-b64 ... -server-pub-b64 ...
   ```

---

## 5. Hard Limits & Capacity Tuning

All limits are configured in `model.Limits` (`pkg/model/config.go`).

| Parameter | Default | Operational Impact |
|---|---|---|
| `MaxTotalConnections` | `4096` | Stage-1 global cap on concurrent public TCP/HTTPS/HTTP/DNS-TCP sockets |
| `MaxConnectionsPerListener` / `PerTenant` | `1024` | Stage-2 scoped cap enforced on both dedicated AND shared multiplexed sockets |
| `MaxConcurrentHTTPSPollsTotal` / `PerTenant` | `1024` / `128` | Caps concurrent `wait_ms` HTTPS/HTTP long-poll handlers |
| `MaxPendingHandshakes` | `512` | Caps unauthenticated handshake memory under flood |
| `MaxTotalQueuedBytes` | `64 MiB` | Hard memory ceiling for all uncompleted task payloads |
| `MaxQueuedBytesPerTenant` / `PerSession` | `16 MiB` / `4 MiB` | Tenant/session backpressure ceiling (returns HTTP 429 `ErrBackpressure`) |
| `MaxQueuedTasksPerSession` / `PerTenant` | `256` / `4096` | Queue depth ceiling |
| `MaxRetainedCompletedTasksPerSession` / `Bytes` | `512` / `32 MiB` | Bounds completed task history via FIFO pruning while preserving late dedup |
| `MaxInMemoryAuditRecords` / `MaxAuditSegmentBytes` | `4096` / `16 MiB` | Bounds in-memory audit ring and triggers automatic on-disk segment rotation |
| `MaxOutboundFramesPerConn` | `64` | Per-TCP-socket outbound queue before slow-client drop |
| `MaxStreamsPerSession` | `16` | Concurrent multiplexed streams per session (TCP/QUIC) |
| `MaxStreamWindowBytes` | `256 KiB` | Per-stream credit-based flow-control window |
| `MaxStreamChunkBytes` | `32 KiB` | Maximum `MsgStreamData` payload per frame |
| `MaxStreamBufferBytesPerSession` | `2 MiB` | Aggregate buffered stream bytes per session (independent of task queue limits) |
| `MaxDNSReassemblyBytes` / `Entries` | `4 MiB` / `1024` | Caps partial incoming DNS chunks & outbound/completed response cache |
| `MaxUDPReassemblyBytes` / `Entries` | `4 MiB` / `1024` | Caps partial incoming `"CF"` multi-fragment UDP frames |
| `MaxReplayCacheEntries` | `65536` | Caps durable handshake nonce replay cache |
| `MaxFrameBytes` / `MaxTaskPayloadBytes` / `MaxResultPayloadBytes` | `64 KiB` / `48 KiB` / `48 KiB` | Enforced prior to allocation on every transport |
| `PerIPRatePerSec` / `Burst` (`MaxTrackedSourceIPs`) | `200` / `600` (`16384`) | Bounded LRU per-IP token bucket |
| `HandshakeRatePerSec` / `Burst` | `200` / `400` | Protects CPU from hybrid PQ handshake floods |
| `DefaultListenerLeaseTTL` / `Max` | `1h` / `24h` | Explicit orchestrator-owned lease prevents orphaned port reservations |
| `DefaultSessionLeaseTTL` | `24h` | Sliding renewal (<50% remaining) unless `DisableSessionSlidingRenewal: true` |
| `WALCompactionThreshold` | `2000` | WAL records between automatic atomic snapshot compactions |

---

## 6. Observability, Metrics & Alerting

Scrape `GET /v1/metrics` with an admin token. Key alerts to configure:

- **Replay / Auth / Isolation Attacks**: Rising `conduit_replay_rejected_total`, `conduit_tenant_mismatch_rejected_total`, `conduit_control_auth_failed_total`, or `conduit_source_rejected_total`.
- **Resource Saturation & Backpressure**: `conduit_queued_bytes` approaching `MaxTotalQueuedBytes`, `conduit_connections_active` approaching `MaxTotalConnections`, `conduit_https_polls_active` approaching `MaxConcurrentHTTPSPollsTotal`, or rising `conduit_backpressure_rejected_total`, `conduit_slow_client_drops_total`, `conduit_udp_reassembly_dropped_total`, or `conduit_dns_reassembly_dropped_total`.
- **Multiplexed Streams**: `conduit_active_streams`, `conduit_streams_opened_total`, `conduit_streams_reset_total`, `conduit_stream_bytes_rx_total`, and `conduit_stream_bytes_tx_total`. Rising `streams_reset_total` usually indicates application-level resets or stream buffer pressure, not WAL failures.
- **Listener Health**: `conduit_listener_bind_errors_total > 0` or `conduit_listener_collisions_total` spiking; inspect `degraded` grants via `GET /v1/listeners?include_inactive=true` and recover with `POST /v1/listeners/{id}/recover`.
- **Storage & Audit Integrity**: `conduit_wal_truncations_total > 0` indicates recovery from an unclean crash; monitor `conduit_audit_rotations_total`, `conduit_audit_checkpoints_total`, `conduit_audit_in_memory_records`, and schedule periodic `GET /v1/audit/verify` plus off-box pinning of `GET /v1/audit/checkpoint`.

---

## 7. Backup, Encryption at Rest, Recovery & Graceful Shutdown

- **Graceful Shutdown**: Send `SIGTERM` or `SIGINT` (or call `Backend.Shutdown(ctx)`). Conduit stops accepting control/public requests, sends encrypted `MsgClose` to active sessions, closes all sockets, records a `server.shutdown` audit entry, writes a fresh PQ-signed `audit.anchor`, `fsync`s storage, and releases `LOCK`.
- **Encryption at Rest & Key Management**: Always configure `CONDUIT_STORAGE_KEY_BASE64` (32 random bytes, the KEK) from a secret manager/KMS in production. Never store the KEK in `DataDir`. Losing it renders encrypted `keys.ring`, `dek.ring`, `ResumePSK`, and `TLSKeyPEM` irrecoverable by design (`ErrKeyRequired`).
  - **Zero-Downtime Server Key Rotation**: `POST /v1/admin/keys/stage` → `.../promote` → `.../retire`. Staging creates a signed transition without changing live handshakes; promotion makes `K2` active and `K1` `verify_only`; retirement zeroes `K1`'s private half while retaining its public key so old audit anchors still verify.
  - **KEK Rotation (O(1))**: `POST /v1/admin/storage/rekey` with `{"new_master_key_base64":"..."}` re-wraps `dek.ring` only. Add `"rotate_dek":true` to create a fresh DEK generation and atomically re-seal `keys.ring`, `snapshot.dat`, and `wal.log` during compaction.
  - **Client Trust**: Online clients receive `MsgKeyUpdate` automatically; restart-safe clients persist `TrustedServerKeys` in their `0600` state file.
- **Backup & External Audit Pinning**:
  1. Trigger `POST /v1/admin/compact` (which writes an atomic `snapshot.dat`, rotates `wal.log`, and updates `audit.anchor`).
  2. Back up `keys.ring`, `dek.ring` (if encrypted), `snapshot.dat`, `wal.log`, `audit.log`, `audit.*.log`, and `audit.anchor` (skip `LOCK`). Keep any legacy `server.key` until first open has migrated it into `keys.ring`.
  3. Persist the latest `AuditCheckpoint` (`GET /v1/audit/checkpoint` or `Config.AuditAnchorSink`) in an append-only external store so full-directory rollbacks are cryptographically detectable.
- **Crash Recovery**: Restart `conduitd` against the same `-data-dir` and `CONDUIT_STORAGE_KEY_BASE64`. Expired listener and session leases are reaped without re-binding, torn tail WAL writes are cleanly truncated, healthy listeners re-bind, port-conflicting listeners transition to `degraded` without blocking healthy listeners, and clients seamlessly `Resume()` with rotated hybrid PQ epochs and zero lost or duplicated tasks.

---

## 8. Multiplexed Streams & Resumable Blob Transfers

Streams are available on push-capable transports (`tcp`, `quic`) and bypass WAL persistence entirely. Durable tasks continue to use the WAL-backed queue.

- **Open/accept**: `Backend.OpenStream(ctx, tenantID, sessionID, kind, name, offset, totalLen, sha384)` on the server; `Client.OpenStream(...)` on the client; `Backend.AcceptStream(ctx, tenantID, sessionID)` accepts inbound streams. `kind` is `protocol.StreamKindEphemeral`, `StreamKindBlobUpload`, or `StreamKindBlobDownload`.
- **Flow control**: A sender blocks at zero credit; the receiver grants `MsgStreamWindow` credit only after its application reads. Tune with `MaxStreamsPerSession`, `MaxStreamWindowBytes`, `MaxStreamChunkBytes`, and `MaxStreamBufferBytesPerSession`.
- **Resumable blobs**: `stream.SendBlob(...)` and `stream.ReceiveBlobToFile(...)` persist the byte offset + expected SHA-384 in `MsgStreamOpen`. After a disconnect, reconnect/resume the session, call `SendBlob` with the last durable offset, and the receiver verifies the complete file digest before reporting success.
- **Observability**: Stream opens/resets/bytes are exposed as `conduit_streams_opened_total`, `conduit_streams_reset_total`, `conduit_stream_bytes_rx_total`, and `conduit_stream_bytes_tx_total`. `WALCommits` must not grow while streaming bulk data.

---

## 9. Multi-Node HA Cluster Operations (`RaftStore`)

Single-node deployments need no cluster configuration. Use embedded Raft when sessions must survive edge-node loss.

### 9.1 Requirements & Startup

- Each node needs a **separate** `DataDir` (contains `raft/` and `node-audit/`), a stable `-node-id`, a Raft mTLS bind address, and an RPC mTLS bind address.
- Cluster transport uses mutual TLS 1.3 with hybrid-PQ key exchange (`SecP384r1MLKEM1024`). Supply an ECDSA P-384 cluster CA plus per-node certificate/key via `-cluster-ca-cert`, `-cluster-node-cert`, and `-cluster-node-key`.
- Bootstrap exactly one node of the initial peer set with `-cluster-bootstrap`.

```bash
./bin/conduitd \
  -data-dir /var/lib/conduit/node-a \
  -node-id node-a \
  -cluster-raft-addr 10.0.0.11:7000 \
  -cluster-rpc-addr 10.0.0.11:7001 \
  -cluster-peers 'node-a=10.0.0.11:7000|10.0.0.11:7001,node-b=10.0.0.12:7000|10.0.0.12:7001,node-c=10.0.0.13:7000|10.0.0.13:7001' \
  -cluster-bootstrap \
  -cluster-ca-cert /etc/conduit/cluster-ca.pem \
  -cluster-node-cert /etc/conduit/node-a.pem \
  -cluster-node-key /etc/conduit/node-a.key \
  -control-listen unix:///var/run/conduit/control.sock \
  -admin-token "$CONDUIT_ADMIN_TOKEN" \
  -storage-key-b64 "$CONDUIT_STORAGE_KEY_BASE64"
```

### 9.2 Operational Notes

- **Never share a `DataDir` between nodes.** Raft replication replaces the single-node `flock` model; sharing a filesystem between processes is unsupported.
- **Failover**: Clients reconnect to any surviving edge and `Resume()` with a new epoch. The dead owner's epoch is fenced atomically; pending tasks continue without re-execution, and captured handshakes cannot be replayed against another node.
- **Node-scoped listeners**: Two edges may bind the same `BindAddr:Port` when their `OwnerNodeID` values differ. Same-node conflicts still collide atomically.
- **Security-critical reads**: Revocation, epoch CAS, and replay checks use leader verification/barriers; ordinary edge reads may be served locally.
- **Audit**: Each node writes its own `node-audit/audit.log` + PQ-signed `audit.anchor`; configure `AuditAnchorSink` per node and continue off-box checkpoint pinning. Raft snapshots are sealed under the node's `SecretBox`.
- **CA/key handling**: Protect the cluster CA and node private keys as tier-0 secrets. Loss of quorum requires restoring a majority of nodes from backup before writes resume.
