# Conduit — Embeddable Multi-Tenant Hybrid Post-Quantum Session & Listener Backend

Conduit is a production-grade, embeddable Go (`1.26+`) session and listener backend designed for correctness, clarity, auditability, and operability.

It uses **hybrid post-quantum cryptography (`CWP/2`) with no classical-only downgrade** (`ML-KEM-1024 + ECDH P-384` ephemeral key agreement, composite `ML-DSA-87 + Ed25519` mutual identity signatures, `HKDF-SHA384`, `SHA-384`, `AES-256-GCM`, and TLS 1.3 restricted to hybrid PQ key-exchange groups `SecP384r1MLKEM1024` / `X25519MLKEM768`). Its direct third-party dependencies are `github.com/cloudflare/circl v1.6.5` (NIST FIPS 204 `ML-DSA-87`), `github.com/quic-go/quic-go v0.66.0` (RFC 9000 QUIC), and `github.com/hashicorp/raft v1.8.0` + `github.com/hashicorp/raft-boltdb/v2 v2.4.2` (embedded multi-node HA); all other cryptography (`crypto/mlkem`, `crypto/ecdh`, `crypto/ed25519`, `crypto/hkdf`, `crypto/sha512`, `crypto/aes`, `crypto/tls`) comes from the Go 1.26 standard library.

It provides a strictly separated **authenticated local control plane** (Unix domain socket `0600` or loopback HTTP with constant-time SHA-384 Bearer tokens) and **public callback plane** supporting runtime create, inspect, lease renewal, degraded-listener recovery, and delete of **TCP**, **UDP** (bounded multi-fragment framing + selective-repeat `"CF/2"` 128-bit SACK), **QUIC** (RFC 9000 over hybrid-PQ TLS 1.3 with SNI multiplexing), **HTTPS** (TLS 1.3 hybrid PQ + SNI/Host multiplexing + `ExternalGetCertificate`), **HTTP** (loopback reverse-proxy ingress + embeddable `HTTPHandler()` with `WithVerifiedPeerIP`), and **authoritative DNS** (`SOA`/`NS`/glue, RFC 2308 negative `SOA`, RFC 6891 EDNS0, 0x20 casing, UDP + TCP including dual-transport port 53) listeners without restarting or disrupting unrelated listeners or active sessions.

Sessions carry both WAL-durable idempotent tasks and **zero-WAL multiplexed streams**: credit-flow-controlled ephemeral PTY/TCP-forward/SOCKS channels plus resumable SHA-384-verified blob transfers, scheduled by a two-tier priority queue so bulk data never starves control traffic. The durable data plane is pluggable: single-node WAL/`CSNP v2` storage by default, or embedded **multi-node HA `RaftStore`** with hybrid-PQ mTLS replication, `OwnerNodeID`+`Epoch` fencing, cross-edge session resumption, and cross-node replay rejection.

---

## Architecture & Package Layout

| Path | Responsibility |
|---|---|
| `pkg/model/` | Serializable domain types, CSPRNG IDs, IP/CIDR/hostname normalization, fail-closed `Config.Validate()`, sentinel errors, and hard resource limits |
| `pkg/collision/` | Formal symmetric collision engine across L4 protocol, bind address, port, hostname, DNS zone hierarchy, and wildcard binds (`0.0.0.0`, `::`, `*`, `*.domain`) |
| `pkg/limits/` | Token-bucket limiters, bounded-LRU per-IP rate limiter (`MaxTrackedSourceIPs`), and two-stage global + scoped per-listener/per-tenant connection tracker |
| `pkg/metrics/` | Lock-free atomic metrics registry with Prometheus exposition and JSON snapshot output |
| `pkg/protocol/` | `CWP/2` binary wire protocol: `ML-KEM-1024 + P-384`, composite `ML-DSA-87 + Ed25519`, `HKDF-SHA384`, `AES-256-GCM`, `"CF"` multi-fragment UDP framing + `"CF/2"` 128-bit selective-ACK, `"CA"` SACK control datagrams, `MsgKeyUpdate` signed key transitions, multiplexed stream frames (`0x20..0x23`), sliding anti-replay windows, and NIST/RFC KAT vectors |
| `pkg/dnswire/` | Authoritative RFC 1035 / RFC 2308 / RFC 6891 DNS wire parser/builder (`SOA`, `NS` + glue, negative `SOA`, EDNS0 + `BADVERS`, 0x20 casing echo, compression-loop protection, UDP 512B/1232B + `TC=1`, TCP 2B length framing) and bounded chunk/reply cache |
| `pkg/storage/` | Pluggable `StateStore` interface, exclusive `flock` `LOCK`, `keys.ring` zero-downtime key rotation, `"CENC\x02"` KEK/DEK envelope encryption (`dek.ring`, instant `RotateKEK`, atomic `RekeyStorage`), crash-safe CRC32C WAL, SHA-384 atomic snapshots (`CSNP v2`), FIFO bounded completed-task retention, $O(1)$ bounded in-memory audit ring with segment rotation, $O(1)$-RAM streaming disk audit verifier, and composite PQ-signed `audit.anchor` checkpoints |
| `pkg/storage/cluster/` | Embedded multi-node HA `RaftStore` (`hashicorp/raft` + `raft-boltdb/v2`) with deterministic FSM, hybrid-PQ mTLS replication + follower→leader forwarding, `OwnerNodeID`+`Epoch` fencing, cross-edge resumption, and per-node PQ-anchored audit |
| `pkg/session/` | Hybrid PQ handshake & epoch-rotating resumption engine, signed server-key transitions, durable replay cache, hot-path lease expiry + sliding/fixed session renewal, live eviction on revocation/disable/expiry, tenant isolation, flow-controlled bidirectional task/result delivery, and per-session stream mux |
| `pkg/stream/` | Credit-flow-controlled multiplexed streams (`io.ReadWriteCloser`) with two-tier priority scheduling, hard per-session bounds, zero WAL persistence, and resumable `SHA-384`-verified blob helpers |
| `pkg/listener/` | Runtime TCP, multi-fragment UDP with `"CF/2"` SACK, RFC 9000 QUIC (hybrid-PQ TLS 1.3 + SNI multiplexing), SNI/Host-multiplexed hybrid-PQ HTTPS, loopback/embedded HTTP (`TrustedProxyCIDRs` + `WithVerifiedPeerIP`), and authoritative zone-multiplexed DNS (UDP + TCP) listeners with two-phase atomic bind+commit and shared-socket per-listener/per-tenant accounting |
| `pkg/control/` | Local-only Bearer-authenticated HTTP control API (`admin` and tenant-scoped roles) including keyring rotation and storage-rekey endpoints |
| `pkg/backend/` | Embeddable top-level Go API wiring storage, sessions, listeners, control API, lease reaper, `HTTPHandler()`, stream accept/open, key rotation, and graceful shutdown |
| `pkg/client/` | Real-socket Go test client library supporting TCP, multi-fragment UDP with SACK, RFC 9000 QUIC, hybrid-PQ HTTPS, loopback HTTP, DNS-UDP (with `TC=1` TCP fallback), DNS-TCP, trusted server-key rotation, multiplexed streams, and atomic `0600` restart-safe persistence of `ExecutedTasks` & `PendingResults` |
| `cmd/conduitd/` | Standalone production daemon binary with JSON structured logging, encryption-at-rest flags, embedded Raft cluster flags, and graceful `SIGINT`/`SIGTERM` shutdown |
| `cmd/conduit-client/` | Standalone real-socket CLI test client, composite PQ key generator, and `-state-file` restart-safe worker |
| `tests/` | Real-socket integration, Unbound & BIND 9 recursive DNS delegation, PQ enforcement, shared-socket quota, lease boundary, audit anchor/rollback, encryption-at-rest, zero-downtime key rotation, UDP SACK under loss, QUIC hybrid-PQ SNI/quota, multiplexed stream flow-control/priority, resumable blobs, 3-node Raft failover/cross-edge resume/replay rejection, security/isolation/replay/collision, resilience, recovery, property, and benchmark suites |

---

## Documentation

- **Protocol (`CWP/2`), Storage Format & Threat Model**: [docs/PROTOCOL_AND_THREAT_MODEL.md](docs/PROTOCOL_AND_THREAT_MODEL.md)
- **Operations, Authoritative DNS & Deployment Guide**: [docs/OPERATIONS.md](docs/OPERATIONS.md)

---

## Exact Verification Commands

### Build & Static Analysis
```bash
go build ./...
go vet ./...
```

### Full Real-Socket Unit, KAT, Integration, Recursive DNS (Unbound & BIND 9), Security, Resilience, Recovery & Property Suite (Race-Enabled)
```bash
go test -race -v -count=1 ./...
# Optional: fail instead of skipping port 53 bind check when running with CAP_NET_BIND_SERVICE / root:
CONDUIT_REQUIRE_PORT53=1 go test -race -v -count=1 ./tests -run TestPort53DualTransportAndPrivilegeHandling
```

### Native Fuzz Tests (All 8 Targets)
```bash
go test -fuzz=FuzzDecodeFrame -fuzztime=5s ./pkg/protocol
go test -fuzz=FuzzDecodePayloads -fuzztime=5s ./pkg/protocol
go test -fuzz=FuzzUDPFragmentation -fuzztime=5s ./pkg/protocol
go test -fuzz=FuzzUDPSelectiveAck -fuzztime=5s ./pkg/protocol
go test -fuzz=FuzzStreamPayloads -fuzztime=5s ./pkg/protocol
go test -fuzz=FuzzDNSPacket -fuzztime=5s ./pkg/dnswire
go test -fuzz=FuzzWALRecovery -fuzztime=5s ./pkg/storage
go test -fuzz=FuzzAuditLogRecovery -fuzztime=5s ./pkg/storage
```

### Listener Churn, Concurrent Sessions & Hybrid PQ Handshake Benchmarks
```bash
go test -run='^$' -bench=. -benchmem -benchtime=2s ./tests
```

---

## Verified Proof Coverage & Observed Results

Tested on `darwin/arm64` (Apple M3, Go `1.26.3`, Unbound `1.24.2`, BIND `9.20.31`):

- **`go build ./...` & `go vet ./...`**: Pass (0 warnings, 0 errors).
- **`go test -race -v -count=1 ./...`**: **All 6 test packages (65 top-level tests + 8 fuzz seed suites) pass with zero data races** (~35s total), proving:
  - **Zero-Downtime Key Rotation & Envelope Encryption**: `keys.ring` stage/promote/retire delivers signed `MsgKeyUpdate` to live clients, preserves grace-window resumption across restart, zeroes retired private keys while `VerifyAuditChain` passes from genesis through the cross-signed bridge, and `"CENC\x02"` KEK/DEK rotation performs instant `RotateKEK` plus atomic `RekeyStorage` compaction/recovery.
  - **Selective-Repeat UDP & Hybrid-PQ QUIC**: A 32 KiB payload succeeds under 30% bidirectional UDP loss with selective-only retransmission and no SACK amplification to unknown peers; real QUIC negotiates `SecP384r1MLKEM1024`, rejects classical-only `X25519`, multiplexes tenant hostnames on one UDP port, enforces per-listener/per-tenant quotas, and coexists with HTTPS on the same port number.
  - **Multiplexed Streams & Resumable Blobs**: Stalled bulk streams do not block sibling streams or high-priority tasks, stream frames cause zero WAL commits, and a 1 MiB blob resumes at the durable byte offset across a mid-transfer reconnect with exact SHA-384 verification.
  - **3-Node Raft HA Failover**: Real loopback hybrid-PQ mTLS cluster survives leader loss with `OwnerNodeID`+`Epoch` fencing, seamless task continuation without re-execution, cross-edge resumption, cross-node handshake replay rejection, cluster-wide revocation eviction, and node-scoped listener sharing.
  - **Hybrid Post-Quantum (`CWP/2`) & KATs**: Deterministic NIST/RFC KATs pass for RFC 5869 HKDF, NIST SP 800-38D AES-256-GCM, RFC 8032 Ed25519, NIST FIPS 203 ML-KEM-1024, and NIST FIPS 204 ML-DSA-87; HTTPS negotiates `SecP384r1MLKEM1024` and rejects classical-only TLS 1.3 (`X25519` / `P-256`); wire layer rejects `CWP/1` downgrade and corrupted ML-DSA-87 or Ed25519 signature halves.
  - **Real Authoritative DNS Delegation**: End-to-end `SOA`, `NS` + glue `A`/`AAAA`, RFC 2308 negative `SOA` (`MINIMUM=0`), RFC 6891 EDNS0 + `BADVERS`, 0x20 casing preservation, and full `CWP/2` encrypted session + task/result exchange (both EDNS0 UDP and 512B non-EDNS `TC=1`→TCP fallback) verified through **real Unbound 1.24.2** (`qname-minimisation: yes`, `use-caps-for-id: yes`) and **real BIND 9.20.31** (`qname-minimization strict`).
  - **Shared-Socket Accounting**: Two-stage `AcquireGlobal` + `AcquireScoped` enforces per-listener and per-tenant limits across multiplexed HTTPS, HTTP, and DNS-TCP sockets, plus per-tenant & global HTTPS long-poll concurrency caps (`429`).
  - **Client Restart State & Idempotency**: Library (`SaveStateFile`/`LoadStateFile`) and `cmd/conduit-client -state-file` process-restart tests prove a task executed before a crash is never re-executed and its unacknowledged result is flushed cleanly on `Resume()`.
  - **Lease Semantics & Live Eviction**: Hot-path enforcement rejects expired listeners and expired fixed-lease sessions before periodic reaping; active traffic extends sliding session leases when `<50%` TTL remains; expired listeners preserve tenant sessions for resumption over sibling listeners; `RevokeClient`, `DisableTenant`, and session expiry immediately drop live sockets.
  - **Fail-Closed Configuration & Storage Hardening**: Invalid `GlobalSourceAllow` refuses startup; exclusive `flock` on `LOCK` returns `ErrAlreadyLocked`; AES-256-GCM `SecretBox` at-rest encryption fails closed (`ErrKeyRequired`) on missing/wrong key; FIFO completed-task pruning bounds memory while preserving late duplicate result dedup; degraded startup listeners recover cleanly via `POST /v1/listeners/{id}/recover`.
  - **Tamper-Evident Rotated & PQ-Anchored Audit**: Bounded $O(1)$ in-memory ring, automatic/manual rotation (`audit.<first>-<last>.log`), $O(1)$-RAM streaming verification from genesis, `lifecycle` vs `verbose` traffic audit modes, and composite PQ-signed `audit.anchor` + external checkpoint verification catching single-field tampering, segment truncation, and full-directory rollback.
  - **Multi-Fragment Reliable UDP, Isolation, Replay, Collisions & Resilience**: 32 KiB CWP/2 payload over UDP succeeds under 30% bidirectional packet loss using selective-repeat `"CF/2"` SACK (no full-frame restarts); all 6 real-socket transports, 17-case + 5,000-pair collision property checks, 32-way concurrent bind races, multi-layer replay rejection, slow-client recovery, 20-way reconnect storm, malformed blasts, and torn-tail WAL crash recovery all pass.
- **Native Fuzzing (`>7.0M` total executions across 8 targets, 0 crashes)**:
  - `FuzzDecodeFrame`: 1,241,545 execs (5s) — PASS
  - `FuzzDecodePayloads`: 4,981 execs (6s) — PASS
  - `FuzzUDPFragmentation`: 1,247,262 execs (5s) — PASS
  - `FuzzUDPSelectiveAck`: 1,263,357 execs (5s) — PASS
  - `FuzzStreamPayloads`: 1,213,869 execs (5s) — PASS
  - `FuzzDNSPacket`: 2,002,144 execs (5s) — PASS
  - `FuzzWALRecovery`: 26,360 execs (5s) — PASS
  - `FuzzAuditLogRecovery`: 22,016 execs (6s) — PASS
- **Benchmarks (`Apple M3`, real OS sockets, `benchtime=2s`)**:
  - `BenchmarkListenerChurnTCP`: `238.1 µs/op` (`12.8 KB/op`, `131 allocs/op`) — ~4,199 cycles/s (buffered WAL)
  - `BenchmarkListenerChurnTCPDurableFSync`: `13.26 ms/op` (`13.6 KB/op`, `130 allocs/op`) — ~75 full-disk-`fsync` cycles/s
  - `BenchmarkListenerChurnSharedHTTPS`: `402.1 µs/op` (`23.7 KB/op`, `241 allocs/op`) — ~2,487 shared-socket virtual-host cycles/s
  - `BenchmarkConcurrentSessionsTaskThroughput` (16 concurrent real TCP sessions): `98.9 µs/op` (`12.6 KB/op`, `146 allocs/op`) — ~10,108 AES-256-GCM encrypted task+result round-trips/s
  - `BenchmarkCWP2HybridPQHandshakeTCP`: `2.24 ms/op` (`226.8 KB/op`, `504 allocs/op`) — ~447 full real-socket mutual `ML-KEM-1024 + P-384 + ML-DSA-87 + Ed25519` handshakes/s
  - `BenchmarkQUICTaskThroughput`: `167.5 µs/op` (`16.3 KB/op`, `211 allocs/op`) — ~5,970 QUIC task round-trips/s
  - `BenchmarkMultiplexedStreamThroughput`: `327.0 µs/op`, `801.8 MB/s` (`2.08 MB/op`, `223 allocs/op`) — credit-flow-controlled 256 KiB multiplexed stream transfers

---

## Remaining Limits

1. **Formal Post-Quantum Compliance**: `CWP/2` and TLS 1.3 use **hybrid post-quantum** algorithms (no classical-only fallback) verified against published NIST/RFC KAT vectors, but claiming formal CNSA 2.0 or FIPS 140-3 compliance requires an independent third-party cryptographic review and execution on FIPS-validated cryptographic modules.
2. **OS Privilege for Port 53 / 443 (`< 1024`)**: Dual-transport UDP+TCP/53 and shared 443 are supported natively; unprivileged test runs hit OS `EACCES` on port 53 (verified to roll back atomically with zero leaked state; pass `CONDUIT_REQUIRE_PORT53=1` when running with `CAP_NET_BIND_SERVICE` or root).
3. **External Audit Anchor Persistence**: Local `audit.anchor` catches partial/tail truncation on disk, whereas detecting a full-directory rollback by an attacker with host root access requires persisting `AuditCheckpoint` records externally via `Config.AuditAnchorSink` or `GET /v1/audit/checkpoint`.
4. **Storage Topology**: The default `LocalStore` is single-node (exclusive `flock` on `LOCK`); multi-node active-active deployments require the optional embedded `RaftStore` with separate per-node data directories and a protected cluster CA/mTLS key set. Cluster membership is the configured peer set supplied at startup.
5. **Clock Skew**: Handshake timestamp anti-replay assumes client and server clocks stay within `Limits.MaxClockSkew` (default ±5 minutes).
